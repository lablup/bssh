// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::sync::atomic::{AtomicUsize, Ordering};

use russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};
use russh::server::{Auth, Handler, run_stream};

use super::super::login_prompt::{prompt_is_due, timeout_except_prompts};
use super::super::{AuthMethod, Client, Error, ServerCheckMethod};
use super::*;

struct RefusingServer;

impl Handler for RefusingServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }
}

/// Serve logins whose connection ends after two seconds, with a message or
/// without. Returns the port and the number of connections.
async fn start_impatient_server(sends_message: bool) -> (u16, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&connections);
    let config = Arc::new(russh::server::Config {
        keys: vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()],
        ..Default::default()
    });
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            // A second connection gets no answer at all.
            if count.fetch_add(1, Ordering::SeqCst) > 0 {
                continue;
            }
            let (mut inner, outer) = tokio::io::duplex(64 * 1024);
            let config = Arc::clone(&config);
            tokio::spawn(async move {
                let login = async {
                    let session = run_stream(config, outer, RefusingServer).await.unwrap();
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    if sends_message {
                        let reason = russh::Disconnect::ByApplication;
                        let handle = session.handle();
                        let sent = handle.disconnect(reason, "Go away".into(), "".into());
                        sent.await.unwrap();
                        std::future::pending::<()>().await;
                    }
                };
                // The connection ends when this returns.
                let mut stream = stream;
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut stream, &mut inner) => {}
                    () = login => {}
                }
            });
        }
    });
    (port, connections)
}

/// A message says that the server refuses this client, whatever its reason. A
/// connection that just ends is what a time limit looks like.
#[tokio::test]
async fn only_a_silent_hang_up_leads_to_a_second_connection() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("id");
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let key = key.encrypt(&mut rand::rng(), "secret").unwrap();
    std::fs::write(&path, key.to_openssh(LineEnding::LF).unwrap()).unwrap();

    for sends_message in [true, false] {
        let (port, connections) = start_impatient_server(sends_message).await;
        let turn = lock_auth_prompt().await;
        let mut auth = AuthMethod::with_key_file_policy(&path, None, Vec::new());
        if let AuthMethod::PrivateKeyFileWithPolicy {
            allow_passphrase_prompt,
            ..
        } = &mut auth
        {
            *allow_passphrase_prompt = true;
        }
        // Any other method would write to the file of whoever runs the test.
        let known_hosts = directory.path().join("known_hosts");
        let check =
            ServerCheckMethod::with_accept_new_known_hosts_file(known_hosts.to_str().unwrap());
        let login = tokio::spawn(async move {
            let address = ("127.0.0.1", port);
            Client::connect(address, "user", auth, check).await
        });
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(turn);
        let limit = Duration::from_secs(40);
        let error = tokio::time::timeout(limit, login)
            .await
            .unwrap()
            .unwrap()
            .err()
            .unwrap();
        let expected = if sends_message { 1 } else { 2 };
        assert_eq!(connections.load(Ordering::SeqCst), expected, "{error}");
        assert_eq!(
            matches!(error, Error::SecondConnectionFailed { .. }),
            !sends_message,
            "{error}"
        );
        assert_eq!(error.to_string().contains("--parallel"), !sends_message);
        assert!(error.is_ssh_client_failure());
    }
}

/// The first connection ends as by a time limit while the login waits. Returns
/// how often it was connected.
async fn connect_twice_at_most(before_waiting: fn()) -> usize {
    let count = AtomicUsize::new(0);
    let result = connect_again_once(|| async {
        let number = count.fetch_add(1, Ordering::SeqCst);
        let end = ConnectionEnd::default();
        start_authentication(end.clone());
        before_waiting();
        if number > 0 {
            assert!(keeps_turn() && prompt_is_due());
            // The time for connecting runs, although a turn is taken.
            let limit = Duration::from_millis(300);
            let never = std::future::pending::<()>();
            assert!(timeout_except_prompts(limit, never).await.is_err());
            return Err(Error::PasswordWrong);
        }
        let turn = lock_auth_prompt().await;
        let hang_up = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            end.record_error(&russh::Error::Disconnect.into());
            drop(turn);
        });
        let error = take_turn(|| false).await.err().unwrap();
        hang_up.await.unwrap();
        Err::<(), _>(error)
    })
    .await;
    assert!(result.is_err());
    count.into_inner()
}

#[tokio::test]
async fn a_question_that_bssh_cannot_see_prevents_a_second_connection() {
    assert_eq!(connect_twice_at_most(|| {}).await, 2);
    let quick = || note_possible_question(Instant::now());
    assert_eq!(connect_twice_at_most(quick).await, 2);
    let slow = || {
        let started = Instant::now().checked_sub(Duration::from_secs(5));
        note_possible_question(started.unwrap());
    };
    assert_eq!(connect_twice_at_most(slow).await, 1);
}
