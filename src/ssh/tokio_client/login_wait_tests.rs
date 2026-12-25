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

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};
use russh::server::{Auth, Handler, run_stream};

use super::super::login_prompt::{
    on_own_terminal, on_this_terminal, prompt_is_due, prompts_due, timeout_except_prompts,
};
use super::super::{AuthMethod, Client, Error, ServerCheckMethod};
use super::*;

struct RefusingServer;

impl Handler for RefusingServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }
}

/// Serve logins whose connection ends when `time_is_over`, with a message or
/// without. Returns the port and the number of connections.
async fn start_impatient_server(
    key: PrivateKey,
    sends_message: bool,
    time_is_over: Arc<tokio::sync::Notify>,
) -> (u16, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&connections);
    let mut config = russh::server::Config::default();
    config.keys = vec![key];
    let config = Arc::new(config);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            // The second connection is closed at once.
            if count.fetch_add(1, Ordering::SeqCst) > 0 {
                continue;
            }
            let (mut inner, outer) = tokio::io::duplex(64 * 1024);
            let config = Arc::clone(&config);
            let time_is_over = Arc::clone(&time_is_over);
            tokio::spawn(async move {
                let login = async {
                    let session = run_stream(config, outer, RefusingServer).await.unwrap();
                    time_is_over.notified().await;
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

/// Connect to a server that hangs up while the login waits for its turn to ask
/// for the passphrase of `id`. `connect` gets the port and the directory with
/// that key and a `known_hosts` file. Returns the error of the login and the
/// number of connections, of which the second is closed at once.
pub(crate) async fn hang_up_while_waiting<T, E, Fut>(
    sends_message: bool,
    connect: impl FnOnce(u16, PathBuf) -> Fut,
) -> (E, usize)
where
    Fut: Future<Output = Result<T, E>> + Send + 'static,
    T: Send + 'static,
    E: Send + 'static,
{
    let directory = tempfile::tempdir().unwrap();
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let key = key.encrypt(&mut rand::rng(), "secret").unwrap();
    let path = directory.path().join("id");
    crate::test_helpers::write_private(&path, key.to_openssh(LineEnding::LF).unwrap());

    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let known = host_key.public_key().to_openssh().unwrap();
    let time_is_over = Arc::new(tokio::sync::Notify::new());
    let (port, connections) =
        start_impatient_server(host_key, sends_message, Arc::clone(&time_is_over)).await;
    // Unknown keys would be added to the file of whoever runs the test.
    let known_hosts = directory.path().join("known_hosts");
    std::fs::write(&known_hosts, format!("[127.0.0.1]:{port} {known}\n")).unwrap();

    let login = connect(port, directory.path().to_path_buf());
    let result = on_own_terminal(async {
        let turn = lock_auth_prompt().await;
        let login = tokio::spawn(on_this_terminal(login));
        let limit = Duration::from_secs(40);
        let waits_for_turn = async {
            while prompts_due() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(limit, waits_for_turn).await.unwrap();
        // Earlier, the hang-up would be a refusal.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        time_is_over.notify_one();
        // The client has to notice.
        tokio::time::sleep(Duration::from_secs(3)).await;
        drop(turn);
        tokio::time::timeout(limit, login).await.unwrap().unwrap()
    });
    let error = result.await.err().unwrap();
    (error, connections.load(Ordering::SeqCst))
}

/// OpenSSH just closes the connection when its time limit is over. Other servers
/// send a message first.
#[tokio::test]
async fn a_hang_up_with_a_message_leads_to_a_second_connection_as_well() {
    let connect = |port, directory: PathBuf| async move {
        let mut auth = AuthMethod::with_key_file_policy(directory.join("id"), None, Vec::new());
        if let AuthMethod::PrivateKeyFileWithPolicy {
            allow_passphrase_prompt,
            ..
        } = &mut auth
        {
            *allow_passphrase_prompt = true;
        }
        let known_hosts = directory.join("known_hosts");
        let known_hosts = known_hosts.to_str().unwrap();
        let check = ServerCheckMethod::with_accept_new_known_hosts_file(known_hosts);
        Client::connect(("127.0.0.1", port), "user", auth, check).await
    };
    let hang_ups = [true, false].map(|message| hang_up_while_waiting(message, connect));
    for (error, connections) in futures::future::join_all(hang_ups).await {
        assert_eq!(connections, 2, "{error}");
        assert!(
            matches!(error, Error::SecondConnectionFailed { .. }),
            "{error}"
        );
        assert!(error.to_string().contains("--parallel"), "{error}");
        assert!(error.is_ssh_client_failure());
    }
}

/// Ends the connection, whose handler has this.
type HangUp = fn(EndOnDrop);

fn hang_up_silently(connection: EndOnDrop) {
    connection.0.record_error(&russh::Error::Disconnect.into());
}

/// The first connection ends `after` this time while the login waits, which is
/// 1.5 seconds. Returns how often it was connected.
async fn connect_twice_at_most(before_waiting: fn(), after: Duration, hang_up: HangUp) -> usize {
    let count = AtomicUsize::new(0);
    let login = connect_again_once("host", || async {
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
        let handler = EndOnDrop::new(end);
        let server = tokio::spawn(async move {
            tokio::time::sleep(after).await;
            hang_up(handler);
            tokio::time::sleep(Duration::from_millis(1500) - after).await;
            drop(turn);
        });
        let error = take_turn(|| false).await.err().unwrap();
        server.await.unwrap();
        Err::<(), _>(error)
    });
    assert!(on_own_terminal(login).await.is_err());
    count.into_inner()
}

const LONG: Duration = Duration::from_millis(1400);

#[tokio::test]
async fn a_question_that_bssh_cannot_see_prevents_a_second_connection() {
    let connect = |before| connect_twice_at_most(before, LONG, hang_up_silently);
    assert_eq!(connect(|| {}).await, 2);
    assert_eq!(connect(|| note_possible_question(Instant::now())).await, 2);
    let slow = || {
        let started = Instant::now().checked_sub(Duration::from_secs(5));
        note_possible_question(started.unwrap());
    };
    assert_eq!(connect(slow).await, 1);
}

#[tokio::test]
async fn how_and_when_the_connection_ended_decides_about_a_second_one() {
    const SOON: Duration = Duration::from_millis(1);
    let with_message: HangUp = |connection| connection.0.record_message();
    let corrupted: HangUp =
        |connection| connection.0.record_error(&russh::Error::PacketAuth.into());
    // russh drops the handler without telling it, for example because a jump
    // host has ended the connection around this one.
    let untold: HangUp = drop;
    let cases = [
        (LONG, hang_up_silently as HangUp, 2),
        (LONG, with_message, 2),
        (LONG, untold, 2),
        (LONG, corrupted, 1),
        // The answer to the last attempt, even if the login then waits.
        (SOON, hang_up_silently, 1),
        (SOON, with_message, 1),
    ];
    let logins = cases.map(|(after, hang_up, _)| connect_twice_at_most(|| {}, after, hang_up));
    let connections = futures::future::join_all(logins).await;
    assert_eq!(connections, cases.map(|(_, _, expected)| expected));
}

/// A message after the wait may be the answer to what was sent then, such as
/// "Too many authentication failures".
#[tokio::test]
async fn a_lost_connection_names_the_wait_unless_the_server_gave_a_reason() {
    for sends_message in [false, true] {
        let result = connect_again_once("host", || async {
            let end = ConnectionEnd::default();
            start_authentication(end.clone());
            count_wait(tokio::time::sleep(Duration::from_millis(1200))).await;
            if sends_message {
                end.record_message();
            } else {
                hang_up_silently(EndOnDrop::new(end));
            }
            Err::<(), _>(explain_lost_connection(russh::Error::Disconnect.into()).await)
        })
        .await;
        let error = result.unwrap_err();
        let names_wait = matches!(error, Error::DisconnectedAfterWait { .. });
        assert_eq!(names_wait, !sends_message, "{error}");
    }
}

/// The turn that is kept for the second connection goes back however that ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_kept_turn_is_returned_after_a_panic_and_a_cancellation() {
    on_own_terminal(a_kept_turn_is_returned(true)).await;
    on_own_terminal(a_kept_turn_is_returned(false)).await;
}

async fn a_kept_turn_is_returned(panics: bool) {
    let count = Arc::new(AtomicUsize::new(0));
    let connections = Arc::clone(&count);
    let connect = connect_again_once("host", move || {
        let number = count.fetch_add(1, Ordering::SeqCst);
        async move {
            if number > 0 {
                assert!(keeps_turn());
                assert!(!panics, "expected");
                std::future::pending::<()>().await;
            }
            let end = ConnectionEnd::default();
            start_authentication(end.clone());
            let turn = lock_auth_prompt().await;
            tokio::spawn(async move {
                tokio::time::sleep(LONG).await;
                hang_up_silently(EndOnDrop::new(end));
                drop(turn);
            });
            Err::<(), Error>(take_turn(|| false).await.err().unwrap())
        }
    });
    let login = tokio::spawn(on_this_terminal(connect));
    let limit = Duration::from_secs(20);
    if !panics {
        let is_waiting = async {
            while connections.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(limit, is_waiting).await.unwrap();
        login.abort();
    }
    let error = tokio::time::timeout(limit, login).await.unwrap();
    assert_eq!(error.unwrap_err().is_panic(), panics);
    let next = tokio::time::timeout(limit, lock_auth_prompt()).await;
    assert!(next.is_ok(), "{panics}");
}

/// A server that hangs up and then does not answer the second login must not
/// keep all other hosts from asking.
#[tokio::test]
async fn others_may_ask_if_the_second_connection_takes_too_long() {
    let count = AtomicUsize::new(0);
    let (starts, has_started) = tokio::sync::oneshot::channel();
    let starts = Mutex::new(Some(starts));
    let login = connect_again_once("host", || async {
        let end = ConnectionEnd::default();
        start_authentication(end.clone());
        if count.fetch_add(1, Ordering::SeqCst) > 0 {
            // The rest takes no real time.
            tokio::time::pause();
            starts.lock().unwrap().take().unwrap().send(()).unwrap();
            tokio::time::sleep(KEPT_TURN * 3).await;
            // It asks like everybody else now.
            assert!(!keeps_turn() && !prompt_is_due());
            return take_turn(|| false).await.map(drop);
        }
        let turn = lock_auth_prompt().await;
        let server = async {
            tokio::time::sleep(LONG).await;
            hang_up_silently(EndOnDrop::new(end));
            drop(turn);
        };
        let (turn, ()) = tokio::join!(take_turn(|| false), server);
        turn.map(drop)
    });
    let other = async {
        has_started.await.unwrap();
        let started = tokio::time::Instant::now();
        drop(lock_auth_prompt().await);
        started.elapsed()
    };
    let (result, waited) = on_own_terminal(async { tokio::join!(login, other) }).await;
    result.unwrap();
    assert_eq!(count.into_inner(), 2);
    // The time for the turn started shortly before `other` looked at the clock.
    let least = KEPT_TURN - Duration::from_secs(1);
    assert!(
        (least..KEPT_TURN * 2).contains(&waited),
        "{waited:?} is not the time for which the turn is kept"
    );
}

/// What one server refused says nothing about the next one, nor about the same
/// one after it has accepted another method.
#[tokio::test]
async fn refusals_count_for_the_same_server_and_stage_of_the_login() {
    let password = AuthMethod::with_password("secret");
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let key = key.public_key().key_data().clone();
    let count = AtomicUsize::new(0);
    let login = connect_again_once("host", || async {
        let is_second = count.fetch_add(1, Ordering::SeqCst) > 0;
        // The jump host.
        start_authentication(ConnectionEnd::default());
        assert_eq!(was_refused(0, &password), is_second);
        assert!(!was_refused(1, &password));
        assert!(!was_refused(0, &AuthMethod::with_password("other")));
        assert_eq!(declined_keys().contains(&key), is_second);
        note_refused(0, &password);
        note_declined_key(&key);

        // The destination.
        let end = ConnectionEnd::default();
        start_authentication(end.clone());
        assert!(!was_refused(0, &password));
        assert!(declined_keys().is_empty());
        if is_second {
            return Ok(());
        }
        let turn = lock_auth_prompt().await;
        let server = async {
            tokio::time::sleep(LONG).await;
            hang_up_silently(EndOnDrop::new(end));
            drop(turn);
        };
        let (turn, ()) = tokio::join!(take_turn(|| false), server);
        turn.map(drop)
    });
    on_own_terminal(login).await.unwrap();
    assert_eq!(count.into_inner(), 2);
    // Outside of a login nothing is remembered.
    note_refused(0, &password);
    assert!(!was_refused(0, &password));
}

/// A refused second connection has its own advice, also behind a jump host.
#[test]
fn a_failed_second_connection_gives_one_advice() {
    let refused = || Error::ClosedBeforeKeyExchange {
        host: "host".to_string(),
        port: 22,
        text: "Too many".to_string(),
    };
    let lost = || Error::from(russh::Error::Disconnect);
    let waited = Duration::from_secs(130);
    for (failure, expected) in [(refused(), "Too many\n"), (lost(), "fewer of them wait")] {
        let jump = anyhow::Error::from(match &failure {
            Error::ClosedBeforeKeyExchange { .. } => refused(),
            _ => lost(),
        })
        .context("Failed to connect to first jump host");
        for text in [
            failure.after_second_connection(waited).to_string(),
            format!("{:#}", jump.after_second_connection(waited)),
        ] {
            assert_eq!(text.matches("lower --parallel").count(), 1, "{text}");
            assert!(text.contains("waited 130 seconds"), "{text}");
            assert!(text.contains(expected), "{text}");
        }
    }
}
