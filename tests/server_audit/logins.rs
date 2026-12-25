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

//! Each way to be refused before or at the login has an event.

use std::sync::Arc;

use russh::keys::agent::AgentIdentity;
use russh::keys::ssh_key::certificate::Builder;
use russh::keys::{Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg};
use russh::{Signer, client};
use serde_json::{Value, json};

use super::{USER, connect, is, records_until, start, unknown};

/// Has a key of somebody else, so it cannot sign with it.
enum Unable {
    /// It says so, and the client goes on without an answer to the server.
    GivesUp,
    Lies,
}

impl Signer for Unable {
    type Error = anyhow::Error;

    async fn auth_sign(
        &mut self,
        _key: &AgentIdentity,
        _hash: Option<HashAlg>,
        mut data: Vec<u8>,
    ) -> anyhow::Result<Vec<u8>> {
        let Self::Lies = self else {
            anyhow::bail!("no signature");
        };
        // A signature with the right form
        let signature = [&[0, 0, 0, 11][..], b"ssh-ed25519", &[0, 0, 0, 64], &[7; 64]].concat();
        data.extend(u32::try_from(signature.len())?.to_be_bytes());
        data.extend(signature);
        Ok(data)
    }
}

fn new_key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

/// All failures, as soon as there are `count`.
fn failures(server: &super::Server, count: usize) -> Vec<Value> {
    let failures = |records: &[Value]| -> Vec<Value> {
        let failures = records.iter().filter(|it| is(it, "auth_failure"));
        failures.cloned().collect()
    };
    let seen = std::cell::Cell::new(0);
    let records = records_until(server, |it| {
        seen.set(if is(it, "auth_failure") {
            seen.get() + 1
        } else {
            seen.get()
        });
        seen.get() >= count
    });
    failures(&records)
}

#[tokio::test(flavor = "multi_thread")]
async fn certificates_and_questions() {
    let server = start(json!({}));
    let mut client = unknown(&server).await;

    let key = new_key();
    let mut builder =
        Builder::new_with_random_nonce(&mut rand::rng(), key.public_key(), 0, u64::MAX >> 1)
            .unwrap();
    builder.valid_principal(USER).unwrap();
    let certificate = builder.sign(&new_key()).unwrap();
    let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
    let key = PrivateKeyWithHashAlg::new(Arc::new(key), None);
    let login = client.authenticate_openssh_cert(USER, key, certificate);
    assert!(!login.await.unwrap().success());
    let failure = &failures(&server, 1)[0];
    assert_eq!(failure["result"], "denied");
    assert_eq!(failure["method"], "publickey");
    assert_eq!(failure["key"], *fingerprint);
    assert_eq!(failure["user"], USER);
    assert_eq!(failure["details"], "Certificates are not accepted");

    let start = client.authenticate_keyboard_interactive_start("somebody", None);
    let answer = start.await.unwrap();
    assert!(matches!(
        answer,
        client::KeyboardInteractiveAuthResponse::Failure { .. }
    ));
    let failure = &failures(&server, 2)[1];
    assert_eq!(failure["result"], "denied");
    assert_eq!(failure["method"], "keyboard-interactive");
    assert_eq!(failure["user"], "somebody");
    assert_eq!(failure["details"], "This method is disabled");
}

/// The transport refuses a wrong signature by itself.
#[tokio::test(flavor = "multi_thread")]
async fn keys_that_the_client_does_not_have() {
    let server = start(json!({}));
    let key = PrivateKey::read_openssh_file(server.files.path("id")).unwrap();
    let public = key.public_key().clone();
    for mut signer in [Unable::Lies, Unable::GivesUp] {
        let mut client = unknown(&server).await;
        for _ in 0..3 {
            let login = client
                .authenticate_publickey_with(USER, public.clone(), None, &mut signer)
                .await;
            assert!(!login.is_ok_and(|login| login.success()));
        }
        drop(client);
    }
    let failures = failures(&server, 2);
    for failure in &failures {
        assert_eq!(failure["user"], USER);
        assert_eq!(failure["method"], "publickey");
        assert_eq!(failure["result"], "failure");
        assert_eq!(
            failure["key"],
            *public.fingerprint(HashAlg::Sha256).to_string()
        );
        let details = failure["details"].as_str().unwrap();
        assert!(details.contains("no valid signature for"), "{details}");
        assert!(details.contains("3 keys"), "{details}");
    }

    // One before the login. Usual logins have no such event.
    let mut client = unknown(&server).await;
    let other = new_key().public_key().clone();
    let login = client
        .authenticate_publickey_with(USER, other.clone(), None, &mut Unable::Lies)
        .await;
    assert!(!login.unwrap().success());
    let key = PrivateKeyWithHashAlg::new(Arc::new(key), None);
    let login = client.authenticate_publickey(USER, key).await.unwrap();
    assert!(login.success());
    drop(client);
    let records = records_until(&server, |it| is(it, "session_end"));
    let kinds: Vec<_> = records.iter().map(|it| &it["event_type"]).collect();
    assert_eq!(
        kinds,
        [
            "auth_failure",
            "auth_failure",
            "auth_failure",
            "auth_success",
            "session_start",
            "session_end",
        ]
    );
    assert_eq!(
        records[2]["key"],
        *other.fingerprint(HashAlg::Sha256).to_string()
    );
}

/// Clients ask for the methods first, and get no other answer then.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_with_too_many_connections() {
    let server = start(json!({ "server": { "max_connections": 1 } }));
    let _first = connect(&server, USER).await;
    let mut client = unknown(&server).await;
    for _ in 0..2 {
        let login = client.authenticate_none(USER).await;
        assert!(!login.is_ok_and(|login| login.success()));
    }
    drop(client);
    let mut client = unknown(&server).await;
    let _ = client.authenticate_none("other").await;
    let failures = failures(&server, 2);
    let seen: Vec<_> = failures
        .iter()
        .map(|it| ["user", "result", "details"].map(|key| it[key].as_str().unwrap()))
        .collect();
    let reason = "The server has too many connections";
    assert_eq!(
        seen,
        [[USER, "denied", reason], ["other", "denied", reason]]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_login_in_time() {
    let server = start(json!({ "server": { "timeout": 1 } }));
    let _client = unknown(&server).await;
    let failure = &failures(&server, 1)[0];
    assert_eq!(failure["result"], "denied");
    assert_eq!(failure["user"], "");
    assert_eq!(failure["client_ip"], "127.0.0.1");
    assert_eq!(failure["details"], "There is no login in time");
}
