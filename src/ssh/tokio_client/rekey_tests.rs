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

//! Host keys that a server presents when it exchanges keys again.

use std::path::Path;
use std::sync::Mutex;

use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::{Algorithm, Certificate, PrivateKey};
use russh::server::{self, Auth, Msg, Session};

use super::super::error::JumpHostKeyRefusal;
use super::*;

const LIMIT: Duration = Duration::from_secs(60);

struct AcceptAll;

impl server::Handler for AcceptAll {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: russh::Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }
}

fn new_key(algorithm: Algorithm) -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), algorithm).unwrap()
}

fn ed25519() -> PrivateKey {
    new_key(Algorithm::Ed25519)
}

fn ecdsa() -> PrivateKey {
    new_key(Algorithm::Ecdsa {
        curve: russh::keys::ssh_key::EcdsaCurve::NistP256,
    })
}

fn certificate(subject: &PrivateKey, authority: &PrivateKey) -> Certificate {
    let mut builder =
        Builder::new_with_random_nonce(&mut rand::rng(), subject.public_key(), 0, u64::MAX)
            .unwrap();
    builder.cert_type(CertType::Host).unwrap();
    builder.valid_principal("rekey.example").unwrap();
    builder.sign(authority).unwrap()
}

/// Give `policy` the settings of a jump host. `given` is a known_hosts file that
/// `-o UserKnownHostsFile` names for the destination.
fn for_a_jump_host(
    policy: &mut KnownHostRuntimePolicy,
    mode: StrictHostKeyChecking,
    known_hosts: &str,
    given: &str,
) -> ServerCheckMethod {
    let config = SshConnectionConfig {
        host_key_alias: Some("rekey.example".into()),
        strict_host_key_checking: mode,
        user_known_hosts_files: Some(vec![known_hosts.into()]),
        global_known_hosts_files: Some(Vec::new()),
        known_hosts_command: policy.known_hosts_command.clone(),
        destination_host_key_options: Some(DestinationHostKeyOptions {
            jump_host: "hop".into(),
            user_known_hosts_file: vec![given.into()],
            ..Default::default()
        }),
        ..Default::default()
    };
    let target = ("rekey.example", 22);
    *policy = KnownHostRuntimePolicy::from_config(&config, "user", target.0, "hop", target.1);
    crate::ssh::known_hosts::get_check_method_for_target(mode, &config, target.0, target.1, "user")
}

fn known(key: &PrivateKey) -> String {
    format!("rekey.example {}\n", key.public_key().to_openssh().unwrap())
}

/// A client with a server whose host key can change.
struct Connection {
    directory: tempfile::TempDir,
    server: Arc<server::Config>,
    client: russh::client::Handle<ClientHandler>,
    verified_key: Arc<Mutex<Option<russh::keys::PublicKey>>>,
    rotation_allowed: Arc<AtomicBool>,
    info: ConnectionInfoState,
}

impl Connection {
    /// Connect to a server with `key`, which is in the known hosts.
    async fn start(key: &PrivateKey) -> Self {
        Self::start_with(key, |_, known_hosts| {
            ServerCheckMethod::KnownHostsFile(known_hosts)
        })
        .await
    }

    async fn start_with(
        key: &PrivateKey,
        method: impl FnOnce(&mut KnownHostRuntimePolicy, String) -> ServerCheckMethod,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name).to_str().unwrap().to_string();
        std::fs::write(path("known_hosts"), known(key)).unwrap();
        std::fs::write(path("revoked"), "").unwrap();
        write_command(directory.path());

        let mut config = server::Config::default();
        config.keys = vec![key.clone()];
        config.auth_rejection_time_initial = Some(Duration::ZERO);
        let config = Arc::new(config);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server_config = Arc::clone(&config);
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            if let Ok(session) = server::run_stream(server_config, socket, AcceptAll).await {
                let _ = session.await;
            }
        });

        let mut policy = KnownHostRuntimePolicy::unconfigured("user", "rekey.example", 22);
        policy.revoked_host_keys = RevokedHostKeysPolicy::Files(vec![path("revoked")]);
        policy.known_hosts_command = Some(path("command"));
        let method = method(&mut policy, path("known_hosts"));
        let alias = ServerCheckMethod::HostKeyAlias {
            alias: "rekey.example".into(),
            method: Box::new(method),
        };
        let handler =
            ClientHandler::new_with_policy("rekey.example".into(), address, alias, policy);
        let verified_key = Arc::clone(&handler.verified_server_key);
        let rotation_allowed = Arc::clone(&handler.rotation_allowed);
        let info = handler.connection_info.clone();
        let client_config = Arc::new(SshConnectionConfig::new().to_russh_config());
        let mut client = russh::client::connect(client_config, address, handler)
            .await
            .unwrap();
        assert!(client.authenticate_none("user").await.unwrap().success());
        let connection = Self {
            directory,
            server: config,
            client,
            verified_key,
            rotation_allowed,
            info,
        };
        connection.client.channel_open_session().await.unwrap();
        assert_eq!(connection.checks(), 1);
        assert_eq!(
            connection.verified(),
            Some(key.public_key().key_data().clone())
        );
        connection
    }

    /// The runs of `KnownHostsCommand`, one for each check of a key.
    fn checks(&self) -> usize {
        std::fs::read_to_string(self.directory.path().join("runs"))
            .unwrap_or_default()
            .len()
    }

    fn verified(&self) -> Option<russh::keys::ssh_key::public::KeyData> {
        let key = self.verified_key.lock().unwrap();
        key.as_ref().map(|key| key.key_data().clone())
    }

    fn known_hosts(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("known_hosts")).unwrap()
    }

    fn write(&self, name: &str, content: &str) {
        std::fs::write(self.directory.path().join(name), content).unwrap();
    }

    /// Use another host key from the next exchange on.
    fn change_key(&mut self, key: &PrivateKey, certificates: Vec<Certificate>) {
        let config = Arc::as_ptr(&self.server).cast_mut();
        // SAFETY: the test has one thread, and the server is not running now.
        // It holds the `Arc`, but no reference into it while it waits.
        unsafe {
            (*config).keys = vec![key.clone()];
            (*config).certificates = certificates;
        }
    }

    /// Exchange keys and use the connection.
    async fn rekey(&self) -> Result<(), russh::Error> {
        self.client.rekey_soon().await?;
        // Waits for the end of the exchange.
        tokio::time::timeout(LIMIT, self.client.channel_open_session())
            .await
            .expect("no answer after the key exchange")
            .map(|_| ())
    }

    async fn assert_accepted(&self) {
        if let Err(error) = self.rekey().await {
            panic!("the connection ended: {error}");
        }
    }

    /// Exchange keys, which ends the connection, and return the reason.
    async fn refusal(self) -> super::super::Error {
        assert!(self.rekey().await.is_err(), "the host key was accepted");
        tokio::time::timeout(LIMIT, self.client)
            .await
            .expect("the connection goes on")
            .unwrap_err()
    }
}

/// A `KnownHostsCommand` that knows no host and counts its runs.
fn write_command(directory: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let path = directory.join("command");
    let runs = directory.join("runs");
    std::fs::write(
        &path,
        format!("#!/bin/sh\nprintf x >> '{}'\n", runs.display()),
    )
    .unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[tokio::test]
async fn an_unchanged_host_key_is_not_checked_again() {
    let connection = Connection::start(&ed25519()).await;
    // Another check would fail.
    connection.write("known_hosts", "");
    for _ in 0..3 {
        connection.assert_accepted().await;
    }
    assert_eq!(connection.checks(), 1);
}

#[tokio::test]
async fn an_unknown_host_key_ends_the_connection() {
    for key in [ed25519(), ecdsa()] {
        let mut connection = Connection::start(&ed25519()).await;
        connection.write("known_hosts", "");
        connection.change_key(&key, Vec::new());
        let error = connection.refusal().await;
        assert!(
            matches!(error, super::super::Error::HostKeyUnknown { .. }),
            "{error:?}"
        );
    }
}

#[tokio::test]
async fn a_conflicting_host_key_ends_the_connection() {
    let mut connection = Connection::start(&ed25519()).await;
    connection.change_key(&ed25519(), Vec::new());
    let error = connection.refusal().await;
    assert!(
        matches!(error, super::super::Error::HostKeyChanged { .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_conflicting_host_key_is_not_saved_as_a_new_one() {
    let first = ed25519();
    let mut connection = Connection::start_with(&first, |_, known_hosts| {
        ServerCheckMethod::AcceptNewKnownHostsFile(known_hosts)
    })
    .await;
    let path = connection.directory.path().join("known_hosts");
    connection.change_key(&ed25519(), Vec::new());
    assert!(connection.rekey().await.is_err());
    assert_eq!(std::fs::read_to_string(path).unwrap(), known(&first));
    assert_eq!(
        connection.verified(),
        Some(first.public_key().key_data().clone())
    );
}

/// `UpdateHostKeys` needs a key that was known before or that the user confirmed.
#[tokio::test]
async fn a_key_that_is_accepted_unseen_does_not_vouch_for_others() {
    let first = ed25519();
    let connection = Connection::start_with(&first, |_, known_hosts| {
        std::fs::remove_file(&known_hosts).unwrap();
        ServerCheckMethod::AcceptNewKnownHostsFile(known_hosts)
    })
    .await;
    let path = connection.directory.path().join("known_hosts");
    assert_eq!(std::fs::read_to_string(path).unwrap(), known(&first));
    assert!(!connection.rotation_allowed.load(Ordering::Acquire));
}

#[tokio::test]
async fn a_known_host_key_replaces_the_first_one() {
    let (first, second) = (ed25519(), ecdsa());
    let mut connection = Connection::start(&first).await;
    assert!(connection.rotation_allowed.load(Ordering::Acquire));
    connection.write("known_hosts", &(known(&first) + &known(&second)));
    connection.change_key(&second, Vec::new());
    connection.assert_accepted().await;
    assert_eq!(connection.checks(), 2);
    assert_eq!(
        connection.verified(),
        Some(second.public_key().key_data().clone())
    );
    // Now it is the accepted key, and going back is a change again.
    connection.assert_accepted().await;
    assert_eq!(connection.checks(), 2);
    connection.change_key(&first, Vec::new());
    connection.assert_accepted().await;
    assert_eq!(connection.checks(), 3);
}

/// As on the first exchange, and saved in the same way.
#[tokio::test]
async fn an_unknown_host_key_is_saved_if_new_ones_are_accepted() {
    let (first, second) = (ed25519(), ed25519());
    let mut connection = Connection::start_with(&first, |_, known_hosts| {
        ServerCheckMethod::AcceptNewKnownHostsFile(known_hosts)
    })
    .await;
    connection.write("known_hosts", "");
    connection.change_key(&second, Vec::new());
    connection.assert_accepted().await;
    assert_eq!(connection.known_hosts(), known(&second));
}

/// Nobody can be asked in the middle of a connection. A key that the files know
/// needs no question.
#[tokio::test]
async fn an_unknown_host_key_ends_the_connection_if_it_needs_an_answer() {
    let (first, second) = (ed25519(), ed25519());
    let both = known(&first) + &known(&second);
    for (content, is_accepted) in [("", false), (&both, true)] {
        let mut connection =
            Connection::start_with(&first, |_, path| ServerCheckMethod::AskKnownHostsFiles {
                files: vec![path.clone()],
                write_path: Some(path),
            })
            .await;
        connection.write("known_hosts", content);
        connection.change_key(&second, Vec::new());
        if is_accepted {
            connection.assert_accepted().await;
            assert_eq!(connection.known_hosts(), content);
            continue;
        }
        assert!(connection.rekey().await.is_err());
        assert_eq!(connection.known_hosts(), content);
        assert_eq!(
            connection.verified(),
            Some(first.public_key().key_data().clone())
        );
        let error = connection.refusal().await;
        assert!(
            matches!(error, super::super::Error::HostKeyNotConfirmed { .. }),
            "{error:?}"
        );
    }
}

/// `StrictHostKeyChecking no` goes on with another key, but not as before, and
/// neither stores nor replaces a key.
#[tokio::test]
async fn a_changed_host_key_limits_the_connection_without_a_check() {
    let (first, second) = (ed25519(), ed25519());
    for exits_on_failure in [false, true] {
        let mut connection = Connection::start_with(&first, |policy, path| {
            policy.known_hosts_paths = vec![path];
            policy.fails_without_forwarding = exits_on_failure;
            ServerCheckMethod::NoCheck
        })
        .await;
        assert!(!connection.info.has_changed_key());
        connection.change_key(&second, Vec::new());
        let before = connection.known_hosts();
        if exits_on_failure {
            let error = connection.refusal().await;
            assert!(
                matches!(error, super::super::Error::HostKeyChanged { .. }),
                "{error:?}"
            );
            continue;
        }
        connection.assert_accepted().await;
        assert!(connection.info.has_changed_key());
        assert_eq!(connection.known_hosts(), before);
    }
}

/// The later exchanges use the same matcher as the first one: every form of a
/// name counts, and a line that is no use for the host is no reason.
#[tokio::test]
async fn a_later_host_key_is_compared_with_every_form_of_a_line() {
    let (first, second) = (ed25519(), ed25519());
    let key = |key: &PrivateKey| key.public_key().to_openssh().unwrap();
    let (old, new) = (key(&first), key(&second));
    let hashed = |key: &PrivateKey| {
        let name = HostName::new("rekey.example", None);
        super::super::hostkey_rotation::host_key_lines(&[&name], key.public_key(), true).unwrap()
    };
    for (line, is_accepted) in [
        (format!("*.example {new}\n"), true),
        (format!("other,REKEY.example {new}\n"), true),
        (hashed(&second), true),
        (format!("*.example {old}\n"), false),
        (hashed(&first), false),
        (format!("!rekey.example,*.example {new}\n"), false),
        (format!("@revoked *.example {new}\n"), false),
        (format!("[rekey.example]:2222 {new}\n"), false),
    ] {
        let mut connection = Connection::start(&first).await;
        connection.write("known_hosts", &line);
        connection.change_key(&second, Vec::new());
        let result = connection.rekey().await;
        assert_eq!(result.is_ok(), is_accepted, "{line}: {result:?}");
        assert_eq!(connection.known_hosts(), line);
    }
}

#[tokio::test]
async fn a_revoked_host_key_ends_the_connection() {
    let (first, second) = (ed25519(), ecdsa());
    let mut connection = Connection::start(&first).await;
    connection.write("known_hosts", &(known(&first) + &known(&second)));
    connection.write("revoked", &second.public_key().to_openssh().unwrap());
    connection.change_key(&second, Vec::new());
    let error = connection.refusal().await;
    assert!(
        error.to_string().to_lowercase().contains("revoked"),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_certificate_of_a_trusted_authority_is_accepted() {
    let (first, second, authority) = (ed25519(), ed25519(), ed25519());
    let trusted = format!("@cert-authority {}", known(&authority));
    for is_trusted in [true, false] {
        let mut connection = Connection::start(&first).await;
        if is_trusted {
            connection.write("known_hosts", &trusted);
        }
        connection.change_key(&second, vec![certificate(&second, &authority)]);
        if is_trusted {
            connection.assert_accepted().await;
            assert_eq!(
                connection.verified(),
                Some(second.public_key().key_data().clone())
            );
            // The host has proved itself with a certificate.
            assert!(!connection.rotation_allowed.load(Ordering::Acquire));
        } else {
            connection.refusal().await;
        }
    }
}

/// The mode that ssh_config gives a host also applies to its later exchanges.
#[tokio::test]
async fn each_host_keeps_its_own_mode() {
    let config = SshConfig::parse(
        "Host strict\n StrictHostKeyChecking yes\nHost open\n StrictHostKeyChecking no\n",
    )
    .unwrap();
    let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(config));
    for (host, is_accepted, is_saved) in [
        ("strict", false, false),
        ("other", true, true),
        ("open", true, false),
    ] {
        let mut config = resolver.resolve_for_node(&Node::new(host.into(), 22, "user".into()));
        let mut connection = Connection::start_with(&ed25519(), |_, known_hosts| {
            config.user_known_hosts_files = Some(vec![known_hosts]);
            config.global_known_hosts_files = Some(Vec::new());
            crate::ssh::known_hosts::get_check_method_for_target(
                config.strict_host_key_checking,
                &config,
                "rekey.example",
                22,
                "user",
            )
        })
        .await;
        connection.write("known_hosts", "");
        let path = connection.directory.path().join("known_hosts");
        let second = ed25519();
        connection.change_key(&second, Vec::new());
        let result = connection.rekey().await;
        assert_eq!(result.is_ok(), is_accepted, "{host}: {result:?}");
        let expected = if is_saved {
            known(&second)
        } else {
            String::new()
        };
        assert_eq!(std::fs::read_to_string(path).unwrap(), expected, "{host}");
    }
}

/// A jump host may change to another key only if the known_hosts files that the
/// command line gives the destination do not speak against it.
#[tokio::test]
async fn a_new_key_of_a_jump_host_is_compared_with_the_files_of_the_destination() {
    use JumpHostKeyRefusal::{AnotherKey, Revoked};
    use StrictHostKeyChecking::{AcceptNew, No, Yes};

    let (first, second) = (ed25519(), ed25519());
    let revoked = format!("@revoked {}", known(&second));
    let both = known(&first) + &known(&second);
    // The mode, the files of the jump host and of the destination, the reason of a
    // refusal, and whether the new key is stored.
    for (mode, own, given, refusal, is_stored) in [
        (AcceptNew, "", "", None, true),
        (AcceptNew, "", &known(&second), None, true),
        (AcceptNew, "", &known(&first), Some(AnotherKey), false),
        (AcceptNew, &both, &known(&first), None, false),
        (AcceptNew, &both, &revoked, Some(Revoked), false),
        (Yes, &both, &revoked, Some(Revoked), false),
        (No, "", &known(&first), None, false),
        (No, "", &revoked, Some(Revoked), false),
    ] {
        let case = format!("{mode:?}, own {own:?}, given {given:?}");
        let mut connection = Connection::start_with(&first, |policy, known_hosts| {
            let given = Path::new(&known_hosts).with_file_name("given");
            std::fs::write(&given, known(&first)).unwrap();
            for_a_jump_host(policy, mode, &known_hosts, given.to_str().unwrap())
        })
        .await;
        connection.write("known_hosts", own);
        connection.write("given", given);
        // The key of the first exchange is not compared again.
        connection.assert_accepted().await;
        assert_eq!(connection.checks(), 1, "{case}");

        let path = connection.directory.path().join("known_hosts");
        connection.change_key(&second, Vec::new());
        if let Some(expected) = refusal {
            // The client ends with the error, and the directory with the connection.
            let directory =
                std::mem::replace(&mut connection.directory, tempfile::tempdir().unwrap());
            let error = connection.refusal().await;
            assert!(
                matches!(&error, super::super::Error::JumpHostKeyRefused { reason, .. } if *reason == expected),
                "{case}: {error:?}"
            );
            assert_eq!(std::fs::read_to_string(path).unwrap(), own, "{case}");
            drop(directory);
        } else {
            connection.assert_accepted().await;
            assert_eq!(
                connection.verified(),
                Some(second.public_key().key_data().clone()),
                "{case}"
            );
            let stored = if is_stored {
                known(&second)
            } else {
                String::new()
            };
            assert_eq!(connection.known_hosts(), format!("{own}{stored}"), "{case}");
        }
    }
}

/// The size counts in every mode, also for a key that known_hosts has.
#[tokio::test]
async fn a_small_rsa_key_ends_the_connection() {
    use StrictHostKeyChecking::{AcceptNew, No, Yes};

    let first = ed25519();
    let small = PrivateKey::new(
        russh::keys::ssh_key::private::KeypairData::Rsa(
            russh::keys::ssh_key::private::RsaKeypair::random(&mut rand::rng(), 1024).unwrap(),
        ),
        "",
    )
    .unwrap();
    for (mode, limit, is_accepted) in [
        (Yes, 2048, false),
        (AcceptNew, 2048, false),
        (No, 2048, false),
        (Yes, 1024, true),
        (Yes, 0, true),
    ] {
        let mut connection = Connection::start_with(&first, |policy, known_hosts| {
            policy.required_rsa_size = limit;
            let config = SshConnectionConfig {
                user_known_hosts_files: Some(vec![known_hosts]),
                global_known_hosts_files: Some(Vec::new()),
                ..Default::default()
            };
            crate::ssh::known_hosts::get_check_method_for_target(
                mode,
                &config,
                "rekey.example",
                22,
                "user",
            )
        })
        .await;
        connection.write("known_hosts", &(known(&first) + &known(&small)));
        connection.change_key(&small, Vec::new());
        if is_accepted {
            connection.assert_accepted().await;
            continue;
        }
        let error = connection.refusal().await;
        assert!(
            matches!(&error, super::super::Error::HostKeyTooSmall { problem, .. }
                if (problem.bits, problem.limit) == (1024, 2048)),
            "{mode:?}: {error:?}"
        );
    }
}
