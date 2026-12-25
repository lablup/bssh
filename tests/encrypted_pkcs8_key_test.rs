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

//! End-to-end tests of encrypted PKCS#8 keys: the real program against
//! in-process servers.
//!
//! No key has a `.pub` file, so bssh knows nothing about it before it is
//! decrypted.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/openssh.rs"]
mod openssh;
#[path = "common/terminal.rs"]
mod terminal;

use login_server::{Mode, RunningServer, new_key, start_recording_server};
use russh::keys::{Algorithm, EcdsaCurve, PrivateKey, PublicKey};
use terminal::{Reply, Workspace};

/// Made with `openssl pkcs8 -topk8` and the passphrase "secret".
const ED25519: &str =
    include_str!("fixtures/encrypted_keys/ed25519.aes-256-cbc.hmacWithSHA256.pem");
const ED25519_PUBLIC: &str = include_str!("fixtures/encrypted_keys/ed25519.pub");
/// The same key with a cipher that bssh does not know.
const CAMELLIA: &str = include_str!("fixtures/encrypted_keys/ed25519.camellia.pem");

/// A server that accepts every key.
async fn server() -> RunningServer {
    start_recording_server(Mode::AcceptKey, new_key(), None).await
}

fn keys(server: &RunningServer) -> Vec<PublicKey> {
    server.keys.lock().unwrap().clone()
}

fn identity_file(path: &std::path::Path) -> String {
    format!(
        "    PreferredAuthentications publickey\n    IdentitiesOnly yes\n    IdentityFile {}",
        path.display()
    )
}

/// Answer every question with `secret`, and write it down.
fn use_program(work: &Workspace, command: &mut Command) {
    let program = work.write_private(
        "askpass",
        "#!/bin/sh\necho \"$1\" >> \"$HOME/questions\"\necho secret\n",
    );
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    command
        .env("SSH_ASKPASS", program)
        .env("SSH_ASKPASS_REQUIRE", "force");
}

/// What the program was asked since the last call.
fn questions(work: &Workspace) -> String {
    let path = work.root.join("questions");
    let questions = fs::read_to_string(&path).unwrap_or_default();
    let _ = fs::remove_file(path);
    questions
}

/// One key of each type, encrypted with `secret`.
fn encrypted_keys(work: &Workspace) -> Vec<(PathBuf, PublicKey)> {
    let ecdsa = Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    };
    let ecdsa = PrivateKey::random(&mut rand::rng(), ecdsa).unwrap();
    let mut keys = Vec::new();
    for (name, key) in [("rsa", openssh::rsa_key(2048)), ("ecdsa", ecdsa)] {
        let path = work.write_key(name, &key);
        openssh::write_as_pkcs8(&path, "secret");
        keys.push((path, key.public_key().clone()));
    }
    let public = PublicKey::from_openssh(ED25519_PUBLIC).unwrap();
    keys.push((work.write_private("ed25519", ED25519), public));
    for (path, _) in &keys {
        let text = fs::read_to_string(path).unwrap();
        assert!(text.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
    }
    keys
}

#[tokio::test(flavor = "multi_thread")]
async fn the_passphrase_is_asked_for_on_the_terminal_and_from_a_program() {
    let work = Workspace::new();
    for (path, public) in encrypted_keys(&work) {
        let question = format!("Enter passphrase for key {}: ", path.display());
        for is_program in [false, true] {
            let server = server().await;
            work.config(&[("one", server.port)], &identity_file(&path));
            let mut command = work.command(&["one", "true"]);
            let (success, output) = if is_program {
                use_program(&work, &mut command);
                work.run_without_tty(command, Stdio::null()).await
            } else {
                let replies = vec![("passphrase", Reply::Type("secret\n"))];
                work.run_command_on_tty(command, replies).await
            };
            assert!(success, "{output}");
            assert_eq!(
                keys(&server).as_slice(),
                std::slice::from_ref(&public),
                "{output}"
            );
            let questions = if is_program { questions(&work) } else { output };
            assert_eq!(questions.matches(&question).count(), 1, "{questions}");
        }
    }
}

/// As in OpenSSH, a key that cannot be loaded is named, after three questions for the
/// passphrase. The next one is tried.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_cannot_be_read_is_named() {
    let wrong_passphrase = "incorrect passphrase supplied to decrypt private key";
    for (content, questions, problem) in [
        (ED25519, 3, wrong_passphrase),
        ("-----BEGIN PRIVATE KEY-----\n", 0, ""),
    ] {
        let work = Workspace::new();
        let server = server().await;
        let path = work.write_private("first", content);
        work.config(&[("one", server.port)], &identity_file(&path));
        let reply = |_| ("Enter passphrase", Reply::Type("wrong\n"));
        let replies = || (0..questions).map(reply).collect();
        let asked = |output: &str| output.matches("Enter passphrase").count();
        let command = work.command(&["one", "true"]);
        let (success, output) = work.run_command_on_tty(command, replies()).await;
        assert!(!success, "{output}");
        assert!(output.contains("bad format or passphrase"), "{output}");
        assert_eq!(asked(&output), questions, "{output}");
        assert_eq!(keys(&server), []);

        let next = new_key();
        let options = format!(
            "{}\n    IdentityFile {}",
            identity_file(&path),
            work.write_key("next", &next).display()
        );
        work.config(&[("one", server.port)], &options);
        let command = work.command(&["one", "true"]);
        let (success, output) = work.run_command_on_tty(command, replies()).await;
        assert!(success, "{output}");
        assert_eq!(keys(&server), [next.public_key().clone()], "{output}");
        let message = format!("Load key \"{}\": {problem}", path.display());
        assert_eq!(output.matches(&message).count(), 1, "{output}");
        assert_eq!(asked(&output), questions, "{output}");
    }
}

/// No question for a key in `BatchMode`, or for one that bssh cannot decrypt.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_cannot_be_decrypted_leaves_the_next_one() {
    for (name, content, batch, message) in [
        ("batch", ED25519, "yes", None),
        ("camellia", CAMELLIA, "no", Some("ssh-keygen -p -f")),
    ] {
        let work = Workspace::new();
        let (one, two) = (server().await, server().await);
        let hosts = [("one", one.port), ("two", two.port)];
        let path = work.write_private(name, content);
        let next = new_key();
        let options = format!(
            "{}\n    IdentityFile {}\n    BatchMode {batch}",
            identity_file(&path),
            work.write_key("next", &next).display()
        );
        work.config(&hosts, &options);
        let mut command = work.command(&["-H", "one,two", "true"]);
        use_program(&work, &mut command);
        let (success, output) = work.run_without_tty(command, Stdio::null()).await;
        assert!(success, "{name}: {output}");
        for server in [&one, &two] {
            assert_eq!(keys(server), [next.public_key().clone()], "{name}");
        }
        assert_eq!(questions(&work), "", "{name}: {output}");
        if let Some(message) = message {
            assert_eq!(output.matches(message).count(), 1, "{name}: {output}");
        }

        // Without another key the reason is part of the failure.
        work.config(
            &hosts,
            &format!("{}\n    BatchMode {batch}", identity_file(&path)),
        );
        let mut command = work.command(&["one", "true"]);
        use_program(&work, &mut command);
        let (success, output) = work.run_without_tty(command, Stdio::null()).await;
        assert_eq!(questions(&work), "", "{name}: {output}");
        assert!(!success, "{name}: {output}");
        let reason = message.unwrap_or("BatchMode prohibits passphrase");
        assert!(output.contains(reason), "{name}: {output}");
        assert!(output.contains(path.to_str().unwrap()), "{name}: {output}");
    }
}
