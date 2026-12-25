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

//! Logins whose server hangs up while the host waits for its turn to ask: the
//! real binary on a pseudo-terminal, against in-process servers.
//!
//! Host `a` asks first in every test. The door of host `b` opens when the
//! question of `a` is visible, so `b` always waits.

#![cfg(unix)]

use std::io::{Read as _, Write as _};
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bssh::server::auth::hash_password;
use bssh::server::config::{ServerConfig, UserDefinition};
use russh::keys::PrivateKey;
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::{KeypairData, SkEd25519};
use russh::keys::ssh_key::public::{Ed25519PublicKey, SkEd25519 as SkEd25519Public};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;

#[path = "common/door.rs"]
mod door;
#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/own_server.rs"]
mod own_server;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;

use door::{Door, Fate};
use login_server::{
    Mode, events, new_key, start_server, start_server_that_leaves, start_server_with_key,
};
use terminal::{Reply, Workspace};
use unused_port::unused_port;

/// Hosts with the same address have the port in front of it.
const CODE: &str = ") Code: ";
const PASSWORD: &str = "tester@bee's password: ";
/// Part of the advice in every message about the wait.
const ADVICE: &str = "lower --parallel";

type Log = Arc<Mutex<Vec<String>>>;

struct Hosts {
    work: Workspace,
    first: Log,
    second: Log,
    door: Door,
}

impl Hosts {
    /// Hosts `a` and `b`. The door of `b` leads to a server in `mode`, and
    /// `extra` are the settings of `b`.
    async fn new(mode: Mode, fates: &[Fate], extra: &str) -> Self {
        let work = Workspace::new();
        let (second_port, second) = start_server(mode).await;
        let door = Door::new(second_port, fates).await;
        Self::with(work, door, second, extra).await
    }

    async fn with(work: Workspace, door: Door, second: Log, extra: &str) -> Self {
        let port = door.port;
        Self::with_port(work, door, port, second, extra).await
    }

    /// `b` is reached at `port`, and the door belongs to one of its jump hosts.
    ///
    /// New host keys are not recorded. That flushes the disk, which takes seconds
    /// on a busy machine, and the door would hang up before the login starts.
    async fn with_port(work: Workspace, door: Door, port: u16, second: Log, extra: &str) -> Self {
        let (first_port, first) = start_server(Mode::Code).await;
        work.write_private(
            "ssh_config",
            &format!(
                "Host a\n    Port {first_port}\nHost b\n    Port {port}\n    HostKeyAlias bee\n{extra}\nHost *\n    HostName 127.0.0.1\n    User tester\n    UserKnownHostsFile none\n"
            ),
        );
        Self {
            work,
            first,
            second,
            door,
        }
    }

    /// Answers `a` once the first connection of `b` has ended.
    fn answer_first_after_hang_up(&self) -> (&'static str, Reply) {
        let door = self.door.clone();
        self.answer_first_when(move || door.closed() >= 1, "123456\n")
    }

    /// Answers `a` when `is_ready`, and lets `b` connect before that.
    fn answer_first_when(
        &self,
        is_ready: impl Fn() -> bool + Send + 'static,
        answer: &'static str,
    ) -> (&'static str, Reply) {
        let door = self.door.clone();
        let condition = move || {
            door.open();
            is_ready()
        };
        (CODE, Reply::When(Box::new(condition), answer))
    }

    async fn run(&self, replies: Vec<(&'static str, Reply)>) -> (bool, String) {
        self.run_command("true", replies).await
    }

    async fn run_command(
        &self,
        command: &str,
        replies: Vec<(&'static str, Reply)>,
    ) -> (bool, String) {
        let args = ["-H", "a,b", "--stream", "--require-all-success", command];
        self.work
            .run_command_on_tty(self.work.command(&args), replies)
            .await
    }
}

const ONLY_PASSWORD: &str = "    KbdInteractiveAuthentication no";

/// The host waits, is hung up on, connects once more and asks once. What runs
/// once per login runs once.
#[tokio::test(flavor = "multi_thread")]
async fn a_host_hung_up_on_while_it_waits_connects_once_more() {
    let extra = format!(
        "{ONLY_PASSWORD}\n    PermitLocalCommand yes\n    LocalCommand echo ran >> local_command"
    );
    let hosts = Hosts::new(Mode::Code, &[Fate::HangUpWhenQuiet], &extra).await;
    let replies = vec![
        hosts.answer_first_after_hang_up(),
        (PASSWORD, Reply::Type("fallback\n")),
    ];
    let (success, terminal) = hosts.run(replies).await;
    assert!(success, "{terminal}");
    assert_eq!(terminal.matches(PASSWORD).count(), 1, "{terminal}");
    assert_eq!(hosts.door.connections(), 2, "{terminal}");
    assert_eq!(events(&hosts.first), ["start", "code 123456", "exec"]);
    assert_eq!(events(&hosts.second), ["password fallback", "exec"]);
    assert!(!terminal.contains(ADVICE), "{terminal}");
    let ran = std::fs::read_to_string(hosts.work.root.join("local_command"));
    assert_eq!(ran.unwrap(), "ran\n", "{terminal}");
}

/// bssh-server closes a login that takes too long as well. The second connection
/// to it exchanges its keys again right after the login and during the output,
/// because the limits of `RekeyLimit` are lower than the wait and the output.
#[tokio::test(flavor = "multi_thread")]
async fn the_second_connection_to_bssh_server_exchanges_keys_again() {
    const LINES: usize = 50_000;
    let work = Workspace::new();
    let script = format!("#!/bin/sh\nseq {LINES}\nsleep 2\necho finished\n");
    write_script(&work.root.join("script"), &script);
    let host_key = work.write_key("host", &new_key());
    let user = UserDefinition {
        name: "tester".into(),
        password_hash: hash_password("fallback").unwrap(),
        shell: Some("/bin/sh".into()),
        home: Some(work.root.clone()),
        env: Default::default(),
    };
    let config = ServerConfig::builder()
        .host_key(host_key)
        .allow_publickey_auth(false)
        .allow_password_auth(true)
        .password_users(vec![user])
        .build();
    let (address, _server) = own_server::start(config).await;

    let door = Door::new(address.port(), &[Fate::HangUpWhenQuiet]).await;
    let extra = format!("{ONLY_PASSWORD}\n    RekeyLimit 16K 1");
    let hosts = Hosts::with(work, door, Log::default(), &extra).await;
    let replies = vec![
        hosts.answer_first_after_hang_up(),
        (PASSWORD, Reply::Type("fallback\n")),
    ];
    let (success, terminal) = hosts.run_command("./script", replies).await;
    let end = &terminal[terminal.len().saturating_sub(2000)..];
    assert!(success, "{end}");
    assert_eq!(hosts.door.connections(), 2, "{end}");
    assert_eq!(terminal.matches(PASSWORD).count(), 1);
    // The terminal driver of macOS repeats a carriage return when its queue is full.
    let lines = terminal.replace('\r', "");
    for number in 1..=LINES {
        assert!(lines.contains(&format!("] {number}\n")), "{number}");
    }
    assert!(end.contains("finished"), "{end}");
}

fn write_encrypted_key(work: &Workspace, key: &PrivateKey) {
    let encrypted = key.encrypt(&mut rand::rng(), "secret").unwrap();
    work.write_private("id", &encrypted.to_openssh(LineEnding::LF).unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passphrase_is_asked_only_for_a_connection_that_lives() {
    const PASSPHRASE: &str = "Enter passphrase for key ";
    let extra =
        "    IdentityFile ~/id\n    IdentitiesOnly yes\n    PreferredAuthentications publickey";
    for fates in [
        &[Fate::HangUpWhenQuiet][..],
        // Nobody is asked if the second connection ends as well.
        &[Fate::HangUpWhenQuiet, Fate::Refuse],
    ] {
        let hosts = Hosts::new(Mode::AcceptKey, fates, extra).await;
        write_encrypted_key(&hosts.work, &new_key());
        let replies = vec![
            hosts.answer_first_after_hang_up(),
            (PASSPHRASE, Reply::Type("secret\n")),
        ];
        let (success, terminal) = hosts.run(replies).await;
        let logs_in = fates.len() == 1;
        assert_eq!(success, logs_in, "{terminal}");
        assert_eq!(hosts.door.connections(), 2, "{terminal}");
        let asked = terminal.matches(PASSPHRASE).count();
        assert_eq!(asked, usize::from(logs_in), "{terminal}");
        assert_eq!(terminal.contains(ADVICE), !logs_in, "{terminal}");
        let expected: &[&str] = if logs_in { &["key", "exec"] } else { &[] };
        assert_eq!(events(&hosts.second), expected, "{terminal}");
    }
}

/// The banner comes on both connections. The key that the server refused is
/// offered again, because the whole login starts over.
#[tokio::test(flavor = "multi_thread")]
async fn a_banner_is_shown_once() {
    const BANNER: &str = "Authorized use only\r\n";
    let work = Workspace::new();
    work.write_key("id", &new_key());
    let (port, log) = start_server(Mode::CodeAfterBanner(BANNER)).await;
    let door = Door::new(port, &[Fate::HangUpWhenQuiet]).await;
    let extra = format!("{ONLY_PASSWORD}\n    IdentityFile ~/id\n    IdentitiesOnly yes");
    let hosts = Hosts::with(work, door, log, &extra).await;
    let replies = vec![
        hosts.answer_first_after_hang_up(),
        (PASSWORD, Reply::Type("fallback\n")),
    ];
    let (success, terminal) = hosts.run(replies).await;
    assert!(success, "{terminal}");
    assert_eq!(hosts.door.connections(), 2, "{terminal}");
    let expected = ["key", "key", "password fallback", "exec"];
    assert_eq!(events(&hosts.second), expected, "{terminal}");
    let shown = terminal.matches("Authorized use only").count();
    assert_eq!(shown, 1, "{terminal}");
}

/// Every refusal may count towards the lockout of the account. A password that
/// the server has accepted is needed again.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_password_is_not_sent_again() {
    const PASSPHRASE: &str = "Enter passphrase for key ";
    let extra = "    IdentityFile ~/id\n    IdentitiesOnly yes\n    PreferredAuthentications password,publickey";
    let cases: [(Mode, &[&str]); 2] = [
        (Mode::AcceptKey, &["password wrong", "key", "exec"]),
        (
            Mode::PasswordThenKey,
            &["password wrong", "password wrong", "key", "exec"],
        ),
    ];
    let runs = cases.map(|(mode, expected)| async move {
        let hosts = Hosts::new(mode, &[Fate::HangUpWhenQuiet], extra).await;
        write_encrypted_key(&hosts.work, &new_key());
        let replies = vec![
            ("Enter SSH password", Reply::Type("wrong\n")),
            hosts.answer_first_after_hang_up(),
            (PASSPHRASE, Reply::Type("secret\n")),
        ];
        let args = [
            &["-v", "-E", "log", "--password", "-H", "a,b", "--stream"][..],
            &["--require-all-success", "true"],
        ];
        let command = hosts.work.command(&args.concat());
        let (success, terminal) = hosts.work.run_command_on_tty(command, replies).await;
        assert!(success, "{terminal}");
        assert_eq!(hosts.door.connections(), 2, "{terminal}");
        assert_eq!(events(&hosts.second), expected, "{terminal}");
        // Only `-v` tells.
        let log = std::fs::read_to_string(hosts.work.root.join("log")).unwrap();
        let told = log
            .matches(" for its turn to ask; connecting again")
            .count();
        assert_eq!(told, 1, "{log}");
    });
    futures::future::join_all(runs).await;
}

/// The server hangs up, and then lets the second login wait for an answer that
/// never comes. The others go on asking.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_login_without_an_answer_does_not_stop_the_other_hosts() {
    const LAST: &str = "(tester@cee) Code: ";
    let work = Workspace::new();
    work.write_key("id", &new_key());
    let (port, log) = start_server(Mode::Code).await;
    let (silent, silent_log) = start_server(Mode::Silent).await;
    let door = Door::new(port, &[Fate::HangUpWhenQuiet, Fate::ForwardTo(silent)]).await;
    let (last, last_log) = start_server(Mode::Code).await;
    let last_door = Door::new(last, &[]).await;
    let extra = format!(
        "{ONLY_PASSWORD}\n    IdentityFile ~/id\n    IdentitiesOnly yes\nHost c\n    Port {}\n    HostKeyAlias cee",
        last_door.port
    );
    let hosts = Hosts::with(work, door, log, &extra).await;
    let has = |log: &Log, event: &'static str| {
        let log = Arc::clone(log);
        move || events(&log).iter().any(|logged| logged == event)
    };
    // `c` waits behind `b`.
    let (ended, last_waits) = (hosts.door.clone(), has(&last_log, "start"));
    let both_wait = move || {
        if ended.closed() >= 1 {
            last_door.open();
        }
        last_waits()
    };
    let replies = vec![
        hosts.answer_first_when(both_wait, "123456\n"),
        (LAST, Reply::Type("123456\n")),
        // The echo of the line feed after the answer.
        ("\n", Reply::When(Box::new(has(&last_log, "exec")), "\x03")),
    ];
    let args = ["-H", "a,b,c", "--stream", "--batch", "true"];
    let output = hosts
        .work
        .run_in_shell(terminal::RUN_CLIENT, &args, replies)
        .await;
    assert_eq!(events(&silent_log), ["offer"], "{output}");
    let expected = ["start", "code 123456", "exec"];
    assert_eq!(events(&last_log), expected, "{output}");
    assert!(output.contains("status=130\r\n"), "{output}");
    assert_eq!(hosts.door.connections(), 2, "{output}");
}

/// Whether the server refuses the second connection, does not answer it, or
/// hangs up at the question, there is no third one.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_connection_that_ends_too_is_the_last_one() {
    for (second, asked) in [
        (Fate::Refuse, 0),
        (Fate::Ignore, 0),
        (Fate::HangUpWhenQuiet, 1),
    ] {
        let extra = format!("{ONLY_PASSWORD}\n    ConnectTimeout 5\n    ConnectionAttempts 3");
        let fates = [Fate::HangUpWhenQuiet, second];
        let hosts = Hosts::new(Mode::Code, &fates, &extra).await;
        let door = hosts.door.clone();
        let both_ended = move || door.closed() >= 2;
        let replies = vec![
            hosts.answer_first_after_hang_up(),
            (PASSWORD, Reply::When(Box::new(both_ended), "fallback\n")),
        ];
        let (success, terminal) = hosts.run(replies).await;
        assert!(!success, "{terminal}");
        assert_eq!(hosts.door.connections(), 2, "{terminal}");
        assert_eq!(terminal.matches(PASSWORD).count(), asked, "{terminal}");
        assert_eq!(events(&hosts.second), [""; 0], "{terminal}");
        assert_eq!(terminal.matches(ADVICE).count(), 1, "{terminal}");
        assert!(terminal.contains("while this host waited "), "{terminal}");
        assert_eq!(events(&hosts.first), ["start", "code 123456", "exec"]);
    }
}

/// The host has asked once and waits for its second question.
#[tokio::test(flavor = "multi_thread")]
async fn after_a_visible_question_there_is_no_second_connection() {
    let hosts = Hosts::new(Mode::PasswordAgain, &[Fate::HangUpWhenQuiet], ONLY_PASSWORD).await;
    let (waiting, ended) = (hosts.door.clone(), hosts.door.clone());
    // `b` waits behind the first question of `a`, and `a` behind the first one
    // of `b`.
    let first = hosts.answer_first_when(
        move || waiting.is_quiet_for(Duration::from_millis(1500)),
        "000000\n",
    );
    let replies = vec![
        first,
        (PASSWORD, Reply::Type("wrong\n")),
        (
            CODE,
            Reply::When(Box::new(move || ended.closed() >= 1), "123456\n"),
        ),
    ];
    let (success, terminal) = hosts.run(replies).await;
    assert!(!success, "{terminal}");
    assert_eq!(terminal.matches(PASSWORD).count(), 1, "{terminal}");
    assert_eq!(hosts.door.connections(), 1, "{terminal}");
    assert_eq!(events(&hosts.second), ["password wrong"], "{terminal}");
    assert_eq!(terminal.matches(ADVICE).count(), 1, "{terminal}");
}

/// russh does not notice the end of the connection while the server waits for a
/// code, so the question is shown.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_asked_too_late_names_the_wait_as_a_possible_cause() {
    const LATE: &str = "(tester@bee) Code: ";
    let extra = "    PreferredAuthentications keyboard-interactive";
    let hosts = Hosts::new(Mode::Code, &[Fate::HangUpWhenQuiet], extra).await;
    let replies = vec![
        hosts.answer_first_after_hang_up(),
        (LATE, Reply::Type("123456\n")),
    ];
    let (success, terminal) = hosts.run(replies).await;
    assert!(!success, "{terminal}");
    assert_eq!(terminal.matches(LATE).count(), 1, "{terminal}");
    assert_eq!(hosts.door.connections(), 1, "{terminal}");
    assert_eq!(events(&hosts.second), ["start"], "{terminal}");
    assert!(terminal.contains("may have closed"), "{terminal}");
    assert_eq!(terminal.matches(ADVICE).count(), 1, "{terminal}");
}

/// Serve an agent that holds `key`, if there is one, and refuses everything else
/// at once. Returns the number of signatures it was asked for.
fn start_refusing_agent(work: &mut Workspace, key: Option<&PrivateKey>) -> Arc<AtomicUsize> {
    let socket = work.root.join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    work.agent = Some(socket);
    // SSH_AGENT_IDENTITIES_ANSWER
    let mut identities = vec![12, 0, 0, 0, u8::from(key.is_some())];
    if let Some(key) = key {
        for field in [&key.public_key().to_bytes().unwrap()[..], b"key"] {
            identities.extend((field.len() as u32).to_be_bytes());
            identities.extend(field);
        }
    }
    let signatures = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&signatures);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let (identities, count) = (identities.clone(), Arc::clone(&count));
            std::thread::spawn(move || {
                let mut length = [0; 4];
                while stream.read_exact(&mut length).is_ok() {
                    let mut request = vec![0; u32::from_be_bytes(length) as usize];
                    stream.read_exact(&mut request).unwrap();
                    let reply = match request[0] {
                        // SSH_AGENTC_REQUEST_IDENTITIES
                        11 => &identities[..],
                        // SSH_AGENTC_SIGN_REQUEST
                        13 => {
                            count.fetch_add(1, Ordering::SeqCst);
                            &[5]
                        }
                        _ => &[5],
                    };
                    let mut message = (reply.len() as u32).to_be_bytes().to_vec();
                    message.extend(reply);
                    if stream.write_all(&message).is_err() {
                        return;
                    }
                }
            });
        }
    });
    signatures
}

/// The user of the agent has said no, which holds for the second connection too.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_declined_a_key_is_not_asked_again() {
    let mut work = Workspace::new();
    let signatures = start_refusing_agent(&mut work, Some(&new_key()));
    let (port, log) = start_server(Mode::Code).await;
    let door = Door::new(port, &[Fate::HangUpWhenQuiet]).await;
    let hosts = Hosts::with(work, door, log, ONLY_PASSWORD).await;
    let replies = vec![
        hosts.answer_first_after_hang_up(),
        (PASSWORD, Reply::Type("fallback\n")),
    ];
    let (success, terminal) = hosts.run(replies).await;
    assert!(success, "{terminal}");
    assert_eq!(hosts.door.connections(), 2, "{terminal}");
    // Once for each host.
    assert_eq!(signatures.load(Ordering::SeqCst), 2, "{terminal}");
}

/// The same for a question while the server waits for a signature.
#[tokio::test(flavor = "multi_thread")]
async fn a_question_before_a_signature_names_the_wait_as_a_possible_cause() {
    const QUESTION: &str = "to agent? [y/N] ";
    let mut work = Workspace::new();
    start_refusing_agent(&mut work, None);
    work.write_key("id", &new_key());
    let (port, log) = start_server(Mode::AcceptKey).await;
    let door = Door::new(port, &[Fate::HangUpWhenQuiet]).await;
    let extra = "    AddKeysToAgent ask\n    IdentityFile ~/id\n    IdentitiesOnly yes";
    let hosts = Hosts::with(work, door, log, extra).await;
    let replies = vec![
        hosts.answer_first_after_hang_up(),
        (QUESTION, Reply::Type("n\n")),
    ];
    let (success, terminal) = hosts.run(replies).await;
    assert!(!success, "{terminal}");
    assert_eq!(terminal.matches(QUESTION).count(), 1, "{terminal}");
    assert_eq!(hosts.door.connections(), 1, "{terminal}");
    assert!(terminal.contains("may have closed"), "{terminal}");
    assert_eq!(terminal.matches(ADVICE).count(), 1, "{terminal}");
}

/// A security key provider whose key needs a PIN.
const PIN_PROVIDER: &str = r#"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
struct sk_sign_response {
    uint8_t flags; uint32_t counter;
    uint8_t *sig_r; size_t sig_r_len; uint8_t *sig_s; size_t sig_s_len;
};
uint32_t sk_api_version(void) { return 0x000a0000; }
int sk_enroll(void) { return -2; }
int sk_load_resident_keys(void) { return -2; }
int sk_sign(uint32_t alg, const uint8_t *data, size_t data_len,
    const char *application, const uint8_t *key_handle, size_t key_handle_len,
    uint8_t flags, const char *pin, void **options, struct sk_sign_response **out) {
    struct sk_sign_response *response;
    if (pin == NULL || strcmp(pin, "4321") != 0)
        return -3; /* SSH_SK_ERR_PIN_REQUIRED */
    if ((response = calloc(1, sizeof(*response))) == NULL ||
        (response->sig_r = calloc(1, 64)) == NULL)
        return -1;
    response->sig_r_len = 64;
    response->flags = flags;
    *out = response;
    return 0;
}
"#;

/// The same for the PIN of a security key. Skipped without a C compiler.
#[tokio::test(flavor = "multi_thread")]
async fn a_pin_asked_too_late_names_the_wait_as_a_possible_cause() {
    const PIN: &str = "Enter PIN for sk-ssh-ed25519@openssh.com key ";
    let work = Workspace::new();
    let source = work.write_private("provider.c", PIN_PROVIDER);
    let compiled = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .args([&work.root.join("provider.so"), &source])
        .status();
    if !compiled.is_ok_and(|status| status.success()) {
        eprintln!("no working C compiler; skipping");
        return;
    }
    // It verifies its user, but wants no touch, which would be a question itself.
    let public = SkEd25519Public::new(Ed25519PublicKey([7; 32]), "ssh:");
    let private = SkEd25519::new(public, 0x04, vec![1, 2, 3]).unwrap();
    let key = PrivateKey::new(KeypairData::SkEd25519(private), "sk").unwrap();
    work.write_key("id", &key);
    let extra = format!(
        "    PreferredAuthentications publickey\n    IdentityFile ~/id\n    IdentitiesOnly yes\n    SecurityKeyProvider {}",
        work.root.join("provider.so").display()
    );
    let (port, log) = start_server(Mode::AcceptKey).await;
    let door = Door::new(port, &[Fate::HangUpWhenQuiet]).await;
    let hosts = Hosts::with(work, door, log, &extra).await;
    let replies = vec![
        hosts.answer_first_after_hang_up(),
        (PIN, Reply::Type("4321\n")),
    ];
    let (success, terminal) = hosts.run(replies).await;
    assert!(!success, "{terminal}");
    assert_eq!(terminal.matches(PIN).count(), 1, "{terminal}");
    assert_eq!(hosts.door.connections(), 1, "{terminal}");
    assert!(terminal.contains("may have closed"), "{terminal}");
    assert_eq!(terminal.matches(ADVICE).count(), 1, "{terminal}");
}

/// Forwards belong to the connection that has logged in. `LocalCommand` uses
/// them, because it runs before the command.
#[tokio::test(flavor = "multi_thread")]
async fn forwards_start_once_and_work_on_the_second_connection() {
    let work = Workspace::new();
    let service = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = service.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut client, _) = service.accept().await.unwrap();
            client.write_all(b"hello\n").await.unwrap();
        }
    });
    let [local, dynamic] = [unused_port(), unused_port()];
    write_script(
        &work.root.join("use_forwards"),
        &format!(
            r#"#!/bin/bash
exec 3<>/dev/tcp/127.0.0.1/{local} && read -r -t 20 line <&3 && echo "local $line" >> forwards
exec 4<>/dev/tcp/127.0.0.1/{dynamic} && printf '\5\1\0' >&4 && echo "dynamic $(head -c 2 <&4 | od -An -tx1 | tr -d ' ')" >> forwards
"#
        ),
    );
    let extra = format!(
        "{ONLY_PASSWORD}\n    LocalForward {local} 127.0.0.1:{target}\n    DynamicForward {dynamic}\n    RemoteForward 127.0.0.1:7777 127.0.0.1:{target}\n    ExitOnForwardFailure yes\n    PermitLocalCommand yes\n    LocalCommand ./use_forwards"
    );
    let (port, log) = start_server(Mode::Code).await;
    let door = Door::new(port, &[Fate::HangUpWhenQuiet]).await;
    let hosts = Hosts::with(work, door, log, &extra).await;
    let replies = vec![
        hosts.answer_first_after_hang_up(),
        (PASSWORD, Reply::Type("fallback\n")),
    ];
    let (success, terminal) = hosts.run(replies).await;
    assert!(success, "{terminal}");
    assert_eq!(hosts.door.connections(), 2, "{terminal}");
    let used = std::fs::read_to_string(hosts.work.root.join("forwards"));
    assert_eq!(used.unwrap(), "local hello\ndynamic 0500\n", "{terminal}");
    let expected = [
        "password fallback",
        "forward 127.0.0.1:7777",
        "jump",
        "exec",
    ];
    assert_eq!(events(&hosts.second), expected, "{terminal}");
}

/// A server that hangs up because it refused a key is not one that waited too
/// long, even if the host then waits.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_hangs_up_after_a_refusal_is_not_contacted_again() {
    let work = Workspace::new();
    work.write_key("id", &new_key());
    let (port, log) = start_server(Mode::Code).await;
    let door = Door::new(port, &[Fate::HangUpAfter(Arc::clone(&log), "key")]).await;
    let extra = format!("{ONLY_PASSWORD}\n    IdentityFile ~/id\n    IdentitiesOnly yes");
    let hosts = Hosts::with(work, door, log, &extra).await;
    let ended = hosts.door.clone();
    // Long enough to count as a wait.
    let has_waited = move || ended.closed() >= 1 && ended.is_quiet_for(Duration::from_secs(2));
    let replies = vec![hosts.answer_first_when(has_waited, "123456\n")];
    let (success, terminal) = hosts.run(replies).await;
    assert!(!success, "{terminal}");
    assert_eq!(hosts.door.connections(), 1, "{terminal}");
    assert!(!terminal.contains(PASSWORD), "{terminal}");
    assert!(!terminal.contains(ADVICE), "{terminal}");
}

/// The message used to be about the event loop of a library, and the reason of the
/// server was only in the log.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_hangs_up_during_a_question_is_named_as_the_reason() {
    for (message, expected) in [
        ("", "The server closed the connection during the login"),
        (
            "Too slow\u{1b}[2J",
            "The server closed the connection during the login: Too slow\\u{1b}[2J",
        ),
    ] {
        for (hop, method, question) in [
            (false, "publickey", "Enter passphrase for key "),
            (true, "publickey", "Enter passphrase for key "),
            (false, "password", "'s password: "),
            (true, "password", "'s password: "),
        ] {
            let (port, goodbye) = start_server_that_leaves(message).await;
            let work = Workspace::new();
            write_encrypted_key(&work, &new_key());
            work.config(
                &[("a", port), ("b", unused_port())],
                &format!("    IdentityFile ~/id\n    IdentitiesOnly yes\n    PreferredAuthentications {method}"),
            );
            let is_ready = move || {
                goodbye.is_due.store(true, Ordering::SeqCst);
                goodbye.is_said.load(Ordering::SeqCst)
            };
            let answer = Reply::When(Box::new(is_ready), "secret\n");
            let args = match hop {
                true => &["-J", "a", "b", "true"][..],
                false => &["a", "true"],
            };
            let replies = vec![(question, answer)];
            let command = work.command(args);
            let (success, terminal) = work.run_command_on_tty(command, replies).await;
            assert!(!success, "{terminal}");
            let case = format!("{hop} {method}: {terminal}");
            assert!(terminal.contains(expected), "{case}");
            for wrong in ["event loop", "send error", "password has expired"] {
                assert!(!terminal.contains(wrong), "{case}");
            }
        }
    }
}

/// Another server answers the second time. Its host key is checked like that of
/// every connection, and nothing is asked for it.
#[tokio::test(flavor = "multi_thread")]
async fn the_second_connection_checks_the_host_key_again() {
    let work = Workspace::new();
    let host_key = new_key();
    let known = host_key.public_key().to_openssh().unwrap();
    work.write_private("known_bee", &format!("bee {known}\n"));
    let (port, log) = start_server_with_key(Mode::Code, host_key, None).await;
    let (other, other_log) = start_server(Mode::Code).await;
    let door = Door::new(port, &[Fate::HangUpWhenQuiet, Fate::ForwardTo(other)]).await;
    let extra = format!("{ONLY_PASSWORD}\n    UserKnownHostsFile ~/known_bee");
    let hosts = Hosts::with(work, door, log, &extra).await;
    let mut command = hosts.work.program(env!("CARGO_BIN_EXE_bssh"));
    command
        .args(["-F", "ssh_config", "--strict-host-key-checking=accept-new"])
        .args(["-H", "a,b", "--stream", "--require-all-success", "true"]);
    let (success, terminal) = hosts
        .work
        .run_command_on_tty(command, vec![hosts.answer_first_after_hang_up()])
        .await;
    assert!(!success, "{terminal}");
    assert_eq!(hosts.door.connections(), 2, "{terminal}");
    assert!(terminal.contains("changed"), "{terminal}");
    assert!(!terminal.contains(PASSWORD), "{terminal}");
    assert_eq!(events(&other_log), [""; 0], "{terminal}");
}

/// The whole chain is connected again, unless a jump host has asked already.
#[tokio::test(flavor = "multi_thread")]
async fn a_chain_of_jump_hosts_is_connected_again_as_a_whole() {
    const HOP: &str = "(tester@hop) Code: ";
    for hop_asks in [false, true] {
        let work = Workspace::new();
        work.write_key("id", &new_key());
        let mode = if hop_asks {
            Mode::Code
        } else {
            Mode::AcceptKey
        };
        let (hop, hop_log) = start_server(mode).await;
        let hop_door = Door::new(hop, &[]).await;
        hop_door.open();
        let (port, log) = start_server(Mode::Code).await;
        let door = Door::new(port, &[Fate::HangUpWhenQuiet]).await;
        let hosts = Hosts::with(
            work,
            door,
            log,
            &format!(
                "{ONLY_PASSWORD}\n    ProxyJump hop\nHost hop\n    Port {}\n    HostKeyAlias hop\n    IdentityFile ~/id\n    IdentitiesOnly yes",
                hop_door.port
            ),
        )
        .await;
        let replies = if hop_asks {
            // `a` asks for a code twice: before the jump host can ask, and
            // while the destination waits.
            let (gate, ended) = (hosts.door.clone(), hosts.door.clone());
            let hop_started = Arc::clone(&hop_log);
            vec![
                (
                    CODE,
                    Reply::When(
                        Box::new(move || {
                            gate.open();
                            events(&hop_started).iter().any(|event| event == "start")
                        }),
                        "000000\n",
                    ),
                ),
                (HOP, Reply::Type("123456\n")),
                (
                    CODE,
                    Reply::When(Box::new(move || ended.closed() >= 1), "123456\n"),
                ),
            ]
        } else {
            // Nothing of the first chain is left when the second one asks.
            let first_chain = hop_door.clone();
            let has_ended = move || first_chain.closed() == 1;
            vec![
                hosts.answer_first_after_hang_up(),
                (PASSWORD, Reply::When(Box::new(has_ended), "fallback\n")),
            ]
        };
        let (success, terminal) = hosts.run(replies).await;
        let connections = if hop_asks { 1 } else { 2 };
        assert_eq!(hop_door.connections(), connections, "{terminal}");
        assert_eq!(success, !hop_asks, "{terminal}");
        assert_eq!(hosts.door.connections(), connections, "{terminal}");
        let jumps = events(&hop_log).iter().filter(|e| *e == "jump").count();
        assert_eq!(jumps, connections, "{terminal}");
        assert_eq!(terminal.contains(ADVICE), hop_asks, "{terminal}");
    }
}

/// `-o` options for host keys mean the destination, but its files can still speak
/// against the key of a jump host. Each jump host is checked on both connections,
/// and what the first check told is not repeated.
#[tokio::test(flavor = "multi_thread")]
async fn the_second_connection_checks_the_key_of_each_jump_host_again() {
    let public = |key: &PrivateKey| key.public_key().to_openssh().unwrap();
    let runs = [None, Some("outer"), Some("inner")].map(|refused| async move {
        let work = Workspace::new();
        work.write_key("id", &new_key());
        let (target, revoked) = (new_key(), new_key());
        let known = format!("bee {}\n", public(&target));
        let given = work.write_private("given", &known);
        // Written after the first connection has ended.
        let changed = match refused {
            Some("outer") => format!("{known}outer {}\n", public(&new_key())),
            Some(_) => format!("{known}@revoked inner {}\n", public(&revoked)),
            None => known,
        };
        let (outer, outer_log) = start_server(Mode::AcceptKey).await;
        let (inner, inner_log) = start_server_with_key(Mode::AcceptKey, revoked, None).await;
        let (port, log) = start_server_with_key(Mode::Code, target, None).await;
        let door = Door::new(port, &[Fate::HangUpWhenQuiet]).await;
        let key = "    IdentityFile ~/id\n    IdentitiesOnly yes";
        let extra = format!(
            "{ONLY_PASSWORD}\n    ProxyJump outer,inner\n    StrictHostKeyChecking yes\nHost outer\n    Port {outer}\n    HostKeyAlias outer\n{key}\nHost inner\n    Port {inner}\n    HostKeyAlias inner\n{key}"
        );
        let hosts = Hosts::with(work, door, log, &extra).await;
        let ended = hosts.door.clone();
        let has_changed = move || {
            ended.closed() >= 1 && {
                std::fs::write(&given, &changed).unwrap();
                true
            }
        };
        let mut command = hosts.work.program(env!("CARGO_BIN_EXE_bssh"));
        command
            .args(["-F", "ssh_config", "-o", "GlobalKnownHostsFile=given"])
            .args(["-H", "a,b", "--stream", "--require-all-success", "true"]);
        let replies = vec![
            hosts.answer_first_when(has_changed, "123456\n"),
            (PASSWORD, Reply::Type("fallback\n")),
        ];
        let (success, terminal) = hosts.work.run_command_on_tty(command, replies).await;

        let is_accepted = refused.is_none();
        assert_eq!(success, is_accepted, "{terminal}");
        let connections = if is_accepted { 2 } else { 1 };
        assert_eq!(hosts.door.connections(), connections, "{terminal}");
        let asked = terminal.matches(PASSWORD).count();
        assert_eq!(asked, usize::from(is_accepted), "{terminal}");
        // The wait is not why a key is refused.
        assert!(!terminal.contains(ADVICE), "{terminal}");
        for (name, log, logins) in [
            ("outer", outer_log, if refused == Some("outer") { 1 } else { 2 }),
            ("inner", inner_log, connections),
        ] {
            assert_eq!(events(&log), ["key", "jump"].repeat(logins), "{terminal}");
            let warning = format!("jump host '{name}' is accepted as new");
            assert_eq!(terminal.matches(&warning).count(), 1, "{terminal}");
            let refusal = format!("Jump host '{name}' is refused: ");
            let refusals = usize::from(refused == Some(name));
            assert_eq!(terminal.matches(&refusal).count(), refusals, "{terminal}");
        }
    });
    futures::future::join_all(runs).await;
}

/// The jump host ends its connection, and with it the one inside. Both are made
/// again.
#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_that_ends_the_connection_is_connected_again() {
    let work = Workspace::new();
    work.write_key("id", &new_key());
    let (hop, hop_log) = start_server(Mode::AcceptKey).await;
    let (port, log) = start_server(Mode::Code).await;
    let door = Door::new(hop, &[Fate::HangUpWhenQuiet]).await;
    let extra = format!(
        "{ONLY_PASSWORD}\n    ProxyJump hop\nHost hop\n    Port {}\n    IdentityFile ~/id\n    IdentitiesOnly yes",
        door.port
    );
    let hosts = Hosts::with_port(work, door, port, log, &extra).await;
    let replies = vec![
        hosts.answer_first_after_hang_up(),
        (PASSWORD, Reply::Type("fallback\n")),
    ];
    let (success, terminal) = hosts.run(replies).await;
    assert!(success, "{terminal}");
    assert_eq!(hosts.door.connections(), 2, "{terminal}");
    assert_eq!(terminal.matches(PASSWORD).count(), 1, "{terminal}");
    let expected = ["key", "jump", "key", "jump"];
    assert_eq!(events(&hop_log), expected, "{terminal}");
    assert_eq!(events(&hosts.second), ["password fallback", "exec"]);
}

/// Here the second of two jump hosts waits. `Match exec` does not run again.
#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_hung_up_on_while_it_waits_connects_the_chain_again() {
    const HOP: &str = "tester@inner's password: ";
    let work = Workspace::new();
    work.write_key("id", &new_key());
    let (outer, outer_log) = start_server(Mode::AcceptKey).await;
    let (inner, inner_log) = start_server(Mode::Code).await;
    let (port, log) = start_server(Mode::AcceptKey).await;
    let door = Door::new(inner, &[Fate::HangUpWhenQuiet]).await;
    let evaluated = work.root.join("evaluated");
    let key = "    IdentityFile ~/id\n    IdentitiesOnly yes";
    let extra = format!(
        "{key}\n    ProxyJump outer,inner\nHost outer\n    Port {outer}\n{key}\nHost inner\n    Port {}\n    HostKeyAlias inner\n    IdentitiesOnly yes\n{ONLY_PASSWORD}\nMatch exec \"echo %n >> {}\"\n    LogLevel INFO",
        door.port,
        evaluated.display()
    );
    let hosts = Hosts::with_port(work, door, port, log, &extra).await;
    let replies = vec![
        hosts.answer_first_after_hang_up(),
        (HOP, Reply::Type("fallback\n")),
    ];
    let (success, terminal) = hosts.run(replies).await;
    assert!(success, "{terminal}");
    assert_eq!(hosts.door.connections(), 2, "{terminal}");
    assert_eq!(terminal.matches(HOP).count(), 1, "{terminal}");
    let expected = ["key", "jump", "key", "jump"];
    assert_eq!(events(&outer_log), expected, "{terminal}");
    assert_eq!(events(&inner_log), ["password fallback", "jump"]);
    assert_eq!(events(&hosts.second), ["key", "exec"], "{terminal}");
    // The second connection uses the settings that are known.
    let evaluated = std::fs::read_to_string(evaluated).unwrap();
    let mut evaluated: Vec<_> = evaluated.lines().collect();
    evaluated.sort_unstable();
    assert_eq!(evaluated, ["a", "b", "inner", "outer"], "{terminal}");
}

/// Everything that logs in to several hosts does the same.
#[tokio::test(flavor = "multi_thread")]
async fn transfers_and_ping_connect_once_more_as_well() {
    let commands: [&[&str]; 3] = [
        &["upload", "file", "/nowhere"],
        &["download", "/nowhere/file", "downloads"],
        &["ping"],
    ];
    let runs = commands.map(|command| async move {
        let hosts = Hosts::new(Mode::Code, &[Fate::HangUpWhenQuiet], ONLY_PASSWORD).await;
        std::fs::write(hosts.work.root.join("file"), "content").unwrap();
        std::fs::create_dir(hosts.work.root.join("downloads")).unwrap();
        let replies = vec![
            hosts.answer_first_after_hang_up(),
            (PASSWORD, Reply::Type("fallback\n")),
        ];
        let args = [&["-H", "a,b"], command].concat();
        let command = hosts.work.command(&args);
        // The server takes no files, so only the login counts here.
        let (_, terminal) = hosts.work.run_command_on_tty(command, replies).await;
        assert_eq!(
            terminal.matches(PASSWORD).count(),
            1,
            "{args:?}: {terminal}"
        );
        assert_eq!(hosts.door.connections(), 2, "{args:?}: {terminal}");
        let log = events(&hosts.second);
        assert_eq!(log[0], "password fallback", "{args:?}: {terminal}");
        assert!(log.len() > 1, "{args:?}: {terminal}");
    });
    futures::future::join_all(runs).await;
}

fn write_script(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_command_is_started_again() {
    let hosts = Hosts::new(
        Mode::Code,
        &[Fate::HangUpWhenQuiet],
        &format!("{ONLY_PASSWORD}\n    ProxyCommand ./proxy %p"),
    )
    .await;
    write_script(
        &hosts.work.root.join("proxy"),
        "#!/bin/bash\necho started >> proxies\nexec 3<>/dev/tcp/127.0.0.1/$1 4<&0\ncat <&4 >&3 &\ncat <&3\nkill $!\n",
    );
    let replies = vec![
        hosts.answer_first_after_hang_up(),
        (PASSWORD, Reply::Type("fallback\n")),
    ];
    let (success, terminal) = hosts.run(replies).await;
    assert!(success, "{terminal}");
    assert_eq!(hosts.door.connections(), 2, "{terminal}");
    let started = std::fs::read_to_string(hosts.work.root.join("proxies")).unwrap();
    assert_eq!(started, "started\nstarted\n", "{terminal}");
    assert_eq!(events(&hosts.second), ["password fallback", "exec"]);
}

/// Ctrl+C ends the client while it connects for the second time.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_works_during_the_second_connection() {
    let fates = [Fate::HangUpWhenQuiet, Fate::Ignore];
    let hosts = Hosts::new(Mode::Code, &fates, ONLY_PASSWORD).await;
    let door = hosts.door.clone();
    let connects_again = move || door.connections() >= 2;
    let replies = vec![
        hosts.answer_first_after_hang_up(),
        // The echo of the line feed after the answer.
        ("\n", Reply::When(Box::new(connects_again), "\x03")),
    ];
    let args = ["-H", "a,b", "--stream", "--batch", "true"];
    let started = std::time::Instant::now();
    let output = hosts
        .work
        .run_in_shell(terminal::RUN_CLIENT, &args, replies)
        .await;
    assert!(started.elapsed().as_secs() < 30, "{output}");
    assert!(output.contains("status=130\r\n"), "{output}");
    assert!(terminal::echoes(&output), "{output}");
    assert_eq!(hosts.door.connections(), 2, "{output}");
}
