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
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::PrivateKey;
use russh::keys::ssh_key::LineEnding;

#[path = "common/door.rs"]
mod door;
#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/terminal.rs"]
mod terminal;

use door::{Door, Fate};
use login_server::{Mode, events, new_key, start_server, start_server_with_key};
use terminal::{Reply, Workspace};

const CODE: &str = "(tester@127.0.0.1) Code: ";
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
        let args = ["-H", "a,b", "--stream", "--require-all-success", "true"];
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

/// Serve an agent that holds no key and refuses everything else.
fn start_empty_agent(work: &mut Workspace) {
    let socket = work.root.join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    work.agent = Some(socket);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut length = [0; 4];
                while stream.read_exact(&mut length).is_ok() {
                    let mut request = vec![0; u32::from_be_bytes(length) as usize];
                    stream.read_exact(&mut request).unwrap();
                    let reply: &[u8] = match request[0] {
                        // SSH_AGENTC_REQUEST_IDENTITIES
                        11 => &[0, 0, 0, 5, 12, 0, 0, 0, 0],
                        _ => &[0, 0, 0, 1, 5],
                    };
                    if stream.write_all(reply).is_err() {
                        return;
                    }
                }
            });
        }
    });
}

/// The same for a question while the server waits for a signature.
#[tokio::test(flavor = "multi_thread")]
async fn a_question_before_a_signature_names_the_wait_as_a_possible_cause() {
    const QUESTION: &str = "to agent? [y/N] ";
    let mut work = Workspace::new();
    start_empty_agent(&mut work);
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
        let (port, log) = start_server(Mode::Code).await;
        let door = Door::new(port, &[Fate::HangUpWhenQuiet]).await;
        let hosts = Hosts::with(
            work,
            door,
            log,
            &format!(
                "{ONLY_PASSWORD}\n    ProxyJump hop\nHost hop\n    Port {hop}\n    HostKeyAlias hop\n    IdentityFile ~/id\n    IdentitiesOnly yes"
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
            vec![
                hosts.answer_first_after_hang_up(),
                (PASSWORD, Reply::Type("fallback\n")),
            ]
        };
        let (success, terminal) = hosts.run(replies).await;
        let connections = if hop_asks { 1 } else { 2 };
        assert_eq!(success, !hop_asks, "{terminal}");
        assert_eq!(hosts.door.connections(), connections, "{terminal}");
        let jumps = events(&hop_log).iter().filter(|e| *e == "jump").count();
        assert_eq!(jumps, connections, "{terminal}");
        assert_eq!(terminal.contains(ADVICE), hop_asks, "{terminal}");
    }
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

/// Here the second of two jump hosts waits.
#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_hung_up_on_while_it_waits_connects_the_chain_again() {
    const HOP: &str = "tester@inner's password: ";
    let work = Workspace::new();
    work.write_key("id", &new_key());
    let (outer, outer_log) = start_server(Mode::AcceptKey).await;
    let (inner, inner_log) = start_server(Mode::Code).await;
    let (port, log) = start_server(Mode::AcceptKey).await;
    let door = Door::new(inner, &[Fate::HangUpWhenQuiet]).await;
    let key = "    IdentityFile ~/id\n    IdentitiesOnly yes";
    let extra = format!(
        "{key}\n    ProxyJump outer,inner\nHost outer\n    Port {outer}\n{key}\nHost inner\n    Port {}\n    HostKeyAlias inner\n    IdentitiesOnly yes\n{ONLY_PASSWORD}",
        door.port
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
