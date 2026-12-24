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

//! End-to-end tests of host keys that nothing vouches for: the question of
//! `StrictHostKeyChecking ask` for a new key, and what a connection may still do
//! with `StrictHostKeyChecking no` if the key has changed. The real program runs
//! against in-process servers.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

#[path = "common/door.rs"]
mod door;
#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/terminal.rs"]
mod terminal;

use door::{Door, Fate};
use login_server::{Mode, events, new_key, start_server_with_key};
use russh::keys::{HashAlg, PrivateKey};
use terminal::{Reply, Workspace};

const STORE: &str = ".ssh/known_hosts";
const QUESTION: &str = "(yes/no/[fingerprint])? ";
const AGAIN: &str = "Please type 'yes', 'no' or the fingerprint: ";
const NOBODY: &str = "nobody can be asked";

/// Algorithm and key, as in known_hosts.
fn public(key: &PrivateKey) -> String {
    let public = key.public_key().to_openssh().unwrap();
    let fields: Vec<_> = public.split_whitespace().take(2).collect();
    fields.join(" ")
}

struct Host {
    name: &'static str,
    port: u16,
    key: String,
    fingerprint: String,
    log: Arc<Mutex<Vec<String>>>,
}

impl Host {
    async fn start(name: &'static str, mode: Mode) -> Self {
        let key = new_key();
        let (port, log) = start_server_with_key(mode, key.clone(), None).await;
        Self {
            name,
            port,
            key: public(&key),
            fingerprint: key.public_key().fingerprint(HashAlg::Sha256).to_string(),
            log,
        }
    }

    fn line(&self) -> String {
        format!("[127.0.0.1]:{} {}\n", self.port, self.key)
    }

    /// A line with another key.
    fn other_line(&self) -> String {
        format!("[127.0.0.1]:{} {}\n", self.port, public(&new_key()))
    }

    /// What the server saw since the last call.
    fn take_events(&self) -> Vec<String> {
        let events = events(&self.log);
        self.log.lock().unwrap().clear();
        events
    }
}

/// A home directory with a configuration for some hosts.
struct Client(Workspace);

impl Client {
    /// Each host has its own lines, and `common` is for all of them.
    fn new(hosts: &[(&Host, &str)], common: &str) -> Self {
        let work = Workspace::new();
        fs::create_dir(work.root.join(".ssh")).unwrap();
        let identity = work.write_key("identity", &new_key());
        let mut config = String::new();
        for (host, lines) in hosts {
            config += &format!(
                "Host {}\n HostName 127.0.0.1\n Port {}\n {lines}\n",
                host.name, host.port
            );
        }
        config += &format!(
            "Host *\n User tester\n IdentityFile {}\n {common}\n",
            identity.display()
        );
        work.write_private(".ssh/config", &config);
        Self(work)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = self.0.program(env!("CARGO_BIN_EXE_bssh"));
        command.args(args);
        command
    }

    async fn run(&self, args: &[&str]) -> (bool, String) {
        let command = self.command(args);
        self.0.run_without_tty(command, Stdio::null()).await
    }

    async fn run_on_tty(
        &self,
        args: &[&str],
        replies: &[(&'static str, &'static str)],
    ) -> (bool, String) {
        let replies = replies
            .iter()
            .map(|(question, reply)| (*question, Reply::Type(reply)))
            .collect();
        self.0.run_command_on_tty(self.command(args), replies).await
    }

    /// Run with a program that answers, and return the questions too.
    async fn run_with_askpass(&self, answer: &str, args: &[&str]) -> (bool, String, String) {
        let script = format!("#!/bin/sh\necho \"$1\" >> \"$HOME/asked\"\necho '{answer}'\n");
        let program = self.0.write_private("askpass", &script);
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        let mut command = self.command(args);
        command
            .env("SSH_ASKPASS", program)
            .env("SSH_ASKPASS_REQUIRE", "force");
        let (success, output) = self.0.run_without_tty(command, Stdio::null()).await;
        (success, output, self.read("asked"))
    }

    fn write(&self, name: &str, content: &str) {
        self.0.write_private(name, content);
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.root.join(name)).unwrap_or_default()
    }
}

// ------------------------------------------------------------------------ ask

const ASK: &str = "StrictHostKeyChecking ask";

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_host_is_refused_if_nobody_can_be_asked() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let two = Host::start("two", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, ""), (&two, "")], ASK);
    let refused = |(success, output): (bool, String), hosts: usize, reason: &str| {
        assert!(!success, "{output}");
        assert_eq!(output.matches(NOBODY).count(), hosts, "{output}");
        assert!(output.contains(reason), "{output}");
        assert!(output.contains("accept-new"), "{output}");
        assert_eq!(client.read(STORE), "", "{output}");
        assert!(one.take_events().is_empty(), "{output}");
        assert!(two.take_events().is_empty(), "{output}");
    };
    refused(
        client.run(&["one", "true"]).await,
        1,
        "there is no terminal",
    );
    refused(
        client.run(&["--stream", "-H", "one,two", "true"]).await,
        2,
        "there is no terminal",
    );
    let batch = ["-o", "BatchMode=yes", "one", "true"];
    refused(client.run(&batch).await, 1, "BatchMode");
    refused(client.run_on_tty(&batch, &[]).await, 1, "BatchMode");

    // The key was added beforehand.
    client.write(STORE, &one.line());
    let (success, output) = client.run(&batch).await;
    assert!(success, "{output}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_answer_decides_about_a_new_key() {
    for (answers, is_accepted) in [
        (&["yes\n"][..], true),
        (&[" YES \n"], true),
        (&["FINGERPRINT\n"], true),
        (&["no\n"], false),
        (&["\n"], false),
        (&["y\n", "yes\n"], true),
        (&["SHA256:abc\n", "maybe\n", "no\n"], false),
    ] {
        let one = Host::start("one", Mode::AcceptKey).await;
        let client = Client::new(&[(&one, "")], ASK);
        let fingerprint: &'static str = format!("{}\n", one.fingerprint).leak();
        let replies: Vec<_> = answers
            .iter()
            .enumerate()
            .map(|(index, answer)| {
                let question = if index == 0 { QUESTION } else { AGAIN };
                let is_fingerprint = *answer == "FINGERPRINT\n";
                (question, if is_fingerprint { fingerprint } else { answer })
            })
            .collect();
        let (success, output) = client.run_on_tty(&["one", "true"], &replies).await;
        assert_eq!(success, is_accepted, "{answers:?}: {output}");
        assert!(output.contains(&one.fingerprint), "{output}");
        let name = format!("[127.0.0.1]:{}", one.port);
        assert!(
            output.contains(&format!("The authenticity of host '{name}")),
            "{output}"
        );
        let used: &[&str] = if is_accepted { &["key", "exec"] } else { &[] };
        assert_eq!(one.take_events(), used, "{answers:?}: {output}");
        let stored = if is_accepted {
            one.line()
        } else {
            String::new()
        };
        assert_eq!(client.read(STORE), stored, "{answers:?}: {output}");

        if is_accepted {
            let (success, output) = client.run_on_tty(&["one", "true"], &[]).await;
            assert!(success && !output.contains(QUESTION), "{output}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_key_is_refused_without_a_question() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, "")], ASK);
    let other = one.other_line();
    client.write(STORE, &other);
    let (success, output) = client.run_on_tty(&["one", "true"], &[]).await;
    assert!(!success && !output.contains(QUESTION), "{output}");
    assert!(output.contains("HAS CHANGED"), "{output}");
    assert_eq!(client.read(STORE), other);
}

/// Hosts are asked about one after the other, and each has its own answer.
#[tokio::test(flavor = "multi_thread")]
async fn several_hosts_are_asked_about_in_turn() {
    let hosts = [
        Host::start("a", Mode::AcceptKey).await,
        Host::start("b", Mode::AcceptKey).await,
        Host::start("c", Mode::AcceptKey).await,
    ];
    let client = Client::new(&[(&hosts[0], ""), (&hosts[1], ""), (&hosts[2], "")], ASK);
    let replies = [(QUESTION, "yes\n"), (QUESTION, "no\n"), (QUESTION, "yes\n")];
    // The order of the questions is that of the connections, so any host can be
    // the refused one, and by default only the first host decides the exit code.
    let args = ["--stream", "--require-all-success", "-H", "a,b,c", "true"];
    let (success, output) = client.run_on_tty(&args, &replies).await;
    assert!(!success, "{output}");
    assert_eq!(output.matches(QUESTION).count(), 3, "{output}");
    let stored = client.read(STORE);
    let mut accepted = 0;
    for host in &hosts {
        let is_stored = stored.contains(&host.line());
        assert_eq!(!host.take_events().is_empty(), is_stored, "{output}");
        accepted += usize::from(is_stored);
    }
    assert_eq!(accepted, 2, "{output}");
}

/// Each host has its own setting. Parallel connections to one host need only one
/// answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_is_asked_about_once_for_all_destinations() {
    let bastion = Host::start("bastion", Mode::AcceptKey).await;
    let a = Host::start("a", Mode::AcceptKey).await;
    let b = Host::start("b", Mode::AcceptKey).await;
    let hosts = [
        (&bastion, ASK),
        (&a, "ProxyJump bastion"),
        (&b, "ProxyJump bastion"),
    ];
    for answer in ["yes\n", "no\n"] {
        let client = Client::new(&hosts, "");
        let replies = [(QUESTION, answer)];
        let (success, output) = client
            .run_on_tty(&["--stream", "-H", "a,b", "true"], &replies)
            .await;
        let is_accepted = answer == "yes\n";
        assert_eq!(success, is_accepted, "{output}");
        assert_eq!(output.matches(QUESTION).count(), 1, "{output}");
        assert_eq!(client.read(STORE).contains(&bastion.key), is_accepted);
        for host in [&bastion, &a, &b] {
            assert_eq!(!host.take_events().is_empty(), is_accepted, "{output}");
        }
    }
}

/// Every host of a chain is asked about, and what is connected already stays so.
#[tokio::test(flavor = "multi_thread")]
async fn each_host_of_a_chain_is_asked_about() {
    let first = Host::start("first", Mode::AcceptKey).await;
    let second = Host::start("second", Mode::AcceptKey).await;
    let target = Host::start("target", Mode::AcceptKey).await;
    let hosts = [(&first, ""), (&second, ""), (&target, "")];
    // In ssh_config, or on the command line, where `ask` is for all hosts too.
    for (common, option) in [(ASK, "BatchMode=no"), ("", "StrictHostKeyChecking=ask")] {
        let client = Client::new(&hosts, common);
        let args = ["-J", "first,second", "-o", option, "target", "true"];
        let (success, output) = client.run_on_tty(&args, &[(QUESTION, "yes\n"); 3]).await;
        assert!(success, "{output}");
        assert_eq!(output.matches(QUESTION).count(), 3, "{output}");
        assert_eq!(first.take_events(), ["key", "jump", "jump"], "{output}");
        assert_eq!(second.take_events(), ["key", "jump", "jump"], "{output}");
        assert_eq!(target.take_events(), ["key", "exec"], "{output}");
        let stored = [&first, &second, &target].map(Host::line).concat();
        assert_eq!(client.read(STORE), stored, "{output}");

        let client = Client::new(&hosts, common);
        let (success, output) = client.run(&args).await;
        assert!(!success && output.contains(NOBODY), "{output}");
        assert!(first.take_events().is_empty(), "{output}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_behind_a_proxy_command_is_asked_about() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, "ProxyCommand /usr/bin/nc 127.0.0.1 %p")], ASK);
    let args = ["one", "true"];
    let (success, output) = client.run_on_tty(&args, &[(QUESTION, "no\n")]).await;
    assert!(!success && output.contains("the answer was no"), "{output}");
    let (success, output) = client.run_on_tty(&args, &[(QUESTION, "yes\n")]).await;
    assert!(success, "{output}");
    assert_eq!(client.read(STORE), one.line(), "{output}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_can_answer() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let two = Host::start("two", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, ""), (&two, "")], ASK);
    let (success, output, asked) = client.run_with_askpass("yes", &["one", "true"]).await;
    assert!(success, "{output}");
    assert!(asked.contains(&one.fingerprint), "{asked}");
    let (success, output, _) = client.run_with_askpass("no", &["two", "true"]).await;
    assert!(!success, "{output}");
    // The question ends even if the program never gives a valid answer.
    let (success, output, _) = client.run_with_askpass("what", &["two", "true"]).await;
    assert!(!success, "{output}");
    assert_eq!(client.read(STORE), one.line());
}

/// Without a file the answer counts for the run, and the key is not stored.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_file_the_answer_counts_for_the_run() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let common = format!("{ASK}\n UserKnownHostsFile /dev/null");
    let client = Client::new(&[(&one, "")], &common);
    let replies = [(QUESTION, "yes\n")];
    let (success, output) = client.run_on_tty(&["one", "true"], &replies).await;
    assert!(success, "{output}");
    assert_eq!(output.matches(QUESTION).count(), 1, "{output}");
    assert_eq!(client.read(STORE), "", "{output}");
}

// ------------------------------------------------- a changed key, and no check

const NO: &str = "StrictHostKeyChecking no";
const PASSWORDS_OFF: &str = "Password authentication is disabled";
const CODES_OFF: &str = "Keyboard-interactive authentication is disabled";
const FORWARDING_OFF: &str = "Port forwarding is disabled";
const AGENT_OFF: &str = "Agent forwarding is disabled";

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_key_is_reported_and_a_login_with_a_key_goes_on() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, "")], NO);
    let other = one.other_line();
    client.write(STORE, &other);
    let (success, output) = client.run(&["one", "true"]).await;
    assert!(success, "{output}");
    assert!(output.contains("HAS CHANGED"), "{output}");
    assert!(output.contains(&one.fingerprint), "{output}");
    assert!(output.contains("known_hosts:1"), "{output}");
    assert_eq!(one.take_events(), ["key", "exec"], "{output}");
    assert_eq!(client.read(STORE), other, "{output}");
}

#[tokio::test(flavor = "multi_thread")]
async fn passwords_and_codes_are_not_sent_if_the_key_has_changed() {
    let one = Host::start("one", Mode::Code).await;
    for (methods, notice, replies) in [
        (
            "PreferredAuthentications password",
            PASSWORDS_OFF,
            &[("password: ", "fallback\n")][..],
        ),
        (
            "PreferredAuthentications keyboard-interactive",
            CODES_OFF,
            &[("Code: ", "123456\n")],
        ),
        // The server takes the key and wants a code too. An interactive session
        // asks for a password if a login with a key fails, but not here.
        ("", CODES_OFF, &[("Code: ", "123456\n")]),
    ] {
        let client = Client::new(&[(&one, "")], &format!("{NO}\n {methods}"));
        for way in [&["one"][..], &["--stream", "-H", "one", "true"]] {
            client.write(STORE, &one.other_line());
            let (success, output) = client.run_on_tty(way, &[]).await;
            assert!(!success, "{output}");
            assert!(output.contains(notice), "{methods} {way:?}: {output}");
            assert!(!output.contains(replies[0].0), "{output}");
            assert!(!output.contains("password: "), "{output}");
            let sent = one.take_events();
            let secrets = |event: &String| event.starts_with("password") || event == "start";
            assert!(!sent.iter().any(secrets), "{sent:?}: {output}");
        }

        // With the right key the same login works.
        client.write(STORE, &one.line());
        let (success, output) = client.run_on_tty(&["one", "true"], replies).await;
        assert!(success && !output.contains(notice), "{output}");
        one.take_events();
    }
}

/// A password from the environment needs no question, and is not sent either.
#[tokio::test(flavor = "multi_thread")]
async fn known_passwords_are_not_sent_if_the_key_has_changed() {
    let one = Host::start("one", Mode::Code).await;
    let client = Client::new(&[(&one, "")], NO);
    client.write(STORE, &one.other_line());
    let mut command = client.command(&["--password", "one", "true"]);
    command.env("BSSH_PASSWORD", "fallback");
    let (success, output) = client.0.run_without_tty(command, Stdio::null()).await;
    assert!(!success && output.contains(PASSWORDS_OFF), "{output}");
    let sent = one.take_events();
    assert!(
        !sent.iter().any(|event| event.starts_with("password")),
        "{sent:?}: {output}"
    );

    let one = Host::start("one", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, "")], NO);
    client.write(STORE, &one.other_line());
    let mut command = client.command(&["--sudo-password", "-H", "one", "sudo true"]);
    command.env("BSSH_SUDO_PASSWORD", "fallback");
    let (success, output) = client.0.run_without_tty(command, Stdio::null()).await;
    assert!(!success && output.contains("sudo password"), "{output}");
    assert_eq!(one.take_events(), ["key"], "{output}");

    // The terminal of the user makes no difference.
    let mut command = client.command(&["--sudo-password", "-t", "one", "sudo true"]);
    command.env("BSSH_SUDO_PASSWORD", "fallback");
    let (success, output) = client.0.run_command_on_tty(command, vec![]).await;
    assert!(!success && output.contains("sudo password"), "{output}");
    assert_eq!(one.take_events(), ["key"], "{output}");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_forwarded_if_the_key_has_changed() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, "")], NO);
    let agent = client.0.root.join("agent");
    let _listener = std::os::unix::net::UnixListener::bind(&agent).unwrap();
    let forwards = ["-R", "4711:127.0.0.1:9", "one", "true"];
    let run = |args: Vec<&'static str>| {
        let mut command = client.command(&args);
        command.env("SSH_AUTH_SOCK", &agent);
        client.0.run_without_tty(command, Stdio::null())
    };
    let no_agent_keys = ["-o", "IdentitiesOnly=yes"];
    for is_changed in [true, false] {
        let line = if is_changed {
            one.other_line()
        } else {
            one.line()
        };
        client.write(STORE, &line);
        let (success, output) = run([&no_agent_keys[..], &forwards].concat()).await;
        assert!(success, "{output}");
        assert_eq!(output.contains(FORWARDING_OFF), is_changed, "{output}");
        let events = one.take_events();
        let is_forwarded = events.iter().any(|event| event.starts_with("forward "));
        assert_eq!(is_forwarded, !is_changed, "{events:?}: {output}");

        let (success, output) = run([&no_agent_keys[..], &["-A", "one", "true"]].concat()).await;
        assert!(success, "{output}");
        assert_eq!(output.contains(AGENT_OFF), is_changed, "{output}");
        let events = one.take_events();
        assert_eq!(
            events.contains(&"agent".to_string()),
            !is_changed,
            "{events:?}: {output}"
        );

        // As in OpenSSH, this refuses the host.
        let exit = ["-o", "ExitOnForwardFailure=yes"];
        let (success, output) = run([&no_agent_keys[..], &exit, &forwards].concat()).await;
        assert_eq!(success, !is_changed, "{output}");
        assert_eq!(one.take_events().is_empty(), is_changed, "{output}");
    }
}

/// The master keeps in mind what it found out when it connected.
#[tokio::test(flavor = "multi_thread")]
async fn a_control_master_forwards_nothing_later_if_the_key_has_changed() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, "")], NO);
    let socket = client.0.root.join("master");
    let shared = ["-S", socket.to_str().unwrap()];
    for is_changed in [true, false] {
        let line = if is_changed {
            one.other_line()
        } else {
            one.line()
        };
        client.write(STORE, &line);
        let mut master = client
            .command(&[&shared[..], &["-M", "-N", "one"]].concat())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let start = std::time::Instant::now();
        while !socket.exists() {
            assert!(start.elapsed().as_secs() < 30 && master.try_wait().unwrap().is_none());
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        one.take_events();

        let local = client.0.root.join("local").display().to_string() + ":127.0.0.1:9";
        for forward in [["-R", "4711:127.0.0.1:9"], ["-L", &local]] {
            let add = [&shared[..], &["-O", "forward"], &forward, &["one"]].concat();
            let (success, output) = client.run(&add).await;
            assert_eq!(success, !is_changed, "{forward:?}: {output}");
            assert_eq!(output.contains(FORWARDING_OFF), is_changed, "{output}");
        }
        // This one falls back to a connection of its own, with the same check.
        let session = [&shared[..], &["-R", "4712:127.0.0.1:9", "one", "true"]].concat();
        let (success, output) = client.run(&session).await;
        assert!(success, "{output}");
        assert_eq!(output.contains(FORWARDING_OFF), is_changed, "{output}");

        let events = one.take_events();
        let is_forwarded = events.iter().any(|event| event.starts_with("forward "));
        assert_eq!(is_forwarded, !is_changed, "{events:?}");
        master.kill().unwrap();
        master.wait().unwrap();
        fs::remove_file(&socket).unwrap();
    }
}

/// OpenSSH connects a jump host with `-W`, which needs forwarding, so it refuses
/// one whose key has changed unless `ExitOnForwardFailure no` is set for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_whose_key_has_changed_is_refused_unless_its_settings_say_otherwise() {
    let bastion = Host::start("bastion", Mode::AcceptKey).await;
    let inner = Host::start("inner", Mode::AcceptKey).await;
    let target = Host::start("target", Mode::AcceptKey).await;
    let on = format!("{NO}\n ExitOnForwardFailure no");
    for (changed, jumps) in [(&bastion, "bastion"), (&inner, "bastion,inner")] {
        for (lines, option, is_accepted) in [
            (NO, "ExitOnForwardFailure=no", false),
            (&on, "ExitOnForwardFailure=yes", true),
        ] {
            let hosts = [(&bastion, lines), (&inner, lines), (&target, "")];
            let client = Client::new(&hosts, "");
            client.write(STORE, &changed.other_line());
            let args = ["-o", option, "-J", jumps, "target", "true"];
            let (success, output) = client.run(&args).await;
            assert_eq!(success, is_accepted, "{jumps} {lines}: {output}");
            assert!(output.contains("HAS CHANGED"), "{output}");
            assert_eq!(
                output.contains("ExitOnForwardFailure no"),
                !is_accepted,
                "{output}"
            );
            assert_eq!(!changed.take_events().is_empty(), is_accepted, "{output}");
            assert_eq!(!target.take_events().is_empty(), is_accepted, "{output}");
            bastion.take_events();
            inner.take_events();
        }
    }
}

/// The same limits hold if only a file of the destination has another key.
#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_with_another_key_in_a_given_file_gets_no_password() {
    let target = Host::start("target", Mode::AcceptKey).await;
    let given = |client: &Client| {
        format!(
            "UserKnownHostsFile={}",
            client.0.root.join("given").display()
        )
    };
    for (mode, is_accepted) in [(Mode::AcceptKey, true), (Mode::Code, false)] {
        let bastion = Host::start("bastion", mode).await;
        let client = Client::new(&[(&bastion, NO), (&target, "")], "");
        client.write("given", &bastion.other_line());
        let given = given(&client);
        let args = [
            "--password",
            "-J",
            "bastion",
            "-o",
            &given,
            "target",
            "true",
        ];
        let mut command = client.command(&args);
        command.env("BSSH_PASSWORD", "fallback");
        let (success, output) = client.0.run_without_tty(command, Stdio::null()).await;
        assert_eq!(success, is_accepted, "{output}");
        assert!(output.contains("has another key for it"), "{output}");
        let sent = bastion.take_events();
        assert!(
            !sent.iter().any(|event| event.starts_with("password")),
            "{sent:?}: {output}"
        );
    }
}

/// The name has the right key. `CheckHostIP` only tells about its address.
#[tokio::test(flavor = "multi_thread")]
async fn another_key_for_the_address_limits_nothing_without_a_check() {
    let one = Host::start("one", Mode::Code).await;
    let common =
        format!("{NO}\n CheckHostIP yes\n AddressFamily inet\n PreferredAuthentications password");
    let client = Client::new(&[(&one, "")], &common);
    let stored = one.line().replace("127.0.0.1", "localhost") + &one.other_line();
    client.write(STORE, &stored);
    let args = ["-o", "HostName=localhost", "one", "true"];
    let replies = [("password: ", "fallback\n")];
    let (success, output) = client.run_on_tty(&args, &replies).await;
    assert!(success && !output.contains(PASSWORDS_OFF), "{output}");
    assert!(
        output.contains("for the IP address '127.0.0.1'"),
        "{output}"
    );
    assert_eq!(client.read(STORE), stored, "{output}");
}

/// A line that cannot be read is no other key, so nothing is limited.
#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_key_limits_nothing_without_a_check() {
    let one = Host::start("one", Mode::Code).await;
    let client = Client::new(
        &[(&one, "")],
        &format!("{NO}\n PreferredAuthentications password"),
    );
    client.write(
        STORE,
        &format!("[127.0.0.1]:{} ssh-ed25519 AAAA\n", one.port),
    );
    let replies = [("password: ", "fallback\n")];
    let (success, output) = client.run_on_tty(&["one", "true"], &replies).await;
    assert!(success && !output.contains(PASSWORDS_OFF), "{output}");
}

/// Containers get the addresses of older ones, so in a cluster all keys can be
/// new ones.
#[tokio::test(flavor = "multi_thread")]
async fn every_way_works_with_a_key_and_many_changed_keys_give_a_short_warning() {
    const HOSTS: usize = 30;
    let one = Host::start("one", Mode::AcceptKey).await;
    let other = public(&new_key());
    let client = Client::new(&[(&one, "")], NO);
    let names: Vec<_> = (0..HOSTS).map(|index| format!("node{index}")).collect();
    let config: String = names
        .iter()
        .map(|name| {
            let port = one.port;
            format!("Host {name}\n HostName 127.0.0.1\n Port {port}\n HostKeyAlias {name}\n")
        })
        .collect();
    let stored: String = names
        .iter()
        .map(|name| format!("{name} {other}\n"))
        .collect();
    client.write(".ssh/config", &(config + &client.read(".ssh/config")));
    client.write(STORE, &(one.other_line() + &stored));

    let hosts = names.join(",");
    let (success, output) = client.run(&["--stream", "-H", &hosts, "true"]).await;
    assert!(success, "{output}");
    assert_eq!(output.matches("HAS CHANGED").count(), 1, "{output}");
    assert_eq!(output.matches("has changed too").count(), 9, "{output}");
    assert_eq!(
        output.matches("more hosts have changed").count(),
        1,
        "{output}"
    );
    assert_eq!(one.take_events().len(), 2 * HOSTS, "{output}");

    let (success, output) = client.run_on_tty(&["one"], &[]).await;
    assert!(success && output.contains("HAS CHANGED"), "{output}");
    assert_eq!(one.take_events(), ["key", "shell"], "{output}");
    // The server ends a transfer once it has started.
    client.write("file", "");
    for transfer in [["upload", "file", "/tmp/"], ["download", "/tmp/file", "."]] {
        let args = [&["-H", "one"][..], &transfer].concat();
        let (_, output) = client.run(&args).await;
        assert!(output.contains("HAS CHANGED"), "{output}");
        let events = one.take_events();
        assert!(events.contains(&"sftp".to_string()), "{events:?}: {output}");
    }
}

// ------------------------------------------------------- the key of the answer

/// The user agrees to one key. The next connection may meet another server.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_key_of_the_question_is_accepted() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let another = Host::start("another", Mode::AcceptKey).await;
    let door = Door::new(one.port, &[Fate::Forward, Fate::ForwardTo(another.port)]).await;
    door.open();
    let host = Host {
        port: door.port,
        ..one
    };
    let client = Client::new(&[(&host, "")], ASK);
    let (success, output) = client
        .run_on_tty(&["one", "true"], &[(QUESTION, "yes\n")])
        .await;
    assert!(!success, "{output}");
    assert_eq!(output.matches(QUESTION).count(), 1, "{output}");
    assert!(output.contains("had another key before"), "{output}");
    assert_eq!(door.connections(), 2, "{output}");
    assert_eq!(client.read(STORE), "", "{output}");
    assert!(another.take_events().is_empty(), "{output}");
}

// --------------------------------------------- a key that cannot be written

const ADVICE: &str = "Set UserKnownHostsFile to a file that can be written, or add the key";
const NOT_STORED: &str = "Warning: host keys are not stored in";

/// Three hosts, and what runs of bssh say if none of the keys can be stored in
/// `store`.
async fn check_a_store_that_cannot_be_written(
    client: &Client,
    hosts: &[Host],
    store: &str,
    why: &str,
) {
    let store = format!("UserKnownHostsFile={store}");
    let run = |mode: &'static str| {
        let mode = format!("StrictHostKeyChecking={mode}");
        let store = store.clone();
        async move {
            let args = ["-o", &store, "-o", &mode, "--stream", "-H", "a,b,c", "true"];
            client.run(&args).await
        }
    };
    let (success, output) = run("accept-new").await;
    assert!(!success, "{output}");
    // Once for each host, and not in the log too.
    for text in [ADVICE, why] {
        assert_eq!(output.matches(text).count(), 3, "{text}: {output}");
    }
    assert!(
        !output.contains("ERROR") && !output.contains("WARN"),
        "{output}"
    );
    for host in hosts {
        assert!(host.take_events().is_empty(), "{output}");
    }

    let (success, output) = run("no").await;
    assert!(success, "{output}");
    for text in [NOT_STORED, why] {
        assert_eq!(output.matches(text).count(), 1, "{text}: {output}");
    }
    assert!(
        !output.contains("ERROR") && !output.contains("WARN"),
        "{output}"
    );
    for host in hosts {
        assert_eq!(host.take_events(), ["key", "exec"], "{output}");
    }
}

/// Without its key, a host would be new each time, and `accept-new` would accept
/// any key. `no` does that anyway, so it only tells the user once.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_host_is_only_accepted_without_a_check_if_its_key_cannot_be_stored() {
    let hosts = [
        Host::start("a", Mode::AcceptKey).await,
        Host::start("b", Mode::AcceptKey).await,
        Host::start("c", Mode::AcceptKey).await,
    ];
    let client = Client::new(&[(&hosts[0], ""), (&hosts[1], ""), (&hosts[2], "")], "");
    let path = |name: &str| client.0.root.join(name).display().to_string();
    let set_mode = |name: &str, mode: u32| {
        fs::set_permissions(path(name), fs::Permissions::from_mode(mode)).unwrap();
    };
    let check = |store: &'static str, why: &'static str| {
        let store = path(store);
        let (client, hosts) = (&client, &hosts);
        async move { check_a_store_that_cannot_be_written(client, hosts, &store, why).await }
    };

    // Only one missing directory is made, also for root.
    check("absent/deep/known_hosts", "cannot create").await;

    fs::create_dir(path("closed")).unwrap();
    set_mode("closed", 0o500);
    if fs::write(path("closed/test"), "").is_ok() {
        return; // root
    }
    check("closed/known_hosts", "cannot write").await;
    set_mode("closed", 0o700);

    // The lock is free, but the file cannot be made or changed.
    client.write("closed/known_hosts.lock", "");
    set_mode("closed", 0o500);
    check("closed/known_hosts", "cannot write").await;
    set_mode("closed", 0o700);
    client.write("closed/known_hosts", "# mine\n");
    set_mode("closed/known_hosts", 0o400);
    check("closed/known_hosts", "cannot write").await;
    assert_eq!(client.read("closed/known_hosts"), "# mine\n");
    set_mode("closed/known_hosts", 0o600);
    set_mode("closed/known_hosts.lock", 0o400);
    check("closed/known_hosts", "known_hosts.lock: ").await;
    assert_eq!(client.read("closed/known_hosts"), "# mine\n");
}

/// Only a new name counts. With `CheckHostIP`, a host with a known key can have a
/// new address.
#[tokio::test(flavor = "multi_thread")]
async fn a_known_host_is_accepted_if_its_address_cannot_be_stored() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, "")], "CheckHostIP yes\n AddressFamily inet");
    let stored = one.line().replace("127.0.0.1", "localhost");
    client.write(STORE, &stored);
    client.write(&format!("{STORE}.lock"), "");
    let path = client.0.root.join(STORE);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    if fs::File::options().append(true).open(&path).is_ok() {
        return; // root
    }
    let args = ["-o", "HostName=localhost", "one", "true"];
    let (success, output) = client.run(&args).await;
    assert!(success, "{output}");
    assert_eq!(output.matches(NOT_STORED).count(), 1, "{output}");
    assert_eq!(client.read(STORE), stored);
}

/// The disk takes a part of the line. A limit for the size of a file has the same
/// effect as a full disk.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_disk_leaves_no_part_of_a_line() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, "")], "");
    let old = "# a file with forty characters in total\n";
    // Less than a line, because macOS compares it with the length of the write if
    // a program adds to the end.
    let limit = 60;
    for (mode, is_accepted) in [("accept-new", false), ("no", true)] {
        client.write(STORE, old);
        let mode = format!("StrictHostKeyChecking={mode}");
        let mut command = client.command(&["-o", &mode, "one", "true"]);
        // SAFETY: these calls are safe between fork and exec.
        unsafe {
            command.pre_exec(move || {
                nix::libc::signal(nix::libc::SIGXFSZ, nix::libc::SIG_IGN);
                let limit = nix::libc::rlimit {
                    rlim_cur: limit,
                    rlim_max: limit,
                };
                match nix::libc::setrlimit(nix::libc::RLIMIT_FSIZE, &limit) {
                    0 => Ok(()),
                    _ => Err(std::io::Error::last_os_error()),
                }
            });
        }
        let (success, output) = client.0.run_without_tty(command, Stdio::null()).await;
        assert_eq!(success, is_accepted, "{output}");
        let text = if is_accepted { NOT_STORED } else { ADVICE };
        assert_eq!(output.matches(text).count(), 1, "{output}");
        assert_eq!(client.read(STORE), old, "{output}");
    }
}

/// The wait for the lock file ends before `ConnectTimeout`, and says why.
#[tokio::test(flavor = "multi_thread")]
async fn a_lock_that_stays_is_named() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, "")], "ConnectTimeout 6");
    client.write(&format!("{STORE}.lock"), "");
    let lock = fs::File::options()
        .write(true)
        .open(client.0.root.join(format!("{STORE}.lock")))
        .unwrap();
    lock.lock().unwrap();
    let (success, output) = client.run(&["one", "true"]).await;
    assert!(!success, "{output}");
    assert!(output.contains("has not unlocked"), "{output}");
    assert!(output.contains("known_hosts.lock"), "{output}");
    assert!(output.contains(ADVICE), "{output}");
    assert!(one.take_events().is_empty(), "{output}");

    let option = ["-o", "StrictHostKeyChecking=no"];
    let (success, output) = client.run(&[&option[..], &["one", "true"]].concat()).await;
    assert!(success && output.contains(NOT_STORED), "{output}");
    assert_eq!(client.read(STORE), "", "{output}");

    drop(lock);
    let (success, output) = client.run(&["one", "true"]).await;
    assert!(success, "{output}");
    assert_eq!(client.read(STORE), one.line(), "{output}");
}

/// Many programs with the same new hosts, as when a parallel job starts.
#[tokio::test(flavor = "multi_thread")]
async fn programs_that_run_at_the_same_time_store_each_key_once() {
    let hosts = [
        Host::start("a", Mode::AcceptKey).await,
        Host::start("b", Mode::AcceptKey).await,
        Host::start("c", Mode::AcceptKey).await,
    ];
    for mode in [NO, "StrictHostKeyChecking accept-new"] {
        let client = Client::new(&[(&hosts[0], ""), (&hosts[1], ""), (&hosts[2], "")], mode);
        let runs = (0..8).map(|_| client.run(&["--stream", "-H", "a,b,c", "true"]));
        for (success, output) in futures::future::join_all(runs).await {
            assert!(success && !output.contains(NOT_STORED), "{output}");
        }
        let stored = client.read(STORE);
        let mut lines: Vec<_> = stored.lines().map(|line| format!("{line}\n")).collect();
        let mut expected: Vec<_> = hosts.iter().map(Host::line).collect();
        lines.sort();
        expected.sort();
        assert_eq!(lines, expected, "{mode}");
    }
}

/// The path can be a name without a directory.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_is_stored_in_the_current_directory() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, "")], "UserKnownHostsFile store");
    let (success, output) = client.run(&["one", "true"]).await;
    assert!(success && !output.contains("Warning"), "{output}");
    assert_eq!(client.read("store"), one.line(), "{output}");
}

// ------------------------------------------------------ a file that is not usable

const GOES_ON: &str = "StrictHostKeyChecking is no, so bssh goes on without";

/// Paths that exist but are no usable known_hosts files, and the reasons. `root`
/// can read a file without access rights.
fn unusable_stores(client: &Client) -> Vec<(&'static str, &'static str)> {
    let path = |name: &str| client.0.root.join(name);
    fs::create_dir(path("directory")).unwrap();
    nix::unistd::mkfifo(&path("pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
    std::os::unix::fs::symlink("nowhere", path("dangling")).unwrap();
    client.write("large", "# mine\n");
    let large = fs::File::options().write(true).open(path("large")).unwrap();
    large.set_len(257 << 20).unwrap();
    client.write("closed", "# mine\n");
    fs::set_permissions(path("closed"), fs::Permissions::from_mode(0o000)).unwrap();
    client.write("write-only", "# mine\n");
    fs::set_permissions(path("write-only"), fs::Permissions::from_mode(0o200)).unwrap();
    let mut stores = vec![
        ("directory", "not a regular file"),
        ("pipe", "not a regular file"),
        ("dangling", "No such file"),
        ("large", "larger than 256 MiB"),
    ];
    if fs::read(path("closed")).is_err() {
        stores.extend([("closed", "denied"), ("write-only", "denied")]);
    }
    stores
}

/// What a test must not change: kind, mode, size and time of a path.
fn state(client: &Client, name: &str) -> String {
    let metadata = fs::symlink_metadata(client.0.root.join(name)).unwrap();
    let (kind, mode) = (metadata.file_type(), metadata.permissions().mode());
    let modified = metadata.modified().unwrap();
    format!("{kind:?} {mode:o} {} {modified:?}", metadata.len())
}

/// As in OpenSSH, `no` goes on, because it would accept any key of the file too.
/// All other modes refuse, because the file can have another key for the host.
#[tokio::test(flavor = "multi_thread")]
async fn a_store_that_cannot_be_read_only_refuses_hosts_if_keys_are_checked() {
    let hosts = [
        Host::start("a", Mode::AcceptKey).await,
        Host::start("b", Mode::AcceptKey).await,
        Host::start("c", Mode::AcceptKey).await,
    ];
    let client = Client::new(&[(&hosts[0], ""), (&hosts[1], ""), (&hosts[2], "")], "");
    let root = client.0.root.display().to_string();
    for (store, why) in unusable_stores(&client) {
        let before = state(&client, store);
        let user_file = format!("UserKnownHostsFile={root}/{store}");
        let problem = format!("cannot read {root}/{store}: ");
        for mode in ["no", "off", "accept-new", "ask", "yes"] {
            let is_accepted = matches!(mode, "no" | "off");
            let mode = format!("StrictHostKeyChecking={mode}");
            let args = ["-o", &user_file, "-o", &mode, "--stream", "-H", "a,b,c"];
            let (success, output) = client.run(&[&args[..], &["true"]].concat()).await;
            assert_eq!(success, is_accepted, "{store} {mode}: {output}");
            // One warning for the run, but an error for each host.
            let count = if is_accepted { 1 } else { hosts.len() };
            for text in [&problem, why] {
                assert_eq!(output.matches(text).count(), count, "{text}: {output}");
            }
            assert_eq!(output.contains(GOES_ON), is_accepted, "{output}");
            for text in [NOT_STORED, "Permanently added", "ERROR", "WARN"] {
                assert!(!output.contains(text), "{store} {mode}: {output}");
            }
            for host in &hosts {
                let used: &[&str] = if is_accepted { &["key", "exec"] } else { &[] };
                assert_eq!(host.take_events(), used, "{store} {mode}: {output}");
            }
            assert_eq!(state(&client, store), before, "{mode}: {output}");
            let lock = client.0.root.join(format!("{store}.lock"));
            assert!(!lock.exists() || !is_accepted, "{store} {mode}");
        }
    }
    assert!(!client.0.root.join("nowhere").exists());
}

/// The same for the default file, and for each way to use a host. A password is
/// sent, as to any new host.
#[tokio::test(flavor = "multi_thread")]
async fn every_way_works_without_a_check_if_the_store_cannot_be_read() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let code = Host::start("code", Mode::Code).await;
    let password = "PreferredAuthentications password";
    let client = Client::new(&[(&one, ""), (&code, password)], NO);
    fs::create_dir(client.0.root.join(STORE)).unwrap();
    let is_warned = |output: &str| {
        assert_eq!(output.matches(GOES_ON).count(), 1, "{output}");
        assert!(!output.contains("disabled"), "{output}");
    };

    let (success, output) = client.run(&["one", "true"]).await;
    assert!(success, "{output}");
    is_warned(&output);
    assert_eq!(one.take_events(), ["key", "exec"], "{output}");
    let (success, output) = client.run_on_tty(&["one"], &[]).await;
    assert!(success, "{output}");
    is_warned(&output);
    assert_eq!(one.take_events(), ["key", "shell"], "{output}");
    // The server ends a transfer once it has started.
    client.write("file", "");
    for transfer in [["upload", "file", "/tmp/"], ["download", "/tmp/file", "."]] {
        let args = [&["-H", "one"][..], &transfer].concat();
        let (_, output) = client.run(&args).await;
        is_warned(&output);
        let events = one.take_events();
        assert!(events.contains(&"sftp".to_string()), "{events:?}: {output}");
    }
    let replies = [("password: ", "fallback\n")];
    let (success, output) = client.run_on_tty(&["code", "true"], &replies).await;
    assert!(success, "{output}");
    is_warned(&output);
}

/// The other files count as always.
#[tokio::test(flavor = "multi_thread")]
async fn a_readable_file_counts_beside_one_that_cannot_be_read() {
    let one = Host::start("one", Mode::Code).await;
    let client = Client::new(&[(&one, "")], NO);
    let root = client.0.root.display().to_string();
    fs::create_dir(client.0.root.join("bad")).unwrap();
    let new = String::new();
    let revoked = format!("@revoked {}", one.line());
    for files in [
        format!("UserKnownHostsFile={root}/bad {root}/good"),
        format!("UserKnownHostsFile={root}/good {root}/bad"),
        format!("GlobalKnownHostsFile={root}/bad {root}/good"),
    ] {
        for (line, is_accepted, is_changed) in [
            (&one.line(), true, false),
            (&new, true, false),
            (&one.other_line(), false, true),
            (&revoked, false, false),
        ] {
            client.write("good", line);
            fs::write(client.0.root.join(STORE), "").unwrap();
            let method = "PreferredAuthentications=password";
            let args = ["--password", "-o", &files, "-o", method, "one", "true"];
            let mut command = client.command(&args);
            command.env("BSSH_PASSWORD", "fallback");
            let (success, output) = client.0.run_without_tty(command, Stdio::null()).await;
            assert_eq!(success, is_accepted, "{files} {line}: {output}");
            assert_eq!(output.matches(GOES_ON).count(), 1, "{output}");
            assert_eq!(output.contains("HAS CHANGED"), is_changed, "{output}");
            assert_eq!(output.contains(PASSWORDS_OFF), is_changed, "{output}");
            let is_revoked = line.starts_with('@');
            assert_eq!(output.contains("REVOKED HOST KEY"), is_revoked, "{output}");
            let events = one.take_events();
            let has_password = events.iter().any(|event| event.starts_with("password"));
            assert_eq!(has_password, is_accepted, "{events:?}: {output}");
            // A new key goes to the first user file, if that one can be read.
            let is_first = files.starts_with(&format!("UserKnownHostsFile={root}/good"));
            let is_stored = line.is_empty() && is_first;
            let expected = if is_stored { one.line() } else { line.clone() };
            assert_eq!(client.read("good"), expected, "{files}: {output}");
        }
    }
}

/// Such a file is there to refuse keys, so it counts in every mode, as in
/// OpenSSH.
#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_list_that_cannot_be_read_refuses_hosts_in_every_mode() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, "")], "");
    let root = client.0.root.display().to_string();
    for (list, why) in unusable_stores(&client) {
        for mode in ["no", "off", "accept-new", "yes"] {
            client.write(STORE, &one.line());
            let mode = format!("StrictHostKeyChecking={mode}");
            let option = format!("RevokedHostKeys={root}/{list}");
            let args = ["-o", &mode, "-o", &option, "one", "true"];
            let (success, output) = client.run(&args).await;
            assert!(!success, "{list} {mode}: {output}");
            let problem = format!("cannot read {root}/{list}, a file of RevokedHostKeys: ");
            for text in [&problem, why] {
                assert!(output.contains(text), "{list} {mode}: {output}");
            }
            assert!(!output.contains(GOES_ON), "{list} {mode}: {output}");
            assert!(one.take_events().is_empty(), "{list} {mode}: {output}");
        }
    }
}

// ---------------------------------------------------------- one message for each

/// The error says everything, so the log on the terminal does not repeat it.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_is_reported_once() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, "")], "");
    let root = client.0.root.display().to_string();
    client.write("revoked", &format!("{}\n", one.key));
    client.write("invalid", "ssh-ed25519 AAAA\n");
    client.write("krl", "SSHKRL\n\0");
    client.write("marked", &format!("@revoked {}", one.line()));
    fs::create_dir(client.0.root.join("directory")).unwrap();
    for (option, text) in [
        (
            format!("UserKnownHostsFile={root}/directory"),
            "not a regular file",
        ),
        (
            format!("UserKnownHostsFile={root}/marked"),
            "is explicitly revoked by",
        ),
        (
            format!("RevokedHostKeys={root}/revoked"),
            "is explicitly revoked by",
        ),
        (format!("RevokedHostKeys={root}/absent"), "cannot read"),
        (
            format!("RevokedHostKeys={root}/invalid"),
            "every host key is refused",
        ),
        (format!("RevokedHostKeys={root}/krl"), "binary KRL"),
    ] {
        for is_on_tty in [false, true] {
            let args = ["-o", &option, "one", "true"];
            let (success, output) = if is_on_tty {
                client.run_on_tty(&args, &[]).await
            } else {
                client.run(&args).await
            };
            assert!(!success, "{output}");
            assert_eq!(output.matches(text).count(), 1, "{option}: {output}");
            assert!(!output.contains("ERROR"), "{option}: {output}");
            assert!(!output.contains("not recognized"), "{option}: {output}");
            assert!(one.take_events().is_empty(), "{output}");
        }
    }
}
