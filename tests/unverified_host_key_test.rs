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
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/terminal.rs"]
mod terminal;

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

// ---------------------------------------------------------- nothing to write to

/// The message says what to do about a new host whose key cannot be stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_host_is_refused_with_advice_if_its_key_cannot_be_stored() {
    let one = Host::start("one", Mode::AcceptKey).await;
    let client = Client::new(&[(&one, "")], "");
    // Only one missing directory is made, also for root.
    let missing = client.0.root.join("absent/deep/known_hosts");
    let store = format!("UserKnownHostsFile={}", missing.display());
    let (success, output) = client.run(&["-o", &store, "one", "true"]).await;
    assert!(!success, "{output}");
    assert!(
        output.contains("UserKnownHostsFile to a file that can be written"),
        "{output}"
    );
    assert!(output.contains("beforehand"), "{output}");
    assert!(one.take_events().is_empty(), "{output}");

    let directory = client.0.root.join("closed");
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o500)).unwrap();
    if fs::write(directory.join("test"), "").is_ok() {
        return; // root
    }
    let store = format!("UserKnownHostsFile={}/known_hosts", directory.display());
    let (success, output) = client.run(&["-o", &store, "one", "true"]).await;
    assert!(!success, "{output}");
    assert!(
        output.contains("UserKnownHostsFile to a file that can be written"),
        "{output}"
    );
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
}
