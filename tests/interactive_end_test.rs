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

//! `bssh interactive` at a terminal ends when the user leaves or when the
//! remote shells end, with one and with several hosts.

#![cfg(unix)]

use std::io::Write;
use std::process::{Command, Stdio};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use serde_json::json;

#[allow(dead_code)]
#[path = "common/bssh_server.rs"]
mod bssh_server;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;
use bssh_server::{Files, Running, Server, USER, run};
use terminal::{RUN_CLIENT, Reply, Workspace};

/// `hosts` are names and ports. The files are those of the first server.
fn interactive(files: &Files, hosts: &[(&str, u16)]) -> Command {
    let hosts: Vec<_> = hosts
        .iter()
        .map(|(host, port)| format!("{USER}@{host}:{port}"))
        .collect();
    let known_hosts = format!("UserKnownHostsFile={}", files.text("known_hosts"));
    let mut bssh = Command::new(env!("CARGO_BIN_EXE_bssh"));
    files.isolate(&mut bssh);
    bssh.env("TERM", "xterm")
        .args(["-F", "/dev/null", "-o", &known_hosts])
        .args(["-o", "StrictHostKeyChecking=no", "-i", &files.text("id")])
        .args(["-H", &hosts.join(","), "interactive"]);
    bssh
}

/// Two names of the same server.
fn both_names(server: &Server) -> [(&'static str, u16); 2] {
    let port = server.address.port();
    [("127.0.0.1", port), ("localhost", port)]
}

/// Run at a terminal, and check the exit code.
async fn at_terminal(client: Command, replies: Vec<(&'static str, Reply)>, status: i32) -> String {
    let output = Workspace::new()
        .run_program_in_shell(RUN_CLIENT, client, replies)
        .await;
    assert!(output.contains(&format!("status={status}\r\n")), "{output}");
    output
}

fn type_at(question: &'static str, reply: &'static str) -> (&'static str, Reply) {
    (question, Reply::Type(reply))
}

/// The keys go to the remote shell, which also ends the session.
#[tokio::test(flavor = "multi_thread")]
async fn one_host_ends_with_its_shell() {
    let prompt = if nix::unistd::geteuid().is_root() {
        "# "
    } else {
        "$ "
    };
    let server = Server::start(json!({}));
    let replies = vec![
        type_at(prompt, "echo o''ne\n"),
        type_at("one", ""),
        type_at(prompt, "exit\n"),
    ];
    let client = interactive(&server.files, &both_names(&server)[..1]);
    let output = at_terminal(client, replies, 0).await;
    assert!(output.contains("\none\r"), "{output}");
    assert!(output.contains("Interactive session ended"), "{output}");
}

/// The input may also be a file. The session ends with the shell, or with the
/// input.
#[test]
fn one_host_without_a_terminal_has_the_status_of_its_shell() {
    let server = Server::start(json!({}));
    for (input, status) in [
        ("echo o''ne\nexit 7\n", 7),
        ("echo o''ne\nexit\n", 0),
        ("echo o''ne\nsh -c 'exit 5'\n", 5),
        ("echo o''ne\nkill -KILL $$\n", 255),
    ] {
        let mut client = interactive(&server.files, &both_names(&server)[..1]);
        client.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut client = Running::start(client);
        let mut stdin = client.process.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        let output = client.finish();
        let shown = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(status), "{input}: {shown}");
        assert!(shown.contains("\none\n"), "{input}: {shown}");
    }
}

/// The user has seen the failures of single commands.
#[tokio::test(flavor = "multi_thread")]
async fn several_hosts_get_each_line_until_the_user_leaves() {
    let server = Server::start(json!({}));
    // A host that cannot be reached is reported, and changes nothing.
    let unreachable = ("127.0.0.1", unused_port::unused_port());
    let hosts = both_names(&server);
    for leave in ["exit\n", "\x04"] {
        let replies = vec![
            type_at("bssh> ", "echo o''ne && false\n"),
            type_at("] one", ""),
            type_at("bssh> ", leave),
        ];
        let client = interactive(&server.files, &[&[unreachable], &hosts[..]].concat());
        let output = at_terminal(client, replies, 0).await;
        for (host, _) in hosts {
            assert!(output.contains(&format!("{USER}@{host}")), "{output}");
        }
        assert_eq!(output.matches("] one").count(), 2, "{output}");
        assert!(output.contains("Failed to connect to"), "{output}");
    }
}

/// The first host is the main rank, as for commands.
#[tokio::test(flavor = "multi_thread")]
async fn several_hosts_end_with_their_shells() {
    let with_code = |code: &str| {
        let files = Files::new();
        let mut user = files.user();
        user["env"] = json!({ "CODE": code });
        // Both servers take the same key.
        let users = json!({ "auth": { "password": { "users": [user] } } });
        (files, users)
    };
    let (files, users) = with_code("3");
    let first = Server::start_with(files, users);
    let (files, users) = with_code("4");
    let key = std::fs::read(first.files.path("keys/tester/authorized_keys")).unwrap();
    std::fs::write(files.path("keys/tester/authorized_keys"), key).unwrap();
    let second = Server::start_with(files, users);
    let [first_host, _] = both_names(&first);
    let [_, second_host] = both_names(&second);
    for (hosts, end, status) in [
        ([first_host, second_host], "echo l''ast && exit $CODE\n", 3),
        ([second_host, first_host], "echo l''ast && exit $CODE\n", 4),
        (
            [first_host, second_host],
            "echo l''ast && test $CODE = 4 && exit 4 || kill -KILL $$\n",
            255,
        ),
    ] {
        let client = interactive(&first.files, &hosts);
        let output = at_terminal(client, vec![type_at("bssh> ", end)], status).await;
        assert_eq!(output.matches("] last").count(), 2, "{output}");
        assert!(output.contains("All nodes disconnected"), "{output}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_connections_end_with_255() {
    for next in ["echo again\n", "exit\n", "\x04"] {
        let server = Server::start(json!({}));
        let client = interactive(&server.files, &both_names(&server));
        let pid = Pid::from_raw(i32::try_from(server.program.process.id()).unwrap());
        let is_killed = move || {
            let _ = kill(pid, Signal::SIGKILL);
            true
        };
        let replies = vec![("bssh> ", Reply::When(Box::new(is_killed), next))];
        at_terminal(client, replies, 255).await;
    }
}

#[test]
fn a_session_without_a_connection_ends_with_255() {
    let server = Server::start(json!({}));
    let hosts = both_names(&server);
    let unused = unused_port::unused_port();
    let unreachable = [("127.0.0.1", unused), ("localhost", unused)];
    let strange = Files::new();
    for (files, hosts, reason) in [
        (&server.files, unreachable, "Connection refused"),
        (&strange, hosts, "Permission denied"),
    ] {
        for hosts in [&hosts[..1], &hosts] {
            let mut client = interactive(files, hosts);
            client.stdin(Stdio::null());
            client.stdout(Stdio::piped()).stderr(Stdio::piped());
            let (status, output, errors) = run(client);
            let what = format!("{hosts:?}: {output}{errors}");
            assert_eq!(status, Some(255), "{what}");
            assert!(errors.contains(reason), "{what}");
        }
    }
}
