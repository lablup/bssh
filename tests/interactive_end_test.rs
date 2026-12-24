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

use std::process::Command;

use serde_json::json;

#[allow(dead_code)]
#[path = "common/bssh_server.rs"]
mod bssh_server;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;
use bssh_server::{Server, USER};
use terminal::{Reply, Workspace};

fn interactive(server: &Server, hosts: &[&str]) -> Command {
    let files = &server.files;
    let port = server.address.port();
    let hosts: Vec<_> = hosts
        .iter()
        .map(|host| format!("{USER}@{host}:{port}"))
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

async fn run(hosts: &[&str], replies: &[(&'static str, &'static str)]) -> String {
    let server = Server::start(json!({}));
    let replies = replies
        .iter()
        .map(|(question, reply)| (*question, Reply::Type(reply)))
        .collect();
    let (is_success, output) = Workspace::new()
        .run_command_on_tty(interactive(&server, hosts), replies)
        .await;
    assert!(is_success, "{output}");
    assert!(output.contains("Interactive session ended"), "{output}");
    output
}

/// The keys go to the remote shell, which also ends the session.
#[tokio::test(flavor = "multi_thread")]
async fn one_host_ends_with_its_shell() {
    let output = run(
        &["127.0.0.1"],
        &[("$ ", "echo o''ne\n"), ("one", ""), ("$ ", "exit\n")],
    )
    .await;
    assert!(output.contains("\none\r"), "{output}");
}

#[tokio::test(flavor = "multi_thread")]
async fn several_hosts_get_each_line_until_the_user_leaves() {
    let hosts = ["127.0.0.1", "localhost"];
    for leave in ["exit\n", "\x04"] {
        let output = run(
            &hosts,
            &[("bssh> ", "echo o''ne\n"), ("] one", ""), ("bssh> ", leave)],
        )
        .await;
        for host in hosts {
            assert!(output.contains(&format!("{USER}@{host}")), "{output}");
        }
        assert_eq!(output.matches("] one").count(), 2, "{output}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn several_hosts_end_with_their_shells() {
    let output = run(
        &["127.0.0.1", "localhost"],
        &[("bssh> ", "echo l''ast && exit 3\n")],
    )
    .await;
    assert_eq!(output.matches("] last").count(), 2, "{output}");
    assert!(output.contains("All nodes disconnected"), "{output}");
}
