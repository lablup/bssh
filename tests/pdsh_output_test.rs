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

//! End-to-end tests of the output in pdsh mode: the real program against
//! in-process servers.

#![cfg(unix)]

use std::sync::atomic::Ordering;

#[path = "common/client.rs"]
mod client;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use client::{Client, pause, wait_until};
use ssh_server::{TestServer, has_received, new_key};
use terminal::Workspace;

/// `a` and `b`, which the configuration of the user knows.
async fn site(server: TestServer) -> Workspace {
    let work = Workspace::new();
    let port = server.start().await;
    work.write_key("id", &new_key());
    std::fs::create_dir(work.root.join(".ssh")).unwrap();
    let extra = "    IdentityFile ~/id\n    IdentitiesOnly yes\n    StrictHostKeyChecking no\n    UserKnownHostsFile /dev/null\n    LogLevel ERROR";
    work.config(&[("a", port), ("b.example", port)], extra);
    std::fs::rename(work.root.join("ssh_config"), work.root.join(".ssh/config")).unwrap();
    work
}

fn pdsh(work: &Workspace, args: &[&str]) -> Client {
    let mut command = work.program(env!("CARGO_BIN_EXE_bssh"));
    command.arg("--pdsh-compat").args(args);
    Client::spawn(command, false)
}

fn sorted(output: &[u8]) -> Vec<&str> {
    let mut lines: Vec<_> = std::str::from_utf8(output).unwrap().lines().collect();
    lines.sort_unstable();
    lines
}

#[tokio::test(flavor = "multi_thread")]
async fn each_line_has_the_name_of_its_host() {
    let work = site(TestServer::default()).await;
    for (args, stdout, stderr) in [
        (
            &["-w", "a,tester@b.example", "both"][..],
            ["a: out", "b.example: out"],
            ["a: err", "b.example: err"],
        ),
        (&["-N", "-w", "a,b.example", "both"], ["out"; 2], ["err"; 2]),
        (
            &["-b", "-S", "-k", "-w", "a,b.example", "both"],
            ["a: out", "b.example: out"],
            ["a: err", "b.example: err"],
        ),
        // The user and the port only appear if the name is not enough.
        (
            &["-w", "x@a,y@a", "both"],
            ["x@a: out", "y@a: out"],
            ["x@a: err", "y@a: err"],
        ),
    ] {
        let (code, out, err) = pdsh(&work, args).finish().await;
        assert_eq!(code, Some(0), "{args:?}: {err}");
        assert_eq!(sorted(&out), stdout, "{args:?}");
        assert_eq!(sorted(err.as_bytes()), stderr, "{args:?}");
    }
}

/// Programs that read the output take each line for a whole one.
#[tokio::test(flavor = "multi_thread")]
async fn a_line_is_not_printed_in_parts() {
    let server = TestServer::default();
    let answer = server.answer.clone();
    let work = site(server.clone()).await;
    let client = pdsh(&work, &["-w", "a", "ask"]);
    wait_until(has_received(std::slice::from_ref(&server.log), "ask", 1)).await;
    // Longer than another mode waits for the rest.
    pause(1500).await;
    answer.store(true, Ordering::SeqCst);
    let (code, out, _) = client.finish().await;
    assert_eq!(code, Some(0));
    assert_eq!(String::from_utf8(out).unwrap(), "a: name: \na: hello\n");
}

/// Only messages about hosts start with the name of the program.
#[tokio::test(flavor = "multi_thread")]
async fn failures_are_reported_as_pdsh_does() {
    let server = TestServer {
        status: 3,
        ..TestServer::default()
    };
    let work = site(server).await;
    let (code, out, err) = pdsh(&work, &["-S", "-w", "a", "both"]).finish().await;
    assert_eq!((code, sorted(&out)), (Some(3), vec!["a: out"]));
    let lines = sorted(err.as_bytes());
    assert_eq!(lines.len(), 2, "{err}");
    assert_eq!(lines[0], "a: err");
    assert!(lines[1].starts_with("pdsh@"), "{err}");
    assert!(
        lines[1].ends_with(": a: ssh exited with exit code 3"),
        "{err}"
    );

    let (code, out, err) = pdsh(&work, &["-w", "127.0.0.1:1", "both"]).finish().await;
    assert_eq!((code, out), (Some(1), Vec::new()));
    assert!(err.starts_with("pdsh@"), "{err}");
    assert!(err.contains(": 127.0.0.1: "), "{err}");
}

/// A terminal gets no other output than a pipe.
#[tokio::test(flavor = "multi_thread")]
async fn the_output_is_the_same_on_a_terminal() {
    let work = site(TestServer::default()).await;
    let mut command = work.program(env!("CARGO_BIN_EXE_bssh"));
    command.args(["--pdsh-compat", "-w", "a", "both"]);
    let (is_success, output) = work.run_command_on_tty(command, Vec::new()).await;
    assert!(is_success, "{output}");
    let lines = sorted(output.as_bytes());
    assert_eq!(lines, ["a: err", "a: out"], "{output:?}");
}
