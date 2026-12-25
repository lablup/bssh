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

//! End-to-end tests of Ctrl+C while hosts are processed: the real binary on a
//! pseudo-terminal against in-process SSH servers that finish or stay busy.

#![cfg(unix)]

use std::time::Duration;

#[path = "common/client.rs"]
mod client;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use client::{Client, pause, wait_until};
use ssh_server::{OPEN_DIRECTORY, OPEN_FILE, TestServer, has_received, start_server, workspace};
use terminal::{RUN_CLIENT, Reply, echoes};

const CTRL_C: &str = "\x03";
const ASKS_AGAIN: &str = "Press Ctrl+C again within 1 second to terminate.";

/// An operation on two hosts, what they are busy with when Ctrl+C is pressed,
/// and how many hosts are by then.
struct Operation {
    args: &'static [&'static str],
    busy_with: &'static str,
    hosts: usize,
}

static OPERATIONS: [Operation; 13] = [
    Operation {
        args: &["--stream", "flood"],
        busy_with: "flood",
        hosts: 2,
    },
    Operation {
        args: &["--output-dir", "output", "flood"],
        busy_with: "flood",
        hosts: 2,
    },
    Operation {
        args: &["--stream", "run"],
        busy_with: "run",
        hosts: 2,
    },
    Operation {
        args: &["--output-dir", "output", "run"],
        busy_with: "run",
        hosts: 2,
    },
    Operation {
        args: &["ping"],
        busy_with: "true",
        hosts: 2,
    },
    Operation {
        args: &["upload", "tree/top", "/unused"],
        busy_with: "sftp",
        hosts: 2,
    },
    // Creates the directories of the tree first.
    Operation {
        args: &["upload", "-r", "tree", "/unused/"],
        busy_with: "sftp",
        hosts: 2,
    },
    Operation {
        args: &["upload", "-r", "tree", "/unused/"],
        busy_with: OPEN_FILE,
        hosts: 2,
    },
    Operation {
        args: &["download", "/unused", "output"],
        busy_with: "sftp",
        hosts: 2,
    },
    Operation {
        args: &["download", "/*.log", "output"],
        busy_with: OPEN_FILE,
        hosts: 2,
    },
    // The first host resolves the pattern for all.
    Operation {
        args: &["download", "/*.log", "output"],
        busy_with: OPEN_DIRECTORY,
        hosts: 1,
    },
    Operation {
        args: &["download", "-r", "/unused", "output"],
        busy_with: "sftp",
        hosts: 2,
    },
    Operation {
        args: &["download", "-r", "/unused", "output"],
        busy_with: OPEN_DIRECTORY,
        hosts: 2,
    },
];

/// Run `operation`. Ctrl+C is pressed as soon as its hosts are busy, and again
/// after each text of `then`.
async fn interrupt(
    operation: &'static Operation,
    batch: bool,
    then: &'static [&'static str],
) -> String {
    let (first, first_log) = start_server(operation.busy_with, None).await;
    let (second, second_log) = start_server(operation.busy_with, None).await;
    let work = workspace(first, second);
    std::fs::create_dir_all(work.root.join("tree/sub")).unwrap();
    std::fs::create_dir(work.root.join("output")).unwrap();
    for file in ["tree/top", "tree/sub/file"] {
        std::fs::write(work.root.join(file), "data").unwrap();
    }

    let mut args = vec!["-H", "a,b"];
    args.extend(batch.then_some("--batch"));
    args.extend(operation.args);
    let is_busy = has_received(
        &[first_log, second_log],
        operation.busy_with,
        operation.hosts,
    );
    let mut replies = vec![("pid=", Reply::When(is_busy, CTRL_C))];
    replies.extend(then.iter().map(|text| (*text, Reply::Type(CTRL_C))));
    work.run_in_shell(RUN_CLIENT, &args, replies).await
}

/// Check every operation and report all that fail.
async fn check_operations(
    batch: bool,
    then: &'static [&'static str],
    is_expected: fn(&str) -> bool,
) {
    let runs = OPERATIONS.iter().map(|operation| async move {
        let description = format!("{:?} busy with {}", operation.args, operation.busy_with);
        // A run that hangs panics, which must not hide how the others ended.
        match tokio::spawn(interrupt(operation, batch, then)).await {
            Ok(output) if is_expected(&output) && echoes(&output) => None,
            Ok(output) => Some(format!("{description}: {output}")),
            Err(error) => Some(format!("{description}: {error}")),
        }
    });
    let failed: Vec<_> = futures::future::join_all(runs)
        .await
        .into_iter()
        .flatten()
        .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n\n"));
}

// -------------------------------------------------------------------- tests

#[tokio::test(flavor = "multi_thread")]
async fn a_second_press_ends_every_operation() {
    // More than one, in case a busy machine takes longer than a second.
    check_operations(false, &[ASKS_AGAIN; 10], |output| {
        output.contains("status=130\r\n")
            && output.contains("Received second Ctrl+C. Terminating all ")
            && output.contains(" running, 0 completed\r\n")
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_press_ends_every_operation_in_batch_mode() {
    check_operations(true, &[], |output| {
        output.contains("status=130\r\n")
            && output.contains("Received Ctrl+C (batch mode). Terminating all ")
            && !output.contains("Press Ctrl+C again")
    })
    .await;
}

/// The output of the hosts goes the same way, and its reader may be slow or busy.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_message_waits_for_a_slow_reader() {
    let (port, log) = start_server("flood", None).await;
    let work = workspace(port, port);
    let args = ["-H", "a", "--batch", "--stream", "flood"];
    let mut client = Client::spawn(work.command(&args), true);
    wait_until(has_received(&[log], "flood", 1)).await;
    // By now nothing more fits into the pipe.
    pause(1000).await;
    client.interrupt();
    pause(700).await;
    let output = Client::read_to_end(client.stdout.take().unwrap());
    assert_eq!(client.exit_code().await, Some(130));
    let output = String::from_utf8(output.await.unwrap()).unwrap();
    let shown = output.trim_matches('x');
    assert!(output.contains("Terminating all "), "{shown:.1000}");
}

/// The host that is done must not be asked for its result again.
#[tokio::test(flavor = "multi_thread")]
async fn hosts_go_on_after_one_press_when_another_is_done() {
    for (args, result) in [(&["ping"][..], "Connected"), (&["--stream", "true"], "")] {
        let (first, first_log) = start_server("nothing", None).await;
        let (second, second_log) = start_server("true", Some(Duration::from_secs(5))).await;
        let work = workspace(first, second);
        let first_is_done = has_received(&[first_log], "disconnected", 1);
        let second_is_busy = has_received(&[second_log], "true", 1);
        let is_ready = Box::new(move || first_is_done() && second_is_busy());
        let args = [&["-H", "a,b"], args].concat();
        let replies = vec![("pid=", Reply::When(is_ready, CTRL_C))];
        let output = work.run_in_shell(RUN_CLIENT, &args, replies).await;
        assert!(
            output.contains("Status: 1 running, 1 completed\r\n"),
            "{args:?}: {output}"
        );
        assert!(output.contains("status=0\r\n"), "{args:?}: {output}");
        if !result.is_empty() {
            assert_eq!(output.matches(result).count(), 2, "{output}");
        }
    }
}

/// Not about Ctrl+C, but it needs the same servers. The files used to end up
/// under the absolute local path.
#[tokio::test(flavor = "multi_thread")]
async fn a_directory_given_by_a_relative_path_keeps_its_structure() {
    let files = tempfile::tempdir().unwrap();
    let server = TestServer {
        files: Some(files.path().to_path_buf()),
        ..Default::default()
    };
    let port = server.start().await;
    let work = workspace(port, port);
    std::fs::create_dir_all(work.root.join("tree/top")).unwrap();
    std::fs::write(work.root.join("tree/top/file"), "data").unwrap();
    let args = ["-H", "a", "upload", "-r", "tree", "/unused/"];
    let (_, output) = work.run(&args).await;
    let content = std::fs::read_to_string(files.path().join("unused/top/file"));
    assert_eq!(content.ok().as_deref(), Some("data"), "{output}");
}
