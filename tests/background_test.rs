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

//! End-to-end tests of `-f`: what the process in the background prints, and
//! when a reader of its output sees the end. The expectations are those of
//! OpenSSH.

#![cfg(unix)]

use std::sync::atomic::Ordering;

#[path = "common/client.rs"]
mod client;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use client::{Client, LIMIT, two_hosts};
use ssh_server::{TestServer, has_received};

/// Read everything until the end, which must come while the test runs.
async fn read_all(reader: std::io::PipeReader) -> String {
    let bytes = tokio::time::timeout(LIMIT, Client::read_to_end(reader))
        .await
        .expect("something still holds the output")
        .unwrap();
    String::from_utf8(bytes).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_command_prints_after_the_client_went_to_the_background() {
    let server = TestServer::default();
    let (work, _) = two_hosts(server.clone()).await;
    let mut client = Client::start(&work, &["-f", "a", "ask"]);
    assert_eq!(client.exit_code().await, Some(0));
    // The command still runs, because nobody has answered.
    client.read_until("name: ").await;
    server.answer.store(true, Ordering::SeqCst);
    assert_eq!(read_all(client.stdout.take().unwrap()).await, "\nhello\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn both_outputs_of_the_command_stay_apart() {
    let (work, _) = two_hosts(TestServer::default()).await;
    for options in [&["-f"][..], &["-f", "-E", "log", "-vvv"]] {
        let client = Client::start(&work, &[options, &["a", "both"]].concat());
        let (code, stdout, stderr) = client.finish().await;
        assert_eq!(
            (code, stdout.as_slice(), stderr.as_str()),
            (Some(0), &b"out\n"[..], "err\n"),
            "{options:?}"
        );
    }
    let log = std::fs::read_to_string(work.root.join("log")).unwrap();
    assert!(log.contains("userauth_success"), "{log}");
    // Messages after the change to the background are in the file as well.
    assert!(log.contains("exit-status"), "{log}");
}

#[tokio::test(flavor = "multi_thread")]
async fn own_messages_appear_in_the_background_only_with_v() {
    for (options, expected) in [(&["-f"][..], false), (&["-f", "-vvv"], true)] {
        let (work, _) = two_hosts(TestServer::default()).await;
        let mut client = Client::start(&work, &[options, &["a", "both"]].concat());
        assert_eq!(client.exit_code().await, Some(0));
        let stderr = read_all(client.stderr.take().unwrap()).await;
        assert!(stderr.contains("err\n"), "{stderr}");
        assert_eq!(stderr.contains("exit-status"), expected, "{stderr}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_without_a_command_does_not_keep_the_readers() {
    let (work, logs) = two_hosts(TestServer::default()).await;
    let client = Client::start(&work, &["-f", "-N", "a"]);
    let (code, stdout, stderr) = client.finish().await;
    assert_eq!((code, stdout, stderr.as_str()), (Some(0), vec![], ""));
    assert!(!has_received(&logs, "disconnected", 1)(), "it has ended");
}

/// The master serves other sessions afterwards, and nobody may wait for those.
#[tokio::test(flavor = "multi_thread")]
async fn a_master_in_the_background_keeps_no_output_after_its_command() {
    let (work, logs) = two_hosts(TestServer::default()).await;
    let master = ["-M", "-o", "ControlPersist=yes"];
    // The first command starts the master, the second one uses it.
    for options in [&master[..], &[]] {
        let args = [&["-f", "-S", "s"], options, &["a", "both"]].concat();
        let client = Client::start(&work, &args);
        let (code, stdout, stderr) = client.finish().await;
        assert_eq!(
            (code, stdout.as_slice(), stderr.as_str()),
            (Some(0), &b"out\n"[..], "err\n"),
            "{options:?}"
        );
        assert!(has_received(&logs, "connected", 1)());
        assert!(!has_received(&logs, "connected", 2)(), "not shared");
        assert!(!has_received(&logs, "disconnected", 1)(), "it has ended");
    }
    let mut end = Client::start(&work, &["-S", "s", "-O", "exit", "a"]);
    assert_eq!(end.exit_code().await, Some(0));
}
