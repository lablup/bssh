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

//! File transfers over slow and silent connections and with slow servers, with the
//! real program. All of this takes longer than bssh waits for one answer before it asks
//! whether the server is still there.

#![cfg(unix)]

#[path = "common/client.rs"]
mod client;
#[path = "common/door.rs"]
mod door;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use std::time::{Duration, Instant};

use client::{Client, pause};
use door::{Door, Fate};
use ssh_server::{SLOW, SLOW_OPEN, TestServer};

/// Far more than a transfer here takes.
const LIMIT: Duration = Duration::from_secs(180);

/// Run the program until its end, and return its exit code and what it printed.
async fn finish(mut client: Client) -> (Option<i32>, String) {
    let stdout = Client::read_to_end(client.stdout.take().unwrap());
    let stderr = Client::read_to_end(client.stderr.take().unwrap());
    let start = Instant::now();
    let status = loop {
        if let Some(status) = client.child.try_wait().unwrap() {
            break status;
        }
        assert!(start.elapsed() < LIMIT, "the transfer did not end");
        pause(50).await;
    };
    let shown = [stdout.await.unwrap(), stderr.await.unwrap()].concat();
    (status.code(), String::from_utf8(shown).unwrap())
}

/// The last of many requests that are sent at once has to wait for all others.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_connection_is_no_reason_to_give_up() {
    let run = |args: &'static [&'static str], target: &'static str, rate, size| async move {
        let files = tempfile::tempdir().unwrap();
        let server = TestServer {
            files: Some(files.path().canonicalize().unwrap()),
            ..Default::default()
        };
        let door = Door::new(server.start().await, &[Fate::Slow(rate)]).await;
        door.open();
        let work = ssh_server::workspace(door.port, 1);
        let content: Vec<u8> = (0..size).map(|index: usize| (index / 1000) as u8).collect();
        std::fs::write(files.path().join("large"), &content).unwrap();
        std::fs::write(work.root.join("large"), &content).unwrap();
        let start = Instant::now();
        let (code, shown) = finish(Client::start(&work, args)).await;
        assert_eq!(code, Some(0), "{args:?}: {shown}");
        // Or this would not show anything.
        let elapsed = start.elapsed();
        assert!(elapsed > Duration::from_secs(12), "{args:?}: {elapsed:?}");
        assert_eq!(door.connections(), 1, "{args:?}: {shown}");
        let target = match target.strip_prefix("remote/") {
            Some(name) => files.path().join(name),
            None => work.root.join(target),
        };
        assert!(std::fs::read(target).unwrap() == content, "{args:?}");
    };
    let download = run(
        &["-H", "a", "download", "/large", "output"],
        "output/127.0.0.1_large",
        400_000,
        6_000_000,
    );
    let upload = run(
        &["-H", "a", "upload", "large", "/copy"],
        "remote/copy",
        150_000,
        3_500_000,
    );
    // Many hosts may share a connection. One large request would need longer than the
    // server has for an answer.
    let slowest = run(
        &["-H", "a", "upload", "large", "/copy"],
        "remote/copy",
        4_500,
        240_000,
    );
    tokio::join!(download, upload, slowest);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_busy_server_has_more_time() {
    let server = TestServer {
        names: &["a.log", SLOW, "z.log"],
        ..Default::default()
    };
    let work = ssh_server::workspace(server.start().await, 1);
    let args = ["-H", "a", "download", "/logs/*.log", "output"];
    let start = Instant::now();
    let (code, shown) = finish(Client::start(&work, &args)).await;
    assert_eq!(code, Some(0), "{shown}");
    assert!(start.elapsed() >= SLOW_OPEN);
    for name in ["a.log", SLOW, "z.log"] {
        let path = work.root.join(format!("output/127.0.0.1_{name}"));
        let content = std::fs::read_to_string(path).unwrap();
        assert_eq!(content, format!("/logs/{name}"));
    }
    let events = server.log.lock().unwrap().clone();
    let logins = events.iter().filter(|event| *event == "connected").count();
    assert_eq!(logins, 1, "{shown}");
}

/// The network drops everything without a word.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_falls_silent_is_replaced() {
    let files = tempfile::tempdir().unwrap();
    let server = TestServer {
        files: Some(files.path().canonicalize().unwrap()),
        ..Default::default()
    };
    let fates = [Fate::SilentAfterBytes(500_000)];
    let door = Door::new(server.start().await, &fates).await;
    door.open();
    let work = ssh_server::workspace(door.port, 1);
    std::fs::create_dir(work.root.join("tree")).unwrap();
    let content = |index: u8| vec![index; 50_000];
    for index in 0..20 {
        std::fs::write(work.root.join(format!("tree/{index}")), content(index)).unwrap();
    }
    let args = ["-H", "a", "upload", "-r", "tree", "/copy"];
    let (code, shown) = finish(Client::start(&work, &args)).await;
    assert_eq!(code, Some(0), "{shown}");
    assert!(shown.contains("was lost. Connecting again"), "{shown}");
    assert_eq!(door.connections(), 2, "{shown}");
    for index in 0..20 {
        let copy = std::fs::read(files.path().join(format!("copy/{index}")));
        assert!(copy.unwrap() == content(index), "{index}: {shown}");
    }
}
