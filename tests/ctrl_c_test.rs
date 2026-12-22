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

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId};

#[path = "common/terminal.rs"]
mod terminal;

use terminal::{RUN_CLIENT, Reply, Workspace, echoes};

const CTRL_C: &str = "\x03";
const ASKS_AGAIN: &str = "Press Ctrl+C again within 1 second to terminate.";

// ---------------------------------------------------------------- SSH server

/// Commands and requests that a server received, in order.
type Log = Arc<Mutex<Vec<String>>>;

/// Belongs to a connection and logs its end.
struct Connection(Log);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.lock().unwrap().push("disconnected".to_string());
    }
}

#[derive(Clone)]
struct TestServer {
    /// The command or subsystem that does not end by itself, by its start.
    busy_with: &'static str,
    /// Ends the busy command after this time.
    limit: Option<Duration>,
    log: Log,
    _connection: Option<Arc<Connection>>,
}

impl server::Server for TestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        Self {
            _connection: Some(Arc::new(Connection(Arc::clone(&self.log)))),
            ..self.clone()
        }
    }
}

impl server::Handler for TestServer {
    type Error = anyhow::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _offer: server::PublicKeyOffer<'_>,
    ) -> anyhow::Result<Auth> {
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: server::VerifiedPublicKey<'_>,
    ) -> anyhow::Result<Auth> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> anyhow::Result<()> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> anyhow::Result<()> {
        let command = String::from_utf8_lossy(command).into_owned();
        session.channel_success(id)?;
        self.log.lock().unwrap().push(command.clone());
        let busy = command.starts_with(self.busy_with);
        if command == "flood" {
            let handle = session.handle();
            tokio::spawn(async move { while handle.data(id, vec![b'x'; 8000]).await.is_ok() {} });
        }
        if busy && self.limit.is_none() {
            return Ok(());
        }
        let output = match command.split(' ').next() {
            Some("test") => "dir\n",
            Some("sh") => "/unused1\n/unused2\n",
            _ => "",
        };
        session.data(id, output.as_bytes().to_vec())?;
        let handle = session.handle();
        let limit = self.limit.filter(|_| busy).unwrap_or_default();
        tokio::spawn(async move {
            tokio::time::sleep(limit).await;
            let _ = handle.exit_status_request(id, 0).await;
            let _ = handle.eof(id).await;
            let _ = handle.close(id).await;
        });
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> anyhow::Result<()> {
        self.log.lock().unwrap().push(name.to_string());
        if name.starts_with(self.busy_with) {
            // The client waits for the version of the server.
            session.channel_success(id)?;
        } else {
            session.channel_failure(id)?;
            session.close(id)?;
        }
        Ok(())
    }
}

fn new_key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

async fn start_server(busy_with: &'static str, limit: Option<Duration>) -> (u16, Log) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Log::default();
    let mut server = TestServer {
        busy_with,
        limit,
        log: Arc::clone(&log),
        _connection: None,
    };
    let config = Arc::new(server::Config {
        keys: vec![new_key()],
        auth_rejection_time: Duration::ZERO,
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..Default::default()
    });
    tokio::spawn(async move { server.run_on_socket(config, &listener).await });
    (port, log)
}

// ------------------------------------------------------------------- client

/// Hosts `a` and `b`, which accept the only key.
fn workspace(first: u16, second: u16) -> Workspace {
    let work = Workspace::new();
    work.write_key("id", &new_key());
    work.config(
        &[("a", first), ("b", second)],
        "    IdentityFile ~/id\n    IdentitiesOnly yes",
    );
    work
}

/// Whether all `logs` together hold `count` requests that start with `name`.
fn has_received(logs: &[Log], name: &'static str, count: usize) -> Box<dyn Fn() -> bool + Send> {
    let logs = logs.to_vec();
    Box::new(move || {
        logs.iter()
            .flat_map(|log| log.lock().unwrap().clone())
            .filter(|request| request.starts_with(name))
            .count()
            >= count
    })
}

/// An operation on two hosts, what they are busy with when Ctrl+C is pressed,
/// and how many hosts are by then.
struct Operation {
    args: &'static [&'static str],
    busy_with: &'static str,
    hosts: usize,
}

static OPERATIONS: [Operation; 12] = [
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
        busy_with: "mkdir",
        hosts: 2,
    },
    Operation {
        args: &["download", "/unused", "output"],
        busy_with: "sftp",
        hosts: 2,
    },
    Operation {
        args: &["download", "/unused*", "output"],
        busy_with: "sftp",
        hosts: 2,
    },
    // The first host resolves the pattern for all.
    Operation {
        args: &["download", "/unused*", "output"],
        busy_with: "sh -c 'ls",
        hosts: 1,
    },
    Operation {
        args: &["download", "-r", "/unused", "output"],
        busy_with: "test",
        hosts: 2,
    },
    // Directories are downloaded from one host after the other.
    Operation {
        args: &["download", "-r", "/unused", "output"],
        busy_with: "sftp",
        hosts: 1,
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
    let (port, log) = start_server("nothing", None).await;
    let work = workspace(port, port);
    std::fs::create_dir_all(work.root.join("tree/top")).unwrap();
    std::fs::write(work.root.join("tree/top/file"), "").unwrap();
    // The upload fails, because the server has no SFTP.
    let (_, output) = work
        .run(&["-H", "a", "upload", "-r", "tree", "/unused/"])
        .await;
    let log = log.lock().unwrap().clone();
    assert!(
        log.contains(&"mkdir -p -- '/unused/top'".to_string()),
        "{log:?} {output}"
    );
}
