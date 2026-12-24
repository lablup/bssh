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

//! In-process SSH servers that accept every key and know a few commands.

// Each test binary uses its own part of this module.
#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId};

use super::terminal::Workspace;

/// Commands and requests that a server received, in order.
pub type Log = Arc<Mutex<Vec<String>>>;

/// Belongs to a connection and logs its end.
pub struct Connection(Log);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.lock().unwrap().push("disconnected".to_string());
    }
}

#[derive(Clone)]
pub struct TestServer {
    /// The command or subsystem that does not end by itself, by its start.
    pub busy_with: &'static str,
    /// Ends the busy command after this time.
    pub limit: Option<Duration>,
    /// The exit status of every command.
    pub status: u32,
    /// Lets the command `ask` go on.
    pub answer: Arc<AtomicBool>,
    /// Sent before the login.
    pub banner: Option<&'static str>,
    pub log: Log,
    pub _connection: Option<Arc<Connection>>,
}

impl Default for TestServer {
    fn default() -> Self {
        Self {
            busy_with: "nothing",
            limit: None,
            status: 0,
            answer: Arc::default(),
            banner: None,
            log: Log::default(),
            _connection: None,
        }
    }
}

impl TestServer {
    /// Listen on a free port until the test ends.
    pub async fn start(&self) -> u16 {
        self.start_at(Ipv4Addr::LOCALHOST.into()).await.unwrap()
    }

    /// The same at another address, which this machine may not have.
    pub async fn start_at(&self, address: IpAddr) -> std::io::Result<u16> {
        let listener = tokio::net::TcpListener::bind((address, 0)).await?;
        let port = listener.local_addr().unwrap().port();
        let mut config = server::Config::default();
        config.keys = vec![new_key()];
        config.auth_rejection_time = Duration::ZERO;
        config.auth_rejection_time_initial = Some(Duration::ZERO);
        let config = Arc::new(config);
        let mut server = self.clone();
        tokio::spawn(async move { server.run_on_socket(config, &listener).await });
        Ok(port)
    }
}

/// `count` numbered lines, which show whether something is missing.
pub fn numbered_lines(count: usize) -> String {
    (0..count).map(|index| format!("{index:09}\n")).collect()
}

/// Send what `command` prints. Every pause is longer than the time between two
/// looks of the client at its output.
async fn print(command: &str, handle: &server::Handle, id: ChannelId, answer: &AtomicBool) {
    const PAUSE: Duration = Duration::from_millis(60);

    let send = async |data: &[u8]| handle.data(id, data.to_vec()).await.is_ok();
    match command.split_once(' ').unwrap_or((command, "")) {
        ("flood", _) => while send(&[b'x'; 8000]).await {},
        ("lines", count) => {
            let lines = numbered_lines(count.parse().unwrap());
            for part in lines.as_bytes().chunks(8000) {
                if !send(part).await {
                    return;
                }
            }
        }
        ("both", _) => {
            send(b"out\n").await;
            let _ = handle.extended_data(id, 1, b"err\n".to_vec()).await;
        }
        ("parts", _) => {
            // The second part starts within a character.
            send(b"par\xe2\x82").await;
            tokio::time::sleep(PAUSE).await;
            send(b"\xactial\n\0\xff").await;
        }
        ("ask", _) => {
            send(b"name: ").await;
            while !answer.load(Ordering::SeqCst) {
                tokio::time::sleep(PAUSE).await;
            }
            send(b"\nhello\n").await;
        }
        ("test", _) => {
            send(b"dir\n").await;
        }
        ("sh", _) => {
            send(b"/unused1\n/unused2\n").await;
        }
        _ => {}
    }
}

impl server::Server for TestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.log.lock().unwrap().push("connected".to_string());
        Self {
            _connection: Some(Arc::new(Connection(Arc::clone(&self.log)))),
            ..self.clone()
        }
    }
}

impl server::Handler for TestServer {
    type Error = anyhow::Error;

    async fn authentication_banner(&mut self) -> anyhow::Result<Option<String>> {
        Ok(self.banner.map(str::to_owned))
    }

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
        let is_busy = command.starts_with(self.busy_with);
        let limit = self.limit;
        let status = self.status;
        let answer = Arc::clone(&self.answer);
        let handle = session.handle();
        tokio::spawn(async move {
            if is_busy {
                match limit {
                    Some(limit) => tokio::time::sleep(limit).await,
                    // Only `flood` prints meanwhile.
                    None if command != "flood" => return,
                    None => {}
                }
            }
            print(&command, &handle, id, &answer).await;
            let _ = handle.exit_status_request(id, status).await;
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

pub fn new_key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

pub async fn start_server(busy_with: &'static str, limit: Option<Duration>) -> (u16, Log) {
    let server = TestServer {
        busy_with,
        limit,
        ..Default::default()
    };
    (server.start().await, server.log)
}

/// A port of the local host that nothing listens on. A connection keeps it
/// taken until the process ends, or a server of another test could get it. One
/// that is only bound would do on Linux, but macOS does not refuse it at once.
pub fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let connection = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let port = connection.local_addr().unwrap().port();
    std::mem::forget((listener.accept().unwrap(), connection));
    port
}

/// Hosts `a` and `b`, which accept the only key.
pub fn workspace(first: u16, second: u16) -> Workspace {
    let work = Workspace::new();
    work.write_key("id", &new_key());
    work.config(
        &[("a", first), ("b", second)],
        "    IdentityFile ~/id\n    IdentitiesOnly yes",
    );
    work
}

/// Whether all `logs` together hold `count` requests that start with `name`.
pub fn has_received(
    logs: &[Log],
    name: &'static str,
    count: usize,
) -> Box<dyn Fn() -> bool + Send> {
    let logs = logs.to_vec();
    Box::new(move || {
        logs.iter()
            .flat_map(|log| log.lock().unwrap().clone())
            .filter(|request| request.starts_with(name))
            .count()
            >= count
    })
}
