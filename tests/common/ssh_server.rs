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

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bssh::server::{sftp::SftpHandler, sftp_loop};
use bssh::shared::auth_types::UserInfo;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status, StatusCode,
    Version,
};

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
    /// The command or subsystem that does not end by itself, by its start. With
    /// [`OPEN_DIRECTORY`], [`OPEN_FILE`] and [`READ_REST`], SFTP with `names` works
    /// until this request.
    pub busy_with: &'static str,
    /// Ends the busy command after this time.
    pub limit: Option<Duration>,
    /// The exit status of every command and shell.
    pub status: u32,
    /// Lets the command `ask` go on.
    pub answer: Arc<AtomicBool>,
    /// Refuse every request for a shell.
    pub refuses_shells: bool,
    /// Sent before the login.
    pub banner: Option<&'static str>,
    /// The type of the host key.
    pub host_key: Algorithm,
    /// The directory that clients see over SFTP as `/`.
    pub files: Option<PathBuf>,
    /// The names in every directory that clients see over SFTP. Each is a file
    /// with its path as content.
    pub names: &'static [&'static str],
    /// The users that logged in.
    pub users: Log,
    pub log: Log,
    pub _connection: Option<Arc<Connection>>,
    /// The channels of a connection that may start SFTP.
    pub channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

pub const OPEN_DIRECTORY: &str = "opendir";
pub const OPEN_FILE: &str = "open a file";
/// Read a file that is not at its start any more.
pub const READ_REST: &str = "read the rest";

/// A command after whose exit status the server closes the connection at once.
pub const HANG_UP: &str = "hang up";

/// A command that prints as `both` does, after which the server closes the
/// connection without an exit status.
pub const BREAK_OFF: &str = "both, then break off";

/// A command that prints as `both` does and never ends.
pub const GO_ON: &str = "both, then go on";

/// A file as in `/proc`, which has no size and comes in small pieces.
pub const UNSIZED: &str = "unsized.log";

/// The same, with a mode that lets nobody else read it.
pub const PRIVATE_UNSIZED: &str = "private-unsized.log";

/// A file that a busy server opens only after this time.
pub const SLOW: &str = "slow.log";
pub const SLOW_OPEN: Duration = Duration::from_secs(12);

/// Directories with the same files, whatever names a real file system allows. A
/// client can wait for the answer to one request until it ends.
struct Names {
    names: Vec<&'static str>,
    stuck_at: &'static str,
    log: Log,
}

impl Names {
    async fn reach(&self, request: &str) {
        self.log.lock().unwrap().push(request.to_string());
        if self.stuck_at == request {
            std::future::pending().await
        }
    }

    fn attributes(path: &str) -> FileAttributes {
        let is_file = path.ends_with(".log");
        let size = if path.ends_with(UNSIZED) {
            0
        } else {
            path.len()
        };
        let permissions = if path.ends_with(PRIVATE_UNSIZED) {
            0o100600
        } else if is_file {
            0o100644
        } else {
            0o040755
        };
        FileAttributes {
            permissions: Some(permissions),
            size: Some(size as u64),
            ..FileAttributes::empty()
        }
    }
}

impl russh_sftp::server::Handler for Names {
    type Error = StatusCode;

    fn unimplemented(&self) -> StatusCode {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, StatusCode> {
        Ok(Version::new())
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, StatusCode> {
        let attrs = Self::attributes(&path);
        Ok(Attrs { id, attrs })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, StatusCode> {
        self.stat(id, String::from_utf8_lossy(handle.as_bytes()).into_owned())
            .await
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, StatusCode> {
        self.reach(OPEN_DIRECTORY).await;
        let handle = path.into();
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, _handle: SftpHandle) -> Result<Name, StatusCode> {
        let names = std::mem::take(&mut self.names);
        let files = names
            .iter()
            .map(|name| File::new(*name, Self::attributes(name)))
            .collect::<Vec<_>>();
        if files.is_empty() {
            return Err(StatusCode::Eof);
        }
        Ok(Name { id, files })
    }

    async fn open(
        &mut self,
        id: u32,
        path: String,
        _flags: OpenFlags,
        _attributes: FileAttributes,
    ) -> Result<Handle, StatusCode> {
        self.reach(OPEN_FILE).await;
        if path.ends_with(SLOW) {
            tokio::time::sleep(SLOW_OPEN).await;
        }
        let handle = path.into();
        Ok(Handle { id, handle })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        _length: u32,
    ) -> Result<Data, StatusCode> {
        if offset > 0 {
            self.reach(READ_REST).await;
        }
        let mut data = handle
            .as_bytes()
            .get(offset as usize..)
            .unwrap_or_default()
            .to_vec();
        if handle.as_bytes().ends_with(UNSIZED.as_bytes()) {
            data.truncate(3);
        }
        if data.is_empty() {
            return Err(StatusCode::Eof);
        }
        Ok(Data { id, data })
    }

    async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, StatusCode> {
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: String::new(),
        })
    }
}

impl Default for TestServer {
    fn default() -> Self {
        Self {
            busy_with: "nothing",
            limit: None,
            status: 0,
            answer: Arc::default(),
            refuses_shells: false,
            banner: None,
            host_key: Algorithm::Ed25519,
            files: None,
            names: &[],
            users: Log::default(),
            channels: Arc::default(),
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
        let key = PrivateKey::random(&mut rand::rng(), self.host_key.clone());
        config.keys = vec![key.unwrap()];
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
    match command.split_once([' ', ',']).unwrap_or((command, "")) {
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
        ("say", text) => {
            send(text.as_bytes()).await;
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
        _ => {}
    }
}

impl server::Server for TestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.log.lock().unwrap().push("connected".to_string());
        Self {
            _connection: Some(Arc::new(Connection(Arc::clone(&self.log)))),
            channels: Arc::default(),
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
        user: &str,
        _key: server::VerifiedPublicKey<'_>,
    ) -> anyhow::Result<Auth> {
        self.users.lock().unwrap().push(user.to_string());
        Ok(Auth::Accept)
    }

    /// Works as a jump host.
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _origin: &str,
        _origin_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> anyhow::Result<()> {
        self.log
            .lock()
            .unwrap()
            .push(format!("connect to {host}:{port}"));
        let address = if host.ends_with(BEHIND_HOP) {
            "127.0.0.1"
        } else {
            host
        };
        let tcp = tokio::net::TcpStream::connect((address, u16::try_from(port)?)).await;
        let Ok(mut tcp) = tcp else {
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut ssh = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ssh).await;
        });
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> anyhow::Result<()> {
        self.channels.lock().unwrap().insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> anyhow::Result<()> {
        self.channels.lock().unwrap().remove(&id);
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
            if command == GO_ON {
                return;
            }
            if command != BREAK_OFF {
                let _ = handle.exit_status_request(id, status).await;
            }
            if [HANG_UP, BREAK_OFF].contains(&command.as_str()) {
                let reason = russh::Disconnect::ByApplication;
                let _ = handle
                    .disconnect(reason, String::new(), String::new())
                    .await;
                return;
            }
            let _ = handle.eof(id).await;
            let _ = handle.close(id).await;
        });
        Ok(())
    }

    /// A shell that does nothing and ends with its input.
    async fn shell_request(&mut self, id: ChannelId, session: &mut Session) -> anyhow::Result<()> {
        if self.refuses_shells {
            session.channel_failure(id)?;
        } else {
            session.channel_success(id)?;
        }
        Ok(())
    }

    async fn channel_eof(&mut self, id: ChannelId, session: &mut Session) -> anyhow::Result<()> {
        // The other programs have taken their channel.
        if self.channels.lock().unwrap().remove(&id).is_some() {
            session.exit_status_request(id, self.status)?;
            session.eof(id)?;
            session.close(id)?;
        }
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
            return Ok(());
        }
        let channel = self.channels.lock().unwrap().remove(&id).unwrap();
        if let Some(root) = &self.files {
            session.channel_success(id)?;
            let user = UserInfo::new("tester");
            let handler = SftpHandler::new(user, Some(root.clone()), root.clone());
            sftp_loop::run(channel.into_stream(), handler).await;
        } else if !self.names.is_empty() {
            session.channel_success(id)?;
            let names = Names {
                names: self.names.to_vec(),
                stuck_at: self.busy_with,
                log: Arc::clone(&self.log),
            };
            sftp_loop::run(channel.into_stream(), names).await;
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
        names: if [OPEN_DIRECTORY, OPEN_FILE].contains(&busy_with) {
            &["a.log"]
        } else {
            &[]
        },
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

/// Hosts whose names end with this can only be found by a server that works as a
/// jump host. They stand for the local host.
pub const BEHIND_HOP: &str = ".behind.invalid";
