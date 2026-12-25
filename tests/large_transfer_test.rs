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

//! Transfers of several windows, with servers that stop reading while what
//! they send is not read.

#![cfg(unix)]

use std::io::Read as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bssh::server::sftp::SftpHandler;
use bssh::server::sftp_loop;
use bssh::shared::auth_types::UserInfo;
use russh::server::{self, Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId, ChannelStream};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

#[path = "common/client.rs"]
mod client;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use client::{Client, wait_until};
use ssh_server::{new_key, workspace};
use terminal::Workspace;

const LIMIT: Duration = Duration::from_secs(120);

/// Several windows of 2 MiB.
const SIZE: usize = 9_000_000;

fn content(size: usize) -> Vec<u8> {
    // Lines, so that a terminal in its usual mode would take them as well.
    (0..size)
        .map(|index| match index % 64 {
            63 => b'\n',
            _ => b'a' + (index / 64 % 26) as u8,
        })
        .collect()
}

/// Knows the commands `echo`, `print`, `ignore` and `open`, a shell that is `echo`, the
/// SFTP subsystem and connections to other hosts. The host `signals` sends as many
/// signals as the port says.
#[derive(Clone, Default)]
struct EchoServer {
    /// The bytes that `print` could send.
    printed: Arc<AtomicUsize>,
    root: PathBuf,
    /// The window of russh, if this is `None`.
    window: Option<u32>,
    channel: Option<Arc<std::sync::Mutex<Option<Channel<Msg>>>>>,
}

impl EchoServer {
    async fn start(&self) -> u16 {
        self.start_with(&[]).await
    }

    /// Start with these key exchange methods, or with those of russh.
    async fn start_with(&self, methods: &[russh::kex::Name]) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut config = server::Config::default();
        config.keys = vec![new_key()];
        if !methods.is_empty() {
            config.preferred.kex = methods.to_vec().into();
        }
        if let Some(window) = self.window {
            config.window_size = window;
        }
        config.auth_rejection_time = Duration::ZERO;
        config.auth_rejection_time_initial = Some(Duration::ZERO);
        let config = Arc::new(config);
        let mut server = self.clone();
        tokio::spawn(async move { server.run_on_socket(config, &listener).await });
        port
    }

    fn take_channel(&self) -> Channel<Msg> {
        let channel = self.channel.as_ref().unwrap();
        channel.lock().unwrap().take().unwrap()
    }

    /// Run `command` with this channel. It reads nothing while the client does
    /// not take what it writes.
    fn run(&self, command: &str, id: ChannelId, session: &mut Session) {
        let command = command.to_string();
        let printed = Arc::clone(&self.printed);
        let handle = session.handle();
        let mut stream = self.take_channel().into_stream();
        tokio::spawn(async move {
            if command == "echo" {
                let _ = echo(&mut stream).await;
            } else if command == "open" {
                let results = open_channels(&handle).await;
                let _ = stream.write_all(results.as_bytes()).await;
            } else {
                for part in content(SIZE).chunks(8000) {
                    if stream.write_all(part).await.is_err() {
                        break;
                    }
                    printed.fetch_add(part.len(), Ordering::SeqCst);
                }
            }
            // `stream` stays, because dropping it closes the channel.
            let _ = handle.exit_status_request(id, 7).await;
            let _ = handle.eof(id).await;
            let _ = handle.close(id).await;
            drop(stream);
        });
    }
}

/// Open a channel of every kind at the client and tell what it answers.
async fn open_channels(handle: &server::Handle) -> String {
    let mut results = String::new();
    let mut add = |name, channel: Result<Channel<Msg>, russh::Error>| {
        let answer = match channel {
            Ok(_) => "accepted".to_string(),
            Err(russh::Error::ChannelOpenFailure(_)) => "refused".to_string(),
            Err(error) => error.to_string(),
        };
        results += &format!("{name} {answer}\n");
    };
    add("session", handle.channel_open_session().await);
    add("x11", handle.channel_open_x11("127.0.0.1", 1).await);
    let direct = handle.channel_open_direct_tcpip("127.0.0.1", 1, "127.0.0.1", 1);
    add("direct-tcpip", direct.await);
    let direct = handle.channel_open_direct_streamlocal("/socket");
    add("direct-streamlocal", direct.await);
    let forwarded = handle.channel_open_forwarded_tcpip("127.0.0.1", 1, "127.0.0.1", 1);
    add("forwarded-tcpip", forwarded.await);
    let forwarded = handle.channel_open_forwarded_streamlocal("/socket");
    add("forwarded-streamlocal", forwarded.await);
    add("agent", handle.channel_open_agent().await);
    results
}

async fn echo(stream: &mut ChannelStream<Msg>) -> std::io::Result<()> {
    let mut buffer = vec![0; 32 * 1024];
    loop {
        match stream.read(&mut buffer).await? {
            0 => return Ok(()),
            count => stream.write_all(&buffer[..count]).await?,
        }
    }
}

impl server::Server for EchoServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        Self {
            channel: Some(Arc::default()),
            ..self.clone()
        }
    }
}

impl server::Handler for EchoServer {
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
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> anyhow::Result<()> {
        *self.channel.as_ref().unwrap().lock().unwrap() = Some(channel);
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> anyhow::Result<()> {
        session.channel_success(id)?;
        self.run(std::str::from_utf8(command)?, id, session);
        Ok(())
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        _term: &str,
        _columns: u32,
        _rows: u32,
        _width: u32,
        _height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> anyhow::Result<()> {
        session.channel_success(id)?;
        Ok(())
    }

    async fn shell_request(&mut self, id: ChannelId, session: &mut Session) -> anyhow::Result<()> {
        session.channel_success(id)?;
        self.run("echo", id, session);
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        _name: &str,
        session: &mut Session,
    ) -> anyhow::Result<()> {
        session.channel_success(id)?;
        let handler = SftpHandler::new(UserInfo::new("tester"), None, self.root.clone());
        sftp_loop::run(self.take_channel().into_stream(), handler).await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _originator: &str,
        _originator_port: u32,
        reply: server::ChannelOpenHandle,
        session: &mut Session,
    ) -> anyhow::Result<()> {
        if host == "signals" {
            let (id, handle) = (channel.id(), session.handle());
            reply.accept().await;
            tokio::spawn(async move {
                for _ in 0..port {
                    let (name, text) = (russh::Sig::TERM, "x".repeat(100_000));
                    let _ = handle
                        .exit_signal_request(id, name, false, text, String::new())
                        .await;
                }
                let _ = handle.data(id, "sent").await;
                // Until the client leaves.
                let _ = channel.into_stream().read_to_end(&mut Vec::new()).await;
            });
            return Ok(());
        }
        let mut target = TcpStream::connect((host, port as u16)).await?;
        reply.accept().await;
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut target, &mut stream).await;
        });
        Ok(())
    }
}

async fn echo_host() -> (Workspace, EchoServer) {
    let work = workspace(0, 0);
    let server = EchoServer {
        root: work.root.clone(),
        ..Default::default()
    };
    let ports = [server.start().await, server.start().await];
    work.config(
        &[("a", ports[0]), ("b", ports[1])],
        "    IdentityFile ~/id\n    IdentitiesOnly yes",
    );
    (work, server)
}

/// Run the client with `input` and return its exit status and output.
async fn run_with_input(work: &Workspace, args: &[&str], input: Vec<u8>) -> (Option<i32>, Vec<u8>) {
    let mut command = tokio::process::Command::from(work.command(args));
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // The client may end before it has read everything.
    let write = tokio::spawn(async move {
        let _ = stdin.write_all(&input).await;
    });
    let output = timeout(LIMIT, child.wait_with_output())
        .await
        .unwrap_or_else(|_| panic!("the client does not end: {args:?}"))
        .unwrap();
    write.abort();
    let errors = String::from_utf8_lossy(&output.stderr);
    eprintln!("{args:?}: {}, {errors}", output.status);
    (output.status.code(), output.stdout)
}

#[track_caller]
fn assert_content(output: &[u8]) {
    let expected = content(SIZE);
    let equal = output
        .iter()
        .zip(&expected)
        .take_while(|(left, right)| left == right)
        .count();
    assert!(
        output == expected,
        "{} bytes, the first {equal} are right, then {:?}",
        output.len(),
        String::from_utf8_lossy(&output[equal..output.len().min(equal + 300)])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_gets_its_input_while_it_prints() {
    let (work, _server) = echo_host().await;
    let (status, output) = run_with_input(&work, &["a", "echo"], content(SIZE)).await;
    assert_content(&output);
    assert_eq!(status, Some(7));
}

/// The command never reads, so that the client cannot write its input.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_that_does_not_read_can_print_and_end() {
    let (work, _server) = echo_host().await;
    let (status, output) = run_with_input(&work, &["a", "ignore"], content(SIZE)).await;
    assert_content(&output);
    assert_eq!(status, Some(7));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_passes_both_directions() {
    let (work, _server) = echo_host().await;
    let (status, output) = run_with_input(&work, &["-J", "a", "b", "echo"], content(SIZE)).await;
    assert_content(&output);
    assert_eq!(status, Some(7));
}

/// A program may write everything before it reads. Answers follow then after many
/// messages of the server that it has taken input.
#[tokio::test(flavor = "multi_thread")]
async fn answers_that_wait_do_not_stop_the_input() {
    // More than the pipe of the output holds, and less than a window.
    const FIRST: usize = 1_500_000;
    const SENT: usize = 60_000_000;
    // The server says more than 100 times before each answer that it has taken input.
    // An answer right after another one needs no place in the queue of the client.
    const STEP: usize = 20_000_000;
    let (work, _) = echo_host().await;
    let server = EchoServer {
        window: Some(200_000),
        ..Default::default()
    };
    work.config(
        &[("a", server.start().await)],
        "    IdentityFile ~/id\n    IdentitiesOnly yes",
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(&vec![b'x'; FIRST]).await.unwrap();
        let mut part = vec![0; STEP];
        while stream.read_exact(&mut part).await.is_ok() {
            stream.write_all(b"x").await.unwrap();
        }
    });
    let mut command = tokio::process::Command::from(work.command(&["-W", &target, "a"]));
    let mut client = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = client.stdin.take().unwrap();
    let written = timeout(LIMIT, stdin.write_all(&vec![b'y'; SENT])).await;
    written.expect("the input stops").unwrap();
    drop(stdin);
    let output = timeout(LIMIT, client.wait_with_output()).await.unwrap();
    assert_eq!(output.unwrap().stdout.len(), FIRST + SENT / STEP);
}

/// Signals take no part of the window, so they have a limit of their own.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_cannot_send_signals_without_end() {
    let (work, _server) = echo_host().await;
    let mut command = tokio::process::Command::from(work.command(&["-W", "signals:20", "a"]));
    let client = command.stdin(Stdio::piped()).kill_on_drop(true);
    let mut client = client.spawn().unwrap();
    let status = timeout(LIMIT, client.wait()).await.unwrap().unwrap();
    assert!(!status.success());
}

/// A connection can have many sessions whose programs end by signals.
#[tokio::test(flavor = "multi_thread")]
async fn many_channels_can_have_signals() {
    let (work, _server) = echo_host().await;
    let socket = work.root.join("forward");
    let forward = format!("{}:signals:1", socket.display());
    let mut client = Client::start(&work, &["-N", "-L", &forward, "a"]);
    wait_until(|| socket.exists()).await;
    for number in 0..20 {
        let mut stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
        let mut received = [0; 4];
        let read = timeout(LIMIT, stream.read_exact(&mut received))
            .await
            .unwrap();
        assert!(read.is_ok(), "{number}: {read:?}");
    }
    assert!(client.child.try_wait().unwrap().is_none());
}

/// The rest of the output arrives once the reader goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_reader_gets_all_output() {
    let (work, server) = echo_host().await;
    let mut client = Client::start(&work, &["a", "print"]);
    let mut stdout = client.stdout.take().unwrap();
    // Nothing reads the output, so the server cannot send all of it.
    wait_until(|| server.printed.load(Ordering::SeqCst) > 1_000_000).await;
    let read = tokio::task::spawn_blocking(move || {
        let mut output = Vec::new();
        stdout.read_to_end(&mut output).unwrap();
        output
    });
    assert_content(&timeout(LIMIT, read).await.unwrap().unwrap());
    assert_eq!(client.exit_code().await, Some(7));
}

/// Sessions over the connection of a control master, of which one is not read
/// for a while.
#[tokio::test(flavor = "multi_thread")]
async fn a_shared_connection_passes_both_directions() {
    // More than a window. The way through the control socket is slow.
    const SHARED: usize = 3_000_000;
    let (work, server) = echo_host().await;
    let socket = work.root.join("control");
    let path = format!("ControlPath={}", socket.display());
    let _master = Client::start(&work, &["-o", "ControlMaster=yes", "-o", &path, "-N", "a"]);
    wait_until(|| socket.exists()).await;

    let mut unread = Client::start(&work, &["-o", &path, "a", "print"]);
    wait_until(|| server.printed.load(Ordering::SeqCst) > 1_000_000).await;
    let args = ["-o", &path, "a", "echo"];
    let (status, output) = run_with_input(&work, &args, content(SHARED)).await;
    assert!(output == content(SHARED), "{} bytes", output.len());
    assert_eq!(status, Some(7));

    let mut stdout = unread.stdout.take().unwrap();
    let read = tokio::task::spawn_blocking(move || {
        let mut output = vec![0; SHARED];
        stdout.read_exact(&mut output).unwrap();
        output
    });
    let output = timeout(LIMIT, read).await.unwrap().unwrap();
    assert!(output == content(SHARED));
}

/// A shell, with and without a terminal at the server, gets a large input and
/// its end.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_gets_its_input_while_it_prints() {
    let (work, _server) = echo_host().await;
    for option in ["-T", "-tt"] {
        let (_, output) = run_with_input(&work, &[option, "a"], content(SIZE)).await;
        assert_content(&output);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sftp_transfers_several_windows() {
    let (work, _server) = echo_host().await;
    std::fs::write(work.root.join("local"), content(SIZE)).unwrap();
    let path = |name: &str| work.root.join(name).to_str().unwrap().to_string();
    let args = ["-H", "a", "upload", &path("local"), &path("remote")];
    let (uploaded, output) = work.run(&args).await;
    assert!(uploaded, "{output}");
    assert_content(&std::fs::read(work.root.join("remote")).unwrap());

    std::fs::create_dir(work.root.join("back")).unwrap();
    let args = ["-H", "a", "download", &path("remote"), &path("back")];
    let (downloaded, output) = work.run(&args).await;
    assert!(downloaded, "{output}");
    let files: Vec<_> = std::fs::read_dir(work.root.join("back"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(files.len(), 1, "{files:?}");
    assert_content(&std::fs::read(&files[0]).unwrap());
}

/// A client that asked for no forwarding refuses every channel that the server
/// opens, and its command goes on.
#[tokio::test(flavor = "multi_thread")]
async fn channels_of_the_server_are_refused() {
    let (work, _server) = echo_host().await;
    let (status, output) = run_with_input(&work, &["a", "open"], Vec::new()).await;
    let expected = "session refused\nx11 refused\ndirect-tcpip refused\n\
        direct-streamlocal refused\nforwarded-tcpip refused\n\
        forwarded-streamlocal refused\nagent refused\n";
    assert_eq!(String::from_utf8_lossy(&output), expected);
    assert_eq!(status, Some(7));
}

/// The client knows this group, but offers it only when it is configured.
#[tokio::test(flavor = "multi_thread")]
async fn group15_connects_when_configured() {
    let (work, server) = echo_host().await;
    let port = server.start_with(&[russh::kex::DH_G15_SHA512]).await;
    work.config(
        &[("a", port)],
        "    IdentityFile ~/id\n    IdentitiesOnly yes",
    );
    let (status, _) = run_with_input(&work, &["a", "echo"], b"hello".to_vec()).await;
    assert_ne!(status, Some(7));
    let option = "KexAlgorithms=+diffie-hellman-group15-sha512";
    let args = ["-o", option, "a", "echo"];
    let (status, output) = run_with_input(&work, &args, b"hello".to_vec()).await;
    assert_eq!(output, b"hello");
    assert_eq!(status, Some(7));
}
