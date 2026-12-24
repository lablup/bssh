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

//! How bssh-server reads the channels of a connection, with a russh client and
//! with the `scp` of the system.

#![cfg(unix)]

use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bssh::server::auth::hash_password;
use bssh::server::config::UserDefinition;
use bssh::server::{BsshServer, ServerConfig};
use russh::client::{self, Msg};
use russh::keys::{Algorithm, PrivateKey, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, ChannelReadHalf};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

/// Far more than everything here takes, for busy machines.
const LIMIT: Duration = Duration::from_secs(120);

/// More than the window of a channel, which is 8 MiB.
const MORE_THAN_A_WINDOW: usize = 9 * 1024 * 1024;

const USER: &str = "tester";
const PASSWORD: &str = "correct horse";

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    timeout(LIMIT, future)
        .await
        .unwrap_or_else(|_| panic!("{what} does not end"))
}

/// A server with one user, whose home is a temporary directory.
struct TestServer {
    directory: tempfile::TempDir,
    address: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn write_private(path: &Path, content: &[u8]) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn free_address() -> SocketAddr {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
}

impl TestServer {
    async fn start() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().join("home");
        let keys = directory.path().join("keys").join(USER);
        std::fs::create_dir(&home).unwrap();
        std::fs::create_dir_all(&keys).unwrap();
        for path in [keys.parent().unwrap(), &keys] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let [host, user] =
            [(), ()].map(|()| PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap());
        let host_key = directory.path().join("host");
        for (path, key) in [(&host_key, &host), (&directory.path().join("id"), &user)] {
            write_private(path, key.to_openssh(Default::default()).unwrap().as_bytes());
        }
        write_private(
            &keys.join("authorized_keys"),
            user.public_key().to_openssh().unwrap().as_bytes(),
        );

        let config = ServerConfig::builder()
            .host_key(host_key)
            .authorized_keys_dir(keys.parent().unwrap())
            .allow_publickey_auth(true)
            .allow_password_auth(true)
            .password_users(vec![UserDefinition {
                name: USER.to_string(),
                password_hash: hash_password(PASSWORD).unwrap(),
                shell: Some("/bin/sh".into()),
                home: Some(home),
                env: Default::default(),
            }])
            .build();
        let address = free_address();
        let task = tokio::spawn(async move {
            BsshServer::new(config).run_at(address).await.unwrap();
        });
        within("the start of the server", async {
            while TcpStream::connect(address).await.is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        Self {
            directory,
            address,
            task,
        }
    }

    fn home(&self) -> PathBuf {
        self.directory.path().join("home")
    }

    /// An executable file in the home, because a command may not have several.
    fn script(&self, name: &str, content: &str) {
        let path = self.home().join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{content}\n")).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    async fn connect(&self) -> client::Handle<Client> {
        let mut handle = client::connect(Arc::default(), self.address, Client::default())
            .await
            .unwrap();
        let login = handle.authenticate_password(USER, PASSWORD).await.unwrap();
        assert!(login.success());
        handle
    }

    /// Run the `scp` of the system. `{host}` in `args` is this server.
    async fn scp(&self, args: &[&str]) -> Output {
        let known_hosts = self.directory.path().join("known_hosts");
        let mut command = tokio::process::Command::new("/usr/bin/scp");
        command
            .args(["-q", "-S", "/usr/bin/ssh", "-F", "/dev/null"])
            .args(["-P", &self.address.port().to_string()])
            .args(["-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none"])
            .args(["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no"])
            .args(["-o", "GlobalKnownHostsFile=/dev/null"])
            .arg("-i")
            .arg(self.directory.path().join("id"))
            .arg("-o")
            .arg(format!("UserKnownHostsFile={}", known_hosts.display()))
            .args(
                args.iter()
                    .map(|arg| arg.replace("{host}", &format!("{USER}@127.0.0.1"))),
            )
            .current_dir(self.directory.path())
            .env_clear()
            .env("HOME", self.home())
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .kill_on_drop(true);
        within(&format!("{command:?}"), command.output())
            .await
            .unwrap()
    }
}

#[derive(Clone, Default)]
struct Client {
    exchanges: Arc<AtomicUsize>,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn kex_done(
        &mut self,
        _secret: Option<&[u8]>,
        _names: &russh::Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.exchanges.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// Run `command` and return its status and the number of bytes it prints.
async fn run(handle: &client::Handle<Client>, command: &str) -> (Option<u32>, usize) {
    within(command, async {
        let channel = handle.channel_open_session().await.unwrap();
        channel.exec(true, command).await.unwrap();
        finish(channel).await
    })
    .await
}

async fn finish(mut channel: Channel<Msg>) -> (Option<u32>, usize) {
    let (mut status, mut count) = (None, 0);
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Data { data } => count += data.len(),
            ChannelMsg::ExtendedData { data, .. } => {
                eprintln!("{}", String::from_utf8_lossy(&data));
            }
            ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
            _ => {}
        }
    }
    (status, count)
}

async fn read_until(reader: &mut ChannelReadHalf, text: &str) {
    let mut shown = Vec::new();
    within(&format!("the wait for {text:?}"), async {
        while !String::from_utf8_lossy(&shown).contains(text) {
            match reader.wait().await {
                Some(ChannelMsg::Data { data }) => shown.extend_from_slice(&data),
                Some(_) => {}
                None => panic!("no {text:?} in {:?}", String::from_utf8_lossy(&shown)),
            }
        }
    })
    .await;
}

async fn open_shell(handle: &client::Handle<Client>) -> Channel<Msg> {
    let channel = handle.channel_open_session().await.unwrap();
    channel
        .request_pty(true, "dumb", 80, 24, 0, 0, &[])
        .await
        .unwrap();
    channel.request_shell(true).await.unwrap();
    channel
}

/// The quotes within words tell what the shell prints from the echo.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_takes_many_packets_and_more_than_a_window() {
    let server = TestServer::start().await;
    let handle = server.connect().await;
    let (mut reader, writer) = open_shell(&handle).await.split();
    let script = format!(
        "stty raw -echo; echo rea''dy; head -c 1000 >/dev/null; echo fir''st; \
         head -c {MORE_THAN_A_WINDOW} >/dev/null; echo sec''ond; stty sane; exit 7\n"
    );
    writer.data_bytes(script).await.unwrap();
    read_until(&mut reader, "ready").await;
    within("the input of single keys", async {
        for _ in 0..1000 {
            writer.data_bytes(&b"k"[..]).await.unwrap();
        }
    })
    .await;
    read_until(&mut reader, "first").await;
    within(
        "the large input",
        writer.data_bytes(vec![b'x'; MORE_THAN_A_WINDOW]),
    )
    .await
    .unwrap();
    read_until(&mut reader, "second").await;
    let status = within("the shell", async {
        let mut status = None;
        while let Some(message) = reader.wait().await {
            if let ChannelMsg::ExitStatus { exit_status } = message {
                status = Some(exit_status);
            }
        }
        status
    })
    .await;
    assert_eq!(status, Some(7));
}

/// A program that does not read stops only its own channel, also when the
/// window of its terminal changes meanwhile, and it ends with the channel.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_that_does_not_read_blocks_no_other_channel() {
    let server = TestServer::start().await;
    let handle = server.connect().await;
    let (mut reader, writer) = open_shell(&handle).await.split();
    writer
        .data_bytes(&b"stty raw -echo; echo $$ >pid; echo rea''dy; sleep 1000\n"[..])
        .await
        .unwrap();
    read_until(&mut reader, "ready").await;
    let pid = std::fs::read_to_string(server.home().join("pid")).unwrap();
    let pid = nix::unistd::Pid::from_raw(pid.trim().parse().unwrap());

    let writer = Arc::new(writer);
    let input = tokio::spawn({
        let writer = Arc::clone(&writer);
        async move { writer.data_bytes(vec![b'x'; 2 * MORE_THAN_A_WINDOW]).await }
    });
    within("the use of the window", async {
        while writer.writable_packet_size().await > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    writer.window_change(100, 40, 0, 0).await.unwrap();

    assert_eq!(run(&handle, "echo hello").await, (Some(0), 6));
    assert!(!input.is_finished(), "the shell has read its input");

    writer.close().await.unwrap();
    within("the shell after its channel", async {
        while nix::sys::signal::kill(pid, None).is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    input.abort();
    assert_eq!(run(&handle, "echo hello").await, (Some(0), 6));
}

/// Without a terminal, the end of the input is the end of the shell.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_without_a_terminal_ends_with_its_input() {
    let server = TestServer::start().await;
    let handle = server.connect().await;
    let channel = handle.channel_open_session().await.unwrap();
    channel.request_shell(true).await.unwrap();
    channel
        .data_bytes(&b"echo hello >file\n"[..])
        .await
        .unwrap();
    channel.eof().await.unwrap();
    let (status, _) = within("the shell", finish(channel)).await;
    assert_eq!(status, Some(0));
    let content = std::fs::read(server.home().join("file")).unwrap();
    assert_eq!(content, b"hello\n");
}

/// The last output of a shell arrives before its status.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_delivers_its_last_output() {
    let server = TestServer::start().await;
    let handle = server.connect().await;
    for _ in 0..10 {
        let (mut reader, writer) = open_shell(&handle).await.split();
        writer
            .data_bytes(&b"head -c 3000 /dev/zero | tr '\\0' x; echo e''nd; exit\n"[..])
            .await
            .unwrap();
        read_until(&mut reader, "xend").await;
    }
}

/// A command gets no input. What a client sends to it anyway is dropped, and
/// neither blocks the client nor another channel.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_command_blocks_neither_its_input_nor_another_channel() {
    let server = TestServer::start().await;
    server.script(
        "wait.sh",
        "echo started; until [ -e go ]; do sleep 0.05; done; exit 3",
    );
    let handle = server.connect().await;
    let (mut reader, writer) = handle.channel_open_session().await.unwrap().split();
    writer.exec(true, "./wait.sh").await.unwrap();
    read_until(&mut reader, "started").await;

    within(
        "the unused input",
        writer.data_bytes(vec![b'x'; 2 * MORE_THAN_A_WINDOW]),
    )
    .await
    .unwrap();
    assert_eq!(run(&handle, "echo hello").await, (Some(0), 6));

    std::fs::write(server.home().join("go"), "").unwrap();
    let status = within("the command", async {
        loop {
            match reader.wait().await {
                Some(ChannelMsg::ExitStatus { exit_status }) => break Some(exit_status),
                Some(_) => {}
                None => break None,
            }
        }
    })
    .await;
    assert_eq!(status, Some(3));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_can_print_more_than_a_window() {
    let server = TestServer::start().await;
    let handle = server.connect().await;
    assert_eq!(
        run(&handle, "head -c 40000000 /dev/zero").await,
        (Some(0), 40_000_000)
    );
}

/// A command that prints does not go on after its client has left.
#[tokio::test(flavor = "multi_thread")]
async fn a_printing_command_ends_with_its_channel_and_connection() {
    let server = TestServer::start().await;
    server.script(
        "print.sh",
        "echo $$ >$1; echo started; while echo more; do sleep 0.05; done",
    );
    for (name, closes_channel) in [("closed", true), ("gone", false)] {
        let handle = server.connect().await;
        let (mut reader, writer) = handle.channel_open_session().await.unwrap().split();
        let command = format!("./print.sh {name}");
        writer.exec(true, command).await.unwrap();
        read_until(&mut reader, "started").await;
        let pid = std::fs::read_to_string(server.home().join(name)).unwrap();
        let pid = nix::unistd::Pid::from_raw(pid.trim().parse().unwrap());
        if closes_channel {
            writer.close().await.unwrap();
        } else {
            handle
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await
                .unwrap();
        }
        within(&format!("the command ({name})"), async {
            while nix::sys::signal::kill(pid, None).is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }
}

/// Data for a request that was refused is dropped.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_request_blocks_no_input() {
    let server = TestServer::start().await;
    let handle = server.connect().await;
    let (mut reader, writer) = handle.channel_open_session().await.unwrap().split();
    writer.request_subsystem(true, "unknown").await.unwrap();
    within("the refusal", async {
        while !matches!(reader.wait().await.unwrap(), ChannelMsg::Failure) {}
    })
    .await;
    within(
        "the unused input",
        writer.data_bytes(vec![b'x'; 2 * MORE_THAN_A_WINDOW]),
    )
    .await
    .unwrap();
    assert_eq!(run(&handle, "echo hello").await, (Some(0), 6));
}

/// At most 1024 channels are open at once. More are refused, and the
/// connection goes on.
#[tokio::test(flavor = "multi_thread")]
async fn the_number_of_channels_is_limited() {
    let server = TestServer::start().await;
    let handle = server.connect().await;
    let mut channels = Vec::new();
    within("the opens", async {
        for _ in 0..1024 {
            channels.push(handle.channel_open_session().await.unwrap());
        }
        let refused = handle.channel_open_session().await;
        assert!(
            matches!(
                refused,
                Err(russh::Error::ChannelOpenFailure(
                    russh::ChannelOpenFailure::ResourceShortage
                ))
            ),
            "{refused:?}"
        );
    })
    .await;
    let channel = channels.pop().unwrap();
    channel.exec(true, "echo hello").await.unwrap();
    assert_eq!(within("a command", finish(channel)).await, (Some(0), 6));
    assert_eq!(run(&handle, "echo hello").await, (Some(0), 6));
}

/// `scp` in both protocols, up and down, ends with status 0 and equal files.
#[tokio::test(flavor = "multi_thread")]
async fn scp_transfers_end_with_status_0() {
    if !Path::new("/usr/bin/scp").exists() {
        eprintln!("skipped: there is no /usr/bin/scp");
        return;
    }
    let server = TestServer::start().await;
    let mut failures = Vec::new();
    for (name, size) in [("small", 10), ("empty", 0), ("large", 40_000_000)] {
        let content: Vec<u8> = (0..size).map(|index: u32| (index / 7) as u8).collect();
        let local = server.directory.path().join(name);
        std::fs::write(&local, &content).unwrap();
        for option in ["-O", "-s"] {
            let remote = server.home().join(format!("{name}{option}"));
            let target = format!("{{host}}:{}", remote.display());
            let back = format!("{name}{option}.back");
            for (file, args) in [
                (&remote, [option, name, &target]),
                (
                    &server.directory.path().join(&back),
                    [option, &target, &back],
                ),
            ] {
                let output = server.scp(&args).await;
                let complete = std::fs::read(file).is_ok_and(|read| read == content);
                if !output.status.success() || !complete {
                    failures.push(format!(
                        "{args:?}: {}, complete: {complete}, {}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr)
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Forwards one connection and keeps the number of bytes from the server.
async fn counting_proxy(server: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    tokio::spawn({
        let count = Arc::clone(&count);
        async move {
            let (client, _) = listener.accept().await.unwrap();
            let (mut client_read, mut client_write) = client.into_split();
            let (mut server_read, mut server_write) =
                TcpStream::connect(server).await.unwrap().into_split();
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut client_read, &mut server_write).await;
            });
            let mut buffer = vec![0; 65536];
            while let Ok(read @ 1..) = server_read.read(&mut buffer).await {
                count.fetch_add(read, Ordering::SeqCst);
                if client_write.write_all(&buffer[..read]).await.is_err() {
                    break;
                }
            }
        }
    });
    (address, count)
}

/// Before the login, a client gets a short answer to a request for new keys,
/// and not the list of algorithms that starts an exchange.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_cannot_start_a_key_exchange_before_its_login() {
    let server = TestServer::start().await;
    let (address, received) = counting_proxy(server.address).await;
    let client = Client::default();
    let mut handle = client::connect(Arc::default(), address, client.clone())
        .await
        .unwrap();
    // Everything that belongs to the first exchange arrives before the answer.
    let login = handle.authenticate_none(USER).await.unwrap();
    assert!(!login.success());
    let before = received.load(Ordering::SeqCst);
    handle.rekey_soon().await.unwrap();
    within("the answer", async {
        while received.load(Ordering::SeqCst) == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let answer = received.load(Ordering::SeqCst) - before;
    assert!(answer < 200, "the answer has {answer} bytes");
    assert_eq!(client.exchanges.load(Ordering::SeqCst), 1);
    // The server is still there for others.
    server.connect().await;
}

/// After a login, new keys are negotiated and the session goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_can_start_a_key_exchange_after_its_login() {
    let server = TestServer::start().await;
    let client = Client::default();
    let mut handle = client::connect(Arc::default(), server.address, client.clone())
        .await
        .unwrap();
    let login = handle.authenticate_password(USER, PASSWORD).await.unwrap();
    assert!(login.success());
    handle.rekey_soon().await.unwrap();
    assert_eq!(run(&handle, "echo hello").await, (Some(0), 6));
    assert_eq!(client.exchanges.load(Ordering::SeqCst), 2);
}

/// Connections that use up the file descriptors do not end the program.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_survives_a_lack_of_file_descriptors() {
    let directory = tempfile::tempdir().unwrap();
    let key = directory.path().join("host");
    let host = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    write_private(
        &key,
        host.to_openssh(Default::default()).unwrap().as_bytes(),
    );
    let config = directory.path().join("config.yaml");
    let content = format!("server:\n  host_keys: [\"{}\"]\n", key.display());
    write_private(&config, content.as_bytes());
    let address = free_address();
    let mut server = tokio::process::Command::new("/bin/sh")
        .args(["-c", "ulimit -n 40 && exec \"$@\"", "sh"])
        .arg(env!("CARGO_BIN_EXE_bssh-server"))
        .arg("-c")
        .arg(&config)
        .args(["-b", "127.0.0.1", "-p", &address.port().to_string(), "-k"])
        .arg(&key)
        .env_clear()
        .env("HOME", directory.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut stderr = server.stderr.take().unwrap();
    tokio::spawn({
        let log = Arc::clone(&log);
        async move {
            let mut buffer = [0; 4096];
            while let Ok(read @ 1..) = stderr.read(&mut buffer).await {
                log.lock().unwrap().extend_from_slice(&buffer[..read]);
            }
        }
    });
    let shown = || String::from_utf8_lossy(&log.lock().unwrap()).into_owned();

    /// Whether the server sends its version in time.
    async fn greets(address: SocketAddr, patience: Duration) -> Option<TcpStream> {
        let mut stream = TcpStream::connect(address).await.ok()?;
        let mut greeting = [0; 4];
        timeout(patience, stream.read_exact(&mut greeting))
            .await
            .ok()?
            .ok()?;
        (&greeting == b"SSH-").then_some(stream)
    }
    let first = within("the start of the server", async {
        loop {
            assert!(server.try_wait().unwrap().is_none(), "{}", shown());
            if let Some(stream) = greets(address, LIMIT).await {
                break stream;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    // The limit leaves room for fewer than this number of connections.
    let mut streams = vec![first];
    for _ in 0..60 {
        if let Ok(stream) = TcpStream::connect(address).await {
            streams.push(stream);
        }
    }
    within("the error of accept()", async {
        while !shown().contains("accept() failed") && server.try_wait().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(server.try_wait().unwrap().is_none(), "{}", shown());

    drop(streams);
    within("a new connection", async {
        while greets(address, Duration::from_secs(5)).await.is_none() {
            assert!(server.try_wait().unwrap().is_none(), "{}", shown());
        }
    })
    .await;
    server.kill().await.unwrap();
}
