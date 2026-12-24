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

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bssh::server::auth::hash_password;
use bssh::server::config::UserDefinition;
use bssh::server::exec::ExecConfig;
use bssh::server::{ServerConfig, ServerConfigBuilder};
use russh::client::{self, AuthResult, Msg};
use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, ChannelReadHalf, MethodKind};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

#[path = "common/always_reading.rs"]
mod always_reading;
#[path = "common/own_server.rs"]
mod own_server;
#[path = "common/unused_port.rs"]
mod unused_port;
use always_reading::always_reading;
use unused_port::unused_port;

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

/// The memory allocator of the system, which also counts.
struct CountingAllocator(AtomicUsize);

#[global_allocator]
static MEMORY: CountingAllocator = CountingAllocator(AtomicUsize::new(0));

impl CountingAllocator {
    /// The number of bytes that are allocated.
    fn in_use(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

// SAFETY: all of the work is left to the allocator of the system.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.0.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        self.0.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(memory, layout) }
    }
}

/// A server with one user, whose home is a temporary directory.
struct TestServer {
    directory: tempfile::TempDir,
    address: SocketAddr,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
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

impl TestServer {
    async fn start() -> Self {
        Self::start_with(|config| config).await
    }

    async fn start_with(change: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder) -> Self {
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
            }]);
        let config = change(config).build();
        let (address, task) = own_server::start(config).await;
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
        self.connect_with(client::Config::default()).await
    }

    async fn connect_with(&self, config: client::Config) -> client::Handle<Client> {
        // For the tests that send a lot in both directions.
        let address = always_reading(self.address).await;
        let mut handle = client::connect(Arc::new(config), address, Client::default())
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

/// Wait until a program has ended and the server has noticed it.
async fn wait_for_end(pid: i32, what: &str) {
    let pid = nix::unistd::Pid::from_raw(pid);
    within(&format!("the wait for the end of {what}"), async {
        while nix::sys::signal::kill(pid, None).is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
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
    wait_for_end(pid.trim().parse().unwrap(), "the shell").await;
    input.abort();
    assert_eq!(run(&handle, "echo hello").await, (Some(0), 6));
}

/// Run a shell without a terminal, like `ssh -T host < input`. Returns its
/// status, output and errors.
async fn run_script(
    handle: &client::Handle<Client>,
    input: impl Into<bytes::Bytes>,
) -> (Option<u32>, Vec<u8>, String) {
    run_script_with_data(handle, input, Vec::new()).await
}

/// Send `data` once `input` has printed something. Shells such as dash read
/// their input in blocks, and would take the data of a program for commands.
async fn run_script_with_data(
    handle: &client::Handle<Client>,
    input: impl Into<bytes::Bytes>,
    data: Vec<u8>,
) -> (Option<u32>, Vec<u8>, String) {
    let channel = handle.channel_open_session().await.unwrap();
    channel.request_shell(true).await.unwrap();
    let (mut reader, writer) = channel.split();
    let input = input.into();
    let prints = tokio::sync::Notify::new();
    let write = async {
        // The shell may end before it has read everything.
        let _ = writer.data_bytes(input).await;
        if !data.is_empty() {
            prints.notified().await;
            let _ = writer.data_bytes(data).await;
        }
        let _ = writer.eof().await;
        std::future::pending::<()>().await;
    };
    let read = async {
        let (mut status, mut output, mut errors) = (None, Vec::new(), Vec::new());
        while let Some(message) = reader.wait().await {
            match message {
                ChannelMsg::Data { data } => {
                    output.extend_from_slice(&data);
                    prints.notify_one();
                }
                ChannelMsg::ExtendedData { data, ext: 1 } => errors.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                _ => {}
            }
        }
        (
            status,
            output,
            String::from_utf8_lossy(&errors).into_owned(),
        )
    };
    within("the shell", async {
        tokio::select! {
            result = read => result,
            () = write => unreachable!(),
        }
    })
    .await
}

/// Without a request for a terminal, the output is what the programs print, and
/// apart from their errors. The end of the input is the end of the shell.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_without_a_terminal_has_pipes() {
    let server = TestServer::start().await;
    let handle = server.connect().await;
    let script = "echo out; echo err >&2; [ -t 0 ] || [ -t 2 ] || echo pipes; \
                  basename \"$PWD\"; (exit 5)\n";
    let (status, output, errors) = run_script(&handle, script).await;
    assert_eq!(String::from_utf8_lossy(&output), "out\npipes\nhome\n");
    assert_eq!(errors, "err\n");
    assert_eq!(status, Some(5));
}

/// Every byte passes unchanged in both directions, also those that control a
/// terminal, and the input arrives while the output is on its way.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_without_a_terminal_passes_binary_data() {
    let server = TestServer::start().await;
    let handle = server.connect().await;
    let content: Vec<u8> = (0..2 * MORE_THAN_A_WINDOW)
        .map(|index| (index ^ (index >> 8)) as u8)
        .collect();
    let script = "echo ready; exec cat\n";
    let (status, output, errors) = run_script_with_data(&handle, script, content.clone()).await;
    assert_eq!(errors, "");
    assert_eq!(status, Some(0));
    assert!(
        output.strip_prefix(b"ready\n") == Some(&content[..]),
        "{} bytes",
        output.len()
    );
}

/// A shell that ends early does not wait for its input, and a program that
/// closes its input goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_without_a_terminal_may_leave_input() {
    let server = TestServer::start().await;
    let handle = server.connect().await;
    for (script, expected, end) in [
        ("exit 3\n", "", 3),
        ("exec <&-; sleep 0.2; echo hello; exit 0\n", "hello\n", 0),
    ] {
        let mut input = script.as_bytes().to_vec();
        input.resize(2 * MORE_THAN_A_WINDOW, b'\n');
        let (status, output, _) = run_script(&handle, input).await;
        assert_eq!(String::from_utf8_lossy(&output), expected, "{script}");
        assert_eq!(status, Some(end), "{script}");
    }
}

/// The shell gets the end of its input when its client leaves without one.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_without_a_terminal_ends_with_its_channel() {
    let server = TestServer::start().await;
    let handle = server.connect().await;
    let (mut reader, writer) = handle.channel_open_session().await.unwrap().split();
    writer.request_shell(true).await.unwrap();
    writer.data_bytes(&b"echo $$\n"[..]).await.unwrap();
    let pid = within("the process ID", async {
        loop {
            if let ChannelMsg::Data { data } = reader.wait().await.unwrap() {
                break String::from_utf8_lossy(&data).trim().parse().unwrap();
            }
        }
    })
    .await;
    writer.close().await.unwrap();
    wait_for_end(pid, "the shell").await;
}

/// The pseudo-terminals that this process, and so the server, has open.
fn open_terminals() -> usize {
    let is_master = |fd: &i32| {
        // SAFETY: ptsname() takes any number, and no other thread calls it now.
        !unsafe { nix::libc::ptsname(*fd) }.is_null()
    };
    (0..1024).filter(is_master).count()
}

/// A finished shell leaves nothing behind on a connection that goes on.
#[test]
fn a_finished_shell_closes_its_terminal() {
    // In a process of its own, because the other tests have terminals as well.
    const VARIABLE: &str = "BSSH_TEST_TERMINALS";
    if std::env::var_os(VARIABLE).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "a_finished_shell_closes_its_terminal"])
            .env(VARIABLE, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let server = TestServer::start().await;
        let handle = server.connect().await;
        assert_eq!(open_terminals(), 0);
        for _ in 0..5 {
            let channel = open_shell(&handle).await;
            channel.data_bytes(&b"exit 4\n"[..]).await.unwrap();
            let (status, _) = within("the shell", finish(channel)).await;
            assert_eq!(status, Some(4));
        }
        within("the end of the terminals", async {
            while open_terminals() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        // The connection is still there.
        assert_eq!(run(&handle, "echo hello").await, (Some(0), 6));
    });
}

/// A client that does not read the output of some programs still gets that of
/// the others, and later the rest of the first ones.
#[tokio::test(flavor = "multi_thread")]
async fn unread_output_blocks_no_other_channel() {
    const SIZE: usize = 3_000_000;
    let server = TestServer::start().await;
    std::fs::write(server.home().join("large"), vec![b'x'; SIZE]).unwrap();
    let mut config = client::Config::default();
    config.window_size = 64 * 1024;
    let handle = server.connect_with(config).await;

    // Nobody reads these channels yet, so they soon have no more room.
    let command = handle.channel_open_session().await.unwrap();
    command.exec(true, "cat large").await.unwrap();
    let copy = handle.channel_open_session().await.unwrap();
    copy.exec(true, "scp -f large").await.unwrap();
    copy.data_bytes(&b"\0\0\0"[..]).await.unwrap();
    let script = handle.channel_open_session().await.unwrap();
    script.request_shell(true).await.unwrap();
    script.data_bytes(&b"exec cat large\n"[..]).await.unwrap();
    let shell = open_shell(&handle).await;
    shell
        .data_bytes(&b"stty -echo; PS1=; exec cat large\n"[..])
        .await
        .unwrap();
    for _ in 0..20 {
        assert_eq!(run(&handle, "echo hello").await, (Some(0), 6));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert_eq!(
        within("the command", finish(command)).await,
        (Some(0), SIZE)
    );
    let header = format!("C0644 {SIZE} large\n").len();
    assert_eq!(
        within("scp", finish(copy)).await,
        (Some(0), header + SIZE + 1)
    );
    assert_eq!(within("the script", finish(script)).await, (Some(0), SIZE));
    // With what the shell shows before.
    let (status, count) = within("the shell", finish(shell)).await;
    assert_eq!(status, Some(0));
    assert!(count >= SIZE, "{count} bytes");
}

/// The time limit of a command also holds for a client that does not read.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_ends_after_its_time_without_a_reader() {
    let limit = ExecConfig::new().with_timeout_secs(1);
    let server = TestServer::start_with(|config| config.exec(limit)).await;
    server.script("print.sh", "echo $$ >pid; exec yes");
    let handle = server.connect().await;
    let channel = handle.channel_open_session().await.unwrap();
    channel.exec(true, "./print.sh").await.unwrap();
    let pid = within("the process ID", async {
        loop {
            let pid = std::fs::read_to_string(server.home().join("pid"));
            if let Some(pid) = pid.ok().and_then(|pid| pid.trim().parse().ok()) {
                break pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    wait_for_end(pid, "the command").await;
    // Everything that had room arrives, and then the status.
    let (status, _) = within("the channel", finish(channel)).await;
    assert_eq!(status, Some(124));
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

/// The input of a command that does not read waits in the client. It blocks no
/// other channel, and the command can end.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_that_reads_nothing_blocks_no_other_channel() {
    let server = TestServer::start().await;
    server.script(
        "wait.sh",
        "echo started; until [ -e go ]; do sleep 0.05; done; exit 3",
    );
    let handle = server.connect().await;
    let (mut reader, writer) = handle.channel_open_session().await.unwrap().split();
    writer.exec(true, "./wait.sh").await.unwrap();
    read_until(&mut reader, "started").await;

    let input = vec![b'x'; 2 * MORE_THAN_A_WINDOW];
    let sent = tokio::spawn(async move { writer.data_bytes(input).await });
    assert_eq!(run(&handle, "echo hello").await, (Some(0), 6));
    assert!(!sent.is_finished());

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
    // This client goes on waiting for the window of the closed channel.
    sent.abort();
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
        if closes_channel {
            writer.close().await.unwrap();
        } else {
            handle
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await
                .unwrap();
        }
        wait_for_end(pid.trim().parse().unwrap(), name).await;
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

    // The channel can still run a program, which gets the input from then on.
    writer.exec(true, "cat").await.unwrap();
    within("the start", async {
        while !matches!(reader.wait().await.unwrap(), ChannelMsg::Success) {}
    })
    .await;
    writer.data_bytes(&b"hello\n"[..]).await.unwrap();
    writer.eof().await.unwrap();
    let mut output = Vec::new();
    within("the command after the refusal", async {
        while let Some(message) = reader.wait().await {
            if let ChannelMsg::Data { data } = message {
                output.extend_from_slice(&data);
            }
        }
    })
    .await;
    assert_eq!(output, b"hello\n");
}

/// Data that arrived before a command without input is freed with the start of
/// the command, and not kept until the end of the connection.
#[test]
fn unused_input_takes_no_memory() {
    // In a process of its own, because the other tests use memory as well.
    const VARIABLE: &str = "BSSH_TEST_MEMORY";
    if std::env::var_os(VARIABLE).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "unused_input_takes_no_memory", "--nocapture"])
            .env(VARIABLE, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    const ROUNDS: usize = 8;
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let server = TestServer::start().await;
        let handle = server.connect().await;
        for round in 0..ROUNDS {
            let channel = handle.channel_open_session().await.unwrap();
            // Less than a window.
            let input = vec![b'x'; 8_000_000];
            within("the input", channel.data_bytes(input))
                .await
                .unwrap();
            channel.exec(true, "echo hello").await.unwrap();
            assert_eq!(within("echo", finish(channel)).await, (Some(0), 6));
            // The session reads the end of the channel a bit later than the client.
            within(&format!("the memory of round {round}"), async {
                while MEMORY.in_use() > 2 * 8_000_000 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
        }
    });
}

/// Channels count for the limit also if they run nothing yet. More are refused,
/// and the connection goes on.
#[tokio::test(flavor = "multi_thread")]
async fn the_number_of_channels_is_limited() {
    let server = TestServer::start().await;
    let handle = server.connect().await;
    let mut channels = Vec::new();
    within("the opens", async {
        for _ in 0..10 {
            channels.push(handle.channel_open_session().await.unwrap());
        }
        let refused = handle.channel_open_session().await;
        assert!(
            matches!(
                refused,
                Err(russh::Error::ChannelOpenFailure(
                    russh::ChannelOpenFailure::ConnectFailed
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

/// Start `scp -t` in the home, and return what the client gets for `input`.
async fn upload(
    handle: &client::Handle<Client>,
    arguments: &str,
    input: Vec<u8>,
) -> (Option<u32>, Vec<u8>) {
    within("the upload", async {
        let (mut reader, writer) = handle.channel_open_session().await.unwrap().split();
        writer.exec(true, format!("scp {arguments}")).await.unwrap();
        // The answers are read later, because they are few.
        writer.data_bytes(input).await.unwrap();
        writer.eof().await.unwrap();
        let (mut status, mut answers) = (None, Vec::new());
        while let Some(message) = reader.wait().await {
            match message {
                ChannelMsg::Data { data } => answers.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                _ => {}
            }
        }
        (status, answers)
    })
    .await
}

/// A client need not wait for the answers, so the server gets many small files
/// at once.
#[tokio::test(flavor = "multi_thread")]
async fn scp_takes_many_files_at_once() {
    const COUNT: usize = 2_000;
    let server = TestServer::start().await;
    let handle = server.connect().await;
    let mut input = b"D0755 0 many\n".to_vec();
    for index in 0..COUNT {
        input.extend_from_slice(format!("C0644 3 {index}\nabc\0").as_bytes());
    }
    input.extend_from_slice(b"E\nC0644 2000000 large\n");
    input.resize(input.len() + 2_000_000, b'y');
    input.push(0);
    let (status, answers) = upload(&handle, "-r -t .", input).await;
    assert_eq!(answers, vec![0; 1 + 1 + 2 * COUNT + 1 + 2]);
    assert_eq!(status, Some(0));
    let directory = server.home().join("many");
    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), COUNT);
    for name in ["0", "1999"] {
        assert_eq!(std::fs::read(directory.join(name)).unwrap(), b"abc");
    }
    let large = std::fs::read(server.home().join("large")).unwrap();
    assert!(large == vec![b'y'; 2_000_000], "{} bytes", large.len());
}

/// After a file that the client could not read, the others still arrive, and the
/// status tells that something is missing.
#[tokio::test(flavor = "multi_thread")]
async fn scp_goes_on_after_a_file_that_the_client_cannot_read() {
    let server = TestServer::start().await;
    let handle = server.connect().await;
    let input = b"C0644 3 bad\n\0\0\0\x01cannot read\nC0644 3 good\nabc\0";
    let (status, answers) = upload(&handle, "-t .", input.to_vec()).await;
    assert_eq!(answers, vec![0; 5]);
    assert_eq!(status, Some(1));
    assert_eq!(std::fs::read(server.home().join("good")).unwrap(), b"abc");

    let input = b"\x01no such file\nC0644 3 next\nabc\0";
    let (status, answers) = upload(&handle, "-t .", input.to_vec()).await;
    assert_eq!(answers, vec![0; 3]);
    assert_eq!(status, Some(1));
    assert_eq!(std::fs::read(server.home().join("next")).unwrap(), b"abc");

    for input in [&b"C0644 3 bad\nabc\x02lost\n"[..], b"\x02lost\n"] {
        let (status, _) = upload(&handle, "-t .", input.to_vec()).await;
        assert_eq!(status, Some(1));
    }
}

/// A name with a line break is one name for the client, as with OpenSSH.
#[tokio::test(flavor = "multi_thread")]
async fn scp_sends_names_with_line_breaks() {
    let server = TestServer::start().await;
    let directory = server.home().join("names");
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(directory.join("a\nC0644 0 b"), "abc").unwrap();
    let handle = server.connect().await;
    let (status, records) = upload(&handle, "-r -f names", vec![0; 6]).await;
    let records = String::from_utf8(records).unwrap();
    assert_eq!(status, Some(0), "{records:?}");
    assert!(
        records.contains(" 3 a\\^JC0644 0 b\nabc\0E\n"),
        "{records:?}"
    );
}

/// With a root, links that lead out of it are not followed, also if nothing is
/// there yet.
#[tokio::test(flavor = "multi_thread")]
async fn scp_and_sftp_stay_inside_their_root() {
    use std::os::unix::fs::symlink;

    let base = tempfile::tempdir().unwrap();
    let (root, other) = (base.path().join("root"), base.path().join("other"));
    std::fs::create_dir_all(root.join("dir")).unwrap();
    std::fs::create_dir(&other).unwrap();
    std::fs::write(other.join("file"), "secret").unwrap();
    symlink(&other, root.join("dir/link")).unwrap();
    symlink(other.join("new"), root.join("dir/new")).unwrap();
    symlink(other.join("file"), root.join("dir/file")).unwrap();
    symlink("target", root.join("dir/inside")).unwrap();
    let configured_root = root.clone();
    let server = TestServer::start_with(|config| {
        config
            .scp_root(Some(configured_root.clone()))
            .sftp_root(Some(configured_root))
    })
    .await;
    let handle = server.connect().await;

    for name in ["link", "new", "file"] {
        for (arguments, header) in [
            ("-t dir".to_string(), format!("C0644 3 {name}\nabc\0")),
            (format!("-t dir/{name}"), "C0644 3 name\nabc\0".to_string()),
            (
                "-r -t dir".to_string(),
                format!("D0755 0 {name}\nC0644 3 new\nabc\0E\n"),
            ),
        ] {
            let (status, answers) = upload(&handle, &arguments, header.into_bytes()).await;
            assert_eq!(status, Some(1), "{arguments} {name}: {answers:?}");
        }
    }
    let (status, _) = upload(&handle, "-t dir", b"C0644 3 inside\nabc\0".to_vec()).await;
    assert_eq!(status, Some(0));
    assert_eq!(std::fs::read(root.join("dir/target")).unwrap(), b"abc");

    let channel = handle.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    let sftp = russh_sftp::client::SftpSession::new(channel.into_stream())
        .await
        .unwrap();
    // These links are made with the server itself. The target comes first, as
    // OpenSSH sends it.
    sftp.symlink("/", "/dir/top").await.unwrap();
    let _ = sftp.symlink("dir/top/../other", "/out").await;
    sftp.symlink("/out/new", "/twice").await.unwrap();
    for name in [
        "dir/link/new",
        "dir/new",
        "dir/file",
        "out/new",
        "out/file",
        "twice",
    ] {
        assert!(sftp.create(name).await.is_err(), "{name}");
        assert!(sftp.metadata(name).await.is_err(), "{name}");
    }
    sftp.create("dir/inside").await.unwrap();

    // Requests for a link itself do not follow it.
    assert_eq!(sftp.read_link("dir/top").await.unwrap(), "/");
    let target = sftp.read_link("dir/link").await.unwrap();
    assert_eq!(target, "[target outside root]");
    sftp.rename("dir/file", "dir/renamed").await.unwrap();
    for name in ["dir/link", "dir/new", "dir/renamed"] {
        let metadata = sftp.symlink_metadata(name).await.unwrap();
        assert!(metadata.is_symlink(), "{name}");
        sftp.remove_file(name).await.unwrap();
    }

    let names: Vec<_> = std::fs::read_dir(&other).unwrap().collect();
    assert_eq!(names.len(), 1, "{names:?}");
    assert_eq!(std::fs::read(other.join("file")).unwrap(), b"secret");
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

async fn connect_without_login(server: &TestServer) -> client::Handle<Client> {
    let config = Arc::new(client::Config::default());
    let handle = client::connect(config, server.address, Client::default()).await;
    handle.unwrap()
}

/// After a failed attempt, the server still names the method, so that clients
/// go on with another key or ask again for the password.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_attempt_can_log_in() {
    fn assert_remains(login: &AuthResult, method: MethodKind) {
        if let AuthResult::Failure {
            remaining_methods, ..
        } = login
        {
            assert!(remaining_methods.contains(&method), "{login:?}");
        }
    }
    let server = TestServer::start().await;
    let mut handle = connect_without_login(&server).await;
    for (password, is_right) in [("wrong", false), (PASSWORD, true)] {
        let login = handle.authenticate_password(USER, password).await.unwrap();
        assert_eq!(login.success(), is_right, "{login:?}");
        assert_remains(&login, MethodKind::Password);
    }

    let right_key = PrivateKey::read_openssh_file(server.directory.path().join("id")).unwrap();
    let wrong_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let mut handle = connect_without_login(&server).await;
    for (key, is_right) in [(wrong_key, false), (right_key, true)] {
        let key = PrivateKeyWithHashAlg::new(Arc::new(key), None);
        let login = handle.authenticate_publickey(USER, key).await.unwrap();
        assert_eq!(login.success(), is_right, "{login:?}");
        assert_remains(&login, MethodKind::PublicKey);
    }
}

/// Connections without a login take no place of a session, and there cannot be
/// any number of them. They have no effect on a connection with a login.
#[tokio::test(flavor = "multi_thread")]
async fn connections_without_a_login_are_limited() {
    /// Of one address.
    const MAX_PENDING: usize = 50;
    let server = TestServer::start_with(|config| config.max_connections(2)).await;
    let first = server.connect().await;

    let mut waiting = Vec::new();
    for _ in 0..3 {
        let mut handle = connect_without_login(&server).await;
        assert!(!handle.authenticate_none(USER).await.unwrap().success());
        waiting.push(handle);
    }
    let second = server.connect().await;

    let mut streams = Vec::new();
    let refused = within("a refused connection", async {
        loop {
            let mut stream = TcpStream::connect(server.address).await.unwrap();
            let mut greeting = [0; 4];
            stream.read_exact(&mut greeting).await.unwrap();
            if greeting != *b"SSH-" {
                let mut text = greeting.to_vec();
                stream.read_to_end(&mut text).await.unwrap();
                break String::from_utf8(text).unwrap();
            }
            streams.push(stream);
        }
    })
    .await;
    assert_eq!(refused, "Too many connections without a login\r\n");
    assert_eq!(waiting.len() + streams.len(), MAX_PENDING);
    for handle in [&first, &second] {
        assert_eq!(run(handle, "echo hello").await, (Some(0), 6));
    }

    drop((second, waiting, streams));
    within("the end of the connections", async {
        loop {
            let config = Arc::new(client::Config::default());
            if let Ok(mut handle) = client::connect(config, server.address, Client::default()).await
                && let Ok(login) = handle.authenticate_password(USER, PASSWORD).await
                && login.success()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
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
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_port()));
    let mut server = tokio::process::Command::new("/bin/sh")
        .args(["-c", "ulimit -n 40 && exec \"$@\"", "sh"])
        .arg(env!("CARGO_BIN_EXE_bssh-server"))
        .arg("-c")
        .arg(&config)
        .args(["-v", "-b", "127.0.0.1", "-p"])
        .arg(address.port().to_string())
        .arg("-k")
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
            if shown().contains("SSH server listening")
                && let Some(stream) = greets(address, LIMIT).await
            {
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
    within("the refusal", async {
        while !shown().contains("Refusing connections") && server.try_wait().unwrap().is_none() {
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

/// The tests take another port then, and do not talk to the other server.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_on_a_port_in_use_is_not_the_one_that_answers() {
    let first = TestServer::start().await;
    let host_key = first.directory.path().join("other");
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let key = key.to_openssh(Default::default()).unwrap();
    write_private(&host_key, key.as_bytes());
    let config = ServerConfig::builder()
        .host_key(host_key)
        .authorized_keys_dir(first.directory.path().join("keys"))
        .build();
    let port = first.address.port();
    assert!(own_server::start_on(port, config).await.is_none());
}
