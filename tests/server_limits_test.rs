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

//! How many connections and sessions bssh-server has at a time, by its settings
//! and by what the system has for it.

#![cfg(unix)]

use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bssh::ssh::control::{
    CONTROL_PROTOCOL_VERSION, ControlMessage, ControlOperation, ControlRequest,
    ControlResponseKind, SessionOpenRequest, connect_control_socket, read_control_message,
    write_control_message,
};
use bssh::ssh::{SessionPolicy, SessionRequest};
use nix::libc;
use russh::client::{self, Msg};
use russh::{Channel, ChannelMsg, ChannelOpenFailure};
use serde_json::json;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

#[allow(dead_code)]
#[path = "common/bssh_server.rs"]
mod bssh_server;
#[path = "common/unused_port.rs"]
mod unused_port;
use bssh_server::{
    AnyKey, Client, Files, LIMIT, Running, Server, USER, connect, connect_over, has_openssh, run,
};

/// What a refused client gets.
const NO_RESOURCES: &str = "The server has no resources left\r\n";

async fn within<T>(future: impl Future<Output = T>) -> T {
    timeout(LIMIT, future).await.expect("it takes too long")
}

/// Connect without a login, and return the first line of the server.
async fn greet(server: &Server) -> (BufReader<TcpStream>, String) {
    let stream = TcpStream::connect(server.address).await.unwrap();
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    within(stream.read_line(&mut line)).await.unwrap();
    (stream, line)
}

/// Run `command`, and return its status and outputs.
async fn exec(client: &Client, command: &str) -> (Option<u32>, String) {
    let mut channel = client.channel_open_session().await.unwrap();
    channel.exec(true, command).await.unwrap();
    let (mut status, mut output) = (None, Vec::new());
    while let Some(message) = within(channel.wait()).await {
        match message {
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                output.extend_from_slice(&data);
            }
            ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
            _ => {}
        }
    }
    (status, String::from_utf8(output).unwrap())
}

/// Commands get no input, but a shell does.
const START_CAT: &[u8] = b"echo in\nexec cat\n";

/// A program that repeats its input, or the reason why there is none.
async fn start_cat(client: &Client) -> Result<Channel<Msg>, String> {
    let mut channel = client.channel_open_session().await.unwrap();
    channel.request_shell(true).await.unwrap();
    channel.data(START_CAT).await.unwrap();
    loop {
        match within(channel.wait()).await {
            Some(ChannelMsg::Data { data }) if *data == *b"in\n" => return Ok(channel),
            Some(ChannelMsg::ExtendedData { data, .. }) => {
                return Err(String::from_utf8(data.to_vec()).unwrap());
            }
            Some(_) => {}
            None => return Err("no message".to_string()),
        }
    }
}

/// The program still repeats its input.
async fn assert_runs(cat: &mut Channel<Msg>, text: &str) {
    cat.data(text.as_bytes()).await.unwrap();
    let mut output = Vec::new();
    while output.len() < text.len() {
        match within(cat.wait()).await {
            Some(ChannelMsg::Data { data }) => output.extend_from_slice(&data),
            Some(_) => {}
            None => panic!("the program has ended"),
        }
    }
    assert_eq!(output, text.as_bytes());
}

/// Try until the server serves clients again.
async fn wait_for_login(server: &Server) -> Client {
    let start = Instant::now();
    while greet(server).await.1 == NO_RESOURCES {
        assert!(start.elapsed() < LIMIT, "{}", server.log());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    connect(server, USER).await
}

fn count(text: &str, part: &str) -> usize {
    text.matches(part).count()
}

#[track_caller]
fn assert_logins(server: &Server, expected: usize) {
    let is_login = "Authentication successful";
    let log = server.log_until(|log| count(log, is_login) >= expected);
    assert_eq!(count(&log, is_login), expected, "{log}");
}

/// The most files that the server may open: the limit that it is started with,
/// and the one up to which it can raise that.
fn limit_files(command: &mut Command, soft: libc::rlim_t, hard: libc::rlim_t) {
    let limit = libc::rlimit {
        rlim_cur: soft,
        rlim_max: hard,
    };
    // SAFETY: the call is async-signal-safe, and only reads the structure.
    unsafe {
        command.pre_exec(move || match libc::setrlimit(libc::RLIMIT_NOFILE, &limit) {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        });
    }
}

/// Everybody who reaches the port can write to the log, but not much.
#[tokio::test]
async fn clients_without_a_login_write_short_lines_to_the_log() {
    let server = Server::start(json!({}));

    // Methods for the key exchange that the server does not have.
    let methods = "a".repeat(16_000);
    let mut packet = vec![20];
    packet.extend([0; 16]);
    for names in [&*methods, "ssh-ed25519"].into_iter().chain([""; 8]) {
        packet.extend(u32::try_from(names.len()).unwrap().to_be_bytes());
        packet.extend(names.as_bytes());
    }
    packet.extend([0; 5]);
    let padding = 16 - (packet.len() + 5) % 8;
    let length = u32::try_from(packet.len() + 1 + padding).unwrap();
    let (mut stream, _) = greet(&server).await;
    let mut sent = b"SSH-2.0-test\r\n".to_vec();
    sent.extend(length.to_be_bytes());
    sent.push(u8::try_from(padding).unwrap());
    sent.extend(packet);
    sent.resize(sent.len() + padding, 0);
    stream.write_all(&sent).await.unwrap();
    let mut rest = Vec::new();
    // The server closes the connection, maybe before it has read everything.
    let _ = within(stream.read_to_end(&mut rest)).await;

    let config = Arc::new(client::Config::default());
    let connection = client::connect(config, server.address, AnyKey);
    let mut client = within(connection).await.unwrap();
    let user = "b".repeat(100_000);
    let login = client.authenticate_password(user, "password");
    assert!(!within(login).await.unwrap().success());

    let log = server.log_until(|log| log.contains("No common") && log.contains("bbb"));
    let longest = log.lines().map(str::len).max();
    assert!(longest < Some(1500), "{longest:?}");
    let line = log.lines().find(|line| line.contains("No common"));
    assert!(line.unwrap().contains("peer=127.0.0.1:"), "{line:?}");
}

/// Without a place for one more client, nobody is asked for a password in vain,
/// and the reason is shown.
#[test]
fn a_full_server_says_so() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({ "server": { "max_connections": 1 } }));
    let mut first = server.ssh(&["-T"], "");
    first.stdin(Stdio::piped());
    let mut first = Running::start(first);
    let input = first.process.stdin.as_mut().unwrap();
    std::io::Write::write_all(input, b"echo in\n").unwrap();
    first.wait_for("the shell", |first| first.stdout.text().contains("in"));
    let (status, output, errors) = run(server.ssh(&[], "echo in"));
    assert_eq!((status, &*output), (Some(255), ""), "{errors}");
    let reason = "The server has too many connections";
    assert!(errors.contains(reason), "{errors}");
    server.log_with("Session limit reached");
}

/// Many connections at once from one address and of one user, as between the
/// nodes of a cluster, only need higher limits.
#[tokio::test(flavor = "multi_thread")]
async fn the_limits_for_one_address_can_be_raised() {
    const CLIENTS: usize = 130;
    let change = json!({ "security": {
        "max_pending_logins": 200,
        "max_pending_logins_per_address": 200,
    } });
    let server = Arc::new(Server::start(change));
    // None of them logs in.
    let mut streams = Vec::new();
    for _ in 0..CLIENTS {
        let (stream, greeting) = greet(&server).await;
        assert!(greeting.starts_with("SSH-"), "{greeting}\n{}", server.log());
        streams.push(stream);
    }
    // They count until the server has noticed that they are gone. It then closes
    // its side, which these clients wait for.
    for stream in &mut streams {
        stream.get_mut().shutdown().await.unwrap();
    }
    for mut stream in streams {
        let mut rest = Vec::new();
        within(stream.read_to_end(&mut rest)).await.unwrap();
    }

    // All of them are connected before the first one logs in. The server has taken
    // each one that it sends its greeting to, because the system refuses more
    // than some that wait for that.
    let mut streams = Vec::new();
    for _ in 0..CLIENTS {
        let stream = TcpStream::connect(server.address).await.unwrap();
        within(stream.peek(&mut [0])).await.unwrap();
        streams.push(stream);
    }
    let mut logins = JoinSet::new();
    for stream in streams {
        let server = Arc::clone(&server);
        logins.spawn(async move { [connect_over(stream, &server, USER).await] });
    }
    let clients = tokio::time::timeout(LIMIT, logins.join_all());
    assert_eq!(clients.await.unwrap().len(), CLIENTS);
}

/// As with OpenSSH, only connections without a login have a limit, and a user can
/// have any number of the others.
#[tokio::test(flavor = "multi_thread")]
async fn a_user_can_have_many_connections() {
    /// More than the limits of all connections and of each user ever were.
    const CLIENTS: usize = 150;
    let server = Arc::new(Server::start(json!({})));
    // Below the limit of those without a login.
    let waiting = Arc::new(Semaphore::new(30));
    let mut logins = JoinSet::new();
    for _ in 0..CLIENTS {
        let (server, waiting) = (Arc::clone(&server), Arc::clone(&waiting));
        logins.spawn(async move {
            let _place = waiting.acquire().await.unwrap();
            [connect(&server, USER).await]
        });
    }
    let clients = within(logins.join_all()).await;
    let clients: Vec<Client> = clients.into_iter().flatten().collect();
    assert_eq!(clients.len(), CLIENTS);
    for client in &clients {
        assert!(!client.is_closed());
    }
    for client in clients.iter().step_by(10) {
        assert_eq!(exec(client, "echo in").await, (Some(0), "in\n".into()));
    }
}

/// Nobody loses a shell without a setting that says so.
#[tokio::test(flavor = "multi_thread")]
async fn an_idle_shell_stays_open_without_a_limit() {
    let without = Server::start(json!({}));
    let with = Server::start(json!({ "security": { "idle_timeout": 2 } }));
    let start_shell = async |server| {
        let client = connect(server, USER).await;
        let channel = client.channel_open_session().await.unwrap();
        let (width, height) = (80, 24);
        channel
            .request_pty(true, "xterm", width, height, 0, 0, &[])
            .await
            .unwrap();
        channel.request_shell(true).await.unwrap();
        (client, channel)
    };
    let (stays, mut channel) = start_shell(&without).await;
    let (ends, _channel) = start_shell(&with).await;
    let start = Instant::now();
    while !ends.is_closed() {
        assert!(start.elapsed() < LIMIT, "{}", with.log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Longer than the other one could.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!stays.is_closed(), "{}", without.log());
    channel.data(&b"exit 7\n"[..]).await.unwrap();
    let mut status = None;
    while let Some(message) = within(channel.wait()).await {
        if let ChannelMsg::ExitStatus { exit_status } = message {
            status = Some(exit_status);
        }
    }
    assert_eq!(status, Some(7));
}

/// The limit is the default of `MaxSessions` of OpenSSH. A refused session has no
/// effect on the others.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_has_ten_sessions_at_most() {
    let server = Server::start(json!({}));
    let client = connect(&server, USER).await;
    let mut cats = Vec::new();
    for _ in 0..10 {
        cats.push(start_cat(&client).await.unwrap());
    }
    for _ in 0..3 {
        let refused = client.channel_open_session().await;
        let error = refused.expect_err("there is one more session");
        let is_as_openssh = matches!(
            error,
            russh::Error::ChannelOpenFailure(ChannelOpenFailure::ConnectFailed)
        );
        assert!(is_as_openssh, "{error}");
    }
    for cat in &mut cats {
        assert_runs(cat, "still here").await;
    }
    let log = server.log_with("Refusing more sessions");
    assert_eq!(count(&log, "Refusing more sessions"), 1, "{log}");

    // Each end makes room for the next one at once.
    cats.pop().unwrap().close().await.unwrap();
    for _ in 0..200 {
        assert_eq!(exec(&client, "true").await, (Some(0), String::new()));
    }
}

/// `ssh` shares one connection for ten sessions, and takes another one for more.
#[test]
fn a_shared_connection_of_openssh_goes_on() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    let directory = tempfile::Builder::new()
        .prefix("mux")
        .tempdir_in("/tmp")
        .unwrap();
    let socket = format!("ControlPath={}", directory.path().join("s").display());
    let master = Running::start(server.ssh(&["-o", &socket, "-M", "-N"], ""));
    let start = Instant::now();
    while !run(server.ssh(&["-o", &socket, "-O", "check"], ""))
        .2
        .contains("Master running")
    {
        assert!(start.elapsed() < LIMIT, "{}", master.shown());
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut cats = Vec::new();
    for _ in 0..10 {
        let mut cat = server.ssh(&["-T", "-o", &socket], "");
        cat.stdin(Stdio::piped());
        let mut cat = Running::start(cat);
        write(&mut cat, START_CAT);
        cat.wait_for("the first line", |cat| cat.stdout.text() == "in\n");
        cats.push(cat);
    }
    assert_logins(&server, 1);

    let (status, output, errors) = run(server.ssh(&["-o", &socket], "echo in"));
    assert_eq!((status, &*output), (Some(0), "in\n"), "{errors}");
    assert!(errors.contains("refused"), "{errors}");
    assert_logins(&server, 2);
    for mut cat in cats {
        write(&mut cat, b"out\n");
        cat.wait_for("the second line", |cat| cat.stdout.text() == "in\nout\n");
        drop(cat.process.stdin.take());
        assert_eq!(cat.finish().status.code(), Some(0));
    }
}

/// The same with `bssh`. The refused session starts nothing twice.
/// The path of a socket has to be short.
fn socket_directory() -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    builder.prefix("mux").tempdir_in("/tmp").unwrap()
}

/// `bssh` with a host `shared`, whose connection has the socket `s` in
/// `directory`.
fn shared_bssh(server: &Server, directory: &Path, arguments: &[&str]) -> Command {
    let files = &server.files;
    let config = format!(
        "Host shared\n HostName 127.0.0.1\n Port {}\n User {USER}\n IdentityFile {}\n \
         IdentitiesOnly yes\n StrictHostKeyChecking no\n UserKnownHostsFile {}\n \
         ControlMaster auto\n ControlPath {}/s\n ControlPersist 600\n \
         PermitLocalCommand yes\n LocalCommand echo ran >>local\n",
        server.address.port(),
        files.text("id"),
        files.text("known_hosts"),
        directory.display(),
    );
    files.write("client", &config);
    let mut command = Command::new(env!("CARGO_BIN_EXE_bssh"));
    command.args(["-F", "client"]).args(arguments);
    files.isolate(&mut command);
    command
}

/// Ask the connection with this socket to run `command`, and return at once.
async fn ask_for_session(socket: &Path, command: &str) -> UnixStream {
    let mut stream = connect_control_socket(socket).await.unwrap();
    let policy = SessionPolicy {
        environment: Vec::new(),
        local_command: None,
        identity_agent: Default::default(),
        forward_agent: false,
        request_pty: false,
        pty_required: false,
        stdin_null: true,
        escape_char: Default::default(),
        request: SessionRequest::Exec(command.into()),
    };
    let hello = ControlOperation::Hello {
        version: CONTROL_PROTOCOL_VERSION,
    };
    let session = SessionOpenRequest::new(policy, None).unwrap();
    for (request_id, operation) in [(1, hello), (2, ControlOperation::OpenSession(session))] {
        let request = ControlRequest {
            request_id,
            operation,
        };
        let request = ControlMessage::Request(request);
        write_control_message(&mut stream, &request).await.unwrap();
        if request_id == 1 {
            read_control_message(&mut stream).await.unwrap();
        }
    }
    stream
}

/// The connection goes on without them, so nothing else would end what they
/// have started, and ten of them would fill the connection.
#[tokio::test]
async fn clients_that_leave_a_shared_connection_free_their_sessions() {
    let server = Server::start(json!({}));
    let script = "while echo tick; do sleep 0.1; done";
    server.files.script("home/tick", script);
    let directory = socket_directory();
    let bssh = |arguments: &[&str]| shared_bssh(&server, directory.path(), arguments);
    let (status, output, errors) = run(bssh(&["shared", "echo in"]));
    assert_eq!((status, &*output), (Some(0), "in\n"), "{errors}");

    let socket = directory.path().join("s");
    for has_output in [false, true] {
        let mut left = 0;
        let start = Instant::now();
        // The last one shows that there is room again.
        while left <= 10 {
            assert!(start.elapsed() < LIMIT, "{has_output} {left}");
            let mut stream = ask_for_session(&socket, "./tick").await;
            if !has_output && left < 10 {
                left += 1;
                continue;
            }
            let has_session = loop {
                match within(read_control_message(&mut stream)).await.unwrap() {
                    ControlMessage::Data(_) => break true,
                    ControlMessage::Response(response) => match response.kind {
                        ControlResponseKind::SessionOpened { .. } => {}
                        ControlResponseKind::Error { .. } => break false,
                        other => panic!("{other:?}"),
                    },
                    other => panic!("{other:?}"),
                }
            };
            if has_session {
                left += 1;
            } else {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    assert_logins(&server, 1);
    let (status, _, errors) = run(bssh(&["-O", "exit", "shared"]));
    assert_eq!(status, Some(0), "{errors}");
}

#[test]
fn a_shared_connection_of_bssh_goes_on() {
    let server = Server::start(json!({}));
    let files = &server.files;
    files.script(
        "home/wait",
        "echo in\nwhile [ ! -e ../go ]; do sleep 0.1; done",
    );
    let directory = socket_directory();
    let bssh = |arguments: &[&str]| shared_bssh(&server, directory.path(), arguments);
    let local_commands = || std::fs::read_to_string(files.path("local")).unwrap();

    let (status, output, errors) = run(bssh(&["shared", "echo in"]));
    assert_eq!((status, &*output), (Some(0), "in\n"), "{errors}");
    let mut waiting = Vec::new();
    for _ in 0..10 {
        let mut command = Running::start(bssh(&["shared", "./wait"]));
        command.wait_for("the start", |command| command.stdout.text() == "in\n");
        waiting.push(command);
    }
    assert_logins(&server, 1);
    std::fs::remove_file(files.path("local")).unwrap();

    let (status, output, errors) = run(bssh(&["shared", "echo in"]));
    assert_eq!((status, &*output), (Some(0), "in\n"), "{errors}");
    assert!(errors.contains("Opening another connection"), "{errors}");
    assert_eq!(local_commands(), "ran\n");
    assert_logins(&server, 2);

    files.write("go", "");
    for command in waiting {
        let output = command.finish();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
    }
    // The first connection is there as before.
    let (status, output, errors) = run(bssh(&["shared", "echo in"]));
    assert_eq!((status, &*output), (Some(0), "in\n"), "{errors}");
    assert_logins(&server, 2);
    let (status, _, errors) = run(bssh(&["-O", "exit", "shared"]));
    assert_eq!(status, Some(0), "{errors}");
}

fn write(program: &mut Running, input: &[u8]) {
    let stdin = program.process.stdin.as_mut().unwrap();
    std::io::Write::write_all(stdin, input).unwrap();
}

/// The usual limit of open files is low, for old programs. The server can have
/// more, and gives its programs the limit that it was started with.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_raises_the_limit_of_files_for_itself() {
    let server = Server::start_prepared(Files::new(), json!({}), |command| {
        limit_files(command, 70, 1000);
    });
    let mut clients = Vec::new();
    for _ in 0..90 {
        clients.push(connect(&server, USER).await);
    }
    let client = clients.last().unwrap();
    for (command, limit) in [("ulimit -Sn", "70\n"), ("ulimit -Hn", "1000\n")] {
        assert_eq!(exec(client, command).await, (Some(0), limit.into()));
    }
}

/// Without a free descriptor, the server refuses clients and programs, and
/// everything that runs goes on. It is as before when others end.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_free_descriptors_goes_on() {
    let server = Server::start_prepared(Files::new(), json!({}), |command| {
        limit_files(command, 64, 64);
    });
    let first = connect(&server, USER).await;
    let second = connect(&server, USER).await;
    let mut cats = vec![start_cat(&first).await.unwrap()];

    let mut waiting = Vec::new();
    loop {
        let (stream, greeting) = greet(&server).await;
        if greeting == NO_RESOURCES {
            break;
        }
        assert!(greeting.starts_with("SSH-"), "{greeting}\n{}", server.log());
        waiting.push(stream);
    }
    // There was still enough for the connections with a login.
    assert_eq!(exec(&first, "echo in").await, (Some(0), "in\n".into()));

    let message = loop {
        let client = if cats.len() < 9 { &first } else { &second };
        match start_cat(client).await {
            Ok(cat) => cats.push(cat),
            Err(message) => break message,
        }
    };
    assert!(message.contains("The server cannot start"), "{message}");
    for _ in 0..30 {
        assert_eq!(greet(&server).await.1, NO_RESOURCES, "{}", server.log());
    }
    for cat in &mut cats {
        assert_runs(cat, "still here").await;
    }
    assert!(!first.is_closed() && !second.is_closed());
    let log = server.log_with("Refusing connections");
    assert_eq!(count(&log, "Refusing connections"), 1, "{log}");
    // The text depends on the C library.
    let reason = std::io::Error::from_raw_os_error(libc::EMFILE).to_string();
    assert!(log.contains(&reason), "{log}");

    drop((waiting, cats));
    let client = wait_for_login(&server).await;
    assert_eq!(exec(&client, "echo in").await, (Some(0), "in\n".into()));
}

/// The same without a free process. This limit is the same for all processes of
/// a user, so it is set for the server alone while that runs.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_free_processes_goes_on() {
    // SAFETY: the call has no arguments and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: the limit does not hold for root");
        return;
    }
    let server = Server::start(json!({}));
    let pid = libc::pid_t::try_from(server.program.process.id()).unwrap();
    // Returns the limit before.
    let limit_processes = |most: libc::rlim_t| {
        // SAFETY: the calls only use these structures.
        unsafe {
            let mut limit: libc::rlimit = std::mem::zeroed();
            let null = std::ptr::null();
            assert_eq!(libc::prlimit(pid, libc::RLIMIT_NPROC, null, &mut limit), 0);
            let before = std::mem::replace(&mut limit.rlim_cur, most);
            let null = std::ptr::null_mut();
            assert_eq!(libc::prlimit(pid, libc::RLIMIT_NPROC, &limit, null), 0);
            before
        }
    };
    let client = connect(&server, USER).await;
    let mut cat = start_cat(&client).await.unwrap();

    let before = limit_processes(1);
    let message = start_cat(&client).await.unwrap_err();
    assert!(message.contains("The server cannot start"), "{message}");
    for _ in 0..30 {
        assert_eq!(greet(&server).await.1, NO_RESOURCES, "{}", server.log());
    }
    assert_runs(&mut cat, "still here").await;
    let log = server.log_with("Refusing connections");
    assert_eq!(count(&log, "Refusing connections"), 1, "{log}");

    limit_processes(before);
    assert_eq!(exec(&client, "echo in").await, (Some(0), "in\n".into()));
    let client = wait_for_login(&server).await;
    assert_eq!(exec(&client, "echo in").await, (Some(0), "in\n".into()));
}
