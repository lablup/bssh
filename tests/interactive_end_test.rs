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

//! `bssh interactive` at a terminal ends when the user leaves or when the
//! remote shells end, with one and with several hosts.

#![cfg(unix)]

use std::io::Write;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::process::{ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use serde_json::json;

#[allow(dead_code)]
#[path = "common/bssh_server.rs"]
mod bssh_server;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;
use bssh_server::{Files, Running, Server, USER, run};
use terminal::{RUN_CLIENT, Reply, Workspace, echoes};

/// `hosts` are names and ports. The files are those of the first server.
fn interactive(files: &Files, hosts: &[(&str, u16)]) -> Command {
    interactive_with(files, hosts, &[])
}

fn interactive_with(files: &Files, hosts: &[(&str, u16)], options: &[&str]) -> Command {
    let hosts: Vec<_> = hosts
        .iter()
        .map(|(host, port)| format!("{USER}@{host}:{port}"))
        .collect();
    let known_hosts = format!("UserKnownHostsFile={}", files.text("known_hosts"));
    let mut bssh = Command::new(env!("CARGO_BIN_EXE_bssh"));
    files.isolate(&mut bssh);
    bssh.env("TERM", "xterm")
        .args(["-F", "/dev/null", "-o", &known_hosts])
        .args(["-o", "StrictHostKeyChecking=no", "-i", &files.text("id")])
        .args(options)
        .args(["-H", &hosts.join(","), "interactive"]);
    bssh
}

/// Two names of the same server.
fn both_names(server: &Server) -> [(&'static str, u16); 2] {
    let port = server.address.port();
    [("127.0.0.1", port), ("localhost", port)]
}

/// Run at a terminal, and check the exit code.
async fn at_terminal(client: Command, replies: Vec<(&'static str, Reply)>, status: i32) -> String {
    let output = Workspace::new()
        .run_program_in_shell(RUN_CLIENT, client, replies)
        .await;
    assert!(output.contains(&format!("status={status}\r\n")), "{output}");
    output
}

fn type_at(question: &'static str, reply: &'static str) -> (&'static str, Reply) {
    (question, Reply::Type(reply))
}

/// The keys go to the remote shell, which also ends the session.
#[tokio::test(flavor = "multi_thread")]
async fn one_host_ends_with_its_shell() {
    let prompt = if nix::unistd::geteuid().is_root() {
        "# "
    } else {
        "$ "
    };
    let server = Server::start(json!({}));
    let replies = vec![
        type_at(prompt, "echo o''ne\n"),
        type_at("one", ""),
        type_at(prompt, "exit\n"),
    ];
    let client = interactive(&server.files, &both_names(&server)[..1]);
    let output = at_terminal(client, replies, 0).await;
    assert!(output.contains("\none\r"), "{output}");
    assert!(output.contains("Interactive session ended"), "{output}");
}

/// Also if the shell ends without a status, for example because its server is
/// gone.
#[tokio::test(flavor = "multi_thread")]
async fn one_host_at_a_terminal_has_the_status_of_its_shell() {
    let server = Server::start(json!({}));
    let ready = "echo re''ady\n";
    for (command, status) in [
        ("exit 7\n", 7),
        ("sh -c 'exit 5'; exit\n", 5),
        ("kill -KILL $$\n", 255),
        ("kill -KILL $PPID\n", 255),
    ] {
        let replies = vec![type_at("Connected to", ready), type_at("\nready", command)];
        let client = interactive(&server.files, &both_names(&server)[..1]);
        let output = at_terminal(client, replies, status).await;
        let has_no_status = output.contains("ended without an exit status");
        assert_eq!(has_no_status, status == 255, "{output}");
        assert!(output.contains("Interactive session ended"), "{output}");
    }
}

/// The input may also be a file. The session ends with the shell, or with the
/// input.
#[test]
fn one_host_without_a_terminal_has_the_status_of_its_shell() {
    let server = Server::start(json!({}));
    for (input, status) in [
        ("echo o''ne\nexit 7\n", 7),
        ("echo o''ne\nexit\n", 0),
        ("echo o''ne\nsh -c 'exit 5'\n", 5),
        ("echo o''ne\nkill -KILL $$\n", 255),
    ] {
        let mut client = interactive(&server.files, &both_names(&server)[..1]);
        client.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut client = Running::start(client);
        let mut stdin = client.process.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        let output = client.finish();
        let shown = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(status), "{input}: {shown}");
        assert!(shown.contains("\none\n"), "{input}: {shown}");
    }
}

/// With a pipe for the input, which stays open until it is dropped.
fn with_pipe(server: &Server, hosts: &[(&str, u16)]) -> (Running, ChildStdin) {
    let mut client = interactive(&server.files, hosts);
    client.stdin(Stdio::piped());
    // SAFETY: `signal` may be called after `fork`.
    unsafe {
        client.pre_exec(|| {
            // Who starts the tests may ignore them, as a shell does for `&`.
            nix::libc::signal(nix::libc::SIGINT, nix::libc::SIG_DFL);
            nix::libc::signal(nix::libc::SIGQUIT, nix::libc::SIG_DFL);
            nix::libc::signal(nix::libc::SIGHUP, nix::libc::SIG_DFL);
            Ok(())
        });
    }
    let mut client = Running::start(client);
    let stdin = client.process.stdin.take().unwrap();
    (client, stdin)
}

/// As with `ssh`, the end of the input does not cut off what still runs.
#[test]
fn a_busy_shell_ends_after_its_input() {
    let server = Server::start(json!({}));
    let hosts = both_names(&server);
    for hosts in [&hosts[..1], &hosts] {
        for leave in ["", "exit\n"] {
            let (client, mut stdin) = with_pipe(&server, hosts);
            let input = format!("sleep 6; echo d''one; test -n '{leave}' || exit 7\n{leave}");
            stdin.write_all(input.as_bytes()).unwrap();
            drop(stdin);
            let output = client.finish();
            let shown = String::from_utf8_lossy(&output.stdout);
            assert_eq!(shown.matches("done\n").count(), hosts.len(), "{shown}");
            let status = if leave.is_empty() { 7 } else { 0 };
            assert_eq!(output.status.code(), Some(status), "{shown}");
        }
    }
}

/// The output does not wait for the next line, and nothing of it gets lost.
#[test]
fn output_is_shown_while_the_input_waits() {
    let server = Server::start(json!({}));
    let hosts = both_names(&server);
    for hosts in [&hosts[..1], &hosts] {
        let (mut client, mut stdin) = with_pipe(&server, hosts);
        // In many small pieces.
        let pieces = "i=0; while [ $i -lt 300 ]; do echo piece $i; i=$((i+1)); sleep 0.01; done";
        writeln!(stdin, "{pieces}; echo d''one").unwrap();
        client.wait_for("the output", |client| {
            client.stdout.text().matches("done\n").count() == hosts.len()
        });
        writeln!(stdin, "echo sec''ond").unwrap();
        client.wait_for("the next output", |client| {
            client.stdout.text().matches("second\n").count() == hosts.len()
        });
        writeln!(stdin, "exit 7").unwrap();
        let output = client.finish();
        let shown = String::from_utf8_lossy(&output.stdout);
        for piece in 0..300 {
            let line = format!("piece {piece}\n");
            assert_eq!(shown.matches(&line).count(), hosts.len(), "{piece}");
        }
        assert_eq!(output.status.code(), Some(7), "{shown}");
        drop(stdin);
    }
}

/// A shell that waits until its output is read takes no input meanwhile.
#[test]
fn much_input_and_output_at_once() {
    // A small window, so that less data fills all buffers.
    let server = Server::start(json!({ "server": { "window_size": 131_072 } }));
    let (mut client, mut stdin) = with_pipe(&server, &both_names(&server)[..1]);
    let line = format!("{}\n", "x".repeat(1023));
    let lines = 5 * 1024;
    // Some shells would read what comes at once as commands.
    stdin.write_all(b"echo re''ady; exec cat\n").unwrap();
    client.wait_for("the shell", |client| {
        client.stdout.text().contains("ready\n")
    });
    let writer = std::thread::spawn(move || {
        for _ in 0..lines {
            stdin.write_all(line.as_bytes()).unwrap();
        }
    });
    let output = client.finish();
    writer.join().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let copied = output.stdout.iter().filter(|byte| **byte == b'x').count();
    assert!(copied >= lines * 1023, "{copied}");
}

#[test]
fn a_signal_ends_a_session_without_a_terminal() {
    let server = Server::start(json!({}));
    let hosts = both_names(&server);
    for hosts in [&hosts[..1], &hosts] {
        for (has_input, signal, code) in [
            (true, Signal::SIGINT, 130),
            (false, Signal::SIGINT, 130),
            (true, Signal::SIGTERM, 143),
            (true, Signal::SIGHUP, 129),
            (true, Signal::SIGQUIT, 131),
        ] {
            let (mut client, mut stdin) = with_pipe(&server, hosts);
            writeln!(stdin, "echo st''arted; sleep 100").unwrap();
            let stdin = has_input.then_some(stdin);
            client.wait_for("the shells", |client| {
                client.stdout.text().matches("started\n").count() == hosts.len()
            });
            let pid = Pid::from_raw(i32::try_from(client.process.id()).unwrap());
            kill(pid, signal).unwrap();
            let status = client.finish().status;
            // What a shell makes of a signal that has ended the program.
            let status = status.code().or(status.signal().map(|signal| 128 + signal));
            assert_eq!(status, Some(code), "{signal}, {has_input}: {}", hosts.len());
            drop(stdin);
        }
    }
}

/// Nothing looks for the signal while the output waits for its reader.
#[test]
fn a_signal_ends_a_session_whose_output_nobody_reads() {
    let server = Server::start(json!({}));
    let hosts = both_names(&server);
    for hosts in [&hosts[..1], &hosts] {
        for signal in [
            Signal::SIGINT,
            Signal::SIGTERM,
            Signal::SIGHUP,
            Signal::SIGQUIT,
        ] {
            let mut client = interactive(&server.files, hosts);
            let (reader, writer) = std::io::pipe().unwrap();
            client
                .stdin(Stdio::piped())
                .stdout(writer)
                .stderr(Stdio::null());
            // SAFETY: `signal` may be called after `fork`.
            unsafe {
                client.pre_exec(|| {
                    for number in [
                        nix::libc::SIGINT,
                        nix::libc::SIGTERM,
                        nix::libc::SIGHUP,
                        nix::libc::SIGQUIT,
                    ] {
                        nix::libc::signal(number, nix::libc::SIG_DFL);
                    }
                    Ok(())
                });
            }
            let mut process = client.spawn().unwrap();
            // It holds the writing end as well.
            drop(client);
            let mut stdin = process.stdin.take().unwrap();
            stdin.write_all(b"yes\n").unwrap();
            wait_until_full(&reader);
            kill(Pid::from_raw(process.id().cast_signed()), signal).unwrap();
            let start = Instant::now();
            let status = loop {
                if let Some(status) = process.try_wait().unwrap() {
                    break status;
                }
                if start.elapsed() > Duration::from_secs(20) {
                    process.kill().unwrap();
                    process.wait().unwrap();
                    panic!("{signal} does not end a session with {}", hosts.len());
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            assert_eq!(status.signal(), Some(signal as i32), "{status}");
        }
    }
}

/// Wait until the pipe has something, and does not get more for a second.
fn wait_until_full(reader: &std::io::PipeReader) {
    use std::os::fd::AsRawFd as _;

    let start = Instant::now();
    let mut last = (0, start);
    while last.0 == 0 || last.1.elapsed() < Duration::from_secs(1) {
        let mut waiting: nix::libc::c_int = 0;
        // SAFETY: the call writes one integer.
        let result =
            unsafe { nix::libc::ioctl(reader.as_raw_fd(), nix::libc::FIONREAD, &mut waiting) };
        assert_eq!(result, 0);
        if waiting != last.0 {
            last = (waiting, Instant::now());
        }
        assert!(start.elapsed() < Duration::from_secs(30), "{waiting} bytes");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// What the user types has to arrive while a program prints without a pause.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_prints_without_end_can_be_stopped() {
    let server = Server::start(json!({}));
    let port = server.address.port().to_string();
    let endless = "yes endl''ess\n";
    // The first line of the program follows the one that is typed.
    let line = "\nendless";
    for (args, stop, status) in [
        (&["-p", &port, "127.0.0.1"][..], "\x03", 7),
        (&["-p", &port, "127.0.0.1"], "\r~.", 255),
        (&["-p", &port, "-H", "127.0.0.1", "interactive"], "\x03", 7),
        (&["-p", &port, "-M", "-S", "s", "127.0.0.1"], "\x03", 7),
    ] {
        let known_hosts = format!("UserKnownHostsFile={}", server.files.text("known_hosts"));
        let mut client = Command::new(env!("CARGO_BIN_EXE_bssh"));
        server.files.isolate(&mut client);
        client
            .env("TERM", "xterm")
            .args(["-F", "/dev/null", "-o", &known_hosts, "-l", USER])
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-i",
                &server.files.text("id"),
            ])
            .args(args);
        let mut replies = vec![
            type_at("", "echo re''ady\n"),
            type_at("\nready", endless),
            type_at(line, stop),
        ];
        if status == 7 {
            replies.push(type_at("^C", "echo stop''ped; exit 7\n"));
        }
        let output = at_terminal(client, replies, status).await;
        assert_eq!(output.contains("\nstopped"), status == 7, "{args:?}");
    }
}

/// The prompt comes back, and what the user types counts.
#[tokio::test(flavor = "multi_thread")]
async fn several_hosts_can_be_left_while_they_print_without_end() {
    let server = Server::start(json!({}));
    for leave in ["exit\n", "\x04"] {
        let client = interactive(&server.files, &both_names(&server));
        let replies = vec![type_at("bssh> ", "yes\n"), type_at("bssh> ", leave)];
        at_terminal(client, replies, 0).await;
    }
}

/// SIGHUP and SIGQUIT used to leave the terminal in the mode of the line editor,
/// and every end moved the cursor to the top of the screen.
#[tokio::test(flavor = "multi_thread")]
async fn a_signal_at_the_prompt_leaves_a_usable_terminal() {
    let server = Server::start(json!({}));
    for signal in [Signal::SIGTERM, Signal::SIGHUP, Signal::SIGQUIT] {
        let client = interactive(&server.files, &both_names(&server));
        let replies = vec![("bssh> ", Reply::Signal(signal))];
        let output = at_terminal(client, replies, 128 + signal as i32).await;
        assert!(echoes(&output), "{signal}: {output}");
        assert!(!output.contains("\x1b[?1049l"), "{signal}: {output:?}");
    }
}

/// Only if a remote program has switched to the other screen, and is gone.
#[tokio::test(flavor = "multi_thread")]
async fn several_hosts_leave_the_screen_of_a_program() {
    let server = Server::start(json!({}));
    let client = interactive(&server.files, &both_names(&server));
    let replies = vec![
        type_at("bssh> ", "printf '\\033[?1049h%s' sho''wn\n"),
        type_at("shown", ""),
        type_at("bssh> ", "exit\n"),
    ];
    let output = at_terminal(client, replies, 0).await;
    let left = output.rfind("\x1b[?1049l");
    assert!(left > output.rfind("\x1b[?1049h"), "{output:?}");
}

/// The user has seen the failures of single commands.
#[tokio::test(flavor = "multi_thread")]
async fn several_hosts_get_each_line_until_the_user_leaves() {
    let server = Server::start(json!({}));
    // A host that cannot be reached is reported, and changes nothing.
    let unreachable = ("127.0.0.1", unused_port::unused_port());
    let hosts = both_names(&server);
    for leave in ["exit\n", "\x04"] {
        let replies = vec![
            type_at("bssh> ", "echo o''ne && false\n"),
            type_at("] one", ""),
            type_at("bssh> ", leave),
        ];
        let client = interactive(&server.files, &[&[unreachable], &hosts[..]].concat());
        let output = at_terminal(client, replies, 0).await;
        for (host, _) in hosts {
            assert!(output.contains(&format!("{USER}@{host}")), "{output}");
        }
        assert_eq!(output.matches("] one").count(), 2, "{output}");
        assert!(output.contains("Failed to connect to"), "{output}");
    }
}

/// The first host is the main rank, as for commands.
#[tokio::test(flavor = "multi_thread")]
async fn several_hosts_end_with_their_shells() {
    let with_code = |code: &str| {
        let files = Files::new();
        let mut user = files.user();
        user["env"] = json!({ "CODE": code });
        // Both servers take the same key.
        let users = json!({ "auth": { "password": { "users": [user] } } });
        (files, users)
    };
    let (files, users) = with_code("3");
    let first = Server::start_with(files, users);
    let (files, users) = with_code("4");
    let key = std::fs::read(first.files.path("keys/tester/authorized_keys")).unwrap();
    std::fs::write(files.path("keys/tester/authorized_keys"), key).unwrap();
    let second = Server::start_with(files, users);
    let [first_host, _] = both_names(&first);
    let [_, second_host] = both_names(&second);
    for (hosts, end, status) in [
        ([first_host, second_host], "echo l''ast && exit $CODE\n", 3),
        ([second_host, first_host], "echo l''ast && exit $CODE\n", 4),
        (
            [first_host, second_host],
            "echo l''ast && test $CODE = 4 && exit 4 || kill -KILL $$\n",
            255,
        ),
    ] {
        let client = interactive(&first.files, &hosts);
        let output = at_terminal(client, vec![type_at("bssh> ", end)], status).await;
        assert_eq!(output.matches("] last").count(), 2, "{output}");
        assert!(output.contains("All nodes disconnected"), "{output}");
    }
}

/// Nobody has to press a key to learn that the shells are gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_at_a_terminal_ends_as_soon_as_its_shells() {
    let server = Server::start(json!({}));
    let hosts = both_names(&server);
    // Without a remote terminal, one host gets whole lines as well.
    for (hosts, options) in [(&hosts[..1], &["-T"][..]), (&hosts, &[])] {
        let client = interactive_with(&server.files, hosts, options);
        let question = if hosts.len() == 1 { "quit." } else { "bssh> " };
        // Long after the next prompt.
        let end = type_at(question, "sleep 2; echo l''ast; exit 3\n");
        let output = at_terminal(client, vec![end], 3).await;
        assert_eq!(output.matches("last\r\n").count(), hosts.len(), "{output}");
    }
}

/// As with `ssh`, also if another host is connected or would be next.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_before_the_session_ends_with_130() {
    let server = Server::start(json!({}));
    let strange = Files::new();
    let hosts = both_names(&server);
    let password = ["-o", "PreferredAuthentications=password"];
    for (hosts, options) in [(&hosts[..1], &["-T"][..]), (&hosts, &[])] {
        let options = [&password[..], options].concat();
        let client = interactive_with(&strange, hosts, &options);
        let output = at_terminal(client, vec![type_at("password: ", "\x03")], 130).await;
        assert_eq!(output.matches("password: ").count(), 1, "{output}");
    }
}

/// A server that takes the first input, and then none.
#[derive(Clone)]
struct Deaf;

impl russh::server::Server for Deaf {
    type Handler = Self;

    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        Self
    }
}

impl russh::server::Handler for Deaf {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _: &str,
        _: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<russh::server::Auth, Self::Error> {
        Ok(russh::server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn data(
        &mut self,
        _: russh::ChannelId,
        _: &[u8],
        _: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        std::future::pending().await
    }
}

/// The rest of the line could not be taken back.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_leaves_a_session_whose_shell_takes_no_input() {
    let algorithm = russh::keys::Algorithm::Ed25519;
    let mut config = russh::server::Config::default();
    config.keys = vec![russh::keys::PrivateKey::random(&mut rand::rng(), algorithm).unwrap()];
    config.window_size = 1000;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut server = Deaf;
        russh::server::Server::run_on_socket(&mut server, config.into(), &listener).await
    });
    let hosts = [("127.0.0.1", port), ("localhost", port)];
    let files = Files::new();
    // As one paste, which the editor shows at once.
    let line = format!("\x1b[200~{}\x1b[201~\n", "x".repeat(4000)).leak();
    for (hosts, options) in [(&hosts[..1], &["-T"][..]), (&hosts, &[])] {
        let client = interactive_with(&files, hosts, options);
        let replies = vec![
            type_at("\x1b[?2004h", line),
            ("\x1b[?2004l", Reply::Until(Box::new(|| false), "\x03")),
        ];
        let output = at_terminal(client, replies, 130).await;
        assert!(output.contains("does not take the line"), "{output}");
        assert!(terminal::echoes(&output), "{output}");
    }
}

/// The status does not depend on whether the shells end before the client has seen
/// the end of the input.
#[test]
fn a_redirected_input_ends_with_the_status_of_the_first_shell() {
    let server = Server::start(json!({}));
    let hosts = both_names(&server);
    for (input, status) in [("exit 6\n", 6), ("sleep 1; exit 6\n", 6), ("false\n", 1)] {
        for _ in 0..5 {
            let (client, mut stdin) = with_pipe(&server, &hosts);
            stdin.write_all(input.as_bytes()).unwrap();
            drop(stdin);
            assert_eq!(client.finish().status.code(), Some(status), "{input}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_connections_end_with_255() {
    for next in ["echo again\n", "exit\n", "\x04"] {
        let server = Server::start(json!({}));
        let client = interactive(&server.files, &both_names(&server));
        let pid = Pid::from_raw(i32::try_from(server.program.process.id()).unwrap());
        let is_killed = move || {
            let _ = kill(pid, Signal::SIGKILL);
            true
        };
        let replies = vec![("bssh> ", Reply::When(Box::new(is_killed), next))];
        at_terminal(client, replies, 255).await;
    }
}

/// What still ran after the input is cut off, so it is no success.
#[test]
fn connections_lost_after_the_input_end_with_255() {
    for count in [1, 2] {
        let server = Server::start(json!({}));
        let hosts = both_names(&server);
        let (mut client, mut stdin) = with_pipe(&server, &hosts[..count]);
        // It ends when nobody reads it anymore.
        writeln!(stdin, "while echo o''ut; do sleep 0.1; done").unwrap();
        drop(stdin);
        client.wait_for("the output", |client| {
            client.stdout.text().matches("out\n").count() >= 4 * count
        });
        let pid = Pid::from_raw(i32::try_from(server.program.process.id()).unwrap());
        kill(pid, Signal::SIGKILL).unwrap();
        assert_eq!(client.finish().status.code(), Some(255), "{count}");
    }
}

#[test]
fn a_session_without_a_connection_ends_with_255() {
    let server = Server::start(json!({}));
    let hosts = both_names(&server);
    let unused = unused_port::unused_port();
    let unreachable = [("127.0.0.1", unused), ("localhost", unused)];
    let strange = Files::new();
    for (files, hosts, reason) in [
        (&server.files, unreachable, "Connection refused"),
        (&strange, hosts, "Permission denied"),
    ] {
        for hosts in [&hosts[..1], &hosts] {
            let mut client = interactive(files, hosts);
            client.stdin(Stdio::null());
            client.stdout(Stdio::piped()).stderr(Stdio::piped());
            let (status, output, errors) = run(client);
            let what = format!("{hosts:?}: {output}{errors}");
            assert_eq!(status, Some(255), "{what}");
            assert!(errors.contains(reason), "{what}");
        }
    }
}
