// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

//! How long the sessions on a control master last, and what a second master
//! does, with the real program and the `sshd` of the system.

#![cfg(unix)]

use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use serde_json::{Value, json};

#[path = "common/control_master.rs"]
mod control_master;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;

use control_master::{LIMIT, Setup, run, stderr, stdout, wait_until};

/// Less than the 30 seconds that a program which notices nothing goes on.
const SOON: Duration = Duration::from_secs(20);

/// Leaves a file when it starts and one that tells how it ended.
fn hold(setup: &Setup) -> String {
    setup.work.write_private(
        "hold",
        "trap 'echo hangup > \"$HOME/ended\"; exit' HUP\n\
         echo > \"$HOME/started\"\n\
         while read -r x; do echo \"$x\"; done\n\
         echo closed > \"$HOME/ended\"\n",
    );
    format!("exec sh {}", setup.path("hold"))
}

/// A session of `hold` on the master, whose input stays open.
fn start_client(setup: &Setup, socket: &str, option: &str) -> Child {
    let client = setup
        .work
        .command(&["-S", socket, option, "here", &hold(setup)])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_until(|| Path::new(&setup.path("started")).exists());
    client
}

/// A session whose program notices nothing, and whose input has ended.
fn start_silent_client(setup: &Setup, socket: &str) -> Child {
    let started = setup.path("started");
    let command = format!("echo > {started}; exec sleep 30");
    let client = setup
        .work
        .command(&["-S", socket, "here", &command])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_until(|| Path::new(&started).exists());
    client
}

async fn sessions(setup: &Setup) -> usize {
    let command = ["-S", &setup.socket(), "-O", "channels", "here"];
    let output = run(setup.work.command(&command), "").await;
    assert!(output.status.success(), "{output:?}");
    stdout(&output).matches('#').count()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_ends_with_its_client() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    for signal in [Signal::SIGKILL, Signal::SIGTERM] {
        for (option, expected) in [("-tt", "hangup\n"), ("-T", "closed\n")] {
            let mut client = start_client(&setup, &setup.socket(), option);
            assert_eq!(sessions(&setup).await, 1);
            kill(Pid::from_raw(client.id() as i32), signal).unwrap();
            client.wait().unwrap();

            let ended = setup.path("ended");
            wait_until(|| std::fs::read_to_string(&ended).is_ok_and(|text| text == expected));
            wait_until(|| {
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(sessions(&setup)) == 0
                })
            });
            for file in ["started", "ended"] {
                std::fs::remove_file(setup.path(file)).unwrap();
            }
        }
    }
    let mut client = start_silent_client(&setup, &setup.socket());
    assert_eq!(sessions(&setup).await, 1);
    client.kill().unwrap();
    client.wait().unwrap();
    let start = Instant::now();
    while sessions(&setup).await > 0 {
        assert!(start.elapsed() < SOON, "the session outlived its client");
    }
    assert!(setup.has_master().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_persistent_master_counts_from_the_end_of_the_last_client() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let socket = setup.path("new");
    let persist = [
        "-M",
        "-S",
        &socket,
        "-o",
        "ControlPersist=2",
        "here",
        "true",
    ];
    let output = run(setup.work.command(&persist), "").await;
    assert!(output.status.success(), "{output:?}");

    let mut client = start_silent_client(&setup, &socket);
    // Longer than the master stays without a session.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(Path::new(&socket).exists());
    client.kill().unwrap();
    client.wait().unwrap();
    let start = Instant::now();
    wait_until(|| !Path::new(&socket).exists());
    assert!(start.elapsed() < SOON);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_end_of_the_input_does_not_end_a_session() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let (output, _) = setup
        .share(&["here", "cat; sleep 2; echo end"], "input\n")
        .await;
    assert_eq!(stdout(&output), "input\nend\n");
    assert_eq!(sessions(&setup).await, 0);
}

/// A client as it was before the protocol told finished input from a client
/// that is gone.
struct OldClient(UnixStream);

impl OldClient {
    fn connect(path: &str) -> Self {
        let stream = UnixStream::connect(path).unwrap();
        stream.set_read_timeout(Some(LIMIT)).unwrap();
        let mut client = Self(stream);
        client.send(&json!({"type": "request", "body": {
            "request_id": 0, "operation": {"operation": "hello", "version": 1}}}));
        assert_eq!(client.receive()["body"]["kind"]["result"], "ok");
        client
    }

    fn send(&mut self, message: &Value) {
        let text = message.to_string();
        let length = u32::try_from(text.len()).unwrap();
        self.0.write_all(&length.to_be_bytes()).unwrap();
        self.0.write_all(text.as_bytes()).unwrap();
    }

    fn receive(&mut self) -> Value {
        let mut length = [0; 4];
        self.0.read_exact(&mut length).unwrap();
        let mut text = vec![0; u32::from_be_bytes(length) as usize];
        self.0.read_exact(&mut text).unwrap();
        serde_json::from_slice(&text).unwrap()
    }

    fn open(&mut self, command: &str) -> Value {
        self.send(
            &json!({"type": "request", "body": {"request_id": 1, "operation": {
                "operation": "open_session",
                "policy": {
                    "environment": [], "local_command": null, "forward_agent": false,
                    "request_pty": false, "stdin_null": false, "request": {"Exec": command},
                },
                "terminal": null,
            }}}),
        );
        self.receive()["body"]["kind"]["session_id"].clone()
    }

    fn data(session: &Value, payload: &[u8], eof: bool) -> Value {
        json!({"type": "data", "body": {"session_id": session, "stream": "stdin",
            "sequence": 0, "payload": payload, "eof": eof}})
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_of_earlier_versions_keep_working() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let mut client = OldClient::connect(&setup.socket());
    let session = client.open("cat; sleep 2; echo end");
    client.send(&OldClient::data(&session, b"input\n", false));
    client.send(&OldClient::data(&session, b"", true));
    // They close their side as soon as the input has ended.
    client.0.shutdown(std::net::Shutdown::Write).unwrap();
    let mut output = Vec::new();
    let status = loop {
        let message = client.receive();
        if message["type"] == "response" {
            break message["body"]["kind"]["status"].clone();
        }
        let payload = message["body"]["payload"].as_array().unwrap().clone();
        output.extend(payload.iter().map(|byte| byte.as_u64().unwrap() as u8));
    };
    assert_eq!(String::from_utf8(output).unwrap(), "input\nend\n");
    assert_eq!(status, 0);

    // Without the end of the input, there is no doubt.
    let mut client = OldClient::connect(&setup.socket());
    client.open(&hold(&setup));
    wait_until(|| Path::new(&setup.path("started")).exists());
    drop(client);
    wait_until(|| Path::new(&setup.path("ended")).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_master_goes_on_without_sharing() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let message = format!(
        "ControlSocket {} already exists, disabling multiplexing",
        setup.socket()
    );
    let persist = ["-M", "-o", "ControlPersist=yes"];
    for options in [&["-M"][..], &["-MM"], &persist, &["-M", "-f"]] {
        let args = [options, &["here", "echo ran; exit 3"]].concat();
        let (output, logins) = setup.share(&args, "").await;
        assert_eq!(stdout(&output), "ran\n", "{args:?}: {output:?}");
        assert_eq!(stderr(&output).matches(&message).count(), 1, "{output:?}");
        assert_eq!(logins, 1, "{args:?}");
        let expected = if options.contains(&"-f") { 0 } else { 3 };
        assert_eq!(output.status.code(), Some(expected), "{args:?}");
        assert_eq!(sessions(&setup).await, 0);
    }
    // It has nothing to do but to hold its own connection.
    let mut command = setup.work.command(&["-S", &setup.socket(), "-MN", "here"]);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let before = setup.logins("here");
    let mut child = command.spawn().unwrap();
    wait_until(|| setup.logins("here") == before + 1);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let ended = child.try_wait().unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(ended.is_none(), "{ended:?}");
    assert!(setup.has_master().await);
}

/// The limit ends the session, but neither the master nor other sessions.
#[tokio::test(flavor = "multi_thread")]
async fn a_time_limit_ends_only_its_own_session() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    // Not `config.yaml`, which every client would read here.
    let config = setup
        .work
        .write_private("limits.yaml", "defaults:\n  timeout: 2\n");
    let config = config.display().to_string();
    let from_file = ["--config", &config];
    let slow = "echo start; echo > \"$HOME/started\"; sleep 30; echo late";
    let mut other = start_silent_client(&setup, &setup.socket());
    for options in [
        &from_file[..],
        &["--timeout", "2"],
        &["-O", "proxy", "--timeout", "2"],
    ] {
        let (output, logins) = setup.share(&[options, &["here", slow]].concat(), "").await;
        assert_eq!(output.status.code(), Some(124), "{output:?}");
        assert!(
            stderr(&output).contains("did not end within 2 seconds"),
            "{output:?}"
        );
        assert_eq!((&*stdout(&output), logins), ("start\n", 0), "{options:?}");
    }
    let start = Instant::now();
    while sessions(&setup).await > 1 {
        assert!(start.elapsed() < SOON, "the session outlived its client");
    }
    let ended = other.try_wait().unwrap();
    assert!(ended.is_none(), "{ended:?}");
    other.kill().unwrap();
    other.wait().unwrap();

    // The command line wins. A session in the background has no limit.
    for options in [&["--timeout", "0"][..], &["-f"]] {
        let args = [&from_file[..], options, &["here", "sleep 3; echo late"]].concat();
        let (output, logins) = setup.share(&args, "").await;
        assert_eq!((&*stdout(&output), logins), ("late\n", 0), "{output:?}");
    }
}

/// A limit is no reason not to share the connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_time_limit_ends_the_first_session_of_a_master() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let started = setup.path("started");
    for persist in ["no", "yes"] {
        let socket = setup.path(persist);
        let persist = format!("ControlPersist={persist}");
        let options = ["-S", &socket, "-o", "ControlMaster=auto", "-o", &persist];
        let before = setup.logins("here");
        let slow = format!("echo > {started}; sleep 30; echo late");
        let mut first = setup.work.command(&options);
        let first = first
            .args(["--timeout", "4", "here", &slow])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_until(|| Path::new(&started).exists());
        std::fs::remove_file(&started).unwrap();
        // It goes on when the first one is over.
        let mut second = setup.work.command(&options);
        second.args(["here", "sleep 6; echo shared"]);
        let second = run(second, "").await;
        assert_eq!(stdout(&second), "shared\n", "{second:?}");
        let first = first.wait_with_output().unwrap();
        assert_eq!(first.status.code(), Some(124), "{first:?}");
        assert!(
            stderr(&first).contains("did not end within 4 seconds"),
            "{first:?}"
        );
        assert_eq!(stdout(&first), "");
        assert_eq!(setup.logins("here"), before + 1);
        let exit = ["-S", &socket, "-O", "exit", "here"];
        run(setup.work.command(&exit), "").await;
    }
}

/// As with a connection of its own, 255 tells that the command has no status.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_without_an_exit_status_ends_with_255() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let new = setup.path("new");
    let persist = ["-M", "-S", &new, "-o", "ControlPersist=1"];
    let ssh = |options: &[&str], command: &str| {
        let mut client = setup.work.command(options);
        client.args(["here", command]);
        run(client, "")
    };
    let socket = setup.socket();
    for (command, reason) in [
        ("kill -TERM $$", "ended by signal TERM"),
        ("kill -9 $PPID; sleep 9", "exit status"),
    ] {
        setup.start_master(&["-M"], &[]).await;
        for options in [&["-S", &*socket][..], &persist, &[]] {
            let output = ssh(options, command).await;
            assert_eq!(output.status.code(), Some(255), "{options:?}: {output:?}");
            assert!(!stderr(&output).contains("early eof"), "{output:?}");
            assert!(stderr(&output).contains(reason), "{output:?}");
        }
        wait_until(|| UnixStream::connect(&new).is_err());
        // Whether or not the master is still there.
        let output = ssh(&["-S", &socket], "echo again; exit 3").await;
        assert_eq!(
            (&*stdout(&output), output.status.code()),
            ("again\n", Some(3))
        );
        run(
            setup.work.command(&["-S", &socket, "-O", "exit", "here"]),
            "",
        )
        .await;
        wait_until(|| UnixStream::connect(&socket).is_err());
    }
    // A master that is killed cannot say why.
    setup.start_master(&["-M"], &[]).await;
    let check = ["-S", &socket, "-O", "check", "here"];
    let check = run(setup.work.command(&check), "").await;
    let answer = stdout(&check) + &stderr(&check);
    let master = answer.split("pid=").nth(1).unwrap();
    let master = master.split(')').next().unwrap().parse().unwrap();
    let client = start_silent_client(&setup, &socket);
    kill(Pid::from_raw(master), Signal::SIGKILL).unwrap();
    let output = client.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(255), "{output:?}");
}

/// More than fits into one message, a window, or the buffers on the way.
#[tokio::test(flavor = "multi_thread")]
async fn large_input_and_output_pass_through_a_master() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    // More than fits into the window of a channel and all buffers on the way.
    let lines: String = (0..600_000).map(|line| format!("{line}\n")).collect();
    let new = setup.path("new");
    for options in [&["-S", &setup.socket()][..], &["-M", "-S", &new]] {
        for (tty, command, input) in [
            ("-T", "tee /dev/stderr", &*lines),
            ("-tt", "stty -opost; seq 0 599999", ""),
        ] {
            let mut client = setup.work.command(options);
            client.args([tty, "here", command]);
            let mut output = run(client, input).await;
            let is_complete = output.stdout == lines.as_bytes()
                && (input.is_empty() || output.stderr.ends_with(lines.as_bytes()));
            let sizes = (output.stdout.len(), output.stderr.len());
            output.stdout.clear();
            output.stderr.truncate(1000);
            assert!(is_complete, "{options:?} {tty}: {sizes:?} {output:?}");
        }
    }
}

/// As in `bssh host yes | head -1`.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_ends_when_nobody_reads_its_output() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let socket = setup.socket();
    let shared = ["-S", &*socket];
    let new = setup.path("new");
    let first = ["-M", "-S", &new];
    let persist = ["-M", "-S", &new, "-o", "ControlPersist=1"];
    for options in [&[][..], &shared, &first, &persist] {
        for tty in ["-T", "-tt"] {
            let mut client = setup.work.command(options);
            client
                .args([tty, "here", "yes"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            let mut client = client.spawn().unwrap();
            let mut output = client.stdout.take().unwrap();
            output.read_exact(&mut [0; 2]).unwrap();
            drop(output);
            let start = Instant::now();
            let status = loop {
                if let Some(status) = client.try_wait().unwrap() {
                    break status;
                }
                if start.elapsed() > SOON {
                    client.kill().unwrap();
                    client.wait().unwrap();
                    panic!("{options:?} {tty}: it goes on");
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            assert_eq!(status.code(), Some(255), "{options:?} {tty}");
        }
        wait_until(|| UnixStream::connect(&new).is_err());
    }
    wait_until(|| {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(sessions(&setup)) == 0
        })
    });
}

/// Answers one client with `answers` and ends. An empty answer waits for a
/// message of the client.
fn fake_master(socket: &str, answers: &[Value]) -> std::thread::JoinHandle<()> {
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket).unwrap();
    let answers = answers.to_vec();
    std::thread::spawn(move || {
        let mut client = OldClient(listener.accept().unwrap().0);
        for answer in answers {
            if answer.is_null() {
                client.receive();
            } else {
                client.send(&answer);
            }
        }
    })
}

/// The master gives a client a few seconds for its request.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_local_command_keeps_the_shared_connection() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let before = setup.logins("here");
    for options in [&[][..], &["-f"]] {
        let mut client = setup.work.command(&["-S", &setup.socket()]);
        client.args(["-o", "PermitLocalCommand=yes"]).args(options);
        client.args(["-o", "LocalCommand=echo local; sleep 4"]);
        client.args(["here", "echo remote; exit 3"]);
        let output = run(client, "").await;
        let status = if options.is_empty() { 3 } else { 0 };
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        assert_eq!(stdout(&output), "local\nremote\n", "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
    }
    assert_eq!(setup.logins("here"), before);
}

/// A command runs on another connection if the master ends before it can have
/// started, and never twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_master_can_end_at_any_time() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let answer = |id: u64, kind: Value| json!({"type": "response", "body": {"request_id": id, "kind": kind}});
    let hello = answer(0, json!({"result": "ok"}));
    let opened = answer(1, json!({"result": "session_opened", "session_id": 7}));
    let output = OldClient::data(&json!(7), b"part\n", false);
    let output = json!({"type": "data", "body": {
        "session_id": 7, "stream": "stdout", "sequence": 0, "payload": output["body"]["payload"], "eof": false,
    }});
    let all = [Value::Null, hello, Value::Null, opened, output];
    let ran = setup.path("ran");
    let command = format!("echo >> {ran}; echo ran; exit 3");
    for count in 0..=all.len() {
        for options in [&[][..], &["-f"], &["-o", "LocalCommand=echo local"]] {
            let _ = std::fs::remove_file(&ran);
            let master = fake_master(&setup.socket(), &all[..count]);
            let before = setup.logins("here");
            let mut client = setup.work.command(&["-S", &setup.socket()]);
            client.args(["-o", "PermitLocalCommand=yes"]).args(options);
            client.args(["here", &command]);
            let output = run(client, "").await;
            master.join().unwrap();
            let logins = setup.logins("here") - before;
            let text = stdout(&output);
            let has_started = count > 3;
            assert_eq!(logins, usize::from(!has_started), "{count}: {output:?}");
            assert_eq!(text.contains("ran"), !has_started, "{count}: {output:?}");
            assert_eq!(text.contains("part"), count > 4, "{count}: {output:?}");
            assert_eq!(
                text.matches("local").count(),
                options.len() / 2,
                "{output:?}"
            );
            let runs = std::fs::read(&ran).map_or(0, |lines| lines.len());
            assert_eq!(runs, usize::from(!has_started), "{count}: {output:?}");
            let status = match (options, has_started) {
                (["-f"], _) => 0,
                (_, true) => 255,
                (_, false) => 3,
            };
            assert_eq!(output.status.code(), Some(status), "{count}: {output:?}");
        }
    }
}

/// What the server refuses ends the session, or goes on without a terminal that
/// nobody asked for.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_request_does_not_leave_the_session_waiting() {
    let Some(mut setup) = Setup::without_master() else {
        return;
    };
    let port = setup.start_server_with("plain", "PermitTTY no\n");
    let config = setup.path("ssh_config");
    let others = std::fs::read_to_string(&config).unwrap();
    let host = format!("Host plain\n    HostName 127.0.0.1\n    Port {port}\n");
    std::fs::write(&config, host + &others).unwrap();

    let socket = setup.path("%n");
    for host in ["here", "plain"] {
        let master = ["-M", "-fN", "-S", &socket, host];
        let output = run(setup.work.command(&master), "").await;
        assert!(output.status.success(), "{output:?}");
    }
    let shared = ["-S", &*socket];
    let new = setup.path("new");
    let master = ["-M", "-S", &new];
    for options in [&shared[..], &master, &[]] {
        for (args, message) in [
            (&["-s", "here", "nothing"][..], "subsystem request failed"),
            (
                &["-tt", "plain", "echo ran"],
                "PTY allocation request failed",
            ),
            (&["-tt", "plain"], "PTY allocation request failed"),
        ] {
            let args = [options, args].concat();
            let output = run(setup.work.command(&args), "echo ran\n").await;
            assert_eq!(output.status.code(), Some(255), "{args:?}: {output:?}");
            assert_eq!(stdout(&output), "", "{args:?}");
            assert!(stderr(&output).contains(message), "{args:?}: {output:?}");
        }
    }
    for host in ["here", "plain"] {
        run(setup.work.command(&["-S", &socket, "-O", "exit", host]), "").await;
    }
}

/// The tests take another port then, and do not talk to the other server.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_on_a_port_in_use_is_not_the_one_that_answers() {
    let Some(mut setup) = Setup::without_master() else {
        return;
    };
    let other = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = other.local_addr().unwrap().port();
    let running = setup.servers.len();
    assert_eq!(setup.start_server_on(port, "third", ""), None);
    assert_eq!(setup.servers.len(), running);
    assert!(
        setup
            .start_server_on(unused_port::unused_port(), "third", "")
            .is_some()
    );
}
