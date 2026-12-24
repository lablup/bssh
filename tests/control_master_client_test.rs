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
use std::os::unix::net::UnixStream;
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

#[tokio::test(flavor = "multi_thread")]
async fn the_timeout_of_the_configuration_file_applies() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let config = setup
        .work
        .write_private("config.yaml", "defaults:\n  timeout: 2\n");
    let config = config.display().to_string();
    let config = ["--config", &config];
    let slow = "sleep 20; echo late";
    let (output, logins) = setup
        .share(&[&config[..], &["here", slow]].concat(), "")
        .await;
    assert!(!output.status.success(), "{output:?}");
    assert!(stderr(&output).contains("timeout"), "{output:?}");
    assert_eq!((stdout(&output).as_str(), logins), ("", 1));

    // The command line wins, and a session in the background has no limit.
    for options in [&["--timeout", "0"][..], &["-f"]] {
        let args = [&config[..], options, &["here", "sleep 3; echo late"]].concat();
        let (output, logins) = setup.share(&args, "").await;
        assert_eq!(
            (stdout(&output).as_str(), logins),
            ("late\n", 0),
            "{output:?}"
        );
    }

    let args = [
        &config[..],
        &["-o", "ControlMaster=yes", "here", "echo ran"],
    ]
    .concat();
    let (output, _) = setup.share(&args, "").await;
    let message = "ControlMaster has no effect with the timeout of the configuration file";
    assert_eq!(stdout(&output), "ran\n");
    assert!(stderr(&output).contains(message), "{output:?}");
}
