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

//! Forwarded connections that outlive the session, against a real `sshd`.

#![cfg(unix)]

#[path = "common/client.rs"]
mod client;
#[path = "common/control_master.rs"]
mod control_master;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::time::Instant;

use client::{Client, LIMIT, pause, wait_until};
use control_master::Setup;
use nix::sys::signal::{SigHandler, Signal, kill, signal};
use nix::unistd::Pid;
use terminal::Reply;
use unused_port::unused_port;

/// A server that sends everything back.
fn start_echo() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            std::thread::spawn(move || {
                let mut buffer = [0; 100];
                while let Ok(count @ 1..) = stream.read(&mut buffer) {
                    if stream.write_all(&buffer[..count]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

fn echoes(stream: &mut TcpStream) -> bool {
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    let mut answer = [0; 4];
    stream.write_all(b"text").is_ok()
        && stream.read_exact(&mut answer).is_ok()
        && answer == *b"text"
}

/// A forwarding from an unused port to `echo`, as an argument, and the port.
fn forwarding(echo: u16) -> (String, u16) {
    let port = unused_port();
    (format!("{port}:127.0.0.1:{echo}"), port)
}

/// Connect to a forwarding that may not have started yet.
async fn connect(port: u16) -> TcpStream {
    let start = Instant::now();
    loop {
        if let Ok(mut stream) = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            && echoes(&mut stream)
        {
            return stream;
        }
        assert!(start.elapsed() < LIMIT, "nothing listens");
        pause(50).await;
    }
}

/// Whether nothing listens anymore. To connect would be a new forwarded connection,
/// and as many of them as a slow machine cannot end in time keep bssh running.
fn is_free(port: u16) -> bool {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
}

/// `ssh -f -L ... host sleep 10` is the usual way to forward for one program.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_leaves_its_forwarded_connections_open() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let echo = start_echo();
    let ended = setup.path("ended");
    let command = format!("while [ ! -e {ended} ]; do sleep 0.1; done; exit 3");
    for options in [&[][..], &["-f"]] {
        let _ = std::fs::remove_file(&ended);
        let (spec, port) = forwarding(echo);
        let mut client = Client::start(
            &setup.work,
            &[options, &["-L", &spec, "here", &command]].concat(),
        );
        let mut first = connect(port).await;
        std::fs::write(&ended, "").unwrap();
        pause(1500).await;
        assert!(echoes(&mut first), "{options:?}");
        // Others can still connect.
        let mut second = connect(port).await;
        drop(first);
        pause(500).await;
        assert!(echoes(&mut second), "{options:?}");
        drop(second);
        let status = if options.is_empty() { 3 } else { 0 };
        assert_eq!(client.exit_code().await, Some(status), "{options:?}");
        wait_until(|| is_free(port)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shell_leaves_its_forwarded_connections_open() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let (spec, port) = forwarding(start_echo());
    let command = setup.work.command(&["-L", &spec, "here"]);
    let ended = setup.path("ended");
    let line = format!("while [ ! -e {ended} ]; do sleep 0.1; done; exit 3\n");
    let session = async {
        let replies = vec![("", Reply::Type(line.leak()))];
        setup.work.run_command_on_tty(command, replies).await
    };
    let user = async {
        let mut stream = connect(port).await;
        std::fs::write(&ended, "").unwrap();
        pause(1500).await;
        assert!(echoes(&mut stream));
    };
    let ((succeeded, output), ()) = tokio::join!(session, user);
    assert!(!succeeded, "{output}");
}

/// Nothing else would react to them while bssh waits, nor remove the sockets of its
/// forwardings.
#[tokio::test(flavor = "multi_thread")]
async fn signals_end_the_wait_for_forwarded_connections() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let echo = start_echo();
    let runs = [
        Signal::SIGINT,
        Signal::SIGTERM,
        Signal::SIGHUP,
        Signal::SIGQUIT,
    ]
    .map(|number| {
        let (spec, port) = forwarding(echo);
        let socket = setup.path(&format!("forward-{}", number as i32));
        let second = format!("{socket}:127.0.0.1:{echo}");
        let mut command = setup
            .work
            .command(&["-L", &spec, "-L", &second, "here", "sleep 1"]);
        // SAFETY: `signal` may be called after `fork`.
        unsafe {
            command.pre_exec(|| {
                // Who starts the tests may ignore them.
                for number in [Signal::SIGHUP, Signal::SIGQUIT] {
                    signal(number, SigHandler::SigDfl)?;
                }
                Ok(())
            });
        }
        let mut client = Client::spawn(command, false);
        async move {
            let mut stream = connect(port).await;
            pause(2500).await;
            assert!(echoes(&mut stream));
            let is_there = || std::path::Path::new(&socket).exists();
            assert!(is_there(), "{number}");
            kill(Pid::from_raw(client.child.id().cast_signed()), number).unwrap();
            let status = client.wait_and(|_| {}).await;
            let code = status.code().or(status.signal().map(|signal| 128 + signal));
            assert_eq!(code, Some(128 + number as i32), "{status:?}");
            assert!(!is_there(), "{number}");
        }
    });
    futures::future::join_all(runs).await;
}

/// Each of the forwarded connections used to add a line about its channel.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_server_ends_the_wait_for_forwarded_connections() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let (spec, port) = forwarding(start_echo());
    let [server, ended] = ["server", "ended"].map(|name| setup.path(name));
    let command =
        format!("echo $PPID > {server}; while [ ! -e {ended} ]; do sleep 0.1; done; exit 3");
    let client = Client::start(&setup.work, &["-L", &spec, "here", &command]);
    let mut streams = [connect(port).await, connect(port).await];
    std::fs::write(&ended, "").unwrap();
    pause(1500).await;
    assert!(streams.iter_mut().all(echoes));
    let server = std::fs::read_to_string(server).unwrap();
    let server = nix::unistd::Pid::from_raw(server.trim().parse().unwrap());
    nix::sys::signal::kill(server, nix::sys::signal::Signal::SIGKILL).unwrap();
    let (code, _, errors) = client.finish().await;
    assert_eq!(code, Some(3), "{errors}");
    assert!(!errors.contains("channel"), "{errors}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_master_stays_for_its_forwarded_connections() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let echo = start_echo();
    let socket = setup.socket();
    let share = ["-S", &socket];
    for command in ["", "stop", "cancel", "exit"] {
        let persist = if command.is_empty() { "1" } else { "60" };
        let persist = format!("ControlPersist={persist}");
        let (spec, port) = forwarding(echo);
        let args = ["-M", "-o", &persist, "-L", &spec, "here", "true"];
        let mut master = Client::start(&setup.work, &[&share, &args[..]].concat());
        assert_eq!(master.exit_code().await, Some(0), "{command}");
        let mut stream = connect(port).await;
        if !command.is_empty() {
            let args = ["-O", command, "-L", &spec, "here"];
            let args = if command == "cancel" {
                &args[..]
            } else {
                &["-O", command, "here"]
            };
            let mut client = Client::start(&setup.work, &[&share, args].concat());
            assert_eq!(client.exit_code().await, Some(0), "{command}");
        }
        pause(2500).await;
        assert_eq!(echoes(&mut stream), command != "exit", "{command}");
        // Nothing listens anymore after these.
        let is_open = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok();
        assert_eq!(is_open, ["", "stop"].contains(&command), "{command}");
        drop(stream);
        if command == "cancel" {
            assert!(setup.has_master().await);
            let args = ["-O", "exit", "here"];
            let mut client = Client::start(&setup.work, &[&share, &args[..]].concat());
            assert_eq!(client.exit_code().await, Some(0));
        }
        let start = Instant::now();
        while setup.has_master().await {
            assert!(start.elapsed() < LIMIT, "{command}");
            pause(100).await;
        }
        wait_until(|| is_free(port)).await;
    }
}

/// Only the master heard of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_learns_which_port_the_server_has_chosen() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let target = format!("127.0.0.1:{}", start_echo());
    let socket = setup.socket();
    let spec = format!("127.0.0.1:0:{target}");
    let args = ["-S", &socket, "-O", "forward", "-R", &spec, "here"];
    let (code, output, errors) = Client::start(&setup.work, &args).finish().await;
    assert_eq!(code, Some(0), "{errors}");
    let port = String::from_utf8(output).unwrap();
    drop(connect(port.trim_end().parse().unwrap()).await);

    // One with another target, because the first is still there.
    let target = format!("127.0.0.1:{}", start_echo());
    let spec = format!("127.0.0.1:0:{target}");
    let args = ["-S", &socket, "-R", &spec, "here", "exit 3"];
    let (code, _, errors) = Client::start(&setup.work, &args).finish().await;
    assert_eq!(code, Some(3), "{errors}");
    let port = errors.strip_prefix("Allocated port ").unwrap();
    let port = port.strip_suffix(&format!(" for remote forward to {target}\r\n"));
    drop(connect(port.unwrap().parse().unwrap()).await);
}

/// There used to be a limit of 100.
#[tokio::test(flavor = "multi_thread")]
async fn a_browser_can_open_many_connections() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    bssh::utils::descriptors::raise_limit().unwrap();
    let (spec, port) = forwarding(start_echo());
    let _client = Client::start(&setup.work, &["-N", "-L", &spec, "here"]);
    let mut streams = Vec::new();
    for _ in 0..150 {
        streams.push(connect(port).await);
    }
    assert!(streams.iter_mut().all(echoes));
}
