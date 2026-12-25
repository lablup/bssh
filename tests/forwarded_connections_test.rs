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
use std::time::{Duration, Instant};

use client::{Client, LIMIT, pause, wait_until};
use control_master::Setup;
use nix::sys::signal::{SigHandler, Signal, kill, signal};
use nix::unistd::Pid;
use terminal::Reply;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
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

/// More than all buffers and windows on the way hold.
const MUCH: usize = 4_000_000;

/// Other data for each connection and direction.
fn content(seed: u8) -> Vec<u8> {
    (0..MUCH)
        .map(|at| (at ^ (at >> 8) ^ (at >> 16)) as u8 ^ seed)
        .collect()
}

/// Send `data` and its end while receiving, and return what arrives until the end.
async fn exchange(stream: impl AsyncRead + AsyncWrite, data: Vec<u8>) -> Vec<u8> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut received = Vec::new();
    let (sent, read) = tokio::join!(
        async {
            writer.write_all(&data).await?;
            writer.shutdown().await
        },
        reader.read_to_end(&mut received)
    );
    sent.unwrap();
    read.unwrap();
    received
}

/// The first byte of a connection tells which one it is. Returns the port, and which
/// connections have received the right data.
async fn start_exchanges() -> (u16, UnboundedReceiver<(u8, bool)>) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let (results, received) = unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let results = results.clone();
            tokio::spawn(async move {
                // A test for the port sends nothing.
                if let Ok(number) = stream.read_u8().await {
                    let received = exchange(stream, content(2 * number)).await;
                    let _ = results.send((number, received == content(2 * number + 1)));
                }
            });
        }
    });
    (port, received)
}

/// Ask a SOCKS server for a connection to this port.
async fn ask_for(stream: &mut tokio::net::TcpStream, port: u16) {
    let [high, low] = port.to_be_bytes();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut answer = [0; 2];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer, [5, 0]);
    let request = [5, 1, 0, 1, 127, 0, 0, 1, high, low];
    stream.write_all(&request).await.unwrap();
    let mut answer = [0; 10];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer[..2], [5, 0]);
}

/// All kinds of forwardings at once over one connection, each with connections that
/// carry much in both directions at the same time.
#[tokio::test(flavor = "multi_thread")]
async fn forwardings_carry_much_in_both_directions() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let (target, mut results) = start_exchanges().await;
    let [local, dynamic, remote, remote_dynamic] = [(); 4].map(|()| unused_port());
    let socket = setup.path("remote");
    let address = format!("127.0.0.1:{target}");
    let local_spec = format!("{local}:{address}");
    let remote_spec = format!("{remote}:{address}");
    let socket_spec = format!("{socket}:{address}");
    let _client = Client::start(
        &setup.work,
        &[
            &["-N", "-L", &local_spec, "-D", &dynamic.to_string()][..],
            &["-R", &remote_spec, "-R", &remote_dynamic.to_string()],
            &["-R", &socket_spec, "here"],
        ]
        .concat(),
    );
    let ports = [local, dynamic, remote, remote_dynamic];
    wait_until(|| std::path::Path::new(&socket).exists() && !ports.into_iter().any(is_free)).await;

    let mut exchanges = tokio::task::JoinSet::new();
    for number in 0..10 {
        let socket = socket.clone();
        exchanges.spawn(async move {
            let data = content(2 * number + 1);
            let received = if let Some(&port) = ports.get(usize::from(number) % 5) {
                let mut stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                    .await
                    .unwrap();
                if port == dynamic || port == remote_dynamic {
                    ask_for(&mut stream, target).await;
                }
                stream.write_u8(number).await.unwrap();
                exchange(stream, data).await
            } else {
                let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
                stream.write_u8(number).await.unwrap();
                exchange(stream, data).await
            };
            assert!(
                received == content(2 * number),
                "{number}: {}",
                received.len()
            );
        });
    }
    let all = async {
        exchanges.join_all().await;
        for _ in 0..10 {
            let (number, is_right) = results.recv().await.unwrap();
            assert!(is_right, "{number}");
        }
    };
    let result = tokio::time::timeout(Duration::from_secs(120), all).await;
    result.expect("they stop");
}

/// The TUI handles the signals while the forwardings of its hosts start.
#[tokio::test(flavor = "multi_thread")]
async fn a_signal_to_the_tui_leaves_no_socket_of_a_forwarding() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let runs = [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP].map(|signal| {
        let setup = &setup;
        async move {
            let socket = setup.path(&format!("tui-{}", signal as i32));
            let forward = format!("{socket}:127.0.0.1:1");
            let args = ["-H", "here,other", "-L", &forward, "sleep 60"];
            let exists = {
                let socket = socket.clone();
                move || std::path::Path::new(&socket).exists()
            };
            let replies = vec![
                ("in progress", Reply::When(Box::new(exists), "")),
                ("", Reply::Signal(signal)),
            ];
            let script = "\"${client[@]}\"";
            let output = setup.work.run_in_shell(script, &args, replies).await;
            let status = format!("status={}\r\n", 128 + signal as i32);
            assert!(output.contains(&status), "{output}");
            assert!(!std::path::Path::new(&socket).exists(), "{signal}");
        }
    });
    futures::future::join_all(runs).await;
}

/// Nobody listens at the target. The program at the other end is told so, instead of
/// waiting for good.
#[tokio::test(flavor = "multi_thread")]
async fn a_remote_forwarding_without_a_target_ends_its_connections() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let [closed, to_port, to_socket, dynamic] = [(); 4].map(|()| unused_port());
    let _client = Client::start(
        &setup.work,
        &[
            &["-N", "-R", &format!("{to_port}:127.0.0.1:{closed}")][..],
            &["-R", &format!("{to_socket}:{}", setup.path("missing"))],
            &["-R", &dynamic.to_string(), "here"],
        ]
        .concat(),
    );
    let ports = [to_port, to_socket, dynamic];
    wait_until(|| !ports.into_iter().any(is_free)).await;
    for port in ports {
        let mut stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        stream.write_all(b"no SOCKS\n").await.unwrap();
        let mut received = Vec::new();
        let end = tokio::time::timeout(LIMIT, stream.read_to_end(&mut received)).await;
        // It may be a reset.
        let _ = end.unwrap_or_else(|_| panic!("the connection to {port} stays open"));
        assert!(received.is_empty(), "{received:?}");
    }
}

/// A client that sends its request, its data and its end at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_remote_socks_client_need_not_wait_for_answers() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let dynamic = unused_port();
    let _client = Client::start(&setup.work, &["-N", "-R", &dynamic.to_string(), "here"]);
    wait_until(|| !is_free(dynamic)).await;
    let [high, low] = start_echo().to_be_bytes();
    let socks5 = [&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, high, low][..], b"data"].concat();
    let socks4 = [&[4, 1, high, low, 127, 0, 0, 1, 0][..], b"data"].concat();
    for (request, answer_length) in [(socks5, 12), (socks4, 8)] {
        let mut stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, dynamic))
            .await
            .unwrap();
        stream.write_all(&request).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut received = Vec::new();
        let end = tokio::time::timeout(LIMIT, stream.read_to_end(&mut received)).await;
        end.expect("it stops").unwrap();
        assert_eq!(received.get(answer_length..), Some(&b"data"[..]));
    }
}
