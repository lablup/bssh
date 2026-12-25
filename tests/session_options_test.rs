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

//! Sessions in which bssh follows `ssh`: terminals, escape characters,
//! `RemoteCommand`, quiet modes, and what SIGINT, SIGTERM and SIGHUP end. The real
//! program runs against the `sshd` of the system.

#![cfg(unix)]

use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::Path;
use std::process::{Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::{SigHandler, Signal, kill, signal};
use nix::unistd::Pid;

#[path = "common/control_master.rs"]
mod control_master;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;

use control_master::{Setup, run, stderr, stdout, wait_until};

const NO_TERMINAL: &str = "Pseudo-terminal will not be allocated because stdin is not a terminal.";

async fn bssh(setup: &Setup, args: &[&str], input: &str) -> Output {
    let _ = std::fs::remove_file(setup.path(".ssh/known_hosts"));
    run(setup.work.command(args), input).await
}

/// `ssh` obeys them there, which no script expects.
#[tokio::test(flavor = "multi_thread")]
async fn escape_characters_only_count_at_a_terminal() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let socket = setup.socket();
    for sharing in [&[][..], &["-S", &socket]] {
        let args = [sharing, &["-tt", "here"]].concat();
        let shell = bssh(&setup, &args, "~.\nexit 4\n").await;
        assert_eq!(shell.status.code(), Some(4), "{sharing:?}: {shell:?}");
        let args = [&args[..], &["read -r line; echo \"got $line\"; exit 4"]].concat();
        let command = bssh(&setup, &args, "~.\n").await;
        assert_eq!(command.status.code(), Some(4), "{sharing:?}: {command:?}");
        assert!(stdout(&command).contains("got ~."), "{command:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_terminal_without_a_local_one_needs_tt() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let test = "test -t 0 && echo terminal || echo none";
    let socket = setup.socket();
    for (args, expected, messages) in [
        (&["-t", "here"][..], "none", 1),
        (&["-t", "-S", &socket, "here"], "none", 1),
        (&["-t", "-H", "here,other"], "none", 1),
        (&["-t", "-H", "here,other", "--stream"], "none", 1),
        (&["-t", "-f", "here"], "none", 1),
        (&["-T", "-t", "here"], "none", 1),
        (&["-o", "RequestTTY=yes", "here"], "none", 1),
        (&["-t", "-o", "RequestTTY=force", "here"], "none", 1),
        (&["-q", "-t", "here"], "none", 0),
        (&["-o", "LogLevel=ERROR", "-t", "here"], "none", 0),
        (&["-tt", "-T", "here"], "none", 0),
        (&["here"], "none", 0),
        (&["-tt", "here"], "terminal", 0),
        (&["-t", "-t", "here"], "terminal", 0),
        (&["-tt", "-S", &socket, "here"], "terminal", 0),
        (&["-tt", "-H", "here,other"], "terminal", 0),
        (&["-o", "RequestTTY=force", "here"], "terminal", 0),
    ] {
        let output = bssh(&setup, &[args, &[test]].concat(), "").await;
        assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
        assert!(stdout(&output).contains(expected), "{args:?}: {output:?}");
        let count = stderr(&output).matches(NO_TERMINAL).count();
        assert_eq!(count, messages, "{args:?}: {output:?}");
    }
}

/// Each host has its own one.
#[tokio::test(flavor = "multi_thread")]
async fn remote_commands_of_several_hosts() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let config = std::fs::read_to_string(setup.path("ssh_config")).unwrap();
    let config = format!(
        "Host here\n    RemoteCommand echo first %n\nHost other\n    RemoteCommand echo second %n; exit 3\n\
         Host third\n    HostName 127.0.0.1\n    RemoteCommand none\n{config}"
    );
    setup.work.write_private("ssh_config", &config);
    let output_dir = setup.path("output");
    for mode in [
        &["-H", "here,other"][..],
        &["-H", "here,other", "--stream"],
        &["-H", "here,other", "--output-dir", &output_dir],
    ] {
        let args = [&["--check-all-nodes"][..], mode].concat();
        let output = bssh(&setup, &args, "").await;
        let mut shown = stdout(&output);
        if mode.contains(&"--output-dir") {
            assert_eq!(output.status.code(), Some(1), "{mode:?}: {output:?}");
            for entry in std::fs::read_dir(&output_dir).unwrap() {
                shown += &std::fs::read_to_string(entry.unwrap().path()).unwrap();
            }
        }
        for line in ["first here", "second other"] {
            assert!(shown.contains(line), "{mode:?}: {shown}: {output:?}");
        }
    }
    for (args, message) in [
        (&["-H", "here,third"][..], "RemoteCommand for third"),
        (&["-H", "third"], "No command specified"),
        // No session is wanted there, so nothing would run.
        (
            &["-o", "SessionType=none", "-H", "here,other"],
            "No command specified",
        ),
        (
            &["-H", "here,other", "true"],
            "RemoteCommand cannot be used",
        ),
    ] {
        let output = bssh(&setup, args, "").await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        let shown = stdout(&output) + &stderr(&output);
        assert!(shown.contains(message), "{args:?}: {output:?}");
        assert!(!shown.contains("first here"), "{args:?}: {output:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn quiet_runs_only_show_the_output_of_the_hosts() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let output_dir = setup.path("output");
    let command = "echo out; echo err >&2; exit 3";
    for (option, is_quiet) in [
        (&["-q"][..], true),
        (&["-o", "LogLevel=QUIET"], true),
        (&["-o", "LogLevel=error"], false),
        (&["-o", "LogLevel=FATAL"], false),
    ] {
        for (mode, is_single) in [
            (&["here"][..], true),
            (&["-J", "other", "here"], true),
            (&["-H", "here,other"], false),
            (&["-H", "here,other", "--stream"], false),
            (&["-H", "here,other", "--output-dir", &output_dir], false),
        ] {
            let args = [option, mode, &[command]].concat();
            let output = bssh(&setup, &args, "").await;
            assert_eq!(output.status.code(), Some(3), "{args:?}: {output:?}");
            let (out, err) = (stdout(&output), stderr(&output));
            assert!(!err.contains("Permanently added"), "{args:?}: {output:?}");
            if is_single {
                assert_eq!((&*out, &*err), ("out\n", "err\n"), "{args:?}");
                continue;
            }
            for text in ["Executing", "Summary:"] {
                let is_shown = out.contains(text) || err.contains(text);
                assert_eq!(is_shown, !is_quiet, "{text} {args:?}: {output:?}");
            }
            if mode.contains(&"--output-dir") {
                assert_eq!(out.contains("output"), !is_quiet, "{args:?}: {output:?}");
            } else {
                assert_eq!(out.matches("out\n").count(), 2, "{args:?}: {output:?}");
            }
        }
    }
    // The keys were stored all the same, and other runs say so.
    let output = bssh(&setup, &["-H", "here", "true"], "").await;
    assert!(stderr(&output).contains("Permanently added"), "{output:?}");
}

/// Starts with the default actions of the signals, which who starts the tests may
/// ignore.
fn start(mut command: Command) -> std::process::Child {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: these calls are async-signal-safe.
    unsafe {
        command.pre_exec(|| {
            nix::unistd::setsid()?;
            for number in [Signal::SIGHUP, Signal::SIGINT, Signal::SIGTERM] {
                signal(number, SigHandler::SigDfl)?;
            }
            Ok(())
        });
    }
    command.spawn().unwrap()
}

fn end(mut child: std::process::Child) -> (ExitStatus, String) {
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            panic!("it goes on: {:?}", child.wait_with_output());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    (output.status, stdout(&output) + &stderr(&output))
}

#[test]
fn signals_leave_no_socket_of_a_forwarding() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let socket = setup.path("forward");
    let forward = format!("{socket}:127.0.0.1:1");
    let started = setup.path("started");
    let wait = format!("echo > {started}; exec sleep 60");
    let control = setup.path("control");
    for args in [
        &["-N", "-L", &forward, "here"][..],
        &["-L", &forward, "here", &wait],
        &["-tt", "-L", &forward, "here", &wait],
        &["-M", "-S", &control, "-L", &forward, "here", &wait],
    ] {
        for number in [Signal::SIGTERM, Signal::SIGHUP, Signal::SIGINT] {
            let _ = std::fs::remove_file(&started);
            let client = start(setup.work.command(args));
            wait_until(|| Path::new(&socket).exists());
            wait_until(|| args[0] == "-N" || Path::new(&started).exists());
            kill(Pid::from_raw(client.id() as i32), number).unwrap();
            let (status, shown) = end(client);
            if number != Signal::SIGINT {
                let expected = [Some(number as i32), None];
                assert!(expected.contains(&status.signal()), "{status}: {shown}");
            }
            assert!(!Path::new(&socket).exists(), "{number} {args:?}: {shown}");
            assert!(!Path::new(&control).exists(), "{number} {args:?}: {shown}");
        }
    }
}

/// A session of its own hears Ctrl+C only once it waits, which can be long after the
/// socket exists.
#[test]
fn ctrl_c_before_the_session_leaves_no_socket_of_a_forwarding() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let socket = setup.path("forward");
    let forward = format!("{socket}:127.0.0.1:1");
    let started = setup.path("started");
    // It must not keep the output of the client open.
    let command = format!(
        "LocalCommand=exec >/dev/null 2>&1; echo > {started}; \
         while test -e {started}; do sleep 0.1; done"
    );
    let options = ["-o", "PermitLocalCommand=yes", "-o", &command];
    for args in [
        &["-N", "-L", &forward, "here"][..],
        &["-L", &forward, "here", "true"],
    ] {
        let client = start(setup.work.command(&[&options, args].concat()));
        wait_until(|| Path::new(&started).exists());
        assert!(Path::new(&socket).exists(), "{args:?}");
        kill(Pid::from_raw(client.id() as i32), Signal::SIGINT).unwrap();
        let (status, shown) = end(client);
        std::fs::remove_file(&started).unwrap();
        assert!(!status.success(), "{args:?}: {shown}");
        assert!(!Path::new(&socket).exists(), "{status} {args:?}: {shown}");
    }
}

#[test]
fn no_way_to_end_leaves_a_socket_of_a_forwarding() {
    let Some(mut setup) = Setup::without_master() else {
        return;
    };
    let socket = setup.path("forward");
    let forward = format!("{socket}:127.0.0.1:1");
    let control = setup.path("control");
    let output_dir = setup.path("output");
    for args in [
        &["-L", &forward, "here", "true"][..],
        &["-L", &forward, "here", "exit 3"],
        &["-tt", "-L", &forward, "here", "true"],
        &["-M", "-S", &control, "-L", &forward, "here", "true"],
        &["-L", &forward, "-H", "here", "true"],
        &[
            "-L",
            &forward,
            "-H",
            "here",
            "--output-dir",
            &output_dir,
            "true",
        ],
        &["-L", &forward, "-H", "here", "ping"],
        // Another forwarding fails.
        &[
            "-o",
            "ExitOnForwardFailure=yes",
            "-L",
            &forward,
            "-L",
            &forward,
            "here",
            "true",
        ],
    ] {
        let (status, shown) = end(start(setup.work.command(args)));
        assert!(!Path::new(&socket).exists(), "{status} {args:?}: {shown}");
    }
    // The connection ends.
    let port = setup.start_server("third");
    let relay = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let relay_port = relay.local_addr().unwrap().port().to_string();
    let client = start(
        setup
            .work
            .command(&["-N", "-L", &forward, "-p", &relay_port, "here"]),
    );
    let near = relay.accept().unwrap().0;
    let far = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    for (from, to) in [(&near, &far), (&far, &near)] {
        let (mut from, mut to) = (from.try_clone().unwrap(), to.try_clone().unwrap());
        std::thread::spawn(move || std::io::copy(&mut from, &mut to));
    }
    wait_until(|| Path::new(&socket).exists());
    near.shutdown(Shutdown::Both).unwrap();
    let (status, shown) = end(client);
    assert_eq!(status.code(), Some(255), "{shown}");
    assert!(!Path::new(&socket).exists(), "{shown}");
}

/// There is nothing to report on, and no other host to go on with.
#[test]
fn the_first_ctrl_c_ends_a_command_on_one_host() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let started = setup.path("started");
    let wait = format!("echo > {started}; exec sleep 60");
    let output_dir = setup.path("output");
    for args in [
        &["here"][..],
        &["-H", "here"],
        &["-H", "here", "--stream"],
        &["-H", "here", "--output-dir", &output_dir],
    ] {
        let _ = std::fs::remove_file(&started);
        let client = start(setup.work.command(&[args, &[&*wait]].concat()));
        wait_until(|| Path::new(&started).exists());
        kill(Pid::from_raw(client.id() as i32), Signal::SIGINT).unwrap();
        let (status, shown) = end(client);
        assert_eq!(status.code(), Some(130), "{args:?}: {shown}");
        assert!(!shown.contains("Ctrl+C"), "{args:?}: {shown}");
    }
}
