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

//! End-to-end tests of what the output modes save and return, and of the TUI:
//! the real binary against in-process SSH servers.

#![cfg(unix)]

use std::io::Read as _;
use std::os::fd::AsFd as _;
use std::os::unix::process::CommandExt as _;

#[path = "common/client.rs"]
mod client;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use client::{Client, LIMIT, kinds, saved_files, two_hosts, wait_until};
use ssh_server::{HANG_UP, TestServer, closed_port, has_received, workspace};
use terminal::{RUN_CLIENT, Reply, Workspace, echoes};

// --------------------------------------------------- exit codes and the files

const STRATEGIES: [&[&str]; 3] = [&[], &["--require-all-success"], &["--check-all-nodes"]];

/// How the hosts `a` and `b` end, where `None` is an unreachable host, and the
/// exit code for each of [`STRATEGIES`].
const ENDS: [([Option<u32>; 2], [i32; 3]); 6] = [
    ([Some(0), Some(0)], [0, 0, 0]),
    ([Some(42), Some(0)], [42, 1, 42]),
    ([Some(0), Some(42)], [0, 1, 1]),
    ([None, Some(0)], [1, 1, 1]),
    ([Some(0), None], [0, 1, 1]),
    ([Some(42), None], [42, 1, 42]),
];

async fn hosts_that_end(ends: [Option<u32>; 2]) -> Workspace {
    let mut ports = [0; 2];
    for (port, end) in ports.iter_mut().zip(ends) {
        *port = match end {
            Some(status) => {
                let server = TestServer {
                    status,
                    ..Default::default()
                };
                server.start().await
            }
            None => closed_port(),
        };
    }
    workspace(ports[0], ports[1])
}

#[tokio::test(flavor = "multi_thread")]
async fn the_output_directory_does_not_change_the_exit_code() {
    for (ends, codes) in ENDS {
        let work = hosts_that_end(ends).await;
        for (strategy, expected) in STRATEGIES.iter().zip(codes) {
            let modes: [&[&str]; 3] = [&[], &["--stream"], &["--output-dir", "output"]];
            for mode in modes {
                let args = [&["-H", "a,b"], *strategy, mode, &["both"]].concat();
                let (code, _, stderr) = Client::start(&work, &args).finish().await;
                assert_eq!(code, Some(expected), "{args:?} {ends:?} {stderr}");
            }
        }
    }

    for (end, expected) in [(Some(0), 0), (Some(42), 42), (None, 255)] {
        let work = hosts_that_end([end, None]).await;
        for mode in [&[][..], &["--output-dir", "output"]] {
            let args = [mode, &["a", "both"]].concat();
            let (code, _, stderr) = Client::start(&work, &args).finish().await;
            assert_eq!(code, Some(expected), "{args:?} {stderr}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_that_fails_leaves_one_set_of_files_with_its_status() {
    let work = hosts_that_end([Some(42), None]).await;
    for (command, expected) in [
        ("both", &["error", "stderr", "stdout", "txt"][..]),
        ("silent", &["empty", "error", "txt"]),
    ] {
        let mut client = work.command(&["-H", "a,b", "--output-dir", command, command]);
        // Not UTC, where names with either time would be the same.
        client.env("TZ", "Asia/Seoul");
        let (code, stdout, _) = Client::spawn(client, false).finish().await;
        assert_eq!(code, Some(42));
        let files = saved_files(&work.root.join(command));
        assert_eq!(kinds(&files), expected);
        for (name, content) in &files {
            if !matches!(name.as_str(), "error" | "txt") {
                assert!(content.contains("# Exit Status: 42\n"), "{name}: {content}");
            }
        }
        let (_, summary) = files.last().unwrap();
        assert!(summary.contains("Exit Status: 42 ✗"), "{summary}");
        assert!(summary.contains("0 successful, 2 failed"), "{summary}");

        // Every file has the name that was printed.
        let stdout = String::from_utf8(stdout).unwrap();
        for entry in std::fs::read_dir(work.root.join(command)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            assert!(
                stdout.contains(&name) || name.ends_with(".empty"),
                "{stdout}"
            );
        }
    }
}

// ----------------------------------------------------------------------- TUI

/// Run the client in the TUI, with a shell that reports its exit code.
/// The command is over, whatever happens to the connection.
#[tokio::test(flavor = "multi_thread")]
async fn the_exit_code_counts_if_the_server_hangs_up_first() {
    for status in [0, 3] {
        let server = TestServer {
            status,
            ..Default::default()
        };
        let (work, _) = two_hosts(server).await;
        for args in [
            &["a"][..],
            &["-H", "a,b"],
            &["-H", "a,b", "--stream"],
            &["-H", "a,b", "--output-dir", "output"],
            &["-o", "ControlMaster=yes", "-S", "s", "a"],
        ] {
            for _ in 0..3 {
                let args = [args, &[HANG_UP]].concat();
                let (code, _, stderr) = Client::start(&work, &args).finish().await;
                let status = i32::try_from(status).unwrap();
                assert_eq!(code, Some(status), "{args:?}: {stderr}");
                assert!(!stderr.contains("disconnect"), "{args:?}: {stderr}");
            }
        }
    }
}

async fn run_tui(work: &Workspace, args: &[&str], replies: Vec<(&'static str, Reply)>) -> String {
    work.run_in_shell("\"${client[@]}\"", args, replies).await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_tui_does_not_change_the_exit_code() {
    let mut runs = Vec::new();
    for (ends, codes) in ENDS {
        for (strategy, expected) in STRATEGIES.iter().zip(codes) {
            runs.push(async move {
                let work = hosts_that_end(ends).await;
                let args = [&["-H", "a,b"], *strategy, &["both"]].concat();
                let replies = vec![("All tasks completed", Reply::Type("q"))];
                let output = run_tui(&work, &args, replies).await;
                let status = format!("status={expected}\r\n");
                assert!(output.contains(&status), "{args:?} {ends:?}: {output}");
            });
        }
    }
    futures::future::join_all(runs).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn hosts_that_run_when_the_tui_is_left_count_as_failed() {
    for busy_with in ["wait", "flood"] {
        let server = TestServer {
            busy_with,
            ..Default::default()
        };
        let (work, logs) = two_hosts(server).await;
        let is_busy = has_received(&logs, busy_with, 2);
        let replies = vec![("in progress", Reply::When(is_busy, "q"))];
        let output = run_tui(&work, &["-H", "a,b", busy_with], replies).await;
        assert!(output.contains("status=1\r\n"), "{output}");
        wait_until(has_received(&logs, "disconnected", 2)).await;
    }
}

/// The banner of a server is not drawn into the TUI, nor lost with its screen, and
/// its control characters have no effect in any mode.
#[tokio::test(flavor = "multi_thread")]
async fn a_banner_appears_after_the_tui_without_control_characters() {
    let server = TestServer {
        banner: Some("Welcome\x1b[31m\r\nto the host\x07\n"),
        ..Default::default()
    };
    let shown = "Welcome\\u{1b}[31m\nto the host\\u{7}\n";
    let (work, _logs) = two_hosts(server).await;

    let replies = vec![("All tasks completed", Reply::Type("q"))];
    let output = run_tui(&work, &["-H", "a,b", "both"], replies).await;
    let (screen, after) = output
        .split_once("\x1b[?1049h")
        .and_then(|(_, rest)| rest.rsplit_once("\x1b[?1049l"))
        .expect("the TUI was not shown");
    assert!(screen.contains("All tasks completed"), "{output:?}");
    assert!(!screen.contains("to the host"), "{output:?}");
    let after = after.replace("\r\n", "\n");
    assert_eq!(after.matches(shown).count(), 2, "{output:?}");

    // Also with a log file, as OpenSSH does, and not at all with -q.
    for (args, count) in [
        (&["a", "both"][..], 1),
        (&["-E", "log", "a", "both"], 1),
        (&["-q", "a", "both"], 0),
        (&["-H", "a,b", "--stream", "both"], 2),
    ] {
        let (code, _, stderr) = Client::start(&work, args).finish().await;
        assert_eq!(code, Some(0), "{args:?}: {stderr}");
        assert_eq!(stderr.matches(shown).count(), count, "{args:?}: {stderr:?}");
        assert!(!stderr.contains('\x07'), "{args:?}: {stderr:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signal_that_ends_the_tui_leaves_a_usable_terminal() {
    use nix::sys::signal::Signal;

    for signal in [Signal::SIGTERM, Signal::SIGHUP, Signal::SIGINT] {
        let server = TestServer {
            busy_with: "wait",
            ..Default::default()
        };
        let (work, _logs) = two_hosts(server).await;
        let args = ["-H", "a,b", "wait"];
        let replies = vec![("in progress", Reply::Signal(signal))];
        let output = work.run_in_shell(RUN_CLIENT, &args, replies).await;
        let status = format!("status={}\r\n", 128 + signal as i32);
        assert!(output.contains(&status), "{signal}: {output}");
        assert!(echoes(&output), "{signal}: {output}");
        let left = output.rfind("\x1b[?1049l");
        assert!(left > output.rfind("\x1b[?1049h"), "{signal}: {output}");
    }
}

/// The TUI used to go on without end, with all of a processor, and neither the
/// signal of the closed terminal nor SIGTERM ended it.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_terminal_ends_the_tui() {
    use nix::sys::signal::{SigHandler, Signal, signal};
    use std::os::unix::process::ExitStatusExt as _;

    for ignores_hangup in [false, true] {
        let server = TestServer {
            busy_with: "wait",
            limit: Some(std::time::Duration::from_secs(10)),
            ..Default::default()
        };
        let (work, _logs) = two_hosts(server).await;
        let pty = nix::pty::openpty(
            Some(&nix::pty::Winsize {
                ws_row: 24,
                ws_col: 120,
                ws_xpixel: 0,
                ws_ypixel: 0,
            }),
            None,
        )
        .unwrap();
        // Otherwise the client keeps its own terminal open.
        let flag = nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC);
        nix::fcntl::fcntl(&pty.master, flag).unwrap();
        let mut command = work.command(&["-H", "a,b", "wait"]);
        let slave = pty.slave;
        command
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave);
        // SAFETY: all calls are async-signal-safe.
        unsafe {
            command.pre_exec(move || {
                nix::unistd::setsid()?;
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let action = match ignores_hangup {
                    true => SigHandler::SigIgn,
                    false => SigHandler::SigDfl,
                };
                signal(Signal::SIGHUP, action)?;
                Ok(())
            });
        }
        let mut client = command.spawn().unwrap();
        drop(command);
        let mut screen = std::fs::File::from(pty.master);
        let shown = tokio::task::spawn_blocking(move || {
            let mut shown = Vec::new();
            let mut part = [0; 1024];
            while !String::from_utf8_lossy(&shown).contains("in progress") {
                let count = screen.read(&mut part).unwrap();
                shown.extend_from_slice(&part[..count]);
            }
            // Until the TUI has drawn everything, a failed write would end it.
            let is_quiet = |screen: &std::fs::File| {
                let input = nix::poll::PollFlags::POLLIN;
                let mut screen = [nix::poll::PollFd::new(screen.as_fd(), input)];
                nix::poll::poll(&mut screen, 1000_u16).unwrap() == 0
            };
            while !is_quiet(&screen) {
                let _ = screen.read(&mut part).unwrap();
            }
            // This closes the terminal.
            drop(screen);
        });
        tokio::time::timeout(LIMIT, shown).await.unwrap().unwrap();
        let start = std::time::Instant::now();
        let status = loop {
            if let Some(status) = client.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > LIMIT {
                client.kill().unwrap();
                client.wait().unwrap();
                panic!("the client did not end (SIGHUP ignored: {ignores_hangup})");
            }
            client::pause(50).await;
        };
        if ignores_hangup {
            // The hosts go on, but nobody sees their output.
            assert_eq!(status.code(), Some(1), "{status:?}");
        } else {
            assert_eq!(status.signal(), Some(Signal::SIGHUP as i32), "{status:?}");
        }
    }
}

/// Standard output is a terminal that the client may not control, so the TUI
/// cannot start. The host prints more than the channels hold.
#[tokio::test(flavor = "multi_thread")]
async fn the_run_goes_on_when_the_tui_fails() {
    const LINES: usize = 2_000_000;
    let server = TestServer {
        status: 42,
        ..Default::default()
    };
    let work = workspace(server.start().await, closed_port());
    let pty = nix::pty::openpty(None, None).unwrap();
    let mut command = work.command(&["-H", "a", &format!("lines {LINES}")]);
    let terminal = pty.slave;
    // SAFETY: the call is async-signal-safe.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(std::os::fd::AsRawFd::as_raw_fd(&terminal), 1) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut client = Client::spawn(command, false);
    let mut screen = std::fs::File::from(pty.master);
    let reader = tokio::task::spawn_blocking(move || {
        let mut shown = Vec::new();
        let mut buffer = [0; 65536];
        // Linux reports the end as an error.
        while let Ok(count @ 1..) = screen.read(&mut buffer) {
            shown.extend_from_slice(&buffer[..count]);
        }
        String::from_utf8(shown).unwrap()
    });
    let (code, stderr) = client.exit_code_and_errors().await;
    assert_eq!(code, Some(42), "{stderr}");
    assert!(stderr.contains("The terminal UI failed"), "{stderr}");
    // A full terminal on macOS makes some line breaks "\r\r\n".
    let shown = reader.await.unwrap().replace('\r', "");
    let last = format!("[127.0.0.1] {:09}\n", LINES - 1);
    assert!(shown.contains("[127.0.0.1] 000000000\n") && shown.contains(&last));
}
