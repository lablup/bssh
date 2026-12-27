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

//! End-to-end tests of what the output modes print: the real binary against
//! in-process SSH servers, with pipes that are read slowly, not at all, or
//! closed.

#![cfg(unix)]

use std::io::Read as _;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nix::sys::signal::{SigHandler, Signal, kill, signal};
use nix::unistd::Pid;

#[path = "common/client.rs"]
mod client;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use client::{Client, kinds, pause, saved_files, two_hosts, wait_until};
use ssh_server::{
    BREAK_OFF, GO_ON, TestServer, closed_port, has_received, new_key, numbered_lines, workspace,
};
use terminal::Workspace;

// ------------------------------------------------------------- blocked output

const STREAM: &[&str] = &["-H", "a,b", "--stream"];
const SSH: &[&str] = &["a"];
/// Prints only after the hosts are done.
const NORMAL: &[&str] = &["-H", "a,b"];

#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_ends_a_run_whose_output_nobody_reads() {
    let mut runs = Vec::new();
    for mode in [STREAM, SSH, NORMAL] {
        for command in ["flood", "lines 100000"] {
            if mode == NORMAL && command == "flood" {
                continue;
            }
            for merged in [false, true] {
                for batch in [false, true] {
                    runs.push(tokio::spawn(async move {
                        let (work, logs) = two_hosts(TestServer::default()).await;
                        let options: &[&str] = if batch { &["--batch"] } else { &[] };
                        let args = [options, mode, &[command]].concat();
                        let mut command_line = work.command(&args);
                        // A task that waits for the pipe must not stop the others.
                        command_line.env("TOKIO_WORKER_THREADS", "1");
                        let mut client = Client::spawn(command_line, merged);
                        // The note about the key of the second host may already
                        // wait for the reader.
                        let hosts = if mode == SSH || merged { 1 } else { 2 };
                        // Either prints without end, or only output is left.
                        let event = if command == "flood" {
                            "flood"
                        } else {
                            "disconnected"
                        };
                        wait_until(has_received(&logs, event, hosts)).await;
                        pause(500).await;
                        assert!(client.child.try_wait().unwrap().is_none(), "{args:?}");
                        // Once more until two are close enough together.
                        let mut presses = 0;
                        let status = client
                            .wait_and(|client| {
                                if !batch || presses == 0 {
                                    client.interrupt();
                                }
                                presses += 1;
                            })
                            .await;
                        assert_eq!(status.code(), Some(130), "{args:?} {merged}");
                    }));
                }
            }
        }
    }
    let mut failed = Vec::new();
    for run in runs {
        failed.extend(run.await.err().map(|error| error.to_string()));
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// Fill the pipe behind `writer`, which nobody reads.
fn fill(mut writer: impl std::io::Write + std::os::fd::AsFd) {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};

    fcntl(&writer, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();
    while writer.write(&[b'x'; 512]).is_ok() {}
    fcntl(&writer, FcntlArg::F_SETFL(OFlag::empty())).unwrap();
}

/// The same for the file of `-E`, which may be a pipe as well.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_ends_a_run_that_cannot_write_to_its_log() {
    let (work, logs) = two_hosts(TestServer::default()).await;
    let path = work.root.join("log");
    nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
    // Opening both ends at once does not wait for the other.
    let pipe = std::fs::File::options()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    fill(&pipe);
    let mut command = work.command(&["-E", "log", "--batch", "a", "flood"]);
    command.env("TOKIO_WORKER_THREADS", "1");
    let mut client = Client::spawn(command, false);
    wait_until(has_received(&logs, "connected", 1)).await;
    pause(500).await;
    // Ctrl+C lets the task go on until it is aborted, so this is the time to look.
    assert!(!has_received(&logs, "flood", 1)(), "nothing was blocked");
    client.interrupt();
    assert_eq!(client.exit_code().await, Some(130));
}

/// A named pipe on macOS counts as ready although a write to it then waits.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_ends_a_run_whose_log_is_a_pipe_that_fills_up() {
    let (work, _) = two_hosts(TestServer::default()).await;
    let path = work.root.join("log");
    nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let _pipe = std::fs::File::options()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut command = work.command(&["-vvv", "-E", "log", "a", "flood"]);
    command.env("TOKIO_WORKER_THREADS", "1");
    let mut client = Client::spawn(command, false);
    pause(1500).await;
    assert!(client.child.try_wait().unwrap().is_none());
    let status = client.wait_and(Client::interrupt).await;
    // Before the first host is contacted, the signal itself ends the program.
    assert!(status.code() == Some(130) || status.signal() == Some(libc::SIGINT));
}

/// How many threads `process` has.
fn thread_count(process: u32) -> usize {
    if cfg!(target_os = "linux") {
        return std::fs::read_dir(format!("/proc/{process}/task"))
            .map_or(0, |threads| threads.count());
    }
    let output = std::process::Command::new("/bin/ps")
        .args(["-M", "-p", &process.to_string()])
        .output()
        .unwrap();
    // The first line names the columns.
    output.stdout.iter().filter(|byte| **byte == b'\n').count() - 1
}

/// Every task that waits for the reader takes a thread, and the runtime has only
/// 512 for that. Nothing of it runs anymore once they are used up.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_ends_a_run_with_more_waiting_tasks_than_threads() {
    let to_log = &["-E", "log"][..];
    for options in [&[][..], to_log] {
        let server = TestServer::default();
        let work = Workspace::new();
        work.write_key("id", &new_key());
        work.config(
            &[("h*", server.start().await)],
            "    IdentityFile ~/id\n    IdentitiesOnly yes",
        );
        let path = work.root.join("log");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
        // Opening both ends at once does not wait for the other.
        let _log = std::fs::File::options()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let hosts = [
            "-vvv",
            "-H",
            "h[1-600]",
            "--parallel",
            "600",
            "--stream",
            "run",
        ];
        let mut client = Client::start(&work, &[options, &hosts].concat());
        let process = client.child.id();
        wait_until(|| thread_count(process) > 500).await;
        pause(500).await;
        let status = client.wait_and(Client::interrupt).await;
        assert_eq!(status.code(), Some(130), "{options:?}");
    }
}

/// Ctrl+C lets the waiting tasks go on without their lines being written yet.
#[tokio::test(flavor = "multi_thread")]
async fn one_press_drops_no_line_of_the_log() {
    let server = TestServer::default();
    let work = Workspace::new();
    work.write_key("id", &new_key());
    work.config(
        &[("h*", server.start().await)],
        "    IdentityFile ~/id\n    IdentitiesOnly yes",
    );
    let args = ["-vvv", "-H", "h[1-40]", "--parallel", "40", "true"];
    let mut client = Client::start(&work, &args);
    let process = client.child.id();
    wait_until(|| thread_count(process) > 40).await;
    pause(500).await;
    client.interrupt();
    pause(500).await;
    let (code, log) = client.exit_code_and_errors().await;
    assert_eq!(code, Some(0), "{log}");
    assert!(log.contains("Press Ctrl+C again"), "{log}");
    for line in ["kex: algorithm:", "userauth_success"] {
        assert_eq!(log.matches(line).count(), 40, "{line}: {log}");
    }
}

/// The task of the host then blocks the only thread of the runtime while it
/// writes the note about the new key.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_ends_a_run_that_cannot_write_to_a_full_stderr() {
    let (_reader, full) = std::io::pipe().unwrap();
    fill(&full);

    let (work, logs) = two_hosts(TestServer::default()).await;
    let mut command = work.command(&["--batch", "a", "flood"]);
    command.env("TOKIO_WORKER_THREADS", "1");
    // SAFETY: the call is async-signal-safe.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(std::os::fd::AsRawFd::as_raw_fd(&full), 2) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut client = Client::spawn(command, false);
    wait_until(has_received(&logs, "connected", 1)).await;
    pause(500).await;
    // Ctrl+C lets the task go on until it is aborted, so this is the time to look.
    assert!(!has_received(&logs, "flood", 1)(), "nothing was blocked");
    client.interrupt();
    assert_eq!(client.exit_code().await, Some(130));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signal_ends_a_run_whose_output_nobody_reads() {
    for mode in [STREAM, SSH] {
        let (work, logs) = two_hosts(TestServer::default()).await;
        let mut client = Client::start(&work, &[mode, &["flood"]].concat());
        wait_until(has_received(&logs, "flood", 1)).await;
        pause(500).await;
        let pid = Pid::from_raw(client.child.id().try_into().unwrap());
        kill(pid, Signal::SIGTERM).unwrap();
        let status = client.wait_and(|_| ()).await;
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{mode:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reader_that_pauses_gets_everything_in_order() {
    // 25 MB, more than all buffers hold.
    const LINES: usize = 2_500_000;
    let expected = numbered_lines(LINES);
    let command = format!("lines {LINES}");
    for (mode, prefix) in [(&["-H", "a", "--stream"][..], "[127.0.0.1] "), (SSH, "")] {
        let (work, _) = two_hosts(TestServer::default()).await;
        let client = Client::start(&work, &[mode, &[&command]].concat());
        pause(2000).await;
        let (code, stdout, stderr) = client.finish().await;
        assert_eq!((code, stderr.as_str()), (Some(0), ""));
        let text = String::from_utf8(stdout).unwrap();
        let mut rest = text.as_str();
        if !prefix.is_empty() {
            let start = rest.find(prefix).unwrap();
            rest = &rest[start..];
        }
        for line in expected.lines() {
            rest = rest
                .strip_prefix(prefix)
                .and_then(|rest| rest.strip_prefix(line))
                .and_then(|rest| rest.strip_prefix('\n'))
                .unwrap_or_else(|| panic!("{prefix}{line} is missing"));
        }
        assert_eq!(rest.is_empty(), prefix.is_empty(), "{rest}");
    }
}

// -------------------------------------------------------------- closed output

#[tokio::test(flavor = "multi_thread")]
async fn a_closed_pipe_ends_the_hosts_without_a_message() {
    for (mode, hosts, expected) in [(STREAM, 2, 141), (SSH, 1, 255)] {
        let (work, logs) = two_hosts(TestServer::default()).await;
        let mut client = Client::start(&work, &[mode, &["flood"]].concat());
        client.read_until("xx").await;
        // The other host may still be connecting.
        wait_until(has_received(&logs, "flood", hosts)).await;
        drop(client.stdout.take());
        let end = client.exit_code_and_errors().await;
        assert_eq!(end, (Some(expected), String::new()), "{mode:?}");
        wait_until(has_received(&logs, "disconnected", hosts)).await;
    }
}

/// A line that waits for the reader of the messages must not keep the client.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_pipe_ends_a_run_whose_messages_nobody_reads() {
    for (mode, expected) in [(STREAM, 141), (SSH, 255)] {
        let (work, _) = two_hosts(TestServer::default()).await;
        let mut client = Client::start(&work, &[&["-vvv"], mode, &["flood"]].concat());
        // Output waits for the reader before the messages do, also where Linux gives
        // this user only small pipes because it has many.
        #[cfg(target_os = "linux")]
        nix::fcntl::fcntl(
            client.stdout.as_ref().unwrap(),
            nix::fcntl::FcntlArg::F_SETPIPE_SZ(4096),
        )
        .unwrap();
        let mut messages = client.stderr.take().unwrap();
        let has_output = Arc::new(AtomicBool::new(false));
        let is_enough = has_output.clone();
        let reader = tokio::task::spawn_blocking(move || {
            while !is_enough.load(Ordering::Relaxed) && messages.read(&mut [0; 512]).unwrap() > 0 {}
            messages
        });
        client.read_until("xx").await;
        has_output.store(true, Ordering::Relaxed);
        let _unread = reader.await.unwrap();
        pause(500).await;
        assert!(client.child.try_wait().unwrap().is_none(), "{mode:?}");
        drop(client.stdout.take());
        assert_eq!(client.exit_code().await, Some(expected), "{mode:?}");
    }
}

/// Before the command starts, and while the hosts run.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_pipe_causes_no_panic_in_the_other_modes() {
    let modes: [&[&str]; 3] = [&[], &["--fail-fast"], &["--output-dir", "output"]];
    for mode in modes {
        for is_early in [true, false] {
            let server = TestServer {
                busy_with: "both",
                limit: Some(Duration::from_millis(500)),
                ..Default::default()
            };
            let (work, _) = two_hosts(server).await;
            let args = [&["-H", "a,b"], mode, &["both"]].concat();
            let mut client = Client::start(&work, &args);
            if !is_early {
                client.read_until("both").await;
            }
            drop(client.stdout.take());
            let end = client.exit_code_and_errors().await;
            assert_eq!(end, (Some(141), String::new()), "{args:?} {is_early}");
            if mode.contains(&"--output-dir") {
                let files = saved_files(&work.root.join("output"));
                let expected = ["stderr", "stderr", "stdout", "stdout", "txt"];
                assert_eq!(kinds(&files), expected);
            }
        }
    }
}

/// The version goes to standard error, as with OpenSSH.
#[test]
fn a_closed_standard_error_is_no_reason_to_panic() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let work = Workspace::new();
    let mut client = work.command(&["-V"]);
    client.stderr(writer).stdout(std::process::Stdio::null());
    assert_eq!(client.status().unwrap().code(), Some(0));
}

/// The exit code of `bssh host command` is only for output that is passed on.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_pipe_leaves_the_files_of_a_single_host() {
    let (work, _) = two_hosts(TestServer::default()).await;
    let mut client = Client::start(&work, &["--output-dir", "output", "a", "both"]);
    drop(client.stdout.take());
    let end = client.exit_code_and_errors().await;
    assert_eq!(end, (Some(141), String::new()));
    let files = saved_files(&work.root.join("output"));
    assert_eq!(kinds(&files), ["stderr", "stdout", "txt"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_closed_stderr_ends_nothing() {
    for (mode, expected) in [
        (&["-H", "a", "--stream"][..], "[127.0.0.1] out\n"),
        (SSH, "out\n"),
    ] {
        let server = TestServer {
            status: 42,
            ..Default::default()
        };
        let (work, _) = two_hosts(server).await;
        let mut client = Client::start(&work, &[mode, &["both"]].concat());
        drop(client.stderr.take());
        let stdout = Client::read_to_end(client.stdout.take().unwrap());
        assert_eq!(client.exit_code().await, Some(42), "{mode:?}");
        let stdout = String::from_utf8(stdout.await.unwrap()).unwrap();
        assert!(stdout.contains(expected), "{stdout}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn another_write_error_is_reported_once_and_the_hosts_go_on() {
    let (work, logs) = two_hosts(TestServer::default()).await;
    let command = work.command(&["-H", "a,b", "--stream", "lines 100000"]);
    let command = with_full_disk(&work, command, 100_000);
    let (code, _, stderr) = Client::spawn(command, false).finish().await;
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(stderr.contains("Could not write to standard output"));
    wait_until(has_received(&logs, "disconnected", 2)).await;
}

/// Also if the run has failed before, because the output of a host is incomplete.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_error_is_reported_after_another_failure() {
    let (work, _) = two_hosts(TestServer::default()).await;
    let mut command = work.command(&["-H", "a,b", "lines 500000"]);
    // Each host prints between 0.6 and 1 MB until there is no more room.
    command.env("BSSH_MAX_TEMP_OUTPUT_MB", "1");
    let command = with_full_disk(&work, command, 1_100_000);
    let (code, _, stderr) = Client::spawn(command, false).finish().await;
    let stdout = std::fs::read_to_string(work.root.join("full")).unwrap();
    let errors = stdout.matches("Error: The output is too large").count();
    assert_eq!((code, errors), (Some(1), 1), "{stderr}");
    assert!(
        stderr.contains("Could not write to standard output"),
        "{stderr}"
    );
}

/// A shared connection used to cut the output and to end with 0.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_error_is_reported_with_a_control_master() {
    let (work, logs) = two_hosts(TestServer::default()).await;
    let path = format!("ControlPath={}", work.root.join("s").display());
    let master = ["-o", &path, "-o", "ControlMaster=yes"];
    let own = [&master[..], &["a", "lines 100000"]].concat();
    let command = with_full_disk(&work, work.command(&own), 100_000);
    let (code, _, stderr) = Client::spawn(command, false).finish().await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("Could not write to standard output"),
        "{stderr}"
    );

    let master = Client::start(&work, &[&master[..], &["-N", "a"]].concat());
    wait_until(|| work.root.join("s").exists()).await;
    let command = work.command(&["-o", &path, "a", "lines 100000"]);
    let command = with_full_disk(&work, command, 100_000);
    let (code, _, stderr) = Client::spawn(command, false).finish().await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("Could not write to standard output"),
        "{stderr}"
    );
    let logins = logs[0]
        .lock()
        .unwrap()
        .iter()
        .filter(|event| *event == "connected")
        .count();
    assert_eq!(logins, 2);
    drop(master);
}

/// The files say it as well, but a script may read only the summary.
#[tokio::test(flavor = "multi_thread")]
async fn the_summary_names_hosts_whose_output_is_not_saved() {
    let (work, _) = two_hosts(TestServer::default()).await;
    let ssh_config = std::fs::read_to_string(work.root.join("ssh_config")).unwrap();
    // Without a command, each host runs its own one.
    let commands = "Host a\n    RemoteCommand lines 100000\nHost b\n    RemoteCommand both\n";
    work.write_private("ssh_config", &format!("{ssh_config}{commands}"));
    let command = work.command(&["-H", "a,b", "--output-dir", "output"]);
    let (code, _, stderr) = Client::spawn(with_full_disk(&work, command, 100_000), false)
        .finish()
        .await;
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(stderr.matches("Failed to write").count(), 1, "{stderr}");
    let files = saved_files(&work.root.join("output"));
    let summary = &files.iter().find(|(kind, _)| kind == "txt").unwrap().1;
    let statuses: Vec<_> = summary
        .lines()
        .filter_map(|line| Some(line.split_once("Exit Status: ")?.1))
        .collect();
    let expected = ["0 ✓ (not all output could be saved)", "0 ✓"];
    assert_eq!(statuses, expected, "{summary}");
}

/// `command` with a file as standard output that takes only its first `size` bytes.
fn with_full_disk(
    work: &Workspace,
    mut command: std::process::Command,
    size: libc::rlim_t,
) -> std::process::Command {
    let file = std::fs::File::create(work.root.join("full")).unwrap();
    // SAFETY: all calls are async-signal-safe.
    unsafe {
        command.pre_exec(move || {
            // The client has to let writes beyond the limit fail, as on a full disk.
            signal(Signal::SIGXFSZ, SigHandler::SigDfl)?;
            let limit = libc::rlimit {
                rlim_cur: size,
                rlim_max: size,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0
                || libc::dup2(std::os::fd::AsRawFd::as_raw_fd(&file), 1) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command
}

// ------------------------------------------------------------ lines in parts

#[tokio::test(flavor = "multi_thread")]
async fn a_line_that_arrives_in_parts_is_printed_once() {
    let (work, _) = two_hosts(TestServer::default()).await;
    let (code, stdout, _) = Client::start(&work, &["a", "parts"]).finish().await;
    assert_eq!(code, Some(0));
    assert_eq!(stdout, b"par\xe2\x82\xactial\n\0\xff");

    for (options, start, end) in [
        (&["-H", "a"][..], "\n[127.0.0.1", "] "),
        // The port follows the address, as both hosts have the same one.
        (&["-H", "a,b"], "\n[127.0.0.1:", "] "),
        (&["-H", "a,b", "--no-prefix"], "\n", ""),
    ] {
        let args = [options, &["--stream", "parts"]].concat();
        let line = format!("{end}par\u{20ac}tial\n");
        // The last line is no text and stays as it is.
        let last = [end.as_bytes(), b"\0\xff\n"].concat();
        let has = |stdout: &[u8], part: &[u8]| stdout.windows(part.len()).any(|seen| seen == part);
        let is_whole = |stdout: &[u8]| {
            [start.as_bytes(), line.as_bytes(), &last]
                .iter()
                .all(|part| has(stdout, part))
        };
        // On a very busy machine the parts may arrive too far apart.
        let mut stdout = Vec::new();
        for _ in 0..5 {
            stdout = Client::start(&work, &args).finish().await.1;
            if is_whole(&stdout) {
                break;
            }
        }
        let shown = String::from_utf8_lossy(&stdout);
        assert!(is_whole(&stdout), "{args:?}: {shown}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_question_appears_while_the_command_waits() {
    let server = TestServer::default();
    let work = workspace(server.start().await, closed_port());
    let mut client = Client::start(&work, &["-H", "a", "--stream", "ask"]);
    let mut shown = client.read_until("[127.0.0.1] name: \n").await;
    server.answer.store(true, Ordering::SeqCst);
    let (code, stdout, _) = client.finish().await;
    assert_eq!(code, Some(0));
    shown.push_str(&String::from_utf8(stdout).unwrap());
    assert!(
        shown.contains("[127.0.0.1] name: \n[127.0.0.1] hello\n"),
        "{shown}"
    );
}

/// Everything that a host printed appears in every mode: what its command wrote
/// to standard error although it was successful, and what came before the end of
/// the connection or of the time. Only `--stream` and `--output-dir` showed it.
#[tokio::test(flavor = "multi_thread")]
async fn no_output_of_a_host_gets_lost() {
    let (work, _) = two_hosts(TestServer::default()).await;
    let limit = &["--timeout", "2"][..];
    for (command, limit, code) in [
        ("both", &[][..], 0),
        (BREAK_OFF, &[], 1),
        (GO_ON, limit, 124),
    ] {
        for mode in [&[][..], &["--stream"], &["--output-dir", "files"]] {
            let args = [&["-H", "a,b"][..], mode, limit, &[command]].concat();
            let (status, stdout, stderr) = Client::start(&work, &args).finish().await;
            assert_eq!(status, Some(code), "{args:?}: {stderr}");
            let shown = match mode {
                ["--output-dir", directory] => {
                    let files = std::fs::read_dir(work.root.join(directory)).unwrap();
                    let texts = files.map(|file| {
                        std::fs::read_to_string(file.unwrap().path()).unwrap_or_default()
                    });
                    let shown = texts.collect::<Vec<_>>().join("\n");
                    std::fs::remove_dir_all(work.root.join(directory)).unwrap();
                    shown
                }
                _ => String::from_utf8(stdout).unwrap() + &stderr,
            };
            for part in ["out", "err"] {
                // Without the prefix or the indentation.
                let texts = shown
                    .lines()
                    .map(|line| line.rsplit("] ").next().unwrap().trim());
                let count = texts.filter(|text| *text == part);
                assert_eq!(count.count(), 2, "{args:?}, {part}: {shown}");
            }
        }
    }
}

/// Another program gets the lines of a host as they are.
#[tokio::test(flavor = "multi_thread")]
async fn long_lines_are_only_wrapped_for_a_terminal() {
    let (work, _) = two_hosts(TestServer::default()).await;
    let command = format!("say {}", "long ".repeat(100));
    let (status, stdout, stderr) = Client::start(&work, &["-H", "a,b", &command])
        .finish()
        .await;
    assert_eq!(status, Some(0), "{stderr}");
    let stdout = String::from_utf8(stdout).unwrap();
    let printed = "long ".repeat(100);
    let whole = stdout.lines().filter(|line| line.trim() == printed.trim());
    // The header names the command as well.
    assert_eq!(whole.count(), 2, "{stdout}");
}

/// The code used to be 0, as if everything had been done.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_ends_a_connection_without_a_session_with_its_code() {
    let (work, _) = two_hosts(TestServer::default()).await;
    let options = ["-o", "PermitLocalCommand=yes", "-o", "LocalCommand=echo on"];
    // Until bssh waits, the signal has its usual effect. That can take longer on
    // a busy machine.
    for millis in [300, 1000, 5000, 20_000] {
        let mut client = Client::start(&work, &[&options[..], &["-N", "a"]].concat());
        client.read_until("on\n").await;
        pause(millis).await;
        client.interrupt();
        if let Some(code) = client.exit_code().await {
            assert_eq!(code, 130);
            return;
        }
    }
    panic!("the signal always ended the process at once");
}
