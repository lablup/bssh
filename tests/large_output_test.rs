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

//! End-to-end tests of large outputs and of the memory for them: the real binary
//! against in-process SSH servers.

#![cfg(unix)]

use std::io::Read as _;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[path = "common/client.rs"]
mod client;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use client::{Client, LIMIT, kinds, saved_files, two_hosts, wait_until};
use ssh_server::{BREAK_OFF, GO_ON, TestServer, closed_port, has_received, new_key, workspace};
use terminal::Workspace;

const MB: usize = 1024 * 1024;

/// What the server prints for `lines <count>`, with two blanks before each line.
fn indented_lines(count: usize) -> String {
    (0..count)
        .map(|number| format!("  {number:09}\n"))
        .collect()
}

fn is_empty(directory: &Path) -> bool {
    std::fs::read_dir(directory).unwrap().next().is_none()
}

/// The most memory that a process has needed so far. `None` outside of Linux, where
/// `wait4` tells it. On Linux, that includes what this process had when it started
/// the other one, and the expected outputs of other tests are large.
fn peak_memory(pid: u32) -> Option<usize> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let peak = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))?;
    let kilobytes: usize = peak.trim().strip_suffix(" kB")?.parse().ok()?;
    Some(kilobytes * 1024)
}

/// The most memory that a client needed until its end, in bytes, its exit code and
/// its standard output.
// `wait4` waits instead of the standard library.
#[allow(clippy::zombie_processes)]
async fn run_and_measure(work: &Workspace, args: &[&str]) -> (usize, Option<i32>, String) {
    let mut command = work.command(args);
    command.env("TMPDIR", work.root.join("tmp"));
    command.stdin(Stdio::null()).stdout(Stdio::piped());
    tokio::task::spawn_blocking(move || {
        let mut client = command.spawn().unwrap();
        let mut stdout = client.stdout.take().unwrap();
        let reader = std::thread::spawn(move || {
            let mut text = String::new();
            stdout.read_to_string(&mut text).unwrap();
            text
        });
        let start = Instant::now();
        let mut most = 0;
        loop {
            most = most.max(peak_memory(client.id()).unwrap_or(0));
            let mut status = 0;
            // SAFETY: a structure of numbers, for which all zeros are valid.
            let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
            // SAFETY: the process is a child of this one, and both places are valid.
            let ended = unsafe {
                libc::wait4(
                    client.id() as libc::pid_t,
                    &mut status,
                    libc::WNOHANG,
                    &mut usage,
                )
            };
            if ended != 0 {
                if !cfg!(target_os = "linux") {
                    most = usage.ru_maxrss as usize;
                }
                let code = libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status));
                return (most, code, reader.join().unwrap());
            }
            if start.elapsed() > 2 * LIMIT {
                client.kill().unwrap();
                client.wait().unwrap();
                panic!("the client did not end");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })
    .await
    .unwrap()
}

/// Everything used to stay in memory, several times.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_output_is_complete_and_needs_little_memory() {
    const LINES: usize = 6_000_000;
    let (work, _logs) = two_hosts(TestServer::default()).await;
    let temporary = work.root.join("tmp");
    std::fs::create_dir(&temporary).unwrap();
    let args = ["-H", "a,b", &format!("lines {LINES}")];
    let (memory, code, stdout) = run_and_measure(&work, &args).await;
    assert_eq!(code, Some(0));
    let lines = indented_lines(LINES);
    assert_eq!(stdout.matches(&lines).count(), 2);
    assert!(memory < 100 * MB, "{} MB", memory / MB);
    assert!(is_empty(&temporary));
}

/// It would otherwise be cut without a word.
#[tokio::test(flavor = "multi_thread")]
async fn a_host_whose_output_cannot_be_stored_fails() {
    const LINES: usize = 500_000;
    let (work, _logs) = two_hosts(TestServer::default()).await;
    let lines = format!("lines {LINES}");
    let missing = work.root.join("missing").display().to_string();
    for (variable, value, reason) in [
        (
            "BSSH_MAX_TEMP_OUTPUT_MB",
            "1",
            "which may have 1 MB for all hosts",
        ),
        ("TMPDIR", &missing, "Cannot keep the output in a temporary"),
    ] {
        for hosts in ["a", "a,b"] {
            let mut command = work.command(&["-H", hosts, &lines]);
            command.env(variable, value);
            let (code, stdout, stderr) = Client::spawn(command, false).finish().await;
            let stdout = String::from_utf8(stdout).unwrap();
            assert_eq!(code, Some(1), "{variable} {hosts}: {stderr}");
            assert!(stdout.contains(reason), "{variable} {hosts}: {stderr}");
            assert!(stdout.contains("Use --stream or --output-dir"));
            // What arrived before is shown, without a gap.
            let shown: String = stdout
                .lines()
                .skip_while(|line| *line != "  000000000")
                .take_while(|line| line.starts_with("  0"))
                .map(|line| format!("{line}\n"))
                .collect();
            let count = shown.lines().count();
            assert!(count > 10_000 && count < LINES, "{count}");
            let last_line = shown.trim_end().rfind('\n').unwrap();
            assert!(indented_lines(count).starts_with(&shown[..last_line]));
        }

        // The ways that the message names work.
        for mode in [&["--stream"][..], &["--output-dir", "output"]] {
            let args = [&["-H", "a,b"], mode, &[&lines]].concat();
            let mut command = work.command(&args);
            command.env(variable, value);
            let (code, _, stderr) = Client::spawn(command, false).finish().await;
            assert_eq!(code, Some(0), "{args:?}: {stderr}");
        }
        // Little output needs no file.
        let mut command = work.command(&["-H", "a,b", "both"]);
        command.env(variable, value);
        let (code, _, stderr) = Client::spawn(command, false).finish().await;
        assert_eq!(code, Some(0), "{stderr}");
    }
}

/// `command` with a limit for each of its processes.
fn with_limit(
    mut command: std::process::Command,
    is_for_size: bool,
    limit: libc::rlim_t,
) -> std::process::Command {
    use nix::sys::signal::{SigHandler, Signal, signal};
    use std::os::unix::process::CommandExt as _;

    // SAFETY: all calls are async-signal-safe.
    unsafe {
        command.pre_exec(move || {
            signal(Signal::SIGXFSZ, SigHandler::SigDfl)?;
            let limit = libc::rlimit {
                rlim_cur: limit,
                rlim_max: limit,
            };
            let result = match is_for_size {
                true => libc::setrlimit(libc::RLIMIT_FSIZE, &limit),
                false => libc::setrlimit(libc::RLIMIT_NOFILE, &limit),
            };
            match result {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        });
    }
    command
}

/// The system would otherwise end the client, without the output of any host.
#[tokio::test(flavor = "multi_thread")]
async fn a_limit_for_the_size_of_files_is_an_error() {
    let (work, _logs) = two_hosts(TestServer::default()).await;
    for (mode, place) in [(&[][..], "stdout"), (&["--output-dir", "output"], "stderr")] {
        let args = [&["-H", "a,b"], mode, &["lines 500000"]].concat();
        let command = with_limit(work.command(&args), true, 100_000);
        let (code, stdout, stderr) = Client::spawn(command, false).finish().await;
        let stdout = String::from_utf8(stdout).unwrap();
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        let text = if place == "stdout" { &stdout } else { &stderr };
        assert_eq!(
            text.matches("File too large").count(),
            2,
            "{args:?}: {text}"
        );
        assert_eq!(stdout.contains("  000000000\n"), mode.is_empty());
    }
}

/// The connections need the descriptors first, and the files take turns with the rest.
#[tokio::test(flavor = "multi_thread")]
async fn few_descriptors_are_enough_for_all_files() {
    const HOSTS: usize = 60;
    /// Not enough for a connection and a file of each host.
    const LIMIT: libc::rlim_t = 100;
    let (work, server, names) = many_hosts(HOSTS).await;
    let args = [
        "-H",
        &names,
        "--parallel",
        "60",
        "--output-dir",
        "output",
        "ask",
    ];
    let command = with_limit(work.command(&args), false, LIMIT);
    let client = Client::spawn(command, false);
    // All of them run at the same time, and print again at their end.
    wait_until(has_received(&[server.log], "ask", HOSTS)).await;
    server
        .answer
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (code, _, stderr) = client.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    let files = saved_files(&work.root.join("output"));
    assert_eq!(files.len(), HOSTS + 1);
    for (kind, text) in &files[..HOSTS] {
        assert_eq!(kind, "stdout");
        assert!(text.contains("\n# Exit Status: 0\n"), "{text}");
        assert!(text.ends_with("\n\nname: \nhello\n"), "{text}");
    }
}

/// Not only that of the first host, whose exit status is that of bssh otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn no_run_succeeds_whose_output_is_incomplete() {
    let (work, _logs) = two_hosts(TestServer::default()).await;
    let ssh_config = std::fs::read_to_string(work.root.join("ssh_config")).unwrap();
    // Without a command, each host runs its own one.
    let commands = "Host a\n    RemoteCommand both\nHost b\n    RemoteCommand lines 500000\n";
    work.write_private("ssh_config", &format!("{ssh_config}{commands}"));
    for (limit, expected) in [("1", 1), ("100", 0)] {
        let mut command = work.command(&["-H", "a,b"]);
        command.env("BSSH_MAX_TEMP_OUTPUT_MB", limit);
        let (code, stdout, stderr) = Client::spawn(command, false).finish().await;
        let stdout = String::from_utf8(stdout).unwrap();
        assert!(stdout.contains("  out\n"), "{stderr}");
        assert_eq!(stdout.contains("Error: "), expected == 1, "{stderr}");
        assert_eq!(code, Some(expected), "{limit}: {stderr}");
    }
}

/// Whether the process has a file open that has no name any more.
fn has_unnamed_file(pid: u32) -> bool {
    if cfg!(target_os = "linux") {
        let Ok(open) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            return false;
        };
        return open
            .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
            .any(|target| target.to_string_lossy().ends_with(" (deleted)"));
    }
    // `-Fk` prints the number of names.
    let args = ["-a", "-p", &pid.to_string(), "+L1", "-Fk"];
    let open = std::process::Command::new("/usr/sbin/lsof")
        .args(args)
        .output()
        .unwrap();
    String::from_utf8_lossy(&open.stdout)
        .lines()
        .any(|line| line == "k0")
}

#[tokio::test(flavor = "multi_thread")]
async fn no_temporary_file_stays_or_has_a_name() {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    for signal in [Signal::SIGINT, Signal::SIGKILL] {
        let (work, _logs) = two_hosts(TestServer {
            busy_with: "flood",
            ..Default::default()
        })
        .await;
        let temporary = work.root.join("tmp");
        std::fs::create_dir(&temporary).unwrap();
        let mut command = work.command(&["--batch", "-H", "a,b", "flood"]);
        command.env("TMPDIR", &temporary);
        let mut client = Client::spawn(command, false);
        let pid = client.child.id();
        // It is open once the output is too much for the memory.
        wait_until(|| has_unnamed_file(pid)).await;
        assert!(is_empty(&temporary), "{signal}");
        kill(Pid::from_raw(pid.try_into().unwrap()), signal).unwrap();
        let status = client.wait_and(|_| ()).await;
        assert!(!status.success(), "{signal}: {status:?}");
        assert!(is_empty(&temporary), "{signal}");
    }
}

/// The files used to have only the last 10 MB, and only at the end of all hosts.
#[tokio::test(flavor = "multi_thread")]
async fn the_output_directory_gets_everything() {
    const LINES: usize = 2_000_000;
    let work = workspace(TestServer::default().start().await, closed_port());
    std::fs::create_dir(work.root.join("tmp")).unwrap();
    let args = [
        "-H",
        "a",
        "--output-dir",
        "output",
        &format!("lines {LINES}"),
    ];
    let (memory, code, _) = run_and_measure(&work, &args).await;
    assert_eq!(code, Some(0));
    let files = saved_files(&work.root.join("output"));
    assert_eq!(kinds(&files), ["stdout", "txt"]);
    let (header, text) = files[0].1.split_once("\n\n").unwrap();
    assert!(header.contains("\n# Exit Status: 0\n"), "{header}");
    assert!(!header.contains("Incomplete"), "{header}");
    assert!(text == indented_lines(LINES).replace("  ", ""));
    assert!(memory < 100 * MB, "{} MB", memory / MB);
}

#[tokio::test(flavor = "multi_thread")]
async fn saved_files_grow_while_the_host_runs_and_say_that_the_end_is_missing() {
    let (work, _logs) = two_hosts(TestServer::default()).await;
    let output = work.root.join("output");
    let args = ["-H", "a,b", "--output-dir", "output", GO_ON];
    let mut client = Client::start(&work, &args);
    let texts = || {
        let Ok(directory) = std::fs::read_dir(&output) else {
            return Vec::new();
        };
        let paths = directory.map(|entry| entry.unwrap().path());
        let mut texts: Vec<_> = paths
            .filter(|path| path.extension().is_some_and(|kind| kind != "txt"))
            .filter_map(|path| std::fs::read_to_string(path).ok())
            .filter(|text| text.ends_with("\n\nout\n") || text.ends_with("\n\nerr\n"))
            .collect();
        texts.sort();
        texts
    };
    wait_until(|| texts().len() == 4).await;
    client.child.kill().unwrap();
    client.wait_and(|_| ()).await;
    for text in texts() {
        assert!(text.contains("\n# Incomplete: end missing\n"), "{text}");
        assert!(!text.contains("Exit Status"), "{text}");
    }
    let files = saved_files(&output);
    assert_eq!(
        kinds(&files),
        ["stderr", "stderr", "stdout", "stdout", "txt"]
    );
    let summary = &files[4].1;
    assert!(summary.contains("The run has not ended."), "{summary}");

    // Also if only the connection ends.
    let args = ["-H", "a,b", "--output-dir", "broken", BREAK_OFF];
    let (code, _, _) = Client::start(&work, &args).finish().await;
    assert_eq!(code, Some(1));
    let files = saved_files(&work.root.join("broken"));
    let of_kind = |kind: &str| {
        let files = files.iter().filter(|(of, _)| of == kind);
        files.map(|(_, text)| text.as_str()).collect::<Vec<_>>()
    };
    for text in [of_kind("stdout"), of_kind("stderr")].concat() {
        assert!(text.contains("\n# Incomplete: end missing\n"), "{text}");
    }
    let summary = of_kind("txt")[0];
    assert!(summary.contains("2 failed"), "{summary}");
    assert!(!summary.contains("has not ended"), "{summary}");
}

/// `count` hosts with one server, and their names for `-H`. Only `flood` does not end.
async fn many_hosts(count: usize) -> (Workspace, TestServer, String) {
    let server = TestServer {
        busy_with: "flood",
        ..Default::default()
    };
    let port = server.start().await;
    let work = Workspace::new();
    work.write_key("id", &new_key());
    let names: Vec<_> = (0..count).map(|host| format!("h{host}")).collect();
    let hosts: Vec<_> = names.iter().map(|name| (name.as_str(), port)).collect();
    work.config(&hosts, "    IdentityFile ~/id\n    IdentitiesOnly yes");
    (work, server, names.join(","))
}

/// Each host used to need about 8 MB. The hosts now have to wait earlier.
#[tokio::test(flavor = "multi_thread")]
async fn hosts_wait_for_a_reader_that_does_not_read() {
    const HOSTS: usize = 100;
    let (work, server, names) = many_hosts(HOSTS).await;
    let args = ["-H", &names, "--parallel", "100", "--stream", "flood"];
    let client = Client::start(&work, &args);
    wait_until(has_received(&[server.log], "flood", HOSTS)).await;
    let memory = || {
        let pid = client.child.id().to_string();
        let ps = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output();
        let kilobytes = String::from_utf8(ps.unwrap().stdout).unwrap();
        kilobytes.trim().parse::<usize>().unwrap() * 1024
    };
    // Until it does not grow any more.
    let mut most = memory();
    let mut unchanged = Instant::now();
    while unchanged.elapsed() < Duration::from_secs(2) {
        client::pause(100).await;
        let now = memory();
        if now > most + MB {
            most = now;
            unchanged = Instant::now();
        }
        // It was more than 800 MB, and is about 230 MB.
        assert!(most < 450 * MB, "{} MB", most / MB);
    }
}

/// What waits for the reader counts for all hosts, also for those that are done. It
/// would otherwise be the more, the more hosts there are.
#[tokio::test(flavor = "multi_thread")]
async fn hosts_do_not_start_while_the_output_of_others_waits() {
    const HOSTS: usize = 100;
    /// 1 MB, which used to fit into the queue of a host.
    const COMMAND: &str = "lines 100000";
    let (work, TestServer { log, .. }, names) = many_hosts(HOSTS).await;
    let args = ["-q", "-H", &names, "--parallel", "10", "--stream", COMMAND];
    let client = Client::start(&work, &args);
    wait_until(has_received(&[Arc::clone(&log)], COMMAND, 10)).await;
    let started = || {
        log.lock()
            .unwrap()
            .iter()
            .filter(|it| *it == COMMAND)
            .count()
    };
    // Until no other host starts.
    let mut most = 0;
    let mut unchanged = Instant::now();
    while unchanged.elapsed() < Duration::from_secs(2) {
        client::pause(50).await;
        if started() > most {
            most = started();
            unchanged = Instant::now();
        }
    }
    assert!(most < HOSTS / 2, "{most} hosts have started");
    let (code, stdout, stderr) = client.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout.iter().filter(|byte| **byte == b'\n').count(),
        100_000 * HOSTS
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn quiet_subcommands_print_only_errors() {
    let files = tempfile::tempdir().unwrap();
    std::fs::write(files.path().join("remote.txt"), "text").unwrap();
    std::fs::create_dir(files.path().join("directory")).unwrap();
    std::fs::write(files.path().join("directory/file"), "text").unwrap();
    let server = TestServer {
        files: Some(files.path().to_path_buf()),
        ..Default::default()
    };
    let closed = closed_port();
    let work = workspace(server.start().await, closed);
    std::fs::write(work.root.join("local.txt"), "text").unwrap();
    std::fs::create_dir(work.root.join("tree")).unwrap();
    std::fs::write(work.root.join("tree/1"), "text").unwrap();
    std::fs::write(work.root.join("tree/2"), "text").unwrap();
    for command in [
        &["ping"][..],
        &["upload", "local.txt", "/uploaded.txt"],
        &["upload", "-r", "tree", "/tree"],
        &["download", "/remote.txt", "single"],
        &["download", "/*.txt", "pattern"],
        &["download", "-r", "/directory", "recursive"],
    ] {
        let args = [&["-q", "-H", "a"], command].concat();
        let (code, stdout, stderr) = Client::start(&work, &args).finish().await;
        let stdout = String::from_utf8(stdout).unwrap();
        assert_eq!((code, stdout.as_str()), (Some(0), ""), "{args:?}: {stderr}");
        assert_eq!(stderr, "", "{args:?}");

        let args = [&["-q", "-H", "a,b"], command].concat();
        let (code, stdout, stderr) = Client::start(&work, &args).finish().await;
        let stdout = String::from_utf8(stdout).unwrap();
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert!(stdout.contains("Connection refused"), "{args:?}: {stdout}");
        assert!(stdout.contains(&format!(":{closed}")), "{args:?}: {stdout}");
        for text in ["▶", "►", "═", "successfully", "Connected"] {
            assert!(!stdout.contains(text), "{args:?}: {stdout}");
        }
    }
}
