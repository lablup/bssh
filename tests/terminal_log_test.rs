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

//! What `-v` shows on a terminal, in every mode of the real program.

#![cfg(unix)]

#[path = "common/client.rs"]
mod client;
#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::process::CommandExt as _;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use client::{Client, LIMIT, pause, two_hosts};
use login_server::{Mode, new_key, start_recording_server};
use nix::sys::signal::Signal;
use ssh_server::{TestServer, has_received};
use terminal::{RUN_CLIENT, Reply, Workspace};

/// A message from before the first connection, and the source of those about it.
const START: &str = "bssh::config::loader";
const CONNECTION: &str = "russh::";

/// What the server of `Mode::Code` asks.
/// Hosts with the same address have the port in front of it.
const QUESTION: &str = ") Code: ";

/// What is on the usual screen, and what is drawn on the screen of the TUI.
fn around_the_tui(output: &str) -> (String, String) {
    let (mut outside, mut inside) = (String::new(), String::new());
    for (index, part) in output.split("\x1b[?1049h").enumerate() {
        match part.split_once("\x1b[?1049l") {
            Some((shown, rest)) if index > 0 => {
                inside += shown;
                outside += rest;
            }
            _ => outside += part,
        }
    }
    (outside, inside)
}

async fn hosts() -> Workspace {
    let (work, _) = two_hosts(TestServer::default()).await;
    work.write_private("file", "content");
    work
}

async fn show(work: &Workspace, args: &[&str]) -> String {
    let args = [&["-vv"], args].concat();
    work.run_on_tty(&args, &[]).await.1
}

#[tokio::test(flavor = "multi_thread")]
async fn runs_without_the_tui_show_the_log_on_a_terminal() {
    let work = hosts().await;
    let mut silent = Vec::new();
    for args in [
        &["a", "true"][..],
        &["-H", "a,b", "--stream", "true"],
        &["-H", "a,b", "--output-dir", "results", "true"],
        &["-H", "a,b", "ping"],
        &["-H", "a,b", "upload", "file", "/tmp/unused"],
        &["-H", "a,b", "download", "/unused", "."],
    ] {
        let output = show(&work, args).await;
        assert!(!output.contains("\x1b[?1049h"), "{args:?}: {output}");
        if !output.contains("DEBUG") || !output.contains(CONNECTION) {
            silent.push(format!("{args:?}: {output}"));
        }
    }
    assert!(silent.is_empty(), "{}", silent.join("\n\n"));
}

/// These end only with a signal.
#[tokio::test(flavor = "multi_thread")]
async fn runs_until_a_signal_show_the_log_on_a_terminal() {
    // Without a listener, `-W` ends by itself.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap().to_string();
    for args in [
        &["-vv", "-N", "a"][..],
        &["-vv", "-W", &target, "a"],
        &["-vv", "-H", "a", "interactive"],
    ] {
        let (work, logs) = two_hosts(TestServer::default()).await;
        let is_connected = has_received(&logs, "connected", 1);
        let replies = vec![
            (CONNECTION, Reply::When(is_connected, "")),
            (CONNECTION, Reply::Signal(Signal::SIGTERM)),
        ];
        let output = work.run_in_shell(RUN_CLIENT, args, replies).await;
        assert!(output.contains(CONNECTION), "{args:?}: {output}");
    }
}

/// The terminal is in raw mode during a shell and needs carriage returns.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_shows_the_log_in_whole_lines() {
    let work = Workspace::new();
    let key = new_key();
    work.write_key("id", &key);
    let server = start_recording_server(Mode::AcceptKey, new_key(), None).await;
    work.config(
        &[("a", server.port)],
        "    IdentityFile ~/id\n    IdentitiesOnly yes",
    );
    for args in [&["a"][..], &["-tt", "a"]] {
        let output = show(&work, args).await;
        assert!(output.contains(CONNECTION), "{args:?}: {output}");
        let line_feeds = output.matches('\n').count();
        assert_eq!(line_feeds, output.matches("\r\n").count(), "{output:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_tui_loses_no_messages_and_is_not_disturbed() {
    let work = hosts().await;
    let args = ["-vv", "-H", "a,b", "true"];
    let replies = [("All tasks completed", "q")];
    let (succeeded, output) = work.run_on_tty(&args, &replies).await;
    let (outside, inside) = around_the_tui(&output);
    assert!(succeeded && !inside.is_empty(), "{output}");
    assert!(!inside.contains("DEBUG"), "{inside:?}");
    assert!(outside.contains(START), "{outside}");
    assert!(outside.contains(CONNECTION), "{outside}");

    // Only the end of a long log.
    let mut command = work.command(&args);
    command.env("BSSH_TUI_LOG_MAX_ENTRIES", "3");
    let replies = vec![("All tasks completed", Reply::Type("q"))];
    let (_, output) = work.run_command_on_tty(command, replies).await;
    let (_, after) = output.split_once("\x1b[?1049l").unwrap();
    assert!(
        after.contains("older log messages are left out"),
        "{output}"
    );
    assert!(after.matches("DEBUG").count() >= 3, "{output}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failure_before_the_tui_shows_the_log() {
    let work = hosts().await;
    let output = show(&work, &["-H", "a,b", "-J", "x:y:z", "true"]).await;
    assert!(!output.contains("\x1b[?1049h"), "{output}");
    assert!(output.contains(START), "{output}");
}

#[tokio::test(flavor = "multi_thread")]
async fn quiet_runs_show_no_warnings_of_the_log() {
    let work = hosts().await;
    let config = fs::read_to_string(work.root.join("ssh_config")).unwrap();
    work.write_private("ssh_config", &format!("{config}    AddressFamily foo\n"));
    for (args, expected) in [(&["a", "true"][..], true), (&["-q", "a", "true"], false)] {
        let (succeeded, output) = work.run_on_tty(args, &[]).await;
        assert!(succeeded, "{output}");
        assert_eq!(output.contains("WARN"), expected, "{args:?}: {output}");
    }
}

/// What every host would repeat is logged once, and usual commands not at all.
#[tokio::test(flavor = "multi_thread")]
async fn runs_without_v_show_no_noise() {
    let work = hosts().await;
    let config = fs::read_to_string(work.root.join("ssh_config")).unwrap();
    let pipes = ["true"; 13].join(" | ");
    let command = format!("echo $(date) `date` ${{HOME}} > /dev/null; {pipes}");
    let args = ["-H", "a,b", "--stream", &command];
    let (succeeded, output) = work.run(&args).await;
    assert!(succeeded && !output.contains("WARN"), "{output}");
    let (_, output) = work.run(&[&["-vv"], &args[..]].concat()).await;
    assert!(output.contains("command substitution"), "{output}");

    work.write_private("ssh_config", &format!("{config}    AddressFamily foo\n"));
    let args = [&["-i", "/missing"], &args[..]].concat();
    let mut command = work.command(&args);
    command.env("BSSH_MAX_JUMP_HOSTS", "0");
    let (_, output) = work.run_without_tty(command, Stdio::null()).await;
    let missing = "Warning: Identity file /missing not accessible: No such file or directory.";
    for expected in [missing, "AddressFamily value 'foo'"] {
        assert_eq!(output.matches(expected).count(), 1, "{expected}: {output}");
    }
}

/// The lines of other hosts would hide the question and what is typed.
#[tokio::test(flavor = "multi_thread")]
async fn the_log_waits_while_a_question_is_open() {
    let server = start_recording_server(Mode::Code, new_key(), None).await;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let work = Workspace::new();
    work.config(
        &[
            ("a", server.port),
            ("b", listener.local_addr().unwrap().port()),
        ],
        "    IdentityFile none",
    );
    // This host goes on when the question is on the screen.
    let (is_asked, has_logged) = (Arc::new(AtomicBool::new(false)), Arc::default());
    let is_done: Arc<AtomicBool> = Arc::clone(&has_logged);
    let asked = Arc::clone(&is_asked);
    let events = Arc::clone(&server.log);
    std::thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        while !asked.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(10));
        }
        client.write_all(b"SSH-2.0-other\r\n").unwrap();
        let mut received = Vec::new();
        // The version of the client and its next message.
        while !received.windows(2).any(|bytes| bytes[0] == b'\n') {
            let mut buffer = [0; 1024];
            let count = client.read(&mut buffer).unwrap();
            assert_ne!(count, 0);
            received.extend_from_slice(&buffer[..count]);
        }
        has_logged.store(true, Ordering::Relaxed);
        // A failure of this host is a message, which does not wait.
        while !events
            .lock()
            .unwrap()
            .iter()
            .any(|event| event == "code 123456")
        {
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    let is_ready = move || {
        is_asked.store(true, Ordering::Relaxed);
        is_done.load(Ordering::Relaxed)
    };
    let replies = vec![(QUESTION, Reply::When(Box::new(is_ready), "123456\n"))];
    let command = work.command(&["-vv", "-H", "a,b", "--stream", "true"]);
    let (_, output) = work.run_command_on_tty(command, replies).await;
    let (before, after) = output.split_once(QUESTION).unwrap();
    assert!(before.contains("DEBUG"), "{output}");
    let (answer, log) = after.split_once('\n').unwrap();
    assert_eq!(answer.trim(), "", "{output}");
    // The first log line about the other host after its answer.
    assert!(log.contains("beginning re-key"), "{output}");
}

/// So would their output, which used to appear in the middle of the answer.
#[tokio::test(flavor = "multi_thread")]
async fn output_waits_while_a_question_is_open() {
    let asking = start_recording_server(Mode::Code, new_key(), None).await;
    let work = Workspace::new();
    work.write_key("id", &new_key());
    let server = TestServer::default();
    let (may_print, log) = (Arc::clone(&server.answer), Arc::clone(&server.log));
    work.config(
        &[("a", asking.port), ("b", server.start().await)],
        "    IdentityFile ~/id\n    IdentitiesOnly yes",
    );
    // The message about a new host key does not wait, so the key is known before.
    let (succeeded, output) = work.run(&["-H", "b", "--stream", "both"]).await;
    assert!(succeeded, "{output}");
    log.lock().unwrap().clear();
    // The other host prints when the question is on the screen, and is done.
    let is_ready = move || {
        may_print.store(true, Ordering::SeqCst);
        log.lock()
            .unwrap()
            .iter()
            .any(|event| event == "disconnected")
    };
    let replies = vec![(QUESTION, Reply::When(Box::new(is_ready), "123456\n"))];
    let command = work.command(&["-H", "a,b", "--stream", "ask"]);
    let (_, output) = work.run_command_on_tty(command, replies).await;
    let (_, after) = output.split_once(QUESTION).unwrap();
    let (answer, rest) = after.split_once('\n').unwrap();
    assert_eq!(answer.trim(), "", "{output}");
    assert!(rest.contains("hello"), "{output}");
}

/// Nobody reads the output anymore, which ends the run while a question is open.
#[tokio::test(flavor = "multi_thread")]
async fn the_log_is_complete_if_the_run_ends_with_an_open_question() {
    let asking = start_recording_server(Mode::Code, new_key(), None).await;
    let work = Workspace::new();
    work.write_key("id", &new_key());
    let printing = TestServer::default().start().await;
    work.config(
        &[("a", asking.port), ("b", printing)],
        "    IdentityFile ~/id\n    IdentitiesOnly yes",
    );
    let args = ["-vvv", "-H", "a,b", "--stream", "flood"];
    let script = r#""${client[@]}" | while [ ! -e asked ]; do sleep 0.1; done; echo ended"#;
    let marker = work.root.join("asked");
    let is_ready = move || fs::write(&marker, "").is_ok();
    let replies = vec![(QUESTION, Reply::When(Box::new(is_ready), ""))];
    let output = work.run_in_shell(script, &args, replies).await;
    let (_, after) = output.split_once(QUESTION).unwrap();
    let (log, _) = after.split_once("ended").unwrap();
    assert!(!log.contains("timed out"), "{output}");
    assert!(log.contains("TRACE"), "{output}");
}

/// The command ran in a second session of the connection that stays, and bssh
/// went on reading the terminal until a key was pressed.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_persists_gives_the_terminal_back() {
    let work = hosts().await;
    let path = format!("ControlPath={}/%r", work.root.display());
    let master = ["-o", "ControlMaster=auto", "-o", "ControlPersist=5"];
    // The second run uses the connection of the first.
    for options in [&master[..], &[]] {
        let args = [options, &["-o", &path, "a", "true"]].concat();
        let (succeeded, output) = work.run_on_tty(&args, &[]).await;
        assert!(succeeded, "{output}");
    }
}

/// Ctrl+C has to work while lines of the log wait for a terminal that is stopped
/// with Ctrl+S or whose window hangs. The last run writes them with the thread
/// that hears Ctrl+C, and the others with the only one that serves connections.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_ends_a_run_whose_terminal_shows_nothing_more() {
    let server = TestServer {
        busy_with: ssh_server::OPEN_DIRECTORY,
        names: &["a.log"],
        ..Default::default()
    };
    let (work, _) = two_hosts(server).await;
    fs::create_dir(work.root.join("output")).unwrap();
    for (args, last_shown) in [
        (&["a", "flood"][..], "kex: algorithm:"),
        (&["a", "flood"], "userauth_success"),
        (
            &["-H", "a", "download", "-r", "/unused", "output"],
            "Recursively downloading",
        ),
    ] {
        let pty = nix::pty::openpty(None, None).unwrap();
        let (mut screen, terminal) = (fs::File::from(pty.master), pty.slave);
        let stderr = terminal.try_clone().unwrap();
        let mut command = work.command(&[&["-vvv", "--batch"], args].concat());
        command.env("TOKIO_WORKER_THREADS", "1");
        // SAFETY: the calls are async-signal-safe.
        unsafe {
            command.pre_exec(move || {
                let terminal = std::os::fd::AsRawFd::as_raw_fd(&stderr);
                for output in [1, 2] {
                    if libc::dup2(terminal, output) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut client = Client::spawn(command, false);
        let (stop, is_stopped) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let (mut shown, mut buffer) = (String::new(), [0; 64]);
            while !shown.contains(last_shown) {
                let count = screen.read(&mut buffer).unwrap();
                shown.push_str(&String::from_utf8_lossy(&buffer[..count]));
            }
            let _ = stop.send(screen);
        });
        let _stopped_screen = tokio::time::timeout(LIMIT, is_stopped)
            .await
            .expect("the log is on the terminal")
            .unwrap();
        pause(1000).await;
        assert!(client.child.try_wait().unwrap().is_none(), "{args:?}");
        client.interrupt();
        assert_eq!(client.exit_code().await, Some(130), "{args:?}");
        // The terminal stays open, so the end of the client does not wait for it.
        drop(terminal);
    }
}

/// The log is on the terminal now, which others may see or record.
#[tokio::test(flavor = "multi_thread")]
async fn the_log_has_no_secrets() {
    let work = Workspace::new();
    let key = new_key();
    work.write_key("id", &key);
    let private = fs::read_to_string(work.root.join("id")).unwrap();
    let password = "password-of-the-user";
    for (mode, expected) in [
        (Mode::PasswordThenKey, "password"),
        (Mode::HangUpOnCode, "code"),
    ] {
        let server = start_recording_server(mode, new_key(), None).await;
        work.config(
            &[("a", server.port)],
            "    IdentityFile ~/id\n    IdentitiesOnly yes",
        );
        let mut command = work.command(&["-vvv", "--password", "a", "true"]);
        command
            .env("BSSH_PASSWORD", password)
            .env("UNRELATED", "value-of-a-variable");
        let replies = match mode {
            Mode::HangUpOnCode => vec![(QUESTION, Reply::Type("code-of-the-user\r"))],
            _ => Vec::new(),
        };
        let (_, output) = work.run_command_on_tty(command, replies).await;
        assert!(output.contains("TRACE"), "{expected}: {output}");
        let lines = private.lines().filter(|line| !line.contains("-----"));
        // The first line of a key without a password is the same in all of them.
        for secret in lines
            .skip(1)
            .chain([password, "code-of-the-user", "value-of-a-variable"])
        {
            assert!(!output.contains(secret), "{expected}, {secret}: {output}");
        }
    }
}
