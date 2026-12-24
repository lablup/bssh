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
use std::os::unix::fs::PermissionsExt as _;
use std::process::Stdio;

use client::two_hosts;
use login_server::{Mode, new_key, start_recording_server};
use nix::sys::signal::Signal;
use ssh_server::{TestServer, has_received};
use terminal::{RUN_CLIENT, Reply, Workspace};

/// A message from before the first connection, and the source of those about it.
const START: &str = "bssh::config::loader";
const CONNECTION: &str = "russh::";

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
    for args in [
        &["-vv", "-N", "a"][..],
        &["-vv", "-W", "localhost:1", "a"],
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
    let mode = fs::Permissions::from_mode(0o644);
    fs::set_permissions(work.root.join("id"), mode).unwrap();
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
    for expected in ["'/missing' is not accessible", "AddressFamily value 'foo'"] {
        assert_eq!(output.matches(expected).count(), 1, "{expected}: {output}");
    }
}
