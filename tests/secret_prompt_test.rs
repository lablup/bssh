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

//! End-to-end tests of the secret prompts of `bssh-keygen` and `bssh-server`
//! on a pseudo-terminal.
//!
//! The security key prompts name a device that does not exist, so a key that
//! happens to be plugged in never receives a PIN.

#![cfg(unix)]

use std::process::{Command, Stdio};
use std::time::Duration;

use nix::sys::signal::Signal;

#[path = "common/terminal.rs"]
mod terminal;

use terminal::{RUN_CLIENT, Reply, Workspace, echoes};

const PIN: &str = "Enter PIN for authenticator: ";
const PASSWORD: &str = "Enter password: ";
const CONFIRM: &str = "Confirm password: ";
const SECRET: &str = "s3cret-word";

fn keygen(work: &Workspace) -> Command {
    let mut command = work.program(env!("CARGO_BIN_EXE_bssh-keygen"));
    command.args(["-K", "-O", "device=/nonexistent/bssh-test"]);
    command
}

fn hash_password(work: &Workspace) -> Command {
    let mut command = work.program(env!("CARGO_BIN_EXE_bssh-server"));
    command.arg("hash-password");
    command
}

/// A program, the prompts answered before the tested one, and that prompt.
type Prompt = (
    fn(&Workspace) -> Command,
    &'static [&'static str],
    &'static str,
);

const PROMPTS: [Prompt; 3] = [
    (keygen, &[], PIN),
    (hash_password, &[], PASSWORD),
    (hash_password, &[PASSWORD], CONFIRM),
];

fn answers(prompts: &[&'static str]) -> Vec<(&'static str, Reply)> {
    prompts
        .iter()
        .map(|prompt| (*prompt, Reply::Type("s3cret-word\n")))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signal_at_a_secret_prompt_ends_the_program_and_restores_the_terminal() {
    let mut failed = Vec::new();
    for (program, before, prompt) in PROMPTS {
        for (reply, signal) in [
            (Reply::Type("\x03"), Signal::SIGINT),
            (Reply::Signal(Signal::SIGTERM), Signal::SIGTERM),
            (Reply::Signal(Signal::SIGHUP), Signal::SIGHUP),
        ] {
            let work = Workspace::new();
            let mut replies = answers(before);
            replies.push((prompt, reply));
            let output = work
                .run_program_in_shell(RUN_CLIENT, program(&work), replies)
                .await;
            let status = format!("status={}\r\n", 128 + signal as i32);
            if !output.contains(&status) || !echoes(&output) || output.contains("Error") {
                failed.push(format!("{signal} at {prompt:?}: {output}"));
            }
            let left: Vec<_> = std::fs::read_dir(&work.root).unwrap().collect();
            assert!(left.is_empty(), "{signal} at {prompt:?} left {left:?}");
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_secret_prompt_is_shown_again_and_accepts_the_answer() {
    for (program, before, prompt) in PROMPTS {
        let work = Workspace::new();
        let script = "\"${client[@]}\"\necho \"status=$?\"; stty -a; fg";
        let mut replies = answers(before);
        replies.push((prompt, Reply::Type("s3cr\x1a")));
        replies.extend(answers(&[prompt]));
        if prompt == PASSWORD {
            replies.extend(answers(&[CONFIRM]));
        }
        let output = work
            .run_program_in_shell(script, program(&work), replies)
            .await;
        let (suspended, resumed) = output.rsplit_once("status=").unwrap();
        assert!(echoes(suspended), "{output}");
        assert!(echoes(&output), "{output}");
        assert!(!output.contains(SECRET), "{output}");
        if prompt == PIN {
            // The answer was taken, and only the device is missing.
            assert!(resumed.starts_with("1\r\n"), "{output}");
            assert!(output.contains("Error: "), "{output}");
            assert!(!output.contains("Cannot read"), "{output}");
        } else {
            assert!(output.contains("password_hash: \"$argon2id$"), "{output}");
            assert!(resumed.starts_with("0\r\n"), "{output}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hashed_password_is_checked_as_before() {
    let work = Workspace::new();
    for (first, second, expected) in [
        ("short\n", "short\n", "shorter than 8 characters"),
        ("s3cret-word\n", "other-word\n", "Passwords do not match"),
        ("\n", "", "Password cannot be empty"),
    ] {
        let replies = vec![
            (PASSWORD, Reply::Type(first)),
            (CONFIRM, Reply::Type(second)),
        ];
        let (_, output) = work.run_command_on_tty(hash_password(&work), replies).await;
        assert!(output.contains(expected), "{output}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn secrets_are_not_read_from_stdin_without_a_terminal() {
    let work = Workspace::new();
    let input = work.write_private("input", "s3cret-word\ns3cret-word\n");
    for (program, expected) in [
        (keygen as fn(&Workspace) -> Command, "the PIN"),
        (hash_password, "the password"),
    ] {
        let stdin = Stdio::from(std::fs::File::open(&input).unwrap());
        let started = std::time::Instant::now();
        let (success, output) = work.run_without_tty(program(&work), stdin).await;
        assert!(!success, "{output}");
        assert!(
            output.contains(&format!("Cannot read {expected} from the terminal")),
            "{output}"
        );
        assert!(!output.contains("argon2"), "{output}");
        assert!(started.elapsed() < Duration::from_secs(20), "{output}");
    }
}
