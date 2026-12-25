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

//! End-to-end tests of `SSH_ASKPASS`: the real programs against in-process SSH
//! servers, mostly without a controlling terminal.
//!
//! Every program runs with a temporary `HOME` and no inherited environment, so
//! no variable of the user selects a program. `SSH_ASKPASS` is always set to a
//! script of the test, so an installed `ssh-askpass` never starts. Scripts end
//! by themselves within two minutes.

#![cfg(unix)]

use std::io::Read as _;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/terminal.rs"]
mod terminal;

use login_server::{Mode, events, new_key, start_server};
use terminal::{RUN_CLIENT, Reply, Workspace, echoes};

const PROMPT: &str = "(tester@127.0.0.1) Code: ";
/// Generous for a loaded machine.
const LIMIT: Duration = Duration::from_secs(60);

/// Logs each call as `arguments|hint|question` and answers it. Notes in the same
/// log if another call is still running or a password is in the environment.
const ANSWER: &str = r#"
mkdir running 2>/dev/null || echo overlap >> calls
printf '%s|%s|%s\n' "$#" "${SSH_ASKPASS_PROMPT-}" "$1" >> calls
env | grep PASSWORD= >> calls
sleep 0.3
case "$1" in
    *Code:*) echo 123456 ;;
    *passphrase*) echo key-secret ;;
    *assword*) echo fallback ;;
esac
rmdir running"#;

/// Never answers, ignores SIGTERM, and has a child that holds the output open.
const HANG: &str = r#"
trap '' TERM INT HUP
sleep 120 &
printf '%s\n' $$ $! >> pids
wait"#;

/// Make `body` the program that is asked. It runs in the workspace.
fn askpass(work: &Workspace, body: &str) {
    let script = format!("#!/bin/sh\ncd \"$HOME\"\n{body}\n");
    let path = work.write_private("askpass", &script);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// What the program was asked, in order.
fn calls(work: &Workspace) -> Vec<String> {
    let calls = std::fs::read_to_string(work.root.join("calls")).unwrap_or_default();
    calls.lines().map(str::to_owned).collect()
}

fn set_up(work: &Workspace, mut command: Command, variables: &[(&str, &str)]) -> Command {
    command.env("SSH_ASKPASS", work.root.join("askpass"));
    command.envs(variables.iter().copied());
    command
}

const DISPLAY: (&str, &str) = ("DISPLAY", ":99");
const FORCE: (&str, &str) = ("SSH_ASKPASS_REQUIRE", "force");

/// Run a client with a display and no terminal.
async fn run(work: &Workspace, args: &[&str]) -> (bool, String) {
    let command = set_up(work, work.command(args), &[DISPLAY]);
    work.run_without_tty(command, Stdio::null()).await
}

// ----------------------------------------------------- where questions occur

#[tokio::test(flavor = "multi_thread")]
async fn commands_sessions_and_transfers_ask_the_program() {
    for (option, question, answers) in [
        (
            "KbdInteractiveAuthentication=yes",
            PROMPT,
            &["start", "code 123456"][..],
        ),
        (
            "KbdInteractiveAuthentication=no",
            "tester@127.0.0.1's password: ",
            &["password fallback"],
        ),
    ] {
        for (mode, last) in [
            ("exec", "exec"),
            ("interactive", "shell"),
            ("upload", "sftp"),
            ("download", "sftp"),
        ] {
            let work = Workspace::new();
            askpass(&work, ANSWER);
            let (port, log) = start_server(Mode::Code).await;
            work.config(&[("a", port)], "");
            let local = work.write_private("payload", "data");
            let (local, root) = (local.to_str().unwrap(), work.root.to_str().unwrap());
            let mut args = vec!["-o", option];
            args.extend(match mode {
                "exec" => vec!["a", "true"],
                "interactive" => vec!["a"],
                "upload" => vec!["-H", "a", "upload", local, "/tmp/unused"],
                _ => vec!["-H", "a", "download", "/tmp/unused", root],
            });
            let (_, output) = run(&work, &args).await;
            let mut expected = answers.to_vec();
            expected.push(last);
            assert_eq!(events(&log), expected, "{mode}: {output}");
            assert_eq!(calls(&work), [format!("1||{question}")], "{output}");
            assert!(!output.contains("123456"), "{output}");
            assert!(!output.contains("fallback"), "{output}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_and_the_destination_each_ask_the_program() {
    for args in [&["target", "true"][..], &["target"]] {
        let work = Workspace::new();
        askpass(&work, ANSWER);
        let (jump_port, jump_log) = start_server(Mode::Code).await;
        let (port, log) = start_server(Mode::Code).await;
        work.write_private(
            "ssh_config",
            &format!(
                "Host bastion\n    HostName 127.0.0.1\n    Port {jump_port}\n    HostKeyAlias first\nHost target\n    HostName 127.0.0.1\n    Port {port}\n    ProxyJump bastion\n    HostKeyAlias second\nHost *\n    User tester\n"
            ),
        );
        let (_, output) = run(&work, args).await;
        let last = if args.len() == 2 { "exec" } else { "shell" };
        assert_eq!(events(&jump_log), ["start", "code 123456", "jump"]);
        assert_eq!(events(&log), ["start", "code 123456", last], "{output}");
        assert_eq!(
            calls(&work),
            ["1||(tester@first) Code: ", "1||(tester@second) Code: "]
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn passwords_asked_up_front_come_from_the_program() {
    for (flag, question, expected) in [
        (
            "--password",
            "Enter SSH password (used for all hosts): ",
            &["password fallback", "exec"][..],
        ),
        (
            "--sudo-password",
            "Enter sudo password: ",
            &["start", "code 123456", "exec"],
        ),
    ] {
        let work = Workspace::new();
        askpass(&work, ANSWER);
        let (port, log) = start_server(Mode::Code).await;
        work.config(&[("a", port)], "");
        let (success, output) = run(&work, &[flag, "a", "true"]).await;
        assert!(success, "{output}");
        assert_eq!(events(&log), expected, "{output}");
        assert_eq!(calls(&work)[0], format!("1||{question}"));

        // An empty answer would go to every host.
        askpass(&work, "echo");
        let (success, output) = run(&work, &[flag, "a", "true"]).await;
        assert!(!success, "{output}");
        assert!(output.contains("Empty password not allowed"), "{output}");
        assert_eq!(events(&log), expected, "{output}");
    }
}

/// The program still answers other questions, but never learns the passwords.
#[tokio::test(flavor = "multi_thread")]
async fn passwords_from_the_environment_are_neither_asked_for_nor_passed_on() {
    let work = Workspace::new();
    askpass(&work, ANSWER);
    let (port, log) = start_server(Mode::Code).await;
    work.config(&[("a", port)], "");
    let variables = [
        FORCE,
        ("BSSH_PASSWORD", "wrong"),
        ("BSSH_SUDO_PASSWORD", "sudo"),
    ];
    let args = ["--password", "--sudo-password", "a", "true"];
    let command = set_up(&work, work.command(&args), &variables);
    let (success, output) = work.run_without_tty(command, Stdio::null()).await;
    assert!(success, "{output}");
    let expected = ["password wrong", "start", "code 123456", "exec"];
    assert_eq!(events(&log), expected, "{output}");
    assert_eq!(calls(&work), [format!("1||{PROMPT}")]);
}

#[tokio::test(flavor = "multi_thread")]
async fn key_passphrases_and_the_password_after_a_key_come_from_the_program() {
    let work = Workspace::new();
    askpass(&work, ANSWER);
    let key = new_key();
    let encrypted = key.encrypt(&mut rand::rng(), "key-secret").unwrap();
    let path = work.write_key("id", &encrypted);
    let config = "    IdentityFile ~/id\n    IdentitiesOnly yes";
    let (port, log) = start_server(Mode::KeyThenCode).await;
    work.config(&[("a", port)], config);
    let (success, output) = run(&work, &["a", "true"]).await;
    assert!(success, "{output}");
    assert_eq!(events(&log), ["key", "start", "code 123456", "exec"]);
    let passphrase = format!("1||Enter passphrase for key {}: ", path.display());
    assert_eq!(calls(&work), [passphrase, format!("1||{PROMPT}")]);

    let work = Workspace::new();
    askpass(&work, ANSWER);
    work.write_key("id", &key);
    let (port, log) = start_server(Mode::HangUpOnKey).await;
    work.config(&[("a", port)], &format!("{config}\n    HostKeyAlias alias"));
    let (_, output) = run(&work, &["a"]).await;
    let expected = ["key", "password fallback", "shell"];
    assert_eq!(events(&log), expected, "{output}");
    assert_eq!(calls(&work), ["1||tester@alias's password: "]);
}

/// Nobody can be asked for the passphrase, but the next key needs none.
#[tokio::test(flavor = "multi_thread")]
async fn an_encrypted_key_is_skipped_when_nobody_can_be_asked() {
    let encrypted = new_key().encrypt(&mut rand::rng(), "key-secret").unwrap();
    for (others, expected) in [
        ("    IdentityFile ~/plain", &["key", "exec"][..]),
        ("", &[]),
    ] {
        let work = Workspace::new();
        work.write_key("id", &encrypted);
        work.write_key("plain", &new_key());
        let (port, log) = start_server(Mode::AcceptKey).await;
        let config = format!("    IdentityFile ~/id\n    IdentitiesOnly yes\n{others}");
        work.config(&[("a", port)], &config);
        let (success, output) = work.run(&["a", "true"]).await;
        assert_eq!(success, !others.is_empty(), "{output}");
        assert_eq!(events(&log), expected, "{output}");
        assert_eq!(
            output.contains("the passphrase of key"),
            !success,
            "{output}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn secrets_of_the_other_programs_come_from_the_program() {
    let work = Workspace::new();
    askpass(&work, "echo \"$1\" >> calls; echo s3cret-word");
    let mut hash = work.program(env!("CARGO_BIN_EXE_bssh-server"));
    hash.arg("hash-password");
    let command = set_up(&work, hash, &[DISPLAY]);
    let (success, output) = work.run_without_tty(command, Stdio::null()).await;
    assert!(success && output.contains("$argon2id$"), "{output}");
    assert!(!output.contains("s3cret-word"), "{output}");

    // The PIN is accepted, and only the device is missing.
    let keygen = || {
        let mut keygen = work.program(env!("CARGO_BIN_EXE_bssh-keygen"));
        keygen.args(["-K", "-O", "device=/nonexistent/bssh-test"]);
        set_up(&work, keygen, &[DISPLAY])
    };
    let (_, output) = work.run_without_tty(keygen(), Stdio::null()).await;
    assert!(!output.contains("Cannot read"), "{output}");
    let expected = [
        "Enter password: ",
        "Confirm password: ",
        "Enter PIN for authenticator: ",
    ];
    assert_eq!(calls(&work), expected);

    askpass(&work, "echo s3cret-word; exit 1");
    let (success, output) = work.run_without_tty(keygen(), Stdio::null()).await;
    assert!(!success && output.contains("gave no answer"), "{output}");
    assert!(!output.contains("s3cret-word"), "{output}");
}

/// Kills a background master when the test ends.
struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sharing_a_control_master_is_confirmed_by_the_program() {
    for (batch, body, expected) in [
        ("no", "exit 0", true),
        ("no", "exit 1", false),
        ("yes", "exit 0", false),
    ] {
        let work = Workspace::new();
        let (port, log) = start_server(Mode::AcceptKey).await;
        work.config(&[("a", port)], "    IdentityFile ~/id");
        work.write_key("id", &new_key());
        let socket = work.root.join("control");
        let socket = socket.to_str().unwrap();
        let batch = format!("BatchMode={batch}");
        let args = [
            "-o",
            "ControlMaster=ask",
            "-S",
            socket,
            "-N",
            "-o",
            &batch,
            "a",
        ];
        let mut master = set_up(&work, work.command(&args), &[FORCE]);
        master
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: setsid is async-signal-safe.
        unsafe { master.pre_exec(|| Ok(nix::unistd::setsid().map(|_| ())?)) };
        let _master = Killed(master.spawn().unwrap());
        wait_until("the master", || work.root.join("control").exists());

        askpass(
            &work,
            &format!("echo \"$SSH_ASKPASS_PROMPT|$1\" >> calls; {body}"),
        );
        // The client itself must not ask anything.
        let args = ["-S", socket, "-o", "BatchMode=yes", "a", "true"];
        let mut client = work.command(&args);
        client.env("SSH_ASKPASS_REQUIRE", "never");
        let (success, output) = work.run_without_tty(client, Stdio::null()).await;
        assert_eq!(success, expected, "{batch} {body}: {output}");
        if batch == "BatchMode=yes" {
            assert!(calls(&work).is_empty(), "{output}");
        } else {
            assert_eq!(calls(&work), ["confirm|Allow shared SSH session to a?"]);
        }
        // A refused client does not get a connection of its own instead.
        let logins = events(&log).iter().filter(|event| *event == "key").count();
        assert_eq!(logins, 1, "{output}");
    }
}

// ------------------------------------------------------------ who is asked

#[tokio::test(flavor = "multi_thread")]
async fn no_program_is_started_in_batch_mode() {
    for extra in [
        "",
        "    KbdInteractiveAuthentication no",
        "    IdentityFile ~/id\n    IdentitiesOnly yes",
    ] {
        for flag in [None, Some("--password"), Some("--sudo-password")] {
            for command in [Some("true"), None] {
                let work = Workspace::new();
                askpass(&work, ANSWER);
                let encrypted = new_key().encrypt(&mut rand::rng(), "key-secret").unwrap();
                work.write_key("id", &encrypted);
                let (port, _log) = start_server(Mode::Code).await;
                work.config(&[("a", port)], &format!("    BatchMode yes\n{extra}"));
                let args: Vec<_> = flag.into_iter().chain(["a"]).chain(command).collect();
                let command = set_up(&work, work.command(&args), &[FORCE, DISPLAY]);
                let (success, output) = work.run_without_tty(command, Stdio::null()).await;
                assert!(!success, "{args:?}: {output}");
                assert!(calls(&work).is_empty(), "{args:?}: {output}");
            }
        }
    }
}

/// A sudo password from the environment that cannot be used is not replaced by
/// a question.
#[tokio::test(flavor = "multi_thread")]
async fn an_unusable_sudo_password_asks_nothing_in_batch_mode() {
    use std::os::unix::ffi::OsStrExt as _;

    for value in [&b""[..], b"\xff"] {
        let work = Workspace::new();
        askpass(&work, ANSWER);
        let (port, _log) = start_server(Mode::Code).await;
        work.config(&[("a", port)], "    BatchMode yes");
        let command = work.command(&["--sudo-password", "a", "true"]);
        let mut command = set_up(&work, command, &[FORCE]);
        command.env("BSSH_SUDO_PASSWORD", std::ffi::OsStr::from_bytes(value));
        let (success, output) = work.run_without_tty(command, Stdio::null()).await;
        assert!(
            !success && output.contains("BSSH_SUDO_PASSWORD"),
            "{output}"
        );
        assert!(calls(&work).is_empty(), "{output}");
    }
}

/// Without a terminal and without a program nothing waits for an answer.
#[tokio::test(flavor = "multi_thread")]
async fn nobody_is_asked_without_a_terminal_unless_a_program_is_allowed() {
    for (require, flag) in [("", None), ("never", None), ("prefer", Some("--password"))] {
        let work = Workspace::new();
        askpass(&work, ANSWER);
        let (port, log) = start_server(Mode::Code).await;
        work.config(&[("a", port)], "");
        let args: Vec<_> = flag.into_iter().chain(["a", "true"]).collect();
        let mut variables = vec![("SSH_ASKPASS_REQUIRE", require)];
        // `never` applies in spite of a display, the others need one.
        variables.extend((require == "never").then_some(DISPLAY));
        let command = set_up(&work, work.command(&args), &variables);
        let started = Instant::now();
        let (success, output) = work.run_without_tty(command, Stdio::null()).await;
        assert!(!success, "{output}");
        assert!(calls(&work).is_empty() && events(&log).is_empty());
        assert!(started.elapsed() < Duration::from_secs(20), "{output}");
        assert!(output.contains("there is no terminal"), "{output}");
        assert!(output.contains("SSH_ASKPASS"), "{output}");
        assert_eq!(output.contains(SKIPPED), flag.is_none(), "{output}");
    }
}

const SKIPPED: &str = "Skipped keyboard-interactive and password, because nobody can be asked: ";

/// The reason has to be visible without `-v`, but only when it matters.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_login_says_that_nobody_could_be_asked() {
    let transfer = &["-H", "target", "upload", "payload", "/unused"][..];
    for ((args, jump, mode, extra, expected), locked) in [
        (&["target", "true"][..], false, Mode::Code, "", true),
        (&["target"], false, Mode::Code, "", true),
        (transfer, false, Mode::Code, "", true),
        (&["target", "true"], false, Mode::HangUpOnKey, "", true),
        (&["target", "true"], true, Mode::Code, "", true),
        (&["target"], true, Mode::Code, "", true),
        (
            &["target", "true"],
            false,
            Mode::Code,
            "    BatchMode yes\n",
            false,
        ),
        (
            &["target", "true"],
            false,
            Mode::Code,
            "    PreferredAuthentications publickey\n",
            false,
        ),
        // These succeed.
        (&["target", "true"], false, Mode::AcceptKey, "", false),
        (&["target", "true"], true, Mode::AcceptKey, "", false),
    ]
    .into_iter()
    // One key and several end in different errors.
    .flat_map(|case| [(case, false), (case, true)])
    {
        let work = Workspace::new();
        work.write_private("payload", "data");
        work.write_key("plain", &new_key());
        let encrypted = new_key().encrypt(&mut rand::rng(), "key-secret").unwrap();
        work.write_key("locked", &encrypted);
        // The jump host is the one that refuses.
        let (port, _) = start_server(if jump { Mode::AcceptKey } else { mode }).await;
        let (jump_port, _) = start_server(mode).await;
        let proxy = if jump { "    ProxyJump bastion\n" } else { "" };
        let first = if locked {
            "    IdentityFile ~/locked\n"
        } else {
            ""
        };
        work.write_private(
            "ssh_config",
            &format!(
                "Host bastion\n    HostName 127.0.0.1\n    Port {jump_port}\nHost target\n    HostName 127.0.0.1\n    Port {port}\n{proxy}Host *\n    User tester\n{first}    IdentityFile ~/plain\n    IdentitiesOnly yes\n{extra}"
            ),
        );
        let (success, output) = work.run(args).await;
        assert_eq!(success, mode == Mode::AcceptKey, "{args:?}: {output}");
        let skipped = match mode {
            Mode::HangUpOnKey => "because nobody can be asked: ",
            _ => SKIPPED,
        };
        assert_eq!(output.contains(skipped), expected, "{args:?}: {output}");
        let says_why = expected || (locked && !success && !extra.contains("BatchMode"));
        assert_eq!(
            output.contains("SSH_ASKPASS"),
            says_why,
            "{args:?}: {output}"
        );
    }
}

/// `-o HostKeyAlias` means the destination. A question of the jump host with that
/// name would get the password of the destination.
#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_does_not_ask_in_the_name_of_the_destination() {
    for alias in ["HostKeyAlias=destination", "HostKeyAlias destination"] {
        for (own, shown) in [("", "127.0.0.1"), ("    HostKeyAlias first\n", "first")] {
            for command in [Some("true"), None] {
                for (option, question) in [("yes", "({}) Code: "), ("no", "{}'s password: ")] {
                    let work = Workspace::new();
                    askpass(&work, ANSWER);
                    let (jump_port, _) = start_server(Mode::Code).await;
                    let (port, _) = start_server(Mode::Code).await;
                    work.write_private(
                        "ssh_config",
                        &format!(
                            "Host bastion\n    HostName 127.0.0.1\n    Port {jump_port}\n{own}Host target\n    HostName 127.0.0.1\n    Port {port}\nHost *\n    User tester\n    KbdInteractiveAuthentication {option}\n"
                        ),
                    );
                    let mut args = vec!["-J", "bastion", "-o", alias, "target"];
                    args.extend(command);
                    let (_, output) = run(&work, &args).await;
                    let asked =
                        |host| format!("1||{}", question.replace("{}", &format!("tester@{host}")));
                    let expected = [asked(shown), asked("destination")];
                    assert_eq!(calls(&work), expected, "{alias} {own}: {output}");
                }
            }
        }
    }
}

/// Input for the remote command does not rule out questions on the terminal.
/// The program replaces the terminal only on request.
#[tokio::test(flavor = "multi_thread")]
async fn a_terminal_is_used_with_redirected_input_unless_a_program_is_preferred() {
    let redirected = r#"(trap : INT; "${client[@]}" < /dev/null; exit $?)"#;
    for (variables, typed) in [
        (&[][..], true),
        (&[DISPLAY], true),
        (&[DISPLAY, ("SSH_ASKPASS_REQUIRE", "never")], true),
        (&[("SSH_ASKPASS_REQUIRE", "prefer")], true),
        (&[DISPLAY, ("SSH_ASKPASS_REQUIRE", "prefer")], false),
        (&[FORCE], false),
    ] {
        for script in [redirected, RUN_CLIENT] {
            let work = Workspace::new();
            askpass(&work, ANSWER);
            let (port, log) = start_server(Mode::Code).await;
            work.config(&[("a", port)], "");
            let client = set_up(&work, work.command(&["a", "true"]), variables);
            let replies = vec![(PROMPT, Reply::Type("123456\n"))];
            let output = work.run_program_in_shell(script, client, replies).await;
            assert!(output.contains("status=0\r\n"), "{variables:?}: {output}");
            assert!(echoes(&output), "{output}");
            assert_eq!(events(&log), ["start", "code 123456", "exec"]);
            assert_eq!(output.contains(PROMPT), typed, "{variables:?}: {output}");
            assert_eq!(calls(&work).is_empty(), typed, "{variables:?}");
        }
    }

    // The input still belongs to the command.
    let work = Workspace::new();
    let (port, log) = start_server(Mode::CodeThenInput).await;
    work.config(&[("a", port)], "");
    work.write_private("payload", "data");
    let script = redirected.replace("/dev/null", "payload");
    let replies = vec![(PROMPT, Reply::Type("123456\n"))];
    let output = work
        .run_program_in_shell(&script, work.command(&["a", "true"]), replies)
        .await;
    assert!(output.contains("status=0\r\n"), "{output}");
    let expected = ["start", "code 123456", "input data", "exec"];
    assert_eq!(events(&log), expected, "{output}");

    // BatchMode asks nobody there either.
    let work = Workspace::new();
    let (port, log) = start_server(Mode::Code).await;
    work.config(&[("a", port)], "    BatchMode yes");
    let output = work
        .run_program_in_shell(redirected, work.command(&["a", "true"]), Vec::new())
        .await;
    assert!(output.contains("status=255\r\n"), "{output}");
    assert!(events(&log).is_empty(), "{output}");
}

/// No shell is left that could bring the client to the foreground, for example
/// after a logout. Each host would otherwise wait for the limit of a login.
#[tokio::test(flavor = "multi_thread")]
async fn an_orphaned_background_client_does_not_wait_for_the_terminal() {
    let work = Workspace::new();
    let (port, log) = start_server(Mode::Code).await;
    work.config(&[("a", port)], "");
    // The inner shell puts the job in a process group of its own and exits.
    let script = r#"/bin/bash -c 'set -m; (sleep 0.5; "$@" < /dev/null; echo "ended=$?" > ended) &' inner "${client[@]}"
SECONDS=0; until [ -s ended ] || [ $SECONDS -gt 50 ]; do sleep 0.1; done; cat ended
[ $SECONDS -lt 25 ]"#;
    let client = work.command(&["a", "true"]);
    let output = work.run_program_in_shell(script, client, Vec::new()).await;
    assert!(output.contains("ended=255\r\n"), "{output}");
    assert!(output.contains("status=0\r\n"), "{output}");
    assert!(output.contains("Cannot ask for"), "{output}");
    assert_eq!(events(&log), ["start"]);
}

/// The questions come one after the other, so each has to name its host.
#[tokio::test(flavor = "multi_thread")]
async fn password_questions_of_parallel_hosts_tell_them_apart() {
    let work = Workspace::new();
    askpass(&work, ANSWER);
    let mut config = String::new();
    for name in ["a", "b"] {
        let (port, _) = start_server(Mode::Code).await;
        config += &format!(
            "Host {name}\n    HostName 127.0.0.1\n    Port {port}\n    HostKeyAlias {name}.example\n"
        );
    }
    config += "Host *\n    User tester\n    KbdInteractiveAuthentication no\n";
    work.write_private("ssh_config", &config);
    let (success, output) = run(&work, &["-H", "a,b", "true"]).await;
    assert!(success, "{output}");
    let mut calls = calls(&work);
    calls.sort();
    let question = |name| format!("1||tester@{name}.example's password: ");
    assert_eq!(calls, [question("a"), question("b")]);
}

#[tokio::test(flavor = "multi_thread")]
async fn parallel_hosts_never_run_two_programs() {
    let work = Workspace::new();
    askpass(&work, ANSWER);
    let mut hosts = Vec::new();
    let mut logs = Vec::new();
    let mut questions = Vec::new();
    for name in ["a", "b", "c"] {
        let (port, log) = start_server(Mode::Code).await;
        questions.push(format!("1||(tester@127.0.0.1:{port}) Code: "));
        hosts.push((name, port));
        logs.push(log);
    }
    work.config(&hosts, "");
    let (success, output) = run(&work, &["-H", "a,b,c", "true"]).await;
    assert!(success, "{output}");
    for log in logs {
        assert_eq!(events(&log), ["start", "code 123456", "exec"]);
    }
    let mut calls = calls(&work);
    calls.sort();
    questions.sort();
    assert_eq!(calls, questions);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_prompt_arrives_as_one_escaped_argument() {
    let work = Workspace::new();
    askpass(&work, "printf '%s|%s' \"$#\" \"$1\" > calls; echo 123456");
    let prompt = "$(touch owned) `touch owned`; touch owned\n'a' \"b\" \x1b[31m\0\u{202e}Code: ";
    let (port, log) = start_server(Mode::CodeFor(prompt)).await;
    work.config(&[("a", port)], "");
    let (success, output) = run(&work, &["a", "true"]).await;
    assert!(success, "{output}");
    assert_eq!(events(&log), ["start", "code 123456", "exec"]);
    let expected = "1|(tester@127.0.0.1) $(touch owned) `touch owned`; touch owned\n'a' \"b\" \\u{1b}[31m\\u{0}\\u{202e}Code: ";
    assert_eq!(calls(&work).join("\n"), expected);
    assert!(!work.root.join("owned").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_fails_is_named_and_nothing_is_sent() {
    for flag in [None, Some("--password")] {
        for (body, reason) in [
            (Some("echo s3cret; exit 7"), "exit status: 7"),
            (Some("echo s3cret; kill -9 $$"), "signal: 9"),
            (None, "No such file"),
        ] {
            let work = Workspace::new();
            if let Some(body) = body {
                askpass(&work, body);
            }
            let (port, log) = start_server(Mode::Code).await;
            work.config(&[("a", port)], "");
            let args: Vec<_> = flag.into_iter().chain(["a", "true"]).collect();
            let (success, output) = run(&work, &args).await;
            assert!(!success, "{output}");
            let program = work.root.join("askpass");
            assert!(output.contains(program.to_str().unwrap()), "{output}");
            assert!(output.contains(reason), "{output}");
            assert!(!output.contains("s3cret"), "{output}");
            let sent = events(&log);
            assert!(sent.iter().all(|event| event == "start"), "{sent:?}");
        }
    }
}

// ------------------------------------------------- programs that do not end

fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + LIMIT;
    while !condition() {
        assert!(Instant::now() < deadline, "{what} did not happen");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Whether `pid` runs. A process that has ended may stay as a zombie for as long
/// as its parent does not wait for it, as the init process of some containers.
fn is_running(pid: Pid) -> bool {
    if kill(pid, None).is_err() {
        return false;
    }
    #[cfg(target_os = "linux")]
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        // The state follows the name, which may contain anything.
        let state = stat.rsplit_once(") ").map(|(_, rest)| rest);
        return !state.is_some_and(|state| state.starts_with(['Z', 'X']));
    }
    true
}

/// The processes that [`HANG`] started. Dropping it kills what is left of them.
struct Hanging<'a>(&'a Workspace);

impl Hanging<'_> {
    fn pids(&self) -> Vec<Pid> {
        let pids = std::fs::read_to_string(self.0.root.join("pids")).unwrap_or_default();
        pids.lines()
            .map(|pid| Pid::from_raw(pid.parse().unwrap()))
            .collect()
    }

    fn wait_for(&self, count: usize) {
        wait_until("the program", || self.pids().len() >= count);
    }

    fn assert_gone(&self) {
        assert!(!self.pids().is_empty());
        wait_until("the end of the program", || {
            !self.pids().iter().any(|pid| is_running(*pid))
        });
    }
}

impl Drop for Hanging<'_> {
    fn drop(&mut self) {
        for pid in self.pids() {
            let _ = kill(pid, Signal::SIGKILL);
        }
    }
}

/// A client without a terminal. Dropping it kills the client.
struct Client(Killed);

impl Client {
    fn start(work: &Workspace, args: &[&str]) -> Self {
        let mut command = set_up(work, work.command(args), &[DISPLAY]);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: these calls are async-signal-safe.
        unsafe {
            command.pre_exec(|| {
                nix::unistd::setsid()?;
                for signal in [Signal::SIGHUP, Signal::SIGINT, Signal::SIGTERM] {
                    nix::sys::signal::signal(signal, nix::sys::signal::SigHandler::SigDfl)?;
                }
                Ok(())
            });
        }
        Self(Killed(command.spawn().unwrap()))
    }

    fn signal(&self, signal: Signal) {
        kill(Pid::from_raw(self.0.0.id() as i32), signal).unwrap();
    }

    fn end(&mut self) -> (ExitStatus, String) {
        let deadline = Instant::now() + LIMIT;
        let status = loop {
            if let Some(status) = self.0.0.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "the client hung");
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut errors = String::new();
        // Read last: nothing that inherited the stream may be left.
        let mut stderr = self.0.0.stderr.take().unwrap();
        stderr.read_to_string(&mut errors).unwrap();
        (status, errors)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signal_ends_a_hanging_program_and_then_the_client() {
    for flag in [None, Some("--password"), Some("--sudo-password")] {
        for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
            let work = Workspace::new();
            askpass(&work, HANG);
            let hanging = Hanging(&work);
            let (port, _log) = start_server(Mode::Code).await;
            work.config(&[("a", port)], "");
            let args: Vec<_> = flag.into_iter().chain(["a", "true"]).collect();
            let mut client = Client::start(&work, &args);
            hanging.wait_for(2);
            client.signal(signal);
            let (status, errors) = client.end();
            // While commands run, the client handles Ctrl+C itself. The status is
            // the one that a shell gives for a program that SIGINT ended.
            if flag.is_none() && signal == Signal::SIGINT {
                assert_eq!(status.code(), Some(130), "{errors}");
            } else {
                assert_eq!(status.signal(), Some(signal as i32), "{flag:?}: {errors}");
            }
            hanging.assert_gone();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_on_the_terminal_ends_a_hanging_program() {
    for flag in [Some("--password"), Some("--sudo-password"), None] {
        let work = Workspace::new();
        askpass(&work, &format!("printf 'asked.' >&2\n{HANG}"));
        let hanging = Hanging(&work);
        let (port, _log) = start_server(Mode::Code).await;
        work.config(&[("a", port)], "");
        let args: Vec<_> = flag.into_iter().chain(["a", "true"]).collect();
        let client = set_up(&work, work.command(&args), &[FORCE]);
        let replies = vec![("asked.", Reply::Type("\x03"))];
        let output = work.run_program_in_shell(RUN_CLIENT, client, replies).await;
        assert!(output.contains("status=130\r\n"), "{output}");
        assert!(echoes(&output), "{output}");
        hanging.assert_gone();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hanging_program_ends_at_the_limit_of_a_login() {
    let work = Workspace::new();
    askpass(&work, HANG);
    let hanging = Hanging(&work);
    let (port, log) = start_server(Mode::Code).await;
    work.config(&[("a", port)], "");
    let started = Instant::now();
    let (status, errors) = Client::start(&work, &["a", "true"]).end();
    assert!(!status.success(), "{errors}");
    assert!(errors.contains("timed out"), "{errors}");
    assert!(started.elapsed() >= Duration::from_secs(29), "{errors}");
    assert_eq!(events(&log), ["start"]);
    hanging.assert_gone();
}

/// Another host fails while the program runs, which ends the process.
#[tokio::test(flavor = "multi_thread")]
async fn an_exit_ends_a_hanging_program() {
    let work = Workspace::new();
    askpass(&work, HANG);
    let hanging = Hanging(&work);
    let (port, _log) = start_server(Mode::Code).await;
    let failing = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    work.config(
        &[("a", port), ("b", failing.local_addr().unwrap().port())],
        "",
    );
    let args = ["-H", "a,b", "--stream", "--fail-fast", "true"];
    let mut client = Client::start(&work, &args);
    let connection = tokio::time::timeout(LIMIT, failing.accept());
    let connection = connection.await.expect("no connection").unwrap();
    hanging.wait_for(2);
    drop(connection);
    let (status, errors) = client.end();
    assert_eq!(status.code(), Some(1), "{errors}");
    hanging.assert_gone();
}

#[tokio::test(flavor = "multi_thread")]
async fn two_presses_of_ctrl_c_leave_no_program() {
    let work = Workspace::new();
    askpass(&work, HANG);
    let hanging = Hanging(&work);
    let (first, _) = start_server(Mode::Code).await;
    let (second, _) = start_server(Mode::Code).await;
    work.config(&[("a", first), ("b", second)], "");
    let local = work.write_private("payload", "data");
    let args = ["-H", "a,b", "upload", local.to_str().unwrap(), "/unused"];
    let mut client = Client::start(&work, &args);
    hanging.wait_for(2);
    client.signal(Signal::SIGINT);
    // The program of the other host starts once the first one has ended.
    hanging.wait_for(4);
    client.signal(Signal::SIGINT);
    client.end();
    hanging.assert_gone();
}
