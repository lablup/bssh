// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

//! What a session with a remote terminal does with the terminal of the user,
//! with the real program and the `sshd` of the system.

#![cfg(unix)]

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

#[path = "common/control_master.rs"]
mod control_master;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;

use control_master::Setup;
use terminal::{RUN_CLIENT, Reply, Workspace, echoes};

const SECRET: &str = "s3cret-word";

/// Asks for a secret, waits for a new window size, and ends with Ctrl+C.
///
/// It needs `wait` for that. bash 3.2, the `sh` of macOS, forgets a Ctrl+C that
/// arrives just when a command in the foreground ends.
const ASK: &str = r#"
echo "size $(stty size) $TERM"
stty -echo; printf 'Secret: '; read -r x; stty echo; echo; echo "got ${#x}"
printf 'Resize: '
until [ "$(stty size)" = "40 100" ]; do sleep 0.1; done
sleep 60 &
trap "echo interrupted; kill $!; exit 7" INT
echo 'Interrupt: '
wait
"#;

/// Repeats each line, until the end of its input.
const WAIT: &str = r#"
echo $$ > "$HOME/pid"
stty -echo
printf 'Waiting: '
while read -r x; do echo "line $x."; done
exit 1
"#;

/// How a session with a remote terminal can come about.
struct Session {
    name: &'static str,
    args: Vec<String>,
    needs_master: bool,
}

impl Session {
    fn all(setup: &Setup) -> Vec<Self> {
        let new = setup.path("new");
        let session = |name, args: &[&str], needs_master| Self {
            name,
            args: args.iter().map(|arg| (*arg).to_string()).collect(),
            needs_master,
        };
        let socket = setup.socket();
        let persist = ["-M", "-S", &new, "-o", "ControlPersist=1", "-t"];
        vec![
            session("shell", &[], false),
            session("command", &["-t"], false),
            session("RequestTTY", &["-o", "RequestTTY=yes"], false),
            session("sudo password", &["-t", "--sudo-password"], false),
            session("shell on a master", &["-S", &socket], true),
            session("command on a master", &["-S", &socket, "-t"], true),
            session("first of a master", &["-M", "-S", &new, "-t"], false),
            session("first of a persistent master", &persist, false),
        ]
    }

    fn is_shell(&self) -> bool {
        self.name.starts_with("shell")
    }

    /// Run `script` of the home directory, and reply to it.
    async fn run(
        &self,
        setup: &Setup,
        shell: &str,
        script: &str,
        mut replies: Vec<(&'static str, Reply)>,
    ) -> String {
        let mut args = self.args.iter().map(String::as_str).collect::<Vec<_>>();
        args.push("here");
        let command = format!("exec sh {}", setup.path(script));
        if self.is_shell() {
            let typed: &'static str = format!("{command}\r").leak();
            replies.insert(0, ("ready> ", Reply::Type(typed)));
        } else {
            args.push(&command);
        }
        let mut client = setup.work.command(&args);
        client.env("BSSH_SUDO_PASSWORD", "unused");
        let output = setup
            .work
            .run_program_in_shell(shell, client, replies)
            .await;
        let _ = std::fs::remove_file(setup.path("pid"));
        // A persistent master stays a moment longer than its first session.
        let socket = setup.path("new");
        control_master::wait_until(|| std::fs::symlink_metadata(&socket).is_err());
        output
    }
}

async fn setup() -> Option<Setup> {
    let setup = Setup::new().await?;
    write_scripts(&setup);
    Some(setup)
}

fn write_scripts(setup: &Setup) {
    setup.work.write_private("ask", ASK);
    setup.work.write_private("wait", WAIT);
    // The prompt of the login shell, whichever it is.
    for name in [".zshrc", ".bashrc", ".bash_profile", ".profile"] {
        setup.work.write_private(name, "PS1='ready> '\n");
    }
}

/// Send `signal` to the server process of the session that runs `wait`.
fn signal_server(home: &Path, signal: Signal) -> Pid {
    let pid = std::fs::read_to_string(home.join("pid")).unwrap();
    let output = Command::new("/bin/ps")
        .args(["-o", "ppid=", "-p", pid.trim()])
        .output()
        .unwrap();
    let server = String::from_utf8(output.stdout).unwrap();
    let server = Pid::from_raw(server.trim().parse().unwrap());
    kill(server, signal).unwrap();
    server
}

fn report(failed: &[String]) {
    assert!(failed.is_empty(), "{}", failed.join("\n\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn every_remote_terminal_is_like_that_of_a_shell() {
    let Some(setup) = setup().await else {
        return;
    };
    let mut failed = Vec::new();
    for session in Session::all(&setup) {
        let replies = vec![
            ("Secret: ", Reply::Type("s3cret-word\r")),
            ("Resize: ", Reply::Resize(40, 100)),
            ("Interrupt: ", Reply::Type("\x03")),
        ];
        let output = session.run(&setup, RUN_CLIENT, "ask", replies).await;
        let expected = ["size 24 120 xterm", "got 11", "interrupted", "status=7"];
        if output.contains(SECRET)
            || !expected.iter().all(|text| output.contains(text))
            || !echoes(&output)
        {
            failed.push(format!("{}: {output}", session.name));
        }
    }
    report(&failed);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_terminal_is_usable_after_every_end() {
    let Some(setup) = setup().await else {
        return;
    };
    let mut failed = Vec::new();
    for session in Session::all(&setup) {
        let mut ends = vec![
            ("SIGTERM", Reply::Signal(Signal::SIGTERM)),
            ("SIGHUP", Reply::Signal(Signal::SIGHUP)),
            ("SIGINT", Reply::Signal(Signal::SIGINT)),
            ("escape", Reply::Type("\r~.")),
        ];
        if !session.needs_master {
            let home = setup.work.root.clone();
            let lost = move || {
                signal_server(&home, Signal::SIGKILL);
            };
            ends.push(("lost connection", Reply::Do(Box::new(lost))));
        }
        for (end, reply) in ends {
            let replies = vec![("Waiting: ", reply)];
            let output = session.run(&setup, RUN_CLIENT, "wait", replies).await;
            if !echoes(&output)
                || output.contains("status=0")
                || end == "lost connection" && !output.contains("exit status")
            {
                failed.push(format!("{} with {end}: {output}", session.name));
            }
        }
    }
    report(&failed);
}

/// The server does not answer anymore, so nothing but the escape helps.
#[tokio::test(flavor = "multi_thread")]
async fn the_escape_leaves_a_hung_session() {
    let Some(setup) = setup().await else {
        return;
    };
    let mut failed = Vec::new();
    for session in Session::all(&setup) {
        let stopped = Arc::new(Mutex::new(None));
        let server = Arc::clone(&stopped);
        let home = setup.work.root.clone();
        let stop = move || {
            *server.lock().unwrap() = Some(signal_server(&home, Signal::SIGSTOP));
        };
        let replies = vec![
            ("Waiting: ", Reply::Do(Box::new(stop))),
            ("", Reply::Type("\r~.")),
        ];
        let start = Instant::now();
        let output = session.run(&setup, RUN_CLIENT, "wait", replies).await;
        let took = start.elapsed();
        if let Some(pid) = stopped.lock().unwrap().take() {
            let _ = kill(pid, Signal::SIGCONT);
        }
        if !output.contains("status=255") || !echoes(&output) || took.as_secs() > 20 {
            failed.push(format!("{} after {took:?}: {output}", session.name));
        }
    }
    report(&failed);
}

/// `~^Z`, and a signal or a stop from elsewhere.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_session_goes_on_where_it_was() {
    let Some(setup) = setup().await else {
        return;
    };
    let script = "\"${client[@]}\"\necho \"status=$?\"; stty -a; echo 'Stopped: '; fg";
    let mut failed = Vec::new();
    for session in Session::all(&setup) {
        for (stop, reply) in [
            ("escape", Reply::Type("\r~\x1a")),
            ("SIGTSTP", Reply::Signal(Signal::SIGTSTP)),
            ("SIGSTOP", Reply::Signal(Signal::SIGSTOP)),
        ] {
            let replies = vec![
                ("Waiting: ", reply),
                ("Stopped: ", Reply::Type("s3cret-word\r")),
                ("line s3cret-word", Reply::Type("\r~.")),
            ];
            let output = session.run(&setup, script, "wait", replies).await;
            let suspended = output.split("Stopped: ").next().unwrap();
            let is_restored = stop == "SIGSTOP" || echoes(suspended);
            if output.matches("status=").count() != 2
                || !is_restored
                || output.matches(SECRET).count() != 1
                || !echoes(&output)
            {
                failed.push(format!("{} with {stop}: {output}", session.name));
            }
        }
    }
    report(&failed);
}

/// A session that starts in the background takes the terminal only when it is
/// brought to the front.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_can_start_in_the_background() {
    let Some(setup) = setup().await else {
        return;
    };
    let script = "\"${client[@]}\" & \
                  until [ -n \"$(jobs -s)\" ]; do sleep 0.1; done; stty -a | grep -o ' echo'; \
                  bg; until [ -n \"$(jobs -s)\" ]; do sleep 0.1; done; fg";
    let mut failed = Vec::new();
    for session in Session::all(&setup) {
        let replies = vec![
            ("Waiting: ", Reply::Type("s3cret-word\r")),
            ("line s3cret-word", Reply::Type("\r~.")),
        ];
        let output = session.run(&setup, script, "wait", replies).await;
        if output.matches(SECRET).count() != 1 || !output.contains("status=255") || !echoes(&output)
        {
            failed.push(format!("{}: {output}", session.name));
        }
    }
    report(&failed);
}

/// A server without terminals. The shell works on, and what is typed for it is
/// shown and edited here. A server without agents changes nothing of that.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_goes_on_without_what_the_server_refuses() {
    let Some(mut setup) = Setup::without_master() else {
        return;
    };
    let config = setup.path("ssh_config");
    for (host, settings) in [
        ("no-tty", "PermitTTY no\n"),
        ("no-agent", "AllowAgentForwarding no\n"),
    ] {
        let port = setup.start_server_with(host, settings);
        let others = std::fs::read_to_string(&config).unwrap();
        let host = format!("Host {host}\n    HostName 127.0.0.1\n    Port {port}\n");
        std::fs::write(&config, host + &others).unwrap();
    }
    let agent = setup.path("agent");
    let _agent = std::os::unix::net::UnixListener::bind(&agent).unwrap();
    let forward = format!("ForwardAgent={agent}");
    write_scripts(&setup);
    let wait: &'static str = format!("exec sh {}\r", setup.path("wait")).leak();
    let new = setup.path("new");
    let mut failed = Vec::new();
    for host in ["no-tty", "no-agent"] {
        let socket = setup.path(host);
        let master = ["-M", "-fN", "-S", &socket, "-o", &forward, host];
        let output = control_master::run(setup.work.command(&master), "").await;
        assert!(output.status.success(), "{output:?}");

        let shared = ["-S", &*socket];
        let master = ["-M", "-S", &new];
        let persist = ["-M", "-S", &new, "-o", "ControlPersist=1"];
        for options in [&shared[..], &master, &persist, &[]] {
            let args = [options, &["-o", &forward, host]].concat();
            let (replies, expected) = if host == "no-tty" {
                let typed = Reply::Type("echo ab\x7fc; exit 4\r");
                let replies = vec![("PTY allocation request failed", typed)];
                (replies, ["\nac\r\n", "status=4\r"])
            } else {
                let replies = vec![
                    ("ready> ", Reply::Type(wait)),
                    ("Waiting: ", Reply::Type("s3cret-word\r")),
                    ("line s3cret-word.", Reply::Type("\x04")),
                ];
                (replies, ["line s3cret-word.", "status=1\r"])
            };
            let output = setup.work.run_in_shell(RUN_CLIENT, &args, replies).await;
            if !expected.iter().all(|expected| output.contains(expected))
                || output.matches(SECRET).count() > 1
                || !echoes(&output)
            {
                failed.push(format!("{host} {options:?}: {output}"));
            }
            control_master::wait_until(|| UnixStream::connect(&new).is_err());
        }
        let exit = ["-S", &socket, "-O", "exit", host];
        control_master::run(setup.work.command(&exit), "").await;
    }
    report(&failed);
}

/// Text about passwords is no question. A question gets its answer once, and the
/// answer is never on the screen.
#[tokio::test(flavor = "multi_thread")]
async fn only_questions_get_the_sudo_password() {
    let Some(setup) = setup().await else {
        return;
    };
    setup.work.write_private(
        "text",
        "printf 'Password:'; read -r x; echo \"got ${#x}\"\n\
         echo 'Password: is what sudo asks for'; echo '[sudo] password for you: '; sleep 1\n\
         stty -echo; printf '[sudo] pass'; sleep 0.02; printf 'word for me: '; read -r x; echo\n\
         stty echo; echo \"got ${#x}\"; echo 'ls: x: Permission denied'\n\
         printf 'Name: '; read -r x; echo \"name $x.\"; exit 5\n",
    );
    // Only a command that names sudo gets an answer to `Password:`.
    let command = format!("exec sh {} sudo", setup.path("text"));
    for options in [&["-t"][..], &["-tt", "-o", "StdinNull=no"]] {
        let args = [options, &["--sudo-password", "here", &command]].concat();
        let mut client = setup.work.command(&args);
        client.env("BSSH_SUDO_PASSWORD", SECRET);
        let replies = vec![("Name: ", Reply::Type("me\r"))];
        let output = setup
            .work
            .run_program_in_shell(RUN_CLIENT, client, replies)
            .await;
        assert_eq!(output.matches("got 11").count(), 2, "{output}");
        assert!(output.contains("name me."), "{output}");
        assert!(output.contains("status=5"), "{output}");
        assert!(!output.contains(SECRET), "{output}");
    }
}

/// A server that takes `SUDO_PROMPT` makes the questions of sudo certain. No
/// other program gets the password then, whatever it asks.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_can_make_the_questions_of_sudo_certain() {
    let Some(mut setup) = setup().await else {
        return;
    };
    let port = setup.start_server_with("certain", "AcceptEnv SUDO_PROMPT\n");
    setup.work.write_private(
        "questions",
        "stty -echo -icanon min 0 time 30; printf '[sudo] password for me: '\n\
         x=$(dd bs=99 count=1 2>/dev/null | wc -c); echo; echo first $x; stty icanon\n\
         printf '%s' \"${SUDO_PROMPT:-[sudo] password for %p: }\" | sed s/%p/me/\n\
         read -r x; echo; echo \"second ${#x}\"; echo \"prompt ${SUDO_PROMPT:-none}\"\n",
    );
    let command = format!("exec sh {}", setup.path("questions"));
    let port = port.to_string();
    let own = "SetEnv=SUDO_PROMPT=[sudo]:";
    for (options, first, prompt) in [
        (&["-p", &*port][..], 0, "[sudo] password for %p: "),
        (&["-tt", "-p", &port], 0, "[sudo] password for %p: "),
        // The usual server does not take it, and the text is all there is.
        (&[], 12, "none"),
        // The user has chosen another text.
        (&["-p", &port, "-o", own], 12, "[sudo]:"),
    ] {
        let args = [options, &["--sudo-password", "here", &command]].concat();
        let mut client = setup.work.command(&args);
        client.env("BSSH_SUDO_PASSWORD", SECRET);
        let output = setup
            .work
            .run_program_in_shell(RUN_CLIENT, client, vec![])
            .await;
        for expected in [
            &format!("first {first}"),
            "second 11",
            &format!("prompt {prompt}"),
        ] {
            assert!(
                output.contains(expected),
                "{options:?}: {expected}: {output}"
            );
        }
        let told = output.matches("This may not be a question of sudo").count();
        assert_eq!(told, usize::from(first == 0), "{options:?}: {output}");
        assert!(!output.contains(SECRET), "{options:?}: {output}");
    }
}

/// The status of a shell that never started must not look like one of a shell.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_without_a_connection_ends_with_255() {
    let Some(setup) = setup().await else {
        return;
    };
    let port = unused_port::unused_port().to_string();
    for args in [&["-p", &port, "here"][..], &["-l", "bssh-nobody", "here"]] {
        let output = setup.work.run_in_shell(RUN_CLIENT, args, vec![]).await;
        assert!(output.contains("status=255"), "{output}");
    }
}

/// Terminals hold only a part of a long paste at a time.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_paste_arrives_at_once() {
    let Some(setup) = setup().await else {
        return;
    };
    setup.work.write_private(
        "count",
        "stty raw -echo; printf 'Paste: '; dd bs=1 count=3000 2>/dev/null | wc -c; stty sane\n",
    );
    let paste: &'static str = "x".repeat(3000).leak();
    let mut failed = Vec::new();
    for session in Session::all(&setup) {
        let replies = vec![("Paste: ", Reply::Type(paste))];
        let output = session.run(&setup, RUN_CLIENT, "count", replies).await;
        if !output.contains("3000") || !output.contains("status=0") {
            failed.push(format!("{}: {output}", session.name));
        }
    }
    report(&failed);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_escape_character_can_be_chosen() {
    let Some(setup) = setup().await else {
        return;
    };
    let socket = setup.socket();
    let command = format!("exec sh {}", setup.path("wait"));
    let mut failed = Vec::new();
    for master in [&["-S", &socket][..], &[]] {
        for (option, typed, expected, status) in [
            (["-o", "EscapeChar=none"], "\r~.\r", "line ~..", 1),
            (["-o", "EscapeChar=%"], "\r~.\r", "line ~..", 1),
            (["-o", "EscapeChar=~"], "\r~~.\r", "line ~..", 1),
            (["-o", "EscapeChar=~"], "\r~x\r", "line ~x.", 1),
            (["-o", "EscapeChar=^A"], "\r\x01.", "", 255),
            (["-e", "none"], "\r~.\r", "line ~..", 1),
            (["-e", "-"], "\r-.", "", 255),
            (["--escape-char", "^A"], "\r\x01.", "", 255),
        ] {
            let args = [master, &["-t"], &option, &["here", &command]].concat();
            let mut replies = vec![("Waiting: ", Reply::Type(typed))];
            if !expected.is_empty() {
                replies.push((expected, Reply::Type("\x04")));
            }
            let output = setup.work.run_in_shell(RUN_CLIENT, &args, replies).await;
            if !output.contains(&format!("status={status}\r")) || !output.contains(expected) {
                failed.push(format!("{option:?} {typed:?}: {output}"));
            }
        }
    }
    for option in [["-o", "EscapeChar=ab"], ["-e", "ab"]] {
        let args = [&["-t"][..], &option, &["here", "true"]].concat();
        let output = setup.work.run_in_shell(RUN_CLIENT, &args, vec![]).await;
        if !output.contains("scape character") || output.contains("status=0") {
            failed.push(output);
        }
    }
    report(&failed);
}

/// Nothing reads what is typed for several hosts, so it must not be shown, and
/// not be left to the shell either.
#[tokio::test(flavor = "multi_thread")]
async fn several_hosts_with_a_terminal_do_not_show_what_is_typed() {
    let Some(setup) = setup().await else {
        return;
    };
    let started = setup.path("started");
    let command = format!("echo x >> {started}; sleep 3; echo done");
    let script = format!(
        "{RUN_CLIENT}\necho \"status=$?\"; stty -a; read -r -t 1 x; echo \"left ${{#x}}.\""
    );
    let directory = setup.path("results");
    let mut failed = Vec::new();
    // The last one is the TUI, which `q` ends.
    for (options, typed) in [
        (&["--stream"][..], "s3cret-word\r"),
        (&["--output-dir", &directory], "s3cret-word\r"),
        (&["--stream", "--fail-fast"], "s3cret-word\r"),
        (&[], "s3cret-wordq"),
    ] {
        let args = [&["-t", "-H", "here,other"], options, &[&command]].concat();
        let file = started.clone();
        let both_run = move || {
            std::fs::read_to_string(&file).is_ok_and(|content| content.lines().count() == 2)
        };
        let replies = vec![("", Reply::When(Box::new(both_run), typed))];
        let output = setup.work.run_in_shell(&script, &args, replies).await;
        let _ = std::fs::remove_file(&started);
        if output.contains(SECRET) || !output.contains("left 0.") || !echoes(&output) {
            failed.push(format!("{options:?}: {output}"));
        }
    }
    report(&failed);
}

/// The master asks on the terminal that its own session uses.
#[tokio::test(flavor = "multi_thread")]
async fn a_question_during_a_session_gets_its_own_answer() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    write_scripts(&setup);
    let socket = setup.socket();
    let client = Arc::new(Mutex::new(None));
    let start = {
        let mut command = setup.work.command(&["-S", &socket, "here", "echo ran"]);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let command = Mutex::new(command);
        let client = Arc::clone(&client);
        move || {
            *client.lock().unwrap() = Some(command.lock().unwrap().spawn().unwrap());
        }
    };
    let has_ended = {
        let client = Arc::clone(&client);
        move || {
            let mut client: std::sync::MutexGuard<'_, Option<std::process::Child>> =
                client.lock().unwrap();
            client.as_mut().unwrap().try_wait().unwrap().is_some()
        }
    };
    let command = format!("exec sh {}", setup.path("wait"));
    let replies = vec![
        ("Waiting: ", Reply::Do(Box::new(start))),
        ("[y/N] ", Reply::Type("yes\r")),
        ("", Reply::When(Box::new(has_ended), "s3cret-word\r")),
        ("line s3cret-word", Reply::Type("\x04")),
    ];
    let args = ["-MM", "-S", &socket, "-t", "here", &command];
    let output = setup.work.run_in_shell(RUN_CLIENT, &args, replies).await;
    let client = client.lock().unwrap().take().unwrap();
    let client = client.wait_with_output().unwrap();
    assert_eq!(client.stdout, b"ran\n", "{client:?} {output}");
    assert!(!output.contains("line yes"), "{output}");
    assert_eq!(output.matches(SECRET).count(), 1, "{output}");
    assert!(echoes(&output), "{output}");
}

/// A defect must not leave the terminal unusable. The test runs itself on a
/// terminal.
#[tokio::test(flavor = "multi_thread")]
async fn a_panic_or_an_exit_restores_the_terminal() {
    const HOW: &str = "BSSH_TEST_HOW_TO_END";
    if let Ok(how) = std::env::var(HOW) {
        let _guard = bssh::pty::TerminalStateGuard::new().unwrap();
        match how.as_str() {
            "panic" => panic!("a defect"),
            _ => std::process::exit(3),
        }
    }
    let work = Workspace::new();
    for how in ["panic", "exit"] {
        let mut command = work.program(std::env::current_exe().unwrap().to_str().unwrap());
        command.env(HOW, how).args([
            "--exact",
            "a_panic_or_an_exit_restores_the_terminal",
            "--nocapture",
        ]);
        let output = work.run_program_in_shell(RUN_CLIENT, command, vec![]).await;
        assert!(!output.contains("status=0"), "{how}: {output}");
        assert!(echoes(&output), "{how}: {output}");
    }
}

/// Only the size and the echo of the user's own terminal are passed on.
#[tokio::test(flavor = "multi_thread")]
async fn input_from_elsewhere_is_passed_on_unchanged() {
    let Some(setup) = setup().await else {
        return;
    };
    let socket = setup.socket();
    for master in [&["-S", &socket][..], &[]] {
        let args = [master, &["-tt", "here", "head -n1; stty size"]].concat();
        let output = control_master::run(setup.work.command(&args), "~.\n").await;
        let output = control_master::stdout(&output);
        assert!(output.contains("~.\r\n24 80"), "{args:?}: {output}");
    }
}
