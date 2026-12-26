// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

//! What the options of a run do when a control master is already there, with
//! the real program and the `sshd` of the system.

#![cfg(unix)]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::process::Stdio;

#[path = "common/control_master.rs"]
mod control_master;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;

use control_master::{LIMIT, Setup, connect, run, stderr, stdout, wait_until};
use unused_port::unused_port;

/// A server that answers each line with `target: ` and the line.
fn start_target() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            std::thread::spawn(move || {
                let mut line = Vec::new();
                let mut byte = [0];
                while matches!(stream.read(&mut byte), Ok(1)) {
                    line.push(byte[0]);
                    if byte[0] == b'\n' {
                        let _ = stream.write_all(b"target: ");
                        let _ = stream.write_all(&line);
                        break;
                    }
                }
            });
        }
    });
    port
}

/// What the target answers through a forwarded port.
fn ask_target(port: u16) -> String {
    let mut stream = connect(port).expect("the port is not forwarded");
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    stream.write_all(b"hello\n").unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

#[tokio::test(flavor = "multi_thread")]
async fn stdio_forwarding_makes_its_own_connection() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let target = format!("127.0.0.1:{}", start_target());
    let (output, logins) = setup
        .share(&["-W", &target, "here"], "echo in a shell\n")
        .await;
    assert_eq!(stdout(&output), "target: echo in a shell\n", "{output:?}");
    assert_eq!(logins, 1);

    // It does not become a master either.
    let socket = setup.path("new");
    let mut command = setup.work.command(&["-o", "ControlMaster=auto"]);
    command.args(["-S", &socket, "-W", &target, "here"]);
    let output = run(command, "echo in a shell\n").await;
    assert_eq!(stdout(&output), "target: echo in a shell\n", "{output:?}");
    assert!(!PathBuf::from(socket).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn forwardings_are_added_to_the_master() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let target = start_target();
    for option in ["-L", "-R"] {
        let port = unused_port();
        let forward = format!("127.0.0.1:{port}:127.0.0.1:{target}");
        // The second time it is there already.
        for _ in 0..2 {
            let (output, logins) = setup
                .share(&[option, &forward, "here", "echo ran"], "")
                .await;
            assert_eq!(stdout(&output), "ran\n", "{output:?}");
            assert_eq!(stderr(&output).matches("forwarding").count(), 0);
            assert_eq!(logins, 0);
            assert_eq!(ask_target(port), "target: hello\n", "{option}");
        }
    }
    let port = unused_port();
    let (output, logins) = setup
        .share(&["-D", &port.to_string(), "here", "true"], "")
        .await;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(logins, 0);
    assert!(connect(port).is_some());

    // Also without a session.
    let port = unused_port();
    let forward = format!("127.0.0.1:{port}:127.0.0.1:{target}");
    let (output, logins) = setup.share(&["-fN", "-L", &forward, "here"], "").await;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(logins, 0);
    assert_eq!(ask_target(port), "target: hello\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forwarding_that_the_master_cannot_add_leads_to_an_own_connection() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let busy = start_target();
    let forward = format!("127.0.0.1:{busy}:127.0.0.1:{busy}");
    let (output, logins) = setup.share(&["-L", &forward, "here", "echo ran"], "").await;
    assert_eq!(stdout(&output), "ran\n", "{output:?}");
    assert!(
        stderr(&output).contains("The control master did not set up the forwardings"),
        "{output:?}"
    );
    assert_eq!(logins, 1);

    let exit = ["-o", "ExitOnForwardFailure=yes"];
    let (output, _) = setup
        .share(
            &[&exit[..], &["-L", &forward, "here", "echo ran"]].concat(),
            "",
        )
        .await;
    assert!(!output.status.success());
    assert_eq!(stdout(&output), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_command_holds_an_own_connection() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let port = unused_port();
    let forward = format!("127.0.0.1:{port}:127.0.0.1:{}", start_target());
    let mut command = setup.work.command(&["-S", &setup.socket(), "-N"]);
    command
        .args(["-L", &forward, "here"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut command = tokio::process::Command::from(command);
    let mut child = command.kill_on_drop(true).spawn().unwrap();
    wait_until(|| setup.logins("here") == 2 && connect(port).is_some());
    assert_eq!(ask_target(port), "target: hello\n");
    assert!(child.try_wait().unwrap().is_none(), "it did not stay");
    child.kill().await.unwrap();
    // The forwarding was its own and not one of the master.
    wait_until(|| connect(port).is_none());
    assert!(setup.has_master().await);

    // In the background, the master is all that is needed.
    let persist = ["-o", "ControlMaster=auto", "-o", "ControlPersist=yes", "-N"];
    for args in [&["-fN"][..], &persist[..]] {
        let (output, logins) = setup.share(&[args, &["here"]].concat(), "").await;
        assert!(output.status.success(), "{output:?}");
        assert_eq!(logins, 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn options_for_commands_lead_to_an_own_connection() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let question = "printf '[sudo] password for me: '; read -r x; echo \"got $x\"";
    let password = [("BSSH_SUDO_PASSWORD", "secret")];
    let (output, logins) = setup
        .share_with(&["--sudo-password", "here", question], "", &password)
        .await;
    assert!(stdout(&output).contains("got secret"), "{output:?}");
    assert_eq!(logins, 1);

    let directory = setup.path("results");
    let (output, logins) = setup
        .share(&["--output-dir", &directory, "here", "echo ran"], "")
        .await;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(logins, 1);
    let is_saved = |entry: std::io::Result<std::fs::DirEntry>| {
        let path = entry.unwrap().path();
        path.extension().is_some_and(|name| name == "stdout")
            && std::fs::read_to_string(path).unwrap().contains("ran\n")
    };
    assert!(std::fs::read_dir(directory).unwrap().any(is_saved));
}

/// sudo asks only on a terminal, so it gets one unless the user decides.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_with_a_sudo_password_has_a_terminal() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let password = [("BSSH_SUDO_PASSWORD", "secret")];
    for (options, count) in [
        (&["here"][..], 1),
        (&["-H", "here,other"], 2),
        (&["--stream", "-H", "here,other"], 2),
        (&["--fail-fast", "-H", "here,other"], 2),
        (&["-o", "RequestTTY=auto", "here"], 1),
        (&["-T", "here"], 0),
        (&["-o", "RequestTTY=no", "here"], 0),
    ] {
        let mut client = setup.work.command(&["--sudo-password"]);
        let command = "test -t 0 && echo with a terminal; true";
        client.args(options).arg(command).envs(password);
        let output = run(client, "").await;
        let text = stdout(&output);
        let lines = text
            .lines()
            .filter(|line| line.ends_with("with a terminal"));
        assert_eq!(lines.count(), count, "{options:?}: {output:?}");
    }
}

/// More pieces of output than are kept until they are read.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_with_a_sudo_password_can_have_much_output() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let password = [("BSSH_SUDO_PASSWORD", "secret")];
    let much = "yes $(printf %0999d) | head -c 34000000; echo finis''hed";
    let mut client = setup.work.command(&["--sudo-password", "--timeout", "30"]);
    client.args(["-T", "-H", "here", much]).envs(password);
    let output = run(client, "").await;
    assert!(output.status.success(), "{}", stderr(&output));
    let lines = stdout(&output);
    assert!(lines.lines().any(|line| line.ends_with("finished")));
}

#[tokio::test(flavor = "multi_thread")]
async fn options_without_an_effect_are_named() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let (output, logins) = setup
        .share_with(
            &["--password", "here", "echo ran"],
            "",
            &[("BSSH_PASSWORD", "wrong")],
        )
        .await;
    assert_eq!((stdout(&output).as_str(), logins), ("ran\n", 0));
    assert!(stderr(&output).contains("--password is not used"));

    let directory = setup.path("results");
    let save = ["--output-dir", &directory, "here", "echo ran"];
    let (output, _) = setup
        .share(&[&["-o", "ControlMaster=yes"], &save[..]].concat(), "")
        .await;
    assert!(output.status.success(), "{output:?}");
    assert!(stderr(&output).contains("ControlMaster has no effect with --output-dir"));

    let timeout = ["-f", "--timeout", "1", "here", "sleep 2; echo ran"];
    let new = setup.path("new");
    let become_master = ["-M", "-S", &new];
    for (options, expected) in [(&[][..], 0), (&["-S", "none"], 1), (&become_master, 1)] {
        let (output, logins) = setup.share(&[options, &timeout].concat(), "").await;
        assert_eq!(
            (&*stdout(&output), logins),
            ("ran\n", expected),
            "{output:?}"
        );
        assert!(stderr(&output).contains("--timeout has no effect with -f"));
    }

    for (args, message) in [
        (
            [&["-O", "proxy"], &save[..]].concat(),
            "--output-dir cannot be used with -O proxy",
        ),
        (
            vec!["-O", "proxy", "-N", "here"],
            "-N cannot be used with -O proxy",
        ),
        (
            vec!["-f", "--sudo-password", "here", "echo ran"],
            "--sudo-password cannot be used with -f",
        ),
    ] {
        let password = [("BSSH_SUDO_PASSWORD", "secret")];
        let (output, _) = setup.share_with(&args, "", &password).await;
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(stdout(&output), "");
        assert!(stderr(&output).contains(message), "{output:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn session_options_take_effect_on_the_master() {
    let Some(setup) = Setup::new().await else {
        return;
    };
    let send = ["-o", "SendEnv=SENT", "-o", "SetEnv=SET=b"];
    for (args, input, expected) in [
        (vec!["here", "cat"], "input", "input"),
        (vec!["-n", "here", "cat; echo end"], "input", "end\n"),
        (vec!["-s", "here", "marker"], "", "subsystem\n"),
        (vec!["-o", "RemoteCommand=echo own", "here"], "", "own\n"),
        (
            [&send[..], &["here", "echo $SENT$SET"]].concat(),
            "",
            "ab\n",
        ),
        (vec!["-T", "here", "test -t 1 || echo no"], "", "no\n"),
        (vec!["-tt", "here", "test -t 1 && echo yes"], "", "yes\r\n"),
    ] {
        let (output, logins) = setup.share_with(&args, input, &[("SENT", "a")]).await;
        assert_eq!(stdout(&output), expected, "{args:?}: {output:?}");
        assert_eq!(logins, 0, "{args:?}");
    }
}

/// As in OpenSSH, only the path tells one master from another.
#[tokio::test(flavor = "multi_thread")]
async fn the_control_path_selects_the_master() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let path = setup.path("%C");
    let start = |args: &[&str]| {
        let mut command = setup.work.command(&["-S", &path]);
        command.args(args);
        command
    };
    let output = run(start(&["-M", "-fN", "here"]), "").await;
    assert!(output.status.success(), "{output:?}");
    let port = {
        let config = std::fs::read_to_string(setup.path("other_config")).unwrap();
        let line = config.lines().next().unwrap();
        line.strip_prefix("Port ").unwrap().to_owned()
    };

    let print = "echo $SERVER";
    let output = run(start(&["here", print]), "").await;
    assert_eq!(stdout(&output), "here\n");
    assert_eq!(setup.logins("here"), 1);
    for args in [vec!["other", print], vec!["-p", &port, "here", print]] {
        let output = run(start(&args), "").await;
        assert_eq!(stdout(&output), "other\n", "{output:?}");
    }
    let output = run(start(&["-l", "bssh-nobody", "here", print]), "").await;
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(stdout(&output), "");
    let output = run(start(&["-J", "other", "here", print]), "").await;
    assert_eq!(stdout(&output), "here\n", "{output:?}");
    assert_eq!(setup.logins("here"), 2, "it did not use the jump host");
    run(start(&["-O", "exit", "here"]), "").await;

    setup.start_master(&["-M"], &[]).await;
    let (output, _) = setup.share(&["other", print], "").await;
    assert_eq!(stdout(&output), "here\n", "{output:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_master_that_asks_also_asks_about_forwardings() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let questions = setup.path("questions");
    let answer = setup.path("yes");
    let program = setup.work.write_private(
        "askpass",
        &format!("#!/bin/sh\necho \"$1\" >> {questions}\ntest -e {answer}\n"),
    );
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(&program, mode).unwrap();
    let program = program.display().to_string();
    setup
        .start_master(
            &["-MM"],
            &[
                ("SSH_ASKPASS", &program),
                ("SSH_ASKPASS_REQUIRE", "force"),
                ("DISPLAY", "none"),
            ],
        )
        .await;
    let port = unused_port();
    let forward = format!("127.0.0.1:{port}:127.0.0.1:{}", start_target());
    let args = ["-O", "forward", "-L", &forward, "here"];

    let (output, _) = setup.share(&args, "").await;
    assert!(!output.status.success(), "{output:?}");
    assert!(connect(port).is_none());

    std::fs::write(&answer, "").unwrap();
    for _ in 0..2 {
        let (output, _) = setup.share(&args, "").await;
        assert!(output.status.success(), "{output:?}");
    }
    assert_eq!(ask_target(port), "target: hello\n");
    let question = format!("Open -L {forward} on the shared SSH connection to here?");
    let asked = std::fs::read_to_string(questions).unwrap();
    assert_eq!(asked.matches(&question).count(), 2, "{asked}");
}

/// As in OpenSSH, both the client and the master have to want it.
#[tokio::test(flavor = "multi_thread")]
async fn the_agent_is_only_forwarded_if_the_master_allows_it() {
    let Some(mut setup) = Setup::without_master() else {
        return;
    };
    // Without an agent, there is nothing to forward.
    let socket = setup.work.root.join("agent.sock");
    let _agent = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    setup.work.agent = Some(socket);
    let print = "echo \"agent=${SSH_AUTH_SOCK:+yes}\"";
    let new = setup.path("new");
    for (master, expected) in [
        ("ForwardAgent=no", "agent=\n"),
        ("ForwardAgent=yes", "agent=yes\n"),
    ] {
        setup.start_master(&["-M", "-o", master], &[]).await;
        let (output, _) = setup.share(&["here", print], "").await;
        assert_eq!(stdout(&output), "agent=\n", "{output:?}");
        assert_eq!(stderr(&output), "", "{output:?}");
        let (output, logins) = setup.share(&["-A", "here", print], "").await;
        assert_eq!(stdout(&output), expected, "{master}: {output:?}");
        assert_eq!(logins, 0);
        assert_eq!(
            stderr(&output).contains("does not forward the agent"),
            master == "ForwardAgent=no",
            "{master}: {output:?}"
        );
        let exit = ["-S", &setup.socket(), "-O", "exit", "here"];
        run(setup.work.command(&exit), "").await;
        wait_until(|| std::fs::symlink_metadata(setup.socket()).is_err());

        // Its first session is one of its own.
        let first = ["-M", "-o", master, "-S", &new, "here", print];
        let output = run(setup.work.command(&first), "").await;
        assert_eq!(stdout(&output), expected, "{master}: {output:?}");
    }
}
