// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

//! How control masters end, and what is left of them, with the real program and
//! the `sshd` of the system.

#![cfg(unix)]

use std::io::Read as _;
use std::net::TcpListener;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::{SigHandler, Signal, kill, signal};
use nix::unistd::Pid;
use russh::keys::{Algorithm, PrivateKey};

#[path = "common/control_master.rs"]
mod control_master;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;

use control_master::{Setup, run, stderr, stdout, wait_until};
use terminal::Workspace;

const ENDING: [Signal; 4] = [
    Signal::SIGHUP,
    Signal::SIGINT,
    Signal::SIGQUIT,
    Signal::SIGTERM,
];

/// A program without a terminal. Dropping it kills the program.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Running {
    fn start(mut command: Command) -> Self {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // A shell may have started the tests with ignored signals.
        // SAFETY: these calls are async-signal-safe.
        unsafe {
            command.pre_exec(|| {
                nix::unistd::setsid()?;
                for number in ENDING {
                    signal(number, SigHandler::SigDfl)?;
                }
                Ok(())
            });
        }
        Self(command.spawn().unwrap())
    }

    fn signal(&self, number: Signal) {
        kill(Pid::from_raw(self.0.id() as i32), number).unwrap();
    }

    fn end(&mut self) -> ExitStatus {
        wait_until(|| self.0.try_wait().unwrap().is_some());
        self.0.wait().unwrap()
    }
}

/// The process behind the control path `socket`.
async fn master_at(setup: &Setup, socket: &str) -> Pid {
    let check = ["-S", socket, "-O", "check", "here"];
    let check = run(setup.work.command(&check), "").await;
    let answer = stdout(&check) + &stderr(&check);
    let pid = answer.split("pid=").nth(1).unwrap();
    Pid::from_raw(pid.split(')').next().unwrap().parse().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_master_that_a_signal_ends_removes_its_socket() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let socket = setup.socket();
    let master = ["-M", "-S", &socket];
    for number in ENDING {
        for args in [&["-N", "here"][..], &["here", "sleep 60"]] {
            let args = [&master, args].concat();
            let mut client = Running::start(setup.work.command(&args));
            wait_until(|| UnixStream::connect(&socket).is_ok());
            client.signal(number);
            assert_eq!(client.end().signal(), Some(number as i32), "{args:?}");
            assert!(!Path::new(&socket).exists(), "{number} {args:?}");
        }
    }
    for options in [&["-f"][..], &["-o", "ControlPersist=yes"]] {
        let args = [&master, options, &["-N", "here"]].concat();
        let output = run(setup.work.command(&args), "").await;
        assert!(output.status.success(), "{output:?}");
        let pid = master_at(&setup, &socket).await;
        kill(pid, Signal::SIGTERM).unwrap();
        wait_until(|| UnixStream::connect(&socket).is_err());
        wait_until(|| !Path::new(&socket).exists());
    }

    // What somebody else has put there stays.
    let args = [&master[..], &["-N", "here"]].concat();
    let mut client = Running::start(setup.work.command(&args));
    wait_until(|| UnixStream::connect(&socket).is_ok());
    std::fs::remove_file(&socket).unwrap();
    let _other = UnixListener::bind(&socket).unwrap();
    client.signal(Signal::SIGTERM);
    client.end();
    assert!(Path::new(&socket).exists());
}

/// Clients that find no room wait, or make connections of their own.
#[tokio::test(flavor = "multi_thread")]
async fn a_master_without_free_descriptors_goes_on() {
    const DESCRIPTORS: u64 = 40;

    let Some(setup) = Setup::without_master() else {
        return;
    };
    let socket = setup.socket();
    let mut master = setup
        .work
        .command(&["-M", "-S", &socket, "here", "sleep 60"]);
    // SAFETY: setrlimit is async-signal-safe and only reads `limit`.
    unsafe {
        master.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: DESCRIPTORS,
                rlim_max: DESCRIPTORS,
            };
            match libc::setrlimit(libc::RLIMIT_NOFILE, &limit) {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        });
    }
    let mut master = Running::start(master);
    wait_until(|| UnixStream::connect(&socket).is_ok());
    let clients: Vec<_> = (0..DESCRIPTORS)
        .map(|_| UnixStream::connect(&socket).unwrap())
        .collect();
    // Longer than a master takes that ends for this reason.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(master.0.try_wait().unwrap().is_none(), "the master ended");
    drop(clients);
    let start = Instant::now();
    loop {
        let (output, logins) = setup.share(&["here", "echo shared"], "").await;
        assert_eq!(stdout(&output), "shared\n", "{output:?}");
        if logins == 0 {
            break;
        }
        assert!(start.elapsed() < control_master::LIMIT, "nothing is shared");
    }
}

/// The part that logs in is another process, which must not go on alone.
#[test]
fn a_client_that_is_killed_during_the_login_leaves_nothing() {
    let work = Workspace::new();
    // Says nothing, so that the login goes on.
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    work.config(&[("silent", port)], "    IdentityFile ~/id");
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    work.write_key("id", &key);
    let socket = work.root.join("control").display().to_string();
    let persist = ["-M", "-S", &socket, "-o", "ControlPersist=yes"];
    for number in [Signal::SIGTERM, Signal::SIGHUP, Signal::SIGKILL] {
        for options in [&["-f"][..], &persist] {
            let args = [options, &["silent", "true"]].concat();
            let mut client = Running::start(work.command(&args));
            let (mut connection, _) = server.accept().unwrap();
            client.signal(number);
            assert_eq!(client.end().signal(), Some(number as i32), "{args:?}");

            connection
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let end = connection.read_to_end(&mut Vec::new());
            assert!(end.is_ok(), "{number} {args:?}: still there: {end:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_master_that_asks_also_asks_about_its_end() {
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
    let environment = [
        ("SSH_ASKPASS", &*program),
        ("SSH_ASKPASS_REQUIRE", "force"),
        ("DISPLAY", "none"),
    ];
    // Nobody can be asked.
    setup.start_master(&["-MM"], &[]).await;
    for command in ["stop", "exit"] {
        let (output, _) = setup.share(&["-O", command, "here"], "").await;
        assert!(!output.status.success(), "{output:?}");
        assert!(stderr(&output).contains("could not ask"), "{output:?}");
    }
    let forward = ["-O", "forward", "-L", "127.0.0.1:1:127.0.0.1:1", "here"];
    let (output, _) = setup.share(&forward, "").await;
    assert!(!output.status.success(), "{output:?}");
    assert!(stderr(&output).contains("could not ask"), "{output:?}");
    // As in OpenSSH, a session then has its own connection.
    let (output, logins) = setup.share(&["here", "echo own"], "").await;
    assert_eq!(
        (stdout(&output).as_str(), logins),
        ("own\n", 1),
        "{output:?}"
    );
    assert!(stderr(&output).contains("could not ask"), "{output:?}");
    let pid = master_at(&setup, &setup.socket()).await;
    kill(pid, Signal::SIGTERM).unwrap();
    wait_until(|| !Path::new(&setup.socket()).exists());
    for (command, question) in [
        ("stop", "Stop sharing the SSH connection to here?"),
        ("exit", "End the shared SSH connection to here?"),
    ] {
        let _ = std::fs::remove_file(&answer);
        setup.start_master(&["-MM"], &environment).await;
        let args = ["-O", command, "here"];
        let (output, _) = setup.share(&args, "").await;
        assert!(!output.status.success(), "{output:?}");

        std::fs::write(&answer, "").unwrap();
        let mut client = setup.work.command(&["-S", &setup.socket()]);
        client.args(args);
        let output = run(client, "").await;
        assert!(output.status.success(), "{output:?}");
        wait_until(|| !Path::new(&setup.socket()).exists());
        let asked = std::fs::read_to_string(&questions).unwrap();
        assert_eq!(asked.matches(question).count(), 2, "{asked}");
    }
}
