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
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use russh::keys::{Algorithm, PrivateKey};
use tokio::io::AsyncWriteExt as _;

#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;

use terminal::Workspace;
use unused_port::unused_port;

/// Far more than everything here takes, for busy machines.
const LIMIT: Duration = Duration::from_secs(40);

const SSHD: &str = "/usr/sbin/sshd";

/// The hosts `here` and `other`, which are two servers on this machine, and a
/// control master for `here`.
struct Setup {
    work: Workspace,
    servers: Vec<Child>,
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = self
            .work
            .command(&["-S", &self.socket(), "-O", "exit", "here"])
            .stdin(Stdio::null())
            .output();
        for server in &mut self.servers {
            let _ = server.kill();
            let _ = server.wait();
        }
    }
}

impl Setup {
    /// `None` on a machine without `sshd`.
    fn without_master() -> Option<Self> {
        if !Path::new(SSHD).exists() {
            eprintln!("skipped: there is no {SSHD}");
            return None;
        }
        let work = Workspace::new();
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        work.write_key("id", &key);
        work.write_private(
            "authorized_keys",
            &key.public_key().to_openssh().unwrap().to_string(),
        );
        let mut setup = Self {
            work,
            servers: Vec::new(),
        };
        let ports = ["here", "other"].map(|name| (name, setup.start_server(name)));
        let identity = setup.path("id");
        setup.work.write_private(
            "ssh_config",
            &ports
                .iter()
                .map(|(name, port)| {
                    format!("Host {name}\n    HostName 127.0.0.1\n    Port {port}\n")
                })
                .chain([format!(
                    "Host *\n    User {}\n    IdentityFile {identity}\n",
                    whoami::username().unwrap()
                )])
                .collect::<String>(),
        );
        Some(setup)
    }

    async fn new() -> Option<Self> {
        let setup = Self::without_master()?;
        setup.start_master(&["-M"], &[]).await;
        Some(setup)
    }

    fn start_server(&mut self, name: &str) -> u16 {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        self.work.write_key(&format!("{name}_key"), &key);
        let port = unused_port();
        let root = self.work.root.display();
        let config = self.work.write_private(
            &format!("{name}_config"),
            &format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {root}/{name}_key\n\
                 AuthorizedKeysFile {root}/authorized_keys\nStrictModes no\nUsePAM no\n\
                 PasswordAuthentication no\nPidFile none\nAcceptEnv SENT SET\n\
                 Subsystem marker /bin/echo subsystem\nSetEnv SERVER={name} HOME={root}\n"
            ),
        );
        let server = Command::new(SSHD)
            .arg("-D")
            .arg("-f")
            .arg(config)
            .arg("-E")
            .arg(self.path(&format!("{name}_log")))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.servers.push(server);
        wait_until(|| connect(port).is_some());
        port
    }

    async fn start_master(&self, mode: &[&str], environment: &[(&str, &str)]) {
        let socket = self.socket();
        let mut command = self.work.command(mode);
        command
            .args(["-fN", "-S", &socket, "here"])
            .envs(environment.iter().copied());
        let output = run(command, "").await;
        assert!(output.status.success(), "{output:?}");
        assert!(self.has_master().await);
    }

    fn path(&self, name: &str) -> String {
        self.work.root.join(name).display().to_string()
    }

    fn socket(&self) -> String {
        self.path("s")
    }

    fn logins(&self, server: &str) -> usize {
        std::fs::read_to_string(self.path(&format!("{server}_log")))
            .unwrap()
            .matches("Accepted publickey")
            .count()
    }

    async fn has_master(&self) -> bool {
        let command = self
            .work
            .command(&["-S", &self.socket(), "-O", "check", "here"]);
        run(command, "").await.status.success()
    }

    /// Run bssh with the path of the master, and also return how many logins
    /// it needed.
    async fn share(&self, args: &[&str], input: &str) -> (Output, usize) {
        self.share_with(args, input, &[]).await
    }

    async fn share_with(
        &self,
        args: &[&str],
        input: &str,
        environment: &[(&str, &str)],
    ) -> (Output, usize) {
        let before = self.logins("here");
        let mut command = self.work.command(&["-S", &self.socket()]);
        command.args(args).envs(environment.iter().copied());
        let output = run(command, input).await;
        assert!(self.has_master().await, "the master is gone: {output:?}");
        (output, self.logins("here") - before)
    }
}

async fn run(command: Command, input: &str) -> Output {
    let mut command = tokio::process::Command::from(command);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // It may end without reading everything.
    let _ = stdin.write_all(input.as_bytes()).await;
    drop(stdin);
    tokio::time::timeout(LIMIT, child.wait_with_output())
        .await
        .expect("bssh did not finish")
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn connect(port: u16) -> Option<TcpStream> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&address, Duration::from_secs(5)).ok()
}

#[track_caller]
fn wait_until(condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < LIMIT, "it did not happen in time");
        std::thread::sleep(Duration::from_millis(20));
    }
}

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

    let (output, logins) = setup
        .share(&["--timeout", "1", "here", "sleep 20; echo late"], "")
        .await;
    assert!(!output.status.success(), "{output:?}");
    assert!(stderr(&output).contains("timeout"), "{output:?}");
    assert_eq!(logins, 1);
    // No limit is what a session on the master has.
    let (output, logins) = setup
        .share(&["--timeout", "0", "here", "echo ran"], "")
        .await;
    assert_eq!((stdout(&output).as_str(), logins), ("ran\n", 0));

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

    let timeout = ["--timeout", "9", "here", "echo ran"];
    let (output, _) = setup
        .share(&[&["-o", "ControlMaster=yes"], &timeout[..]].concat(), "")
        .await;
    assert_eq!(stdout(&output), "ran\n");
    assert!(stderr(&output).contains("ControlMaster has no effect with --timeout"));

    let (output, _) = setup.share(&[&["-f"], &timeout[..]].concat(), "").await;
    assert_eq!(stdout(&output), "ran\n");
    assert!(stderr(&output).contains("--timeout has no effect with -f"));

    for (args, message) in [
        (
            [&["-O", "proxy"], &timeout[..]].concat(),
            "--timeout cannot be used with -O proxy",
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
