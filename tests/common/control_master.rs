// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

//! Two servers with the `sshd` of the system, and a control master of the real
//! program for one of them.

// Each test binary uses its own part of this module.
#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use russh::keys::{Algorithm, PrivateKey};
use tokio::io::AsyncWriteExt as _;

use super::terminal::Workspace;
use super::unused_port::{is_taken, unused_port};

/// Far more than everything here takes, for busy machines.
pub const LIMIT: Duration = Duration::from_secs(40);

const SSHD: &str = "/usr/sbin/sshd";

/// The hosts `here` and `other`, which are two servers on this machine, and a
/// control master for `here`.
pub struct Setup {
    pub work: Workspace,
    pub servers: Vec<Child>,
}

impl Drop for Setup {
    fn drop(&mut self) {
        for command in ["exit", "check"] {
            let answer = self
                .work
                .command(&["-S", &self.socket(), "-O", command, "here"])
                .stdin(Stdio::null())
                .output();
            // One that asks may have got a no.
            if let Ok(answer) = answer
                && let Some(pid) = stderr(&answer).split("pid=").nth(1)
                && let Some(Ok(pid)) = pid.split(')').next().map(str::parse)
            {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGKILL,
                );
            }
        }
        for server in &mut self.servers {
            let _ = server.kill();
            let _ = server.wait();
        }
    }
}

impl Setup {
    /// `None` on a machine without `sshd`.
    pub fn without_master() -> Option<Self> {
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

    pub async fn new() -> Option<Self> {
        let setup = Self::without_master()?;
        setup.start_master(&["-M"], &[]).await;
        Some(setup)
    }

    pub fn start_server(&mut self, name: &str) -> u16 {
        self.start_server_with(name, "")
    }

    /// `settings` are lines for the configuration, which win over the usual ones.
    pub fn start_server_with(&mut self, name: &str, settings: &str) -> u16 {
        (0..5)
            .find_map(|_| self.start_server_on(unused_port(), name, settings))
            .expect("sshd found no free port")
    }

    /// `None` if another process has taken the port.
    pub fn start_server_on(&mut self, port: u16, name: &str, settings: &str) -> Option<u16> {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        self.work.write_key(&format!("{name}_key"), &key);
        let root = self.work.root.display();
        let config = self.work.write_private(
            &format!("{name}_config"),
            &format!(
                "{settings}Port {port}\nListenAddress 127.0.0.1\nHostKey {root}/{name}_key\n\
                 AuthorizedKeysFile {root}/authorized_keys\nStrictModes no\nUsePAM no\n\
                 PasswordAuthentication no\nPidFile none\nAcceptEnv SENT SET\n\
                 Subsystem marker /bin/echo subsystem\nSetEnv SERVER={name} HOME={root}\n"
            ),
        );
        let log = self.path(&format!("{name}_log"));
        let _ = std::fs::remove_file(&log);
        let mut server = Command::new(SSHD)
            .arg("-D")
            .arg("-f")
            .arg(config)
            .arg("-E")
            .arg(&log)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let shown = || std::fs::read_to_string(&log).unwrap_or_default();
        let is_listening = || shown().contains("Server listening on");
        wait_until(|| is_listening() || server.try_wait().unwrap().is_some());
        if !is_listening() {
            assert!(is_taken(&shown()), "{}", shown());
            return None;
        }
        self.servers.push(server);
        Some(port)
    }

    pub async fn start_master(&self, mode: &[&str], environment: &[(&str, &str)]) {
        let socket = self.socket();
        let mut command = self.work.command(mode);
        command
            .args(["-fN", "-S", &socket, "here"])
            .envs(environment.iter().copied());
        let output = run(command, "").await;
        assert!(output.status.success(), "{output:?}");
        assert!(self.has_master().await);
    }

    pub fn path(&self, name: &str) -> String {
        self.work.root.join(name).display().to_string()
    }

    pub fn socket(&self) -> String {
        self.path("s")
    }

    pub fn logins(&self, server: &str) -> usize {
        std::fs::read_to_string(self.path(&format!("{server}_log")))
            .unwrap()
            .matches("Accepted publickey")
            .count()
    }

    pub async fn has_master(&self) -> bool {
        let command = self
            .work
            .command(&["-S", &self.socket(), "-O", "check", "here"]);
        run(command, "").await.status.success()
    }

    /// Run bssh with the path of the master, and also return how many logins
    /// it needed.
    pub async fn share(&self, args: &[&str], input: &str) -> (Output, usize) {
        self.share_with(args, input, &[]).await
    }

    pub async fn share_with(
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

pub async fn run(command: Command, input: &str) -> Output {
    let mut command = tokio::process::Command::from(command);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_string();
    tokio::spawn(async move {
        // It may end without reading everything.
        let _ = stdin.write_all(input.as_bytes()).await;
    });
    tokio::time::timeout(LIMIT, child.wait_with_output())
        .await
        .expect("bssh did not finish")
        .unwrap()
}

pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

pub fn connect(port: u16) -> Option<TcpStream> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&address, Duration::from_secs(5)).ok()
}

#[track_caller]
pub fn wait_until(mut condition: impl FnMut() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < LIMIT, "it did not happen in time");
        std::thread::sleep(Duration::from_millis(20));
    }
}
