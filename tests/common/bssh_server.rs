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

//! The program `bssh-server` with a configuration file, and the OpenSSH clients
//! of the system.

use std::io::{Read, Write as _};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bssh::server::auth::hash_password;
use russh::client;
use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::unused_port::{is_taken, unused_port};

/// Far more than everything here takes, for busy machines.
pub const LIMIT: Duration = Duration::from_secs(100);

pub const USER: &str = "tester";
pub const PASSWORD: &str = "correct horse";

/// Whether the OpenSSH clients are there. Tests end without them.
pub fn has_openssh() -> bool {
    let missing = ["ssh", "scp", "sftp"]
        .map(|name| Path::new("/usr/bin").join(name))
        .into_iter()
        .find(|path| !path.exists());
    if let Some(path) = &missing {
        eprintln!("skipped: there is no {}", path.display());
    }
    missing.is_none()
}

/// Change `value` where `change` has something. `null` removes.
fn merge(value: &mut Value, change: Value) {
    match change {
        Value::Object(changes) => {
            if !value.is_object() {
                *value = json!({});
            }
            for (key, change) in changes {
                merge(&mut value[key], change);
            }
        }
        change => *value = change,
    }
}

fn without_nulls(value: Value) -> Value {
    match value {
        Value::Object(fields) => fields
            .into_iter()
            .filter(|(_, value)| !value.is_null())
            .map(|(key, value)| (key, without_nulls(value)))
            .collect(),
        value => value,
    }
}

/// A directory with the keys, the home and the configuration of a server.
pub struct Files(tempfile::TempDir);

impl Files {
    pub fn new() -> Self {
        let files = Self(tempfile::tempdir().unwrap());
        for name in ["home", "keys", "keys/tester"] {
            std::fs::create_dir(files.path(name)).unwrap();
            files.set_mode(name, 0o700);
        }
        for name in ["host", "id"] {
            let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
            files.write(name, &key.to_openssh(Default::default()).unwrap());
            if name == "id" {
                let public = key.public_key().to_openssh().unwrap();
                files.write("keys/tester/authorized_keys", &public);
            }
        }
        files
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    /// A path as a value of the configuration.
    pub fn text(&self, name: &str) -> String {
        self.path(name).display().to_string()
    }

    pub fn set_mode(&self, name: &str, mode: u32) {
        std::fs::set_permissions(self.path(name), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    pub fn write(&self, name: &str, content: &str) {
        std::fs::write(self.path(name), content).unwrap();
        self.set_mode(name, 0o600);
    }

    /// A program of the user.
    pub fn script(&self, name: &str, content: &str) {
        self.write(name, &format!("#!/bin/sh\n{content}\n"));
        self.set_mode(name, 0o700);
    }

    /// The user, who can log in with the key `id` and with [`PASSWORD`].
    pub fn user(&self) -> Value {
        json!({
            "name": USER,
            "password_hash": hash_password(PASSWORD).unwrap(),
            "shell": "/bin/sh",
            "home": self.text("home"),
        })
    }

    /// Write a configuration that works, with `change`. JSON is YAML as well.
    pub fn configure(&self, change: Value) {
        let mut config = json!({
            "server": {
                "bind_address": "127.0.0.1",
                "host_keys": [self.text("host")],
            },
            "auth": {
                "methods": ["publickey", "password"],
                "publickey": { "authorized_keys_dir": self.text("keys") },
                "password": { "users": [self.user()] },
            },
        });
        merge(&mut config, change);
        self.write("config", &without_nulls(config).to_string());
    }

    /// The program in this directory, with an empty home and environment.
    pub fn program(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bssh-server"));
        command.args(arguments);
        self.isolate(&mut command);
        command
    }

    pub fn isolate(&self, command: &mut Command) {
        command
            .current_dir(self.0.path())
            .env_clear()
            .env("HOME", self.path("home"))
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }

    /// `ssh`, `scp` or `sftp` with everything that it must not take from the
    /// user who runs the tests.
    pub fn client(&self, program: &str, port: u16) -> Command {
        let mut command = Command::new(Path::new("/usr/bin").join(program));
        self.isolate(&mut command);
        let known_hosts = self.text("known_hosts");
        // Nobody is asked for a password.
        command
            .env("SSH_ASKPASS", "/usr/bin/false")
            .env("SSH_ASKPASS_REQUIRE", "force")
            .args(["-F", "/dev/null", "-o", &format!("Port={port}")])
            .args(["-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none"])
            .args(["-o", "StrictHostKeyChecking=no"])
            .args(["-o", "GlobalKnownHostsFile=/dev/null"])
            .args(["-o", &format!("UserKnownHostsFile={known_hosts}")])
            .args(["-o", "LogLevel=INFO", "-i", &self.text("id")]);
        command
    }
}

/// Collects what a program prints while it runs.
#[derive(Clone, Default)]
pub struct Printed(Arc<Mutex<Vec<u8>>>);

impl Printed {
    fn collect(pipe: Option<impl Read + Send + 'static>) -> (Self, std::thread::JoinHandle<()>) {
        let printed = Self::default();
        let copy = printed.clone();
        let reader = std::thread::spawn(move || {
            let Some(mut pipe) = pipe else { return };
            let mut buffer = [0; 4096];
            while let Ok(read @ 1..) = pipe.read(&mut buffer) {
                copy.0.lock().unwrap().extend_from_slice(&buffer[..read]);
            }
        });
        (printed, reader)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// A program that runs, and ends with this.
pub struct Running {
    pub process: Child,
    pub stdout: Printed,
    pub stderr: Printed,
    readers: Vec<std::thread::JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Running {
    pub fn start(mut command: Command) -> Self {
        let mut process = command.spawn().unwrap();
        let (stdout, first) = Printed::collect(process.stdout.take());
        let (stderr, second) = Printed::collect(process.stderr.take());
        Self {
            process,
            stdout,
            stderr,
            readers: vec![first, second],
        }
    }

    /// Everything that it has printed so far.
    pub fn shown(&self) -> String {
        format!("{}\n{}", self.stdout.text(), self.stderr.text())
    }

    /// Wait until `is_done`, while the program runs.
    pub fn wait_for(&mut self, what: &str, is_done: impl Fn(&Self) -> bool) {
        let mut end = Instant::now() + LIMIT;
        let mut is_running = true;
        while !is_done(self) {
            if is_running && self.process.try_wait().unwrap().is_some() {
                is_running = false;
                // What it printed before its end can still be on the way.
                end = Instant::now() + Duration::from_secs(5);
            }
            assert!(Instant::now() < end, "{what}: {}", self.shown());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Wait for its end.
    pub fn finish(mut self) -> Output {
        let end = Instant::now() + LIMIT;
        let status: ExitStatus = loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < end,
                "it does not end after {} bytes: {}",
                self.stdout.0.lock().unwrap().len(),
                self.stderr.text()
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        for reader in self.readers.drain(..) {
            reader.join().unwrap();
        }
        let content = |printed: &Printed| printed.0.lock().unwrap().clone();
        Output {
            status,
            stdout: content(&self.stdout),
            stderr: content(&self.stderr),
        }
    }
}

/// The status and both outputs of a program that ends by itself.
pub fn run(command: Command) -> (Option<i32>, String, String) {
    let output = Running::start(command).finish();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    (
        output.status.code(),
        text(&output.stdout),
        text(&output.stderr),
    )
}

/// A server that runs with a configuration.
pub struct Server {
    pub files: Files,
    pub program: Running,
    pub address: SocketAddr,
}

impl Server {
    pub fn start(change: Value) -> Self {
        Self::start_with(Files::new(), change)
    }

    pub fn start_with(files: Files, change: Value) -> Self {
        Self::start_prepared(files, change, |_| {})
    }

    /// `prepare` changes how the program is started.
    pub fn start_prepared(files: Files, change: Value, prepare: impl Fn(&mut Command)) -> Self {
        files.configure(change);
        let start = |_| {
            let port = unused_port();
            Self::start_on(port, &files, &prepare).map(|program| (port, program))
        };
        let (port, program) = (0..5)
            .find_map(start)
            .expect("the server found no free port");
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        Self {
            files,
            program,
            address,
        }
    }

    /// `None` if another process has taken the port. A connection does not tell
    /// that, because that process may accept it.
    pub fn start_on(port: u16, files: &Files, prepare: impl Fn(&mut Command)) -> Option<Running> {
        let mut program = files.program(&["-v", "-c", "config", "-p", &port.to_string()]);
        prepare(&mut program);
        let mut program = Running::start(program);
        let is_listening = |program: &Running| {
            let log = program.stderr.text();
            log.contains("SSH server listening")
        };
        program.wait_for("the start", |program| {
            is_listening(program) || is_taken(&program.stderr.text())
        });
        is_listening(&program).then_some(program)
    }

    /// What has arrived here. Use [`Self::log_with`] for a line that must be
    /// there.
    pub fn log(&self) -> String {
        self.program.stderr.text()
    }

    /// The log, as soon as it has `text`. The server writes a line before it
    /// answers, but the line can arrive here after the answer.
    pub fn log_with(&self, text: &str) -> String {
        self.log_until(|log| log.contains(text))
    }

    pub fn log_until(&self, is_complete: impl Fn(&str) -> bool) -> String {
        let end = Instant::now() + LIMIT;
        loop {
            let log = self.log();
            if is_complete(&log) {
                return log;
            }
            assert!(Instant::now() < end, "the log is not complete: {log}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// `ssh` with `options`, which runs `command`, or a shell if it is empty.
    pub fn ssh(&self, options: &[&str], command: &str) -> Command {
        let mut ssh = self.files.client("ssh", self.address.port());
        ssh.args(options).arg(format!("{USER}@127.0.0.1"));
        if !command.is_empty() {
            ssh.arg(command);
        }
        ssh
    }

    /// `scp` or `sftp`. `{host}` in `arguments` is this server.
    pub fn copy(&self, program: &str, arguments: &[&str]) -> Command {
        let mut command = self.files.client(program, self.address.port());
        let host = format!("{USER}@127.0.0.1");
        command.args(arguments.iter().map(|text| text.replace("{host}", &host)));
        command
    }

    /// Give `input` to a shell, and return its output.
    pub fn shell(&self, options: &[&str], input: &str) -> (Option<i32>, String, String) {
        let mut ssh = self.ssh(options, "");
        ssh.stdin(Stdio::piped());
        let mut running = Running::start(ssh);
        let mut stdin = running.process.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        let output = running.finish();
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        (
            output.status.code(),
            text(&output.stdout),
            text(&output.stderr),
        )
    }
}

/// Trusts each server.
pub struct AnyKey;

impl client::Handler for AnyKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// A connection of the russh client.
pub type Client = client::Handle<AnyKey>;

/// Log in with the key of the test.
pub async fn connect(server: &Server, user: &str) -> Client {
    let stream = TcpStream::connect(server.address).await.unwrap();
    connect_over(stream, server, user).await
}

/// The same with a connection that is open already.
pub async fn connect_over(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    server: &Server,
    user: &str,
) -> Client {
    let key = PrivateKey::read_openssh_file(server.files.path("id")).unwrap();
    let config = Arc::new(client::Config::default());
    let mut client = client::connect_stream(config, stream, AnyKey)
        .await
        .unwrap();
    let key = PrivateKeyWithHashAlg::new(Arc::new(key), None);
    let login = client.authenticate_publickey(user, key).await.unwrap();
    assert!(login.success(), "{user}: {}", server.log());
    client
}
