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

//! Who may connect to bssh-server, with the program and the `ssh` of the system.

#![cfg(unix)]

use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bssh::server::auth::hash_password;
use russh::keys::{Algorithm, PrivateKey};

#[path = "common/unused_port.rs"]
mod unused_port;
use unused_port::{is_taken, unused_port};

/// Far more than everything here takes, for busy machines.
const LIMIT: Duration = Duration::from_secs(120);

const SSH: &str = "/usr/bin/ssh";
const USER: &str = "tester";
const PASSWORD: &str = "correct horse";

/// A directory with the keys and users of a server.
struct Files(tempfile::TempDir);

impl Files {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let files = Self(directory);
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
        let users = format!(
            "users:\n  - name: {USER}\n    password_hash: \"{}\"\n    shell: /bin/sh\n    home: {}\n",
            hash_password(PASSWORD).unwrap(),
            files.path("home").display()
        );
        files.write("users.yaml", &users);
        files
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn set_mode(&self, name: &str, mode: u32) {
        std::fs::set_permissions(self.path(name), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn write(&self, name: &str, content: &str) {
        std::fs::write(self.path(name), content).unwrap();
        self.set_mode(name, 0o600);
    }

    fn config(&self, methods: &str, security: &str) -> String {
        let path = self.0.path().display();
        format!(
            "server:\n  host_keys: [\"{path}/host\"]\nauth:\n  methods: [{methods}]\n  \
             publickey:\n    authorized_keys_dir: {path}/keys\n  password:\n    \
             users_file: {path}/users.yaml\nsecurity:\n  max_auth_attempts: 3\n{security}\n"
        )
    }

    fn server(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bssh-server"));
        command
            .args(arguments)
            .current_dir(self.0.path())
            .env_clear()
            .env("HOME", self.path("home"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        command
    }
}

fn wait(child: &mut Child, what: &str) -> std::process::ExitStatus {
    let end = Instant::now() + LIMIT;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{what} does not end");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Run a program that ends by itself.
fn output(mut command: Command) -> Output {
    let mut child = command.spawn().unwrap();
    let read = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut content = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut content);
            }
            content
        })
    };
    let stdout = read(child.stdout.take().map(|pipe| Box::new(pipe) as _));
    let stderr = read(child.stderr.take().map(|pipe| Box::new(pipe) as _));
    let status = wait(&mut child, &format!("{command:?}"));
    Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}

struct Server {
    files: Files,
    process: Child,
    address: SocketAddr,
    log: Arc<Mutex<Vec<u8>>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Server {
    fn start(security: &str) -> Self {
        Self::start_on("127.0.0.1", security)
    }

    fn start_on(bind_address: &str, security: &str) -> Self {
        let start = |_| Self::start_on_port(unused_port(), bind_address, security);
        (0..5).find_map(start).expect("no free port")
    }

    /// `None` if another process has taken the port.
    fn start_on_port(port: u16, bind_address: &str, security: &str) -> Option<Self> {
        let files = Files::new();
        files.write("config", &files.config("publickey, password", security));
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let port = address.port().to_string();
        let arguments = ["-v", "-c", "config", "-b", bind_address, "-p", &port];
        let mut process = files.server(&arguments).spawn().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut stderr = process.stderr.take().unwrap();
        std::thread::spawn({
            let log = Arc::clone(&log);
            move || {
                let mut buffer = [0; 4096];
                while let Ok(read @ 1..) = std::io::Read::read(&mut stderr, &mut buffer) {
                    log.lock().unwrap().extend_from_slice(&buffer[..read]);
                }
            }
        });
        let mut server = Self {
            files,
            process,
            address,
            log,
        };
        let is_listening = |server: &Self| server.log().contains("SSH server listening");
        server.wait_for("the start", |server| {
            is_listening(server) || is_taken(&server.log())
        });
        is_listening(&server).then_some(server)
    }

    fn log(&self) -> String {
        String::from_utf8_lossy(&self.log.lock().unwrap()).into_owned()
    }

    fn wait_for(&mut self, what: &str, is_done: impl Fn(&Self) -> bool) {
        let end = Instant::now() + LIMIT;
        while !is_done(self) {
            let is_running = self.process.try_wait().unwrap().is_none();
            assert!(is_running && Instant::now() < end, "{what}: {}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn ssh(&self, options: &[&str], askpass_answer: &str) -> Output {
        self.files.write(
            "askpass",
            &format!("#!/bin/sh\necho \"{askpass_answer}\"\n"),
        );
        self.files.set_mode("askpass", 0o700);
        let known_hosts = self.files.path("known_hosts");
        let mut command = Command::new(SSH);
        command
            .args(["-F", "/dev/null", "-p", &self.address.port().to_string()])
            .args(["-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none"])
            .args(["-o", "StrictHostKeyChecking=no"])
            .args(["-o", "GlobalKnownHostsFile=/dev/null"])
            .args(["-o", "NumberOfPasswordPrompts=1"])
            .arg("-o")
            .arg(format!("UserKnownHostsFile={}", known_hosts.display()))
            .arg("-i")
            .arg(self.files.path("id"))
            .args(options)
            .arg(format!("{USER}@127.0.0.1"))
            .arg("echo logged in")
            .env_clear()
            .env("HOME", self.files.path("home"))
            .env("PATH", "/usr/bin:/bin")
            .env("SSH_ASKPASS", self.files.path("askpass"))
            .env("SSH_ASKPASS_REQUIRE", "force")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        output(command)
    }

    /// Run bssh with a configuration for the hosts `h1`, `h2` and so on, which all
    /// are this server.
    fn bssh(&self, arguments: &[&str]) -> Output {
        let path = self.files.0.path().display();
        let port = self.address.port();
        self.files.write(
            "ssh_config",
            &format!(
                "Host h*\n  HostName 127.0.0.1\n  Port {port}\n  User {USER}\n  \
                 IdentityFile {path}/id\n  IdentitiesOnly yes\n  \
                 UserKnownHostsFile {path}/known_hosts\n  StrictHostKeyChecking no\n"
            ),
        );
        let mut command = Command::new(env!("CARGO_BIN_EXE_bssh"));
        command
            .args(["-F", "ssh_config"])
            .args(arguments)
            .current_dir(self.files.0.path())
            .env_clear()
            .env("HOME", self.files.path("home"))
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        output(command)
    }

    fn with_key(&self) -> Output {
        self.ssh(&["-o", "PreferredAuthentications=publickey"], "")
    }

    fn with_password(&self, password: &str) -> Output {
        self.ssh(&["-o", "PreferredAuthentications=password"], password)
    }

    /// A key and a password log in.
    fn assert_allowed(&self) {
        for output in [self.with_key(), self.with_password(PASSWORD)] {
            assert_eq!(output.stdout, b"logged in\n", "{output:?}\n{}", self.log());
            assert_eq!(output.status.code(), Some(0), "{output:?}");
        }
    }

    /// Neither a key nor a password logs in, and nobody is asked for one.
    fn assert_refused(&mut self, reason: &str) {
        for output in [self.with_key(), self.with_password(PASSWORD)] {
            assert_eq!(output.stdout, b"", "{output:?}\n{}", self.log());
            assert_eq!(output.status.code(), Some(255), "{output:?}");
            let errors = String::from_utf8_lossy(&output.stderr);
            assert!(!errors.contains("Permission denied"), "{errors}");
        }
        // The log may arrive after the end of the client.
        self.wait_for(reason, |server| server.log().matches(reason).count() == 2);
        let log = self.log();
        assert!(!log.contains("New client connection"), "{log}");
    }
}

fn has_ssh() -> bool {
    let is_there = Path::new(SSH).exists();
    if !is_there {
        eprintln!("skipped: there is no {SSH}");
    }
    is_there
}

const NOT_ALLOWED: &str = "Connection rejected by IP access control";

#[test]
fn addresses_that_are_allowed_can_log_in() {
    if !has_ssh() {
        return;
    }
    for security in [
        "",
        "  allowed_ips: [127.0.0.0/8]",
        "  blocked_ips: [192.0.2.0/24]",
    ] {
        Server::start(security).assert_allowed();
    }
}

#[test]
fn blocked_addresses_are_refused_before_the_login() {
    if !has_ssh() {
        return;
    }
    for security in [
        "  blocked_ips: [127.0.0.1/32]",
        "  allowed_ips: [127.0.0.0/8]\n  blocked_ips: [127.0.0.0/24]",
    ] {
        Server::start(security).assert_refused(NOT_ALLOWED);
    }
}

#[test]
fn addresses_that_no_rule_allows_are_refused_before_the_login() {
    if has_ssh() {
        Server::start("  allowed_ips: [192.0.2.0/24]").assert_refused(NOT_ALLOWED);
    }
}

/// A listener for both protocols shows IPv4 clients with an IPv6 address.
#[test]
fn rules_for_ipv4_hold_on_a_listener_for_ipv6() {
    let has_ipv6 = std::net::TcpListener::bind("[::]:0").and_then(|listener| {
        TcpStream::connect((Ipv4Addr::LOCALHOST, listener.local_addr()?.port()))
    });
    if !has_ssh() || has_ipv6.is_err() {
        eprintln!("skipped: no listener for IPv4 and IPv6");
        return;
    }
    Server::start_on("[::]", "  blocked_ips: [127.0.0.0/8]").assert_refused(NOT_ALLOWED);
    Server::start_on("[::]", "  allowed_ips: [127.0.0.0/8]").assert_allowed();
}

#[test]
fn banned_addresses_are_refused_before_the_login() {
    if !has_ssh() {
        return;
    }
    let mut server = Server::start("  ban_time: 600");
    for _ in 0..3 {
        let output = server.with_password("wrong");
        assert_eq!(output.status.code(), Some(255), "{output:?}");
    }
    server.wait_for("the ban", |server| server.log().contains("Banning IP"));
    let before = server.log().matches("New client connection").count();
    for output in [server.with_key(), server.with_password(PASSWORD)] {
        assert_eq!(output.stdout, b"", "{output:?}\n{}", server.log());
        assert_eq!(output.status.code(), Some(255), "{output:?}");
    }
    server.wait_for("the refusals", |server| {
        server.log().matches("from banned IP").count() == 2
    });
    let log = server.log();
    assert_eq!(
        log.matches("New client connection").count(),
        before,
        "{log}"
    );
}

#[test]
fn addresses_of_the_whitelist_are_never_banned() {
    if !has_ssh() {
        return;
    }
    for entry in ["127.0.0.1", "127.0.0.0/8"] {
        let server = Server::start(&format!("  whitelist_ips: [{entry}]"));
        for _ in 0..4 {
            let output = server.with_password("wrong");
            assert_eq!(output.status.code(), Some(255), "{output:?}");
        }
        server.assert_allowed();
        assert!(!server.log().contains("Banning IP"), "{}", server.log());
    }
}

/// Without its users, the server does not start with other login methods.
#[test]
fn a_users_file_that_cannot_be_used_ends_the_start() {
    for methods in ["password", "publickey, password"] {
        for content in [None, Some("users: 5\n"), Some("users: [")] {
            let files = Files::new();
            files.write("config", &files.config(methods, ""));
            match content {
                Some(content) => files.write("users.yaml", content),
                None => std::fs::remove_file(files.path("users.yaml")).unwrap(),
            }
            let port = unused_port().to_string();
            let output = output(files.server(&["-c", "config", "-b", "127.0.0.1", "-p", &port]));
            let errors = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                output.status.code(),
                Some(1),
                "{methods} {content:?}: {errors}"
            );
            assert!(errors.contains("users.yaml"), "{errors}");
        }
    }
}

/// Only a configuration that does not exist is replaced by the default values.
#[test]
fn an_invalid_default_configuration_ends_the_start() {
    let files = Files::new();
    let host_key = files.path("host");
    let valid = files.config("publickey", "");
    for content in [
        "server: [".to_string(),
        valid.replace("[publickey]", "[other]"),
    ] {
        files.write("bssh-server.yaml", &content);
        let port = unused_port().to_string();
        let mut command = files.server(&["-b", "127.0.0.1", "-p", &port, "-k"]);
        command.arg(&host_key);
        let output = output(command);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{content}: {errors}");
        assert!(errors.contains("bssh-server.yaml"), "{errors}");
    }
}

/// Many hosts behind one address, or behind one jump host, reach the limit of
/// connections without a login. The user learns what to do.
#[test]
fn a_client_beyond_the_limit_says_so() {
    const LIMIT_OF_ADDRESS: usize = 50;
    const REFUSED: &str = "Connection closed by the server before the key exchange";
    let server = Server::start("");
    let mut waiting = Vec::new();
    for _ in 0..LIMIT_OF_ADDRESS {
        let mut stream = TcpStream::connect(server.address).unwrap();
        stream.set_read_timeout(Some(LIMIT)).unwrap();
        let mut greeting = [0; 4];
        std::io::Read::read_exact(&mut stream, &mut greeting).unwrap();
        assert_eq!(&greeting, b"SSH-");
        waiting.push(stream);
    }
    for (arguments, code) in [
        (&["h1", "echo in"][..], 255),
        (&["-H", "h1,h2", "echo in"], 1),
        (&["-J", "h1", "h2", "echo in"], 255),
        (&["-o", "ConnectTimeout=0", "h1", "echo in"], 255),
        (&["-o", "ProxyCommand=echo Too many", "h1", "echo in"], 255),
    ] {
        let output = server.bssh(arguments);
        let shown = [&output.stdout[..], &output.stderr].concat();
        let shown = String::from_utf8_lossy(&shown);
        assert_eq!(output.status.code(), Some(code), "{arguments:?}: {shown}");
        assert!(shown.contains(REFUSED), "{arguments:?}: {shown}");
        assert!(
            shown.contains("a lower --parallel"),
            "{arguments:?}: {shown}"
        );
    }

    drop(waiting);
    let end = Instant::now() + LIMIT;
    loop {
        let output = server.bssh(&["-H", "h[1-8]", "--parallel", "8", "echo in"]);
        if output.status.success() {
            break;
        }
        assert!(Instant::now() < end, "{output:?}");
    }
}
