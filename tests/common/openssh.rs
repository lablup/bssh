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

//! The programs of OpenSSH: keys of any size, an agent and a server.
//!
//! Nothing here reads the files or the agent of whoever runs the tests.

// Each test binary uses its own part of this module.
#![allow(dead_code)]

use std::fs;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use russh::keys::PrivateKey;

const LIMIT: Duration = Duration::from_secs(60);

fn program(path: &str) -> Command {
    let mut command = Command::new(path);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(Stdio::null());
    command
}

/// A new RSA key with exactly `bits` bits, which russh may not want to create.
pub fn rsa_key(bits: u32) -> PrivateKey {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("key");
    let output = program("ssh-keygen")
        .args(["-q", "-t", "rsa", "-N", "", "-C", "", "-b"])
        .arg(bits.to_string())
        .arg("-f")
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    russh::keys::load_secret_key(&path, None).unwrap()
}

/// Encrypt the key in the file `path`.
pub fn encrypt(path: &Path, passphrase: &str) {
    write_again(path, passphrase, &[]);
}

/// Write the key in the file `path` in the PEM format, which does not show the
/// public key if there is a passphrase.
pub fn write_as_pem(path: &Path, passphrase: &str) {
    write_again(path, passphrase, &["-m", "PEM"]);
}

/// Write the key in the file `path` in the PKCS#8 format, which does not show the
/// public key if there is a passphrase. It has to be RSA or ECDSA.
pub fn write_as_pkcs8(path: &Path, passphrase: &str) {
    write_again(path, passphrase, &["-m", "PKCS8"]);
}

/// Write `PATH-cert.pub`, a certificate of the authority in the file `authority`.
pub fn certify(path: &Path, authority: &Path) {
    let output = program("ssh-keygen")
        .args(["-q", "-I", "test", "-n", "nobody", "-s"])
        .arg(authority)
        .arg(path.with_extension("pub"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

fn write_again(path: &Path, passphrase: &str, options: &[&str]) {
    let output = program("ssh-keygen")
        .args(["-q", "-p", "-P", "", "-N", passphrase])
        .args(options)
        .arg("-f")
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

/// A program that runs until it is dropped.
struct Running(Child);

impl Running {
    fn start(command: &mut Command, is_ready: impl Fn() -> bool) -> Self {
        let mut running = Self(command.process_group(0).spawn().unwrap());
        let start = Instant::now();
        loop {
            let status = running.0.try_wait().unwrap();
            // It may write why it ends.
            if is_ready() {
                break;
            }
            assert_eq!(status, None, "{command:?} ended");
            assert!(start.elapsed() < LIMIT, "{command:?} is not ready");
            std::thread::sleep(Duration::from_millis(20));
        }
        running
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// An `ssh-agent` of its own.
pub struct Agent {
    pub socket: PathBuf,
    _process: Running,
}

impl Agent {
    /// The keys are offered in the order of `keys`.
    pub fn start(directory: &Path, keys: &[&Path]) -> Self {
        let socket = directory.join("agent.sock");
        let mut command = program("ssh-agent");
        command.arg("-D").arg("-a").arg(&socket);
        command.stdout(Stdio::null()).stderr(Stdio::null());
        let process = Running::start(&mut command, || socket.exists());
        for key in keys {
            let output = program("ssh-add")
                .env("SSH_AUTH_SOCK", &socket)
                .arg("-q")
                .arg(key)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
        }
        Self {
            socket,
            _process: process,
        }
    }
}

/// An `sshd` that lets the current user log in with a key.
pub struct Sshd {
    pub port: u16,
    log: PathBuf,
    _process: Running,
}

impl Sshd {
    /// `host_keys` and `authorized_keys` are files. Returns `None`, with a note,
    /// where `sshd` is not installed.
    pub fn start(
        directory: &Path,
        host_keys: &[&Path],
        authorized_keys: &Path,
        options: &str,
    ) -> Option<Self> {
        let Some(path) = ["/usr/sbin/sshd", "/usr/bin/sshd"]
            .into_iter()
            .find(|path| Path::new(path).exists())
        else {
            eprintln!("skipped, because sshd is not installed");
            return None;
        };
        if Self::user() == "root" {
            // Only needed, and only allowed, for root.
            let _ = fs::create_dir_all("/run/sshd");
        }
        // Another process can take the port before `sshd` does.
        for _ in 0..5 {
            let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .and_then(|listener| listener.local_addr())
                .unwrap()
                .port();
            let config = directory.join(format!("sshd_config.{port}"));
            let log = directory.join(format!("sshd.log.{port}"));
            let keys: String = host_keys
                .iter()
                .map(|key| format!("HostKey {}\n", key.display()))
                .collect();
            let content = format!(
                "{options}\nPort {port}\nListenAddress 127.0.0.1\n{keys}PidFile none\nAuthorizedKeysFile {}\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitUserRC no\nPermitRootLogin yes\nLogLevel VERBOSE\n",
                authorized_keys.display()
            );
            fs::write(&config, content).unwrap();
            let mut command = program(path);
            command.args(["-D", "-E"]).arg(&log).arg("-f").arg(&config);
            let read = || fs::read_to_string(&log).unwrap_or_default();
            let process = Running::start(&mut command, || {
                let log = read();
                log.contains("Address already in use") || log.contains("Server listening on")
            });
            if read().contains("Server listening on") {
                drop(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap());
                return Some(Self {
                    port,
                    log,
                    _process: process,
                });
            }
        }
        panic!("sshd found no free port");
    }

    pub fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap()
    }

    /// The only user who can log in.
    pub fn user() -> String {
        let output = program("id").arg("-un").output().unwrap();
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }
}
