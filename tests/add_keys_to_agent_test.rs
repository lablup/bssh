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

//! End-to-end `AddKeysToAgent` tests: the real binary, an in-process SSH
//! server, and a mock agent.
//!
//! Every client runs with a temporary `HOME` and its own `SSH_AUTH_SOCK`, so
//! the user's agent, keys, and configuration are never touched.

#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use russh::keys::signature::Signer as _;
use russh::keys::ssh_encoding::Encode as _;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::ssh_key::public::KeyData;
use russh::keys::ssh_key::{LineEnding, Signature};
use russh::keys::{Algorithm, Certificate, PrivateKey};
use russh::server::{self, Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use tempfile::TempDir;

/// Upper bound for one client run; every expected path is far shorter.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------- SSH server

#[derive(Default)]
struct ServerLog {
    signed: Mutex<Vec<KeyData>>,
    certificates: Mutex<usize>,
    requests: Mutex<Vec<String>>,
}

#[derive(Clone)]
struct TestServer {
    authorized: Vec<KeyData>,
    log: Arc<ServerLog>,
}

impl server::Server for TestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl TestServer {
    fn finish(&self, name: &str, id: ChannelId, session: &mut Session) -> anyhow::Result<()> {
        self.log.requests.lock().unwrap().push(name.to_string());
        session.channel_success(id)?;
        session.exit_status_request(id, 0)?;
        session.eof(id)?;
        session.close(id)?;
        Ok(())
    }
}

impl server::Handler for TestServer {
    type Error = anyhow::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: server::PublicKeyOffer<'_>,
    ) -> anyhow::Result<Auth> {
        Ok(if self.authorized.contains(offer.public_key.key_data()) {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> anyhow::Result<Auth> {
        let key = key.public_key.key_data().clone();
        assert!(self.authorized.contains(&key));
        self.log.signed.lock().unwrap().push(key);
        Ok(Auth::Accept)
    }

    async fn auth_openssh_certificate(
        &mut self,
        _user: &str,
        _certificate: &Certificate,
    ) -> anyhow::Result<Auth> {
        *self.log.certificates.lock().unwrap() += 1;
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> anyhow::Result<()> {
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _origin: &str,
        _origin_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> anyhow::Result<()> {
        self.log.requests.lock().unwrap().push("jump".to_string());
        let mut tcp = tokio::net::TcpStream::connect((host, port as u16)).await?;
        reply.accept().await;
        tokio::spawn(async move {
            let mut ssh = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ssh).await;
        });
        Ok(())
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        _term: &str,
        _columns: u32,
        _rows: u32,
        _width: u32,
        _height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> anyhow::Result<()> {
        session.channel_success(id)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        _command: &[u8],
        session: &mut Session,
    ) -> anyhow::Result<()> {
        self.finish("exec", id, session)
    }

    async fn shell_request(&mut self, id: ChannelId, session: &mut Session) -> anyhow::Result<()> {
        self.finish("shell", id, session)
    }

    // Transfers are only followed up to the authenticated subsystem request.
    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> anyhow::Result<()> {
        self.log.requests.lock().unwrap().push(name.to_string());
        session.channel_failure(id)?;
        session.close(id)?;
        Ok(())
    }
}

async fn start_server(authorized: &[&PrivateKey]) -> (u16, Arc<ServerLog>) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(ServerLog::default());
    let mut server = TestServer {
        authorized: authorized
            .iter()
            .map(|key| key.public_key().key_data().clone())
            .collect(),
        log: Arc::clone(&log),
    };
    let mut config = server::Config::default();
    config.keys = vec![new_key()];
    config.auth_rejection_time = Duration::ZERO;
    config.auth_rejection_time_initial = Some(Duration::ZERO);
    let config = Arc::new(config);
    tokio::spawn(async move { server.run_on_socket(config, &listener).await });
    (port, log)
}

// ---------------------------------------------------------------- mock agent

#[derive(Clone, Copy, PartialEq)]
enum Behavior {
    Normal,
    /// Lists nothing and refuses to add keys.
    RefuseAdd,
    /// Lists its keys but refuses to sign.
    RefuseSign,
    /// Lists its keys but never answers a signature request.
    SilentSign,
    /// Lists its keys but announces an oversized reply to a signature request.
    OversizedSign,
    /// Lists its keys but closes the connection instead of signing.
    HangUpOnSign,
    /// Refuses the first signature and answers nothing from then on, like an
    /// agent that is blocked by a question.
    SilentAfterSign,
    /// Lists its keys but never answers an add.
    SilentAdd,
    /// Accepts connections and never answers.
    Silent,
}

#[derive(Debug, PartialEq)]
struct Added {
    public_key: KeyData,
    constrained: bool,
    constraints: Vec<u8>,
    /// The connection was bound to an SSH session first.
    bound: bool,
}

struct Agent {
    socket: PathBuf,
    added: Arc<Mutex<Vec<Added>>>,
    signatures: Arc<Mutex<usize>>,
    /// Signature requests, answered or not.
    asked: Arc<Mutex<usize>>,
    lists: Arc<Mutex<usize>>,
    connections: Arc<Mutex<usize>>,
}

fn take_string<'a>(input: &mut &'a [u8]) -> &'a [u8] {
    let (length, rest) = input.split_at(4);
    let (value, rest) = rest.split_at(u32::from_be_bytes(length.try_into().unwrap()) as usize);
    *input = rest;
    value
}

fn put_string(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_be_bytes());
    output.extend_from_slice(value);
}

impl Agent {
    fn start(directory: &Path, behavior: Behavior, keys: &[&PrivateKey]) -> Self {
        let socket = directory.join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let agent = Self {
            socket,
            added: Arc::default(),
            signatures: Arc::default(),
            asked: Arc::default(),
            lists: Arc::default(),
            connections: Arc::default(),
        };
        let keys = Arc::new(keys.iter().map(|key| (*key).clone()).collect::<Vec<_>>());
        let added = Arc::clone(&agent.added);
        let signatures = Arc::clone(&agent.signatures);
        let asked = Arc::clone(&agent.asked);
        let lists = Arc::clone(&agent.lists);
        let connections = Arc::clone(&agent.connections);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                *connections.lock().unwrap() += 1;
                let keys = Arc::clone(&keys);
                let added = Arc::clone(&added);
                let signatures = Arc::clone(&signatures);
                let asked = Arc::clone(&asked);
                let lists = Arc::clone(&lists);
                std::thread::spawn(move || {
                    serve_agent(stream, behavior, &keys, &added, &signatures, &asked, &lists)
                });
            }
        });
        agent
    }

    fn constraints(&self) -> Vec<(bool, Vec<u8>)> {
        self.added
            .lock()
            .unwrap()
            .iter()
            .map(|added| (added.constrained, added.constraints.clone()))
            .collect()
    }

    fn adds(&self) -> usize {
        self.added.lock().unwrap().len()
    }
}

fn serve_agent(
    mut stream: UnixStream,
    behavior: Behavior,
    keys: &[PrivateKey],
    added: &Mutex<Vec<Added>>,
    signatures: &Mutex<usize>,
    asked: &Mutex<usize>,
    lists: &Mutex<usize>,
) {
    const FAILURE: &[u8] = &[5];
    const SUCCESS: &[u8] = &[6];
    let mut bound = false;
    loop {
        let mut length = [0; 4];
        if stream.read_exact(&mut length).is_err() {
            return;
        }
        let mut frame = vec![0; u32::from_be_bytes(length) as usize];
        if stream.read_exact(&mut frame).is_err() {
            return;
        }
        if behavior == Behavior::Silent
            || (behavior == Behavior::SilentAfterSign && *asked.lock().unwrap() > 0)
        {
            continue;
        }
        if frame[0] == 13 {
            *asked.lock().unwrap() += 1;
        }
        let (kind, mut body) = (frame[0], &frame[1..]);
        let reply = match kind {
            // SSH_AGENTC_REQUEST_IDENTITIES
            11 => {
                *lists.lock().unwrap() += 1;
                let mut reply = vec![12];
                reply.extend_from_slice(&(keys.len() as u32).to_be_bytes());
                for key in keys {
                    put_string(&mut reply, &key.public_key().to_bytes().unwrap());
                    put_string(&mut reply, b"mock");
                }
                reply
            }
            // SSH_AGENTC_SIGN_REQUEST
            13 if behavior == Behavior::SilentSign => continue,
            13 if behavior == Behavior::HangUpOnSign => return,
            13 if behavior == Behavior::OversizedSign => {
                if stream.write_all(&[0x7f; 64]).is_err() {
                    return;
                }
                continue;
            }
            13 if matches!(behavior, Behavior::RefuseSign | Behavior::SilentAfterSign) => {
                FAILURE.to_vec()
            }
            13 => {
                let blob = take_string(&mut body);
                let data = take_string(&mut body);
                match keys
                    .iter()
                    .find(|key| key.public_key().to_bytes().unwrap() == blob)
                {
                    Some(key) => {
                        *signatures.lock().unwrap() += 1;
                        let signature: Signature = key.try_sign(data).unwrap();
                        let mut reply = vec![14];
                        put_string(&mut reply, &signature.encode_vec().unwrap());
                        reply
                    }
                    None => FAILURE.to_vec(),
                }
            }
            // SSH_AGENTC_ADD_IDENTITY, SSH_AGENTC_ADD_ID_CONSTRAINED
            17 | 25 => {
                assert_eq!(take_string(&mut body), b"ssh-ed25519");
                let public: [u8; 32] = take_string(&mut body).try_into().unwrap();
                assert_eq!(take_string(&mut body).len(), 64);
                take_string(&mut body);
                added.lock().unwrap().push(Added {
                    public_key: KeyData::Ed25519(russh::keys::ssh_key::public::Ed25519PublicKey(
                        public,
                    )),
                    constrained: kind == 25,
                    constraints: body.to_vec(),
                    bound,
                });
                if behavior == Behavior::SilentAdd {
                    continue;
                } else if behavior == Behavior::RefuseAdd {
                    FAILURE.to_vec()
                } else {
                    SUCCESS.to_vec()
                }
            }
            // SSH_AGENTC_EXTENSION
            27 if take_string(&mut body) == b"session-bind@openssh.com" => {
                bound = true;
                SUCCESS.to_vec()
            }
            _ => FAILURE.to_vec(),
        };
        let mut framed = Vec::new();
        put_string(&mut framed, &reply);
        if stream.write_all(&framed).is_err() {
            return;
        }
    }
}

// ------------------------------------------------------------------- client

fn new_key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

struct Workspace {
    _directory: TempDir,
    /// Canonical, as bssh reports it (`/tmp` is a symlink on macOS).
    root: PathBuf,
}

impl Workspace {
    fn new() -> Self {
        // Unix socket paths are short, so avoid the long per-user default.
        let directory = tempfile::Builder::new()
            .prefix("bssh-akta")
            .tempdir_in("/tmp")
            .unwrap();
        Self {
            root: directory.path().canonicalize().unwrap(),
            _directory: directory,
        }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn write_private(&self, name: &str, content: &str) -> PathBuf {
        let path = self.path().join(name);
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn write_key(&self, name: &str, key: &PrivateKey) -> PathBuf {
        self.write_private(name, &key.to_openssh(LineEnding::LF).unwrap())
    }

    /// A configuration whose `extra` lines apply to every host.
    fn config(&self, hosts: &[(&str, u16)], extra: &str) -> PathBuf {
        let mut content = String::new();
        for (host, port) in hosts {
            content.push_str(&format!(
                "Host {host}\n    HostName 127.0.0.1\n    Port {port}\n"
            ));
        }
        content.push_str(&format!(
            "Host *\n    User tester\n    IdentitiesOnly yes\n{extra}\n"
        ));
        self.write_private("ssh_config", &content)
    }

    fn command(&self, agent: Option<&Agent>, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bssh"));
        command
            .env_clear()
            .env("HOME", self.path())
            .env("BSSH_TEST_SYSTEM_KNOWN_HOSTS", "/nonexistent/known_hosts")
            .env("PATH", "/usr/bin:/bin")
            .env("TERM", "xterm")
            .current_dir(self.path())
            .arg("-F")
            .arg(self.path().join("ssh_config"))
            .arg("--strict-host-key-checking=no")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(agent) = agent {
            command.env("SSH_AUTH_SOCK", &agent.socket);
        }
        command
    }

    /// Run a client without a controlling terminal.
    async fn run(&self, agent: Option<&Agent>, args: &[&str]) -> Output {
        self.run_command(self.command(agent, args)).await
    }

    async fn run_command(&self, mut command: Command) -> Output {
        // SAFETY: setsid is async-signal-safe and touches no parent state.
        unsafe {
            command.pre_exec(|| {
                nix::unistd::setsid()?;
                Ok(())
            });
        }
        let mut command = tokio::process::Command::from(command);
        command.kill_on_drop(true);
        tokio::time::timeout(CLIENT_TIMEOUT, command.output())
            .await
            .expect("bssh did not finish")
            .unwrap()
    }

    /// Run a client on a fresh pseudo-terminal, replying `answer` once
    /// `question` appears. Returns the success flag and the terminal output.
    async fn run_on_tty(
        &self,
        agent: &Agent,
        args: &[&str],
        question: &'static str,
        answer: &'static str,
    ) -> (bool, String) {
        let pty = nix::pty::openpty(None, None).unwrap();
        let mut command = self.command(Some(agent), args);
        command
            .stdin(pty.slave.try_clone().unwrap())
            .stdout(pty.slave.try_clone().unwrap())
            .stderr(pty.slave.try_clone().unwrap());
        // SAFETY: both calls are async-signal-safe; stdin is the terminal.
        unsafe {
            command.pre_exec(|| {
                nix::unistd::setsid()?;
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        // Reads only end when nobody has the slave open.
        drop(command);
        // But until the program has ended, somebody else must. On macOS, the last
        // output of any program is lost now and then if it is the only one.
        let slave = pty.slave;

        let transcript = Arc::new(Mutex::new(String::new()));
        let output = Arc::clone(&transcript);
        let reader = std::thread::spawn(move || {
            let mut terminal = fs::File::from(pty.master);
            let mut buffer = [0; 1024];
            let mut answered = false;
            while let Ok(count @ 1..) = terminal.read(&mut buffer) {
                let mut output = output.lock().unwrap();
                output.push_str(&String::from_utf8_lossy(&buffer[..count]));
                if !answered && !question.is_empty() && output.contains(question) {
                    answered = true;
                    // A person answers after the client has set up the terminal.
                    std::thread::sleep(Duration::from_millis(300));
                    terminal.write_all(answer.as_bytes()).unwrap();
                }
            }
        });

        let deadline = Instant::now() + CLIENT_TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("bssh hung: {}", transcript.lock().unwrap());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        drop(slave);
        let ended = Instant::now();
        while !reader.is_finished() && ended.elapsed() < Duration::from_secs(3) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let output = transcript.lock().unwrap().clone();
        (status.success(), output)
    }
}

fn assert_success(output: &Output) {
    assert!(output.status.success(), "{output:?}");
}

// -------------------------------------------------------------------- tests

#[tokio::test(flavor = "multi_thread")]
async fn values_control_whether_and_how_the_key_is_added() {
    let hour = [1, 0, 0, 0x0e, 0x10];
    let hour_confirm = [1, 0, 0, 0x0e, 0x10, 2];
    for (value, expected) in [
        (Some("yes"), Some((false, &[][..]))),
        (Some("confirm"), Some((true, &[2][..]))),
        (Some("1h"), Some((true, &hour[..]))),
        (Some("confirm 1h"), Some((true, &hour_confirm[..]))),
        (Some("no"), None),
        (None, None),
    ] {
        let work = Workspace::new();
        let key = new_key();
        let (port, log) = start_server(&[&key]).await;
        let agent = Agent::start(work.path(), Behavior::Normal, &[]);
        let path = work.write_key("id", &key);
        work.config(
            &[("a", port)],
            &value.map_or_else(String::new, |value| format!("    AddKeysToAgent {value}")),
        );

        let output = work
            .run(Some(&agent), &["-i", path.to_str().unwrap(), "a", "true"])
            .await;
        assert_success(&output);
        assert_eq!(log.signed.lock().unwrap().len(), 1, "{value:?}");
        let expected = expected
            .map(|(constrained, bytes)| (constrained, bytes.to_vec()))
            .into_iter()
            .collect::<Vec<_>>();
        assert_eq!(agent.constraints(), expected, "{value:?}");
        if value.is_none() || value == Some("no") {
            assert_eq!(*agent.lists.lock().unwrap(), 0, "the agent is not queried");
        } else {
            let added = agent.added.lock().unwrap();
            assert_eq!(added[0].public_key, *key.public_key().key_data());
            // An unbound connection may loosen the constraints of a copy that
            // is restricted to other destinations.
            assert!(added[0].bound, "{value:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_line_value_overrides_the_configuration() {
    let work = Workspace::new();
    let key = new_key();
    let (port, _log) = start_server(&[&key]).await;
    let agent = Agent::start(work.path(), Behavior::Normal, &[]);
    let path = work.write_key("id", &key);
    let path = path.to_str().unwrap();
    work.config(&[("a", port)], "    AddKeysToAgent no");
    let option = ["-o", "AddKeysToAgent=confirm 1h"];

    // `-G` takes ssh options only, so the harness's bssh flags cannot be used.
    let output = Command::new(env!("CARGO_BIN_EXE_bssh"))
        .env_clear()
        .env("HOME", work.path())
        .env("BSSH_TEST_SYSTEM_KNOWN_HOSTS", "/nonexistent/known_hosts")
        .arg("-F")
        .arg(work.path().join("ssh_config"))
        .args(option)
        .args(["-G", "a"])
        .output()
        .unwrap();
    assert_success(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.lines().any(|l| l == "addkeystoagent confirm 3600"),
        "{stdout}"
    );

    let connect = [&option[..], &["-i", path, "a", "true"]].concat();
    assert_success(&work.run(Some(&agent), &connect).await);
    assert_eq!(agent.constraints(), [(true, vec![1, 0, 0, 0x0e, 0x10, 2])]);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_key_the_server_accepts_is_added() {
    let work = Workspace::new();
    let (rejected, accepted) = (new_key(), new_key());
    let (port, _log) = start_server(&[&accepted]).await;
    let agent = Agent::start(work.path(), Behavior::Normal, &[]);
    let first = work.write_key("first", &rejected);
    let second = work.write_key("second", &accepted);
    work.config(
        &[("a", port)],
        &format!(
            "    AddKeysToAgent yes\n    IdentityFile {}\n    IdentityFile {}",
            first.display(),
            second.display()
        ),
    );

    assert_success(&work.run(Some(&agent), &["a", "true"]).await);
    let added = agent.added.lock().unwrap();
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].public_key, *accepted.public_key().key_data());
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_failures_never_fail_the_connection() {
    for behavior in [
        None,
        Some(Behavior::RefuseAdd),
        Some(Behavior::SilentAdd),
        Some(Behavior::Silent),
    ] {
        let work = Workspace::new();
        let key = new_key();
        let (port, _log) = start_server(&[&key]).await;
        let agent = behavior.map(|behavior| Agent::start(work.path(), behavior, &[]));
        let path = work.write_key("id", &key);
        work.config(&[("a", port)], "    AddKeysToAgent yes");

        let started = Instant::now();
        let output = work
            .run(agent.as_ref(), &["-i", path.to_str().unwrap(), "a", "true"])
            .await;
        assert_success(&output);
        assert!(started.elapsed() < Duration::from_secs(25));
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("agent"),
            "agent problems are debug messages: {output:?}"
        );
        if matches!(behavior, Some(Behavior::RefuseAdd | Behavior::SilentAdd)) {
            assert_eq!(agent.unwrap().adds(), 1, "the add was attempted");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn parallel_hosts_add_a_shared_key_once() {
    let work = Workspace::new();
    let key = new_key();
    let (port, log) = start_server(&[&key]).await;
    let agent = Agent::start(work.path(), Behavior::Normal, &[]);
    let path = work.write_key("id", &key);
    let names = ["a", "b", "c", "d", "e", "f"];
    work.config(
        &names.map(|name| (name, port)),
        &format!(
            "    AddKeysToAgent yes\n    IdentityFile {}",
            path.display()
        ),
    );

    assert_success(&work.run(Some(&agent), &["-H", "a,b,c,d,e,f", "true"]).await);
    assert_eq!(log.signed.lock().unwrap().len(), names.len());
    assert_eq!(agent.adds(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn ask_without_a_terminal_or_in_batch_mode_does_not_add() {
    let work = Workspace::new();
    let key = new_key();
    let (port, _log) = start_server(&[&key]).await;
    let agent = Agent::start(work.path(), Behavior::Normal, &[]);
    let path = work.write_key("id", &key);
    let path = path.to_str().unwrap();
    work.config(&[("a", port)], "    AddKeysToAgent ask");

    assert_success(&work.run(Some(&agent), &["-i", path, "a", "true"]).await);

    // BatchMode must not ask even though a terminal is available.
    let (success, terminal) = work
        .run_on_tty(
            &agent,
            &["-o", "BatchMode=yes", "-i", path, "a", "true"],
            "to agent?",
            "y\n",
        )
        .await;
    assert!(success, "{terminal}");
    assert!(!terminal.contains("to agent?"), "{terminal}");
    assert_eq!(agent.adds(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn ask_adds_only_after_an_affirmative_answer() {
    for (answer, adds) in [("y\n", 1), ("yes\n", 1), ("n\n", 0), ("\n", 0)] {
        let work = Workspace::new();
        let key = new_key();
        let (port, _log) = start_server(&[&key]).await;
        let agent = Agent::start(work.path(), Behavior::Normal, &[]);
        let path = work.write_key("id", &key);
        work.config(&[("a", port)], "    AddKeysToAgent ask");

        let (success, terminal) = work
            .run_on_tty(
                &agent,
                &["-i", path.to_str().unwrap(), "a", "true"],
                "to agent? [y/N]",
                answer,
            )
            .await;
        assert!(success, "{terminal}");
        assert!(
            terminal.contains(&format!("Add key {} to agent?", path.display())),
            "{terminal}"
        );
        assert_eq!(agent.adds(), adds, "{answer:?}");
    }
}

/// Without a terminal, the `SSH_ASKPASS` program is asked, in every kind of
/// connection. Unlike on the terminal, an empty answer means yes.
#[tokio::test(flavor = "multi_thread")]
async fn ask_without_a_terminal_follows_the_askpass_program() {
    for (args, body, adds) in [
        (&["a", "true"][..], "exit 0", 1),
        (&["a", "true"], "echo yes", 1),
        (&["a", "true"], "echo no", 0),
        (&["a", "true"], "exit 1", 0),
        (&["a"], "exit 0", 1),
        (&["-H", "a", "upload", "id", "/tmp/unused"], "exit 0", 1),
        (&["-o", "BatchMode=yes", "a", "true"], "exit 0", 0),
    ] {
        let work = Workspace::new();
        let key = new_key();
        let (port, log) = start_server(&[&key]).await;
        let agent = Agent::start(work.path(), Behavior::Normal, &[]);
        let path = work.write_key("id", &key);
        work.config(
            &[("a", port)],
            "    AddKeysToAgent ask\n    IdentityFile ~/id",
        );
        let script =
            format!("#!/bin/sh\necho \"$#|$SSH_ASKPASS_PROMPT|$1\" >> \"$HOME/calls\"\n{body}\n");
        let program = work.write_private("askpass", &script);
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();

        let mut command = work.command(Some(&agent), args);
        command.env("SSH_ASKPASS", program).env("DISPLAY", ":99");
        let output = work.run_command(command).await;
        // The connection continues in every case.
        assert_eq!(log.requests.lock().unwrap().len(), 1, "{output:?}");
        assert_eq!(agent.adds(), adds, "{args:?} {body}: {output:?}");
        let calls = fs::read_to_string(work.path().join("calls")).unwrap_or_default();
        if args.contains(&"BatchMode=yes") {
            assert_eq!(calls, "");
        } else {
            let expected = format!("1|confirm|Add key {} to agent?\n", path.display());
            assert_eq!(calls, expected, "{output:?}");
        }
    }
}

/// The agent's copy replaces the file, so an encrypted key needs no
/// passphrase. There is no terminal here: loading the file would fail.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_key_held_by_the_agent_is_used_without_a_prompt() {
    let work = Workspace::new();
    let key = new_key();
    let (port, log) = start_server(&[&key]).await;
    let agent = Agent::start(work.path(), Behavior::Normal, &[&key]);
    let encrypted = key.encrypt(&mut rand::rng(), "secret").unwrap();
    let path = work.write_key("id", &encrypted);
    let args = ["-i", path.to_str().unwrap(), "a", "true"];

    work.config(&[("a", port)], "    AddKeysToAgent yes");
    assert_success(&work.run(Some(&agent), &args).await);
    assert_eq!(*agent.signatures.lock().unwrap(), 1);
    assert_eq!(log.signed.lock().unwrap().len(), 1);
    assert_eq!(agent.adds(), 0, "the agent already holds the key");

    // The control case shows that the setting is what enables this.
    work.config(&[("a", port)], "    AddKeysToAgent no");
    assert!(!work.run(Some(&agent), &args).await.status.success());
}

/// Only the file is refused then, not the key. As in OpenSSH, the agent may still
/// have it, also without `AddKeysToAgent`.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_whose_file_others_can_read_is_used_from_the_agent() {
    let key = new_key();
    let encrypted = key.encrypt(&mut rand::rng(), "secret").unwrap();
    let certificate = user_certificate(&key).to_openssh().unwrap();
    for (stored, has_certificate) in [(&key, false), (&encrypted, false), (&key, true)] {
        let work = Workspace::new();
        let (port, log) = start_server(&[&key]).await;
        let path = work.write_key("id", stored);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let mut extra = format!("    IdentityFile {}", path.display());
        if has_certificate {
            let path = work.write_private("explicit-cert.pub", &certificate);
            extra += &format!("\n    CertificateFile {}", path.display());
        }
        work.config(&[("a", port)], &extra);

        let agent = Agent::start(work.path(), Behavior::Normal, &[&key]);
        let output = work.run(Some(&agent), &["a", "true"]).await;
        assert_success(&output);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("too open"), "{stderr}");
        assert_eq!(*agent.signatures.lock().unwrap(), 1);
        let certificates = usize::from(has_certificate);
        assert_eq!(*log.certificates.lock().unwrap(), certificates);
        assert_eq!(agent.adds(), 0);

        fs::remove_file(&agent.socket).unwrap();
        let agent = Agent::start(work.path(), Behavior::Normal, &[]);
        for agent in [Some(&agent), None] {
            let output = work.run(agent, &["a", "true"]).await;
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{stderr}");
            assert!(stderr.contains("permissions 0644 are too open"), "{stderr}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_key_is_added_after_its_passphrase_is_entered() {
    let work = Workspace::new();
    let key = new_key();
    let (port, _log) = start_server(&[&key]).await;
    let agent = Agent::start(work.path(), Behavior::Normal, &[]);
    let encrypted = key.encrypt(&mut rand::rng(), "secret").unwrap();
    let path = work.write_key("id", &encrypted);
    work.config(&[("a", port)], "    AddKeysToAgent 1h");

    let (success, terminal) = work
        .run_on_tty(
            &agent,
            &["-vvv", "-i", path.to_str().unwrap(), "a", "true"],
            "passphrase",
            "secret\n",
        )
        .await;
    assert!(success, "{terminal}");
    assert_eq!(agent.constraints(), [(true, vec![1, 0, 0, 0x0e, 0x10])]);
}

fn user_certificate(key: &PrivateKey) -> Certificate {
    let mut builder = Builder::new_with_random_nonce(
        &mut rand::rng(),
        key.public_key().key_data().clone(),
        0,
        u64::from(u32::MAX),
    )
    .unwrap();
    builder.cert_type(CertType::User).unwrap();
    builder.key_id("test").unwrap();
    builder.valid_principal("tester").unwrap();
    builder.sign(&new_key()).unwrap()
}

/// The agent's refusal, for example a declined `confirm` question, also covers
/// the readable key file. Only the next identity is used.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_the_agent_refuses_is_not_signed_with_from_its_file() {
    for (with_certificate, with_other_key) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let case = format!("certificate: {with_certificate}, other key: {with_other_key}");
        let work = Workspace::new();
        let (key, other) = (new_key(), new_key());
        let (port, log) = start_server(&[&key, &other]).await;
        let agent = Agent::start(work.path(), Behavior::RefuseSign, &[&key]);
        let path = work.write_key("id", &key);
        let mut extra = format!(
            "    AddKeysToAgent confirm\n    IdentityFile {}\n",
            path.display()
        );
        if with_certificate {
            let content = user_certificate(&key).to_openssh().unwrap();
            let certificate = work.write_private("explicit-cert.pub", &content);
            extra.push_str(&format!("    CertificateFile {}\n", certificate.display()));
        }
        if with_other_key {
            let other = work.write_key("other", &other);
            extra.push_str(&format!("    IdentityFile {}\n", other.display()));
        }
        work.config(&[("a", port)], &extra);

        let output = work.run(Some(&agent), &["a", "true"]).await;
        assert_eq!(
            output.status.success(),
            with_other_key,
            "{case}: {output:?}"
        );
        assert_eq!(*log.certificates.lock().unwrap(), 0, "{case}");
        let signed = log.signed.lock().unwrap();
        if with_other_key {
            assert_eq!(*signed, [other.public_key().key_data().clone()], "{case}");
        } else {
            assert!(signed.is_empty(), "{case}");
        }
        assert_eq!(*agent.asked.lock().unwrap(), 1, "asked once; {case}");
        assert_eq!(agent.adds(), usize::from(with_other_key), "{case}");
    }
}

/// The agent method comes before the default key files, also when the setting
/// is off. A PEM file does not reveal its public half before it is loaded.
#[tokio::test(flavor = "multi_thread")]
async fn a_default_key_the_agent_refuses_is_not_signed_with_from_its_file() {
    for pem in [false, true] {
        let work = Workspace::new();
        let key = new_key();
        let (port, log) = start_server(&[&key]).await;
        fs::create_dir(work.path().join(".ssh")).unwrap();
        if pem {
            let mut content = Vec::new();
            russh::keys::encode_pkcs8_pem(&key, &mut content).unwrap();
            work.write_private(".ssh/id_ed25519", &String::from_utf8(content).unwrap());
        } else {
            work.write_key(".ssh/id_ed25519", &key);
        }
        work.write_private(
            "ssh_config",
            &format!("Host a\n    HostName 127.0.0.1\n    Port {port}\n    User tester\n"),
        );

        // The control case shows that the file is usable.
        assert_success(&work.run(None, &["a", "true"]).await);
        assert_eq!(log.signed.lock().unwrap().len(), 1, "pem: {pem}");

        let agent = Agent::start(work.path(), Behavior::RefuseSign, &[&key]);
        let output = work.run(Some(&agent), &["a", "true"]).await;
        assert!(!output.status.success(), "pem: {pem}: {output:?}");
        assert_eq!(*agent.asked.lock().unwrap(), 1, "pem: {pem}");
        assert_eq!(log.signed.lock().unwrap().len(), 1, "pem: {pem}");
    }
}

/// An unanswered question is not an approval either.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_the_agent_does_not_answer_for_is_not_signed_with_from_its_file() {
    let work = Workspace::new();
    let key = new_key();
    let (port, log) = start_server(&[&key]).await;
    let agent = Agent::start(work.path(), Behavior::SilentSign, &[&key]);
    let path = work.write_key("id", &key);
    work.config(&[("a", port)], "    AddKeysToAgent yes");

    let output = work
        .run(Some(&agent), &["-i", path.to_str().unwrap(), "a", "true"])
        .await;
    assert!(!output.status.success(), "{output:?}");
    assert!(log.signed.lock().unwrap().is_empty());
    assert_eq!(*agent.asked.lock().unwrap(), 1);
}

/// `ssh-agent` answers nobody while it shows a question for one connection.
/// Another host of the same run must not take that for a missing agent.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_agent_does_not_release_the_key_file_of_a_key_it_holds() {
    let work = Workspace::new();
    let key = new_key();
    let (port, log) = start_server(&[&key]).await;
    let agent = Agent::start(work.path(), Behavior::SilentAfterSign, &[&key]);
    let path = work.write_key("id", &key);
    work.config(
        &[("a", port), ("b", port)],
        &format!(
            "    AddKeysToAgent confirm\n    IdentityFile {}",
            path.display()
        ),
    );

    let args = ["-H", "a,b", "--parallel", "1", "true"];
    let output = work.run(Some(&agent), &args).await;
    assert!(!output.status.success(), "{output:?}");
    assert!(log.signed.lock().unwrap().is_empty(), "{output:?}");
}

/// The listing for one identity shows that the agent holds the next one too, so
/// an agent that then blocks must not release the file of either.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_agent_does_not_release_the_file_of_another_listed_key() {
    let work = Workspace::new();
    let (first, second) = (new_key(), new_key());
    let (port, log) = start_server(&[&first, &second]).await;
    let agent = Agent::start(work.path(), Behavior::SilentAfterSign, &[&first, &second]);
    let first = work.write_key("first", &first);
    let second = work.write_key("second", &second);
    work.config(
        &[("a", port)],
        &format!(
            "    AddKeysToAgent confirm\n    IdentityFile {}\n    IdentityFile {}",
            first.display(),
            second.display()
        ),
    );

    let output = work.run(Some(&agent), &["a", "true"]).await;
    assert!(!output.status.success(), "{output:?}");
    assert!(log.signed.lock().unwrap().is_empty(), "{output:?}");
}

/// The wait for a silent agent must not repeat for every identity.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_agent_is_waited_for_once_per_connection() {
    let work = Workspace::new();
    let keys = [new_key(), new_key(), new_key()];
    let (port, log) = start_server(&[&keys[2]]).await;
    let agent = Agent::start(work.path(), Behavior::Silent, &[]);
    let mut extra = "    AddKeysToAgent yes".to_string();
    for (index, key) in keys.iter().enumerate() {
        let path = work.write_key(&format!("id{index}"), key);
        extra.push_str(&format!("\n    IdentityFile {}", path.display()));
    }
    work.config(&[("a", port)], &extra);

    assert_success(&work.run(Some(&agent), &["a", "true"]).await);
    assert_eq!(log.signed.lock().unwrap().len(), 1);
    assert_eq!(*agent.connections.lock().unwrap(), 1);
}

/// The body of an oversized reply is never read, so the stream is out of step
/// and must not carry a request for the next key.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_connection_is_dropped_after_a_malformed_reply() {
    let work = Workspace::new();
    let (first, second) = (new_key(), new_key());
    let (port, log) = start_server(&[&first, &second]).await;
    let agent = Agent::start(work.path(), Behavior::OversizedSign, &[&first, &second]);
    work.write_private(
        "ssh_config",
        &format!("Host a\n    HostName 127.0.0.1\n    Port {port}\n    User tester\n"),
    );

    let output = work.run(Some(&agent), &["a", "true"]).await;
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(*agent.asked.lock().unwrap(), 1);
    assert!(log.signed.lock().unwrap().is_empty());
}

/// Terminal control characters in a configured path must not reach the prompts.
#[tokio::test(flavor = "multi_thread")]
async fn prompts_escape_control_characters_in_the_key_path() {
    let work = Workspace::new();
    let key = new_key();
    let (port, _log) = start_server(&[&key]).await;
    let agent = Agent::start(work.path(), Behavior::Normal, &[]);
    let encrypted = key.encrypt(&mut rand::rng(), "secret").unwrap();
    let path = work.write_key("id\u{1b}[2J", &encrypted);
    work.config(&[("a", port)], "    AddKeysToAgent ask");

    let (success, terminal) = work
        .run_on_tty(
            &agent,
            &["-i", path.to_str().unwrap(), "a", "true"],
            "Enter passphrase",
            "secret\n",
        )
        .await;
    assert!(success, "{terminal:?}");
    for prompt in ["Enter passphrase for key ", "Add key "] {
        let (_, shown) = terminal.split_once(prompt).expect(prompt);
        assert!(shown.contains("id\\u{1b}[2J"), "{terminal:?}");
    }
    assert!(!terminal.contains("\u{1b}[2J"), "{terminal:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn key_file_is_used_when_the_agent_connection_is_lost() {
    let work = Workspace::new();
    let key = new_key();
    let (port, log) = start_server(&[&key]).await;
    let agent = Agent::start(work.path(), Behavior::HangUpOnSign, &[&key]);
    let path = work.write_key("id", &key);
    work.config(&[("a", port)], "    AddKeysToAgent yes");

    let output = work
        .run(Some(&agent), &["-i", path.to_str().unwrap(), "a", "true"])
        .await;
    assert_success(&output);
    assert_eq!(*agent.asked.lock().unwrap(), 1);
    assert_eq!(log.signed.lock().unwrap().len(), 1);
    assert_eq!(agent.adds(), 0);
}

/// `IdentityAgent` is not implemented, so its agent cannot receive the key; the
/// one at `SSH_AUTH_SOCK` must not receive it instead.
#[tokio::test(flavor = "multi_thread")]
async fn keys_only_go_to_the_agent_the_configuration_selects() {
    for (identity_agent, adds) in [
        ("none", 0),
        ("~/other.sock", 0),
        ("~/agent.sock", 1),
        ("$SSH_AUTH_SOCK", 1),
        ("SSH_AUTH_SOCK", 1),
    ] {
        let work = Workspace::new();
        let key = new_key();
        let (port, _log) = start_server(&[&key]).await;
        let agent = Agent::start(work.path(), Behavior::Normal, &[]);
        let path = work.write_key("id", &key);
        work.config(
            &[("a", port)],
            &format!("    AddKeysToAgent yes\n    IdentityAgent {identity_agent}"),
        );

        let args = ["-i", path.to_str().unwrap(), "a", "true"];
        assert_success(&work.run(Some(&agent), &args).await);
        assert_eq!(agent.adds(), adds, "{identity_agent}");
        assert_eq!(*agent.lists.lock().unwrap(), adds, "{identity_agent}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_identities_add_and_reuse_the_plain_key() {
    let key = new_key();
    let certificate = user_certificate(&key);

    for held in [false, true] {
        let work = Workspace::new();
        // russh offers the certificate's plain key to the probe hook, so it is
        // authorized; the certificate count below shows which was used.
        let (port, log) = start_server(&[&key]).await;
        let keys: &[&PrivateKey] = if held { &[&key] } else { &[] };
        let agent = Agent::start(work.path(), Behavior::Normal, keys);
        let stored = if held {
            key.encrypt(&mut rand::rng(), "secret").unwrap()
        } else {
            key.clone()
        };
        let path = work.write_key("id", &stored);
        let certificate_path =
            work.write_private("explicit-cert.pub", &certificate.to_openssh().unwrap());
        work.config(
            &[("a", port)],
            &format!(
                "    AddKeysToAgent yes\n    IdentityFile {}\n    CertificateFile {}",
                path.display(),
                certificate_path.display()
            ),
        );

        assert_success(&work.run(Some(&agent), &["a", "true"]).await);
        assert_eq!(*log.certificates.lock().unwrap(), 1);
        assert_eq!(*agent.signatures.lock().unwrap(), usize::from(held));
        assert_eq!(agent.adds(), usize::from(!held));
    }
}

/// Each hop is added with the constraints of its own block.
#[tokio::test(flavor = "multi_thread")]
async fn jump_host_and_destination_follow_their_own_settings() {
    let work = Workspace::new();
    let (jump_key, target_key) = (new_key(), new_key());
    let (jump_port, jump_log) = start_server(&[&jump_key]).await;
    let (target_port, target_log) = start_server(&[&target_key]).await;
    let agent = Agent::start(work.path(), Behavior::Normal, &[]);
    let jump_path = work.write_key("jump", &jump_key);
    let target_path = work.write_key("target", &target_key);
    work.write_private(
        "ssh_config",
        &format!(
            "Host bastion\n    HostName 127.0.0.1\n    Port {jump_port}\n    IdentityFile {}\n    AddKeysToAgent 1h\nHost target\n    HostName 127.0.0.1\n    Port {target_port}\n    IdentityFile {}\n    ProxyJump bastion\n    AddKeysToAgent confirm\nHost *\n    User tester\n    IdentitiesOnly yes\n",
            jump_path.display(),
            target_path.display()
        ),
    );

    assert_success(&work.run(Some(&agent), &["target", "true"]).await);
    assert_eq!(jump_log.requests.lock().unwrap().as_slice(), ["jump"]);
    assert_eq!(target_log.requests.lock().unwrap().as_slice(), ["exec"]);
    let added = agent.added.lock().unwrap();
    assert_eq!(
        *added,
        [
            Added {
                public_key: jump_key.public_key().key_data().clone(),
                constrained: true,
                constraints: vec![1, 0, 0, 0x0e, 0x10],
                bound: true,
            },
            Added {
                public_key: target_key.public_key().key_data().clone(),
                constrained: true,
                constraints: vec![2],
                bound: true,
            },
        ]
    );
}

/// `-o AddKeysToAgent` means the destination. The key of a jump host is added
/// only if ssh_config says so for the jump host.
#[tokio::test(flavor = "multi_thread")]
async fn the_option_for_the_destination_adds_no_key_of_a_jump_host() {
    for (option, own, adds_jump_key) in [
        ("AddKeysToAgent=yes", "", false),
        ("AddKeysToAgent=no", "AddKeysToAgent yes", true),
    ] {
        let work = Workspace::new();
        let (jump_key, target_key) = (new_key(), new_key());
        let (jump_port, jump_log) = start_server(&[&jump_key]).await;
        let (target_port, _) = start_server(&[&target_key]).await;
        let agent = Agent::start(work.path(), Behavior::Normal, &[]);
        let jump_path = work.write_key("jump", &jump_key);
        let target_path = work.write_key("target", &target_key);
        work.write_private(
            "ssh_config",
            &format!(
                "Host bastion\n    HostName 127.0.0.1\n    Port {jump_port}\n    IdentityFile {}\n    {own}\nHost target\n    HostName 127.0.0.1\n    Port {target_port}\n    IdentityFile {}\nHost *\n    User tester\n    IdentitiesOnly yes\n",
                jump_path.display(),
                target_path.display()
            ),
        );
        let args = ["-J", "bastion", "-o", option, "target", "true"];
        assert_success(&work.run(Some(&agent), &args).await);
        assert_eq!(jump_log.requests.lock().unwrap().as_slice(), ["jump"]);
        let added = agent.added.lock().unwrap();
        let added: Vec<_> = added.iter().map(|added| added.public_key.clone()).collect();
        let expected = if adds_jump_key { jump_key } else { target_key };
        let expected = expected.public_key().key_data().clone();
        assert_eq!(added, [expected], "{option} {own}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn interactive_sessions_and_file_transfers_add_the_key() {
    for mode in ["interactive", "upload", "download"] {
        let work = Workspace::new();
        let key = new_key();
        let (port, log) = start_server(&[&key]).await;
        let agent = Agent::start(work.path(), Behavior::Normal, &[]);
        let path = work.write_key("id", &key);
        let path = path.to_str().unwrap();
        work.config(&[("a", port)], "    AddKeysToAgent yes");
        let local = work.write_private("payload", "data");
        let local = local.to_str().unwrap();

        let details = match mode {
            "interactive" => {
                let (_, terminal) = work.run_on_tty(&agent, &["-i", path, "a"], "", "").await;
                terminal
            }
            "upload" => {
                let args = ["-H", "a", "-i", path, "upload", local, "/tmp/unused"];
                format!("{:?}", work.run(Some(&agent), &args).await)
            }
            _ => {
                let directory = work.path().to_str().unwrap();
                let args = ["-H", "a", "-i", path, "download", "/tmp/unused", directory];
                format!("{:?}", work.run(Some(&agent), &args).await)
            }
        };
        let expected = if mode == "interactive" {
            "shell"
        } else {
            "sftp"
        };
        assert!(
            log.requests.lock().unwrap().iter().any(|r| r == expected),
            "{mode}: {details}"
        );
        assert_eq!(agent.adds(), 1, "{mode}: {details}");
    }
}

/// Key files are signed through the same path with the setting off, including
/// the types whose signature algorithm is chosen separately.
#[tokio::test(flavor = "multi_thread")]
async fn rsa_and_ecdsa_key_files_still_authenticate() {
    for algorithm in [
        Algorithm::Rsa { hash: None },
        Algorithm::Ecdsa {
            curve: russh::keys::EcdsaCurve::NistP256,
        },
    ] {
        let work = Workspace::new();
        let key = PrivateKey::random(&mut rand::rng(), algorithm.clone()).unwrap();
        let (port, log) = start_server(&[&key]).await;
        let path = work.write_key("id", &key);
        work.config(&[("a", port)], "");
        let args = ["-i", path.to_str().unwrap(), "a", "true"];
        assert_success(&work.run(None, &args).await);
        assert_eq!(log.signed.lock().unwrap().len(), 1, "{algorithm:?}");
    }
}
