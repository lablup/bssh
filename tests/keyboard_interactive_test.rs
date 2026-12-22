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

//! End-to-end keyboard-interactive tests: the real binary on a pseudo-terminal
//! against an in-process SSH server.
//!
//! Every client runs with a temporary `HOME`, no inherited environment, and
//! either no agent or a mock one.

#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nix::sys::signal::Signal;
use russh::keys::signature::Signer as _;
use russh::keys::ssh_encoding::Encode as _;
use russh::keys::ssh_key::{LineEnding, Signature};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};
use tempfile::TempDir;

/// Upper bound for one client run; every expected path is far shorter.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------- SSH server

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Accepts the right code.
    Code,
    /// Requires a public key first, then the right code.
    KeyThenCode,
    /// Closes the connection when it receives a code.
    HangUpOnCode,
    /// Closes the connection when it receives a key. Offers no codes.
    HangUpOnKey,
}

#[derive(Clone)]
struct TestServer {
    mode: Mode,
    /// Authentication and session events of all connections, in order.
    log: Arc<Mutex<Vec<String>>>,
}

impl TestServer {
    fn log(&self, event: impl Into<String>) {
        self.log.lock().unwrap().push(event.into());
    }

    fn finish(&self, name: &str, id: ChannelId, session: &mut Session) -> anyhow::Result<()> {
        self.log(name);
        session.channel_success(id)?;
        session.exit_status_request(id, 0)?;
        session.eof(id)?;
        session.close(id)?;
        Ok(())
    }
}

impl server::Server for TestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl server::Handler for TestServer {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, _user: &str, password: &str) -> anyhow::Result<Auth> {
        self.log(format!("password {password}"));
        Ok(if password == "fallback" {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _offer: server::PublicKeyOffer<'_>,
    ) -> anyhow::Result<Auth> {
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: server::VerifiedPublicKey<'_>,
    ) -> anyhow::Result<Auth> {
        self.log("key");
        match self.mode {
            Mode::KeyThenCode => Ok(Auth::Reject {
                // Keys stay listed, so the client has to skip used ones.
                proceed_with_methods: Some(MethodSet::from(
                    &[MethodKind::PublicKey, MethodKind::KeyboardInteractive][..],
                )),
                partial_success: true,
            }),
            Mode::HangUpOnKey => anyhow::bail!("hang up"),
            _ => Ok(Auth::reject()),
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> anyhow::Result<Auth> {
        let Some(mut answers) = response else {
            self.log("start");
            return Ok(Auth::Partial {
                name: "Second factor".into(),
                instructions: "".into(),
                prompts: vec![("Code: ".into(), false)].into(),
            });
        };
        let code = answers.next().unwrap_or_default();
        self.log(format!("code {}", String::from_utf8_lossy(&code)));
        if self.mode == Mode::HangUpOnCode {
            anyhow::bail!("hang up");
        }
        Ok(if &code[..] == b"123456" {
            Auth::Accept
        } else {
            Auth::reject()
        })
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
        self.log("jump");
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
        self.log(name);
        session.channel_failure(id)?;
        session.close(id)?;
        Ok(())
    }
}

async fn start_server(mode: Mode) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::default();
    let mut server = TestServer {
        mode,
        log: Arc::clone(&log),
    };
    let methods: &[MethodKind] = match mode {
        Mode::HangUpOnKey => &[MethodKind::PublicKey, MethodKind::Password],
        _ => &[
            MethodKind::PublicKey,
            MethodKind::KeyboardInteractive,
            MethodKind::Password,
        ],
    };
    let config = Arc::new(server::Config {
        keys: vec![new_key()],
        methods: MethodSet::from(methods),
        auth_rejection_time: Duration::ZERO,
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..Default::default()
    });
    tokio::spawn(async move { server.run_on_socket(config, &listener).await });
    (port, log)
}

// ---------------------------------------------------------------- mock agent

fn put_string(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_be_bytes());
    output.extend_from_slice(value);
}

/// Serve `key`, signing with it only if `signs`. Returns the socket and the
/// number of signature requests.
fn start_agent(directory: &Path, key: &PrivateKey, signs: bool) -> (PathBuf, Arc<AtomicUsize>) {
    let socket = directory.join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let (key, count) = (key.clone(), Arc::clone(&asked));
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let (key, count) = (key.clone(), Arc::clone(&count));
            std::thread::spawn(move || {
                let mut length = [0; 4];
                while stream.read_exact(&mut length).is_ok() {
                    let mut frame = vec![0; u32::from_be_bytes(length) as usize];
                    stream.read_exact(&mut frame).unwrap();
                    let blob = key.public_key().to_bytes().unwrap();
                    let reply = match frame[0] {
                        // SSH_AGENTC_REQUEST_IDENTITIES
                        11 => {
                            let mut reply = vec![12, 0, 0, 0, 1];
                            put_string(&mut reply, &blob);
                            put_string(&mut reply, b"mock");
                            reply
                        }
                        // SSH_AGENTC_SIGN_REQUEST: key blob, data, flags
                        13 => {
                            count.fetch_add(1, Ordering::Relaxed);
                            if signs {
                                let data = &frame[1 + 4 + blob.len() + 4..frame.len() - 4];
                                let signature: Signature = key.try_sign(data).unwrap();
                                let mut reply = vec![14];
                                put_string(&mut reply, &signature.encode_vec().unwrap());
                                reply
                            } else {
                                vec![5]
                            }
                        }
                        _ => vec![5],
                    };
                    let mut framed = Vec::new();
                    put_string(&mut framed, &reply);
                    if stream.write_all(&framed).is_err() {
                        return;
                    }
                }
            });
        }
    });
    (socket, asked)
}

// ------------------------------------------------------------------- client

fn new_key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

struct Workspace {
    _directory: TempDir,
    root: PathBuf,
    agent: Option<PathBuf>,
}

impl Workspace {
    fn new() -> Self {
        // Unix socket paths are short, so avoid the long per-user default.
        let directory = tempfile::Builder::new()
            .prefix("bssh-kbd")
            .tempdir_in("/tmp")
            .unwrap();
        Self {
            root: directory.path().canonicalize().unwrap(),
            _directory: directory,
            agent: None,
        }
    }

    fn write_private(&self, name: &str, content: &str) -> PathBuf {
        let path = self.root.join(name);
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn write_key(&self, name: &str, key: &PrivateKey) -> PathBuf {
        self.write_private(name, &key.to_openssh(LineEnding::LF).unwrap())
    }

    /// A configuration whose `extra` lines apply to every host.
    fn config(&self, hosts: &[(&str, u16)], extra: &str) {
        let mut content = String::new();
        for (host, port) in hosts {
            content.push_str(&format!(
                "Host {host}\n    HostName 127.0.0.1\n    Port {port}\n"
            ));
        }
        content.push_str(&format!("Host *\n    User tester\n{extra}\n"));
        self.write_private("ssh_config", &content);
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bssh"));
        command
            .env_clear()
            .env("HOME", &self.root)
            .env("PATH", "/usr/bin:/bin")
            .env("TERM", "xterm")
            .current_dir(&self.root)
            .arg("-F")
            .arg(self.root.join("ssh_config"))
            .arg("--strict-host-key-checking=no")
            .args(args);
        if let Some(agent) = &self.agent {
            command.env("SSH_AUTH_SOCK", agent);
        }
        command
    }

    /// Run a client without a controlling terminal.
    async fn run(&self, args: &[&str]) -> (bool, String) {
        let mut command = self.command(args);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: setsid is async-signal-safe and touches no parent state.
        unsafe {
            command.pre_exec(|| {
                nix::unistd::setsid()?;
                Ok(())
            });
        }
        let mut command = tokio::process::Command::from(command);
        command.kill_on_drop(true);
        let output = tokio::time::timeout(CLIENT_TIMEOUT, command.output())
            .await
            .expect("bssh did not finish")
            .unwrap();
        (output.status.success(), format!("{output:?}"))
    }

    /// Run a client on a fresh pseudo-terminal. Each reply is typed after its
    /// question appeared, in order. Returns the success flag and the output.
    async fn run_on_tty(
        &self,
        args: &[&str],
        replies: &[(&'static str, &'static str)],
    ) -> (bool, String) {
        let replies = replies
            .iter()
            .map(|(question, reply)| (*question, Reply::Type(reply)))
            .collect();
        self.run_command_on_tty(self.command(args), replies).await
    }

    /// Run a client from a shell, which reports how the client ended and in
    /// which mode it left the terminal. `${client[@]}` in `script` stands for
    /// the client, which prints its process ID first.
    async fn run_in_shell(
        &self,
        script: &str,
        args: &[&str],
        replies: Vec<(&'static str, Reply)>,
    ) -> String {
        let client = self.command(args);
        let mut shell = Command::new("/bin/bash");
        shell
            .env_clear()
            .envs(
                client
                    .get_envs()
                    .filter_map(|(key, value)| Some((key, value?))),
            )
            .current_dir(&self.root)
            // Only an interactive bash notices stopped jobs.
            .args(["--noprofile", "--norc", "-i", "-c"])
            .arg(format!(
                r#"trap : INT
client=(/bin/bash -c 'echo "pid=$$."; exec "$@"' client "$@")
{script}
echo "status=$?"; stty -a"#
            ))
            .arg("shell")
            .arg(client.get_program())
            .args(client.get_args());
        self.run_command_on_tty(shell, replies).await.1
    }

    async fn run_command_on_tty(
        &self,
        mut command: Command,
        replies: Vec<(&'static str, Reply)>,
    ) -> (bool, String) {
        let size = nix::pty::Winsize {
            ws_row: 24,
            ws_col: 120,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let pty = nix::pty::openpty(&size, None).unwrap();
        command
            .stdin(pty.slave.try_clone().unwrap())
            .stdout(pty.slave.try_clone().unwrap())
            .stderr(pty.slave);
        // SAFETY: these calls are async-signal-safe; stdin is the terminal.
        unsafe {
            command.pre_exec(|| {
                nix::unistd::setsid()?;
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // A test runner started in the background may ignore these.
                for signal in [Signal::SIGHUP, Signal::SIGINT, Signal::SIGTSTP] {
                    nix::sys::signal::signal(signal, nix::sys::signal::SigHandler::SigDfl)?;
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        // The parent must not keep the slave open, or reads never end.
        drop(command);

        let transcript = Arc::new(Mutex::new(String::new()));
        let output = Arc::clone(&transcript);
        std::thread::spawn(move || {
            let mut replies = replies.into_iter().peekable();
            let mut terminal = fs::File::from(pty.master);
            let mut buffer = [0; 1024];
            let mut seen = 0;
            while let Ok(count @ 1..) = terminal.read(&mut buffer) {
                let mut output = output.lock().unwrap();
                output.push_str(&String::from_utf8_lossy(&buffer[..count]));
                while let Some((question, _)) = replies.peek()
                    && let Some(position) = output[seen..].find(question)
                {
                    seen += position + question.len();
                    let (_, reply) = replies.next().unwrap();
                    // Answer as a user would, a moment after the question appears.
                    std::thread::sleep(Duration::from_millis(300));
                    match reply {
                        Reply::Type(text) => terminal.write_all(text.as_bytes()).unwrap(),
                        Reply::Signal(signal) => {
                            let (_, pid) = output.rsplit_once("pid=").unwrap();
                            let pid = pid.split('.').next().unwrap().parse().unwrap();
                            nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), signal)
                                .unwrap();
                        }
                    }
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
        tokio::time::sleep(Duration::from_millis(100)).await;
        let output = transcript.lock().unwrap().clone();
        (status.success(), output)
    }
}

/// What happens after a question appeared.
enum Reply {
    Type(&'static str),
    /// Sent to the client that printed its process ID last.
    Signal(Signal),
}

/// Whether the last `stty -a` in `output` shows a terminal in its usual mode.
fn echoes(output: &str) -> bool {
    let (_, modes) = output.rsplit_once("status=").unwrap();
    let modes = modes
        .split([' ', ';', '\r', '\n', '\t'])
        .collect::<Vec<_>>();
    ["echo", "icanon", "isig", "-echonl"]
        .iter()
        .all(|mode| modes.contains(mode))
}

/// Runs the client for [`Workspace::run_in_shell`]. An interactive bash repairs
/// the terminal itself after a job that a signal ended, which would hide what
/// the client left behind, so a subshell turns that into a normal exit.
const RUN_CLIENT: &str = r#"(trap : INT; "${client[@]}"; exit $?)"#;

const PROMPT: &str = "(tester@127.0.0.1) Code: ";

fn events(log: &Mutex<Vec<String>>) -> Vec<String> {
    log.lock().unwrap().clone()
}

// -------------------------------------------------------------------- tests

#[tokio::test(flavor = "multi_thread")]
async fn commands_sessions_and_transfers_log_in_with_a_code() {
    for (mode, expected) in [
        ("exec", "exec"),
        ("interactive", "shell"),
        ("upload", "sftp"),
        ("download", "sftp"),
    ] {
        let work = Workspace::new();
        let (port, log) = start_server(Mode::Code).await;
        work.config(&[("a", port)], "    KbdInteractiveAuthentication yes");
        let local = work.write_private("payload", "data");
        let (local, root) = (local.to_str().unwrap(), work.root.to_str().unwrap());
        let args: &[&str] = match mode {
            "exec" => &["a", "true"],
            "interactive" => &["a"],
            "upload" => &["-H", "a", "upload", local, "/tmp/unused"],
            _ => &["-H", "a", "download", "/tmp/unused", root],
        };
        let (_, terminal) = work.run_on_tty(args, &[(PROMPT, "123456\r")]).await;
        assert_eq!(
            events(&log),
            ["start", "code 123456", expected],
            "{mode}: {terminal}"
        );
        assert!(terminal.contains("Second factor\r\n(tester@"), "{terminal}");
        assert!(!terminal.contains("123456"), "{terminal}");
        assert!(
            !terminal.contains("Unsupported SSH config option"),
            "{terminal}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_and_the_destination_each_ask() {
    let work = Workspace::new();
    let (jump_port, jump_log) = start_server(Mode::Code).await;
    let (port, log) = start_server(Mode::Code).await;
    work.write_private(
        "ssh_config",
        &format!(
            "Host bastion\n    HostName 127.0.0.1\n    Port {jump_port}\n    HostKeyAlias first\nHost target\n    HostName 127.0.0.1\n    Port {port}\n    ProxyJump bastion\n    HostKeyAlias second\nHost *\n    User tester\n"
        ),
    );
    for args in [&["target", "true"][..], &["target"]] {
        let replies = [
            ("(tester@first) Code: ", "123456\n"),
            ("(tester@second) Code: ", "123456\n"),
        ];
        let (_, terminal) = work.run_on_tty(args, &replies).await;
        let last = if args.len() == 2 { "exec" } else { "shell" };
        let jumped = std::mem::take(&mut *jump_log.lock().unwrap());
        let reached = std::mem::take(&mut *log.lock().unwrap());
        assert_eq!(jumped, ["start", "code 123456", "jump"], "{terminal}");
        assert_eq!(reached, ["start", "code 123456", last], "{terminal}");
    }
}

/// Also while the TUI runs, which reads keys from the same terminal: digits and
/// `q` are commands there.
#[tokio::test(flavor = "multi_thread")]
async fn parallel_hosts_ask_one_after_the_other() {
    for (args, replies) in [
        (
            &["-H", "a,b", "--stream", "true"][..],
            &[(PROMPT, "123456\n"), (PROMPT, "123456\n")][..],
        ),
        (
            &["-H", "a,b", "true"],
            &[
                (PROMPT, "123456\n"),
                (PROMPT, "123456\n"),
                ("All tasks completed", "q"),
            ],
        ),
    ] {
        let work = Workspace::new();
        let (first, first_log) = start_server(Mode::Code).await;
        let (second, second_log) = start_server(Mode::Code).await;
        work.config(&[("a", first), ("b", second)], "");
        let (success, terminal) = work.run_on_tty(args, replies).await;
        assert!(success, "{terminal}");
        for log in [first_log, second_log] {
            assert_eq!(events(&log), ["start", "code 123456", "exec"], "{terminal}");
        }
        // The host key notice of one host may follow the prompt of the other.
        let terminal = terminal
            // The TUI turns off the translation of line feeds.
            .replace("known hosts.\r\n", "known hosts.\n")
            .split_inclusive("known hosts.\n")
            .map(|part| part.split("Permanently added").next().unwrap_or(part))
            .collect::<String>();
        // Neither prompt appeared before the other was answered.
        assert_eq!(terminal.matches(PROMPT).count(), 2, "{terminal}");
        let answered = format!("{PROMPT}\r\n");
        assert_eq!(terminal.matches(&answered).count(), 2, "{terminal}");
        // The prompts are shown outside the alternate screen.
        let before = &terminal[..terminal.rfind(PROMPT).unwrap()];
        assert_eq!(
            before.matches("\x1b[?1049h").count(),
            before.matches("\x1b[?1049l").count(),
            "{terminal}"
        );
    }
}

/// Partial success of a key leads to the prompt, whether the key comes from a
/// file or from the agent.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_followed_by_a_code_logs_in() {
    for from_agent in [false, true] {
        let mut work = Workspace::new();
        let (port, log) = start_server(Mode::KeyThenCode).await;
        let key = new_key();
        let asked = if from_agent {
            let (socket, asked) = start_agent(&work.root, &key, true);
            work.agent = Some(socket);
            asked
        } else {
            work.write_key("id", &key);
            Arc::default()
        };
        work.config(
            &[("a", port)],
            if from_agent {
                ""
            } else {
                "    IdentityFile ~/id\n    IdentitiesOnly yes"
            },
        );
        let args: &[&str] = if from_agent {
            &["-A", "a", "true"]
        } else {
            &["a", "true"]
        };
        let (success, terminal) = work.run_on_tty(args, &[(PROMPT, "123456\n")]).await;
        assert!(success, "{from_agent}: {terminal}");
        assert_eq!(events(&log), ["key", "start", "code 123456", "exec"]);
        assert_eq!(asked.load(Ordering::Relaxed), usize::from(from_agent));
    }
}

/// The agent refused to sign with the first key. The plan starts over after the
/// second key, and must not then use the first one from its file.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_the_agent_refused_stays_unused_after_partial_success() {
    let mut work = Workspace::new();
    let (port, log) = start_server(Mode::KeyThenCode).await;
    let (refused, other) = (new_key(), new_key());
    let (socket, asked) = start_agent(&work.root, &refused, false);
    work.agent = Some(socket);
    work.write_key("refused", &refused);
    work.write_key("other", &other);
    work.config(
        &[("a", port)],
        "    AddKeysToAgent yes\n    IdentityFile ~/refused\n    IdentityFile ~/other\n    IdentitiesOnly yes",
    );
    let (success, terminal) = work
        .run_on_tty(&["a", "true"], &[(PROMPT, "123456\n")])
        .await;
    assert!(success, "{terminal}");
    assert_eq!(events(&log), ["key", "start", "code 123456", "exec"]);
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

/// The same for the library's agent methods, which take the agent from the
/// environment. The test therefore runs itself with another environment.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_the_agent_refused_stays_unused_by_library_methods() {
    use bssh::ssh::tokio_client::{AuthMethod, Client, ServerCheckMethod};

    const NAME: &str = "a_key_the_agent_refused_stays_unused_by_library_methods";
    const PORT: &str = "BSSH_TEST_REFUSED_KEY_PORT";
    if let Ok(port) = std::env::var(PORT) {
        let port = port.parse::<u16>().unwrap();
        for agent in [
            AuthMethod::with_agent(),
            AuthMethod::with_public_key_file("refused.pub"),
        ] {
            let plan = AuthMethod::with_methods(vec![
                agent,
                AuthMethod::with_key_file("refused", None),
                AuthMethod::with_key_file("other", None),
            ]);
            let address = ("127.0.0.1", port);
            Client::connect(address, "tester", plan, ServerCheckMethod::NoCheck)
                .await
                .unwrap_err();
        }
        return;
    }

    let work = Workspace::new();
    let (port, log) = start_server(Mode::Code).await;
    let (refused, other) = (new_key(), new_key());
    let (socket, asked) = start_agent(&work.root, &refused, false);
    work.write_key("refused", &refused);
    work.write_private("refused.pub", &refused.public_key().to_openssh().unwrap());
    work.write_key("other", &other);
    let output = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME])
        .env_clear()
        .env("HOME", &work.root)
        .env("SSH_AUTH_SOCK", socket)
        .env(PORT, port.to_string())
        .current_dir(&work.root)
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(CLIENT_TIMEOUT, output)
        .await
        .unwrap()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(asked.load(Ordering::Relaxed), 2);
    assert_eq!(events(&log), ["key", "key"], "only the other key is used");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_asked_when_disabled_or_unattended() {
    // The rejected key proves that the client did connect.
    let key = "    IdentityFile ~/id\n    IdentitiesOnly yes";
    for option in [
        "KbdInteractiveAuthentication=no",
        "ChallengeResponseAuthentication=no",
        "BatchMode=yes",
    ] {
        let work = Workspace::new();
        let (port, log) = start_server(Mode::Code).await;
        work.write_key("id", &new_key());
        work.config(
            &[("a", port)],
            &format!("{key}\n    PasswordAuthentication no"),
        );
        let args = ["-o", option, "a", "true"];
        let (success, terminal) = work.run_on_tty(&args, &[]).await;
        assert!(!success, "{option}: {terminal}");
        assert_eq!(events(&log), ["key"], "{option}: {terminal}");
        assert!(!terminal.contains("Code:"), "{option}: {terminal}");
        assert!(
            !terminal.contains("Unsupported SSH config option"),
            "{terminal}"
        );
    }

    let work = Workspace::new();
    let (port, log) = start_server(Mode::Code).await;
    work.write_key("id", &new_key());
    work.config(&[("a", port)], key);
    let (success, output) = work.run(&["a", "true"]).await;
    assert!(!success, "{output}");
    assert_eq!(events(&log), ["key"], "{output}");
}

/// Interactive mode offers a password after a failed key login. A user who was
/// already asked for a code must not be asked again.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_code_does_not_lead_to_another_password_prompt() {
    let config = "    NumberOfPasswordPrompts 1\n    PreferredAuthentications publickey,keyboard-interactive,password";
    let work = Workspace::new();
    let (port, log) = start_server(Mode::HangUpOnCode).await;
    work.config(&[("a", port)], config);
    let (success, terminal) = work.run_on_tty(&["a"], &[(PROMPT, "000000\n")]).await;
    assert!(!success, "{terminal}");
    assert_eq!(events(&log), ["start", "code 000000"], "{terminal}");
    assert!(!terminal.contains("password:"), "{terminal}");

    // The code and the password of the plan itself are asked once each.
    let work = Workspace::new();
    let (port, log) = start_server(Mode::Code).await;
    work.config(&[("a", port)], config);
    let replies = [(PROMPT, "000000\n"), ("password: ", "wrong\n")];
    let (success, terminal) = work.run_on_tty(&["a"], &replies).await;
    assert!(!success, "{terminal}");
    assert_eq!(events(&log), ["start", "code 000000", "password wrong"]);
    assert_eq!(terminal.matches("password: ").count(), 1, "{terminal}");

    // Without a prompt before it, the fallback still works.
    let work = Workspace::new();
    let (port, log) = start_server(Mode::HangUpOnKey).await;
    work.write_key("id", &new_key());
    work.config(
        &[("a", port)],
        "    IdentityFile ~/id\n    IdentitiesOnly yes",
    );
    let replies = [("tester@127.0.0.1's password: ", "fallback\n")];
    let (_, terminal) = work.run_on_tty(&["a"], &replies).await;
    assert_eq!(
        events(&log),
        ["key", "password fallback", "shell"],
        "{terminal}"
    );
}

/// A client that dies at a hidden prompt must not leave the shell without echo.
#[tokio::test(flavor = "multi_thread")]
async fn a_signal_at_a_prompt_ends_the_client_and_restores_the_terminal() {
    let ctrl_c = || Reply::Type("\x03");
    let password = "    KbdInteractiveAuthentication no";
    let password_prompt = "tester's password: ";
    for (args, config, prompt, reply, status) in [
        (&["a"][..], "", PROMPT, ctrl_c(), 128 + libc::SIGINT),
        (
            &["a"],
            password,
            password_prompt,
            ctrl_c(),
            128 + libc::SIGINT,
        ),
        // While commands run, the client handles Ctrl+C itself. The prompt
        // still ends, and with it the login.
        (&["a", "true"], "", PROMPT, ctrl_c(), 255),
        (
            &["a", "true"],
            "",
            PROMPT,
            Reply::Signal(Signal::SIGTERM),
            128 + libc::SIGTERM,
        ),
        (
            &["a", "true"],
            "",
            PROMPT,
            Reply::Signal(Signal::SIGHUP),
            128 + libc::SIGHUP,
        ),
    ] {
        let work = Workspace::new();
        let (port, _log) = start_server(Mode::Code).await;
        work.config(&[("a", port)], config);
        let output = work
            .run_in_shell(RUN_CLIENT, args, vec![(prompt, reply)])
            .await;
        assert!(output.contains(&format!("status={status}\r\n")), "{output}");
        assert!(!output.contains("timed out"), "{output}");
        assert!(echoes(&output), "{output}");
    }
}

/// The password prompt after a failed key login is outside of the login itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_signal_at_the_fallback_prompt_restores_the_terminal() {
    for (reply, status) in [
        (Reply::Type("\x03"), 128 + libc::SIGINT),
        (Reply::Signal(Signal::SIGTERM), 128 + libc::SIGTERM),
    ] {
        let work = Workspace::new();
        let (port, _log) = start_server(Mode::HangUpOnKey).await;
        work.write_key("id", &new_key());
        work.config(
            &[("a", port)],
            "    IdentityFile ~/id\n    IdentitiesOnly yes",
        );
        let replies = vec![("tester@127.0.0.1's password: ", reply)];
        let output = work.run_in_shell(RUN_CLIENT, &["a"], replies).await;
        assert!(output.contains(&format!("status={status}\r\n")), "{output}");
        assert!(echoes(&output), "{output}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn progress_bars_make_way_for_the_question_about_the_agent() {
    let mut work = Workspace::new();
    let (port, _log) = start_server(Mode::Code).await;
    let (socket, _asked) = start_agent(&work.root, &new_key(), true);
    work.agent = Some(socket);
    work.write_key("id", &new_key());
    work.config(
        &[("a", port)],
        "    AddKeysToAgent ask\n    IdentityFile ~/id\n    IdentitiesOnly yes",
    );
    let local = work.write_private("payload", "data");
    let args = ["-H", "a", "upload", local.to_str().unwrap(), "/unused"];
    let question = "to agent? [y/N] ";
    let (_, terminal) = work
        .run_on_tty(&args, &[(question, "n\n"), (PROMPT, "123456\n")])
        .await;
    let (_, after) = terminal.split_once(question).expect(&terminal);
    assert!(after.starts_with("n\r\n"), "{terminal}");
}

/// Ctrl+C keeps its meaning for several hosts: the first one ends only the
/// prompt it was typed at, and a second one within a second ends the client.
/// Nothing draws over a prompt meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn the_existing_handling_of_ctrl_c_follows_the_prompt() {
    for (second_reply, expected, transfers) in [
        ("\x03", "status=130\r\n", 0),
        ("123456\n", "status=1\r\n", 1),
    ] {
        let work = Workspace::new();
        let (first, first_log) = start_server(Mode::Code).await;
        let (second, second_log) = start_server(Mode::Code).await;
        work.config(&[("a", first), ("b", second)], "");
        let local = work.write_private("payload", "data");
        let args = ["-H", "a,b", "upload", local.to_str().unwrap(), "/unused"];
        let replies = vec![
            (PROMPT, Reply::Type("\x03")),
            (PROMPT, Reply::Type(second_reply)),
        ];
        let output = work.run_in_shell(RUN_CLIENT, &args, replies).await;
        assert!(output.contains("Press Ctrl+C again"), "{output}");
        assert!(output.contains(expected), "{output}");
        assert!(echoes(&output), "{output}");
        let logs = [first_log, second_log];
        let started = |log: &&Arc<Mutex<Vec<String>>>| events(log).contains(&"sftp".to_string());
        assert_eq!(logs.iter().filter(started).count(), transfers, "{output}");
        // Only a host key notice may share the line of a prompt.
        for after in output.split(PROMPT).skip(1) {
            let line = after.split("\r\n").next().unwrap();
            assert!(!line.contains("SFTP"), "{output}");
        }
    }
}

/// Another host fails while the prompt waits, which ends the process.
#[tokio::test(flavor = "multi_thread")]
async fn an_exit_during_a_prompt_restores_the_terminal() {
    let work = Workspace::new();
    let (port, _log) = start_server(Mode::Code).await;
    let failing = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    work.config(
        &[("a", port), ("b", failing.local_addr().unwrap().port())],
        "",
    );
    tokio::spawn(async move {
        let connection = failing.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        drop(connection);
    });
    let args = ["-H", "a,b", "--stream", "--fail-fast", "true"];
    let output = work.run_in_shell(RUN_CLIENT, &args, Vec::new()).await;
    assert!(output.contains(PROMPT), "{output}");
    assert!(output.contains("status=1\r\n"), "{output}");
    assert!(echoes(&output), "{output}");
}

/// Ctrl+Z gives the terminal back to the shell, and `fg` asks again.
#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_prompt_restores_the_terminal_and_is_shown_again() {
    for resume in ["fg", "bg; sleep 1; fg"] {
        let work = Workspace::new();
        let (port, log) = start_server(Mode::Code).await;
        work.config(&[("a", port)], "");
        let script = format!("\"${{client[@]}}\"\necho \"status=$?\"; stty -a; {resume}");
        let replies = vec![
            (PROMPT, Reply::Type("12\x1a")),
            (PROMPT, Reply::Type("123456\n")),
        ];
        let output = work.run_in_shell(&script, &["a", "true"], replies).await;
        assert_eq!(output.matches("status=").count(), 2, "{resume}: {output}");
        let (suspended, _) = output.rsplit_once("status=").unwrap();
        assert!(echoes(suspended), "{resume}: {output}");
        assert!(output.contains("status=0\r\n"), "{resume}: {output}");
        assert!(echoes(&output), "{resume}: {output}");
        assert_eq!(events(&log), ["start", "code 123456", "exec"], "{output}");
        assert!(!output.contains("123456"), "{output}");
    }
}

// ------------------------------------ passwords asked before any connection

/// The flags that ask for a password up front, with their questions.
const UPFRONT_PROMPTS: [(&str, &str); 2] = [
    ("--password", "Enter SSH password (used for all hosts): "),
    ("--sudo-password", "Enter sudo password: "),
];

#[tokio::test(flavor = "multi_thread")]
async fn a_password_asked_up_front_is_accepted_and_not_shown() {
    for (flag, prompt) in UPFRONT_PROMPTS {
        let work = Workspace::new();
        let (port, log) = start_server(Mode::Code).await;
        work.config(&[("a", port)], "");
        // The server takes this as the SSH password. After the sudo password,
        // the login asks for a code.
        let mut replies = vec![(prompt, "fallback\n")];
        let expected: &[&str] = if flag == "--password" {
            &["password fallback", "exec"]
        } else {
            replies.push((PROMPT, "123456\n"));
            &["start", "code 123456", "exec"]
        };
        let (success, terminal) = work.run_on_tty(&[flag, "a", "true"], &replies).await;
        assert!(success, "{flag}: {terminal}");
        assert_eq!(events(&log), expected, "{flag}: {terminal}");
        assert!(!terminal.contains("fallback"), "{flag}: {terminal}");
        // As in OpenSSH, the question starts the line and the answer is typed
        // behind it.
        assert!(
            terminal.contains(&format!("\r{prompt}\r\n")),
            "{flag}: {terminal}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signal_at_a_password_asked_up_front_restores_the_terminal() {
    for (flag, prompt) in UPFRONT_PROMPTS {
        for (reply, status) in [
            (Reply::Type("\x03"), 128 + libc::SIGINT),
            (Reply::Type("\x1c"), 128 + libc::SIGQUIT),
            (Reply::Signal(Signal::SIGTERM), 128 + libc::SIGTERM),
            (Reply::Signal(Signal::SIGHUP), 128 + libc::SIGHUP),
        ] {
            let work = Workspace::new();
            let (port, log) = start_server(Mode::Code).await;
            work.config(&[("a", port)], "");
            // A core file is not wanted for Ctrl+\.
            let script = format!("ulimit -c 0\n{RUN_CLIENT}");
            let args = [flag, "a", "true"];
            let output = work
                .run_in_shell(&script, &args, vec![(prompt, reply)])
                .await;
            assert!(
                output.contains(&format!("status={status}\r\n")),
                "{flag}: {output}"
            );
            assert!(echoes(&output), "{flag}: {output}");
            assert!(events(&log).is_empty(), "{flag}: {output}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_password_asked_up_front_is_asked_again() {
    for (flag, prompt) in UPFRONT_PROMPTS {
        let work = Workspace::new();
        let (port, _log) = start_server(Mode::Code).await;
        work.config(&[("a", port)], "");
        let script = "\"${client[@]}\"\necho \"status=$?\"; stty -a; fg";
        let mut replies = vec![
            (prompt, Reply::Type("fall\x1a")),
            (prompt, Reply::Type("fallback\n")),
        ];
        if flag == "--sudo-password" {
            replies.push((PROMPT, Reply::Type("123456\n")));
        }
        let output = work
            .run_in_shell(script, &[flag, "a", "true"], replies)
            .await;
        let (suspended, _) = output.rsplit_once("status=").unwrap();
        assert!(echoes(suspended), "{flag}: {output}");
        assert!(output.contains("status=0\r\n"), "{flag}: {output}");
        assert!(echoes(&output), "{flag}: {output}");
        assert!(!output.contains("fallback"), "{flag}: {output}");
    }
}
