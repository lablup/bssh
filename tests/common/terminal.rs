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

//! Runs the real programs on a pseudo-terminal, directly or from a shell.
//!
//! Every program runs with a temporary `HOME`, no inherited environment, and a
//! time limit after which it is killed.

// Each test binary uses its own part of this module.
#![allow(dead_code)]

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nix::sys::signal::Signal;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::LineEnding;
use tempfile::TempDir;

/// Remove what earlier test runs left behind that were killed. Runs that still
/// go on are far younger.
fn remove_old_workspaces() {
    const MAX_AGE: Duration = Duration::from_secs(3600);

    for entry in fs::read_dir("/tmp").into_iter().flatten().flatten() {
        let is_old = || {
            let metadata = entry.metadata().ok()?;
            let age = metadata.modified().ok()?.elapsed().ok()?;
            Some(metadata.is_dir() && age > MAX_AGE)
        };
        let name = entry.file_name();
        if name.as_encoded_bytes().starts_with(PREFIX.as_bytes()) && is_old() == Some(true) {
            // Fails for directories of other users.
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// The start of the names of all workspaces.
const PREFIX: &str = "bssh-tty";

/// Upper bound for one client run; every expected path is far shorter.
pub const CLIENT_TIMEOUT: Duration = Duration::from_secs(60);

pub struct Workspace {
    _directory: TempDir,
    pub root: PathBuf,
    pub agent: Option<PathBuf>,
}

impl Workspace {
    pub fn new() -> Self {
        static CLEANUP: std::sync::Once = std::sync::Once::new();
        CLEANUP.call_once(remove_old_workspaces);
        // Unix socket paths are short, so avoid the long per-user default.
        let directory = tempfile::Builder::new()
            .prefix(PREFIX)
            .tempdir_in("/tmp")
            .unwrap();
        Self {
            root: directory.path().canonicalize().unwrap(),
            _directory: directory,
            agent: None,
        }
    }

    pub fn write_private(&self, name: &str, content: &str) -> PathBuf {
        let path = self.root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    pub fn write_key(&self, name: &str, key: &PrivateKey) -> PathBuf {
        self.write_private(name, &key.to_openssh(LineEnding::LF).unwrap())
    }

    /// A configuration whose `extra` lines apply to every host.
    pub fn config(&self, hosts: &[(&str, u16)], extra: &str) {
        let mut content = String::new();
        for (host, port) in hosts {
            content.push_str(&format!(
                "Host {host}\n    HostName 127.0.0.1\n    Port {port}\n"
            ));
        }
        content.push_str(&format!("Host *\n    User tester\n{extra}\n"));
        self.write_private("ssh_config", &content);
    }

    /// `path` with the temporary home and nothing inherited.
    pub fn program(&self, path: &str) -> Command {
        let mut command = Command::new(path);
        command
            .env_clear()
            .env("HOME", &self.root)
            .env("PATH", "/usr/bin:/bin")
            .env("TERM", "xterm")
            // The settings of this machine must not change a result. Ubuntu,
            // for example, has `HashKnownHosts yes`.
            .env(
                "BSSH_TEST_SYSTEM_SSH_CONFIG",
                self.root.join("no_system_config"),
            )
            .env(
                "BSSH_TEST_SYSTEM_KNOWN_HOSTS",
                self.root.join("system_known_hosts"),
            )
            .current_dir(&self.root);
        command
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut command = self.program(env!("CARGO_BIN_EXE_bssh"));
        command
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
    pub async fn run(&self, args: &[&str]) -> (bool, String) {
        self.run_without_tty(self.command(args), Stdio::null())
            .await
    }

    /// Run a program without a controlling terminal, reading `input`.
    pub async fn run_without_tty(&self, mut command: Command, input: Stdio) -> (bool, String) {
        command
            .stdin(input)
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
            .expect("the program did not finish")
            .unwrap();
        (output.status.success(), format!("{output:?}"))
    }

    /// Run a client on a fresh pseudo-terminal. Each reply is typed after its
    /// question appeared, in order. Returns the success flag and the output.
    pub async fn run_on_tty(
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

    /// Run a client from a shell, as [`Self::run_program_in_shell`] does.
    pub async fn run_in_shell(
        &self,
        script: &str,
        args: &[&str],
        replies: Vec<(&'static str, Reply)>,
    ) -> String {
        self.run_program_in_shell(script, self.command(args), replies)
            .await
    }

    /// Run `client` from a shell, which reports how it ended and in which mode
    /// it left the terminal. `${client[@]}` in `script` stands for the client,
    /// which prints its process ID first.
    pub async fn run_program_in_shell(
        &self,
        script: &str,
        client: Command,
        replies: Vec<(&'static str, Reply)>,
    ) -> String {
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

    pub async fn run_command_on_tty(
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
        let pty = {
            // On macOS, parallel calls fail now and then.
            static OPENING: Mutex<()> = Mutex::new(());
            let _turn = OPENING
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            nix::pty::openpty(&size, None).unwrap()
        };
        command
            .stdin(pty.slave.try_clone().unwrap())
            .stdout(pty.slave.try_clone().unwrap())
            .stderr(pty.slave.try_clone().unwrap());
        // SAFETY: these calls are async-signal-safe; stdin is the terminal.
        unsafe {
            command.pre_exec(|| {
                nix::unistd::setsid()?;
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // A test runner started in the background may ignore these.
                for signal in [
                    Signal::SIGHUP,
                    Signal::SIGINT,
                    Signal::SIGQUIT,
                    Signal::SIGTERM,
                    Signal::SIGTSTP,
                ] {
                    nix::sys::signal::signal(signal, nix::sys::signal::SigHandler::SigDfl)?;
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
        let mut screen = fs::File::from(pty.master);
        let keyboard = screen.try_clone().unwrap();
        // Reads all the time, because a full terminal would stop the program.
        let reader = std::thread::spawn(move || {
            let mut buffer = [0; 1024];
            while let Ok(count @ 1..) = screen.read(&mut buffer) {
                let text = String::from_utf8_lossy(&buffer[..count]);
                output.lock().unwrap().push_str(&text);
            }
        });
        let ended = Arc::new(AtomicBool::new(false));
        let (output, has_ended) = (Arc::clone(&transcript), Arc::clone(&ended));
        std::thread::spawn(move || {
            let is_over = || has_ended.load(Ordering::Relaxed);
            reply_to(&output, keyboard, replies, &is_over);
        });

        let deadline = Instant::now() + CLIENT_TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                let shown = transcript
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                ended.store(true, Ordering::Relaxed);
                kill_clients(&shown, child.id());
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("the program hung: {shown}");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        drop(slave);
        ended.store(true, Ordering::Relaxed);
        wait_for_last_output(&transcript, &reader).await;
        let output = transcript.lock().unwrap().clone();
        (status.success(), output)
    }
}

/// Wait until `reader` has seen everything that the program has written. This can take
/// long after the end of the program: a busy machine, or much output.
///
/// There is no end if a process in the background still has the terminal. Such a one
/// has nothing more to say.
async fn wait_for_last_output(screen: &Mutex<String>, reader: &std::thread::JoinHandle<()>) {
    const QUIET: Duration = Duration::from_secs(3);

    let deadline = Instant::now() + CLIENT_TIMEOUT;
    let (mut seen, mut since) = (0, Instant::now());
    while !reader.is_finished() && since.elapsed() < QUIET && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let length = screen.lock().unwrap().len();
        if length != seen {
            (seen, since) = (length, Instant::now());
        }
    }
}

/// Reply to each question once it is on the screen, until `is_over`.
fn reply_to(
    screen: &Mutex<String>,
    mut keyboard: fs::File,
    replies: Vec<(&'static str, Reply)>,
    is_over: &dyn Fn() -> bool,
) {
    let wait_until = |condition: &dyn Fn() -> bool| {
        while !condition() {
            if is_over() {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    };
    let mut seen = 0;
    for (question, reply) in replies {
        let position = || screen.lock().unwrap()[seen..].find(question);
        if !wait_until(&|| position().is_some()) {
            return;
        }
        seen += position().unwrap() + question.len();
        if let Reply::When(is_ready, _) = &reply
            && !wait_until(is_ready)
        {
            return;
        }
        // Answer as a user would, a moment after the question appears.
        std::thread::sleep(Duration::from_millis(300));
        match reply {
            Reply::Type(text) | Reply::When(_, text) => {
                keyboard.write_all(text.as_bytes()).unwrap();
            }
            Reply::Do(action) => action(),
            Reply::Until(is_done, text) => {
                while !is_done() && !is_over() {
                    keyboard.write_all(text.as_bytes()).unwrap();
                    std::thread::sleep(Duration::from_millis(400));
                }
            }
            Reply::Resize(rows, columns) => {
                let size = nix::pty::Winsize {
                    ws_row: rows,
                    ws_col: columns,
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                };
                // SAFETY: `size` outlives the call, which only reads it.
                let result = unsafe {
                    libc::ioctl(
                        std::os::fd::AsRawFd::as_raw_fd(&keyboard),
                        libc::TIOCSWINSZ as _,
                        &size,
                    )
                };
                assert_eq!(result, 0);
            }
            Reply::Signal(signal) => {
                let screen = screen.lock().unwrap();
                let client = client_pids(&screen).last().unwrap();
                nix::sys::signal::kill(client, signal).unwrap();
            }
        }
    }
}

/// Kill the clients that a shell started. Their process IDs are in `output`, and
/// they belong to the session of the shell for as long as they live.
fn kill_clients(output: &str, shell: u32) {
    let session = nix::unistd::Pid::from_raw(shell as i32);
    for client in client_pids(output) {
        if nix::unistd::getsid(Some(client)) == Ok(session) {
            let _ = nix::sys::signal::kill(client, Signal::SIGKILL);
        }
    }
}

/// The process IDs that clients printed when they started. The integration of
/// systemd makes a remote shell print others, which do not end with a period.
fn client_pids(output: &str) -> impl Iterator<Item = nix::unistd::Pid> {
    output.split("pid=").skip(1).filter_map(|rest| {
        let (pid, _) = rest.split_once('.')?;
        pid.parse().ok().map(nix::unistd::Pid::from_raw)
    })
}

/// What happens after a question appeared.
pub enum Reply {
    Type(&'static str),
    /// Typed a moment after the condition holds.
    When(Box<dyn Fn() -> bool + Send>, &'static str),
    /// Sent to the client that printed its process ID last.
    Signal(Signal),
    /// The window gets this many rows and columns.
    Resize(u16, u16),
    Do(Box<dyn Fn() + Send>),
    /// Typed again and again until the condition holds. For what counts only if it
    /// comes twice within a short time, which a busy machine may miss.
    Until(Box<dyn Fn() -> bool + Send>, &'static str),
}

/// Whether the last `stty -a` in `output` shows a terminal in its usual mode.
pub fn echoes(output: &str) -> bool {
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
pub const RUN_CLIENT: &str = r#"(trap : INT; "${client[@]}"; exit $?)"#;
