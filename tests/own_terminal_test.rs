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

//! How the client follows its terminal: the keys, the size, and the end. A client that
//! needs its terminal ends with it, also if SIGHUP is ignored.
//!
//! The remote commands here do not end on their own, except for `true`.

#![cfg(unix)]

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::process::Child;
use std::sync::Mutex;
use std::time::Instant;

use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
use nix::sys::signal::{SigHandler, Signal, kill, signal};
use nix::unistd::Pid;

#[path = "common/client.rs"]
mod client;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use client::{LIMIT, pause, two_hosts, wait_until};
use ssh_server::{GO_ON, TestServer, has_received};
use terminal::Workspace;

/// How a terminal goes away.
#[derive(Clone, Copy, Debug)]
enum End {
    /// Its window is closed.
    Closed,
    /// The program that it was made for has ended. macOS then takes the terminal
    /// from all others, which is not the same as closing it.
    LeaderKilled,
}

const ENDS: [End; 2] = [End::Closed, End::LeaderKilled];

/// What the TUI prints first.
const TUI: &str = "\x1b[?1049h";

/// A client on a terminal of its own, and the shell that has started it.
struct OnTerminal {
    description: String,
    shell: Child,
    client: Pid,
    terminal: Option<File>,
    screen: String,
    /// Ends when both processes have ended.
    errors: tokio::task::JoinHandle<()>,
}

impl Drop for OnTerminal {
    fn drop(&mut self) {
        if !self.errors.is_finished() {
            let _ = kill(self.client, Signal::SIGKILL);
        }
        let _ = self.shell.kill();
        self.terminal = None;
        let _ = self.shell.wait();
    }
}

impl OnTerminal {
    fn start(work: &Workspace, args: &[&str]) -> Self {
        Self::start_with(work, args, "")
    }

    /// As a shell does with `redirections` after the command.
    fn start_with(work: &Workspace, args: &[&str], redirections: &str) -> Self {
        // A signal that a shell ignores is ignored in its programs as well.
        let script = format!(
            r#"trap '' HUP
/bin/sh -c 'echo "$$" >&2; exec "$@" {redirections}' client "$@"
exit 0"#
        );

        let size = nix::pty::Winsize {
            ws_row: 24,
            ws_col: 100,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // On macOS, parallel calls fail now and then.
        static OPENING: Mutex<()> = Mutex::new(());
        let opening = OPENING.lock().unwrap();
        let pty = nix::pty::openpty(&size, None).unwrap();
        // No other program may keep it open.
        fcntl(&pty.master, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).unwrap();
        drop(opening);
        fcntl(&pty.master, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();

        let (mut errors, writer) = std::io::pipe().unwrap();
        let mut command = work.program("/bin/sh");
        command
            .args(["-c", &script, "shell", env!("CARGO_BIN_EXE_bssh"), "-F"])
            .arg(work.root.join("ssh_config"))
            .args(args)
            .stdin(pty.slave.try_clone().unwrap())
            .stdout(pty.slave)
            .stderr(writer);
        // SAFETY: all calls are async-signal-safe, and stdin is the terminal.
        unsafe {
            command.pre_exec(|| {
                nix::unistd::setsid()?;
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                signal(Signal::SIGTERM, SigHandler::SigDfl)?;
                Ok(())
            });
        }
        let shell = command.spawn().unwrap();
        // It holds the other end of the terminal and of the pipe.
        drop(command);

        let mut client = String::new();
        while !client.ends_with('\n') {
            let mut byte = [0];
            errors.read_exact(&mut byte).unwrap();
            client.push(byte[0].into());
        }
        let read_all = move || {
            let _ = std::io::copy(&mut errors, &mut std::io::sink());
        };
        Self {
            description: args.join(" "),
            shell,
            client: Pid::from_raw(client.trim().parse().unwrap()),
            terminal: Some(pty.master.into()),
            screen: String::new(),
            errors: tokio::task::spawn_blocking(read_all),
        }
    }

    fn read(&mut self) {
        let mut buffer = [0; 4096];
        while let Some(terminal) = &mut self.terminal
            && let Ok(count @ 1..) = terminal.read(&mut buffer)
        {
            // Enough to look for a text, however much comes.
            if self.screen.len() < 1 << 20 {
                self.screen
                    .push_str(&String::from_utf8_lossy(&buffer[..count]));
            }
        }
    }

    async fn wait_for(&mut self, text: &str) {
        let start = Instant::now();
        while !self.screen.contains(text) {
            assert!(
                start.elapsed() < LIMIT && !self.errors.is_finished(),
                "{} did not print {text:?}: {}",
                self.description,
                self.screen
            );
            pause(10).await;
            self.read();
        }
    }

    fn resize(&self, rows: u16, columns: u16) {
        let size = libc::winsize {
            ws_row: rows,
            ws_col: columns,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let terminal = self.terminal.as_ref().unwrap().as_raw_fd();
        // SAFETY: the call reads `size`.
        assert_eq!(unsafe { libc::ioctl(terminal, libc::TIOCSWINSZ, &size) }, 0);
    }

    fn type_keys(&mut self, keys: &[u8]) {
        self.terminal.as_mut().unwrap().write_all(keys).unwrap();
    }

    /// Take the terminal away and wait until the client has ended.
    async fn end(mut self, how: End) {
        self.take_away(how).await;
        self.wait_for_end(&format!("goes on without its terminal ({how:?})"))
            .await;
    }

    async fn take_away(&mut self, how: End) {
        match how {
            End::Closed => self.terminal = None,
            End::LeaderKilled => {
                self.shell.kill().unwrap();
                // On macOS, it only ends when its output is read.
                while self.shell.try_wait().unwrap().is_none() {
                    self.read();
                    pause(5).await;
                }
                // Elsewhere the terminal stays until its program closes it, which
                // happens now.
                if !cfg!(target_os = "macos") {
                    self.terminal = None;
                }
            }
        }
    }

    async fn wait_for_end(&mut self, problem: &str) {
        let start = Instant::now();
        while !self.errors.is_finished() {
            assert!(start.elapsed() < LIMIT, "{} {problem}", self.description);
            pause(20).await;
            self.read();
        }
    }
}

/// Also after Alt+[, which sends the start of a sequence. The TUI used to wait for the
/// rest, and took no output meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn the_tui_is_drawn_again_when_the_size_changes() {
    for keys in ["", "\x1b["] {
        let (work, logs) = two_hosts(TestServer::default()).await;
        let mut client = OnTerminal::start(&work, &["-H", "a,b", GO_ON]);
        client.wait_for(TUI).await;
        wait_until(has_received(&logs, GO_ON, 2)).await;
        client.type_keys(keys.as_bytes());
        // More than once, as new output or a log entry is drawn as well.
        for _ in 0..2 {
            for (rows, columns, text) in [(8, 30, "small!"), (24, 100, "Cluster")] {
                pause(300).await;
                client.read();
                client.screen.clear();
                client.resize(rows, columns);
                client.wait_for(text).await;
            }
        }
        // The first one may still belong to the sequence on a busy machine.
        client.type_keys(b"qq");
        client.wait_for_end("does not take the key").await;
    }
}

/// The next run could not use the path otherwise. SIGHUP, which also removes it, does
/// not arrive.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_terminal_leaves_no_socket_of_a_forwarding() {
    let clients = ENDS.into_iter().map(|how| async move {
        let (work, logs) = two_hosts(TestServer::default()).await;
        let socket = work.root.join("s");
        let forward = format!("{}:127.0.0.1:1", socket.display());
        let mut client = OnTerminal::start(&work, &["-H", "a,b", "-L", &forward, GO_ON]);
        client.wait_for(TUI).await;
        wait_until(|| socket.exists()).await;
        wait_until(has_received(&logs, GO_ON, 1)).await;
        client.end(how).await;
        assert!(!socket.exists(), "{how:?}");
    });
    futures::future::join_all(clients).await;
}

/// Something may have been pasted, and each key takes a while. Alt+[ and Alt+O send the
/// start of a sequence, to which Ctrl+C does not belong.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_ends_the_tui_also_behind_other_keys() {
    let pasted = "x".repeat(900);
    for keys in [&pasted, "\x1b[", "\x1bO"] {
        let (work, logs) = two_hosts(TestServer::default()).await;
        let mut client = OnTerminal::start(&work, &["-H", "a,b", GO_ON]);
        client.wait_for(TUI).await;
        wait_until(has_received(&logs, GO_ON, 2)).await;
        client.type_keys(format!("{keys}\x03").as_bytes());
        let start = Instant::now();
        client.wait_for_end("does not take the key").await;
        // A pause after each key would take 45 seconds.
        assert!(start.elapsed() < LIMIT / 2, "{:?}", start.elapsed());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_tui_ends_with_its_terminal() {
    let mut runs = Vec::new();
    for how in ENDS {
        // The second one is the start of a longer sequence, as Alt+[ sends it.
        for keys in ["", "\x1b[", "\x1bO"] {
            for command in [GO_ON, "true"] {
                runs.push(tokio::spawn(async move {
                    let (work, logs) = two_hosts(TestServer::default()).await;
                    let mut client = OnTerminal::start(&work, &["-H", "a,b", command]);
                    client.wait_for(TUI).await;
                    wait_until(has_received(&logs, command, 2)).await;
                    client.type_keys(keys.as_bytes());
                    // More than one look at the keyboard.
                    pause(700).await;
                    client.end(how).await;
                }));
            }
        }
    }
    for run in runs {
        run.await.unwrap();
    }
}

/// The TUI is not on the screen then, and the other host goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_question_beside_the_tui_ends_with_its_terminal() {
    for how in ENDS {
        let (work, logs) = two_hosts(TestServer::default()).await;
        let ssh_config = std::fs::read_to_string(work.root.join("ssh_config")).unwrap();
        let checks =
            "Host a\n    StrictHostKeyChecking no\nHost b\n    StrictHostKeyChecking ask\n";
        work.write_private("ssh_config", &format!("{checks}{ssh_config}"));
        let mut client = OnTerminal::start(&work, &["-H", "a,b", GO_ON]);
        client.wait_for("yes/no").await;
        wait_until(has_received(&logs, GO_ON, 1)).await;
        client.end(how).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_ends_with_its_terminal() {
    for how in ENDS {
        let (work, _logs) = two_hosts(TestServer::default()).await;
        let mut client = OnTerminal::start(&work, &["-tt", "a", GO_ON]);
        client.wait_for("out").await;
        client.end(how).await;
    }
}

/// The remote program has a terminal then, but the client finds none anymore.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_does_not_start_without_its_terminal() {
    for how in ENDS {
        let server = TestServer {
            busy_with: "wait",
            ..Default::default()
        };
        let (work, _logs) = two_hosts(server).await;
        let (login, start) = (work.root.join("login"), work.root.join("start"));
        let command = format!(
            "LocalCommand=touch {}; while [ ! -e {} ]; do sleep 0.1; done",
            login.display(),
            start.display()
        );
        let options = ["-o", "PermitLocalCommand=yes", "-o", &command];
        let args = [&options[..], &["-tt", "a", "wait"]].concat();
        let mut client = OnTerminal::start(&work, &args);
        wait_until(Box::new(move || login.exists())).await;
        client.take_away(how).await;
        std::fs::write(start, "").unwrap();
        client
            .wait_for_end(&format!("goes on without its terminal ({how:?})"))
            .await;
    }
}

/// poll(2) does not tell the end of `/dev/tty` on macOS.
#[tokio::test(flavor = "multi_thread")]
async fn it_does_not_matter_how_the_terminal_was_opened() {
    let mut runs = Vec::new();
    for how in ENDS {
        for redirections in ["</dev/tty >/dev/tty", "</dev/null", "</dev/null >/dev/tty"] {
            for (args, shown) in [
                (&["-H", "a,b", GO_ON][..], TUI),
                (&["-tt", "a", GO_ON], "out"),
            ] {
                // Without input from the terminal, `-tt` does not need it.
                if args[0] == "-tt" && redirections.contains("null") {
                    continue;
                }
                runs.push(tokio::spawn(async move {
                    let (work, logs) = two_hosts(TestServer::default()).await;
                    let mut client = OnTerminal::start_with(&work, args, redirections);
                    client.wait_for(shown).await;
                    wait_until(has_received(&logs, GO_ON, 1)).await;
                    pause(700).await;
                    client.end(how).await;
                }));
            }
        }
    }
    for run in runs {
        run.await.unwrap();
    }
}

/// As with a pipe that nobody reads anymore.
#[tokio::test(flavor = "multi_thread")]
async fn output_for_a_closed_terminal_ends_the_run() {
    for how in ENDS {
        for args in [&["a", "flood"][..], &["-H", "a,b", "--stream", "flood"]] {
            let server = TestServer {
                busy_with: "flood",
                ..Default::default()
            };
            let (work, _logs) = two_hosts(server).await;
            let mut client = OnTerminal::start(&work, args);
            client.wait_for("xxx").await;
            client.end(how).await;
        }
    }
}
