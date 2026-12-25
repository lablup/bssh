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

//! The password asked for before any connection has no time limit. These tests
//! run the real binary on a pseudo-terminal where no answer can ever arrive, and
//! expect it to fail instead of waiting or spinning.
//!
//! Every client runs with a temporary `HOME` and no inherited environment, and
//! none of them connects anywhere.

#![cfg(unix)]

use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use nix::fcntl::{FcntlArg, FdFlag, fcntl};
use nix::sys::signal::{SigHandler, Signal, signal};
use nix::unistd::Pid;
use tempfile::TempDir;

const PROMPT: &str = "Enter SSH password (used for all hosts): ";
/// Generous for a loaded machine; a prompt that waits would never end.
const LIMIT: Duration = Duration::from_secs(20);

/// A terminal inherited by the client of another test would stay open when its
/// own test closes it.
fn one_at_a_time() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A process on its own pseudo-terminal. Dropping it kills the process.
struct OnTerminal {
    child: Child,
    master: Option<File>,
    /// On macOS, the last output of any program is lost now and then if nobody
    /// else has its terminal open.
    _slave: OwnedFd,
    home: TempDir,
}

impl Drop for OnTerminal {
    fn drop(&mut self) {
        // A client behind a shell outlives it. The shell writes its ID to this
        // file and removes the file once the client is gone.
        if let Ok(pid) = std::fs::read_to_string(self.home.path().join("pid"))
            && let Ok(pid) = pid.trim().parse()
        {
            let _ = nix::sys::signal::kill(Pid::from_raw(pid), Signal::SIGKILL);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Run `program` in a new session on a new terminal, with the environment of a
/// client and with the signals in `ignored` ignored.
fn spawn(
    program: &str,
    args: &[&str],
    stderr_is_piped: bool,
    ignored: &'static [Signal],
) -> OnTerminal {
    let home = TempDir::new().unwrap();
    let pty = nix::pty::openpty(None, None).unwrap();
    fcntl(&pty.master, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).unwrap();
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("HOME", home.path())
        .env("BSSH_TEST_SYSTEM_KNOWN_HOSTS", "/nonexistent/known_hosts")
        .env("PATH", "/usr/bin:/bin")
        .current_dir(home.path())
        .args(args)
        .stdin(pty.slave.try_clone().unwrap())
        .stdout(pty.slave.try_clone().unwrap());
    if stderr_is_piped {
        command.stderr(Stdio::piped());
    } else {
        command.stderr(pty.slave.try_clone().unwrap());
    }
    let terminal = pty.slave.as_raw_fd();
    // SAFETY: these calls are async-signal-safe.
    unsafe {
        command.pre_exec(move || {
            nix::unistd::setsid()?;
            if libc::ioctl(terminal, libc::TIOCSCTTY as _, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            for number in ignored {
                signal(*number, SigHandler::SigIgn)?;
            }
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    OnTerminal {
        child,
        master: Some(File::from(pty.master)),
        _slave: pty.slave,
        home,
    }
}

const CLIENT_ARGS: [&str; 5] = ["-F", "/dev/null", "--password", "tester@127.0.0.1", "true"];

/// Read the terminal on a thread until it closes.
fn transcript(terminal: &OnTerminal) -> mpsc::Receiver<Vec<u8>> {
    let mut master = terminal.master.as_ref().unwrap().try_clone().unwrap();
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buffer = [0; 1024];
        while let Ok(count @ 1..) = master.read(&mut buffer) {
            if send.send(buffer[..count].to_vec()).is_err() {
                break;
            }
        }
    });
    receive
}

/// Collect output until `marker` appears.
fn read_until(output: &mpsc::Receiver<Vec<u8>>, marker: &str) -> String {
    let deadline = Instant::now() + LIMIT;
    let mut shown = String::new();
    while !shown.contains(marker) {
        let left = deadline.saturating_duration_since(Instant::now());
        match output.recv_timeout(left) {
            Ok(bytes) => shown.push_str(&String::from_utf8_lossy(&bytes)),
            Err(error) => panic!("no {marker:?} ({error}): {shown:?}"),
        }
    }
    shown
}

/// Run the client as a background job from a shell. `launch` starts `"$@"` and
/// prints its process ID as `pid=N.`. The shell kills the client if it still
/// runs after ten seconds, so that nothing is left behind.
fn run_in_background(launch: &str) -> String {
    let script = format!(
        r#"# A zombie has ended, too. Not every init process waits for them. If the
# shell does so before grep, there is no file, and only the last kill tells.
runs() {{
    kill -0 "$pid" 2>/dev/null && ! grep -qs ') [ZX] ' "/proc/$pid/stat" &&
        kill -0 "$pid" 2>/dev/null
}}
{launch}
pid=$(cat pid)
for _ in $(seq 100); do runs || break; sleep 0.1; done
if runs; then kill -9 "$pid"; echo left-running; fi
rm pid
echo done."#
    );
    let mut args = vec!["--noprofile", "--norc", "-c", script.as_str(), "shell"];
    args.push(env!("CARGO_BIN_EXE_bssh"));
    args.extend(CLIENT_ARGS);
    let shell = spawn("/bin/bash", &args, false, &[]);
    let output = transcript(&shell);
    read_until(&output, "done.")
}

/// No shell is left that could bring the client to the foreground, so the stop
/// signal for it is discarded.
#[test]
fn an_orphaned_background_client_does_not_wait() {
    let _turn = one_at_a_time();
    // The inner shell puts the job in a process group of its own and exits.
    let output = run_in_background(
        r#"/bin/bash -c 'set -m; (sleep 0.5; exec "$@") & echo $! > pid' inner "$@""#,
    );
    assert!(!output.contains("left-running"), "{output}");
    assert!(output.contains("Failed to read password"), "{output}");
}

#[test]
fn a_background_client_that_ignores_stop_signals_does_not_wait() {
    let _turn = one_at_a_time();
    let output = run_in_background(r#"set -m; (trap '' TTIN TTOU; exec "$@") & echo $! > pid"#);
    assert!(!output.contains("left-running"), "{output}");
    assert!(output.contains("Failed to read password"), "{output}");
}

#[test]
fn closing_the_terminal_ends_a_client_that_ignores_hangups() {
    let _turn = one_at_a_time();
    let mut client = spawn(
        env!("CARGO_BIN_EXE_bssh"),
        &CLIENT_ARGS,
        true,
        &[Signal::SIGHUP],
    );
    // The reading thread holds the terminal open, so read it here.
    let mut master = client.master.take().unwrap();
    nix::fcntl::fcntl(&master, FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK)).unwrap();
    let deadline = Instant::now() + LIMIT;
    let mut shown = Vec::new();
    while !String::from_utf8_lossy(&shown).contains(PROMPT) {
        assert!(Instant::now() < deadline, "no prompt: {shown:?}");
        let mut buffer = [0; 256];
        match master.read(&mut buffer) {
            Ok(count) => shown.extend_from_slice(&buffer[..count]),
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    drop(master);

    let status = loop {
        if let Some(status) = client.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "the client still waits");
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut errors = String::new();
    let mut stderr = client.child.stderr.take().unwrap();
    stderr.read_to_string(&mut errors).unwrap();
    assert_eq!(status.code(), Some(1), "{status}: {errors}");
}

/// The prompt looks for its answer twenty times a second, which must stay cheap.
#[test]
fn a_waiting_prompt_uses_next_to_no_processor_time() {
    let _turn = one_at_a_time();
    let mut client = spawn(env!("CARGO_BIN_EXE_bssh"), &CLIENT_ARGS, false, &[]);
    let output = transcript(&client);
    read_until(&output, PROMPT);
    std::thread::sleep(Duration::from_secs(5));
    assert!(client.child.try_wait().unwrap().is_none(), "no time limit");

    let pid = client.child.id() as libc::pid_t;
    let mut status = 0;
    // SAFETY: `usage` is plain data that wait4 fills, and `pid` is a child of
    // this process that has not been waited for.
    let usage = unsafe {
        libc::kill(pid, libc::SIGKILL);
        let mut usage: libc::rusage = std::mem::zeroed();
        assert_eq!(libc::wait4(pid, &mut status, 0, &mut usage), pid);
        usage
    };
    let seconds = |time: libc::timeval| time.tv_sec as f64 + time.tv_usec as f64 / 1e6;
    let used = seconds(usage.ru_utime) + seconds(usage.ru_stime);
    // Starting up is included; a loop without pauses would take five seconds.
    assert!(used < 1.0, "{used} seconds of processor time");
}
