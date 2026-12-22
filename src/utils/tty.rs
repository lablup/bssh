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

//! Yes/no confirmation on the controlling terminal.

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

const POLL_INTERVAL: Duration = Duration::from_millis(50);
const MAX_ANSWER_BYTES: usize = 1024;

/// Run `operation` on a blocking thread and hold `guard` until it returns.
///
/// Dropping the returned future does not stop the thread. If the caller held the
/// guard instead, the next prompt could start while this one still reads the
/// terminal, and each could receive the answer meant for the other.
pub(crate) async fn blocking_with_guard<G, T>(
    guard: G,
    operation: impl FnOnce() -> T + Send + 'static,
) -> Result<T, tokio::task::JoinError>
where
    G: Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let _guard = guard;
        operation()
    })
    .await
}

/// Print `prompt` on `/dev/tty` and wait up to `timeout` for a line.
///
/// Only `y` or `yes` returns `true`; any other answer, end of file, and a
/// timeout return `false`. Without a controlling terminal this is an error.
/// The call blocks its thread.
pub(crate) fn confirm_on_tty(prompt: &str, timeout: Duration) -> Result<bool> {
    // poll(2) reports POLLNVAL for /dev/tty on macOS, so the wait uses
    // nonblocking reads. O_NONBLOCK stays private to this open.
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open("/dev/tty")
        .context("confirmation requires /dev/tty")?;
    // Input typed before the question was shown must not answer it.
    let _ = nix::sys::termios::tcflush(&tty, nix::sys::termios::FlushArg::TCIFLUSH);
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;

    match read_line_until(&mut tty, Instant::now() + timeout)? {
        Some(answer) => Ok(is_affirmative(&answer)),
        None => {
            let _ = tty.write_all(b"\n");
            Ok(false)
        }
    }
}

/// Read one line, or `None` when the deadline passes first.
fn read_line_until(tty: &mut File, deadline: Instant) -> Result<Option<Vec<u8>>> {
    let mut answer = Vec::new();
    let mut buffer = [0u8; 256];
    loop {
        match tty.read(&mut buffer) {
            Ok(0) => return Ok(Some(answer)),
            Ok(count) => {
                answer.extend_from_slice(&buffer[..count]);
                // Enter is a carriage return while a session holds the terminal
                // in raw mode, as it may for `ControlMaster ask`.
                if answer.iter().any(|byte| matches!(byte, b'\n' | b'\r'))
                    || answer.len() > MAX_ANSWER_BYTES
                {
                    return Ok(Some(answer));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error).context("could not read /dev/tty"),
        }
    }
}

fn is_affirmative(answer: &[u8]) -> bool {
    let answer = answer.trim_ascii();
    answer.eq_ignore_ascii_case(b"y") || answer.eq_ignore_ascii_case(b"yes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_y_and_yes_are_affirmative() {
        for answer in ["y\n", "Y\n", "yes\r\n", " YES \n"] {
            assert!(is_affirmative(answer.as_bytes()), "{answer:?}");
        }
        for answer in ["", "\n", "n\n", "no\n", "yep\n", "y y\n", "yes\nno\n"] {
            assert!(!is_affirmative(answer.as_bytes()), "{answer:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_abandoned_prompt_keeps_its_turn_until_it_ends() {
        let turn = std::sync::Arc::new(tokio::sync::Mutex::new(()));
        let guard = std::sync::Arc::clone(&turn).lock_owned().await;
        let (started, has_started) = tokio::sync::oneshot::channel();
        let (finish, may_finish) = std::sync::mpsc::channel::<()>();
        let prompt = tokio::spawn(blocking_with_guard(guard, move || {
            started.send(()).unwrap();
            let _ = may_finish.recv();
        }));
        has_started.await.unwrap();
        prompt.abort();
        assert!(prompt.await.unwrap_err().is_cancelled());
        assert!(turn.try_lock().is_err());

        finish.send(()).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), turn.lock()).await;
        assert!(next.is_ok());
    }

    #[test]
    fn terminal_answers_and_timeouts_are_read_without_poll() {
        let pty = nix::pty::openpty(None, None).unwrap();
        nix::fcntl::fcntl(
            &pty.slave,
            nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
        )
        .unwrap();
        let mut terminal = File::from(pty.master);
        let mut tty = File::from(pty.slave);

        let deadline = Instant::now() + Duration::from_millis(100);
        assert_eq!(read_line_until(&mut tty, deadline).unwrap(), None);

        terminal.write_all(b"yes\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            read_line_until(&mut tty, deadline).unwrap().as_deref(),
            Some(&b"yes\n"[..])
        );

        let mut raw = nix::sys::termios::tcgetattr(&tty).unwrap();
        nix::sys::termios::cfmakeraw(&mut raw);
        nix::sys::termios::tcsetattr(&tty, nix::sys::termios::SetArg::TCSANOW, &raw).unwrap();
        terminal.write_all(b"y\r").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let answer = read_line_until(&mut tty, deadline).unwrap();
        assert!(answer.is_some_and(|answer| is_affirmative(&answer)));
    }
}
