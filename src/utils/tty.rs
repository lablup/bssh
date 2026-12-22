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

//! Questions on the controlling terminal.

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use nix::sys::signal::{Signal, raise};
use nix::sys::termios;
use zeroize::Zeroizing;

use mode::{AnswerMode, SignalWatch};

mod mode;

const POLL_INTERVAL: Duration = Duration::from_millis(50);
/// Shorter in tests, because macOS does not accept longer lines from a terminal.
const MAX_ANSWER_BYTES: usize = if cfg!(test) { 300 } else { 1024 };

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
    let mut tty = open_tty().context("confirmation requires /dev/tty")?;
    // Input typed before the question was shown must not answer it.
    let _ = termios::tcflush(&tty, termios::FlushArg::TCIFLUSH);
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;

    let deadline = Instant::now() + timeout;
    match read_line_until(&mut tty, &|| Instant::now() >= deadline)
        .context("could not read /dev/tty")?
    {
        Some(answer) => Ok(is_affirmative(&answer)),
        None => {
            let _ = tty.write_all(b"\n");
            Ok(false)
        }
    }
}

/// Print `prompt` on `/dev/tty` and read the line typed in reply, without its
/// line ending. The reply is only visible while it is typed if `echo` is set.
///
/// Fails with [`io::ErrorKind::TimedOut`] after `timeout`, and within
/// [`POLL_INTERVAL`] after `cancelled` is set. End of file is an empty reply,
/// as for OpenSSH. The call blocks its thread.
///
/// A signal that would end the process does so once the terminal is restored.
/// If the process handles the signal instead, the prompt fails with
/// [`io::ErrorKind::Interrupted`]. After a suspension the question is repeated.
pub(crate) fn read_answer(
    prompt: &str,
    echo: bool,
    timeout: Duration,
    cancelled: &AtomicBool,
) -> io::Result<Zeroizing<String>> {
    read_answer_from(open_tty()?, prompt, echo, timeout, cancelled)
}

/// The terminal mode and the signal actions belong to the whole process.
fn prompt_turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

fn read_answer_from(
    mut tty: File,
    prompt: &str,
    echo: bool,
    timeout: Duration,
    cancelled: &AtomicBool,
) -> io::Result<Zeroizing<String>> {
    let _turn = prompt_turn();
    loop {
        wait_for_foreground(&tty, timeout, cancelled)?;
        let deadline = Instant::now() + timeout;
        let watch = SignalWatch::install();
        let answer = ask_once(&mut tty, prompt, echo, &|| {
            watch.has_caught() || cancelled.load(Ordering::Relaxed) || Instant::now() >= deadline
        });
        let caught = watch.release();
        if caught.is_empty() {
            return answer;
        }
        for caught in &caught {
            if caught.raise {
                raise(caught.signal)?;
            }
        }
        if caught.iter().any(|caught| caught.signal != Signal::SIGTSTP) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "the prompt was interrupted",
            ));
        }
    }
}

/// Stop the process while it runs in the background, as reading the terminal
/// would. Its mode then belongs to the shell and must not be saved or changed.
fn wait_for_foreground(tty: &File, timeout: Duration, cancelled: &AtomicBool) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    // Without a foreground group this is not the controlling terminal.
    while nix::unistd::tcgetpgrp(tty).is_ok_and(|group| group != nix::unistd::getpgrp()) {
        if cancelled.load(Ordering::Relaxed) || Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // Has no effect if no shell is left to resume the process.
        raise(Signal::SIGTTOU)?;
        std::thread::sleep(POLL_INTERVAL);
    }
    Ok(())
}

fn ask_once(
    tty: &mut File,
    prompt: &str,
    echo: bool,
    is_over: &impl Fn() -> bool,
) -> io::Result<Zeroizing<String>> {
    let mut mode = AnswerMode::enter(tty, echo)?;
    write_until(tty, prompt.as_bytes(), is_over)?;
    let Some(line) = read_line_until(tty, is_over)? else {
        let _ = tty.write_all(b"\n");
        return Err(io::ErrorKind::TimedOut.into());
    };
    let end = line
        .iter()
        .position(|byte| matches!(byte, b'\n' | b'\r'))
        .unwrap_or(line.len());
    if end > MAX_ANSWER_BYTES {
        // The unread rest is part of a secret. As the prompt does not count as
        // answered, it is discarded and cannot reach the shell.
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the typed answer is too long",
        ));
    }
    mode.answered = true;
    let answer = std::str::from_utf8(&line[..end]).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the typed answer is not valid UTF-8",
        )
    })?;
    Ok(Zeroizing::new(answer.to_owned()))
}

/// poll(2) reports POLLNVAL for /dev/tty on macOS, so waits use nonblocking
/// reads. O_NONBLOCK stays private to this open.
fn open_tty() -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open("/dev/tty")
}

/// Write all of `text` to a nonblocking terminal, which may be full.
fn write_until(tty: &mut File, mut text: &[u8], is_over: &impl Fn() -> bool) -> io::Result<()> {
    while !text.is_empty() {
        match tty.write(text) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => text = &text[count..],
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if is_over() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Read one line, or `None` when `is_over` holds first.
fn read_line_until(
    tty: &mut File,
    is_over: &impl Fn() -> bool,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut buffer = Zeroizing::new([0u8; 256]);
    // Allocated in full, because growing would leave unwiped copies behind.
    let mut answer = Zeroizing::new(Vec::with_capacity(MAX_ANSWER_BYTES + buffer.len()));
    loop {
        match tty.read(&mut buffer[..]) {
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
                if is_over() {
                    return Ok(None);
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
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
    use nix::sys::termios::{LocalFlags, SetArg};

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
        assert!(
            read_line_until(&mut tty, &|| Instant::now() >= deadline)
                .unwrap()
                .is_none()
        );

        terminal.write_all(b"yes\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let answer = read_line_until(&mut tty, &|| Instant::now() >= deadline).unwrap();
        assert_eq!(answer.unwrap().as_slice(), b"yes\n");

        let mut raw = nix::sys::termios::tcgetattr(&tty).unwrap();
        nix::sys::termios::cfmakeraw(&mut raw);
        nix::sys::termios::tcsetattr(&tty, nix::sys::termios::SetArg::TCSANOW, &raw).unwrap();
        terminal.write_all(b"y\r").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let answer = read_line_until(&mut tty, &|| Instant::now() >= deadline).unwrap();
        assert!(answer.is_some_and(|answer| is_affirmative(&answer)));
    }

    /// A terminal whose user types `input` once the prompt is visible. Returns
    /// the result, what the terminal showed, and whether its mode was restored.
    /// A refused or accepted answer must leave nothing to read.
    fn answer(
        input: &'static [u8],
        echo: bool,
        timeout: Duration,
        cancelled: &AtomicBool,
    ) -> (io::Result<Zeroizing<String>>, String, bool) {
        let pty = nix::pty::openpty(None, None).unwrap();
        nix::fcntl::fcntl(
            &pty.slave,
            nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
        )
        .unwrap();
        let slave = File::from(pty.slave);
        // Prompts also have to work while the terminal is in raw mode.
        let mut raw = termios::tcgetattr(&slave).unwrap();
        termios::cfmakeraw(&mut raw);
        termios::tcsetattr(&slave, SetArg::TCSANOW, &raw).unwrap();
        let before = termios::tcgetattr(&slave).unwrap();

        let mut terminal = File::from(pty.master);
        let user = std::thread::spawn(move || {
            let mut shown = Vec::new();
            let mut byte = [0; 1];
            while !shown.ends_with(b"Code: ") {
                terminal.read_exact(&mut byte).unwrap();
                shown.push(byte[0]);
            }
            terminal.write_all(input).unwrap();
            // The end of the answer is echoed as a line break in every case.
            while !shown.ends_with(b"\n") {
                terminal.read_exact(&mut byte).unwrap();
                shown.push(byte[0]);
            }
            (terminal, String::from_utf8(shown).unwrap())
        });
        let result = read_answer_from(
            slave.try_clone().unwrap(),
            "Code: ",
            echo,
            timeout,
            cancelled,
        );
        let (_terminal, shown) = user.join().unwrap();
        // After a timeout the user may still have been typing.
        if !matches!(&result, Err(error) if error.kind() == io::ErrorKind::TimedOut) {
            let unread = (&slave).read(&mut [0; 16]);
            assert_eq!(unread.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        }
        let after = termios::tcgetattr(&slave).unwrap();
        // The kernel sets PENDIN itself when it returns to line input.
        let restored = (after.local_flags - LocalFlags::PENDIN)
            == (before.local_flags - LocalFlags::PENDIN)
            && after.input_flags == before.input_flags;
        (result, shown, restored)
    }

    #[test]
    fn answers_are_echoed_only_on_request_and_the_mode_is_restored() {
        let waiting = AtomicBool::new(false);
        for (echo, input, expected) in [
            (false, &b"s3cret\r"[..], "s3cret"),
            (true, b"123 456\n", "123 456"),
            (false, b"\n", ""),
        ] {
            let (result, shown, restored) = answer(input, echo, Duration::from_secs(10), &waiting);
            assert_eq!(result.unwrap().as_str(), expected, "{input:?}");
            let visible = !expected.is_empty() && shown.contains(expected);
            assert_eq!(visible, echo, "{shown:?}");
            assert!(restored, "{input:?}");
        }
    }

    #[test]
    fn unanswered_and_cancelled_prompts_end_and_restore_the_mode() {
        for (timeout, cancel) in [(100, false), (60_000, true)] {
            let started = Instant::now();
            let cancelled = AtomicBool::new(cancel);
            let (result, shown, restored) =
                answer(b"half", false, Duration::from_millis(timeout), &cancelled);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert!(!shown.contains("half"), "{shown:?}");
            assert!(restored);
            assert!(started.elapsed() < Duration::from_secs(10));
        }
    }

    /// [`answer`] checks that the rest of the line does not reach the shell.
    #[test]
    fn an_answer_that_is_too_long_is_refused() {
        static LINE: [u8; 2 * MAX_ANSWER_BYTES + 1] = {
            let mut line = [b'x'; 2 * MAX_ANSWER_BYTES + 1];
            line[2 * MAX_ANSWER_BYTES] = b'\n';
            line
        };
        let waiting = AtomicBool::new(false);
        let (result, _, restored) = answer(&LINE, false, Duration::from_secs(10), &waiting);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(restored);
    }

    /// Ctrl+S stops the output. Waiting for it would also hold back the signals
    /// that should end the process.
    #[test]
    fn a_prompt_ends_while_the_output_is_stopped() {
        let pty = nix::pty::openpty(None, None).unwrap();
        nix::fcntl::fcntl(
            &pty.slave,
            nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
        )
        .unwrap();
        let slave = File::from(pty.slave);
        termios::tcflow(&slave, termios::FlowArg::TCOOFF).unwrap();
        let (ended, has_ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let cancelled = AtomicBool::new(false);
            let timeout = Duration::from_millis(100);
            let result = read_answer_from(slave, "Code: ", false, timeout, &cancelled);
            let _ = ended.send(result.map(|_| ()));
        });
        let result = has_ended.recv_timeout(Duration::from_secs(10));
        // Lets a prompt that did hang go on, for the sake of the other tests.
        drop(pty.master);
        assert_eq!(
            result.expect("the prompt hung").unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn invalid_utf8_is_refused_without_repeating_it() {
        let waiting = AtomicBool::new(false);
        let (result, _, restored) = answer(b"pw\xff\n", false, Duration::from_secs(10), &waiting);
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!error.to_string().contains("pw"));
        assert!(restored);
    }
}
