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

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::signal::{Signal, raise};
use nix::sys::termios;
use zeroize::Zeroizing;

use super::diagnostics::HeldFromTerminal;
use mode::AnswerMode;
pub(super) use mode::WATCHED;
pub(crate) use mode::{ENDING, SignalWatch};
use session::InputPause;

mod mode;
pub(crate) mod regular_mode;
pub(crate) mod session;

pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(50);
/// Shorter in tests, because macOS does not accept longer lines from a terminal.
pub(super) const MAX_ANSWER_BYTES: usize = if cfg!(test) { 300 } else { 1024 };

/// What poll(2) says about input of `file` within `timeout`.
pub(crate) fn events(file: BorrowedFd<'_>, timeout: Duration) -> PollFlags {
    let mut request = [PollFd::new(file, PollFlags::POLLIN)];
    let timeout = PollTimeout::try_from(timeout).unwrap_or(PollTimeout::MAX);
    let events = poll(&mut request, timeout)
        .ok()
        .and_then(|_| request[0].revents());
    events.unwrap_or(PollFlags::empty())
}

/// Whether `file` was a terminal that is closed now, or that macOS has taken away
/// because the program has ended that it was made for. Nobody may send SIGHUP then,
/// or it may be ignored.
pub(crate) fn is_gone(file: impl AsFd) -> bool {
    use std::io::IsTerminal as _;

    let file = file.as_fd();
    let events = events(file, Duration::ZERO);
    let mode = nix::sys::stat::fstat(file).map(|status| status.st_mode & libc::S_IFMT);
    if events.contains(PollFlags::POLLNVAL) {
        // macOS always reports this for `/dev/tty` and `/dev/null`, and for a terminal
        // that was taken away, which has no status either.
        return mode.is_err() || file.is_terminal() && !has_dev_tty();
    }
    // The end of a pipe is none of a terminal.
    mode == Ok(libc::S_IFCHR) && events.intersects(PollFlags::POLLHUP | PollFlags::POLLERR)
}

/// Whether `/dev/tty` still takes output, of which this writes none.
fn has_dev_tty() -> bool {
    let result = open_tty().and_then(|mut tty| tty.write(&[]));
    let code = result.err().and_then(|error| error.raw_os_error());
    !matches!(code, Some(libc::EIO | libc::ENXIO))
}

/// Holds back the signals that would end this process, so that another one can
/// end first. Without [`Self::take_effect`], what arrives has no effect. What was
/// ignored stays ignored. Nothing may ask a question meanwhile.
pub struct HeldSignals(SignalWatch);

impl HeldSignals {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(SignalWatch::install(&ENDING))
    }

    /// Returns when a signal has arrived.
    pub async fn arrived(&self) -> Signal {
        loop {
            if let Some(signal) = self.0.caught().next() {
                return signal;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    /// What has arrived does now what it would have done before.
    pub fn take_effect(self) -> io::Result<()> {
        self.0.release_and_raise().map(drop)
    }
}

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

/// Print `prompt` on `tty` and wait up to `timeout` for a line.
///
/// Only `y` or `yes` returns `true`; any other answer, end of file, and a
/// timeout return `false`, as does `cancelled`. The call blocks its thread.
pub(super) fn confirm(
    mut tty: File,
    prompt: &str,
    timeout: Duration,
    cancelled: &AtomicBool,
) -> io::Result<bool> {
    let Some(_turn) = prompt_turn(&|| cancelled.load(Ordering::Relaxed)) else {
        return Ok(false);
    };
    let _pause = InputPause::new();
    let _log = HeldFromTerminal::hold_log();
    // A session shows nothing that is typed, and its output may be anywhere in
    // a line.
    let mut mode = None;
    if session::is_active() {
        mode = Some(AnswerMode::enter(&tty, true)?);
        tty.write_all(b"\n")?;
    }
    // Input typed before the question was shown must not answer it.
    let _ = termios::tcflush(&tty, termios::FlushArg::TCIFLUSH);
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;

    let deadline = Some(Instant::now() + timeout);
    let is_over = || cancelled.load(Ordering::Relaxed) || is_past(deadline);
    if let Some(answer) = read_line_until(&mut tty, &is_over)? {
        if let Some(mode) = &mut mode {
            mode.answered = true;
        }
        return Ok(is_affirmative(&answer));
    }
    let _ = tty.write_all(b"\n");
    Ok(false)
}

/// The right to ask. The terminal mode and the signal actions belong to the whole
/// process.
pub(super) struct Turn(&'static Line);

/// Those who want to ask, in the order in which they came. The first one has its turn.
struct Line {
    waiting: Mutex<Waiting>,
    moved: Condvar,
}

struct Waiting {
    numbers: VecDeque<u64>,
    next: u64,
}

impl Line {
    const fn new() -> Self {
        let waiting = Waiting {
            numbers: VecDeque::new(),
            next: 0,
        };
        Self {
            waiting: Mutex::new(waiting),
            moved: Condvar::new(),
        }
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn turn(&'static self, is_cancelled: &impl Fn() -> bool) -> Option<Turn> {
        let mut waiting = self.waiting();
        let number = waiting.next;
        waiting.next += 1;
        waiting.numbers.push_back(number);
        while waiting.numbers.front() != Some(&number) {
            if is_cancelled() {
                waiting.numbers.retain(|other| *other != number);
                return None;
            }
            let result = self.moved.wait_timeout(waiting, POLL_INTERVAL);
            (waiting, _) = result.unwrap_or_else(PoisonError::into_inner);
        }
        Some(Turn(self))
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.waiting().numbers.pop_front();
        self.0.moved.notify_all();
    }
}

/// Wait for the end of the other questions, which may have no limit, or until
/// `is_cancelled` holds.
pub(super) fn prompt_turn(is_cancelled: &impl Fn() -> bool) -> Option<Turn> {
    static LINE: Line = Line::new();
    LINE.turn(is_cancelled)
}

/// Print `prompt` on `tty` and read the line typed in reply, without its line
/// ending. The reply is only visible while it is typed if `echo` is set.
///
/// Fails with [`io::ErrorKind::TimedOut`] after `timeout`, if there is one, which
/// starts when no other question is open, and within [`POLL_INTERVAL`] after
/// `cancelled` is set. End of file is an empty reply,
/// as for OpenSSH. The call blocks its thread.
///
/// A signal that would end the process does so once the terminal is restored.
/// If the process handles the signal instead, the prompt fails with
/// [`io::ErrorKind::Interrupted`]. After a suspension the question is repeated.
pub(super) fn read_answer(
    tty: File,
    prompt: &str,
    echo: bool,
    timeout: Option<Duration>,
    cancelled: &AtomicBool,
) -> io::Result<Zeroizing<String>> {
    let turn = prompt_turn(&|| cancelled.load(Ordering::Relaxed));
    let turn = turn.ok_or(io::ErrorKind::TimedOut)?;
    read_answer_in(&turn, tty, prompt, echo, timeout, cancelled)
}

fn read_answer_in(
    _turn: &Turn,
    mut tty: File,
    prompt: &str,
    echo: bool,
    timeout: Option<Duration>,
    cancelled: &AtomicBool,
) -> io::Result<Zeroizing<String>> {
    let _pause = InputPause::new();
    loop {
        wait_for_foreground(&tty, timeout, cancelled)?;
        let deadline = timeout.map(|limit| Instant::now() + limit);
        let watch = SignalWatch::install(&WATCHED);
        let answer = ask_once(&mut tty, prompt, echo, &|| {
            watch.has_caught() || cancelled.load(Ordering::Relaxed) || is_past(deadline)
        });
        let caught = watch.release_and_raise()?;
        if caught.is_empty() {
            return answer;
        }
        if caught.iter().any(|signal| *signal != Signal::SIGTSTP) {
            return Err(interrupted());
        }
    }
}

/// Stop the process while it runs in the background, as reading the terminal
/// would. Its mode then belongs to the shell and must not be saved or changed.
fn wait_for_foreground(
    tty: &File,
    timeout: Option<Duration>,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    let deadline = timeout.map(|limit| Instant::now() + limit);
    // Without a foreground group this is not the controlling terminal.
    let in_background =
        || nix::unistd::tcgetpgrp(tty).is_ok_and(|group| group != nix::unistd::getpgrp());
    while in_background() {
        if cancelled.load(Ordering::Relaxed) || is_past(deadline) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // Has no effect if the process ignores it or no shell is left to resume
        // the process.
        raise(Signal::SIGTTOU)?;
        // Nothing would then end the wait but the deadline, if there is one.
        // Reading fails in those cases, which ends it as it does in OpenSSH.
        if in_background()
            && let Err(error) = (&*tty).read(&mut [0])
            && !matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            )
        {
            return Err(error);
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    Ok(())
}

pub(super) fn interrupted() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "the prompt was interrupted")
}

pub(super) fn is_past(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

fn ask_once(
    tty: &mut File,
    prompt: &str,
    echo: bool,
    is_over: &impl Fn() -> bool,
) -> io::Result<Zeroizing<String>> {
    // Released after the mode is restored, and before a signal takes effect.
    let _log = HeldFromTerminal::hold_log();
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
    if end == line.len() {
        // Ctrl+D shows no line break.
        let _ = tty.write_all(b"\n");
    }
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
pub(crate) fn open_tty() -> io::Result<File> {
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
            Ok(0) => {
                // Ctrl+D ends one read. A lost terminal ends all of them, and
                // that is no answer.
                return match tty.read(&mut buffer[..]) {
                    Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
                    Err(error) if error.kind() != io::ErrorKind::WouldBlock => Err(error),
                    _ => Ok(Some(answer)),
                };
            }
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
    use std::sync::Arc;

    #[test]
    fn a_terminal_is_gone_when_it_is_closed() {
        use nix::fcntl::{FcntlArg, FdFlag, fcntl};

        let pty = nix::pty::openpty(None, None).unwrap();
        fcntl(&pty.master, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).unwrap();
        assert!(!is_gone(&pty.slave));
        nix::unistd::write(&pty.master, b"key\n").unwrap();
        assert!(!is_gone(&pty.slave));
        assert_eq!(
            events(pty.slave.as_fd(), Duration::from_secs(30)),
            PollFlags::POLLIN
        );
        drop(pty.master);
        // A program that another test has just started may still have it.
        let start = std::time::Instant::now();
        while !is_gone(&pty.slave) {
            assert!(start.elapsed() < Duration::from_secs(30));
            std::thread::sleep(POLL_INTERVAL);
        }

        let (ended_pipe, _) = io::pipe().unwrap();
        for other in [
            File::open("/dev/null").unwrap().into(),
            File::open(".").unwrap().into(),
            std::os::fd::OwnedFd::from(ended_pipe),
        ] {
            assert!(!is_gone(&other), "{other:?}");
        }
    }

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
    ///
    /// The other tests ask as well, so the caller has the turn before it looks at the
    /// time.
    fn answer(
        turn: &Turn,
        input: &'static [u8],
        echo: bool,
        timeout: Option<Duration>,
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
        let result = read_answer_in(
            turn,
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
        let turn = prompt_turn(&|| false).unwrap();
        let waiting = AtomicBool::new(false);
        for (echo, input, expected) in [
            (false, &b"s3cret\r"[..], "s3cret"),
            (true, b"123 456\n", "123 456"),
            (false, b"\n", ""),
        ] {
            let timeout = Some(Duration::from_secs(10));
            let (result, shown, restored) = answer(&turn, input, echo, timeout, &waiting);
            assert_eq!(result.unwrap().as_str(), expected, "{input:?}");
            let visible = !expected.is_empty() && shown.contains(expected);
            assert_eq!(visible, echo, "{shown:?}");
            assert!(restored, "{input:?}");
        }
    }

    /// The next message starts on a new line then, too.
    #[test]
    fn ctrl_d_ends_the_answer_and_its_line() {
        let turn = prompt_turn(&|| false).unwrap();
        for echo in [false, true] {
            let timeout = Some(Duration::from_secs(10));
            let waiting = AtomicBool::new(false);
            let (result, shown, restored) = answer(&turn, b"\x04", echo, timeout, &waiting);
            assert_eq!(result.unwrap().as_str(), "");
            assert!(shown.ends_with('\n') && restored, "{shown:?}");
        }
    }

    #[test]
    fn unanswered_and_cancelled_prompts_end_and_restore_the_mode() {
        for (timeout, cancel) in [(100, false), (3_600_000, true)] {
            let turn = prompt_turn(&|| false).unwrap();
            let started = Instant::now();
            let cancelled = AtomicBool::new(cancel);
            let timeout = Some(Duration::from_millis(timeout));
            let (result, shown, restored) = answer(&turn, b"half", false, timeout, &cancelled);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert!(!shown.contains("half"), "{shown:?}");
            assert!(restored);
            assert!(started.elapsed() < Duration::from_secs(60));
        }
    }

    #[test]
    fn a_prompt_without_a_limit_waits_until_it_is_answered_or_cancelled() {
        let turn = prompt_turn(&|| false).unwrap();
        let waiting = AtomicBool::new(false);
        let (result, _, restored) = answer(&turn, b"s3cret\n", false, None, &waiting);
        assert_eq!(result.unwrap().as_str(), "s3cret");
        assert!(restored);

        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel = Arc::clone(&cancelled);
        let canceller = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            cancel.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();
        let (result, _, restored) = answer(&turn, b"half", false, None, &cancelled);
        canceller.join().unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(500));
        assert!(restored);
    }

    /// A lost terminal must not send an empty password.
    #[test]
    fn a_hangup_is_not_an_empty_answer_as_ctrl_d_is() {
        let hangup = answer_or_hang_up(None).unwrap_err();
        assert_ne!(hangup.kind(), io::ErrorKind::TimedOut);
        assert_eq!(answer_or_hang_up(Some(b"\x04")).unwrap().as_str(), "");
    }

    /// Type `input` once the prompt is visible, or close the terminal.
    fn answer_or_hang_up(input: Option<&'static [u8]>) -> io::Result<Zeroizing<String>> {
        let pty = nix::pty::openpty(None, None).unwrap();
        nix::fcntl::fcntl(
            &pty.slave,
            nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
        )
        .unwrap();
        let slave = File::from(pty.slave);
        let mut terminal = File::from(pty.master);
        let user = std::thread::spawn(move || {
            let mut shown = Vec::new();
            let mut byte = [0; 1];
            while !shown.ends_with(b"Code: ") {
                terminal.read_exact(&mut byte).unwrap();
                shown.push(byte[0]);
            }
            input.map(|input| {
                terminal.write_all(input).unwrap();
                terminal
            })
        });
        let limit = Some(Duration::from_secs(10));
        let result = read_answer(slave, "Code: ", false, limit, &AtomicBool::new(false));
        user.join().unwrap();
        result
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
        let timeout = Some(Duration::from_secs(10));
        let turn = prompt_turn(&|| false).unwrap();
        let (result, _, restored) = answer(&turn, &LINE, false, timeout, &waiting);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(restored);
    }

    /// Ctrl+S stops the output. Waiting for it would also hold back the signals
    /// that should end the process.
    #[test]
    fn a_prompt_ends_while_the_output_is_stopped() {
        // With a limit it ends by itself; without one, when it is cancelled.
        for limit in [Some(Duration::from_millis(100)), None] {
            ends_while_the_output_is_stopped(limit);
        }
    }

    fn ends_while_the_output_is_stopped(limit: Option<Duration>) {
        let pty = nix::pty::openpty(None, None).unwrap();
        nix::fcntl::fcntl(
            &pty.slave,
            nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
        )
        .unwrap();
        let slave = File::from(pty.slave);
        termios::tcflow(&slave, termios::FlowArg::TCOOFF).unwrap();
        let (started, has_started) = std::sync::mpsc::channel();
        let (ended, has_ended) = std::sync::mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel = Arc::clone(&cancelled);
        std::thread::spawn(move || {
            // Questions of other tests are open for as long as they take.
            let turn = prompt_turn(&|| false).unwrap();
            started.send(()).unwrap();
            let result = read_answer_in(&turn, slave, "Code: ", false, limit, &cancel);
            let _ = ended.send(result.map(|_| ()));
        });
        has_started.recv().unwrap();
        if limit.is_none() {
            std::thread::sleep(Duration::from_millis(200));
            cancelled.store(true, Ordering::Relaxed);
        }
        let result = has_ended.recv_timeout(Duration::from_secs(60));
        // Lets a prompt that did hang go on, for the sake of the other tests.
        drop(pty.master);
        assert_eq!(
            result.expect("the prompt hung").unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    /// The one that has the turn may have no limit.
    #[test]
    fn a_question_that_waits_for_its_turn_can_be_cancelled() {
        let turn = prompt_turn(&|| false);
        let (ended, has_ended) = std::sync::mpsc::channel();
        for is_confirmation in [false, true] {
            let tty = nix::pty::openpty(None, None).unwrap();
            let ended = ended.clone();
            std::thread::spawn(move || {
                let (slave, limit) = (File::from(tty.slave), Duration::from_secs(3600));
                let cancelled = AtomicBool::new(true);
                let result = if is_confirmation {
                    confirm(slave, "Go on? ", limit, &cancelled).map(|answer| assert!(!answer))
                } else {
                    read_answer(slave, "Code: ", false, None, &cancelled).map(drop)
                };
                let _ = ended.send((is_confirmation, result.map_err(|error| error.kind())));
            });
        }
        for _ in 0..2 {
            let result = has_ended.recv_timeout(Duration::from_secs(60));
            let (is_confirmation, result) = result.expect("a question still waits");
            let expected = if is_confirmation {
                Ok(())
            } else {
                Err(io::ErrorKind::TimedOut)
            };
            assert_eq!(result, expected);
        }
        drop(turn);
    }

    /// One that asks again and again must not keep the others from it.
    #[test]
    fn questions_come_in_the_order_of_their_callers() {
        static LINE: Line = Line::new();
        let first = LINE.turn(&|| false);
        let (ask, asked) = std::sync::mpsc::channel();
        for number in 1..=5 {
            let ask = ask.clone();
            std::thread::spawn(move || {
                let turn = LINE.turn(&|| number == 3);
                ask.send((number, turn.is_some())).unwrap();
            });
            // The third one leaves again.
            let length = [1, 2, 3, 3, 4, 5][number];
            while LINE.waiting().next <= number as u64 || LINE.waiting().numbers.len() != length {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        drop(first);
        let order: Vec<_> = asked.iter().take(5).collect();
        let expected = [(3, false), (1, true), (2, true), (4, true), (5, true)];
        assert_eq!(order, expected);
    }

    #[test]
    fn invalid_utf8_is_refused_without_repeating_it() {
        let waiting = AtomicBool::new(false);
        let timeout = Some(Duration::from_secs(10));
        let turn = prompt_turn(&|| false).unwrap();
        let (result, _, restored) = answer(&turn, b"pw\xff\n", false, timeout, &waiting);
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!error.to_string().contains("pw"));
        assert!(restored);
    }
}
