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

//! The terminal mode of a prompt, and what may end the process meanwhile.
//!
//! Neither a signal nor `std::process::exit` drops anything, so a prompt that
//! only restored the mode on drop could leave the user's shell without echo.

use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, Once, PoisonError};
use std::time::{Duration, Instant};

use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, raise, sigaction};
use nix::sys::termios::{self, FlushArg, InputFlags, LocalFlags, OutputFlags, SetArg, Termios};

use crate::utils::interruption::Interruption;
use crate::utils::socket_file::{self, put_back};

// -------------------------------------------------------------- terminal mode

enum Terminal {
    Idle,
    /// A prompt changed the mode from this one.
    Prompting(File, Termios),
    /// The process is ending and must not change the mode anymore.
    Exiting,
}

static TERMINAL: Mutex<Terminal> = Mutex::new(Terminal::Idle);

fn terminal() -> MutexGuard<'static, Terminal> {
    TERMINAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Set `mode` and drop the input that was not read yet.
///
/// `TCSAFLUSH` would first wait for the output, without end on macOS after
/// Ctrl+S, while signals are held back and `exit` waits for [`TERMINAL`].
fn set_and_flush(file: &File, mode: &Termios) -> io::Result<()> {
    // Before the change, so that nothing typed without echo is shown, and
    // after it for what was typed in between.
    let _ = termios::tcflush(file, FlushArg::TCIFLUSH);
    termios::tcsetattr(file, SetArg::TCSANOW, mode)?;
    let _ = termios::tcflush(file, FlushArg::TCIFLUSH);
    Ok(())
}

extern "C" fn restore_at_exit() {
    let mut terminal = terminal();
    if let Terminal::Prompting(file, previous) = &*terminal {
        let _ = set_and_flush(file, previous);
    }
    *terminal = Terminal::Exiting;
    // After the prompt, whose previous mode may be that of a session.
    let _ = super::session::leave();
}

/// Let `exit` restore what a prompt or a session changed.
pub(super) fn restore_when_exiting() {
    static AT_EXIT: Once = Once::new();
    AT_EXIT.call_once(|| {
        // SAFETY: the callback is a plain function that does not unwind.
        // Without it a failed registration only loses the restoration.
        unsafe { libc::atexit(restore_at_exit) };
    });
}

/// Line input with or without echo; dropping it, or leaving the process with
/// `exit`, restores the previous mode. Only one may exist at a time.
pub(super) struct AnswerMode {
    pub(super) answered: bool,
}

impl AnswerMode {
    pub(super) fn enter(file: &File, echo: bool) -> io::Result<Self> {
        restore_when_exiting();
        let mut terminal = terminal();
        if matches!(*terminal, Terminal::Exiting) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let previous = termios::tcgetattr(file)?;
        let mut mode = previous.clone();
        // Another part of the process may hold the terminal in raw mode.
        mode.input_flags.insert(InputFlags::ICRNL);
        mode.output_flags
            .insert(OutputFlags::OPOST | OutputFlags::ONLCR);
        mode.local_flags
            .insert(LocalFlags::ICANON | LocalFlags::ISIG);
        mode.local_flags.set(LocalFlags::ECHO, echo);
        mode.local_flags.set(LocalFlags::ECHONL, !echo);
        let kept = file.try_clone()?;
        // The flush drops input typed before the question was shown.
        set_and_flush(file, &mode)?;
        *terminal = Terminal::Prompting(kept, previous);
        Ok(Self { answered: false })
    }
}

impl Drop for AnswerMode {
    fn drop(&mut self) {
        let mut terminal = terminal();
        if let Terminal::Prompting(file, previous) = &*terminal {
            // An unfinished answer must not reach the next reader or be echoed.
            let _ = if self.answered {
                termios::tcsetattr(file, SetArg::TCSANOW, previous).map_err(io::Error::from)
            } else {
                set_and_flush(file, previous)
            };
            *terminal = Terminal::Idle;
        }
    }
}

// -------------------------------------------------------------------- signals

/// Signals that end or stop the process while a prompt is shown.
pub(in crate::utils) const WATCHED: [Signal; 5] = [
    Signal::SIGHUP,
    Signal::SIGINT,
    Signal::SIGQUIT,
    Signal::SIGTERM,
    Signal::SIGTSTP,
];

/// The signals of [`WATCHED`] that end the process.
pub(crate) const ENDING: [Signal; 4] = [
    Signal::SIGHUP,
    Signal::SIGINT,
    Signal::SIGQUIT,
    Signal::SIGTERM,
];

static CAUGHT: [AtomicBool; WATCHED.len()] = [const { AtomicBool::new(false) }; WATCHED.len()];

/// Only touches atomics, as required of a signal handler.
extern "C" fn note_signal(number: libc::c_int) {
    for (signal, caught) in WATCHED.iter().zip(&CAUGHT) {
        if *signal as libc::c_int == number {
            caught.store(true, Ordering::SeqCst);
        }
    }
}

fn is_noted(action: &SigAction) -> bool {
    matches!(action.handler(), SigHandler::Handler(handler) if handler as usize == note_signal as extern "C" fn(libc::c_int) as usize)
}

/// Holds signals back until the terminal is restored, like `readpassphrase`, or
/// until the program that asks has ended. The TUI uses it as well.
///
/// [`Self::release`] puts the previous actions back before the caller raises the
/// signals again, so a signal has the effect it would have without a prompt.
/// Ignored signals stay ignored. Only one may exist at a time.
pub(crate) struct SignalWatch {
    previous: [Option<SigAction>; WATCHED.len()],
}

/// A signal that arrived during a prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Caught {
    signal: Signal,
    /// Its regular action has not run yet.
    raise: bool,
}

impl SignalWatch {
    /// Watch `signals`, which are part of [`WATCHED`].
    pub(crate) fn install(signals: &[Signal]) -> Self {
        let action = SigAction::new(
            SigHandler::Handler(note_signal),
            SaFlags::SA_RESTART,
            SigSet::empty(),
        );
        for caught in &CAUGHT {
            caught.store(false, Ordering::SeqCst);
        }
        Interruption::of_process().question_starts();
        let previous = WATCHED.map(|signal| {
            if !signals.contains(&signal) {
                return None;
            }
            // SAFETY: the handler is async-signal-safe.
            let previous = unsafe { sigaction(signal, &action) }.ok()?;
            if matches!(previous.handler(), SigHandler::SigIgn) {
                // SAFETY: this restores the action that was just replaced.
                let _ = unsafe { sigaction(signal, &previous) };
                return None;
            }
            Some(previous)
        });
        Self { previous }
    }

    /// Wait until `is_over`, and end the process if a signal that ends it, or the end
    /// of the terminal, has not taken effect after `limit`. What holds the signals may
    /// hang meanwhile, for example in a terminal that nobody reads.
    pub(crate) fn enforce_ending(is_over: &AtomicBool, limit: Duration) {
        const PAUSE: Duration = Duration::from_millis(100);

        let mut since: Option<Instant> = None;
        let mut gone_since: Option<Instant> = None;
        while !is_over.load(Ordering::SeqCst) {
            // First, as restoring the modes of such a terminal may hang as well.
            if !super::is_gone(io::stdout()) {
                gone_since = None;
            } else if gone_since.get_or_insert_with(Instant::now).elapsed() > limit {
                super::session::end_with_terminal();
            }
            let caught = WATCHED
                .iter()
                .zip(&CAUGHT)
                .find(|(signal, caught)| ENDING.contains(signal) && caught.load(Ordering::SeqCst));
            if let Some((signal, _)) = caught
                && since.get_or_insert_with(Instant::now).elapsed() > limit
            {
                // Does not wait for the output, unlike leaving the screen.
                let _ = crossterm::terminal::disable_raw_mode();
                socket_file::end_by(*signal);
            }
            std::thread::sleep(PAUSE);
        }
    }

    pub(crate) fn has_caught(&self) -> bool {
        self.caught().next().is_some()
    }

    /// The signals that have arrived so far.
    pub(super) fn caught(&self) -> impl Iterator<Item = Signal> {
        WATCHED
            .into_iter()
            .zip(&CAUGHT)
            .filter(|(_, caught)| caught.load(Ordering::SeqCst))
            .map(|(signal, _)| signal)
    }

    /// Stop watching, let the signals that arrived take effect, and return them.
    pub(crate) fn release_and_raise(self) -> io::Result<Vec<Signal>> {
        let caught = self.release();
        if caught.iter().any(|caught| caught.signal == Signal::SIGINT) {
            Interruption::of_process().question_ends();
        }
        for caught in &caught {
            if caught.signal == Signal::SIGTSTP && super::session::is_active() {
                // The action of a session would only take effect later.
                super::session::suspend();
            } else if caught.raise {
                raise(caught.signal)?;
            }
        }
        Ok(caught.iter().map(|caught| caught.signal).collect())
    }

    /// Stop watching and return the signals that arrived.
    fn release(mut self) -> Vec<Caught> {
        let restored = self.restore();
        WATCHED
            .iter()
            .zip(&CAUGHT)
            .zip(restored)
            .filter(|((_, caught), _)| caught.swap(false, Ordering::SeqCst))
            .map(|((signal, _), raise)| Caught {
                signal: *signal,
                raise,
            })
            .collect()
    }

    /// Put the previous actions back. A handler installed by another part of
    /// the process since then stays; it calls ours, and has seen the signal.
    fn restore(&mut self) -> [bool; WATCHED.len()] {
        let mut restored = [false; WATCHED.len()];
        for (index, previous) in self.previous.iter_mut().enumerate() {
            if let Some(previous) = previous.take() {
                restored[index] = put_back(WATCHED[index], &previous, is_noted).unwrap_or(false);
            }
        }
        restored
    }
}

impl Drop for SignalWatch {
    fn drop(&mut self) {
        self.restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::fcntl::{FcntlArg, FdFlag, fcntl};
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Command, Stdio};

    /// The process that runs this test again stands for a TUI that hangs, and has the
    /// socket of a forwarding.
    #[test]
    fn what_hangs_ends_with_its_terminal() {
        const CHILD: &str = "BSSH_TEST_HANGS_ON_TERMINAL";
        const LIMIT: Duration = Duration::from_secs(30);

        if let Some(path) = std::env::var_os(CHILD) {
            let path = std::path::Path::new(&path);
            let _socket = std::os::unix::net::UnixListener::bind(path).unwrap();
            let status = std::fs::symlink_metadata(path).unwrap();
            let _removal = socket_file::RemovalAtExit::new(&[path], &status).unwrap();
            SignalWatch::enforce_ending(&AtomicBool::new(false), Duration::from_millis(200));
        }
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("socket");
        let pty = nix::pty::openpty(None, None).unwrap();
        let close_on_exec = FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC);
        fcntl(&pty.master, close_on_exec).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "utils::tty::mode::tests::what_hangs_ends_with_its_terminal",
            ])
            .env(CHILD, &socket)
            .stdin(Stdio::null())
            .stdout(pty.slave)
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut end = |limit| {
            let start = Instant::now();
            while start.elapsed() < limit {
                if let Some(status) = child.try_wait().unwrap() {
                    return Some(status);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            None
        };
        // It has printed the name of the test.
        let mut buffer = [0; 100];
        assert_ne!(nix::unistd::read(&pty.master, &mut buffer), Ok(0));
        let before = end(Duration::from_millis(600));
        let had_socket = socket.exists();
        drop(pty.master);
        let after = end(LIMIT);
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(before, None);
        assert_eq!(after.and_then(|status| status.signal()), Some(libc::SIGHUP));
        assert_eq!((had_socket, socket.exists()), (true, false));
    }

    /// Uses SIGHUP and SIGQUIT, which no other unit test sends or handles.
    #[test]
    fn signals_are_held_back_and_their_actions_put_back() {
        let _turn = super::super::prompt_turn(&|| false);
        extern "C" fn other(_: libc::c_int) {}
        fn action(handler: SigHandler) -> SigAction {
            SigAction::new(handler, SaFlags::empty(), SigSet::empty())
        }
        let handler = action(SigHandler::Handler(other));
        // SAFETY: the handlers are async-signal-safe.
        let set = |signal, action: &SigAction| unsafe { sigaction(signal, action) }.unwrap();
        let hangup = set(Signal::SIGHUP, &handler);
        let quit = set(Signal::SIGQUIT, &action(SigHandler::SigIgn));

        let watch = SignalWatch::install(&WATCHED);
        assert!(!watch.has_caught());
        raise(Signal::SIGHUP).unwrap();
        raise(Signal::SIGQUIT).unwrap();
        assert!(watch.has_caught());
        let hangup_caught = |raise| {
            vec![Caught {
                signal: Signal::SIGHUP,
                raise,
            }]
        };
        assert_eq!(watch.release(), hangup_caught(true));
        let is_other = |action: SigAction| matches!(action.handler(), SigHandler::Handler(handler) if handler as usize == other as extern "C" fn(libc::c_int) as usize);
        assert!(is_other(set(Signal::SIGHUP, &handler)));
        assert!(matches!(
            set(Signal::SIGQUIT, &quit).handler(),
            SigHandler::SigIgn
        ));

        // A handler installed during the prompt is not removed.
        let watch = SignalWatch::install(&WATCHED);
        raise(Signal::SIGHUP).unwrap();
        set(Signal::SIGHUP, &handler);
        assert_eq!(watch.release(), hangup_caught(false));
        assert!(is_other(set(Signal::SIGHUP, &hangup)));

        // The signal still removes a socket that was made during the prompt.
        set(Signal::SIGQUIT, &action(SigHandler::SigDfl));
        let watch = SignalWatch::install(&WATCHED);
        socket_file::clean_up_after(&[Signal::SIGQUIT]).unwrap();
        drop(watch);
        let after = set(Signal::SIGQUIT, &quit);
        assert!(matches!(after.handler(), SigHandler::Handler(_)) && !is_noted(&after));
    }
}
