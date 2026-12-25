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

//! The mode of the terminal while remote sessions run.
//!
//! The mode belongs to the terminal and not to this process, so it has to be
//! put back before the process ends or stops, whatever the reason. A prompt may
//! appear during a session. It then changes the mode for its question, and the
//! session reads nothing until it is answered.

use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd as _, OwnedFd};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use nix::fcntl::OFlag;
use nix::sys::select::{FdSet, select};
use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, raise, sigaction, signal};
use nix::sys::termios::{self, FlushArg, LocalFlags, SetArg, Termios};
use nix::sys::time::{TimeVal, TimeValLike as _};

// ------------------------------------------------------------------- the mode

/// What a session needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionMode {
    /// Every key goes to the remote terminal, which also does the echo.
    Raw,
    /// Nothing reads what is typed, so it is neither shown nor kept. Ctrl+C and
    /// Ctrl+Z still act on this process.
    Silent,
}

struct Changed {
    mode: SessionMode,
    original: Termios,
}

static CHANGED: Mutex<Option<Changed>> = Mutex::new(None);

fn changed() -> MutexGuard<'static, Option<Changed>> {
    CHANGED.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Changed {
    fn apply(&self) -> io::Result<()> {
        let mut mode = self.original.clone();
        match self.mode {
            SessionMode::Raw => termios::cfmakeraw(&mut mode),
            SessionMode::Silent => mode
                .local_flags
                .remove(LocalFlags::ECHO | LocalFlags::ECHONL),
        }
        set_mode(&mode)
    }

    /// Input that nobody read must not go to the shell.
    fn restore(&self) -> io::Result<()> {
        if self.mode == SessionMode::Silent {
            let _ = termios::tcflush(io::stdin(), FlushArg::TCIFLUSH);
        }
        set_mode(&self.original)
    }
}

/// In the background, this stops the process until it is in front.
pub(crate) fn set_mode(mode: &Termios) -> io::Result<()> {
    loop {
        match termios::tcsetattr(io::stdin(), SetArg::TCSANOW, mode) {
            Err(nix::errno::Errno::EINTR) => {}
            result => return result.map_err(io::Error::from),
        }
    }
}

/// Whether the terminal is for this process to change. In the background, its
/// mode is that of another program, and an attempt would stop this process.
pub(crate) fn is_in_foreground() -> bool {
    nix::unistd::tcgetpgrp(io::stdin()).map_or(true, |group| group == nix::unistd::getpgrp())
}

/// Stop like every program in the background that changes the terminal, until the
/// user brings this one to the front. Before that, the mode is that of the shell.
pub(crate) fn wait_until_in_foreground() {
    /// Nobody continues a program so often in the background. The signal may
    /// also be ignored, or nobody may be there who could continue it.
    const MOST_STOPS: usize = 100;

    for _ in 0..MOST_STOPS {
        if is_in_foreground() || raise(Signal::SIGTTOU).is_err() {
            break;
        }
    }
}

/// Change the mode of standard input until [`leave`], or until the process
/// ends. Does nothing if a session has changed it already.
pub(crate) fn enter(mode: SessionMode) -> io::Result<()> {
    super::mode::restore_when_exiting();
    let mut changed = changed();
    if changed.is_none() {
        wait_until_in_foreground();
        let original = termios::tcgetattr(io::stdin())?;
        let new = Changed { mode, original };
        new.apply()?;
        *changed = Some(new);
    }
    Ok(())
}

/// Put the mode back that was there before [`enter`].
pub(crate) fn leave() -> io::Result<()> {
    match changed().take() {
        Some(changed) if is_in_foreground() => changed.restore(),
        _ => Ok(()),
    }
}

/// Whether a session has changed the mode.
pub(crate) fn is_active() -> bool {
    changed().is_some()
}

/// Stop the process as Ctrl+Z does, with the terminal in its original mode, and
/// return when it goes on.
///
/// Without a shell that could let it go on, the system does not stop it.
pub(crate) fn suspend() {
    if let Some(changed) = &*changed()
        && is_in_foreground()
    {
        let _ = changed.restore();
    }
    // SAFETY: the default action runs no code, and the previous action was
    // installed before.
    unsafe {
        let default = SigAction::new(SigHandler::SigDfl, SaFlags::empty(), SigSet::empty());
        if let Ok(previous) = sigaction(Signal::SIGTSTP, &default) {
            if !matches!(previous.handler(), SigHandler::SigIgn) {
                let _ = raise(Signal::SIGTSTP);
            }
            let _ = sigaction(Signal::SIGTSTP, &previous);
        }
    }
    // In the background, this stops the process again until it is in front.
    if let Some(changed) = &*changed() {
        let _ = changed.apply();
    }
}

/// The process goes on after something else stopped it. The shell has changed
/// the mode meanwhile.
fn resume() {
    if let Some(changed) = &*changed()
        && is_in_foreground()
        && PAUSES.load(Ordering::SeqCst) == 0
    {
        let _ = changed.apply();
    }
}

// ------------------------------------------------------------------- the input

/// Prompts that are shown.
static PAUSES: AtomicUsize = AtomicUsize::new(0);
/// Held while a session reads.
static READING: Mutex<()> = Mutex::new(());

/// Keeps a session from reading what is meant for a prompt.
pub(super) struct InputPause;

impl InputPause {
    pub(super) fn new() -> Self {
        PAUSES.fetch_add(1, Ordering::SeqCst);
        // A read that has begun does not wait, so this is short.
        drop(READING.lock().unwrap_or_else(PoisonError::into_inner));
        Self
    }
}

impl Drop for InputPause {
    fn drop(&mut self) {
        PAUSES.fetch_sub(1, Ordering::SeqCst);
    }
}

// ----------------------------------------------------------------- the signals

/// Written to by [`note`], which can use nothing else of the process.
static NOTES: AtomicI32 = AtomicI32::new(-1);
/// What [`SessionEvents::wake`] writes, which is no signal.
const WAKE: u8 = 0;

extern "C" fn note(number: libc::c_int) {
    let byte = number as u8;
    // SAFETY: write(2) may be called here, and `byte` outlives the call. The
    // error number belongs to the code that was interrupted.
    unsafe {
        let error = errno();
        let saved = *error;
        libc::write(NOTES.load(Ordering::SeqCst), (&raw const byte).cast(), 1);
        *error = saved;
    }
}

unsafe fn errno() -> *mut libc::c_int {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: the function has no requirements.
    return unsafe { libc::__errno_location() };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    // SAFETY: the function has no requirements.
    return unsafe { libc::__error() };
}

/// The ends of a pipe that stays open for the whole process, since a signal may
/// arrive at any time.
fn notes() -> io::Result<&'static (File, File)> {
    static PIPE: OnceLock<(File, File)> = OnceLock::new();
    if let Some(pipe) = PIPE.get() {
        return Ok(pipe);
    }
    let (reader, writer): (OwnedFd, OwnedFd) = nix::unistd::pipe()?;
    for end in [&reader, &writer] {
        use nix::fcntl::{FcntlArg, FdFlag, fcntl};

        fcntl(end, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
        fcntl(end, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    }
    let pipe = PIPE.get_or_init(|| (reader.into(), writer.into()));
    NOTES.store(pipe.1.as_raw_fd(), Ordering::SeqCst);
    Ok(pipe)
}

/// What a session learns from [`SessionEvents::wait`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Happened {
    /// The window may have another size.
    pub(crate) resized: bool,
    /// Number of bytes read, where 0 is the end of the input.
    pub(crate) read: Option<usize>,
}

/// Catches what may end or stop the process, for as long as it exists. What was
/// ignored stays ignored, as with `nohup`.
///
/// The user of this has to call [`Self::wait`] all the time, because signals
/// take effect only there.
pub(crate) struct SessionEvents {
    previous: Vec<(Signal, SigAction)>,
}

impl SessionEvents {
    pub(crate) fn new(mode: Option<SessionMode>) -> io::Result<Self> {
        let (reader, _) = notes()?;
        // Of an earlier session.
        while matches!(io::Read::read(&mut &*reader, &mut [0; 16]), Ok(1..)) {}

        let mut signals = Vec::new();
        if let Some(mode) = mode {
            signals = vec![
                Signal::SIGHUP,
                Signal::SIGQUIT,
                Signal::SIGTERM,
                Signal::SIGTSTP,
                Signal::SIGCONT,
            ];
            // Otherwise Ctrl+C is handled where the hosts are.
            if mode == SessionMode::Raw {
                signals.push(Signal::SIGINT);
            }
        }
        signals.push(Signal::SIGWINCH);
        let action = SigAction::new(
            SigHandler::Handler(note),
            SaFlags::SA_RESTART,
            SigSet::empty(),
        );
        let mut previous = Vec::new();
        for signal in signals {
            // SAFETY: the handler is async-signal-safe.
            let Ok(before) = (unsafe { sigaction(signal, &action) }) else {
                continue;
            };
            if matches!(before.handler(), SigHandler::SigIgn) && signal != Signal::SIGCONT {
                // SAFETY: this restores the action that was just replaced.
                let _ = unsafe { sigaction(signal, &before) };
            } else {
                previous.push((signal, before));
            }
        }
        Ok(Self { previous })
    }

    /// Let [`Self::wait`] return.
    pub(crate) fn wake() {
        if let Ok((_, writer)) = notes() {
            let _ = io::Write::write(&mut &*writer, &[WAKE]);
        }
    }

    /// Wait for a signal, for input if there is a `buffer` for it, or for
    /// `limit`. Does what the signals ask for, which may end the process.
    pub(crate) fn wait(
        &self,
        buffer: Option<&mut [u8]>,
        limit: Option<Duration>,
    ) -> io::Result<Happened> {
        let (notes, _) = notes()?;
        let mut happened = Happened::default();
        let mut limit = limit;
        let takes_input = buffer.is_some() && PAUSES.load(Ordering::SeqCst) == 0;
        if buffer.is_some() && !takes_input {
            limit = Some(super::POLL_INTERVAL);
        }
        let stdin = io::stdin();
        if !is_ready(
            &[Some(notes.as_fd()), takes_input.then(|| stdin.as_fd())],
            limit,
        )? {
            return Ok(happened);
        }
        let mut signals = [0; 64];
        if let Ok(count) = io::Read::read(&mut &*notes, &mut signals) {
            for number in &signals[..count] {
                happened.resized |= self.handle(*number);
            }
        }
        if let Some(buffer) = buffer
            && takes_input
        {
            // The first look was without the lock, so that a prompt need not
            // wait for a key.
            let _turn = READING.lock().unwrap_or_else(PoisonError::into_inner);
            if PAUSES.load(Ordering::SeqCst) == 0
                && is_ready(&[Some(stdin.as_fd())], Some(Duration::ZERO))?
            {
                happened.read = match nix::unistd::read(&stdin, buffer) {
                    Ok(count) => Some(count),
                    Err(nix::errno::Errno::EINTR | nix::errno::Errno::EAGAIN) => None,
                    Err(error) => return Err(error.into()),
                };
            }
        }
        Ok(happened)
    }

    /// Returns whether the size of the window may have changed.
    fn handle(&self, number: u8) -> bool {
        match Signal::try_from(libc::c_int::from(number)) {
            Ok(Signal::SIGWINCH) => {}
            Ok(Signal::SIGCONT) => resume(),
            Ok(Signal::SIGTSTP) => suspend(),
            Ok(signal) => end_by(signal),
            Err(_) => return false,
        }
        true
    }
}

impl Drop for SessionEvents {
    fn drop(&mut self) {
        for (number, previous) in &self.previous {
            // SAFETY: `previous` was installed before, and so was `current`.
            unsafe {
                // Something that was installed since then stays, and calls ours.
                if let Ok(current) = sigaction(*number, previous)
                    && !matches!(current.handler(), SigHandler::Handler(handler) if handler as usize == note as extern "C" fn(libc::c_int) as usize)
                {
                    let _ = sigaction(*number, &current);
                }
            }
        }
        // Those that came after the last look have their usual effect.
        let mut signals = [0; 64];
        if let Ok((notes, _)) = notes()
            && let Ok(count) = io::Read::read(&mut &*notes, &mut signals)
        {
            for number in &signals[..count] {
                match Signal::try_from(libc::c_int::from(*number)) {
                    Ok(Signal::SIGWINCH | Signal::SIGCONT) | Err(_) => {}
                    Ok(number) => {
                        let _ = raise(number);
                    }
                }
            }
        }
    }
}

/// Unlike poll(2), select(2) also works for `/dev/tty` on macOS.
fn is_ready(
    files: &[Option<std::os::fd::BorrowedFd<'_>>],
    limit: Option<Duration>,
) -> io::Result<bool> {
    let mut set = FdSet::new();
    for file in files.iter().flatten() {
        if file.as_raw_fd() as usize >= libc::FD_SETSIZE {
            return Err(io::Error::other("too many open files"));
        }
        set.insert(*file);
    }
    let mut limit = limit
        .map(|limit| TimeVal::microseconds(i64::try_from(limit.as_micros()).unwrap_or(i64::MAX)));
    match select(None, &mut set, None, None, &mut limit) {
        Ok(count) => Ok(count > 0),
        Err(nix::errno::Errno::EINTR) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// End the process as the loss of its terminal does, also if SIGHUP is ignored.
pub(crate) fn end_with_terminal() -> ! {
    end_by(Signal::SIGHUP)
}

/// End the process as `number` would have done without a session.
fn end_by(number: Signal) -> ! {
    crate::utils::socket_file::remove_sockets();
    let was_raw = changed()
        .as_ref()
        .is_some_and(|changed| changed.mode == SessionMode::Raw);
    let _ = leave();
    if was_raw {
        // Writing may take without end, for example if the terminal is gone.
        let (done, is_done) = std::sync::mpsc::channel();
        let _ = std::thread::Builder::new().spawn(move || {
            crate::pty::force_terminal_cleanup();
            let _ = done.send(());
        });
        let _ = is_done.recv_timeout(Duration::from_millis(500));
    }
    // SAFETY: the default action runs no code of this process.
    unsafe {
        let _ = signal(number, SigHandler::SigDfl);
    }
    let _ = raise(number);
    std::process::exit(128 + number as i32)
}
