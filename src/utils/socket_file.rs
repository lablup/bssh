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

//! Removes the files of sockets, also when a signal ends the process.

use std::ffi::CString;
use std::fs::Metadata;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Once;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicUsize, Ordering};

use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};

/// Removes a socket when this is dropped, and also when `exit` or a signal ends the
/// process, which drops nothing. What else is at its paths by then stays. The socket
/// has to be open until then, so that no other one gets its number.
#[derive(Debug)]
pub(crate) struct RemovalAtExit(&'static SocketFile);

impl RemovalAtExit {
    /// `paths` are all names of the socket. The signals that would leave it behind
    /// have to be in the hands of [`SignalsHeldBack`].
    pub(crate) fn new(paths: &[&Path], socket: &Metadata) -> io::Result<Self> {
        static REGISTER: Once = Once::new();

        let paths = paths.iter().map(|path| {
            let path = std::path::absolute(path)?;
            Ok(CString::new(path.as_os_str().as_bytes())?)
        });
        // It is never freed, because a signal may come while it is in use.
        let file: &'static SocketFile = Box::leak(Box::new(SocketFile {
            paths: paths.collect::<io::Result<_>>()?,
            device: socket.dev(),
            inode: socket.ino(),
            process: std::process::id(),
            exists: AtomicBool::new(true),
            next: AtomicPtr::new(std::ptr::null_mut()),
        }));
        let mut first = SOCKETS.load(Ordering::SeqCst);
        loop {
            file.next.store(first, Ordering::SeqCst);
            let new = std::ptr::from_ref(file).cast_mut();
            match SOCKETS.compare_exchange(first, new, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => break,
                Err(other) => first = other,
            }
        }
        // SAFETY: the callback is a plain function that does not unwind.
        // Without it a failed registration only leaves the socket behind.
        REGISTER.call_once(|| unsafe {
            libc::atexit(remove_sockets);
        });
        Ok(Self(file))
    }
}

impl Drop for RemovalAtExit {
    fn drop(&mut self) {
        self.0.remove();
        // Another socket may get the number of this one.
        self.0.exists.store(false, Ordering::SeqCst);
    }
}

/// What [`RemovalAtExit`] removes, for a signal handler.
#[derive(Debug)]
struct SocketFile {
    paths: Vec<CString>,
    device: u64,
    inode: u64,
    /// A new child process has the handlers of its parent for a moment.
    process: u32,
    exists: AtomicBool,
    next: AtomicPtr<SocketFile>,
}

impl SocketFile {
    /// Remove those of the paths that still stand for the socket. Only uses calls
    /// that a signal handler may use.
    #[allow(clippy::unnecessary_cast)]
    fn remove(&self) {
        for path in &self.paths {
            let mut status = MaybeUninit::<libc::stat>::uninit();
            // SAFETY: lstat(2) fills `status` if it succeeds, and the paths end with
            // a null.
            unsafe {
                if libc::lstat(path.as_ptr(), status.as_mut_ptr()) != 0 {
                    continue;
                }
                let status = status.assume_init();
                if status.st_dev as u64 == self.device && status.st_ino as u64 == self.inode {
                    libc::unlink(path.as_ptr());
                }
            }
        }
    }
}

/// The first one of a list that only grows.
static SOCKETS: AtomicPtr<SocketFile> = AtomicPtr::new(std::ptr::null_mut());

/// Lets signals wait while a socket exists that [`RemovalAtExit`] does not know yet.
pub(crate) struct SignalsHeldBack(());

/// How many [`SignalsHeldBack`] there are.
static HOLDERS: AtomicUsize = AtomicUsize::new(0);

/// The process that they belong to. A new child process has a copy of them.
static HOLDER: AtomicU32 = AtomicU32::new(0);

/// The number of a signal that waits or ends the process, or 0.
static HELD_BACK: AtomicI32 = AtomicI32::new(0);

impl SignalsHeldBack {
    /// From here on, those of `signals` whose default action ends the process first
    /// remove its sockets, also after this is dropped.
    pub(crate) fn new(signals: &[Signal]) -> io::Result<Self> {
        HOLDER.store(std::process::id(), Ordering::SeqCst);
        HOLDERS.fetch_add(1, Ordering::SeqCst);
        let held_back = Self(());
        if HELD_BACK.load(Ordering::SeqCst) != 0 {
            // A signal is about to end the process in another thread. It has looked for
            // sockets already, so there must be no more.
            drop(held_back);
            return Err(io::ErrorKind::Interrupted.into());
        }
        clean_up_after(signals)?;
        Ok(held_back)
    }
}

impl Drop for SignalsHeldBack {
    fn drop(&mut self) {
        if HOLDERS.fetch_sub(1, Ordering::SeqCst) == 1 {
            let number = HELD_BACK.swap(0, Ordering::SeqCst);
            if number != 0 {
                end_now(number);
            }
        }
    }
}

/// Removes what [`RemovalAtExit`] stands for, if this process has sockets. For
/// code that ends the process with the default action of a signal. Only uses
/// calls that a signal handler may use.
pub(crate) extern "C" fn remove_sockets() {
    // SAFETY: the pointers are null or stay valid for the whole process.
    unsafe {
        let mut next = SOCKETS.load(Ordering::SeqCst);
        while let Some(socket) = next.as_ref() {
            next = socket.next.load(Ordering::SeqCst);
            if libc::getpid() as u32 == socket.process && socket.exists.load(Ordering::SeqCst) {
                socket.remove();
            }
        }
    }
}

type Handler = extern "C" fn(libc::c_int);

/// The signals of [`clean_up_after`] and of [`clean_up_until_heard`], each with the
/// bit of its number.
static CLEANED_UP: AtomicU32 = AtomicU32::new(0);
static UNTIL_HEARD: AtomicU32 = AtomicU32::new(0);

fn bit(signal: Signal) -> u32 {
    1 << signal as u32
}

/// What handles `signal` instead of its default action.
fn handler_of(signal: Signal) -> Option<Handler> {
    let is_in = |signals: &AtomicU32| signals.load(Ordering::SeqCst) & bit(signal) != 0;
    if is_in(&CLEANED_UP) {
        Some(end_cleanly)
    } else {
        is_in(&UNTIL_HEARD).then_some(end_unless_heard as Handler)
    }
}

/// Let `signals`, whose default action ends the process, first remove its sockets and
/// restore the mode of the terminal.
pub(crate) fn clean_up_after(signals: &[Signal]) -> io::Result<()> {
    for &signal in signals {
        CLEANED_UP.fetch_or(bit(signal), Ordering::SeqCst);
    }
    // What a session or a prompt installs comes before this and goes away again, see
    // `put_back`. What was ignored stays ignored.
    handle(signals, end_cleanly, |previous| {
        [libc::SIG_DFL, address(end_unless_heard)].contains(&previous)
    })
}

/// Like [`clean_up_after`], but only until something else handles the signal. For
/// what a session listens to once it waits.
pub(crate) fn clean_up_until_heard(signal: Signal) -> io::Result<()> {
    UNTIL_HEARD.fetch_or(bit(signal), Ordering::SeqCst);
    handle(&[signal], end_unless_heard, |previous| {
        previous == libc::SIG_DFL
    })
}

/// Let `signals` end the process in this way also if something else handles them by
/// now, which nobody listens to anymore.
pub(crate) fn end_cleanly_after(signals: &[Signal]) -> io::Result<()> {
    handle(signals, end_cleanly, |previous| previous != libc::SIG_IGN)
}

/// Put `previous` back as the action of `signal`. If it is the default action, and a
/// socket was made meanwhile, the signal removes that first. A present action that does
/// not `gives_way` stays, and then this returns `false`.
pub(crate) fn put_back(
    signal: Signal,
    previous: &SigAction,
    gives_way: impl Fn(&SigAction) -> bool,
) -> io::Result<bool> {
    let handler = || match previous.handler() {
        SigHandler::SigDfl => handler_of(signal),
        _ => None,
    };
    let new = handler().map_or(*previous, action);
    // SAFETY: `previous` was installed before and `current` is. The handlers here are
    // async-signal-safe.
    unsafe {
        let current = sigaction(signal, &new)?;
        if !gives_way(&current) {
            sigaction(signal, &current)?;
            return Ok(false);
        }
    }
    // Another thread that has made a socket in between has left `current` alone.
    if let Some(handler) = handler() {
        handle(&[signal], handler, |present| present == libc::SIG_DFL)?;
    }
    Ok(true)
}

fn action(handler: Handler) -> SigAction {
    let handler = SigHandler::Handler(handler);
    SigAction::new(handler, SaFlags::empty(), SigSet::empty())
}

fn address(handler: Handler) -> libc::sighandler_t {
    handler as *const () as libc::sighandler_t
}

/// The present action of a signal: `SIG_DFL`, `SIG_IGN` or the address of a handler.
/// May be used in a signal handler.
fn action_of(number: libc::c_int) -> io::Result<libc::sighandler_t> {
    let mut present = MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: the call fills `present` if it succeeds.
    unsafe {
        if libc::sigaction(number, std::ptr::null(), present.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(present.assume_init().sa_sigaction)
    }
}

/// Let `handler` handle those of `signals` whose present action `gives_way`.
fn handle(
    signals: &[Signal],
    handler: Handler,
    gives_way: impl Fn(libc::sighandler_t) -> bool,
) -> io::Result<()> {
    let action = action(handler);
    for &signal in signals {
        // To replace what stays, only for a moment, could lose a signal.
        if !gives_way(action_of(signal as libc::c_int)?) {
            continue;
        }
        // SAFETY: the handler is async-signal-safe.
        unsafe {
            let previous = sigaction(signal, &action)?;
            // Something else may have come first.
            let handler = match previous.handler() {
                SigHandler::SigDfl => libc::SIG_DFL,
                SigHandler::SigIgn => libc::SIG_IGN,
                SigHandler::Handler(handler) => address(handler),
                SigHandler::SigAction(handler) => handler as *const () as libc::sighandler_t,
            };
            if !gives_way(handler) {
                sigaction(signal, &previous)?;
            }
        }
    }
    Ok(())
}

/// End the process as `signal` does without a handler, but cleanly.
pub(crate) fn end_by(signal: Signal) {
    end_now(signal as libc::c_int);
}

/// The handlers of tokio call the one that was there before.
extern "C" fn end_unless_heard(number: libc::c_int) {
    // Something may just have replaced this without listening.
    let unheard = [
        address(end_unless_heard),
        address(end_cleanly),
        libc::SIG_DFL,
    ];
    if action_of(number).map_or(true, |present| unheard.contains(&present)) {
        end_cleanly(number);
    }
}

extern "C" fn end_cleanly(number: libc::c_int) {
    // In this order, because the last holder looks for it after it has left.
    HELD_BACK.store(number, Ordering::SeqCst);
    // SAFETY: the call cannot fail.
    let process = unsafe { libc::getpid() } as u32;
    if HOLDERS.load(Ordering::SeqCst) == 0 || HOLDER.load(Ordering::SeqCst) != process {
        end_now(number);
    }
}

/// Only uses calls that a signal handler may use.
fn end_now(number: libc::c_int) {
    remove_sockets();
    super::tty::regular_mode::restore();
    // SAFETY: both calls may be used here. In a handler, the signal takes effect when
    // that returns.
    unsafe {
        libc::signal(number, libc::SIG_DFL);
        libc::raise(number);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Between fork and exec, a new process has the handlers of this one, and nobody
    /// there would look for a signal that was held back.
    #[test]
    fn a_new_child_process_holds_nothing_back() {
        use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};

        // No other test sends or handles it.
        let signal = Signal::SIGUSR2;
        let _held_back = SignalsHeldBack::new(&[signal]).unwrap();
        let mut child = std::process::Command::new("true");
        // SAFETY: the call is async-signal-safe.
        unsafe { child.pre_exec(move || Ok(nix::sys::signal::raise(signal)?)) };
        let status = child.status().unwrap();
        assert_eq!(status.signal(), Some(signal as i32));
    }
}
