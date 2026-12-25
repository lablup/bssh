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

//! Removes the files of sockets when the process ends.

use std::ffi::CString;
use std::fs::Metadata;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Once;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};

/// Removes a socket also when `exit` or a signal ends the process, which drops
/// nothing. Works until this is dropped, which leaves the file alone.
#[derive(Debug)]
pub(crate) struct RemovalAtExit(&'static SocketFile);

impl RemovalAtExit {
    /// `paths` are all names of the socket. `signals` are those whose default action
    /// would leave it behind.
    pub(crate) fn new(paths: &[&Path], socket: &Metadata, signals: &[Signal]) -> io::Result<Self> {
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
        let removal = Self(file);
        // SAFETY: the callback is a plain function that does not unwind.
        // Without it a failed registration only leaves the socket behind.
        REGISTER.call_once(|| unsafe {
            libc::atexit(remove_sockets);
        });
        clean_up_after(signals)?;
        Ok(removal)
    }
}

impl Drop for RemovalAtExit {
    fn drop(&mut self) {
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

/// The first one of a list that only grows.
static SOCKETS: AtomicPtr<SocketFile> = AtomicPtr::new(std::ptr::null_mut());

/// Removes what [`RemovalAtExit`] stands for, if this process has sockets. For
/// code that ends the process with the default action of a signal. Only uses
/// calls that a signal handler may use.
#[allow(clippy::unnecessary_cast)]
pub(crate) extern "C" fn remove_sockets() {
    // SAFETY: the pointers are null or stay valid for the whole process.
    // lstat(2) fills `status` if it succeeds, and the paths end with a null.
    unsafe {
        let mut next = SOCKETS.load(Ordering::SeqCst);
        while let Some(socket) = next.as_ref() {
            next = socket.next.load(Ordering::SeqCst);
            if libc::getpid() as u32 != socket.process || !socket.exists.load(Ordering::SeqCst) {
                continue;
            }
            for path in &socket.paths {
                let mut status = MaybeUninit::<libc::stat>::uninit();
                if libc::lstat(path.as_ptr(), status.as_mut_ptr()) != 0 {
                    continue;
                }
                let status = status.assume_init();
                if status.st_dev as u64 == socket.device && status.st_ino as u64 == socket.inode {
                    libc::unlink(path.as_ptr());
                }
            }
        }
    }
}

/// Let `signals`, whose default action ends the process, first remove its sockets and
/// restore the mode of the terminal.
pub(crate) fn clean_up_after(signals: &[Signal]) -> io::Result<()> {
    // What a session or a prompt installs comes before this and goes away again.
    // What was ignored stays ignored.
    handle(signals, |previous| matches!(previous, SigHandler::SigDfl))
}

/// Let `signals` end the process in this way also if something else handles them by
/// now, which nobody listens to anymore.
pub(crate) fn end_cleanly_after(signals: &[Signal]) -> io::Result<()> {
    handle(signals, |previous| !matches!(previous, SigHandler::SigIgn))
}

/// Handle those of `signals` whose present action `gives_way`.
fn handle(signals: &[Signal], gives_way: impl Fn(SigHandler) -> bool) -> io::Result<()> {
    let action = SigAction::new(
        SigHandler::Handler(end_cleanly),
        SaFlags::empty(),
        SigSet::empty(),
    );
    for &signal in signals {
        // SAFETY: the handler is async-signal-safe.
        unsafe {
            let previous = sigaction(signal, &action)?;
            if !gives_way(previous.handler()) {
                sigaction(signal, &previous)?;
            }
        }
    }
    Ok(())
}

/// End the process as `signal` does without a handler, but cleanly.
pub(crate) fn end_by(signal: Signal) {
    end_cleanly(signal as libc::c_int);
}

extern "C" fn end_cleanly(number: libc::c_int) {
    remove_sockets();
    super::tty::regular_mode::restore();
    // SAFETY: both calls may be used here. The signal takes effect when this
    // handler returns.
    unsafe {
        libc::signal(number, libc::SIG_DFL);
        libc::raise(number);
    }
}
