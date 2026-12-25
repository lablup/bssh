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

//! The regular mode of the terminal, while a session of lines changes it.

use std::sync::Once;
use std::sync::atomic::{AtomicPtr, Ordering};

use nix::sys::signal::Signal;
use nix::sys::termios::Termios;

use crate::utils::socket_file::clean_up_after;

static REGULAR: AtomicPtr<libc::termios> = AtomicPtr::new(std::ptr::null_mut());

/// Puts the regular mode back when it is dropped, and also if `exit` or a signal ends
/// the process, which drop nothing. A shell takes over what a program leaves behind,
/// and would have no Ctrl+C on systems where the key gets another signal.
pub(crate) struct RegularMode;

impl RegularMode {
    pub(crate) fn new(regular: &Termios) -> Self {
        static REGISTER: Once = Once::new();

        // It is never freed, because a signal may come while it is in use.
        let regular = Box::leak(Box::new(regular.clone().into()));
        REGULAR.store(regular, Ordering::SeqCst);
        REGISTER.call_once(|| {
            // SAFETY: the callback is a plain function that does not unwind.
            // Without it a failed registration only loses the restoration.
            unsafe { libc::atexit(restore) };
            // The session handles the other signals and then leaves with `exit`.
            let _ = clean_up_after(&[Signal::SIGHUP, Signal::SIGQUIT]);
        });
        Self
    }
}

impl Drop for RegularMode {
    fn drop(&mut self) {
        restore();
    }
}

/// Puts the mode back, if a [`RegularMode`] exists. Only uses calls that a signal
/// handler may use.
pub(crate) extern "C" fn restore() {
    let mode = REGULAR.swap(std::ptr::null_mut(), Ordering::SeqCst);
    if mode.is_null() {
        return;
    }
    // SAFETY: the pointer stays valid for the whole process.
    unsafe {
        let front = libc::tcgetpgrp(libc::STDIN_FILENO);
        // In the background, the mode is that of another program, and an attempt would
        // stop this process.
        if front == -1 || front == libc::getpgrp() {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, mode);
        }
    }
}
