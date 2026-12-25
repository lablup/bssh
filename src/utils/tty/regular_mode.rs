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

struct Regular {
    mode: libc::termios,
    /// A new child process has the handlers of its parent for a moment.
    process: libc::pid_t,
}

static REGULAR: AtomicPtr<Regular> = AtomicPtr::new(std::ptr::null_mut());

/// Puts the regular mode back when it is dropped, and also if `exit` or a signal ends
/// the process, which drop nothing. A shell takes over what a program leaves behind,
/// and would have no Ctrl+C on systems where the key gets another signal.
pub(crate) struct RegularMode;

impl RegularMode {
    pub(crate) fn new(regular: &Termios) -> Self {
        static REGISTER: Once = Once::new();

        // It is never freed, because a signal may come while it is in use.
        let regular = Box::leak(Box::new(Regular {
            mode: regular.clone().into(),
            // SAFETY: the call cannot fail.
            process: unsafe { libc::getpid() },
        }));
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
    let regular = REGULAR.swap(std::ptr::null_mut(), Ordering::SeqCst);
    // SAFETY: the pointer is null or stays valid for the whole process.
    unsafe {
        let Some(Regular { mode, process }) = regular.as_ref() else {
            return;
        };
        if libc::getpid() != *process {
            return;
        }
        let front = libc::tcgetpgrp(libc::STDIN_FILENO);
        // In the background, the mode is that of another program, and an attempt would
        // stop this process.
        if front == -1 || front == libc::getpgrp() {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, mode);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Stdio};

    use nix::sys::termios::{LocalFlags, tcgetattr};

    use super::*;
    use crate::utils::tty::session::set_mode;

    /// Between fork and exec, a new process has the handlers of this one.
    #[test]
    fn a_new_child_process_leaves_the_terminal_alone() {
        const HAS_TERMINAL: &str = "BSSH_TEST_HAS_TERMINAL";
        if std::env::var_os(HAS_TERMINAL).is_some() {
            check_child_process();
            return;
        }
        let name = std::thread::current().name().unwrap().to_string();
        let pty = nix::pty::openpty(None, None).unwrap();
        let mut test = Command::new(std::env::current_exe().unwrap());
        test.args(["--exact", &name, "--nocapture"])
            .env(HAS_TERMINAL, "")
            .stdin(Stdio::from(pty.slave));
        // SAFETY: the calls are async-signal-safe, and standard input is a terminal.
        unsafe {
            test.pre_exec(|| {
                nix::unistd::setsid()?;
                nix::errno::Errno::result(libc::ioctl(0, libc::TIOCSCTTY as _, 0))?;
                Ok(())
            });
        }
        let output = test.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let output = String::from_utf8_lossy(&output.stdout);
        assert!(output.contains("1 passed"), "{output}");
    }

    fn check_child_process() {
        let echoes = || {
            let mode = tcgetattr(std::io::stdin()).unwrap();
            mode.local_flags.contains(LocalFlags::ECHO)
        };
        let regular = tcgetattr(std::io::stdin()).unwrap();
        let mut changed = regular.clone();
        changed.local_flags.toggle(LocalFlags::ECHO);
        set_mode(&changed).unwrap();
        let is_regular = || echoes() == regular.local_flags.contains(LocalFlags::ECHO);
        let guard = RegularMode::new(&regular);
        // SAFETY: the child process only does what a signal handler may do.
        unsafe {
            let child = libc::fork();
            if child == 0 {
                restore();
                libc::_exit(0);
            }
            assert_eq!(libc::waitpid(child, std::ptr::null_mut(), 0), child);
        }
        assert!(!is_regular(), "the child process has changed the mode");
        drop(guard);
        assert!(is_regular(), "this process has not");
    }
}
