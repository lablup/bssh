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

//! The process of the `SSH_ASKPASS` program, and everything it has started.
//!
//! Neither a signal nor `std::process::exit` drops anything, so programs are
//! registered and `exit` ends them, too. A signal is held back by the caller.

use std::ffi::OsStr;
use std::io;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::process::{ChildStdout, Command, ExitStatus, Stdio};
use std::sync::{Mutex, MutexGuard, Once, PoisonError};
use std::time::{Duration, Instant};

use super::Hint;

/// How long a program may take to react to SIGTERM.
const TERM_LIMIT: Duration = Duration::from_secs(1);
/// SIGKILL can only be delayed by the kernel.
const KILL_LIMIT: Duration = Duration::from_secs(2);
const STEP: Duration = Duration::from_millis(10);

/// Secrets of this process that the program has no use for.
const WITHHELD: [&str; 2] = ["BSSH_PASSWORD", "BSSH_SUDO_PASSWORD"];

struct Registry {
    /// Leaders of their process groups that have not been waited for, so their
    /// IDs cannot belong to other processes.
    running: Vec<libc::pid_t>,
    /// The process is ending and must not start anything anymore.
    is_exiting: bool,
}

/// Locked while a program is started or ended, both of which are bounded.
static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    running: Vec::new(),
    is_exiting: false,
});

fn registry() -> MutexGuard<'static, Registry> {
    REGISTRY.lock().unwrap_or_else(PoisonError::into_inner)
}

extern "C" fn end_at_exit() {
    let mut registry = registry();
    registry.is_exiting = true;
    for leader in registry.running.drain(..) {
        let _ = end(leader);
    }
}

/// A started program. Dropping it ends the program and waits for it.
pub(super) struct Running(libc::pid_t);

impl Running {
    /// Start `program` without a shell. It inherits standard error, gets no
    /// input, and its output is returned unless it only shows a notice.
    pub(super) fn start(
        program: &OsStr,
        text: &str,
        hint: Hint,
    ) -> io::Result<(Self, Option<ChildStdout>)> {
        static AT_EXIT: Once = Once::new();
        AT_EXIT.call_once(|| {
            // SAFETY: the callback is a plain function that does not unwind.
            unsafe { libc::atexit(end_at_exit) };
        });
        if text.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the question contains a NUL byte",
            ));
        }
        let mut command = Command::new(program);
        command.arg(text).stdin(Stdio::null());
        command.stdout(match hint {
            Hint::Question | Hint::Confirmation => Stdio::piped(),
            Hint::Notice => Stdio::null(),
        });
        for name in WITHHELD {
            command.env_remove(name);
        }
        match hint.value() {
            Some(value) => command.env("SSH_ASKPASS_PROMPT", value),
            None => command.env_remove("SSH_ASKPASS_PROMPT"),
        };

        let mut registry = registry();
        if registry.is_exiting {
            return Err(super::interrupted());
        }
        keep_exit_statuses();
        // As late as possible, because other threads open descriptors, too.
        let descriptors = open_descriptors();
        // SAFETY: both calls are async-signal-safe, and nothing is allocated.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                for descriptor in &descriptors {
                    // Closed only by exec, because one of them reports its
                    // failure. One that is closed already does not matter.
                    libc::fcntl(*descriptor, libc::F_SETFD, libc::FD_CLOEXEC);
                }
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        let leader = libc::pid_t::try_from(child.id()).map_err(io::Error::other)?;
        registry.running.push(leader);
        Ok((Self(leader), child.stdout.take()))
    }

    /// Whether the program succeeded, once it has exited. It is not waited for
    /// yet, so its process group keeps its ID.
    pub(super) fn success(&self) -> io::Result<Option<bool>> {
        if registry().running.contains(&self.0) {
            success(self.0)
        } else {
            Err(super::interrupted())
        }
    }

    /// End what an exited program has left behind, and return its status.
    pub(super) fn finish(self) -> io::Result<ExitStatus> {
        let status = self.take(kill);
        // The ID is free now, and dropping `self` must not end its next owner.
        std::mem::forget(self);
        status
    }

    /// Let `end` end and wait for the program, unless `exit` does so already.
    fn take(&self, end: fn(libc::pid_t) -> io::Result<ExitStatus>) -> io::Result<ExitStatus> {
        let mut registry = registry();
        let Some(index) = registry.running.iter().position(|leader| *leader == self.0) else {
            return Err(super::interrupted());
        };
        registry.running.swap_remove(index);
        end(self.0)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.take(end);
    }
}

/// End the group of `leader`, by force if it takes too long.
fn end(leader: libc::pid_t) -> io::Result<ExitStatus> {
    // Fails if other code of the process, such as a `wait` for any child, has
    // taken the program. Its ID may then belong to somebody else.
    has_exited(leader)?;
    signal_group(leader, libc::SIGTERM);
    let deadline = Instant::now() + TERM_LIMIT;
    while !has_exited(leader)? && Instant::now() < deadline {
        std::thread::sleep(STEP);
    }
    kill(leader)
}

#[cfg(test)]
pub(super) fn end_for_test(leader: libc::pid_t) -> io::Result<ExitStatus> {
    end(leader)
}

/// Kill the group of `leader` and wait for the leader.
fn kill(leader: libc::pid_t) -> io::Result<ExitStatus> {
    has_exited(leader)?;
    signal_group(leader, libc::SIGKILL);
    let deadline = Instant::now() + KILL_LIMIT;
    loop {
        let mut status = 0;
        // SAFETY: `status` is writable, and `leader` is a child of this process.
        match unsafe { libc::waitpid(leader, &mut status, libc::WNOHANG) } {
            0 if Instant::now() < deadline => std::thread::sleep(STEP),
            0 => return Err(io::Error::other("the askpass program could not be ended")),
            -1 => match io::Error::last_os_error() {
                error if error.kind() == io::ErrorKind::Interrupted => {}
                error => return Err(error),
            },
            _ => {
                reap_orphans(leader, deadline);
                return Ok(ExitStatus::from_raw(status));
            }
        }
    }
}

/// Wait for the killed processes that `leader` has left behind. They only become
/// children of this process if it is the init process of a container or a
/// subreaper, and would then stay as zombies.
fn reap_orphans(leader: libc::pid_t, deadline: Instant) {
    loop {
        // SAFETY: a null status is allowed. The group keeps its ID while it has
        // members, and only the holder of the registry starts another one.
        match unsafe { libc::waitpid(-leader, std::ptr::null_mut(), libc::WNOHANG) } {
            0 if Instant::now() < deadline => std::thread::sleep(STEP),
            0 => return,
            -1 if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted => return,
            _ => {}
        }
    }
}

fn signal_group(leader: libc::pid_t, signal: libc::c_int) {
    // SAFETY: `leader` was not waited for, so neither ID was given to others.
    unsafe {
        libc::kill(-leader, signal);
        libc::kill(leader, signal);
    }
}

fn has_exited(leader: libc::pid_t) -> io::Result<bool> {
    Ok(success(leader)?.is_some())
}

/// Whether `leader` exited with 0, or `None` while it runs.
fn success(leader: libc::pid_t) -> io::Result<Option<bool>> {
    loop {
        // SAFETY: all-zero is a valid siginfo_t, which waitid may fill in.
        let (result, info) = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let options = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
            let result = libc::waitid(libc::P_PID, leader as libc::id_t, &mut info, options);
            (result, info)
        };
        if result == 0 {
            // Stays zero while the program runs. macOS also reports a stop.
            return Ok(match info.si_code {
                // SAFETY: waitid has filled in the status of a child.
                libc::CLD_EXITED => Some(unsafe { info.si_status() } == 0),
                libc::CLD_KILLED | libc::CLD_DUMPED => Some(false),
                _ => None,
            });
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// The descriptors above standard error. Those this program opens are closed by
/// exec anyway, but it may have inherited others.
fn open_descriptors() -> Vec<libc::c_int> {
    let Ok(entries) = std::fs::read_dir("/dev/fd") else {
        return (3..1024).collect();
    };
    entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .filter(|descriptor| *descriptor > libc::STDERR_FILENO)
        .collect()
}

/// A parent may have left SIGCHLD ignored, and then no exit status is kept.
fn keep_exit_statuses() {
    // SAFETY: a null action only queries the current one, and all-zero is a
    // valid sigaction. The default action of SIGCHLD does nothing.
    unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut current) == 0
            && current.sa_sigaction == libc::SIG_IGN
        {
            libc::signal(libc::SIGCHLD, libc::SIG_DFL);
        }
    }
}
