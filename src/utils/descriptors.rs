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

//! The descriptors of this process, and what programs get of them: standard
//! input, output and error, and no other.
//!
//! Descriptors are opened with the close-on-exec flag where the system can do
//! that in one step. Some calls need a second step for it, such as `openpty`,
//! and on macOS also sockets and pipes. A program that another thread starts in
//! between would get them, and could then use the terminals, connections and
//! files of others, or keep them open. So the new process sets the flag for all
//! of its descriptors, right before it becomes the program.
//!
//! A server and a client with many hosts need many descriptors, and can raise the
//! limit for themselves. Some programs cannot deal with numbers above the usual limit, so they get the
//! limit back that this process was started with.

use std::io;
use std::process::Command;

/// Keep the descriptors that this process has now from all programs that it
/// starts. It can still use them itself, so `-F <(command)` works.
///
/// Its parent may have left them open. They may be secret, and a process that
/// stays in the background would keep them open. OpenSSH closes them all when it
/// starts. A program that starts while other threads open descriptors also needs
/// [`only_standard_streams`].
#[cfg(unix)]
pub fn keep_from_children() {
    // This fails for no descriptor that is open.
    let _ = close_others_on_exec();
}

/// Nothing is inherited without a request on other systems.
#[cfg(not(unix))]
pub fn keep_from_children() {}

/// Start the program of `command` with its three standard streams only.
///
/// Call this after everything else that the new process has to do, because it
/// covers only descriptors that are open then.
#[cfg(unix)]
pub(crate) fn only_standard_streams(command: &mut Command) {
    use std::os::unix::process::CommandExt as _;

    let limit = limit::original();
    // SAFETY: between fork and exec, the functions make system calls and use
    // the stack. They neither allocate nor take a lock.
    unsafe {
        command.pre_exec(move || {
            // This needs the limit up to which there may be descriptors.
            close_others_on_exec()?;
            limit.map_or(Ok(()), limit::set)
        });
    }
}

/// Nothing is inherited without a request on other systems.
#[cfg(not(unix))]
pub(crate) fn only_standard_streams(_command: &mut Command) {}

/// Raise the limit of open files of this process as far as the system allows.
/// Programs that start with [`only_standard_streams`] do not get it.
#[cfg(unix)]
pub fn raise_limit() -> io::Result<()> {
    limit::raise()
}

/// There is no such limit on other systems.
#[cfg(not(unix))]
pub fn raise_limit() -> io::Result<()> {
    Ok(())
}

/// How many files this process may keep open beside the connections of `hosts` that
/// run at a time.
pub(crate) fn beside_connections(hosts: usize) -> usize {
    /// For the connection, and for the pipes of a `ProxyCommand` and its process.
    const PER_HOST: usize = 4;
    /// For everything else, such as the agent and the terminal.
    const OTHERS: usize = 64;

    #[cfg(unix)]
    let limit = limit::get().map_or(0, |limit| limit.rlim_cur);
    #[cfg(not(unix))]
    let limit = u64::MAX;
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    limit.saturating_sub(hosts.saturating_mul(PER_HOST).saturating_add(OTHERS))
}

/// Whether the system had no descriptor, process or memory left, which may be
/// different a moment later.
pub(crate) fn is_from_shortage(error: &anyhow::Error) -> bool {
    let mut errors = error.chain().filter_map(|cause| cause.downcast_ref());
    errors.any(is_shortage)
}

pub(crate) fn is_shortage(error: &io::Error) -> bool {
    #[cfg(unix)]
    if let Some(code) = error.raw_os_error() {
        return [
            libc::EMFILE,
            libc::ENFILE,
            libc::EAGAIN,
            libc::ENOMEM,
            libc::ENOBUFS,
        ]
        .contains(&code);
    }
    error.kind() == io::ErrorKind::OutOfMemory
}

#[cfg(unix)]
use of_unix::close_others_on_exec;

/// The limit of open files. Only the part that a process may change itself is
/// ever changed.
#[cfg(unix)]
mod limit {
    use std::io;
    use std::sync::OnceLock;

    /// The limit before [`raise`] has changed it.
    static ORIGINAL: OnceLock<libc::rlim_t> = OnceLock::new();

    pub(super) fn original() -> Option<libc::rlim_t> {
        ORIGINAL.get().copied()
    }

    pub(super) fn get() -> io::Result<libc::rlimit> {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: the call only writes the structure.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(limit)
    }

    /// This only makes system calls.
    pub(super) fn set(limit: libc::rlim_t) -> io::Result<()> {
        let highest = get()?.rlim_max;
        let limit = libc::rlimit {
            rlim_cur: limit.min(highest),
            rlim_max: highest,
        };
        // SAFETY: the call only reads the structure.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn raise() -> io::Result<()> {
        let limit = get()?;
        let highest = highest(limit.rlim_max)?;
        if limit.rlim_cur >= highest {
            return Ok(());
        }
        ORIGINAL.get_or_init(|| limit.rlim_cur);
        set(highest)
    }

    /// macOS has a second limit, and refuses to set the first one above it.
    #[cfg(target_os = "macos")]
    fn highest(limit: libc::rlim_t) -> io::Result<libc::rlim_t> {
        let mut most: libc::c_int = 0;
        let mut size = std::mem::size_of_val(&most);
        // SAFETY: the name ends with a null character, and the call writes at
        // most `size` bytes.
        let result = unsafe {
            libc::sysctlbyname(
                c"kern.maxfilesperproc".as_ptr(),
                (&raw mut most).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(limit.min(libc::rlim_t::try_from(most).unwrap_or(limit)))
    }

    #[cfg(not(target_os = "macos"))]
    #[expect(clippy::unnecessary_wraps, reason = "it can fail on macOS")]
    fn highest(limit: libc::rlim_t) -> io::Result<libc::rlim_t> {
        Ok(limit)
    }
}

#[cfg(unix)]
mod of_unix {
    use std::io;

    const FIRST: libc::c_int = libc::STDERR_FILENO + 1;

    /// Have exec close all descriptors but the standard streams.
    ///
    /// They are not closed at once, because the standard library uses one of
    /// them to report that exec has failed.
    pub(super) fn close_others_on_exec() -> io::Result<()> {
        if in_one_step() {
            return Ok(());
        }
        match in_list() {
            Some(result) => result,
            None => one_by_one(),
        }
    }

    /// Whether the kernel has done it for all. Linux can since 5.11, but a
    /// sandbox may not allow it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn in_one_step() -> bool {
        // SAFETY: the call has no pointers, and only changes flags.
        let result = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                FIRST as libc::c_uint,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            )
        };
        result == 0
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(super) fn in_one_step() -> bool {
        false
    }

    /// Do it for the open descriptors that the kernel lists. `None` if there is
    /// no complete list.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn in_list() -> Option<io::Result<()>> {
        /// The kernel writes structures here, which start at multiples of 8.
        #[repr(align(8))]
        struct Entries([u8; 4096]);
        /// Where `struct linux_dirent64` has the length of an entry, and its
        /// name.
        const LENGTH: usize = 16;
        const NAME: usize = 19;

        // SAFETY: the path ends with a null character.
        let directory = unsafe {
            libc::open(
                c"/proc/self/fd".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if directory == -1 {
            return None;
        }
        let mut entries = Entries([0; 4096]);
        let result = loop {
            // SAFETY: the kernel writes at most the given length.
            let length = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    directory,
                    entries.0.as_mut_ptr(),
                    entries.0.len(),
                )
            };
            let Ok(length) = usize::try_from(length) else {
                break None;
            };
            if length == 0 {
                break Some(Ok(()));
            }
            let mut rest = entries.0.get(..length)?;
            while let (Some(&[low, high]), Some(name)) =
                (rest.get(LENGTH..LENGTH + 2), rest.get(NAME..))
            {
                if let Some(descriptor) = number(name)
                    && let Err(error) = close_on_exec(descriptor)
                {
                    return Some(Err(error));
                }
                let entry = usize::from(u16::from_ne_bytes([low, high]));
                rest = rest.get(entry.max(1)..).unwrap_or_default();
            }
        };
        // SAFETY: nothing else uses this descriptor.
        unsafe { libc::close(directory) };
        result
    }

    /// The number that `name` is, up to its null character.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn number(name: &[u8]) -> Option<libc::c_int> {
        let mut number: libc::c_int = 0;
        for (index, byte) in name.iter().enumerate() {
            match byte {
                0 if index > 0 => return Some(number),
                b'0'..=b'9' => {
                    number = number
                        .checked_mul(10)?
                        .checked_add(libc::c_int::from(byte - b'0'))?;
                }
                _ => return None,
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    pub(super) fn in_list() -> Option<io::Result<()>> {
        /// Far more than usual. With more, the slower way is taken.
        const MAX: usize = 2048;
        const EMPTY: libc::proc_fdinfo = libc::proc_fdinfo {
            proc_fd: 0,
            proc_fdtype: 0,
        };
        let mut open = [EMPTY; MAX];
        let size = libc::c_int::try_from(std::mem::size_of_val(&open)).ok()?;
        // SAFETY: this is one system call, which writes at most `size` bytes.
        let written = unsafe {
            libc::proc_pidinfo(
                libc::getpid(),
                libc::PROC_PIDLISTFDS,
                0,
                open.as_mut_ptr().cast(),
                size,
            )
        };
        let count = usize::try_from(written).ok()? / std::mem::size_of_val(&EMPTY);
        if count == 0 || count >= MAX {
            return None;
        }
        for entry in &open[..count] {
            if let Err(error) = close_on_exec(entry.proc_fd) {
                return Some(Err(error));
            }
        }
        Some(Ok(()))
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    pub(super) fn in_list() -> Option<io::Result<()>> {
        None
    }

    /// Do it for every number that a descriptor can have.
    pub(super) fn one_by_one() -> io::Result<()> {
        /// Linux allows no more by default. A container may have a limit of a
        /// billion, which would take minutes.
        const MAX: libc::c_int = 1 << 20;
        let limit = super::limit::get()?.rlim_cur;
        let limit = libc::c_int::try_from(limit).unwrap_or(MAX).min(MAX);
        // macOS has a second limit, which the first one may be far above.
        #[cfg(target_os = "macos")]
        // SAFETY: this is one system call without arguments.
        let limit = limit.min(unsafe { libc::getdtablesize() });
        for descriptor in FIRST..limit {
            close_on_exec(descriptor)?;
        }
        Ok(())
    }

    /// A descriptor that is not open needs nothing.
    fn close_on_exec(descriptor: libc::c_int) -> io::Result<()> {
        if descriptor < FIRST {
            return Ok(());
        }
        // SAFETY: this only changes a flag of the descriptor.
        if unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) } != -1 {
            return Ok(());
        }
        match io::Error::last_os_error() {
            error if error.raw_os_error() == Some(libc::EBADF) => Ok(()),
            error => Err(error),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::process::CommandExt as _;

    use super::*;

    /// A descriptor that programs inherit, with a number of at least `minimum`.
    fn inherited(minimum: libc::c_int) -> OwnedFd {
        let file = File::open("/dev/null").unwrap();
        // SAFETY: the result is a new descriptor that nothing else owns.
        unsafe {
            let copy = libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, minimum);
            assert_ne!(copy, -1, "{}", io::Error::last_os_error());
            OwnedFd::from_raw_fd(copy)
        }
    }

    /// Whether `test` finds the descriptor among its own.
    fn is_inherited(command: &mut Command) -> bool {
        command.status().unwrap().success()
    }

    #[test]
    fn programs_get_the_standard_streams_only() {
        type Way = fn() -> io::Result<()>;
        let ways: [(&str, Way); 4] = [
            ("the best", close_others_on_exec),
            ("one step", || {
                // Not every system has it.
                if of_unix::in_one_step() {
                    Ok(())
                } else {
                    close_others_on_exec()
                }
            }),
            ("a list", || {
                of_unix::in_list().unwrap_or_else(of_unix::one_by_one)
            }),
            ("one by one", of_unix::one_by_one),
        ];
        let open = [inherited(3), inherited(200)];
        for descriptor in &open {
            let number = descriptor.as_raw_fd();
            let test = || {
                let mut command = Command::new("test");
                command.args(["-e", &format!("/dev/fd/{number}")]);
                command
            };
            assert!(is_inherited(&mut test()), "{number}");
            for (name, way) in ways {
                let mut command = test();
                // SAFETY: the functions are made for this place.
                unsafe { command.pre_exec(way) };
                assert!(!is_inherited(&mut command), "{number} {name}");
            }
        }
    }

    /// The standard library reports it through a descriptor of its own.
    #[test]
    fn a_program_that_does_not_exist_is_reported() {
        let mut command = Command::new("/nowhere/program");
        only_standard_streams(&mut command);
        let error = command.spawn().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn the_standard_streams_stay() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "cat; echo error >&2"]);
        command.stdin(File::open("/etc/hosts").unwrap());
        only_standard_streams(&mut command);
        let output = command.output().unwrap();
        assert_eq!(output.stdout, std::fs::read("/etc/hosts").unwrap());
        assert_eq!(output.stderr, b"error\n");
    }
}
