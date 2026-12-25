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

//! How bssh-server starts the shell of a user, for a session or one command.
//!
//! A program gets nothing of the server: its environment comes from the
//! configuration (see [`super::environment`]), it has only the three standard
//! streams, signals have their default action, and it leads a session of its
//! own. So it cannot reach the terminal that the server was started from.

use std::collections::HashMap;
#[cfg(unix)]
use std::ffi::{CStr, CString};
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use anyhow::Result;
use tokio::process::Command;

use super::environment;
use crate::shared::auth_types::UserInfo;
use crate::utils::descriptors::only_standard_streams;

/// What the shell of a user does.
#[derive(Clone, Copy, Debug)]
pub(super) enum Use<'a> {
    /// Read commands from its input, as a login shell.
    Login,
    /// Run one command. This is no login shell.
    Command(&'a OsStr),
}

/// Why `shell` cannot be the shell of a user. OpenSSH asks the same.
pub(super) fn shell_problem(shell: &Path) -> Option<&'static str> {
    match shell.metadata() {
        Err(_) => Some("does not exist"),
        Ok(metadata) if !is_program(&metadata) => Some("is not an executable file"),
        Ok(_) => None,
    }
}

fn is_program(metadata: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    metadata.is_file()
}

/// Where a program starts.
///
/// A user may have no home, or may not enter it. The program then starts in
/// `/`, after a message on its standard error in the words of OpenSSH.
#[cfg(unix)]
pub(super) struct StartDirectory {
    path: CString,
    message: Vec<u8>,
}

#[cfg(unix)]
impl StartDirectory {
    pub fn new(directory: &Path) -> std::io::Result<Self> {
        let path = directory.as_os_str().as_bytes();
        let name = String::from_utf8_lossy(path).replace(char::is_control, "?");
        Ok(Self {
            path: CString::new(path)?,
            message: format!("Could not chdir to home directory {name}: ").into(),
        })
    }

    /// Enter it. This runs in the process of the program, with the account and
    /// the standard error of the program, and only makes system calls.
    pub fn enter(&self) -> std::io::Result<()> {
        use nix::libc;

        let change = |path: &CStr| {
            // SAFETY: the path ends with a null character.
            match unsafe { libc::chdir(path.as_ptr()) } {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        };
        let Err(error) = change(&self.path) else {
            return Ok(());
        };
        // `strerror` may allocate, which is not safe here.
        let reason: &[u8] = match error.raw_os_error() {
            Some(libc::ENOENT) => b"No such file or directory",
            Some(libc::EACCES) => b"Permission denied",
            Some(libc::ENOTDIR) => b"Not a directory",
            Some(libc::ELOOP) => b"Too many levels of symbolic links",
            Some(libc::EIO) => b"Input/output error",
            Some(libc::ESTALE) => b"Stale file handle",
            _ => b"The directory cannot be entered",
        };
        for part in [&self.message, reason, b"\n"] {
            // SAFETY: the pointer and the length are those of a slice. Nobody
            // can be told that this fails.
            let _ = unsafe { libc::write(libc::STDERR_FILENO, part.as_ptr().cast(), part.len()) };
        }
        change(c"/")
    }
}

/// The shell of `user` in `directory`, without its standard streams. `env` is
/// the environment of all users, `term` the type of the terminal.
pub(super) fn shell(
    user: &UserInfo,
    env: &HashMap<String, String>,
    term: Option<&str>,
    directory: &Path,
    purpose: Use<'_>,
) -> Result<Command> {
    // The error of the start names neither.
    if let Some(problem) = shell_problem(&user.shell) {
        anyhow::bail!("The shell {problem}: {}", user.shell.display());
    }
    let mut command = Command::new(&user.shell);
    // As with OpenSSH, so that each kind of shell understands it.
    let mut name = OsString::new();
    if let Use::Login = purpose {
        name.push("-");
    }
    name.push(user.shell.file_name().unwrap_or(user.shell.as_os_str()));
    #[cfg(unix)]
    command.arg0(name);
    if let Use::Command(text) = purpose {
        command.arg("-c").arg(text);
    }
    environment::set(&mut command, user, env, term);
    command.kill_on_drop(true);
    #[cfg(unix)]
    {
        let directory = StartDirectory::new(directory)?;
        // SAFETY: both functions only make system calls.
        unsafe {
            command.pre_exec(lead_session);
            command.pre_exec(move || directory.enter());
        }
    }
    #[cfg(not(unix))]
    command.current_dir(directory);
    Ok(command)
}

/// Finish `command` after everything else that its process does before it
/// becomes the program.
pub(super) fn spawn(mut command: Command) -> std::io::Result<tokio::process::Child> {
    only_standard_streams(command.as_std_mut());
    command.spawn()
}

/// Start a session, and so a process group with the ID of the process.
#[cfg(unix)]
fn lead_session() -> std::io::Result<()> {
    use nix::libc;

    // Whoever started the server may have left them ignored, as `nohup` does.
    // The program would then not notice the end of its terminal, or Ctrl+C.
    for signal in [
        libc::SIGHUP,
        libc::SIGINT,
        libc::SIGQUIT,
        libc::SIGTERM,
        libc::SIGALRM,
        libc::SIGCHLD,
        libc::SIGUSR1,
        libc::SIGUSR2,
        libc::SIGTSTP,
        libc::SIGTTIN,
        libc::SIGTTOU,
    ] {
        // SAFETY: the default action has no handler.
        if unsafe { libc::signal(signal, libc::SIG_DFL) } == libc::SIG_ERR {
            return Err(std::io::Error::last_os_error());
        }
    }
    // The same for signals that are blocked.
    // SAFETY: the set is filled before it is used, and both are on the stack.
    let result = unsafe {
        let mut none = std::mem::MaybeUninit::uninit();
        libc::sigemptyset(none.as_mut_ptr());
        libc::sigprocmask(libc::SIG_SETMASK, none.as_ptr(), std::ptr::null_mut())
    };
    if result == -1 {
        return Err(std::io::Error::last_os_error());
    }
    nix::unistd::setsid()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shell_is_an_executable_file() {
        assert_eq!(shell_problem(Path::new("/bin/sh")), None);
        for (path, problem) in [
            ("/nowhere/sh", "does not exist"),
            ("/etc/hosts", "is not an executable file"),
            ("/bin", "is not an executable file"),
        ] {
            assert_eq!(shell_problem(Path::new(path)), Some(problem), "{path}");
        }
    }
}
