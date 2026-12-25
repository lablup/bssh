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

//! The commands of `Match exec`.

use anyhow::{Context, Result};
#[cfg(unix)]
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::utils::diagnostics::stderr_of_children;

/// OpenSSH waits as long as the command runs. A run with many hosts must not
/// hang, but a slow command must not be taken for one that fails either.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Run `command`, whose tokens are already expanded, in the shell of the user.
///
/// It matches if the exit status is 0. As in OpenSSH, it is an error if the
/// shell does not start or the command is killed. A timeout is one, too: without
/// a result, nobody knows whether the settings of the block apply.
pub(in crate::ssh::ssh_config) fn execute_match_command(command: &str) -> Result<bool> {
    execute_in_shell(command, &user_shell(), TIMEOUT)
}

fn execute_in_shell(command: &str, shell: &OsStr, timeout: Duration) -> Result<bool> {
    validate_exec_command(command)?;
    tracing::debug!("Executing Match exec command: {command}");
    let mut shell = shell_command(shell, command)?;
    // As in OpenSSH, it stays in the process group of bssh: Ctrl+C ends it, too,
    // and it can ask a question on the terminal. Its messages are shown, because
    // all hosts are evaluated before the first connection prints something.
    shell
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr_of_children().context("Cannot use the log file for Match exec")?);

    let mut child = shell
        .spawn()
        .context("The shell for Match exec does not start")?;
    let status = wait_for_match_command(&mut child, timeout)?;
    let code = status
        .code()
        .with_context(|| format!("The command of Match exec ended abnormally ({status})"))?;
    tracing::debug!("Match exec command returned status {code}");
    Ok(code == 0)
}

fn wait_for_match_command(
    child: &mut Child,
    timeout: Duration,
) -> Result<std::process::ExitStatus> {
    let started = Instant::now();
    // Most commands are short, and there can be one for each of many hosts.
    let mut pause = Duration::from_millis(1);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if started.elapsed() < timeout => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_millis(20));
            }
            Ok(None) => {
                kill_match_process(child);
                anyhow::bail!(
                    "The command of Match exec did not end within {} seconds",
                    timeout.as_secs()
                );
            }
            Err(error) => {
                kill_match_process(child);
                return Err(error).context("Cannot wait for the command of Match exec");
            }
        }
    }
}

#[cfg(windows)]
fn user_shell() -> OsString {
    "cmd.exe".into()
}

#[cfg(not(windows))]
fn user_shell() -> OsString {
    std::env::var_os("SHELL").unwrap_or_else(|| "/bin/sh".into())
}

fn shell_command(shell: &OsStr, command: &str) -> Result<Command> {
    #[cfg(unix)]
    nix::unistd::access(shell, nix::unistd::AccessFlags::X_OK).with_context(|| {
        format!(
            "The shell '{}' from the environment variable SHELL is not executable",
            shell.to_string_lossy()
        )
    })?;
    let mut process = Command::new(shell);
    process.arg(if cfg!(windows) { "/C" } else { "-c" });
    process.arg(command);
    crate::utils::descriptors::only_standard_streams(&mut process);
    Ok(process)
}

/// End the shell and all processes that it started.
#[cfg(unix)]
fn kill_match_process(child: &mut std::process::Child) {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    // Without their parent, nothing says that they belong to the command.
    let descendants = descendants(child.id());
    let _ = child.kill();
    for pid in descendants
        .into_iter()
        .filter_map(|pid| pid.try_into().ok())
    {
        let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
    }
    let _ = child.wait();
}

/// All processes with their parents. Small Linux systems have no `ps`.
#[cfg(target_os = "linux")]
fn processes() -> Vec<(u32, u32)> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let with_parent = |entry: std::fs::DirEntry| {
        let pid = entry.file_name().to_str()?.parse().ok()?;
        let stat = std::fs::read(entry.path().join("stat")).ok()?;
        let stat = String::from_utf8_lossy(&stat);
        // `PID (NAME) STATE PARENT ...`, where the name may have any characters.
        let (_, after_name) = stat.rsplit_once(") ")?;
        Some((pid, after_name.split(' ').nth(1)?.parse().ok()?))
    };
    entries.flatten().filter_map(with_parent).collect()
}

/// All processes with their parents. Without `ps`, none.
#[cfg(all(unix, not(target_os = "linux")))]
fn processes() -> Vec<(u32, u32)> {
    let mut ps = Command::new("ps");
    ps.args(["-A", "-o", "pid=", "-o", "ppid="]);
    let output = ps.stdin(Stdio::null()).stderr(Stdio::null()).output();
    let output = output.map(|output| output.stdout).unwrap_or_default();
    let with_parent = |line: &str| {
        let mut ids = line.split_whitespace().map(str::parse);
        Some((ids.next()?.ok()?, ids.next()?.ok()?))
    };
    let output = String::from_utf8_lossy(&output);
    output.lines().filter_map(with_parent).collect()
}

/// The processes that `process` and its children started.
#[cfg(unix)]
fn descendants(process: u32) -> Vec<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for (pid, parent) in processes() {
        children.entry(parent).or_default().push(pid);
    }
    let mut found = children.remove(&process).unwrap_or_default();
    let mut index = 0;
    while let Some(pid) = found.get(index) {
        found.extend(children.remove(pid).unwrap_or_default());
        index += 1;
    }
    found
}

#[cfg(not(unix))]
fn kill_match_process(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Refuse a command that is too long or has control characters. The command is
/// from a trusted file, so it may use everything that a shell understands.
fn validate_exec_command(command: &str) -> Result<()> {
    const MAX_COMMAND_LENGTH: usize = 8192;
    if command.len() > MAX_COMMAND_LENGTH {
        anyhow::bail!(
            "Match exec command is too long ({} bytes). Maximum allowed is {} bytes.",
            command.len(),
            MAX_COMMAND_LENGTH
        );
    }

    if command
        .chars()
        .any(|character| character.is_control() && character != '\t')
    {
        anyhow::bail!("Match exec command contains a control character");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn shell() -> &'static OsStr {
        OsStr::new("/bin/sh")
    }

    #[test]
    fn validation_preserves_shell_grammar_and_bounds_untrusted_size() {
        for command in [
            "test -f /tmp/file",
            "printf x | grep x",
            "false || true",
            "value=$(printf x); test \"$value\" = x",
            "printf x > /tmp/match-exec-output",
        ] {
            assert!(validate_exec_command(command).is_ok(), "{command}");
        }
        assert!(validate_exec_command(&"x".repeat(8192)).is_ok());
        assert!(validate_exec_command(&"x".repeat(8193)).is_err());
        assert!(validate_exec_command("printf x\nprintf y").is_err());
        assert!(validate_exec_command("printf \0").is_err());
    }

    #[test]
    #[cfg(unix)]
    fn the_exit_status_of_the_shell_is_the_result() {
        for (command, expected) in [
            (
                "value=$(printf shell); test \"$value\" = shell && true",
                true,
            ),
            ("false || true", true),
            ("true && false", false),
            ("test -d /", true),
            ("exit 3", false),
            ("nonexistent_command_12345", false),
        ] {
            let result = execute_in_shell(command, shell(), TIMEOUT).unwrap();
            assert_eq!(result, expected, "{command}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn without_an_exit_status_there_is_no_result() {
        let error = execute_in_shell("kill -9 $$", shell(), TIMEOUT).unwrap_err();
        assert!(error.to_string().contains("abnormally"), "{error}");

        let error = execute_in_shell("true", OsStr::new("/dev/null"), TIMEOUT).unwrap_err();
        assert!(error.to_string().contains("not executable"), "{error}");
    }

    /// The other process would keep the pipe open.
    #[test]
    #[cfg(unix)]
    fn a_timeout_is_an_error_and_ends_all_processes() {
        use std::io::Read as _;

        let directory = tempfile::tempdir().unwrap();
        let fifo = directory.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let path = fifo.clone();
        let reader = std::thread::spawn(move || {
            let mut text = String::new();
            let mut fifo = std::fs::File::open(path).unwrap();
            fifo.read_to_string(&mut text).unwrap();
        });
        let command = format!("(exec sleep 600) > '{}' & sleep 600", fifo.display());
        let error = execute_in_shell(&command, shell(), Duration::from_secs(1)).unwrap_err();
        assert!(error.to_string().contains("did not end"), "{error}");
        // Opens the pipe if the command was killed before it did.
        drop(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&fifo),
        );
        reader.join().unwrap();
    }

    #[test]
    #[cfg(windows)]
    fn test_exec_uses_platform_shell_on_windows() {
        assert!(execute_match_command("exit /B 0").unwrap());
    }
}
