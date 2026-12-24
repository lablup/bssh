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

//! Shell session handler for interactive SSH sessions.
//!
//! This module implements the shell session functionality for bssh-server,
//! providing users with interactive login shells through SSH.
//!
//! # Architecture
//!
//! A shell session consists of:
//! - A PTY (pseudo-terminal) pair for terminal emulation
//! - A shell process running on the slave side of the PTY
//! - Bidirectional I/O forwarding between SSH channel and PTY master
//!
//! # I/O Strategy
//!
//! One task per shell moves the data. It reads the client's input from its own
//! half of the channel, so a program that does not read its terminal stops only
//! this channel: the client may send one more window, and the connection and
//! its other channels go on. Output goes through the [`Handle`] of the
//! connection. Both directions run at the same time, because each may have to
//! wait for the other side.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use russh::server::{Handle, Msg};
use russh::{Channel, ChannelId, ChannelMsg};
use tokio::process::Child;
use tokio_util::sync::CancellationToken;

use super::pty::{PtyConfig, PtyMaster};
use crate::shared::auth_types::UserInfo;

/// Buffer size for I/O operations.
const IO_BUFFER_SIZE: usize = 8192;

/// How long the terminal must be quiet after the end of the shell, when another
/// program still holds it, before the session ends.
const QUIET_AFTER_EXIT: Duration = Duration::from_millis(250);

/// The most output of other programs that is sent after the end of the shell.
const MAX_OUTPUT_AFTER_EXIT: usize = 1024 * 1024;

/// How long a shell may take to end after its client has left.
const HANGUP_GRACE: Duration = Duration::from_secs(5);

/// The end-of-file character of a terminal, and the time after which it is
/// typed again when the shell goes on.
const TERMINAL_EOF: &[u8] = b"\x04";
const EOF_INTERVAL: Duration = Duration::from_millis(500);

/// Shell session managing PTY and shell process.
///
/// Handles the lifecycle of an interactive shell session including:
/// - PTY creation and configuration
/// - Shell process spawning
/// - Window resize events
/// - Graceful shutdown
pub struct ShellSession {
    /// The SSH channel ID for this session.
    channel_id: ChannelId,

    /// PTY master handle.
    pty: Arc<PtyMaster>,

    /// Shell child process.
    child: Option<Child>,
}

impl ShellSession {
    /// Create a new shell session.
    ///
    /// # Arguments
    ///
    /// * `channel_id` - The SSH channel ID for this session
    /// * `config` - PTY configuration from the pty_request
    ///
    /// # Returns
    ///
    /// Returns a new `ShellSession` or an error if PTY creation fails.
    pub fn new(channel_id: ChannelId, config: PtyConfig) -> Result<Self> {
        let pty = PtyMaster::open(config).context("Failed to create PTY")?;

        Ok(Self {
            channel_id,
            pty: Arc::new(pty),
            child: None,
        })
    }

    /// Spawn the shell process.
    async fn spawn_shell(&self, user_info: &UserInfo) -> Result<Child> {
        let term = self.pty.config().term.clone();

        let shell = user_info.shell.clone();
        let home_dir = user_info.home_dir.clone();
        let username = user_info.username.clone();

        // Validate shell path exists
        if !shell.exists() {
            anyhow::bail!("Shell does not exist: {}", shell.display());
        }

        // This function closes all copies, so that only the shell and its
        // programs hold the terminal.
        let slave = self
            .pty
            .take_slave()
            .context("The terminal already has a program")?;
        let copy = || slave.try_clone().context("Failed to duplicate slave PTY");
        let (stdin, stdout, stderr) = (copy()?, copy()?, copy()?);

        let mut cmd = tokio::process::Command::new(&shell);

        // Login shell flag
        cmd.arg("-l");

        // Set up environment
        cmd.env_clear();
        cmd.env("HOME", &home_dir);
        cmd.env("USER", &username);
        cmd.env("LOGNAME", &username);
        cmd.env("SHELL", &shell);
        cmd.env("TERM", &term);
        cmd.env("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");

        // Set working directory
        cmd.current_dir(&home_dir);

        cmd.stdin(stdin);
        cmd.stdout(stdout);
        cmd.stderr(stderr);

        // Enable process group management
        cmd.kill_on_drop(true);

        // Create new session and set controlling terminal
        // SAFETY: These are standard POSIX operations for setting up a PTY session
        unsafe {
            cmd.pre_exec(|| {
                // Create new session (become session leader)
                nix::unistd::setsid().map_err(|e| std::io::Error::other(e.to_string()))?;

                // Set controlling terminal
                // TIOCSCTTY with arg 0 means don't steal from another session
                // Use `as _` to handle type differences between glibc (c_ulong) and musl (c_int)
                if nix::libc::ioctl(0, nix::libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }

                Ok(())
            });
        }

        // Spawn the process
        let child = cmd.spawn().context("Failed to spawn shell process")?;

        tracing::info!(
            shell = %shell.display(),
            home = %home_dir.display(),
            user = %username,
            "Shell process spawned"
        );

        Ok(child)
    }

    /// Take the child process for use in the I/O loop.
    ///
    /// This should be called after spawning the shell.
    pub fn take_child(&mut self) -> Option<Child> {
        self.child.take()
    }

    /// The terminal, for changes of its size.
    pub fn pty(&self) -> &Arc<PtyMaster> {
        &self.pty
    }

    /// Get the channel ID for this shell session.
    pub fn channel_id(&self) -> ChannelId {
        self.channel_id
    }

    /// Spawn the shell process.
    ///
    /// This should be called before taking the child process and data receiver.
    pub async fn spawn_shell_process(&mut self, user_info: &UserInfo) -> Result<()> {
        let child = self.spawn_shell(user_info).await?;
        self.child = Some(child);
        Ok(())
    }
}

/// Move data between the client and the shell until the shell ends.
///
/// # Arguments
///
/// * `channel` - The channel of the client, for its input
/// * `pty` - The terminal of the shell
/// * `child` - The shell
/// * `handle` - The connection, for the output
/// * `has_terminal` - Whether the client asked for a terminal. The end of the
///   input ends the shell only without one, as with OpenSSH.
/// * `closed` - Cancelled when the channel or the connection is gone, which
///   hangs up the terminal
///
/// # Returns
///
/// Returns the exit code of the shell process.
pub async fn run_shell_io(
    channel: Channel<Msg>,
    pty: Arc<PtyMaster>,
    mut child: Child,
    handle: Handle,
    has_terminal: bool,
    closed: CancellationToken,
) -> i32 {
    let channel_id = channel.id();
    let (mut reader, _) = channel.split();
    let exited = CancellationToken::new();

    let output = async {
        let mut buffer = vec![0u8; IO_BUFFER_SIZE];
        let mut after_exit = 0;
        while after_exit < MAX_OUTPUT_AFTER_EXIT {
            let read = tokio::select! {
                biased;
                read = pty.read(&mut buffer) => read,
                () = async {
                    exited.cancelled().await;
                    tokio::time::sleep(QUIET_AFTER_EXIT).await;
                } => break,
            };
            let count = match read {
                Ok(0) => break,
                Ok(count) => count,
                // The usual end on Linux, once no program holds the terminal.
                Err(error) => {
                    tracing::debug!(channel = ?channel_id, %error, "The terminal has ended");
                    break;
                }
            };
            if exited.is_cancelled() {
                after_exit += count;
            }
            let data = bytes::Bytes::copy_from_slice(&buffer[..count]);
            if handle.data(channel_id, data).await.is_err() {
                break;
            }
        }
    };

    let input = async {
        let mut is_writable = true;
        loop {
            match reader.wait().await {
                // Data for a terminal that has ended is dropped.
                Some(ChannelMsg::Data { data }) if is_writable => {
                    if let Err(error) = pty.write_all(&data).await {
                        tracing::debug!(channel = ?channel_id, %error, "Cannot write to the terminal");
                        is_writable = false;
                    }
                }
                Some(ChannelMsg::Eof) => break,
                Some(ChannelMsg::Close) | None => return,
                Some(_) => {}
            }
        }
        // A program of the shell may take the first one, and an unfinished
        // line needs two.
        while !has_terminal && pty.write_all(TERMINAL_EOF).await.is_ok() {
            tokio::time::sleep(EOF_INTERVAL).await;
        }
    };

    let status = {
        tokio::pin!(output, input);
        let (mut has_output, mut has_input) = (true, true);
        let status = loop {
            tokio::select! {
                status = child.wait() => break Some(status),
                () = &mut output, if has_output => has_output = false,
                () = &mut input, if has_input => has_input = false,
                () = closed.cancelled() => break None,
            }
        };
        exited.cancel();
        if status.is_some() && has_output {
            tokio::select! {
                () = output => {}
                () = closed.cancelled() => {}
            }
        }
        status
    };

    let status = match status {
        Some(status) => status,
        None => {
            tracing::debug!(channel = ?channel_id, "The client has left its shell");
            hang_up(&child);
            drop(pty);
            match tokio::time::timeout(HANGUP_GRACE, child.wait()).await {
                Ok(status) => status,
                Err(_) => {
                    let _ = child.start_kill();
                    child.wait().await
                }
            }
        }
    };
    match status {
        Ok(status) => status.code().unwrap_or(1),
        Err(error) => {
            tracing::warn!(channel = ?channel_id, %error, "Cannot wait for the shell");
            1
        }
    }
}

/// Tell the shell and its process group that the terminal is gone.
fn hang_up(child: &Child) {
    if let Some(pid) = child.id().and_then(|pid| i32::try_from(pid).ok()) {
        // The shell leads a session, and so a group with its process ID.
        let group = nix::unistd::Pid::from_raw(pid);
        let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGHUP);
    }
}

impl Drop for ShellSession {
    fn drop(&mut self) {
        // Kill child process if still running
        if let Some(ref mut child) = self.child {
            let _ = child.start_kill();
        }

        tracing::debug!(channel = ?self.channel_id, "Shell session dropped");
    }
}

impl std::fmt::Debug for ShellSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShellSession")
            .field("channel_id", &self.channel_id)
            .field("has_child", &self.child.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    // Note: Full shell session tests require integration testing with
    // actual russh channels. These unit tests cover the basic structures.

    #[test]
    fn test_io_buffer_size() {
        // Verify buffer size is reasonable using const assertions
        const _: () = {
            assert!(IO_BUFFER_SIZE >= 4096);
            assert!(IO_BUFFER_SIZE <= 65536);
        };
    }

    #[test]
    fn test_io_buffer_size_value() {
        // Explicit test for documentation purposes
        assert_eq!(IO_BUFFER_SIZE, 8192);
    }

    #[test]
    fn test_shell_session_debug() {
        // Test Debug implementation for ShellSession (indirectly through PtyConfig)
        let config = PtyConfig::default();
        let debug_str = format!("{:?}", config);
        assert!(debug_str.contains("term"));
        assert!(debug_str.contains("col_width"));
        assert!(debug_str.contains("row_height"));
    }

    #[test]
    fn test_pty_config_default_values() {
        let config = PtyConfig::default();
        assert_eq!(config.term, "xterm-256color");
        assert_eq!(config.col_width, 80);
        assert_eq!(config.row_height, 24);
    }

    #[test]
    fn test_pty_config_custom_values() {
        use super::super::pty::PtyConfig as PtyMasterConfig;

        let config = PtyMasterConfig::new("vt100".to_string(), 120, 40, 800, 600);

        assert_eq!(config.term, "vt100");
        assert_eq!(config.col_width, 120);
        assert_eq!(config.row_height, 40);
        assert_eq!(config.pix_width, 800);
        assert_eq!(config.pix_height, 600);
    }

    // Note: Tests requiring ChannelId are difficult because ChannelId's
    // constructor is not public in russh. These would be integration tests.

    #[tokio::test]
    async fn test_shell_path_validation() {
        // Test that shell path validation works
        let nonexistent_path = PathBuf::from("/nonexistent/shell/path");
        assert!(!nonexistent_path.exists());

        // Common shell paths that should exist on Unix systems
        let common_shells = ["/bin/sh", "/bin/bash", "/usr/bin/bash"];
        let has_valid_shell = common_shells.iter().any(|s| PathBuf::from(s).exists());

        // At least one common shell should exist
        assert!(has_valid_shell, "No common shell found on system");
    }
}
