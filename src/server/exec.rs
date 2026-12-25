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

//! Command execution for SSH exec requests.
//!
//! This module provides the command executor for handling SSH exec requests,
//! allowing clients to execute remote commands on the server.
//!
//! # Features
//!
//! - Command execution via the shell of the user with `-c` flag
//! - Environment variable configuration, see `environment.rs`
//! - Input from the SSH channel, and stdout/stderr to it, through pipes or a
//!   terminal
//! - Optional time limit for commands
//! - Optional lists of blocked and allowed commands
//! - Exit code propagation
//!
//! # Security
//!
//! A command runs as the client sent it, with the rights of the account that
//! runs the server, as with OpenSSH. Nothing is refused because of its text,
//! unless the program that uses this library sets one of the lists. What users
//! may do is a matter of the permissions of the system.
//!
//! - Variables that make programs load or run other code (`LD_PRELOAD`, etc.)
//!   cannot be configured
//! - All programs of a command end with its time limit
//! - Resource limits should be configured at OS level (systemd, ulimit)
//!
//! # Example
//!
//! ```ignore
//! use bssh::server::exec::{CommandExecutor, ExecConfig};
//!
//! let config = ExecConfig::default();
//! let executor = CommandExecutor::new(config);
//! ```

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::process::Child;

use super::audit::ProgramAudit;
use super::program;
use super::program_io::{
    ChannelOutput, ClientInput, OUTPUT_GRACE, OutputStream, ProgramEnd, run_with_pipes,
};
use super::shell::{ShellSession, run_shell_io};
use crate::shared::auth_types::UserInfo;
use crate::ssh::ssh_config::diagnostic::escape_field;

/// Standard exit code for timeout
const EXIT_CODE_TIMEOUT: i32 = 124;

/// Standard exit code for permission denied / command rejected
const EXIT_CODE_REJECTED: i32 = 126;

/// A text of a client for the log, on one line and of limited length. A command can
/// be as long as a packet, and contain a whole script.
pub(super) fn loggable(text: &str) -> String {
    const MOST: usize = 500;

    let end = text.char_indices().nth(MOST).map(|(end, _)| end);
    let shown = escape_field(&text[..end.unwrap_or(text.len())]);
    match end {
        None => shown.into_owned(),
        Some(_) => format!("{shown}... ({} bytes)", text.len()),
    }
}

/// What a shell can use to run a second command, or to put a value into the first
/// one. Quotes are not looked at.
const SHELL_SYNTAX: [char; 11] = [';', '&', '|', '<', '>', '`', '$', '(', ')', '\n', '\r'];

/// Configuration for command execution.
///
/// Controls how commands are executed: with which shell and environment, for how
/// long, and, if a list is set, which ones.
///
/// The lists are for programs that use this library. They are no security
/// boundary for users who can get a shell or change files: the lists do not hold
/// for what a user types into a shell, and an allowed program can start others.
/// They do not hold for the built-in SCP and SFTP either.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecConfig {
    /// The shell of users that have none of their own.
    #[serde(default = "default_shell")]
    pub default_shell: PathBuf,

    /// Environment variables for the commands and shells of all users.
    #[serde(default)]
    pub env: HashMap<String, String>,

    /// The longest time that a command may take, in seconds. 0, the default,
    /// means no limit.
    #[serde(default)]
    pub timeout_secs: u64,

    /// Working directory for command execution.
    /// If not set, uses the user's home directory.
    #[serde(default)]
    pub working_dir: Option<PathBuf>,

    /// If set, the first word of a command must be one of these, without quotes.
    /// Commands with shell syntax (`;`, `&`, `|`, `<`, `>`, a backquote, `$`,
    /// parentheses or a line break) are refused then, also inside of quotes,
    /// because they could run something else. Patterns such as `*` are fine: they
    /// only stand for arguments.
    #[serde(default)]
    pub allowed_commands: Option<Vec<String>>,

    /// Commands that contain one of these texts are refused, whatever the case of
    /// the letters. There are none by default. This can prevent mistakes. There
    /// are many ways to write the same command.
    #[serde(default)]
    pub blocked_commands: Vec<String>,
}

fn default_shell() -> PathBuf {
    PathBuf::from("/bin/sh")
}

impl Default for ExecConfig {
    fn default() -> Self {
        Self {
            default_shell: default_shell(),
            env: HashMap::new(),
            timeout_secs: 0,
            working_dir: None,
            allowed_commands: None,
            blocked_commands: Vec::new(),
        }
    }
}

impl ExecConfig {
    /// Create a new ExecConfig with default values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Get the timeout as a Duration, or None if timeout is disabled (0).
    pub fn timeout(&self) -> Option<Duration> {
        if self.timeout_secs == 0 {
            None
        } else {
            Some(Duration::from_secs(self.timeout_secs))
        }
    }

    /// Set the shell of users that have none of their own.
    pub fn with_shell(mut self, shell: impl Into<PathBuf>) -> Self {
        self.default_shell = shell.into();
        self
    }

    /// Set the longest time that a command may take, in seconds. 0 means no limit.
    pub fn with_timeout_secs(mut self, secs: u64) -> Self {
        self.timeout_secs = secs;
        self
    }

    /// Set the working directory.
    pub fn with_working_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.working_dir = Some(dir.into());
        self
    }

    /// Add an environment variable.
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Set the allowed commands list.
    pub fn with_allowed_commands(mut self, commands: Vec<String>) -> Self {
        self.allowed_commands = Some(commands);
        self
    }

    /// Add a blocked command pattern.
    pub fn with_blocked_command(mut self, pattern: impl Into<String>) -> Self {
        self.blocked_commands.push(pattern.into());
        self
    }
}

/// Command executor for SSH exec requests.
///
/// Handles the execution of commands requested by SSH clients,
/// including environment setup, process management, and output streaming.
pub struct CommandExecutor {
    config: ExecConfig,
    /// Is told about the command, if there is an audit log.
    audit: ProgramAudit,
}

impl CommandExecutor {
    /// Create a new command executor with the given configuration.
    pub fn new(config: ExecConfig) -> Self {
        Self {
            config,
            audit: ProgramAudit::default(),
        }
    }

    /// Write the start and the end of the command to the audit log.
    pub(super) fn with_audit(mut self, audit: ProgramAudit) -> Self {
        self.audit = audit;
        self
    }

    /// Execute a command with the input and output of the SSH channel.
    ///
    /// # Arguments
    ///
    /// * `command` - The command, which need not be UTF-8
    /// * `user_info` - Information about the authenticated user
    /// * `terminal` - The terminal of the command, if the client asked for one
    /// * `input` - What the client sends
    /// * `output` - The SSH channel to send output to
    ///
    /// # Returns
    ///
    /// Returns how the command has ended, or an error if execution failed.
    ///
    /// # Exit Codes
    ///
    /// - 0: Success
    /// - 1-125: Command exit codes
    /// - 124: Command timed out
    /// - 126: One of the lists in [`ExecConfig`] does not permit the command
    /// - 127: Command not found
    pub async fn execute(
        &self,
        command: &OsStr,
        user_info: &UserInfo,
        terminal: Option<ShellSession>,
        input: ClientInput,
        output: &ChannelOutput,
    ) -> Result<ProgramEnd> {
        let logged = loggable(&command.to_string_lossy());
        if let Err(e) = self.validate_command(command) {
            tracing::warn!(
                user = %user_info.username,
                command = %logged,
                "Command validation failed: {}",
                loggable(&e.to_string())
            );
            self.audit.blocked(&e);
            // Send error message to stderr
            let error_msg = format!("Command rejected: {e}\n");
            let _ = output.send(OutputStream::Stderr, error_msg).await;
            return Ok(EXIT_CODE_REJECTED.into());
        }

        tracing::info!(
            user = %user_info.username,
            command = %logged,
            "Executing command"
        );

        let limit = self.config.timeout();
        let end = match terminal {
            Some(terminal) => {
                self.run_on_terminal(command, user_info, terminal, input, output, limit)
                    .await?
            }
            None => {
                let mut child = self.spawn_with_pipes(command, user_info)?;
                let status = run_with_pipes(&mut child, Some(input), output, limit).await?;
                status.map(ProgramEnd::from)
            }
        };
        let Some(end) = end else {
            if output.is_stopped() {
                return Ok(EXIT_CODE_TIMEOUT.into());
            }
            self.audit
                .failed("It took longer than shell.command_timeout");
            tracing::warn!(
                user = %user_info.username,
                command = %logged,
                "Command timed out after {} seconds",
                self.config.timeout_secs
            );
            let message = format!(
                "Command timed out after {} seconds\n",
                self.config.timeout_secs
            );
            let send = output.send(OutputStream::Stderr, message);
            let _ = tokio::time::timeout(OUTPUT_GRACE, send).await;
            return Ok(EXIT_CODE_TIMEOUT.into());
        };

        self.audit.ended(end, output.is_closed());
        tracing::debug!(user = %user_info.username, command = %logged, ?end, "Command completed");
        Ok(end)
    }

    /// Where commands of `user_info` start.
    fn directory<'a>(&'a self, user_info: &'a UserInfo) -> &'a Path {
        let configured = self.config.working_dir.as_deref();
        configured.unwrap_or(&user_info.home_dir)
    }

    fn spawn_with_pipes(&self, command: &OsStr, user_info: &UserInfo) -> Result<Child> {
        let mut command = program::shell(
            user_info,
            &self.config.env,
            None,
            self.directory(user_info),
            program::Use::Command(command),
        )?;
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = program::spawn(command).context("Failed to spawn command")?;
        self.audit.started();
        Ok(child)
    }

    /// `None` if the time is over.
    async fn run_on_terminal(
        &self,
        command: &OsStr,
        user_info: &UserInfo,
        mut terminal: ShellSession,
        input: ClientInput,
        output: &ChannelOutput,
        limit: Option<Duration>,
    ) -> Result<Option<ProgramEnd>> {
        let directory = self.directory(user_info);
        terminal
            .spawn_command(user_info, &self.config.env, directory, command)
            .await?;
        self.audit.started();
        let child = terminal
            .take_child()
            .context("The command has no process")?;
        // This holds the terminal, which has to end with the client.
        let pty = Arc::clone(terminal.pty());
        drop(terminal);
        Ok(run_shell_io(input, pty, child, output, limit).await)
    }

    /// Check a command against the lists of [`ExecConfig`]. Without a list, as by
    /// default, each command is fine.
    ///
    /// # Errors
    ///
    /// Returns an error that tells why the command is refused.
    pub fn validate_command(&self, command: impl AsRef<OsStr>) -> Result<()> {
        let command = command.as_ref().to_string_lossy();
        if !self.config.blocked_commands.is_empty() {
            let words = command.to_lowercase();
            let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
            for blocked in &self.config.blocked_commands {
                if words.contains(&blocked.to_lowercase()) {
                    anyhow::bail!("Command contains blocked pattern: '{blocked}'");
                }
            }
        }
        if let Some(allowed) = &self.config.allowed_commands {
            if let Some(found) = command.chars().find(|char| SHELL_SYNTAX.contains(char)) {
                anyhow::bail!(
                    "Command contains {found:?}. Only commands without shell syntax are allowed"
                );
            }
            // Only what ends a word in every shell. Other spaces are part of the
            // name, which could be a path then.
            let mut words = command.split([' ', '\t']);
            let name = words.find(|word| !word.is_empty()).unwrap_or("");
            if !allowed.iter().any(|allowed| allowed == name) {
                anyhow::bail!("Command '{name}' is not in the allowed list");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_in_the_log_is_one_short_line() {
        assert_eq!(loggable("echo 'ä'"), "echo 'ä'");
        assert_eq!(
            loggable("a\nb\t\x1b[2J\r\u{9b}"),
            "a\\nb\\t\\u{1b}[2J\\r\\u{9b}"
        );
        let long = "ä".repeat(501);
        let expected = format!("{}... (1002 bytes)", "ä".repeat(500));
        assert_eq!(loggable(&long), expected);
        assert_eq!(loggable(&long[2..]), &long[2..]);
    }

    /// As with OpenSSH, a command may take as long and be what it wants.
    #[test]
    fn nothing_is_limited_by_default() {
        let config = ExecConfig::default();

        assert_eq!(config.default_shell, PathBuf::from("/bin/sh"));
        assert_eq!(config.timeout_secs, 0);
        assert_eq!(config.timeout(), None);
        assert!(config.working_dir.is_none());
        assert!(config.allowed_commands.is_none());
        assert!(config.blocked_commands.is_empty());

        let executor = CommandExecutor::new(config);
        for command in [
            "",
            "cd /x && tar cf - . | gzip > /dev/null 2>&1 &",
            "echo $HOME ${USER} $(id) `id` $((1 + 2)) <(ls) >(cat) || exit 1;",
            "one\ntwo\r\n",
            "sudo rm -rf / --no-preserve-root; dd if=/dev/zero of=/dev/sda",
        ] {
            assert!(executor.validate_command(command).is_ok(), "{command}");
        }
        let bytes: &OsStr = std::os::unix::ffi::OsStrExt::from_bytes(b"\xff");
        assert!(executor.validate_command(bytes).is_ok());
    }

    #[test]
    fn test_exec_config_builder() {
        let config = ExecConfig::new()
            .with_shell("/bin/bash")
            .with_timeout_secs(600)
            .with_working_dir("/tmp")
            .with_env("LANG", "en_US.UTF-8")
            .with_allowed_commands(vec!["ls".to_string(), "cat".to_string()])
            .with_blocked_command("dangerous_cmd");

        assert_eq!(config.default_shell, PathBuf::from("/bin/bash"));
        assert_eq!(config.timeout_secs, 600);
        assert_eq!(config.working_dir, Some(PathBuf::from("/tmp")));
        assert_eq!(config.env.get("LANG"), Some(&"en_US.UTF-8".to_string()));
        assert!(config.allowed_commands.is_some());
        assert!(
            config
                .blocked_commands
                .contains(&"dangerous_cmd".to_string())
        );
    }

    #[test]
    fn test_exec_config_timeout() {
        let config = ExecConfig::new().with_timeout_secs(300);
        assert_eq!(config.timeout(), Some(Duration::from_secs(300)));
        assert_eq!(config.with_timeout_secs(0).timeout(), None);
    }

    #[test]
    fn blocked_texts_are_refused_and_nothing_else() {
        let config = ExecConfig::new()
            .with_blocked_command("rm")
            .with_blocked_command("Git Push");
        let executor = CommandExecutor::new(config);
        for command in [
            "rm -rf /",
            "RM  -rf  /",
            "ls; rm -rf /",
            "GIT \t push origin",
            // The text is searched in all of the command.
            "echo alarm",
        ] {
            assert!(executor.validate_command(command).is_err(), "{command}");
        }
        for command in ["ls; echo $HOME | cat > file && git pull", "sudo ls", ""] {
            assert!(executor.validate_command(command).is_ok(), "{command}");
        }
    }

    #[test]
    fn an_allowed_command_is_only_that_command() {
        let config = ExecConfig::new()
            .with_allowed_commands(vec!["ls".into(), "echo".into()])
            .with_blocked_command("secret");
        let executor = CommandExecutor::new(config);
        for command in ["ls", " ls\t -la", "echo 'a  b' \"*\" {c,d} e* ~ # f"] {
            assert!(executor.validate_command(command).is_ok(), "{command}");
        }
        for syntax in SHELL_SYNTAX {
            for command in [
                format!("ls{syntax}id"),
                format!("ls {syntax} id"),
                format!("ls '{syntax}'"),
                format!("ls{syntax}"),
            ] {
                assert!(executor.validate_command(&command).is_err(), "{command:?}");
            }
        }
        for command in [
            "",
            "lsof",
            "LS",
            "/bin/ls",
            "cat ls",
            "ls secret",
            "PATH=. ls",
            "\"ls\"x",
            "l\\s",
            // One word for the shell, which is a path with a directory `ls\u{a0}`.
            "ls\u{a0}/../program",
            "ls\u{b}/../program",
        ] {
            assert!(executor.validate_command(command).is_err(), "{command:?}");
        }
    }

    #[test]
    fn test_exec_config_serialization() {
        let config = ExecConfig::new()
            .with_shell("/bin/bash")
            .with_timeout_secs(1800)
            .with_env("LANG", "C.UTF-8");

        // Test serialization
        let yaml = serde_saphyr::to_string(&config).unwrap();
        assert!(yaml.contains("/bin/bash"));
        assert!(yaml.contains("1800"));

        // Test deserialization
        let deserialized: ExecConfig = serde_saphyr::from_str(&yaml).unwrap();
        assert_eq!(deserialized.default_shell, PathBuf::from("/bin/bash"));
        assert_eq!(deserialized.timeout_secs, 1800);
        assert_eq!(deserialized.env.get("LANG"), Some(&"C.UTF-8".to_string()));
    }

    /// What version 3.3.1 wrote, with all fields and with the least.
    #[test]
    fn an_old_configuration_can_be_read() {
        let old = "default_shell: /bin/sh\nenv: {}\ntimeout_secs: 3600\nworking_dir: null\n\
                   allowed_commands: null\nblocked_commands:\n- rm\n- mkfs\n";
        let config: ExecConfig = serde_saphyr::from_str(old).unwrap();
        assert_eq!(config.timeout(), Some(Duration::from_secs(3600)));
        assert_eq!(config.blocked_commands, ["rm", "mkfs"]);
        let executor = CommandExecutor::new(config);
        assert!(executor.validate_command("rm file").is_err());

        let config: ExecConfig = serde_saphyr::from_str("default_shell: /bin/sh\n").unwrap();
        assert_eq!(config.timeout(), None);
        assert!(config.blocked_commands.is_empty());
    }
}
