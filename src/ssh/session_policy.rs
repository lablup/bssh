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

//! Runtime application of ssh_config channel and command policy.

use std::collections::BTreeMap;
use std::ffi::OsString;

use anyhow::{Context, Result};
use glob::Pattern;
use tokio::process::Command;

use crate::node::Node;
use crate::utils::diagnostics::log_warning_once;

use super::ssh_config::diagnostic::escape_field;
use super::ssh_config::{IdentityAgent, SshHostConfig};
use super::tokens::{canonical_host, connection_hash, last_jump_host};

pub const MAX_ENVIRONMENT_NAME_BYTES: usize = 256;
pub const MAX_ENVIRONMENT_VALUE_BYTES: usize = 32 * 1024;
pub const MAX_ENVIRONMENT_REQUESTS: usize = 1024;
const MAX_EXPANDED_COMMAND_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CliTtyMode {
    #[default]
    Default,
    /// `-t`: only if standard input is a terminal.
    Request,
    /// `-tt`
    Force,
    Disable,
}

/// Traffic profile used by transport options such as `IPQoS`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SessionPurpose {
    Interactive,
    #[default]
    Bulk,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SessionRequest {
    Exec(String),
    Shell,
    Subsystem(String),
    None,
}

/// The exit status of a session that the user left with `~.`, as in OpenSSH.
pub const LEFT_SESSION_STATUS: u32 = 255;

/// `EscapeChar`: the key that, at the start of a line, introduces a command for
/// bssh itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EscapeChar(Option<u8>);

impl EscapeChar {
    /// `None` if every key goes to the remote side.
    #[must_use]
    pub fn byte(self) -> Option<u8> {
        self.0
    }
}

impl Default for EscapeChar {
    fn default() -> Self {
        Self(Some(b'~'))
    }
}

impl std::str::FromStr for EscapeChar {
    type Err = anyhow::Error;

    /// One character, `^` and a letter for a control character, or `none`.
    fn from_str(value: &str) -> Result<Self> {
        match *value.as_bytes() {
            _ if value == "none" => Ok(Self(None)),
            [byte] => Ok(Self(Some(byte))),
            [b'^', byte @ 64..128] => Ok(Self(Some(byte & 31))),
            _ => anyhow::bail!("Bad escape character '{}'", value.escape_debug()),
        }
    }
}

impl std::fmt::Display for EscapeChar {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            None => formatter.write_str("none"),
            Some(byte @ ..32) => write!(formatter, "^{}", char::from(byte + 64)),
            Some(byte) => write!(formatter, "{}", char::from(byte)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionPolicy {
    pub environment: Vec<(String, String)>,
    pub local_command: Option<String>,
    /// The agent that `SSH_AUTH_SOCK` names for `local_command`, as in OpenSSH.
    #[serde(default)]
    pub identity_agent: IdentityAgent,
    /// Request forwarding of the local authentication agent on session channels.
    ///
    /// This is deliberately independent from using an agent to authenticate the
    /// SSH connection: OpenSSH `-A` controls forwarding, while bssh
    /// `--use-agent` controls client authentication.
    #[serde(default)]
    pub forward_agent: bool,
    pub request_pty: bool,
    /// Whether the user asked for a remote terminal, so that the session cannot
    /// go on without one if the server refuses it.
    #[serde(default)]
    pub pty_required: bool,
    pub stdin_null: bool,
    pub request: SessionRequest,
    /// Only for the process that has the terminal of the user.
    #[serde(default)]
    pub escape_char: EscapeChar,
}

#[derive(Debug, Clone)]
struct TokenContext {
    effective_host: String,
    original_host: String,
    host_key_alias: String,
    port: String,
    remote_user: String,
    local_user: String,
    local_home: String,
    local_host: String,
    local_host_short: String,
    local_uid: String,
    jump_host: String,
    connection_hash: String,
}

impl SessionPolicy {
    /// Whether the terminal of the user becomes the remote terminal.
    #[must_use]
    pub fn uses_local_terminal(&self) -> bool {
        use std::io::IsTerminal as _;

        self.request_pty
            && !self.stdin_null
            && !matches!(self.request, SessionRequest::None)
            && std::io::stdin().is_terminal()
    }

    #[must_use]
    pub fn purpose(&self) -> SessionPurpose {
        if self.request_pty {
            SessionPurpose::Interactive
        } else {
            SessionPurpose::Bulk
        }
    }

    pub fn resolve(
        config: &SshHostConfig,
        node: &Node,
        explicit_command: Option<&str>,
        cli_tty: CliTtyMode,
        stdin_is_terminal: bool,
    ) -> Result<Self> {
        Self::resolve_with_jump_spec(
            config,
            node,
            explicit_command,
            cli_tty,
            stdin_is_terminal,
            None,
        )
    }

    pub fn resolve_with_jump_spec(
        config: &SshHostConfig,
        node: &Node,
        explicit_command: Option<&str>,
        cli_tty: CliTtyMode,
        stdin_is_terminal: bool,
        jump_spec: Option<&str>,
    ) -> Result<Self> {
        Self::resolve_with_environment_and_jump_spec(
            config,
            node,
            explicit_command,
            cli_tty,
            stdin_is_terminal,
            jump_spec,
            std::env::vars_os(),
        )
    }

    #[cfg(test)]
    fn resolve_with_environment<I>(
        config: &SshHostConfig,
        node: &Node,
        explicit_command: Option<&str>,
        cli_tty: CliTtyMode,
        stdin_is_terminal: bool,
        local_environment: I,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = (OsString, OsString)>,
    {
        Self::resolve_with_environment_and_jump_spec(
            config,
            node,
            explicit_command,
            cli_tty,
            stdin_is_terminal,
            None,
            local_environment,
        )
    }

    fn resolve_with_environment_and_jump_spec<I>(
        config: &SshHostConfig,
        node: &Node,
        explicit_command: Option<&str>,
        cli_tty: CliTtyMode,
        stdin_is_terminal: bool,
        jump_spec: Option<&str>,
        local_environment: I,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = (OsString, OsString)>,
    {
        let tokens = TokenContext::for_node(config, node, jump_spec)?;
        let local_environment = local_environment
            .into_iter()
            .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
            .collect::<BTreeMap<_, _>>();
        let environment = resolve_environment(config, &local_environment, &tokens)?;
        let local_command = if config.permit_local_command.unwrap_or(false) {
            config
                .local_command
                .as_deref()
                .map(|command| {
                    expand_tokens(
                        command,
                        &tokens,
                        TokenSet::LocalCommand,
                        true,
                        None,
                        MAX_EXPANDED_COMMAND_BYTES,
                    )
                })
                .transpose()?
                .map(|command| validate_local_shell_command(&command).map(|()| command))
                .transpose()?
        } else {
            None
        };

        let configured_command = config
            .remote_command
            .as_deref()
            .filter(|_| config.has_remote_command())
            .map(|command| {
                expand_tokens(
                    command,
                    &tokens,
                    TokenSet::Default,
                    true,
                    None,
                    MAX_EXPANDED_COMMAND_BYTES,
                )
            })
            .transpose()?
            .map(|command| crate::utils::sanitize_command(&command))
            .transpose()?;
        if configured_command.is_some() && explicit_command.is_some_and(|value| !value.is_empty()) {
            anyhow::bail!("RemoteCommand cannot be used together with an explicit command");
        }
        let command = configured_command.or_else(|| {
            explicit_command
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        });

        let request =
            match config.session_type.as_deref().unwrap_or("default") {
                "default" => command.map_or(SessionRequest::Shell, SessionRequest::Exec),
                "subsystem" => SessionRequest::Subsystem(command.context(
                    "SessionType subsystem requires RemoteCommand to name the subsystem",
                )?),
                "none" if command.is_some() => {
                    anyhow::bail!("SessionType none cannot be used with a command")
                }
                "none" => SessionRequest::None,
                value => anyhow::bail!("Unsupported SessionType value: {value}"),
            };
        let interactive = matches!(request, SessionRequest::Shell);
        let stdin_null = config.stdin_null.unwrap_or(false);
        let (request_pty, pty_required) = resolve_request_pty(
            cli_tty,
            config.request_tty.as_deref(),
            stdin_is_terminal && !stdin_null,
            interactive,
        )?;

        let escape_char = match config.escape_char.as_deref() {
            Some(value) => value.parse()?,
            None => EscapeChar::default(),
        };

        Ok(Self {
            environment,
            local_command,
            identity_agent: config
                .identity_agent
                .as_deref()
                .map(IdentityAgent::from_value)
                .unwrap_or_default(),
            forward_agent: config.forward_agent.unwrap_or(false),
            request_pty,
            pty_required,
            stdin_null,
            request,
            escape_char,
        })
    }

    /// The policy for a command that gets the password of sudo, which asks for it
    /// only on a terminal. `config` and `cli_tty` tell whether the user wants one.
    pub(crate) fn for_sudo(mut self, config: &SshHostConfig, cli_tty: CliTtyMode) -> Self {
        let is_allowed = match cli_tty {
            CliTtyMode::Disable => false,
            CliTtyMode::Request | CliTtyMode::Force => true,
            CliTtyMode::Default => !config
                .request_tty
                .as_deref()
                .is_some_and(|value| value.eq_ignore_ascii_case("no")),
        };
        if is_allowed && matches!(self.request, SessionRequest::Exec(_)) {
            self.request_pty = true;
        }
        self
    }

    /// Run the configured local command once after authentication. As in OpenSSH,
    /// the session goes on if it fails, with a warning.
    pub async fn run_local_command(&self) {
        let Some(command) = self.local_command.as_deref() else {
            return;
        };
        let mut shell = local_shell(command);
        self.identity_agent.set_for(&mut shell);
        match shell.status().await {
            Ok(status) if status.success() => {}
            Ok(status) => crate::diagnosticln!("Warning: LocalCommand failed ({status})"),
            Err(error) => crate::diagnosticln!("Warning: cannot run LocalCommand: {error}"),
        }
    }
}

impl TokenContext {
    fn for_node(config: &SshHostConfig, node: &Node, jump_spec: Option<&str>) -> Result<Self> {
        let local_user = crate::config::get_current_username();
        let local_home = dirs::home_dir()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let local_host = whoami::hostname().unwrap_or_else(|_| "localhost".to_string());
        let local_host_short = local_host
            .split('.')
            .next()
            .unwrap_or(&local_host)
            .to_string();
        let local_uid = local_uid();
        let host_key_alias = config
            .host_key_alias
            .clone()
            .unwrap_or_else(|| node.original_host.clone());
        let jump_host = last_jump_host(
            jump_spec
                .or(config.proxy_jump.as_deref())
                .unwrap_or_default(),
        )?;
        let port = node.port.to_string();
        let effective_host = canonical_host(&node.host);
        let connection_hash = connection_hash(
            &local_host,
            &effective_host,
            &port,
            &node.username,
            &jump_host,
        );

        Ok(Self {
            effective_host,
            original_host: node.original_host.clone(),
            host_key_alias,
            port,
            remote_user: node.username.clone(),
            local_user,
            local_home,
            local_host,
            local_host_short,
            local_uid,
            jump_host,
            connection_hash,
        })
    }
}

fn resolve_environment(
    config: &SshHostConfig,
    local_environment: &BTreeMap<String, String>,
    tokens: &TokenContext,
) -> Result<Vec<(String, String)>> {
    if config.send_env.len() > MAX_ENVIRONMENT_REQUESTS {
        anyhow::bail!("Too many SendEnv patterns (max {MAX_ENVIRONMENT_REQUESTS})");
    }
    let send_env_patterns = resolve_send_env_patterns(&config.send_env)?;
    let mut environment = BTreeMap::new();
    for (name, value) in local_environment {
        if send_env_selected(name, &send_env_patterns) {
            // The user did not choose the value of each variable that is there.
            if let Err(error) = validate_environment(name, value) {
                log_warning_once!(
                    "The environment variable {} is not sent: {error}",
                    escape_field(name)
                );
                continue;
            }
            environment.insert(name.clone(), value.clone());
            validate_environment_count(environment.len())?;
        }
    }
    for (name, value) in &config.set_env {
        let value = expand_tokens(
            value,
            tokens,
            TokenSet::Default,
            false,
            Some(local_environment),
            MAX_ENVIRONMENT_VALUE_BYTES,
        )?;
        validate_environment(name, &value)?;
        environment.insert(name.clone(), value);
        validate_environment_count(environment.len())?;
    }
    Ok(environment.into_iter().collect())
}

fn resolve_send_env_patterns(patterns: &[String]) -> Result<Vec<(String, Pattern)>> {
    let mut active = Vec::new();
    for raw in patterns {
        if raw.len() > MAX_ENVIRONMENT_NAME_BYTES + usize::from(raw.starts_with('-'))
            || raw.contains('=')
            || raw.contains('\0')
        {
            anyhow::bail!("Invalid or oversized SendEnv pattern: {raw}");
        }
        if let Some(removal) = raw.strip_prefix('-') {
            if removal.is_empty() {
                anyhow::bail!("SendEnv removal pattern cannot be empty");
            }
            let removal = Pattern::new(removal)
                .with_context(|| format!("Invalid SendEnv removal pattern: {raw}"))?;
            active.retain(|(source, _): &(String, Pattern)| !removal.matches(source));
        } else {
            let pattern =
                Pattern::new(raw).with_context(|| format!("Invalid SendEnv pattern: {raw}"))?;
            active.push((raw.clone(), pattern));
        }
    }
    Ok(active)
}

fn send_env_selected(name: &str, patterns: &[(String, Pattern)]) -> bool {
    patterns.iter().any(|(_, pattern)| pattern.matches(name))
}

fn validate_environment_count(count: usize) -> Result<()> {
    if count > MAX_ENVIRONMENT_REQUESTS {
        anyhow::bail!(
            "Too many SSH environment requests: {count} (max {MAX_ENVIRONMENT_REQUESTS})"
        );
    }
    Ok(())
}

pub(crate) fn validate_environment(name: &str, value: &str) -> Result<()> {
    if name.is_empty() || name.contains('=') || name.contains('\0') {
        anyhow::bail!("SSH environment name is empty or contains '=' or NUL");
    }
    if name.len() > MAX_ENVIRONMENT_NAME_BYTES {
        anyhow::bail!("SSH environment name is too long (max {MAX_ENVIRONMENT_NAME_BYTES} bytes)");
    }
    if value.contains('\0') || value.len() > MAX_ENVIRONMENT_VALUE_BYTES {
        anyhow::bail!(
            "SSH environment value is invalid or too long (max {MAX_ENVIRONMENT_VALUE_BYTES} bytes)"
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenSet {
    Default,
    LocalCommand,
}

fn expand_tokens(
    value: &str,
    tokens: &TokenContext,
    token_set: TokenSet,
    shell_safe: bool,
    local_environment: Option<&BTreeMap<String, String>>,
    max_bytes: usize,
) -> Result<String> {
    if value.len() > max_bytes {
        anyhow::bail!("SSH value is too long before token expansion (max {max_bytes} bytes)");
    }
    let mut expanded = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '$' && chars.peek() == Some(&'{') && local_environment.is_some() {
            chars.next();
            let mut name = String::new();
            loop {
                match chars.next() {
                    Some('}') => break,
                    Some(ch) => name.push(ch),
                    None => {
                        anyhow::bail!("Environment variable expansion is missing closing '}}'")
                    }
                }
            }
            if name.is_empty() {
                anyhow::bail!("Environment variable expansion has an empty name");
            }
            let replacement = local_environment
                .and_then(|environment| environment.get(&name))
                .with_context(|| format!("Environment variable ${{{name}}} is not set"))?;
            expanded.push_str(replacement);
            if expanded.len() > max_bytes {
                anyhow::bail!("Expanded SSH value is too long (max {max_bytes} bytes)");
            }
            continue;
        }
        if ch != '%' {
            expanded.push(ch);
            continue;
        }
        let token = chars
            .next()
            .context("Incomplete '%' token in SSH command")?;
        let (name, replacement) = match token {
            '%' => ("literal percent", "%"),
            'C' => ("connection hash", tokens.connection_hash.as_str()),
            'd' => ("local home", tokens.local_home.as_str()),
            'h' => ("effective host", tokens.effective_host.as_str()),
            'i' => ("local uid", tokens.local_uid.as_str()),
            'j' => ("proxy jump", tokens.jump_host.as_str()),
            'k' => ("host key alias", tokens.host_key_alias.as_str()),
            'L' => ("short local host", tokens.local_host_short.as_str()),
            'l' => ("local host", tokens.local_host.as_str()),
            'n' => ("original host", tokens.original_host.as_str()),
            'p' => ("port", tokens.port.as_str()),
            'r' => ("remote user", tokens.remote_user.as_str()),
            'T' if token_set == TokenSet::LocalCommand => ("tun/tap device", "NONE"),
            'u' => ("local user", tokens.local_user.as_str()),
            _ => anyhow::bail!("Unsupported SSH percent token: %{token}"),
        };
        if shell_safe {
            validate_shell_token_value(name, replacement)?;
        }
        expanded.push_str(replacement);
        if expanded.len() > max_bytes {
            anyhow::bail!("Expanded SSH value is too long (max {max_bytes} bytes)");
        }
    }
    Ok(expanded)
}

/// Whether to request a terminal, and whether the session needs it.
fn resolve_request_pty(
    cli: CliTtyMode,
    configured: Option<&str>,
    stdin_is_terminal: bool,
    interactive: bool,
) -> Result<(bool, bool)> {
    match cli {
        CliTtyMode::Force => return Ok((true, true)),
        CliTtyMode::Disable => return Ok((false, false)),
        CliTtyMode::Request => return Ok((stdin_is_terminal, true)),
        CliTtyMode::Default => {}
    }
    match configured.unwrap_or("auto").to_ascii_lowercase().as_str() {
        "force" => Ok((true, true)),
        "yes" => Ok((stdin_is_terminal, true)),
        "auto" => Ok((interactive && stdin_is_terminal, false)),
        "no" => Ok((false, false)),
        value => anyhow::bail!("Unsupported RequestTTY value: {value}"),
    }
}

fn validate_local_shell_command(command: &str) -> Result<()> {
    if command.trim().is_empty() {
        anyhow::bail!("LocalCommand cannot be empty");
    }
    if let Some(value) = command
        .chars()
        .find(|value| matches!(value, '\0' | '\n' | '\r'))
    {
        anyhow::bail!("LocalCommand contains invalid control character {value:?}");
    }
    Ok(())
}

fn validate_shell_token_value(name: &str, value: &str) -> Result<()> {
    if value.len() > 1024
        || value.chars().any(|ch| {
            ch.is_ascii_whitespace()
                || ch.is_control()
                || matches!(
                    ch,
                    '\'' | '"' | '`' | '$' | ';' | '&' | '|' | '<' | '>' | '\\'
                )
        })
    {
        anyhow::bail!("Unsafe {name} value for SSH command token expansion");
    }
    Ok(())
}

#[cfg(unix)]
fn local_uid() -> String {
    // SAFETY: getuid has no arguments, dereferences no pointers, and cannot fail.
    unsafe { libc::getuid() }.to_string()
}

#[cfg(not(unix))]
fn local_uid() -> String {
    "0".to_string()
}

#[cfg(unix)]
fn local_shell(command: &str) -> Command {
    let mut child = Command::new(std::env::var_os("SHELL").unwrap_or_else(|| "/bin/sh".into()));
    child.arg("-c").arg(command);
    crate::utils::descriptors::only_standard_streams(child.as_std_mut());
    child
}

#[cfg(windows)]
fn local_shell(command: &str) -> Command {
    let mut child = Command::new("cmd.exe");
    child.arg("/C").arg(command);
    child
}

#[cfg(test)]
#[path = "session_policy_tests.rs"]
mod tests;
