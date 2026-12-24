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

//! SSH configuration parsing and management
//!
//! This module provides functionality to parse SSH configuration files, resolve host-specific
//! configurations, and provide a clean API for SSH connection setup.

use crate::jump::JumpHost;
use anyhow::{Context, Result};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::Arc,
};

// Internal modules
mod add_keys_to_agent;
pub(crate) mod diagnostic;
mod dump;
#[cfg(test)]
mod dump_tests;
pub(crate) mod env_cache;
mod include;
#[cfg(test)]
mod integration_tests;
mod ip_qos;
mod match_directive;
mod parser;
mod path;
mod pattern;
mod rekey;
mod resolver;
#[cfg(test)]
mod resolver_tests;
#[cfg(test)]
mod scope_tests;
mod security;
#[cfg(test)]
mod security_fix_tests;
mod types;
mod unsupported;
mod value;

pub(crate) use value::{encode as encode_config_value, split_keyword};

/// Validate a command-line hostname before it may be substituted into
/// OpenSSH `%` tokens or a trusted `Match exec` command.
///
/// This intentionally mirrors OpenSSH's `ssh_valid_hostname` byte-level
/// policy instead of applying DNS hostname syntax. Host aliases, IPv6
/// literals, and non-ASCII names remain valid.
pub(crate) fn validate_command_line_hostname(hostname: &str) -> Result<()> {
    let bytes = hostname.as_bytes();
    if bytes.first() == Some(&b'-')
        || bytes.iter().any(|byte| {
            byte.is_ascii_whitespace()
                || byte.is_ascii_control()
                || b"'`\"$\\;&<>|(){},".contains(byte)
        })
    {
        anyhow::bail!("hostname contains invalid characters");
    }
    Ok(())
}

/// Validate a command-line remote username before trusted config expansion.
///
/// OpenSSH permits spaces and `$` in remote usernames, but rejects shell
/// metacharacters, an option-like word after whitespace, and a trailing
/// backslash. Preserve those parser compatibility details here rather than
/// imposing a platform account-name grammar. The trusted-shell boundary below
/// deliberately applies an additional invariant before raw `%r` expansion.
pub(crate) fn validate_command_line_remote_user(user: &str) -> Result<()> {
    let bytes = user.as_bytes();
    if bytes.first() == Some(&b'-') {
        anyhow::bail!("remote username contains invalid characters");
    }
    for (index, byte) in bytes.iter().copied().enumerate() {
        let next = bytes.get(index + 1).copied();
        if byte.is_ascii_control()
            || b"'`\";&<>|(){}".contains(&byte)
            || (byte.is_ascii_whitespace() && next == Some(b'-'))
            || (byte == b'\\' && next.is_none())
        {
            anyhow::bail!("remote username contains invalid characters");
        }
    }
    Ok(())
}

/// Validate a command-line remote user for bssh's trusted `Match exec` path.
///
/// OpenSSH accepts whitespace, `$`, and internal backslashes in a remote user,
/// but bssh currently expands `%r` directly into a shell command. Until that
/// expansion is context-aware, accepting those bytes would allow word
/// splitting, parameter expansion, or escape-based argument injection. Fail
/// closed at every public host-aware loader boundary.
pub(crate) fn validate_trusted_shell_remote_user(user: &str) -> Result<()> {
    validate_command_line_remote_user(user)?;
    if user
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || matches!(byte, b'$' | b'\\'))
    {
        anyhow::bail!("remote username cannot be safely expanded by Match exec");
    }
    Ok(())
}

// Re-export public types
pub use add_keys_to_agent::{AddKeysMode, AddKeysToAgent};
pub use dump::render_resolved_config;
pub use ip_qos::{IpQosParseError, IpQosPolicy, IpQosValue};
pub use rekey::{
    RUSSH_REKEY_BYTE_CEILING, RekeyDataLimit, RekeyLimit, RekeyLimitParseError, RekeyTimeLimit,
};
pub use types::SshHostConfig;
pub use unsupported::warn_unsupported_options;

/// SSH configuration parser and resolver
#[derive(Debug, Clone, Default)]
pub struct SshConfig {
    /// Shared by all clones, because each host of a run has one.
    pub hosts: Arc<Vec<SshHostConfig>>,
    reported_diagnostics: HashSet<String>,
}

impl SshConfig {
    /// Create a new empty SSH configuration
    pub fn new() -> Self {
        Self::default()
    }

    fn hosts_mut(&mut self) -> &mut Vec<SshHostConfig> {
        Arc::make_mut(&mut self.hosts)
    }

    /// Load SSH configuration from a file with Include support, for any number
    /// of hosts.
    ///
    /// As in OpenSSH, relative `Include` paths start at `~/.ssh`, wherever the
    /// file is.
    pub async fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let content = tokio::fs::read(path).await.with_context(|| {
            format!(
                "Failed to read SSH config file: {}",
                diagnostic::escape_path(path)
            )
        })?;
        let content = include::decode_config(path, content)?;

        Self::parse_from_file_with_content(path, &content)
            .await
            .with_context(|| {
                format!(
                    "Failed to parse SSH config file: {}",
                    diagnostic::escape_path(path)
                )
            })
    }

    /// Load SSH configuration from a file with caching
    /// Uses the global cache to improve performance for repeated access
    pub async fn load_from_file_cached<P: AsRef<Path>>(path: P) -> Result<Self> {
        crate::ssh::GLOBAL_CACHE.get_or_load(path).await
    }

    /// Load the user's file and then the system-wide one, for any number of hosts.
    ///
    /// Only a file that does not exist is skipped. The user's file needs the
    /// same owner and permissions as for a single destination.
    pub async fn load_default() -> Result<Self> {
        let mut config = Self::new();
        let mut first_pass = Vec::new();
        for source in default_sources().await? {
            let content = include::read_config_file(&source.path, source.is_user, false)
                .await?
                .context("Top-level SSH config disappeared after selection")?;
            let hosts = parser::parse_first_pass_from_file_with_diagnostics(
                &source.path,
                &content,
                include::IncludeContext::with_anchor(source.anchor, source.is_user),
                &mut config.reported_diagnostics,
            )
            .await?;
            first_pass.extend(hosts);
        }
        // A final pass that one file asks for covers both.
        config.hosts = Arc::new(parser::add_final_pass_configs(first_pass));
        Ok(config)
    }

    /// Like [`Self::load_default`], through the global cache. It reads the
    /// default files each time, see
    /// [`SshConfigCache::load_default`](crate::ssh::SshConfigCache::load_default).
    pub async fn load_default_cached() -> Result<Self> {
        crate::ssh::GLOBAL_CACHE.load_default().await
    }

    /// Parse SSH configuration from a string (without Include support)
    pub fn parse(content: &str) -> Result<Self> {
        let mut reported_diagnostics = HashSet::new();
        let hosts = parser::parse_with_diagnostics(content, &mut reported_diagnostics)?;
        Ok(Self {
            hosts: Arc::new(hosts),
            reported_diagnostics,
        })
    }

    /// Prepend command-line `-o` options as a structured `Host *` block.
    ///
    /// The resolver visits this block before configuration-file blocks, so
    /// accepted command-line options have CLI precedence without bypassing
    /// the parser's validation or first-obtained merge rules. `HostName`, `User`,
    /// `Port` and `HostKeyAlias` among them mean the destination, so jump hosts
    /// do not use them.
    pub fn apply_cli_options(&mut self, options: &[String]) -> Result<()> {
        if let Some(overlay) = parser::parse_cli_options(options, &mut self.reported_diagnostics)? {
            self.hosts_mut().insert(0, overlay);
        }
        Ok(())
    }

    /// Like [`Self::apply_cli_options`], but number diagnostics by
    /// `diagnostic_options`, the `-o` arguments as the user typed them.
    /// `options` also contains entries built from dedicated flags.
    #[doc(hidden)]
    pub fn apply_cli_options_with_sources(
        &mut self,
        options: &[String],
        diagnostic_options: &[String],
    ) -> Result<()> {
        if let Some(overlay) = parser::parse_command_line(options, diagnostic_options)? {
            self.hosts_mut().insert(0, overlay);
        }
        self.report_cli_options(diagnostic_options)
    }

    /// Report unknown `-o` options and record the user's option numbers on the
    /// already inserted command-line overlay. No dedicated flag produces an
    /// unimplemented option, so both lists agree on which entry supplies one.
    fn report_cli_options(&mut self, diagnostic_options: &[String]) -> Result<()> {
        let reported =
            parser::parse_cli_options(diagnostic_options, &mut self.reported_diagnostics)?;
        if let (Some(reported), Some(overlay)) = (reported, self.hosts_mut().first_mut()) {
            overlay.unimplemented_option_sources = reported.unimplemented_option_sources;
        }
        Ok(())
    }

    /// Whether any block, applicable or not, sets an unimplemented option.
    pub(crate) fn has_unimplemented_options(&self) -> bool {
        self.hosts
            .iter()
            .any(|host| !host.unimplemented_option_sources.is_empty())
    }

    /// Whether any block, applicable or not, has a `Match exec` that works only
    /// with a shell.
    pub(crate) fn has_match_that_needs_shell(&self) -> bool {
        resolver::has_match_condition(&self.hosts, match_directive::MatchCondition::needs_shell)
    }

    /// Parse the content of the file `path`, as [`Self::load_from_file`] does.
    pub async fn parse_from_file_with_content(path: &Path, content: &str) -> Result<Self> {
        let mut reported_diagnostics = HashSet::new();
        let mut context = include::IncludeContext::with_anchor(user_include_anchor(path), true);
        if let Some(directory) = std::path::absolute(path)
            .ok()
            .as_deref()
            .and_then(Path::parent)
        {
            context = context.with_former_anchor(directory.to_path_buf());
        }
        let hosts = parser::parse_from_file_with_diagnostics(
            path,
            content,
            context,
            &mut reported_diagnostics,
        )
        .await?;
        Ok(Self {
            hosts: Arc::new(hosts),
            reported_diagnostics,
        })
    }

    /// Load an explicit file for resolved-config output.
    ///
    /// This intentionally enables OpenSSH-compatible `Match exec` shell
    /// evaluation for trusted configuration. General library callers should
    /// use [`Self::load_from_file`] instead.
    ///
    /// The lower-level host-aware loader is deliberately crate-private:
    ///
    /// ```compile_fail
    /// use bssh::ssh::ssh_config::SshConfig;
    ///
    /// # async fn check() -> anyhow::Result<()> {
    /// let _ = SshConfig::load_from_file_for_host_with_options("config", "host", &[]).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn load_explicit_for_config_dump_with_options<P: AsRef<Path>>(
        path: P,
        hostname: &str,
        options: &[String],
    ) -> Result<Self> {
        Self::load_explicit_for_config_dump_with_option_sources(path, hostname, options, options)
            .await
    }

    #[doc(hidden)]
    pub async fn load_explicit_for_config_dump_with_option_sources<P: AsRef<Path>>(
        path: P,
        hostname: &str,
        options: &[String],
        diagnostic_options: &[String],
    ) -> Result<Self> {
        Self::load_from_file_for_host_with_options(path, hostname, options, diagnostic_options)
            .await
    }

    /// Load default user and system files for resolved-config output.
    ///
    /// This is the explicit public boundary that enables trusted `Match exec`
    /// shell evaluation while producing `ssh -G` compatible output.
    pub async fn load_default_for_config_dump_with_options(
        hostname: &str,
        options: &[String],
    ) -> Result<Self> {
        Self::load_default_for_config_dump_with_option_sources(hostname, options, options).await
    }

    #[doc(hidden)]
    pub async fn load_default_for_config_dump_with_option_sources(
        hostname: &str,
        options: &[String],
        diagnostic_options: &[String],
    ) -> Result<Self> {
        Self::load_default_for_host_with_options(hostname, options, diagnostic_options).await
    }

    /// Load a file with host-dependent Include tokens resolved for `hostname`.
    #[cfg(test)]
    pub(crate) async fn load_from_file_for_host<P: AsRef<Path>>(
        path: P,
        hostname: &str,
    ) -> Result<Self> {
        Self::load_from_file_for_host_with_options(path, hostname, &[], &[]).await
    }

    pub(crate) async fn load_from_file_for_host_with_options<P: AsRef<Path>>(
        path: P,
        hostname: &str,
        options: &[String],
        diagnostic_options: &[String],
    ) -> Result<Self> {
        validate_command_line_hostname(hostname)?;
        let original_path = path.as_ref();
        // Preflight existence through the same canonicalization boundary as
        // cached loads, but preserve the caller's spelling in diagnostics.
        // The subsequent open still validates the opened file descriptor.
        let _canonical_path = tokio::fs::canonicalize(original_path)
            .await
            .with_context(|| {
                format!(
                    "Failed to canonicalize path: {}",
                    diagnostic::escape_path(original_path)
                )
            })?;
        let anchor = user_include_anchor(original_path);
        let mut config = Self::new();
        if let Some(overlay) = parser::parse_command_line(options, diagnostic_options)? {
            config.hosts_mut().insert(0, overlay);
        }
        let initial = resolver::find_host_config_first_pass(&config.hosts, hostname);
        if let Some(user) = initial.user.as_deref() {
            validate_trusted_shell_remote_user(user)?;
        }
        config
            .append_file_for_host(original_path, hostname, &initial, anchor, false)
            .await?;
        config.report_cli_options(diagnostic_options)?;
        Ok(config)
    }

    /// Load user and system configuration, in OpenSSH precedence order.
    async fn load_default_for_host_with_options(
        hostname: &str,
        options: &[String],
        diagnostic_options: &[String],
    ) -> Result<Self> {
        validate_command_line_hostname(hostname)?;
        let mut config = Self::new();
        if let Some(overlay) = parser::parse_command_line(options, diagnostic_options)? {
            config.hosts_mut().insert(0, overlay);
        }
        let initial = resolver::find_host_config_first_pass(&config.hosts, hostname);
        if let Some(user) = initial.user.as_deref() {
            validate_trusted_shell_remote_user(user)?;
        }
        let sources = default_sources().await?;
        for source in &sources {
            // Without a file before it, this is `initial` again.
            let accumulated = resolver::find_host_config_first_pass(&config.hosts, hostname);
            config
                .append_file_for_host_pass(
                    &source.path,
                    hostname,
                    &accumulated,
                    source.anchor.clone(),
                    source.is_user,
                    false,
                    source.is_user,
                )
                .await?;
        }

        if resolver::requests_final_pass_for_host(&config.hosts, hostname) {
            for source in &sources {
                let accumulated = config.find_host_config(hostname);
                config
                    .append_file_for_host_pass(
                        &source.path,
                        hostname,
                        &accumulated,
                        source.anchor.clone(),
                        source.is_user,
                        true,
                        source.is_user,
                    )
                    .await?;
            }
        }
        config.report_cli_options(diagnostic_options)?;
        Ok(config)
    }

    async fn append_file_for_host(
        &mut self,
        path: &Path,
        hostname: &str,
        initial_config: &SshHostConfig,
        anchor: PathBuf,
        check_top_permissions: bool,
    ) -> Result<()> {
        self.append_file_for_host_pass(
            path,
            hostname,
            initial_config,
            anchor.clone(),
            check_top_permissions,
            false,
            true,
        )
        .await?;
        if resolver::requests_final_pass_for_host(&self.hosts, hostname) {
            let preliminary = self.find_host_config(hostname);
            self.append_file_for_host_pass(
                path,
                hostname,
                &preliminary,
                anchor,
                check_top_permissions,
                true,
                true,
            )
            .await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn append_file_for_host_pass(
        &mut self,
        path: &Path,
        hostname: &str,
        initial_config: &SshHostConfig,
        anchor: PathBuf,
        check_top_permissions: bool,
        final_pass: bool,
        allow_tilde: bool,
    ) -> Result<()> {
        let content = include::read_config_file(path, check_top_permissions, false)
            .await?
            .context("Top-level SSH config disappeared after selection")?;
        let hosts = parser::parse_from_file_for_host_pass_at_with_diagnostics(
            path,
            &content,
            hostname,
            initial_config,
            anchor,
            final_pass,
            allow_tilde,
            &mut self.reported_diagnostics,
        )
        .await?;
        self.hosts_mut().extend(hosts);
        Ok(())
    }

    /// Find configuration for a specific hostname
    pub fn find_host_config(&self, hostname: &str) -> SshHostConfig {
        resolver::find_host_config(&self.hosts, hostname)
    }

    /// Find configuration for a host that is used as a jump host.
    ///
    /// `HostName`, `User`, `Port` and `HostKeyAlias` on the command line mean the
    /// destination, so only values from the configuration files count here.
    /// `user` is the one of the jump specification. As with `ssh -l`, it selects
    /// `Match user` blocks. It does not replace the `User` of the result.
    pub(crate) fn find_host_config_for_jump_host(
        &self,
        hostname: &str,
        user: Option<&str>,
    ) -> SshHostConfig {
        let names_destination = |block: &SshHostConfig| {
            block.from_command_line
                && (block.hostname.is_some()
                    || block.user.is_some()
                    || block.port.is_some()
                    || block.host_key_alias.is_some())
        };
        if !self.hosts.iter().any(names_destination) {
            return self.find_host_config_with_user(hostname, user);
        }
        let mut hosts = self.hosts.to_vec();
        for block in hosts.iter_mut().filter(|block| block.from_command_line) {
            block.hostname = None;
            block.user = None;
            block.port = None;
            block.host_key_alias = None;
        }
        resolver::find_host_config_with_user(&hosts, hostname, user)
    }

    /// The configuration of a jump host, and the address, user and port to connect
    /// to. What the specification `hop` names wins over the configuration files.
    pub(crate) fn resolve_hop(&self, hop: &JumpHost) -> (SshHostConfig, JumpHost) {
        let config = self.find_host_config_for_jump_host(&hop.host, hop.user.as_deref());
        let endpoint = JumpHost::with_ssh_key(
            resolver::effective_hostname(&config, &hop.host),
            hop.user.clone().or_else(|| config.user.clone()),
            hop.port.or(config.port),
            hop.ssh_key.clone(),
        );
        (config, endpoint)
    }

    /// Find configuration for a destination with an explicit remote user.
    pub fn find_host_config_with_user(
        &self,
        hostname: &str,
        remote_user: Option<&str>,
    ) -> SshHostConfig {
        resolver::find_host_config_with_user(&self.hosts, hostname, remote_user)
    }

    /// The address, user and port of a destination, from one lookup. `user` and
    /// `port` are what was given for this destination. They win, and `user` also
    /// selects `Match user` blocks.
    pub fn resolve_destination(
        &self,
        hostname: &str,
        user: Option<&str>,
        port: Option<u16>,
    ) -> (String, Option<String>, u16) {
        let config = self.find_host_config_with_user(hostname, user);
        (
            resolver::effective_hostname(&config, hostname),
            user.map(str::to_string).or(config.user),
            port.or(config.port).unwrap_or(22),
        )
    }

    /// Get the effective hostname (resolves HostName directive)
    pub fn get_effective_hostname(&self, hostname: &str) -> String {
        resolver::get_effective_hostname(&self.hosts, hostname)
    }

    /// Get the effective username
    pub fn get_effective_user(&self, hostname: &str, cli_user: Option<&str>) -> Option<String> {
        resolver::get_effective_user(&self.hosts, hostname, cli_user)
    }

    /// Get the effective port
    pub fn get_effective_port(&self, hostname: &str, cli_port: Option<u16>) -> u16 {
        resolver::get_effective_port(&self.hosts, hostname, cli_port)
    }

    /// Get identity files for a hostname
    pub fn get_identity_files(&self, hostname: &str) -> Vec<PathBuf> {
        resolver::get_identity_files(&self.hosts, hostname)
    }

    /// Get the effective StrictHostKeyChecking value
    pub fn get_strict_host_key_checking(&self, hostname: &str) -> Option<String> {
        resolver::get_strict_host_key_checking(&self.hosts, hostname)
    }

    /// Get ProxyJump configuration
    pub fn get_proxy_jump(&self, hostname: &str) -> Option<String> {
        resolver::get_proxy_jump(&self.hosts, hostname)
    }

    /// Get the effective `Compression` value (`yes`/`no`) for a hostname.
    ///
    /// Returns `None` when the directive is unset for the resolved host,
    /// which callers should treat the same as `Compression no`.
    pub fn get_compression(&self, hostname: &str) -> Option<bool> {
        resolver::get_compression(&self.hosts, hostname)
    }

    /// Get the raw `AddressFamily` value (`any`/`inet`/`inet6`) for a hostname.
    ///
    /// Returns `None` when the keyword is unset for the resolved host. Parse
    /// the value with
    /// [`AddressFamily::from_config_value`](crate::ssh::tokio_client::AddressFamily::from_config_value),
    /// which is case-insensitive and warns rather than failing on an
    /// unrecognized value.
    pub fn get_address_family(&self, hostname: &str) -> Option<String> {
        resolver::get_address_family(&self.hosts, hostname)
    }

    /// Get an integer option value for a hostname.
    ///
    /// Currently supports:
    /// - `serveraliveinterval` - Keepalive interval in seconds
    /// - `serveralivecountmax` - Maximum keepalive messages before disconnect
    ///
    /// Option names are case-insensitive.
    pub fn get_int_option(&self, hostname: Option<&str>, option: &str) -> Option<i64> {
        let hostname = hostname.unwrap_or("*");
        let config = self.find_host_config(hostname);

        match option.to_lowercase().as_str() {
            "serveraliveinterval" => config.server_alive_interval.map(|v| v as i64),
            "serveralivecountmax" => config.server_alive_count_max.map(|v| v as i64),
            _ => None,
        }
    }

    /// Get all host configurations (for debugging)
    pub fn get_all_configs(&self) -> &[SshHostConfig] {
        &self.hosts
    }

    /// Resolve jump host parameters from an SSH config Host alias.
    ///
    /// This method looks up a Host alias in the SSH config and extracts
    /// the connection parameters needed for a jump host connection. `HostName`,
    /// `User` and `Port` from [`Self::apply_cli_options`] mean the destination
    /// and are not used.
    ///
    /// # Arguments
    /// * `host_alias` - The Host alias to look up (e.g., "bastion" from `Host bastion`)
    ///
    /// # Returns
    /// A tuple of (hostname, user, port, identity_file) if the alias is found,
    /// or None if the alias doesn't exist or has no configuration.
    ///
    /// # Example
    /// For SSH config:
    /// ```text
    /// Host bastion
    ///     HostName bastion.example.com
    ///     User jumpuser
    ///     Port 2222
    ///     IdentityFile ~/.ssh/bastion_key
    /// ```
    ///
    /// `resolve_jump_host("bastion")` returns:
    /// `Some(("bastion.example.com", Some("jumpuser"), Some(2222), Some("~/.ssh/bastion_key")))`
    #[allow(clippy::type_complexity)]
    pub fn resolve_jump_host(
        &self,
        host_alias: &str,
    ) -> Option<(String, Option<String>, Option<u16>, Option<String>)> {
        let config = self.find_host_config_for_jump_host(host_alias, None);

        // Get the effective hostname (HostName directive or the alias itself)
        let hostname = resolver::effective_hostname(&config, host_alias);

        // If no configuration was found (empty config), return None
        // This happens when the alias doesn't match any Host pattern
        if config.hostname.is_none()
            && config.user.is_none()
            && config.port.is_none()
            && config.identity_files.is_empty()
        {
            // Check if there's at least a matching host pattern
            // If not, this alias doesn't exist in SSH config
            // The block of the command line is not part of it
            let has_matching_pattern = self
                .hosts
                .iter()
                .filter(|h| !h.from_command_line)
                .any(|h| h.host_patterns.iter().any(|p| p == host_alias || p == "*"));

            if !has_matching_pattern {
                return None;
            }
        }

        // Get the first identity file if available
        let identity_file = config
            .identity_files
            .first()
            .map(|p| p.to_string_lossy().to_string());

        Some((hostname, config.user, config.port, identity_file))
    }

    /// Resolve jump host to a connection string with SSH key.
    ///
    /// This is a convenience method that resolves an SSH config Host alias
    /// and returns the information in a format suitable for jump host connection.
    ///
    /// # Arguments
    /// * `host_alias` - The Host alias to look up
    ///
    /// # Returns
    /// A tuple of (connection_string, optional_ssh_key_path) where:
    /// - `connection_string` is in format `[user@]hostname[:port]`, with an IPv6
    ///   address in brackets
    /// - `optional_ssh_key_path` is the first IdentityFile if specified
    pub fn resolve_jump_host_connection(
        &self,
        host_alias: &str,
    ) -> Option<(String, Option<String>)> {
        let (hostname, user, port, identity_file) = self.resolve_jump_host(host_alias)?;
        let connection = JumpHost::new(hostname, user, port).to_connection_string();

        Some((connection, identity_file))
    }
}

/// Where relative Includes of `path` start if it is not the system-wide default
/// file. OpenSSH takes `~/.ssh`, and so also for a file given with `-F`.
fn user_include_anchor(path: &Path) -> PathBuf {
    dirs::home_dir()
        .map(|home| home.join(".ssh"))
        .or_else(|| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// A default configuration file that exists.
struct DefaultSource {
    path: PathBuf,
    /// Where relative Includes start.
    anchor: PathBuf,
    /// Whether this is the user's file. Its owner and permissions are checked,
    /// and its Includes may use `~`.
    is_user: bool,
}

/// The default files that exist, in the order in which OpenSSH reads them.
async fn default_sources() -> Result<Vec<DefaultSource>> {
    let mut sources = Vec::new();
    if let Some(home_dir) = dirs::home_dir() {
        sources.push((home_dir.join(".ssh").join("config"), true));
    }
    let (system, vendor) = system_config_paths();
    sources.push((system_config(system, vendor).await?, false));

    let mut existing = Vec::new();
    for (path, is_user) in sources {
        if path_exists(&path).await? {
            let anchor = if path == Path::new(VENDOR_SYSTEM_CONFIG) {
                PathBuf::from("/etc/ssh")
            } else {
                path.parent().unwrap_or(Path::new("/")).to_path_buf()
            };
            existing.push(DefaultSource {
                path,
                anchor,
                is_user,
            });
        }
    }
    Ok(existing)
}

/// OpenSSH of openSUSE reads the file of the vendor in place of a missing one.
async fn system_config(system: PathBuf, vendor: Option<PathBuf>) -> Result<PathBuf> {
    Ok(match vendor {
        Some(vendor) if !path_exists(&system).await? => vendor,
        _ => system,
    })
}

const VENDOR_SYSTEM_CONFIG: &str = "/usr/etc/ssh/ssh_config";

/// The system-wide file, and the one to read if it does not exist.
fn system_config_paths() -> (PathBuf, Option<PathBuf>) {
    // For tests. A release build must not take the path from its environment.
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("BSSH_TEST_SYSTEM_SSH_CONFIG") {
        return (path.into(), None);
    }
    (
        PathBuf::from("/etc/ssh/ssh_config"),
        Some(PathBuf::from(VENDOR_SYSTEM_CONFIG)),
    )
}

async fn path_exists(path: &Path) -> Result<bool> {
    match tokio::fs::metadata(path).await {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| {
            format!(
                "Failed to inspect SSH config file: {}",
                diagnostic::escape_path(path)
            )
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write_config(path: impl AsRef<Path>, content: &str) {
        let path = path.as_ref();
        std::fs::write(path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[tokio::test]
    async fn the_file_of_the_vendor_is_read_in_place_of_a_missing_one() {
        let directory = TempDir::new().unwrap();
        let system = directory.path().join("system");
        let vendor = directory.path().join("vendor");
        let chosen = |vendor: Option<&PathBuf>| system_config(system.clone(), vendor.cloned());

        write_config(&vendor, "");
        assert_eq!(chosen(Some(&vendor)).await.unwrap(), vendor);
        assert_eq!(chosen(None).await.unwrap(), system);
        write_config(&system, "");
        assert_eq!(chosen(Some(&vendor)).await.unwrap(), system);
    }

    #[test]
    fn command_line_token_inputs_match_openssh_safety_rules() {
        for hostname in ["under_score.example", "2001:db8::1", "münchen.example"] {
            validate_command_line_hostname(hostname)
                .unwrap_or_else(|error| panic!("valid hostname {hostname:?}: {error}"));
        }
        for hostname in [
            "-option",
            "bad host",
            "bad;host",
            "bad,host",
            "bad$host",
            "bad\\host",
            "bad\nname",
        ] {
            assert!(
                validate_command_line_hostname(hostname).is_err(),
                "unsafe hostname accepted: {hostname:?}"
            );
        }

        for user in ["name$tag", "name space", "slash\\ok", "사용자"] {
            validate_command_line_remote_user(user)
                .unwrap_or_else(|error| panic!("valid remote user {user:?}: {error}"));
        }
        for user in [
            "-option",
            "bad;user",
            "bad{user",
            "name -option",
            "trailing\\",
            "bad\nuser",
        ] {
            assert!(
                validate_command_line_remote_user(user).is_err(),
                "unsafe remote user accepted: {user:?}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn public_host_loader_rejects_unsafe_tokens_before_match_exec() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("config");
        let host_marker = temp_dir.path().join("host-marker");
        write_config(
            &config_path,
            "Match exec=\"%h\"\n    Port 2201\nMatch exec=\"%r\"\n    Port 2202\n",
        );

        let hostile_host = format!("touch${{IFS}}{}", host_marker.display());
        let host_error =
            SshConfig::load_explicit_for_config_dump_with_options(&config_path, &hostile_host, &[])
                .await
                .expect_err("unsafe hostname must be rejected before config evaluation");
        assert!(host_error.to_string().contains("hostname contains invalid"));
        assert!(!host_marker.exists());

        for (name, hostile_user) in [
            ("space", "touch {marker}"),
            ("ifs", "touch$IFS{marker}"),
            ("backslash", "touch\\ {marker}"),
        ] {
            let marker = temp_dir.path().join(format!("user-{name}-marker"));
            let hostile_user = hostile_user.replace("{marker}", &marker.to_string_lossy());
            let user_error = SshConfig::load_explicit_for_config_dump_with_options(
                &config_path,
                "target",
                &[format!("User={}", value::encode(&hostile_user).unwrap())],
            )
            .await
            .expect_err("unsafe remote user must be rejected before config evaluation");
            assert!(user_error.to_string().contains("cannot be safely expanded"));
            assert!(!marker.exists(), "{name} expansion executed Match exec");
        }
    }

    #[tokio::test]
    async fn later_config_files_use_earlier_effective_include_context() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let temp_dir = TempDir::new().unwrap();
        let user_anchor = temp_dir.path().join("user");
        let system_anchor = temp_dir.path().join("system");
        std::fs::create_dir_all(&user_anchor).unwrap();
        std::fs::create_dir_all(&system_anchor).unwrap();
        let user = user_anchor.join("config");
        let system = system_anchor.join("ssh_config");
        write_config(
            &user,
            "Host alias\n    HostName effective.example\n    User selected\n",
        );
        write_config(
            &system,
            "Include %h.conf\nMatch user selected\n    Include selected.conf\n",
        );
        write_config(system_anchor.join("effective.example.conf"), "Port 2201\n");
        write_config(
            system_anchor.join("selected.conf"),
            "ServerAliveInterval 9\n",
        );

        let mut config = SshConfig::new();
        let initial = SshHostConfig::default();
        config
            .append_file_for_host(&user, "alias", &initial, user_anchor, false)
            .await
            .unwrap();
        let accumulated = config.find_host_config("alias");
        config
            .append_file_for_host(&system, "alias", &accumulated, system_anchor, false)
            .await
            .unwrap();

        let resolved = config.find_host_config("alias");
        assert_eq!(resolved.hostname.as_deref(), Some("effective.example"));
        assert_eq!(resolved.user.as_deref(), Some("selected"));
        assert_eq!(resolved.port, Some(2201));
        assert_eq!(resolved.server_alive_interval, Some(9));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_match_exec_runs_once_per_pass_and_is_cached_for_resolution() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let temp_dir = TempDir::new().unwrap();
        let marker = temp_dir.path().join("match-exec-marker");
        let config_path = temp_dir.path().join("config");
        write_config(
            &config_path,
            &format!(
                "Match exec \"printf x >> {}\"\n    Port 2201\n",
                marker.display()
            ),
        );

        let config = SshConfig::load_from_file_for_host(&config_path, "target")
            .await
            .unwrap();
        assert_eq!(config.find_host_config("target").port, Some(2201));
        assert_eq!(config.find_host_config("target").port, Some(2201));
        assert_eq!(std::fs::read_to_string(marker).unwrap(), "x");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cli_port_is_available_to_match_exec_and_include_tokens() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("config");
        write_config(
            &config_path,
            &format!(
                "Match exec=\"test %p = 2202\"\n    Include {}/%p.conf\n",
                temp_dir.path().display()
            ),
        );
        write_config(temp_dir.path().join("2202.conf"), "ServerAliveInterval 9\n");

        let config = SshConfig::load_from_file_for_host_with_options(
            &config_path,
            "target",
            &["Port=2202".to_string()],
            &["Port=2202".to_string()],
        )
        .await
        .unwrap();
        let resolved = config.find_host_config("target");
        assert_eq!(resolved.port, Some(2202));
        assert_eq!(resolved.server_alive_interval, Some(9));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cli_canonicalization_does_not_fix_hostname_before_explicit_file() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        use clap::Parser as _;
        use sha1::{Digest as _, Sha1};

        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("config");
        let local_host = whoami::hostname().unwrap_or_else(|_| "localhost".to_string());
        let mut digest = Sha1::new();
        for value in [
            local_host.as_str(),
            "effective.example",
            "2207",
            "deploy",
            "jump@proxy.example:2200",
        ] {
            digest.update(value.as_bytes());
        }
        let connection_hash = digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        write_config(
            &config_path,
            &format!(
                concat!(
                    "Host *\n",
                    "    HostName effective.example\n",
                    "Match exec=\"test %h = effective.example && test %p = 2207 && ",
                    "test %k = cli-key && test %j = jump@proxy.example:2200 && test %C = {}\"\n",
                    "    Include {}/%h-%p-%k-%j-%C.conf\n"
                ),
                connection_hash,
                temp_dir.path().display()
            ),
        );
        write_config(
            temp_dir.path().join(format!(
                "effective.example-2207-cli-key-jump@proxy.example:2200-{connection_hash}.conf"
            )),
            "ServerAliveInterval 17\n",
        );

        let cli = crate::cli::Cli::try_parse_from([
            "bssh",
            "-l",
            "deploy",
            "-p",
            "2207",
            "-J",
            "ssh://jump@proxy.example:2200",
            "-o",
            "CanonicalizeHostname=yes",
            "-o",
            "HostKeyAlias=cli-key",
            "alias",
        ])
        .unwrap();
        let overrides = cli.ssh_config_overrides().unwrap();

        let config = SshConfig::load_explicit_for_config_dump_with_options(
            &config_path,
            "alias",
            &overrides,
        )
        .await
        .unwrap();
        let resolved = config.find_host_config("alias");
        assert_eq!(resolved.hostname.as_deref(), Some("effective.example"));
        assert_eq!(resolved.user.as_deref(), Some("deploy"));
        assert_eq!(resolved.port, Some(2207));
        assert_eq!(resolved.host_key_alias.as_deref(), Some("cli-key"));
        assert_eq!(
            resolved.proxy_jump.as_deref(),
            Some("jump@proxy.example:2200")
        );
        assert_eq!(resolved.server_alive_interval, Some(17));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn later_source_match_and_include_use_all_prior_source_tokens_once() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let temp_dir = TempDir::new().unwrap();
        let user_anchor = temp_dir.path().join("user");
        let system_anchor = temp_dir.path().join("system");
        std::fs::create_dir_all(&user_anchor).unwrap();
        std::fs::create_dir_all(&system_anchor).unwrap();
        let user = user_anchor.join("config");
        let system = system_anchor.join("ssh_config");
        let marker = temp_dir.path().join("prior-source-exec");
        write_config(
            &user,
            concat!(
                "Host alias\n",
                "    HostName effective.example\n",
                "    User deploy\n",
                "    Port 2203\n",
                "    HostKeyAlias prior-key\n",
                "    ProxyJump prior-jump\n"
            ),
        );
        write_config(
            &system,
            &format!(
                concat!(
                    "Match exec=\"printf x >> '{}'; test %p = 2203 && ",
                    "test %k = prior-key && test %j = prior-jump\"\n",
                    "    Include %p-%k-%j.conf\n"
                ),
                marker.display()
            ),
        );
        write_config(
            system_anchor.join("2203-prior-key-prior-jump.conf"),
            "ServerAliveInterval 11\n",
        );

        let mut config = SshConfig::new();
        let initial = SshHostConfig::default();
        config
            .append_file_for_host(&user, "alias", &initial, user_anchor, false)
            .await
            .unwrap();
        let accumulated = config.find_host_config("alias");
        config
            .append_file_for_host_pass(
                &system,
                "alias",
                &accumulated,
                system_anchor,
                false,
                false,
                false,
            )
            .await
            .unwrap();

        assert_eq!(
            config.find_host_config("alias").server_alive_interval,
            Some(11)
        );
        assert_eq!(
            config.find_host_config("alias").server_alive_interval,
            Some(11)
        );
        assert_eq!(std::fs::read_to_string(marker).unwrap(), "x");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn final_pass_match_and_include_use_first_pass_tokens_and_hash_once() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        use sha1::{Digest as _, Sha1};

        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("config");
        let marker = temp_dir.path().join("final-pass-exec");
        let local_host = whoami::hostname().unwrap_or_else(|_| "localhost".to_string());
        let mut digest = Sha1::new();
        for value in [
            local_host.as_str(),
            "effective.example",
            "2204",
            "deploy",
            "jump.example",
        ] {
            digest.update(value.as_bytes());
        }
        let connection_hash = digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        write_config(
            &config_path,
            &format!(
                concat!(
                    "Host *\n",
                    "    HostName effective.example\n",
                    "    User deploy\n",
                    "    Port 2204\n",
                    "    HostKeyAlias final-key\n",
                    "    ProxyJump jump.example\n",
                    "Match final exec=\"printf x >> '{}'; test %p = 2204 && ",
                    "test %k = final-key && test %j = jump.example && test %C = {}\"\n",
                    "    Include {}/%p-%k-%j-%C.conf\n"
                ),
                marker.display(),
                connection_hash,
                temp_dir.path().display()
            ),
        );
        write_config(
            temp_dir.path().join(format!(
                "2204-final-key-jump.example-{connection_hash}.conf"
            )),
            "ServerAliveInterval 13\n",
        );

        let config = SshConfig::load_from_file_for_host(&config_path, "alias")
            .await
            .unwrap();
        let resolved = config.find_host_config("alias");
        assert_eq!(resolved.server_alive_interval, Some(13));
        assert_eq!(
            config.find_host_config("alias").server_alive_interval,
            Some(13)
        );
        assert_eq!(std::fs::read_to_string(marker).unwrap(), "x");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn outer_match_exec_guards_include_without_reexecution() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let temp_dir = TempDir::new().unwrap();
        let marker = temp_dir.path().join("outer-marker");
        let config_path = temp_dir.path().join("config");
        let included_path = temp_dir.path().join("included.conf");
        write_config(&included_path, "User included\n");
        write_config(
            &config_path,
            &format!(
                "Match exec=\"printf x >> '{}'\"\n    Include {}\n",
                marker.display(),
                included_path.display()
            ),
        );

        let config = SshConfig::load_from_file_for_host(&config_path, "target")
            .await
            .unwrap();
        assert_eq!(
            config.find_host_config("target").user.as_deref(),
            Some("included")
        );
        assert_eq!(
            config.find_host_config("target").user.as_deref(),
            Some("included")
        );
        assert_eq!(std::fs::read_to_string(marker).unwrap(), "x");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn positive_final_requests_pass_independently_of_exec_order() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let temp_dir = TempDir::new().unwrap();
        let before = temp_dir.path().join("before-final");
        let after = temp_dir.path().join("after-final");
        let false_before = temp_dir.path().join("false-before-final");
        let config_path = temp_dir.path().join("config");
        write_config(
            &config_path,
            &format!(
                concat!(
                    "Match exec=\"printf a >> '{}'\" final\n    Port 2201\n",
                    "Match final exec=\"printf b >> '{}'\"\n    User final-user\n",
                    "Match exec=\"printf c >> '{}'; false\" final\n",
                    "    ServerAliveInterval 9\n"
                ),
                before.display(),
                after.display(),
                false_before.display()
            ),
        );

        let config = SshConfig::load_from_file_for_host(&config_path, "target")
            .await
            .unwrap();
        let resolved = config.find_host_config("target");
        assert_eq!(resolved.port, Some(2201));
        assert_eq!(resolved.user.as_deref(), Some("final-user"));
        assert_eq!(resolved.server_alive_interval, None);
        assert_eq!(std::fs::read_to_string(before).unwrap(), "aa");
        assert_eq!(std::fs::read_to_string(after).unwrap(), "b");
        assert_eq!(std::fs::read_to_string(false_before).unwrap(), "cc");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn generic_runtime_does_not_inherit_config_dump_shell_policy() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("config");
        write_config(
            &config_path,
            "Match exec=\"false || true\"\n    User shell-only\n",
        );

        let config = SshConfig::load_from_file(&config_path).await.unwrap();
        assert_eq!(config.find_host_config("target").user, None);
    }

    #[tokio::test]
    async fn later_sources_expand_raw_hostname_percent_h_once_for_includes() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let temp_dir = TempDir::new().unwrap();
        let user_anchor = temp_dir.path().join("user");
        let system_anchor = temp_dir.path().join("system");
        std::fs::create_dir_all(&user_anchor).unwrap();
        std::fs::create_dir_all(&system_anchor).unwrap();
        let user = user_anchor.join("config");
        let system = system_anchor.join("ssh_config");
        write_config(&user, "Host alias\n    HostName %h.example\n");
        write_config(&system, "Include %h.conf\n");
        write_config(system_anchor.join("alias.example.conf"), "Port 2201\n");

        let mut config = SshConfig::new();
        let initial = SshHostConfig::default();
        config
            .append_file_for_host(&user, "alias", &initial, user_anchor, false)
            .await
            .unwrap();
        let accumulated = config.find_host_config("alias");
        config
            .append_file_for_host(&system, "alias", &accumulated, system_anchor, false)
            .await
            .unwrap();

        assert_eq!(
            resolver::get_effective_hostname(&config.hosts, "alias"),
            "alias.example"
        );
        assert_eq!(config.find_host_config("alias").port, Some(2201));
    }

    #[tokio::test]
    async fn final_pass_keeps_entry_hostname_and_preserves_first_include_values() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = TempDir::new().unwrap();
        let main = temp_dir.path().join("config");
        let first_include = temp_dir.path().join("alias.conf");
        let final_include = temp_dir.path().join("final.example.conf");
        let content = "Host alias\n    Include %h.conf\nMatch final\n    HostName final.example\n";
        std::fs::write(&main, content).unwrap();
        std::fs::write(&first_include, "User first\n").unwrap();
        std::fs::write(&final_include, "User second\nPort 2202\n").unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&first_include, std::fs::Permissions::from_mode(0o600)).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&final_include, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut diagnostics = HashSet::new();

        let hosts = parser::parse_from_file_for_host_at_with_diagnostics(
            &main,
            content,
            "alias",
            None,
            None,
            temp_dir.path().to_path_buf(),
            &mut diagnostics,
        )
        .await
        .unwrap();
        let resolved = resolver::find_host_config(&hosts, "alias");

        assert_eq!(resolved.user.as_deref(), Some("first"));
        assert_eq!(resolved.hostname.as_deref(), Some("alias"));
        assert_eq!(resolved.port, None, "{hosts:#?}");
    }

    /// `Include` and a second pass copy blocks. Only the one with the options is
    /// marked, whether they are applied before or after the files are read.
    #[cfg(unix)]
    #[tokio::test]
    async fn only_an_alias_from_a_file_applies_to_a_jump_host() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("config");
        let hosts_path = temp_dir.path().join("hosts.conf");
        write_config(
            &config_path,
            &format!(
                "Include {}\nMatch final\n    ServerAliveInterval 5\n",
                hosts_path.display()
            ),
        );
        write_config(&hosts_path, "Host bastion\n    HostKeyAlias own\n");
        let options = ["HostKeyAlias=destination".to_string()];

        let for_one_host = SshConfig::load_from_file_for_host_with_options(
            &config_path,
            "target",
            &options,
            &options,
        )
        .await
        .unwrap();
        let mut for_all_hosts = SshConfig::load_from_file(&config_path).await.unwrap();
        for_all_hosts
            .apply_cli_options_with_sources(&options, &options)
            .unwrap();

        for config in [for_one_host, for_all_hosts] {
            let marked = |marked: bool| {
                let blocks = config.hosts.iter();
                blocks
                    .filter(|block| block.from_command_line == marked)
                    .filter_map(|block| block.host_key_alias.as_deref())
                    .collect::<Vec<_>>()
            };
            assert_eq!(marked(true), ["destination"]);
            assert_eq!(marked(false), ["own", "own"], "one for each pass");
            for (host, own) in [("bastion", Some("own")), ("target", None)] {
                let hop = config.find_host_config_for_jump_host(host, None);
                assert_eq!(hop.host_key_alias.as_deref(), own, "{host}");
                assert_eq!(hop.server_alive_interval, Some(5), "{host}");
                assert!(!hop.from_command_line);
                let destination = config.find_host_config(host);
                assert_eq!(destination.host_key_alias.as_deref(), Some("destination"));
            }
        }
    }

    #[test]
    fn canonical_only_activates_when_nonnegated_final_requests_second_pass() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let without_final = SshConfig::parse("Match canonical\n    Port 2201\n").unwrap();
        assert_eq!(without_final.find_host_config("host").port, None);

        let with_final =
            SshConfig::parse("Match canonical\n    Port 2201\nMatch final\n    User final-user\n")
                .unwrap();
        let resolved = with_final.find_host_config("host");
        assert_eq!(resolved.port, Some(2201));
        assert_eq!(resolved.user.as_deref(), Some("final-user"));
    }

    #[tokio::test]
    async fn final_inside_inactive_include_scope_does_not_request_second_pass() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let directory = TempDir::new().unwrap();
        let main = directory.path().join("config");
        let child = directory.path().join("child.conf");
        write_config(&child, "Match final\n    User final-user\n");
        let content =
            "Host other\n    Include child.conf\nHost *\nMatch canonical\n    Port 2201\n";
        write_config(&main, content);
        let mut diagnostics = HashSet::new();

        let hosts = parser::parse_from_file_for_host_at_with_diagnostics(
            &main,
            content,
            "alias",
            None,
            None,
            directory.path().to_path_buf(),
            &mut diagnostics,
        )
        .await
        .unwrap();

        assert_eq!(resolver::find_host_config(&hosts, "alias").port, None);
    }

    #[test]
    fn canonicalization_value_requests_canonical_match_pass_without_dns() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let config =
            SshConfig::parse("CanonicalizeHostname yes\nMatch canonical\n    Port 2201\n").unwrap();
        let resolved = config.find_host_config("alias");
        assert_eq!(resolved.port, Some(2201));
        assert_eq!(
            resolved
                .unimplemented_options
                .get("canonicalizehostname")
                .map(Vec::as_slice),
            Some(["yes".to_string()].as_slice())
        );
    }

    #[tokio::test]
    async fn all_first_pass_sources_precede_every_final_pass_source() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let directory = TempDir::new().unwrap();
        let user = directory.path().join("user.conf");
        let system = directory.path().join("system.conf");
        write_config(&user, "Match final\n    Port 2201\n");
        write_config(&system, "Host *\n    Port 2202\n");

        let mut config = SshConfig::new();
        let initial = SshHostConfig::default();
        config
            .append_file_for_host_pass(
                &user,
                "alias",
                &initial,
                directory.path().to_path_buf(),
                false,
                false,
                true,
            )
            .await
            .unwrap();
        let after_user = config.find_host_config("alias");
        config
            .append_file_for_host_pass(
                &system,
                "alias",
                &after_user,
                directory.path().to_path_buf(),
                false,
                false,
                false,
            )
            .await
            .unwrap();
        let first = config.find_host_config("alias");
        config
            .append_file_for_host_pass(
                &user,
                "alias",
                &first,
                directory.path().to_path_buf(),
                false,
                true,
                true,
            )
            .await
            .unwrap();

        assert_eq!(config.find_host_config("alias").port, Some(2202));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn system_first_pass_can_obtain_hostname_after_user_requests_final() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let directory = TempDir::new().unwrap();
        let user = directory.path().join("user.conf");
        let system = directory.path().join("system.conf");
        write_config(&user, "Match final\n    User final-user\n");
        write_config(
            &system,
            &format!(
                concat!(
                    "Host *\n",
                    "    HostName effective.example\n",
                    "Match exec=\"test %h = effective.example\"\n",
                    "    Include {}/%h.conf\n"
                ),
                directory.path().display()
            ),
        );
        write_config(
            directory.path().join("effective.example.conf"),
            "Port 2205\n",
        );

        let mut config = SshConfig::new();
        let initial = SshHostConfig::default();
        config
            .append_file_for_host_pass(
                &user,
                "alias",
                &initial,
                directory.path().to_path_buf(),
                false,
                false,
                true,
            )
            .await
            .unwrap();

        let boundary = resolver::find_host_config_first_pass(&config.hosts, "alias");
        assert_eq!(boundary.hostname, None);
        assert_eq!(
            config.find_host_config("alias").hostname.as_deref(),
            Some("alias")
        );
        config
            .append_file_for_host_pass(
                &system,
                "alias",
                &boundary,
                directory.path().to_path_buf(),
                false,
                false,
                false,
            )
            .await
            .unwrap();

        let first_pass = resolver::find_host_config_first_pass(&config.hosts, "alias");
        assert_eq!(first_pass.hostname.as_deref(), Some("effective.example"));
        assert_eq!(first_pass.port, Some(2205));
        config
            .append_file_for_host_pass(
                &user,
                "alias",
                &first_pass,
                directory.path().to_path_buf(),
                false,
                true,
                true,
            )
            .await
            .unwrap();
        let after_final_user = config.find_host_config("alias");
        config
            .append_file_for_host_pass(
                &system,
                "alias",
                &after_final_user,
                directory.path().to_path_buf(),
                false,
                true,
                false,
            )
            .await
            .unwrap();

        let resolved = config.find_host_config("alias");
        assert_eq!(resolved.hostname.as_deref(), Some("effective.example"));
        assert_eq!(resolved.user.as_deref(), Some("final-user"));
        assert_eq!(resolved.port, Some(2205));
    }

    #[test]
    fn final_pass_refreshes_user_before_each_match_but_keeps_entry_hostname() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let config = SshConfig::parse(
            "Match final\n    User final-user\n    HostName final.example\nMatch user final-user host final.example\n    Port 2202\n",
        )
        .unwrap();
        let resolved = config.find_host_config("alias");
        assert_eq!(resolved.user.as_deref(), Some("final-user"));
        assert_eq!(resolved.hostname.as_deref(), Some("alias"));
        assert_eq!(resolved.port, None);
    }

    #[test]
    fn final_replay_does_not_duplicate_identical_additive_values() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let config = SshConfig::parse(
            "IdentityFile /tmp/key\nSendEnv LANG\nLocalForward 8080 localhost:80\nMatch final\n    User final\n",
        )
        .unwrap();
        let resolved = config.find_host_config("host");
        assert_eq!(resolved.identity_files.len(), 1);
        assert_eq!(resolved.send_env, ["LANG"]);
        assert_eq!(resolved.local_forward.len(), 1);
    }

    #[test]
    fn test_parse_basic_host_config() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let config_content = r#"
Host example.com
    User testuser
    Port 2222
    IdentityFile ~/.ssh/test_key
"#;

        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(config.hosts.len(), 1);

        let host = &config.hosts[0];
        assert_eq!(host.host_patterns, vec!["example.com"]);
        assert_eq!(host.user, Some("testuser".to_string()));
        assert_eq!(host.port, Some(2222));
        assert_eq!(host.identity_files.len(), 1);
    }

    #[test]
    fn test_parse_multiple_hosts() {
        let config_content = r#"
Host web*.example.com
    User webuser
    Port 22

Host db*.example.com
    User dbuser
    Port 5432
"#;

        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(config.hosts.len(), 2);

        let web_host = &config.hosts[0];
        assert_eq!(web_host.host_patterns, vec!["web*.example.com"]);
        assert_eq!(web_host.user, Some("webuser".to_string()));
        assert_eq!(web_host.port, Some(22));

        let db_host = &config.hosts[1];
        assert_eq!(db_host.host_patterns, vec!["db*.example.com"]);
        assert_eq!(db_host.user, Some("dbuser".to_string()));
        assert_eq!(db_host.port, Some(5432));
    }

    #[test]
    fn test_find_host_config_uses_source_order_first_obtained_values() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let config_content = r#"
Host *.example.com
    User defaultuser
    Port 22

Host web*.example.com
    User webuser
    Port 8080

Host web1.example.com
    Port 9090
"#;

        let config = SshConfig::parse(config_content).unwrap();

        // Every matching block is visited in source order. The broad first
        // block obtains both scalar slots before later, narrower blocks.
        let host_config = config.find_host_config("web1.example.com");
        assert_eq!(host_config.user, Some("defaultuser".to_string()));
        assert_eq!(host_config.port, Some(22));

        // A second web host gets the same first-obtained scalar defaults.
        let host_config = config.find_host_config("web2.example.com");
        assert_eq!(host_config.user, Some("defaultuser".to_string()));
        assert_eq!(host_config.port, Some(22));

        let host_config = config.find_host_config("db1.example.com");
        assert_eq!(host_config.user, Some("defaultuser".to_string())); // From *.example.com
        assert_eq!(host_config.port, Some(22)); // From *.example.com
    }

    #[test]
    fn cli_option_overlay_precedes_files_and_repeated_scalars_keep_first_value() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let mut config = SshConfig::parse(
            "Host *\n    User file-user\n    Port 22\n    ConnectionAttempts 1\n    TCPKeepAlive yes\n",
        )
        .unwrap();
        config
            .apply_cli_options(&[
                "User=cli-first".to_string(),
                "User=cli-later".to_string(),
                "Port=2200".to_string(),
                "ConnectionAttempts=3".to_string(),
                "TCPKeepAlive=no".to_string(),
                "Ciphers=aes128-ctr".to_string(),
                "PubkeyAcceptedAlgorithms=rsa-sha2-*".to_string(),
            ])
            .unwrap();

        let effective = config.find_host_config("target");
        assert_eq!(effective.user.as_deref(), Some("cli-first"));
        assert_eq!(effective.port, Some(2200));
        assert_eq!(effective.connection_attempts, Some(3));
        assert_eq!(effective.tcp_keep_alive, Some(false));
        assert_eq!(
            effective.resolved_ciphers.unwrap()[0].as_ref(),
            "aes128-ctr"
        );
        assert_eq!(
            effective.resolved_pubkey_accepted_algorithms.unwrap(),
            [
                "rsa-sha2-512-cert-v01@openssh.com",
                "rsa-sha2-512",
                "rsa-sha2-256-cert-v01@openssh.com",
                "rsa-sha2-256"
            ]
        );
    }

    #[test]
    fn cli_option_overlay_rejects_multiline_injection() {
        let mut config = SshConfig::new();
        let error = config
            .apply_cli_options(&["User=alice\nProxyCommand=evil".to_string()])
            .unwrap_err();
        assert!(error.to_string().contains("single configuration line"));
    }

    #[test]
    fn test_load_from_file() {
        let temp_dir = TempDir::new().unwrap();
        let config_file = temp_dir.path().join("ssh_config");

        let config_content = r#"
Host test.example.com
    User testuser
    Port 2222
"#;

        std::fs::write(&config_file, config_content).unwrap();

        let config = tokio_test::block_on(SshConfig::load_from_file(&config_file)).unwrap();
        assert_eq!(config.hosts.len(), 1);
        assert_eq!(config.hosts[0].host_patterns, vec!["test.example.com"]);
        assert_eq!(config.hosts[0].user, Some("testuser".to_string()));
        assert_eq!(config.hosts[0].port, Some(2222));
    }

    #[test]
    fn test_parse_certificate_and_forwarding_options() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // Test parsing of certificate authentication and advanced port forwarding options
        let config_content = r#"
Host *.secure.example.com
    CertificateFile ~/.ssh/id_rsa-cert.pub
    CASignatureAlgorithms ssh-ed25519,rsa-sha2-512
    GatewayPorts yes
    ExitOnForwardFailure yes
    HostbasedAuthentication yes
    HostbasedAcceptedAlgorithms ssh-ed25519,rsa-sha2-512

Host web1.secure.example.com
    CertificateFile /etc/ssh/host-cert.pub
    PermitRemoteOpen localhost:8080 db.internal:5432
    GatewayPorts clientspecified
"#;

        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(config.hosts.len(), 2);

        // Verify first host (*.secure.example.com)
        let host1 = &config.hosts[0];
        assert_eq!(host1.certificate_files.len(), 1);
        assert!(
            host1.certificate_files[0]
                .to_string_lossy()
                .contains("id_rsa-cert.pub")
        );
        assert_eq!(host1.ca_signature_algorithms.len(), 2);
        assert_eq!(host1.ca_signature_algorithms[0], "ssh-ed25519");
        assert_eq!(host1.ca_signature_algorithms[1], "rsa-sha2-512");
        assert_eq!(host1.gateway_ports, Some("yes".to_string()));
        assert_eq!(host1.exit_on_forward_failure, Some(true));
        assert_eq!(host1.hostbased_authentication, Some(true));
        assert_eq!(host1.hostbased_accepted_algorithms.len(), 2);

        // Verify second host (web1.secure.example.com)
        let host2 = &config.hosts[1];
        assert_eq!(host2.certificate_files.len(), 1);
        assert!(
            host2.certificate_files[0]
                .to_string_lossy()
                .contains("host-cert.pub")
        );
        assert_eq!(host2.permit_remote_open.len(), 2);
        assert_eq!(host2.permit_remote_open[0], "localhost:8080");
        assert_eq!(host2.permit_remote_open[1], "db.internal:5432");
        assert_eq!(host2.gateway_ports, Some("clientspecified".to_string()));
    }

    #[test]
    fn test_merge_certificate_and_forwarding_options() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // Test that certificate and forwarding options are properly merged according to SSH config precedence
        let config_content = r#"
Host *.example.com
    CertificateFile ~/.ssh/default-cert.pub
    CASignatureAlgorithms ssh-ed25519
    GatewayPorts no
    HostbasedAuthentication no

Host web*.example.com
    CertificateFile ~/.ssh/web-cert.pub
    GatewayPorts yes
    PermitRemoteOpen localhost:8080

Host web1.example.com
    CASignatureAlgorithms rsa-sha2-512,rsa-sha2-256
    ExitOnForwardFailure yes
"#;

        let config = SshConfig::parse(config_content).unwrap();

        // Test merging for web1.example.com (should get configs from all three blocks)
        let host_config = config.find_host_config("web1.example.com");

        // CertificateFile is explicitly additive in ssh_config(5).
        assert_eq!(host_config.certificate_files.len(), 2);

        // Replacement lists and scalars use their first obtained value.
        assert_eq!(host_config.ca_signature_algorithms.len(), 1);
        assert_eq!(host_config.ca_signature_algorithms[0], "ssh-ed25519");

        // GatewayPorts was already obtained from the broad first block.
        assert_eq!(host_config.gateway_ports, Some("no".to_string()));

        // ExitOnForwardFailure should be from web1.example.com
        assert_eq!(host_config.exit_on_forward_failure, Some(true));

        // PermitRemoteOpen should be from web*.example.com
        assert_eq!(host_config.permit_remote_open.len(), 1);
        assert_eq!(host_config.permit_remote_open[0], "localhost:8080");

        // HostbasedAuthentication should be from *.example.com
        assert_eq!(host_config.hostbased_authentication, Some(false));
    }

    #[test]
    fn test_parse_host_key_verification_options() {
        // Test parsing of host key verification options
        let config_content = r#"
Host localhost 127.0.0.1
    NoHostAuthenticationForLocalhost yes
    HashKnownHosts yes

Host *.example.com
    CheckHostIP no
    VisualHostKey yes
    HostKeyAlias shared-key.example.com
    VerifyHostKeyDNS ask
    UpdateHostKeys yes
"#;

        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(config.hosts.len(), 2);

        // Verify localhost config
        let host1 = &config.hosts[0];
        assert_eq!(host1.no_host_authentication_for_localhost, Some(true));
        assert_eq!(host1.hash_known_hosts, Some(true));

        // Verify *.example.com config
        let host2 = &config.hosts[1];
        assert_eq!(host2.check_host_ip, Some(false));
        assert_eq!(host2.visual_host_key, Some(true));
        assert_eq!(
            host2.host_key_alias,
            Some("shared-key.example.com".to_string())
        );
        assert_eq!(host2.verify_host_key_dns, Some("ask".to_string()));
        assert_eq!(host2.update_host_keys, Some("yes".to_string()));
    }

    #[test]
    fn test_parse_authentication_options() {
        // Test parsing of authentication options
        let config_content = r#"
Host automated-server
    NumberOfPasswordPrompts 1
    EnableSSHKeysign yes

Host secure-server
    NumberOfPasswordPrompts 5
    EnableSSHKeysign no
"#;

        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(config.hosts.len(), 2);

        // Verify automated-server config
        let host1 = &config.hosts[0];
        assert_eq!(host1.number_of_password_prompts, Some(1));
        assert_eq!(host1.enable_ssh_keysign, Some(true));

        // Verify secure-server config
        let host2 = &config.hosts[1];
        assert_eq!(host2.number_of_password_prompts, Some(5));
        assert_eq!(host2.enable_ssh_keysign, Some(false));
    }

    #[test]
    fn test_parse_network_options() {
        // Test parsing of network options
        let config_content = r#"
Host vpn-server
    BindInterface tun0
    IPQoS lowdelay throughput
    RekeyLimit 1G 1h

Host backup-server
    BindInterface eth1
    IPQoS af21
    RekeyLimit default none
"#;

        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(config.hosts.len(), 2);

        // Verify vpn-server config
        let host1 = &config.hosts[0];
        assert_eq!(host1.bind_interface, Some("tun0".to_string()));
        assert_eq!(
            host1.ipqos,
            Some(IpQosPolicy {
                interactive: IpQosValue::None,
                bulk: IpQosValue::None,
            })
        );
        assert_eq!(
            host1.rekey_limit,
            Some(RekeyLimit {
                data: RekeyDataLimit::Bytes(1 << 30),
                time: RekeyTimeLimit::Seconds(3_600),
            })
        );

        // Verify backup-server config
        let host2 = &config.hosts[1];
        assert_eq!(host2.bind_interface, Some("eth1".to_string()));
        assert_eq!(
            host2.ipqos,
            Some(IpQosPolicy {
                interactive: IpQosValue::Class(0x48),
                bulk: IpQosValue::Class(0x48),
            })
        );
        assert_eq!(
            host2.rekey_limit,
            Some(RekeyLimit {
                data: RekeyDataLimit::Default,
                time: RekeyTimeLimit::None,
            })
        );
    }

    #[test]
    fn test_parse_x11_forwarding_options() {
        // Test parsing of X11 forwarding options
        let config_content = r#"
Host gui-server
    ForwardX11 yes
    ForwardX11Timeout 1h
    ForwardX11Trusted yes

Host desktop-server
    ForwardX11 yes
    ForwardX11Timeout 0
    ForwardX11Trusted no
"#;

        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(config.hosts.len(), 2);

        // Verify gui-server config
        let host1 = &config.hosts[0];
        assert_eq!(host1.forward_x11, Some(true));
        assert_eq!(host1.forward_x11_timeout, Some("1h".to_string()));
        assert_eq!(host1.forward_x11_trusted, Some(true));

        // Verify desktop-server config
        let host2 = &config.hosts[1];
        assert_eq!(host2.forward_x11, Some(true));
        assert_eq!(host2.forward_x11_timeout, Some("0".to_string()));
        assert_eq!(host2.forward_x11_trusted, Some(false));
    }

    #[test]
    fn test_merge_host_key_and_network_options() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // Test that host key verification and network options are properly merged according to SSH config precedence
        let config_content = r#"
Host *
    HashKnownHosts yes
    NumberOfPasswordPrompts 3
    BindInterface eth0
    ForwardX11Trusted no

Host *.example.com
    VisualHostKey yes
    EnableSSHKeysign yes
    IPQoS lowdelay
    ForwardX11Timeout 30m

Host web1.example.com
    HostKeyAlias shared.example.com
    NumberOfPasswordPrompts 1
    RekeyLimit 1G 2h
    ForwardX11Trusted yes
"#;

        let config = SshConfig::parse(config_content).unwrap();

        // Test merging for web1.example.com (should get configs from all three blocks)
        let host_config = config.find_host_config("web1.example.com");

        // HashKnownHosts should be from * (least specific)
        assert_eq!(host_config.hash_known_hosts, Some(true));

        // VisualHostKey should be from *.example.com
        assert_eq!(host_config.visual_host_key, Some(true));

        // HostKeyAlias should be from web1.example.com (most specific)
        assert_eq!(
            host_config.host_key_alias,
            Some("shared.example.com".to_string())
        );

        // NumberOfPasswordPrompts keeps the first value obtained from Host *.
        assert_eq!(host_config.number_of_password_prompts, Some(3));

        // EnableSSHKeysign should be from *.example.com
        assert_eq!(host_config.enable_ssh_keysign, Some(true));

        // BindInterface should be from * (least specific)
        assert_eq!(host_config.bind_interface, Some("eth0".to_string()));

        // IPQoS should be from *.example.com
        assert_eq!(
            host_config.ipqos,
            Some(IpQosPolicy {
                interactive: IpQosValue::None,
                bulk: IpQosValue::None,
            })
        );

        // RekeyLimit should be from web1.example.com (most specific)
        assert_eq!(
            host_config.rekey_limit,
            Some(RekeyLimit {
                data: RekeyDataLimit::Bytes(1 << 30),
                time: RekeyTimeLimit::Seconds(7_200),
            })
        );

        // ForwardX11Timeout should be from *.example.com
        assert_eq!(host_config.forward_x11_timeout, Some("30m".to_string()));

        // ForwardX11Trusted keeps the first value obtained from Host *.
        assert_eq!(host_config.forward_x11_trusted, Some(false));
    }

    #[test]
    fn test_host_key_and_network_validation_errors() {
        // Test validation of host key verification and network options

        // Invalid VerifyHostKeyDNS value
        let config_content = r#"
Host test
    VerifyHostKeyDNS invalid
"#;
        assert!(SshConfig::parse(config_content).is_err());

        // Invalid UpdateHostKeys value
        let config_content = r#"
Host test
    UpdateHostKeys invalid
"#;
        assert!(SshConfig::parse(config_content).is_err());

        // Invalid NumberOfPasswordPrompts (not a number)
        let config_content = r#"
Host test
    NumberOfPasswordPrompts abc
"#;
        assert!(SshConfig::parse(config_content).is_err());
    }

    #[test]
    fn test_host_key_and_network_option_value_syntax() {
        // Test Option=Value syntax for host key verification and network options
        let config_content = r#"
Host test
    NoHostAuthenticationForLocalhost=yes
    HashKnownHosts=yes
    NumberOfPasswordPrompts=2
    BindInterface=eth0
    ForwardX11Trusted=yes
"#;

        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(config.hosts.len(), 1);

        let host = &config.hosts[0];
        assert_eq!(host.no_host_authentication_for_localhost, Some(true));
        assert_eq!(host.hash_known_hosts, Some(true));
        assert_eq!(host.number_of_password_prompts, Some(2));
        assert_eq!(host.bind_interface, Some("eth0".to_string()));
        assert_eq!(host.forward_x11_trusted, Some(true));
    }

    #[test]
    fn test_host_key_and_network_security_validations() {
        // Test HostKeyAlias - should reject shell metacharacters
        let config_content = r#"
Host test
    HostKeyAlias "bad;command"
"#;
        assert!(
            SshConfig::parse(config_content).is_err(),
            "Should reject shell metacharacters in HostKeyAlias"
        );

        // Test HostKeyAlias - should reject path traversal
        let config_content = r#"
Host test
    HostKeyAlias "../etc/passwd"
"#;
        assert!(
            SshConfig::parse(config_content).is_err(),
            "Should reject path traversal in HostKeyAlias"
        );

        // Test HostKeyAlias - should accept valid hostnames
        let config_content = r#"
Host test
    HostKeyAlias lb-1.example.com
"#;
        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(
            config.hosts[0].host_key_alias,
            Some("lb-1.example.com".to_string())
        );

        // BindInterface is passed as a structured socket option, not a shell
        // command. OpenSSH retains arbitrary non-empty values in `-G`.
        let config_content = r#"
Host test
    BindInterface "eth0;rm -rf /"
"#;
        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(
            config.hosts[0].bind_interface.as_deref(),
            Some("eth0;rm -rf /")
        );

        let config_content = r#"
Host test
    BindInterface "verylonginterfacename123456789"
"#;
        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(
            config.hosts[0].bind_interface.as_deref(),
            Some("verylonginterfacename123456789")
        );

        // Test BindInterface - should accept valid interface names
        let config_content = r#"
Host test
    BindInterface eth0
"#;
        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(config.hosts[0].bind_interface, Some("eth0".to_string()));

        // Test BindInterface - should accept tun0
        let config_content = r#"
Host test
    BindInterface tun0
"#;
        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(config.hosts[0].bind_interface, Some("tun0".to_string()));

        // Test IPQoS - should reject invalid values
        let config_content = r#"
Host test
    IPQoS invalid-value
"#;
        assert!(
            SshConfig::parse(config_content).is_err(),
            "Should reject invalid IPQoS values"
        );

        // Test IPQoS - should reject too many values
        let config_content = r#"
Host test
    IPQoS af11 af12 af13
"#;
        assert!(
            SshConfig::parse(config_content).is_err(),
            "Should reject more than 2 IPQoS values"
        );

        // Test IPQoS - should accept valid values
        let config_content = r#"
Host test
    IPQoS lowdelay throughput
"#;
        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(
            config.hosts[0].ipqos,
            Some(IpQosPolicy {
                interactive: IpQosValue::None,
                bulk: IpQosValue::None,
            })
        );

        // Test RekeyLimit - should reject invalid format
        let config_content = r#"
Host test
    RekeyLimit invalid
"#;
        assert!(
            SshConfig::parse(config_content).is_err(),
            "Should reject invalid RekeyLimit format"
        );

        // Test RekeyLimit - should accept valid format
        let config_content = r#"
Host test
    RekeyLimit 1G 1h
"#;
        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(
            config.hosts[0].rekey_limit,
            Some(RekeyLimit {
                data: RekeyDataLimit::Bytes(1 << 30),
                time: RekeyTimeLimit::Seconds(3_600),
            })
        );

        // Test ForwardX11Timeout - should reject invalid format
        let config_content = r#"
Host test
    ForwardX11Timeout "../../etc/passwd"
"#;
        assert!(
            SshConfig::parse(config_content).is_err(),
            "Should reject path traversal in ForwardX11Timeout"
        );

        // Test ForwardX11Timeout - should accept valid format
        let config_content = r#"
Host test
    ForwardX11Timeout 1h
"#;
        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(config.hosts[0].forward_x11_timeout, Some("1h".to_string()));

        // Test NumberOfPasswordPrompts - should reject 0
        let config_content = r#"
Host test
    NumberOfPasswordPrompts 0
"#;
        assert!(
            SshConfig::parse(config_content).is_err(),
            "Should reject 0 for NumberOfPasswordPrompts"
        );

        // Test NumberOfPasswordPrompts - should reject values > 100
        let config_content = r#"
Host test
    NumberOfPasswordPrompts 101
"#;
        assert!(
            SshConfig::parse(config_content).is_err(),
            "Should reject values > 100 for NumberOfPasswordPrompts"
        );

        // Test NumberOfPasswordPrompts - should accept valid range
        let config_content = r#"
Host test
    NumberOfPasswordPrompts 3
"#;
        let config = SshConfig::parse(config_content).unwrap();
        assert_eq!(config.hosts[0].number_of_password_prompts, Some(3));
    }

    #[test]
    fn test_get_compression_option() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // Issue #219: the resolved `Compression` directive must be readable
        // through the public API so callers can wire it into the russh
        // client config (see SshConnectionConfig::to_russh_config).
        let config_content = r#"
Host compressed.example.com
    Compression yes

Host plain.example.com
    Compression no
"#;
        let config = SshConfig::parse(config_content).unwrap();

        assert_eq!(config.get_compression("compressed.example.com"), Some(true));
        assert_eq!(config.get_compression("plain.example.com"), Some(false));
        // No matching Host block and no directive at all: unset.
        assert_eq!(config.get_compression("unconfigured.example.com"), None);
    }
    #[test]
    fn known_hosts_command_environment_expansion_reaches_runtime() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let config = SshConfig::parse(
            "Host test\n    KnownHostsCommand /usr/bin/helper %I ${PATH} %f %K %t\n",
        )
        .unwrap();
        assert_eq!(
            config
                .find_host_config("test")
                .known_hosts_command
                .as_deref(),
            Some("/usr/bin/helper %I ${PATH} %f %K %t")
        );

        for invalid in ["${1INVALID}", "${UNCLOSED", "$(whoami)", "$PATH"] {
            let content = format!("Host test\n    KnownHostsCommand /usr/bin/helper {invalid}\n");
            assert!(SshConfig::parse(&content).is_err(), "accepted {invalid}");
        }
        assert!(
            SshConfig::parse("Host test\n    KnownHostsCommand ${PATH} %I\n").is_err(),
            "argv[0] must not be environment-expanded"
        );
    }
}
