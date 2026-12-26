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
use crate::node::Node;
use anyhow::{Context, Result};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

// Internal modules
mod add_keys_to_agent;
pub(crate) mod diagnostic;
mod dump;
#[cfg(test)]
mod dump_tests;
pub(crate) mod env_cache;
mod evaluation;
#[cfg(test)]
mod evaluation_tests;
mod identity_agent;
mod include;
#[cfg(test)]
mod integration_tests;
mod ip_qos;
mod jump_host;
mod match_directive;
mod once_map;
#[cfg(test)]
mod openssh_comparison_tests;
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
mod tokens;
mod types;
mod unsupported;
mod value;

use evaluation::{ConfigSource, RunResults, Target, evaluate_each};
use include::{IncludeSource, read_config_file};
use once_map::{OnceMap, SharedError};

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
pub use evaluation::SessionContext;
pub use identity_agent::IdentityAgent;
pub(crate) use identity_agent::system_message;
pub use ip_qos::{IpQosParseError, IpQosPolicy, IpQosValue};
pub use jump_host::DestinationHostKeyOptions;
pub(crate) use jump_host::Hop;
pub use path::NoSuchUser;
pub(crate) use path::{expand_home, split_home};
pub use rekey::{
    RUSSH_REKEY_BYTE_CEILING, RekeyDataLimit, RekeyLimit, RekeyLimitParseError, RekeyTimeLimit,
};
pub use types::SshHostConfig;
pub use unsupported::warn_unsupported_options;

/// What is known about a node that is not used.
#[derive(Debug, Clone)]
pub struct Preview {
    pub node: Node,
    pub settings: SshHostConfig,
    /// Whether nothing depends on a command that has not run.
    pub is_complete: bool,
}

/// The settings of the hosts that were evaluated so far.
type EvaluatedHosts = OnceMap<Target, Result<Arc<SshHostConfig>, SharedError>>;

/// SSH configuration parser and resolver
///
/// The files are parsed once. The settings of a host are evaluated when they are
/// first asked for, as [`evaluation`] describes. All clones share the results,
/// so a host is evaluated once in a run, and a `Match exec` command runs once.
#[derive(Debug, Clone, Default)]
pub struct SshConfig {
    /// All blocks, applicable or not, in the order of the files. A block of a
    /// file that `Include` names with a token such as `%h` is missing.
    pub hosts: Arc<Vec<Arc<SshHostConfig>>>,
    sources: Arc<Vec<ConfigSource>>,
    session: SessionContext,
    run: Arc<RunResults>,
    evaluated: Arc<EvaluatedHosts>,
}

/// A host of a run, whose settings [`SshConfig::evaluate_hosts`] evaluates.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostToEvaluate {
    /// The name, user and port as given for a destination.
    Destination(String, Option<String>, Option<u16>),
    /// The jump hosts of a connection, in their order, and the ones that their
    /// own `ProxyJump` names.
    JumpHosts(Vec<JumpHost>),
}

impl HostToEvaluate {
    /// The destination `node`, by the name, user and port it was given.
    pub fn destination(node: &Node) -> Self {
        Self::Destination(
            node.config_host().to_string(),
            node.config_user().map(str::to_string),
            node.config_port(),
        )
    }
}

impl SshConfig {
    /// Create a new empty SSH configuration
    pub fn new() -> Self {
        Self::default()
    }

    /// Load SSH configuration from a file with Include support, for any number
    /// of hosts.
    ///
    /// As in OpenSSH, relative `Include` paths start at `~/.ssh`, wherever the
    /// file is.
    pub async fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        run_blocking(move || Self::read_file(&path)).await
    }

    fn read_file(path: &Path) -> Result<Self> {
        let content = read_config_file(path, false, false)?.unwrap_or_default();
        Self::from_sources(vec![(path.to_path_buf(), content, user_includes(path))]).with_context(
            || {
                format!(
                    "Failed to parse SSH config file: {}",
                    diagnostic::escape_path(path)
                )
            },
        )
    }

    /// Load SSH configuration from a file with caching
    /// Uses the global cache to improve performance for repeated access
    pub async fn load_from_file_cached<P: AsRef<Path>>(path: P) -> Result<Self> {
        crate::ssh::GLOBAL_CACHE.get_or_load(path).await
    }

    /// Load the user's file and then the system-wide one, for any number of hosts.
    ///
    /// Only a file that does not exist is skipped. The user's file needs the
    /// same owner and permissions as in OpenSSH.
    pub async fn load_default() -> Result<Self> {
        run_blocking(Self::read_default_files).await
    }

    fn read_default_files() -> Result<Self> {
        let mut sources = Vec::new();
        for source in default_sources()? {
            let content = read_config_file(&source.path, source.is_user, false)?
                .context("Top-level SSH config disappeared after selection")?;
            let include = IncludeSource::with_anchor(source.anchor, source.is_user);
            sources.push((source.path, content, include));
        }
        Self::from_sources(sources)
    }

    /// Like [`Self::load_default`], through the global cache. It reads the
    /// default files each time, see
    /// [`SshConfigCache::load_default`](crate::ssh::SshConfigCache::load_default).
    pub async fn load_default_cached() -> Result<Self> {
        crate::ssh::GLOBAL_CACHE.load_default().await
    }

    /// Parse SSH configuration from a string (without Include support)
    pub fn parse(content: &str) -> Result<Self> {
        let run = RunResults::default();
        let file = run.parser(None).parse(None, content)?;
        let source = ConfigSource {
            include: None,
            file,
        };
        Ok(Self::from_parsed(vec![source], run))
    }

    /// Parse the content of the file `path`, as [`Self::load_from_file`] does.
    pub async fn parse_from_file_with_content(path: &Path, content: &str) -> Result<Self> {
        let source = (path.to_path_buf(), content.to_string(), user_includes(path));
        run_blocking(move || Self::from_sources(vec![source])).await
    }

    fn from_sources(sources: Vec<(PathBuf, String, IncludeSource)>) -> Result<Self> {
        let run = RunResults::default();
        let sources = sources
            .into_iter()
            .map(|(path, content, include)| {
                let file = run.parser(Some(&include)).parse(Some(&path), &content)?;
                Ok(ConfigSource {
                    include: Some(include),
                    file,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self::from_parsed(sources, run))
    }

    fn from_parsed(sources: Vec<ConfigSource>, run: RunResults) -> Self {
        let mut hosts = Vec::new();
        for source in &sources {
            source.file.collect_blocks(&mut hosts);
        }
        Self {
            hosts: Arc::new(hosts),
            sources: Arc::new(sources),
            run: Arc::new(run),
            ..Default::default()
        }
    }

    /// The same files for another run, which evaluates its hosts again.
    pub(crate) fn for_new_run(&self) -> Self {
        Self {
            run: Arc::new(self.run.for_new_run()),
            evaluated: Arc::default(),
            ..self.clone()
        }
    }

    /// Set what `Match command` and `Match sessiontype` compare for the
    /// destinations.
    pub fn set_session(&mut self, session: SessionContext) {
        self.session = session;
        self.evaluated = Arc::default();
    }

    /// The results of the `Match exec` commands so far, for the
    /// [`SessionContext`] of another process of the same run.
    pub fn exec_results(&self) -> BTreeMap<String, bool> {
        let mut results = self.run.exec_results();
        results.extend(self.session.exec_results.clone());
        results
    }

    /// Prepend command-line `-o` options as a structured `Host *` block.
    ///
    /// The evaluation starts with this block, so accepted command-line options
    /// have CLI precedence without bypassing the parser's validation or
    /// first-obtained merge rules. They mean the destination. Jump hosts use
    /// only some of them, which the man page lists under `-J`.
    pub fn apply_cli_options(&mut self, options: &[String]) -> Result<()> {
        let overlay = parser::parse_cli_options(options, &mut self.run.reported_diagnostics())?;
        self.prepend(overlay);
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
        let mut overlay = parser::parse_command_line(options, diagnostic_options)?;
        // Report unknown options, and record the user's option numbers. No
        // dedicated flag produces an unimplemented option, so both lists agree
        // on which entry supplies one.
        let reported =
            parser::parse_cli_options(diagnostic_options, &mut self.run.reported_diagnostics())?;
        if let (Some(reported), Some(overlay)) = (reported, overlay.as_mut()) {
            overlay.unimplemented_option_sources = reported.unimplemented_option_sources;
        }
        self.prepend(overlay);
        Ok(())
    }

    fn prepend(&mut self, overlay: Option<SshHostConfig>) {
        if let Some(overlay) = overlay {
            Arc::make_mut(&mut self.hosts).insert(0, Arc::new(overlay));
            self.evaluated = Arc::default();
        }
    }

    /// The blocks of the command line.
    fn command_line(&self) -> impl Iterator<Item = &SshHostConfig> {
        self.hosts
            .iter()
            .map(AsRef::as_ref)
            .take_while(|block| block.from_command_line)
    }

    /// Load an explicit file for resolved-config output of one host.
    ///
    /// The host is evaluated here, so a line that cannot be evaluated is an
    /// error. This runs the `Match exec` commands for it.
    pub async fn load_explicit_for_config_dump_with_options<P: AsRef<Path>>(
        path: P,
        hostname: &str,
        options: &[String],
    ) -> Result<Self> {
        let session = SessionContext::default();
        Self::load_for_destination(Some(path.as_ref()), hostname, options, options, session).await
    }

    /// Load default user and system files for resolved-config output of one host,
    /// as [`Self::load_explicit_for_config_dump_with_options`] does.
    pub async fn load_default_for_config_dump_with_options(
        hostname: &str,
        options: &[String],
    ) -> Result<Self> {
        let session = SessionContext::default();
        Self::load_for_destination(None, hostname, options, options, session).await
    }

    /// Load the configuration for a single destination, and evaluate it. Without
    /// a `path`, these are the default files. `none` stands for no file.
    #[doc(hidden)]
    pub async fn load_for_destination(
        path: Option<&Path>,
        hostname: &str,
        options: &[String],
        diagnostic_options: &[String],
        session: SessionContext,
    ) -> Result<Self> {
        validate_command_line_hostname(hostname)?;
        let options = options.to_vec();
        let mut overlay = Self::new();
        // Before a file is read.
        overlay.prepend(parser::parse_command_line(&options, diagnostic_options)?);
        if let Some(user) = overlay
            .command_line()
            .find_map(|block| block.user.as_deref())
        {
            validate_trusted_shell_remote_user(user)?;
        }
        let path = path.map(Path::to_path_buf);
        let hostname = hostname.to_string();
        let diagnostic_options = diagnostic_options.to_vec();
        run_blocking(move || {
            let mut config = match path.as_deref() {
                None => Self::read_default_files()?,
                Some(path) if path.as_os_str() == "none" => Self::new(),
                Some(path) => Self::read_file(path)
                    .with_context(|| format!("Failed to load SSH config from {path:?}"))?,
            };
            config
                .apply_cli_options_with_sources(&options, &diagnostic_options)
                .context("Failed to apply command-line SSH options")?;
            config.set_session(session);
            config.evaluate_destination(&hostname, None, None)?;
            Ok(config)
        })
        .await
    }

    /// Load a file and evaluate `hostname`.
    #[cfg(test)]
    pub(crate) async fn load_from_file_for_host<P: AsRef<Path>>(
        path: P,
        hostname: &str,
    ) -> Result<Self> {
        Self::load_explicit_for_config_dump_with_options(path, hostname, &[]).await
    }

    /// Evaluate all `hosts` of a run before the first connection. The first error
    /// names its host.
    ///
    /// Later lookups with the same user and port find these results.
    pub async fn evaluate_hosts(&self, hosts: Vec<HostToEvaluate>) -> Result<()> {
        let config = self.clone();
        run_blocking(move || {
            evaluate_each(&hosts, config.may_wait(), |host| {
                match host {
                    HostToEvaluate::Destination(host, user, port) => {
                        config.evaluate_destination(host, user.as_deref(), *port)?;
                    }
                    HostToEvaluate::JumpHosts(jump_hosts) => {
                        for hop in config.route(jump_hosts)? {
                            config.evaluate_jump_host(&hop)?;
                        }
                    }
                }
                Ok(())
            })
        })
        .await
    }

    /// Whether the evaluation of a host may run a command or read a file.
    fn may_wait(&self) -> bool {
        let has_command = |block: &Arc<SshHostConfig>| match &block.block_type {
            Some(types::ConfigBlock::Match(conditions)) => match_directive::has_command(conditions),
            _ => false,
        };
        self.sources
            .iter()
            .any(|source| source.file.has_files_per_host)
            || self.hosts.iter().any(has_command)
    }

    fn evaluate(&self, target: Target) -> Result<Arc<SshHostConfig>> {
        let result = self.evaluated.get_or_compute(target.clone(), || {
            let config = if target.is_jump_host {
                jump_host::find_config(self, &target)
            } else {
                let options: Vec<_> = self.command_line().cloned().collect();
                self.evaluate_with(&target, &options)
            };
            let host = diagnostic::escape_field(&target.host);
            let kind = match target.is_jump_host {
                true => "the jump host",
                false => "the host",
            };
            config
                .with_context(|| format!("Cannot evaluate the SSH config for {kind} '{host}'"))
                .map(Arc::new)
                .map_err(|error| diagnostic::escape_error(error).into())
        });
        Ok(result?)
    }

    /// Evaluate a host with these `options` of the command line.
    fn evaluate_with(&self, target: &Target, options: &[SshHostConfig]) -> Result<SshHostConfig> {
        let commands = evaluation::Commands::Run;
        evaluation::evaluate(
            target,
            options,
            &self.sources,
            &self.session,
            &self.run,
            commands,
        )
    }

    /// What ssh_config says about nodes that are not used: no command of `Match exec`
    /// runs, and an error only means that nothing is known.
    pub async fn preview_nodes(&self, nodes: Vec<Node>) -> Vec<Option<Preview>> {
        let config = self.clone();
        let count = nodes.len();
        let preview = run_blocking(move || {
            let options: Vec<_> = config.command_line().cloned().collect();
            Ok(nodes
                .into_iter()
                .map(|node| config.preview_node(node, &options))
                .collect())
        });
        preview.await.unwrap_or_else(|_| vec![None; count])
    }

    fn preview_node(&self, node: Node, options: &[SshHostConfig]) -> Option<Preview> {
        let target = Target {
            host: node.config_host().to_string(),
            user: node.config_user().map(str::to_string),
            port: node.config_port(),
            ..Default::default()
        };
        let is_unknown = Cell::new(false);
        let settings = evaluation::evaluate(
            &target,
            options,
            &self.sources,
            &self.session,
            &self.run,
            evaluation::Commands::Skip(&is_unknown),
        )
        .ok()?;
        let destination = (
            resolver::effective_hostname(&settings, &target.host),
            target.user.or_else(|| settings.user.clone()),
            target.port.or(settings.port).unwrap_or(22),
        );
        Some(Preview {
            node: node.with_destination(destination),
            settings,
            is_complete: !is_unknown.get(),
        })
    }

    /// The settings of a destination, with the user and port that were given for
    /// it. They select blocks from the start, and do not replace the `User` and
    /// `Port` of the result.
    pub fn evaluate_destination(
        &self,
        hostname: &str,
        user: Option<&str>,
        port: Option<u16>,
    ) -> Result<Arc<SshHostConfig>> {
        self.evaluate(Target {
            host: hostname.to_string(),
            user: user.map(str::to_string),
            port,
            ..Default::default()
        })
    }

    fn evaluate_jump_host(&self, hop: &Hop) -> Result<Arc<SshHostConfig>> {
        self.evaluate(Target::jump_host(hop))
    }

    /// The whole way through `jump_hosts`, with the jump hosts that the
    /// `ProxyJump` of the first one names.
    pub(crate) fn route(&self, jump_hosts: &[JumpHost]) -> Result<Vec<Hop>> {
        jump_host::route(self, jump_hosts)
    }

    /// Like [`Self::evaluate_destination`]. In place of an error, the result has
    /// one, and a connection with it fails.
    pub fn find_destination_config(
        &self,
        hostname: &str,
        user: Option<&str>,
        port: Option<u16>,
    ) -> SshHostConfig {
        or_unusable(self.evaluate_destination(hostname, user, port))
    }

    /// Find configuration for a specific hostname
    pub fn find_host_config(&self, hostname: &str) -> SshHostConfig {
        self.find_destination_config(hostname, None, None)
    }

    /// Find configuration for a destination with an explicit remote user.
    pub fn find_host_config_with_user(
        &self,
        hostname: &str,
        remote_user: Option<&str>,
    ) -> SshHostConfig {
        self.find_destination_config(hostname, remote_user, None)
    }

    /// The settings of a node. Every step of a run asks with this, so all of them
    /// get the same evaluation.
    pub fn find_node_config(&self, node: &Node) -> SshHostConfig {
        self.find_destination_config(node.config_host(), node.config_user(), node.config_port())
    }

    /// The name to connect to for a node.
    pub(crate) fn get_effective_hostname_of_node(&self, node: &Node) -> String {
        resolver::effective_hostname(&self.find_node_config(node), node.config_host())
    }

    /// The configuration of a jump host, and the address, user and port to connect
    /// to. What its specification names wins over the configuration files.
    ///
    /// The options of the command line mean the destination. Only the ones in
    /// [`jump_host`] count here.
    pub(crate) fn resolve_hop(&self, hop: &Hop) -> (SshHostConfig, JumpHost) {
        let config = or_unusable(self.evaluate_jump_host(hop));
        let hop = &hop.jump_host;
        let endpoint = JumpHost::with_ssh_key(
            resolver::effective_hostname(&config, &hop.host),
            hop.user.clone().or_else(|| config.user.clone()),
            hop.port.or(config.port),
            hop.ssh_key.clone(),
        );
        (config, endpoint)
    }

    /// The settings of a first jump host with this `user` in its specification.
    #[cfg(test)]
    pub(crate) fn find_jump_host_config(&self, host: &str, user: Option<&str>) -> SshHostConfig {
        let hop = JumpHost::new(host.to_string(), user.map(str::to_string), None);
        self.resolve_hop(&Hop::first(hop)).0
    }

    /// The host key options of the command line that a jump host does not use.
    pub(crate) fn destination_host_key_options(&self, hostname: &str) -> DestinationHostKeyOptions {
        jump_host::destination_host_key_options(self, hostname)
    }

    /// The address, user and port of a destination, from one lookup. `user` and
    /// `port` are what was given for this destination. They win, and also select
    /// `Match` blocks.
    pub fn resolve_destination(
        &self,
        hostname: &str,
        user: Option<&str>,
        port: Option<u16>,
    ) -> Result<(String, Option<String>, u16)> {
        let config = self.evaluate_destination(hostname, user, port)?;
        Ok((
            resolver::effective_hostname(&config, hostname),
            user.map(str::to_string).or_else(|| config.user.clone()),
            port.or(config.port).unwrap_or(22),
        ))
    }

    /// Get the effective hostname (resolves HostName directive)
    pub fn get_effective_hostname(&self, hostname: &str) -> String {
        resolver::effective_hostname(&self.find_host_config(hostname), hostname)
    }

    /// Get the effective username
    pub fn get_effective_user(&self, hostname: &str, cli_user: Option<&str>) -> Option<String> {
        cli_user
            .map(str::to_string)
            .or_else(|| self.find_host_config(hostname).user)
    }

    /// Get the effective port
    pub fn get_effective_port(&self, hostname: &str, cli_port: Option<u16>) -> u16 {
        cli_port
            .or_else(|| self.find_host_config(hostname).port)
            .unwrap_or(22)
    }

    /// Get identity files for a hostname
    pub fn get_identity_files(&self, hostname: &str) -> Vec<PathBuf> {
        self.find_host_config(hostname).identity_files
    }

    /// Get the effective StrictHostKeyChecking value
    pub fn get_strict_host_key_checking(&self, hostname: &str) -> Option<String> {
        self.find_host_config(hostname).strict_host_key_checking
    }

    /// Get ProxyJump configuration
    pub fn get_proxy_jump(&self, hostname: &str) -> Option<String> {
        self.find_host_config(hostname).proxy_jump
    }

    /// Get the effective `Compression` value (`yes`/`no`) for a hostname.
    ///
    /// Returns `None` when the directive is unset for the resolved host,
    /// which callers should treat the same as `Compression no`.
    pub fn get_compression(&self, hostname: &str) -> Option<bool> {
        self.find_host_config(hostname).compression
    }

    /// Get the raw `AddressFamily` value (`any`/`inet`/`inet6`) for a hostname.
    ///
    /// Returns `None` when the keyword is unset for the resolved host. Parse
    /// the value with
    /// [`AddressFamily::from_config_value`](crate::ssh::tokio_client::AddressFamily::from_config_value),
    /// which is case-insensitive and warns rather than failing on an
    /// unrecognized value.
    pub fn get_address_family(&self, hostname: &str) -> Option<String> {
        self.find_host_config(hostname).address_family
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
    pub fn get_all_configs(&self) -> &[Arc<SshHostConfig>] {
        &self.hosts
    }

    /// Resolve jump host parameters from an SSH config Host alias.
    ///
    /// This method looks up a Host alias in the SSH config and extracts
    /// the connection parameters needed for a jump host connection. `HostName`,
    /// `User` and `Port` from [`Self::apply_cli_options`] mean the destination
    /// and are not used. `IdentityFile` is.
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
        let hop = JumpHost::new(host_alias.to_string(), None, None);
        let (config, endpoint) = self.resolve_hop(&Hop::first(hop));
        let hostname = endpoint.host;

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

/// The settings of a host, or an empty configuration that no connection accepts.
fn or_unusable(config: Result<Arc<SshHostConfig>>) -> SshHostConfig {
    match config {
        Ok(config) => Arc::unwrap_or_clone(config),
        Err(error) => {
            tracing::debug!("{error:#}");
            SshHostConfig {
                evaluation_error: Some(format!("{error:#}")),
                ..Default::default()
            }
        }
    }
}

/// Read files and run commands without stopping the other tasks.
async fn run_blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .context("Reading the SSH configuration was interrupted")?
}

/// The Includes of `path` if it is not the system-wide default file. As in
/// OpenSSH, relative ones start at `~/.ssh`, also for a file given with `-F`.
fn user_includes(path: &Path) -> IncludeSource {
    let anchor = dirs::home_dir()
        .map(|home| home.join(".ssh"))
        .or_else(|| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("/"));
    let includes = IncludeSource::with_anchor(anchor, true);
    match std::path::absolute(path)
        .ok()
        .as_deref()
        .and_then(Path::parent)
    {
        Some(directory) => includes.with_former_anchor(directory.to_path_buf()),
        None => includes,
    }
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
fn default_sources() -> Result<Vec<DefaultSource>> {
    let mut sources = Vec::new();
    if let Some(home_dir) = dirs::home_dir() {
        sources.push((home_dir.join(".ssh").join("config"), true));
    }
    let (system, vendor) = system_config_paths();
    sources.push((system_config(system, vendor)?, false));

    let mut existing = Vec::new();
    for (path, is_user) in sources {
        if path_exists(&path)? {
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
fn system_config(system: PathBuf, vendor: Option<PathBuf>) -> Result<PathBuf> {
    Ok(match vendor {
        Some(vendor) if !path_exists(&system)? => vendor,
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

fn path_exists(path: &Path) -> Result<bool> {
    match std::fs::metadata(path) {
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

    /// Load these files in this order, each with the start of its Includes.
    fn load_files(files: &[(&Path, &Path)]) -> SshConfig {
        let files = files.iter().map(|(path, anchor)| {
            let content = std::fs::read_to_string(path).unwrap();
            let include = IncludeSource::with_anchor(anchor.to_path_buf(), true);
            (path.to_path_buf(), content, include)
        });
        SshConfig::from_sources(files.collect()).unwrap()
    }

    #[test]
    fn the_file_of_the_vendor_is_read_in_place_of_a_missing_one() {
        let directory = TempDir::new().unwrap();
        let system = directory.path().join("system");
        let vendor = directory.path().join("vendor");
        let chosen = |vendor: Option<&PathBuf>| system_config(system.clone(), vendor.cloned());

        write_config(&vendor, "");
        assert_eq!(chosen(Some(&vendor)).unwrap(), vendor);
        assert_eq!(chosen(None).unwrap(), system);
        write_config(&system, "");
        assert_eq!(chosen(Some(&vendor)).unwrap(), system);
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

        let config = load_files(&[(&user, &user_anchor), (&system, &system_anchor)]);

        let resolved = config.find_host_config("alias");
        assert_eq!(resolved.hostname.as_deref(), Some("effective.example"));
        assert_eq!(resolved.user.as_deref(), Some("selected"));
        assert_eq!(resolved.port, Some(2201));
        assert_eq!(resolved.server_alive_interval, Some(9));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_match_exec_runs_once_and_is_cached_for_resolution() {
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

        let config = SshConfig::load_explicit_for_config_dump_with_options(
            &config_path,
            "target",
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
            "proxy.example",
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
                    "test %k = cli-key && test %j = proxy.example && test %C = {}\"\n",
                    "    Include {}/%h-%p-%k-%j-%C.conf\n"
                ),
                connection_hash,
                temp_dir.path().display()
            ),
        );
        write_config(
            temp_dir.path().join(format!(
                "effective.example-2207-cli-key-proxy.example-{connection_hash}.conf"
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

        let config = load_files(&[(&user, &user_anchor), (&system, &system_anchor)]);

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
        assert_eq!(std::fs::read_to_string(before).unwrap(), "a");
        assert_eq!(std::fs::read_to_string(after).unwrap(), "b");
        assert_eq!(std::fs::read_to_string(false_before).unwrap(), "c");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn match_exec_uses_the_shell_for_several_hosts_too() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("config");
        write_config(
            &config_path,
            "Match exec=\"false || true\"\n    User shell-only\n",
        );

        let config = SshConfig::load_from_file(&config_path).await.unwrap();
        let resolved = config.find_host_config("target");
        assert_eq!(resolved.user.as_deref(), Some("shell-only"));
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

        let config = load_files(&[(&user, &user_anchor), (&system, &system_anchor)]);

        assert_eq!(config.get_effective_hostname("alias"), "alias.example");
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
        let config = load_files(&[(&main, temp_dir.path())]);
        let resolved = config.find_host_config("alias");

        assert_eq!(resolved.user.as_deref(), Some("first"));
        assert_eq!(resolved.hostname.as_deref(), Some("alias"));
        assert_eq!(resolved.port, None);
    }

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

        let for_one_host =
            SshConfig::load_explicit_for_config_dump_with_options(&config_path, "target", &options)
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
            assert_eq!(marked(false), ["own"]);
            for (host, own) in [("bastion", Some("own")), ("target", None)] {
                let hop = config.find_jump_host_config(host, None);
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

    /// OpenSSH parses the file and sees the criterion, although nothing applies.
    #[tokio::test]
    async fn final_inside_inactive_include_scope_requests_second_pass() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let directory = TempDir::new().unwrap();
        let main = directory.path().join("config");
        let child = directory.path().join("child.conf");
        write_config(&child, "Match final\n    User final-user\n");
        let content =
            "Host other\n    Include child.conf\nHost *\nMatch canonical\n    Port 2201\n";
        write_config(&main, content);
        let config = load_files(&[(&main, directory.path())]);

        assert_eq!(config.find_host_config("alias").port, Some(2201));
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

        let config = load_files(&[(&user, directory.path()), (&system, directory.path())]);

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

        let config = load_files(&[(&user, directory.path()), (&system, directory.path())]);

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
