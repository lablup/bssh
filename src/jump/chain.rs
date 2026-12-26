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

mod auth;
mod chain_connection;
mod cleanup;
mod tunnel;
mod types;

// Re-export public types
pub use types::{JumpConnection, JumpInfo};

use super::connection::JumpHostConnection;
use super::parser::{JumpHost, get_max_jump_hosts};
use super::rate_limiter::ConnectionRateLimiter;
use crate::security::Password;
use crate::ssh::SessionPurpose;
use crate::ssh::known_hosts::StrictHostKeyChecking;
use crate::ssh::ssh_config::Hop;
use crate::ssh::tokio_client::login_wait::connect_again_once;
use crate::ssh::tokio_client::{AuthMethod, SshConnectionConfig, SshConnectionConfigResolver};
use anyhow::{Context, Result};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{debug, info};

/// Manages SSH jump host chains for establishing connections
///
/// This struct handles the complexity of connecting through one or more jump hosts
/// to reach a final destination. It supports:
/// * Connection caching and reuse
/// * Per-host authentication
/// * Automatic retry with exponential backoff
/// * Connection health monitoring
/// * Thread-safe credential prompting
/// * SSH keepalive configuration to prevent idle connection timeouts
#[derive(Debug)]
pub struct JumpHostChain {
    /// The given jump hosts in order (empty for direct connections). See
    /// [`Self::route`] for all of them.
    jump_hosts: Vec<JumpHost>,
    /// Command-line connect timeout override (`--connect-timeout`). Each hop
    /// and the destination otherwise use their own ssh_config
    /// `ConnectTimeout`, else the 30-second default.
    connect_timeout: Option<u64>,
    /// Command timeout for operations
    command_timeout: Duration,
    /// Maximum retry attempts for failed connections
    max_retries: u32,
    /// Base delay for exponential backoff (in milliseconds)
    base_retry_delay: u64,
    /// Active connections cache
    connections: Arc<RwLock<Vec<Arc<JumpHostConnection>>>>,
    /// Rate limiter for connection attempts
    rate_limiter: ConnectionRateLimiter,
    /// Maximum idle time before connection cleanup (default: 5 minutes)
    max_idle_time: Duration,
    /// Maximum connection age before forced renewal (default: 30 minutes)
    max_connection_age: Duration,
    /// Pre-resolved final-destination configuration and fixed-config fallback.
    ///
    /// This is resolved from the destination's original ssh_config alias before
    /// `HostName` expansion and must not be looked up again using the effective
    /// network host. When no resolver is configured, jump hosts also use it,
    /// but without its `HostKeyAlias`.
    ssh_connection_config: SshConnectionConfig,
    /// Per-host SSH connection configuration resolver for jump hosts only.
    ssh_connection_config_resolver: Option<SshConnectionConfigResolver>,
    /// Traffic profile propagated to every direct socket in the chain.
    session_purpose: SessionPurpose,
    /// Pre-collected SSH password (from the dispatcher's single up-front prompt).
    /// When `use_password` is set on a per-call basis, this is consumed by every
    /// jump-host auth step instead of prompting per-call, which would otherwise
    /// produce one prompt per concurrent authentication task.
    ssh_password: Option<Arc<Password>>,
}

impl JumpHostChain {
    /// Create a new jump host chain
    ///
    /// With more jump hosts than allowed, [`connect`](Self::connect) fails.
    pub fn new(jump_hosts: Vec<JumpHost>) -> Self {
        Self {
            jump_hosts,
            connect_timeout: None,
            command_timeout: Duration::from_secs(300),
            max_retries: 3,
            base_retry_delay: 1000,
            connections: Arc::new(RwLock::new(Vec::new())),
            rate_limiter: ConnectionRateLimiter::new(),
            max_idle_time: Duration::from_secs(300), // 5 minutes
            max_connection_age: Duration::from_secs(1800), // 30 minutes
            ssh_connection_config: SshConnectionConfig::default(),
            ssh_connection_config_resolver: None,
            session_purpose: SessionPurpose::Bulk,
            ssh_password: None,
        }
    }

    /// Provide the pre-collected SSH password (collected once up-front by the
    /// dispatcher). When `--password` is used together with `-J <jump>`, every
    /// jump-host auth step consumes this shared secret instead of prompting
    /// per-call.
    pub fn with_ssh_password(mut self, password: Option<Arc<Password>>) -> Self {
        self.ssh_password = password;
        self
    }

    /// Set SSH connection configuration (keepalive settings)
    ///
    /// Configures keepalive interval and maximum attempts to prevent
    /// idle connection timeouts during jump host operations. The same config
    /// is retained as the pre-resolved destination policy, while a later
    /// per-host resolver applies only to jump-host aliases. Without a resolver,
    /// jump hosts use this config too, but not its `HostKeyAlias`.
    pub fn with_ssh_connection_config(mut self, config: SshConnectionConfig) -> Self {
        self.ssh_connection_config = config;
        self.ssh_connection_config_resolver = None;
        self
    }

    /// Set per-host SSH connection configuration resolver.
    pub fn with_ssh_connection_config_resolver(
        mut self,
        resolver: SshConnectionConfigResolver,
    ) -> Self {
        self.ssh_connection_config_resolver = Some(resolver);
        self
    }

    #[must_use]
    pub fn with_session_purpose(mut self, purpose: SessionPurpose) -> Self {
        self.session_purpose = purpose;
        self
    }

    /// The jump hosts of the connection, with the ones that ssh_config puts before
    /// the first one. A chain that is too long is an error, because a shorter one
    /// would be another way.
    fn route(&self) -> Result<Vec<Hop>> {
        let route = match &self.ssh_connection_config_resolver {
            Some(resolver) => resolver.route(&self.jump_hosts)?,
            None => Hop::list(&self.jump_hosts),
        };
        let maximum = get_max_jump_hosts();
        anyhow::ensure!(
            route.len() <= maximum,
            "The connection has {} jump hosts (maximum allowed: {maximum}). Use fewer of them or set the environment variable BSSH_MAX_JUMP_HOSTS",
            route.len()
        );
        Ok(route)
    }

    /// The settings of all jump hosts of the connection.
    pub(crate) fn jump_host_configs(&self) -> Result<Vec<SshConnectionConfig>> {
        let route = self.route()?;
        Ok(route.iter().map(|hop| self.resolve_hop(hop).0).collect())
    }

    /// The settings of a first jump host with this `user` in its specification.
    #[cfg(test)]
    pub(crate) fn connection_config_for_jump_host(
        &self,
        host: &str,
        user: Option<&str>,
    ) -> SshConnectionConfig {
        let hop = JumpHost::new(host.to_string(), user.map(str::to_string), None);
        self.resolve_hop(&Hop::first(hop)).0
    }

    /// The settings of a jump host, and the host with its actual endpoint.
    ///
    /// The alias remains the lookup key while `HostName`, `User` and `Port` of
    /// ssh_config fill in what `-J` does not name. Most options on the command
    /// line, such as these three, mean the destination and are not used.
    fn resolve_hop(&self, hop: &Hop) -> (SshConnectionConfig, JumpHost) {
        let (config, endpoint) = match &self.ssh_connection_config_resolver {
            Some(resolver) => resolver.resolve_hop(hop),
            None => {
                let config = self.ssh_connection_config.clone();
                let config = config.into_jump_host_config(&hop.jump_host.host);
                (config, hop.jump_host.clone())
            }
        };
        let config = config
            .with_session_purpose(self.session_purpose)
            .with_connect_timeout_override(self.connect_timeout);
        (config, endpoint)
    }

    /// Like [`Self::resolve_hop`], for a connection. A given `strict_mode` wins
    /// over the one of the jump host.
    fn hop_to_connect(
        &self,
        hop: &Hop,
        strict_mode: Option<StrictHostKeyChecking>,
    ) -> Result<(SshConnectionConfig, JumpHost)> {
        let (config, endpoint) = self.resolve_hop(hop);
        config.check_evaluation()?;
        let mode = strict_mode.unwrap_or(config.strict_host_key_checking);
        let mut config = config
            .without_forwarding()
            .with_strict_host_key_checking(mode);
        if let Some(options) = &mut config.destination_host_key_options {
            options.jump_host_has_default_mode &= strict_mode.is_none();
            options.destination_is_strict = self
                .ssh_connection_config
                .strict_host_key_checking
                .is_strict();
        }
        Ok((config, endpoint))
    }

    pub(crate) fn destination_connection_config(&self) -> SshConnectionConfig {
        self.ssh_connection_config
            .clone()
            .with_session_purpose(self.session_purpose)
            .with_connect_timeout_override(self.connect_timeout)
    }

    /// Create a direct connection chain (no jump hosts)
    pub fn direct() -> Self {
        Self::new(Vec::new())
    }

    /// Set the command-line connect timeout override in seconds.
    ///
    /// `None` lets every hop and the destination use its own ssh_config
    /// `ConnectTimeout` (or the 30-second default). The bound covers each
    /// hop's carrier and its SSH banner and key exchange, never
    /// authentication.
    pub fn with_connect_timeout(mut self, seconds: Option<u64>) -> Self {
        self.connect_timeout = seconds;
        self
    }

    /// Set command execution timeout
    pub fn with_command_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout;
        self
    }

    /// Set retry configuration
    pub fn with_retry_config(mut self, max_retries: u32, base_delay_ms: u64) -> Self {
        self.max_retries = max_retries;
        self.base_retry_delay = base_delay_ms;
        self
    }

    /// Set rate limiting configuration
    ///
    /// * `max_burst` - Maximum number of connections allowed in a burst
    /// * `refill_rate` - Number of connections allowed per second (sustained rate)
    pub fn with_rate_limit(mut self, max_burst: u32, refill_rate: f64) -> Self {
        self.rate_limiter = ConnectionRateLimiter::with_simple_config(max_burst, refill_rate);
        self
    }

    /// Check if this is a direct connection (no jump hosts)
    pub fn is_direct(&self) -> bool {
        self.jump_hosts.is_empty()
    }

    /// Get the number of given jump hosts in the chain
    pub fn jump_count(&self) -> usize {
        self.jump_hosts.len()
    }

    /// Clean up stale connections from the pool
    pub async fn cleanup_connections(&self) {
        cleanup::cleanup_connections(
            &self.connections,
            self.max_idle_time,
            self.max_connection_age,
        )
        .await
    }

    /// Get the number of active connections in the pool
    pub async fn active_connection_count(&self) -> usize {
        cleanup::get_active_connection_count(&self.connections).await
    }

    /// Connect to the destination through the jump host chain.
    ///
    /// A `strict_mode` applies to every host of the chain, as
    /// `--strict-host-key-checking` does. Without one, each host has the mode of
    /// its own configuration.
    ///
    /// If a server hangs up while its login waits for its turn to ask the user
    /// something, the whole chain is connected a second time.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        &self,
        destination_host: &str,
        destination_port: u16,
        destination_user: &str,
        dest_auth_method: AuthMethod,
        dest_key_path: Option<&Path>,
        strict_mode: Option<StrictHostKeyChecking>,
        dest_use_agent: bool,
        dest_use_password: bool,
    ) -> Result<JumpConnection> {
        // Clean up stale connections periodically
        if self.active_connection_count().await > 10 {
            self.cleanup_connections().await;
        }

        if self.is_direct() {
            let ssh_connection_config = self.destination_connection_config();
            chain_connection::connect_direct(
                destination_host,
                destination_port,
                destination_user,
                dest_auth_method,
                strict_mode,
                &self.rate_limiter,
                &ssh_connection_config,
            )
            .await
        } else {
            connect_again_once(destination_host, || {
                self.connect_through_jumps(
                    destination_host,
                    destination_port,
                    destination_user,
                    dest_auth_method.clone(),
                    dest_key_path,
                    strict_mode,
                    dest_use_agent,
                    dest_use_password,
                )
            })
            .await
        }
    }

    /// Establish connection through jump hosts
    #[allow(clippy::too_many_arguments)]
    async fn connect_through_jumps(
        &self,
        destination_host: &str,
        destination_port: u16,
        destination_user: &str,
        dest_auth_method: AuthMethod,
        dest_key_path: Option<&Path>,
        strict_mode: Option<StrictHostKeyChecking>,
        dest_use_agent: bool,
        dest_use_password: bool,
    ) -> Result<JumpConnection> {
        self.ssh_connection_config.check_evaluation()?;
        let route = self.route()?;
        let first = route
            .first()
            .context("No jump hosts specified for jump connection")?;
        info!(
            "Establishing jump host connection through {} hop(s) to {}:{}",
            route.len(),
            destination_host,
            destination_port
        );

        // Step 1: Connect to the first jump host directly
        let mut current_client = self
            .connect_to_first_jump(
                first,
                dest_key_path,
                strict_mode,
                dest_use_agent,
                dest_use_password,
            )
            .await
            .with_context(|| {
                format!("Failed to connect to first jump host: {}", first.jump_host)
            })?;

        debug!("Connected to first jump host: {}", first.jump_host);

        // Step 2: Chain through intermediate jump hosts
        for (index, hop) in route.iter().enumerate().skip(1) {
            let (ssh_connection_config, jump_host) = self.hop_to_connect(hop, strict_mode)?;
            debug!(
                "Connecting to intermediate jump host {} of {}: {}",
                index + 1,
                route.len(),
                jump_host
            );

            let client = tunnel::connect_through_tunnel(
                &current_client,
                &jump_host,
                dest_key_path,
                dest_use_agent,
                dest_use_password,
                self.ssh_password.clone(),
                &self.rate_limiter,
                &ssh_connection_config,
            )
            .await
            .with_context(|| intermediate_jump_hop_context(&jump_host, index + 1))?;
            current_client = client.with_carrier_of(&current_client);

            debug!("Connected through jump host: {}", jump_host);
        }

        // Step 3: Connect to final destination through the last jump host
        let ssh_connection_config = self.destination_connection_config();
        let final_client = tunnel::connect_to_destination(
            &current_client,
            destination_host,
            destination_port,
            destination_user,
            dest_auth_method,
            strict_mode.unwrap_or(ssh_connection_config.strict_host_key_checking),
            &self.rate_limiter,
            &ssh_connection_config,
        )
        .await
        .with_context(|| {
            format!(
                "Failed to connect to destination {destination_host}:{destination_port} through jump host chain"
            )
        })?
        .with_carrier_of(&current_client);

        let jump_hosts: Vec<_> = route.into_iter().map(|hop| hop.jump_host).collect();
        info!(
            "Successfully established jump connection: {} -> {}:{}",
            jump_hosts
                .iter()
                .map(|j| j.to_connection_string())
                .collect::<Vec<_>>()
                .join(" -> "),
            destination_host,
            destination_port
        );

        Ok(JumpConnection {
            client: final_client,
            jump_info: JumpInfo::Jumped {
                jump_hosts,
                destination: destination_host.to_string(),
                destination_port,
            },
        })
    }

    /// Connect to the first jump host directly
    async fn connect_to_first_jump(
        &self,
        hop: &Hop,
        key_path: Option<&Path>,
        strict_mode: Option<StrictHostKeyChecking>,
        use_agent: bool,
        use_password: bool,
    ) -> Result<crate::ssh::tokio_client::Client> {
        let (ssh_connection_config, jump_host) = self.hop_to_connect(hop, strict_mode)?;

        debug!(
            "Connecting to first jump host: {} ({}:{})",
            jump_host,
            jump_host.host,
            jump_host.effective_port()
        );

        // Apply rate limiting to prevent DoS attacks on jump hosts
        self.rate_limiter
            .try_acquire(&jump_host.host.clone())
            .await
            .with_context(|| format!("Rate limited for jump host {}", jump_host.host))?;

        // Log the effective username being used, especially helpful when auto-detected
        let effective_user = jump_host.effective_user();
        if jump_host.user.is_none() {
            tracing::info!(
                "Connecting to jump host {}:{} as user '{}' (auto-detected from current user)",
                jump_host.host,
                jump_host.effective_port(),
                effective_user
            );
        } else {
            tracing::info!(
                "Connecting to jump host {}:{} as user '{}'",
                jump_host.host,
                jump_host.effective_port(),
                effective_user
            );
        }

        let auth_method = auth::determine_auth_method(
            &jump_host,
            key_path,
            use_agent,
            use_password,
            self.ssh_password.clone(),
            &ssh_connection_config,
        )
        .await?;
        let check_method = crate::ssh::known_hosts::get_check_method_for_target(
            ssh_connection_config.strict_host_key_checking,
            &ssh_connection_config,
            &jump_host.host,
            jump_host.effective_port(),
            &effective_user,
        );

        // The hop's own ConnectTimeout (with the CLI override applied by
        // resolve_hop) bounds its TCP connect and its
        // banner and key exchange inside the client; authentication is not
        // bounded.
        let client = crate::ssh::tokio_client::Client::connect_with_ssh_config(
            (jump_host.host.as_str(), jump_host.effective_port()),
            &effective_user,
            auth_method,
            check_method,
            &ssh_connection_config,
        )
        .await
        .with_context(|| {
            format!(
                "Failed to establish connection to first jump host: {}:{}",
                jump_host.host,
                jump_host.effective_port()
            )
        })?;

        Ok(client)
    }

    /// Clean up any cached connections
    pub async fn cleanup(&self) {
        cleanup::cleanup_all(&self.connections).await
    }
}

impl Drop for JumpHostChain {
    fn drop(&mut self) {
        // Note: We cannot await async operations in Drop, but we can log for debugging
        // The connections will be properly closed when the Client instances are dropped
        debug!(
            "JumpHostChain dropped, {} connections will be cleaned up",
            self.connections.try_read().map(|c| c.len()).unwrap_or(0)
        );
    }
}

/// Build the `.with_context()` message for a failed intermediate jump hop.
///
/// `hop` is the 1-based position of `jump_host` within the full chain (i.e.
/// already offset past the first jump host). The host is interpolated only
/// once so the rendered error chain does not duplicate the host name.
fn intermediate_jump_hop_context(jump_host: &JumpHost, hop: usize) -> String {
    format!("Failed to connect to jump host {jump_host} (hop {hop})")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Node;
    use crate::ssh::SshConfig;
    use crate::ssh::ssh_config::{RekeyDataLimit, RekeyLimit, RekeyTimeLimit};
    use crate::ssh::tokio_client::{AddressFamily, ProxyMode};

    /// A shorter chain would be another route.
    #[tokio::test]
    async fn a_chain_with_too_many_jump_hosts_does_not_connect() {
        let hosts = vec![JumpHost::new("127.0.0.1".to_string(), None, Some(1)); 31];
        let chain = JumpHostChain::new(hosts);
        assert_eq!(chain.jump_count(), 31);
        let result = chain
            .connect(
                "127.0.0.1",
                1,
                "user",
                AuthMethod::with_password("unused"),
                None,
                None,
                false,
                false,
            )
            .await;
        let Err(error) = result else {
            panic!("connected through a shorter chain");
        };
        let error = format!("{error:#}");
        assert!(error.contains("31 jump hosts"), "{error}");
        assert!(error.contains("BSSH_MAX_JUMP_HOSTS"), "{error}");
    }

    #[test]
    fn test_jump_host_chain_creation() {
        let chain = JumpHostChain::direct();
        assert!(chain.is_direct());
        assert_eq!(chain.jump_count(), 0);

        let jump_hosts = vec![
            JumpHost::new(
                "jump1.example.com".to_string(),
                Some("user".to_string()),
                Some(22),
            ),
            JumpHost::new("jump2.example.com".to_string(), None, None),
        ];
        let chain = JumpHostChain::new(jump_hosts);
        assert!(!chain.is_direct());
        assert_eq!(chain.jump_count(), 2);
    }

    #[test]
    fn test_chain_configuration() {
        let chain = JumpHostChain::direct()
            .with_connect_timeout(Some(45))
            .with_command_timeout(Duration::from_secs(600))
            .with_retry_config(5, 2000);

        assert_eq!(chain.connect_timeout, Some(45));
        assert_eq!(chain.command_timeout, Duration::from_secs(600));
        assert_eq!(chain.max_retries, 5);
        assert_eq!(chain.base_retry_delay, 2000);
    }

    #[test]
    fn test_intermediate_jump_hop_context_does_not_repeat_host_name() {
        let jump_host = JumpHost::new("bastion".to_string(), None, None);
        let message = intermediate_jump_hop_context(&jump_host, 2);

        assert_eq!(message, "Failed to connect to jump host bastion (hop 2)");
        // The host name must appear exactly once; issue #238's readability
        // review found it interpolated twice (subject + trailing echo).
        assert_eq!(message.matches("bastion").count(), 1);
    }

    #[test]
    fn test_intermediate_jump_hop_context_reports_correct_hop_number() {
        let jump_host = JumpHost::new("relay.example.com".to_string(), None, None);
        let message = intermediate_jump_hop_context(&jump_host, 3);

        assert!(message.contains("hop 3"));
        assert!(message.contains("relay.example.com"));
    }

    #[test]
    fn test_chain_materializes_jump_alias_endpoint_and_preserves_cli_fields() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let ssh_config = SshConfig::parse(
            r#"
Host bastion
    HostName 127.0.0.1
    User config-user
    Port 2200
    IdentityFile /tmp/config-key
Host templated
    HostName %h.internal
"#,
        )
        .expect("valid ssh_config");
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(ssh_config));
        let chain = JumpHostChain::new(vec![]).with_ssh_connection_config_resolver(resolver);

        let resolve = |host: &str, user: Option<&str>, port| {
            let hop = JumpHost::new(host.into(), user.map(str::to_string), port);
            chain.resolve_hop(&Hop::first(hop)).1
        };
        let from_alias = resolve("bastion", None, None);
        assert_eq!(from_alias.host, "127.0.0.1");
        assert_eq!(from_alias.user.as_deref(), Some("config-user"));
        assert_eq!(from_alias.port, Some(2200));
        assert_eq!(
            from_alias.ssh_key, None,
            "auth policy owns config identities"
        );

        let explicit = resolve("bastion", Some("cli-user"), Some(2222));
        assert_eq!(explicit.host, "127.0.0.1");
        assert_eq!(explicit.user.as_deref(), Some("cli-user"));
        assert_eq!(explicit.port, Some(2222));

        let templated = resolve("templated", None, None);
        assert_eq!(templated.host, "templated.internal");
    }

    #[test]
    fn test_chain_resolves_connection_config_per_jump_host() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let ssh_config = SshConfig::parse(
            r#"
Host bastion
    AddressFamily inet
    Compression yes
    ServerAliveInterval 11
    ServerAliveCountMax 2
    RekeyLimit 4K 30s

Host target-alias
    HostName effective-target
    AddressFamily inet6
    Compression no
    ServerAliveInterval 22
    ServerAliveCountMax 4
    RekeyLimit 8K 60s

Host effective-target
    AddressFamily inet
    Compression yes
    ServerAliveInterval 99
    ServerAliveCountMax 9
    RekeyLimit 16K 90s
"#,
        )
        .expect("valid ssh_config");
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(ssh_config));
        let destination_config = resolver.resolve_for_host("target-alias");

        let chain = JumpHostChain::new(vec![JumpHost::new("bastion".to_string(), None, None)])
            .with_ssh_connection_config(destination_config)
            .with_ssh_connection_config_resolver(resolver);

        let bastion = chain.connection_config_for_jump_host("bastion", None);
        assert_eq!(bastion.address_family, AddressFamily::V4);
        assert!(bastion.compression);
        assert_eq!(bastion.keepalive_interval, Some(11));
        assert_eq!(bastion.keepalive_max, 2);
        assert_eq!(
            bastion.rekey_limit,
            RekeyLimit {
                data: RekeyDataLimit::Bytes(4 * 1024),
                time: RekeyTimeLimit::Seconds(30),
            }
        );

        let target = chain.destination_connection_config();
        assert_eq!(target.address_family, AddressFamily::V6);
        assert!(!target.compression);
        assert_eq!(target.keepalive_interval, Some(22));
        assert_eq!(target.keepalive_max, 4);
        assert_eq!(
            target.rekey_limit,
            RekeyLimit {
                data: RekeyDataLimit::Bytes(8 * 1024),
                time: RekeyTimeLimit::Seconds(60),
            },
            "the destination must retain its original alias policy instead of re-resolving HostName"
        );
    }

    /// A chain with these options of the command line, and its resolver.
    fn chain_with_options(
        config: &str,
        options: &[&str],
    ) -> (JumpHostChain, SshConnectionConfigResolver) {
        let mut ssh_config = SshConfig::parse(config).expect("valid ssh_config");
        let options: Vec<_> = options.iter().map(ToString::to_string).collect();
        ssh_config
            .apply_cli_options(&options)
            .expect("valid options");
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(ssh_config));
        let chain =
            JumpHostChain::new(vec![]).with_ssh_connection_config_resolver(resolver.clone());
        (chain, resolver)
    }

    #[test]
    fn command_line_endpoint_is_for_the_destination_only() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        const CONFIG: &str = "Host bastion\n    HostName 127.0.0.1\n    Port 1201\n    User hopuser\nHost templated\n    HostName %h.internal\nHost web-*\n    User shared\n";
        for options in [
            &["User=cliuser", "Port=1299", "HostName=127.0.0.9"][..],
            &["User cliuser", "Port 1299", "HostName 127.0.0.9"],
            &["Port=1299"],
            &["User=cliuser"],
            &["HostName=127.0.0.9"],
            &[],
        ] {
            let (chain, resolver) = chain_with_options(CONFIG, options);
            for (spec, host, user, port) in [
                ("bastion", "127.0.0.1", Some("hopuser"), Some(1201)),
                ("spec@bastion", "127.0.0.1", Some("spec"), Some(1201)),
                ("bastion:1277", "127.0.0.1", Some("hopuser"), Some(1277)),
                ("spec@bastion:1277", "127.0.0.1", Some("spec"), Some(1277)),
                ("templated", "templated.internal", None, None),
                ("web-1", "web-1", Some("shared"), None),
                ("unknown", "unknown", None, None),
            ] {
                let hop = crate::jump::parse_jump_hosts(spec).unwrap().remove(0);
                let (_, hop) = chain.resolve_hop(&Hop::first(hop));
                assert_eq!(
                    (hop.host.as_str(), hop.user.as_deref(), hop.port),
                    (host, user, port),
                    "{spec} {options:?}"
                );
                if spec == "unknown" {
                    assert_eq!(hop.effective_port(), 22);
                    let local = JumpHost::new("any".into(), None, None).effective_user();
                    assert_eq!(hop.effective_user(), local);
                }
            }
            // The role decides, not the name.
            let config =
                resolver.effective_hostname(&Node::new("bastion".into(), 22, "user".into()));
            let from_option = options.iter().any(|option| option.starts_with("HostName"));
            assert_eq!(
                config,
                if from_option {
                    "127.0.0.9"
                } else {
                    "127.0.0.1"
                },
                "{options:?}"
            );
        }
    }

    #[test]
    fn command_line_endpoint_selects_no_match_block_for_a_jump_host() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        for (option, condition) in [
            ("User=cliuser", "user cliuser"),
            ("HostName=elsewhere", "host elsewhere"),
        ] {
            let config = format!(
                "Host bastion\n    User hopuser\n    HostName 127.0.0.1\nMatch {condition}\n    ServerAliveInterval 7\n    ServerAliveCountMax 9\n    Compression yes\n    AddressFamily inet6\n    ConnectTimeout 3\n"
            );
            let (chain, resolver) = chain_with_options(&config, &[option]);
            let settings = |config: &SshConnectionConfig| {
                (
                    config.keepalive_interval,
                    config.keepalive_max,
                    config.compression,
                    config.address_family,
                    config.connect_timeout,
                )
            };
            let (_, without_options) = chain_with_options(&config, &[]);
            assert_eq!(
                settings(&chain.connection_config_for_jump_host("bastion", None)),
                settings(&without_options.resolve_for_host("bastion")),
                "{option}"
            );
            assert_eq!(
                settings(&resolver.resolve_for_host("target")),
                (Some(7), 9, true, AddressFamily::V6, Some(3)),
                "{option}"
            );
        }
    }

    /// As with `ssh -l spec`, which OpenSSH starts for `-J spec@bastion`.
    #[test]
    fn the_user_of_the_jump_specification_selects_match_blocks() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        const CONFIG: &str = "Host bastion\n    User hopuser\nMatch user spec\n    Port 1201\n    HostName spec.example\n    ConnectTimeout 1\nMatch user hopuser\n    Port 1202\n    ConnectTimeout 2\nMatch user cliuser\n    Port 1203\n    ConnectTimeout 3\n";
        for options in [&["User=cliuser", "Port=1299"][..], &[]] {
            let (chain, _) = chain_with_options(CONFIG, options);
            for (spec, endpoint, timeout) in [
                ("spec@bastion", "spec@spec.example:1201", Some(1)),
                ("spec@bastion:1277", "spec@spec.example:1277", Some(1)),
                ("other@bastion", "other@bastion", None),
                ("bastion", "hopuser@bastion:1202", Some(2)),
            ] {
                let hop = crate::jump::parse_jump_hosts(spec).unwrap().remove(0);
                let (config, resolved) = chain.resolve_hop(&Hop::first(hop));
                assert_eq!(resolved.to_string(), endpoint, "{options:?}");
                assert_eq!(config.connect_timeout, timeout, "{spec} {options:?}");
            }
        }
    }

    /// `Match exec` runs without a shell here, and its tokens describe the jump
    /// host, not the destination.
    #[test]
    #[cfg(unix)]
    fn match_exec_tokens_describe_the_jump_host() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let options = ["User=cliuser", "Port=1299", "HostName=elsewhere"];
        for (spec, tokens, matched) in [
            ("spec@bastion", "spec first.example bastion 1201", true),
            ("bastion", "hopuser first.example bastion 1201", true),
            ("bastion", "cliuser first.example bastion 1201", false),
            ("bastion", "hopuser elsewhere bastion 1201", false),
            ("bastion", "hopuser first.example bastion 1299", false),
        ] {
            let config = format!(
                "Host bastion\n    HostName first.example\n    User hopuser\n    Port 1201\nMatch exec \"test '%r %h %n %p' = '{tokens}'\"\n    ConnectTimeout 1\n"
            );
            let (chain, _) = chain_with_options(&config, &options);
            let hop = crate::jump::parse_jump_hosts(spec).unwrap().remove(0);
            let (config, _) = chain.resolve_hop(&Hop::first(hop));
            assert_eq!(config.connect_timeout.is_some(), matched, "{spec} {tokens}");
        }
        // A user name that could be read as an option or a command is refused
        // before any lookup.
        for spec in ["-x@bastion", "$(id)@bastion", "a;b@bastion", "a b@bastion"] {
            assert!(crate::jump::parse_jump_hosts(spec).is_err(), "{spec}");
        }
    }

    /// `mkdir` succeeds only once, so a second lookup would not select the block.
    #[test]
    #[cfg(unix)]
    fn one_lookup_gives_the_settings_and_the_endpoint_of_a_jump_host() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let directory = tempfile::tempdir().unwrap();
        let config = format!(
            "Match exec \"mkdir {}/%n\"\n    HostName first.example\n    Port 1201\n    HostKeyAlias first\n",
            directory.path().display()
        );
        let (chain, _) = chain_with_options(&config, &["User=cliuser"]);
        let hop = JumpHost::new("bastion".into(), None, None);
        let (config, hop) = chain.resolve_hop(&Hop::first(hop));
        assert_eq!(hop.to_string(), "first.example:1201");
        assert_eq!(config.host_key_alias.as_deref(), Some("first"));
    }

    /// All settings of a jump host, for comparisons.
    fn hop_settings(config: &str, options: &[&str]) -> String {
        let (chain, _) = chain_with_options(config, options);
        let mut config = chain.connection_config_for_jump_host("bastion", None);
        config.destination_host_key_options = None;
        format!("{config:#?}")
    }

    /// Each option has another value than the block of the jump host, once
    /// without and once with a value there.
    #[test]
    fn options_for_the_destination_do_not_change_a_jump_host() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let mut reached = Vec::new();
        for (keyword, value, own) in [
            ("StrictHostKeyChecking", "no", "yes"),
            ("StrictHostKeyChecking", "off", "accept-new"),
            ("StrictHostKeyChecking", "accept-new", "yes"),
            ("UserKnownHostsFile", "/given", "/own"),
            ("GlobalKnownHostsFile", "/given", "/own"),
            ("KnownHostsCommand", "/given", "/own"),
            ("HashKnownHosts", "yes", "no"),
            ("HashKnownHosts", "no", "yes"),
            ("CheckHostIP", "yes", "no"),
            ("CheckHostIP", "no", "yes"),
            ("VerifyHostKeyDNS", "yes", "ask"),
            ("UpdateHostKeys", "yes", "ask"),
            ("HostKeyAlgorithms", "ssh-ed25519", "rsa-sha2-512"),
            ("CASignatureAlgorithms", "ssh-ed25519", "rsa-sha2-512"),
            ("PubkeyAcceptedAlgorithms", "ssh-ed25519", "rsa-sha2-512"),
            ("PreferredAuthentications", "password", "publickey"),
            ("PubkeyAuthentication", "no", "yes"),
            ("PubkeyAuthentication", "yes", "no"),
            ("PasswordAuthentication", "no", "yes"),
            ("PasswordAuthentication", "yes", "no"),
            ("KbdInteractiveAuthentication", "no", "yes"),
            ("KbdInteractiveAuthentication", "yes", "no"),
            ("NumberOfPasswordPrompts", "1", "2"),
            ("AddKeysToAgent", "yes", "1h"),
            ("TCPKeepAlive", "no", "yes"),
            ("TCPKeepAlive", "yes", "no"),
            ("IPQoS", "ef", "af21"),
            ("BindInterface", "given0", "own0"),
            ("BatchMode", "no", "yes"),
            ("RevokedHostKeys", "none", "/own"),
            ("ProxyJump", "given", "own"),
            ("ProxyCommand", "given", "own"),
            ("ForwardAgent", "/given", "/own"),
        ] {
            let option = format!("{keyword}={value}");
            for block in [
                "Host bastion\n    User hopuser\n".to_owned(),
                format!("Host bastion\n    {keyword} {own}\n"),
                format!("Host *\n    {keyword} {own}\n"),
            ] {
                if hop_settings(&block, &[&option]) != hop_settings(&block, &[]) {
                    reached.push(format!("{option}: {block}"));
                }
                // The destination gets it, also under the name of the jump host.
                let (_, given) = chain_with_options(&block, &[&option]);
                let (_, alone) = chain_with_options("", &[&option]);
                for host in ["bastion", "target"] {
                    let settings = |resolver: &SshConnectionConfigResolver| {
                        format!("{:?}", resolver.resolve_for_host(host))
                    };
                    assert_eq!(settings(&given), settings(&alone), "{option}: {block}");
                }
            }
        }
        assert!(reached.is_empty(), "{}", reached.join("\n"));
    }

    /// The same settings as if the block of the jump host began with the options.
    #[test]
    fn listed_options_reach_a_jump_host_before_its_own_settings() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        for (keyword, value, own) in [
            ("StrictHostKeyChecking", "yes", "no"),
            ("StrictHostKeyChecking", "true", "accept-new"),
            ("StrictHostKeyChecking", "ask", "no"),
            ("StrictHostKeyChecking", "ask", "accept-new"),
            ("BatchMode", "yes", "no"),
            ("RevokedHostKeys", "/given", "none"),
            ("IdentityFile", "/given", "/own"),
            ("CertificateFile", "/given", "/own"),
            ("IdentitiesOnly", "yes", "no"),
            ("IdentitiesOnly", "no", "yes"),
            ("SecurityKeyProvider", "/given", "/own"),
            ("Ciphers", "aes256-ctr", "aes128-ctr"),
            ("MACs", "hmac-sha2-512", "hmac-sha2-256"),
            ("KexAlgorithms", "curve25519-sha256", "ecdh-sha2-nistp256"),
            ("Compression", "yes", "no"),
            ("Compression", "no", "yes"),
            ("ConnectTimeout", "7", "8"),
            ("ConnectionAttempts", "2", "3"),
            ("ServerAliveInterval", "7", "8"),
            ("ServerAliveCountMax", "7", "8"),
            ("AddressFamily", "inet", "inet6"),
            ("BindAddress", "127.0.0.2", "127.0.0.3"),
            ("RekeyLimit", "4K", "8K"),
            ("LogLevel", "QUIET", "DEBUG"),
        ] {
            let option = format!("{keyword}={value}");
            for own in [String::new(), format!("    {keyword} {own}\n")] {
                let without = format!("Host bastion\n{own}");
                let with = format!("Host bastion\n    {keyword} {value}\n{own}");
                // Only this tells the keys of the two places apart.
                let settings = hop_settings(&without, &[&option])
                    .replace("passed_on_identity_files: 1", "passed_on_identity_files: 0");
                assert_eq!(settings, hop_settings(&with, &[]), "{option} {own}");
                if !own.is_empty() {
                    assert_ne!(settings, hop_settings(&without, &[]), "{option} {own}");
                }
            }
        }
    }

    /// `ask` on the command line must not turn a refusal into a question.
    #[test]
    fn ask_on_the_command_line_does_not_replace_yes_of_a_jump_host() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        for own in ["yes", "true"] {
            let config = format!("Host bastion\n    StrictHostKeyChecking {own}\n");
            let settings = hop_settings(&config, &["StrictHostKeyChecking=ask"]);
            assert_eq!(settings, hop_settings(&config, &[]), "{own}");
        }
    }

    /// Without it, a jump host whose key has changed is refused, as with `ssh -J`.
    /// The setting of the destination does not count.
    #[test]
    fn a_jump_host_has_its_own_exit_on_forward_failure() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        for (block, option, expected) in [
            ("", None, true),
            ("", Some("ExitOnForwardFailure=no"), true),
            ("Host target\n    ExitOnForwardFailure no\n", None, true),
            ("Host bastion\n    ExitOnForwardFailure no\n", None, false),
            ("Host *\n    ExitOnForwardFailure no\n", None, false),
        ] {
            let options = option.as_slice();
            let (chain, _) = chain_with_options(block, options);
            let hop = Hop::first(JumpHost::new("bastion".into(), None, None));
            let (config, _) = chain.hop_to_connect(&hop, None).unwrap();
            let is_set = config.forwarding_plan.exit_on_failure;
            assert_eq!(is_set, expected, "{block} {option:?}");
            assert!(config.forwarding_plan.is_empty());
        }
        let config = SshConnectionConfig::new().into_jump_host_config("bastion");
        assert!(config.forwarding_plan.exit_on_failure);
    }

    #[test]
    fn revoked_keys_of_the_command_line_are_added_to_those_of_a_jump_host() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        for (options, own, expected) in [
            (
                &["RevokedHostKeys=/a /b"][..],
                "/c",
                &["/a", "/b", "/c"][..],
            ),
            (&["RevokedHostKeys=/a /b"], "/b /c", &["/a", "/b", "/c"]),
            (&["RevokedHostKeys=/a"], "none", &["/a"]),
            (&["RevokedHostKeys=/a"], "/dev/null", &["/a"]),
            (&["RevokedHostKeys=NONE"], "/c", &["/c"]),
            (&["RevokedHostKeys=/dev/null"], "/c", &["/c"]),
            // The first one counts, as for the destination.
            (
                &["RevokedHostKeys=/a", "RevokedHostKeys=/b"],
                "/c",
                &["/a", "/c"],
            ),
            (&[], "none", &["none"]),
        ] {
            let block = format!("Host bastion\n    RevokedHostKeys {own}\n");
            let (chain, resolver) = chain_with_options(&block, options);
            let hop = chain.connection_config_for_jump_host("bastion", None);
            assert_eq!(hop.revoked_host_keys, expected, "{options:?} {own}");
            if let Some(option) = options.first() {
                let (_, list) = option.split_once('=').unwrap();
                let list: Vec<_> = list.split(' ').collect();
                let destination = resolver.resolve_for_host("bastion");
                assert_eq!(destination.revoked_host_keys, list);
            }
        }
    }

    #[test]
    fn public_jump_host_lookup_ignores_the_command_line_endpoint() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let mut config =
            SshConfig::parse("Host bastion\n    HostName first.example\n    User hopuser\n")
                .expect("valid ssh_config");
        config
            .apply_cli_options(&["User=cliuser", "Port=1299", "HostName=x"].map(String::from))
            .expect("valid options");
        assert_eq!(
            config.resolve_jump_host("bastion"),
            Some(("first.example".into(), Some("hopuser".into()), None, None))
        );
        let (connection, _) = config.resolve_jump_host_connection("bastion").unwrap();
        assert_eq!(connection, "hopuser@first.example");
        assert_eq!(config.resolve_jump_host("unknown"), None);
    }

    /// The connection string is parsed again, so it has to name the same host.
    #[test]
    fn public_jump_host_connection_names_the_configured_address() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let config = SshConfig::parse(
            "Host templated\n    HostName %h.internal\nHost six\n    HostName 2001:db8::1:22\nHost six-port\n    HostName 2001:db8::1\n    User hopuser\n    Port 2222\n",
        )
        .expect("valid ssh_config");
        for (alias, text, host, port) in [
            (
                "templated",
                "templated.internal",
                "templated.internal",
                None,
            ),
            ("six", "[2001:db8::1:22]", "2001:db8::1:22", None),
            (
                "six-port",
                "hopuser@[2001:db8::1]:2222",
                "2001:db8::1",
                Some(2222),
            ),
        ] {
            let (connection, _) = config.resolve_jump_host_connection(alias).unwrap();
            assert_eq!(connection, text);
            let hop = crate::jump::parse_jump_hosts(&connection)
                .unwrap()
                .remove(0);
            assert_eq!((hop.host.as_str(), hop.port), (host, port));
        }
    }

    /// The one alias in all places that use it.
    fn alias(config: &SshConnectionConfig) -> Option<&str> {
        let alias = config.host_key_alias.as_deref();
        assert_eq!(config.auth_policy.host_key_alias.as_deref(), alias);
        if let Some(ProxyMode::Command(proxy)) = &config.proxy_mode {
            assert_eq!(proxy.host_key_alias.as_deref(), alias);
        }
        alias
    }

    /// The alias arrives with the `-o` options, through the setter, or both.
    #[test]
    fn command_line_host_key_alias_is_for_the_destination_only() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        for (options, setter) in [
            (&["HostKeyAlias=destination"][..], None),
            (&["HostKeyAlias destination"], None),
            (&[], Some("destination")),
            (&["HostKeyAlias=destination"], Some("destination")),
        ] {
            let mut ssh_config = SshConfig::parse(
                "Host named\n    HostKeyAlias own\nHost plain named\n    ProxyCommand carrier %k\nHost web-*\n    HostKeyAlias shared\n",
            )
            .expect("valid ssh_config");
            let options: Vec<_> = options.iter().map(ToString::to_string).collect();
            ssh_config
                .apply_cli_options(&options)
                .expect("valid options");
            let resolver = SshConnectionConfigResolver::new()
                .with_ssh_config(Some(ssh_config))
                .with_cli_host_key_alias(setter.map(str::to_string));
            let chain =
                JumpHostChain::new(vec![]).with_ssh_connection_config_resolver(resolver.clone());
            for (host, own) in [
                ("named", Some("own")),
                ("plain", None),
                ("web-1", Some("shared")),
                ("unknown", None),
            ] {
                // The role decides, not the name.
                let hop = chain.connection_config_for_jump_host(host, None);
                assert_eq!(alias(&hop), own, "{host} {options:?} {setter:?}");
                assert_eq!(hop.original_host.as_deref(), Some(host));
                let destination = resolver.resolve_for_host(host);
                assert_eq!(alias(&destination), Some("destination"), "{host}");
            }
        }
    }

    /// A fixed configuration, or one without a resolver, describes the
    /// destination, whose names must not be used for a jump host.
    #[test]
    fn jump_hosts_get_no_alias_from_a_configuration_of_the_destination() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let ssh_config = SshConfig::parse(
            "Host target\n    HostKeyAlias destination\n    ProxyCommand carrier %k %n\n",
        )
        .expect("valid ssh_config");
        let config = SshConnectionConfigResolver::new()
            .with_ssh_config(Some(ssh_config))
            .resolve_for_host("target");
        assert_eq!(alias(&config), Some("destination"));

        let without_resolver =
            JumpHostChain::new(vec![]).with_ssh_connection_config(config.clone());
        let resolver = SshConnectionConfigResolver::fixed(config.clone())
            .with_cli_host_key_alias(Some("other".to_string()));
        assert_eq!(alias(&resolver.resolve_for_host("target")), Some("other"));
        let fixed = JumpHostChain::new(vec![])
            .with_ssh_connection_config(config)
            .with_ssh_connection_config_resolver(resolver);
        for chain in [without_resolver, fixed] {
            let hop = chain.connection_config_for_jump_host("bastion", None);
            assert_eq!(alias(&hop), None);
            assert_eq!(hop.original_host.as_deref(), Some("bastion"));
            assert!(matches!(
                &hop.proxy_mode,
                Some(ProxyMode::Command(proxy)) if proxy.original_host == "bastion"
            ));
            let destination = chain.destination_connection_config();
            assert_eq!(alias(&destination), Some("destination"));
            assert_eq!(destination.original_host.as_deref(), Some("target"));
        }
    }

    /// A hop's own `Host` block sets its connect timeout: with `ConnectTimeout
    /// 1` on the bastion and no command-line flag, a bastion that never sends
    /// a banner fails in about a second, and the error names the hop.
    #[tokio::test]
    async fn jump_hop_uses_its_own_connect_timeout() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind silent bastion");
        let port = listener.local_addr().expect("bastion address").port();
        let holder = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let ssh_config = SshConfig::parse(&format!(
            "Host bastion\n    HostName 127.0.0.1\n    Port {port}\n    ConnectTimeout 1\n"
        ))
        .expect("valid ssh_config");
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(ssh_config));
        let password = Arc::new(Password::new("unused".to_string()).expect("password"));
        let chain = JumpHostChain::new(vec![JumpHost::new("bastion".to_string(), None, None)])
            .with_ssh_connection_config_resolver(resolver)
            .with_ssh_password(Some(password));

        let started = std::time::Instant::now();
        let error = chain
            .connect(
                "destination.invalid",
                22,
                "user",
                AuthMethod::with_password("unused"),
                None,
                Some(StrictHostKeyChecking::No),
                false,
                true,
            )
            .await
            .expect_err("a silent bastion must time out");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "took {:?}",
            started.elapsed()
        );
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("Failed to connect to first jump host: bastion"),
            "{rendered}"
        );
        match error.downcast_ref::<crate::ssh::tokio_client::Error>() {
            Some(crate::ssh::tokio_client::Error::ConnectionTimeout { seconds, stage, .. }) => {
                assert_eq!(*seconds, 1);
                assert_eq!(*stage, "banner exchange");
            }
            other => panic!("expected the hop's ConnectionTimeout, got {other:?}: {rendered}"),
        }
        holder.abort();
    }
}
