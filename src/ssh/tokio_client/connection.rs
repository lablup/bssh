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

//! SSH connection management and establishment.
//!
//! This module handles the low-level SSH connection establishment,
//! including address resolution, connection attempts, and initial handshake.

use anyhow::Context as _;
use russh::client::{Config, DisconnectReason, Handle, Handler};
use std::borrow::Cow;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;
use std::{fmt::Debug, io};

use super::address_family::AddressFamily;
use super::auth_policy::SshAuthenticationPolicy;
use super::authentication::{AuthMethod, ServerCheckMethod};
use super::channel_output::SignalTexts;
use super::host_certificate::CertificateVerdict;
use super::host_key_question::{NewKey, QuestionSlot, with_answers};
use super::host_verification::{Changed, CheckMode, HostKeyTrust, KeyCheck, Verdict};
use super::jump_host_key::{Contradiction, JumpHostKeyCheck};
use super::kex_diagnostics::{
    AskedCompression, KexDiagnostics, compression_name, kex_diagnostic_lines,
};
#[cfg(test)]
use super::known_hosts_file::Unreadable;
use super::known_hosts_file::{HostName, KnownHostsLookup, Purpose, look_up};
use super::login_wait::{ConnectionEnd, EndOnDrop, ShownBanners, connect_again_once};
use super::proxy_command::{
    ProxyCommandConfig, ProxyCommandProcess, ProxyMode, is_direct_proxy_jump, select_proxy_jump,
    spawn_proxy_command,
};
use super::rsa_size::MIN_RSA_BITS;
use super::session_end::SessionEnd;
use crate::forwarding::remote::RemoteForwardRegistry;
use crate::forwarding::{
    ForwardedConnections, ForwardingDirective, ForwardingPlan, ForwardingRuntime,
};
use crate::jump::JumpHost;
use crate::jump::parser::parse_jump_hosts_with_key;
use crate::node::Node;
use crate::ssh::known_hosts::{StrictHostKeyChecking, check_configured_file, configured_files};
use crate::ssh::ssh_config::{
    DestinationHostKeyOptions, Hop, HostToEvaluate, IdentityAgent, IpQosPolicy, IpQosValue,
    RekeyLimit, SshHostConfig, system_message,
};
use crate::ssh::tokens::last_jump_host;
use crate::ssh::{CliTtyMode, SessionPolicy, SessionPurpose, SshConfig};

/// `ExitOnForwardFailure` of a jump host if it is not set, as for `ssh -W`, with
/// which OpenSSH connects one.
const JUMP_HOST_EXITS_ON_FORWARD_FAILURE: bool = true;

/// The address of a host that is not connected to directly, but through
/// `ProxyCommand` or another host. Only its port counts.
pub(crate) fn unknown_address(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port)
}

/// Default keepalive interval in seconds.
///
/// This is intentionally below common 60-second idle reapers so the client
/// sends traffic before the remote side or an intermediate gateway decides the
/// session is idle.
pub const DEFAULT_KEEPALIVE_INTERVAL: u64 = 30;

/// Default maximum keepalive attempts before considering connection dead.
/// With the default interval and max, connection failure is detected within
/// about 120s: three unanswered probes plus the next timer tick that observes
/// they were missed.
pub const DEFAULT_KEEPALIVE_MAX: usize = 3;

/// Connect timeout in seconds used when neither `--connect-timeout` nor an
/// ssh_config `ConnectTimeout` applies. It bounds the carrier connect and the
/// SSH banner and key exchange, never authentication; see
/// [`SshConnectionConfig::effective_connect_timeout`].
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 30;

/// SSH connection configuration for keepalive and timeout settings.
///
/// This struct provides a centralized way to configure SSH connection
/// parameters, particularly for keepalive functionality which prevents
/// idle connections from being terminated by firewalls or NAT devices.
///
/// # Example
///
/// ```no_run
/// use bssh::ssh::tokio_client::SshConnectionConfig;
///
/// // Use defaults (30s interval, 3 max attempts)
/// let config = SshConnectionConfig::default();
///
/// // Custom configuration
/// let config = SshConnectionConfig::new()
///     .with_keepalive_interval(Some(15))
///     .with_keepalive_max(5);
///
/// // Disable keepalive
/// let config = SshConnectionConfig::new()
///     .with_keepalive_interval(None);
/// ```
#[derive(Debug, Clone)]
pub struct SshConnectionConfig {
    /// Interval in seconds between keepalive packets.
    /// None disables keepalive.
    /// Default: 30 seconds
    pub keepalive_interval: Option<u64>,

    /// Maximum number of keepalive packets to send without response
    /// before considering the connection dead.
    /// Default: 3
    pub keepalive_max: usize,

    /// `ConnectTimeout` in seconds for this destination, from ssh_config
    /// (`-o ConnectTimeout=N` included) or a command-line override applied
    /// with [`with_connect_timeout_override`](Self::with_connect_timeout_override).
    /// `None` means unset (the 30-second default applies) and `Some(0)`
    /// disables the bound, as in OpenSSH.
    pub connect_timeout: Option<u64>,

    /// Whether the ssh_config `Compression` directive resolved to `yes`.
    ///
    /// `false` (the default) matches `Compression no`/unset and advertises
    /// only `none` compression to the server. `true` matches `Compression
    /// yes` and advertises eager `zlib` ahead of `none`. See
    /// [`to_russh_config`](Self::to_russh_config) for why `zlib@openssh.com`
    /// is never advertised regardless of this flag.
    pub compression: bool,

    /// `RequiredRSASize`: the smallest RSA key in bits for the host and the user.
    /// Less than [`MIN_RSA_BITS`](super::MIN_RSA_BITS), the default, has no effect.
    pub required_rsa_size: u32,

    /// Which IP address family the connection may use.
    ///
    /// [`AddressFamily::Any`] (the default) tries every resolved address in
    /// resolver order, which is the historical behavior. The forced variants
    /// come from `-4`/`-6` or the ssh_config `AddressFamily` keyword and are
    /// applied in [`Client::connect_with_ssh_config`]; see `ARCHITECTURE.md`
    /// ("Address Family Preference") for the scope of that constraint.
    pub address_family: AddressFamily,

    /// Number of complete connection rounds. Each round resolves DNS again,
    /// filters the result by `AddressFamily`, and tries every candidate.
    pub connection_attempts: usize,

    /// Whether kernel TCP keepalive is enabled on a connected direct socket.
    /// This is independent from SSH protocol keepalives.
    pub tcp_keep_alive: bool,

    /// Optional local address selected by ssh_config `BindAddress`.
    pub bind_address: Option<String>,

    /// Optional local interface selected by ssh_config `BindInterface`.
    pub bind_interface: Option<String>,

    /// Optional explicit socket path or `$ENVIRONMENT_VARIABLE` selected by
    /// `ForwardAgent`. `None` forwards the agent of `IdentityAgent`.
    pub forward_agent_socket_path: Option<String>,

    /// Suppress authentication banners, as requested by `-q` or
    /// `LogLevel QUIET`.
    pub suppress_auth_banner: bool,

    /// Hide messages that are no errors, as requested by `-q` or `LogLevel QUIET`,
    /// `FATAL` or `ERROR`.
    pub hides_info: bool,

    /// What to say about the key exchange.
    pub emit_kex_diagnostics: KexDiagnostics,

    /// Interactive and bulk socket traffic classes selected by `IPQoS`.
    pub ip_qos: IpQosPolicy,

    /// Which side of the `IPQoS` policy applies to this connection.
    pub session_purpose: SessionPurpose,

    /// How the host key is checked: the command-line flag, else
    /// `StrictHostKeyChecking` of this host, else `accept-new`. A jump host has
    /// its own value.
    pub strict_host_key_checking: StrictHostKeyChecking,

    /// Raw `UserKnownHostsFile` values selected for this host.
    ///
    /// They stay unexpanded until the connection target supplies `%h`, `%p`,
    /// and `%r` values to host-key verification.
    pub user_known_hosts_files: Option<Vec<String>>,

    /// Raw `GlobalKnownHostsFile` values selected for this host.
    pub global_known_hosts_files: Option<Vec<String>>,

    /// Explicit known-hosts identity selected by `HostKeyAlias`.
    pub host_key_alias: Option<String>,
    /// Original destination spelling used by `%n` path expansion.
    pub original_host: Option<String>,
    /// Hash host patterns when writing known_hosts.
    pub hash_known_hosts: bool,
    /// Verify the resolved peer address as an additional known-host identity.
    pub check_host_ip: bool,
    /// Optional external known-host lookup command.
    pub known_hosts_command: Option<String>,
    /// Effective VerifyHostKeyDNS policy (yes, ask, or no).
    pub verify_host_key_dns: String,
    /// Effective UpdateHostKeys policy (yes, ask, or no).
    pub update_host_keys: String,
    /// Effective proxy selection for this target.
    pub proxy_mode: Option<ProxyMode>,
    /// The private key for the jump host in `proxy_mode`, if the configuration
    /// file of bssh gives one.
    pub proxy_jump_key: Option<String>,
    /// For a jump host, the name of the one before it, for `%j` and `%C`.
    pub previous_jump_host: Option<String>,
    pub cipher_preferences: Option<Vec<russh::cipher::Name>>,
    pub mac_preferences: Option<Vec<russh::mac::Name>>,
    pub kex_preferences: Option<Vec<russh::kex::Name>>,
    pub host_key_preferences: Option<Vec<ssh_key::Algorithm>>,
    /// Certificate host-key algorithms from `HostKeyAlgorithms`; `None`
    /// advertises the certificate form of every default plain algorithm.
    pub host_key_certificate_preferences: Option<Vec<ssh_key::Algorithm>>,
    /// Raw `CASignatureAlgorithms` policy (with modifiers) for host certificates.
    pub ca_signature_algorithms: Vec<String>,
    /// `RevokedHostKeys` file templates, each expanded like a known_hosts
    /// path. Empty means unset; a sole `none` or `/dev/null` disables it.
    pub revoked_host_keys: Vec<String>,
    /// Whether known-host key types may reorder the default or modified preference list.
    pub order_host_key_algorithms: bool,
    /// Public-key signature policy for the authentication follow-up.
    pub pubkey_accepted_algorithms: Option<Vec<String>>,
    // Authentication method, identity, certificate, and prompt policy for this host.
    pub auth_policy: SshAuthenticationPolicy,
    /// Forwarding directives resolved for this destination.
    pub forwarding_plan: ForwardingPlan,
    /// Effective byte/time policy for SSH transport key exchange.
    pub rekey_limit: RekeyLimit,
    /// For a jump host, host key settings that only the destination uses. A key
    /// that is new to the files of the jump host must not contradict them.
    pub destination_host_key_options: Option<DestinationHostKeyOptions>,

    /// How much a server may send on a channel before it is read, in bytes.
    pub(crate) receive_window: u32,

    /// The only server that may answer, for a connection that takes the place of an
    /// earlier one.
    pub(crate) same_server: Option<ServerIdentity>,

    /// Why the settings are not known. A connection with this fails.
    pub(crate) evaluation_error: Option<String>,
}

impl Default for SshConnectionConfig {
    fn default() -> Self {
        Self {
            keepalive_interval: Some(DEFAULT_KEEPALIVE_INTERVAL),
            keepalive_max: DEFAULT_KEEPALIVE_MAX,
            connect_timeout: None,
            compression: false,
            required_rsa_size: MIN_RSA_BITS,
            address_family: AddressFamily::Any,
            connection_attempts: 1,
            tcp_keep_alive: true,
            bind_address: None,
            bind_interface: None,
            forward_agent_socket_path: None,
            suppress_auth_banner: false,
            hides_info: false,
            emit_kex_diagnostics: KexDiagnostics::default(),
            ip_qos: IpQosPolicy::default(),
            session_purpose: SessionPurpose::Bulk,
            strict_host_key_checking: StrictHostKeyChecking::default(),
            user_known_hosts_files: None,
            global_known_hosts_files: None,
            host_key_alias: None,
            original_host: None,
            hash_known_hosts: false,
            check_host_ip: false,
            known_hosts_command: None,
            verify_host_key_dns: "no".to_string(),
            update_host_keys: "no".to_string(),
            proxy_mode: None,
            proxy_jump_key: None,
            previous_jump_host: None,
            cipher_preferences: None,
            mac_preferences: None,
            kex_preferences: None,
            host_key_preferences: None,
            host_key_certificate_preferences: None,
            ca_signature_algorithms: Vec::new(),
            revoked_host_keys: Vec::new(),
            order_host_key_algorithms: true,
            pubkey_accepted_algorithms: None,
            auth_policy: SshAuthenticationPolicy::default(),
            forwarding_plan: ForwardingPlan::default(),
            rekey_limit: RekeyLimit::default(),
            destination_host_key_options: None,
            receive_window: 2 * 1024 * 1024,
            same_server: None,
            evaluation_error: None,
        }
    }
}

/// Resolves SSH connection settings for a concrete target host.
///
/// The dispatcher builds this once from the CLI flags, YAML defaults, and the
/// parsed ssh_config. Per-node execution then calls
/// [`resolve_for_host`](Self::resolve_for_host) at the last responsible moment
/// so `Host <name>` blocks apply to the actual destination instead of a
/// once-per-dispatch fallback. A `JumpHostChain` resolves its jump hosts in the
/// same way, but most `-o` options of the command line mean the destination and
/// are left out.
#[derive(Debug, Clone, Default)]
pub struct SshConnectionConfigResolver {
    fixed_config: Option<SshConnectionConfig>,
    ssh_config: Option<SshConfig>,
    cli_keepalive_interval: Option<u64>,
    cli_keepalive_max: Option<usize>,
    yaml_keepalive_interval: Option<u64>,
    yaml_keepalive_max: Option<usize>,
    cli_address_family: Option<AddressFamily>,
    cli_quiet: bool,
    cli_compression: bool,
    cli_host_key_alias: Option<String>,
    cli_strict_host_key_checking: Option<StrictHostKeyChecking>,
    cli_proxy_jump: Option<String>,
    cli_identity_files: Vec<PathBuf>,
    cli_identity_positions: Vec<usize>,
    cli_local_forwards: Vec<String>,
    cli_remote_forwards: Vec<String>,
    cli_dynamic_forwards: Vec<String>,
    cli_forwarding_order: Vec<ForwardingDirective>,
    stdio_forward: bool,
}

impl SshConnectionConfigResolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Use `config`, which describes the destination, for every host. Jump hosts
    /// use it without its `HostKeyAlias`.
    pub fn fixed(config: SshConnectionConfig) -> Self {
        Self {
            fixed_config: Some(config),
            ..Self::default()
        }
    }

    /// Resolve the name of a node selected by ssh_config `HostName`.
    ///
    /// Callers that do not open an SSH connection can use this alongside
    /// [`Self::resolve_for_node`] while preserving the original alias for
    /// per-host option matching.
    pub fn effective_hostname(&self, node: &Node) -> String {
        self.ssh_config.as_ref().map_or_else(
            || node.config_host().to_string(),
            |config| config.get_effective_hostname_of_node(node),
        )
    }

    #[must_use]
    pub fn with_ssh_config(mut self, ssh_config: Option<SshConfig>) -> Self {
        self.ssh_config = ssh_config;
        self
    }

    #[must_use]
    pub fn with_cli_identity_files(mut self, identity_files: Vec<PathBuf>) -> Self {
        self.cli_identity_files = identity_files;
        self
    }

    /// For each file, how many `IdentityFile` options of the command line are before it.
    #[must_use]
    pub fn with_cli_identity_positions(mut self, positions: Vec<usize>) -> Self {
        self.cli_identity_positions = positions;
        self
    }

    #[must_use]
    pub fn with_cli_keepalive_interval(mut self, interval: Option<u64>) -> Self {
        self.cli_keepalive_interval = interval;
        self
    }

    #[must_use]
    pub fn with_cli_keepalive_max(mut self, max: Option<usize>) -> Self {
        self.cli_keepalive_max = max;
        self
    }

    #[must_use]
    pub fn with_yaml_keepalive_interval(mut self, interval: Option<u64>) -> Self {
        self.yaml_keepalive_interval = interval;
        self
    }

    #[must_use]
    pub fn with_yaml_keepalive_max(mut self, max: Option<usize>) -> Self {
        self.yaml_keepalive_max = max;
        self
    }

    #[must_use]
    pub fn with_cli_address_family(mut self, family: Option<AddressFamily>) -> Self {
        if let (Some(config), Some(family)) = (self.fixed_config.as_mut(), family) {
            config.address_family = family;
            return self;
        }
        self.cli_address_family = family;
        self
    }

    /// Apply the command-line quiet policy to every resolved destination.
    #[must_use]
    pub fn with_cli_quiet(mut self, quiet: bool) -> Self {
        if let Some(config) = self.fixed_config.as_mut() {
            config.suppress_auth_banner = quiet;
            config.hides_info = quiet;
        }
        self.cli_quiet = quiet;
        self
    }

    /// Whether `-C` asked for compression, which `-o` can still have refused.
    #[must_use]
    pub fn with_cli_compression(mut self, asked: bool) -> Self {
        self.cli_compression = asked;
        self
    }

    /// Set the alias of the destination. Jump hosts do not use it.
    #[must_use]
    pub fn with_cli_host_key_alias(mut self, alias: Option<String>) -> Self {
        if let (Some(config), Some(_)) = (self.fixed_config.as_mut(), alias.as_ref()) {
            config.set_host_key_alias(alias);
            return self;
        }
        self.cli_host_key_alias = alias;
        self
    }

    /// Set the mode of `--strict-host-key-checking`, which wins over ssh_config
    /// and `-o` for every host.
    #[must_use]
    pub fn with_cli_strict_host_key_checking(
        mut self,
        mode: Option<StrictHostKeyChecking>,
    ) -> Self {
        if let (Some(config), Some(mode)) = (self.fixed_config.as_mut(), mode) {
            config.strict_host_key_checking = mode;
        }
        self.cli_strict_host_key_checking = mode;
        self
    }

    #[must_use]
    pub fn with_cli_proxy_jump(mut self, jump: Option<String>) -> Self {
        if let Some(config) = self.fixed_config.as_mut() {
            config.proxy_mode = jump.as_deref().map(proxy_jump_mode);
            return self;
        }
        self.cli_proxy_jump = jump;
        self
    }

    #[must_use]
    pub fn with_cli_forwarding_order(mut self, order: Vec<ForwardingDirective>) -> Self {
        self.cli_forwarding_order = order;
        self
    }

    #[must_use]
    pub fn with_cli_forwardings(
        mut self,
        local: Vec<String>,
        remote: Vec<String>,
        dynamic: Vec<String>,
    ) -> Self {
        self.cli_local_forwards = local;
        self.cli_remote_forwards = remote;
        self.cli_dynamic_forwards = dynamic;
        self
    }

    /// Apply OpenSSH's `-W` defaults after all explicit ssh_config values
    /// have been resolved. Explicit `ClearAllForwardings=no` and
    /// `ExitOnForwardFailure=no` therefore keep their documented precedence.
    #[must_use]
    pub fn with_stdio_forward(mut self, enabled: bool) -> Self {
        self.stdio_forward = enabled;
        self
    }

    /// Resolve the settings of a destination whose user is not known.
    pub fn resolve_for_host(&self, hostname: &str) -> SshConnectionConfig {
        self.resolve_for_destination(hostname, None, None)
    }

    /// Resolve the settings of a node, by the name, user and port it was given. Its
    /// own [jump host](Node::jump_host) is used if nothing else selects a proxy.
    pub fn resolve_for_node(&self, node: &Node) -> SshConnectionConfig {
        let mut config = self.resolve_for_destination(
            node.config_host(),
            node.config_user(),
            node.config_port(),
        );
        if config.proxy_mode.is_none()
            && let Some(jump_host) = node.jump_host()
        {
            config.proxy_mode = Some(proxy_jump_mode(&jump_host.hosts));
            config.proxy_jump_key.clone_from(&jump_host.ssh_key);
        }
        config.auth_policy.shown_host = node.shared_address();
        config
    }

    fn resolve_for_destination(
        &self,
        hostname: &str,
        user: Option<&str>,
        port: Option<u16>,
    ) -> SshConnectionConfig {
        if let Some(config) = &self.fixed_config {
            let mut config = config.clone();
            config
                .original_host
                .get_or_insert_with(|| hostname.to_string());
            return config;
        }

        let host_config = self
            .ssh_config
            .as_ref()
            .map(|config| config.find_destination_config(hostname, user, port));
        self.resolve(hostname, host_config, self.cli_host_key_alias.clone())
    }

    /// The settings of a jump host, and the address, user and port to connect to.
    ///
    /// As in OpenSSH, the user and port of the jump specification select the
    /// blocks, and the options of the command line mean the destination. The man
    /// page lists the ones that are used here too, under `-J`. Without an
    /// ssh_config, the specification is returned unchanged.
    pub(crate) fn resolve_hop(&self, hop: &Hop) -> (SshConnectionConfig, JumpHost) {
        let (host_config, endpoint) = self
            .ssh_config
            .as_ref()
            .map(|config| config.resolve_hop(hop))
            .unzip();
        // The first one follows its own `ProxyJump`.
        let previous = hop
            .previous
            .as_ref()
            .map(|hop| hop.host.clone())
            .or_else(|| {
                let specification = host_config.as_ref()?.proxy_jump.as_deref()?;
                last_jump_host(specification).ok()
            });
        let hop = &hop.jump_host;
        let mut settings = match &self.fixed_config {
            Some(config) => config.clone().into_jump_host_config(&hop.host),
            None => {
                let has_mode = self.cli_strict_host_key_checking.is_some()
                    || host_config
                        .as_ref()
                        .is_some_and(|config| config.strict_host_key_checking.is_some());
                let exits_on_failure = host_config
                    .as_ref()
                    .and_then(|config| config.exit_on_forward_failure);
                // The jumps of `-J` and YAML mean the destination.
                let proxy_command = host_config
                    .as_ref()
                    .and_then(|config| proxy_command_mode(&hop.host, config, None));
                let mut settings = self.resolve(&hop.host, host_config, None);
                settings.forwarding_plan.exit_on_failure =
                    exits_on_failure.unwrap_or(JUMP_HOST_EXITS_ON_FORWARD_FAILURE);
                settings.proxy_mode = proxy_command;
                settings.destination_host_key_options = self.ssh_config.as_ref().map(|config| {
                    let mut options = config.destination_host_key_options(&hop.host);
                    options.jump_host_has_default_mode = !has_mode;
                    options
                });
                settings
            }
        };
        settings.previous_jump_host = previous;
        (settings, endpoint.unwrap_or_else(|| hop.clone()))
    }

    /// Combine the ssh_config settings of a host with the other sources.
    fn resolve(
        &self,
        hostname: &str,
        host_config: Option<SshHostConfig>,
        cli_host_key_alias: Option<String>,
    ) -> SshConnectionConfig {
        let evaluation_error = host_config
            .as_ref()
            .and_then(|config| config.evaluation_error.clone());
        let keepalive_interval = self
            .cli_keepalive_interval
            .or_else(|| {
                host_config
                    .as_ref()
                    .and_then(|config| config.server_alive_interval)
                    .map(u64::from)
            })
            .or(self.yaml_keepalive_interval)
            .unwrap_or(DEFAULT_KEEPALIVE_INTERVAL);

        let keepalive_max = self
            .cli_keepalive_max
            .or_else(|| {
                host_config
                    .as_ref()
                    .and_then(|config| config.server_alive_count_max)
                    .map(|v| v as usize)
            })
            .or(self.yaml_keepalive_max)
            .unwrap_or(DEFAULT_KEEPALIVE_MAX);

        let compression = host_config
            .as_ref()
            .and_then(|config| config.compression)
            .unwrap_or(false);

        let required_rsa_size = host_config
            .as_ref()
            .and_then(|config| config.required_rsa_size)
            .unwrap_or(MIN_RSA_BITS);

        let config_address_family = host_config
            .as_ref()
            .and_then(|config| config.address_family.as_deref());
        let address_family = self
            .cli_address_family
            .unwrap_or_else(|| AddressFamily::resolve(false, false, config_address_family));

        let connection_attempts = host_config
            .as_ref()
            .and_then(|config| config.connection_attempts)
            .unwrap_or(1) as usize;
        let connect_timeout = host_config
            .as_ref()
            .and_then(|config| config.connect_timeout)
            .map(u64::from);
        let tcp_keep_alive = host_config
            .as_ref()
            .and_then(|config| config.tcp_keep_alive)
            .unwrap_or(true);
        let bind_address = host_config
            .as_ref()
            .and_then(|config| config.bind_address.clone());
        let bind_interface = host_config
            .as_ref()
            .and_then(|config| config.bind_interface.clone());
        let forward_agent_socket_path = host_config
            .as_ref()
            .and_then(|config| config.forward_agent_socket_path.clone());
        let suppress_auth_banner = self.cli_quiet
            || host_config
                .as_ref()
                .and_then(|config| config.log_level.as_deref())
                .is_some_and(|level| level.eq_ignore_ascii_case("quiet"));
        let hides_info =
            self.cli_quiet || host_config.as_ref().is_some_and(SshHostConfig::hides_info);
        let kex_lines = !self.cli_quiet
            && host_config
                .as_ref()
                .and_then(|config| config.log_level.as_deref())
                .is_some_and(|level| {
                    matches!(
                        level.to_ascii_lowercase().as_str(),
                        "debug" | "debug1" | "debug2" | "debug3"
                    )
                });
        let emit_kex_diagnostics = KexDiagnostics {
            lines: kex_lines,
            compression: AskedCompression::new(compression, self.cli_compression),
        };
        let ip_qos = host_config
            .as_ref()
            .and_then(|config| config.ipqos)
            .unwrap_or_default();
        let strict_host_key_checking = self.cli_strict_host_key_checking.unwrap_or_else(|| {
            host_config
                .as_ref()
                .and_then(|config| config.strict_host_key_checking.as_deref())
                .map_or_else(StrictHostKeyChecking::default, |value| {
                    // The parser accepts no other values.
                    StrictHostKeyChecking::from_config_value(value)
                        .unwrap_or(StrictHostKeyChecking::Yes)
                })
        });
        let user_known_hosts_files = host_config
            .as_ref()
            .and_then(|config| config.user_known_hosts_file.clone());
        let global_known_hosts_files = host_config
            .as_ref()
            .and_then(|config| config.global_known_hosts_file.clone());
        let host_key_alias = cli_host_key_alias.or_else(|| {
            host_config
                .as_ref()
                .and_then(|config| config.host_key_alias.clone())
        });
        let hash_known_hosts = host_config
            .as_ref()
            .and_then(|config| config.hash_known_hosts)
            .unwrap_or(false);
        let check_host_ip = host_config
            .as_ref()
            .and_then(|config| config.check_host_ip)
            .unwrap_or(false);
        let known_hosts_command = host_config
            .as_ref()
            .and_then(|config| config.known_hosts_command.clone());
        let verify_host_key_dns = host_config
            .as_ref()
            .and_then(|config| config.verify_host_key_dns.clone())
            .unwrap_or_else(|| "no".to_string());
        let update_host_keys = host_config
            .as_ref()
            .and_then(|config| config.update_host_keys.clone())
            .unwrap_or_else(|| "no".to_string());
        let proxy_mode =
            self.resolve_proxy_mode(hostname, host_config.as_ref(), host_key_alias.clone());
        let cipher_preferences = host_config
            .as_ref()
            .and_then(|config| config.resolved_ciphers.clone());
        let mac_preferences = host_config
            .as_ref()
            .and_then(|config| config.resolved_macs.clone());
        let kex_preferences = host_config
            .as_ref()
            .and_then(|config| config.resolved_kex_algorithms.clone());
        let host_key_preferences = host_config
            .as_ref()
            .and_then(|config| config.resolved_host_key_algorithms.clone());
        let host_key_certificate_preferences = host_config
            .as_ref()
            .and_then(|config| config.resolved_host_key_certificates.clone());
        let ca_signature_algorithms = host_config
            .as_ref()
            .map(|config| config.ca_signature_algorithms.clone())
            .unwrap_or_default();
        let revoked_host_keys = host_config
            .as_ref()
            .map(|config| config.revoked_host_keys.clone())
            .unwrap_or_default();
        let order_host_key_algorithms = host_config.as_ref().is_none_or(|config| {
            config.host_key_algorithms.is_empty()
                || config.host_key_algorithms[0].starts_with('+')
                || config.host_key_algorithms[0].starts_with('-')
        });

        let pubkey_accepted_algorithms = host_config
            .as_ref()
            .and_then(|config| config.resolved_pubkey_accepted_algorithms.clone());
        let mut auth_policy = host_config
            .as_ref()
            .map(|config| {
                let preferred_authentications = if config.preferred_authentications.is_empty() {
                    SshAuthenticationPolicy::default().preferred_authentications
                } else {
                    config.preferred_authentications.clone()
                };
                let is_none = |path: &PathBuf| path.as_os_str().eq_ignore_ascii_case("none");
                let count = config
                    .passed_on_identity_files
                    .min(config.identity_files.len());
                let (passed_on, own) = config.identity_files.split_at(count);
                let identity_file_none = own.iter().any(is_none);
                let passed_on_identity_files =
                    passed_on.iter().filter(|path| !is_none(path)).count();
                let identity_files = config
                    .identity_files
                    .iter()
                    .filter(|path| !is_none(path))
                    .cloned()
                    .collect();
                SshAuthenticationPolicy {
                    cli_identity_files: Vec::new(),
                    cli_identity_positions: Vec::new(),
                    identity_files,
                    identity_file_none,
                    certificate_files: config.certificate_files.clone(),
                    identities_only: config.identities_only.unwrap_or(false),
                    preferred_authentications,
                    pubkey_authentication: config.pubkey_authentication.unwrap_or(true),
                    password_authentication: config.password_authentication.unwrap_or(true),
                    kbd_interactive_authentication: config
                        .keyboard_interactive_authentication
                        .unwrap_or(true),
                    number_of_password_prompts: config.number_of_password_prompts.unwrap_or(3),
                    batch_mode: config.batch_mode.unwrap_or(false),
                    pubkey_accepted_algorithms: config
                        .resolved_pubkey_accepted_algorithms
                        .clone()
                        .or_else(|| SshAuthenticationPolicy::default().pubkey_accepted_algorithms),
                    security_key_provider: config.security_key_provider.clone(),
                    add_keys_to_agent: config.add_keys_to_agent.unwrap_or_default(),
                    identity_agent: config
                        .identity_agent
                        .as_deref()
                        .map(IdentityAgent::from_value)
                        .unwrap_or_default(),
                    passed_on_identity_files,
                    #[cfg(target_os = "macos")]
                    use_keychain: config.use_keychain.unwrap_or(false),
                    host_key_alias: None,
                    shown_host: None,
                }
            })
            .unwrap_or_default();
        auth_policy.host_key_alias.clone_from(&host_key_alias);
        auth_policy
            .cli_identity_files
            .clone_from(&self.cli_identity_files);
        auth_policy
            .cli_identity_positions
            .clone_from(&self.cli_identity_positions);
        let mut local_forwards = Vec::new();
        let mut remote_forwards = Vec::new();
        for directive in self.cli_forwardings() {
            // `evaluate_hosts` has reported an error.
            let directive =
                expand_forwarding(&directive, host_config.as_ref()).unwrap_or(directive);
            match directive {
                ForwardingDirective::Remote(_) => remote_forwards.push(directive),
                _ => local_forwards.push(directive),
            }
        }
        if let Some(config) = host_config.as_ref() {
            if config.forwarding_directives.is_empty() {
                local_forwards.extend(
                    config
                        .local_forward
                        .iter()
                        .cloned()
                        .map(ForwardingDirective::Local),
                );
                local_forwards.extend(
                    config
                        .dynamic_forward
                        .iter()
                        .cloned()
                        .map(ForwardingDirective::Dynamic),
                );
                remote_forwards.extend(
                    config
                        .remote_forward
                        .iter()
                        .cloned()
                        .map(ForwardingDirective::Remote),
                );
            } else {
                for directive in &config.forwarding_directives {
                    match directive {
                        ForwardingDirective::Remote(_) => remote_forwards.push(directive.clone()),
                        _ => local_forwards.push(directive.clone()),
                    }
                }
            }
        }
        local_forwards.extend(remote_forwards);
        let forwarding_plan = ForwardingPlan {
            directives: local_forwards,
            clear_all: host_config
                .as_ref()
                .and_then(|config| config.clear_all_forwardings)
                .unwrap_or(self.stdio_forward),
            exit_on_failure: host_config
                .as_ref()
                .and_then(|config| config.exit_on_forward_failure)
                .unwrap_or(self.stdio_forward),
            address_family,
            permit_remote_open: host_config
                .as_ref()
                .map(|config| config.permit_remote_open.clone())
                .unwrap_or_default(),
        };
        let rekey_limit = host_config
            .as_ref()
            .and_then(|config| config.rekey_limit)
            .unwrap_or_default();
        let connection_config = SshConnectionConfig {
            same_server: None,
            evaluation_error,
            ..SshConnectionConfig::new()
        };
        connection_config
            .with_keepalive_interval(if keepalive_interval == 0 {
                None
            } else {
                Some(keepalive_interval)
            })
            .with_keepalive_max(keepalive_max)
            .with_connect_timeout(connect_timeout)
            .with_compression(compression)
            .with_required_rsa_size(required_rsa_size)
            .with_address_family(address_family)
            .with_connection_attempts(connection_attempts)
            .with_tcp_keep_alive(tcp_keep_alive)
            .with_source_binding(bind_address, bind_interface)
            .with_forward_agent_socket_path(forward_agent_socket_path)
            .with_suppress_auth_banner(suppress_auth_banner)
            .with_hidden_info(hides_info)
            .with_kex_diagnostics(emit_kex_diagnostics)
            .with_ip_qos(ip_qos)
            .with_strict_host_key_checking(strict_host_key_checking)
            .with_known_hosts_files(user_known_hosts_files, global_known_hosts_files)
            .with_host_key_alias(host_key_alias)
            .with_original_host(hostname)
            .with_known_host_policy(
                hash_known_hosts,
                check_host_ip,
                known_hosts_command,
                verify_host_key_dns,
                update_host_keys,
            )
            .with_proxy_mode(proxy_mode)
            .with_algorithm_preferences(
                cipher_preferences,
                mac_preferences,
                kex_preferences,
                host_key_preferences,
            )
            .with_known_host_algorithm_ordering(order_host_key_algorithms)
            .with_host_certificate_policy(
                host_key_certificate_preferences,
                ca_signature_algorithms,
                revoked_host_keys,
            )
            .with_pubkey_accepted_algorithms(pubkey_accepted_algorithms)
            .with_auth_policy(auth_policy)
            .with_forwarding_plan(forwarding_plan)
            .with_rekey_limit(rekey_limit)
    }

    /// The policy for `node` where the options that choose a session do not
    /// count: for the shells of `bssh interactive`, and for `-W`, which has
    /// none. `connection` has the settings of the node from this resolver.
    pub fn policy_without_session_options(
        &self,
        node: &Node,
        connection: &SshConnectionConfig,
    ) -> anyhow::Result<SessionPolicy> {
        let mut config = self
            .ssh_config
            .as_ref()
            .map(|config| config.find_node_config(node))
            .unwrap_or_default();
        config.remote_command = None;
        config.session_type = None;
        config.stdin_null = None;
        config.request_tty = None;
        SessionPolicy::resolve_with_jump_spec(
            &config,
            node,
            None,
            CliTtyMode::Default,
            true,
            connection.jump_hosts_for_tokens(),
        )
    }

    /// Warn about unimplemented ssh_config options in effect for `nodes` and
    /// for every jump host on their paths, each looked up by its alias.
    pub fn warn_unsupported_options<'a>(&self, nodes: impl IntoIterator<Item = &'a Node>) {
        let Some(ssh_config) = self.ssh_config.as_ref() else {
            return;
        };
        for node in nodes {
            crate::ssh::ssh_config::warn_unsupported_options(&ssh_config.find_node_config(node));
            // An error is reported by the connection itself.
            let route = self
                .jump_hosts(node)
                .and_then(|jump_hosts| self.route(&jump_hosts));
            for hop in route.unwrap_or_default() {
                let (host_config, _) = ssh_config.resolve_hop(&hop);
                crate::ssh::ssh_config::warn_unsupported_options(&host_config);
            }
        }
    }

    /// The settings of all jump hosts on the way to a node.
    pub fn resolve_jump_hosts_for_node(
        &self,
        node: &Node,
    ) -> anyhow::Result<Vec<SshConnectionConfig>> {
        let route = self.route(&self.jump_hosts(node)?)?;
        Ok(route.iter().map(|hop| self.resolve_hop(hop).0).collect())
    }

    /// The jump hosts that the command line, ssh_config or YAML names for a node.
    fn jump_hosts(&self, node: &Node) -> anyhow::Result<Vec<JumpHost>> {
        // A `ProxyCommand` is not a login of bssh.
        self.resolve_for_node(node).jump_hosts(None)
    }

    /// The whole way through `jump_hosts`, with the ones that ssh_config puts
    /// before the first of them.
    pub(crate) fn route(&self, jump_hosts: &[JumpHost]) -> anyhow::Result<Vec<Hop>> {
        match &self.ssh_config {
            Some(config) => config.route(jump_hosts),
            None => Ok(Hop::list(jump_hosts)),
        }
    }

    /// Evaluate the ssh_config of `nodes` and of their jump hosts. Everything that
    /// can fail does so here, before the first connection.
    pub async fn evaluate_hosts(&self, nodes: &[Node]) -> anyhow::Result<()> {
        let Some(ssh_config) = self.ssh_config.as_ref() else {
            return Ok(());
        };
        let destinations = nodes.iter().map(HostToEvaluate::destination).collect();
        ssh_config.evaluate_hosts(destinations).await?;
        let forwardings = self.cli_forwardings();
        if !forwardings.is_empty() {
            for node in nodes {
                let config = ssh_config.find_node_config(node);
                for directive in &forwardings {
                    expand_forwarding(directive, Some(&config))?;
                }
            }
        }
        // Most destinations share their jump hosts.
        let mut chains = HashSet::new();
        let mut jump_hosts = Vec::new();
        for node in nodes {
            let hops = self.jump_hosts(node).with_context(|| {
                let host = crate::ssh::ssh_config::diagnostic::escape_field(node.config_host());
                format!("The jump hosts of '{host}' are not valid")
            })?;
            if !hops.is_empty() && chains.insert(hops.clone()) {
                jump_hosts.push(HostToEvaluate::JumpHosts(hops));
            }
        }
        ssh_config.evaluate_hosts(jump_hosts).await?;
        self.check_known_hosts_paths(nodes)
    }

    /// Check the paths of `UserKnownHostsFile`, `GlobalKnownHostsFile` and
    /// `RevokedHostKeys` of `nodes` and of their jump hosts.
    fn check_known_hosts_paths(&self, nodes: &[Node]) -> anyhow::Result<()> {
        // Most hosts have the same ones.
        let mut checked = HashSet::new();
        let mut check = |config: &SshConnectionConfig, host: &str| {
            for (option, path) in configured_files(config) {
                if checked.insert((option, path.clone())) {
                    // The values of the tokens do not matter.
                    check_configured_file((option, path), config, "", 0, "")
                        .with_context(|| format!("Cannot check the key of '{host}'"))?;
                }
            }
            anyhow::Ok(())
        };
        let mut chains = HashSet::new();
        for node in nodes {
            let config = self.resolve_for_node(node);
            check(&config, node.config_host())?;
            let jump_hosts = config.jump_hosts(None)?;
            if !jump_hosts.is_empty() && chains.insert(jump_hosts.clone()) {
                for hop in self.route(&jump_hosts)? {
                    check(&self.resolve_hop(&hop).0, &hop.jump_host.host)?;
                }
            }
        }
        Ok(())
    }

    /// The forwardings of the command line, in its order if that is known.
    fn cli_forwardings(&self) -> Vec<ForwardingDirective> {
        if !self.cli_forwarding_order.is_empty() {
            return self.cli_forwarding_order.clone();
        }
        let local = self.cli_local_forwards.iter().cloned();
        let dynamic = self.cli_dynamic_forwards.iter().cloned();
        let remote = self.cli_remote_forwards.iter().cloned();
        local
            .map(ForwardingDirective::Local)
            .chain(dynamic.map(ForwardingDirective::Dynamic))
            .chain(remote.map(ForwardingDirective::Remote))
            .collect()
    }

    fn resolve_proxy_mode(
        &self,
        hostname: &str,
        host_config: Option<&SshHostConfig>,
        host_key_alias: Option<String>,
    ) -> Option<ProxyMode> {
        let command =
            || host_config.and_then(|host| proxy_command_mode(hostname, host, host_key_alias));
        if let Some(jump) = self.cli_proxy_jump.as_deref() {
            // As in OpenSSH, `-J none` is only about jump hosts.
            let command = jump.eq_ignore_ascii_case("none").then(command);
            return command.flatten().or_else(|| Some(proxy_jump_mode(jump)));
        }

        if let Some(host_config) = host_config {
            if let Some(mode) = command() {
                return Some(mode);
            }
            if let Some(jump) = host_config.proxy_jump.as_deref() {
                return Some(proxy_jump_mode(jump));
            }
        }

        None
    }
}

/// The `ProxyCommand` of a host. An alias of the command line wins over the one
/// in its settings.
/// Replace the tokens in the socket paths of a forwarding of the command line.
fn expand_forwarding(
    directive: &ForwardingDirective,
    config: Option<&SshHostConfig>,
) -> anyhow::Result<ForwardingDirective> {
    match config.and_then(|config| config.tokens.as_ref()) {
        Some(tokens) => directive.with_expanded_paths(|value| tokens.expand(value)),
        None => Ok(directive.clone()),
    }
}

fn proxy_command_mode(
    hostname: &str,
    host_config: &SshHostConfig,
    host_key_alias: Option<String>,
) -> Option<ProxyMode> {
    let command = host_config.proxy_command.as_deref()?;
    if command.eq_ignore_ascii_case("none") {
        return Some(ProxyMode::Direct);
    }
    Some(ProxyMode::Command(
        ProxyCommandConfig::new(command, hostname)
            .with_host_key_alias(host_key_alias.or_else(|| host_config.host_key_alias.clone()))
            .with_fdpass(host_config.proxy_use_fdpass.unwrap_or(false)),
    ))
}

fn proxy_jump_mode(jump: &str) -> ProxyMode {
    if is_direct_proxy_jump(jump) {
        ProxyMode::Direct
    } else {
        ProxyMode::Jump(jump.to_string())
    }
}

fn is_retryable_proxy_carrier_error(error: &super::Error) -> bool {
    matches!(
        error,
        super::Error::ProxyCommandSpawn { .. } | super::Error::ProxyCommandFailed { .. }
    )
}

/// Compression preference advertised when ssh_config resolves `Compression
/// no` (or the directive is unset). This matches the current effective
/// behavior and the server-side fix in #215.
const NONE_ONLY_COMPRESSION: &[russh::compression::Name] = &[russh::compression::NONE];

/// Compression preference advertised when ssh_config resolves `Compression
/// yes`.
///
/// `zlib@openssh.com` begins after the login. The `zlib` of RFC 4253 begins
/// before it, so OpenSSH no longer has it, and it is not offered here either.
/// russh limits what one packet can expand to (`MAXIMUM_DECOMPRESSED_PACKET_LEN`,
/// 256 KiB).
const COMPRESSED_ORDER: &[russh::compression::Name] =
    &[russh::compression::ZLIB_LEGACY, russh::compression::NONE];

impl SshConnectionConfig {
    /// Create a new configuration with default values.
    pub fn new() -> Self {
        Self::default()
    }

    /// The jump hosts on the way to this host, with their keys. `requested` wins
    /// over `proxy_mode`. An empty list is a direct connection.
    pub(crate) fn jump_hosts(&self, requested: Option<&str>) -> anyhow::Result<Vec<JumpHost>> {
        let Some(hosts) = select_proxy_jump(requested, self.proxy_mode.as_ref()) else {
            return Ok(Vec::new());
        };
        // Callers may also request the hosts of `proxy_mode`.
        let is_own = matches!(&self.proxy_mode, Some(ProxyMode::Jump(own)) if own == hosts);
        let key = self.proxy_jump_key.clone().filter(|_| is_own);
        parse_jump_hosts_with_key(hosts, key)
            .with_context(|| format!("Failed to parse jump host specification: '{hosts}'"))
    }

    /// `%j`: the name of the last jump host before this host. An invalid
    /// specification is an error of the connection.
    pub(crate) fn last_jump_host(&self) -> String {
        if let Some(previous) = &self.previous_jump_host {
            return previous.clone();
        }
        match &self.proxy_mode {
            Some(ProxyMode::Jump(hosts)) => last_jump_host(hosts).unwrap_or_default(),
            Some(ProxyMode::Direct | ProxyMode::Command(_)) | None => String::new(),
        }
    }

    /// The jump hosts for `%j`, or an empty text if there are none. `None` says
    /// that nothing selects a proxy.
    pub fn jump_hosts_for_tokens(&self) -> Option<&str> {
        match self.proxy_mode.as_ref()? {
            ProxyMode::Jump(hosts) => Some(hosts),
            ProxyMode::Direct | ProxyMode::Command(_) => Some(""),
        }
    }

    /// Set how the host key is checked.
    #[must_use]
    pub fn with_strict_host_key_checking(mut self, mode: StrictHostKeyChecking) -> Self {
        self.strict_host_key_checking = mode;
        self
    }

    /// Attach the raw known-hosts path lists selected from ssh_config.
    #[must_use]
    pub fn with_known_hosts_files(
        mut self,
        user_files: Option<Vec<String>>,
        global_files: Option<Vec<String>>,
    ) -> Self {
        self.user_known_hosts_files = user_files;
        self.global_known_hosts_files = global_files;
        self
    }

    /// Set the explicit identity used for known-hosts lookup and recording.
    #[must_use]
    pub fn with_host_key_alias(mut self, alias: Option<String>) -> Self {
        self.host_key_alias = alias;
        self
    }

    /// Refuse a connection if the ssh_config of the host has an error.
    pub(crate) fn check_evaluation(&self) -> Result<(), super::Error> {
        match &self.evaluation_error {
            Some(error) => Err(super::Error::ConfigEvaluation(error.clone())),
            None => Ok(()),
        }
    }

    /// Use a configuration that describes the destination for the jump host
    /// `hostname`. Nothing in it may name the destination.
    #[must_use]
    pub(crate) fn into_jump_host_config(mut self, hostname: &str) -> Self {
        self.set_host_key_alias(None);
        self.same_server = None;
        self.forwarding_plan.exit_on_failure = JUMP_HOST_EXITS_ON_FORWARD_FAILURE;
        if let Some(ProxyMode::Command(proxy)) = self.proxy_mode.as_mut() {
            proxy.original_host = hostname.to_string();
        }
        self.with_original_host(hostname)
    }

    /// Set the alias in all places that use it: host keys, login questions and
    /// `ProxyCommand`.
    fn set_host_key_alias(&mut self, alias: Option<String>) {
        if let Some(ProxyMode::Command(proxy)) = self.proxy_mode.as_mut() {
            proxy.host_key_alias.clone_from(&alias);
        }
        self.auth_policy.host_key_alias.clone_from(&alias);
        self.host_key_alias = alias;
    }

    /// Preserve the destination spelling supplied by the caller for `%n`.
    #[must_use]
    pub fn with_original_host(mut self, hostname: impl Into<String>) -> Self {
        self.original_host = Some(hostname.into());
        self
    }

    #[must_use]
    pub fn with_known_host_policy(
        mut self,
        hash_known_hosts: bool,
        check_host_ip: bool,
        known_hosts_command: Option<String>,
        verify_host_key_dns: String,
        update_host_keys: String,
    ) -> Self {
        self.hash_known_hosts = hash_known_hosts;
        self.check_host_ip = check_host_ip;
        self.known_hosts_command = known_hosts_command;
        self.verify_host_key_dns = verify_host_key_dns;
        self.update_host_keys = update_host_keys;
        self
    }

    /// Set the keepalive interval in seconds.
    /// Pass None, or Some(0), to disable keepalive.
    #[must_use]
    pub fn with_keepalive_interval(mut self, interval: Option<u64>) -> Self {
        self.keepalive_interval = interval.filter(|seconds| *seconds > 0);
        self
    }

    /// See [`Self::hides_info`].
    #[must_use]
    pub fn with_hidden_info(mut self, hides_info: bool) -> Self {
        self.hides_info = hides_info;
        self
    }

    /// Set whether server authentication banners should be hidden.
    #[must_use]
    pub fn with_suppress_auth_banner(mut self, suppress: bool) -> Self {
        self.suppress_auth_banner = suppress;
        self
    }

    /// Set what to say about the key exchange.
    #[must_use]
    pub fn with_kex_diagnostics(mut self, diagnostics: KexDiagnostics) -> Self {
        self.emit_kex_diagnostics = diagnostics;
        self
    }

    /// Set the maximum number of keepalive attempts.
    #[must_use]
    pub fn with_keepalive_max(mut self, max: usize) -> Self {
        self.keepalive_max = max;
        self
    }

    /// Set the resolved ssh_config `ConnectTimeout` (seconds, `0` = no bound).
    #[must_use]
    pub fn with_connect_timeout(mut self, seconds: Option<u64>) -> Self {
        self.connect_timeout = seconds;
        self
    }

    /// Apply a command-line connect timeout (`--connect-timeout`, pdsh `-t`)
    /// on top of the ssh_config value. `None` keeps the ssh_config value.
    #[must_use]
    pub fn with_connect_timeout_override(mut self, cli_override: Option<u64>) -> Self {
        if cli_override.is_some() {
            self.connect_timeout = cli_override;
        }
        self
    }

    /// The bound for the carrier connect and the SSH banner and key exchange.
    ///
    /// Precedence: `cli_override`, then [`connect_timeout`](Self::connect_timeout)
    /// (ssh_config, including `-o ConnectTimeout=N`), then
    /// [`DEFAULT_CONNECT_TIMEOUT_SECS`]. A value of `0` returns `None`, which
    /// means no bssh-side timeout, matching OpenSSH's `ConnectTimeout 0`.
    pub fn effective_connect_timeout(&self, cli_override: Option<u64>) -> Option<Duration> {
        match cli_override.or(self.connect_timeout) {
            Some(0) => None,
            Some(seconds) => Some(Duration::from_secs(seconds)),
            None => Some(Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS)),
        }
    }

    /// Set whether SSH transport compression should be advertised, mirroring
    /// the ssh_config `Compression` directive (`yes` -> `true`, `no`/unset ->
    /// `false`).
    #[must_use]
    pub fn with_compression(mut self, enabled: bool) -> Self {
        self.compression = enabled;
        self
    }

    /// Accept no RSA key with fewer bits, neither from the host nor of the user.
    #[must_use]
    pub fn with_required_rsa_size(mut self, bits: u32) -> Self {
        self.required_rsa_size = bits;
        self
    }

    /// Constrain the connection to a single IP address family, mirroring
    /// OpenSSH's `-4` / `-6` flags and the ssh_config `AddressFamily` keyword.
    #[must_use]
    pub fn with_address_family(mut self, family: AddressFamily) -> Self {
        self.address_family = family;
        self
    }

    /// Set the number of DNS-resolution and TCP connection rounds.
    #[must_use]
    pub fn with_connection_attempts(mut self, attempts: usize) -> Self {
        self.connection_attempts = attempts.max(1);
        self
    }

    /// Enable or disable kernel TCP keepalive independently of SSH keepalives.
    #[must_use]
    pub fn with_tcp_keep_alive(mut self, enabled: bool) -> Self {
        self.tcp_keep_alive = enabled;
        self
    }

    /// Set the local source address/interface policy for direct TCP carriers.
    #[must_use]
    pub fn with_source_binding(
        mut self,
        bind_address: Option<String>,
        bind_interface: Option<String>,
    ) -> Self {
        self.bind_address = bind_address;
        self.bind_interface = bind_interface;
        self
    }

    /// Select a non-default local agent socket for `ForwardAgent`.
    #[must_use]
    pub fn with_forward_agent_socket_path(mut self, socket_path: Option<String>) -> Self {
        self.forward_agent_socket_path = socket_path;
        self
    }

    /// Set the interactive/bulk traffic-class policy.
    #[must_use]
    pub fn with_ip_qos(mut self, ip_qos: IpQosPolicy) -> Self {
        self.ip_qos = ip_qos;
        self
    }

    /// Select which side of the traffic-class policy applies to this session.
    #[must_use]
    pub fn with_session_purpose(mut self, purpose: SessionPurpose) -> Self {
        self.session_purpose = purpose;
        self
    }

    /// Select the traffic class that applies to this connection's session.
    #[must_use]
    pub fn selected_ip_qos(&self) -> IpQosValue {
        match self.session_purpose {
            SessionPurpose::Interactive => self.ip_qos.interactive,
            SessionPurpose::Bulk => self.ip_qos.bulk,
        }
    }

    #[must_use]
    pub fn with_proxy_mode(mut self, proxy_mode: Option<ProxyMode>) -> Self {
        self.proxy_mode = proxy_mode;
        self
    }

    #[must_use]
    pub fn with_algorithm_preferences(
        mut self,
        ciphers: Option<Vec<russh::cipher::Name>>,
        macs: Option<Vec<russh::mac::Name>>,
        kex: Option<Vec<russh::kex::Name>>,
        host_keys: Option<Vec<ssh_key::Algorithm>>,
    ) -> Self {
        self.cipher_preferences = ciphers;
        self.mac_preferences = macs;
        self.kex_preferences = kex;
        self.host_key_preferences = host_keys;
        self
    }

    #[must_use]
    pub fn with_known_host_algorithm_ordering(mut self, enabled: bool) -> Self {
        self.order_host_key_algorithms = enabled;
        self
    }

    /// Set the host-certificate policy: which certificate algorithms are
    /// advertised, which CA signature algorithms are accepted, and the
    /// `RevokedHostKeys` files.
    #[must_use]
    pub fn with_host_certificate_policy(
        mut self,
        certificates: Option<Vec<ssh_key::Algorithm>>,
        ca_signature_algorithms: Vec<String>,
        revoked_host_keys: Vec<String>,
    ) -> Self {
        self.host_key_certificate_preferences = certificates;
        self.ca_signature_algorithms = ca_signature_algorithms;
        self.revoked_host_keys = revoked_host_keys;
        self
    }

    /// Expose the resolved user-authentication signature policy.
    #[must_use]
    pub fn with_pubkey_accepted_algorithms(mut self, algorithms: Option<Vec<String>>) -> Self {
        self.pubkey_accepted_algorithms = algorithms;
        self
    }

    /// Attach the resolved authentication policy for this concrete host.
    #[must_use]
    pub fn with_auth_policy(mut self, policy: SshAuthenticationPolicy) -> Self {
        self.auth_policy = policy;
        self
    }

    #[must_use]
    pub fn with_forwarding_plan(mut self, plan: ForwardingPlan) -> Self {
        self.forwarding_plan = plan;
        self
    }

    /// Strip destination forwarding from a configuration used for a jump hop.
    ///
    /// `ExitOnForwardFailure` stays, because it also decides about a host whose
    /// key has changed.
    #[must_use]
    pub fn without_forwarding(mut self) -> Self {
        self.forwarding_plan = ForwardingPlan {
            exit_on_failure: self.forwarding_plan.exit_on_failure,
            ..ForwardingPlan::default()
        };
        self
    }

    /// Set the effective ssh_config `RekeyLimit` policy.
    #[must_use]
    pub fn with_rekey_limit(mut self, rekey_limit: RekeyLimit) -> Self {
        self.rekey_limit = rekey_limit;
        self
    }

    /// Convert this configuration to a russh client Config.
    ///
    /// `inactivity_timeout` stays disabled for client sessions. A healthy
    /// interactive SSH session can legitimately produce no inbound data for a
    /// long time, so inactivity must not be treated as a local reason to close
    /// it. When keepalive is enabled, russh's keepalive counter is the liveness
    /// detector; when it is disabled, the client leaves idle sessions alone.
    ///
    /// `preferred.compression` is derived from `self.compression`: `false`
    /// advertises only `none`; `true` advertises `zlib@openssh.com` ahead of
    /// `none`. See [`COMPRESSED_ORDER`].
    pub fn to_russh_config(&self) -> Config {
        let compression_order = if self.compression {
            COMPRESSED_ORDER
        } else {
            NONE_ONLY_COMPRESSION
        };
        let preferred = russh::Preferred {
            compression: std::borrow::Cow::Borrowed(compression_order),
            kex: Cow::Borrowed(super::algorithms::default_kex_algorithms()),
            key: Cow::Borrowed(super::algorithms::default_host_key_algorithms()),
            ..russh::Preferred::DEFAULT
        };
        let preferred = russh::Preferred {
            cipher: self
                .cipher_preferences
                .clone()
                .map(Cow::Owned)
                .unwrap_or(preferred.cipher),
            mac: self
                .mac_preferences
                .clone()
                .map(Cow::Owned)
                .unwrap_or(preferred.mac),
            kex: self
                .kex_preferences
                .clone()
                .map(Cow::Owned)
                .unwrap_or(preferred.kex),
            key: self
                .host_key_preferences
                .clone()
                .map(Cow::Owned)
                .unwrap_or(preferred.key),
            host_key_certificates: self
                .host_key_certificate_preferences
                .clone()
                .map(Cow::Owned)
                .unwrap_or(Cow::Borrowed(
                    super::algorithms::default_host_key_certificates(),
                )),
            ..preferred
        };

        let preferred = match self.same_server.as_ref().and_then(ServerIdentity::key_type) {
            // The server may have a key of each type, and has to show the same again.
            Some(key_type) => {
                let of_type = |algorithms: Cow<'static, [ssh_key::Algorithm]>| {
                    let same = |it: &&ssh_key::Algorithm| is_same_key_type(it, &key_type);
                    Cow::Owned(algorithms.iter().filter(same).cloned().collect())
                };
                russh::Preferred {
                    key: of_type(preferred.key),
                    host_key_certificates: of_type(preferred.host_key_certificates),
                    ..preferred
                }
            }
            None => preferred,
        };

        let mut config = Config::default();
        config.limits = self.rekey_limit.to_russh_limits();
        // The largest one of OpenSSH. russh adds it to the time, which has an end.
        const MAX_KEEPALIVE_INTERVAL: u64 = i32::MAX as u64;
        config.keepalive_interval = self
            .keepalive_interval
            .map(|seconds| Duration::from_secs(seconds.min(MAX_KEEPALIVE_INTERVAL)));
        config.keepalive_max = self.keepalive_max;
        config.inactivity_timeout = None;
        config.window_size = self.receive_window;
        config.preferred = preferred;
        config.channel_buffer_size = super::channel_output::CHANNEL_MESSAGES;
        config
    }

    /// Derive the kernel TCP keepalive configuration. Returns `None` only when
    /// ssh_config explicitly disables `TCPKeepAlive`.
    ///
    /// TCP keepalive is a belt-and-suspenders mechanism: it lets the kernel
    /// detect a broken TCP path even when no application data is flowing and
    /// even if SSH-level keepalive replies are dropped by a middlebox.
    pub fn to_tcp_keepalive(&self) -> Option<socket2::TcpKeepalive> {
        if !self.tcp_keep_alive {
            return None;
        }
        let interval = self
            .keepalive_interval
            .unwrap_or(DEFAULT_KEEPALIVE_INTERVAL);
        // Linux takes no larger ones.
        const MAX_SECONDS: u64 = 32_767;
        const MAX_RETRIES: usize = 127;
        // Start probing after `interval` seconds of idleness, probe every
        // half-interval, up to keepalive_max retries.
        let interval = interval.min(MAX_SECONDS);
        let probe_interval = (interval / 2).max(1);
        let ka = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(interval))
            .with_interval(Duration::from_secs(probe_interval));
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "ios",
        ))]
        let ka = ka.with_retries(self.keepalive_max.clamp(1, MAX_RETRIES) as u32);
        Some(ka)
    }
}

pub(super) fn configure_tcp_keepalive(
    stream: &tokio::net::TcpStream,
    address: SocketAddr,
    keepalive: &socket2::TcpKeepalive,
) -> Result<(), super::Error> {
    let sock_ref = socket2::SockRef::from(stream);
    sock_ref
        .set_tcp_keepalive(keepalive)
        .map_err(|source| super::Error::TcpKeepAlive { address, source })?;
    if !sock_ref
        .keepalive()
        .map_err(|source| super::Error::TcpKeepAlive { address, source })?
    {
        return Err(super::Error::TcpKeepAlive {
            address,
            source: io::Error::other("kernel reported TCP keepalive disabled after set"),
        });
    }
    Ok(())
}

fn socket_family(address: SocketAddr) -> &'static str {
    if address.is_ipv4() { "IPv4" } else { "IPv6" }
}

pub(super) fn resolve_bind_address(
    bind_address: &str,
    destination: SocketAddr,
) -> Result<SocketAddr, super::Error> {
    let family = socket_family(destination);
    let resolved =
        std::net::ToSocketAddrs::to_socket_addrs(&(bind_address, 0)).map_err(|source| {
            super::Error::BindAddressResolution {
                bind_address: bind_address.to_string(),
                family,
                source,
            }
        })?;
    resolved
        .into_iter()
        .find(|source| source.is_ipv4() == destination.is_ipv4())
        .ok_or_else(|| super::Error::BindAddressFamily {
            bind_address: bind_address.to_string(),
            family,
            destination,
        })
}

#[cfg(unix)]
pub(super) fn resolve_interface_address(
    interface: &str,
    destination: SocketAddr,
) -> Result<SocketAddr, super::Error> {
    struct InterfaceAddresses(*mut libc::ifaddrs);
    impl Drop for InterfaceAddresses {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer is initialized only by a successful
                // getifaddrs call and is freed exactly once by this guard.
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }

    let family = socket_family(destination);
    let mut raw_addresses = std::ptr::null_mut();
    // SAFETY: getifaddrs initializes the out pointer on success. The guard
    // owns the resulting list for the rest of this function.
    if unsafe { libc::getifaddrs(&mut raw_addresses) } != 0 {
        return Err(super::Error::BindInterface {
            interface: interface.to_string(),
            family,
            source: io::Error::last_os_error(),
        });
    }
    let addresses = InterfaceAddresses(raw_addresses);
    let mut fallback = None;
    let mut current = addresses.0;
    while !current.is_null() {
        // SAFETY: current belongs to the live getifaddrs list and remains
        // valid until the guard is dropped.
        let entry = unsafe { &*current };
        current = entry.ifa_next;
        if entry.ifa_addr.is_null()
            || entry.ifa_name.is_null()
            || entry.ifa_flags & libc::IFF_UP as libc::c_uint == 0
        {
            continue;
        }
        // SAFETY: getifaddrs guarantees a NUL-terminated interface name.
        if unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_bytes() != interface.as_bytes() {
            continue;
        }

        let address = match (destination, unsafe {
            (*entry.ifa_addr).sa_family as libc::c_int
        }) {
            (SocketAddr::V4(_), libc::AF_INET) => {
                // SAFETY: sa_family identifies this address as sockaddr_in.
                let address = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
                let octets = address.sin_addr.s_addr.to_ne_bytes();
                SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::from(octets)), 0)
            }
            (SocketAddr::V6(_), libc::AF_INET6) => {
                // SAFETY: sa_family identifies this address as sockaddr_in6.
                let address = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in6>() };
                SocketAddr::V6(std::net::SocketAddrV6::new(
                    std::net::Ipv6Addr::from(address.sin6_addr.s6_addr),
                    0,
                    address.sin6_flowinfo,
                    address.sin6_scope_id,
                ))
            }
            _ => continue,
        };
        let local = match address.ip() {
            IpAddr::V4(address) => address.is_loopback() || address.is_link_local(),
            IpAddr::V6(address) => address.is_loopback() || address.is_unicast_link_local(),
        };
        if local {
            fallback.get_or_insert(address);
        } else {
            return Ok(address);
        }
    }
    fallback.ok_or_else(|| super::Error::BindInterface {
        interface: interface.to_string(),
        family,
        source: io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "interface has no active address for the destination family",
        ),
    })
}

#[cfg(not(unix))]
pub(super) fn resolve_interface_address(
    interface: &str,
    destination: SocketAddr,
) -> Result<SocketAddr, super::Error> {
    Err(super::Error::BindInterface {
        interface: interface.to_string(),
        family: socket_family(destination),
        source: io::Error::new(
            io::ErrorKind::Unsupported,
            "BindInterface is not supported on this platform",
        ),
    })
}

pub(super) fn apply_ip_qos(
    socket: &socket2::Socket,
    destination: SocketAddr,
    value: IpQosValue,
) -> Result<(), super::Error> {
    let IpQosValue::Class(value) = value else {
        return Ok(());
    };
    let result = if destination.is_ipv4() {
        socket.set_tos_v4(u32::from(value))
    } else {
        #[cfg(any(
            target_os = "android",
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "fuchsia",
            target_os = "linux",
            target_os = "macos",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "illumos",
        ))]
        {
            socket.set_tclass_v6(u32::from(value))
        }
        #[cfg(not(any(
            target_os = "android",
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "fuchsia",
            target_os = "linux",
            target_os = "macos",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "illumos",
        )))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IPv6 traffic class is not supported on this platform",
            ))
        }
    };
    result.map_err(|source| super::Error::IpQos {
        value,
        family: socket_family(destination),
        destination,
        source,
    })
}

fn is_connect_in_progress(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(unix)]
    return matches!(
        error.raw_os_error(),
        Some(code) if code == libc::EINPROGRESS || code == libc::EALREADY
    );
    #[cfg(windows)]
    return matches!(
        error.raw_os_error(),
        Some(code) if code == 10035 || code == 10036 || code == 10037
    );
    #[cfg(not(any(unix, windows)))]
    false
}

pub(super) async fn connect_direct_socket(
    destination: SocketAddr,
    target_host: &str,
    target_port: u16,
    bind_address: Option<&str>,
    bind_interface: Option<&str>,
    ip_qos: IpQosValue,
) -> Result<tokio::net::TcpStream, super::Error> {
    let domain = if destination.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .map_err(|source| super::Error::TcpConnect {
            host: target_host.to_string(),
            port: target_port,
            source,
        })?;
    socket
        .set_nonblocking(true)
        .map_err(|source| super::Error::TcpConnect {
            host: target_host.to_string(),
            port: target_port,
            source,
        })?;
    apply_ip_qos(&socket, destination, ip_qos)?;

    let source_address = if let Some(bind_address) = bind_address {
        Some(resolve_bind_address(bind_address, destination)?)
    } else if let Some(bind_interface) = bind_interface {
        Some(resolve_interface_address(bind_interface, destination)?)
    } else {
        None
    };
    if let Some(source_address) = source_address {
        socket
            .bind(&source_address.into())
            .map_err(|source| super::Error::SourceBind {
                source_address,
                destination,
                source,
            })?;
    }

    let pending = match socket.connect(&destination.into()) {
        Ok(()) => false,
        Err(error) if is_connect_in_progress(&error) => true,
        Err(source) => {
            return Err(super::Error::TcpConnect {
                host: target_host.to_string(),
                port: target_port,
                source,
            });
        }
    };
    let stream = tokio::net::TcpStream::from_std(socket.into()).map_err(|source| {
        super::Error::TcpConnect {
            host: target_host.to_string(),
            port: target_port,
            source,
        }
    })?;
    if pending {
        stream
            .writable()
            .await
            .map_err(|source| super::Error::TcpConnect {
                host: target_host.to_string(),
                port: target_port,
                source,
            })?;
        if let Some(source) = stream
            .take_error()
            .map_err(|source| super::Error::TcpConnect {
                host: target_host.to_string(),
                port: target_port,
                source,
            })?
        {
            return Err(super::Error::TcpConnect {
                host: target_host.to_string(),
                port: target_port,
                source,
            });
        }
    }
    Ok(stream)
}

use super::ToSocketAddrsWithHostname;

/// A ssh connection to a remote server.
///
/// After creating a `Client` by [`connect`]ing to a remote host,
/// use [`execute`] to send commands and receive results through the connections.
///
/// [`connect`]: Client::connect
/// [`execute`]: Client::execute
///
/// # Examples
///
/// ```no_run
/// use bssh::ssh::tokio_client::{Client, AuthMethod, ServerCheckMethod};
/// #[tokio::main]
/// async fn main() -> Result<(), bssh::ssh::tokio_client::Error> {
///     let mut client = Client::connect(
///         ("10.10.10.2", 22),
///         "root",
///         AuthMethod::with_password("root"),
///         ServerCheckMethod::NoCheck,
///     ).await?;
///
///     let result = client.execute("echo Hello SSH").await?;
///     assert_eq!(result.stdout, "Hello SSH\n");
///     assert_eq!(result.exit_status, 0);
///
///     Ok(())
/// }
#[derive(Clone)]
pub struct Client {
    pub(super) connection_handle: Arc<Handle<ClientHandler>>,
    pub(super) username: String,
    pub(super) address: SocketAddr,
    /// Public access to the SSH session for jump host operations
    #[allow(private_interfaces)]
    pub session: Arc<Handle<ClientHandler>>,
    proxy_process: Option<Arc<ProxyCommandProcess>>,
    fatal_transport: FatalTransportState,
    hostkey_rotation: HostkeyRotationTasks,
    forwarding_runtime: Arc<ForwardingRuntime>,
    forwarded_connections: ForwardedConnections,
    remote_forward_registry: RemoteForwardRegistry,
    agent_forwarding: AgentForwardingState,
    connection_info: ConnectionInfoState,
}

/// Transport metadata from the most recently completed key exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub local_address: Option<SocketAddr>,
    pub remote_address: SocketAddr,
    pub kex_algorithm: Option<String>,
    pub host_key_algorithm: Option<String>,
    pub cipher_client_to_server: Option<String>,
    pub cipher_server_to_client: Option<String>,
    pub mac_client_to_server: Option<String>,
    pub mac_server_to_client: Option<String>,
    pub compression_client_to_server: Option<String>,
    pub compression_server_to_client: Option<String>,
}

/// What tells a server from another one with the same name.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ServerIdentity {
    /// Only a direct connection has an address of its own.
    address: Option<SocketAddr>,
    host_key: Option<russh::keys::ssh_key::public::KeyData>,
}

impl ServerIdentity {
    fn key_type(&self) -> Option<ssh_key::Algorithm> {
        self.host_key.as_ref().map(|key| key.algorithm())
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ConnectionInfoState {
    info: Arc<Mutex<ConnectionInfo>>,
    /// See [`Self::has_changed_key`].
    has_changed_key: Arc<AtomicBool>,
    /// The server says that it is OpenSSH.
    is_openssh: Arc<AtomicBool>,
    /// It has the version line of bssh-server, or of another one with russh.
    is_russh: Arc<AtomicBool>,
    /// The key that the server has proved to hold.
    host_key: Arc<Mutex<Option<russh::keys::PublicKey>>>,
}

impl ConnectionInfoState {
    fn new(remote_address: SocketAddr) -> Self {
        let info = ConnectionInfo {
            local_address: None,
            remote_address,
            kex_algorithm: None,
            host_key_algorithm: None,
            cipher_client_to_server: None,
            cipher_server_to_client: None,
            mac_client_to_server: None,
            mac_server_to_client: None,
            compression_client_to_server: None,
            compression_server_to_client: None,
        };
        Self {
            info: Arc::new(Mutex::new(info)),
            has_changed_key: Arc::default(),
            is_openssh: Arc::default(),
            is_russh: Arc::default(),
            host_key: Arc::default(),
        }
    }

    fn set_host_key(&self, key: Option<russh::keys::PublicKey>) {
        *self
            .host_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = key;
    }

    /// Whether another key than that of the server is stored, which
    /// `StrictHostKeyChecking no` accepts. As in OpenSSH, somebody in between
    /// must then not get a password, the agent, or access to other hosts.
    pub(crate) fn has_changed_key(&self) -> bool {
        self.has_changed_key.load(Ordering::Acquire)
    }

    fn set_local_address(&self, address: Option<SocketAddr>) {
        self.info
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .local_address = address;
    }

    fn update_names(&self, names: &russh::Names) {
        let mut info = self
            .info
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        info.kex_algorithm = Some(names.kex.as_ref().to_string());
        info.host_key_algorithm = Some(names.key.as_str().to_string());
        info.cipher_client_to_server = Some(names.client_cipher.as_ref().to_string());
        info.cipher_server_to_client = Some(names.server_cipher.as_ref().to_string());
        info.mac_client_to_server = Some(names.client_mac.as_ref().to_string());
        info.mac_server_to_client = Some(names.server_mac.as_ref().to_string());
        info.compression_client_to_server =
            Some(compression_name(&names.client_compression).to_string());
        info.compression_server_to_client =
            Some(compression_name(&names.server_compression).to_string());
    }

    fn snapshot(&self) -> ConnectionInfo {
        self.info
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Session-scoped permission for server-initiated agent channels.
///
/// The handler starts disabled. Each session that successfully requests
/// `auth-agent-req@openssh.com` retains a lease, and the handler accepts new
/// agent channels only while at least one lease is alive. This prevents one
/// `-A` session on a persistent connection from granting agent access to later
/// sessions that did not request forwarding.
#[derive(Debug, Clone, Default)]
pub(crate) struct AgentForwardingState {
    active_leases: Arc<AtomicUsize>,
    /// No session may have the agent.
    is_denied: Arc<AtomicBool>,
    /// The agent of `IdentityAgent`. Without it, nothing is forwarded.
    identity_agent: IdentityAgent,
    /// The path or `$NAME` of `ForwardAgent`.
    socket_path: Option<String>,
    session_binding: Arc<Mutex<Option<russh::keys::agent::AgentSessionBinding>>>,
}

impl AgentForwardingState {
    fn new(identity_agent: IdentityAgent, socket_path: Option<String>) -> Self {
        Self {
            identity_agent,
            socket_path,
            ..Self::default()
        }
    }

    fn acquire(&self) -> AgentForwardingLease {
        self.active_leases.fetch_add(1, Ordering::AcqRel);
        AgentForwardingLease {
            state: self.clone(),
        }
    }

    fn is_enabled(&self) -> bool {
        self.active_leases.load(Ordering::Acquire) > 0
    }

    fn set_session_binding(&self, binding: Option<russh::keys::agent::AgentSessionBinding>) {
        *self
            .session_binding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = binding;
    }

    #[cfg(unix)]
    fn session_binding(&self) -> Option<russh::keys::agent::AgentSessionBinding> {
        self.session_binding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[cfg(unix)]
    fn socket_path(&self) -> Option<PathBuf> {
        match self.socket_path.as_deref() {
            // OpenSSH has put the agent of `IdentityAgent` into this variable.
            None | Some("$SSH_AUTH_SOCK") => self.identity_agent.socket(),
            Some(value) if value.starts_with('$') => std::env::var_os(&value[1..])
                .filter(|path| !path.is_empty())
                .map(PathBuf::from),
            Some(value) => Some(crate::ssh::ssh_config::expand_home(value)),
        }
    }

    /// Whether the agent of `IdentityAgent` answers. As in OpenSSH, this also
    /// decides about another agent that `ForwardAgent` names.
    #[cfg(unix)]
    async fn has_agent(&self) -> bool {
        let Some(socket) = self.identity_agent.socket() else {
            return false;
        };
        match tokio::net::UnixStream::connect(&socket).await {
            Ok(_) => true,
            // It is there, but busy.
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => true,
            Err(error) => {
                tracing::info!("ssh_get_authentication_socket: {}", system_message(&error));
                false
            }
        }
    }

    #[cfg(not(unix))]
    async fn has_agent(&self) -> bool {
        false
    }
}

/// Keeps agent forwarding enabled for the lifetime of one requested session.
#[derive(Debug)]
pub(crate) struct AgentForwardingLease {
    state: AgentForwardingState,
}

impl Drop for AgentForwardingLease {
    fn drop(&mut self) {
        let previous = self.state.active_leases.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0, "agent forwarding lease count underflow");
    }
}

/// A verified UpdateHostKeys announcement waiting for the server's proof.
struct PendingHostkeyProof {
    hostname: String,
    keys: Vec<russh::keys::PublicKey>,
    known_hosts_paths: Vec<String>,
    identities: Vec<(String, u16)>,
    current_key: russh::keys::PublicKey,
    hash_known_hosts: bool,
    proof_in_flight: Arc<AtomicBool>,
}

impl PendingHostkeyProof {
    /// Ask the server to prove the announced keys and rewrite known_hosts.
    ///
    /// russh verifies every signature against the session ID before
    /// `hostkeys_prove` succeeds. This must run outside the session task:
    /// awaiting the proof from a handler callback would deadlock.
    async fn run(self, handle: &Handle<ClientHandler>) {
        let result = match tokio::time::timeout(
            Duration::from_secs(5),
            handle.hostkeys_prove(self.keys.clone()),
        )
        .await
        {
            Ok(proof) => {
                let identities = self
                    .identities
                    .iter()
                    .map(|(hostname, port)| (hostname.as_str(), *port))
                    .collect::<Vec<_>>();
                super::hostkey_rotation::apply_hostkeys_proof(
                    &self.known_hosts_paths,
                    &identities,
                    &self.current_key,
                    &self.keys,
                    proof,
                    self.hash_known_hosts,
                )
                .await
            }
            Err(_) => Err("host-key proof request timed out after 5 seconds".to_string()),
        };
        if let Err(error) = result {
            tracing::warn!(
                "Ignoring unsafe or unproven host-key announcement for '{}': {}",
                self.hostname,
                error
            );
        }
        self.proof_in_flight.store(false, Ordering::Release);
    }
}

/// Connects host-key announcements seen by the handler to the session handle
/// that can request their proof.
///
/// OpenSSH announces host keys right after authentication, usually before the
/// [`Client`] that owns the handle exists. An announcement made before
/// [`HostkeyRotationTasks::attach`] waits in `pending`; later ones start
/// their proof immediately.
#[derive(Default)]
struct HostkeyProofSlot {
    handle: Option<std::sync::Weak<Handle<ClientHandler>>>,
    pending: Option<PendingHostkeyProof>,
}

impl std::fmt::Debug for HostkeyProofSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostkeyProofSlot")
            .field("attached", &self.handle.is_some())
            .field("pending", &self.pending.is_some())
            .finish()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct HostkeyRotationTasks {
    enabled: bool,
    tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    protocol_barrier_complete: Arc<tokio::sync::Mutex<bool>>,
    proof_slot: Arc<Mutex<HostkeyProofSlot>>,
}

impl HostkeyRotationTasks {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            tasks: Arc::new(Mutex::new(Vec::new())),
            protocol_barrier_complete: Arc::new(tokio::sync::Mutex::new(false)),
            proof_slot: Arc::new(Mutex::new(HostkeyProofSlot::default())),
        }
    }

    fn track(&self, task: tokio::task::JoinHandle<()>) {
        self.tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(task);
    }

    fn spawn_proof(&self, job: PendingHostkeyProof, handle: Arc<Handle<ClientHandler>>) {
        self.track(tokio::spawn(async move { job.run(&handle).await }));
    }

    /// Start the proof now if the session handle is attached, or keep it until
    /// [`Self::attach`] supplies one.
    fn submit(&self, job: PendingHostkeyProof) {
        let mut slot = self
            .proof_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match slot.handle.as_ref().and_then(std::sync::Weak::upgrade) {
            Some(handle) => {
                drop(slot);
                self.spawn_proof(job, handle);
            }
            None => slot.pending = Some(job),
        }
    }

    /// Register the session handle and start any proof announced before it.
    fn attach(&self, handle: &Arc<Handle<ClientHandler>>) {
        if !self.enabled {
            return;
        }
        let pending = {
            let mut slot = self
                .proof_slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot.handle = Some(Arc::downgrade(handle));
            slot.pending.take()
        };
        if let Some(job) = pending {
            self.spawn_proof(job, Arc::clone(handle));
        }
    }

    async fn synchronize_protocol(&self, handle: &Handle<ClientHandler>) {
        if !self.enabled {
            return;
        }
        let mut complete = self.protocol_barrier_complete.lock().await;
        if *complete {
            return;
        }
        let completed = match tokio::time::timeout(Duration::from_secs(5), handle.send_ping()).await
        {
            Ok(Ok(())) => true,
            Ok(Err(error)) => {
                tracing::warn!("Could not complete UpdateHostKeys protocol barrier: {error}");
                false
            }
            Err(_) => {
                tracing::warn!("UpdateHostKeys protocol barrier timed out after 5 seconds");
                false
            }
        };
        if completed {
            *complete = true;
        }
    }

    async fn wait(&self) {
        if !self.enabled {
            return;
        }
        loop {
            let tasks = {
                let mut tasks = self
                    .tasks
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                std::mem::take(&mut *tasks)
            };
            if tasks.is_empty() {
                break;
            }
            for task in tasks {
                if let Err(error) = task.await {
                    tracing::warn!("Host-key rotation task failed to join: {error}");
                }
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct FatalTransportState {
    cause: Arc<Mutex<Option<super::TransportIntegrityCause>>>,
    end: ConnectionEnd,
    reasons: SessionEnd,
}

impl FatalTransportState {
    /// When and how the connection ended, for the login on it.
    pub(crate) fn connection_end(&self) -> ConnectionEnd {
        self.end.clone()
    }

    fn record(&self, error: &super::Error) {
        let cause = match error {
            super::Error::SshError(russh::Error::PacketAuth) => {
                super::TransportIntegrityCause::PacketAuthentication
            }
            super::Error::SshError(russh::Error::DecryptionError) => {
                super::TransportIntegrityCause::Decryption
            }
            super::Error::SshError(russh::Error::PacketSize(size)) => {
                super::TransportIntegrityCause::PacketSize(*size)
            }
            // russh emits IndexOutOfBounds only when encrypted packet padding
            // exceeds the authenticated plaintext length.
            super::Error::SshError(russh::Error::IndexOutOfBounds) => {
                super::TransportIntegrityCause::InvalidPadding
            }
            _ => return,
        };
        let mut fatal = self
            .cause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        fatal.get_or_insert(cause);
    }

    pub(crate) fn take_error(&self) -> Option<super::Error> {
        self.cause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .map(|cause| super::Error::TransportIntegrity { cause })
    }

    /// The error of a login that ended with `error`, with what is known about
    /// the end of the connection.
    pub(crate) async fn explain_login(&self, error: super::Error) -> super::Error {
        if error.is_connection_failure() {
            // The handler may still have to hear of it.
            self.end.wait_for_record().await;
        }
        self.take_error()
            .unwrap_or_else(|| self.reasons.explain_login(error))
    }

    /// The same for the error of a jump host.
    pub(crate) async fn explain_chain_login(&self, error: anyhow::Error) -> anyhow::Error {
        match error.downcast::<super::Error>() {
            Ok(error) => anyhow::Error::new(self.explain_login(error).await),
            Err(error) => self.take_error().map_or(error, anyhow::Error::new),
        }
    }
}

struct DirectCarrierOptions<'a> {
    /// Effective `ConnectTimeout`; `None` disables the bound.
    connect_timeout: Option<Duration>,
    tcp_keepalive: Option<&'a socket2::TcpKeepalive>,
    /// Connect to this one, whatever the name stands for.
    address: Option<SocketAddr>,
    address_family: AddressFamily,
    connection_attempts: usize,
    bind_address: Option<&'a str>,
    bind_interface: Option<&'a str>,
    ip_qos: IpQosValue,
    suppress_auth_banner: bool,
    emit_kex_diagnostics: KexDiagnostics,
}

const PORT_FORWARDING_DISABLED: &str =
    "Port forwarding is disabled to avoid man-in-the-middle attacks.";

impl Client {
    /// Fail if another key than that of the server is stored for it, so that a
    /// sudo password does not reach somebody in between.
    pub(super) fn ensure_may_get_sudo_password(&self) -> Result<(), super::Error> {
        if self.connection_info.has_changed_key() {
            return Err(super::Error::SudoPasswordWithheld);
        }
        Ok(())
    }

    /// Whether to offer the server a variable for sudo, and whether it answers that.
    pub(super) fn answers_offered_variable(&self) -> Option<bool> {
        if self.connection_info.is_openssh.load(Ordering::Acquire) {
            return Some(true);
        }
        // Older versions of bssh-server ignore it without an answer.
        let is_russh = self.connection_info.is_russh.load(Ordering::Acquire);
        is_russh.then_some(false)
    }

    /// Return a snapshot of the connected transport and negotiated algorithms.
    pub fn connection_info(&self) -> ConnectionInfo {
        self.connection_info.snapshot()
    }

    pub(super) fn server_identity(&self) -> ServerIdentity {
        let info = self.connection_info.snapshot();
        let host_key = self.connection_info.host_key.lock();
        let host_key = host_key.unwrap_or_else(std::sync::PoisonError::into_inner);
        ServerIdentity {
            address: info.local_address.map(|_| info.remote_address),
            host_key: host_key.as_ref().map(|key| key.key_data().clone()),
        }
    }

    /// Whether the server answers a request that concerns only the connection.
    pub(super) async fn answers(&self) -> bool {
        // This also ends without an error when the connection does.
        self.connection_handle.send_ping().await.is_ok() && !self.is_closed()
    }

    /// Open a ssh connection to a remote host with default keepalive settings.
    ///
    /// `addr` is an address of the remote host. Anything which implements
    /// [`ToSocketAddrsWithHostname`] trait can be supplied for the address;
    /// ToSocketAddrsWithHostname reimplements all of [`ToSocketAddrs`];
    /// see this trait's documentation for concrete examples.
    ///
    /// If `addr` yields multiple addresses, `connect` will be attempted with
    /// each of the addresses until a connection is successful.
    /// Authentification is tried on the first successful connection and the whole
    /// process aborted if this fails.
    ///
    /// If the server hangs up while the login waits for its turn to ask the user
    /// something, it is connected a second time.
    ///
    /// This method uses default keepalive settings (30s interval, 3 max attempts)
    /// to prevent idle connection timeouts.
    pub async fn connect(
        addr: impl ToSocketAddrsWithHostname,
        username: &str,
        auth: AuthMethod,
        server_check: ServerCheckMethod,
    ) -> Result<Self, super::Error> {
        Self::connect_with_ssh_config(
            addr,
            username,
            auth,
            server_check,
            &SshConnectionConfig::default(),
        )
        .await
    }

    /// Connect with custom SSH connection configuration.
    ///
    /// This method allows specifying keepalive settings and other connection
    /// parameters through [`SshConnectionConfig`].
    ///
    /// # Example
    ///
    /// ```no_run
    /// use bssh::ssh::tokio_client::{Client, AuthMethod, ServerCheckMethod, SshConnectionConfig};
    ///
    /// #[tokio::main]
    /// async fn main() -> Result<(), bssh::ssh::tokio_client::Error> {
    ///     let ssh_config = SshConnectionConfig::new()
    ///         .with_keepalive_interval(Some(15))
    ///         .with_keepalive_max(5);
    ///
    ///     let client = Client::connect_with_ssh_config(
    ///         ("example.com", 22),
    ///         "user",
    ///         AuthMethod::with_key_file("~/.ssh/id_rsa", None),
    ///         ServerCheckMethod::DefaultKnownHostsFile,
    ///         &ssh_config,
    ///     ).await?;
    ///
    ///     Ok(())
    /// }
    /// ```
    pub async fn connect_with_ssh_config(
        addr: impl ToSocketAddrsWithHostname,
        username: &str,
        auth: AuthMethod,
        server_check: ServerCheckMethod,
        ssh_config: &SshConnectionConfig,
    ) -> Result<Self, super::Error> {
        ssh_config.check_evaluation()?;
        connect_again_once(&addr.hostname(), || {
            with_answers(|question| {
                Self::connect_once(
                    &addr,
                    username,
                    auth.clone(),
                    server_check.clone(),
                    ssh_config,
                    question,
                )
            })
        })
        .await
    }

    async fn connect_once(
        addr: &impl ToSocketAddrsWithHostname,
        username: &str,
        auth: AuthMethod,
        server_check: ServerCheckMethod,
        ssh_config: &SshConnectionConfig,
        question: QuestionSlot,
    ) -> Result<Self, super::Error> {
        if let Some(ProxyMode::Command(proxy)) = ssh_config.proxy_mode.as_ref() {
            let (host, port) = addr.host_port().map_err(super::Error::AddressInvalid)?;
            let policy = KnownHostRuntimePolicy::from_config(
                ssh_config,
                username,
                &host,
                &proxy.original_host,
                port,
            );
            let mut config = ssh_config.to_russh_config();
            if ssh_config.order_host_key_algorithms {
                apply_known_hosts_command_order(
                    &mut config,
                    &policy,
                    ssh_config.host_key_alias.as_deref(),
                    &server_check,
                )
                .await?;
            }
            let config = Arc::new(config);
            let connect_timeout = ssh_config.effective_connect_timeout(None);
            let attempts = ssh_config.connection_attempts.max(1);
            for round in 0..attempts {
                let result = Self::connect_with_proxy_command(
                    &host,
                    port,
                    username,
                    auth.clone(),
                    server_check.clone(),
                    Arc::clone(&config),
                    policy.clone(),
                    question.clone(),
                    proxy,
                    connect_timeout,
                    ssh_config.suppress_auth_banner,
                    ssh_config.emit_kex_diagnostics,
                )
                .await;
                match result {
                    Ok(client) => {
                        client
                            .initialize_forwarding(&ssh_config.forwarding_plan)
                            .await?;
                        return Ok(client);
                    }
                    Err(error)
                        if is_retryable_proxy_carrier_error(&error) && round + 1 < attempts =>
                    {
                        tracing::debug!(
                            "ProxyCommand carrier round {} of {} failed for '{}'; retrying in 1 second",
                            round + 1,
                            attempts,
                            host
                        );
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    Err(error) => return Err(error),
                }
            }
            unreachable!("the final ProxyCommand attempt always returns")
        }
        let (policy_host, policy_port) = addr.host_port().map_err(super::Error::AddressInvalid)?;
        let policy = KnownHostRuntimePolicy::from_config(
            ssh_config,
            username,
            &policy_host,
            ssh_config.original_host.as_deref().unwrap_or(&policy_host),
            policy_port,
        );
        let mut config = ssh_config.to_russh_config();
        if ssh_config.order_host_key_algorithms {
            apply_known_hosts_command_order(
                &mut config,
                &policy,
                ssh_config.host_key_alias.as_deref(),
                &server_check,
            )
            .await?;
        }
        let tcp_keepalive = ssh_config.to_tcp_keepalive();
        let client = Self::connect_with_config_inner(
            addr,
            username,
            auth,
            server_check,
            Arc::new(config),
            policy,
            question,
            DirectCarrierOptions {
                connect_timeout: ssh_config.effective_connect_timeout(None),
                tcp_keepalive: tcp_keepalive.as_ref(),
                address: ssh_config
                    .same_server
                    .as_ref()
                    .and_then(|server| server.address),
                address_family: ssh_config.address_family,
                connection_attempts: ssh_config.connection_attempts,
                bind_address: ssh_config.bind_address.as_deref(),
                bind_interface: ssh_config.bind_interface.as_deref(),
                ip_qos: ssh_config.selected_ip_qos(),
                suppress_auth_banner: ssh_config.suppress_auth_banner,
                emit_kex_diagnostics: ssh_config.emit_kex_diagnostics,
            },
        )
        .await?;
        client
            .initialize_forwarding(&ssh_config.forwarding_plan)
            .await?;
        Ok(client)
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_with_proxy_command(
        host: &str,
        port: u16,
        username: &str,
        auth: AuthMethod,
        server_check: ServerCheckMethod,
        config: Arc<Config>,
        policy: KnownHostRuntimePolicy,
        question: QuestionSlot,
        proxy: &ProxyCommandConfig,
        connect_timeout: Option<Duration>,
        suppress_auth_banner: bool,
        emit_kex_diagnostics: KexDiagnostics,
    ) -> Result<Self, super::Error> {
        let required_rsa_size = policy.required_rsa_size;
        let identity_agent = policy.identity_agent.clone();
        let proxy_session = spawn_proxy_command(proxy, host, port, username)?;
        let process = Arc::clone(&proxy_session.process);
        let address = unknown_address(port);
        let verification_host = proxy.host_key_alias.as_deref().unwrap_or(host);
        // OpenSSH looks up HostKeyAlias literally, without adding the target
        // port even when it is non-standard.
        let verification_port = if proxy.host_key_alias.is_some() {
            22
        } else {
            port
        };
        let verification_address = unknown_address(verification_port);
        let handler = ClientHandler::new_with_policy(
            verification_host.to_string(),
            verification_address,
            server_check,
            policy,
        )
        .with_question_slot(question.clone())
        .with_suppress_auth_banner(suppress_auth_banner)
        .with_kex_diagnostics(emit_kex_diagnostics);
        let fatal_transport = handler.fatal_transport_state();
        let hostkey_rotation = handler.hostkey_rotation_tasks();
        let remote_forward_registry = handler.remote_forward_registry();
        let agent_forwarding = handler.agent_forwarding_state();
        let connection_info = handler.connection_info_state();
        // A ProxyCommand carrier has no connect step of its own, so the whole
        // ConnectTimeout bounds the banner and key exchange, as in OpenSSH's
        // ssh_login. See `connect_timeout` for the phase mapping.
        let mut handle = match super::connect_timeout::bounded_handshake(
            config,
            proxy_session.stream,
            handler,
            super::connect_timeout::HandshakeLimit::full(connect_timeout),
            host,
            port,
        )
        .await
        {
            Ok(Ok(handle)) => handle,
            Ok(Err(error)) if question.is_filled() => return Err(error),
            // The command may say more about it.
            Ok(Err(error)) | Err(error @ super::Error::ClosedBeforeKeyExchange { .. }) => {
                if let Some(failure) = process.wait_for_failure(Duration::from_millis(250)).await {
                    return Err(super::Error::ProxyCommandFailed {
                        command: failure.command,
                        status: failure.status,
                        stderr: failure.stderr,
                    });
                }
                return Err(super::Error::during_protocol_negotiation(
                    host.to_string(),
                    port,
                    error,
                ));
            }
            Err(error) => return Err(error),
        };

        let username = username.to_string();
        let end = fatal_transport.connection_end();
        let has_changed_key = connection_info.has_changed_key();
        if let Err(error) = super::authentication::authenticate(
            &mut handle,
            &username,
            auth,
            end,
            has_changed_key,
            required_rsa_size,
            &identity_agent,
        )
        .await
        {
            return Err(fatal_transport.explain_login(error).await);
        }
        let connection_handle = Arc::new(handle);
        let client = Self {
            connection_handle: Arc::clone(&connection_handle),
            username,
            address,
            session: connection_handle,
            proxy_process: Some(process),
            fatal_transport,
            hostkey_rotation,
            forwarding_runtime: Arc::new(ForwardingRuntime::default()),
            forwarded_connections: ForwardedConnections::default(),
            remote_forward_registry,
            agent_forwarding,
            connection_info,
        };
        client.flush_hostkey_updates().await;
        Ok(client)
    }

    /// Same as `connect`, but with the option to specify a non default
    /// [`russh::client::Config`].
    ///
    /// For most use cases, prefer [`connect_with_ssh_config`] which provides
    /// a higher-level API with sensible defaults.
    pub async fn connect_with_config(
        addr: impl ToSocketAddrsWithHostname,
        username: &str,
        auth: AuthMethod,
        server_check: ServerCheckMethod,
        config: Config,
    ) -> Result<Self, super::Error> {
        let (policy_host, policy_port) = addr.host_port().map_err(super::Error::AddressInvalid)?;
        let policy = KnownHostRuntimePolicy::unconfigured(username, &policy_host, policy_port);
        let config = Arc::new(config);
        connect_again_once(&policy_host, || {
            with_answers(|question| {
                Self::connect_with_config_inner(
                    &addr,
                    username,
                    auth.clone(),
                    server_check.clone(),
                    Arc::clone(&config),
                    policy.clone(),
                    question,
                    DirectCarrierOptions {
                        connect_timeout: Some(Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS)),
                        tcp_keepalive: None,
                        address: None,
                        address_family: AddressFamily::Any,
                        connection_attempts: 1,
                        bind_address: None,
                        bind_interface: None,
                        ip_qos: IpQosValue::None,
                        suppress_auth_banner: false,
                        emit_kex_diagnostics: KexDiagnostics::default(),
                    },
                )
            })
        })
        .await
    }

    /// Resolve `addr`, apply the address family constraint, and connect to the
    /// first candidate that answers.
    ///
    /// With [`AddressFamily::Any`] the candidate list is the resolver's output
    /// untouched, in resolver order. A forced family filters that list and, if
    /// nothing survives, fails with [`Error::NoAddressForFamily`] instead of
    /// falling back to the other family.
    ///
    /// [`Error::NoAddressForFamily`]: super::Error::NoAddressForFamily
    #[allow(clippy::too_many_arguments)]
    async fn connect_with_config_inner(
        addr: &impl ToSocketAddrsWithHostname,
        username: &str,
        auth: AuthMethod,
        server_check: ServerCheckMethod,
        config: Arc<Config>,
        policy: KnownHostRuntimePolicy,
        question: QuestionSlot,
        carrier: DirectCarrierOptions<'_>,
    ) -> Result<Self, super::Error> {
        // A retry round covers only carrier creation: one DNS resolution and
        // TCP connection attempts for all returned addresses. Once a TCP
        // stream exists, socket configuration, SSH KEX/host verification, and
        // authentication fail immediately and are never retried.
        let DirectCarrierOptions {
            connect_timeout,
            tcp_keepalive,
            address,
            address_family,
            connection_attempts,
            bind_address,
            bind_interface,
            ip_qos,
            suppress_auth_banner,
            emit_kex_diagnostics,
        } = carrier;
        let required_rsa_size = policy.required_rsa_size;
        let identity_agent = policy.identity_agent.clone();
        let connection_attempts = connection_attempts.max(1);
        let target_host = addr.hostname();
        let (_, target_port) = addr.host_port().map_err(super::Error::AddressInvalid)?;
        let mut carrier_res: Result<(SocketAddr, tokio::net::TcpStream, Duration), super::Error> =
            Err(super::Error::DnsResolution {
                host: target_host.clone(),
                source: io::Error::new(io::ErrorKind::NotFound, "Name or service not known"),
            });

        'rounds: for round in 0..connection_attempts {
            let resolved = match address {
                Some(address) => Ok(vec![address]),
                None => addr.to_socket_addrs(),
            };
            match resolved {
                Ok(resolved) => {
                    let resolved_count = resolved.len();
                    let socket_addrs = address_family.filter(resolved);

                    if address_family.is_forced() {
                        tracing::debug!(
                            "Address family {} forced for '{}': {} of {} resolved address(es) usable",
                            address_family,
                            addr.hostname(),
                            socket_addrs.len(),
                            resolved_count
                        );
                    }

                    if socket_addrs.is_empty() {
                        carrier_res = if address_family.is_forced() {
                            Err(super::Error::NoAddressForFamily {
                                host: target_host.clone(),
                                family: address_family,
                            })
                        } else {
                            Err(super::Error::DnsResolution {
                                host: target_host.clone(),
                                source: io::Error::new(
                                    io::ErrorKind::NotFound,
                                    "Name or service not known",
                                ),
                            })
                        };
                    } else {
                        for socket_addr in socket_addrs {
                            // OpenSSH's ssh_connect_direct gives every address
                            // of every round a fresh ConnectTimeout before
                            // timeout_connect; an expired address is just
                            // that address's carrier error.
                            let started = std::time::Instant::now();
                            let attempt = super::connect_timeout::bounded_step(
                                connect_timeout,
                                &target_host,
                                target_port,
                                super::connect_timeout::STAGE_TCP_CONNECT,
                                connect_direct_socket(
                                    socket_addr,
                                    &target_host,
                                    target_port,
                                    bind_address,
                                    bind_interface,
                                    ip_qos,
                                ),
                            )
                            .await
                            .and_then(|result| result);
                            match attempt {
                                Ok(stream) => {
                                    carrier_res = Ok((socket_addr, stream, started.elapsed()));
                                    break 'rounds;
                                }
                                Err(error) => {
                                    carrier_res = Err(error);
                                }
                            }
                        }
                    }
                }
                Err(error) => {
                    carrier_res = Err(super::Error::DnsResolution {
                        host: target_host.clone(),
                        source: error,
                    });
                }
            }

            if round + 1 < connection_attempts {
                tracing::debug!(
                    "Connection round {} of {} failed for '{}'; retrying in 1 second",
                    round + 1,
                    connection_attempts,
                    target_host
                );
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }

        let (address, stream, connect_elapsed) = match carrier_res {
            Ok(carrier) => carrier,
            Err(source) if connection_attempts > 1 => {
                return Err(super::Error::ConnectionAttemptsExhausted {
                    attempts: connection_attempts,
                    source: Box::new(source),
                });
            }
            Err(source) => return Err(source),
        };
        if let Some(ka) = tcp_keepalive {
            configure_tcp_keepalive(&stream, address, ka)?;
        }

        let local_address = stream.local_addr().ok();
        let handler =
            ClientHandler::new_with_policy(target_host.clone(), address, server_check, policy)
                .with_question_slot(question)
                .with_suppress_auth_banner(suppress_auth_banner)
                .with_kex_diagnostics(emit_kex_diagnostics);
        handler.connection_info.set_local_address(local_address);
        let fatal_transport = handler.fatal_transport_state();
        let hostkey_rotation = handler.hostkey_rotation_tasks();
        let remote_forward_registry = handler.remote_forward_registry();
        let agent_forwarding = handler.agent_forwarding_state();
        let connection_info = handler.connection_info_state();
        // The connect time is deducted from the banner and key exchange
        // budget, as kex_exchange_identification does with the remainder
        // ssh_connect_direct leaves behind. `ServerAlive` limits the login.
        let mut handle = super::connect_timeout::bounded_handshake(
            config,
            stream,
            handler,
            super::connect_timeout::HandshakeLimit::after_carrier(connect_timeout, connect_elapsed),
            &target_host,
            target_port,
        )
        .await?
        .map_err(|error| {
            super::Error::during_protocol_negotiation(target_host, target_port, error)
        })?;
        let username = username.to_string();

        let end = fatal_transport.connection_end();
        let has_changed_key = connection_info.has_changed_key();
        if let Err(error) = super::authentication::authenticate(
            &mut handle,
            &username,
            auth,
            end,
            has_changed_key,
            required_rsa_size,
            &identity_agent,
        )
        .await
        {
            return Err(fatal_transport.explain_login(error).await);
        }

        let connection_handle = Arc::new(handle);
        let client = Self {
            connection_handle: connection_handle.clone(),
            username,
            address,
            session: connection_handle,
            proxy_process: None,
            fatal_transport,
            hostkey_rotation,
            forwarding_runtime: Arc::new(ForwardingRuntime::default()),
            forwarded_connections: ForwardedConnections::default(),
            remote_forward_registry,
            agent_forwarding,
            connection_info,
        };
        client.flush_hostkey_updates().await;
        Ok(client)
    }

    /// Wait for any verified UpdateHostKeys rewrite already announced by the server.
    pub async fn flush_hostkey_updates(&self) {
        self.hostkey_rotation.attach(&self.connection_handle);
        self.hostkey_rotation
            .synchronize_protocol(&self.connection_handle)
            .await;
        self.hostkey_rotation.wait().await;
    }

    pub(super) fn session_error_or(&self, fallback: super::Error) -> super::Error {
        self.fatal_transport
            .take_error()
            .unwrap_or_else(|| self.fatal_transport.reasons.explain(fallback))
    }

    /// Why the connection has ended, once [`Self::is_closed`] says so.
    pub async fn reason_of_end(&self) -> super::Error {
        // The handler may still have to hear of it.
        self.fatal_transport.end.wait_for_record().await;
        self.session_error_or(super::Error::SshError(russh::Error::Disconnect))
    }

    /// Never forward the agent on this connection, whatever a session asks for.
    /// For a control master without `ForwardAgent`.
    pub fn deny_agent_forwarding(&self) {
        self.agent_forwarding
            .is_denied
            .store(true, Ordering::Release);
    }

    /// Whether a session that asks for the agent gets it.
    pub(crate) fn may_forward_agent(&self) -> bool {
        !self.agent_forwarding.is_denied.load(Ordering::Acquire)
            && !self.connection_info.has_changed_key()
    }

    /// Request OpenSSH agent forwarding on a session channel.
    ///
    /// Permission becomes visible to the connection handler
    /// before the request is sent, so a server response cannot race the opt-in.
    /// The returned lease revokes that session's permission when dropped.
    ///
    /// `None` if the host key has changed, [`Self::deny_agent_forwarding`] was
    /// called, or there is no agent. The session goes on without the agent.
    pub(crate) async fn request_agent_forwarding(
        &self,
        channel: &russh::Channel<russh::client::Msg>,
    ) -> Result<Option<AgentForwardingLease>, super::Error> {
        if self.connection_info.has_changed_key() {
            crate::utils::diagnostics::write_line_once(
                "Agent forwarding is disabled to avoid man-in-the-middle attacks.",
            );
            return Ok(None);
        }
        if !self.may_forward_agent() || !self.agent_forwarding.has_agent().await {
            return Ok(None);
        }
        self.agent_forwarding
            .set_session_binding(self.connection_handle.agent_session_binding().cloned());
        let lease = self.agent_forwarding.acquire();
        // The session goes on either way, and an answer could be mistaken for
        // that to another request.
        if let Err(source) = channel.agent_forward(false).await {
            return Err(self.session_error_or(super::Error::CommandExecution {
                action: "agent forwarding request",
                source,
            }));
        }
        Ok(Some(lease))
    }

    /// Create a Client from an existing russh handle and address.
    ///
    /// This is used internally for jump host connections where we already have
    /// an authenticated russh handle from connect_stream.
    pub fn from_handle_and_address(
        handle: Arc<Handle<ClientHandler>>,
        username: String,
        address: SocketAddr,
    ) -> Self {
        Self::from_handle_and_address_with_state(
            handle,
            username,
            address,
            FatalTransportState::default(),
            RemoteForwardRegistry::default(),
            AgentForwardingState::default(),
        )
    }

    pub(crate) fn from_handle_and_address_with_state(
        handle: Arc<Handle<ClientHandler>>,
        username: String,
        address: SocketAddr,
        fatal_transport: FatalTransportState,
        remote_forward_registry: RemoteForwardRegistry,
        agent_forwarding: AgentForwardingState,
    ) -> Self {
        Self {
            connection_handle: handle.clone(),
            username,
            address,
            session: handle,
            proxy_process: None,
            fatal_transport,
            hostkey_rotation: HostkeyRotationTasks::new(false),
            forwarding_runtime: Arc::new(ForwardingRuntime::default()),
            forwarded_connections: ForwardedConnections::default(),
            remote_forward_registry,
            agent_forwarding,
            connection_info: ConnectionInfoState::new(address),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn from_authenticated_handle_with_policy_state(
        handle: Arc<Handle<ClientHandler>>,
        username: String,
        address: SocketAddr,
        fatal_transport: FatalTransportState,
        hostkey_rotation: HostkeyRotationTasks,
        remote_forward_registry: RemoteForwardRegistry,
        agent_forwarding: AgentForwardingState,
        connection_info: ConnectionInfoState,
    ) -> Self {
        let client = Self {
            connection_handle: handle.clone(),
            username,
            address,
            session: handle,
            proxy_process: None,
            fatal_transport,
            hostkey_rotation,
            forwarding_runtime: Arc::new(ForwardingRuntime::default()),
            forwarded_connections: ForwardedConnections::default(),
            remote_forward_registry,
            agent_forwarding,
            connection_info,
        };
        client.flush_hostkey_updates().await;
        client
    }

    pub(crate) fn forwarding_transport_clone(&self) -> Self {
        Self {
            forwarding_runtime: Arc::new(ForwardingRuntime::default()),
            ..self.clone()
        }
    }

    pub(crate) fn forwarded_connections(&self) -> &ForwardedConnections {
        &self.forwarded_connections
    }

    /// Wait until all forwarded connections have ended, as OpenSSH does after the
    /// last session. New ones are taken meanwhile.
    ///
    /// Signals end the process, because nothing listens for them anymore. The
    /// sockets of forwardings are removed then.
    pub async fn wait_for_forwarded_connections(&self) {
        if self.forwarded_connections.are_open() {
            #[cfg(unix)]
            if let Err(error) =
                crate::utils::socket_file::end_cleanly_after(&crate::utils::tty::ENDING)
            {
                tracing::debug!("Cannot handle the signals that end bssh: {error}");
            }
            self.forwarded_connections.wait_for_end().await;
        }
    }

    pub(crate) async fn initialize_forwarding(
        &self,
        plan: &ForwardingPlan,
    ) -> Result<(), super::Error> {
        if self.connection_info.has_changed_key() {
            if !plan.is_empty() {
                crate::utils::diagnostics::write_line_once(PORT_FORWARDING_DISABLED);
            }
            return Ok(());
        }
        let result = self
            .forwarding_runtime
            .start(self, plan)
            .await
            .map_err(|error| super::Error::PortForwardRequestFailed(format!("{error:#}")));
        if result.is_err()
            && let Err(disconnect_error) = self.disconnect().await
        {
            tracing::warn!(
                "Forwarding setup failed and SSH teardown also failed: {disconnect_error}"
            );
        }
        result
    }

    /// Returns the ports that the server chose, with the target of each.
    pub(crate) async fn add_control_forwardings(
        &self,
        plan: &ForwardingPlan,
    ) -> Result<Vec<(u32, String)>, super::Error> {
        if self.connection_info.has_changed_key() {
            return Err(super::Error::PortForwardRequestFailed(
                PORT_FORWARDING_DISABLED.to_string(),
            ));
        }
        self.forwarding_runtime
            .add_control_forwardings(self, plan)
            .await
            .map_err(|error| super::Error::PortForwardRequestFailed(format!("{error:#}")))
    }

    pub(crate) async fn cancel_control_forwardings(
        &self,
        plan: &ForwardingPlan,
    ) -> Result<(), super::Error> {
        self.forwarding_runtime
            .cancel_control_forwardings(plan)
            .await
            .map_err(|error| super::Error::PortForwardRequestFailed(format!("{error:#}")))
    }

    pub(crate) fn remote_forward_registry(&self) -> RemoteForwardRegistry {
        self.remote_forward_registry.clone()
    }

    /// A debugging function to get the username this client is connected as.
    pub fn get_connection_username(&self) -> &String {
        &self.username
    }

    /// A debugging function to get the address this client is connected to.
    pub fn get_connection_address(&self) -> &SocketAddr {
        &self.address
    }

    /// Keep the `ProxyCommand` of the first jump host running, because this
    /// connection goes through `previous`.
    #[must_use]
    pub(crate) fn with_carrier_of(mut self, previous: &Self) -> Self {
        if self.proxy_process.is_none() {
            self.proxy_process.clone_from(&previous.proxy_process);
        }
        self
    }

    /// Disconnect from the remote host.
    ///
    /// The result does not matter to a session that is over, so this gives up soon
    /// if the server takes no more data.
    pub async fn disconnect(&self) -> Result<(), super::Error> {
        const LIMIT: Duration = Duration::from_secs(5);
        let result = tokio::time::timeout(LIMIT, self.say_goodbye()).await;
        if let Some(process) = &self.proxy_process {
            process.terminate();
        }
        result.unwrap_or_else(|_| {
            tracing::debug!("The server does not take the end of the connection");
            Ok(())
        })
    }

    async fn say_goodbye(&self) -> Result<(), super::Error> {
        let forwarding_result = self
            .forwarding_runtime
            .shutdown()
            .await
            .map_err(|error| super::Error::PortForwardRequestFailed(format!("{error:#}")));
        self.forwarded_connections.end().await;
        self.flush_hostkey_updates().await;
        let disconnect_result = self
            .connection_handle
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await
            .map_err(super::Error::SshError);
        match (forwarding_result, disconnect_result) {
            (Err(forwarding_error), Err(disconnect_error)) => {
                tracing::warn!(
                    "Forwarding shutdown failed and SSH disconnect also failed: {disconnect_error}"
                );
                Err(forwarding_error)
            }
            (Err(forwarding_error), Ok(())) => Err(forwarding_error),
            (Ok(()), disconnect_result) => disconnect_result,
        }
    }

    /// Check if the connection is closed.
    pub fn is_closed(&self) -> bool {
        self.connection_handle.is_closed()
    }

    /// Request remote port forwarding with an SSH `tcpip-forward` global request.
    ///
    /// This sends a global request to the SSH server to bind a port on the remote end
    /// and forward connections back to the client. This is used for remote port forwarding (-R).
    ///
    /// # Arguments
    /// * `bind_address` - Address to bind on the remote server (e.g., "localhost", "0.0.0.0")
    /// * `bind_port` - Port to bind on the remote server (0 to let server choose)
    ///
    /// # Returns
    /// The actual port number that was bound by the server (useful when bind_port is 0)
    pub async fn request_port_forward(
        &self,
        bind_address: String,
        bind_port: u32,
    ) -> Result<u32, super::Error> {
        let allocated = self
            .connection_handle
            .tcpip_forward(bind_address.clone(), bind_port)
            .await
            .map_err(|error| {
                super::Error::PortForwardRequestFailed(format!(
                    "{bind_address}:{bind_port}: {error}"
                ))
            })?;
        Ok(if bind_port == 0 { allocated } else { bind_port })
    }

    /// Cancel remote port forwarding with an SSH `cancel-tcpip-forward` global request.
    ///
    /// This sends a global request to cancel a previously established remote port forward.
    ///
    /// # Arguments
    /// * `bind_address` - Address that was bound on the remote server
    /// * `bind_port` - Port that was bound on the remote server
    pub async fn cancel_port_forward(
        &self,
        bind_address: String,
        bind_port: u32,
    ) -> Result<(), super::Error> {
        self.connection_handle
            .cancel_tcpip_forward(bind_address.clone(), bind_port)
            .await
            .map_err(|error| {
                super::Error::PortForwardRequestFailed(format!(
                    "cancel {bind_address}:{bind_port}: {error}"
                ))
            })
    }

    /// Open a `direct-streamlocal@openssh.com` channel to a Unix-domain
    /// socket on the server.
    pub async fn open_direct_streamlocal_channel(
        &self,
        socket_path: &str,
    ) -> Result<russh::Channel<russh::client::Msg>, super::Error> {
        self.connection_handle
            .channel_open_direct_streamlocal(socket_path)
            .await
            .map_err(|source| self.session_error_or(super::Error::ChannelOpen { source }))
    }

    /// Ask the server to listen on a Unix-domain socket
    /// (`streamlocal-forward@openssh.com`).
    pub async fn request_streamlocal_forward(
        &self,
        socket_path: String,
    ) -> Result<(), super::Error> {
        self.connection_handle
            .streamlocal_forward(socket_path.clone())
            .await
            .map_err(|error| {
                super::Error::PortForwardRequestFailed(format!("{socket_path}: {error}"))
            })
    }

    /// Cancel a remote Unix-domain listener
    /// (`cancel-streamlocal-forward@openssh.com`).
    pub async fn cancel_streamlocal_forward(
        &self,
        socket_path: String,
    ) -> Result<(), super::Error> {
        self.connection_handle
            .cancel_streamlocal_forward(socket_path.clone())
            .await
            .map_err(|error| {
                super::Error::PortForwardRequestFailed(format!("cancel {socket_path}: {error}"))
            })
    }
}

impl Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("username", &self.username)
            .field("address", &self.address)
            .field("proxy_command", &self.proxy_process.is_some())
            .field("connection_handle", &"Handle<ClientHandler>")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpdateHostKeysPolicy {
    No,
    Ask,
    Yes,
}

impl UpdateHostKeysPolicy {
    fn parse(value: &str) -> Self {
        if value.eq_ignore_ascii_case("yes") {
            Self::Yes
        } else if value.eq_ignore_ascii_case("ask") {
            Self::Ask
        } else {
            Self::No
        }
    }
}

/// Runtime-only policy derived from the effective ssh_config.
#[derive(Debug, Clone)]
pub(crate) struct KnownHostRuntimePolicy {
    hash_known_hosts: bool,
    hides_info: bool,
    check_host_ip: bool,
    known_hosts_command: Option<String>,
    verify_host_key_dns: super::sshfp::VerifyHostKeyDnsPolicy,
    update_host_keys: UpdateHostKeysPolicy,
    remote_user: String,
    target_host: String,
    target_port: u16,
    original_host: String,
    /// `%j`
    jump_host: String,
    rotation_paths: Option<Vec<String>>,
    known_hosts_paths: Vec<String>,
    host_key_algorithms: Vec<ssh_key::Algorithm>,
    /// Resolved `CASignatureAlgorithms` names a host CA may sign with.
    ca_signature_algorithms: Vec<String>,
    /// Expanded `RevokedHostKeys` files, if configured.
    revoked_host_keys: RevokedHostKeysPolicy,
    /// For a jump host, the look into the files that only the destination uses.
    jump_host_key_check: Option<JumpHostKeyCheck>,
    /// `BatchMode`: nobody is asked about a new key.
    batch_mode: bool,
    /// Limits how long the key of a new host waits to be stored.
    connect_timeout: Option<Duration>,
    /// A host whose key has changed is refused, because it must not be used for
    /// forwarding.
    fails_without_forwarding: bool,
    /// The jump host as the user names it, if this is one.
    jump_host_name: Option<String>,
    /// `RequiredRSASize`
    pub(crate) required_rsa_size: u32,
    pub(crate) identity_agent: IdentityAgent,
    /// The path or `$NAME` of `ForwardAgent`.
    forward_agent_socket_path: Option<String>,
    /// The key of the server that an earlier connection has reached.
    same_host_key: Option<russh::keys::ssh_key::public::KeyData>,
}

/// `RevokedHostKeys` as applied at runtime.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum RevokedHostKeysPolicy {
    /// Not configured, or explicitly `none`.
    #[default]
    Disabled,
    /// Check presented keys against every one of these files.
    Files(Vec<String>),
    /// Configured, but an entry could not be expanded (an unset environment
    /// variable or an unsupported token), or `none` was mixed with paths. The
    /// revocation list cannot be consulted as written, so every host key is
    /// refused rather than accepted unchecked, with this message.
    Unusable(String),
}

impl RevokedHostKeysPolicy {
    fn from_templates(
        templates: &[String],
        config: &SshConnectionConfig,
        target_host: &str,
        port: u16,
        username: &str,
    ) -> Self {
        let disables =
            |template: &str| template.eq_ignore_ascii_case("none") || template == "/dev/null";
        match templates {
            [] => return Self::Disabled,
            [sole] if disables(sole) => return Self::Disabled,
            _ => {}
        }
        let unusable =
            |value: &str| Self::Unusable(format!("RevokedHostKeys {value} cannot be applied"));
        let mut files = Vec::with_capacity(templates.len());
        for template in templates {
            // The parser rejects `none` mixed with paths; a programmatic
            // config that still mixes them fails closed.
            if disables(template) {
                return unusable(&templates.join(" "));
            }
            match crate::ssh::known_hosts::expand_known_hosts_path(
                template,
                config,
                target_host,
                port,
                username,
            ) {
                Ok(Some(path)) => files.push(path),
                _ => return unusable(template),
            }
        }
        Self::Files(files)
    }

    /// The files to consult (empty when disabled), or an error when the
    /// configured list cannot be applied.
    fn files(&self) -> Result<&[String], super::Error> {
        match self {
            Self::Disabled => Ok(&[]),
            Self::Files(paths) => Ok(paths),
            Self::Unusable(message) => Err(super::Error::HostKeyRefused(message.clone())),
        }
    }
}

impl KnownHostRuntimePolicy {
    fn unconfigured(username: &str, target_host: &str, port: u16) -> Self {
        Self {
            hides_info: false,
            hash_known_hosts: false,
            check_host_ip: false,
            known_hosts_command: None,
            verify_host_key_dns: super::sshfp::VerifyHostKeyDnsPolicy::No,
            update_host_keys: UpdateHostKeysPolicy::No,
            remote_user: username.to_string(),
            target_host: target_host.to_string(),
            target_port: port,
            original_host: target_host.to_string(),
            jump_host: String::new(),
            rotation_paths: None,
            known_hosts_paths: Vec::new(),
            // Without an ssh_config policy russh advertises the defaults, so
            // a downgraded certificate key is checked against them.
            host_key_algorithms: super::algorithms::default_host_key_algorithms().to_vec(),
            ca_signature_algorithms: super::algorithms::resolve_ca_signature_algorithms(&[])
                .unwrap_or_default(),
            revoked_host_keys: RevokedHostKeysPolicy::Disabled,
            jump_host_key_check: None,
            batch_mode: false,
            connect_timeout: None,
            fails_without_forwarding: false,
            jump_host_name: None,
            required_rsa_size: MIN_RSA_BITS,
            identity_agent: IdentityAgent::default(),
            forward_agent_socket_path: None,
            same_host_key: None,
        }
    }

    pub(crate) fn from_config(
        config: &SshConnectionConfig,
        username: &str,
        target_host: &str,
        original_host: &str,
        port: u16,
    ) -> Self {
        let rotation_paths =
            crate::ssh::known_hosts::user_known_hosts_paths(config, target_host, port, username);
        let known_hosts_paths =
            crate::ssh::known_hosts::read_known_hosts_paths(config, target_host, port, username);
        // An unresolvable policy selects no algorithm, so every host
        // certificate is refused rather than one silently accepted.
        let ca_signature_algorithms =
            super::algorithms::resolve_ca_signature_algorithms(&config.ca_signature_algorithms)
                .unwrap_or_else(|error| {
                    tracing::error!("Invalid CASignatureAlgorithms: {error}");
                    Vec::new()
                });
        // The program ends before it connects to a host if a path has no meaning.
        // Users of the library get here, and no key can be checked without the file.
        let revoked_host_keys = configured_files(config)
            .try_for_each(|(option, path)| {
                check_configured_file((option, path), config, target_host, port, username)
            })
            .map_or_else(
                |error| RevokedHostKeysPolicy::Unusable(format!("{error:#}")),
                |()| {
                    RevokedHostKeysPolicy::from_templates(
                        &config.revoked_host_keys,
                        config,
                        target_host,
                        port,
                        username,
                    )
                },
            );
        Self {
            hash_known_hosts: config.hash_known_hosts,
            hides_info: config.hides_info,
            check_host_ip: config.check_host_ip,
            known_hosts_command: config.known_hosts_command.clone(),
            verify_host_key_dns: super::sshfp::VerifyHostKeyDnsPolicy::parse(
                &config.verify_host_key_dns,
            ),
            update_host_keys: UpdateHostKeysPolicy::parse(&config.update_host_keys),
            remote_user: username.to_string(),
            target_host: target_host.to_string(),
            target_port: port,
            original_host: original_host.to_string(),
            jump_host: config.last_jump_host(),
            batch_mode: config.auth_policy.batch_mode,
            connect_timeout: config.effective_connect_timeout(None),
            fails_without_forwarding: config.forwarding_plan.exit_on_failure,
            required_rsa_size: config.required_rsa_size,
            identity_agent: config.auth_policy.identity_agent.clone(),
            forward_agent_socket_path: config.forward_agent_socket_path.clone(),
            same_host_key: config
                .same_server
                .as_ref()
                .and_then(|server| server.host_key.clone()),
            jump_host_name: config
                .destination_host_key_options
                .as_ref()
                .map(|options| options.jump_host.clone()),
            jump_host_key_check: JumpHostKeyCheck::new(
                config,
                (target_host, port),
                username,
                &known_hosts_paths,
                &rotation_paths,
                &ca_signature_algorithms,
            ),
            rotation_paths: Some(rotation_paths),
            known_hosts_paths,
            host_key_algorithms: config
                .host_key_preferences
                .clone()
                .unwrap_or_else(|| super::algorithms::default_host_key_algorithms().to_vec()),
            ca_signature_algorithms,
            revoked_host_keys,
        }
    }
}

/// Why a key is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostVerification {
    eligible_for_rotation: bool,
    /// Only `KnownHostsCommand` or DNS knows the key.
    vouched: bool,
}

#[derive(Debug, Clone)]
struct PendingHostKeyVerification {
    key_type: super::host_key_type::HostKeyType,
    certificate: bool,
    /// Absent when a re-key presents the key that is trusted already.
    trust: Option<super::host_verification::HostKeyTrust>,
}

impl PendingHostKeyVerification {
    fn new(
        server_key: &russh::keys::PublicKeyOrCertificate,
        trust: Option<super::host_verification::HostKeyTrust>,
    ) -> Self {
        Self {
            key_type: super::host_key_type::HostKeyType::presented(server_key),
            certificate: matches!(
                server_key,
                russh::keys::PublicKeyOrCertificate::Certificate(_)
            ),
            trust,
        }
    }
}

/// SSH client handler for managing server key verification.
#[derive(Debug, Clone)]
pub struct ClientHandler {
    hostname: String,
    host: SocketAddr,
    server_check: ServerCheckMethod,
    policy: KnownHostRuntimePolicy,
    pub(super) verified_server_key: Arc<Mutex<Option<russh::keys::PublicKey>>>,
    pub(super) rotation_allowed: Arc<AtomicBool>,
    proof_in_flight: Arc<AtomicBool>,
    hostkey_rotation: HostkeyRotationTasks,
    fatal_transport: FatalTransportState,
    _end_on_drop: EndOnDrop,
    remote_forward_registry: RemoteForwardRegistry,
    agent_forwarding: AgentForwardingState,
    suppress_auth_banner: bool,
    shown_banners: Option<ShownBanners>,
    emit_kex_diagnostics: KexDiagnostics,
    connection_info: ConnectionInfoState,
    /// Trust is preflighted before russh exposes the KEX names. Persistence
    /// and connection state are published only after their type check.
    pending_host_key: Option<PendingHostKeyVerification>,
    initial_host_key_verified: bool,
    /// For the question about a new key.
    question: QuestionSlot,
    signal_texts: SignalTexts<russh::ChannelId>,
}

impl ClientHandler {
    /// Create a new client handler.
    pub fn new(hostname: String, host: SocketAddr, server_check: ServerCheckMethod) -> Self {
        Self::new_with_policy(
            hostname.clone(),
            host,
            server_check,
            KnownHostRuntimePolicy::unconfigured("", &hostname, host.port()),
        )
    }

    pub(crate) fn new_with_policy(
        hostname: String,
        host: SocketAddr,
        server_check: ServerCheckMethod,
        policy: KnownHostRuntimePolicy,
    ) -> Self {
        let hostkey_rotation =
            HostkeyRotationTasks::new(policy.update_host_keys == UpdateHostKeysPolicy::Yes);
        let agent_forwarding = AgentForwardingState::new(
            policy.identity_agent.clone(),
            policy.forward_agent_socket_path.clone(),
        );
        let fatal_transport = FatalTransportState::default();
        Self {
            hostname,
            host,
            server_check,
            policy,
            verified_server_key: Arc::new(Mutex::new(None)),
            rotation_allowed: Arc::new(AtomicBool::new(false)),
            proof_in_flight: Arc::new(AtomicBool::new(false)),
            hostkey_rotation,
            _end_on_drop: EndOnDrop::new(fatal_transport.connection_end()),
            fatal_transport,
            remote_forward_registry: RemoteForwardRegistry::default(),
            agent_forwarding,
            suppress_auth_banner: false,
            shown_banners: ShownBanners::current(),
            emit_kex_diagnostics: KexDiagnostics::default(),
            connection_info: ConnectionInfoState::new(host),
            pending_host_key: None,
            initial_host_key_verified: false,
            question: QuestionSlot::default(),
            signal_texts: SignalTexts::default(),
        }
    }

    /// Leave the question about a new key in `question`. Without this, a new key
    /// that needs an answer is refused.
    pub(crate) fn with_question_slot(mut self, question: QuestionSlot) -> Self {
        self.question = question;
        self
    }

    pub(crate) fn with_suppress_auth_banner(mut self, suppress: bool) -> Self {
        self.suppress_auth_banner = suppress;
        self
    }

    pub(crate) fn with_kex_diagnostics(mut self, diagnostics: KexDiagnostics) -> Self {
        self.emit_kex_diagnostics = diagnostics;
        self
    }

    pub(crate) fn hostkey_rotation_tasks(&self) -> HostkeyRotationTasks {
        self.hostkey_rotation.clone()
    }

    pub(crate) fn fatal_transport_state(&self) -> FatalTransportState {
        self.fatal_transport.clone()
    }

    pub(crate) fn remote_forward_registry(&self) -> RemoteForwardRegistry {
        self.remote_forward_registry.clone()
    }

    pub(crate) fn agent_forwarding_state(&self) -> AgentForwardingState {
        self.agent_forwarding.clone()
    }

    pub(crate) fn connection_info_state(&self) -> ConnectionInfoState {
        self.connection_info.clone()
    }

    /// Run the `HOSTNAME` invocation for a presented host certificate and
    /// return its raw output, or `None` when no command is configured.
    async fn run_known_hosts_command_for_certificate(
        &self,
        hostname: &str,
        port: u16,
        certificate: &russh::keys::Certificate,
        host_key_alias: Option<&str>,
    ) -> Result<Option<Vec<u8>>, super::Error> {
        if self.policy.known_hosts_command.is_none() {
            return Ok(None);
        }
        let presented = PresentedHostKey::certificate(certificate)?;
        self.run_known_hosts_command(hostname, port, "HOSTNAME", &presented, host_key_alias)
            .await
    }

    async fn run_known_hosts_command(
        &self,
        hostname: &str,
        port: u16,
        invocation: &'static str,
        presented: &PresentedHostKey,
        host_key_alias: Option<&str>,
    ) -> Result<Option<Vec<u8>>, super::Error> {
        let Some(command) = self.policy.known_hosts_command.as_deref() else {
            return Ok(None);
        };

        let lookup_host = super::host_verification::known_hosts_entry_name(hostname, port);
        let local_user = crate::config::get_current_username();
        let local_user_id = local_user_id();
        let local_hostname_fqdn = whoami::hostname().unwrap_or_else(|_| "localhost".to_string());
        let local_hostname = local_hostname_fqdn
            .split('.')
            .next()
            .unwrap_or(&local_hostname_fqdn)
            .to_string();
        let home_dir = dirs::home_dir()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let context = super::known_hosts_command::KnownHostsCommandContext {
            lookup_host: &lookup_host,
            target_host: &self.policy.target_host,
            original_host: &self.policy.original_host,
            host_key_alias,
            connection_port: self.policy.target_port,
            remote_user: &self.policy.remote_user,
            local_user: &local_user,
            local_user_id: &local_user_id,
            local_hostname: &local_hostname,
            local_hostname_fqdn: &local_hostname_fqdn,
            home_dir: &home_dir,
            jump_host: &self.policy.jump_host,
            invocation,
            fingerprint: &presented.fingerprint,
            key_base64: &presented.key_base64,
            key_type: &presented.key_type,
            agent: &self.policy.identity_agent,
        };
        super::known_hosts_command::run_known_hosts_command(command, &context)
            .await
            .map(Some)
    }

    /// All known_hosts files that `method` reads.
    fn known_hosts_files(&self, method: &ServerCheckMethod) -> Vec<String> {
        match method {
            ServerCheckMethod::KnownHostsFile(path)
            | ServerCheckMethod::AcceptNewKnownHostsFile(path) => vec![path.clone()],
            ServerCheckMethod::KnownHostsFiles(files)
            | ServerCheckMethod::AcceptNewKnownHostsFiles { files, .. }
            | ServerCheckMethod::AskKnownHostsFiles { files, .. } => files.clone(),
            ServerCheckMethod::DefaultKnownHostsFile => {
                crate::ssh::known_hosts::default_known_hosts_files()
            }
            ServerCheckMethod::NoCheck => self.policy.known_hosts_paths.clone(),
            // A pinned key is an explicit statement of the one key to accept; a
            // file must not widen it.
            _ => Vec::new(),
        }
    }

    /// Compare a key with all that is known about a host and, with `CheckHostIP`,
    /// about its address. `command_output` is what `KnownHostsCommand` already
    /// printed for the host.
    ///
    /// Everything is checked before a name can be stored.
    async fn verify_known_hosts(
        &self,
        trust: &mut HostKeyTrust,
        method: &ServerCheckMethod,
        (hostname, port, host_key_alias): (&str, u16, Option<&str>),
        key: &russh::keys::PublicKey,
        mut command_output: Option<Vec<u8>>,
        sshfp: super::sshfp::SshfpDecision,
    ) -> Result<HostVerification, super::Error> {
        let files = &self.known_hosts_files(method);
        let mode = check_mode(method);
        let check = KeyCheck { key, files, mode };
        if sshfp == super::sshfp::SshfpDecision::Accept {
            check.ensure_not_revoked(hostname, port, command_output.as_deref())?;
            return Ok(HostVerification {
                eligible_for_rotation: true,
                vouched: true,
            });
        }

        let presented = PresentedHostKey::plain(key)?;
        if command_output.is_none() {
            command_output = self
                .run_known_hosts_command(hostname, port, "HOSTNAME", &presented, host_key_alias)
                .await?;
        }
        let verdict = check.run(hostname, port, command_output.as_deref())?;
        if verdict == Verdict::New && mode == CheckMode::Strict {
            return Err(check.unknown_host_error(hostname, port));
        }
        let rotation_paths = self.rotation_paths(method);
        let verification = HostVerification {
            // As in OpenSSH, the server cannot change the keys if the user files
            // do not have this one under the full name of the host.
            eligible_for_rotation: mode != CheckMode::NoCheck
                && match &verdict {
                    Verdict::Known {
                        file: Some(file),
                        without_port: false,
                    } => rotation_paths.contains(file),
                    // As in OpenSSH, somebody has to have confirmed the key.
                    verdict => *verdict == Verdict::New && mode == CheckMode::Ask,
                },
            vouched: matches!(verdict, Verdict::Known { file: None, .. }),
        };
        // As in OpenSSH, the address is only stored next to the name.
        let stores_address = match &verdict {
            Verdict::Known { file, without_port } => file.is_some() && !without_port,
            Verdict::New | Verdict::Changed(_) | Verdict::Unusable => true,
        };
        if let Verdict::Changed(changed) = &verdict {
            check.warn_about_changed_key(hostname, port, changed);
            trust.changed = changed.clone().of(hostname, port);
        }

        let mut identities = vec![(hostname, port, verdict)];
        let address = check_host_ip_address(&self.policy, self.host, host_key_alias);
        if let Some(address) = address.as_deref() {
            let port = self.host.port();
            let output = self
                .run_known_hosts_command(address, port, "ADDRESS", &presented, host_key_alias)
                .await?;
            let verdict = check.run(address, port, output.as_deref())?;
            if let Verdict::Changed(changed) = &verdict
                && trust.changed == Changed::No
            {
                check.warn_about_address(hostname, address, changed);
            }
            if stores_address || verdict != Verdict::New {
                identities.push((address, port, verdict));
            }
        }
        let write_path = match method {
            ServerCheckMethod::AcceptNewKnownHostsFile(path) => Some(path),
            ServerCheckMethod::AcceptNewKnownHostsFiles { write_path, .. }
            | ServerCheckMethod::AskKnownHostsFiles { write_path, .. } => write_path.as_ref(),
            ServerCheckMethod::NoCheck => (self.policy.rotation_paths.iter().flatten()).next(),
            _ => None,
        };
        trust
            .stage(
                check,
                &identities,
                write_path.map(String::as_str),
                self.policy.hash_known_hosts,
                self.policy.hides_info,
                super::host_verification::lock_limit(self.policy.connect_timeout),
            )
            .await?;
        Ok(verification)
    }

    fn rotation_paths(&self, method: &ServerCheckMethod) -> Vec<String> {
        if let Some(paths) = self.policy.rotation_paths.as_ref() {
            return paths.clone();
        }
        match method {
            ServerCheckMethod::KnownHostsFile(path)
            | ServerCheckMethod::AcceptNewKnownHostsFile(path) => vec![path.clone()],
            ServerCheckMethod::KnownHostsFiles(paths) => paths.clone(),
            ServerCheckMethod::AcceptNewKnownHostsFiles { files, write_path }
            | ServerCheckMethod::AskKnownHostsFiles { files, write_path } => {
                let mut paths = files.clone();
                if let Some(write_path) = write_path
                    && !paths.contains(write_path)
                {
                    paths.insert(0, write_path.clone());
                }
                paths
            }
            ServerCheckMethod::DefaultKnownHostsFile => {
                crate::ssh::known_hosts::default_user_files()
            }
            _ => Vec::new(),
        }
    }
}

pub(crate) async fn apply_known_hosts_command_order(
    config: &mut Config,
    policy: &KnownHostRuntimePolicy,
    host_key_alias: Option<&str>,
    server_check: &ServerCheckMethod,
) -> Result<(), super::Error> {
    let hostname = host_key_alias.unwrap_or(&policy.target_host);
    let lookup_port = if host_key_alias.is_some() {
        22
    } else {
        policy.target_port
    };
    let mut command_output = None;
    if let Some(command) = policy.known_hosts_command.as_deref() {
        let lookup_host = super::host_verification::known_hosts_entry_name(hostname, lookup_port);
        let local_user = crate::config::get_current_username();
        let local_user_id = local_user_id();
        let local_hostname_fqdn = whoami::hostname().unwrap_or_else(|_| "localhost".to_string());
        let local_hostname = local_hostname_fqdn
            .split('.')
            .next()
            .unwrap_or(&local_hostname_fqdn)
            .to_string();
        let home_dir = dirs::home_dir()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let context = super::known_hosts_command::KnownHostsCommandContext {
            lookup_host: &lookup_host,
            target_host: &policy.target_host,
            original_host: &policy.original_host,
            host_key_alias,
            connection_port: policy.target_port,
            remote_user: &policy.remote_user,
            local_user: &local_user,
            local_user_id: &local_user_id,
            local_hostname: &local_hostname,
            local_hostname_fqdn: &local_hostname_fqdn,
            home_dir: &home_dir,
            jump_host: &policy.jump_host,
            invocation: "ORDER",
            fingerprint: "NONE",
            key_base64: "NONE",
            key_type: "NONE",
            agent: &policy.identity_agent,
        };
        command_output =
            Some(super::known_hosts_command::run_known_hosts_command(command, &context).await?);
    }

    let host = HostName::new(hostname, Some(lookup_port));
    let files = &policy.known_hosts_paths;
    let lookup = look_up(
        &host,
        files,
        command_output.as_deref(),
        Purpose::Certificate,
        check_mode(server_check).unreadable(),
    );
    let lookup = match lookup {
        Ok(lookup) => lookup,
        // A symbolic link to nothing counts when the key is checked.
        Err(unreadable) if unreadable.error.kind() == io::ErrorKind::NotFound => {
            KnownHostsLookup::default()
        }
        Err(unreadable) => return Err(unreadable.report(files)),
    };
    let mut known_algorithms = lookup.key_types();
    let mut has_authority = lookup.has_authority();
    if known_algorithms.is_empty()
        && let Some(check) = &policy.jump_host_key_check
    {
        let (given_algorithms, given_authority) = check.known_algorithms();
        known_algorithms = given_algorithms;
        has_authority |= given_authority;
    }
    prefer_known_host_algorithms(config, &known_algorithms, has_authority);
    Ok(())
}

/// Whether a plain host key of type `offered` is allowed by the resolved
/// plain `HostKeyAlgorithms` list. Any RSA signature variant admits an RSA
/// key, as OpenSSH's `hostkey_accepted_by_hostkeyalgs` does.
fn host_key_algorithm_permitted(
    allowed: &[ssh_key::Algorithm],
    offered: &ssh_key::Algorithm,
) -> bool {
    allowed
        .iter()
        .any(|allowed| is_same_key_type(offered, allowed))
}

/// Whether both can belong to the same key. An RSA key has several algorithms.
fn is_same_key_type(first: &ssh_key::Algorithm, second: &ssh_key::Algorithm) -> bool {
    match (first, second) {
        (ssh_key::Algorithm::Rsa { .. }, ssh_key::Algorithm::Rsa { .. }) => true,
        (first, second) => first == second,
    }
}

/// Whether `method` pins one exact host key, which no CA may widen.
fn method_pins_key(method: &ServerCheckMethod) -> bool {
    matches!(
        method,
        ServerCheckMethod::PublicKey(_) | ServerCheckMethod::PublicKeyFile(_)
    )
}

/// The `%f`, `%K`, and `%t` values a `KnownHostsCommand` invocation receives
/// for the presented host key.
struct PresentedHostKey {
    fingerprint: String,
    key_base64: String,
    key_type: String,
}

impl PresentedHostKey {
    fn plain(key: &russh::keys::PublicKey) -> Result<Self, super::Error> {
        let blob = key
            .to_bytes()
            .map_err(|error| super::Error::KnownHostsCommandFailed {
                reason: format!("could not encode the offered host key: {error}"),
            })?;
        Ok(Self {
            fingerprint: key.fingerprint(russh::keys::HashAlg::Sha256).to_string(),
            key_base64: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, blob),
            key_type: key.algorithm().as_str().to_string(),
        })
    }

    /// As OpenSSH's `load_hostkeys_command` does for a certificate, `%K` is
    /// the certificate blob and `%t` its type, while `%f` fingerprints the
    /// certified key (OpenSSH fingerprints a certificate's plain key).
    fn certificate(certificate: &russh::keys::Certificate) -> Result<Self, super::Error> {
        let blob =
            certificate
                .to_bytes()
                .map_err(|error| super::Error::KnownHostsCommandFailed {
                    reason: format!("could not encode the offered host certificate: {error}"),
                })?;
        let certified_key = russh::keys::PublicKey::new(certificate.public_key().clone(), "");
        Ok(Self {
            fingerprint: certified_key
                .fingerprint(russh::keys::HashAlg::Sha256)
                .to_string(),
            key_base64: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, blob),
            key_type: certificate.algorithm().to_certificate_type(),
        })
    }
}

/// Ask for a key of a known type first, as `order_hostkeyalgs` of OpenSSH does.
///
/// russh sends all names of certificates before those of plain keys, so they
/// cannot be put in between. Without an authority, a certificate only counts for
/// its key, and one of another type would hide the known key. It is not asked
/// for then.
fn prefer_known_host_algorithms(
    config: &mut Config,
    known: &[ssh_key::Algorithm],
    has_authority: bool,
) {
    let matches_known = |candidate: &ssh_key::Algorithm| {
        known
            .iter()
            .any(|algorithm| is_same_key_type(candidate, algorithm))
    };
    let certificates = &config.preferred.host_key_certificates;
    let mut algorithms = certificates.iter().chain(config.preferred.key.iter());
    if algorithms.next().is_none_or(matches_known) || !algorithms.any(matches_known) {
        return;
    }
    if !has_authority {
        let certificates = certificates.iter().filter(|it| matches_known(it));
        config.preferred.host_key_certificates = Cow::Owned(certificates.cloned().collect());
    }
    let mut preferred = config.preferred.key.iter().cloned().collect::<Vec<_>>();
    preferred.sort_by_key(|algorithm| !matches_known(algorithm));
    tracing::debug!(
        "prefer hostkeyalgs: {}",
        preferred
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    config.preferred.key = Cow::Owned(preferred);
}

#[cfg(unix)]
fn local_user_id() -> String {
    // SAFETY: geteuid takes no pointers and has no preconditions.
    unsafe { libc::geteuid() }.to_string()
}

#[cfg(not(unix))]
fn local_user_id() -> String {
    "NONE".to_string()
}

fn check_host_ip_address(
    policy: &KnownHostRuntimePolicy,
    host: SocketAddr,
    host_key_alias: Option<&str>,
) -> Option<String> {
    let address = host.ip().to_string();
    (policy.check_host_ip
        && host_key_alias.is_none()
        && !host.ip().is_unspecified()
        && address != policy.target_host)
        .then_some(address)
}

fn check_mode(mut method: &ServerCheckMethod) -> CheckMode {
    while let ServerCheckMethod::HostKeyAlias { method: inner, .. } = method {
        method = inner;
    }
    match method {
        ServerCheckMethod::NoCheck => CheckMode::NoCheck,
        ServerCheckMethod::AskKnownHostsFiles { .. } => CheckMode::Ask,
        method if method_is_accept_new(method) => CheckMode::AcceptNew,
        _ => CheckMode::Strict,
    }
}

fn method_is_accept_new(method: &ServerCheckMethod) -> bool {
    matches!(
        method,
        ServerCheckMethod::AcceptNewKnownHostsFiles { .. }
            | ServerCheckMethod::AcceptNewKnownHostsFile(_)
            | ServerCheckMethod::AcceptNewInMemory
    )
}

/// Whether `method` pins this key.
fn is_pinned(
    method: &ServerCheckMethod,
    server_key: &russh::keys::PublicKey,
) -> Result<bool, super::Error> {
    let expected = match method {
        ServerCheckMethod::PublicKey(key) => russh::keys::parse_public_key_base64(key),
        ServerCheckMethod::PublicKeyFile(path) => russh::keys::load_public_key(path),
        _ => return Ok(false),
    };
    let expected = expected.map_err(|_| super::Error::ServerCheckFailed)?;
    Ok(expected == *server_key)
}

impl Handler for ClientHandler {
    type Error = super::Error;

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        let is_first = !self.initial_host_key_verified;
        self.finish_host_key_verification(&names.key).await?;
        self.connection_info.update_names(names);
        let version = session.remote_sshid();
        let is_openssh = version.starts_with(b"SSH-2.0-OpenSSH_");
        let is_russh =
            version.starts_with(b"SSH-2.0-russh_") || version.starts_with(b"SSH-2.0-bssh");
        let info = &self.connection_info;
        info.is_openssh.store(is_openssh, Ordering::Release);
        info.is_russh.store(is_russh, Ordering::Release);
        if self.emit_kex_diagnostics.lines || tracing::enabled!(tracing::Level::DEBUG) {
            for line in kex_diagnostic_lines(names) {
                crate::diagnosticln!("{line}");
            }
        }
        if is_first {
            self.emit_kex_diagnostics
                .compression
                .report(&self.hostname, self.host.port(), names);
        }
        Ok(())
    }

    async fn auth_banner(
        &mut self,
        banner: &str,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        let suppress = self.suppress_auth_banner
            || self
                .shown_banners
                .as_ref()
                .is_some_and(|shown| !shown.is_new(&self.hostname, self.host.port(), banner));
        if !suppress {
            crate::utils::diagnostics::write_banner(banner);
        }
        Ok(())
    }

    async fn exit_signal(
        &mut self,
        channel: russh::ChannelId,
        signal_name: russh::Sig,
        _core_dumped: bool,
        error_message: &str,
        lang_tag: &str,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        self.fatal_transport.reasons.record_signal(&signal_name);
        let name = match &signal_name {
            russh::Sig::Custom(name) => name.len(),
            _ => 0,
        };
        let length = name + error_message.len() + lang_tag.len();
        self.signal_texts
            .add(channel, length)
            .map_err(super::Error::IoError)
    }

    async fn channel_close(
        &mut self,
        channel: russh::ChannelId,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        self.signal_texts.forget(channel);
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        match reason {
            DisconnectReason::ReceivedDisconnect(info) => {
                self.fatal_transport.reasons.record_message(&info.message);
                self.fatal_transport.end.record_message();
                Ok(())
            }
            DisconnectReason::Error(error) => {
                self.fatal_transport.record(&error);
                if error.is_silence() {
                    self.fatal_transport.reasons.record_silence(&self.hostname);
                }
                self.fatal_transport.end.record_error(&error);
                Err(error)
            }
        }
    }

    /// A type that bssh does not know is refused in
    /// [`Self::server_channel_open_unknown`], because russh refuses it twice if
    /// this returns false, and servers end the connection then.
    async fn should_accept_unknown_server_channel(
        &mut self,
        _id: russh::ChannelId,
        _channel_type: &str,
    ) -> bool {
        true
    }

    async fn server_channel_open_unknown(
        &mut self,
        _channel: russh::Channel<russh::client::Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(russh::ChannelOpenFailure::UnknownChannelType)
            .await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        let registry = self.remote_forward_registry.clone();
        let connected_address = connected_address.to_string();
        let originator_address = originator_address.to_string();
        async move {
            if registry
                .route(
                    &connected_address,
                    connected_port,
                    &originator_address,
                    originator_port,
                    channel,
                )
                .await
            {
                reply.accept().await;
            } else {
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            }
            Ok(())
        }
    }

    fn server_channel_open_forwarded_streamlocal(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        socket_path: &str,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        let registry = self.remote_forward_registry.clone();
        let socket_path = socket_path.to_string();
        async move {
            if registry.route_streamlocal(&socket_path, channel).await {
                reply.accept().await;
            } else {
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            }
            Ok(())
        }
    }

    fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        let forwarding = self.agent_forwarding.clone();
        // A later key exchange may have shown another key.
        let is_allowed = forwarding.is_enabled() && !self.connection_info.has_changed_key();
        async move {
            if !is_allowed {
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
                return Ok(());
            }

            #[cfg(unix)]
            {
                let Some(socket_path) = forwarding.socket_path() else {
                    tracing::warn!(
                        "The server requested agent forwarding, but the selected agent socket is unavailable"
                    );
                    reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
                    return Ok(());
                };
                let agent = match tokio::net::UnixStream::connect(&socket_path).await {
                    Ok(agent) => agent,
                    Err(error) => {
                        tracing::warn!(
                            path = %socket_path.display(),
                            %error,
                            "Could not connect to the local SSH agent for forwarding"
                        );
                        reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
                        return Ok(());
                    }
                };

                reply.accept().await;
                let binding = forwarding.session_binding();
                tokio::spawn(async move {
                    // Bound here, not above, so a slow agent cannot stall the
                    // session task. Requests wait in the channel until then.
                    let mut agent = russh::keys::agent::client::AgentClient::connect(agent);
                    if let Err(error) = super::authentication::bind_agent_session(
                        &mut agent,
                        binding.as_ref(),
                        true,
                    )
                    .await
                    {
                        tracing::warn!(%error, "Closing the forwarded SSH agent channel");
                        return;
                    }
                    let mut agent = agent.into_inner();
                    let mut stream = channel.into_stream();
                    if let Err(error) = tokio::io::copy_bidirectional(&mut stream, &mut agent).await
                    {
                        tracing::debug!(%error, "SSH agent forwarding channel closed with an I/O error");
                    }
                });
            }

            #[cfg(not(unix))]
            {
                let _ = channel;
                tracing::warn!("SSH agent forwarding requires a Unix-domain agent socket");
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            }

            Ok(())
        }
    }

    async fn check_server_key(
        &mut self,
        server_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if self.pending_host_key.is_some() || self.initial_host_key_verified {
            return Err(super::Error::ServerCheckFailed);
        }
        let mut trust = super::host_verification::HostKeyTrust::default();
        if !self.preflight_server_key(server_key, &mut trust).await? {
            return Ok(false);
        }
        self.pending_host_key = Some(PendingHostKeyVerification::new(server_key, Some(trust)));
        Ok(true)
    }

    /// As OpenSSH does, trust an unchanged key without another check, and
    /// check a different one like that of a new connection.
    async fn check_server_key_rekey(
        &mut self,
        server_key: russh::client::RekeyServerKey<'_>,
    ) -> Result<bool, Self::Error> {
        if self.pending_host_key.is_some() || !self.initial_host_key_verified {
            return Err(super::Error::ServerCheckFailed);
        }
        let presented = server_key.presented;
        let trust = if presented == server_key.previous {
            None
        } else {
            tracing::debug!("The server presents another host key on a re-key");
            let mut trust = super::host_verification::HostKeyTrust::default();
            if !self.preflight_server_key(presented, &mut trust).await? {
                return Ok(false);
            }
            Some(trust)
        };
        self.pending_host_key = Some(PendingHostKeyVerification::new(presented, trust));
        Ok(true)
    }

    fn openssh_ext_host_keys_announced(
        &mut self,
        keys: Vec<russh::keys::PublicKey>,
        _session: &mut russh::client::Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        match self.policy.update_host_keys {
            UpdateHostKeysPolicy::No => return std::future::ready(Ok(())),
            UpdateHostKeysPolicy::Ask => {
                tracing::warn!(
                    "UpdateHostKeys=ask requires a controlling terminal; bssh is non-interactive at the host-key callback and refuses the update"
                );
                return std::future::ready(Ok(()));
            }
            UpdateHostKeysPolicy::Yes => {}
        }
        let keys = keys
            .into_iter()
            .filter(|key| {
                host_key_algorithm_permitted(&self.policy.host_key_algorithms, &key.algorithm())
            })
            // The next connection would refuse such a key.
            .filter(|key| {
                super::rsa_size::check_key(key.key_data(), self.policy.required_rsa_size)
                    .inspect_err(|problem| {
                        tracing::debug!("Ignoring an announced host key: {problem}");
                    })
                    .is_ok()
            })
            .collect::<Vec<_>>();
        if !self.rotation_allowed.load(Ordering::Acquire) || keys.is_empty() {
            return std::future::ready(Ok(()));
        }
        if let Err(error) = super::hostkey_rotation::validate_announced_keys(&keys) {
            tracing::warn!("Ignoring host-key announcement: {error}");
            return std::future::ready(Ok(()));
        }
        if self
            .proof_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            tracing::warn!("Ignoring repeated host-key announcement while proof is pending");
            return std::future::ready(Ok(()));
        }

        let mut method = &self.server_check;
        let mut host_key_alias = None;
        while let ServerCheckMethod::HostKeyAlias {
            alias,
            method: inner,
        } = method
        {
            host_key_alias.get_or_insert(alias.as_str());
            method = inner;
        }
        let hostname = host_key_alias.unwrap_or(&self.hostname).to_string();
        let port = if host_key_alias.is_some() {
            22
        } else {
            self.host.port()
        };
        let paths = self.rotation_paths(method);
        if paths.is_empty() {
            self.proof_in_flight.store(false, Ordering::Release);
            tracing::debug!(
                "UpdateHostKeys is enabled but no writable user known_hosts file is configured"
            );
            return std::future::ready(Ok(()));
        }
        let mut identities = vec![(hostname.clone(), port)];
        if let Some(address) = check_host_ip_address(&self.policy, self.host, host_key_alias) {
            identities.push((address, self.host.port()));
        }
        let current_key = match self.verified_server_key.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => {
                self.proof_in_flight.store(false, Ordering::Release);
                return std::future::ready(Err(super::Error::ServerCheckFailed));
            }
        };
        let Some(current_key) = current_key else {
            self.proof_in_flight.store(false, Ordering::Release);
            return std::future::ready(Ok(()));
        };

        self.hostkey_rotation.submit(PendingHostkeyProof {
            hostname,
            keys,
            known_hosts_paths: paths,
            identities,
            current_key,
            hash_known_hosts: self.policy.hash_known_hosts,
            proof_in_flight: Arc::clone(&self.proof_in_flight),
        });
        std::future::ready(Ok(()))
    }
}

impl ClientHandler {
    /// Complete the host trust of a key exchange before russh uses its keys.
    /// Every exchange presents a host key, which must be of the negotiated
    /// type. Trust is saved only here, and only for a key that is new.
    async fn finish_host_key_verification(
        &mut self,
        negotiated: &russh::keys::Algorithm,
    ) -> Result<(), super::Error> {
        let Some(pending) = self.pending_host_key.take() else {
            return Err(super::Error::ServerCheckFailed);
        };
        super::host_key_type::ensure_host_key_types_match(
            &super::host_key_type::HostKeyType::negotiated(negotiated, pending.certificate),
            &pending.key_type,
        )?;
        if let Some(trust) = pending.trust {
            self.publish_host_key_trust(trust).await?;
        }
        self.initial_host_key_verified = true;
        Ok(())
    }

    async fn publish_host_key_trust(
        &mut self,
        mut trust: super::host_verification::HostKeyTrust,
    ) -> Result<(), super::Error> {
        if let Some(new_key) = trust.question.take() {
            self.ensure_confirmed(new_key)?;
        }
        trust.commit().await?;
        self.limit_if_changed(&trust.changed)?;
        self.connection_info
            .set_host_key(trust.verified_key.clone());
        *self
            .verified_server_key
            .lock()
            .map_err(|_| super::Error::ServerCheckFailed)? = trust.verified_key;
        self.rotation_allowed
            .store(trust.rotation_allowed, Ordering::Release);
        Ok(())
    }

    /// Fail if the user has not agreed to a new key, and leave the question where
    /// the connection was started.
    fn ensure_confirmed(&self, new_key: NewKey) -> Result<(), super::Error> {
        if let Some(decision) = new_key.decision() {
            return decision;
        }
        if self.initial_host_key_verified {
            return Err(new_key.refusal("the server presented it after the login"));
        }
        let error = new_key.refusal("it takes a yes to connect");
        // Only a direct connection has an address of its own.
        let info = self.connection_info.snapshot();
        let address = info.local_address.map(|_| self.host.ip());
        self.question.put(new_key, address, self.policy.batch_mode);
        Err(error)
    }

    /// Limit what the connection is used for if the key has changed, or refuse the
    /// key if the limits would make the connection fail, as OpenSSH does.
    fn limit_if_changed(&self, changed: &Changed) -> Result<(), super::Error> {
        if *changed == Changed::No {
            return Ok(());
        }
        if self.policy.fails_without_forwarding
            && let Changed::Yes { host, port, place } = changed
        {
            let is_jump_host = self.policy.jump_host_name.as_deref();
            crate::diagnosticln!("{}", match is_jump_host {
                Some(name) => format!(
                    "Jump host '{name}' is refused, because nothing is forwarded for a host whose key has changed. If the connection may go on, set ExitOnForwardFailure no in a 'Host {name}' block of ssh_config.",
                    name = crate::ssh::ssh_config::diagnostic::escape_field(name)
                ),
                None => "The host is refused, because nothing is forwarded for a host whose key has changed, and ExitOnForwardFailure is yes.".to_string(),
            });
            return Err(super::Error::HostKeyChanged {
                host: host.clone(),
                port: *port,
                place: Some(place.clone()),
            });
        }
        self.connection_info
            .has_changed_key
            .store(true, Ordering::Release);
        Ok(())
    }

    #[cfg(test)]
    pub(super) async fn verify_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, super::Error> {
        let mut trust = super::host_verification::HostKeyTrust::default();
        let accepted = match self.preflight_server_key(key, &mut trust).await {
            Err(super::Error::HostKeyUnknown { .. }) => false,
            result => result?,
        };
        if accepted {
            self.publish_host_key_trust(trust).await?;
        }
        Ok(accepted)
    }

    /// Check host trust without writing TOFU files, process pins, or publishing
    /// verified connection state. External policy commands run only once.
    async fn preflight_server_key(
        &mut self,
        server_key: &russh::keys::PublicKeyOrCertificate,
        trust: &mut super::host_verification::HostKeyTrust,
    ) -> Result<bool, super::Error> {
        self.ensure_large_enough(server_key)?;
        self.ensure_same_server(server_key)?;
        let result = self.preflight_with_own_settings(server_key, trust).await;
        let Some(check) = &self.policy.jump_host_key_check else {
            return result;
        };
        match &result {
            Ok(true) => {
                let alias = match &self.server_check {
                    ServerCheckMethod::HostKeyAlias { alias, .. } => Some(alias.as_str()),
                    _ => None,
                };
                let address = check_host_ip_address(&self.policy, self.host, alias);
                let address = address.as_deref().map(|it| (it, self.host.port()));
                match check.ensure_not_contradicted(server_key, address, trust.vouched)? {
                    Contradiction::None => {}
                    Contradiction::Irrelevant => trust.forget(),
                    Contradiction::Changed => {
                        trust.forget();
                        if trust.changed == Changed::No {
                            trust.changed = Changed::InFileOfDestination;
                        }
                    }
                }
            }
            Ok(false)
            | Err(
                super::Error::HostKeyUnknown { .. }
                | super::Error::HostKeyChanged { .. }
                | super::Error::HostKeyUnusable { .. },
            ) => {
                check.explain_refusal(server_key);
            }
            Err(_) => {}
        }
        result
    }

    /// Before the login, or another server would get a password.
    fn ensure_same_server(
        &self,
        server_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<(), super::Error> {
        let presented = match server_key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key.key_data(),
            russh::keys::PublicKeyOrCertificate::Certificate(cert) => cert.public_key(),
        };
        match &self.policy.same_host_key {
            Some(expected) if expected != presented => Err(super::Error::HostKeyRefused(
                "the server has another host key, so it may be another host".to_string(),
            )),
            _ => Ok(()),
        }
    }

    /// `RequiredRSASize`. As in OpenSSH, this comes before everything that could
    /// know or trust the key, and applies also if nothing else is checked.
    fn ensure_large_enough(
        &self,
        server_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<(), super::Error> {
        super::rsa_size::check_host_key(server_key, self.policy.required_rsa_size).map_err(
            |problem| super::Error::HostKeyTooSmall {
                host: self.policy.target_host.clone(),
                port: self.policy.target_port,
                jump_host: self.policy.jump_host_name.clone(),
                problem,
            },
        )
    }

    /// [`Self::preflight_server_key`] without the files that only the
    /// destination uses.
    async fn preflight_with_own_settings(
        &mut self,
        server_key: &russh::keys::PublicKeyOrCertificate,
        trust: &mut super::host_verification::HostKeyTrust,
    ) -> Result<bool, super::Error> {
        let mut method = &self.server_check;
        let mut host_key_alias = None;
        while let ServerCheckMethod::HostKeyAlias {
            alias,
            method: inner,
        } = method
        {
            host_key_alias.get_or_insert(alias.as_str());
            method = inner;
        }
        let hostname = host_key_alias.unwrap_or(&self.hostname);
        let port = if host_key_alias.is_some() {
            22
        } else {
            self.host.port()
        };
        let revoked_host_keys = self.policy.revoked_host_keys.files()?;

        // A host certificate is validated against the configured CA lines
        // first. Only when no CA vouches for the host is its certified key
        // compared against ordinary known_hosts entries, as OpenSSH does.
        // The KnownHostsCommand HOSTNAME output gathered for the certificate
        // is reused for that plain-key fallback, so the command runs once.
        let downgraded_certificate_key;
        let mut certificate_command_output: Option<Vec<u8>> = None;
        let server_public_key = match server_key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key,
            russh::keys::PublicKeyOrCertificate::Certificate(cert) => {
                let paths = self.known_hosts_files(method);
                // OpenSSH loads the command output into the same host-key
                // set as the files and passes it the certificate itself. A
                // pinned key consults neither source.
                if !method_pins_key(method) {
                    certificate_command_output = self
                        .run_known_hosts_command_for_certificate(
                            hostname,
                            port,
                            cert,
                            host_key_alias,
                        )
                        .await?;
                }
                let verdict = super::host_certificate::verify_host_certificate(
                    cert,
                    hostname,
                    port,
                    (&paths, check_mode(method).unreadable()),
                    certificate_command_output.as_deref(),
                    &self.policy.ca_signature_algorithms,
                    revoked_host_keys,
                )?;
                match verdict {
                    CertificateVerdict::Accepted => {
                        tracing::debug!(
                            "Host '{hostname}' is known and matches the host certificate '{}'",
                            cert.key_id()
                        );
                        trust.verified_key =
                            Some(russh::keys::PublicKey::new(cert.public_key().clone(), ""));
                        // OpenSSH skips UpdateHostKeys when the host proved
                        // itself with a certificate.
                        trust.rotation_allowed = false;
                        trust.vouched = true;
                        return Ok(true);
                    }
                    CertificateVerdict::Invalid(reason)
                        if !matches!(method, ServerCheckMethod::NoCheck) =>
                    {
                        return Err(super::host_certificate::reject(&reason));
                    }
                    verdict => {
                        if let CertificateVerdict::Invalid(reason) = verdict {
                            crate::diagnosticln!("{reason}. Its key is used instead.");
                        } else {
                            tracing::debug!("No matching CA found. Retry with plain key");
                        }
                        downgraded_certificate_key =
                            russh::keys::PublicKey::new(cert.public_key().clone(), "");
                        // OpenSSH re-applies HostKeyAlgorithms to the plain
                        // key after the downgrade. A certificate-only policy
                        // therefore never falls back to known_hosts or TOFU.
                        let plain_algorithm = downgraded_certificate_key.algorithm();
                        if !host_key_algorithm_permitted(
                            &self.policy.host_key_algorithms,
                            &plain_algorithm,
                        ) {
                            return Err(super::Error::HostKeyRefused(format!(
                                "host key {plain_algorithm} not permitted by HostKeyAlgorithms"
                            )));
                        }
                        // verify_host_certificate already checked this key
                        // against RevokedHostKeys.
                        &downgraded_certificate_key
                    }
                }
            }
        };
        if let russh::keys::PublicKeyOrCertificate::PublicKey { .. } = server_key {
            for revoked_host_keys in revoked_host_keys {
                super::host_certificate::ensure_not_revoked_by_file(
                    revoked_host_keys,
                    &[server_public_key],
                    hostname,
                    port,
                )?;
            }
        }

        if method_pins_key(method) {
            if !is_pinned(method, server_public_key)? {
                return Ok(false);
            }
            trust.verified_key = Some(server_public_key.clone());
            trust.rotation_allowed = true;
            return Ok(true);
        }

        // DNSSEC is evaluated before the KnownHostsCommand KEY lookup and any
        // accept-new write; for certificates the HOSTNAME invocation has
        // already run. Only a DNSSEC-secure, consistently matching RRset accepts
        // immediately, unless the key is revoked. Every other outcome falls
        // back to known_hosts.
        let sshfp = super::sshfp::verify_sshfp(
            &self.policy.target_host,
            server_public_key,
            self.policy.verify_host_key_dns,
        )
        .await;
        let verification = self
            .verify_known_hosts(
                trust,
                method,
                (hostname, port, host_key_alias),
                server_public_key,
                certificate_command_output,
                sshfp,
            )
            .await?;

        trust.verified_key = Some(server_public_key.clone());
        trust.rotation_allowed = verification.eligible_for_rotation;
        trust.vouched = verification.vouched;
        Ok(true)
    }
}

#[cfg(test)]
mod fatal_transport_tests {
    use super::*;
    use crate::ssh::tokio_client::{Error, TransportIntegrityCause};
    #[cfg(unix)]
    use crate::test_helpers::EnvGuard;

    #[test]
    fn first_typed_integrity_cause_is_preserved_and_consumed_once() {
        let state = FatalTransportState::default();
        state.record(&Error::SshError(russh::Error::PacketAuth));
        state.record(&Error::SshError(russh::Error::DecryptionError));

        let error = state
            .take_error()
            .expect("typed packet cause must be recorded");
        assert!(matches!(
            error,
            Error::TransportIntegrity {
                cause: TransportIntegrityCause::PacketAuthentication
            }
        ));
        assert_eq!(
            error.to_string(),
            "Corrupted MAC: message authentication code incorrect"
        );
        assert!(
            state.take_error().is_none(),
            "a fatal cause must not leak into a later failure"
        );
    }

    #[test]
    fn ordinary_auth_and_channel_failures_are_not_mislabeled_as_integrity_errors() {
        let state = FatalTransportState::default();
        state.record(&Error::KeyAuthFailed);
        state.record(&Error::SshError(russh::Error::SendError));

        assert!(state.take_error().is_none());
    }

    #[test]
    fn packet_size_and_invalid_padding_remain_distinct_typed_causes() {
        for (source, expected) in [
            (
                russh::Error::PacketSize(262_145),
                TransportIntegrityCause::PacketSize(262_145),
            ),
            (
                russh::Error::IndexOutOfBounds,
                TransportIntegrityCause::InvalidPadding,
            ),
        ] {
            let state = FatalTransportState::default();
            state.record(&Error::SshError(source));
            assert!(matches!(
                state.take_error(),
                Some(Error::TransportIntegrity { cause }) if cause == expected
            ));
        }
    }

    #[test]
    fn handler_state_is_shared_with_clones_but_fresh_for_each_connection() {
        let address = "127.0.0.1:22".parse().unwrap();
        let first = ClientHandler::new(
            "first.example".to_string(),
            address,
            ServerCheckMethod::NoCheck,
        );
        let first_clone = first.clone();
        let second = ClientHandler::new(
            "second.example".to_string(),
            address,
            ServerCheckMethod::NoCheck,
        );

        first
            .fatal_transport_state()
            .record(&Error::SshError(russh::Error::PacketAuth));

        assert!(matches!(
            first_clone.fatal_transport_state().take_error(),
            Some(Error::TransportIntegrity {
                cause: TransportIntegrityCause::PacketAuthentication
            })
        ));
        assert!(
            second.fatal_transport_state().take_error().is_none(),
            "a reconnect must not inherit a previous connection's fatal cause"
        );
        assert!(
            first.fatal_transport_state().take_error().is_none(),
            "a consumed cause must not be reused by another operation"
        );

        let first_agent = first.agent_forwarding_state();
        assert!(!first_agent.is_enabled());
        let first_lease = first_agent.acquire();
        assert!(first_clone.agent_forwarding_state().is_enabled());
        assert!(
            !second.agent_forwarding_state().is_enabled(),
            "agent forwarding permission must not leak into another connection"
        );
        let second_lease = first_agent.acquire();
        drop(first_lease);
        assert!(
            first_clone.agent_forwarding_state().is_enabled(),
            "another active session must retain permission"
        );
        drop(second_lease);
        assert!(
            !first_clone.agent_forwarding_state().is_enabled(),
            "the final session lease must revoke permission"
        );
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn agent_socket_selection_supports_explicit_paths_and_environment_names() {
        let _variable = EnvGuard::set("BSSH_TEST_FORWARD_AGENT_SOCK", "/tmp/env-agent.sock");
        let _socket = EnvGuard::set("SSH_AUTH_SOCK", "/tmp/environment.sock");
        let own = IdentityAgent::Socket("/tmp/identity-agent.sock".into());
        for (agent, path, expected) in [
            (
                &own,
                Some("/tmp/explicit-agent.sock"),
                Some("/tmp/explicit-agent.sock"),
            ),
            (
                &own,
                Some("$BSSH_TEST_FORWARD_AGENT_SOCK"),
                Some("/tmp/env-agent.sock"),
            ),
            (&own, Some("$BSSH_TEST_NEVER_SET"), None),
            (
                &own,
                Some("$SSH_AUTH_SOCK"),
                Some("/tmp/identity-agent.sock"),
            ),
            (&own, None, Some("/tmp/identity-agent.sock")),
            (
                &IdentityAgent::Environment,
                None,
                Some("/tmp/environment.sock"),
            ),
            (&IdentityAgent::Disabled, None, None),
        ] {
            let state = AgentForwardingState::new(agent.clone(), path.map(str::to_string));
            assert_eq!(state.socket_path(), expected.map(PathBuf::from), "{path:?}");
        }
    }
}

#[cfg(test)]
mod known_host_policy_tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey, PublicKeyOrCertificate};
    use tempfile::tempdir;

    fn key() -> russh::keys::PublicKey {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone()
    }

    #[tokio::test]
    async fn tracked_rotation_is_complete_before_flush_returns() {
        let tasks = HostkeyRotationTasks::new(true);
        let complete = Arc::new(AtomicBool::new(false));
        let task_complete = Arc::clone(&complete);
        tasks.track(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            task_complete.store(true, Ordering::Release);
        }));
        tasks.wait().await;
        assert!(complete.load(Ordering::Acquire));
    }

    #[test]
    fn update_host_keys_ask_is_preserved_as_fail_closed_policy() {
        assert_eq!(
            UpdateHostKeysPolicy::parse("ask"),
            UpdateHostKeysPolicy::Ask
        );
        assert_eq!(
            UpdateHostKeysPolicy::parse("yes"),
            UpdateHostKeysPolicy::Yes
        );
        assert_eq!(UpdateHostKeysPolicy::parse("no"), UpdateHostKeysPolicy::No);
    }

    #[test]
    fn order_prefers_algorithms_backed_by_command_keys() {
        let mut config = Config::default();
        config.preferred.key = Cow::Owned(vec![
            ssh_key::Algorithm::Ed25519,
            ssh_key::Algorithm::Rsa {
                hash: Some(ssh_key::HashAlg::Sha512),
            },
            ssh_key::Algorithm::Dsa,
        ]);
        config.preferred.host_key_certificates = Cow::Borrowed(&[]);
        prefer_known_host_algorithms(&mut config, &[ssh_key::Algorithm::Dsa], false);
        assert_eq!(config.preferred.key[0], ssh_key::Algorithm::Dsa);
        assert_eq!(config.preferred.key[1], ssh_key::Algorithm::Ed25519);
    }

    #[test]
    fn order_asks_for_a_certificate_unless_it_would_hide_a_known_key() {
        let ed25519 = ssh_key::Algorithm::Ed25519;
        let ecdsa = ssh_key::Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP256,
        };
        let rsa = ssh_key::Algorithm::Rsa {
            hash: Some(ssh_key::HashAlg::Sha512),
        };
        let all = [ed25519.clone(), ecdsa.clone(), rsa.clone()];
        let stored_rsa = ssh_key::Algorithm::Rsa { hash: None };
        let only = |algorithm: &ssh_key::Algorithm| vec![algorithm.clone()];
        for (configured, known, has_authority, certificates, first) in [
            // The best type is known, or nothing is known.
            (&all[..], only(&ed25519), false, all.to_vec(), &ed25519),
            (&all, vec![], false, all.to_vec(), &ed25519),
            (&all, vec![], true, all.to_vec(), &ed25519),
            (
                &all,
                only(&ssh_key::Algorithm::Dsa),
                false,
                all.to_vec(),
                &ed25519,
            ),
            // Another type is known.
            (&all, only(&ecdsa), false, only(&ecdsa), &ecdsa),
            (&all, only(&stored_rsa), false, only(&rsa), &rsa),
            (&all, only(&ecdsa), true, all.to_vec(), &ecdsa),
            (&all[..1], only(&ecdsa), false, vec![], &ecdsa),
            (&[], only(&ecdsa), false, vec![], &ecdsa),
        ] {
            let mut config = Config::default();
            config.preferred.key = Cow::Owned(all.to_vec());
            config.preferred.host_key_certificates = Cow::Owned(configured.to_vec());
            prefer_known_host_algorithms(&mut config, &known, has_authority);
            let label = format!("{configured:?}, {known:?}, {has_authority}");
            let preferred = &config.preferred;
            assert_eq!(*preferred.host_key_certificates, certificates, "{label}");
            assert_eq!(&preferred.key[0], first, "{label}");
            assert_eq!(preferred.key.len(), all.len(), "{label}");
        }

        // A list with nothing but certificates stays as it is.
        let mut config = Config::default();
        config.preferred.key = Cow::Borrowed(&[]);
        config.preferred.host_key_certificates = Cow::Owned(only(&ed25519));
        prefer_known_host_algorithms(&mut config, &only(&ecdsa), false);
        assert_eq!(*config.preferred.host_key_certificates, only(&ed25519));
    }

    #[tokio::test]
    async fn check_host_ip_rejects_a_conflicting_address_key() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let directory = tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        let offered = key();
        let wrong_address_key = key();
        std::fs::write(
            &path,
            format!(
                "node.example {}\n127.0.0.1 {}\n",
                offered.to_openssh().unwrap(),
                wrong_address_key.to_openssh().unwrap()
            ),
        )
        .unwrap();

        let mut policy = KnownHostRuntimePolicy::unconfigured("remote", "node.example", 22);
        policy.check_host_ip = true;
        let mut handler = ClientHandler::new_with_policy(
            "node.example".to_string(),
            "127.0.0.1:22".parse().unwrap(),
            ServerCheckMethod::KnownHostsFile(path.to_string_lossy().into_owned()),
            policy,
        );

        let error = handler
            .verify_server_key(&PublicKeyOrCertificate::from(offered))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            super::super::Error::HostKeyChanged {
                ref host,
                port: 22,
                ..
            } if host == "127.0.0.1"
        ));
    }

    #[tokio::test]
    async fn hashed_alias_write_uses_alias_identity_and_selected_path() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let directory = tempdir().unwrap();
        let path = directory.path().join("selected-known-hosts");
        let offered = key();
        let mut policy = KnownHostRuntimePolicy::unconfigured("remote", "real.example", 2222);
        policy.hash_known_hosts = true;
        policy.check_host_ip = true;
        let method = ServerCheckMethod::HostKeyAlias {
            alias: "shared-alias".to_string(),
            method: Box::new(ServerCheckMethod::AcceptNewKnownHostsFile(
                path.to_string_lossy().into_owned(),
            )),
        };
        let mut handler = ClientHandler::new_with_policy(
            "real.example".to_string(),
            "192.0.2.5:2222".parse().unwrap(),
            method,
            policy,
        );

        assert!(
            handler
                .verify_server_key(&PublicKeyOrCertificate::from(offered.clone()))
                .await
                .unwrap()
        );

        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(contents.starts_with("|1|"));
        assert!(!contents.contains("shared-alias"));
        assert!(!contents.contains("real.example"));
        let files = [path.to_string_lossy().into_owned()];
        let stored_keys = |hostname, port| {
            let host = HostName::new(hostname, port);
            let lookup = look_up(&host, &files, None, Purpose::Key, Unreadable::IsError).unwrap();
            lookup.key_types().len()
        };
        assert_eq!(stored_keys("shared-alias", None), 1);
        assert_eq!(stored_keys("real.example", Some(2222)), 0);
        assert_eq!(
            stored_keys("192.0.2.5", Some(2222)),
            0,
            "HostKeyAlias must suppress CheckHostIP writes"
        );
    }
    #[test]
    fn order_eligibility_preserves_raw_host_key_algorithm_modifiers() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        for (directive, expected) in [
            (None, true),
            (Some("+ssh-rsa"), true),
            (Some("-ssh-rsa"), true),
            (Some("ssh-ed25519,rsa-sha2-512"), false),
        ] {
            let body = directive
                .map(|value| format!("Host node\n    HostKeyAlgorithms {value}\n"))
                .unwrap_or_else(|| "Host node\n".to_string());
            let config = SshConfig::parse(&body).unwrap();
            let resolved = SshConnectionConfigResolver::new()
                .with_ssh_config(Some(config))
                .resolve_for_host("node");
            assert_eq!(
                resolved.order_host_key_algorithms, expected,
                "{directive:?}"
            );
            if directive == Some("+ssh-rsa") {
                assert!(
                    resolved
                        .host_key_preferences
                        .as_ref()
                        .expect("modifier must materialize preferences")
                        .contains(&ssh_key::Algorithm::Rsa { hash: None })
                );
            }
        }
    }

    #[test]
    fn order_reads_alias_and_nondefault_port_from_multiple_stores() {
        let directory = tempdir().unwrap();
        let first = directory.path().join("known_hosts");
        let second = directory.path().join("ssh_known_hosts");
        let ed25519 = key();
        let ecdsa = PrivateKey::random(
            &mut rand::rng(),
            Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256,
            },
        )
        .unwrap()
        .public_key()
        .clone();
        std::fs::write(
            &first,
            format!("[node.example]:2222 {}\n", ed25519.to_openssh().unwrap()),
        )
        .unwrap();
        std::fs::write(
            &second,
            format!(
                "[node.example]:2222 {}\nshared-alias {}\n",
                ecdsa.to_openssh().unwrap(),
                ecdsa.to_openssh().unwrap()
            ),
        )
        .unwrap();
        let paths = [
            first.to_string_lossy().into_owned(),
            second.to_string_lossy().into_owned(),
        ];

        let types = |hostname, port| {
            let host = HostName::new(hostname, Some(port));
            let lookup = look_up(&host, &paths, None, Purpose::Key, Unreadable::IsError).unwrap();
            lookup.key_types()
        };
        let algorithms = types("node.example", 2222);
        assert!(algorithms.contains(&ssh_key::Algorithm::Ed25519));
        assert!(algorithms.contains(&ssh_key::Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP256,
        }));
        assert_eq!(
            types("shared-alias", 22),
            vec![ssh_key::Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256,
            }]
        );
    }

    #[test]
    fn ssh_rsa_sha1_is_not_default_but_remains_explicitly_available() {
        let legacy = ssh_key::Algorithm::Rsa { hash: None };
        let defaults = SshConnectionConfig::new().to_russh_config();
        assert!(!defaults.preferred.key.contains(&legacy));

        let opted_in = SshConnectionConfig::new()
            .with_algorithm_preferences(None, None, None, Some(vec![legacy.clone()]))
            .to_russh_config();
        assert_eq!(opted_in.preferred.key.as_ref(), &[legacy]);
    }
    #[test]
    fn host_key_alias_disables_address_verification_and_rotation_identity() {
        let mut policy = KnownHostRuntimePolicy::unconfigured("remote", "real.example", 2222);
        policy.check_host_ip = true;
        let address: SocketAddr = "192.0.2.5:2222".parse().unwrap();
        assert_eq!(
            check_host_ip_address(&policy, address, Some("shared-alias")),
            None
        );
        assert_eq!(
            check_host_ip_address(&policy, address, None).as_deref(),
            Some("192.0.2.5")
        );
    }
    /// A handler for `node.example` at 192.0.2.5 with `CheckHostIP yes` that
    /// stores new keys in `path`.
    fn accept_new_handler(path: &std::path::Path, hash_known_hosts: bool) -> ClientHandler {
        let mut policy = KnownHostRuntimePolicy::unconfigured("remote", "node.example", 22);
        policy.check_host_ip = true;
        policy.hash_known_hosts = hash_known_hosts;
        ClientHandler::new_with_policy(
            "node.example".to_string(),
            "192.0.2.5:22".parse().unwrap(),
            ServerCheckMethod::AcceptNewKnownHostsFile(path.to_string_lossy().into_owned()),
            policy,
        )
    }

    async fn check(
        handler: &ClientHandler,
        trust: &mut HostKeyTrust,
        key: &russh::keys::PublicKey,
        sshfp: super::super::sshfp::SshfpDecision,
    ) -> Result<HostVerification, super::super::Error> {
        let target = ("node.example", 22, None);
        handler
            .verify_known_hosts(trust, &handler.server_check, target, key, None, sshfp)
            .await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dns_secure_only_match_skips_lookup_address_and_tofu() {
        use super::super::sshfp::SshfpDecision;

        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let directory = tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        let marker = directory.path().join("called");
        let offered = key();
        for (sshfp, is_called) in [
            (SshfpDecision::Accept, false),
            // A mismatch, a bogus or an insecure answer.
            (SshfpDecision::Continue, true),
        ] {
            let mut handler = accept_new_handler(&path, false);
            handler.policy.known_hosts_command =
                Some(format!("/usr/bin/touch {}", marker.display()));
            let mut trust = HostKeyTrust::default();
            check(&handler, &mut trust, &offered, sshfp).await.unwrap();
            assert!(!path.exists(), "the check itself stores nothing");
            trust.commit().await.unwrap();
            assert_eq!(marker.exists(), is_called);
            assert_eq!(path.exists(), is_called);
        }
    }

    #[tokio::test]
    async fn a_revoked_key_is_refused_whatever_dns_says() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let directory = tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        let offered = key();
        let line = format!("@revoked *.example {}\n", offered.to_openssh().unwrap());
        std::fs::write(&path, line).unwrap();
        let handler = accept_new_handler(&path, false);
        let accept = super::super::sshfp::SshfpDecision::Accept;
        let result = check(&handler, &mut HostKeyTrust::default(), &offered, accept).await;
        assert!(matches!(
            result,
            Err(super::super::Error::HostKeyRevoked { .. })
        ));
    }

    #[tokio::test]
    async fn check_host_ip_conflict_leaves_unknown_hostname_unrecorded() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let directory = tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        let original = format!("192.0.2.5 {}\n", key().to_openssh().unwrap());
        std::fs::write(&path, &original).unwrap();
        let mut trust = HostKeyTrust::default();
        let result = check(
            &accept_new_handler(&path, false),
            &mut trust,
            &key(),
            super::super::sshfp::SshfpDecision::Continue,
        )
        .await;
        assert!(matches!(
            result,
            Err(super::super::Error::HostKeyChanged { ref host, .. }) if host == "192.0.2.5"
        ));
        trust.commit().await.unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), original);
    }

    #[tokio::test]
    async fn check_host_ip_records_both_unknown_identities_atomically() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let directory = tempdir().unwrap();
        let offered = key();
        for hash_known_hosts in [false, true] {
            let path = directory
                .path()
                .join(format!("known_hosts-{hash_known_hosts}"));
            let handler = accept_new_handler(&path, hash_known_hosts);
            let mut trust = HostKeyTrust::default();
            let decision = super::super::sshfp::SshfpDecision::Continue;
            check(&handler, &mut trust, &offered, decision)
                .await
                .unwrap();
            assert!(!path.exists());
            trust.commit().await.unwrap();
            let contents = std::fs::read_to_string(&path).unwrap();
            assert_eq!(contents.lines().count(), 2);
            if hash_known_hosts {
                assert!(contents.lines().all(|line| line.starts_with("|1|")));
            }
            let files = [path.to_string_lossy().into_owned()];
            for identity in ["node.example", "192.0.2.5"] {
                let check = KeyCheck {
                    key: &offered,
                    files: &files,
                    mode: CheckMode::Strict,
                };
                assert!(matches!(
                    check.run(identity, 22, None),
                    Ok(Verdict::Known { .. })
                ));
            }
        }
    }
}

#[cfg(test)]
mod revoked_host_keys_policy_tests {
    use super::*;

    fn policy(templates: &[&str]) -> RevokedHostKeysPolicy {
        RevokedHostKeysPolicy::from_templates(
            &templates
                .iter()
                .map(|template| (*template).to_string())
                .collect::<Vec<_>>(),
            &SshConnectionConfig::default(),
            "node1.example.com",
            22,
            "user",
        )
    }

    #[test]
    fn none_and_dev_null_disable_revocation() {
        for templates in [&[][..], &["none"], &["NONE"], &["/dev/null"]] {
            let policy = policy(templates);
            assert_eq!(policy, RevokedHostKeysPolicy::Disabled, "{templates:?}");
            assert!(matches!(policy.files(), Ok([])));
        }
    }

    #[test]
    fn expanded_path_is_consulted() {
        let policy = policy(&["/etc/ssh/revoked_%h", "/etc/ssh/revoked_all"]);
        assert_eq!(
            policy.files().unwrap(),
            ["/etc/ssh/revoked_node1.example.com", "/etc/ssh/revoked_all"]
        );
    }

    #[test]
    fn unexpandable_path_fails_closed_instead_of_disabling_revocation() {
        for templates in [
            &["${BSSH_TEST_UNSET_REVOKED_HOST_KEYS_7F3A}/revoked"][..],
            &["/etc/ssh/revoked_%Z"],
            &["/etc/ssh/revoked", "/etc/ssh/revoked_%Z"],
            &["/etc/ssh/revoked_%Z", "/etc/ssh/revoked"],
            &["none", "/etc/ssh/revoked"],
        ] {
            let policy = policy(templates);
            assert!(
                matches!(policy, RevokedHostKeysPolicy::Unusable(_)),
                "{templates:?}: {policy:?}"
            );
            assert!(matches!(
                policy.files(),
                Err(super::super::Error::HostKeyRefused(_))
            ));
        }
    }

    fn revoked_key_line(key: &russh::keys::PrivateKey) -> String {
        format!("{}\n", key.public_key().to_openssh().unwrap())
    }

    /// Resolve `RevokedHostKeys {value}` through ssh_config and verify `key`
    /// against a known_hosts file that trusts it, so only the revocation
    /// list can refuse it.
    async fn check_with_revoked_host_keys(
        value: &str,
        key: &russh::keys::PrivateKey,
    ) -> Result<bool, super::super::Error> {
        let dir = tempfile::tempdir().unwrap();
        let known_hosts = dir.path().join("known_hosts");
        std::fs::write(
            &known_hosts,
            format!(
                "node1.example.com {}\n",
                key.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();
        let config = crate::ssh::ssh_config::SshConfig::parse(&format!(
            "Host node1.example.com\n    RevokedHostKeys {value}\n"
        ))
        .unwrap();
        let resolved = SshConnectionConfigResolver::new()
            .with_ssh_config(Some(config))
            .resolve_for_host("node1.example.com");
        let policy = KnownHostRuntimePolicy::from_config(
            &resolved,
            "user",
            "node1.example.com",
            "node1.example.com",
            22,
        );
        ClientHandler::new_with_policy(
            "node1.example.com".into(),
            "127.0.0.1:22".parse().unwrap(),
            ServerCheckMethod::KnownHostsFile(known_hosts.to_str().unwrap().to_string()),
            policy,
        )
        .verify_server_key(&russh::keys::PublicKeyOrCertificate::PublicKey {
            key: key.public_key().clone(),
            hash_alg: None,
        })
        .await
    }

    fn generate_key() -> russh::keys::PrivateKey {
        russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap()
    }

    /// Two revocation files, each listing one key, plus a key in neither.
    fn two_revocation_files() -> (tempfile::TempDir, String, [russh::keys::PrivateKey; 3]) {
        let dir = tempfile::tempdir().unwrap();
        let keys = [generate_key(), generate_key(), generate_key()];
        let first = dir.path().join("revoked_a");
        let second = dir.path().join("revoked_b");
        std::fs::write(&first, revoked_key_line(&keys[0])).unwrap();
        std::fs::write(&second, revoked_key_line(&keys[1])).unwrap();
        let value = format!("{} {}", first.display(), second.display());
        (dir, value, keys)
    }

    #[tokio::test]
    async fn revoked_host_keys_list_refuses_a_key_listed_only_in_the_first_file() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (_dir, value, [only_in_first, _, unlisted]) = two_revocation_files();
        let result = check_with_revoked_host_keys(&value, &only_in_first).await;
        assert!(
            matches!(result, Err(super::super::Error::HostKeyRevoked { .. })),
            "a key revoked only by the first file must be refused, got {result:?}"
        );
        let result = check_with_revoked_host_keys(&value, &unlisted).await;
        assert!(matches!(result, Ok(true)), "{result:?}");
    }

    #[tokio::test]
    async fn revoked_host_keys_list_refuses_a_key_listed_only_in_the_second_file() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (_dir, value, [_, only_in_second, _]) = two_revocation_files();
        let result = check_with_revoked_host_keys(&value, &only_in_second).await;
        assert!(
            matches!(result, Err(super::super::Error::HostKeyRevoked { .. })),
            "a key revoked only by the second file must be refused, got {result:?}"
        );
    }

    /// The program ends before it connects, but users of the library get here.
    #[tokio::test]
    async fn a_path_without_a_meaning_refuses_every_host_key() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let key = generate_key();
        for option in [
            "UserKnownHostsFile",
            "GlobalKnownHostsFile",
            "RevokedHostKeys",
        ] {
            let own = match option {
                "RevokedHostKeys" => String::new(),
                _ => format!("none\n    {option} "),
            };
            let value = format!("{own}/a ${{BSSH_TEST_NOT_SET}}/b");
            let result = check_with_revoked_host_keys(&value, &key).await;
            let expected = format!(
                "{option} '${{BSSH_TEST_NOT_SET}}/b' cannot be used: the environment variable BSSH_TEST_NOT_SET is not set"
            );
            assert!(
                matches!(&result, Err(super::super::Error::HostKeyRefused(text)) if *text == expected),
                "{result:?}"
            );
        }
    }

    #[tokio::test]
    async fn unreadable_or_krl_file_anywhere_in_the_list_refuses_every_host_key() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty");
        std::fs::write(&empty, "# nothing revoked\n").unwrap();
        let krl = dir.path().join("krl");
        std::fs::write(&krl, b"SSHKRL\n\0\0\0\0\x01").unwrap();
        let missing = dir.path().join("missing");
        let key = generate_key();
        let result = check_with_revoked_host_keys(&empty.display().to_string(), &key).await;
        assert!(matches!(result, Ok(true)), "{result:?}");
        for bad in [&krl, &missing] {
            for value in [
                format!("{} {}", bad.display(), empty.display()),
                format!("{} {}", empty.display(), bad.display()),
            ] {
                let result = check_with_revoked_host_keys(&value, &key).await;
                assert!(
                    matches!(result, Err(super::super::Error::HostKeyRefused(_))),
                    "RevokedHostKeys {value}: must fail closed, got {result:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod host_certificate_policy_tests {
    use super::*;
    use russh::keys::ssh_key::certificate::{Builder, CertType};
    use russh::keys::{PrivateKey, PublicKeyOrCertificate};

    fn generate_key() -> PrivateKey {
        PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap()
    }

    fn host_certificate(subject: &PrivateKey, ca: &PrivateKey) -> PublicKeyOrCertificate {
        let mut builder =
            Builder::new_with_random_nonce(&mut rand::rng(), subject.public_key(), 0, u64::MAX)
                .unwrap();
        builder.cert_type(CertType::Host).unwrap();
        builder.valid_principal("node1.example.com").unwrap();
        PublicKeyOrCertificate::Certificate(builder.sign(ca).unwrap())
    }

    fn handler(method: ServerCheckMethod, policy: KnownHostRuntimePolicy) -> ClientHandler {
        ClientHandler::new_with_policy(
            "node1.example.com".into(),
            "127.0.0.1:22".parse().unwrap(),
            method,
            policy,
        )
    }

    fn policy() -> KnownHostRuntimePolicy {
        KnownHostRuntimePolicy::unconfigured("user", "node1.example.com", 22)
    }

    fn write(dir: &tempfile::TempDir, name: &str, contents: String) -> String {
        let path = dir.path().join(name);
        std::fs::write(&path, contents).unwrap();
        path.to_str().unwrap().to_string()
    }

    /// OpenSSH re-applies HostKeyAlgorithms after dropping an untrusted
    /// certificate to its plain key, so a certificate-only policy never
    /// falls back to known_hosts or trust on first use.
    #[tokio::test]
    async fn certificate_only_policy_refuses_the_downgraded_plain_key() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (ca, subject) = (generate_key(), generate_key());
        let cert = host_certificate(&subject, &ca);
        let dir = tempfile::tempdir().unwrap();
        let known_hosts = write(
            &dir,
            "known_hosts",
            format!(
                "node1.example.com {}\n",
                subject.public_key().to_openssh().unwrap()
            ),
        );

        let mut certificate_only = policy();
        certificate_only.host_key_algorithms = Vec::new();
        for method in [
            ServerCheckMethod::KnownHostsFile(known_hosts.clone()),
            ServerCheckMethod::AcceptNewInMemory,
        ] {
            let result = handler(method.clone(), certificate_only.clone())
                .verify_server_key(&cert)
                .await;
            assert!(
                matches!(result, Err(super::super::Error::HostKeyRefused(_))),
                "{method:?}: a certificate-only HostKeyAlgorithms must not accept the plain key, got {result:?}"
            );
        }

        let result = handler(ServerCheckMethod::KnownHostsFile(known_hosts), policy())
            .verify_server_key(&cert)
            .await;
        assert!(
            matches!(result, Ok(true)),
            "the default policy permits the plain key, got {result:?}"
        );
    }

    /// A pinned key is not widened by a CA line in the configured
    /// known_hosts stores.
    #[tokio::test]
    async fn pinned_key_ignores_certificate_authorities() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (ca, subject, pinned) = (generate_key(), generate_key(), generate_key());
        let cert = host_certificate(&subject, &ca);
        let dir = tempfile::tempdir().unwrap();
        let known_hosts = write(
            &dir,
            "known_hosts",
            format!(
                "@cert-authority *.example.com {}\n",
                ca.public_key().to_openssh().unwrap()
            ),
        );
        let mut with_ca = policy();
        with_ca.known_hosts_paths = vec![known_hosts];

        let base64 = |key: &PrivateKey| {
            key.public_key()
                .to_openssh()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .to_string()
        };
        let result = handler(
            ServerCheckMethod::PublicKey(base64(&pinned)),
            with_ca.clone(),
        )
        .verify_server_key(&cert)
        .await;
        assert!(
            matches!(result, Ok(false)),
            "a CA-signed certificate must not satisfy a pin on another key, got {result:?}"
        );
        let result = handler(ServerCheckMethod::PublicKey(base64(&subject)), with_ca)
            .verify_server_key(&cert)
            .await;
        assert!(
            matches!(result, Ok(true)),
            "the certified key still satisfies a pin on itself, got {result:?}"
        );
    }

    /// RevokedHostKeys applies even with StrictHostKeyChecking=no, as in
    /// OpenSSH, and wrapping the revoked key in a certificate does not skip it.
    #[tokio::test]
    async fn no_check_still_honors_revoked_host_keys_for_certificates() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (ca, subject) = (generate_key(), generate_key());
        let cert = host_certificate(&subject, &ca);
        let dir = tempfile::tempdir().unwrap();
        let revoked = write(
            &dir,
            "revoked",
            format!("{}\n", subject.public_key().to_openssh().unwrap()),
        );
        let mut revoking = policy();
        revoking.revoked_host_keys = RevokedHostKeysPolicy::Files(vec![revoked]);
        let result = handler(ServerCheckMethod::NoCheck, revoking.clone())
            .verify_server_key(&cert)
            .await;
        assert!(
            matches!(result, Err(super::super::Error::HostKeyRevoked { .. })),
            "a revoked certified key is refused under NoCheck, got {result:?}"
        );
        let result = handler(ServerCheckMethod::NoCheck, policy())
            .verify_server_key(&cert)
            .await;
        assert!(matches!(result, Ok(true)), "{result:?}");
    }

    fn certificate_for(
        subject: &PrivateKey,
        ca: &PrivateKey,
        principal: &str,
    ) -> PublicKeyOrCertificate {
        let mut builder =
            Builder::new_with_random_nonce(&mut rand::rng(), subject.public_key(), 0, u64::MAX)
                .unwrap();
        builder.cert_type(CertType::Host).unwrap();
        builder.valid_principal(principal).unwrap();
        PublicKeyOrCertificate::Certificate(builder.sign(ca).unwrap())
    }

    fn openssh_line(prefix: &str, key: &PrivateKey) -> String {
        format!("{prefix} {}", key.public_key().to_openssh().unwrap())
    }

    /// A KnownHostsCommand that prints `output` and logs `%I %t %K` of every
    /// invocation, with a known_hosts file that holds nothing for the host.
    #[cfg(unix)]
    fn command_policy(
        dir: &tempfile::TempDir,
        output: &[String],
    ) -> (
        KnownHostRuntimePolicy,
        ServerCheckMethod,
        std::path::PathBuf,
    ) {
        use std::os::unix::fs::PermissionsExt;
        let output_path = write(dir, "command-output", format!("{}\n", output.join("\n")));
        let log = dir.path().join("command-log");
        let script = dir.path().join("known-hosts-command");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s %s %s\\n' \"$1\" \"$2\" \"$3\" >> '{}'\ncat '{output_path}'\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let known_hosts = write(dir, "known_hosts", String::new());
        let mut policy = policy();
        policy.known_hosts_command = Some(format!("{} %I %t %K", script.display()));
        (policy, ServerCheckMethod::KnownHostsFile(known_hosts), log)
    }

    #[cfg(unix)]
    fn invocations(log: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn certificate_base64(cert: &PublicKeyOrCertificate) -> String {
        let PublicKeyOrCertificate::Certificate(cert) = cert else {
            unreachable!("a certificate is built above");
        };
        cert.to_openssh()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .to_string()
    }

    /// OpenSSH loads KnownHostsCommand output into the same host-key set it
    /// checks certificates against, so a CA printed only by the command
    /// vouches for the host. The command sees the certificate itself.
    #[cfg(unix)]
    #[tokio::test]
    async fn known_hosts_command_certificate_authority_vouches_for_the_certificate() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (ca, subject) = (generate_key(), generate_key());
        let cert = certificate_for(&subject, &ca, "node1.example.com");
        let dir = tempfile::tempdir().unwrap();
        let (policy, method, log) =
            command_policy(&dir, &[openssh_line("@cert-authority *.example.com", &ca)]);
        let result = handler(method, policy.clone())
            .verify_server_key(&cert)
            .await;
        assert!(
            matches!(result, Ok(true)),
            "a CA printed by KnownHostsCommand must vouch for the certificate, got {result:?}"
        );
        assert_eq!(
            invocations(&log),
            vec![format!(
                "HOSTNAME ssh-ed25519-cert-v01@openssh.com {}",
                certificate_base64(&cert)
            )],
            "the command runs once and receives the certificate as %t and %K"
        );

        // A pinned key is not widened by a CA in the command output either.
        let pinned = generate_key()
            .public_key()
            .to_openssh()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .to_string();
        let result = handler(ServerCheckMethod::PublicKey(pinned), policy)
            .verify_server_key(&cert)
            .await;
        assert!(matches!(result, Ok(false)), "{result:?}");
    }

    /// A certificate from a CA the command trusts gets every check a file CA
    /// line gets, and a failure is not downgraded to the certified plain key
    /// even when the command also prints that key.
    #[cfg(unix)]
    #[tokio::test]
    async fn known_hosts_command_certificate_with_wrong_principal_is_not_downgraded() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (ca, subject) = (generate_key(), generate_key());
        let cert = certificate_for(&subject, &ca, "other.example.com");
        let dir = tempfile::tempdir().unwrap();
        let (policy, method, _log) = command_policy(
            &dir,
            &[
                openssh_line("@cert-authority *.example.com", &ca),
                openssh_line("node1.example.com", &subject),
            ],
        );
        let result = handler(method, policy).verify_server_key(&cert).await;
        assert!(
            matches!(result, Err(super::super::Error::HostKeyRefused(_))),
            "an invalid certificate from a command-trusted CA must be refused, got {result:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn known_hosts_command_revoked_ca_refuses_the_certificate() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (ca, subject) = (generate_key(), generate_key());
        let cert = certificate_for(&subject, &ca, "node1.example.com");
        let dir = tempfile::tempdir().unwrap();
        let (policy, method, _log) = command_policy(
            &dir,
            &[
                openssh_line("@cert-authority *.example.com", &ca),
                openssh_line("@revoked *", &ca),
            ],
        );
        let result = handler(method, policy).verify_server_key(&cert).await;
        assert!(
            matches!(result, Err(super::super::Error::HostKeyRevoked { .. })),
            "a @revoked CA in the command output must refuse the certificate, got {result:?}"
        );
    }

    /// With no CA for the host, the certified key is checked as a plain key
    /// against the same command output; the command is not run twice.
    #[cfg(unix)]
    #[tokio::test]
    async fn known_hosts_command_output_is_reused_for_the_plain_key_fallback() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (ca, subject) = (generate_key(), generate_key());
        let cert = certificate_for(&subject, &ca, "node1.example.com");
        let dir = tempfile::tempdir().unwrap();
        let (policy, method, log) =
            command_policy(&dir, &[openssh_line("node1.example.com", &subject)]);
        let result = handler(method, policy).verify_server_key(&cert).await;
        assert!(
            matches!(result, Ok(true)),
            "the downgraded plain key matches the command output, got {result:?}; invocations: {:?}; command output: {:?}",
            invocations(&log),
            std::fs::read_to_string(dir.path().join("command-output"))
        );
        let calls = invocations(&log);
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert!(
            calls[0].starts_with("HOSTNAME ssh-ed25519-cert-v01@openssh.com "),
            "{calls:?}"
        );
    }
}

#[cfg(test)]
mod negotiated_host_key_type_tests {
    use super::*;
    use russh::keys::ssh_key::EcdsaCurve;
    use russh::keys::ssh_key::certificate::{Builder, CertType};
    use russh::keys::{Algorithm, PrivateKey, PublicKeyOrCertificate};

    fn handler() -> ClientHandler {
        ClientHandler::new_with_policy(
            "node1.example.com".into(),
            "127.0.0.1:22".parse().unwrap(),
            ServerCheckMethod::NoCheck,
            KnownHostRuntimePolicy::unconfigured("user", "node1.example.com", 22),
        )
    }

    fn ed25519() -> PrivateKey {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
    }

    /// Even with StrictHostKeyChecking off, a key of a type the exchange did
    /// not negotiate is refused before persistence or authentication.
    #[tokio::test]
    async fn check_server_key_refuses_a_key_of_another_type_than_negotiated() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let offered = PublicKeyOrCertificate::from(ed25519().public_key().clone());
        let p256 = Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        };
        let mut mismatched = handler();
        assert!(mismatched.check_server_key(&offered).await.unwrap());
        let error = mismatched
            .finish_host_key_verification(&p256)
            .await
            .unwrap_err();
        assert!(
            matches!(
                &error,
                super::super::Error::HostKeyTypeMismatch { negotiated, received }
                    if negotiated == "ecdsa-sha2-nistp256" && received == "ssh-ed25519"
            ),
            "{error:?}"
        );

        let mut matching = handler();
        assert!(matching.check_server_key(&offered).await.unwrap());
        matching
            .finish_host_key_verification(&Algorithm::Ed25519)
            .await
            .unwrap();
        assert!(
            handler()
                .finish_host_key_verification(&Algorithm::Ed25519)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn check_server_key_refuses_a_certificate_for_another_key_type() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let mut builder =
            Builder::new_with_random_nonce(&mut rand::rng(), ed25519().public_key(), 0, u64::MAX)
                .unwrap();
        builder.cert_type(CertType::Host).unwrap();
        builder.valid_principal("node1.example.com").unwrap();
        let certificate = PublicKeyOrCertificate::Certificate(builder.sign(&ed25519()).unwrap());
        let rsa = Algorithm::Rsa {
            hash: Some(russh::keys::HashAlg::Sha512),
        };
        let mut mismatched = handler();
        assert!(mismatched.check_server_key(&certificate).await.unwrap());
        let error = mismatched
            .finish_host_key_verification(&rsa)
            .await
            .unwrap_err();
        assert!(
            matches!(
                &error,
                super::super::Error::HostKeyTypeMismatch { negotiated, received }
                    if negotiated == "rsa-sha2-512-cert-v01@openssh.com"
                        && received == "ssh-ed25519-cert-v01@openssh.com"
            ),
            "{error:?}"
        );
        let mut matching = handler();
        assert!(matching.check_server_key(&certificate).await.unwrap());
        matching
            .finish_host_key_verification(&Algorithm::Ed25519)
            .await
            .unwrap();
    }
}

#[cfg(test)]
mod staged_host_key_tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey, PublicKeyBase64, PublicKeyOrCertificate};

    fn key() -> russh::keys::PublicKey {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone()
    }

    fn handler(method: ServerCheckMethod) -> ClientHandler {
        ClientHandler::new(
            "staged.example".into(),
            "127.0.0.1:22".parse().unwrap(),
            method,
        )
    }

    fn wrong_algorithm() -> Algorithm {
        Algorithm::Ecdsa {
            curve: russh::keys::ssh_key::EcdsaCurve::NistP256,
        }
    }

    #[tokio::test]
    async fn mismatch_never_persists_tofu_or_a_process_pin() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("not-created/known_hosts");
        let method =
            ServerCheckMethod::AcceptNewKnownHostsFile(path.to_string_lossy().into_owned());
        let rejected = key();
        let mut first = handler(method.clone());
        assert!(first.check_server_key(&rejected.into()).await.unwrap());
        assert!(
            !path.parent().unwrap().exists(),
            "preflight must not create even a lock directory"
        );
        assert!(first.verified_server_key.lock().unwrap().is_none());
        assert!(!first.rotation_allowed.load(Ordering::Acquire));
        assert!(matches!(
            first.finish_host_key_verification(&wrong_algorithm()).await,
            Err(super::super::Error::HostKeyTypeMismatch { .. })
        ));
        assert!(!path.parent().unwrap().exists());
        assert!(!first.initial_host_key_verified);
        assert!(
            first
                .finish_host_key_verification(&Algorithm::Ed25519)
                .await
                .is_err()
        );

        // A failed negotiation must not pin its key in memory either.
        let accepted = key();
        let mut second = handler(method);
        assert!(
            second
                .check_server_key(&accepted.clone().into())
                .await
                .unwrap()
        );
        assert!(!path.exists());
        second
            .finish_host_key_verification(&Algorithm::Ed25519)
            .await
            .unwrap();
        assert!(path.exists());
        assert_eq!(
            second.verified_server_key.lock().unwrap().as_ref(),
            Some(&accepted)
        );
        assert!(second.initial_host_key_verified);
        // Every later exchange presents a key as well. The key is compared with
        // the algorithm of that exchange, also when it is the same key.
        assert!(
            second
                .finish_host_key_verification(&Algorithm::Ed25519)
                .await
                .is_err()
        );
        second.pending_host_key = Some(PendingHostKeyVerification::new(&accepted.into(), None));
        assert!(matches!(
            second
                .finish_host_key_verification(&wrong_algorithm())
                .await,
            Err(super::super::Error::HostKeyTypeMismatch { .. })
        ));
    }

    #[tokio::test]
    async fn commit_rechecks_concurrent_known_hosts_changes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        let mut handler = handler(ServerCheckMethod::AcceptNewKnownHostsFile(
            path.to_string_lossy().into_owned(),
        ));
        assert!(handler.check_server_key(&key().into()).await.unwrap());
        let conflicting = format!("staged.example {}\n", key().to_openssh().unwrap());
        std::fs::write(&path, &conflicting).unwrap();
        assert!(matches!(
            handler
                .finish_host_key_verification(&Algorithm::Ed25519)
                .await,
            Err(super::super::Error::HostKeyChanged { .. })
        ));
        assert_eq!(std::fs::read_to_string(path).unwrap(), conflicting);
        assert!(handler.verified_server_key.lock().unwrap().is_none());
        assert!(!handler.initial_host_key_verified);
    }

    #[tokio::test]
    async fn untrusted_key_is_rejected_before_kex_done() {
        let pinned = key();
        let mut handler = handler(ServerCheckMethod::PublicKey(pinned.public_key_base64()));
        assert!(!handler.check_server_key(&key().into()).await.unwrap());
        assert!(handler.pending_host_key.is_none());
        assert!(
            handler
                .finish_host_key_verification(&Algorithm::Ed25519)
                .await
                .is_err()
        );
        assert!(handler.verified_server_key.lock().unwrap().is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn known_hosts_command_runs_once_across_both_callbacks() {
        let directory = tempfile::tempdir().unwrap();
        let calls = directory.path().join("calls");
        let offered = key();
        let mut handler = handler(ServerCheckMethod::KnownHostsFiles(Vec::new()));
        use std::os::unix::fs::PermissionsExt;
        let script = directory.path().join("known-hosts-command");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf x >> '{}'\nprintf '%s\\n' 'staged.example {}'\n",
                calls.display(),
                offered.to_openssh().unwrap(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        handler.policy.known_hosts_command = Some(script.to_string_lossy().into_owned());
        assert!(handler.check_server_key(&offered.into()).await.unwrap());
        assert_eq!(std::fs::read_to_string(&calls).unwrap(), "x");
        assert!(handler.verified_server_key.lock().unwrap().is_none());
        handler
            .finish_host_key_verification(&Algorithm::Ed25519)
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(&calls).unwrap(), "x");
        assert!(handler.verified_server_key.lock().unwrap().is_some());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn staged_tofu_preserves_a_configured_symlink() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("shared_hosts");
        let link = directory.path().join("known_hosts");
        std::fs::write(&target, "# existing\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mut handler = handler(ServerCheckMethod::AcceptNewKnownHostsFile(
            link.to_string_lossy().into_owned(),
        ));
        assert!(handler.check_server_key(&key().into()).await.unwrap());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "# existing\n");
        handler
            .finish_host_key_verification(&Algorithm::Ed25519)
            .await
            .unwrap();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            std::fs::read_to_string(target)
                .unwrap()
                .contains("staged.example ssh-ed25519")
        );
    }

    #[tokio::test]
    async fn accept_all_does_not_record_a_mismatched_key() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        let mut handler = handler(ServerCheckMethod::NoCheck);
        handler.policy.known_hosts_paths = vec![path.to_string_lossy().into_owned()];
        handler.policy.rotation_paths = Some(handler.policy.known_hosts_paths.clone());
        assert!(
            handler
                .check_server_key(&PublicKeyOrCertificate::from(key()))
                .await
                .unwrap()
        );
        assert!(!path.exists());
        assert!(
            handler
                .finish_host_key_verification(&wrong_algorithm())
                .await
                .is_err()
        );
        assert!(!path.exists());
        assert!(handler.verified_server_key.lock().unwrap().is_none());
    }
}

#[cfg(all(test, unix))]
#[path = "rekey_tests.rs"]
mod rekey_tests;

#[cfg(test)]
mod strict_host_key_checking_tests {
    use super::*;

    #[test]
    fn strict_host_key_checking_is_resolved_for_each_node() {
        use StrictHostKeyChecking::{AcceptNew, No, Yes};
        let node = |host: &str, user: &str| Node::new(host.into(), 22, user.into());
        let mut config = SshConfig::parse(
            "Match user careful\n StrictHostKeyChecking yes\nHost strict\n StrictHostKeyChecking true\nHost open\n StrictHostKeyChecking off\n",
        )
        .unwrap();
        let modes = |resolver: &SshConnectionConfigResolver| {
            [
                ("strict", "u"),
                ("open", "u"),
                ("open", "careful"),
                ("other", "u"),
            ]
            .map(|(host, user)| {
                let config = resolver.resolve_for_node(&node(host, user));
                config.strict_host_key_checking
            })
        };
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(config.clone()));
        assert_eq!(modes(&resolver), [Yes, No, Yes, AcceptNew]);
        let hops = |resolver: &SshConnectionConfigResolver| {
            ["strict", "open", "other"].map(|host| {
                let hop = Hop::first(JumpHost::new(host.into(), None, None));
                resolver.resolve_hop(&hop).0.strict_host_key_checking
            })
        };
        assert_eq!(hops(&resolver), [Yes, No, AcceptNew]);

        config
            .apply_cli_options(&["StrictHostKeyChecking=no".into()])
            .unwrap();
        let resolver = resolver.with_ssh_config(Some(config));
        assert_eq!(modes(&resolver), [No; 4]);
        assert_eq!(hops(&resolver), [Yes, No, AcceptNew]);
        let resolver = resolver.with_cli_strict_host_key_checking(Some(AcceptNew));
        assert_eq!(modes(&resolver), [AcceptNew; 4]);
        assert_eq!(hops(&resolver), [AcceptNew; 3]);
    }

    #[test]
    fn a_default_user_does_not_select_match_blocks_from_the_start() {
        let config = SshConfig::parse(
            "Host one\n User configured\nMatch user configured\n StrictHostKeyChecking yes\n",
        )
        .unwrap();
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(config));
        let node = Node::new("one".into(), 22, "given".into());
        let mode = |node: &Node| resolver.resolve_for_node(node).strict_host_key_checking;
        assert_eq!(mode(&node), StrictHostKeyChecking::AcceptNew);
        let node = node.with_default_user(true);
        assert_eq!(mode(&node), StrictHostKeyChecking::Yes);
    }

    /// `mkdir` succeeds only once, so a second lookup would find `accept-new`.
    #[test]
    #[cfg(unix)]
    fn a_run_resolves_each_host_once() {
        let directory = tempfile::tempdir().unwrap();
        let config = SshConfig::parse(&format!(
            "Match exec \"mkdir {}/%n\"\n StrictHostKeyChecking yes\n",
            directory.path().display()
        ))
        .unwrap();
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(config));
        for resolver in [resolver.clone(), resolver] {
            let mode = resolver.resolve_for_host("one").strict_host_key_checking;
            assert_eq!(mode, StrictHostKeyChecking::Yes);
        }
    }
}
