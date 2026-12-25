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

//! Server configuration module.
//!
//! This module provides both the original builder-based configuration API
//! and a new comprehensive YAML file-based configuration system.
//!
//! # Configuration Systems
//!
//! ## Builder-Based Configuration (Original)
//!
//! The [`ServerConfig`] and [`ServerConfigBuilder`] provide a programmatic
//! way to configure the server:
//!
//! ```
//! use bssh::server::config::{ServerConfig, ServerConfigBuilder};
//!
//! let config = ServerConfig::builder()
//!     .host_key("/etc/ssh/ssh_host_ed25519_key")
//!     .listen_address("0.0.0.0:2222")
//!     .max_connections(100)
//!     .build();
//! ```
//!
//! ## File-Based Configuration (New)
//!
//! The new configuration system supports loading from YAML files with
//! environment variable and CLI argument overrides:
//!
//! ```no_run
//! use bssh::server::config::load_config;
//!
//! # fn main() -> anyhow::Result<()> {
//! // Load from default locations or environment
//! let file_config = load_config(None)?;
//!
//! // Convert to ServerConfig for use with BsshServer
//! let server_config = file_config.into_server_config();
//! # Ok(())
//! # }
//! ```
//!
//! # Configuration File Format
//!
//! Configuration files use YAML format. Generate a template with:
//!
//! ```
//! use bssh::server::config::generate_config_template;
//!
//! let template = generate_config_template();
//! println!("{}", template);
//! ```

mod check;
mod loader;
mod types;
pub(super) mod yaml;

// Re-export the new configuration types and functions
pub use check::ConfigReport;
pub use loader::{default_config_file, generate_config_template, load_config, read_config};
pub use types::*;

// Re-export the original config types for backward compatibility
use super::auth::{AuthProvider, CompositeAuthProvider, PasswordAuthConfig, PublicKeyAuthConfig};
use super::exec::ExecConfig;
use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Configuration for the SSH server (original builder-based API).
///
/// This is the original configuration type used by [`BsshServer`].
/// For file-based configuration, use [`ServerFileConfig`] and convert
/// it using [`into_server_config()`](ServerFileConfig::into_server_config).
///
/// # Example
///
/// ```
/// use bssh::server::config::ServerConfig;
///
/// let config = ServerConfig::builder()
///     .host_key("/etc/ssh/ssh_host_ed25519_key")
///     .listen_address("0.0.0.0:2222")
///     .build();
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Paths to host key files (e.g., SSH private keys).
    #[serde(default)]
    pub host_keys: Vec<PathBuf>,

    /// Address to listen on (e.g., "0.0.0.0:2222").
    #[serde(default = "default_listen_address")]
    pub listen_address: String,

    /// Maximum number of concurrent connections with a login. 0 means no limit.
    #[serde(default)]
    pub max_connections: usize,

    /// Maximum number of authentication attempts per connection.
    #[serde(default = "default_max_auth_attempts")]
    pub max_auth_attempts: u32,

    /// The time to log in, in seconds. 0 means no limit.
    #[serde(default = "default_auth_timeout_secs")]
    pub auth_timeout_secs: u64,

    /// The time in seconds after which a connection without requests, input
    /// and output ends, unless it runs something without a terminal. 0 means no
    /// limit.
    #[serde(default)]
    pub idle_timeout_secs: u64,

    /// The time in seconds after which a silent client is asked for an answer.
    /// 0 means never.
    ///
    /// Default: 60
    #[serde(default = "default_keepalive_interval_secs")]
    pub keepalive_interval_secs: u64,

    /// Enable password authentication.
    #[serde(default)]
    pub allow_password_auth: bool,

    /// Enable public key authentication.
    #[serde(default = "default_true")]
    pub allow_publickey_auth: bool,

    /// Keyboard-interactive authentication, which the server does not have.
    /// It does not start if this is set.
    #[serde(default)]
    pub allow_keyboard_interactive: bool,

    /// Banner message displayed to clients before authentication.
    #[serde(default)]
    pub banner: Option<String>,

    /// Configuration for public key authentication.
    #[serde(default)]
    pub publickey_auth: PublicKeyAuthConfigSerde,

    /// Configuration for password authentication.
    #[serde(default)]
    pub password_auth: PasswordAuthConfigSerde,

    /// Configuration for command execution.
    #[serde(default)]
    pub exec: ExecConfig,

    /// Enable the SFTP subsystem.
    #[serde(default = "default_true")]
    pub sftp_enabled: bool,

    /// Enable SCP protocol support.
    #[serde(default = "default_true")]
    pub scp_enabled: bool,

    /// Optional chroot directory for SFTP operations.
    ///
    /// When `None` (default), SFTP runs without chroot: absolute client paths
    /// are used verbatim and relative paths resolve from the user's home
    /// directory, matching OpenSSH `sftp-server` semantics.
    ///
    /// When set, SFTP clients are confined to this directory. The client's `/`
    /// is the chroot root, so absolute and relative paths are re-anchored under
    /// it (a host-looking `/etc/passwd` is confined to `<root>/etc/passwd`) and
    /// `..` cannot escape.
    #[serde(default)]
    pub sftp_root: Option<PathBuf>,

    /// Optional chroot directory for SCP transfers.
    ///
    /// Has the same semantics as [`Self::sftp_root`]. When `None` and
    /// `sftp_root` is set, SCP falls back to `sftp_root`, see
    /// [`Self::effective_scp_root`]. Configure both fields only if SCP and
    /// SFTP need different chroots.
    #[serde(default)]
    pub scp_root: Option<PathBuf>,

    /// Time window for counting authentication attempts in seconds.
    ///
    /// Default: 300 (5 minutes)
    #[serde(default = "default_auth_window_secs")]
    pub auth_window_secs: u64,

    /// Ban duration in seconds after exceeding max auth attempts.
    ///
    /// Default: 300 (5 minutes)
    #[serde(default = "default_ban_time_secs")]
    pub ban_time_secs: u64,

    /// IP addresses that are never banned (whitelist).
    #[serde(default)]
    pub whitelist_ips: Vec<String>,

    /// Allowed IP ranges in CIDR notation for connection filtering.
    ///
    /// If non-empty, only connections from these ranges are allowed.
    /// Empty list means all IPs are allowed (subject to blocked_ips).
    #[serde(default)]
    pub allowed_ips: Vec<String>,

    /// Blocked IP ranges in CIDR notation for connection filtering.
    ///
    /// Connections from these ranges are always denied.
    /// Blocked IPs take priority over allowed IPs.
    #[serde(default)]
    pub blocked_ips: Vec<String>,

    /// Maximum number of concurrent connections with a login per user.
    ///
    /// Default: 0 (no limit)
    #[serde(default)]
    pub max_sessions_per_user: usize,

    /// Maximum number of connections that have not logged in yet.
    ///
    /// Default: 100
    #[serde(default = "types::default_max_pending_logins")]
    pub max_pending_logins: usize,

    /// The same for the connections from one address.
    ///
    /// Default: 50
    #[serde(default = "types::default_max_pending_logins_per_address")]
    pub max_pending_logins_per_address: usize,

    /// The fewest bits of an RSA key of a user or of the server, like
    /// `RequiredRSASize` of `sshd`.
    ///
    /// Default: 1024, which is also the least that applies
    #[serde(default = "types::default_required_rsa_size")]
    pub required_rsa_size: u32,

    /// Maximum session duration in seconds (optional).
    ///
    /// If set to 0, sessions have no maximum duration.
    /// Default: 0 (disabled)
    #[serde(default)]
    pub session_timeout_secs: u64,

    /// Advertise SSH transport compression (`zlib`, `zlib@openssh.com`).
    ///
    /// When `false` (default), the server advertises only `none` so clients
    /// fall back to the uncompressed transport. This is the safe default:
    /// russh's delayed-zlib (`zlib@openssh.com`) transport desyncs a few
    /// packets after compression activates post-auth, dropping clients that
    /// negotiate it (Cyberduck, `sftp -C`) mid-session. Enable only after
    /// verifying compression interoperability with every deployed client.
    #[serde(default)]
    pub compression: bool,

    /// Maximum SSH channel packet size in bytes advertised to clients.
    ///
    /// Larger packets amortize per-packet cipher and copy overhead; russh's
    /// library default of 32768 fragments a 256 KiB SFTP write into 8
    /// CHANNEL_DATA packets. Clamped to at most 65535, which russh requires.
    /// Default: 65535.
    #[serde(default = "default_maximum_packet_size")]
    pub maximum_packet_size: u32,

    /// SSH channel flow-control window size in bytes advertised to clients.
    ///
    /// Bounds in-flight client data per channel (and thus per-channel
    /// buffering). Default: 8 MiB, four times the russh library default, so
    /// bulk uploads do not stall on window-adjust round trips.
    #[serde(default = "default_window_size")]
    pub window_size: u32,

    /// The filter for file transfers of the built-in SFTP and SCP.
    #[serde(default)]
    pub filter: FilterConfig,

    /// The audit log: logins, sessions, commands and file operations. The server
    /// does not start if it is enabled and cannot be written.
    #[serde(default)]
    pub audit: AuditConfig,
}

/// Serializable configuration for public key authentication.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PublicKeyAuthConfigSerde {
    /// Directory containing authorized_keys files.
    pub authorized_keys_dir: Option<PathBuf>,

    /// Alternative: file path pattern with `{user}` placeholder.
    pub authorized_keys_pattern: Option<String>,
}

impl From<PublicKeyAuthConfigSerde> for PublicKeyAuthConfig {
    fn from(serde_config: PublicKeyAuthConfigSerde) -> Self {
        if let Some(dir) = serde_config.authorized_keys_dir {
            PublicKeyAuthConfig::with_directory(dir)
        } else if let Some(pattern) = serde_config.authorized_keys_pattern {
            PublicKeyAuthConfig::with_pattern(pattern)
        } else {
            PublicKeyAuthConfig::default()
        }
    }
}

/// Serializable configuration for password authentication.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PasswordAuthConfigSerde {
    /// Path to YAML file containing user definitions.
    pub users_file: Option<PathBuf>,

    /// Inline user definitions.
    #[serde(default)]
    pub users: Vec<UserDefinition>,
}

impl From<PasswordAuthConfigSerde> for PasswordAuthConfig {
    fn from(serde_config: PasswordAuthConfigSerde) -> Self {
        PasswordAuthConfig {
            users_file: serde_config.users_file,
            users: serde_config.users,
        }
    }
}

fn default_listen_address() -> String {
    "0.0.0.0:2222".to_string()
}

fn default_max_auth_attempts() -> u32 {
    5
}

fn default_auth_timeout_secs() -> u64 {
    120
}

fn default_keepalive_interval_secs() -> u64 {
    60
}

fn default_auth_window_secs() -> u64 {
    300 // 5 minutes
}

fn default_ban_time_secs() -> u64 {
    300 // 5 minutes
}

fn default_true() -> bool {
    true
}

fn default_maximum_packet_size() -> u32 {
    // russh rejects channel packets larger than a TCP frame (65535);
    // advertise the cap to minimize SFTP write fragmentation (issue #187).
    65535
}

fn default_window_size() -> u32 {
    // 8 MiB: four times the russh default; see ServerSettings::window_size.
    8 * 1024 * 1024
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host_keys: Vec::new(),
            listen_address: default_listen_address(),
            max_connections: 0,
            max_auth_attempts: default_max_auth_attempts(),
            auth_timeout_secs: default_auth_timeout_secs(),
            idle_timeout_secs: 0,
            keepalive_interval_secs: default_keepalive_interval_secs(),
            allow_password_auth: false,
            allow_publickey_auth: true,
            allow_keyboard_interactive: false,
            banner: None,
            publickey_auth: PublicKeyAuthConfigSerde::default(),
            password_auth: PasswordAuthConfigSerde::default(),
            exec: ExecConfig::default(),
            sftp_enabled: true,
            scp_enabled: true,
            sftp_root: None,
            scp_root: None,
            auth_window_secs: default_auth_window_secs(),
            ban_time_secs: default_ban_time_secs(),
            whitelist_ips: Vec::new(),
            allowed_ips: Vec::new(),
            blocked_ips: Vec::new(),
            max_sessions_per_user: 0,
            max_pending_logins: types::default_max_pending_logins(),
            max_pending_logins_per_address: types::default_max_pending_logins_per_address(),
            required_rsa_size: types::default_required_rsa_size(),
            session_timeout_secs: 0,
            compression: false,
            maximum_packet_size: default_maximum_packet_size(),
            window_size: default_window_size(),
            filter: FilterConfig::default(),
            audit: AuditConfig::default(),
        }
    }
}

/// A time limit, or `None` for 0. The clock cannot count much further than the
/// longest one here, which is more than a century.
pub(super) fn time_limit(seconds: u64) -> Option<Duration> {
    (seconds > 0).then(|| Duration::from_secs(seconds.min(u32::MAX.into())))
}

impl ServerConfig {
    /// Create a new server configuration with default values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a builder for constructing server configuration.
    pub fn builder() -> ServerConfigBuilder {
        ServerConfigBuilder::default()
    }

    /// Get the time to log in as a Duration.
    ///
    /// Returns `None` if it is not limited (set to 0).
    pub fn auth_timeout(&self) -> Option<Duration> {
        time_limit(self.auth_timeout_secs)
    }

    /// Get the idle timeout as a Duration.
    ///
    /// Returns `None` if idle timeout is disabled (set to 0).
    pub fn idle_timeout(&self) -> Option<Duration> {
        time_limit(self.idle_timeout_secs)
    }

    /// Get the time after which a silent client is asked for an answer.
    ///
    /// Returns `None` if this is disabled (set to 0).
    pub fn keepalive_interval(&self) -> Option<Duration> {
        time_limit(self.keepalive_interval_secs)
    }

    /// The root for SCP transfers: [`Self::scp_root`], or else
    /// [`Self::sftp_root`].
    pub fn effective_scp_root(&self) -> Option<&PathBuf> {
        self.scp_root.as_ref().or(self.sftp_root.as_ref())
    }

    /// The packet size that clients are told. russh rejects channel packets
    /// above a TCP frame, and a smaller one than this minimum cannot even carry
    /// an SFTP header round trip.
    pub(super) fn effective_packet_size(&self) -> u32 {
        self.maximum_packet_size.clamp(4096, 65535)
    }

    /// The window size that clients are told. A window smaller than one packet
    /// would stop the channel before the first packet is complete.
    pub(super) fn effective_window_size(&self) -> u32 {
        self.window_size.max(self.effective_packet_size())
    }

    /// Get the session timeout as a Duration.
    ///
    /// Returns `None` if session timeout is disabled (set to 0).
    pub fn session_timeout(&self) -> Option<Duration> {
        time_limit(self.session_timeout_secs)
    }

    /// Create a SessionConfig from the server configuration.
    pub fn session_config(&self) -> super::session::SessionConfig {
        let mut config = super::session::SessionConfig::new()
            .with_max_sessions_per_user(self.max_sessions_per_user)
            .with_max_total_sessions(self.max_connections)
            .with_idle_timeout(Duration::from_secs(self.idle_timeout_secs));

        if let Some(limit) = self.session_timeout() {
            config = config.with_session_timeout(limit);
        }

        config
    }

    /// Check if any host keys are configured.
    pub fn has_host_keys(&self) -> bool {
        !self.host_keys.is_empty()
    }

    /// Add a host key path.
    pub fn add_host_key(&mut self, path: impl Into<PathBuf>) {
        self.host_keys.push(path.into());
    }

    /// Create an auth provider with the login methods that are enabled.
    ///
    /// # Errors
    ///
    /// The users of the configuration cannot be loaded.
    pub fn create_auth_provider(&self) -> Result<Arc<dyn AuthProvider>> {
        let publickey = self
            .allow_publickey_auth
            .then(|| self.publickey_auth.clone().into());
        let provider = CompositeAuthProvider::with_users(
            publickey,
            self.password_auth.clone().into(),
            self.allow_password_auth,
            self.exec.default_shell.clone(),
        );
        Ok(Arc::new(provider.context("Cannot load the users")?))
    }
}

/// Builder for constructing ServerConfig.
#[derive(Debug, Default)]
pub struct ServerConfigBuilder {
    config: ServerConfig,
}

impl ServerConfigBuilder {
    /// Set the host key paths.
    pub fn host_keys(mut self, keys: Vec<PathBuf>) -> Self {
        self.config.host_keys = keys;
        self
    }

    /// Add a host key path.
    pub fn host_key(mut self, key: impl Into<PathBuf>) -> Self {
        self.config.host_keys.push(key.into());
        self
    }

    /// Set the listen address.
    pub fn listen_address(mut self, addr: impl Into<String>) -> Self {
        self.config.listen_address = addr.into();
        self
    }

    /// Set the maximum number of connections.
    pub fn max_connections(mut self, max: usize) -> Self {
        self.config.max_connections = max;
        self
    }

    /// Set the maximum authentication attempts.
    pub fn max_auth_attempts(mut self, max: u32) -> Self {
        self.config.max_auth_attempts = max;
        self
    }

    /// Set the time to log in, in seconds. 0 means no limit.
    pub fn auth_timeout_secs(mut self, secs: u64) -> Self {
        self.config.auth_timeout_secs = secs;
        self
    }

    /// Set the idle timeout in seconds. 0 means no limit.
    pub fn idle_timeout_secs(mut self, secs: u64) -> Self {
        self.config.idle_timeout_secs = secs;
        self
    }

    /// Set the time after which a silent client is asked for an answer, in
    /// seconds. 0 means never.
    pub fn keepalive_interval_secs(mut self, secs: u64) -> Self {
        self.config.keepalive_interval_secs = secs;
        self
    }

    /// Enable or disable password authentication.
    pub fn allow_password_auth(mut self, allow: bool) -> Self {
        self.config.allow_password_auth = allow;
        self
    }

    /// Enable or disable public key authentication.
    pub fn allow_publickey_auth(mut self, allow: bool) -> Self {
        self.config.allow_publickey_auth = allow;
        self
    }

    /// Keyboard-interactive authentication, which the server does not have.
    /// [`ServerConfig::check`] reports an error if it is allowed.
    pub fn allow_keyboard_interactive(mut self, allow: bool) -> Self {
        self.config.allow_keyboard_interactive = allow;
        self
    }

    /// Set the message that clients show before the login. It should end with
    /// a line break.
    pub fn banner(mut self, banner: impl Into<String>) -> Self {
        self.config.banner = Some(banner.into());
        self
    }

    /// Set the authorized_keys directory.
    pub fn authorized_keys_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.config.publickey_auth.authorized_keys_dir = Some(dir.into());
        self.config.publickey_auth.authorized_keys_pattern = None;
        self
    }

    /// Set the authorized_keys file pattern.
    pub fn authorized_keys_pattern(mut self, pattern: impl Into<String>) -> Self {
        self.config.publickey_auth.authorized_keys_pattern = Some(pattern.into());
        self.config.publickey_auth.authorized_keys_dir = None;
        self
    }

    /// Set the password users file path.
    pub fn password_users_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.password_auth.users_file = Some(path.into());
        self
    }

    /// Set the users, with their passwords, homes, shells and environments.
    pub fn password_users(mut self, users: Vec<UserDefinition>) -> Self {
        self.config.password_auth.users = users;
        self
    }

    /// Set the exec configuration.
    pub fn exec(mut self, exec_config: ExecConfig) -> Self {
        self.config.exec = exec_config;
        self
    }

    /// Set the command execution timeout in seconds.
    pub fn exec_timeout_secs(mut self, secs: u64) -> Self {
        self.config.exec.timeout_secs = secs;
        self
    }

    /// Set the shell of users that have none of their own.
    pub fn exec_shell(mut self, shell: impl Into<PathBuf>) -> Self {
        self.config.exec.default_shell = shell.into();
        self
    }

    /// Enable or disable the SFTP subsystem.
    pub fn sftp_enabled(mut self, enabled: bool) -> Self {
        self.config.sftp_enabled = enabled;
        self
    }

    /// Enable or disable SCP protocol support.
    pub fn scp_enabled(mut self, enabled: bool) -> Self {
        self.config.scp_enabled = enabled;
        self
    }

    /// Set the SFTP chroot directory.
    ///
    /// When `None`, SFTP runs without chroot (OpenSSH-compatible default).
    /// When set, SFTP clients are confined to this directory.
    pub fn sftp_root(mut self, root: Option<PathBuf>) -> Self {
        self.config.sftp_root = root;
        self
    }

    /// Set the SCP chroot directory.
    ///
    /// When `None`, SCP falls back to [`sftp_root`](Self::sftp_root) if set,
    /// otherwise runs without chroot. Set both fields only when SCP and SFTP
    /// need different chroots.
    pub fn scp_root(mut self, root: Option<PathBuf>) -> Self {
        self.config.scp_root = root;
        self
    }

    /// Set the maximum number of connections with a login per user. 0 means no
    /// limit.
    pub fn max_sessions_per_user(mut self, max: usize) -> Self {
        self.config.max_sessions_per_user = max;
        self
    }

    /// Set the maximum number of connections that have not logged in yet, of
    /// all addresses and of each one.
    pub fn max_pending_logins(mut self, all: usize, per_address: usize) -> Self {
        self.config.max_pending_logins = all;
        self.config.max_pending_logins_per_address = per_address;
        self
    }

    /// Set the fewest bits of an RSA key of a user or of the server. Values
    /// below 1024 have no effect.
    pub fn required_rsa_size(mut self, bits: u32) -> Self {
        self.config.required_rsa_size = bits;
        self
    }

    /// Set the time after its login that a connection may take, in seconds.
    /// 0 means no limit.
    pub fn session_timeout_secs(mut self, secs: u64) -> Self {
        self.config.session_timeout_secs = secs;
        self
    }

    /// Enable or disable SSH transport compression negotiation.
    ///
    /// Disabled by default: russh's delayed-zlib (`zlib@openssh.com`)
    /// transport desyncs mid-session, so the server advertises only `none`
    /// unless this is explicitly enabled. Test interoperability with every
    /// deployed client before enabling it.
    pub fn compression(mut self, enabled: bool) -> Self {
        self.config.compression = enabled;
        self
    }

    /// Set the maximum SSH channel packet size in bytes.
    ///
    /// Values above 65535 are clamped when the russh config is built.
    pub fn maximum_packet_size(mut self, size: u32) -> Self {
        self.config.maximum_packet_size = size;
        self
    }

    /// Set the SSH channel flow-control window size in bytes.
    pub fn window_size(mut self, size: u32) -> Self {
        self.config.window_size = size;
        self
    }

    /// Build the ServerConfig.
    pub fn build(self) -> ServerConfig {
        self.config
    }
}

/// Extension trait for converting file-based config to builder-based config.
impl ServerFileConfig {
    /// Convert a file-based configuration to a builder-based ServerConfig.
    ///
    /// This enables using file-based configuration with the existing BsshServer API.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use bssh::server::{BsshServer, config::load_config};
    ///
    /// # fn main() -> anyhow::Result<()> {
    /// let file_config = load_config(None)?;
    /// let server_config = file_config.into_server_config();
    /// let server = BsshServer::new(server_config);
    /// # Ok(())
    /// # }
    /// ```
    pub fn into_server_config(self) -> ServerConfig {
        let (address, port) = (&self.server.bind_address, self.server.port);
        let listen_address = match check::bind_address(address) {
            Some(address) => std::net::SocketAddr::new(address, port).to_string(),
            None => format!("{address}:{port}"),
        };

        // Determine which auth methods are enabled
        let allow_publickey = self.auth.methods.contains(&AuthMethod::PublicKey);
        let allow_password = self.auth.methods.contains(&AuthMethod::Password);

        ServerConfig {
            host_keys: self.server.host_keys,
            listen_address,
            max_connections: self.server.max_connections,
            max_auth_attempts: self.security.max_auth_attempts,
            auth_timeout_secs: self.server.timeout,
            idle_timeout_secs: self.security.idle_timeout,
            keepalive_interval_secs: self.server.keepalive_interval,
            allow_password_auth: allow_password,
            allow_publickey_auth: allow_publickey,
            allow_keyboard_interactive: false,
            banner: None,
            publickey_auth: PublicKeyAuthConfigSerde {
                authorized_keys_dir: self.auth.publickey.authorized_keys_dir,
                authorized_keys_pattern: self.auth.publickey.authorized_keys_pattern,
            },
            password_auth: PasswordAuthConfigSerde {
                users_file: self.auth.password.users_file,
                users: self.auth.password.users,
            },
            exec: ExecConfig {
                default_shell: self.shell.default,
                timeout_secs: self.shell.command_timeout,
                env: self.shell.env,
                working_dir: None,
                allowed_commands: None,
                blocked_commands: Vec::new(),
            },
            sftp_enabled: self.sftp.enabled,
            scp_enabled: self.scp.enabled,
            scp_root: self.scp.root,
            sftp_root: self.sftp.root,
            auth_window_secs: self.security.auth_window,
            ban_time_secs: self.security.ban_time,
            whitelist_ips: self.security.whitelist_ips,
            allowed_ips: self.security.allowed_ips,
            blocked_ips: self.security.blocked_ips,
            max_sessions_per_user: self.security.max_sessions_per_user,
            max_pending_logins: self.security.max_pending_logins,
            max_pending_logins_per_address: self.security.max_pending_logins_per_address,
            required_rsa_size: self.security.required_rsa_size,
            session_timeout_secs: self.security.session_timeout,
            compression: self.server.compression,
            maximum_packet_size: self.server.maximum_packet_size,
            window_size: self.server.window_size,
            filter: self.filter,
            audit: self.audit,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = ServerConfig::default();
        assert!(config.host_keys.is_empty());
        assert_eq!(config.listen_address, "0.0.0.0:2222");
        assert_eq!(config.max_connections, 0);
        assert_eq!(config.max_sessions_per_user, 0);
        assert_eq!(config.idle_timeout(), None);
        assert_eq!(config.max_auth_attempts, 5);
        assert!(!config.allow_password_auth);
        assert!(config.allow_publickey_auth);
        assert!(config.scp_enabled);
    }

    /// As with OpenSSH, in a file, in the example of a file, and in the library.
    #[test]
    fn commands_have_no_time_limit_by_default() {
        let limit = |text: &str| {
            let config: ServerFileConfig = serde_saphyr::from_str(text).unwrap();
            config.into_server_config().exec.timeout()
        };
        assert_eq!(limit("server:\n  port: 22\n"), None);
        assert_eq!(limit("shell:\n  default: /bin/sh\n"), None);
        assert_eq!(limit(&generate_config_template()), None);
        assert_eq!(limit("shell:\n  command_timeout: 0\n"), None);
        let hour = Some(Duration::from_secs(3600));
        assert_eq!(limit("shell:\n  command_timeout: 3600\n"), hour);
        assert_eq!(ServerFileConfig::default().shell.command_timeout, 0);
        assert_eq!(ServerConfig::default().exec.timeout(), None);
        assert_eq!(ServerConfig::builder().build().exec.timeout(), None);
    }

    #[test]
    fn test_config_builder() {
        let config = ServerConfig::builder()
            .host_key("/etc/ssh/ssh_host_ed25519_key")
            .listen_address("127.0.0.1:22")
            .max_connections(50)
            .max_auth_attempts(3)
            .allow_password_auth(true)
            .banner("Welcome to bssh server!")
            .build();

        assert_eq!(config.host_keys.len(), 1);
        assert_eq!(config.listen_address, "127.0.0.1:22");
        assert_eq!(config.max_connections, 50);
        assert_eq!(config.max_auth_attempts, 3);
        assert!(config.allow_password_auth);
        assert_eq!(config.banner, Some("Welcome to bssh server!".to_string()));
    }

    #[test]
    fn test_file_config_to_server_config_conversion() {
        let mut file_config = ServerFileConfig::default();
        file_config.server.bind_address = "127.0.0.1".to_string();
        file_config.server.port = 2223;
        file_config.server.host_keys = vec![PathBuf::from("/test/key")];
        file_config.auth.methods = vec![AuthMethod::PublicKey, AuthMethod::Password];
        file_config.security.max_auth_attempts = 3;
        file_config.security.idle_timeout = 600;

        let server_config = file_config.into_server_config();

        assert_eq!(server_config.listen_address, "127.0.0.1:2223");
        assert_eq!(server_config.host_keys.len(), 1);
        assert_eq!(server_config.max_auth_attempts, 3);
        assert_eq!(server_config.idle_timeout_secs, 600);
        assert!(server_config.allow_publickey_auth);
        assert!(server_config.allow_password_auth);
    }

    #[test]
    fn sftp_root_threads_into_server_config() {
        // Setting sftp.root should propagate to ServerConfig.sftp_root, and
        // scp_root should fall back to it when scp.root is unset.
        let mut file_config = ServerFileConfig::default();
        file_config.server.host_keys = vec![PathBuf::from("/test/key")];
        file_config.sftp.root = Some(PathBuf::from("/srv/sftp"));

        let server_config = file_config.into_server_config();

        assert_eq!(server_config.sftp_root, Some(PathBuf::from("/srv/sftp")));
        let scp_root = server_config.effective_scp_root();
        assert_eq!(scp_root, Some(&PathBuf::from("/srv/sftp")));

        let config = ServerConfig::builder()
            .sftp_root(Some("/srv/sftp".into()))
            .build();
        let scp_root = config.effective_scp_root();
        assert_eq!(scp_root, Some(&PathBuf::from("/srv/sftp")));
    }

    #[test]
    fn scp_root_overrides_sftp_root_fallback() {
        // When scp.root is explicitly set, it takes precedence over the
        // sftp.root fallback so admins can split the two chroots.
        let mut file_config = ServerFileConfig::default();
        file_config.server.host_keys = vec![PathBuf::from("/test/key")];
        file_config.sftp.root = Some(PathBuf::from("/srv/sftp"));
        file_config.scp.root = Some(PathBuf::from("/srv/scp"));

        let server_config = file_config.into_server_config();

        assert_eq!(server_config.sftp_root, Some(PathBuf::from("/srv/sftp")));
        let scp_root = server_config.effective_scp_root();
        assert_eq!(scp_root, Some(&PathBuf::from("/srv/scp")));
    }

    #[test]
    fn no_chroot_by_default() {
        // The new default: both scp_root and sftp_root are None when no
        // configuration is provided. This is the OpenSSH-compatible default
        // documented for issue #186.
        let mut file_config = ServerFileConfig::default();
        file_config.server.host_keys = vec![PathBuf::from("/test/key")];

        let server_config = file_config.into_server_config();

        assert!(server_config.sftp_root.is_none());
        assert!(server_config.effective_scp_root().is_none());
    }

    #[test]
    fn compression_defaults_to_off_and_threads_into_server_config() {
        // #220: compression must default to off (preserving the #215
        // workaround) and the file-config `server.compression` flag must
        // propagate into ServerConfig.
        let mut file_config = ServerFileConfig::default();
        file_config.server.host_keys = vec![PathBuf::from("/test/key")];
        assert!(!file_config.server.compression);

        let server_config = file_config.clone().into_server_config();
        assert!(!server_config.compression);

        file_config.server.compression = true;
        let server_config = file_config.into_server_config();
        assert!(server_config.compression);
    }

    #[test]
    fn channel_sizing_defaults_and_threads_into_server_config() {
        // #187: tuned channel-sizing defaults, overridable via the file
        // config, must propagate into ServerConfig.
        let mut file_config = ServerFileConfig::default();
        file_config.server.host_keys = vec![PathBuf::from("/test/key")];
        assert_eq!(file_config.server.maximum_packet_size, 65535);
        assert_eq!(file_config.server.window_size, 8 * 1024 * 1024);

        file_config.server.maximum_packet_size = 32768;
        file_config.server.window_size = 4 * 1024 * 1024;
        let server_config = file_config.into_server_config();
        assert_eq!(server_config.maximum_packet_size, 32768);
        assert_eq!(server_config.window_size, 4 * 1024 * 1024);
    }

    #[test]
    fn test_config_new() {
        let config = ServerConfig::new();
        assert!(config.host_keys.is_empty());
        assert_eq!(config.listen_address, "0.0.0.0:2222");
    }

    #[test]
    fn test_auth_timeout() {
        let mut config = ServerConfig::default();
        assert_eq!(config.auth_timeout(), Some(Duration::from_secs(120)));
        let of_file = ServerFileConfig::default().into_server_config();
        assert_eq!(of_file.auth_timeout(), config.auth_timeout());

        config.auth_timeout_secs = 0;
        assert_eq!(config.auth_timeout(), None);
        // The clock must be able to count that far.
        config.auth_timeout_secs = u64::MAX;
        let _ = std::time::Instant::now() + config.auth_timeout().unwrap();
    }

    #[test]
    fn listen_addresses_with_ipv6_have_brackets() {
        for (address, expected) in [
            ("::1", "[::1]:2222"),
            ("[::1]", "[::1]:2222"),
            ("127.0.0.1", "127.0.0.1:2222"),
        ] {
            let mut config = ServerFileConfig::default();
            config.server.bind_address = address.into();
            assert_eq!(config.into_server_config().listen_address, expected);
        }
    }

    #[test]
    fn test_idle_timeout() {
        let mut config = ServerConfig::default();
        assert!(config.idle_timeout().is_none());

        config.idle_timeout_secs = 300;
        assert_eq!(config.idle_timeout(), Some(Duration::from_secs(300)));
    }

    #[test]
    fn test_has_host_keys() {
        let mut config = ServerConfig::default();
        assert!(!config.has_host_keys());

        config.add_host_key("/path/to/key");
        assert!(config.has_host_keys());
    }
}
