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

//! Configuration types for bssh-server.
//!
//! This module defines the complete configuration schema for YAML file-based
//! server configuration. All types support serde serialization/deserialization.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

/// Main server configuration loaded from YAML files.
///
/// This is the root configuration structure that encompasses all server settings.
/// It supports hierarchical configuration from multiple sources:
/// - YAML configuration files
/// - Environment variables
/// - CLI arguments
///
/// # Example YAML
///
/// ```yaml
/// server:
///   bind_address: "0.0.0.0"
///   port: 2222
///   host_keys:
///     - /etc/bssh/ssh_host_ed25519_key
///   max_connections: 100
///
/// auth:
///   methods:
///     - publickey
///   publickey:
///     authorized_keys_pattern: "/home/{user}/.ssh/authorized_keys"
/// ```
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ServerFileConfig {
    /// Server network and connection settings.
    pub server: ServerSettings,

    /// Authentication configuration.
    pub auth: AuthConfig,

    /// Shell execution configuration.
    pub shell: ShellConfig,

    /// SFTP subsystem configuration.
    pub sftp: SftpConfig,

    /// SCP protocol configuration.
    pub scp: ScpConfig,

    /// File transfer filtering rules.
    pub filter: FilterConfig,

    /// Audit logging configuration.
    pub audit: AuditConfig,

    /// Security and access control settings.
    pub security: SecurityConfig,
}

/// Server network and connection settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerSettings {
    /// Address to bind to (e.g., "0.0.0.0" or "127.0.0.1").
    ///
    /// Default: "0.0.0.0"
    #[serde(default = "default_bind_address")]
    pub bind_address: String,

    /// Port to listen on.
    ///
    /// Default: 2222 (to avoid conflicts with system SSH on port 22)
    #[serde(
        default = "default_port",
        deserialize_with = "crate::utils::yaml_scalar::lenient"
    )]
    pub port: u16,

    /// Paths to SSH host private key files.
    ///
    /// At least one host key must be configured. Supports multiple key types:
    /// - Ed25519 (recommended)
    /// - RSA
    /// - ECDSA
    #[serde(default)]
    pub host_keys: Vec<PathBuf>,

    /// Maximum number of concurrent connections with a login.
    ///
    /// Default: 0 (no limit)
    #[serde(default, deserialize_with = "crate::utils::yaml_scalar::lenient")]
    pub max_connections: usize,

    /// The time to log in, in seconds.
    ///
    /// A connection that has no login this long after it was accepted is
    /// closed. Set to 0 for no limit. See `security.idle_timeout` and
    /// `security.session_timeout` for the limits after the login.
    ///
    /// Default: 120 (2 minutes), as `LoginGraceTime` of OpenSSH
    #[serde(
        default = "default_timeout",
        deserialize_with = "crate::utils::yaml_scalar::lenient"
    )]
    pub timeout: u64,

    /// SSH keepalive interval in seconds.
    ///
    /// After the login, a client that is silent for this long is asked for an
    /// answer. The connection ends when three of these messages in a row have
    /// none. They do not count as activity for `security.idle_timeout`.
    /// Set to 0 to disable keepalives.
    ///
    /// Default: 60 (1 minute)
    #[serde(
        default = "default_keepalive",
        deserialize_with = "crate::utils::yaml_scalar::lenient"
    )]
    pub keepalive_interval: u64,

    /// Advertise SSH transport compression (`zlib`, `zlib@openssh.com`).
    ///
    /// When `false` (default), the server advertises only `none`, so every
    /// client falls back to the uncompressed transport. This matches the
    /// Dropbear / OpenSSH `sftp-server` defaults used in Backend.AI
    /// containers.
    ///
    /// **Caveat:** russh's delayed-zlib (`zlib@openssh.com`) transport
    /// currently desyncs a few packets after compression activates post-auth,
    /// dropping clients that negotiate it (Cyberduck, `sftp -C`) mid-session.
    /// Enable this only after verifying compression interoperability with
    /// every deployed client.
    ///
    /// Default: false
    #[serde(default, deserialize_with = "crate::utils::yaml_scalar::lenient")]
    pub compression: bool,

    /// Maximum SSH channel packet size in bytes advertised to clients.
    ///
    /// Larger packets amortize the per-packet cipher, copy, and scheduling
    /// overhead of the SSH transport: with the russh library default of
    /// 32768, a 256 KiB SFTP write is fragmented into 8 CHANNEL_DATA packets,
    /// roughly halving single-connection SFTP throughput on slower CPUs.
    /// Values above 65535 are clamped because russh rejects packets larger
    /// than a TCP frame.
    ///
    /// Default: 65535
    #[serde(
        default = "default_maximum_packet_size",
        deserialize_with = "crate::utils::yaml_scalar::lenient"
    )]
    pub maximum_packet_size: u32,

    /// SSH channel flow-control window size in bytes advertised to clients.
    ///
    /// Bounds how much data a client may send on a channel before waiting
    /// for a window adjustment, and therefore bounds the per-channel receive
    /// buffering. The russh library default is 2 MiB; bssh-server defaults
    /// higher to keep bulk SFTP/SCP uploads from stalling on window updates.
    ///
    /// Default: 8388608 (8 MiB)
    #[serde(
        default = "default_window_size",
        deserialize_with = "crate::utils::yaml_scalar::lenient"
    )]
    pub window_size: u32,
}

/// Authentication configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// List of enabled authentication methods.
    ///
    /// Default: ["publickey"]
    #[serde(default = "default_auth_methods")]
    pub methods: Vec<AuthMethod>,

    /// Public key authentication settings.
    #[serde(default)]
    pub publickey: PublicKeyAuthSettings,

    /// Password authentication settings.
    #[serde(default)]
    pub password: PasswordAuthSettings,
}

/// Authentication method types.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    /// Public key authentication (recommended).
    PublicKey,

    /// Password authentication.
    Password,
}

/// Public key authentication settings.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PublicKeyAuthSettings {
    /// Directory containing per-user authorized_keys files.
    ///
    /// Structure: `{dir}/{username}/authorized_keys`. Not together with
    /// `authorized_keys_pattern`.
    ///
    /// Example: `/etc/bssh/authorized_keys`
    /// would look for `/etc/bssh/alice/authorized_keys` for user "alice"
    pub authorized_keys_dir: Option<PathBuf>,

    /// Pattern for authorized_keys file path.
    ///
    /// Supports `{user}` placeholder which will be replaced with username.
    ///
    /// Example: `/home/{user}/.ssh/authorized_keys`
    pub authorized_keys_pattern: Option<String>,
}

/// Password authentication settings.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PasswordAuthSettings {
    /// Path to YAML file containing user definitions.
    ///
    /// The file should contain a list of UserDefinition entries.
    pub users_file: Option<PathBuf>,

    /// Inline user definitions.
    ///
    /// Users can be defined directly in the configuration file.
    #[serde(default)]
    pub users: Vec<UserDefinition>,
}

/// A user of the server.
///
/// `shell`, `home` and `env` hold for each login of this user, also with a key.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UserDefinition {
    /// Username.
    pub name: String,

    /// Password hash.
    ///
    /// Argon2id is recommended; generate it with `bssh-server hash-password`.
    /// bcrypt (`$2a$`, `$2b$`, `$2x$`, `$2y$`) is accepted for compatibility.
    /// SHA-crypt hashes (`openssl passwd -5` / `-6`, `$5$` / `$6$`) and values
    /// copied from `/etc/shadow` are not supported and are rejected, so such a
    /// user cannot log in with a password.
    pub password_hash: String,

    /// Shell for the commands and shells of this user. It must exist.
    ///
    /// Default: `shell.default`
    #[serde(default)]
    pub shell: Option<PathBuf>,

    /// Home directory of this user, where programs and relative paths start.
    ///
    /// Default: `/home/<name>`, or `/Users/<name>` on macOS
    #[serde(default)]
    pub home: Option<PathBuf>,

    /// Additional environment variables for the commands and shells of this
    /// user. They replace those of `shell.env`.
    #[serde(default)]
    pub env: HashMap<String, String>,
}

/// Shell execution configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShellConfig {
    /// Shell for the commands and shells of users that have none of their own.
    ///
    /// Default: "/bin/sh"
    #[serde(default = "default_shell")]
    pub default: PathBuf,

    /// Environment variables for the commands and shells of all users.
    ///
    /// Variables that make programs load or run other code, such as
    /// `LD_PRELOAD` and `BASH_ENV`, are errors. `HOME`, `USER`, `LOGNAME` and
    /// `SHELL` always describe the user.
    #[serde(default)]
    pub env: HashMap<String, String>,

    /// The longest time that a command may take, in seconds.
    ///
    /// A command that takes longer ends with all its programs, and the client
    /// gets status 124. This does not hold for shells and transfers. A server
    /// that several people share should have a value.
    ///
    /// Default: 0 (no limit)
    #[serde(default, deserialize_with = "crate::utils::yaml_scalar::lenient")]
    pub command_timeout: u64,
}

/// SFTP subsystem configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SftpConfig {
    /// Enable SFTP subsystem. A client gets a failure for it otherwise.
    ///
    /// Default: true
    #[serde(
        default = "default_true",
        deserialize_with = "crate::utils::yaml_scalar::lenient"
    )]
    pub enabled: bool,

    /// Optional chroot directory for SFTP operations.
    ///
    /// When set, SFTP clients are confined to this directory. The client's `/`
    /// is the chroot root (OpenSSH `ChrootDirectory` re-rooting semantics):
    /// - Both absolute and relative client paths are re-anchored under `root`,
    ///   so `/subdir` resolves to `<root>/subdir`.
    /// - A host-looking path such as `/etc/passwd` is confined to
    ///   `<root>/etc/passwd`, never the host file.
    /// - `..` traversal is clamped to `root` (it can never escape), and
    ///   intermediate-directory symlinks pointing outside the chroot are
    ///   rejected.
    ///
    /// When `None` (default), no chroot is applied. This matches OpenSSH
    /// `sftp-server` behavior: absolute paths are used verbatim and relative
    /// paths resolve from the user's home directory. Filesystem permissions
    /// remain the only access control.
    pub root: Option<PathBuf>,
}

/// SCP protocol configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScpConfig {
    /// Enable SCP protocol support. An `scp` command fails with a message
    /// otherwise, and nothing is started for it.
    ///
    /// Default: true
    #[serde(
        default = "default_true",
        deserialize_with = "crate::utils::yaml_scalar::lenient"
    )]
    pub enabled: bool,

    /// Optional chroot directory for SCP transfers.
    ///
    /// Has the same semantics as [`SftpConfig::root`]. When `None`, SCP uses
    /// `sftp.root` as a fallback so a single `root` setting controls both
    /// subsystems. Set this explicitly only when SCP and SFTP need different
    /// chroots.
    pub root: Option<PathBuf>,
}

/// File transfer filtering configuration.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct FilterConfig {
    /// Enable file transfer filtering.
    ///
    /// The filter covers the built-in SFTP subsystem and the built-in SCP, and
    /// not commands and shells. The server does not start with a rule that is
    /// wrong or could never match.
    ///
    /// Default: false
    #[serde(default, deserialize_with = "crate::utils::yaml_scalar::lenient")]
    pub enabled: bool,

    /// Default action when no rules match.
    ///
    /// Default: allow
    #[serde(default)]
    pub default_action: Option<FilterAction>,

    /// Filter rules to apply.
    ///
    /// Rules are evaluated in order. First matching rule determines action.
    #[serde(default)]
    pub rules: Vec<FilterRule>,
}

/// A single file transfer filter rule.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct FilterRule {
    /// Rule name (for logging and debugging).
    ///
    /// Example: "block-keys"
    #[serde(default)]
    pub name: Option<String>,

    /// Glob pattern with `*`, `?` and `[...]`. All conditions of a rule must
    /// match.
    ///
    /// Without a `/` it is compared with the name of the file, otherwise with
    /// the whole path. `*` also matches `/`. Example: "*.exe"
    #[serde(default)]
    pub pattern: Option<String>,

    /// Absolute path on the host, which matches itself and all below it.
    ///
    /// Links in it are resolved at the start. Example: "/tmp"
    #[serde(default)]
    pub path_prefix: Option<String>,

    /// File extensions to match.
    ///
    /// Example: ["exe", "sh", "bat"] blocks executable files
    #[serde(default)]
    pub extensions: Option<Vec<String>>,

    /// Directory component to match.
    ///
    /// Matches if any path component equals this value.
    /// Example: ".git" matches /project/.git/config
    #[serde(default)]
    pub directory: Option<String>,

    /// Minimum file size in bytes.
    ///
    /// Files smaller than this size, and what is no regular file, will not
    /// match.
    #[serde(
        default,
        deserialize_with = "crate::utils::yaml_scalar::lenient_option"
    )]
    pub min_size: Option<u64>,

    /// Maximum file size in bytes.
    ///
    /// Files larger than this size, and what is no regular file, will not
    /// match. An SFTP upload begins with an empty file.
    #[serde(
        default,
        deserialize_with = "crate::utils::yaml_scalar::lenient_option"
    )]
    pub max_size: Option<u64>,

    /// Composite rule configuration.
    ///
    /// Allows combining multiple matchers with AND/OR/NOT logic.
    #[serde(default)]
    pub composite: Option<CompositeRuleConfig>,

    /// Action to take when rule matches.
    pub action: FilterAction,

    /// Operations this rule applies to.
    ///
    /// If not specified, the rule applies to all operations.
    /// Valid values: upload, download, delete, rename, createdir, listdir,
    /// stat, setstat, symlink, readlink
    #[serde(default)]
    pub operations: Option<Vec<String>>,

    /// Users this rule applies to.
    ///
    /// If not specified, the rule applies to all users.
    #[serde(default)]
    pub users: Option<Vec<String>>,
}

/// Configuration for composite filter rules.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompositeRuleConfig {
    /// Type of composite logic: "and", "or", or "not"
    #[serde(rename = "type")]
    pub logic_type: CompositeLogicType,

    /// List of matchers for AND/OR logic.
    #[serde(default)]
    pub matchers: Vec<MatcherConfig>,

    /// Single matcher for NOT logic.
    #[serde(default)]
    pub matcher: Option<Box<MatcherConfig>>,
}

/// Type of composite logic.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CompositeLogicType {
    /// All matchers must match
    And,
    /// Any matcher must match
    Or,
    /// Invert the matcher result
    Not,
}

/// Configuration for a single matcher within a composite rule.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct MatcherConfig {
    /// Glob pattern
    #[serde(default)]
    pub pattern: Option<String>,

    /// Path prefix
    #[serde(default)]
    pub path_prefix: Option<String>,

    /// File extensions
    #[serde(default)]
    pub extensions: Option<Vec<String>>,

    /// Directory component
    #[serde(default)]
    pub directory: Option<String>,

    /// Nested NOT matcher
    #[serde(default)]
    pub not: Option<Box<MatcherConfig>>,
}

/// Action to take when a filter rule matches.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum FilterAction {
    /// Allow the file transfer.
    #[default]
    Allow,

    /// Deny the file transfer.
    Deny,

    /// Log the file transfer but allow it.
    Log,
}

/// Audit logging configuration.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AuditConfig {
    /// Enable audit logging.
    ///
    /// The log needs at least one exporter.
    ///
    /// Default: false
    #[serde(default, deserialize_with = "crate::utils::yaml_scalar::lenient")]
    pub enabled: bool,

    /// Audit log exporters.
    ///
    /// Multiple exporters can be configured to send logs to different destinations.
    #[serde(default)]
    pub exporters: Vec<AuditExporterConfig>,
}

/// Audit log exporter configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum AuditExporterConfig {
    /// Export audit logs to a file.
    #[serde(rename = "file")]
    File {
        /// Path to the audit log file.
        path: PathBuf,
    },

    /// Export audit logs to OpenTelemetry.
    #[serde(rename = "otel")]
    Otel {
        /// OpenTelemetry collector endpoint, for OTLP over gRPC. With `https`,
        /// the certificate is checked with the root certificates of the system.
        endpoint: String,
    },

    /// Export audit logs to Logstash.
    #[serde(rename = "logstash")]
    Logstash {
        /// Logstash host.
        host: String,
        /// Logstash port.
        #[serde(deserialize_with = "crate::utils::yaml_scalar::lenient")]
        port: u16,
        /// Encrypt the connection, and check the certificate with the root
        /// certificates of the system.
        ///
        /// Default: false
        #[serde(default, deserialize_with = "crate::utils::yaml_scalar::lenient")]
        tls: bool,
    },
}

/// Security and access control configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    /// Maximum authentication attempts before banning IP.
    ///
    /// Default: 5
    #[serde(
        default = "default_max_auth_attempts",
        deserialize_with = "crate::utils::yaml_scalar::lenient"
    )]
    pub max_auth_attempts: u32,

    /// Time window in seconds for counting authentication attempts.
    ///
    /// Failed attempts outside this window are not counted toward the ban threshold.
    ///
    /// Default: 300 (5 minutes)
    #[serde(
        default = "default_auth_window",
        deserialize_with = "crate::utils::yaml_scalar::lenient"
    )]
    pub auth_window: u64,

    /// Ban duration in seconds after exceeding max auth attempts.
    ///
    /// Default: 300 (5 minutes)
    #[serde(
        default = "default_ban_time",
        deserialize_with = "crate::utils::yaml_scalar::lenient"
    )]
    pub ban_time: u64,

    /// Addresses and networks that are never banned (whitelist).
    ///
    /// Example: ["127.0.0.1", "::1", "10.0.0.0/8"]
    #[serde(default)]
    pub whitelist_ips: Vec<String>,

    /// Maximum number of concurrent connections with a login per user.
    ///
    /// Default: 0 (no limit)
    #[serde(default, deserialize_with = "crate::utils::yaml_scalar::lenient")]
    pub max_sessions_per_user: usize,

    /// Maximum number of connections that have not logged in yet.
    ///
    /// Default: 100
    #[serde(
        default = "default_max_pending_logins",
        deserialize_with = "crate::utils::yaml_scalar::lenient"
    )]
    pub max_pending_logins: usize,

    /// The same for the connections from one address.
    ///
    /// Default: 50
    #[serde(
        default = "default_max_pending_logins_per_address",
        deserialize_with = "crate::utils::yaml_scalar::lenient"
    )]
    pub max_pending_logins_per_address: usize,

    /// The fewest bits of an RSA key of a user or of the server.
    ///
    /// Default: 1024, which is also the least that applies
    #[serde(
        default = "default_required_rsa_size",
        deserialize_with = "crate::utils::yaml_scalar::lenient"
    )]
    pub required_rsa_size: u32,

    /// Idle session timeout in seconds.
    ///
    /// A connection with a login ends after this time without a request, input
    /// or output. Keepalive messages are no activity. Commands and shells
    /// without a terminal, SFTP and SCP may be silent for longer. Set to 0 to
    /// disable.
    ///
    /// Default: 0 (disabled)
    #[serde(default, deserialize_with = "crate::utils::yaml_scalar::lenient")]
    pub idle_timeout: u64,

    /// Maximum session duration in seconds (optional).
    ///
    /// A connection ends this long after its login, with the programs that it
    /// runs, regardless of activity. Set to 0 to disable.
    ///
    /// Default: 0 (disabled)
    #[serde(default, deserialize_with = "crate::utils::yaml_scalar::lenient")]
    pub session_timeout: u64,

    /// Allowed IP ranges in CIDR notation.
    ///
    /// If non-empty, only connections from these ranges are allowed.
    /// Empty list means all IPs are allowed (subject to blocked_ips).
    ///
    /// Example: ["192.168.1.0/24", "10.0.0.0/8"]
    #[serde(default)]
    pub allowed_ips: Vec<String>,

    /// Blocked IP ranges in CIDR notation.
    ///
    /// Connections from these ranges are always denied.
    ///
    /// Example: ["203.0.113.0/24"]
    #[serde(default)]
    pub blocked_ips: Vec<String>,
}

// Default value functions

fn default_bind_address() -> String {
    "0.0.0.0".to_string()
}

fn default_port() -> u16 {
    2222
}

fn default_timeout() -> u64 {
    120
}

fn default_keepalive() -> u64 {
    60
}

fn default_maximum_packet_size() -> u32 {
    // The russh transport rejects channel packets larger than a TCP frame
    // (65535); advertise the cap so SFTP writes fragment as little as
    // possible (issue #187).
    65535
}

fn default_window_size() -> u32 {
    // 8 MiB: four times the russh default, sized so bulk uploads are not
    // throttled by window-adjust round trips while keeping worst-case
    // per-channel buffering bounded.
    8 * 1024 * 1024
}

fn default_auth_methods() -> Vec<AuthMethod> {
    vec![AuthMethod::PublicKey]
}

fn default_shell() -> PathBuf {
    PathBuf::from("/bin/sh")
}

fn default_true() -> bool {
    true
}

fn default_max_auth_attempts() -> u32 {
    5
}

fn default_auth_window() -> u64 {
    300
}

fn default_ban_time() -> u64 {
    300
}

pub(super) fn default_max_pending_logins() -> usize {
    100
}

/// One address cannot keep all others out.
pub(super) fn default_max_pending_logins_per_address() -> usize {
    50
}

pub(super) fn default_required_rsa_size() -> u32 {
    crate::ssh::tokio_client::MIN_RSA_BITS
}

// Default implementations

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            bind_address: default_bind_address(),
            port: default_port(),
            host_keys: Vec::new(),
            max_connections: 0,
            timeout: default_timeout(),
            keepalive_interval: default_keepalive(),
            compression: false,
            maximum_packet_size: default_maximum_packet_size(),
            window_size: default_window_size(),
        }
    }
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            methods: default_auth_methods(),
            publickey: PublicKeyAuthSettings::default(),
            password: PasswordAuthSettings::default(),
        }
    }
}

impl Default for ShellConfig {
    fn default() -> Self {
        Self {
            default: default_shell(),
            env: HashMap::new(),
            command_timeout: 0,
        }
    }
}

impl Default for SftpConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            root: None,
        }
    }
}

impl Default for ScpConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            root: None,
        }
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            max_auth_attempts: default_max_auth_attempts(),
            auth_window: default_auth_window(),
            ban_time: default_ban_time(),
            whitelist_ips: Vec::new(),
            max_sessions_per_user: 0,
            max_pending_logins: default_max_pending_logins(),
            max_pending_logins_per_address: default_max_pending_logins_per_address(),
            required_rsa_size: default_required_rsa_size(),
            idle_timeout: 0,
            session_timeout: 0,
            allowed_ips: Vec::new(),
            blocked_ips: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quoted_numbers_and_booleans_load() {
        // serde-saphyr 3 reads quoted scalars as strings; keep accepting the
        // quoted spellings that earlier releases loaded.
        let yaml = r#"
server:
  port: "2222"
  max_connections: "50"
  timeout: "600"
  keepalive_interval: "30"
  compression: "true"
  maximum_packet_size: "65536"
  window_size: "2097152"
shell:
  command_timeout: "7200"
sftp:
  enabled: "false"
filter:
  enabled: "true"
  rules:
    - action: deny
      min_size: "1024"
      max_size: "4096"
audit:
  enabled: "true"
  exporters:
    - type: logstash
      host: logs.example.com
      port: "5044"
      tls: "true"
security:
  max_auth_attempts: "3"
  auth_window: "120"
  ban_time: "600"
  max_sessions_per_user: "5"
  idle_timeout: "900"
  session_timeout: "3600"
"#;
        let config: ServerFileConfig = serde_saphyr::from_str(yaml).unwrap();
        assert_eq!(config.server.port, 2222);
        assert_eq!(config.server.max_connections, 50);
        assert_eq!(config.server.timeout, 600);
        assert!(config.server.compression);
        assert_eq!(config.server.maximum_packet_size, 65536);
        assert_eq!(config.server.window_size, 2_097_152);
        assert_eq!(config.shell.command_timeout, 7200);
        assert!(!config.sftp.enabled);
        assert!(config.filter.enabled);
        assert_eq!(config.filter.rules[0].min_size, Some(1024));
        assert_eq!(config.filter.rules[0].max_size, Some(4096));
        assert!(config.audit.enabled);
        assert!(matches!(
            config.audit.exporters[0],
            AuditExporterConfig::Logstash {
                port: 5044,
                tls: true,
                ..
            }
        ));
        assert_eq!(config.security.max_auth_attempts, 3);
        assert_eq!(config.security.auth_window, 120);
        assert_eq!(config.security.ban_time, 600);
        assert_eq!(config.security.max_sessions_per_user, 5);
        assert_eq!(config.security.idle_timeout, 900);
        assert_eq!(config.security.session_timeout, 3600);
    }

    #[test]
    fn test_default_config() {
        let config = ServerFileConfig::default();
        assert_eq!(config.server.bind_address, "0.0.0.0");
        assert_eq!(config.server.port, 2222);
        assert_eq!(config.server.max_connections, 0);
        assert_eq!(config.security.max_sessions_per_user, 0);
        assert_eq!(config.security.idle_timeout, 0);
        assert!(config.sftp.enabled);
        assert!(config.scp.enabled);
        assert!(!config.filter.enabled);
        assert!(!config.audit.enabled);
        assert!(!config.server.compression);
    }

    #[test]
    fn test_yaml_parsing_compression() {
        // #220: `server.compression` is parseable from YAML and defaults to
        // false when omitted.
        let yaml = r#"
server:
  port: 2222
  compression: true
"#;
        let config: ServerFileConfig = serde_saphyr::from_str(yaml).unwrap();
        assert!(config.server.compression);

        let yaml = r#"
server:
  port: 2222
"#;
        let config: ServerFileConfig = serde_saphyr::from_str(yaml).unwrap();
        assert!(!config.server.compression);
    }

    #[test]
    fn test_auth_method_serialization() {
        let yaml = "publickey";
        let method: AuthMethod = serde_saphyr::from_str(yaml).unwrap();
        assert_eq!(method, AuthMethod::PublicKey);

        let yaml = "password";
        let method: AuthMethod = serde_saphyr::from_str(yaml).unwrap();
        assert_eq!(method, AuthMethod::Password);
    }

    #[test]
    fn test_filter_action_serialization() {
        let yaml = "allow";
        let action: FilterAction = serde_saphyr::from_str(yaml).unwrap();
        matches!(action, FilterAction::Allow);

        let yaml = "deny";
        let action: FilterAction = serde_saphyr::from_str(yaml).unwrap();
        matches!(action, FilterAction::Deny);

        let yaml = "log";
        let action: FilterAction = serde_saphyr::from_str(yaml).unwrap();
        matches!(action, FilterAction::Log);
    }

    #[test]
    fn test_yaml_parsing_minimal() {
        let yaml = r#"
server:
  port: 2222
  host_keys:
    - /etc/bssh/host_key
"#;
        let config: ServerFileConfig = serde_saphyr::from_str(yaml).unwrap();
        assert_eq!(config.server.port, 2222);
        assert_eq!(config.server.host_keys.len(), 1);
    }

    #[test]
    fn test_yaml_parsing_comprehensive() {
        let yaml = r#"
server:
  bind_address: "127.0.0.1"
  port: 2223
  host_keys:
    - /etc/bssh/ssh_host_ed25519_key
    - /etc/bssh/ssh_host_rsa_key
  max_connections: 50
  timeout: 600
  keepalive_interval: 30

auth:
  methods:
    - publickey
    - password
  publickey:
    authorized_keys_pattern: "/home/{user}/.ssh/authorized_keys"
  password:
    users:
      - name: testuser
        password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaA"
        shell: /bin/bash

shell:
  default: /bin/bash
  command_timeout: 7200
  env:
    LANG: en_US.UTF-8

security:
  max_auth_attempts: 3
  ban_time: 600
  allowed_ips:
    - "192.168.1.0/24"
"#;
        let config: ServerFileConfig = serde_saphyr::from_str(yaml).unwrap();
        assert_eq!(config.server.bind_address, "127.0.0.1");
        assert_eq!(config.server.port, 2223);
        assert_eq!(config.server.host_keys.len(), 2);
        assert_eq!(config.auth.methods.len(), 2);
        assert_eq!(config.shell.default, PathBuf::from("/bin/bash"));
        assert_eq!(config.security.max_auth_attempts, 3);
        assert_eq!(config.security.allowed_ips.len(), 1);
    }
}
