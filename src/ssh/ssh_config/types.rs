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

//! Core data structures for SSH configuration

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use crate::forwarding::ForwardingDirective;

use super::tokens::HostTokens;
use super::{AddKeysToAgent, IpQosPolicy, RekeyLimit};

/// Configuration block type
#[derive(Debug, Clone, PartialEq)]
pub enum ConfigBlock {
    /// Host block with patterns
    Host(Vec<String>),
    /// Match block with conditions
    Match(Vec<crate::ssh::ssh_config::match_directive::MatchCondition>),
}

/// SSH configuration for a specific host or match block
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SshHostConfig {
    /// The values of the tokens for this host, if it was evaluated.
    pub(crate) tokens: Option<Arc<HostTokens>>,
    /// Whether this block holds the command-line `-o` options.
    pub(crate) from_command_line: bool,
    /// Why the settings of a host are not known. No connection may use this.
    pub(crate) evaluation_error: Option<String>,
    /// Block type (Host patterns or Match conditions)
    pub block_type: Option<ConfigBlock>,
    /// Host patterns (for backward compatibility and Host blocks)
    pub host_patterns: Vec<String>,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    /// `Tag`, or `-P` on the command line, for `Match tagged`.
    pub tag: Option<String>,
    pub identity_files: Vec<PathBuf>,
    /// Original IdentityFile arguments retained for OpenSSH-shaped `-G` output.
    pub(crate) identity_file_args: Vec<String>,
    /// For a jump host, how many of the first `identity_files` come from the
    /// command line.
    pub(crate) passed_on_identity_files: usize,
    pub proxy_jump: Option<String>,
    pub proxy_command: Option<String>,
    /// ProxyUseFdpass option - specifies whether ProxyCommand will pass a file descriptor
    /// The client rejects `yes` explicitly because descriptor passing is unsupported.
    pub proxy_use_fdpass: Option<bool>,
    pub strict_host_key_checking: Option<String>,
    /// Raw `UserKnownHostsFile` values in OpenSSH lookup order.
    ///
    /// Expansion is intentionally deferred until connection time because the
    /// supported `%h`, `%p`, and `%r` tokens depend on the concrete target.
    pub user_known_hosts_file: Option<Vec<String>>,
    /// Raw `GlobalKnownHostsFile` values in OpenSSH lookup order.
    pub global_known_hosts_file: Option<Vec<String>>,
    pub forward_agent: Option<bool>,
    /// Optional explicit agent socket path or `$ENVIRONMENT_VARIABLE` selected
    /// by `ForwardAgent`. `None` uses `SSH_AUTH_SOCK` when forwarding is enabled.
    pub forward_agent_socket_path: Option<String>,
    pub forward_x11: Option<bool>,
    pub server_alive_interval: Option<u32>,
    pub server_alive_count_max: Option<u32>,
    pub connect_timeout: Option<u32>,
    pub connection_attempts: Option<u32>,
    pub batch_mode: Option<bool>,
    pub compression: Option<bool>,
    pub tcp_keep_alive: Option<bool>,
    pub preferred_authentications: Vec<String>,
    pub pubkey_authentication: Option<bool>,
    pub password_authentication: Option<bool>,
    pub keyboard_interactive_authentication: Option<bool>,
    pub gssapi_authentication: Option<bool>,
    /// Whether GSSAPI credentials may be delegated.
    ///
    /// bssh does not implement GSSAPI authentication, so `no` is an enforced
    /// safe state while `yes` remains explicitly unsupported.
    pub gssapi_delegate_credentials: Option<bool>,
    pub host_key_algorithms: Vec<String>,
    pub kex_algorithms: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
    pub(crate) resolved_host_key_algorithms: Option<Vec<ssh_key::Algorithm>>,
    /// Certificate host-key algorithms (`*-cert-v01@openssh.com`) resolved
    /// from `HostKeyAlgorithms`, kept apart because russh advertises them
    /// separately from plain algorithms.
    pub(crate) resolved_host_key_certificates: Option<Vec<ssh_key::Algorithm>>,
    pub(crate) resolved_kex_algorithms: Option<Vec<russh::kex::Name>>,
    pub(crate) resolved_ciphers: Option<Vec<russh::cipher::Name>>,
    pub(crate) resolved_macs: Option<Vec<russh::mac::Name>>,
    /// The place and the text of `RefuseConnection`.
    pub(crate) refused_by: Option<String>,
    pub send_env: Vec<String>,
    pub set_env: HashMap<String, String>,
    pub local_forward: Vec<String>,
    pub remote_forward: Vec<String>,
    pub dynamic_forward: Vec<String>,
    /// Original argument boundaries retained for a reparse-safe `-G` dump.
    pub(crate) local_forward_args: Vec<Vec<String>>,
    pub(crate) remote_forward_args: Vec<Vec<String>>,
    pub(crate) dynamic_forward_args: Vec<Vec<String>>,
    /// Local, remote, and dynamic directives in source order.
    pub forwarding_directives: Vec<ForwardingDirective>,
    pub request_tty: Option<String>,
    pub escape_char: Option<String>,
    pub log_level: Option<String>,
    pub syslog_facility: Option<String>,
    pub protocol: Vec<String>,
    pub address_family: Option<String>,
    pub bind_address: Option<String>,
    pub clear_all_forwardings: Option<bool>,
    pub control_master: Option<String>,
    pub control_path: Option<String>,
    pub control_persist: Option<String>,
    // Certificate authentication and advanced port forwarding
    pub certificate_files: Vec<PathBuf>,
    /// Original CertificateFile arguments retained for `-G` output.
    pub(crate) certificate_file_args: Vec<String>,
    pub ca_signature_algorithms: Vec<String>,
    /// `RevokedHostKeys`: files listing revoked host keys and host CA keys.
    /// Empty means unset; a sole `none` or `/dev/null` disables the check.
    pub revoked_host_keys: Vec<String>,
    pub gateway_ports: Option<String>,
    pub exit_on_forward_failure: Option<bool>,
    pub permit_remote_open: Vec<String>,
    pub hostbased_authentication: Option<bool>,
    pub hostbased_accepted_algorithms: Vec<String>,
    // Command execution and automation options
    pub permit_local_command: Option<bool>,
    pub local_command: Option<String>,
    pub remote_command: Option<String>,
    pub known_hosts_command: Option<String>,
    pub fork_after_authentication: Option<bool>,
    pub session_type: Option<String>,
    pub stdin_null: Option<bool>,
    // Host key verification, authentication, and network options
    // Host key verification & security
    pub no_host_authentication_for_localhost: Option<bool>,
    pub hash_known_hosts: Option<bool>,
    pub check_host_ip: Option<bool>,
    pub visual_host_key: Option<bool>,
    pub host_key_alias: Option<String>,
    pub verify_host_key_dns: Option<String>,
    pub update_host_keys: Option<String>,
    // Authentication
    pub number_of_password_prompts: Option<u32>,
    pub enable_ssh_keysign: Option<bool>,
    // Network & connection
    pub bind_interface: Option<String>,
    pub ipqos: Option<IpQosPolicy>,
    pub rekey_limit: Option<RekeyLimit>,
    // X11 forwarding
    pub forward_x11_timeout: Option<String>,
    pub forward_x11_trusted: Option<bool>,
    // Authentication and security management options
    // Authentication & agent management
    pub identities_only: Option<bool>,
    pub add_keys_to_agent: Option<AddKeysToAgent>,
    /// `IdentityAgent`: the path of a socket, `none`, `SSH_AUTH_SOCK` or `$NAME`.
    pub identity_agent: Option<String>,
    /// `SecurityKeyProvider`: sk-api library path, `internal`, `none`, or a
    /// `$VAR` reference expanded at authentication time.
    pub security_key_provider: Option<String>,
    /// UseKeychain option (macOS only) - integrates private-key passphrases with macOS Keychain.
    /// This is an Apple-specific OpenSSH extension.
    #[cfg(target_os = "macos")]
    pub use_keychain: Option<bool>,
    // Security & algorithm management
    pub pubkey_accepted_algorithms: Vec<String>,
    /// Supported public-key signature policy exposed to authentication.
    pub resolved_pubkey_accepted_algorithms: Option<Vec<String>>,
    pub required_rsa_size: Option<u32>,
    pub fingerprint_hash: Option<String>, // md5/sha256
    /// Canonical values for accepted keywords whose runtime behavior is not
    /// implemented. Retaining them makes `-G` an honest inspection surface.
    pub unimplemented_options: BTreeMap<String, Vec<String>>,
    /// Where each unimplemented keyword was obtained (`file:line` or
    /// `-o option #N`), for the warning issued once the host is resolved.
    ///
    /// A keyword given without arguments has a location but no entry in
    /// `unimplemented_options`.
    pub(crate) unimplemented_option_sources: BTreeMap<String, String>,
    /// Raw `IgnoreUnknown` pattern list; unknown keywords matching it are
    /// dropped while parsing instead of being warned about or retained.
    pub ignore_unknown: Option<String>,
    /// Unknown keywords retained so strict inspection modes can reject them.
    pub unknown_options: BTreeMap<String, Vec<String>>,
}

impl fmt::Display for SshHostConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Host {}", self.host_patterns.join(" "))?;
        if let Some(ref hostname) = self.hostname {
            write!(f, " ({hostname})")?;
        }
        if let Some(ref user) = self.user {
            write!(f, " user={user}")?;
        }
        if let Some(port) = self.port {
            write!(f, " port={port}")?;
        }
        Ok(())
    }
}

impl SshHostConfig {
    fn has_log_level(&self, levels: &[&str]) -> bool {
        self.log_level
            .as_deref()
            .is_some_and(|value| levels.iter().any(|level| level.eq_ignore_ascii_case(value)))
    }

    /// Whether `LogLevel` hides everything but errors that end the program.
    #[must_use]
    pub fn is_quiet(&self) -> bool {
        self.has_log_level(&["quiet"])
    }

    /// Whether `LogLevel` hides messages that are no errors.
    #[must_use]
    pub fn hides_info(&self) -> bool {
        self.has_log_level(&["quiet", "fatal", "error"])
    }

    /// Whether `RemoteCommand` has a command. As in OpenSSH, it does not count where
    /// no session is wanted.
    #[must_use]
    pub fn has_remote_command(&self) -> bool {
        self.session_type.as_deref() != Some("none")
            && self
                .remote_command
                .as_deref()
                .is_some_and(|command| !command.eq_ignore_ascii_case("none"))
    }
}
