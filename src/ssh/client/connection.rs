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

use super::core::SshClient;
use crate::jump::{JumpHostChain, parser::JumpHost};
use crate::security::Password;
use crate::ssh::SessionPurpose;
use crate::ssh::known_hosts::StrictHostKeyChecking;
use crate::ssh::tokio_client::{
    AuthMethod, Client, SshConnectionConfig, SshConnectionConfigResolver,
};
use anyhow::{Context, Result};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn build_client_jump_chain(
    jump_hosts: &[JumpHost],
    connect_timeout: Option<u64>,
    target_config: Option<&SshConnectionConfig>,
    jump_host_resolver: Option<&SshConnectionConfigResolver>,
    pre_collected_password: Option<Arc<Password>>,
    session_purpose: SessionPurpose,
) -> JumpHostChain {
    let mut chain = JumpHostChain::new(jump_hosts.to_vec())
        .with_connect_timeout(connect_timeout)
        .with_command_timeout(Duration::from_secs(300))
        .with_ssh_password(pre_collected_password);
    if let Some(config) = target_config {
        chain = chain.with_ssh_connection_config(config.clone());
    }
    if let Some(resolver) = jump_host_resolver {
        chain = chain.with_ssh_connection_config_resolver(resolver.clone());
    }
    chain.with_session_purpose(session_purpose)
}

/// Build the friendly, outer-context message for a failed direct SSH
/// connection attempt.
///
/// The result is meant to be used as `anyhow::Error::new(e).context(message)`
/// so the message renders as the outer layer and `e` renders as the cause.
/// Because anyhow's `{:#}` form joins layers with `": "`, a context message
/// that restates the variant's own `Display` text would make the same wording
/// appear twice in one line. So this returns `None` for variants whose
/// `Display` already says everything the context layer would, and the
/// messages it does return add remediation guidance without echoing the
/// cause and carry no trailing period (which would render as `".: "`).
fn connect_error_message(e: &crate::ssh::tokio_client::Error) -> Option<String> {
    match e.login_failure() {
        crate::ssh::tokio_client::Error::KeyAuthFailed => {
            Some("The private key was rejected by the server".to_string())
        }
        crate::ssh::tokio_client::Error::ServerCheckFailed => Some(
            "Host key verification failed: the server's host key was not recognized or has changed"
                .to_string(),
        ),
        crate::ssh::tokio_client::Error::HostKeyChanged { host, port, place } => {
            let remedy = crate::ssh::tokio_client::host_verification::changed_key_remedy(
                host,
                *port,
                place.as_ref(),
            );
            Some(format!(
                "Possible man-in-the-middle attack: verify the server's new key out of band, or {remedy} if the change is expected"
            ))
        }
        // Unlike `HostKeyChanged`, there is no `ssh-keygen -R` remediation to
        // offer: the marker was placed deliberately to blocklist this exact
        // key, and the entry it points at is the `@revoked` line itself, not
        // a stale pin to remove.
        crate::ssh::tokio_client::Error::HostKeyRevoked { .. } => Some(
            "Do not connect unless you can independently verify the server's identity out of band"
                .to_string(),
        ),
        crate::ssh::tokio_client::Error::HostKeyUnknown { .. } => Some(
            "Connect once with '--strict-host-key-checking accept-new' or add the key manually"
                .to_string(),
        ),
        crate::ssh::tokio_client::Error::KeyInvalid(_) => {
            Some("Check the key file format and passphrase".to_string())
        }
        crate::ssh::tokio_client::Error::AgentConnectionFailed => {
            Some("Ensure SSH_AUTH_SOCK is set and the agent is running".to_string())
        }
        crate::ssh::tokio_client::Error::AgentNoIdentities => {
            Some("Add your key to the agent using 'ssh-add'".to_string())
        }
        // `PasswordWrong`, `AgentAuthenticationFailed` and `SshError` already
        // render the full story through their own `Display`, and any context
        // here would only repeat it.
        _ => None,
    }
}

impl SshClient {
    /// Determine the authentication method based on provided parameters.
    ///
    /// The `pre_collected_password` argument carries the password the dispatcher
    /// collected once up-front (via `--password`). When `use_password` is `true`
    /// and a pre-collected value is provided, `AuthContext::password_auth()`
    /// consumes it directly instead of prompting in the per-node task.
    pub(super) async fn determine_auth_method(
        &self,
        key_path: Option<&Path>,
        use_agent: bool,
        use_password: bool,
        #[cfg(target_os = "macos")] use_keychain: bool,
        pre_collected_password: Option<Arc<Password>>,
        ssh_connection_config: Option<&SshConnectionConfig>,
    ) -> Result<AuthMethod> {
        // Use centralized authentication logic from auth module
        let mut auth_ctx =
            crate::ssh::auth::AuthContext::new(self.username.clone(), self.host.clone())
                .with_context(|| {
                    format!("Invalid credentials for {}@{}", self.username, self.host)
                })?;

        // Set key path if provided
        if let Some(path) = key_path {
            auth_ctx = auth_ctx
                .with_key_path(Some(path.to_path_buf()))
                .with_context(|| format!("Invalid SSH key path: {path:?}"))?;
        }

        auth_ctx = auth_ctx
            .with_agent(use_agent)
            .with_password(use_password)
            .with_pre_collected_password(pre_collected_password);
        auth_ctx = auth_ctx.with_policy(
            ssh_connection_config
                .map(|config| config.auth_policy.clone())
                .unwrap_or_default(),
        );

        #[cfg(target_os = "macos")]
        {
            auth_ctx = auth_ctx.with_keychain(use_keychain);
        }

        auth_ctx.determine_method().await
    }

    /// Create a direct SSH connection (no jump hosts)
    pub(super) async fn connect_direct(
        &self,
        auth_method: &AuthMethod,
        strict_mode: StrictHostKeyChecking,
        connect_timeout_seconds: Option<u64>,
        ssh_connection_config: Option<&SshConnectionConfig>,
    ) -> Result<Client> {
        // No artificial pre-connect delay or minimum-duration padding here:
        // OpenSSH opens the transport immediately, and the padding this path
        // used to add (100 ms before connecting plus a 500 ms floor on the
        // connect-and-authenticate phase) only slowed every connection by
        // about 0.6 s without protecting anything; the server owns the
        // authentication timing, not the client.
        let addr = (self.host.as_str(), self.port);

        // The command-line value overrides ssh_config ConnectTimeout; the
        // tokio client applies the bound to the carrier connect and the SSH
        // banner and key exchange only, never to authentication (OpenSSH's
        // scope). A timeout surfaces as Error::ConnectionTimeout below.
        let conn_cfg = ssh_connection_config
            .cloned()
            .unwrap_or_default()
            .with_connect_timeout_override(connect_timeout_seconds);
        let conn_cfg = &conn_cfg;
        let check_method = crate::ssh::known_hosts::get_check_method_for_target(
            strict_mode,
            conn_cfg,
            &self.host,
            self.port,
            &self.username,
        );

        match Client::connect_with_ssh_config(
            addr,
            &self.username,
            auth_method.clone(),
            check_method,
            conn_cfg,
        )
        .await
        {
            Ok(client) => Ok(client),
            Err(e) => {
                // Specific error from the SSH connection attempt.
                // The friendly message is the outer context and `e` is the
                // cause, so `{:#}` renders "<friendly message>: <cause>"
                // instead of the reverse. Variants whose own `Display` is
                // already sufficient get no extra layer, so the same wording
                // is not printed twice; see issue #238.
                match connect_error_message(&e) {
                    Some(error_msg) => Err(anyhow::Error::new(e).context(error_msg)),
                    None => Err(anyhow::Error::new(e)),
                }
            }
        }
    }

    /// Create an SSH connection through jump hosts
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn connect_via_jump_hosts(
        &self,
        jump_hosts: &[crate::jump::parser::JumpHost],
        auth_method: &AuthMethod,
        strict_mode: Option<StrictHostKeyChecking>,
        key_path: Option<&Path>,
        use_agent: bool,
        use_password: bool,
        connect_timeout_seconds: Option<u64>,
        ssh_connection_config: Option<&SshConnectionConfig>,
        ssh_connection_config_resolver: Option<&SshConnectionConfigResolver>,
        pre_collected_password: Option<Arc<Password>>,
        session_purpose: SessionPurpose,
    ) -> Result<Client> {
        // The chain applies the command-line override on top of each hop's
        // own ssh_config ConnectTimeout.
        let chain = build_client_jump_chain(
            jump_hosts,
            connect_timeout_seconds,
            ssh_connection_config,
            ssh_connection_config_resolver,
            pre_collected_password,
            session_purpose,
        );

        // Connect through the chain
        let connection = chain
            .connect(
                &self.host,
                self.port,
                &self.username,
                auth_method.clone(),
                key_path,
                strict_mode,
                use_agent,
                use_password,
            )
            .await
            .with_context(|| {
                format!(
                    "Failed to establish jump host connection to {}:{}",
                    self.host, self.port
                )
            })?;

        tracing::info!(
            "Jump host connection established: {}",
            connection.jump_info.path_description()
        );

        Ok(connection.client)
    }

    /// Establish a connection based on configuration (direct or via jump hosts)
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn establish_connection(
        &self,
        auth_method: &AuthMethod,
        strict_mode: Option<StrictHostKeyChecking>,
        jump_hosts_spec: Option<&str>,
        key_path: Option<&Path>,
        use_agent: bool,
        use_password: bool,
        connect_timeout_seconds: Option<u64>,
        ssh_connection_config: Option<&SshConnectionConfig>,
        ssh_connection_config_resolver: Option<&SshConnectionConfigResolver>,
        pre_collected_password: Option<Arc<Password>>,
        session_purpose: SessionPurpose,
    ) -> Result<Client> {
        let selected_config = ssh_connection_config
            .cloned()
            .unwrap_or_default()
            .with_session_purpose(session_purpose);
        let ssh_connection_config = Some(&selected_config);
        // Without an override, each host has the mode of its own configuration.
        let direct_strict_mode = strict_mode.unwrap_or(selected_config.strict_host_key_checking);
        let jump_hosts = selected_config.jump_hosts(jump_hosts_spec)?;

        if !jump_hosts.is_empty() {
            tracing::info!(
                "Connecting to {}:{} via {} jump host(s): {}",
                self.host,
                self.port,
                jump_hosts.len(),
                jump_hosts
                    .iter()
                    .map(|j| j.to_string())
                    .collect::<Vec<_>>()
                    .join(" -> ")
            );

            self.connect_via_jump_hosts(
                &jump_hosts,
                auth_method,
                strict_mode,
                key_path,
                use_agent,
                use_password,
                connect_timeout_seconds,
                ssh_connection_config,
                ssh_connection_config_resolver,
                pre_collected_password,
                session_purpose,
            )
            .await
        } else {
            // Direct connection
            tracing::debug!("Using direct connection (no jump hosts)");
            self.connect_direct(
                auth_method,
                direct_strict_mode,
                connect_timeout_seconds,
                ssh_connection_config,
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::SshConfig;
    use crate::ssh::ssh_config::{IpQosPolicy, IpQosValue};
    use crate::ssh::tokio_client::ProxyMode;
    use crate::ssh::tokio_client::authentication::split_skipped;
    use crate::test_helpers::EnvGuard;
    use serial_test::serial;
    use tempfile::TempDir;

    fn write_test_key(path: &Path) {
        use russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};

        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        crate::test_helpers::write_private(
            path,
            key.to_openssh(LineEnding::LF).unwrap().as_bytes(),
        );
    }

    /// The jump hosts that a connection uses, or `None` for a direct one.
    fn jump_spec(config: &SshConnectionConfig, requested: Option<&str>) -> Option<String> {
        let hops = config.jump_hosts(requested).unwrap();
        let hops: Vec<_> = hops.iter().map(JumpHost::to_connection_string).collect();
        (!hops.is_empty()).then(|| hops.join(","))
    }

    #[test]
    fn command_and_transfer_jump_chain_preserves_alias_target_policy() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let ssh_config = SshConfig::parse(
            r#"
Host bastion
    BindAddress 127.0.0.2
    IPQoS cs5 cs1

Host target-alias
    HostName effective-target
    HostKeyAlias alias-key
    BindAddress 127.0.0.3
    IPQoS ef cs2
    ProxyJump bastion

Host effective-target
    HostKeyAlias wrong-key
    BindAddress 127.0.0.9
    IPQoS cs7 cs7
"#,
        )
        .expect("valid ssh_config");
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(ssh_config));
        let target_config = resolver.resolve_for_host("target-alias");
        let chain = build_client_jump_chain(
            &[JumpHost::new("bastion".to_string(), None, None)],
            Some(30),
            Some(&target_config),
            Some(&resolver),
            None,
            SessionPurpose::Bulk,
        );

        let bastion = chain.connection_config_for_jump_host("bastion", None);
        assert_eq!(bastion.bind_address.as_deref(), Some("127.0.0.2"));
        assert_eq!(bastion.selected_ip_qos(), IpQosValue::Class(0x20));
        let destination = chain.destination_connection_config();
        assert_eq!(destination.bind_address.as_deref(), Some("127.0.0.3"));
        assert_eq!(destination.host_key_alias.as_deref(), Some("alias-key"));
        assert_eq!(destination.selected_ip_qos(), IpQosValue::Class(0x40));
        assert!(matches!(
            destination.proxy_mode.as_ref(),
            Some(ProxyMode::Jump(jump)) if jump == "bastion"
        ));
        assert_eq!(jump_spec(&destination, None).as_deref(), Some("bastion"));
        assert_eq!(
            jump_spec(&destination, Some("manual-bastion")).as_deref(),
            Some("manual-bastion")
        );
        for direct in ["", "none", "direct", " NONE "] {
            assert_eq!(jump_spec(&destination, Some(direct)).as_deref(), None);
        }

        let direct_destination =
            SshConnectionConfig::new().with_proxy_mode(Some(ProxyMode::Direct));
        assert_eq!(
            jump_spec(&direct_destination, Some("cli-bastion")).as_deref(),
            Some("cli-bastion")
        );

        let fixed_config = SshConnectionConfig::new()
            .with_source_binding(Some("127.0.0.4".to_string()), None)
            .with_ip_qos(IpQosPolicy {
                interactive: IpQosValue::Class(0xb8),
                bulk: IpQosValue::Class(0x60),
            });
        let fixed_chain = build_client_jump_chain(
            &[JumpHost::new("fixed-bastion".to_string(), None, None)],
            Some(30),
            Some(&fixed_config),
            None,
            None,
            SessionPurpose::Bulk,
        );
        assert_eq!(
            fixed_chain
                .connection_config_for_jump_host("fixed-bastion", None)
                .bind_address
                .as_deref(),
            Some("127.0.0.4")
        );
        assert_eq!(
            fixed_chain
                .destination_connection_config()
                .selected_ip_qos(),
            IpQosValue::Class(0x60)
        );
    }

    #[tokio::test]
    async fn test_determine_auth_method_with_key() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let temp_dir = TempDir::new().unwrap();
        let key_path = temp_dir.path().join("test_key");
        write_test_key(&key_path);

        let client = SshClient::new("test.com".to_string(), 22, "user".to_string());
        let mut config = SshConnectionConfig::default();
        config.auth_policy.identities_only = true;
        let auth = client
            .determine_auth_method(
                Some(&key_path),
                false,
                false,
                #[cfg(target_os = "macos")]
                false,
                None,
                Some(&config),
            )
            .await
            .unwrap();
        let auth = split_skipped(auth).0;

        match auth {
            AuthMethod::PrivateKeyFileWithPolicy { key_file_path, .. } => {
                // Path should be canonicalized now
                assert!(key_file_path.is_absolute());
            }
            _ => panic!("Expected policy-aware private-key auth method"),
        }
    }

    /// Only `bssh host` used the option: a run with several hosts, a transfer and
    /// a jump host asked for the passphrase each time.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn stored_passphrases_of_macos_are_used_in_every_mode() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let temp_dir = TempDir::new().unwrap();
        let key_path = temp_dir.path().join("test_key");
        write_test_key(&key_path);
        let ssh_config = SshConfig::parse("Host with\n    UseKeychain yes\n").unwrap();
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(ssh_config));

        for (host, expected) in [("with", true), ("without", false)] {
            let mut config = resolver.resolve_for_host(host);
            config.auth_policy.identities_only = true;
            let client = SshClient::new(host.to_string(), 22, "user".to_string());
            // The value of the caller, who does not know the host of each task.
            let auth = client
                .determine_auth_method(Some(&key_path), false, false, false, None, Some(&config))
                .await
                .unwrap();
            let AuthMethod::PrivateKeyFileWithPolicy { use_keychain, .. } = split_skipped(auth).0
            else {
                panic!("expected a private key");
            };
            assert_eq!(use_keychain, expected, "{host}");
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    #[serial]
    async fn test_determine_auth_method_with_agent() {
        use std::os::unix::net::UnixListener;

        // Create a temporary directory for the socket and SSH keys
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("ssh-agent.sock");

        // Create a real Unix domain socket (required on macOS)
        // Note: This is a fake socket that doesn't implement SSH agent protocol
        let _listener = UnixListener::bind(&socket_path).unwrap();

        // Create a fake SSH key for fallback (since our fake agent has no identities)
        let ssh_dir = temp_dir.path().join(".ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        write_test_key(&ssh_dir.join("id_ed25519"));

        // Guards restore prior values on drop.
        let _sock = EnvGuard::set("SSH_AUTH_SOCK", socket_path.to_str().unwrap());
        let _home = EnvGuard::set("HOME", temp_dir.path());

        let client = SshClient::new("test.com".to_string(), 22, "user".to_string());
        let auth = client
            .determine_auth_method(
                None,
                true,
                false,
                #[cfg(target_os = "macos")]
                false,
                None,
                None,
            )
            .await
            .unwrap();
        let auth = split_skipped(auth).0;

        let AuthMethod::Methods(methods) = auth else {
            panic!("expected ordered agent and default-key methods");
        };
        assert!(matches!(
            methods.first(),
            Some(AuthMethod::AgentWithPolicy { .. })
        ));
        assert!(matches!(
            methods.get(1),
            Some(AuthMethod::PrivateKeyFileWithPolicy { key_file_path, .. })
                if key_file_path.ends_with("id_ed25519")
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[serial]
    async fn test_determine_auth_method_with_agent() {
        use std::os::unix::net::UnixListener;

        // Create a temporary directory for the socket and SSH keys
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("ssh-agent.sock");

        // Create a real Unix domain socket (required on Linux)
        // Note: This is a fake socket that doesn't implement SSH agent protocol
        let _listener = UnixListener::bind(&socket_path).unwrap();

        // Create a fake SSH key for fallback (since our fake agent has no identities)
        let ssh_dir = temp_dir.path().join(".ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        write_test_key(&ssh_dir.join("id_ed25519"));

        // Guards restore prior values on drop.
        let _sock = EnvGuard::set("SSH_AUTH_SOCK", socket_path.to_str().unwrap());
        let _home = EnvGuard::set("HOME", temp_dir.path());

        let client = SshClient::new("test.com".to_string(), 22, "user".to_string());
        let auth = client
            .determine_auth_method(None, true, false, None, None)
            .await
            .unwrap();
        let auth = split_skipped(auth).0;

        let AuthMethod::Methods(methods) = auth else {
            panic!("expected ordered agent and default-key methods");
        };
        assert!(matches!(
            methods.first(),
            Some(AuthMethod::AgentWithPolicy { .. })
        ));
        assert!(matches!(
            methods.get(1),
            Some(AuthMethod::PrivateKeyFileWithPolicy { key_file_path, .. })
                if key_file_path.ends_with("id_ed25519")
        ));
    }

    #[test]
    fn test_determine_auth_method_with_password() {
        let _client = SshClient::new("test.com".to_string(), 22, "user".to_string());

        // Note: We can't actually test password prompt in unit tests
        // as it requires terminal input. This would need integration testing.
        // For now, we just verify the function compiles with the new parameter.
    }

    #[tokio::test]
    #[serial]
    async fn test_determine_auth_method_fallback_to_default() {
        // Create a fake home directory with default key
        let temp_dir = TempDir::new().unwrap();
        let ssh_dir = temp_dir.path().join(".ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        let default_key = ssh_dir.join("id_ed25519");
        write_test_key(&default_key);

        // Guards restore prior values on drop.
        let _home = EnvGuard::set("HOME", temp_dir.path().to_str().unwrap());
        let _sock = EnvGuard::remove("SSH_AUTH_SOCK");

        let client = SshClient::new("test.com".to_string(), 22, "user".to_string());
        let auth = client
            .determine_auth_method(
                None,
                false,
                false,
                #[cfg(target_os = "macos")]
                false,
                None,
                None,
            )
            .await
            .unwrap();
        let auth = split_skipped(auth).0;

        match auth {
            AuthMethod::PrivateKeyFileWithPolicy { key_file_path, .. } => {
                // Path should be canonicalized now
                assert!(key_file_path.is_absolute());
            }
            _ => panic!("Expected policy-aware private-key auth method"),
        }
    }

    #[test]
    fn test_connect_error_ordering_puts_friendly_message_first() {
        // Regression test for issue #238's readability defect: the friendly
        // message must be the OUTER context so `{:#}` renders it first,
        // followed by the underlying cause, instead of the reverse.
        let e = crate::ssh::tokio_client::Error::KeyAuthFailed;
        let cause_text = e.to_string();
        let error_msg = connect_error_message(&e).expect("KeyAuthFailed adds guidance");
        let err = anyhow::Error::new(e).context(error_msg);

        let rendered = format!("{err:#}");
        assert_eq!(
            rendered, "The private key was rejected by the server: Permission denied (publickey).",
            "expected friendly message first, then the cause"
        );
        // The underlying cause must appear after the friendly message, not
        // before it, and must not be swallowed.
        let friendly_end = rendered
            .find("The private key was rejected by the server")
            .unwrap()
            + "The private key was rejected by the server".len();
        assert!(
            rendered[friendly_end..].contains(&cause_text),
            "expected the cause to appear after the friendly message, got: {rendered}"
        );
    }

    #[test]
    fn test_connect_error_message_omits_context_that_would_repeat_cause() {
        // Variants whose own `Display` already says everything get no extra
        // context layer, so the same wording is not printed twice. Before this
        // fix, `PasswordWrong` rendered as
        // "Permission denied (password).: Permission denied (password).".
        for e in [
            crate::ssh::tokio_client::Error::PasswordWrong,
            crate::ssh::tokio_client::Error::AgentAuthenticationFailed,
            crate::ssh::tokio_client::Error::CommandDidntExit,
        ] {
            let cause_text = e.to_string();
            assert!(
                connect_error_message(&e).is_none(),
                "{cause_text} should not get a context layer"
            );

            let rendered = format!("{:#}", anyhow::Error::new(e));
            assert_eq!(rendered, cause_text);
            assert_eq!(
                rendered.matches(cause_text.as_str()).count(),
                1,
                "cause text should appear exactly once, got: {rendered}"
            );
        }
    }

    #[test]
    fn test_connect_error_message_does_not_duplicate_inner_key_error() {
        // `KeyInvalid`'s own `Display` already interpolates the underlying
        // key error, so the context layer must not interpolate it again.
        let key_err = russh::keys::Error::KeyIsCorrupt;
        let inner_text = key_err.to_string();
        let e = crate::ssh::tokio_client::Error::KeyInvalid(key_err);

        let error_msg = connect_error_message(&e).expect("KeyInvalid adds guidance");
        assert!(
            !error_msg.contains(&inner_text),
            "context must not echo the inner key error, got: {error_msg}"
        );

        let rendered = format!("{:#}", anyhow::Error::new(e).context(error_msg));
        assert_eq!(
            rendered.matches(inner_text.as_str()).count(),
            1,
            "inner key error should appear exactly once, got: {rendered}"
        );
    }

    #[test]
    fn test_connect_error_messages_have_no_trailing_period() {
        // `{:#}` joins layers with ": ", so a trailing period would render as
        // the awkward sequence ".: " in the middle of a line.
        for e in [
            crate::ssh::tokio_client::Error::KeyAuthFailed,
            crate::ssh::tokio_client::Error::ServerCheckFailed,
            crate::ssh::tokio_client::Error::AgentConnectionFailed,
            crate::ssh::tokio_client::Error::AgentNoIdentities,
            crate::ssh::tokio_client::Error::HostKeyChanged {
                host: "node1.example.com".to_string(),
                port: 22,
                place: Some(crate::ssh::tokio_client::KnownHostsPlace::for_test()),
            },
            crate::ssh::tokio_client::Error::HostKeyChanged {
                host: "node1.example.com".to_string(),
                port: 2222,
                place: Some(crate::ssh::tokio_client::KnownHostsPlace::for_test()),
            },
            crate::ssh::tokio_client::Error::HostKeyRevoked {
                host: "node1.example.com".to_string(),
                port: 22,
                place: crate::ssh::tokio_client::KnownHostsPlace::for_test(),
            },
            crate::ssh::tokio_client::Error::HostKeyUnknown {
                key_type: "ED25519".to_string(),
                host: "node1.example.com".to_string(),
                port: 22,
            },
        ] {
            let message = connect_error_message(&e).expect("variant adds guidance");
            assert!(
                !message.ends_with('.'),
                "context message must not end with a period, got: {message}"
            );
        }
    }

    #[test]
    fn test_connect_error_message_host_key_changed_adds_guidance_without_echo() {
        // The changed-key context layer must add remediation guidance (which
        // host entry to remove) without restating the cause's own wording,
        // which would render twice through anyhow's `{:#}` form (#239, #238).
        let e = crate::ssh::tokio_client::Error::HostKeyChanged {
            host: "node1.example.com".to_string(),
            port: 22,
            place: Some(crate::ssh::tokio_client::KnownHostsPlace::for_test()),
        };
        let cause_text = e.to_string();
        let message = connect_error_message(&e).expect("HostKeyChanged adds guidance");
        assert!(
            message.contains("ssh-keygen -f \"/tmp/known_hosts\" -R \"node1.example.com\""),
            "guidance must include the removal command, got: {message}"
        );
        assert!(
            !message.contains("has changed and no longer matches"),
            "context must not restate the cause, got: {message}"
        );

        let rendered = format!("{:#}", anyhow::Error::new(e).context(message));
        assert_eq!(
            rendered.matches(cause_text.as_str()).count(),
            1,
            "cause text should appear exactly once, got: {rendered}"
        );
        assert!(
            rendered.contains("/tmp/known_hosts:7"),
            "the conflicting line number must survive into the chain, got: {rendered}"
        );
    }

    #[test]
    fn test_connect_error_message_host_key_changed_names_port_qualified_entry() {
        // known_hosts records a non-standard port as `[host]:port`, so
        // `ssh-keygen -R host` would remove nothing and leave the user stuck.
        // The guidance must name the entry that actually exists, quoted so the
        // unmatched `[...]` glob does not make zsh reject the command.
        let e = crate::ssh::tokio_client::Error::HostKeyChanged {
            host: "node1.example.com".to_string(),
            port: 2222,
            place: Some(crate::ssh::tokio_client::KnownHostsPlace::for_test()),
        };
        let message = connect_error_message(&e).expect("HostKeyChanged adds guidance");
        assert!(
            message.contains("ssh-keygen -f \"/tmp/known_hosts\" -R \"[node1.example.com]:2222\""),
            "guidance must name the port-qualified entry, got: {message}"
        );
        assert!(
            !message.contains("has changed and no longer matches"),
            "context must not restate the cause, got: {message}"
        );
    }

    #[test]
    fn test_connect_error_message_host_key_revoked_adds_guidance_without_echo() {
        // Same invariant as HostKeyChanged: the context layer adds guidance
        // without restating the cause's own wording, which would otherwise
        // render twice through anyhow's `{:#}` form (#239, #238).
        let e = crate::ssh::tokio_client::Error::HostKeyRevoked {
            host: "node1.example.com".to_string(),
            port: 22,
            place: crate::ssh::tokio_client::KnownHostsPlace::for_test(),
        };
        let cause_text = e.to_string();
        let message = connect_error_message(&e).expect("HostKeyRevoked adds guidance");
        assert!(
            message.contains("verify the server's identity"),
            "guidance must warn about the server, got: {message}"
        );
        assert!(
            !message.contains("explicitly revoked"),
            "context must not restate the cause, got: {message}"
        );

        let rendered = format!("{:#}", anyhow::Error::new(e).context(message));
        assert_eq!(
            rendered.matches(cause_text.as_str()).count(),
            1,
            "cause text should appear exactly once, got: {rendered}"
        );
    }
}
