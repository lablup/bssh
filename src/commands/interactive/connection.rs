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

//! SSH connection establishment for interactive sessions

use anyhow::{Context, Result};
use crossterm::terminal;
use russh::Channel;
use russh::client::Msg;
use std::io::{self, Write};
use tokio::time::Duration;
use zeroize::Zeroizing;

use crate::jump::{JumpHostChain, parse_jump_hosts, parser::JumpHost};
use crate::node::Node;
use crate::ssh::{
    SessionPolicy, SessionPurpose, SessionRequest,
    known_hosts::get_check_method_for_target,
    tokio_client::{
        AgentForwardingLease, AuthMethod, Client, Error as SshError, ServerCheckMethod,
        SshConnectionConfig, SshConnectionConfigResolver,
        authentication::password_question,
        login_prompt::{ask_password, timeout_except_prompts},
        login_wait::connect_again_once,
        select_proxy_jump,
    },
};

use super::types::{InteractiveCommand, NodeSession};

/// Total bound for an interactive jump connection when neither
/// `--connect-timeout` nor any involved ssh_config `ConnectTimeout` is set:
/// 30 seconds plus 15 per hop, capped at 10 minutes. This keeps the historical
/// default; once a value is set anywhere, the per-hop bounds apply instead.
fn default_interactive_jump_timeout(hop_count: usize) -> Duration {
    // SECURITY: saturating arithmetic prevents overflow; the cap prevents an
    // unbounded wait from a very long chain.
    const MAX_TIMEOUT_SECS: u64 = 600;
    const BASE_TIMEOUT: u64 = 30;
    const PER_HOP_TIMEOUT: u64 = 15;
    Duration::from_secs(
        BASE_TIMEOUT
            .saturating_add(PER_HOP_TIMEOUT.saturating_mul(hop_count as u64))
            .min(MAX_TIMEOUT_SECS),
    )
}

/// Whether any host of a jump connection has an explicit connect timeout
/// (command line, the destination's ssh_config, or a hop's ssh_config).
fn jump_connect_timeout_configured(
    chain: &JumpHostChain,
    jump_hosts: &[JumpHost],
    target_config: &SshConnectionConfig,
    cli_connect_timeout: Option<u64>,
) -> bool {
    cli_connect_timeout.is_some()
        || target_config.connect_timeout.is_some()
        || jump_hosts.iter().any(|hop| {
            chain
                .connection_config_for_jump_host(&hop.host, hop.user.as_deref())
                .connect_timeout
                .is_some()
        })
}

fn build_interactive_jump_chain(
    jump_hosts: Vec<JumpHost>,
    connect_timeout: Option<u64>,
    ssh_connection_config: &SshConnectionConfig,
    resolver: Option<&SshConnectionConfigResolver>,
    session_purpose: SessionPurpose,
) -> JumpHostChain {
    let mut chain = JumpHostChain::new(jump_hosts)
        .with_connect_timeout(connect_timeout)
        .with_command_timeout(Duration::from_secs(300))
        .with_ssh_connection_config(ssh_connection_config.clone())
        .with_session_purpose(session_purpose);
    if let Some(resolver) = resolver {
        chain = chain.with_ssh_connection_config_resolver(resolver.clone());
    }
    chain
}

fn interactive_session_purpose(session_policy: Option<&SessionPolicy>) -> SessionPurpose {
    session_policy.map_or(SessionPurpose::Interactive, SessionPolicy::purpose)
}

fn interactive_target_connection_config(
    node: &Node,
    fixed_config: &SshConnectionConfig,
    resolver: Option<&SshConnectionConfigResolver>,
) -> SshConnectionConfig {
    resolver.map_or_else(
        || fixed_config.clone(),
        |resolver| resolver.resolve_for_node(node),
    )
}

fn interactive_jump_spec<'a>(
    target_config: &'a SshConnectionConfig,
    fallback: Option<&'a str>,
) -> Option<&'a str> {
    select_proxy_jump(fallback, target_config.proxy_mode.as_ref())
}

impl InteractiveCommand {
    /// Helper function to establish SSH connection with proper error handling and rate limiting
    /// This eliminates code duplication across different connection paths and prevents brute-force attacks
    ///
    /// If `allow_password_fallback` is true and key authentication fails, it will prompt for password
    /// and retry with password authentication (matching OpenSSH behavior).
    ///
    /// The `ssh_config` parameter allows configuring SSH connection settings like keepalive intervals.
    /// `connect_timeout` is the `--connect-timeout` override; the effective
    /// value (override, else ssh_config `ConnectTimeout`, else 30 seconds)
    /// bounds the TCP connect and the SSH banner and key exchange inside the
    /// client. Authentication, including the password fallback, is not bounded.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn establish_connection(
        addr: (&str, u16),
        username: &str,
        auth_method: AuthMethod,
        check_method: ServerCheckMethod,
        host: &str,
        port: u16,
        allow_password_fallback: bool,
        ssh_config: &SshConnectionConfig,
        session_purpose: SessionPurpose,
        connect_timeout: Option<u64>,
    ) -> Result<Client> {
        let ssh_config = ssh_config
            .clone()
            .with_session_purpose(session_purpose)
            .with_connect_timeout_override(connect_timeout);

        // No pre-connect delay or minimum-duration padding: the server owns
        // authentication timing, and the padding this path used to add only
        // made every interactive connection about 0.6 s slower than OpenSSH.
        // Use connect_with_ssh_config to properly apply keepalive settings
        let result = Client::connect_with_ssh_config(
            addr,
            username,
            auth_method,
            check_method.clone(),
            &ssh_config,
        )
        .await;

        // Check if authentication failed and password fallback is allowed
        // This matches SSH key failures as well as SSH agent authentication failures
        // Also handles the case where russh disconnects during authentication failure
        // (which returns SshError(Disconnect) instead of KeyAuthFailed)
        match result {
            Err(ref err)
                if allow_password_fallback
                    && !ssh_config.auth_policy.batch_mode
                    && ssh_config.auth_policy.method_enabled("password")
                    && crate::utils::ask::availability().is_ok()
                    && is_auth_error_for_password_fallback(err) =>
            {
                tracing::debug!(
                    "SSH authentication failed for {username}@{host}:{port} ({err}), attempting password fallback"
                );

                // Prompt for password (matching OpenSSH behavior)
                let shown_host = ssh_config.auth_policy.host_key_alias.as_deref();
                let password = Self::prompt_password(username, shown_host.unwrap_or(host)).await?;

                // Retry with password authentication
                let password_auth = AuthMethod::with_password(&password);

                // Small delay before retry to prevent rapid attempts
                tokio::time::sleep(Duration::from_millis(500)).await;

                // Use connect_with_ssh_config for password retry as well
                Client::connect_with_ssh_config(
                    addr,
                    username,
                    password_auth,
                    check_method,
                    &ssh_config,
                )
                .await
                .with_context(|| format!("SSH connection failed to {host}:{port}"))
            }
            other => other.with_context(|| format!("SSH connection failed to {host}:{port}")),
        }
    }

    fn session_purpose(&self) -> SessionPurpose {
        interactive_session_purpose(self.session_policy.as_ref())
    }

    fn build_jump_chain(
        &self,
        jump_hosts: Vec<JumpHost>,
        target_config: &SshConnectionConfig,
    ) -> JumpHostChain {
        build_interactive_jump_chain(
            jump_hosts,
            self.connect_timeout,
            target_config,
            self.ssh_connection_config_resolver.as_ref(),
            self.session_purpose(),
        )
        .with_ssh_password(self.ssh_password.clone())
    }

    /// Connect to `node` through `jump_hosts` for an interactive session.
    ///
    /// Every hop and the destination apply their own effective
    /// `ConnectTimeout` to the carrier and the banner and key exchange. When
    /// nothing sets a connect timeout for any host involved, the historical
    /// `30 + 15 * hops` total (capped at 600 seconds) still bounds the whole
    /// chain so the default behavior does not change. It does not run while the
    /// user is asked for a secret or a code.
    async fn connect_through_jump_chain(
        &self,
        node: &Node,
        jump_hosts: Vec<JumpHost>,
        auth_method: AuthMethod,
        target_config: &SshConnectionConfig,
        label: &str,
    ) -> Result<Client> {
        tracing::info!(
            "Connecting to {}:{} via {} jump host(s) for {label}",
            node.host,
            node.port,
            jump_hosts.len()
        );
        let hop_count = jump_hosts.len();
        // Pass SSH connection config to jump host chain for keepalive settings.
        // Also pass the dispatcher's pre-collected password so jump-host
        // authentication consumes it instead of re-prompting per call. See #200.
        let chain = self.build_jump_chain(jump_hosts.clone(), target_config);
        let configured = jump_connect_timeout_configured(
            &chain,
            &jump_hosts,
            target_config,
            self.connect_timeout,
        );
        // A second connection gets the whole time again.
        let connection = connect_again_once(&node.host, || async {
            let connect = chain.connect(
                &node.host,
                node.port,
                &node.username,
                auth_method.clone(),
                self.key_path.as_deref(),
                // Each host has its own mode.
                None,
                self.use_agent,
                self.use_password,
            );
            if configured {
                return connect.await;
            }
            let total = default_interactive_jump_timeout(hop_count);
            timeout_except_prompts(total, connect).await.map_err(|_| {
                SshError::ConnectionTimeout {
                    host: node.host.clone(),
                    port: node.port,
                    seconds: total.as_secs(),
                    stage: "jump-host chain setup",
                }
            })?
        })
        .await
        .with_context(|| {
            format!(
                "Failed to establish jump host connection to {}:{}",
                node.host, node.port
            )
        })?;

        tracing::info!(
            "Jump host connection established for {label}: {}",
            connection.jump_info.path_description()
        );
        Ok(connection.client)
    }

    /// Prompt for password with secure handling
    async fn prompt_password(username: &str, host: &str) -> Result<Zeroizing<String>> {
        ask_password(password_question(username, host))
            .await
            .context("Failed to read password")
    }

    fn auth_context(
        &self,
        node: &Node,
        target_config: &SshConnectionConfig,
    ) -> Result<crate::ssh::AuthContext> {
        // Use centralized authentication logic from auth module
        let mut auth_ctx = crate::ssh::AuthContext::new(node.username.clone(), node.host.clone())
            .with_context(|| {
            format!("Invalid credentials for {}@{}", node.username, node.host)
        })?;

        // Set key path if provided
        if let Some(ref path) = self.key_path {
            auth_ctx = auth_ctx
                .with_key_path(Some(path.clone()))
                .with_context(|| format!("Invalid SSH key path: {path:?}"))?;
        }

        auth_ctx = auth_ctx
            .with_agent(self.use_agent)
            .with_password(self.use_password)
            .with_password_fallback(!self.use_password) // Enable fallback only if not using explicit password
            .with_pre_collected_password(self.ssh_password.clone());
        auth_ctx = auth_ctx.with_policy(target_config.auth_policy.clone());

        // Set macOS Keychain integration if available
        #[cfg(target_os = "macos")]
        {
            auth_ctx = auth_ctx.with_keychain(self.use_keychain);
        }

        Ok(auth_ctx)
    }

    /// Determine authentication method based on node and config (same logic as exec mode)
    pub(super) async fn determine_auth_method(
        &self,
        node: &Node,
        target_config: &SshConnectionConfig,
    ) -> Result<AuthMethod> {
        self.auth_context(node, target_config)?
            .determine_method()
            .await
    }

    /// Select nodes to connect to based on configuration
    pub(super) fn select_nodes_to_connect(&self) -> Result<Vec<Node>> {
        if self.single_node {
            // In single-node mode, let user select a node or use the first one
            if self.nodes.is_empty() {
                anyhow::bail!("No nodes available for connection");
            }

            if self.nodes.len() == 1 {
                Ok(vec![self.nodes[0].clone()])
            } else {
                // Show node selection menu
                println!("Available nodes:");
                for (i, node) in self.nodes.iter().enumerate() {
                    println!("  [{}] {}", i + 1, node);
                }
                print!("Select node (1-{}): ", self.nodes.len());
                io::stdout().flush()?;

                let mut input = String::new();
                io::stdin().read_line(&mut input)?;
                let selection: usize = input.trim().parse().context("Invalid node selection")?;

                if selection == 0 || selection > self.nodes.len() {
                    anyhow::bail!("Invalid node selection");
                }

                Ok(vec![self.nodes[selection - 1].clone()])
            }
        } else {
            Ok(self.nodes.clone())
        }
    }

    /// Run post-authentication policy and open a session channel while
    /// preserving ownership of the channel for the interactive byte-stream loop.
    async fn open_interactive_channel(
        &self,
        client: &Client,
        term_type: &str,
        width: u32,
        height: u32,
    ) -> Result<(Channel<Msg>, Option<AgentForwardingLease>)> {
        if let Some(policy) = self.session_policy.as_ref() {
            if !matches!(policy.request, SessionRequest::Shell) {
                anyhow::bail!("Interactive mode requires a shell session policy");
            }
            policy.run_local_command().await?;
        }

        let channel = client
            .request_interactive_shell(term_type, width, height)
            .await
            .context("Failed to open interactive session channel")?;
        let agent_forwarding_lease = if self
            .session_policy
            .as_ref()
            .is_some_and(|policy| policy.forward_agent)
        {
            Some(
                client
                    .request_agent_forwarding(&channel)
                    .await
                    .context("Failed to request SSH agent forwarding")?,
            )
        } else {
            None
        };
        Ok((channel, agent_forwarding_lease))
    }

    /// Connect to a single node and establish an interactive shell
    pub(super) async fn connect_to_node(&self, node: Node) -> Result<NodeSession> {
        let target_config = interactive_target_connection_config(
            &node,
            &self.ssh_connection_config,
            self.ssh_connection_config_resolver.as_ref(),
        );
        // Resolve from the node's original ssh_config alias before selecting
        // credentials so authentication, host verification, and transport all
        // consume the same destination policy.
        let auth_method = self.determine_auth_method(&node, &target_config).await?;

        // Set up host key checking using the mode of this host
        let check_method = get_check_method_for_target(
            target_config.strict_host_key_checking,
            &target_config,
            &node.host,
            node.port,
            &node.username,
        );

        // Connect with timeout
        let addr = (node.host.as_str(), node.port);

        // Create client connection - either direct or through jump hosts
        let client = if let Some(jump_spec) =
            interactive_jump_spec(&target_config, self.jump_hosts.as_deref())
        {
            // Parse jump hosts
            let jump_hosts = parse_jump_hosts(jump_spec).with_context(|| {
                format!("Failed to parse jump host specification: '{jump_spec}'")
            })?;

            if jump_hosts.is_empty() {
                tracing::debug!("No valid jump hosts found, using direct connection");

                // Use the helper function to establish connection
                // Enable password fallback for interactive mode (matches OpenSSH behavior)
                Self::establish_connection(
                    addr,
                    &node.username,
                    auth_method.clone(),
                    check_method.clone(),
                    &node.host,
                    node.port,
                    !self.use_password, // Allow fallback unless explicit password mode
                    &target_config,
                    self.session_purpose(),
                    self.connect_timeout,
                )
                .await?
            } else {
                self.connect_through_jump_chain(
                    &node,
                    jump_hosts,
                    auth_method.clone(),
                    &target_config,
                    "interactive session",
                )
                .await?
            }
        } else {
            // Direct connection
            tracing::debug!("Using direct connection (no jump hosts)");

            // Use the helper function to establish connection
            // Enable password fallback for interactive mode (matches OpenSSH behavior)
            Self::establish_connection(
                addr,
                &node.username,
                auth_method,
                check_method,
                &node.host,
                node.port,
                !self.use_password, // Allow fallback unless explicit password mode
                &target_config,
                self.session_purpose(),
                self.connect_timeout,
            )
            .await?
        };

        // Get terminal dimensions
        let (width, height) = terminal::size().unwrap_or((80, 24));

        let (channel, agent_forwarding_lease) = self
            .open_interactive_channel(
                &client,
                "xterm-256color",
                u32::from(width),
                u32::from(height),
            )
            .await?;
        channel
            .request_shell(false)
            .await
            .context("Failed to request interactive shell")?;

        // Note: Terminal resize handling would require channel cloning or Arc<Mutex>
        // which russh doesn't support directly. This is a limitation of the current implementation.

        // Set initial working directory if specified
        let working_dir = if let Some(ref dir) = self.work_dir {
            // Send cd command to set initial directory
            let cmd = format!("cd {dir} && pwd\n");
            channel.data(cmd.as_bytes()).await?;
            dir.clone()
        } else {
            // Get current directory
            let pwd_cmd = b"pwd\n";
            channel.data(&pwd_cmd[..]).await?;
            String::from("~")
        };

        Ok(NodeSession::new(
            node,
            client,
            channel,
            working_dir,
            agent_forwarding_lease,
        ))
    }

    /// Connect to a single node and establish a PTY-enabled SSH channel
    pub(super) async fn connect_to_node_pty(
        &self,
        node: Node,
    ) -> Result<(Client, Channel<Msg>, Option<AgentForwardingLease>)> {
        let target_config = interactive_target_connection_config(
            &node,
            &self.ssh_connection_config,
            self.ssh_connection_config_resolver.as_ref(),
        );
        // Keep PTY authentication on the same per-node alias policy used by
        // host verification and the direct or jump transport.
        let auth_method = self.determine_auth_method(&node, &target_config).await?;

        // Set up host key checking using the mode of this host
        let check_method = get_check_method_for_target(
            target_config.strict_host_key_checking,
            &target_config,
            &node.host,
            node.port,
            &node.username,
        );

        // Connect with timeout
        let addr = (node.host.as_str(), node.port);

        // Create client connection - either direct or through jump hosts
        let client = if let Some(jump_spec) =
            interactive_jump_spec(&target_config, self.jump_hosts.as_deref())
        {
            // Parse jump hosts
            let jump_hosts = parse_jump_hosts(jump_spec).with_context(|| {
                format!("Failed to parse jump host specification: '{jump_spec}'")
            })?;

            if jump_hosts.is_empty() {
                tracing::debug!("No valid jump hosts found, using direct connection for PTY");

                // Use the helper function to establish connection
                // Enable password fallback for interactive mode (matches OpenSSH behavior)
                Self::establish_connection(
                    addr,
                    &node.username,
                    auth_method.clone(),
                    check_method.clone(),
                    &node.host,
                    node.port,
                    !self.use_password, // Allow fallback unless explicit password mode
                    &target_config,
                    self.session_purpose(),
                    self.connect_timeout,
                )
                .await?
            } else {
                self.connect_through_jump_chain(
                    &node,
                    jump_hosts,
                    auth_method.clone(),
                    &target_config,
                    "PTY session",
                )
                .await?
            }
        } else {
            // Direct connection
            tracing::debug!("Using direct connection for PTY (no jump hosts)");

            // Use the helper function to establish connection
            // Enable password fallback for interactive mode (matches OpenSSH behavior)
            Self::establish_connection(
                addr,
                &node.username,
                auth_method,
                check_method,
                &node.host,
                node.port,
                !self.use_password, // Allow fallback unless explicit password mode
                &target_config,
                self.session_purpose(),
                self.connect_timeout,
            )
            .await?
        };

        // Get terminal dimensions
        let (width, height) = crate::pty::utils::get_terminal_size().unwrap_or((80, 24));

        // The PTY manager retains channel ownership for raw stdin, resize, and
        // byte-transparent output. It requests PTY and shell after policy env.
        let (channel, agent_forwarding_lease) = self
            .open_interactive_channel(&client, &self.pty_config.term_type, width, height)
            .await
            .context("Failed to request interactive shell with PTY")?;

        Ok((client, channel, agent_forwarding_lease))
    }
}

/// Check if an SSH error indicates an authentication failure that should trigger password fallback.
///
/// This function returns true for errors that occur when:
/// - SSH key authentication fails (server rejects the key)
/// - SSH agent authentication fails (agent has keys but server rejects them)
/// - SSH agent has no identities loaded
/// - SSH agent connection fails
/// - SSH agent identity request fails
/// - SSH server disconnects during authentication (russh::Error::Disconnect)
///   This is a common behavior when the server rejects key authentication
///   and the russh library drops the connection before returning the auth result.
///
/// These are all cases where falling back to password authentication makes sense,
/// matching OpenSSH's behavior.
///
/// # Important
/// The SshError(Disconnect) case is particularly important because russh may
/// disconnect the connection before returning the authentication failure result.
/// The log flow in this case is:
/// ```text
/// userauth_failure -> drop handle -> disconnected SshError(Disconnect)
/// ```
/// Without handling this case, password fallback would never be triggered when
/// key authentication fails on servers that disconnect after auth failure.
pub fn is_auth_error_for_password_fallback(error: &SshError) -> bool {
    match error.login_failure() {
        // Explicit authentication failures
        SshError::KeyAuthFailed
        | SshError::AgentAuthenticationFailed
        | SshError::AgentNoIdentities
        | SshError::AgentConnectionFailed
        | SshError::AgentRequestIdentitiesFailed => true,

        // russh may disconnect after auth failure, which manifests as these errors
        // This is a key fix for GitHub issue #113: the server may disconnect
        // during authentication, and we should treat this as an auth failure
        // that can be retried with password.
        SshError::SshError(russh::Error::Disconnect) => {
            tracing::debug!(
                "Treating SshError(Disconnect) as auth failure - server likely \
                 disconnected after key authentication rejection"
            );
            true
        }

        // RecvError can occur when the server closes the channel during auth
        SshError::SshError(russh::Error::RecvError) => {
            tracing::debug!(
                "Treating SshError(RecvError) as auth failure - server likely \
                 closed connection during authentication"
            );
            true
        }

        // All other errors should not trigger password fallback
        // This includes: PasswordWrong, ServerCheckFailed, IoError, etc.
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, InteractiveConfig};
    use crate::pty::PtyConfig;
    use crate::ssh::ssh_config::{IpQosPolicy, IpQosValue, SshConfig};
    use crate::ssh::tokio_client::ProxyMode;
    use std::path::PathBuf;

    fn alias_auth_command(fixed_alias: &str) -> (InteractiveCommand, Node, Node) {
        let ssh_config = SshConfig::parse(
            r#"
Host alpha
    HostName effective-alpha
    IdentityFile /alpha-identity
    IdentitiesOnly yes
    PreferredAuthentications password
    PubkeyAuthentication no
    PasswordAuthentication no
    NumberOfPasswordPrompts 1
    BatchMode no

Host beta
    HostName effective-beta
    IdentityFile /beta-identity
    IdentitiesOnly no
    PreferredAuthentications password
    PubkeyAuthentication no
    PasswordAuthentication yes
    NumberOfPasswordPrompts 7
    BatchMode yes
"#,
        )
        .expect("valid ssh_config");
        let resolver = SshConnectionConfigResolver::new()
            .with_ssh_config(Some(ssh_config))
            .with_cli_identity_files(vec![PathBuf::from("/cli-identity")]);
        let fixed_config = resolver.resolve_for_host(fixed_alias);
        let alpha = Node::new("effective-alpha".to_string(), 22, "user".to_string())
            .with_original_host("alpha".to_string());
        let beta = Node::new("effective-beta".to_string(), 22, "user".to_string())
            .with_original_host("beta".to_string());
        let command = InteractiveCommand {
            single_node: false,
            multiplex: true,
            prompt_format: String::new(),
            history_file: PathBuf::new(),
            work_dir: None,
            nodes: vec![alpha.clone(), beta.clone()],
            config: Config::default(),
            interactive_config: InteractiveConfig::default(),
            cluster_name: None,
            key_path: Some(PathBuf::from("/explicit-identity")),
            use_agent: true,
            use_password: false,
            ssh_password: None,
            #[cfg(target_os = "macos")]
            use_keychain: false,
            jump_hosts: None,
            pty_config: PtyConfig::default(),
            use_pty: None,
            session_policy: None,
            ssh_connection_config: fixed_config,
            ssh_connection_config_resolver: Some(resolver),
            connect_timeout: None,
        };

        (command, alpha, beta)
    }

    fn assert_distinct_alias_auth_policies(
        command: &InteractiveCommand,
        alpha: &Node,
        beta: &Node,
    ) {
        let resolver = command.ssh_connection_config_resolver.as_ref();
        let alpha_config =
            interactive_target_connection_config(alpha, &command.ssh_connection_config, resolver);
        let beta_config =
            interactive_target_connection_config(beta, &command.ssh_connection_config, resolver);
        let alpha_context = command.auth_context(alpha, &alpha_config).unwrap();
        let beta_context = command.auth_context(beta, &beta_config).unwrap();

        for context in [&alpha_context, &beta_context] {
            assert_eq!(
                context.key_path.as_deref(),
                Some(std::path::Path::new("/explicit-identity"))
            );
            assert!(context.use_agent);
            assert_eq!(
                context.policy.cli_identity_files,
                [PathBuf::from("/cli-identity")]
            );
        }
        assert_eq!(
            alpha_context.policy.identity_files,
            [PathBuf::from("/alpha-identity")]
        );
        assert!(alpha_context.policy.identities_only);
        assert!(!alpha_context.policy.password_authentication);
        assert!(!alpha_context.policy.batch_mode);
        assert_eq!(alpha_context.policy.number_of_password_prompts, 1);

        assert_eq!(
            beta_context.policy.identity_files,
            [PathBuf::from("/beta-identity")]
        );
        assert!(!beta_context.policy.identities_only);
        assert!(beta_context.policy.password_authentication);
        assert!(beta_context.policy.batch_mode);
        assert_eq!(beta_context.policy.number_of_password_prompts, 7);
    }

    #[tokio::test]
    async fn connect_to_node_resolves_each_alias_auth_policy_before_authentication() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // The shared fallback intentionally carries alpha's policy. The beta
        // connection must still stop with beta's BatchMode decision before any
        // network connection is attempted.
        let (command, alpha, beta) = alias_auth_command("alpha");
        assert_distinct_alias_auth_policies(&command, &alpha, &beta);

        let error = match command.connect_to_node(beta).await {
            Ok(_) => panic!("beta authentication policy must reject all methods"),
            Err(error) => error,
        };
        let rendered = format!("{error:#}");
        assert!(rendered.contains("disabled by BatchMode"), "{rendered}");
        assert!(
            !rendered.contains("disabled by PasswordAuthentication"),
            "{rendered}"
        );
    }

    #[tokio::test]
    async fn connect_to_node_pty_resolves_each_alias_auth_policy_before_authentication() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // Reverse the shared fallback. The alpha PTY path must use alpha's
        // PasswordAuthentication policy instead of inheriting beta's BatchMode.
        let (command, alpha, beta) = alias_auth_command("beta");
        assert_distinct_alias_auth_policies(&command, &alpha, &beta);

        let error = match command.connect_to_node_pty(alpha).await {
            Ok(_) => panic!("alpha authentication policy must reject all methods"),
            Err(error) => error,
        };
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("disabled by PasswordAuthentication"),
            "{rendered}"
        );
        assert!(!rendered.contains("disabled by BatchMode"), "{rendered}");
    }

    #[test]
    fn no_pty_shell_uses_bulk_ipqos_for_direct_and_jump_connections() {
        let policy = SessionPolicy {
            environment: Vec::new(),
            local_command: None,
            forward_agent: false,
            request_pty: false,
            stdin_null: false,
            request: SessionRequest::Shell,
        };

        assert_eq!(
            interactive_session_purpose(Some(&policy)),
            SessionPurpose::Bulk
        );
        assert_eq!(
            interactive_session_purpose(None),
            SessionPurpose::Interactive
        );
        let config = SshConnectionConfig::new()
            .with_ip_qos(IpQosPolicy {
                interactive: IpQosValue::Class(0xb8),
                bulk: IpQosValue::Class(0x20),
            })
            .with_session_purpose(interactive_session_purpose(Some(&policy)));
        assert_eq!(config.selected_ip_qos(), IpQosValue::Class(0x20));
    }

    #[test]
    fn interactive_jump_selection_is_cli_then_ssh_config_then_yaml() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let node = Node::new("effective-target".to_string(), 22, "user".to_string())
            .with_original_host("target-alias".to_string());
        let resolve = |ssh_config: SshConfig, cli_jump: Option<&str>| {
            SshConnectionConfigResolver::new()
                .with_ssh_config(Some(ssh_config))
                .with_cli_proxy_jump(cli_jump.map(str::to_owned))
                .with_yaml_proxy_jump(Some("yaml-bastion".to_string()))
                .resolve_for_host(node.config_host())
        };

        let config_jump = SshConfig::parse(
            r#"
Host target-alias
    HostName effective-target
    ProxyJump config-bastion
"#,
        )
        .unwrap();
        let target = resolve(config_jump.clone(), None);
        assert_eq!(interactive_jump_spec(&target, None), Some("config-bastion"));
        assert_eq!(
            interactive_jump_spec(&target, Some("cli-bastion")),
            Some("cli-bastion")
        );
        for cli_direct in ["none", "direct"] {
            assert_eq!(interactive_jump_spec(&target, Some(cli_direct)), None);
        }

        for config_direct in ["none", "direct"] {
            let ssh_config = SshConfig::parse(&format!(
                "Host target-alias\n    HostName effective-target\n    ProxyJump {config_direct}\n"
            ))
            .unwrap();
            let target = resolve(ssh_config, None);
            assert_eq!(interactive_jump_spec(&target, None), None);
        }

        let yaml_target = resolve(SshConfig::new(), None);
        assert_eq!(
            interactive_jump_spec(&yaml_target, None),
            Some("yaml-bastion")
        );
        let cli_target = resolve(config_jump, Some("cli-bastion"));
        assert_eq!(
            interactive_jump_spec(&cli_target, Some("cli-bastion")),
            Some("cli-bastion")
        );
    }

    #[test]
    fn interactive_jump_chain_keeps_distinct_bastion_and_target_socket_policies() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let ssh_config = SshConfig::parse(
            r#"
Host bastion
    BindAddress 127.0.0.2
    BindInterface lo
    IPQoS cs5 cs1

Host alpha
    HostName effective-alpha
    HostKeyAlias alpha-key
    BindAddress 127.0.0.3
    BindInterface alpha0
    IPQoS ef cs2
    ProxyJump bastion

Host beta
    HostName effective-beta
    HostKeyAlias beta-key
    BindAddress 127.0.0.4
    BindInterface beta0
    IPQoS cs6 cs3
    ProxyJump beta-bastion

Host effective-alpha
    HostKeyAlias wrong-key
    BindAddress 127.0.0.9
    BindInterface wrong0
    IPQoS cs7 cs7
"#,
        )
        .expect("valid ssh_config");
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(ssh_config));
        let alpha = Node::new("effective-alpha".to_string(), 22, "user".to_string())
            .with_original_host("alpha".to_string());
        let beta = Node::new("effective-beta".to_string(), 22, "user".to_string())
            .with_original_host("beta".to_string());
        let fixed_config = SshConnectionConfig::default();
        let alpha_config =
            interactive_target_connection_config(&alpha, &fixed_config, Some(&resolver));
        let beta_config =
            interactive_target_connection_config(&beta, &fixed_config, Some(&resolver));

        assert_eq!(alpha_config.bind_address.as_deref(), Some("127.0.0.3"));
        assert_eq!(alpha_config.bind_interface.as_deref(), Some("alpha0"));
        assert_eq!(alpha_config.host_key_alias.as_deref(), Some("alpha-key"));
        assert_eq!(alpha_config.ip_qos.bulk, IpQosValue::Class(0x40));
        assert_eq!(beta_config.bind_address.as_deref(), Some("127.0.0.4"));
        assert_eq!(beta_config.bind_interface.as_deref(), Some("beta0"));
        assert_eq!(beta_config.host_key_alias.as_deref(), Some("beta-key"));
        assert_eq!(beta_config.ip_qos.bulk, IpQosValue::Class(0x60));
        assert_eq!(interactive_jump_spec(&alpha_config, None), Some("bastion"));
        assert_eq!(
            interactive_jump_spec(&alpha_config, Some("manual-bastion")),
            Some("manual-bastion")
        );
        for direct in ["", "none", "direct", " NONE "] {
            assert_eq!(interactive_jump_spec(&alpha_config, Some(direct)), None);
        }
        assert_eq!(
            interactive_jump_spec(&beta_config, None),
            Some("beta-bastion")
        );

        let chain = build_interactive_jump_chain(
            vec![JumpHost::new("bastion".to_string(), None, None)],
            Some(45),
            &alpha_config,
            Some(&resolver),
            SessionPurpose::Bulk,
        );

        let bastion = chain.connection_config_for_jump_host("bastion", None);
        assert_eq!(bastion.bind_address.as_deref(), Some("127.0.0.2"));
        assert_eq!(bastion.bind_interface.as_deref(), Some("lo"));
        assert_eq!(bastion.session_purpose, SessionPurpose::Bulk);
        assert_eq!(bastion.selected_ip_qos(), IpQosValue::Class(0x20));

        let target = chain.destination_connection_config();
        assert_eq!(target.bind_address.as_deref(), Some("127.0.0.3"));
        assert_eq!(target.bind_interface.as_deref(), Some("alpha0"));
        assert_eq!(target.host_key_alias.as_deref(), Some("alpha-key"));
        assert!(matches!(
            target.proxy_mode.as_ref(),
            Some(ProxyMode::Jump(jump)) if jump == "bastion"
        ));
        assert_eq!(target.session_purpose, SessionPurpose::Bulk);
        assert_eq!(target.selected_ip_qos(), IpQosValue::Class(0x40));

        let manual_config = SshConnectionConfig::new()
            .with_source_binding(Some("127.0.0.4".to_string()), Some("lo".to_string()))
            .with_ip_qos(IpQosPolicy {
                interactive: IpQosValue::Class(0xb8),
                bulk: IpQosValue::Class(0x60),
            });
        let fixed_chain = build_interactive_jump_chain(
            vec![JumpHost::new("manual-bastion".to_string(), None, None)],
            Some(45),
            &manual_config,
            None,
            SessionPurpose::Bulk,
        );
        let manual_bastion = fixed_chain.connection_config_for_jump_host("manual-bastion", None);
        assert_eq!(manual_bastion.bind_address.as_deref(), Some("127.0.0.4"));
        assert_eq!(manual_bastion.selected_ip_qos(), IpQosValue::Class(0x60));
        let manual_target = fixed_chain.destination_connection_config();
        assert_eq!(manual_target.bind_address.as_deref(), Some("127.0.0.4"));
        assert_eq!(manual_target.selected_ip_qos(), IpQosValue::Class(0x60));
    }

    #[test]
    fn test_key_auth_failed_triggers_password_fallback() {
        let error = SshError::KeyAuthFailed;
        assert!(
            is_auth_error_for_password_fallback(&error),
            "KeyAuthFailed should trigger password fallback"
        );
        // Somebody may be there to ask by now.
        for (failure, expected) in [(error, true), (SshError::PasswordWrong, false)] {
            let error = SshError::with_skipped(failure, &["password"], "no terminal");
            assert_eq!(is_auth_error_for_password_fallback(&error), expected);
        }
    }

    #[test]
    fn test_agent_auth_failed_triggers_password_fallback() {
        let error = SshError::AgentAuthenticationFailed;
        assert!(
            is_auth_error_for_password_fallback(&error),
            "AgentAuthenticationFailed should trigger password fallback"
        );
    }

    #[test]
    fn test_agent_no_identities_triggers_password_fallback() {
        let error = SshError::AgentNoIdentities;
        assert!(
            is_auth_error_for_password_fallback(&error),
            "AgentNoIdentities should trigger password fallback"
        );
    }

    #[test]
    fn test_agent_connection_failed_triggers_password_fallback() {
        let error = SshError::AgentConnectionFailed;
        assert!(
            is_auth_error_for_password_fallback(&error),
            "AgentConnectionFailed should trigger password fallback"
        );
    }

    #[test]
    fn test_agent_request_identities_failed_triggers_password_fallback() {
        let error = SshError::AgentRequestIdentitiesFailed;
        assert!(
            is_auth_error_for_password_fallback(&error),
            "AgentRequestIdentitiesFailed should trigger password fallback"
        );
    }

    #[test]
    fn test_password_wrong_does_not_trigger_fallback() {
        let error = SshError::PasswordWrong;
        assert!(
            !is_auth_error_for_password_fallback(&error),
            "PasswordWrong should NOT trigger password fallback (already tried password)"
        );
    }

    #[test]
    fn test_server_check_failed_does_not_trigger_fallback() {
        let error = SshError::ServerCheckFailed;
        assert!(
            !is_auth_error_for_password_fallback(&error),
            "ServerCheckFailed should NOT trigger password fallback (host key issue)"
        );
    }

    #[test]
    fn test_host_key_changed_does_not_trigger_fallback() {
        // A changed host key is a possible man-in-the-middle, not an auth
        // problem; retrying with a password would hand credentials to the
        // untrusted endpoint (#239).
        let error = SshError::HostKeyChanged {
            host: "node1.example.com".to_string(),
            port: 22,
            place: Some(crate::ssh::tokio_client::KnownHostsPlace::for_test()),
        };
        assert!(
            !is_auth_error_for_password_fallback(&error),
            "HostKeyChanged should NOT trigger password fallback (host key issue)"
        );
    }

    #[test]
    fn test_host_key_revoked_does_not_trigger_fallback() {
        // Same reasoning as HostKeyChanged: a revoked host key is a possible
        // man-in-the-middle, not an auth problem (#239).
        let error = SshError::HostKeyRevoked {
            host: "node1.example.com".to_string(),
            port: 22,
            place: crate::ssh::tokio_client::KnownHostsPlace::for_test(),
        };
        assert!(
            !is_auth_error_for_password_fallback(&error),
            "HostKeyRevoked should NOT trigger password fallback (host key issue)"
        );
        let error = SshError::JumpHostKeyRefused {
            jump_host: "bastion".to_string(),
            option: "UserKnownHostsFile",
            file: "/given".to_string(),
            line: Some(3),
            reason: crate::ssh::tokio_client::JumpHostKeyRefusal::Revoked,
        };
        assert!(!is_auth_error_for_password_fallback(&error));
        assert!(error.is_ssh_client_failure());
    }

    #[test]
    fn test_io_error_does_not_trigger_fallback() {
        let error = SshError::IoError(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        ));
        assert!(
            !is_auth_error_for_password_fallback(&error),
            "IoError should NOT trigger password fallback (network issue)"
        );
    }

    #[test]
    fn test_keyboard_interactive_auth_failed_does_not_trigger_fallback() {
        let error = SshError::KeyboardInteractiveAuthFailed;
        assert!(
            !is_auth_error_for_password_fallback(&error),
            "KeyboardInteractiveAuthFailed should NOT trigger password fallback"
        );
        for error in [
            SshError::DisconnectedAfterPrompt {
                source: russh::Error::Disconnect,
            },
            SshError::PasswordNotOffered,
            // The login was tried again already, or must not be.
            SshError::DisconnectedWhileWaiting { seconds: 130 },
            SshError::DisconnectedAfterWait {
                failure: Box::new(russh::Error::Disconnect.into()),
                seconds: 130,
            },
            SshError::SecondConnectionFailed {
                failure: Box::new(russh::Error::Disconnect.into()),
                seconds: 130,
            },
        ] {
            assert!(!is_auth_error_for_password_fallback(&error), "{error:?}");
        }
    }

    // Tests for issue #113: Handle SshError(Disconnect) during authentication
    #[test]
    fn test_ssh_disconnect_triggers_password_fallback() {
        let error = SshError::SshError(russh::Error::Disconnect);
        assert!(
            is_auth_error_for_password_fallback(&error),
            "SshError(Disconnect) should trigger password fallback - \
             server may disconnect after key auth rejection"
        );
    }

    #[test]
    fn test_ssh_recv_error_triggers_password_fallback() {
        let error = SshError::SshError(russh::Error::RecvError);
        assert!(
            is_auth_error_for_password_fallback(&error),
            "SshError(RecvError) should trigger password fallback - \
             server may close connection during authentication"
        );
    }

    #[test]
    fn test_ssh_hup_does_not_trigger_fallback() {
        // HUP is a different type of disconnect that happens during normal operation
        let error = SshError::SshError(russh::Error::HUP);
        assert!(
            !is_auth_error_for_password_fallback(&error),
            "SshError(HUP) should NOT trigger password fallback - \
             this indicates remote closed connection, not auth failure"
        );
    }

    #[test]
    fn test_ssh_connection_timeout_does_not_trigger_fallback() {
        let error = SshError::SshError(russh::Error::ConnectionTimeout);
        assert!(
            !is_auth_error_for_password_fallback(&error),
            "SshError(ConnectionTimeout) should NOT trigger password fallback - \
             this is a network issue, not auth failure"
        );
    }

    #[test]
    fn test_ssh_not_authenticated_does_not_trigger_fallback() {
        // NotAuthenticated means we haven't tried auth yet, not that auth failed
        let error = SshError::SshError(russh::Error::NotAuthenticated);
        assert!(
            !is_auth_error_for_password_fallback(&error),
            "SshError(NotAuthenticated) should NOT trigger password fallback - \
             this means auth hasn't been attempted yet"
        );
    }

    /// Interactive mode connects its hosts one after the other, so none of them
    /// waits for another one, but a login can still wait for its turn.
    #[tokio::test]
    async fn a_host_or_jump_host_that_hangs_up_during_the_wait_is_connected_once_more() {
        use crate::ssh::tokio_client::login_wait::tests::hang_up_while_waiting;

        let connect = |through_jump_host: bool| {
            move |port: u16, directory: PathBuf| async move {
                let (host_port, jump) = if through_jump_host {
                    (1, "ProxyJump hop")
                } else {
                    (port, "ProxyJump none")
                };
                let files = directory.display();
                let text = format!(
                    "Host target\n    Port {host_port}\n    {jump}\nHost hop\n    Port {port}\nHost *\n    HostName 127.0.0.1\n    IdentityFile {files}/id\n    IdentitiesOnly yes\n    IdentityAgent none\n    PreferredAuthentications publickey\n    StrictHostKeyChecking yes\n    UserKnownHostsFile {files}/known_hosts\n"
                );
                let resolver = SshConnectionConfigResolver::new()
                    .with_ssh_config(Some(SshConfig::parse(&text).unwrap()));
                let (mut command, _, _) = alias_auth_command("alpha");
                command.key_path = None;
                command.use_agent = false;
                command.ssh_connection_config = resolver.resolve_for_host("target");
                command.ssh_connection_config_resolver = Some(resolver);
                let node = Node::new("127.0.0.1".to_string(), host_port, "user".to_string())
                    .with_original_host("target".to_string());
                command.connect_to_node(node).await
            }
        };
        let (direct, jump) = tokio::join!(
            hang_up_while_waiting(false, connect(false)),
            hang_up_while_waiting(false, connect(true)),
        );
        for (error, connections) in [direct, jump] {
            let error = format!("{error:#}");
            assert_eq!(connections, 2, "{error}");
            assert!(error.contains("connecting again failed"), "{error}");
            assert_eq!(error.matches("--parallel").count(), 1, "{error}");
        }
    }

    /// Interactive mode honors ssh_config `ConnectTimeout` through
    /// `establish_connection`, the path shared by direct interactive and PTY
    /// sessions.
    #[tokio::test]
    async fn establish_connection_honors_ssh_config_connect_timeout() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind silent server");
        let port = listener.local_addr().expect("server address").port();
        let holder = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let target_config = SshConnectionConfigResolver::new()
            .with_ssh_config(Some(
                crate::ssh::SshConfig::parse("Host silent\n    ConnectTimeout 1\n")
                    .expect("valid ssh_config"),
            ))
            .resolve_for_host("silent");

        let started = std::time::Instant::now();
        let error = InteractiveCommand::establish_connection(
            ("127.0.0.1", port),
            "user",
            AuthMethod::with_password("unused"),
            ServerCheckMethod::NoCheck,
            "127.0.0.1",
            port,
            false,
            &target_config,
            SessionPurpose::Interactive,
            None,
        )
        .await
        .expect_err("a server that never sends a banner must time out");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "took {:?}",
            started.elapsed()
        );
        match error.downcast_ref::<SshError>() {
            Some(SshError::ConnectionTimeout { seconds, stage, .. }) => {
                assert_eq!(*seconds, 1);
                assert_eq!(*stage, "banner exchange");
            }
            other => panic!("expected ConnectionTimeout, got {other:?}: {error:#}"),
        }
        holder.abort();
    }

    #[test]
    fn default_jump_total_is_kept_only_when_no_connect_timeout_is_set() {
        assert_eq!(default_interactive_jump_timeout(1), Duration::from_secs(45));
        assert_eq!(
            default_interactive_jump_timeout(100),
            Duration::from_secs(600)
        );

        let ssh_config = crate::ssh::SshConfig::parse(
            "Host bastion\n    ConnectTimeout 5\nMatch user slow\n    ConnectTimeout 6\n",
        )
        .expect("valid ssh_config");
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(ssh_config));
        let target = resolver.resolve_for_host("target");
        let plain = vec![JumpHost::new("plain".to_string(), None, None)];
        let bastion = vec![JumpHost::new("bastion".to_string(), None, None)];
        let slow = vec![JumpHost::new(
            "plain".to_string(),
            Some("slow".into()),
            None,
        )];
        let chain = |hops: &[JumpHost]| {
            build_interactive_jump_chain(
                hops.to_vec(),
                None,
                &target,
                Some(&resolver),
                SessionPurpose::Interactive,
            )
        };

        assert!(!jump_connect_timeout_configured(
            &chain(&plain),
            &plain,
            &target,
            None
        ));
        assert!(jump_connect_timeout_configured(
            &chain(&plain),
            &plain,
            &target,
            Some(9)
        ));
        assert!(jump_connect_timeout_configured(
            &chain(&bastion),
            &bastion,
            &target,
            None
        ));
        assert!(jump_connect_timeout_configured(
            &chain(&slow),
            &slow,
            &target,
            None
        ));
        let configured_target = target.clone().with_connect_timeout(Some(0));
        assert!(jump_connect_timeout_configured(
            &chain(&plain),
            &plain,
            &configured_target,
            None
        ));
    }
}
