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

use super::config::ConnectionConfig;
use super::core::SshClient;
use super::result::CommandResult;
use crate::security::{Password, SudoPassword};
use crate::ssh::known_hosts::StrictHostKeyChecking;
use crate::ssh::tokio_client::CommandOutput;
use anyhow::{Context, Result};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

// SSH command execution timeout design:
// - 5 minutes (300s) handles long-running commands
// - Prevents indefinite hang on unresponsive commands
// - Long enough for system updates, compilations, etc.
// - Short enough to detect truly hung processes
const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 300;

impl SshClient {
    /// Establish an authenticated SSH transport without closing it after one operation.
    ///
    /// Connection multiplexing keeps the returned client in the control master and
    /// opens one channel per attached invocation. Callers own the transport lifetime
    /// and must invoke [`crate::ssh::tokio_client::Client::disconnect`] exactly once
    /// when the master terminates.
    pub async fn connect_authenticated(
        &mut self,
        config: &ConnectionConfig<'_>,
    ) -> Result<crate::ssh::tokio_client::Client> {
        let auth_method = self
            .determine_auth_method(
                config.key_path,
                config.use_agent,
                config.use_password,
                #[cfg(target_os = "macos")]
                config.use_keychain,
                config.ssh_password.clone(),
                config.ssh_connection_config,
            )
            .await?;
        self.establish_connection(
            &auth_method,
            config.strict_mode,
            config.jump_hosts_spec,
            config.key_path,
            config.use_agent,
            config.use_password,
            config.connect_timeout_seconds,
            config.ssh_connection_config,
            config.ssh_connection_config_resolver,
            config.ssh_password.clone(),
            config
                .session_policy
                .map_or(crate::ssh::SessionPurpose::Bulk, |policy| policy.purpose()),
        )
        .await
    }

    async fn finish_with_disconnect<T>(
        &self,
        client: &crate::ssh::tokio_client::Client,
        operation: Result<T>,
    ) -> Result<T> {
        let disconnect = client.disconnect().await.with_context(|| {
            format!(
                "Failed to disconnect SSH connection from {}:{}",
                self.host, self.port
            )
        });
        match (operation, disconnect) {
            (Err(operation_error), Err(disconnect_error)) => {
                tracing::warn!(
                    "SSH operation failed and connection teardown also failed: {disconnect_error:#}"
                );
                Err(operation_error)
            }
            (Err(operation_error), Ok(())) => Err(operation_error),
            (Ok(_), Err(disconnect_error)) => Err(disconnect_error),
            (Ok(value), Ok(())) => Ok(value),
        }
    }

    /// Connect and run the session of `config` on the terminal of the user, for
    /// which [`crate::ssh::SessionPolicy::uses_local_terminal`] has to hold.
    ///
    /// Without a timeout in `config`, there is no limit, because the user can
    /// see and end the session.
    pub async fn connect_and_run_on_terminal(
        &mut self,
        config: &ConnectionConfig<'_>,
        sudo_password: Option<&SudoPassword>,
    ) -> Result<u32> {
        let policy = config
            .session_policy
            .context("A session on the terminal needs a policy")?;
        let client = self.connect_authenticated(config).await?;
        let operation = async {
            policy.run_local_command().await?;
            let session = client.run_session_on_terminal(policy, sudo_password);
            let status = match config.timeout_seconds {
                None | Some(0) => session.await,
                Some(seconds) => tokio::time::timeout(Duration::from_secs(seconds), session)
                    .await
                    .with_context(|| {
                        format!(
                            "Command execution timeout: The session did not end within {seconds} seconds on {}:{}",
                            self.host, self.port
                        )
                    })?,
            };
            let status = status.with_context(|| {
                format!("The session on {}:{} failed", self.host, self.port)
            })?;
            Ok(status.unwrap_or(crate::ssh::LEFT_SESSION_STATUS))
        }
        .await;
        self.finish_with_disconnect(&client, operation).await
    }

    /// Connect and expose a remote `direct-tcpip` channel on local stdio.
    ///
    /// This is intentionally separate from command/session execution: `-W`
    /// creates no session channel, PTY, RemoteCommand, or command timeout.
    pub async fn connect_and_forward_stdio(
        &mut self,
        target: (String, u16),
        config: &ConnectionConfig<'_>,
    ) -> Result<()> {
        let auth_method = self
            .determine_auth_method(
                config.key_path,
                config.use_agent,
                config.use_password,
                #[cfg(target_os = "macos")]
                config.use_keychain,
                config.ssh_password.clone(),
                config.ssh_connection_config,
            )
            .await?;
        let client = self
            .establish_connection(
                &auth_method,
                config.strict_mode,
                config.jump_hosts_spec,
                config.key_path,
                config.use_agent,
                config.use_password,
                config.connect_timeout_seconds,
                config.ssh_connection_config,
                config.ssh_connection_config_resolver,
                config.ssh_password.clone(),
                crate::ssh::SessionPurpose::Bulk,
            )
            .await?;
        let address_family = config
            .ssh_connection_config
            .map_or(crate::ssh::tokio_client::AddressFamily::Any, |value| {
                value.address_family
            });
        let operation = client
            .forward_stdio(target, address_family)
            .await
            .context("Failed to forward standard I/O over SSH");
        self.finish_with_disconnect(&client, operation).await
    }

    /// Execute a command on the remote host with basic configuration
    pub async fn connect_and_execute(
        &mut self,
        command: &str,
        key_path: Option<&Path>,
        use_agent: bool,
    ) -> Result<CommandResult> {
        // Trivial-call shim used only by the default-key path; no `--password`
        // flag is in scope here so the pre-collected password is `None`.
        self.connect_and_execute_with_host_check(
            command, key_path, None, use_agent, false, None, None,
        )
        .await
    }

    /// Execute a command with host key checking configuration.
    ///
    /// The `ssh_password` argument carries the dispatcher's single up-front
    /// password (when `--password` is used). Callers MUST forward it, otherwise
    /// the user is prompted twice (once by the dispatcher, once by this
    /// connection).
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_and_execute_with_host_check(
        &mut self,
        command: &str,
        key_path: Option<&Path>,
        strict_mode: Option<StrictHostKeyChecking>,
        use_agent: bool,
        use_password: bool,
        timeout_seconds: Option<u64>,
        ssh_password: Option<Arc<Password>>,
    ) -> Result<CommandResult> {
        let config = ConnectionConfig {
            key_path,
            strict_mode,
            use_agent,
            use_password,
            #[cfg(target_os = "macos")]
            use_keychain: false, // Not supported in this legacy API
            timeout_seconds,
            connect_timeout_seconds: None, // Use default
            jump_hosts_spec: None,         // No jump hosts
            ssh_connection_config: None,
            ssh_connection_config_resolver: None,
            session_policy: None,
            ssh_password,
        };

        self.connect_and_execute_with_jump_hosts(command, &config)
            .await
    }

    /// Execute a command with full configuration including jump hosts
    pub async fn connect_and_execute_with_jump_hosts(
        &mut self,
        command: &str,
        config: &ConnectionConfig<'_>,
    ) -> Result<CommandResult> {
        tracing::debug!("Connecting to {}:{}", self.host, self.port);

        // Create client connection - either direct or through jump hosts.
        let client = self.connect_authenticated(config).await?;

        tracing::debug!("Connected and authenticated successfully");
        let operation = async {
            if let Some(policy) = config.session_policy {
                policy.run_local_command().await?;
            }
            tracing::debug!("Executing command: {}", command);
            self.execute_with_timeout(
                &client,
                command,
                config.timeout_seconds,
                config.session_policy,
            )
            .await
        }
        .await;
        let result = self.finish_with_disconnect(&client, operation).await?;

        tracing::debug!(
            "Command execution completed with status: {}",
            result.exit_status
        );

        // Convert result to our format
        Ok(CommandResult {
            host: self.host.clone(),
            output: result.stdout.into_bytes(),
            stderr: result.stderr.into_bytes(),
            exit_status: result.exit_status,
        })
    }

    async fn execute_resolved_session(
        client: &crate::ssh::tokio_client::Client,
        command: &str,
        session_policy: Option<&crate::ssh::SessionPolicy>,
    ) -> Result<crate::ssh::tokio_client::CommandExecutedResult, crate::ssh::tokio_client::Error>
    {
        match session_policy {
            Some(policy) => client.execute_session(policy).await,
            None => client.execute(command).await,
        }
    }

    /// Execute a command with the specified timeout
    async fn execute_with_timeout(
        &self,
        client: &crate::ssh::tokio_client::Client,
        command: &str,
        timeout_seconds: Option<u64>,
        session_policy: Option<&crate::ssh::SessionPolicy>,
    ) -> Result<crate::ssh::tokio_client::CommandExecutedResult> {
        if let Some(timeout_secs) = timeout_seconds {
            if timeout_secs == 0 {
                // No timeout (unlimited)
                tracing::debug!("Executing command with no timeout (unlimited)");
                Self::execute_resolved_session(client, command, session_policy)
                    .await
                    .with_context(|| format!("Failed to execute command '{}' on {}:{}. The SSH connection was successful but the command could not be executed.", command, self.host, self.port))
            } else {
                // With timeout
                let command_timeout = Duration::from_secs(timeout_secs);
                tracing::debug!("Executing command with timeout of {} seconds", timeout_secs);
                tokio::time::timeout(
                    command_timeout,
                    Self::execute_resolved_session(client, command, session_policy)
                )
                .await
                .with_context(|| format!("Command execution timeout: The command '{}' did not complete within {} seconds on {}:{}", command, timeout_secs, self.host, self.port))?
                .with_context(|| format!("Failed to execute command '{}' on {}:{}. The SSH connection was successful but the command could not be executed.", command, self.host, self.port))
            }
        } else {
            // Default timeout if not specified
            let command_timeout = Duration::from_secs(DEFAULT_COMMAND_TIMEOUT_SECS);
            tracing::debug!("Executing command with default timeout of 300 seconds");
            tokio::time::timeout(
                command_timeout,
                Self::execute_resolved_session(client, command, session_policy)
            )
            .await
            .with_context(|| format!("Command execution timeout: The command '{}' did not complete within 5 minutes on {}:{}", command, self.host, self.port))?
            .with_context(|| format!("Failed to execute command '{}' on {}:{}. The SSH connection was successful but the command could not be executed.", command, self.host, self.port))
        }
    }

    /// Execute a command with streaming output support
    ///
    /// This method provides real-time command output streaming through the provided sender channel.
    /// Output is sent as `CommandOutput::StdOut` or `CommandOutput::StdErr` variants.
    ///
    /// # Arguments
    /// * `command` - The command to execute
    /// * `config` - Connection configuration
    /// * `output_sender` - Channel sender for streaming output
    ///
    /// # Returns
    /// The exit status of the command
    pub async fn connect_and_execute_with_output_streaming(
        &mut self,
        command: &str,
        config: &ConnectionConfig<'_>,
        output_sender: Sender<CommandOutput>,
    ) -> Result<u32> {
        self.connect_and_execute_with_output_streaming_inner(command, config, output_sender, false)
            .await
    }

    /// Execute a command with byte-transparent stdout/stderr and piped stdin.
    pub async fn connect_and_execute_with_output_streaming_and_stdin(
        &mut self,
        command: &str,
        config: &ConnectionConfig<'_>,
        output_sender: Sender<CommandOutput>,
    ) -> Result<u32> {
        self.connect_and_execute_with_output_streaming_inner(command, config, output_sender, true)
            .await
    }

    async fn connect_and_execute_with_output_streaming_inner(
        &mut self,
        command: &str,
        config: &ConnectionConfig<'_>,
        output_sender: Sender<CommandOutput>,
        forward_stdin: bool,
    ) -> Result<u32> {
        tracing::debug!("Connecting to {}:{}", self.host, self.port);

        // Determine authentication method based on parameters
        let auth_method = self
            .determine_auth_method(
                config.key_path,
                config.use_agent,
                config.use_password,
                #[cfg(target_os = "macos")]
                config.use_keychain,
                config.ssh_password.clone(),
                config.ssh_connection_config,
            )
            .await?;

        // Create client connection - either direct or through jump hosts
        let client = self
            .establish_connection(
                &auth_method,
                config.strict_mode,
                config.jump_hosts_spec,
                config.key_path,
                config.use_agent,
                config.use_password,
                config.connect_timeout_seconds,
                config.ssh_connection_config,
                config.ssh_connection_config_resolver,
                config.ssh_password.clone(),
                config
                    .session_policy
                    .map_or(crate::ssh::SessionPurpose::Bulk, |policy| policy.purpose()),
            )
            .await?;

        tracing::debug!("Connected and authenticated successfully");
        let operation = async {
            if let Some(policy) = config.session_policy {
                policy.run_local_command().await?;
            }
            tracing::debug!("Executing command with streaming: {}", command);
            self.execute_streaming_with_timeout(
                &client,
                command,
                config.timeout_seconds,
                output_sender,
                config.session_policy,
                forward_stdin,
            )
            .await
        }
        .await;
        let exit_status = self.finish_with_disconnect(&client, operation).await?;

        tracing::debug!("Command execution completed with status: {}", exit_status);

        Ok(exit_status)
    }

    async fn execute_resolved_session_streaming(
        client: &crate::ssh::tokio_client::Client,
        command: &str,
        output_sender: Sender<CommandOutput>,
        session_policy: Option<&crate::ssh::SessionPolicy>,
        forward_stdin: bool,
    ) -> Result<u32, crate::ssh::tokio_client::Error> {
        match session_policy {
            Some(policy) if forward_stdin && !policy.stdin_null => {
                client
                    .execute_session_streaming_with_stdin(policy, output_sender)
                    .await
            }
            Some(policy) => {
                client
                    .execute_session_streaming(policy, output_sender)
                    .await
            }
            None => {
                Self::execute_streaming_once(client, command, output_sender, forward_stdin).await
            }
        }
    }

    /// Execute a command with streaming output and the specified timeout
    async fn execute_streaming_with_timeout(
        &self,
        client: &crate::ssh::tokio_client::Client,
        command: &str,
        timeout_seconds: Option<u64>,
        output_sender: Sender<CommandOutput>,
        session_policy: Option<&crate::ssh::SessionPolicy>,
        forward_stdin: bool,
    ) -> Result<u32> {
        if let Some(timeout_secs) = timeout_seconds {
            if timeout_secs == 0 {
                // No timeout (unlimited)
                tracing::debug!("Executing command with streaming, no timeout (unlimited)");
                Self::execute_resolved_session_streaming(
                    client,
                    command,
                    output_sender,
                    session_policy,
                    forward_stdin,
                )
                    .await
                    .with_context(|| format!("Failed to execute command '{}' on {}:{}. The SSH connection was successful but the command could not be executed.", command, self.host, self.port))
            } else {
                // With timeout
                let command_timeout = Duration::from_secs(timeout_secs);
                tracing::debug!(
                    "Executing command with streaming, timeout of {} seconds",
                    timeout_secs
                );
                tokio::time::timeout(
                    command_timeout,
                    Self::execute_resolved_session_streaming(
                        client,
                        command,
                        output_sender,
                        session_policy,
                        forward_stdin,
                    )
                )
                .await
                .with_context(|| format!("Command execution timeout: The command '{}' did not complete within {} seconds on {}:{}", command, timeout_secs, self.host, self.port))?
                .with_context(|| format!("Failed to execute command '{}' on {}:{}. The SSH connection was successful but the command could not be executed.", command, self.host, self.port))
            }
        } else {
            // Default timeout if not specified
            let command_timeout = Duration::from_secs(DEFAULT_COMMAND_TIMEOUT_SECS);
            tracing::debug!("Executing command with streaming, default timeout of 300 seconds");
            tokio::time::timeout(
                command_timeout,
                Self::execute_resolved_session_streaming(
                    client,
                    command,
                    output_sender,
                    session_policy,
                    forward_stdin,
                )
            )
            .await
            .with_context(|| format!("Command execution timeout: The command '{}' did not complete within 5 minutes on {}:{}", command, self.host, self.port))?
            .with_context(|| format!("Failed to execute command '{}' on {}:{}. The SSH connection was successful but the command could not be executed.", command, self.host, self.port))
        }
    }

    async fn execute_streaming_once(
        client: &crate::ssh::tokio_client::Client,
        command: &str,
        output_sender: Sender<CommandOutput>,
        forward_stdin: bool,
    ) -> Result<u32, crate::ssh::tokio_client::Error> {
        if forward_stdin {
            client
                .execute_streaming_with_stdin(command, output_sender)
                .await
        } else {
            client.execute_streaming(command, output_sender).await
        }
    }

    /// Execute a command with sudo password support and streaming output.
    ///
    /// This method handles automatic sudo password injection when sudo prompts are detected
    /// in the command output.
    ///
    /// # Arguments
    /// * `command` - The command to execute (typically uses sudo)
    /// * `config` - Connection configuration
    /// * `output_sender` - Channel sender for streaming output
    /// * `sudo_password` - The sudo password to inject when prompted
    ///
    /// # Returns
    /// The exit status of the command
    pub async fn connect_and_execute_with_sudo(
        &mut self,
        command: &str,
        config: &ConnectionConfig<'_>,
        output_sender: Sender<CommandOutput>,
        sudo_password: &SudoPassword,
    ) -> Result<u32> {
        tracing::debug!(
            "Connecting to {}:{} for sudo execution",
            self.host,
            self.port
        );

        // Determine authentication method based on parameters
        let auth_method = self
            .determine_auth_method(
                config.key_path,
                config.use_agent,
                config.use_password,
                #[cfg(target_os = "macos")]
                config.use_keychain,
                config.ssh_password.clone(),
                config.ssh_connection_config,
            )
            .await?;

        // Create client connection - either direct or through jump hosts
        let client = self
            .establish_connection(
                &auth_method,
                config.strict_mode,
                config.jump_hosts_spec,
                config.key_path,
                config.use_agent,
                config.use_password,
                config.connect_timeout_seconds,
                config.ssh_connection_config,
                config.ssh_connection_config_resolver,
                config.ssh_password.clone(),
                config
                    .session_policy
                    .map_or(crate::ssh::SessionPurpose::Bulk, |policy| policy.purpose()),
            )
            .await?;

        tracing::debug!("Connected and authenticated successfully");
        let operation = async {
            if let Some(policy) = config.session_policy {
                policy.run_local_command().await?;
            }
            tracing::debug!("Executing command with sudo support: {}", command);
            self.execute_sudo_with_timeout(
                &client,
                command,
                config.timeout_seconds,
                output_sender,
                sudo_password,
                config.session_policy,
            )
            .await
        }
        .await;
        let exit_status = self.finish_with_disconnect(&client, operation).await?;

        tracing::debug!("Command execution completed with status: {}", exit_status);

        Ok(exit_status)
    }

    /// Execute a command with sudo support and the specified timeout
    async fn execute_sudo_with_timeout(
        &self,
        client: &crate::ssh::tokio_client::Client,
        command: &str,
        timeout_seconds: Option<u64>,
        output_sender: Sender<CommandOutput>,
        sudo_password: &SudoPassword,
        session_policy: Option<&crate::ssh::SessionPolicy>,
    ) -> Result<u32> {
        if let Some(timeout_secs) = timeout_seconds {
            if timeout_secs == 0 {
                // No timeout (unlimited)
                tracing::debug!("Executing sudo command with no timeout (unlimited)");
                client
                    .execute_with_sudo_policy(command, output_sender, sudo_password, session_policy)
                    .await
                    .with_context(|| {
                        format!(
                            "Failed to execute sudo command '{}' on {}:{}",
                            command, self.host, self.port
                        )
                    })
            } else {
                // With timeout
                let command_timeout = Duration::from_secs(timeout_secs);
                tracing::debug!(
                    "Executing sudo command with timeout of {} seconds",
                    timeout_secs
                );
                tokio::time::timeout(
                    command_timeout,
                    client.execute_with_sudo_policy(command, output_sender, sudo_password, session_policy)
                )
                .await
                .with_context(|| format!("Command execution timeout: The sudo command '{}' did not complete within {} seconds on {}:{}", command, timeout_secs, self.host, self.port))?
                .with_context(|| format!("Failed to execute sudo command '{}' on {}:{}", command, self.host, self.port))
            }
        } else {
            // Default timeout if not specified
            let command_timeout = Duration::from_secs(DEFAULT_COMMAND_TIMEOUT_SECS);
            tracing::debug!("Executing sudo command with default timeout of 300 seconds");
            tokio::time::timeout(
                command_timeout,
                client.execute_with_sudo_policy(command, output_sender, sudo_password, session_policy)
            )
            .await
            .with_context(|| format!("Command execution timeout: The sudo command '{}' did not complete within 5 minutes on {}:{}", command, self.host, self.port))?
            .with_context(|| format!("Failed to execute sudo command '{}' on {}:{}", command, self.host, self.port))
        }
    }
}
