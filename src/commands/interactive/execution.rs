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

//! Main execution logic for interactive sessions

use crate::ui::Colorize;
use anyhow::Result;
use std::sync::Arc;

use crate::commands::error_format::format_connection_error;
use crate::diagnosticln as eprintln;
use crate::node::Node;
use crate::pty::PtyManager;

use super::super::interactive_signal::{
    TerminalGuard, reset_interrupt, setup_async_signal_handlers, setup_signal_handlers,
};
use super::types::{InteractiveCommand, InteractiveResult};

/// The first error has the type and the reason, all have been shown.
fn no_connection(first_error: Option<anyhow::Error>) -> anyhow::Error {
    let message = "Failed to connect to any nodes";
    first_error.map_or_else(|| anyhow::anyhow!(message), |error| error.context(message))
}

impl InteractiveCommand {
    /// Main entry point for interactive session execution
    pub async fn execute(mut self) -> Result<InteractiveResult> {
        // SSH-compatible shells always use the raw byte-stream runner. Regular
        // bssh interactive sessions retain their traditional line UI fallback.
        // The keys can go to one remote shell only, so several hosts always get
        // whole lines.
        let has_one_host = self.single_node || self.nodes.len() == 1;
        self.single_node = has_one_host;
        if has_one_host && self.should_use_raw_session()? {
            self.execute_with_pty().await
        } else {
            // Use traditional rustyline-based interactive mode (existing implementation)
            self.execute_traditional().await
        }
    }

    /// Execute interactive session with full PTY support
    pub(super) async fn execute_with_pty(mut self) -> Result<InteractiveResult> {
        let start_time = std::time::Instant::now();
        let ssh_compatible = self.session_policy.is_some();

        if !ssh_compatible {
            crate::outln!("Starting interactive SSH byte-stream session...");
        }

        // Determine which nodes to connect to
        let nodes_to_connect = self.select_nodes_to_connect()?;

        // Connect to all selected nodes and get SSH channels
        let mut channels = Vec::new();
        let mut clients = Vec::new();
        let mut agent_forwarding_leases = Vec::new();
        let mut connected_nodes = Vec::new();

        let is_only_node = nodes_to_connect.len() == 1;
        let mut first_error = None;
        for node in nodes_to_connect {
            match self.connect_to_node_pty(node.clone()).await {
                Ok((client, channel, agent_forwarding_lease)) => {
                    if !ssh_compatible {
                        crate::outln!("✓ Connected to {}", node.to_string().green());
                    }
                    channels.push(channel);
                    clients.push(client);
                    agent_forwarding_leases.extend(agent_forwarding_lease);
                    connected_nodes.push(node);
                }
                // The caller reports it. As for a command, the exit status tells it
                // from the end of a remote shell.
                Err(error) if is_only_node || ssh_compatible => return Err(error),
                Err(e) => {
                    eprintln!(
                        "✗ Failed to connect to {}: {}",
                        node.to_string().red_stderr(),
                        format_connection_error(&e)
                    );
                    first_error.get_or_insert(e);
                }
            }
        }

        if channels.is_empty() {
            return Err(no_connection(first_error));
        }

        let nodes_connected = channels.len();

        let mut session_config = self.pty_config.clone();
        if let Some(policy) = self.session_policy.take() {
            session_config.environment = policy.environment;
            session_config.escape_char = policy.escape_char;
        }

        // Create raw stream manager and sessions. PtyConfig::disable_pty only
        // controls remote PTY/resize requests, not byte-transparent I/O.
        let requested_remote_pty = !session_config.disable_pty;
        let mut pty_manager = PtyManager::new();

        let session_result: Result<Option<u32>> = async {
            if self.single_node && channels.len() == 1 {
                // Single PTY session
                let session_id = pty_manager
                    .create_single_session(
                        channels.into_iter().next().unwrap(),
                        session_config.clone(),
                    )
                    .await?;

                pty_manager.run_single_session(session_id).await
            } else {
                // Multiple PTY sessions with multiplexing
                let session_ids = pty_manager
                    .create_multiplex_sessions(channels, session_config)
                    .await?;

                pty_manager.run_multiplex_sessions(session_ids).await?;
                Ok(None)
            }
        }
        .await;
        drop(agent_forwarding_leases);
        let disconnect_result = Self::disconnect_clients(&clients).await;

        if requested_remote_pty {
            crate::pty::terminal::force_terminal_cleanup();
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }

        let exit_status = match (session_result, disconnect_result) {
            (Err(session_error), Err(disconnect_error)) => {
                tracing::warn!(
                    "Interactive session failed and SSH teardown also failed: {disconnect_error:#}"
                );
                return Err(session_error);
            }
            (Err(session_error), Ok(())) => return Err(session_error),
            (Ok(exit_status), disconnected) => {
                // The session is over, also if its connection was lost before.
                if let Err(error) = disconnected {
                    tracing::debug!("{error:#}");
                }
                exit_status
            }
        };

        Ok(InteractiveResult {
            status: 0,
            duration: start_time.elapsed(),
            commands_executed: 0, // PTY mode doesn't count discrete commands
            nodes_connected,
            exit_status,
        })
    }

    async fn disconnect_clients(clients: &[crate::ssh::tokio_client::Client]) -> Result<()> {
        let mut first_error = None;
        for client in clients {
            if let Err(error) = client.disconnect().await {
                let error = anyhow::Error::new(error).context("Failed to disconnect SSH session");
                if first_error.is_none() {
                    first_error = Some(error);
                } else {
                    tracing::warn!("Additional SSH teardown failure: {error:#}");
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Execute traditional interactive session (existing implementation)
    pub(super) async fn execute_traditional(self) -> Result<InteractiveResult> {
        let start_time = std::time::Instant::now();

        // Determine which nodes to connect to
        let mut nodes_to_connect = self.select_nodes_to_connect()?;
        Node::tell_apart(&mut nodes_to_connect);

        // Connect to all selected nodes
        crate::outln!("Connecting to {} node(s)...", nodes_to_connect.len());
        let mut sessions = Vec::new();

        let is_only_node = nodes_to_connect.len() == 1;
        let mut first_error = None;
        for node in nodes_to_connect {
            match self.connect_to_node(node.clone()).await {
                Ok(session) => {
                    crate::outln!("✓ Connected to {}", session.node.to_string().green());
                    sessions.push(session);
                }
                // The caller reports it.
                Err(e) if is_only_node => return Err(e),
                Err(e) => {
                    eprintln!(
                        "✗ Failed to connect to {}: {}",
                        node.to_string().red_stderr(),
                        format_connection_error(&e)
                    );
                    first_error.get_or_insert(e);
                }
            }
        }

        if sessions.is_empty() {
            return Err(no_connection(first_error));
        }

        let nodes_connected = sessions.len();

        // Until here, Ctrl+C ends the process, also at a question and while a
        // host does not answer.
        let _terminal_guard = TerminalGuard::new();
        let shutdown = setup_signal_handlers()?;
        setup_async_signal_handlers(Arc::clone(&shutdown)).await;
        reset_interrupt();

        // Enter interactive mode
        let (commands_executed, status) = if self.single_node {
            self.run_single_node_mode(sessions.into_iter().next().unwrap())
                .await?
        } else {
            self.run_multiplex_mode(sessions).await?
        };

        Ok(InteractiveResult {
            status,
            duration: start_time.elapsed(),
            commands_executed,
            nodes_connected,
            exit_status: None,
        })
    }
}
