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
use anyhow::{Context as _, Result};
use std::sync::Arc;

use crate::commands::error_format::format_connection_error;
use crate::diagnosticln as eprintln;
use crate::node::Node;
use crate::pty::PtyManager;

use super::super::interactive_signal::{
    EndingLimit, TerminalGuard, reset_interrupt, setup_async_signal_handlers, setup_signal_handlers,
};
use super::connection::PtyConnection;
use super::types::{InteractiveCommand, InteractiveResult};
use super::work_dir;

/// The first error has the type and the reason, all have been shown.
fn no_connection(first_error: Option<anyhow::Error>) -> anyhow::Error {
    let message = "Failed to connect to any nodes";
    first_error.map_or_else(|| anyhow::anyhow!(message), |error| error.context(message))
}

impl InteractiveCommand {
    /// Main entry point for interactive session execution
    pub async fn execute(mut self) -> Result<InteractiveResult> {
        self.work_dir = work_dir::check(self.work_dir)?;
        // SSH-compatible shells always use the raw byte-stream runner. Regular
        // bssh interactive sessions retain their traditional line UI fallback.
        // The keys can go to one remote shell only, so several hosts always get
        // whole lines.
        let has_remote_prompt = self.has_remote_prompt()?;
        self.single_node |= self.nodes.len() == 1;
        if has_remote_prompt {
            self.execute_with_pty().await
        } else {
            // Use traditional rustyline-based interactive mode (existing implementation)
            self.execute_traditional().await
        }
    }

    /// A session with one host, whose bytes go to the remote terminal and back
    /// unchanged.
    pub(super) async fn execute_with_pty(self) -> Result<InteractiveResult> {
        let start_time = std::time::Instant::now();
        let ssh_compatible = self.session_policy.is_some();

        if !ssh_compatible {
            crate::outln!("Starting interactive SSH byte-stream session...");
        }

        // The caller reports an error. As for a command, the exit status tells it
        // from the end of a remote shell.
        let node = self.select_nodes_to_connect()?.into_iter().next();
        let node = node.context("No host to connect to")?;
        let PtyConnection {
            client,
            channel,
            agent_forwarding_lease,
            policy,
        } = self.connect_to_node_pty(node.clone()).await?;
        if !ssh_compatible {
            crate::outln!("✓ Connected to {}", node.to_string().green());
        }

        let mut session_config = self.pty_config.clone();
        // As if the user typed it, with the Enter key of a terminal.
        let cd = self.work_dir.as_deref().map(work_dir::cd_command);
        session_config.first_input = cd.map(|command| command + "\r");
        if let Some(policy) = policy {
            session_config.environment = policy.environment;
            session_config.escape_char = policy.escape_char;
        }

        // Create raw stream manager and sessions. PtyConfig::disable_pty only
        // controls remote PTY/resize requests, not byte-transparent I/O.
        let requested_remote_pty = !session_config.disable_pty;
        let mut pty_manager = PtyManager::new();

        let session_result: Result<Option<u32>> = async {
            let session_id = pty_manager
                .create_single_session(channel, session_config)
                .await?;
            pty_manager.run_single_session(session_id).await
        }
        .await;
        drop(agent_forwarding_lease);
        if requested_remote_pty {
            crate::pty::terminal::force_terminal_cleanup();
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
        // The user has left a session without a status.
        if let Ok(Some(_)) = session_result {
            client.wait_for_forwarded_connections().await;
        }
        let disconnect_result = client.disconnect().await;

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
            duration: start_time.elapsed(),
            commands_executed: 0, // PTY mode doesn't count discrete commands
            nodes_connected: 1,
            exit_status,
        })
    }

    /// Execute traditional interactive session (existing implementation)
    pub(super) async fn execute_traditional(self) -> Result<InteractiveResult> {
        let start_time = std::time::Instant::now();
        self.warn_unknown_colors();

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
        let _ending_limit = EndingLimit::new();

        // Enter interactive mode
        let (commands_executed, status) = if self.single_node {
            self.run_single_node_mode(sessions.into_iter().next().unwrap())
                .await?
        } else {
            self.run_multiplex_mode(sessions, first_error.is_none())
                .await?
        };

        Ok(InteractiveResult {
            duration: start_time.elapsed(),
            commands_executed,
            nodes_connected,
            exit_status: u32::try_from(status).ok(),
        })
    }
}
