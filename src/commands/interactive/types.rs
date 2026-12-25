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

//! Core types and structures for interactive mode

use anyhow::Result;
use bytes::Bytes;
use russh::Channel;
use russh::client::Msg;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::AsyncWriteExt as _;
use tokio::time::{Duration, Instant};

use super::prompt::Directory;
use crate::config::{Config, InteractiveConfig};
use crate::executor::LineBuffer;
use crate::node::Node;
use crate::pty::PtyConfig;
use crate::security::Password;
use crate::ssh::SessionPolicy;
use crate::ssh::tokio_client::{
    AgentForwardingLease, Client, SshConnectionConfig, SshConnectionConfigResolver,
};

/// Number of nodes to show in compact display format
/// - 3 nodes provides enough context without overwhelming output
/// - Shows first three nodes with ellipsis for remainder
/// - Keeps command prompts readable in multi-node mode
pub const NODES_TO_SHOW_IN_COMPACT: usize = 3;

/// Interactive mode command configuration
pub struct InteractiveCommand {
    pub single_node: bool,
    pub multiplex: bool,
    /// Empty for the built-in prompt.
    pub prompt_format: String,
    pub history_file: PathBuf,
    pub work_dir: Option<String>,
    pub nodes: Vec<Node>,
    pub config: Config,
    pub interactive_config: InteractiveConfig,
    pub cluster_name: Option<String>,
    // Authentication parameters (consistent with exec mode)
    pub key_path: Option<PathBuf>,
    pub use_agent: bool,
    pub use_password: bool,
    /// Pre-collected SSH password (collected once by the dispatcher and shared
    /// with each node's interactive session). Mirrors the exec/ping path.
    pub ssh_password: Option<Arc<Password>>,
    #[cfg(target_os = "macos")]
    pub use_keychain: bool,
    /// Explicit CLI jump-host override. Per-host ssh_config and YAML fallback
    /// are selected by `ssh_connection_config_resolver`.
    pub jump_hosts: Option<String>,
    // PTY configuration
    pub pty_config: PtyConfig,
    pub use_pty: Option<bool>, // None = auto-detect, Some(true) = force, Some(false) = disable
    /// Resolved live ssh_config policy for the SSH-compatible interactive path.
    pub session_policy: Option<SessionPolicy>,
    /// Fixed connection-policy fallback for callers without a resolver.
    pub ssh_connection_config: SshConnectionConfig,
    /// Per-host policy resolver for each interactive target and jump alias.
    pub ssh_connection_config_resolver: Option<SshConnectionConfigResolver>,
    /// `--connect-timeout` override in seconds. `None` uses each host's
    /// ssh_config `ConnectTimeout`, else 30 seconds.
    pub connect_timeout: Option<u64>,
}

/// What `ssh` and `bssh` end with if the connection fails.
pub(super) const SSH_FAILURE: i32 = 255;

/// Result of an interactive session
#[derive(Debug)]
pub struct InteractiveResult {
    pub duration: Duration,
    pub commands_executed: usize,
    pub nodes_connected: usize,
    /// Of the remote shell. `None` if a signal ended it or the connection was
    /// lost, for which the exit code is 255. A session that reads whole lines has
    /// one that describes it, which is 255 then.
    pub exit_status: Option<u32>,
}

/// Represents the state of a connected node in interactive mode
pub(super) struct NodeSession {
    pub node: Node,
    #[allow(dead_code)]
    pub client: Client,
    pub channel: Channel<Msg>,
    _agent_forwarding_lease: Option<AgentForwardingLease>,
    /// The directory of the shell, as far as it has told it.
    pub directory: Directory,
    pub is_connected: bool,
    pub is_active: bool, // Whether this node is currently active for commands
    /// Puts the lines of the output together.
    pub lines: LineBuffer,
    /// What has arrived and was not read yet.
    unread: Bytes,
    /// What the remote shell ended with. A signal or a lost connection leaves none.
    exit_status: Option<u32>,
}

impl NodeSession {
    /// Create a new NodeSession
    pub fn new(
        node: Node,
        client: Client,
        channel: Channel<Msg>,
        directory: Directory,
        agent_forwarding_lease: Option<AgentForwardingLease>,
    ) -> Self {
        Self {
            node,
            client,
            channel,
            _agent_forwarding_lease: agent_forwarding_lease,
            directory,
            is_connected: true,
            is_active: true,
            lines: LineBuffer::new(String::new(), Instant::now()),
            unread: Bytes::new(),
            exit_status: None,
        }
    }

    /// Send a command to this node's shell. The output has to be read meanwhile:
    /// a shell whose output nobody reads may take no input.
    pub fn send(&self, command: &str) -> impl Future<Output = Result<()>> + 'static {
        let mut writer = Box::pin(self.channel.make_writer());
        let data = format!("{command}\n");
        async move { Ok(writer.write_all(data.as_bytes()).await?) }
    }

    /// Read available output from this node. `None` if there is none now, or if
    /// the session has ended, which `is_connected` tells. Nothing gets lost if
    /// this is dropped before its end.
    pub async fn read_output(&mut self) -> Result<Option<Bytes>> {
        // SSH channel read timeout design:
        // - 100ms prevents blocking while waiting for output
        // - Short enough to maintain interactive responsiveness
        // - Allows polling loop to check for other events (shutdown, input)
        const SSH_OUTPUT_READ_TIMEOUT_MS: u64 = 100;
        // One message can have megabytes of short lines, of which each gets a
        // prefix. To show them all at once takes seconds, in which nothing hears
        // the user.
        const MAX_PART: usize = 16 * 1024;
        if !self.unread.is_empty() {
            let part = self.unread.len().min(MAX_PART);
            return Ok(Some(self.unread.split_to(part)));
        }
        let next = async {
            loop {
                match self.channel.wait().await {
                    Some(russh::ChannelMsg::Data { data }) => {
                        // Errors may start with the path of a program.
                        self.directory.look_at(&data);
                        return Some(data);
                    }
                    Some(russh::ChannelMsg::ExtendedData { data, ext: 1 }) => return Some(data),
                    Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                        self.exit_status = Some(exit_status);
                    }
                    // Only the request for the shell has an answer.
                    Some(russh::ChannelMsg::Failure) => {
                        let refused = crate::ssh::tokio_client::Error::RequestRefused("shell");
                        crate::diagnosticln!("{}: {refused}", self.node);
                        return None;
                    }
                    // The connection may also end without a close.
                    None | Some(russh::ChannelMsg::Close) => return None,
                    // The status may follow the end of the output.
                    Some(_) => {}
                }
            }
        };
        let timeout = Duration::from_millis(SSH_OUTPUT_READ_TIMEOUT_MS);
        let Ok(output) = tokio::time::timeout(timeout, next).await else {
            return Ok(None);
        };
        self.is_connected = output.is_some();
        Ok(output.map(|mut output| {
            self.unread = output.split_off(output.len().min(MAX_PART));
            output
        }))
    }

    /// Whether the user can go on with this node.
    pub fn is_usable(&self) -> bool {
        self.is_connected && !self.client.is_closed()
    }

    /// Whether the connection ended without the shell.
    pub fn has_lost_connection(&self) -> bool {
        self.exit_status.is_none() && self.client.is_closed()
    }

    /// Whether the shell has told how it ended.
    pub fn has_status(&self) -> bool {
        self.exit_status.is_some()
    }

    /// The exit code for a shell that has ended, 255 if it has none.
    pub fn status(&self) -> i32 {
        self.exit_status.map_or(SSH_FAILURE, |status| {
            i32::try_from(status).unwrap_or(SSH_FAILURE)
        })
    }

    /// End what the remote shell runs. The signal goes to its process group, so the
    /// shell ends as well, unless it handles the signal.
    ///
    /// Nothing is typed to prevent that: what reads the input may be a program that
    /// is no shell. A shell that goes on would also run the rest of the line.
    pub async fn interrupt(&self) {
        const LIMIT: Duration = Duration::from_secs(1);
        let signal = self.channel.signal(russh::Sig::INT);
        if !matches!(tokio::time::timeout(LIMIT, signal).await, Ok(Ok(()))) {
            tracing::debug!("Cannot interrupt {}", self.node);
        }
    }

    /// The user sends no more. The remote shell has no terminal in this mode, so
    /// it ends after what it still runs.
    pub async fn end_input(&self) {
        let _ = self.channel.eof().await;
    }
}
