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

//! Core PTY session management implementation

use super::local_terminal::LocalTerminal;
use super::terminal_modes::configure_terminal_modes;
use crate::pty::{PtyConfig, PtyState, terminal::TerminalOps};
use crate::ssh::tokio_client::exchange::{Ended, Requested, RequestedSession, exchange};
use anyhow::{Context, Result};
use russh::{Channel, client::Msg};

#[derive(Debug, Clone, PartialEq, Eq)]
enum SessionSetupStep {
    Environment(usize),
    TerminalEnvironment,
    RequestPty,
    RequestShell,
}

fn session_setup_plan(config: &PtyConfig) -> Vec<SessionSetupStep> {
    let mut steps = (0..config.environment.len())
        .map(SessionSetupStep::Environment)
        .collect::<Vec<_>>();
    if !config.disable_pty {
        steps.push(SessionSetupStep::TerminalEnvironment);
        steps.push(SessionSetupStep::RequestPty);
    }
    steps.push(SessionSetupStep::RequestShell);
    steps
}

/// A PTY session managing the bidirectional communication between
/// local terminal and remote SSH session.
pub struct PtySession {
    /// Unique session identifier
    pub session_id: usize,
    /// `None` once the session has run
    channel: Option<Channel<Msg>>,
    /// PTY configuration
    config: PtyConfig,
    /// Current session state
    state: PtyState,
    /// What the server still has to answer
    requested: Vec<Requested>,
    exit_status: Option<u32>,
}

impl PtySession {
    /// Create a new PTY session
    pub async fn new(session_id: usize, channel: Channel<Msg>, config: PtyConfig) -> Result<Self> {
        Ok(Self {
            session_id,
            channel: Some(channel),
            config,
            state: PtyState::Inactive,
            requested: Vec::new(),
            exit_status: None,
        })
    }

    /// What the remote shell ended with, or 255 if the user left it.
    pub fn exit_status(&self) -> Option<u32> {
        self.exit_status
    }

    /// Get the current session state
    pub fn state(&self) -> PtyState {
        self.state
    }

    pub(crate) fn requests_remote_pty(&self) -> bool {
        !self.config.disable_pty
    }

    /// Initialize the raw session, optionally requesting a remote PTY.
    pub async fn initialize(&mut self) -> Result<()> {
        self.state = PtyState::Initializing;
        let writer = self.channel.as_ref().context("The session has ended")?;

        for step in session_setup_plan(&self.config) {
            match step {
                SessionSetupStep::Environment(index) => {
                    let (name, value) = &self.config.environment[index];
                    writer.set_env(false, name, value).await.with_context(|| {
                        format!("Failed to send SSH environment variable {name}")
                    })?;
                }
                SessionSetupStep::TerminalEnvironment => {
                    if let Err(error) = writer.set_env(false, "TERM", &self.config.term_type).await
                    {
                        tracing::debug!("Server did not accept TERM environment variable: {error}");
                    }
                    if let Err(error) = writer.set_env(false, "COLORTERM", "truecolor").await {
                        tracing::trace!(
                            "Server did not accept COLORTERM environment variable: {error}"
                        );
                    }
                }
                SessionSetupStep::RequestPty => {
                    let (width, height) = crate::pty::utils::get_terminal_size()?;
                    let terminal_modes = configure_terminal_modes();
                    writer
                        .request_pty(
                            true,
                            &self.config.term_type,
                            width,
                            height,
                            0,
                            0,
                            &terminal_modes,
                        )
                        .await
                        .with_context(|| "Failed to request PTY on SSH channel")?;
                    self.requested.push(Requested::Terminal {
                        is_required: self.config.force_pty,
                    });
                }
                SessionSetupStep::RequestShell => {
                    writer
                        .request_shell(true)
                        .await
                        .with_context(|| "Failed to request shell on SSH channel")?;
                    self.requested.push(Requested::Program("shell"));
                    if let Some(input) = &self.config.first_input {
                        writer
                            .data(input.as_bytes())
                            .await
                            .context("Failed to send the first line to the shell")?;
                    }
                }
            }
        }

        self.state = PtyState::Active;
        tracing::debug!(
            "Raw SSH session {} initialized (remote PTY: {})",
            self.session_id,
            !self.config.disable_pty
        );
        Ok(())
    }

    /// Run the session until it ends, or until the user leaves it.
    pub async fn run(&mut self) -> Result<()> {
        if self.state == PtyState::Inactive {
            self.initialize().await?;
        }

        if self.state != PtyState::Active {
            anyhow::bail!("PTY session is not in active state");
        }
        let channel = self.channel.take().context("The session has ended")?;
        let session = RequestedSession::new(channel, std::mem::take(&mut self.requested));

        // Match OpenSSH client_loop semantics: only a session with a remote PTY
        // changes the local terminal to raw mode. No-PTY shells retain the OS
        // line discipline and forward the bytes that stdin delivers unchanged.
        let has_terminal = !self.config.disable_pty;
        let mut terminal = LocalTerminal::open_with(has_terminal, true, self.config.escape_char)?;
        let uses_mouse = self.config.enable_mouse && has_terminal;
        if uses_mouse {
            TerminalOps::enable_mouse()?;
        }
        let ended = exchange(session, &mut terminal.input, &mut terminal.screen, None).await;
        if uses_mouse {
            let _ = TerminalOps::disable_mouse();
        }
        terminal.close(matches!(ended, Ok(Ended::Remotely(Some(_)))));
        self.state = PtyState::Closed;
        self.exit_status = match ended? {
            Ended::Remotely(status) => status,
            Ended::Locally => Some(crate::ssh::LEFT_SESSION_STATUS),
        };
        Ok(())
    }

    /// Shutdown the PTY session
    pub async fn shutdown(&mut self) -> Result<()> {
        self.state = PtyState::ShuttingDown;
        // Send EOF to close the channel gracefully
        if let Some(channel) = self.channel.take()
            && let Err(e) = channel.eof().await
        {
            tracing::warn!("Failed to send EOF to SSH channel: {e}");
        }
        self.state = PtyState::Closed;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_pty_setup_sends_policy_env_once_before_one_shell_request() {
        let config = PtyConfig {
            disable_pty: true,
            environment: vec![
                ("FIRST".into(), "one".into()),
                ("SECOND".into(), "two".into()),
            ],
            ..Default::default()
        };
        let plan = session_setup_plan(&config);
        assert_eq!(
            plan,
            [
                SessionSetupStep::Environment(0),
                SessionSetupStep::Environment(1),
                SessionSetupStep::RequestShell,
            ]
        );
        assert_eq!(
            plan.iter()
                .filter(|step| matches!(step, SessionSetupStep::RequestPty))
                .count(),
            0
        );
        assert_eq!(
            plan.iter()
                .filter(|step| matches!(step, SessionSetupStep::RequestShell))
                .count(),
            1
        );
        let environment_positions = plan
            .iter()
            .enumerate()
            .filter_map(|(index, step)| {
                matches!(step, SessionSetupStep::Environment(_)).then_some(index)
            })
            .collect::<Vec<_>>();
        let shell_position = plan
            .iter()
            .position(|step| matches!(step, SessionSetupStep::RequestShell))
            .unwrap();
        assert!(
            environment_positions
                .iter()
                .all(|position| *position < shell_position)
        );
    }

    #[test]
    fn pty_setup_orders_environment_terminal_pty_and_shell() {
        let config = PtyConfig {
            environment: vec![("POLICY".into(), "value".into())],
            ..Default::default()
        };
        assert_eq!(
            session_setup_plan(&config),
            [
                SessionSetupStep::Environment(0),
                SessionSetupStep::TerminalEnvironment,
                SessionSetupStep::RequestPty,
                SessionSetupStep::RequestShell,
            ]
        );
    }
}
