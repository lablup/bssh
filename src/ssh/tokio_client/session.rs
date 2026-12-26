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

//! Ordered application of resolved session policy to live SSH channels.

use russh::Channel;
use russh::client::Msg;
use tokio::io::AsyncRead;
use tokio::sync::mpsc::Sender;

use crate::ssh::{SessionPolicy, SessionRequest};

use super::channel_manager::{CommandExecutedResult, CommandOutput, CommandOutputBuffer};
use super::connection::Client;
use super::exchange::{
    Ended, OutputQueue, Requested, RequestedSession, SessionOutput, StreamInput, exchange,
};
use super::sudo_answers::{PROMPT_VARIABLE, Sudo};
use crate::pty::{LocalTerminal, SessionInput};
use crate::security::SudoPassword;

/// The terminal to request, if the session has one.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TerminalRequest<'a> {
    /// The one of this process if there is none.
    pub(crate) name: Option<&'a str>,
    /// Columns and rows of the user's terminal, if it becomes the remote one.
    pub(crate) size: Option<(u32, u32)>,
}

impl Client {
    pub async fn execute_session_streaming(
        &self,
        policy: &SessionPolicy,
        sender: Sender<CommandOutput>,
    ) -> Result<u32, super::Error> {
        self.execute_session_streaming_with_input(policy, sender, tokio::io::empty())
            .await
    }

    /// Execute a resolved session while forwarding piped process input.
    pub async fn execute_session_streaming_with_stdin(
        &self,
        policy: &SessionPolicy,
        sender: Sender<CommandOutput>,
    ) -> Result<u32, super::Error> {
        let input = super::process_stdin::open().map_err(super::Error::IoError)?;
        self.execute_session_streaming_with_input(policy, sender, input)
            .await
    }

    async fn execute_session_streaming_with_input<R>(
        &self,
        policy: &SessionPolicy,
        sender: Sender<CommandOutput>,
        input: R,
    ) -> Result<u32, super::Error>
    where
        R: AsyncRead + Unpin + Send,
    {
        if matches!(policy.request, SessionRequest::None) {
            return Ok(0);
        }
        let channel = self.open_session_channel().await?;
        let mut input = StreamInput::new(input);
        let mut output = OutputQueue::new(&sender);
        self.run_session_in_channel(
            channel,
            policy,
            TerminalRequest::default(),
            &mut output,
            &mut input,
        )
        .await
    }

    /// Open a channel for [`Self::run_session_in_channel`]. The server may
    /// refuse it, for example because the connection has too many already.
    pub(crate) async fn open_session_channel(&self) -> Result<Channel<Msg>, super::Error> {
        self.connection_handle
            .channel_open_session()
            .await
            .map_err(|source| self.session_error_or(super::Error::ChannelOpen { source }))
    }

    /// Run a session with any input. An end that the input asks for is
    /// [`super::Error::CommandDidntExit`].
    pub(crate) async fn run_session_in_channel(
        &self,
        channel: Channel<Msg>,
        policy: &SessionPolicy,
        terminal: TerminalRequest<'_>,
        output: &mut impl SessionOutput,
        input: &mut impl SessionInput,
    ) -> Result<u32, super::Error> {
        let session = self.request_policy(channel, policy, terminal, None).await?;
        match exchange(session, input, output, None).await? {
            Ended::Remotely(status) => {
                status.ok_or_else(|| self.session_error_or(super::Error::CommandDidntExit))
            }
            Ended::Locally => Err(super::Error::CommandDidntExit),
        }
    }

    /// Run a session for which [`SessionPolicy::uses_local_terminal`] holds.
    ///
    /// Returns `None` if the user left it, and otherwise the exit status.
    pub async fn run_session_on_terminal(
        &self,
        policy: &SessionPolicy,
        sudo_password: Option<&SudoPassword>,
    ) -> Result<Option<u32>, super::Error> {
        if sudo_password.is_some() {
            self.ensure_may_get_sudo_password()?;
        }
        let request = TerminalRequest {
            name: None,
            size: crate::pty::get_terminal_size().ok(),
        };
        let sudo = sudo_password.map(|password| Sudo::for_session(password, policy));
        let channel = self.open_session_channel().await?;
        let session = self
            .request_policy(channel, policy, request, sudo.as_ref())
            .await?;
        let mut terminal = LocalTerminal::open(policy)
            .map_err(|error| super::Error::IoError(std::io::Error::other(format!("{error:#}"))))?;
        let ended = exchange(session, &mut terminal.input, &mut terminal.screen, sudo).await;
        terminal.close(matches!(ended, Ok(Ended::Remotely(Some(_)))));
        match ended? {
            Ended::Locally => Ok(None),
            Ended::Remotely(Some(status)) => Ok(Some(status)),
            Ended::Remotely(None) => Err(self.session_error_or(super::Error::CommandDidntExit)),
        }
    }

    pub async fn execute_session(
        &self,
        policy: &SessionPolicy,
    ) -> Result<CommandExecutedResult, super::Error> {
        let output_buffer = CommandOutputBuffer::new();
        let sender = output_buffer.sender.clone();
        let exit_status = self.execute_session_streaming(policy, sender).await?;
        drop(output_buffer.sender);
        let (stdout, stderr) = output_buffer
            .receiver_task
            .await
            .map_err(super::Error::JoinError)?;
        Ok(CommandExecutedResult {
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            exit_status,
        })
    }

    /// Ask the server for what `policy` says. [`exchange`] takes its answers.
    pub(super) async fn request_policy(
        &self,
        channel: Channel<Msg>,
        policy: &SessionPolicy,
        terminal: TerminalRequest<'_>,
        sudo: Option<&Sudo<'_>>,
    ) -> Result<RequestedSession, super::Error> {
        let mut session = RequestedSession::new(channel, Vec::new());
        let channel = &session.channel;
        let requested = &mut session.requested;
        if policy.forward_agent {
            session.agent_forwarding = self.request_agent_forwarding(channel).await?;
        }

        if policy.request_pty {
            let inherited_terminal;
            let name = match terminal.name {
                Some(name) => name,
                None => {
                    inherited_terminal =
                        std::env::var("TERM").unwrap_or_else(|_| "xterm".to_string());
                    &inherited_terminal
                }
            };
            let modes = terminal
                .size
                .map(|_| crate::pty::configure_terminal_modes())
                .unwrap_or_default();
            let (columns, rows) = terminal.size.unwrap_or((80, 24));
            channel
                .request_pty(true, name, columns, rows, 0, 0, &modes)
                .await
                .map_err(|source| {
                    self.session_error_or(super::Error::CommandExecution {
                        action: "PTY request",
                        source,
                    })
                })?;
            requested.push(Requested::Terminal {
                is_required: policy.pty_required,
            });
        }
        for (name, value) in &policy.environment {
            channel
                .set_env(false, name, value)
                .await
                .map_err(|source| {
                    self.session_error_or(super::Error::CommandExecution {
                        action: "environment request",
                        source,
                    })
                })?;
        }

        // A server that may not answer is not asked for one, which would make the
        // answers to the other requests ambiguous.
        if let Some(sudo) = sudo
            && let Some(answers) = self.answers_offered_variable()
            && !policy
                .environment
                .iter()
                .any(|(name, _)| name == PROMPT_VARIABLE)
        {
            channel
                .set_env(answers, PROMPT_VARIABLE, sudo.prompt())
                .await
                .map_err(|source| {
                    self.session_error_or(super::Error::CommandExecution {
                        action: "environment request",
                        source,
                    })
                })?;
            if answers {
                requested.push(Requested::SudoPrompt);
            }
        }

        let (name, result) = match &policy.request {
            SessionRequest::Exec(command) => {
                let command = crate::utils::sanitize_command(command)
                    .map_err(|error| super::Error::CommandValidationFailed(error.to_string()))?;
                ("exec", channel.exec(true, command.as_bytes()).await)
            }
            SessionRequest::Shell => ("shell", channel.request_shell(true).await),
            SessionRequest::Subsystem(name) => {
                ("subsystem", channel.request_subsystem(true, name).await)
            }
            SessionRequest::None => {
                return Err(super::Error::CommandValidationFailed(
                    "SessionType none does not create a command channel".to_string(),
                ));
            }
        };
        result.map_err(|source| {
            self.session_error_or(super::Error::CommandExecution {
                action: "session request",
                source,
            })
        })?;
        requested.push(Requested::Program(name));
        Ok(session)
    }
}
