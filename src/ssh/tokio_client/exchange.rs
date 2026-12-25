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

//! Input and output of one remote session, while both go on at the same time.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use futures::future::BoxFuture;
use russh::client::Msg;
use russh::{Channel, ChannelMsg, ChannelWriteHalf, Sig};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::sync::mpsc::{self, Sender};
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::Error;
use super::channel_manager::{CommandOutput, forward_command_output};
use super::channel_output::ChannelOutput;
use super::connection::AgentForwardingLease;
use super::sudo_answers::{Reply, Sudo};
use crate::pty::{LocalScreen, PtyMessage, SessionInput};
use crate::ssh::command_stop::Stop;

/// Input that waits for the server to read it. No more is taken meanwhile. This
/// is far more than anyone types, so `~.` still works then.
const MAX_UNSENT_INPUT: usize = 256 * 1024;

/// How long a server that may not answer anymore has to take the end of a
/// channel.
const CLOSE_LIMIT: Duration = Duration::from_secs(1);

/// How long a command that is asked to end may take for it.
const END_LIMIT: Duration = Duration::from_secs(1);

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    /// With the exit status, if the server sent one.
    Remotely(Option<u32>),
    /// The input asked for it. The server has been told.
    Locally,
}

/// A request for which a session waits for the answer of the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Requested {
    /// The session can do without a terminal that nobody asked for.
    Terminal { is_required: bool },
    /// The text that sudo asks with, which many servers do not let a client set.
    SudoPrompt,
    /// What the session is for. This is the name in messages.
    Program(&'static str),
}

/// A session that has been asked for, and what the server still has to answer,
/// in this order.
pub(crate) struct RequestedSession {
    pub(super) channel: Channel<Msg>,
    pub(super) requested: Vec<Requested>,
    /// The agent is only forwarded as long as this exists.
    pub(super) agent_forwarding: Option<AgentForwardingLease>,
    /// From the request on, nobody else can end the command.
    stop: Stop,
}

impl RequestedSession {
    pub(crate) fn new(channel: Channel<Msg>, requested: Vec<Requested>) -> Self {
        Self {
            channel,
            requested,
            agent_forwarding: None,
            stop: Stop::hear(),
        }
    }
}

/// What the user sees if the session goes on without a terminal.
pub(crate) const NO_TERMINAL: &str = "PTY allocation request failed";

/// Where the output of a session goes.
pub(crate) trait SessionOutput: Send {
    fn deliver(&mut self, output: CommandOutput) -> impl Future<Output = Result<(), Error>> + Send;

    /// The session goes on without a remote terminal.
    fn terminal_refused(&mut self) -> impl Future<Output = Result<(), Error>> + Send {
        self.deliver(CommandOutput::StdErr(Bytes::from(format!(
            "{NO_TERMINAL}\r\n"
        ))))
    }

    fn sudo_failed(&mut self) {}
}

/// A queue whose reader may stop reading, which is no failure of the command.
pub(super) struct OutputQueue<'a> {
    sender: &'a Sender<CommandOutput>,
    is_open: bool,
    pub(super) sudo_has_failed: bool,
}

impl<'a> OutputQueue<'a> {
    pub(super) fn new(sender: &'a Sender<CommandOutput>) -> Self {
        Self {
            sender,
            is_open: true,
            sudo_has_failed: false,
        }
    }
}

impl SessionOutput for OutputQueue<'_> {
    async fn deliver(&mut self, output: CommandOutput) -> Result<(), Error> {
        if self.is_open {
            self.is_open = forward_command_output(self.sender, output).await;
        }
        Ok(())
    }

    fn sudo_failed(&mut self) {
        self.sudo_has_failed = true;
    }
}

impl SessionOutput for LocalScreen {
    async fn deliver(&mut self, output: CommandOutput) -> Result<(), Error> {
        self.write(&output).map_err(|error| match error.kind() {
            io::ErrorKind::BrokenPipe => Error::IoError(error),
            _ => Error::OutputWrite(error),
        })
    }

    async fn terminal_refused(&mut self) -> Result<(), Error> {
        self.leave_raw_mode();
        crate::diagnosticln!("{NO_TERMINAL}");
        Ok(())
    }
}

/// All that `reader` has.
pub(crate) struct StreamInput<R> {
    reader: R,
    buffer: Vec<u8>,
    has_ended: bool,
}

impl<R> StreamInput<R> {
    pub(crate) fn new(reader: R) -> Self {
        Self {
            reader,
            buffer: vec![0; 32 * 1024],
            has_ended: false,
        }
    }
}

impl<R: AsyncRead + Unpin + Send> SessionInput for StreamInput<R> {
    async fn next(&mut self, takes_input: bool) -> PtyMessage {
        if self.has_ended || !takes_input {
            return std::future::pending().await;
        }
        let result = self.reader.read(&mut self.buffer).await;
        self.has_ended = !matches!(result, Ok(1..));
        match result {
            Ok(0) => PtyMessage::InputEnd,
            Ok(count) => PtyMessage::LocalInput(self.buffer[..count].into()),
            Err(error) => PtyMessage::Error(error.to_string()),
        }
    }
}

/// Input that never comes and never ends.
pub(super) struct NoInput;

impl SessionInput for NoInput {
    async fn next(&mut self, _takes_input: bool) -> PtyMessage {
        std::future::pending().await
    }
}

/// [`exchange`] for a command whose input is a stream. Returns the exit status,
/// if there was one.
pub(super) async fn exchange_with_command<R>(
    session: RequestedSession,
    sender: &Sender<CommandOutput>,
    input: R,
) -> Result<Option<u32>, Error>
where
    R: AsyncRead + Unpin + Send,
{
    let mut output = OutputQueue::new(sender);
    let mut input = StreamInput::new(input);
    match exchange(session, &mut input, &mut output, None).await? {
        Ended::Remotely(status) => Ok(status),
        Ended::Locally => Ok(None),
    }
}

/// Pass on `input` and the output of `session` until one of them ends it.
/// `sudo` replies to questions in the output.
///
/// Both directions run at the same time. A server may stop reading input until
/// its output is read, so a write must not keep the output waiting.
pub(crate) async fn exchange(
    session: RequestedSession,
    input: &mut impl SessionInput,
    output: &mut impl SessionOutput,
    mut sudo: Option<Sudo<'_>>,
) -> Result<Ended, Error> {
    let RequestedSession {
        channel,
        requested,
        agent_forwarding: _agent_forwarding,
        stop,
    } = session;
    let is_command = requested.contains(&Requested::Program("exec"));
    let mut requested = requested.into_iter();
    let (reader, writer) = channel.split();
    let mut reader = ChannelOutput::new(reader);
    let writer = Arc::new(writer);
    let mut end = CloseOnDrop {
        channel: Arc::clone(&writer),
        is_closed: false,
    };
    let (answer, answers) = mpsc::unbounded_channel();
    // The status that the server has sent.
    let known_status = OnceLock::new();
    let result = {
        let download = async {
            loop {
                // A program that prints without a pause would otherwise use up what
                // tokio lets a task do at once, and nothing would read the input.
                tokio::task::yield_now().await;
                let question = sudo.as_ref().and_then(Sudo::question_since);
                let message = tokio::select! {
                    biased;
                    message = reader.wait() => message,
                    () = wait_until(question) => {
                        match sudo.as_mut().and_then(Sudo::reply) {
                            Some(Reply::Password(password)) => {
                                let _ = answer.send(password);
                            }
                            Some(Reply::Message(message)) => output.deliver(message).await?,
                            None => {}
                        }
                        continue;
                    }
                };
                let Some(message) = message else {
                    break;
                };
                let data = match message {
                    ChannelMsg::Data { data } => CommandOutput::StdOut(data),
                    ChannelMsg::ExtendedData { data, ext: 1 } => CommandOutput::StdErr(data),
                    // It does not imply that all data has arrived.
                    ChannelMsg::ExitStatus { exit_status } => {
                        let _ = known_status.set(exit_status);
                        continue;
                    }
                    ChannelMsg::Success => {
                        if let (Some(Requested::SudoPrompt), Some(sudo)) =
                            (requested.next(), &mut sudo)
                        {
                            sudo.prompt_is_set();
                        }
                        continue;
                    }
                    ChannelMsg::Failure => {
                        match requested.next() {
                            Some(Requested::Terminal { is_required: true }) => {
                                return Err(Error::RequestRefused("PTY allocation"));
                            }
                            Some(Requested::Terminal { is_required: false }) => {
                                output.terminal_refused().await?;
                            }
                            Some(Requested::Program(name)) => {
                                return Err(Error::RequestRefused(name));
                            }
                            Some(Requested::SudoPrompt) | None => {}
                        }
                        continue;
                    }
                    _ => continue,
                };
                let Some(sudo) = &mut sudo else {
                    reader.during(output.deliver(data)).await?;
                    continue;
                };
                let (shown, failure) = sudo.look_at(data);
                if let Some(shown) = shown {
                    reader.during(output.deliver(shown)).await?;
                }
                if let Some(failure) = failure {
                    output.deliver(failure).await?;
                    output.sudo_failed();
                    return Ok((Some(1), true));
                }
            }
            Ok::<_, Error>((known_status.get().copied(), false))
        };
        let upload = upload(&writer, input, answers);
        tokio::pin!(download, upload);
        tokio::select! {
            biased;
            result = &mut download => match result {
                Ok((status, false)) => {
                    end.is_closed = true;
                    return Ok(Ended::Remotely(status));
                }
                Ok((status, true)) => Ok(Ended::Remotely(status)),
                // Nobody sees the output anymore.
                Err(Error::IoError(error)) if error.kind() == io::ErrorKind::BrokenPipe => {
                    Ok(Ended::Locally)
                }
                Err(error) => Err(error),
            },
            result = &mut upload => result.map(|()| Ended::Locally),
            () = stop.requested() => match known_status.get() {
                // Only what the command has left behind keeps the channel open. The
                // last output may be on its way.
                Some(status) => {
                    let _ = tokio::time::timeout(CLOSE_LIMIT, &mut download).await;
                    Ok(Ended::Remotely(Some(*status)))
                }
                None => Err(Error::CommandStopped),
            },
        }
    };
    if is_command && matches!(result, Err(Error::CommandStopped)) {
        end.is_closed = end_command(&writer, &mut reader).await;
        if end.is_closed {
            return result;
        }
    }
    end.close().await;
    result
}

/// End the command of a session, which the end of its channel does not do unless it
/// has a terminal. Returns whether the channel is closed.
async fn end_command(writer: &ChannelWriteHalf<Msg>, reader: &mut ChannelOutput) -> bool {
    for signal in [Sig::TERM, Sig::KILL] {
        let end = async {
            // It fails if the connection has ended.
            if writer.signal(signal).await.is_ok() {
                while reader.wait().await.is_some() {}
            }
        };
        if tokio::time::timeout(END_LIMIT, end).await.is_ok() {
            return true;
        }
    }
    false
}

async fn wait_until(moment: Option<Instant>) {
    match moment {
        Some(moment) => tokio::time::sleep_until(moment).await,
        None => std::future::pending().await,
    }
}

/// Closes the channel of a session that is given up. Its connection may go on for
/// others, and the server would keep the program and the channel.
struct CloseOnDrop {
    channel: Arc<ChannelWriteHalf<Msg>>,
    is_closed: bool,
}

impl CloseOnDrop {
    /// What still waits to be sent does not keep the end waiting for long.
    async fn close(mut self) {
        self.is_closed = true;
        if tokio::time::timeout(CLOSE_LIMIT, self.channel.close())
            .await
            .is_err()
        {
            tracing::debug!("The server did not take the end of the session");
        }
    }
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if !self.is_closed
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let channel = Arc::clone(&self.channel);
            // It fails if the connection has ended.
            runtime.spawn(async move { channel.close().await });
        }
    }
}

/// Returns when the input asks for the end of the session.
async fn upload(
    writer: &ChannelWriteHalf<Msg>,
    input: &mut impl SessionInput,
    mut answers: mpsc::UnboundedReceiver<Zeroizing<Vec<u8>>>,
) -> Result<(), Error> {
    let mut unsent = Vec::new();
    let mut unsent_answers = VecDeque::new();
    let mut has_ended = false;
    let mut size = None;
    let mut is_open = true;
    let mut sending: Option<BoxFuture<'_, Result<(), russh::Error>>> = None;
    loop {
        if sending.is_none() {
            if let Some((width, height)) = size.take() {
                sending = Some(Box::pin(writer.window_change(width, height, 0, 0)));
            } else if let Some(answer) = unsent_answers.pop_front() {
                // This way, it is cleared after it has been sent.
                sending = Some(Box::pin(writer.data_bytes(Bytes::from_owner(answer))));
            } else if !unsent.is_empty() {
                sending = Some(Box::pin(writer.data_bytes(std::mem::take(&mut unsent))));
            } else if std::mem::take(&mut has_ended) {
                sending = Some(Box::pin(writer.eof()));
            }
        }
        let sent = async {
            match sending.as_mut() {
                Some(sending) => sending.await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            result = sent => {
                sending = None;
                if let Err(error) = result {
                    // The command may have ended without reading everything. Its
                    // status tells whether it was successful.
                    tracing::debug!("The session takes no more input: {error}");
                    is_open = false;
                    unsent.clear();
                    unsent_answers.clear();
                }
            }
            Some(answer) = answers.recv(), if is_open => unsent_answers.push_back(answer),
            message = input.next(unsent.len() < MAX_UNSENT_INPUT) => match message {
                PtyMessage::LocalInput(data) if is_open => unsent.extend_from_slice(&data),
                PtyMessage::InputEnd => has_ended = is_open,
                PtyMessage::Resize { width, height } if is_open => size = Some((width, height)),
                PtyMessage::Terminate => return Ok(()),
                PtyMessage::Error(error) => return Err(Error::IoError(io::Error::other(error))),
                PtyMessage::LocalInput(_) | PtyMessage::Resize { .. } | PtyMessage::RemoteOutput(_) => {}
            },
        }
    }
}
