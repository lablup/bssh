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

use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::future::BoxFuture;
use russh::client::Msg;
use russh::{Channel, ChannelMsg, ChannelWriteHalf};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::sync::mpsc::{self, Sender};
use zeroize::Zeroizing;

use super::Error;
use super::channel_manager::{CommandOutput, forward_command_output};
use crate::pty::{LocalScreen, PtyMessage, SessionInput};
use crate::security::{SudoPassword, contains_sudo_failure, contains_sudo_prompt};

/// Input that waits for the server to read it. No more is taken meanwhile. This
/// is far more than anyone types, so `~.` still works then.
const MAX_UNSENT_INPUT: usize = 256 * 1024;

/// How long a server that may not answer anymore has to take the end of a
/// channel.
const CLOSE_LIMIT: Duration = Duration::from_secs(1);

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    /// With the exit status, if the server sent one.
    Remotely(Option<u32>),
    /// The input asked for it. The server has been told.
    Locally,
}

/// Where the output of a session goes.
pub(crate) trait SessionOutput: Send {
    fn deliver(&mut self, output: CommandOutput) -> impl Future<Output = Result<(), Error>> + Send;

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
        self.write(&output).map_err(Error::IoError)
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
    channel: Channel<Msg>,
    sender: &Sender<CommandOutput>,
    input: R,
) -> Result<Option<u32>, Error>
where
    R: AsyncRead + Unpin + Send,
{
    let mut output = OutputQueue::new(sender);
    let mut input = StreamInput::new(input);
    match exchange(channel, &mut input, &mut output, None).await? {
        Ended::Remotely(status) => Ok(status),
        Ended::Locally => Ok(None),
    }
}

/// Pass on `input` and the output of the session of `channel` until one of them
/// ends the session. Answers the questions of sudo with `sudo_password`.
///
/// Both directions run at the same time. A server may stop reading input until
/// its output is read, so a write must not keep the output waiting.
pub(crate) async fn exchange(
    channel: Channel<Msg>,
    input: &mut impl SessionInput,
    output: &mut impl SessionOutput,
    sudo_password: Option<&SudoPassword>,
) -> Result<Ended, Error> {
    let (mut reader, writer) = channel.split();
    let writer = Arc::new(writer);
    let mut end = CloseOnDrop {
        channel: Arc::clone(&writer),
        is_closed: false,
    };
    let (answer, answers) = mpsc::unbounded_channel();
    let mut sudo = sudo_password.map(|password| Sudo {
        password,
        answer,
        seen: String::new(),
        answered: 0,
    });
    let result = {
        let download = async {
            let mut status = None;
            while let Some(message) = reader.wait().await {
                let data = match message {
                    ChannelMsg::Data { data } => CommandOutput::StdOut(data),
                    ChannelMsg::ExtendedData { data, ext: 1 } => CommandOutput::StdErr(data),
                    // It does not imply that all data has arrived.
                    ChannelMsg::ExitStatus { exit_status } => {
                        status = Some(exit_status);
                        continue;
                    }
                    _ => continue,
                };
                let failure = sudo.as_mut().and_then(|sudo| sudo.look_at(&data));
                output.deliver(data).await?;
                if let Some(failure) = failure {
                    output.deliver(failure).await?;
                    output.sudo_failed();
                    return Ok((Some(1), true));
                }
            }
            Ok::<_, Error>((status, false))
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
        }
    };
    end.close().await;
    result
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
    let mut has_ended = false;
    let mut size = None;
    let mut is_open = true;
    let mut sending: Option<BoxFuture<'_, Result<(), russh::Error>>> = None;
    loop {
        if sending.is_none() {
            if let Some((width, height)) = size.take() {
                sending = Some(Box::pin(writer.window_change(width, height, 0, 0)));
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
                }
            }
            Some(answer) = answers.recv() => unsent.extend_from_slice(&answer),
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

// ----------------------------------------------------------------------- sudo

/// Maximum buffer size for sudo prompt detection (64KB)
///
/// Sudo prompts are typically very short (<1KB), so this is more than enough.
const MAX_SUDO_PROMPT_BUFFER_SIZE: usize = 64 * 1024;

/// Maximum number of times to send the sudo password in a single session.
/// This allows several sudo commands (e.g., `sudo cmd1 && sudo cmd2`) and
/// prevents infinite loops if authentication fails.
const MAX_SUDO_PASSWORD_SENDS: u32 = 10;

/// Keep the end of `text`, where a prompt is, so that it does not grow.
fn keep_prompt_buffer(text: &mut String) {
    if text.len() > MAX_SUDO_PROMPT_BUFFER_SIZE {
        let start = text.ceil_char_boundary(text.len() - MAX_SUDO_PROMPT_BUFFER_SIZE);
        *text = text[start..].to_string();
        tracing::debug!(
            "Sudo prompt buffer exceeded limit, truncated to {} bytes",
            text.len()
        );
    }
}

/// Answers sudo, which asks on standard output or standard error.
struct Sudo<'a> {
    password: &'a SudoPassword,
    answer: mpsc::UnboundedSender<Zeroizing<Vec<u8>>>,
    /// The output since the last answer.
    seen: String,
    answered: u32,
}

impl Sudo<'_> {
    /// Returns a message for the user if sudo refused the password.
    fn look_at(&mut self, output: &CommandOutput) -> Option<CommandOutput> {
        let (CommandOutput::StdOut(data) | CommandOutput::StdErr(data)) = output else {
            return None;
        };
        self.seen.push_str(&String::from_utf8_lossy(data));
        keep_prompt_buffer(&mut self.seen);
        if self.answered < MAX_SUDO_PASSWORD_SENDS && contains_sudo_prompt(&self.seen) {
            self.answered += 1;
            tracing::debug!(
                "Sudo prompt detected, sending password (attempt {}/{MAX_SUDO_PASSWORD_SENDS})",
                self.answered
            );
            let _ = self.answer.send(self.password.with_newline());
            // The next prompt has to be a new one.
            self.seen.clear();
        }
        (self.answered > 0 && contains_sudo_failure(&self.seen)).then(|| {
            tracing::debug!(
                "Sudo authentication failed after {} attempt(s)",
                self.answered
            );
            let message = format!(
                "\n[bssh] Sudo authentication failed after {} attempt(s). \
                 Please verify your sudo password is correct.\n",
                self.answered
            );
            CommandOutput::StdErr(Bytes::from(message))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cut can be within a character.
    #[test]
    fn the_prompt_buffer_keeps_the_end_of_any_text() {
        for prompt in ["password: ", "password:", "password"] {
            let mut text = "가".repeat(MAX_SUDO_PROMPT_BUFFER_SIZE / 3) + prompt;
            keep_prompt_buffer(&mut text);
            assert!(text.len() <= MAX_SUDO_PROMPT_BUFFER_SIZE);
            assert!(text.len() > MAX_SUDO_PROMPT_BUFFER_SIZE - 3);
            assert!(text.starts_with('가') && text.ends_with(prompt));
        }
    }
}
