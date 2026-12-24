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

//! The input and output of a program of bssh-server on its SSH channel.
//!
//! Output goes through the write half of the channel, which waits for the
//! window of the client. A client that does not read stops only its own
//! program. The connection-wide [`russh::server::Handle`] does not wait: it
//! would leave the data in the session, which then holds back the output of all
//! channels until that client reads.

use std::io;
use std::process::ExitStatus;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures::FutureExt as _;
use russh::server::Msg;
use russh::{ChannelId, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::Child;
use tokio_util::sync::CancellationToken;

use super::limits::{ConnectionState, as_work, end_program};

/// The size of one read from a program.
const BUFFER_SIZE: usize = 32 * 1024;

/// How long the output of a program that was ended after its time may take. A
/// client that does not read must not keep it any longer.
pub(super) const OUTPUT_GRACE: Duration = Duration::from_secs(1);

/// The channel or the connection is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the channel is closed")]
pub struct ChannelClosed;

/// The two streams that a program prints to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputStream {
    /// Standard output, or everything that a terminal shows.
    Stdout,
    /// Standard error.
    Stderr,
}

/// Sends the output of a program to its client.
#[derive(Clone)]
pub struct ChannelOutput {
    writer: Arc<ChannelWriteHalf<Msg>>,
    closed: CancellationToken,
    connection: ConnectionState,
    closing_mark: Arc<AtomicBool>,
}

impl ChannelOutput {
    /// Send to `writer` until `closed` is cancelled, which happens when the
    /// channel or the connection is gone, or `connection` stops.
    pub fn new(
        writer: ChannelWriteHalf<Msg>,
        closed: CancellationToken,
        connection: ConnectionState,
    ) -> Self {
        Self {
            writer: Arc::new(writer),
            closed,
            connection,
            closing_mark: Arc::default(),
        }
    }

    /// Set `mark` right before the channel closes.
    pub(super) fn with_closing_mark(mut self, mark: Arc<AtomicBool>) -> Self {
        self.closing_mark = mark;
        self
    }

    /// The channel of the program.
    pub fn id(&self) -> ChannelId {
        self.writer.id()
    }

    /// Wait until the channel or the connection is gone.
    pub async fn closed(&self) {
        self.closed.cancelled().await;
    }

    /// Wait until the program has to end, although it may go on without its
    /// client.
    pub(super) async fn stopped(&self) {
        self.connection.stop.cancelled().await;
    }

    pub(super) fn is_stopped(&self) -> bool {
        self.connection.stop.is_cancelled()
    }

    /// Run `program`, which works for this client also while it is silent. See
    /// [`as_work`].
    pub(super) async fn as_work(&self, program: impl Future<Output = ()>) {
        let activity = self.connection.activity.clone();
        as_work(activity, self.closed.clone(), program).await;
    }

    /// Send `data`, and wait while the client has no room for it.
    pub async fn send(
        &self,
        stream: OutputStream,
        data: impl Into<Bytes>,
    ) -> Result<(), ChannelClosed> {
        let data = data.into();
        let send = async {
            match stream {
                OutputStream::Stdout => self.writer.data_bytes(data).await,
                OutputStream::Stderr => self.writer.extended_data_bytes(1, data).await,
            }
        };
        tokio::select! {
            biased;
            // The wait for room does not end by itself when the channel closes.
            () = self.closed() => Err(ChannelClosed),
            sent = send => {
                self.connection.activity.touch();
                sent.map_err(|_| ChannelClosed)
            }
        }
    }

    /// Send everything from `source` until it ends or the channel is gone, and
    /// close it. That ends a program which goes on printing.
    ///
    /// If the program was told to end, it may print until it has done so.
    async fn send_all(&self, stream: OutputStream, source: Option<impl AsyncRead + Unpin>) {
        let Some(mut source) = source else {
            return;
        };
        self.send_open(stream, &mut source).await;
        if self.is_stopped() {
            let _ = tokio::io::copy(&mut source, &mut tokio::io::sink()).await;
        }
    }

    async fn send_open(&self, stream: OutputStream, source: &mut (impl AsyncRead + Unpin)) {
        let mut buffer = vec![0; BUFFER_SIZE];
        loop {
            let read = tokio::select! {
                read = source.read(&mut buffer) => read,
                () = self.closed() => return,
            };
            match read {
                Ok(0) => return,
                Ok(count) => {
                    let data = Bytes::copy_from_slice(&buffer[..count]);
                    if self.send(stream, data).await.is_err() {
                        return;
                    }
                }
                Err(error) => {
                    tracing::debug!(channel = ?self.id(), %error, "Cannot read the output");
                    return;
                }
            }
        }
    }

    /// Report the end of the program and close its channel. Without this, the
    /// client waits forever or reports a failure.
    pub async fn finish(&self, exit_code: i32) {
        let _ = self.writer.exit_status(exit_code as u32).await;
        let _ = self.writer.eof().await;
        self.closing_mark.store(true, Ordering::Release);
        let _ = self.writer.close().await;
    }
}

/// What the client sends to a program. It is read from the channel as the
/// program takes it, so the client cannot send more than one window ahead.
pub struct ClientInput {
    reader: ChannelReadHalf,
    /// The client sends no more. It waits for the end of the program then, so
    /// nothing else would come.
    is_over: bool,
}

impl ClientInput {
    /// Read from `reader`.
    pub fn new(reader: ChannelReadHalf) -> Self {
        Self {
            reader,
            is_over: false,
        }
    }

    /// The next part, or `None` when the client sends no more. Its length says
    /// nothing: parts that arrive before they are read become one.
    pub async fn next(&mut self) -> Option<Bytes> {
        while !self.is_over {
            match self.reader.wait().await {
                Some(ChannelMsg::Data { data }) => return Some(data),
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => self.is_over = true,
                Some(_) => {}
            }
        }
        None
    }
}

impl Drop for ClientInput {
    /// russh drops what arrives from now on. What is there already would stay
    /// in its memory until the end of the connection, up to one window for each
    /// program, if the server closes the channel first.
    fn drop(&mut self) {
        /// Far more than there can be without new data.
        const MAX_MESSAGES: usize = 1000;
        for _ in 0..MAX_MESSAGES {
            if !matches!(self.reader.wait().now_or_never(), Some(Some(_))) {
                break;
            }
        }
    }
}

/// Wait for a program that has pipes, until it has ended and nothing holds its
/// output open anymore, as OpenSSH does.
///
/// It gets `input`, or none. When the client has left, the pipes close, which
/// ends a program that goes on reading or printing. Others run to their end.
///
/// Returns `None` if the program ran for longer than `limit`. Its process
/// group, which it must lead, is ended then, and also when the connection has
/// no time left.
pub async fn run_with_pipes(
    child: &mut Child,
    input: Option<ClientInput>,
    output: &ChannelOutput,
    limit: Option<Duration>,
) -> io::Result<Option<ExitStatus>> {
    let stdin = child.stdin.take();
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let print = async {
        tokio::join!(
            output.send_all(OutputStream::Stdout, stdout),
            output.send_all(OutputStream::Stderr, stderr),
        );
    };
    let feed = async {
        if let (Some(mut input), Some(mut stdin)) = (input, stdin) {
            while let Some(data) = input.next().await {
                // The program may take no more input and still go on.
                if stdin.write_all(&data).await.is_err() {
                    break;
                }
            }
        }
    };
    let program = async {
        tokio::pin!(print);
        let mut is_printing = true;
        let status = {
            let wait = wait_or_kill(child, limit, output);
            tokio::pin!(wait);
            loop {
                tokio::select! {
                    status = &mut wait => break status,
                    () = &mut print, if is_printing => is_printing = false,
                }
            }
        };
        if is_printing {
            match status {
                Ok(None) => drop(tokio::time::timeout(OUTPUT_GRACE, print).await),
                _ => print.await,
            }
        }
        status
    };
    tokio::pin!(feed, program);
    tokio::select! {
        status = &mut program => return status,
        () = &mut feed => {}
    }
    program.await
}

/// Wait for the end of `child`, or end its process group after `limit` or when
/// the connection stops.
async fn wait_or_kill(
    child: &mut Child,
    limit: Option<Duration>,
    output: &ChannelOutput,
) -> io::Result<Option<ExitStatus>> {
    let limit = async {
        match limit {
            Some(limit) => tokio::time::sleep(limit).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        biased;
        status = child.wait() => return status.map(Some),
        () = output.stopped() => {
            end_program(child, None).await;
            return Ok(None);
        }
        () = limit => {}
    }
    #[cfg(unix)]
    if let Some(pid) = child.id().and_then(|pid| i32::try_from(pid).ok()) {
        let group = nix::unistd::Pid::from_raw(pid);
        let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL);
    }
    let _ = child.kill().await;
    Ok(None)
}
