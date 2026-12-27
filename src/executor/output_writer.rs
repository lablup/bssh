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

//! Writes what a run prints, on a thread of its own.
//!
//! A write blocks for as long as the reader of a pipe pauses. On this thread it
//! keeps neither Ctrl+C nor anything else waiting, and since nothing ever joins
//! the thread, not even a write that never returns keeps the process alive.

use std::cell::Cell;
use std::io::{self, Write};
use std::os::fd::RawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use tokio::sync::{mpsc, oneshot};

use crate::diagnosticln;

use super::output_mode::OutputMode;

/// The largest amount that one piece in the queue holds.
pub(super) const MAX_PIECE: usize = 64 * 1024;

/// Pieces that wait for a slow reader, at most 4 MiB. Hosts wait after that.
const MAX_PIECES: usize = 64;

/// Nobody reads the standard output of this process anymore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("standard output is closed")]
pub struct StdoutClosed;

/// What a closed standard output means for the rest of the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WhenClosed {
    /// The run has no purpose anymore, so everything written later fails.
    End,
    /// The run has other results. Only its standard output is dropped, and
    /// [`OutputWriter::finish`] reports it.
    GoOn,
}

impl WhenClosed {
    pub(crate) fn of(mode: &OutputMode) -> Self {
        if mode.is_file() {
            Self::GoOn
        } else {
            Self::End
        }
    }
}

enum Piece {
    Stdout(Bytes),
    Stderr(Bytes),
    /// A message of bssh itself.
    Diagnostic(String),
    /// Answered once everything before it is written.
    Finish(oneshot::Sender<()>),
}

#[derive(Default)]
struct State {
    stdout_closed: AtomicBool,
    failed: AtomicBool,
}

/// The sending side. The thread ends when this is dropped and all is written.
///
/// All methods wait while the queue is full, so callers that handle Ctrl+C have
/// to run them in [`super::CtrlC::wait_for`].
pub(crate) struct OutputWriter {
    queue: mpsc::Sender<Piece>,
    state: Arc<State>,
}

impl OutputWriter {
    /// Write to the standard output and error of this process.
    pub(crate) fn new(when_closed: WhenClosed) -> Result<Self> {
        Self::with_sinks(
            when_closed,
            BesideQuestions::new(libc::STDOUT_FILENO),
            BesideQuestions::new(libc::STDERR_FILENO),
        )
    }

    pub(super) fn with_sinks(
        when_closed: WhenClosed,
        stdout: impl Write + Send + 'static,
        stderr: impl Write + Send + 'static,
    ) -> Result<Self> {
        let (queue, pieces) = mpsc::channel(MAX_PIECES);
        let state = Arc::new(State::default());
        let shared = Arc::clone(&state);
        std::thread::Builder::new()
            .name("bssh-output".to_string())
            .spawn(move || write_pieces(pieces, &shared, when_closed, stdout, stderr))
            .context("Could not start the output thread")?;
        Ok(Self { queue, state })
    }

    /// Queue `bytes` for standard output.
    pub(crate) async fn stdout(&self, bytes: impl Into<Bytes>) -> Result<()> {
        self.send_split(bytes.into(), Piece::Stdout).await
    }

    /// Queue `bytes` for standard error.
    pub(crate) async fn stderr(&self, bytes: impl Into<Bytes>) -> Result<()> {
        self.send_split(bytes.into(), Piece::Stderr).await
    }

    /// Queue a line for the diagnostics of bssh. The lock of these is held while
    /// a write to them blocks, so nothing else in a run should write there.
    pub(crate) async fn diagnostic(&self, line: String) -> Result<()> {
        self.send(Piece::Diagnostic(line)).await
    }

    async fn send_split(&self, mut bytes: Bytes, piece: fn(Bytes) -> Piece) -> Result<()> {
        while !bytes.is_empty() {
            let part = bytes.split_to(bytes.len().min(MAX_PIECE));
            self.send(piece(part)).await?;
        }
        Ok(())
    }

    async fn send(&self, piece: Piece) -> Result<()> {
        self.queue.send(piece).await.map_err(|_| self.end_reason())
    }

    /// Wait until everything queued so far is written.
    pub(crate) async fn finish(&self) -> Result<()> {
        let (done, is_done) = oneshot::channel();
        self.send(Piece::Finish(done)).await?;
        tokio::select! {
            biased;
            answer = is_done => answer.map_err(|_| self.end_reason())?,
            // A piece that is queued just as the thread ends stays in the queue,
            // so its answer never comes and is not dropped either.
            () = self.queue.closed() => return Err(self.end_reason()),
        }
        if self.state.stdout_closed.load(Ordering::Acquire) {
            return Err(StdoutClosed.into());
        }
        Ok(())
    }

    /// Why the thread is gone while there is still something to write.
    fn end_reason(&self) -> anyhow::Error {
        if self.state.stdout_closed.load(Ordering::Acquire) {
            StdoutClosed.into()
        } else {
            anyhow::anyhow!("The output thread ended unexpectedly")
        }
    }

    /// Fails once the thread has ended, without waiting for the next write.
    pub(super) fn check(&self) -> Result<()> {
        if self.queue.is_closed() {
            return Err(self.end_reason());
        }
        Ok(())
    }

    /// Note that a part of the output could not be stored where it belongs.
    pub(crate) fn set_failed(&self) {
        self.state.failed.store(true, Ordering::Release);
    }

    /// Whether output was lost for a reason other than a closed pipe.
    pub(crate) fn has_failed(&self) -> bool {
        self.state.failed.load(Ordering::Acquire)
    }
}

fn write_pieces(
    mut pieces: mpsc::Receiver<Piece>,
    state: &State,
    when_closed: WhenClosed,
    mut stdout: impl Write,
    mut stderr: impl Write,
) {
    let mut stderr_closed = false;
    let is_reported = Cell::new(false);
    let failed = |name: &str, error: io::Error| {
        state.failed.store(true, Ordering::Release);
        // Said once, because the cause usually stays.
        if !is_reported.replace(true) {
            diagnosticln!("Could not write to standard {name}: {error}");
        }
    };
    while let Some(piece) = pieces.blocking_recv() {
        match piece {
            Piece::Stdout(bytes) => {
                if state.stdout_closed.load(Ordering::Relaxed) {
                    continue;
                }
                match write_all(&mut stdout, &bytes) {
                    Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                        state.stdout_closed.store(true, Ordering::Release);
                        if when_closed == WhenClosed::End {
                            return;
                        }
                    }
                    Err(error) => failed("output", error),
                    Ok(()) => {}
                }
            }
            Piece::Stderr(bytes) if !stderr_closed => match write_all(&mut stderr, &bytes) {
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => stderr_closed = true,
                Err(error) => failed("error", error),
                Ok(()) => {}
            },
            Piece::Stderr(_) => {}
            Piece::Diagnostic(line) => diagnosticln!("{line}"),
            Piece::Finish(done) => {
                let _ = done.send(());
            }
        }
    }
}

fn write_all(sink: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    sink.write_all(bytes)?;
    sink.flush()
}

/// A standard stream that is silent at a terminal while a question is open there.
struct BesideQuestions {
    stream: Descriptor,
    is_terminal: bool,
}

impl BesideQuestions {
    fn new(descriptor: RawFd) -> Self {
        Self {
            stream: Descriptor(descriptor),
            // SAFETY: this only asks about a number.
            is_terminal: unsafe { libc::isatty(descriptor) } == 1,
        }
    }
}

impl Write for BesideQuestions {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.is_terminal {
            crate::utils::diagnostics::wait_for_answer();
        }
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// A standard stream without the buffer and the lock of `std`. `exit` would
/// flush what such a buffer still holds, and wait without end for a full pipe.
pub(crate) struct Descriptor(pub(crate) RawFd);

impl Write for Descriptor {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        loop {
            // SAFETY: the pointer and the length describe `bytes`.
            let written = unsafe { libc::write(self.0, bytes.as_ptr().cast(), bytes.len()) };
            if let Ok(written) = usize::try_from(written) {
                return Ok(written);
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                // Another process that shares the pipe may have made it
                // non-blocking.
                Some(libc::EAGAIN) => self.wait_until_writable(),
                // A closed terminal is like a pipe that nobody reads.
                Some(libc::EIO) if self.is_gone() => {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                // Not open for writing, which `std` ignores as well.
                Some(libc::EBADF) => return Ok(bytes.len()),
                _ => return Err(error),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Descriptor {
    fn is_gone(&self) -> bool {
        // SAFETY: nobody closes the standard streams.
        crate::utils::tty::is_gone(unsafe { std::os::fd::BorrowedFd::borrow_raw(self.0) })
    }

    fn wait_until_writable(&self) {
        let mut request = libc::pollfd {
            fd: self.0,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `request` is one valid entry.
        let ready = unsafe { libc::poll(&mut request, 1, -1) };
        // Also set when the reader is gone, which the next write reports.
        let is_ready = request.revents & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) != 0;
        if ready != 1 || !is_ready {
            // Not every device can be polled on macOS.
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(test)]
#[path = "output_writer_tests.rs"]
pub(super) mod tests;
