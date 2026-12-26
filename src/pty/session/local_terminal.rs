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

//! The terminal of the user while a remote session has it.
//!
//! Every kind of session uses this: a shell, a command with `-t`, the first
//! session of a control master, and a session on a running one. One thread reads
//! the keys and handles the signals, so that stopping, resizing and questions
//! have a clear order.

use std::io::{self, IsTerminal as _, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::sync::{mpsc, watch};

use super::constants::PTY_MESSAGE_CHANNEL_SIZE;
use super::escape_filter::EscapeSequenceFilter;
use super::local_escape::{LocalAction, LocalEscapeDetector, help};
use super::output_delivery::deliver_session_output;
use crate::pty::PtyMessage;
use crate::pty::terminal::{TerminalStateGuard, force_terminal_cleanup};
use crate::ssh::tokio_client::CommandOutput;
use crate::ssh::{EscapeChar, SessionPolicy, SessionRequest};
use crate::utils::tty::is_gone;
use crate::utils::tty::session::{SessionEvents, SessionMode};

/// How soon the reader looks again whether the session takes more input.
const FULL_QUEUE_INTERVAL: Duration = Duration::from_millis(10);
/// More than one key or window size, less than a queue may hold.
const READ_SIZE: usize = 4096;

/// Where the input of a remote session comes from.
pub(crate) trait SessionInput: Send {
    /// The next thing to pass on. Input is only wanted if `takes_input` is set.
    /// Pends after the end of the input unless there is something else.
    ///
    /// Dropping the future loses nothing.
    fn next(&mut self, takes_input: bool) -> impl Future<Output = PtyMessage> + Send;
}

/// The terminal of the user, or standard input that is none.
pub(crate) struct LocalTerminal {
    pub(crate) input: LocalInput,
    pub(crate) screen: LocalScreen,
}

impl LocalTerminal {
    /// Take the terminal for a session, whose output has to go to
    /// [`Self::screen`].
    pub(crate) fn open(policy: &SessionPolicy) -> Result<Self> {
        let is_shell = matches!(policy.request, SessionRequest::Shell);
        Self::open_with(policy.request_pty, is_shell, policy.escape_char)
    }

    /// Without a remote terminal, the one of the user stays as it is, and all
    /// input is passed on.
    ///
    /// A shell also gets the terminal back in the state in which it was, except
    /// for what is on the screen. Commands may have a reason to change more.
    pub(crate) fn open_with(
        has_remote_terminal: bool,
        is_shell: bool,
        escape: EscapeChar,
    ) -> Result<Self> {
        let is_raw = has_remote_terminal && io::stdin().is_terminal();
        let events = SessionEvents::new(is_raw.then_some(SessionMode::Raw))
            .context("Failed to handle signals")?;
        let mut guard = if !is_raw {
            TerminalStateGuard::new_without_raw_mode()?
        } else if is_shell && io::stdout().is_terminal() {
            TerminalStateGuard::new()?
        } else {
            TerminalStateGuard::new_raw_mode_only()?
        };
        // Input that is no terminal is passed on unchanged.
        let escape = is_raw.then_some(escape);
        let pending = guard.take_pending_input();
        let input = LocalInput::start(events, pending, escape, has_remote_terminal)?;
        Ok(Self {
            input,
            screen: LocalScreen {
                guard: Some(guard),
                filter: EscapeSequenceFilter::new(),
                is_transparent: !(has_remote_terminal && is_shell),
                is_raw,
            },
        })
    }

    /// Put the terminal back. After an end that the remote program knows nothing
    /// about, this also resets what only the program would have reset.
    pub(crate) fn close(mut self, is_regular_end: bool) {
        self.put_back();
        if self.screen.is_raw && !is_regular_end {
            force_terminal_cleanup();
        }
        let _ = io::stdout().flush();
    }

    fn put_back(&mut self) {
        // The keys that nobody reads anymore are for the shell. Signals that
        // come now take effect after the mode is back.
        let events = self.input.stop();
        self.screen.guard = None;
        drop(events);
    }
}

impl Drop for LocalTerminal {
    fn drop(&mut self) {
        self.put_back();
    }
}

/// Where the output of a session goes.
pub(crate) struct LocalScreen {
    guard: Option<TerminalStateGuard>,
    filter: EscapeSequenceFilter,
    is_transparent: bool,
    is_raw: bool,
}

impl LocalScreen {
    /// The remote side has no terminal after all, so the local one has to show
    /// and to edit what is typed.
    pub(crate) fn leave_raw_mode(&mut self) {
        self.guard = None;
        self.is_raw = false;
        self.is_transparent = true;
    }

    pub(crate) fn write(&mut self, output: &CommandOutput) -> io::Result<()> {
        let guard = &mut self.guard;
        let commit = |delivered: &[u8]| {
            if let Some(guard) = guard {
                guard.observe_remote_output(delivered);
            }
        };
        let filter = &mut self.filter;
        match output {
            CommandOutput::StdErr(data) if self.is_transparent => {
                deliver_session_output(true, filter, &mut io::stderr(), data, commit)
            }
            CommandOutput::StdOut(data) | CommandOutput::StdErr(data) => {
                deliver_session_output(self.is_transparent, filter, &mut io::stdout(), data, commit)
            }
            CommandOutput::ExitCode(_) => Ok(()),
        }
    }
}

/// The terminal of the user while remote terminals exist that take no input from
/// it, such as those of several hosts. Nothing that is typed appears.
pub(crate) struct SilentTerminal {
    must_stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<SessionEvents>>,
}

impl SilentTerminal {
    /// Standard input has to be a terminal.
    pub(crate) fn open() -> Result<Self> {
        let events =
            SessionEvents::new(Some(SessionMode::Silent)).context("Failed to handle signals")?;
        crate::utils::tty::session::enter(SessionMode::Silent)
            .context("Failed to turn off the echo of the terminal")?;
        let must_stop = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&must_stop);
        let watch = move || {
            while !stop.load(Ordering::SeqCst) && events.wait(None, None).is_ok() {}
            events
        };
        let thread = std::thread::Builder::new()
            .name("bssh-terminal".to_string())
            .spawn(watch)
            .context("Failed to start watching the terminal")?;
        Ok(Self {
            must_stop,
            thread: Some(thread),
        })
    }
}

impl Drop for SilentTerminal {
    fn drop(&mut self) {
        self.must_stop.store(true, Ordering::SeqCst);
        SessionEvents::wake();
        let events = self.thread.take().and_then(|thread| thread.join().ok());
        if let Err(error) = crate::utils::tty::session::leave() {
            tracing::warn!("Failed to restore the terminal: {error}");
        }
        drop(events);
    }
}

/// What the user types, and the size of the window.
pub(crate) struct LocalInput {
    messages: mpsc::Receiver<PtyMessage>,
    resized: watch::Receiver<()>,
    must_stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<SessionEvents>>,
}

impl LocalInput {
    fn start(
        events: SessionEvents,
        pending: Vec<u8>,
        escape: Option<EscapeChar>,
        needs_terminal: bool,
    ) -> Result<Self> {
        let (sender, messages) = mpsc::channel(PTY_MESSAGE_CHANNEL_SIZE);
        let (resize, resized) = watch::channel(());
        let must_stop = Arc::new(AtomicBool::new(false));
        let reader = Reader {
            events,
            sender,
            resize,
            must_stop: Arc::clone(&must_stop),
            escape: escape.map(|escape| (escape, LocalEscapeDetector::new(escape))),
            needs_terminal,
            unsent: Vec::new(),
            has_ended: false,
        };
        let thread = std::thread::Builder::new()
            .name("bssh-terminal".to_string())
            .spawn(move || reader.run(&pending))
            .context("Failed to start reading the terminal")?;
        Ok(Self {
            messages,
            resized,
            must_stop,
            thread: Some(thread),
        })
    }
}

impl SessionInput for LocalInput {
    async fn next(&mut self, takes_input: bool) -> PtyMessage {
        tokio::select! {
            biased;
            Ok(()) = self.resized.changed() => {
                let (width, height) = crate::pty::utils::get_terminal_size().unwrap_or((80, 24));
                PtyMessage::Resize { width, height }
            }
            Some(message) = self.messages.recv(), if takes_input => message,
            else => std::future::pending().await,
        }
    }
}

impl LocalInput {
    fn stop(&mut self) -> Option<SessionEvents> {
        self.must_stop.store(true, Ordering::SeqCst);
        SessionEvents::wake();
        self.thread.take()?.join().ok()
    }
}

impl Drop for LocalInput {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The thread of [`LocalInput`].
struct Reader {
    events: SessionEvents,
    sender: mpsc::Sender<PtyMessage>,
    resize: watch::Sender<()>,
    must_stop: Arc<AtomicBool>,
    escape: Option<(EscapeChar, LocalEscapeDetector)>,
    /// The session ends with the terminal, unlike with other input.
    needs_terminal: bool,
    /// Waits for room in the queue. Nothing is read meanwhile.
    unsent: Vec<PtyMessage>,
    has_ended: bool,
}

impl Reader {
    fn run(mut self, pending: &[u8]) -> SessionEvents {
        let mut buffer = [0; READ_SIZE];
        self.take(pending);
        while !self.must_stop.load(Ordering::SeqCst) {
            self.send();
            let reads = self.unsent.is_empty() && !self.has_ended;
            let limit = (!self.unsent.is_empty()).then_some(FULL_QUEUE_INTERVAL);
            match self.events.wait(reads.then_some(&mut buffer[..]), limit) {
                Ok(happened) => {
                    if happened.resized {
                        let _ = self.resize.send(());
                    }
                    match happened.read {
                        // Not every remote program ends with its input.
                        Some(0) if self.needs_terminal && is_gone(io::stdin()) => {
                            self.end(PtyMessage::Error("The terminal has been closed".into()));
                        }
                        Some(0) => self.end(PtyMessage::InputEnd),
                        Some(count) => self.take(&buffer[..count]),
                        None => {}
                    }
                }
                Err(error) if self.has_ended => {
                    tracing::debug!("Signals are not handled anymore: {error}");
                    break;
                }
                Err(error) => self.end(PtyMessage::Error(format!("Input error: {error}"))),
            }
        }
        self.events
    }

    fn end(&mut self, message: PtyMessage) {
        self.unsent.push(message);
        self.has_ended = true;
    }

    fn send(&mut self) {
        let mut unsent = std::mem::take(&mut self.unsent).into_iter();
        for message in unsent.by_ref() {
            match self.sender.try_send(message) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(message)) => {
                    self.unsent.push(message);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.has_ended = true;
                    return;
                }
            }
        }
        self.unsent.extend(unsent);
    }

    fn take(&mut self, input: &[u8]) {
        if input.is_empty() {
            return;
        }
        let Some((escape, detector)) = &mut self.escape else {
            self.unsent.push(PtyMessage::LocalInput(input.into()));
            return;
        };
        for action in detector.process(input) {
            match action {
                LocalAction::Send(input) => self.unsent.push(PtyMessage::LocalInput(input)),
                LocalAction::Help => tell(&help(*escape)),
                LocalAction::Suspend => {
                    tell(&format!("{escape}^Z [suspend bssh]\r\n"));
                    crate::utils::tty::session::suspend();
                    let _ = self.resize.send(());
                }
                LocalAction::Disconnect => {
                    tell(&format!("{escape}.\r\nConnection closed.\r\n"));
                    self.unsent.push(PtyMessage::Terminate);
                    self.has_ended = true;
                    return;
                }
            }
        }
    }
}

/// The reply to a key, which appears where the key would.
fn tell(text: &str) {
    let mut stderr = io::stderr();
    let _ = stderr.write_all(text.as_bytes());
    let _ = stderr.flush();
}
