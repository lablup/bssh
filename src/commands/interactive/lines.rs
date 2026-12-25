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

//! Lines from the user, which are read while the remote shells go on.

use std::io::IsTerminal as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc as thread_mpsc;
use std::sync::{Arc, Mutex, MutexGuard, Once, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use nix::sys::termios::{
    SetArg, SpecialCharacterIndices as ControlChar, Termios, tcgetattr, tcsetattr,
};
use rustyline::DefaultEditor;
use rustyline::config::Configurer;
use rustyline::error::ReadlineError;
use rustyline::{
    Cmd, ConditionalEventHandler, Event, EventContext, EventHandler, KeyEvent, Modifiers,
    RepeatCount,
};
use tokio::sync::mpsc;

use super::types::NodeSession;
use crate::commands::interactive_key::CtrlCKey;
use crate::executor::CONFIRMATION_WINDOW;
use crate::utils::stdout::print_bytes;

/// The output of the remote shells. It waits while a user types a line at the
/// terminal, which it would garble.
#[derive(Clone, Default)]
pub(super) struct Screen(Arc<Mutex<Option<Vec<u8>>>>);

impl Screen {
    fn waiting(&self) -> MutexGuard<'_, Option<Vec<u8>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn print(&self, output: &[u8]) {
        match &mut *self.waiting() {
            Some(waiting) => waiting.extend_from_slice(output),
            None => print_bytes(output),
        }
    }

    /// Wait until more output has a place. Shells wait as well meanwhile.
    pub async fn has_room(&self) {
        const MAX_WAITING: usize = 1024 * 1024;
        const INTERVAL: Duration = Duration::from_millis(50);
        while self
            .waiting()
            .as_ref()
            .is_some_and(|output| output.len() > MAX_WAITING)
        {
            tokio::time::sleep(INTERVAL).await;
        }
    }

    fn hold(&self) {
        self.waiting().get_or_insert_default();
    }

    fn release(&self) {
        if let Some(output) = self.waiting().take() {
            print_bytes(&output);
        }
    }
}

/// The regular mode of the terminal, while a session changes it.
static REGULAR_MODE: Mutex<Option<Termios>> = Mutex::new(None);

extern "C" fn restore_mode() {
    let mut mode = REGULAR_MODE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(mode) = mode.take() {
        // A thread that still reads ends with the process.
        let _ = tcsetattr(std::io::stdin(), SetArg::TCSANOW, &mode);
    }
}

/// Puts the regular mode back, also if the process ends with `exit`, which drops
/// nothing. A shell takes over what a program leaves behind, and would have no
/// Ctrl+C on systems where the key gets another signal.
struct ModeGuard;

impl ModeGuard {
    fn new(regular: &Termios) -> Self {
        static AT_EXIT: Once = Once::new();
        AT_EXIT.call_once(|| {
            // SAFETY: the callback is a plain function that does not unwind.
            // Without it a failed registration only loses the restoration.
            unsafe { nix::libc::atexit(restore_mode) };
        });
        let mut mode = REGULAR_MODE.lock().unwrap_or_else(PoisonError::into_inner);
        *mode = Some(regular.clone());
        Self
    }
}

impl Drop for ModeGuard {
    fn drop(&mut self) {
        restore_mode();
    }
}

/// Ctrl+C while a line is read, which notes whether there was something to remove.
#[derive(Clone, Default)]
struct ClearsLine(Arc<AtomicBool>);

impl ConditionalEventHandler for ClearsLine {
    fn handle(&self, _: &Event, _: RepeatCount, _: bool, context: &EventContext) -> Option<Cmd> {
        self.0.store(!context.line().is_empty(), Ordering::Relaxed);
        Some(Cmd::Interrupt)
    }
}

/// `rustyline` has a mode of its own, and returns to the one that this sets.
fn listen_for_ctrl_c(mode: &Termios) -> Result<CtrlCKey> {
    let mut mode = mode.clone();
    let key = CtrlCKey::listen(&mut mode)?;
    tcsetattr(std::io::stdin(), SetArg::TCSANOW, &mode)
        .context("Cannot set the mode of the terminal")?;
    Ok(key)
}

enum Request {
    /// Show this prompt and read a line.
    Read(String),
    /// Add this line to the history.
    Remember(String),
}

/// `rustyline` blocks until there is a line, so it has a thread of its own.
pub(super) struct LineReader {
    requests: thread_mpsc::Sender<Request>,
    lines: mpsc::UnboundedReceiver<Result<String, ReadlineError>>,
    thread: JoinHandle<()>,
    /// Ctrl+C while no line is read.
    key: Option<CtrlCKey>,
    /// Ctrl+C that waits for a second press.
    first_press: Option<Instant>,
    /// Whether the last Ctrl+C has removed what the user had typed.
    has_cleared_line: ClearsLine,
    /// The thread waits for a line.
    is_reading: bool,
    /// Exists if the lines come from a terminal.
    mode: Option<ModeGuard>,
    screen: Screen,
}

impl LineReader {
    /// The history is in the file `history`.
    pub fn start(history: PathBuf) -> Result<Self> {
        let mut editor = DefaultEditor::new()?;
        editor.set_max_history_size(1000)?;
        // There is none at first.
        let _ = editor.load_history(&history);

        let input = std::io::stdin();
        let mode = input.is_terminal().then(|| tcgetattr(input)).transpose();
        let mode = mode.context("Cannot read the mode of the terminal")?;
        let has_cleared_line = ClearsLine::default();
        let mut bind = |key| {
            let handler = EventHandler::Conditional(Box::new(has_cleared_line.clone()));
            editor.bind_sequence(key, handler);
        };
        bind(KeyEvent::ctrl('C'));
        if let Some(mode) = &mode {
            // `rustyline` asks the terminal for it, which may have none now.
            let key = mode.control_chars[ControlChar::VINTR as usize];
            if key != nix::libc::_POSIX_VDISABLE {
                bind(KeyEvent::new(char::from(key), Modifiers::NONE));
            }
        }
        let guard = mode.as_ref().map(ModeGuard::new);
        let key = mode.as_ref().map(listen_for_ctrl_c).transpose()?;
        let (requests, waiting) = thread_mpsc::channel();
        let (found, lines) = mpsc::unbounded_channel();
        let read = move || {
            for request in waiting {
                match request {
                    Request::Read(prompt) => {
                        if found.send(editor.readline(&prompt)).is_err() {
                            break;
                        }
                    }
                    Request::Remember(line) => {
                        let _ = editor.add_history_entry(line);
                    }
                }
            }
            let _ = editor.save_history(&history);
        };
        let thread = std::thread::Builder::new().name("lines".into());
        Ok(Self {
            requests,
            lines,
            thread: thread.spawn(read)?,
            key,
            first_press: None,
            has_cleared_line,
            is_reading: false,
            mode: guard,
            screen: Screen::default(),
        })
    }

    /// Whether a user types the lines, who would find other output in them.
    pub fn is_at_terminal(&self) -> bool {
        self.mode.is_some()
    }

    /// Whether the next line gets a new prompt at the terminal.
    pub fn is_before_prompt(&self) -> bool {
        self.is_at_terminal() && !self.is_reading
    }

    /// Where the shells print.
    pub fn screen(&self) -> Screen {
        self.screen.clone()
    }

    /// The next line. A call that is dropped before leaves it to the next call,
    /// which then does not show its prompt.
    pub async fn next(&mut self, prompt: &str) -> Result<String, ReadlineError> {
        if !self.is_reading {
            if self.is_at_terminal() {
                self.screen.hold();
            }
            let _ = self.requests.send(Request::Read(prompt.to_string()));
            self.is_reading = true;
        }
        let line = self.lines.recv().await;
        self.is_reading = false;
        self.screen.release();
        if matches!(line, Some(Ok(_))) {
            self.first_press = None;
        }
        line.unwrap_or(Err(ReadlineError::Eof))
    }

    /// Wait for Ctrl+C at the terminal. While a line is read, [`Self::next`] returns
    /// it as an error instead.
    pub async fn ctrl_c(&mut self) {
        match &mut self.key {
            Some(key) => key.pressed().await,
            None => std::future::pending().await,
        }
    }

    /// What Ctrl+C does. The shells have no terminal, so most of them end together
    /// with their command. So the key has to be pressed twice, and one that removes
    /// what the user has typed does not count.
    pub async fn handle_ctrl_c(&mut self, sessions: &[NodeSession]) {
        if self.has_cleared_line.0.swap(false, Ordering::Relaxed) {
            self.first_press = None;
            return;
        }
        let active: Vec<_> = sessions
            .iter()
            .filter(|session| session.is_connected && session.is_active)
            .collect();
        if active.is_empty() {
            return;
        }
        if !self.is_second_press() {
            crate::outln!(
                "Press Ctrl+C again within 1 second to end the remote shells and what they run."
            );
            return;
        }
        futures::future::join_all(active.into_iter().map(NodeSession::interrupt)).await;
        crate::outln!("The servers were asked to end the remote shells.");
    }

    /// Wait until the user leaves while a line is on its way to a shell that takes no
    /// input. The rest of the line could not be taken back.
    pub async fn leave(&mut self) {
        loop {
            self.ctrl_c().await;
            if self.is_second_press() {
                return;
            }
            crate::outln!(
                "\nA remote shell does not take the line. Press Ctrl+C again within 1 second to leave the session."
            );
        }
    }

    fn is_second_press(&mut self) -> bool {
        let first = self.first_press.take();
        let is_second = first.is_some_and(|first| first.elapsed() <= CONFIRMATION_WINDOW);
        if !is_second {
            self.first_press = Some(Instant::now());
        }
        is_second
    }

    /// Add `line` to the history.
    pub fn remember(&self, line: &str) {
        let _ = self.requests.send(Request::Remember(line.to_string()));
    }

    /// Leave the line that the user types, if there is one. The history is saved
    /// otherwise.
    pub fn finish(self) {
        drop(self.requests);
        if !self.is_reading {
            let _ = self.thread.join();
        }
        let is_at_terminal = self.mode.is_some();
        drop(self.mode);
        if is_at_terminal && self.is_reading {
            crate::outln!("");
        }
        self.screen.release();
    }
}
