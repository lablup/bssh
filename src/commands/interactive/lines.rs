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
use std::sync::mpsc as thread_mpsc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Context, Result};
use nix::sys::termios::{SetArg, Termios, tcgetattr, tcsetattr};
use rustyline::DefaultEditor;
use rustyline::config::Configurer;
use rustyline::error::ReadlineError;
use tokio::sync::mpsc;

use crate::pty::terminal::ScreenObserver;
use crate::utils::stdout::print_bytes;

/// The output of the remote shells. It waits while a user types a line at the
/// terminal, which it would garble.
#[derive(Clone, Default)]
pub(super) struct Screen(Arc<Mutex<Shown>>);

#[derive(Default)]
struct Shown {
    waiting: Option<Vec<u8>>,
    observer: ScreenObserver,
}

impl Shown {
    fn print(&mut self, output: &[u8]) {
        print_bytes(output);
        self.observer.observe(output);
    }
}

impl Screen {
    fn shown(&self) -> MutexGuard<'_, Shown> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn print(&self, output: &[u8]) {
        let mut shown = self.shown();
        match &mut shown.waiting {
            Some(waiting) => waiting.extend_from_slice(output),
            None => shown.print(output),
        }
    }

    /// Wait until more output has a place. Shells wait as well meanwhile.
    pub async fn has_room(&self) {
        const MAX_WAITING: usize = 1024 * 1024;
        const INTERVAL: Duration = Duration::from_millis(50);
        while self
            .shown()
            .waiting
            .as_ref()
            .is_some_and(|output| output.len() > MAX_WAITING)
        {
            tokio::time::sleep(INTERVAL).await;
        }
    }

    fn hold(&self) {
        self.shown().waiting.get_or_insert_default();
    }

    fn release(&self) {
        let mut shown = self.shown();
        if let Some(output) = shown.waiting.take() {
            shown.print(&output);
        }
    }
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
    /// The thread waits for a line.
    is_reading: bool,
    /// The mode of the terminal that the lines come from.
    mode: Option<Termios>,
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
            is_reading: false,
            mode,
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
        line.unwrap_or(Err(ReadlineError::Eof))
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
        } else if let Some(mode) = self.mode {
            // The thread ends with the process, and leaves that to this one.
            let _ = tcsetattr(std::io::stdin(), SetArg::TCSANOW, &mode);
            crate::outln!("");
        }
        self.screen.release();
    }
}
