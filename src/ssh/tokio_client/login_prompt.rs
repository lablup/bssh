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
//! Asking the user for a password or a keyboard-interactive answer.

use std::io::{self, IsTerminal as _, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

/// How long one prompt waits for its answer.
pub(super) const AUTH_PROMPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Held by whoever uses the terminal: a prompt, or the TUI while none is due.
static TERMINAL_TURN: Mutex<()> = Mutex::const_new(());
/// Prompts that are shown or waiting for their turn.
static PROMPTS_DUE: AtomicUsize = AtomicUsize::new(0);

struct PromptDue;

impl PromptDue {
    fn new() -> Self {
        PROMPTS_DUE.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for PromptDue {
    fn drop(&mut self) {
        PROMPTS_DUE.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The process-wide turn to ask the user something.
pub(super) struct PromptTurn {
    _due: PromptDue,
    _turn: MutexGuard<'static, ()>,
}

/// Wait for the turn to ask the user something. The TUI makes way for it.
pub(super) async fn lock_auth_prompt() -> PromptTurn {
    let due = PromptDue::new();
    PromptTurn {
        _turn: TERMINAL_TURN.lock().await,
        _due: due,
    }
}

/// Whether a prompt needs the terminal. The TUI then has to give it up,
/// because both would read the same keys.
pub(crate) fn prompt_is_due() -> bool {
    PROMPTS_DUE.load(Ordering::SeqCst) > 0
}

/// Take the terminal for the TUI unless a prompt has it.
pub(crate) fn try_lock_terminal() -> Option<MutexGuard<'static, ()>> {
    TERMINAL_TURN.try_lock().ok()
}

/// The terminal, as far as authentication uses it.
///
/// Both methods block their thread and receive text that is safe to display.
pub(super) trait LoginPrompter: Send + Sync {
    /// Show `text`, which ends in a newline.
    fn show(&self, text: &str);

    /// Show `prompt` and read one line. Fails with [`io::ErrorKind::TimedOut`]
    /// after `timeout`, and soon after `cancelled` is set.
    fn ask(
        &self,
        prompt: &str,
        echo: bool,
        timeout: Duration,
        cancelled: &AtomicBool,
    ) -> io::Result<Zeroizing<String>>;
}

/// The controlling terminal of this process.
pub(super) struct TerminalPrompter;

impl LoginPrompter for TerminalPrompter {
    fn show(&self, text: &str) {
        let _ = io::stderr().write_all(text.as_bytes());
    }

    fn ask(
        &self,
        prompt: &str,
        echo: bool,
        timeout: Duration,
        cancelled: &AtomicBool,
    ) -> io::Result<Zeroizing<String>> {
        // Redirected input means that nobody is expected to answer.
        if !io::stdin().is_terminal() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "prompting is unavailable without a terminal",
            ));
        }
        crate::utils::tty::read_answer(prompt, echo, timeout, cancelled)
    }
}

pub(super) struct Question {
    pub(super) prompt: String,
    pub(super) echo: bool,
}

/// Stops the reading thread when the caller no longer waits for it.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Show `notice` and ask `questions` in one uninterrupted turn.
///
/// Prompts of parallel connections wait for each other. The turn belongs to the
/// reading thread, so a cancelled connection cannot leave a reader behind that
/// takes the answer meant for the next prompt. Each question has
/// [`AUTH_PROMPT_TIMEOUT`] to be answered; waiting for the turn is not limited.
pub(super) async fn ask_user(
    prompter: &Arc<dyn LoginPrompter>,
    kind: &'static str,
    notice: String,
    questions: Vec<Question>,
) -> Result<Vec<Zeroizing<String>>, super::Error> {
    let turn = lock_auth_prompt().await;
    let cancelled = Arc::new(AtomicBool::new(false));
    let _cancel = CancelOnDrop(Arc::clone(&cancelled));
    let prompter = Arc::clone(prompter);
    crate::utils::tty::blocking_with_guard(turn, move || {
        if !notice.is_empty() {
            prompter.show(&notice);
        }
        questions
            .iter()
            .map(|question| {
                prompter.ask(
                    &question.prompt,
                    question.echo,
                    AUTH_PROMPT_TIMEOUT,
                    &cancelled,
                )
            })
            .collect::<io::Result<Vec<_>>>()
    })
    .await
    .map_err(super::Error::JoinError)?
    .map_err(|error| {
        if error.kind() == io::ErrorKind::TimedOut {
            super::Error::AuthenticationPromptTimeout {
                prompt: kind,
                seconds: AUTH_PROMPT_TIMEOUT.as_secs(),
            }
        } else {
            super::Error::IoError(error)
        }
    })
}
