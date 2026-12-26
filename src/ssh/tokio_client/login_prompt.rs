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

//! Asking the user for a password, a keyboard-interactive answer, or a consent.
//!
//! This module orders the questions of parallel connections. `crate::utils::ask`
//! decides whether the terminal or the `SSH_ASKPASS` program is used.

use std::ffi::OsString;
use std::io::{self, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

/// How long one prompt waits for its answer.
pub(super) const AUTH_PROMPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Where one prompt at a time can ask the user.
struct Terminal {
    /// Held by whoever asks the user: a prompt or program, or the TUI while none is due.
    turn: Mutex<()>,
    /// Prompts that are shown or waiting for their turn.
    prompts_due: AtomicUsize,
}

impl Terminal {
    const fn new() -> Self {
        Self {
            turn: Mutex::const_new(()),
            prompts_due: AtomicUsize::new(0),
        }
    }
}

/// The one of this process.
fn terminal() -> &'static Terminal {
    static TERMINAL: Terminal = Terminal::new();
    #[cfg(test)]
    if let Ok(own) = OWN_TERMINAL.try_with(|own| *own) {
        return own;
    }
    &TERMINAL
}

#[cfg(test)]
tokio::task_local! {
    static OWN_TERMINAL: &'static Terminal;
}

/// Run a test that keeps the turn for long, so that no other test waits for it.
/// What it spawns needs [`on_this_terminal`].
#[cfg(test)]
pub(super) async fn on_own_terminal<T>(test: impl Future<Output = T>) -> T {
    let own = Box::leak(Box::new(Terminal::new()));
    OWN_TERMINAL.scope(own, test).await
}

#[cfg(test)]
pub(super) fn on_this_terminal<T>(task: impl Future<Output = T>) -> impl Future<Output = T> {
    OWN_TERMINAL.scope(terminal(), task)
}

/// How many prompts of a test are shown or waiting for their turn.
#[cfg(test)]
pub(super) fn prompts_due() -> usize {
    terminal().prompts_due.load(Ordering::SeqCst)
}

struct PromptDue(&'static Terminal);

impl PromptDue {
    fn new(terminal: &'static Terminal) -> Self {
        terminal.prompts_due.fetch_add(1, Ordering::SeqCst);
        Self(terminal)
    }
}

impl Drop for PromptDue {
    fn drop(&mut self) {
        self.0.prompts_due.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The process-wide turn to ask the user something.
pub(crate) struct PromptTurn {
    _due: PromptDue,
    _turn: MutexGuard<'static, ()>,
}

/// Wait for the turn to ask the user something. The TUI makes way for it.
pub(crate) async fn lock_auth_prompt() -> PromptTurn {
    let terminal = terminal();
    let due = PromptDue::new(terminal);
    PromptTurn {
        _turn: terminal.turn.lock().await,
        _due: due,
    }
}

/// Whether a prompt needs the terminal. The TUI then has to give it up,
/// because both would read the same keys.
pub(crate) fn prompt_is_due() -> bool {
    terminal().prompts_due.load(Ordering::SeqCst) > 0
}

/// Take the terminal for the TUI unless a prompt has it.
pub(crate) fn try_lock_terminal() -> Option<MutexGuard<'static, ()>> {
    terminal().turn.try_lock().ok()
}

/// [`tokio::time::timeout`] that does not count the time during which the user
/// is asked something, because each prompt has its own limit.
pub(crate) async fn timeout_except_prompts<T>(
    limit: Duration,
    operation: impl Future<Output = T>,
) -> Result<T, tokio::time::error::Elapsed> {
    const STEP: Duration = Duration::from_millis(250);
    let mut operation = std::pin::pin!(operation);
    let mut left = limit;
    loop {
        let step = left.min(STEP);
        match tokio::time::timeout(step, &mut operation).await {
            // The turn kept for a second connection asks nobody yet.
            Err(_) if prompt_is_due() && !super::login_wait::keeps_turn() => {}
            Err(_) if step < left => left -= step,
            result => return result,
        }
    }
}

/// The user, as far as authentication asks.
///
/// `show` and `ask` block their thread and receive text that is safe to display.
pub(super) trait LoginPrompter: Send + Sync {
    /// Whether somebody can be asked at all.
    fn is_available(&self) -> bool {
        true
    }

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

/// The user of this process, on the terminal or through `SSH_ASKPASS`.
pub(super) struct UserPrompter;

impl LoginPrompter for UserPrompter {
    fn is_available(&self) -> bool {
        crate::utils::ask::availability().is_ok()
    }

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
        crate::utils::ask::read_answer(prompt, echo, Some(timeout), cancelled)
    }
}

/// Refuse to start with `kind` when nobody can be asked.
pub(super) fn ensure_available(
    prompter: &Arc<dyn LoginPrompter>,
    kind: &'static str,
) -> Result<(), super::Error> {
    if prompter.is_available() {
        return Ok(());
    }
    Err(super::Error::AuthenticationPolicy(format!(
        "{kind} prompting is unavailable without a terminal or an SSH_ASKPASS program"
    )))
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

/// Show `notice` and ask `questions` without giving up the `turn` in between.
///
/// Prompts of parallel connections wait for each other. The turn belongs to the
/// reading thread, so a cancelled connection cannot leave a reader behind that
/// takes the answer meant for the next prompt. Each question has
/// [`AUTH_PROMPT_TIMEOUT`] to be answered; waiting for the turn is not limited.
pub(super) async fn ask_user(
    turn: PromptTurn,
    prompter: &Arc<dyn LoginPrompter>,
    kind: &'static str,
    notice: String,
    questions: Vec<Question>,
) -> Result<Vec<Zeroizing<String>>, super::Error> {
    let prompter = Arc::clone(prompter);
    run_prompt(turn, kind, move |cancelled| {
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
                    cancelled,
                )
            })
            .collect::<io::Result<Vec<_>>>()
    })
    .await
}

/// Ask for a password outside of an authentication plan.
pub(crate) async fn ask_password(prompt: String) -> Result<Zeroizing<String>, super::Error> {
    let turn = Arc::new(lock_auth_prompt().await);
    ask_secret(&turn, "password", prompt).await
}

/// Ask for a secret, without echo.
///
/// The reading thread shares `turn`. A caller that is cancelled drops its own
/// reference while the thread may still have to restore the terminal or to end
/// the program.
pub(super) async fn ask_secret(
    turn: &Arc<PromptTurn>,
    kind: &'static str,
    prompt: String,
) -> Result<Zeroizing<String>, super::Error> {
    ask_secret_with(turn, kind, move |cancelled| {
        let limit = Some(AUTH_PROMPT_TIMEOUT);
        crate::utils::ask::read_answer(&prompt, false, limit, cancelled)
    })
    .await
}

async fn ask_secret_with(
    turn: &Arc<PromptTurn>,
    kind: &'static str,
    ask: impl FnOnce(&AtomicBool) -> io::Result<Zeroizing<String>> + Send + 'static,
) -> Result<Zeroizing<String>, super::Error> {
    run_prompt(Arc::clone(turn), kind, ask).await
}

/// Ask a yes-or-no question for at most `limit`, during `turn`, which can be shared.
/// See [`crate::utils::ask::confirm`].
pub(crate) async fn confirm(
    turn: impl Send + 'static,
    question: String,
    limit: Duration,
) -> io::Result<bool> {
    run_blocking(turn, move |cancelled| {
        crate::utils::ask::confirm(&question, limit, cancelled)
    })
    .await
    .map_err(io::Error::other)?
}

/// A notice shown by a program, which is ended when this is dropped.
pub(super) struct Notice {
    _cancel: CancelOnDrop,
}

/// Show `text` with `program` for at most `limit`.
///
/// A notice asks nothing, so nobody waits for it. It takes no turn, does not
/// disturb the TUI, and makes way for every question: its program is ended and
/// started again afterwards. Two programs therefore never run at once.
pub(super) fn show_notice(program: OsString, text: String, limit: Duration) -> Notice {
    let cancelled = Arc::new(AtomicBool::new(false));
    let notice = Notice {
        _cancel: CancelOnDrop(Arc::clone(&cancelled)),
    };
    let deadline = Instant::now() + limit;
    // Not waited for: it ends by itself.
    drop(tokio::task::spawn_blocking(move || {
        let is_over = || cancelled.load(Ordering::Relaxed) || Instant::now() >= deadline;
        while !is_over() {
            if prompt_is_due() {
                std::thread::sleep(crate::utils::tty::POLL_INTERVAL);
                continue;
            }
            let must_end = || is_over() || prompt_is_due();
            if crate::utils::ask::show_notice(&program, &text, &must_end) {
                break;
            }
        }
    }));
    notice
}

/// [`run_blocking`] with the errors of a login.
async fn run_prompt<G, T>(
    guard: G,
    kind: &'static str,
    ask: impl FnOnce(&AtomicBool) -> io::Result<T> + Send + 'static,
) -> Result<T, super::Error>
where
    G: Send + 'static,
    T: Send + 'static,
{
    run_blocking(guard, ask)
        .await
        .map_err(super::Error::JoinError)?
        .map_err(|error| {
            if error.kind() == io::ErrorKind::TimedOut {
                super::Error::AuthenticationPromptTimeout {
                    prompt: kind,
                    seconds: AUTH_PROMPT_TIMEOUT.as_secs(),
                }
            } else {
                super::Error::AuthenticationPromptFailed {
                    prompt: kind,
                    reason: error.to_string(),
                }
            }
        })
}

/// Run `ask`, which asks the user, on a blocking thread, which holds `guard`, and
/// stop it when the returned future is dropped.
async fn run_blocking<G, T>(
    guard: G,
    ask: impl FnOnce(&AtomicBool) -> T + Send + 'static,
) -> Result<T, tokio::task::JoinError>
where
    G: Send + 'static,
    T: Send + 'static,
{
    super::login_wait::note_question();
    ask_between_connections(guard, ask).await
}

/// [`run_blocking`] for a question that is not part of a login.
pub(super) async fn ask_between_connections<G, T>(
    guard: G,
    ask: impl FnOnce(&AtomicBool) -> T + Send + 'static,
) -> Result<T, tokio::task::JoinError>
where
    G: Send + 'static,
    T: Send + 'static,
{
    let cancelled = Arc::new(AtomicBool::new(false));
    let _cancel = CancelOnDrop(Arc::clone(&cancelled));
    crate::utils::tty::blocking_with_guard(guard, move || {
        let _progress = crate::utils::progress::hide_progress();
        ask(&cancelled)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The TUI would otherwise take the terminal while the prompt has yet to
    /// restore its mode, and later leave the shell without echo.
    #[tokio::test]
    async fn a_cancelled_secret_prompt_shares_the_turn_until_it_ends() {
        let (started, has_started) = tokio::sync::oneshot::channel();
        let (finish, may_finish) = std::sync::mpsc::channel::<()>();
        let prompt = tokio::spawn(async move {
            let turn = Arc::new(lock_auth_prompt().await);
            let shared = Arc::downgrade(&turn);
            ask_secret_with(&turn, "secret", move |cancelled| {
                started.send(shared).unwrap();
                let _ = may_finish.recv();
                assert!(cancelled.load(Ordering::Relaxed));
                Ok(Zeroizing::default())
            })
            .await
        });
        let turn = has_started.await.unwrap();
        prompt.abort();
        assert!(prompt.await.unwrap_err().is_cancelled());
        assert!(turn.upgrade().is_some());

        finish.send(()).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(20), lock_auth_prompt()).await;
        assert!(next.is_ok() && turn.upgrade().is_none());
    }
}
