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

//! Ctrl+C at a question.
//!
//! The press ends the question at once. What listens for Ctrl+C hears of it
//! through a thread and a channel, which may be after the work has ended. So the
//! question notes the press here first, while its host still counts as running.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The exit code of a process that SIGINT ended.
pub const INTERRUPTED: i32 = 130;

/// Whether `signal` is currently set to be ignored.
#[cfg(unix)]
pub(crate) fn is_ignored(signal: i32) -> bool {
    let mut current = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
    // SAFETY: a null new action only queries the current disposition,
    // which is written into `current`, a valid and writable sigaction.
    let result = unsafe { libc::sigaction(signal, std::ptr::null(), current.as_mut_ptr()) };
    // SAFETY: on success sigaction initialized `current`; on failure it
    // stays zeroed, which is a valid sigaction value.
    result == 0 && unsafe { current.assume_init() }.sa_sigaction == libc::SIG_IGN
}

type CountRunning = Box<dyn Fn() -> usize + Send>;

#[derive(Default)]
struct State {
    /// How many hosts are not done.
    running: Option<CountRunning>,
    is_unheard: bool,
    is_over: bool,
}

/// What Ctrl+C at a question did to the work of the process. All clones are the
/// same.
#[derive(Clone, Default)]
pub(crate) struct Interruption(Arc<Mutex<State>>);

impl Interruption {
    /// That of this process, with the questions that a user sees.
    pub(crate) fn of_process() -> Self {
        static OF_PROCESS: std::sync::LazyLock<Interruption> =
            std::sync::LazyLock::new(Interruption::default);
        OF_PROCESS.clone()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// From now on, `running` counts the hosts that are not done.
    pub(crate) fn watch(&self, running: impl Fn() -> usize + Send + 'static) {
        self.state().running = Some(Box::new(running));
    }

    /// The work goes on, because there is another question.
    pub(crate) fn question_starts(&self) {
        self.state().is_over = false;
    }

    /// A press has ended a question. Without another host, it also ends the run.
    pub(crate) fn question_ends(&self) {
        let mut state = self.state();
        state.is_unheard = true;
        state.is_over = state.running.as_ref().is_some_and(|running| running() <= 1);
    }

    /// A press has arrived, or will not. Returns whether it has ended a question.
    pub(crate) fn hear(&self) -> bool {
        std::mem::take(&mut self.state().is_unheard)
    }

    pub(crate) fn is_unheard(&self) -> bool {
        self.state().is_unheard
    }

    /// Whether the user has ended the run.
    pub(crate) fn is_over(&self) -> bool {
        self.state().is_over
    }
}

/// The exit code of the process whose work ended with `code`.
#[must_use]
pub fn exit_code(code: i32) -> i32 {
    if Interruption::of_process().is_over() {
        INTERRUPTED
    } else {
        code
    }
}
