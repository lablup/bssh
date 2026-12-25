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

//! Prints lines to standard output, whose reader may be gone.
//!
//! `println!` ends the program with a panic then. Commands on hosts print
//! through `OutputWriter` instead, and end with the same status as this.

use std::fmt;
use std::io::{self, IsTerminal as _, Write as _};
use std::sync::Mutex;
use std::sync::PoisonError;
use std::time::Duration;

use crate::executor::Descriptor;
use crate::ssh::tokio_client::login_prompt::try_lock_terminal;
use crate::utils::progress::print_above_progress;

/// The status for a closed standard output. A shell reports it for a command that
/// SIGPIPE ended.
pub(crate) const CLOSED_EXIT_CODE: i32 = 128 + libc::SIGPIPE;

/// What a lost line means for the run.
enum State {
    /// It ends the process.
    End,
    /// Only the output is dropped, and [`finish`] ends the process.
    GoOn { exit_code: Option<i32> },
}

static STATE: Mutex<State> = Mutex::new(State::End);

/// Keep running without standard output, because the run has other results, such
/// as files. [`finish`] has to follow.
pub(crate) fn go_on_when_closed() {
    *STATE.lock().unwrap_or_else(PoisonError::into_inner) = State::GoOn { exit_code: None };
}

/// End the process if output was lost since [`go_on_when_closed`].
pub(crate) fn finish() {
    let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    if let State::GoOn {
        exit_code: Some(exit_code),
    } = std::mem::replace(&mut *state, State::End)
    {
        std::process::exit(exit_code);
    }
}

/// Print a line. Use [`outln!`](crate::outln).
#[doc(hidden)]
pub fn print_line(arguments: fmt::Arguments<'_>) {
    print(format_args!("{arguments}\n"));
}

/// Print a text. Use [`out!`](crate::out).
#[doc(hidden)]
pub fn print(arguments: fmt::Arguments<'_>) {
    print_bytes(arguments.to_string().as_bytes());
}

/// Print `bytes`, which may be anything.
pub(crate) fn print_bytes(bytes: &[u8]) {
    let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    let is_lost = |state: &State| matches!(state, State::GoOn { exit_code: Some(_) });
    if is_lost(&state) {
        return;
    }
    // What a library has printed with `println!` comes first.
    let _ = io::stdout().flush();
    let Err(error) = Descriptor(libc::STDOUT_FILENO).write_all(bytes) else {
        return;
    };
    let lost_with = if error.kind() == io::ErrorKind::BrokenPipe {
        // Without a message, as programs that SIGPIPE ends.
        CLOSED_EXIT_CODE
    } else {
        crate::diagnosticln!("Could not write to standard output: {error}");
        1
    };
    match &mut *state {
        State::End => std::process::exit(lost_with),
        State::GoOn { exit_code } => *exit_code = Some(lost_with),
    }
}

/// Run `print`, which prints lines while hosts are at work. Tasks go on, and so does
/// the handling of Ctrl+C, if nobody reads the output. On a terminal, this waits for
/// the end of a question to the user.
pub(crate) async fn print_meanwhile(print: impl FnOnce() + Send + 'static) {
    let turn = loop {
        if !io::stdout().is_terminal() {
            break None;
        }
        if let Some(turn) = try_lock_terminal() {
            break Some(turn);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let printing = tokio::task::spawn_blocking(move || {
        let _turn = turn;
        print_above_progress(print);
    });
    if let Err(error) = printing.await
        && error.is_panic()
    {
        std::panic::resume_unwind(error.into_panic());
    }
}

/// Like `println!`, for a standard output whose reader may be gone.
#[macro_export]
macro_rules! outln {
    ($($argument:tt)*) => {
        $crate::utils::stdout::print_line(format_args!($($argument)*))
    };
}

/// Like `print!` with a flush, for a standard output whose reader may be gone.
#[macro_export]
macro_rules! out {
    ($($argument:tt)*) => {
        $crate::utils::stdout::print(format_args!($($argument)*))
    };
}
