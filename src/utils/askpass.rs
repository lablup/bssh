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

//! Runs the `SSH_ASKPASS` program, following `ssh_askpass` and `notify_start`
//! in `readpass.c` of OpenSSH. [`super::ask`] decides when.
//!
//! OpenSSH waits for the program without end. Here it is ended at a deadline, on
//! cancellation, and before a signal or `exit` ends the process, together with
//! everything it has started. It therefore runs in a session of its own, and
//! cannot use the terminal.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::io::{self, Read, Write as _};
use std::os::fd::AsFd;
use std::process::ExitStatus;
use std::time::{Duration, Instant};

use nix::fcntl::{FcntlArg, OFlag, fcntl};
use zeroize::Zeroizing;

use super::tty::{
    ENDING, MAX_ANSWER_BYTES, POLL_INTERVAL, SignalWatch, interrupted, is_past, prompt_turn,
};
use crate::ssh::ssh_config::diagnostic::escape_path;
use process::Running;

mod process;

/// What a program may print in total. Only its first line is the answer.
const MAX_OUTPUT_BYTES: usize = 64 * 1024;
/// What a dialog shows. Menus and QR codes of login servers fit.
const MAX_DIALOG_LINES: usize = 40;
const MAX_DIALOG_BYTES: usize = 4096;

/// What the program is run for, passed to it as `SSH_ASKPASS_PROMPT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Hint {
    Question,
    Confirmation,
    Notice,
}

impl Hint {
    fn value(self) -> Option<&'static str> {
        match self {
            Self::Question => None,
            Self::Confirmation => Some("confirm"),
            Self::Notice => Some("none"),
        }
    }
}

/// How a program ended, and the first line it printed.
pub(super) struct Outcome {
    status: ExitStatus,
    line: Zeroizing<Vec<u8>>,
}

fn shown(program: &OsStr) -> String {
    escape_path(program.as_ref()).into_owned()
}

/// Ask `prompt`. A program that fails or is closed by the user gives no answer,
/// which is an error. Errors name the program and never repeat its output.
pub(super) fn read_answer(
    program: &OsStr,
    prompt: &str,
    timeout: Option<Duration>,
    is_cancelled: &impl Fn() -> bool,
) -> io::Result<Zeroizing<String>> {
    let outcome = run(program, prompt, Hint::Question, timeout, is_cancelled)?;
    if !outcome.status.success() {
        return Err(io::Error::other(format!(
            "the askpass program '{}' gave no answer ({})",
            shown(program),
            outcome.status
        )));
    }
    match std::str::from_utf8(&outcome.line) {
        // OpenSSH would cut the answer there.
        Ok(answer) if !answer.contains('\0') => Ok(Zeroizing::new(answer.to_owned())),
        _ => Err(invalid(program, "is not valid text")),
    }
}

/// Ask for a confirmation. As in `ask_permission`, a program that exits with 0
/// says yes by printing nothing or `yes`.
pub(super) fn confirm(
    program: &OsStr,
    question: &str,
    timeout: Duration,
    is_cancelled: &impl Fn() -> bool,
) -> io::Result<bool> {
    match run(
        program,
        question,
        Hint::Confirmation,
        Some(timeout),
        is_cancelled,
    ) {
        Ok(Outcome { status, line }) => {
            Ok(status.success() && (line.is_empty() || line.eq_ignore_ascii_case(b"yes")))
        }
        Err(error) if error.kind() == io::ErrorKind::TimedOut => Ok(false),
        Err(error) => Err(error),
    }
}

fn invalid(program: &OsStr, problem: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "the answer of the askpass program '{}' {problem}",
            shown(program)
        ),
    )
}

/// Run `program` with `text` as its only argument until it fails, or exits and
/// its answer is complete. Fails with [`io::ErrorKind::TimedOut`] after `timeout` and once
/// `is_cancelled` holds.
///
/// The program has ended when this returns. A signal that would end the process
/// takes effect only then.
pub(super) fn run(
    program: &OsStr,
    text: &str,
    hint: Hint,
    timeout: Option<Duration>,
    is_cancelled: &impl Fn() -> bool,
) -> io::Result<Outcome> {
    let _turn = prompt_turn(is_cancelled).ok_or(io::ErrorKind::TimedOut)?;
    // Do not let a window flash up for nobody.
    if is_cancelled() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let deadline = timeout.map(|limit| Instant::now() + limit);
    // Ctrl+Z stops only this process. The program waits meanwhile.
    let watch = SignalWatch::install(&ENDING);
    let outcome = run_until(program, &fit_dialog(text), hint, &|| {
        watch.has_caught() || is_cancelled() || is_past(deadline)
    });
    if !watch.release_and_raise()?.is_empty() {
        return Err(interrupted());
    }
    outcome
}

/// Keep the start of a text that is too long for a dialog.
///
/// A window that is higher than the screen may show only its end, and a server
/// could hide there which login asks and what the rest is made to look like.
fn fit_dialog(text: &str) -> Cow<'_, str> {
    let lines = text.split_inclusive('\n').take(MAX_DIALOG_LINES);
    let end = lines.map(str::len).sum::<usize>();
    let end = text.floor_char_boundary(end.min(MAX_DIALOG_BYTES));
    if end == text.len() {
        return Cow::Borrowed(text);
    }
    let left_out = text.len() - end;
    Cow::Owned(format!("{}[{left_out} more bytes]", &text[..end]))
}

fn run_until(
    program: &OsStr,
    text: &str,
    hint: Hint,
    is_over: &impl Fn() -> bool,
) -> io::Result<Outcome> {
    // The program may write to the same stream.
    let _ = io::stdout().flush();
    let (running, mut output) = Running::start(program, text, hint).map_err(|error| {
        let program = shown(program);
        io::Error::new(
            error.kind(),
            format!("cannot run the askpass program '{program}': {error}"),
        )
    })?;
    if let Some(output) = &output {
        let flags = OFlag::from_bits_retain(fcntl(output.as_fd(), FcntlArg::F_GETFL)?);
        fcntl(output, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    }
    let mut answer = Answer::new();
    // A notice has no output to wait for.
    answer.is_complete = output.is_none();
    loop {
        // Checked first, so that everything printed before the exit is read.
        let success = running.success()?;
        if let Some(output) = &mut output {
            answer
                .read_available(output)
                .map_err(|problem| match problem {
                    Problem::TooLong => invalid(program, "is too long"),
                    Problem::Unreadable(error) => error,
                })?;
        }
        // A process left behind may still print the answer. Without this, it
        // would count as empty, which confirms. A full line needs no more, and
        // after a failure no answer counts.
        if success == Some(false) || (success == Some(true) && answer.is_complete) {
            return Ok(Outcome {
                status: running.finish()?,
                line: answer.line,
            });
        }
        if is_over() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[derive(Debug)]
enum Problem {
    TooLong,
    Unreadable(io::Error),
}

/// The first line of the output. The rest is read and dropped, because a program
/// that cannot print it would fail.
struct Answer {
    line: Zeroizing<Vec<u8>>,
    /// The line or the output has ended.
    is_complete: bool,
    received: usize,
}

impl Answer {
    fn new() -> Self {
        Self {
            // Allocated in full, because growing would leave unwiped copies behind.
            line: Zeroizing::new(Vec::with_capacity(MAX_ANSWER_BYTES)),
            is_complete: false,
            received: 0,
        }
    }

    /// Read what a nonblocking `output` holds at the moment.
    fn read_available(&mut self, output: &mut impl Read) -> Result<(), Problem> {
        let mut buffer = Zeroizing::new([0u8; 256]);
        loop {
            match output.read(&mut buffer[..]) {
                Ok(0) => {
                    self.is_complete = true;
                    return Ok(());
                }
                Ok(count) => self.push(&buffer[..count])?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(Problem::Unreadable(error)),
            }
        }
    }

    fn push(&mut self, bytes: &[u8]) -> Result<(), Problem> {
        // Also ends the reading of a program that never stops printing.
        self.received += bytes.len();
        if self.received > MAX_OUTPUT_BYTES {
            return Err(Problem::TooLong);
        }
        if self.is_complete {
            return Ok(());
        }
        let end = bytes.iter().position(|byte| matches!(byte, b'\n' | b'\r'));
        let part = &bytes[..end.unwrap_or(bytes.len())];
        if self.line.len() + part.len() > MAX_ANSWER_BYTES {
            return Err(Problem::TooLong);
        }
        self.line.extend_from_slice(part);
        self.is_complete = end.is_some();
        Ok(())
    }
}

#[cfg(test)]
#[path = "askpass_tests.rs"]
mod tests;
