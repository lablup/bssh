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

//! Who answers a question: the user on the terminal ([`super::tty`]) or the
//! `SSH_ASKPASS` program ([`super::askpass`]).
//!
//! Every question goes through this module, and nothing else decides. The rules
//! are those of `read_passphrase` in OpenSSH. All calls block their thread. The
//! caller has to rule out `BatchMode` before it asks.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, IsTerminal as _};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use zeroize::Zeroizing;

use super::askpass::{self, Hint};
use super::tty;

/// Where distributions and OpenSSH itself install `ssh-askpass`.
const DEFAULT_PROGRAMS: &[&str] = &[
    "/usr/bin/ssh-askpass",
    "/usr/libexec/openssh/ssh-askpass",
    "/usr/lib/ssh/ssh-askpass",
    "/usr/libexec/ssh-askpass",
    "/usr/X11R6/bin/ssh-askpass",
    "/usr/local/bin/ssh-askpass",
    "/usr/local/libexec/ssh-askpass",
    "/opt/homebrew/bin/ssh-askpass",
];

/// `SSH_ASKPASS_REQUIRE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Require {
    /// Unset or any other value.
    Unset,
    Never,
    Prefer,
    Force,
}

#[derive(Debug, PartialEq, Eq)]
enum Answerer<T> {
    Terminal(T),
    Program,
}

/// The environment variables that select and name the program.
struct Settings {
    require: Require,
    has_display: bool,
    /// `SSH_ASKPASS`, unless it is empty.
    program: Option<OsString>,
    defaults: &'static [&'static str],
}

impl Settings {
    fn from_env() -> Self {
        #[cfg(test)]
        if !tests_may_ask() {
            return Self::new(|_| None, &[]);
        }
        Self::new(|name| std::env::var_os(name), DEFAULT_PROGRAMS)
    }

    fn new(variable: impl Fn(&str) -> Option<OsString>, defaults: &'static [&'static str]) -> Self {
        let set = |name| variable(name).filter(|value| !value.is_empty());
        let require = set("SSH_ASKPASS_REQUIRE").unwrap_or_default();
        let is = |value: &str| require.eq_ignore_ascii_case(value);
        Self {
            require: if is("force") {
                Require::Force
            } else if is("prefer") {
                Require::Prefer
            } else if is("never") {
                Require::Never
            } else {
                Require::Unset
            },
            has_display: set("DISPLAY").or_else(|| set("WAYLAND_DISPLAY")).is_some(),
            program: set("SSH_ASKPASS"),
            defaults,
        }
    }

    fn allows_program(&self) -> bool {
        match self.require {
            Require::Never => false,
            Require::Force => true,
            Require::Unset | Require::Prefer => self.has_display,
        }
    }

    /// Whether the user wants the program even if there is a terminal.
    fn insists_on_program(&self) -> bool {
        self.allows_program() && self.require != Require::Unset
    }

    /// Choose who is asked, or fail if nobody can be. The terminal is not opened
    /// if it does not matter.
    fn choose<T>(&self, open_tty: impl FnOnce() -> io::Result<T>) -> io::Result<Answerer<T>> {
        if self.insists_on_program() {
            return Ok(Answerer::Program);
        }
        match open_tty() {
            Ok(tty) => Ok(Answerer::Terminal(tty)),
            Err(_) if self.allows_program() => Ok(Answerer::Program),
            Err(error) => Err(io::Error::new(error.kind(), self.refusal())),
        }
    }

    /// Why nobody can be asked if there is no terminal and no program is allowed.
    fn refusal(&self) -> &'static str {
        if self.require == Require::Never {
            "there is no terminal, and SSH_ASKPASS_REQUIRE=never rules out an SSH_ASKPASS program"
        } else {
            "there is no terminal, and an SSH_ASKPASS program needs DISPLAY, WAYLAND_DISPLAY or SSH_ASKPASS_REQUIRE=force"
        }
    }

    fn program(&self) -> io::Result<OsString> {
        if let Some(program) = &self.program {
            return Ok(program.clone());
        }
        self.defaults
            .iter()
            .find(|path| Path::new(path).is_file())
            .map(OsString::from)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "no ssh-askpass program was found; set SSH_ASKPASS to the program to use",
                )
            })
    }

    fn availability<T>(
        &self,
        open_tty: impl FnOnce() -> io::Result<T>,
    ) -> Result<(), &'static str> {
        match self.choose(open_tty) {
            Ok(Answerer::Terminal(_)) => Ok(()),
            // Whoever insists on the program gets the error that it is missing.
            // Otherwise a login without a terminal goes on without questions,
            // which leaves the methods that need none.
            Ok(Answerer::Program) if self.insists_on_program() || self.program().is_ok() => Ok(()),
            Ok(Answerer::Program) => {
                Err("there is no terminal and no ssh-askpass program; set SSH_ASKPASS")
            }
            Err(_) => Err(self.refusal()),
        }
    }

    fn touch_notice(&self, batch: bool, stderr_is_terminal: bool) -> TouchNotice {
        if !batch && stderr_is_terminal {
            TouchNotice::Stderr
        } else if self.allows_program()
            && let Ok(program) = self.program()
        {
            TouchNotice::Program(program)
        } else {
            TouchNotice::Silent
        }
    }
}

fn open_tty() -> io::Result<File> {
    #[cfg(test)]
    if !tests_may_ask() {
        return Err(io::ErrorKind::NotFound.into());
    }
    tty::open_tty()
}

/// Unit tests must not ask whoever runs them, neither on the terminal nor with
/// a program. Those that ask on purpose run in a process of their own.
#[cfg(test)]
fn tests_may_ask() -> bool {
    std::env::var_os("BSSH_TEST_ASKPASS").is_some()
}

/// Whether somebody can be asked, or why not. The reason names `SSH_ASKPASS`.
pub(crate) fn availability() -> Result<(), &'static str> {
    Settings::from_env().availability(open_tty)
}

/// Ask `prompt` and return the answer without its line ending. On the terminal
/// it is only visible while it is typed if `echo` is set.
///
/// Fails with [`io::ErrorKind::TimedOut`] after `timeout`, if there is one, and
/// soon after `cancelled` is set. A program that gives no answer is an error,
/// not an empty answer. When this returns, the terminal has its mode back and
/// the program has ended.
///
/// A signal that would end the process does so after that. If the process
/// handles the signal instead, this fails with [`io::ErrorKind::Interrupted`].
pub(crate) fn read_answer(
    prompt: &str,
    echo: bool,
    timeout: Option<Duration>,
    cancelled: &AtomicBool,
) -> io::Result<Zeroizing<String>> {
    ask("", prompt, echo, timeout, cancelled)
}

/// Ask for a password before any connection exists, as `read_passphrase` of
/// OpenSSH does: without echo and for as long as the user takes, with the
/// question at the start of its line. See [`read_answer`] for signals.
pub(crate) fn read_password(prompt: &str) -> io::Result<Zeroizing<String>> {
    // The carriage return covers what may have been typed with echo still on.
    ask("\r", prompt, false, None, &AtomicBool::new(false))
}

fn ask(
    before_on_terminal: &str,
    prompt: &str,
    echo: bool,
    timeout: Option<Duration>,
    cancelled: &AtomicBool,
) -> io::Result<Zeroizing<String>> {
    let settings = Settings::from_env();
    match settings.choose(open_tty)? {
        Answerer::Terminal(terminal) => {
            let prompt = format!("{before_on_terminal}{prompt}");
            tty::read_answer(terminal, &prompt, echo, timeout, cancelled)
        }
        Answerer::Program => {
            let is_cancelled = || cancelled.load(Ordering::Relaxed);
            askpass::read_answer(&settings.program()?, prompt, timeout, &is_cancelled)
        }
    }
}

/// Ask a question that is answered with yes or no.
///
/// On the terminal only `y` or `yes` means yes. A program says yes by exiting
/// with 0 after printing nothing or `yes`. Everything else, also a timeout, is
/// a no. Without anybody to ask, or if the program cannot be started, this is
/// an error.
pub(crate) fn confirm(
    question: &str,
    timeout: Duration,
    cancelled: &AtomicBool,
) -> io::Result<bool> {
    let settings = Settings::from_env();
    match settings.choose(open_tty)? {
        Answerer::Terminal(terminal) => {
            tty::confirm(terminal, &format!("{question} [y/N] "), timeout, cancelled)
        }
        Answerer::Program => {
            let is_cancelled = || cancelled.load(Ordering::Relaxed);
            askpass::confirm(&settings.program()?, question, timeout, &is_cancelled)
        }
    }
}

/// How the user learns that a security key waits for a touch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TouchNotice {
    Stderr,
    /// For [`show_notice`].
    Program(OsString),
    Silent,
}

/// Like `notify_start` of OpenSSH, this also names the program in `BatchMode`,
/// because the notice asks nothing.
pub(crate) fn touch_notice(batch: bool) -> TouchNotice {
    Settings::from_env().touch_notice(batch, io::stderr().is_terminal())
}

/// Show `text` with `program` until `must_end` holds, and return `false` then.
/// If the program ends by itself, cannot be started, or a signal ends it, return
/// `true`. See [`read_answer`] for signals.
pub(crate) fn show_notice(program: &OsString, text: &str, must_end: &impl Fn() -> bool) -> bool {
    match askpass::run(program, text, Hint::Notice, None, must_end) {
        Err(error) if error.kind() == io::ErrorKind::TimedOut => false,
        Err(error) => {
            tracing::debug!("Could not show a notice: {error}");
            true
        }
        Ok(_) => true,
    }
}

#[cfg(test)]
#[path = "ask_tests.rs"]
mod tests;
