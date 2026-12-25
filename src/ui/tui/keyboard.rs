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

//! The keys of the TUI.
//!
//! crossterm would wait for the rest of a sequence, such as the one that Alt+[
//! starts, and would read the end of a closed terminal again and again. The event
//! loop would then neither take the output of the hosts nor end. This reads once, and
//! only what is there.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, IsTerminal as _, Read as _};
use std::os::fd::AsFd as _;
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use nix::poll::PollFlags;

use crate::utils::tty;

const ESCAPE: u8 = 0x1b;
/// Longer than any sequence that a terminal sends for a key.
const MAX_SEQUENCE: usize = 64;

pub(super) struct Keyboard {
    /// `/dev/tty`, if standard input is something else.
    tty: Option<File>,
    /// The start of a sequence.
    unread: Vec<u8>,
    /// Several keys arrive at once, for example with a paste.
    keys: VecDeque<KeyEvent>,
}

impl Keyboard {
    pub(super) const fn new() -> Self {
        Self {
            tty: None,
            unread: Vec::new(),
            keys: VecDeque::new(),
        }
    }

    /// The next key, for which this waits at most `timeout`.
    ///
    /// # Errors
    /// The terminal has been closed, or there is none.
    pub(super) fn next(&mut self, timeout: Duration) -> Result<Option<KeyEvent>> {
        if let Some(key) = self.keys.pop_front() {
            return Ok(Some(key));
        }
        let (stdin, stdout) = (io::stdin(), io::stdout());
        // macOS can wait for a terminal, but not for `/dev/tty`.
        let can_wait = |file| !tty::events(file, Duration::ZERO).contains(PollFlags::POLLNVAL);
        let is_stdin = stdin.is_terminal() && can_wait(stdin.as_fd());
        let terminal = if is_stdin {
            stdin.as_fd()
        } else {
            stdout.as_fd()
        };
        let events = tty::events(terminal, timeout);
        anyhow::ensure!(!tty::is_gone(terminal), "The terminal has been closed");
        let mut buffer = [0; 1024];
        let result = if !is_stdin {
            // Never waits.
            self.tty()?.read(&mut buffer)
        } else if events.contains(PollFlags::POLLIN) {
            nix::unistd::read(terminal, &mut buffer).map_err(io::Error::from)
        } else {
            Ok(0)
        };
        let count = match result {
            Err(error)
                if [io::ErrorKind::WouldBlock, io::ErrorKind::Interrupted]
                    .contains(&error.kind()) =>
            {
                0
            }
            result => result?,
        };
        self.add(&buffer[..count]);
        Ok(self.keys.pop_front())
    }

    fn tty(&mut self) -> io::Result<&mut File> {
        // Opening it again could wait without end once it is closed.
        match &mut self.tty {
            Some(tty) => Ok(tty),
            tty => Ok(tty.insert(tty::open_tty()?)),
        }
    }

    /// Take the keys out of `bytes`. If there are none, the sequence that waits for
    /// its end never gets one.
    fn add(&mut self, bytes: &[u8]) {
        self.unread.extend_from_slice(bytes);
        while let Some((length, key)) = parse(&self.unread) {
            self.unread.drain(..length);
            self.keys.extend(key);
        }
        if bytes.is_empty() {
            if self.unread == [ESCAPE] {
                self.keys.push_back(KeyCode::Esc.into());
            }
            self.unread.clear();
        }
    }
}

/// The length of the first key in `bytes`, and the key unless the TUI has no use for
/// it. `None` if its end is missing.
fn parse(bytes: &[u8]) -> Option<(usize, Option<KeyEvent>)> {
    let with = |code, modifiers| Some(KeyEvent::new(code, modifiers));
    let none = KeyModifiers::NONE;
    match *bytes {
        [] => None,
        [ESCAPE] => None,
        [ESCAPE, ESCAPE, ..] => Some((1, with(KeyCode::Esc, none))),
        [ESCAPE, b'O', ref rest @ ..] => {
            let last = *rest.first()?;
            Some((3, cursor_key(last).map(KeyEvent::from)))
        }
        [ESCAPE, b'[', ref rest @ ..] => {
            let is_parameter = |byte: &u8| (0x20..=0x3f).contains(byte);
            let count = rest.iter().take_while(|byte| is_parameter(byte)).count();
            let Some(&last) = rest.get(count) else {
                return (rest.len() > MAX_SEQUENCE).then_some((bytes.len(), None));
            };
            let number = rest[..count].split(|byte| *byte == b';').next();
            let key = match (last, number) {
                (b'~', Some(b"1" | b"7")) => Some(KeyCode::Home),
                (b'~', Some(b"4" | b"8")) => Some(KeyCode::End),
                (b'~', Some(b"5")) => Some(KeyCode::PageUp),
                (b'~', Some(b"6")) => Some(KeyCode::PageDown),
                _ => cursor_key(last),
            };
            Some((2 + count + 1, key.map(KeyEvent::from)))
        }
        [ESCAPE, ref rest @ ..] => {
            let (length, key) = parse(rest)?;
            let key = key.map(|key| KeyEvent::new(key.code, key.modifiers | KeyModifiers::ALT));
            Some((1 + length, key))
        }
        [b'\t' | b'\r', ..] => Some((1, None)),
        [byte @ 0x01..=0x1a, ..] => {
            let letter = char::from(byte - 1 + b'a');
            Some((1, with(KeyCode::Char(letter), KeyModifiers::CONTROL)))
        }
        [byte @ b' '..=b'~', ..] => Some((1, with(KeyCode::Char(byte.into()), none))),
        // The TUI uses no other characters. Their bytes are never those of a key.
        [_, ..] => Some((1, None)),
    }
}

fn cursor_key(last: u8) -> Option<KeyCode> {
    match last {
        b'A' => Some(KeyCode::Up),
        b'B' => Some(KeyCode::Down),
        b'C' => Some(KeyCode::Right),
        b'D' => Some(KeyCode::Left),
        b'F' => Some(KeyCode::End),
        b'H' => Some(KeyCode::Home),
        _ => None,
    }
}

#[cfg(test)]
#[path = "keyboard_tests.rs"]
mod tests;
