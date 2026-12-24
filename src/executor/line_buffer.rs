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

//! Puts lines together that arrive in parts.

use std::time::Duration;

use tokio::time::Instant;

/// A part is printed when nothing new came for this time, so that a prompt
/// without a line break appears.
const MAX_PAUSE: Duration = Duration::from_millis(200);

/// A part is printed at this age, because a progress display that is updated
/// all the time never pauses.
const MAX_AGE: Duration = Duration::from_secs(1);

/// A part is printed at this size.
pub(super) const MAX_HELD: usize = 1024 * 1024;

/// The lines of one stream of one host, each printed with `prefix` and ended by
/// a line feed. Keeps bytes, because a character may be split as well.
pub(crate) struct LineBuffer {
    prefix: String,
    /// The start of a line whose end did not arrive yet.
    held: Vec<u8>,
    /// Arrival of the first held byte that was not considered for printing yet.
    since: Option<Instant>,
    /// Arrival of the last byte.
    latest: Instant,
    /// The start of the current line was already printed as a line.
    is_continued: bool,
}

impl LineBuffer {
    pub(crate) fn new(prefix: String, now: Instant) -> Self {
        Self {
            prefix,
            held: Vec::new(),
            since: None,
            latest: now,
            is_continued: false,
        }
    }

    /// Take `bytes` that arrived `now` and append the lines they complete to
    /// `output`.
    pub(crate) fn push(&mut self, mut bytes: &[u8], now: Instant, output: &mut Vec<u8>) {
        while !bytes.is_empty() {
            let room = MAX_HELD - self.held.len();
            let window = &bytes[..bytes.len().min(room)];
            if let Some(end) = window.iter().position(|byte| *byte == b'\n') {
                self.end_line(&bytes[..end], output);
                bytes = &bytes[end + 1..];
            } else {
                self.held.extend_from_slice(window);
                self.since.get_or_insert(now);
                self.latest = now;
                bytes = &bytes[window.len()..];
                if self.held.len() == MAX_HELD {
                    self.print_early(output);
                }
            }
        }
    }

    /// Print the held part if it waited long enough. Bytes that have arrived
    /// have to be pushed before, or a line is split only because the caller was
    /// late.
    pub(crate) fn print_due(&mut self, now: Instant, output: &mut Vec<u8>) {
        if let Some(since) = self.since
            && (now.duration_since(self.latest) >= MAX_PAUSE
                || now.duration_since(since) >= MAX_AGE)
        {
            self.print_early(output);
        }
    }

    /// Print what is left at the end of the stream.
    pub(crate) fn finish(&mut self, output: &mut Vec<u8>) {
        let rest = std::mem::take(&mut self.held);
        if !rest.is_empty() && !self.is_end_of_printed_line(&rest) {
            self.print(&rest, output);
        }
        self.since = None;
        self.is_continued = false;
    }

    fn end_line(&mut self, end: &[u8], output: &mut Vec<u8>) {
        let mut line = std::mem::take(&mut self.held);
        let whole = if line.is_empty() {
            end
        } else {
            line.extend_from_slice(end);
            &line
        };
        let text = whole.strip_suffix(b"\r").unwrap_or(whole);
        // The line break of a line that was printed early is already there.
        if !(self.is_continued && text.is_empty()) {
            self.print(text, output);
        }
        // Keeps the allocation for the next line.
        line.clear();
        self.held = line;
        self.since = None;
        self.is_continued = false;
    }

    fn print_early(&mut self, output: &mut Vec<u8>) {
        self.since = None;
        let end = self.held.len() - incomplete_character(&self.held);
        if end == 0 || self.is_end_of_printed_line(&self.held) {
            return;
        }
        self.print(&self.held[..end], output);
        self.held.drain(..end);
        self.is_continued = true;
    }

    /// Whether `held` is the first half of the line break of a line that was
    /// printed early.
    fn is_end_of_printed_line(&self, held: &[u8]) -> bool {
        self.is_continued && held == b"\r"
    }

    fn print(&self, line: &[u8], output: &mut Vec<u8>) {
        output.extend_from_slice(self.prefix.as_bytes());
        output.extend_from_slice(String::from_utf8_lossy(line).as_bytes());
        output.push(b'\n');
    }
}

/// The length of a UTF-8 character at the end of `bytes` whose rest is missing.
fn incomplete_character(bytes: &[u8]) -> usize {
    (1..=bytes.len().min(3))
        .find(|length| {
            let end = &bytes[bytes.len() - length..];
            // A lead byte and what follows it, valid as far as it goes.
            std::str::from_utf8(end)
                .is_err_and(|error| error.valid_up_to() == 0 && error.error_len().is_none())
        })
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "line_buffer_tests.rs"]
mod tests;
