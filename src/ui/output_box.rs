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

//! The lines of a host between its name and that of the next one.

use std::borrow::Cow;
use std::io::IsTerminal as _;

use unicode_width::UnicodeWidthChar as _;

use super::color::{OutputStream, colors_enabled};

const INDENT: &[u8] = b"  ";

/// Indents lines and wraps them for a terminal. They arrive in parts of any size,
/// so the memory does not depend on their length.
pub(crate) struct OutputBox {
    /// The columns of a row, or `None` where nothing is wrapped. In a file or for
    /// another program, that would change the lines.
    width: Option<usize>,
    /// Before and after the text of each row.
    style: [&'static [u8]; 2],
    /// The start of a character whose rest did not arrive yet.
    incomplete: Vec<u8>,
    /// A carriage return, which does not count before a line feed.
    has_return: bool,
    /// The columns of the current row, if there is one.
    columns: Option<usize>,
}

impl OutputBox {
    /// For the standard output of this process.
    pub(crate) fn new(is_error: bool) -> Self {
        let terminal_width = std::io::stdout()
            .is_terminal()
            .then(|| terminal_size::terminal_size().map_or(80, |(width, _)| usize::from(width.0)));
        let is_dimmed = is_error && colors_enabled(OutputStream::Stdout);
        Self::with_width(terminal_width, is_dimmed)
    }

    fn with_width(terminal_width: Option<usize>, is_dimmed: bool) -> Self {
        Self {
            width: terminal_width.map(|width| width.saturating_sub(4).max(2)),
            style: if is_dimmed {
                [b"\x1b[2m", b"\x1b[0m"]
            } else {
                [b"", b""]
            },
            incomplete: Vec::new(),
            has_return: false,
            columns: None,
        }
    }

    /// Append the rows for `bytes` to `output`.
    pub(crate) fn push(&mut self, bytes: &[u8], output: &mut Vec<u8>) {
        let bytes = if self.incomplete.is_empty() {
            Cow::Borrowed(bytes)
        } else {
            let mut joined = std::mem::take(&mut self.incomplete);
            joined.extend_from_slice(bytes);
            Cow::Owned(joined)
        };
        output.reserve(bytes.len() + bytes.len() / 8);
        let (bytes, incomplete) = bytes.split_at(end_of_characters(&bytes));
        self.incomplete = incomplete.to_vec();
        self.push_text(&String::from_utf8_lossy(bytes), output);
    }

    /// End the last row.
    pub(crate) fn finish(mut self, output: &mut Vec<u8>) {
        if !self.incomplete.is_empty() {
            self.push_text("\u{fffd}", output);
        }
        if self.has_return {
            self.add("\r", output);
        }
        if self.columns.is_some() {
            self.end_row(output);
        }
    }

    fn push_text(&mut self, mut text: &str, output: &mut Vec<u8>) {
        if text.is_empty() {
            return;
        }
        if std::mem::take(&mut self.has_return) && !text.starts_with('\n') {
            self.add("\r", output);
        }
        while let Some((line, rest)) = text.split_once('\n') {
            self.add(line.strip_suffix('\r').unwrap_or(line), output);
            // An empty line is shown as well.
            if self.columns.is_none() {
                self.start_row(output);
            }
            self.end_row(output);
            text = rest;
        }
        if let Some(line) = text.strip_suffix('\r') {
            self.has_return = true;
            text = line;
        }
        self.add(text, output);
    }

    /// Add a part of a line.
    fn add(&mut self, mut text: &str, output: &mut Vec<u8>) {
        while !text.is_empty() {
            let used = match self.columns {
                Some(columns) => columns,
                None => self.start_row(output),
            };
            let Some(width) = self.width else {
                output.extend_from_slice(text.as_bytes());
                return;
            };
            let (length, columns) = fitting(text, used, width);
            let (part, rest) = text.split_at(length);
            output.extend_from_slice(part.as_bytes());
            self.columns = Some(columns);
            if !rest.is_empty() {
                self.end_row(output);
            }
            text = rest;
        }
    }

    fn start_row(&mut self, output: &mut Vec<u8>) -> usize {
        output.extend_from_slice(INDENT);
        output.extend_from_slice(self.style[0]);
        self.columns = Some(0);
        0
    }

    fn end_row(&mut self, output: &mut Vec<u8>) {
        output.extend_from_slice(self.style[1]);
        output.push(b'\n');
        self.columns = None;
    }
}

/// Where a character starts that is not complete at the end of `bytes`, or their end.
fn end_of_characters(bytes: &[u8]) -> usize {
    // The longest characters have four bytes.
    let last = bytes.len().saturating_sub(3)..bytes.len();
    let is_start = |start: &usize| {
        std::str::from_utf8(&bytes[*start..])
            .is_err_and(|error| error.valid_up_to() == 0 && error.error_len().is_none())
    };
    last.into_iter().find(is_start).unwrap_or(bytes.len())
}

/// How many bytes of `text` still fit into a row of `width` columns of which
/// `columns` are used, and how many are used then.
fn fitting(text: &str, mut columns: usize, width: usize) -> (usize, usize) {
    for (index, character) in text.char_indices() {
        let added = character.width().unwrap_or(0);
        // A row takes at least one character, or a line would never end.
        if columns + added > width && (columns > 0 || index > 0) {
            return (index, columns);
        }
        columns += added;
    }
    (text.len(), columns)
}

#[cfg(test)]
#[path = "output_box_tests.rs"]
mod tests;
