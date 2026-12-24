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

//! The output of a host, wrapped and scrolled.
//!
//! `Paragraph` scrolls by at most `u16::MAX` rows and does not tell how many
//! rows a wrapped text has, so the rows are made here, and it gets only those
//! that are visible.

use ratatui::{
    Frame,
    layout::Rect,
    style::Style,
    text::{Line, Span},
    widgets::{Block, Paragraph},
};
use unicode_width::UnicodeWidthChar;

/// Draw `lines` from row `position` on, or the last ones if there are fewer.
/// Returns the row at the top.
pub(super) fn render<'a>(
    f: &mut Frame,
    area: Rect,
    block: Block,
    lines: impl Iterator<Item = (&'a str, Style)> + Clone,
    position: usize,
) -> usize {
    let inner = block.inner(area);
    let width = usize::from(inner.width).max(1);
    let height = usize::from(inner.height);
    let rows = lines.flat_map(|(line, style)| Rows::new(line, width).zip(std::iter::repeat(style)));

    let position = position.min(rows.clone().count().saturating_sub(height));
    let visible: Vec<_> = rows
        .skip(position)
        .take(height)
        .map(|(row, style)| Line::from(Span::styled(row, style)))
        .collect();
    f.render_widget(Paragraph::new(visible).block(block), area);
    position
}

/// The parts of a line that fit into `width` columns, as a terminal breaks it.
/// An empty line is one row.
#[derive(Clone)]
struct Rows<'a> {
    rest: Option<&'a str>,
    width: usize,
}

impl<'a> Rows<'a> {
    fn new(line: &'a str, width: usize) -> Self {
        Self {
            rest: Some(line),
            width,
        }
    }
}

impl<'a> Iterator for Rows<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let rest = self.rest.take()?;
        // No character has more columns than bytes.
        if rest.len() <= self.width {
            return Some(rest);
        }
        let mut columns = 0;
        for (index, character) in rest.char_indices() {
            columns += character.width().unwrap_or(0);
            // A row takes at least one character, even if that is too wide.
            if columns > self.width && index > 0 {
                let (row, rest) = rest.split_at(index);
                self.rest = Some(rest);
                return Some(row);
            }
        }
        Some(rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(line: &str, width: usize) -> Vec<&str> {
        Rows::new(line, width).collect()
    }

    #[test]
    fn a_line_is_broken_where_the_columns_end() {
        assert_eq!(rows("", 4), [""]);
        assert_eq!(rows("abcd", 4), ["abcd"]);
        assert_eq!(rows("abcdefghi", 4), ["abcd", "efgh", "i"]);
        // Two columns each.
        assert_eq!(rows("한국어", 5), ["한국", "어"]);
        assert_eq!(rows("한국", 1), ["한", "국"]);
        // A mark stays with its letter, and it has no column.
        assert_eq!(rows("abcde\u{301}f", 5), ["abcde\u{301}", "f"]);
    }
}
