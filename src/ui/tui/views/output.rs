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
///
/// This runs for every redraw, and a host may have 10 MB of output.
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

    let count: usize = lines.clone().map(|(line, _)| count_rows(line, width)).sum();
    let position = position.min(count.saturating_sub(height));

    let mut lines = lines.peekable();
    let mut hidden = position;
    while let Some((line, _)) = lines.peek() {
        let rows = count_rows(line, width);
        if rows > hidden {
            break;
        }
        hidden -= rows;
        lines.next();
    }
    let visible: Vec<_> = lines
        .flat_map(|(line, style)| Rows::new(line, width).zip(std::iter::repeat(style)))
        .skip(hidden)
        .take(height)
        .map(|(row, style)| Line::from(Span::styled(row, style)))
        .collect();
    f.render_widget(Paragraph::new(visible).block(block), area);
    position
}

/// Characters without a width could otherwise make a row of any length.
const MAX_BYTES_PER_COLUMN: usize = 64;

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
        let end = if is_plain(&rest.as_bytes()[..=self.width]) {
            Some(self.width)
        } else {
            end_of_row(rest, self.width)
        };
        let (row, rest) = rest.split_at(end.unwrap_or(rest.len()));
        self.rest = end.map(|_| rest);
        Some(row)
    }
}

/// Where the first row of `text` ends, or `None` if everything fits.
fn end_of_row(text: &str, width: usize) -> Option<usize> {
    let mut columns = 0;
    // Of the last character that others may change.
    let mut start = 0;
    for (index, character) in text.char_indices() {
        let is_mark = is_wide_mark(character);
        let added = character.width().unwrap_or(0) + usize::from(is_mark);
        columns += added;
        let is_full = columns > width || index >= width * MAX_BYTES_PER_COLUMN;
        // A row takes at least one character, even if that is too wide.
        if is_full && index > 0 {
            // A mark stays with its character.
            return Some(if is_mark && start > 0 { start } else { index });
        }
        if added > 0 && !is_mark {
            start = index;
        }
    }
    None
}

/// Characters that belong to the one before them and may add a column to it, as
/// in an emoji. `Paragraph` counts them so and would cut the end of the row.
fn is_wide_mark(character: char) -> bool {
    matches!(character, '\u{fe00}'..='\u{fe0f}' | '\u{ff9e}' | '\u{ff9f}')
}

/// Whether every byte is a character with one column.
fn is_plain(bytes: &[u8]) -> bool {
    // Without an early exit within a block, this takes several bytes at once.
    bytes.chunks(256).all(|block| {
        block
            .iter()
            .fold(true, |plain, byte| plain & (0x20..0x7f).contains(byte))
    })
}

/// The number of [`Rows`].
fn count_rows(line: &str, width: usize) -> usize {
    if line.len() <= width {
        1
    } else if is_plain(line.as_bytes()) {
        line.len().div_ceil(width)
    } else {
        Rows::new(line, width).count()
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

    #[test]
    fn plain_text_is_counted_like_all_other_text() {
        for line in [
            "",
            "abcd",
            "abcdefghi",
            "abcdefgh",
            "abc\tdefghi",
            "abcd\u{301}efgh",
            "한국어 abc 한국어",
            "\u{1b}[31mred\u{1b}[0m",
        ] {
            for width in 1..12 {
                let count = rows(line, width).len();
                assert_eq!(count_rows(line, width), count, "{line:?} {width}");
                assert_eq!(rows(line, width).concat(), line);
            }
        }
    }

    /// `Paragraph` drops what does not fit.
    #[test]
    fn no_row_is_wider_than_ratatui_counts() {
        use ratatui::buffer::CellWidth as _;

        for text in [
            "☁\u{fe0f}☁\u{fe0f}☁\u{fe0f}abc☁\u{fe0f}",
            "ｶﾞｷﾞｸﾞｹﾞｺﾞ",
            "“\u{fe01}a”\u{fe01}",
            "👩\u{200d}💻👍🏽🇰🇷e\u{301}",
            "1\u{fe0f}\u{20e3}2\u{fe0f}\u{20e3}",
        ] {
            for width in 2..9 {
                for row in rows(text, width) {
                    let columns: u16 = Span::raw(row)
                        .styled_graphemes(Style::default())
                        .map(|grapheme| grapheme.symbol.cell_width())
                        .sum();
                    assert!(usize::from(columns) <= width, "{row:?} {width}");
                }
            }
        }
        // The mark goes to the next row with its character.
        assert_eq!(rows("abc☁\u{fe0f}", 4), ["abc", "☁\u{fe0f}"]);
    }

    #[test]
    fn characters_without_a_width_do_not_make_an_endless_row() {
        for unit in ["\u{301}", "\u{200b}", "\u{7}"] {
            let line = unit.repeat(100_000);
            let rows = rows(&line, 10);
            let limit = 10 * MAX_BYTES_PER_COLUMN + unit.len();
            assert!(rows.iter().all(|row| row.len() <= limit));
            assert_eq!(rows.concat(), line);
        }
    }
}
