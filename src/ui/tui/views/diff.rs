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

//! Diff view comparing two nodes side-by-side

use crate::executor::NodeStream;
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
};

/// Render the diff view comparing two nodes. Returns the row at the top of the
/// longer output.
pub fn render(
    f: &mut Frame,
    stream_a: &NodeStream,
    stream_b: &NodeStream,
    node_a_idx: usize,
    node_b_idx: usize,
    scroll_pos: usize,
) -> usize {
    render_in_area(
        f,
        f.area(),
        stream_a,
        stream_b,
        node_a_idx,
        node_b_idx,
        scroll_pos,
    )
}

/// Render the diff view comparing two nodes in a specific area. Returns the row
/// at the top of the longer output, which is less than `scroll_pos` at the end.
pub fn render_in_area(
    f: &mut Frame,
    area: Rect,
    stream_a: &NodeStream,
    stream_b: &NodeStream,
    node_a_idx: usize,
    node_b_idx: usize,
    scroll_pos: usize,
) -> usize {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header
            Constraint::Min(0),    // Split content
            Constraint::Length(3), // Footer
        ])
        .split(area);

    render_header(f, chunks[0]);

    // Split content area into two columns
    let content_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[1]);

    let top_a = render_node_output(f, content_chunks[0], stream_a, node_a_idx, scroll_pos);
    let top_b = render_node_output(f, content_chunks[1], stream_b, node_b_idx, scroll_pos);

    render_footer(f, chunks[2]);

    top_a.max(top_b)
}

/// Render the header
fn render_header(f: &mut Frame, area: Rect) {
    let header = Paragraph::new(Line::from(Span::styled(
        " Diff View - Comparing nodes side-by-side ",
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )))
    .block(Block::default().borders(Borders::ALL));

    f.render_widget(header, area);
}

/// Render output for a single node
fn render_node_output(
    f: &mut Frame,
    area: Rect,
    stream: &NodeStream,
    node_idx: usize,
    scroll_pos: usize,
) -> usize {
    let node = &stream.node;

    // Create title
    let title = format!(" [{}] {} ", node_idx + 1, node.label());

    // Get output
    let stdout = String::from_utf8_lossy(stream.stdout());
    let placeholder = stdout
        .is_empty()
        .then_some(("(no output)", Style::default().fg(Color::Gray)));
    let lines = stdout.lines().map(|line| (line, Style::default()));

    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::White));

    super::output::render(
        f,
        area,
        block,
        placeholder.into_iter().chain(lines),
        scroll_pos,
    )
}

/// Render the footer with help text
fn render_footer(f: &mut Frame, area: Rect) {
    let help_text = Line::from(vec![
        Span::styled(" [↑/↓] ", Style::default().fg(Color::Yellow)),
        Span::raw("Scroll both "),
        Span::styled(" [PgUp/PgDn] ", Style::default().fg(Color::Yellow)),
        Span::raw("Page "),
        Span::styled(" [Home/End] ", Style::default().fg(Color::Yellow)),
        Span::raw("Top/bottom "),
        Span::styled(" [Esc] ", Style::default().fg(Color::Yellow)),
        Span::raw("Summary "),
        Span::styled(" [q] ", Style::default().fg(Color::Yellow)),
        Span::raw("Quit "),
    ]);

    let footer = Paragraph::new(help_text).block(Block::default().borders(Borders::ALL));

    f.render_widget(footer, area);
}
