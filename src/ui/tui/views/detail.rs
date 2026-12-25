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

//! Detail view showing a single node's full output with scrolling

use crate::executor::{ExecutionStatus, NodeStream};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
};

/// Render the detail view for a single node. Returns the row at the top.
pub fn render(
    f: &mut Frame,
    stream: &NodeStream,
    node_index: usize,
    scroll_pos: usize,
    follow_mode: bool,
    all_tasks_completed: bool,
) -> usize {
    render_in_area(
        f,
        f.area(),
        stream,
        node_index,
        scroll_pos,
        follow_mode,
        all_tasks_completed,
    )
}

/// Render the detail view for a single node in a specific area. Returns the row
/// at the top, which is less than `scroll_pos` at the end of the output.
pub fn render_in_area(
    f: &mut Frame,
    area: Rect,
    stream: &NodeStream,
    node_index: usize,
    scroll_pos: usize,
    follow_mode: bool,
    all_tasks_completed: bool,
) -> usize {
    let chunks = Layout::default()
        .direction(ratatui::layout::Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header
            Constraint::Min(0),    // Output content
            Constraint::Length(3), // Footer
        ])
        .split(area);

    render_header(f, chunks[0], stream, node_index);
    let top = render_output(f, chunks[1], stream, scroll_pos, follow_mode);
    render_footer(f, chunks[2], follow_mode, all_tasks_completed);
    top
}

/// Render the header with node information
fn render_header(f: &mut Frame, area: Rect, stream: &NodeStream, node_index: usize) {
    let node = &stream.node;
    let status_text = match stream.status() {
        ExecutionStatus::Pending => ("Pending", Color::Gray),
        ExecutionStatus::Running => ("Running", Color::Blue),
        ExecutionStatus::Completed => ("Completed", Color::Green),
        ExecutionStatus::Cancelled => ("Cancelled", Color::Yellow),
        ExecutionStatus::Failed(msg) => {
            let title = format!(
                " [{}] {}:{} ({}) - Failed: {} ",
                node_index + 1,
                node.host,
                node.port,
                node.username,
                msg
            );
            let header = Paragraph::new(Line::from(Span::styled(
                title,
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            )))
            .block(Block::default().borders(Borders::ALL));

            f.render_widget(header, area);
            return;
        }
    };

    let title = format!(
        " [{}] {}:{} ({}) - {} ",
        node_index + 1,
        node.host,
        node.port,
        node.username,
        status_text.0
    );

    let header = Paragraph::new(Line::from(Span::styled(
        title,
        Style::default()
            .fg(status_text.1)
            .add_modifier(Modifier::BOLD),
    )))
    .block(Block::default().borders(Borders::ALL));

    f.render_widget(header, area);
}

/// Render the output content with scrolling
fn render_output(
    f: &mut Frame,
    area: Rect,
    stream: &NodeStream,
    scroll_pos: usize,
    follow_mode: bool,
) -> usize {
    // Combine stdout and stderr
    let stdout = String::from_utf8_lossy(stream.stdout());
    let stderr = String::from_utf8_lossy(stream.stderr());

    let red = Style::default().fg(Color::Red);
    let mark = |is_shown: bool, text, style| is_shown.then_some((text, style)).into_iter();
    let lines = mark(
        stdout.is_empty() && stderr.is_empty(),
        "(no output yet)",
        Style::default().fg(Color::Gray),
    )
    .chain(stdout.lines().map(|line| (line, Style::default())))
    .chain(mark(
        !stderr.is_empty(),
        "--- stderr ---",
        red.add_modifier(Modifier::BOLD),
    ))
    .chain(stderr.lines().map(|line| (line, red)));

    let position = if follow_mode { usize::MAX } else { scroll_pos };
    let block = Block::default().borders(Borders::LEFT | Borders::RIGHT);
    super::output::render(f, area, block, lines, position)
}

/// Render the footer with help text
fn render_footer(f: &mut Frame, area: Rect, follow_mode: bool, all_tasks_completed: bool) {
    let follow_indicator = if follow_mode {
        Span::styled("[FOLLOW] ", Style::default().fg(Color::Green))
    } else {
        Span::raw("")
    };

    let mut spans = vec![
        follow_indicator,
        Span::styled(" [←/→] ", Style::default().fg(Color::Yellow)),
        Span::raw("Switch "),
        Span::styled(" [Esc] ", Style::default().fg(Color::Yellow)),
        Span::raw("Summary "),
        Span::styled(" [↑/↓] ", Style::default().fg(Color::Yellow)),
        Span::raw("Scroll "),
        Span::styled(" [f] ", Style::default().fg(Color::Yellow)),
        Span::raw("Follow "),
        Span::styled(" [q] ", Style::default().fg(Color::Yellow)),
        Span::raw("Quit "),
    ];

    // Add completion message if all tasks are done
    if all_tasks_completed {
        spans.push(Span::raw(" │ "));
        spans.push(Span::styled(
            "✓ All tasks completed",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let help_text = Line::from(spans);

    let footer = Paragraph::new(help_text).block(Block::default().borders(Borders::ALL));

    f.render_widget(footer, area);
}
