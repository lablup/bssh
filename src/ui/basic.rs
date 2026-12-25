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

use crate::commands::error_format::format_connection_error;
use crate::executor::ExecutionResult;
use crate::node::Node;
use crate::ssh::client::ArrivedOutput;
use crate::ui::Colorize;
use std::io::IsTerminal as _;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// `text`, cut to at most `max` bytes with an ellipsis if it is longer. Never
/// cuts through a character.
pub(crate) fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let end = text.floor_char_boundary(max.saturating_sub(3));
    format!("{}...", &text[..end])
}

pub enum NodeStatus {
    Pending,
    Connecting,
    Executing,
    Success,
    Failed(String),
}

impl NodeStatus {
    pub fn symbol(&self) -> String {
        match self {
            NodeStatus::Pending => "○".dimmed().to_string(),
            NodeStatus::Connecting => "◐".yellow().to_string(),
            NodeStatus::Executing => "◑".blue().to_string(),
            NodeStatus::Success => "●".green().to_string(),
            NodeStatus::Failed(_) => "●".red().to_string(),
        }
    }

    pub fn colored_text(&self) -> String {
        match self {
            NodeStatus::Pending => "Pending".dimmed().to_string(),
            NodeStatus::Connecting => "Connecting".yellow().to_string(),
            NodeStatus::Executing => "Executing".blue().to_string(),
            NodeStatus::Success => "Success".green().to_string(),
            NodeStatus::Failed(msg) => format!("Failed: {msg}").red().to_string(),
        }
    }
}

pub struct NodeGrid {
    nodes: Vec<(Node, NodeStatus)>,
    columns: usize,
}

impl NodeGrid {
    pub fn new(nodes: Vec<Node>) -> Self {
        let terminal_width = terminal_size::terminal_size()
            .map(|(w, _)| w.0 as usize)
            .unwrap_or(80);

        // Each node cell takes approximately 25 chars (node name + status)
        let columns = (terminal_width / 25).clamp(1, 4);

        let nodes = nodes
            .into_iter()
            .map(|node| (node, NodeStatus::Pending))
            .collect();

        Self { nodes, columns }
    }

    pub fn update_status(&mut self, node: &Node, status: NodeStatus) {
        if let Some(entry) = self.nodes.iter_mut().find(|(n, _)| n == node) {
            entry.1 = status;
        }
    }

    pub fn display(&self) -> String {
        let mut output = String::new();
        let mut current_col = 0;

        for (node, status) in &self.nodes {
            let node_str = format!("{node}");
            let node_display = if node_str.width() > 18 {
                format!("{}...", node_str.chars().take(15).collect::<String>())
            } else {
                node_str
            };

            let cell = format!("{} {:<18}", status.symbol(), node_display);
            output.push_str(&cell);

            current_col += 1;
            if current_col >= self.columns {
                output.push('\n');
                current_col = 0;
            } else {
                output.push_str("  ");
            }
        }

        if current_col > 0 {
            output.push('\n');
        }

        output
    }

    pub fn display_compact(&self) -> String {
        let mut output = String::new();
        let success_count = self
            .nodes
            .iter()
            .filter(|(_, s)| matches!(s, NodeStatus::Success))
            .count();
        let failed_count = self
            .nodes
            .iter()
            .filter(|(_, s)| matches!(s, NodeStatus::Failed(_)))
            .count();
        let pending_count = self
            .nodes
            .iter()
            .filter(|(_, s)| matches!(s, NodeStatus::Pending))
            .count();
        let in_progress = self.nodes.len() - success_count - failed_count - pending_count;

        let status_bar = format!(
            "{} {} {} {} {} {} {} {}",
            "●".green(),
            success_count.to_string().green(),
            "●".red(),
            failed_count.to_string().red(),
            "◑".blue(),
            in_progress.to_string().blue(),
            "○".dimmed(),
            pending_count.to_string().dimmed()
        );

        output.push_str(&format!("Nodes [{}]: {}\n", self.nodes.len(), status_bar));

        // Show failed nodes if any
        let failed_nodes: Vec<_> = self
            .nodes
            .iter()
            .filter(|(_, s)| matches!(s, NodeStatus::Failed(_)))
            .collect();

        if !failed_nodes.is_empty() {
            output.push_str(&format!("\n{}\n", "Failed nodes:".red().bold()));
            for (node, status) in failed_nodes {
                if let NodeStatus::Failed(msg) = status {
                    output.push_str(&format!(
                        "  {} {}: {}\n",
                        "✗".red(),
                        node.to_string().red(),
                        msg.dimmed()
                    ));
                }
            }
        }

        output
    }
}

pub struct OutputFormatter;

impl OutputFormatter {
    pub fn format_header(title: &str) -> String {
        let terminal_width = terminal_size::terminal_size()
            .map(|(w, _)| w.0 as usize)
            .unwrap_or(80);

        let border = "─".repeat(terminal_width);
        let title_text = format!(" {title} ");
        let title_styled = title_text.cyan().bold().to_string();
        let padding = (terminal_width.saturating_sub(title.width() + 2)) / 2;

        format!(
            "{}\n{}{}{}\n{}",
            border.dimmed(),
            " ".repeat(padding),
            title_styled,
            " ".repeat(terminal_width.saturating_sub(padding + title.width() + 2)),
            border.dimmed()
        )
    }

    pub fn format_node_output(result: &ExecutionResult) -> String {
        let mut output = String::new();

        let node_str = result.node.to_string();
        let status_symbol = if result.is_success() {
            "✓".green().to_string()
        } else if result.is_cancelled() {
            "○".yellow().to_string()
        } else {
            "✗".red().to_string()
        };

        output.push_str(&format!("\n{} {}\n", status_symbol, node_str.bold()));

        let printed = match &result.result {
            Ok(command) => Some((&command.output, &command.stderr)),
            Err(error) => error
                .downcast_ref::<ArrivedOutput>()
                .map(|arrived| (&arrived.output, &arrived.stderr)),
        };
        if let Ok(command) = &result.result
            && !command.is_success()
        {
            output.push_str(&format!(
                "{} Exit code: {}\n",
                "⚠".yellow(),
                command.exit_status.to_string().yellow()
            ));
        }
        if let Some((stdout, stderr)) = printed {
            if !stdout.is_empty() {
                let stdout = String::from_utf8_lossy(stdout);
                output.push_str(&Self::format_output_box(&stdout, false));
            }
            if !stderr.is_empty() {
                let title = match result.is_success() {
                    true => "stderr:".yellow(),
                    false => "stderr:".red(),
                };
                output.push_str(&format!("\n{title}\n"));
                let stderr = String::from_utf8_lossy(stderr);
                output.push_str(&Self::format_output_box(&stderr, true));
            }
        }
        if let Err(error) = &result.result {
            let text = format_connection_error(error);
            if result.is_cancelled() {
                output.push_str(&format!("{}\n", text.yellow()));
            } else {
                output.push_str(&format!("{} Error: {}\n", "✗".red(), text.red()));
            }
        }

        output
    }

    /// Lines are only wrapped for a terminal. In a file or for another program,
    /// that would change them.
    fn format_output_box(content: &str, is_error: bool) -> String {
        let width = match std::io::stdout().is_terminal() {
            true => terminal_size::terminal_size().map_or(80, |(width, _)| width.0 as usize),
            false => usize::MAX,
        };
        Self::format_lines(content, is_error, width)
    }

    fn format_lines(content: &str, is_error: bool, terminal_width: usize) -> String {
        let mut output = String::new();
        let indent = "  ";
        let max_width = terminal_width.saturating_sub(4).max(2);

        for line in content.lines() {
            // An empty line is shown as well.
            let mut rest = line;
            loop {
                let (part, next) = Self::split_at_width(rest, max_width);
                output.push_str(indent);
                match is_error {
                    true => output.push_str(&part.dimmed().to_string()),
                    false => output.push_str(part),
                }
                output.push('\n');
                if next.is_empty() {
                    break;
                }
                rest = next;
            }
        }

        output
    }

    fn split_at_width(s: &str, max_width: usize) -> (&str, &str) {
        let mut width = 0;
        let mut split_pos = 0;

        for (i, ch) in s.char_indices() {
            let ch_width = ch.width().unwrap_or(0);
            // At least one character, or a line would never end.
            if width + ch_width > max_width && split_pos > 0 {
                break;
            }
            width += ch_width;
            split_pos = i + ch.len_utf8();
        }

        s.split_at(split_pos)
    }

    pub fn format_summary(total: usize, success: usize, failed: usize) -> String {
        Self::format_run_summary(total, success, failed, 0)
    }

    /// [`Self::format_summary`] with the hosts that `--fail-fast` cancelled.
    pub(crate) fn format_run_summary(
        total: usize,
        success: usize,
        failed: usize,
        cancelled: usize,
    ) -> String {
        let total = vec![format!("{} nodes", total.to_string().bold())];
        Self::format_counts(total, "", success, failed, cancelled)
    }

    /// [`Self::format_summary`] for `files` that are copied to or from `nodes`.
    /// With several files, `success` and `failed` count a file once for each node.
    pub fn format_transfer_summary(
        nodes: usize,
        files: usize,
        success: usize,
        failed: usize,
    ) -> String {
        if files == 1 {
            return Self::format_summary(nodes, success, failed);
        }
        let total = [(nodes, "nodes"), (files, "files")]
            .map(|(count, what)| format!("{} {what}", count.to_string().bold()));
        Self::format_counts(total.into(), "transfers ", success, failed, 0)
    }

    /// `what` stands before the words for success and failure.
    fn format_counts(
        mut parts: Vec<String>,
        what: &str,
        success: usize,
        failed: usize,
        cancelled: usize,
    ) -> String {
        if success > 0 {
            parts.push(format!(
                "{} {what}{}",
                success.to_string().green().bold(),
                "successful".green()
            ));
        }

        if failed > 0 {
            parts.push(format!(
                "{} {what}{}",
                failed.to_string().red().bold(),
                "failed".red()
            ));
        }

        if cancelled > 0 {
            parts.push(format!(
                "{} {}",
                cancelled.to_string().yellow().bold(),
                "cancelled".yellow()
            ));
        }

        let summary = parts.join(" • ");

        format!(
            "\n{}\n{}\n{}\n",
            "═"
                .repeat(
                    terminal_size::terminal_size()
                        .map(|(w, _)| w.0 as usize)
                        .unwrap_or(80)
                )
                .dimmed(),
            format!(" Summary: {summary} ").bold(),
            "═"
                .repeat(
                    terminal_size::terminal_size()
                        .map(|(w, _)| w.0 as usize)
                        .unwrap_or(80)
                )
                .dimmed()
        )
    }

    pub fn format_command_header(command: &str, node_count: usize) -> String {
        format!(
            "\n{} {} on {} {}:\n{}\n",
            "►".cyan().bold(),
            "Executing".cyan(),
            node_count.to_string().bold(),
            if node_count == 1 { "node" } else { "nodes" },
            format!("  {command}").dimmed()
        )
    }
}

pub fn print_welcome_banner() {
    let banner = r"
╭───────────────────────────────────────╮
│        bssh - Broadcast SSH           │
│     Parallel Command Execution        │
╰───────────────────────────────────────╯
";
    crate::outln!("{}", banner.cyan());
}

#[cfg(test)]
mod tests {
    use super::OutputFormatter;
    use crate::executor::ExecutionResult;
    use crate::node::Node;

    #[test]
    fn the_reason_of_a_failure_is_complete_and_cannot_control_the_terminal() {
        let result = ExecutionResult {
            node: Node::new("host".to_string(), 22, "user".to_string()),
            result: Err(anyhow::anyhow!("\u{1b}]0;title\u{7}").context("no connection")),
            is_main_rank: false,
        };
        let text = OutputFormatter::format_node_output(&result);
        let expected = "no connection: \\u{1b}]0;title\\u{7}";
        assert!(text.contains(expected), "{text}");
    }

    /// The time used to grow with the square of the length, to minutes.
    #[test]
    fn a_long_line_is_wrapped_at_once() {
        let line = "x".repeat(4_000_000);
        let start = std::time::Instant::now();
        let text = OutputFormatter::format_lines(&line, false, 80);
        assert_eq!(text.lines().count(), 4_000_000_usize.div_ceil(76));
        assert_eq!(text.matches('x').count(), line.len());
        assert!(start.elapsed() < std::time::Duration::from_secs(20));
    }

    #[test]
    fn a_character_that_is_too_wide_has_a_line_of_its_own() {
        // Three columns, and the only one with more than two.
        for text in ["\u{17d8}", "\u{17d8}a", "a\u{17d8}"] {
            let (part, _) = OutputFormatter::split_at_width(text, 2);
            assert_eq!(part.chars().count(), 1, "{text}");
        }
    }

    #[test]
    fn output_is_wrapped_also_on_the_narrowest_terminal() {
        for width in 0..=5 {
            let text = OutputFormatter::format_lines("a\u{d55c}b", false, width);
            assert_eq!(text, "  a\n  \u{d55c}\n  b\n", "{width}");
        }
    }
}
