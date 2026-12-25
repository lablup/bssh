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

use super::output_box::OutputBox;
use crate::commands::error_format::format_connection_error;
use crate::executor::ExecutionResult;
use crate::node::Node;
use crate::ssh::client::ArrivedOutput;
use crate::ui::Colorize;
use unicode_width::UnicodeWidthStr;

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
        let mut output = Self::format_node_start(result).into_bytes();
        let printed = match &result.result {
            Ok(command) => Some((&command.output, &command.stderr)),
            Err(error) => error
                .downcast_ref::<ArrivedOutput>()
                .map(|arrived| (&arrived.output, &arrived.stderr)),
        };
        if let Some((stdout, stderr)) = printed {
            for (bytes, is_error) in [(stdout, false), (stderr, true)] {
                if bytes.is_empty() {
                    continue;
                }
                if is_error {
                    output.extend(Self::format_stderr_title(result).into_bytes());
                }
                let mut rows = OutputBox::new(is_error);
                rows.push(bytes, &mut output);
                rows.finish(&mut output);
            }
        }
        output.extend(Self::format_node_end(result).into_bytes());
        // Every part is text already.
        String::from_utf8(output)
            .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
    }

    /// What stands before the output of a host.
    pub(crate) fn format_node_start(result: &ExecutionResult) -> String {
        let status_symbol = if result.is_success() {
            "✓".green().to_string()
        } else if result.is_cancelled() {
            "○".yellow().to_string()
        } else {
            "✗".red().to_string()
        };
        let mut output = format!("\n{} {}\n", status_symbol, result.node.to_string().bold());
        if let Ok(command) = &result.result
            && !command.is_success()
        {
            output.push_str(&format!(
                "{} Exit code: {}\n",
                "⚠".yellow(),
                command.exit_status.to_string().yellow()
            ));
        }
        output
    }

    /// What stands before the standard error of a host.
    pub(crate) fn format_stderr_title(result: &ExecutionResult) -> String {
        let title = match result.is_success() {
            true => "stderr:".yellow(),
            false => "stderr:".red(),
        };
        format!("\n{title}\n")
    }

    /// What stands after the output of a host.
    pub(crate) fn format_node_end(result: &ExecutionResult) -> String {
        let Err(error) = &result.result else {
            return String::new();
        };
        let text = format_connection_error(error);
        if result.is_cancelled() {
            format!("{}\n", text.yellow())
        } else {
            format!("{} Error: {}\n", "✗".red(), text.red())
        }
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
}
