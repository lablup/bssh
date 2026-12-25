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

//! Multi-node multiplexed interactive session handling

use crate::ui::Colorize;
use anyhow::Result;
use rustyline::error::ReadlineError;
use tokio::time::{Duration, Instant};

use crate::diagnosticln as eprintln;

use super::super::interactive_signal::{interrupt, interrupt_status, interrupted, is_interrupted};
use super::lines::{LineReader, Screen};
use super::prompt::WAIT_FOR_DIRECTORY;
use super::types::{InteractiveCommand, NODES_TO_SHOW_IN_COMPACT, NodeSession, SSH_FAILURE};
use crate::executor::rank_detector::RankDetector;

impl InteractiveCommand {
    /// Run interactive mode with multiple nodes (multiplex)
    ///
    /// `is_complete` says whether all nodes of the run are connected.
    pub(super) async fn run_multiplex_mode(
        &self,
        mut sessions: Vec<NodeSession>,
        is_complete: bool,
    ) -> Result<(usize, i32)> {
        let mut commands_executed = 0;
        let mut status = None;

        let mut lines = LineReader::start(self.expand_path(&self.history_file)?)?;
        let screen = lines.screen();

        crate::outln!(
            "Interactive multiplex mode started. Commands will be sent to all {} nodes.",
            sessions.len()
        );
        crate::outln!("Type 'exit' or press Ctrl+D to quit. Type '!help' for special commands.");
        crate::outln!("");

        let has_custom_prompt = !self.prompt_format.is_empty();
        let shows_directory = self.shows_directory();
        if shows_directory
            && self
                .await_directories(&mut sessions, &mut lines, &screen)
                .await
        {
            // The terminal has shown the key.
            crate::outln!("");
            lines.handle_ctrl_c(&sessions).await;
        }

        // Main interactive loop
        loop {
            // Check for interrupt signal
            if is_interrupted() {
                crate::outln!("\nInterrupted by user. Exiting...");
                status = Some(interrupt_status());
                break;
            }
            // Build prompt with node status
            let active_count = sessions
                .iter()
                .filter(|s| s.is_active && s.is_connected)
                .count();
            let total_connected = sessions.iter().filter(|s| s.is_connected).count();
            let total_nodes = sessions.len();

            // Use compact display for many nodes (threshold: 10)
            const MAX_INDIVIDUAL_DISPLAY: usize = 10;

            let prompt = if has_custom_prompt {
                let is_active = |session: &&NodeSession| session.is_active && session.is_connected;
                self.prompt_of(sessions.iter().filter(is_active))
            } else if total_nodes > MAX_INDIVIDUAL_DISPLAY {
                // Compact display for many nodes
                if active_count == total_connected {
                    // All active
                    format!("[All {total_connected}/{total_nodes}] bssh> ")
                } else if active_count == 0 {
                    // None active
                    format!("[None 0/{total_connected}] bssh> ")
                } else {
                    // Some active - show which nodes are active (first few)
                    let active_nodes: Vec<usize> = sessions
                        .iter()
                        .enumerate()
                        .filter(|(_, s)| s.is_active && s.is_connected)
                        .map(|(i, _)| i + 1)
                        .collect();

                    let display = if active_nodes.len() <= 5 {
                        // Show all active node numbers if 5 or fewer
                        let node_list = active_nodes
                            .iter()
                            .map(std::string::ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",");
                        format!("[Nodes {node_list}]")
                    } else {
                        // Show first 3 and count
                        let first_three = active_nodes
                            .iter()
                            .take(NODES_TO_SHOW_IN_COMPACT)
                            .map(std::string::ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",");
                        format!(
                            "[Nodes {first_three}... +{}]",
                            active_nodes.len() - NODES_TO_SHOW_IN_COMPACT
                        )
                    };

                    format!("{display} ({active_count}/{total_connected}) bssh> ")
                }
            } else if active_count == total_connected {
                // All nodes active - show simple status for small number of nodes
                let mut status = String::from("[");
                for (i, session) in sessions.iter().enumerate() {
                    if i > 0 {
                        status.push(' ');
                    }
                    if session.is_connected {
                        status.push_str(&"●".green().to_string());
                    } else {
                        status.push_str(&"○".red().to_string());
                    }
                }
                status.push_str("] bssh> ");
                status
            } else {
                // Some nodes inactive - show which are active for small number of nodes
                let mut status = String::from("[");
                for (i, session) in sessions.iter().enumerate() {
                    if i > 0 {
                        status.push(' ');
                    }
                    if !session.is_connected {
                        status.push_str(&"○".red().to_string());
                    } else if session.is_active {
                        status.push_str(&format!("{}", (i + 1).to_string().green()));
                    } else {
                        status.push_str(&"·".yellow().to_string());
                    }
                }
                status.push_str(&format!("] ({active_count}/{total_connected}) bssh> "));
                status
            };

            let line = tokio::select! {
                () = interrupted() => continue,
                () = self.show_all(&mut sessions, &screen) => break,
                line = lines.next(&prompt) => line,
            };
            match line {
                Ok(line) => {
                    if line.trim() == "exit" {
                        break;
                    }

                    // Check for broadcast command specifically
                    let broadcast_prefix = self.broadcast_prefix();
                    let special_prefix = self.special_prefix();
                    // The special command stays next to a prefix of the user, and
                    // never goes to a shell.
                    let special_command = format!("{special_prefix}broadcast ");
                    let broadcast = [broadcast_prefix, &special_command]
                        .iter()
                        .find_map(|prefix| line.trim().strip_prefix(prefix));
                    let is_broadcast = broadcast.is_some();
                    let command_to_execute = broadcast.unwrap_or(&line).to_string();

                    // Check for special commands first (non-broadcast)
                    if !is_broadcast
                        && line.trim().starts_with(special_prefix)
                        && self.handle_special_command(
                            line.trim(),
                            &mut sessions,
                            special_prefix,
                        )?
                    {
                        continue; // Command was handled, continue to next iteration
                    }

                    // Skip if broadcast command is empty
                    if is_broadcast && command_to_execute.trim().is_empty() {
                        crate::outln!("Usage: {broadcast_prefix}<command>");
                        continue;
                    }

                    lines.remember(&line);

                    // Save current active states if broadcasting
                    let saved_states: Vec<bool> = if is_broadcast {
                        crate::outln!("Broadcasting command to all connected nodes...");
                        sessions.iter().map(|s| s.is_active).collect()
                    } else {
                        vec![]
                    };

                    // Temporarily activate all nodes for broadcast
                    if is_broadcast {
                        for session in &mut sessions {
                            if session.is_connected {
                                session.is_active = true;
                            }
                        }
                    }

                    // Send command to active nodes
                    let mut has_active_node = false;
                    let mut command_sent = false;
                    for session in &mut sessions {
                        if session.is_connected && session.is_active {
                            has_active_node = true;
                            let command = session.directory.follow(&command_to_execute);
                            let mut sending = std::pin::pin!(session.send(&command));
                            let mut sent = Ok(());
                            while session.is_connected {
                                tokio::select! {
                                    () = interrupted() => break,
                                    () = lines.leave() => interrupt(),
                                    result = &mut sending => {
                                        sent = result;
                                        break;
                                    }
                                    output = session.read_output() => {
                                        if let Some(output) = output? {
                                            self.show(session, &output, &screen);
                                        }
                                    }
                                }
                            }
                            if let Err(e) = sent {
                                // The end of its output tells how the shell ended.
                                eprintln!(
                                    "Failed to send command to {}: {}",
                                    session.node.to_string().red_stderr(),
                                    e
                                );
                            } else {
                                command_sent = true;
                            }
                        }
                    }

                    // Restore previous active states after broadcast
                    if is_broadcast && !saved_states.is_empty() {
                        for (session, was_active) in sessions.iter_mut().zip(saved_states.iter()) {
                            session.is_active = *was_active;
                        }
                    }

                    if command_sent {
                        commands_executed += 1;
                    } else if !has_active_node
                        && sessions.iter().any(|session| session.is_connected)
                    {
                        eprintln!(
                            "No active nodes to send command to. Use !list to see nodes or !all to activate all."
                        );
                        continue;
                    }

                    if !lines.is_at_terminal() {
                        continue;
                    }
                    let mut has_pressed_key = shows_directory
                        && self
                            .await_directories(&mut sessions, &mut lines, &screen)
                            .await;
                    // Show what comes soon, before the next prompt.
                    let output_timeout = tokio::time::sleep(Duration::from_millis(500));
                    tokio::pin!(output_timeout);
                    // The timer alone may not be noticed while output comes without
                    // a pause.
                    let deadline = output_timeout.deadline();
                    while !has_pressed_key && Instant::now() < deadline {
                        let mut has_output = false;
                        let read = async {
                            for session in &mut sessions {
                                if session.is_connected
                                    && session.is_active
                                    && let Ok(Some(output)) = session.read_output().await
                                {
                                    has_output = true;
                                    self.show(session, &output, &screen);
                                }
                            }
                        };
                        tokio::select! {
                            () = &mut output_timeout => break,
                            () = lines.ctrl_c() => has_pressed_key = true,
                            () = read => {}
                        }
                        if !has_output {
                            break;
                        }
                    }
                    for session in &mut sessions {
                        self.show_incomplete_line(session, &screen);
                    }
                    if has_pressed_key {
                        // The terminal has shown the key.
                        crate::outln!("");
                        lines.handle_ctrl_c(&sessions).await;
                    }
                }
                Err(ReadlineError::Interrupted) => {
                    crate::outln!("^C");
                    lines.handle_ctrl_c(&sessions).await;
                }
                Err(ReadlineError::Eof) => {
                    crate::outln!("^D");
                    break;
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    status = Some(1);
                    break;
                }
            }

            // Check if all nodes are disconnected
            if sessions.iter().all(|s| !s.is_connected) {
                break;
            }
        }

        let failure = status;
        let mut status = status.unwrap_or_else(|| {
            if sessions.iter().any(NodeSession::is_usable) {
                // The user has left, and has seen how each command ended.
                0
            } else {
                status_of_main_rank(&sessions)
            }
        });
        let is_at_terminal = lines.is_at_terminal();
        lines.finish();
        if sessions.iter().all(|session| !session.is_connected) {
            eprintln!("All nodes disconnected. Exiting.");
        }
        if !is_at_terminal && !is_interrupted() {
            // Nobody has seen yet how the last commands end.
            for session in &sessions {
                session.end_input().await;
            }
            tokio::select! {
                () = interrupted() => status = interrupt_status(),
                () = self.show_all(&mut sessions, &screen) => {
                    status = failure.unwrap_or_else(|| status_of_main_rank(&sessions));
                    let has_all = is_complete && sessions.iter().all(NodeSession::has_status);
                    if status == 0 && !has_all {
                        status = SSH_FAILURE;
                    }
                }
            }
        }
        Ok((commands_executed, status))
    }

    /// Show what the shells print, until each has told its directory. One that is
    /// busy keeps the last known one. Returns whether Ctrl+C was pressed, which ends
    /// this at once.
    async fn await_directories(
        &self,
        sessions: &mut [NodeSession],
        lines: &mut LineReader,
        screen: &Screen,
    ) -> bool {
        let shells = sessions.iter_mut().map(|session| async move {
            while session.is_connected && session.directory.is_awaited() {
                if let Ok(Some(output)) = session.read_output().await {
                    self.show(session, &output, screen);
                }
                // The time limit must be noticed while a shell prints without a pause.
                tokio::task::yield_now().await;
            }
        });
        tokio::select! {
            () = interrupted() => false,
            () = lines.ctrl_c() => true,
            _ = tokio::time::timeout(WAIT_FOR_DIRECTORY, futures::future::join_all(shells)) => false,
        }
    }

    /// Show what the shells print, until all of them have ended.
    async fn show_all(&self, sessions: &mut [NodeSession], screen: &Screen) {
        let shells = sessions.iter_mut().map(|session| async move {
            while session.is_connected {
                screen.has_room().await;
                match session.read_output().await {
                    Ok(Some(output)) => self.show(session, &output, screen),
                    _ if session.is_connected => {
                        let mut due = Vec::new();
                        session.lines.print_due(Instant::now(), &mut due);
                        self.print_lines(session, &due, screen);
                    }
                    _ => self.show_incomplete_line(session, screen),
                }
                // Shells that print without a pause must not keep the input waiting.
                tokio::task::yield_now().await;
            }
        });
        futures::future::join_all(shells).await;
    }

    /// Show the lines that `output` of this node completes.
    fn show(&self, session: &mut NodeSession, output: &[u8], screen: &Screen) {
        let mut lines = Vec::new();
        session.lines.push(output, Instant::now(), &mut lines);
        self.print_lines(session, &lines, screen);
    }

    /// Show the start of a line whose end did not come.
    fn show_incomplete_line(&self, session: &mut NodeSession, screen: &Screen) {
        let mut line = Vec::new();
        session.lines.finish(&mut line);
        self.print_lines(session, &line, screen);
    }

    /// Print whole lines with the name of the node, and optionally with the time.
    fn print_lines(&self, session: &NodeSession, lines: &[u8], screen: &Screen) {
        let label = session.node.label_with_user();
        let label = label.styled(self.color_of(&session.node));
        let prefix = if self.interactive_config.show_timestamps == Some(true) {
            let timestamp = jiff::ZonedDateTime::now().strftime("%H:%M:%S");
            format!("[{} {label}]", timestamp.to_string().dimmed())
        } else {
            format!("[{label}]")
        };
        let mut text = String::new();
        for line in String::from_utf8_lossy(lines).lines() {
            text += &format!("{prefix} {line}\n");
        }
        if !text.is_empty() {
            screen.print(text.as_bytes());
        }
    }
}

/// All shells have ended, so the main rank decides, as for commands.
fn status_of_main_rank(sessions: &[NodeSession]) -> i32 {
    let nodes: Vec<_> = sessions
        .iter()
        .map(|session| session.node.clone())
        .collect();
    RankDetector::identify_main_rank(&nodes).map_or(SSH_FAILURE, |main| sessions[main].status())
}
