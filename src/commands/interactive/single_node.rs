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

//! Single node interactive session handling

use anyhow::Result;
use rustyline::error::ReadlineError;

use crate::diagnosticln as eprintln;

use super::super::interactive_signal::{interrupt_status, interrupted, is_interrupted};
use super::lines::LineReader;
use super::types::{InteractiveCommand, NodeSession};

impl InteractiveCommand {
    /// Run interactive mode with a single node
    pub(super) async fn run_single_node_mode(
        &self,
        mut session: NodeSession,
    ) -> Result<(usize, i32)> {
        let mut commands_executed = 0;
        let mut lines = LineReader::start(self.expand_path(&self.history_file)?)?;
        let screen = lines.screen();

        crate::outln!("Interactive session started. Type 'exit' or press Ctrl+D to quit.");
        crate::outln!("");

        while session.is_connected && !is_interrupted() {
            if lines.is_before_prompt() {
                // Show what comes soon.
                let output = tokio::select! {
                    () = interrupted() => break,
                    () = lines.ctrl_c() => {
                        session.interrupt().await;
                        // The terminal has shown the key.
                        crate::outln!("");
                        continue;
                    }
                    output = session.read_output() => output?,
                };
                if let Some(output) = output {
                    screen.print(&output);
                    continue;
                }
                if !session.is_connected {
                    break;
                }
            }
            let prompt = self.format_prompt(&session.node, &session.working_dir);
            let line = tokio::select! {
                () = interrupted() => break,
                output = async {
                    screen.has_room().await;
                    session.read_output().await
                } => {
                    if let Some(output) = output? {
                        screen.print(&output);
                    }
                    continue;
                }
                line = lines.next(&prompt) => line,
            };
            let line = match line {
                Ok(line) => line,
                Err(ReadlineError::Interrupted) => {
                    // As with several hosts.
                    session.interrupt().await;
                    crate::outln!("^C");
                    continue;
                }
                Err(ReadlineError::Eof) => {
                    crate::outln!("^D");
                    break;
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    break;
                }
            };
            let is_exit = line.trim() == "exit";
            let command = if line.trim().starts_with("cd ") {
                // Show where that has led to.
                format!("{line}\npwd")
            } else {
                line.clone()
            };
            let mut sending = std::pin::pin!(session.send(&command));
            while session.is_connected {
                tokio::select! {
                    () = interrupted() => break,
                    () = lines.ctrl_c() => {
                        session.interrupt().await;
                        crate::outln!("");
                    }
                    sent = &mut sending => {
                        if let Err(error) = sent {
                            // The shell has ended, which its output tells.
                            tracing::debug!("Cannot send to {}: {error:#}", session.node);
                        }
                        break;
                    }
                    output = session.read_output() => if let Some(output) = output? {
                        screen.print(&output);
                    }
                }
            }
            if is_exit {
                break;
            }
            lines.remember(&line);
            commands_executed += 1;
        }

        lines.finish();

        // As with `ssh`, the shell may take its time to end.
        session.end_input().await;
        while session.is_connected && !is_interrupted() {
            tokio::select! {
                () = interrupted() => {}
                output = session.read_output() => if let Some(output) = output? {
                    screen.print(&output);
                }
            }
        }
        let status = if session.is_connected {
            crate::outln!("\nInterrupted by user. Exiting...");
            let _ = session.channel.close().await;
            interrupt_status()
        } else {
            session.status()
        };
        if session.has_lost_connection() {
            eprintln!("Connection lost.");
        }

        Ok((commands_executed, status))
    }
}
