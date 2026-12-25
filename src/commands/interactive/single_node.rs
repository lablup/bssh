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
use tokio::time::Instant;

use crate::diagnosticln as eprintln;

use super::super::interactive_signal::{interrupt, interrupt_status, interrupted, is_interrupted};
use super::lines::LineReader;
use super::prompt::WAIT_FOR_DIRECTORY;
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

        // When the shell was last asked for its directory.
        let mut asked = Instant::now();
        while session.is_connected && !is_interrupted() {
            if lines.is_before_prompt() {
                // Show what comes soon.
                let output = tokio::select! {
                    () = interrupted() => break,
                    () = lines.ctrl_c() => {
                        // The terminal has shown the key.
                        crate::outln!("");
                        lines.handle_ctrl_c(std::slice::from_ref(&session)).await;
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
                // For the prompt.
                if session.directory.is_awaited() && asked.elapsed() < WAIT_FOR_DIRECTORY {
                    continue;
                }
            }
            let prompt = self.prompt_of([&session]);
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
                    crate::outln!("^C");
                    lines.handle_ctrl_c(std::slice::from_ref(&session)).await;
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
            // Show where a `cd` has led to.
            let command = session.directory.follow(&line);
            let mut sending = std::pin::pin!(session.send(&command));
            while session.is_connected {
                tokio::select! {
                    () = interrupted() => break,
                    () = lines.leave() => interrupt(),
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
            asked = Instant::now();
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
