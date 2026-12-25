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

//! Result types for parallel execution operations.

use crate::ui::Colorize;
use anyhow::Result;
use std::io::Write as _;
use std::path::PathBuf;

use crate::commands::error_format::format_connection_error;
use crate::node::Node;
use crate::ssh::client::CommandResult;
use crate::ssh::{TIMED_OUT_STATUS, TimedOut};
use crate::ui::OutputFormatter;

use super::fail_fast::Cancelled;

/// Result of executing a command on a single node.
#[derive(Debug)]
pub struct ExecutionResult {
    pub node: Node,
    pub result: Result<CommandResult>,
    /// Whether this node is identified as the main rank.
    ///
    /// The main rank (rank 0) is typically the coordinator in distributed computing.
    /// Its exit code is used as the final exit code in MainRank strategy.
    pub is_main_rank: bool,
}

impl ExecutionResult {
    pub fn is_success(&self) -> bool {
        matches!(&self.result, Ok(cmd_result) if cmd_result.is_success())
    }

    /// Whether the host was not started, or its command ended early, because
    /// another host had failed.
    pub fn is_cancelled(&self) -> bool {
        self.result.as_ref().is_err_and(Cancelled::is_cause_of)
    }

    /// Get the exit code for this result.
    ///
    /// Returns the actual exit code from the command, 124 if the time limit ended
    /// it, or 1 if there was a connection error.
    ///
    /// Note: Exit codes are clamped to valid i32 range. On Unix systems, exit codes
    /// are typically 0-255, but we handle larger values defensively.
    pub fn get_exit_code(&self) -> i32 {
        match &self.result {
            Ok(cmd_result) => {
                // Safely convert u32 to i32, clamping to i32::MAX if needed
                // In practice, exit codes should be 0-255 on Unix systems
                if cmd_result.exit_status > i32::MAX as u32 {
                    tracing::warn!(
                        "Exit status {} exceeds i32::MAX, clamping to {}",
                        cmd_result.exit_status,
                        i32::MAX
                    );
                    i32::MAX
                } else {
                    cmd_result.exit_status as i32
                }
            }
            Err(error) if TimedOut::is_cause_of(error) => TIMED_OUT_STATUS.into(),
            Err(_) => 1, // Connection/execution error treated as exit code 1
        }
    }

    /// Print the output of the host. A closed or failing standard output is
    /// ignored, because this has no result to report it with.
    pub fn print_output(&self, verbose: bool) {
        let output = OutputFormatter::format_node_output(self, verbose);
        let _ = std::io::stdout().write_all(output.as_bytes());
    }
}

/// Result of uploading a file to a single node.
#[derive(Debug)]
pub struct UploadResult {
    pub node: Node,
    pub result: Result<()>,
}

impl UploadResult {
    pub fn is_success(&self) -> bool {
        self.result.is_ok()
    }

    pub fn print_summary(&self) {
        match &self.result {
            Ok(()) => {
                crate::outln!(
                    "{} {}: {}",
                    "●".green(),
                    self.node.to_string().bold(),
                    "File uploaded successfully".green()
                );
            }
            Err(e) => {
                crate::outln!(
                    "{} {}: {}",
                    "●".red(),
                    self.node.to_string().bold(),
                    "Failed to upload file".red()
                );
                // Show full error chain
                let error_chain = format_connection_error(e);
                for line in error_chain.lines() {
                    crate::outln!("    {}", line.dimmed());
                }
            }
        }
    }
}

/// Result of downloading a file from a single node.
#[derive(Debug)]
pub struct DownloadResult {
    pub node: Node,
    pub result: Result<PathBuf>,
}

impl DownloadResult {
    pub fn is_success(&self) -> bool {
        self.result.is_ok()
    }

    pub fn print_summary(&self) {
        match &self.result {
            Ok(path) => {
                crate::outln!(
                    "{} {}: {} {:?}",
                    "●".green(),
                    self.node.to_string().bold(),
                    "File downloaded to".green(),
                    path
                );
            }
            Err(e) => {
                crate::outln!(
                    "{} {}: {}",
                    "●".red(),
                    self.node.to_string().bold(),
                    "Failed to download file".red()
                );
                // Show full error chain
                let error_chain = format_connection_error(e);
                for line in error_chain.lines() {
                    crate::outln!("    {}", line.dimmed());
                }
            }
        }
    }
}
