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

use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tokio::fs;

use crate::executor::{ExecutionResult, StdoutClosed};
use crate::ssh::client::CommandResult;
use crate::ui::Colorize;

/// What [`save_outputs`] did.
pub(crate) struct SavedOutputs {
    /// Names the files, for standard output.
    pub(crate) report: String,
    /// Why files are missing.
    pub(crate) errors: Vec<anyhow::Error>,
}

/// What a host without an exit status printed, for which its result has no place.
#[derive(Default)]
pub(crate) struct PartialOutput {
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// Save the output of every host and a summary to files in `output_dir`, and
/// name them on standard output.
///
/// # Errors
/// All files that can be written are written before this fails. A closed
/// standard output is reported as [`StdoutClosed`].
pub async fn save_outputs_to_files(
    results: &[ExecutionResult],
    output_dir: &Path,
    command: &str,
) -> Result<()> {
    let saved = save_outputs(results, &[], output_dir, command).await;
    let written = std::io::stdout().write_all(saved.report.as_bytes());
    if let Some(error) = saved.errors.into_iter().next() {
        return Err(error);
    }
    written.map_err(|error| match error.kind() {
        std::io::ErrorKind::BrokenPipe => StdoutClosed.into(),
        _ => anyhow::Error::new(error).context("Could not write to standard output"),
    })
}

/// [`save_outputs_to_files`] that leaves the report to the caller. `partial` is
/// in the order of the `results` or empty, and only used for those that failed.
pub(crate) async fn save_outputs(
    results: &[ExecutionResult],
    partial: &[PartialOutput],
    output_dir: &Path,
    command: &str,
) -> SavedOutputs {
    // Local time, as in the headers
    let timestamp = jiff::ZonedDateTime::now()
        .strftime("%Y%m%d_%H%M%S")
        .to_string();
    let mut files = Files {
        output_dir,
        command,
        timestamp: &timestamp,
        report: format!(
            "\n{} {} {:?}\n\n",
            "▶".cyan(),
            "Saving outputs to".cyan(),
            output_dir
        ),
        errors: Vec::new(),
    };

    if let Err(error) = fs::create_dir_all(output_dir)
        .await
        .with_context(|| format!("Failed to create output directory: {output_dir:?}"))
    {
        files.errors.push(error);
    } else {
        let nothing = PartialOutput::default();
        for (index, (result, name)) in results.iter().zip(file_names(results)).enumerate() {
            let partial = partial.get(index).unwrap_or(&nothing);
            files.save_host(result, partial, &name).await;
        }
        files.save_summary(results).await;
    }
    SavedOutputs {
        report: files.report,
        errors: files.errors,
    }
}

/// The start of the file names of each host: the host, and if several results
/// are for the same host, also the port and then a number.
fn file_names(results: &[ExecutionResult]) -> Vec<String> {
    let host = |result: &ExecutionResult| result.node.host.replace([':', '/'], "_");
    let mut uses = HashMap::new();
    for result in results {
        *uses.entry(host(result)).or_insert(0) += 1;
    }
    // Names of hosts that need no port go first, so that they are never taken.
    let mut taken: HashSet<String> = uses
        .iter()
        .filter(|(_, count)| **count == 1)
        .map(|(name, _)| name.clone())
        .collect();
    results
        .iter()
        .map(|result| {
            let host = host(result);
            if uses[&host] == 1 {
                return host;
            }
            let base = format!("{host}_{}", result.node.port);
            let mut name = base.clone();
            let mut number = 2;
            while !taken.insert(name.clone()) {
                name = format!("{base}_{number}");
                number += 1;
            }
            name
        })
        .collect()
}

struct Files<'a> {
    output_dir: &'a Path,
    command: &'a str,
    timestamp: &'a str,
    report: String,
    errors: Vec<anyhow::Error>,
}

impl Files<'_> {
    async fn save_host(&mut self, result: &ExecutionResult, partial: &PartialOutput, name: &str) {
        let node = result.node.to_string().bold().to_string();
        let command = result.result.as_ref().ok();
        let (stdout, stderr) = match command {
            Some(command) => (&command.output, &command.stderr),
            None => (&partial.stdout, &partial.stderr),
        };
        let header = self.header(result, command);
        for (kind, bytes, mark) in [
            ("stdout", stdout, "●".green()),
            ("stderr", stderr, "●".yellow()),
        ] {
            if bytes.is_empty() {
                continue;
            }
            let content = [header.as_bytes(), bytes].concat();
            if let Some(path) = self.write(name, kind, &content).await {
                self.report
                    .push_str(&format!("  {mark} Saved {kind} for {node} to {path:?}\n"));
            }
        }

        if let Err(error) = &result.result {
            let content = format!("{header}Error: {error}\n");
            if let Some(path) = self.write(name, "error", content.as_bytes()).await {
                self.report.push_str(&format!(
                    "  {} Saved error for {node} to {path:?}\n",
                    "●".red()
                ));
            }
        } else if stdout.is_empty() && stderr.is_empty() {
            // Without output, a marker file shows that the command ended.
            let content = format!("{header}Command produced no output.\n");
            if self
                .write(name, "empty", content.as_bytes())
                .await
                .is_some()
            {
                self.report.push_str(&format!(
                    "  ✓ Command produced no output for {} (created marker file)\n",
                    result.node
                ));
            }
        }
    }

    async fn save_summary(&mut self, results: &[ExecutionResult]) {
        let mut summary = format!(
            "Command Execution Summary\n{}\n\nCommand: {}\nTimestamp: {}\nTotal Nodes: {}\n\n",
            "=".repeat(60),
            self.command,
            self.timestamp,
            results.len()
        );

        summary.push_str("Node Results:\n");
        summary.push_str("-".repeat(40).as_str());
        summary.push('\n');

        for result in results {
            match &result.result {
                Ok(command) => {
                    let mark = if command.is_success() { "✓" } else { "✗" };
                    summary.push_str(&format!(
                        "  {} - Exit Status: {} {mark}\n",
                        result.node, command.exit_status,
                    ));
                }
                Err(e) => {
                    summary.push_str(&format!("  {} - Error: {}\n", result.node, e));
                }
            }
        }

        let success_count = results.iter().filter(|r| r.is_success()).count();
        let failed_count = results.len() - success_count;

        summary.push_str(&format!(
            "\nSummary: {success_count} successful, {failed_count} failed\n"
        ));

        if let Some(path) = self.write("summary", "txt", summary.as_bytes()).await {
            self.report.push_str(&format!(
                "\n  {} {} {path:?}\n\n",
                "●".blue(),
                "Saved execution summary to".blue()
            ));
        }
    }

    /// Metadata at the start of each file. A host without `command` has no
    /// exit status.
    fn header(&self, result: &ExecutionResult, command: Option<&CommandResult>) -> String {
        let status = command.map_or_else(String::new, |command| {
            format!("# Exit Status: {}\n", command.exit_status)
        });
        format!(
            "# Command: {}\n# Host: {}\n# User: {}\n{status}# Timestamp: {}\n\n",
            self.command, result.node.host, result.node.username, self.timestamp
        )
    }

    /// Write one file and return its path. An error does not keep the other
    /// files from being written.
    async fn write(&mut self, name: &str, kind: &str, content: &[u8]) -> Option<PathBuf> {
        let file_name = format!("{name}_{}.{kind}", self.timestamp);
        let path = self.output_dir.join(file_name);
        match fs::write(&path, content).await {
            Ok(()) => Some(path),
            Err(error) => {
                let context = format!("Failed to write {}", path.display());
                self.errors.push(anyhow::Error::new(error).context(context));
                None
            }
        }
    }
}

#[cfg(test)]
#[path = "output_tests.rs"]
mod tests;
