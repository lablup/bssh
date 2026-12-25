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
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use bytes::Bytes;
use tokio::fs;

use crate::commands::error_format::format_connection_error;
use crate::executor::{ExecutionResult, StdoutClosed};
use crate::node::Node;
use crate::ssh::client::CommandResult;
use crate::ui::Colorize;

/// The longest start of a file name. With a number, the time and the kind, the
/// name stays below the 255 bytes that file systems allow.
const MAX_NAME: usize = 200;

/// The highest number that a file gets because its name is taken. More runs
/// than this do not end within a second.
const MAX_NUMBER: usize = 1000;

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
/// name them on standard output. Existing files are never replaced.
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
        ErrorKind::BrokenPipe => StdoutClosed.into(),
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
    save_outputs_at(&timestamp, results, partial, output_dir, command).await
}

/// [`save_outputs`] with the time for the file names.
async fn save_outputs_at(
    timestamp: &str,
    results: &[ExecutionResult],
    partial: &[PartialOutput],
    output_dir: &Path,
    command: &str,
) -> SavedOutputs {
    let mut files = Files {
        output_dir,
        command,
        timestamp,
        number: 1,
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
        let summary = files.save_summary(results).await;
        let nothing = PartialOutput::default();
        let nodes: Vec<_> = results.iter().map(|result| result.node.clone()).collect();
        let names = local_names(&nodes, &[""]).into_iter().flatten();
        for (index, (result, name)) in results.iter().zip(names).enumerate() {
            let partial = partial.get(index).unwrap_or(&nothing);
            files.save_host(result, partial, &name).await;
        }
        if let Some(path) = summary {
            files.report.push_str(&format!(
                "\n  {} {} {path:?}\n\n",
                "●".blue(),
                "Saved execution summary to".blue()
            ));
        }
    }
    SavedOutputs {
        report: files.report,
        errors: files.errors,
    }
}

/// `text` without what a file name cannot or should not contain, cut to `length`.
fn file_name_of(text: &str, length: usize) -> String {
    let is_unfit = |character: char| matches!(character, ':' | '/') || character.is_control();
    let mut name = text.replace(is_unfit, "_");
    name.truncate(name.floor_char_boundary(length));
    name
}

/// The names of the local files for each of `files` from each of `nodes`, in this
/// order. All of them differ, also for a file system that ignores case.
///
/// A name is `<address>_<file>`. If several nodes have the address, the port
/// follows it, and if they have the same port, the user stands before it.
pub(crate) fn local_names(nodes: &[Node], files: &[&str]) -> Vec<Vec<String>> {
    let (hosts, is_plain): (Vec<_>, Vec<_>) = host_names(nodes).into_iter().unzip();
    number_equal_names(&hosts, &is_plain, files)
}

/// The names of the local directories for a directory from each of `nodes`.
pub(crate) fn local_directories(nodes: &[Node]) -> Vec<String> {
    let names: Vec<_> = nodes
        .iter()
        .map(|node| node.to_string().replace('/', "_"))
        .collect();
    let names = number_equal_names(&names, &vec![true; names.len()], &[""]);
    names.into_iter().flatten().collect()
}

/// The part of a file name that stands for each of `nodes`. It is the same for
/// nodes with the same user, address and port. The second value tells whether it is
/// the address alone.
fn host_names(nodes: &[Node]) -> Vec<(String, bool)> {
    let mut addresses = HashMap::new();
    let mut ports = HashMap::new();
    let key = |node: &Node| file_name_of(&node.host, MAX_NAME).to_lowercase();
    for node in nodes {
        *addresses.entry(key(node)).or_insert(0) += 1;
        *ports.entry((key(node), node.port)).or_insert(0) += 1;
    }
    nodes
        .iter()
        .map(|node| {
            let host = file_name_of(&node.host, MAX_NAME);
            if addresses[&key(node)] == 1 {
                (host, true)
            } else if ports[&(key(node), node.port)] == 1 {
                (format!("{host}_{}", node.port), false)
            } else {
                let user = file_name_of(&node.username, MAX_NAME / 4);
                let host = file_name_of(&host, MAX_NAME - user.len());
                (format!("{user}@{host}_{}", node.port), false)
            }
        })
        .collect()
}

/// Join each of `hosts` with each of `files`. A number follows the host if the
/// name exists already, which hosts where `goes_first` is set decide first.
fn number_equal_names(hosts: &[String], goes_first: &[bool], files: &[&str]) -> Vec<Vec<String>> {
    let join = |host: &str, file: &str| match file {
        "" => host.to_string(),
        _ => format!("{host}_{file}"),
    };
    let mut uses = HashMap::new();
    for host in hosts {
        for file in files {
            *uses.entry(join(host, file).to_lowercase()).or_insert(0) += 1;
        }
    }
    // Names that need no number go first, so that they are never taken.
    let mut taken: HashSet<String> = uses
        .iter()
        .filter(|(_, count)| **count == 1)
        .map(|(name, _)| name.clone())
        .collect();
    let mut name_of = |host: &str, file: &str| {
        let mut name = join(host, file);
        if uses[&name.to_lowercase()] == 1 {
            return name;
        }
        let mut number = 2;
        while !taken.insert(name.to_lowercase()) {
            name = join(&format!("{host}_{number}"), file);
            number += 1;
        }
        name
    };
    let mut names = vec![Vec::new(); hosts.len()];
    for is_first in [true, false] {
        for (index, host) in hosts.iter().enumerate() {
            if goes_first[index] == is_first {
                names[index] = files.iter().map(|file| name_of(host, file)).collect();
            }
        }
    }
    names
}

struct Files<'a> {
    output_dir: &'a Path,
    command: &'a str,
    timestamp: &'a str,
    /// Follows the time in the file names unless it is 1. Another run may have
    /// ended within the same second.
    number: usize,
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
            if let Some((path, _)) = self.write(name, kind, content).await {
                self.report
                    .push_str(&format!("  {mark} Saved {kind} for {node} to {path:?}\n"));
            }
        }

        if let Err(error) = &result.result {
            let content = format!("{header}Error: {}\n", format_connection_error(error));
            if let Some((path, _)) = self.write(name, "error", content.into()).await {
                self.report.push_str(&format!(
                    "  {} Saved error for {node} to {path:?}\n",
                    "●".red()
                ));
            }
        } else if stdout.is_empty() && stderr.is_empty() {
            // Without output, a marker file shows that the command ended.
            let content = format!("{header}Command produced no output.\n");
            if self.write(name, "empty", content.into()).await.is_some() {
                self.report.push_str(&format!(
                    "  ✓ Command produced no output for {} (created marker file)\n",
                    result.node
                ));
            }
        }
    }

    /// Write the summary and return its path. This comes first, because it also
    /// finds a number that no other run uses.
    async fn save_summary(&mut self, results: &[ExecutionResult]) -> Option<PathBuf> {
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
                Err(error) if result.is_cancelled() => {
                    summary.push_str(&format!("  {} - {error}\n", result.node));
                }
                Err(error) => {
                    // Parts of the reason may come from the server, and must
                    // not look like the result of another host.
                    let reason = format_connection_error(error).replace('\n', "\n      ");
                    summary.push_str(&format!("  {} - Error: {reason}\n", result.node));
                }
            }
        }

        let success_count = results.iter().filter(|r| r.is_success()).count();
        let cancelled_count = results.iter().filter(|r| r.is_cancelled()).count();
        let failed_count = results.len() - success_count - cancelled_count;
        let cancelled = match cancelled_count {
            0 => String::new(),
            count => format!(", {count} cancelled"),
        };

        summary.push_str(&format!(
            "\nSummary: {success_count} successful, {failed_count} failed{cancelled}\n"
        ));

        let (path, number) = self.write("summary", "txt", summary.into()).await?;
        self.number = number;
        Some(path)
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

    /// Write one file and return its path and number, which is higher than that
    /// of the run if the name is taken. An error does not keep the other files
    /// from being written.
    async fn write(
        &mut self,
        name: &str,
        kind: &str,
        content: Vec<u8>,
    ) -> Option<(PathBuf, usize)> {
        let content = Bytes::from(content);
        let mut number = self.number;
        loop {
            let time = match number {
                1 => self.timestamp.to_string(),
                _ => format!("{}_{number}", self.timestamp),
            };
            let path = self.output_dir.join(format!("{name}_{time}.{kind}"));
            match write_new(&path, content.clone()).await {
                Ok(()) => return Some((path, number)),
                Err(error) if error.kind() == ErrorKind::AlreadyExists && number < MAX_NUMBER => {
                    number += 1;
                }
                Err(error) => {
                    let context = format!("Failed to write {}", path.display());
                    self.errors.push(anyhow::Error::new(error).context(context));
                    return None;
                }
            }
        }
    }
}

/// Write a file that must not exist yet. This neither replaces a file nor
/// follows a link that somebody else has put there.
pub(crate) async fn write_new(path: &Path, content: Bytes) -> std::io::Result<()> {
    let path = path.to_path_buf();
    let write = move || std::fs::File::create_new(path)?.write_all(&content);
    let task = tokio::task::spawn_blocking(write);
    task.await.map_err(std::io::Error::other)?
}

#[cfg(test)]
#[path = "output_tests.rs"]
mod tests;
