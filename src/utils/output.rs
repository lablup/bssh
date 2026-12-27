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
use std::fs::File;
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use bytes::Bytes;

use crate::commands::error_format::format_connection_error;
use crate::executor::{ExecutionResult, StdoutClosed};
use crate::node::Node;
use crate::ssh::client::{ArrivedOutput, CommandResult};
use crate::ui::Colorize;

use super::descriptors;
use super::open_files::{GrowingFile, OpenFiles};

/// The longest start of a file name. With a number, the time and the kind, the
/// name stays below the 255 bytes that file systems allow.
const MAX_NAME: usize = 200;

/// The highest number that a file gets because its name is taken. More runs
/// than this do not end within a second.
const MAX_NUMBER: usize = 1000;

/// What is saved at the end of a run.
pub(crate) struct SavedOutputs {
    /// Names the files, for standard output.
    pub(crate) report: String,
    /// Why files are missing or incomplete.
    pub(crate) errors: Vec<anyhow::Error>,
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
    let saved = save_outputs_at(&now(), results, output_dir, command).await;
    let written = std::io::stdout().write_all(saved.report.as_bytes());
    if let Some(error) = saved.errors.into_iter().next() {
        return Err(error);
    }
    written.map_err(|error| match error.kind() {
        ErrorKind::BrokenPipe => StdoutClosed.into(),
        _ => anyhow::Error::new(error).context("Could not write to standard output"),
    })
}

/// [`save_outputs_to_files`] with the time for the file names, and without the
/// report on standard output.
async fn save_outputs_at(
    timestamp: &str,
    results: &[ExecutionResult],
    output_dir: &Path,
    command: &str,
) -> SavedOutputs {
    if let Err(error) = tokio::fs::create_dir_all(output_dir)
        .await
        .with_context(|| format!("Failed to create output directory: {output_dir:?}"))
    {
        return SavedOutputs {
            report: report_title(output_dir),
            errors: vec![error],
        };
    }
    let nodes: Vec<_> = results.iter().map(|result| result.node.clone()).collect();
    // One after the other is written.
    let open = OpenFiles::new(1);
    let mut files = OutputFiles::create_at(timestamp, output_dir, command, &nodes, open).await;
    for (host, result) in results.iter().enumerate() {
        let (status, stdout, stderr) = match &result.result {
            Ok(command) => (
                Some(command.exit_status),
                &command.output[..],
                &command.stderr[..],
            ),
            Err(error) => match error.downcast_ref::<ArrivedOutput>() {
                Some(arrived) => (None, &arrived.output[..], &arrived.stderr[..]),
                None => (None, &[][..], &[][..]),
            },
        };
        files
            .add(host, status, stdout.to_vec(), stderr.to_vec())
            .await;
        files.finish_host(host, &result.result).await;
    }
    files.finish(results).await
}

/// Local time, as in the headers.
fn now() -> String {
    jiff::ZonedDateTime::now()
        .strftime("%Y%m%d_%H%M%S")
        .to_string()
}

fn report_title(output_dir: &Path) -> String {
    let title = "Saving outputs to".cyan();
    format!("\n{} {title} {output_dir:?}\n\n", "▶".cyan())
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

/// Stands in the header in place of the exit status until all output is in the
/// file. It is as long as the longest status, so that this can replace it.
const INCOMPLETE: &str = "# Incomplete: end missing\n";

/// The files of a run on several hosts, which get the output while it arrives.
///
/// A file whose host has not ended with an exit status says so in its header, also
/// if this process is killed.
pub(crate) struct OutputFiles {
    output_dir: PathBuf,
    command: String,
    timestamp: String,
    /// Follows the time in the file names unless it is 1. Another run may have
    /// started within the same second.
    number: usize,
    summary: Option<GrowingFile>,
    open: OpenFiles,
    hosts: Vec<HostFiles>,
    errors: Vec<anyhow::Error>,
}

struct HostFiles {
    node: Node,
    /// The start of the file names.
    name: String,
    stdout: Option<Growing>,
    stderr: Option<Growing>,
    /// Names the files of a host that has ended.
    report: String,
    /// Some of its output is in no file.
    has_lost_output: bool,
    has_ended: bool,
}

/// A file to which more may be added.
struct Growing {
    /// `None` after an error, which is reported only once.
    file: Option<GrowingFile>,
    /// The header says that the end is missing.
    is_incomplete: bool,
}

#[derive(Clone, Copy)]
enum Kind {
    Stdout,
    Stderr,
}

impl HostFiles {
    fn slot(&mut self, kind: Kind) -> &mut Option<Growing> {
        match kind {
            Kind::Stdout => &mut self.stdout,
            Kind::Stderr => &mut self.stderr,
        }
    }
}

impl OutputFiles {
    /// Create the summary in `output_dir`, which has to exist. The other files
    /// follow when there is something for them. At most `parallel` nodes are connected
    /// at a time.
    pub(crate) async fn create(
        output_dir: &Path,
        command: &str,
        nodes: &[Node],
        parallel: usize,
    ) -> Self {
        let open = OpenFiles::new(descriptors::beside_connections(parallel));
        Self::create_at(&now(), output_dir, command, nodes, open).await
    }

    async fn create_at(
        timestamp: &str,
        output_dir: &Path,
        command: &str,
        nodes: &[Node],
        open: OpenFiles,
    ) -> Self {
        let names = local_names(nodes, &[""]).into_iter().flatten();
        let hosts = nodes.iter().zip(names).map(|(node, name)| HostFiles {
            node: node.clone(),
            name,
            stdout: None,
            stderr: None,
            report: String::new(),
            has_lost_output: false,
            has_ended: false,
        });
        let mut files = Self {
            output_dir: output_dir.to_path_buf(),
            command: command.to_string(),
            timestamp: timestamp.to_string(),
            number: 1,
            summary: None,
            open,
            hosts: hosts.collect(),
            errors: Vec::new(),
        };
        // This comes first, because it also finds a number that no other run uses.
        let text = format!("{}The run has not ended.\n", files.summary_title());
        if let Some((file, number)) = files.create_file("summary", "txt", text.into()).await {
            files.number = number;
            files.summary = Some(file);
        }
        files
    }

    /// Append what has just arrived from the host at this place of the nodes.
    pub(crate) async fn write(&mut self, host: usize, stdout: Vec<u8>, stderr: Vec<u8>) {
        self.add(host, None, stdout, stderr).await;
    }

    /// [`Self::write`] with the exit status, if it is known already.
    async fn add(&mut self, host: usize, status: Option<u32>, stdout: Vec<u8>, stderr: Vec<u8>) {
        for (kind, bytes) in [(Kind::Stdout, stdout), (Kind::Stderr, stderr)] {
            if bytes.is_empty() {
                continue;
            }
            match self.hosts[host].slot(kind) {
                Some(growing) => {
                    let Some(file) = &mut growing.file else {
                        continue;
                    };
                    if let Err(error) = self.open.append(file, bytes).await {
                        self.errors.push(not_written(&file.path, error));
                        let _ = self.open.close(file).await;
                        growing.file = None;
                    }
                }
                None => {
                    let header = match status {
                        Some(status) => self.final_header(host, &status_line(status)),
                        None => self.header(host, INCOMPLETE),
                    };
                    let content = [header.as_bytes(), &bytes].concat();
                    let name = self.hosts[host].name.clone();
                    let extension = match kind {
                        Kind::Stdout => "stdout",
                        Kind::Stderr => "stderr",
                    };
                    let new = self.create_file(&name, extension, content).await;
                    *self.hosts[host].slot(kind) = Some(Growing {
                        file: new.map(|(file, _)| file),
                        is_incomplete: status.is_none(),
                    });
                }
            }
        }
    }

    /// Whether [`Self::finish_host`] was called for the host.
    pub(crate) fn has_ended(&self, host: usize) -> bool {
        self.hosts[host].has_ended
    }

    /// Complete the files of a host, all output of which was written. Without an
    /// exit status, it stays unknown whether they have everything.
    pub(crate) async fn finish_host(&mut self, host: usize, result: &Result<CommandResult>) {
        let node = self.hosts[host].node.to_string();
        let bold = node.bold().to_string();
        let name = self.hosts[host].name.clone();
        let mut report = String::new();
        let mut has_output = false;
        for (kind, text, mark) in [
            (Kind::Stdout, "stdout", "●".green()),
            (Kind::Stderr, "stderr", "●".yellow()),
        ] {
            let Some(growing) = self.hosts[host].slot(kind).take() else {
                continue;
            };
            has_output = true;
            let Some(file) = growing.file else {
                self.hosts[host].has_lost_output = true;
                continue;
            };
            let status = match result {
                Ok(command) if growing.is_incomplete => Some(command.exit_status),
                _ => None,
            };
            if !self.complete(host, &file, status).await {
                self.hosts[host].has_lost_output = true;
                continue;
            }
            let path = file.path;
            report.push_str(&format!("  {mark} Saved {text} for {bold} to {path:?}\n"));
        }

        if let Err(error) = result {
            let reason = format_connection_error(error);
            let content = format!("{}Error: {reason}\n", self.final_header(host, ""));
            if let Some(path) = self.create_whole(&name, "error", content.into()).await {
                let mark = "●".red();
                report.push_str(&format!("  {mark} Saved error for {bold} to {path:?}\n"));
            }
        } else if let Ok(command) = result
            && !has_output
        {
            // Without output, a marker file shows that the command ended.
            let header = self.final_header(host, &status_line(command.exit_status));
            let content = format!("{header}Command produced no output.\n");
            let new = self.create_whole(&name, "empty", content.into()).await;
            if new.is_some() {
                report.push_str(&format!(
                    "  ✓ Command produced no output for {node} (created marker file)\n"
                ));
            }
        }
        self.hosts[host].report = report;
        self.hosts[host].has_ended = true;
    }

    /// Close a file of a host, whose header gets the exit status if there is one.
    /// Returns whether everything was written.
    async fn complete(&mut self, host: usize, file: &GrowingFile, status: Option<u32>) -> bool {
        let start = |header: String| move |file: &File| file.write_all_at(header.as_bytes(), 0);
        let mut result = Ok(());
        if let Some(status) = status {
            let header = self.header(host, &status_line(status));
            result = self.open.change(file, start(header)).await;
        }
        if result.is_ok() {
            result = self.open.close(file).await;
        }
        let Err(error) = result else {
            return true;
        };
        if status.is_some() {
            // The exit status stands for a complete file.
            let header = self.header(host, INCOMPLETE);
            let _ = self.open.change(file, start(header)).await;
        }
        let _ = self.open.close(file).await;
        self.errors.push(not_written(&file.path, error));
        false
    }

    /// The errors since the last call.
    pub(crate) fn take_errors(&mut self) -> Vec<anyhow::Error> {
        std::mem::take(&mut self.errors)
    }

    /// Complete the summary with the results, which are in the order of the nodes.
    pub(crate) async fn finish(mut self, results: &[ExecutionResult]) -> SavedOutputs {
        let mut report = report_title(&self.output_dir);
        report.extend(self.hosts.iter().map(|host| host.report.as_str()));
        if let Some(file) = self.summary.take() {
            let text = self.summary_of(results);
            let write = move |file: &File| {
                file.write_all_at(text.as_bytes(), 0)?;
                file.set_len(text.len() as u64)
            };
            let mut result = self.open.change(&file, write).await;
            if result.is_ok() {
                result = self.open.close(&file).await;
            }
            let path = file.path;
            match result {
                Ok(()) => report.push_str(&format!(
                    "\n  {} {} {path:?}\n\n",
                    "●".blue(),
                    "Saved execution summary to".blue()
                )),
                Err(error) => self.errors.push(not_written(&path, error)),
            }
        }
        SavedOutputs {
            report,
            errors: self.errors,
        }
    }

    fn summary_title(&self) -> String {
        format!(
            "Command Execution Summary\n{}\n\nCommand: {}\nTimestamp: {}\nTotal Nodes: {}\n\n",
            "=".repeat(60),
            self.command,
            self.timestamp,
            self.hosts.len()
        )
    }

    /// `results` are in the order of the hosts.
    fn summary_of(&self, results: &[ExecutionResult]) -> String {
        let mut summary = self.summary_title();
        summary.push_str("Node Results:\n");
        summary.push_str("-".repeat(40).as_str());
        summary.push('\n');

        for (result, host) in results.iter().zip(&self.hosts) {
            match &result.result {
                Ok(command) => {
                    let mark = if command.is_success() { "✓" } else { "✗" };
                    let note = if host.has_lost_output {
                        " (not all output could be saved)"
                    } else {
                        ""
                    };
                    summary.push_str(&format!(
                        "  {} - Exit Status: {} {mark}{note}\n",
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
        summary
    }

    /// A header that another one can replace, because all of them have the same
    /// length. Blanks after the time make up for the length of the status.
    fn header(&self, host: usize, status: &str) -> String {
        let padding = INCOMPLETE.len().saturating_sub(status.len());
        self.header_with(host, status, padding)
    }

    /// Metadata at the start of each file. `status` is a line or empty.
    fn final_header(&self, host: usize, status: &str) -> String {
        self.header_with(host, status, 0)
    }

    fn header_with(&self, host: usize, status: &str, padding: usize) -> String {
        let node = &self.hosts[host].node;
        format!(
            "# Command: {}\n# Host: {}\n# User: {}\n{status}# Timestamp: {}{}\n\n",
            self.command,
            node.host,
            node.username,
            self.timestamp,
            " ".repeat(padding)
        )
    }

    /// [`Self::create_file`] with everything that the file gets. Returns its path.
    async fn create_whole(
        &mut self,
        name: &str,
        extension: &str,
        content: Vec<u8>,
    ) -> Option<PathBuf> {
        let (file, _) = self.create_file(name, extension, content).await?;
        if let Err(error) = self.open.close(&file).await {
            self.errors.push(not_written(&file.path, error));
            return None;
        }
        Some(file.path)
    }

    /// Create a file with `content`, and return it and its number, which is higher
    /// than that of the run if the name is taken. An error does not keep the other
    /// files from being written.
    async fn create_file(
        &mut self,
        name: &str,
        extension: &str,
        content: Vec<u8>,
    ) -> Option<(GrowingFile, usize)> {
        let content = Bytes::from(content);
        let mut number = self.number;
        loop {
            let time = match number {
                1 => self.timestamp.clone(),
                _ => format!("{}_{number}", self.timestamp),
            };
            let path = self.output_dir.join(format!("{name}_{time}.{extension}"));
            match self.open.create(path.clone(), content.clone()).await {
                Ok(file) => return Some((file, number)),
                Err(error) if error.kind() == ErrorKind::AlreadyExists && number < MAX_NUMBER => {
                    number += 1;
                }
                Err(error) => {
                    self.errors.push(not_written(&path, error));
                    return None;
                }
            }
        }
    }
}

fn status_line(status: u32) -> String {
    format!("# Exit Status: {status}\n")
}

fn not_written(path: &Path, error: std::io::Error) -> anyhow::Error {
    anyhow::Error::new(error).context(format!("Failed to write {}", path.display()))
}

#[cfg(test)]
#[path = "output_tests.rs"]
mod tests;
