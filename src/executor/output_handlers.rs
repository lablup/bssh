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

//! What each output mode does with the output of the hosts while they run.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::task::{AbortHandle, JoinError, JoinHandle};
use tokio::time::Instant;

use crate::commands::error_format::format_connection_error;
use crate::commands::exec::shown_command;
use crate::node::Node;
use crate::ssh::TimedOut;
use crate::ssh::client::CommandResult;
use crate::ui::tui::{self, TuiExitReason};
use crate::utils::open_files::blocking;
use crate::utils::output::OutputFiles;

use super::ctrl_c::{CtrlC, Jobs};
use super::fail_fast::{Cancelled, FailFast};
use super::line_buffer::LineBuffer;
use super::output_mode::{LineStyle, pdsh_name};
use super::output_writer::{MAX_PIECE, OutputWriter};
use super::parallel::ParallelExecutor;
use super::result_types::ExecutionResult;
use super::stream_manager::{MultiNodeStreamManager, NodeStream};

/// How often streaming and file mode look whether hosts are done or a part of a
/// line is due.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The pause after output arrives, in which more may follow. Many small chunks
/// would otherwise cause a look and a write each.
const GATHER_INTERVAL: Duration = Duration::from_millis(1);

/// What the task of a host returns, with the exit status of its command.
pub(super) type HostTask = JoinHandle<(Node, Result<u32>)>;

/// Ends the tasks of all hosts when dropped, however the operation ends.
pub(super) struct AbortOnDrop(Vec<AbortHandle>);

impl AbortOnDrop {
    pub(super) fn new<T>(tasks: &[JoinHandle<T>]) -> Self {
        Self(tasks.iter().map(JoinHandle::abort_handle).collect())
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// The result of a host in every mode. Only a host without an exit status, such
/// as one that could not be reached, has an error, and its output stays in the
/// buffers of `stream`. Otherwise it is moved, because it can be large.
fn host_result(
    stream: &mut NodeStream,
    task: Result<(Node, Result<u32>), JoinError>,
) -> Result<CommandResult> {
    let (_, exit_status) =
        task.map_err(|error| anyhow::anyhow!("Task execution failed: {error}"))?;
    let exit_status = exit_status?;
    Ok(CommandResult {
        host: stream.node.host.clone(),
        output: stream.take_stdout(),
        stderr: stream.take_stderr(),
        exit_status,
    })
}

/// Why the result of a host is not a success.
struct Failure {
    node: Node,
    reason: Reason,
}

enum Reason {
    ExitStatus(u32),
    Cancelled(String),
    TimedOut(String),
    Error(String),
}

impl Failure {
    fn of(stream: &NodeStream, result: &Result<CommandResult>) -> Option<Self> {
        let reason = match result {
            Ok(command) if command.is_success() => return None,
            Ok(command) => Reason::ExitStatus(command.exit_status),
            Err(error) => {
                let text = format_connection_error(error);
                if Cancelled::is_cause_of(error) {
                    Reason::Cancelled(text)
                } else if TimedOut::is_cause_of(error) {
                    Reason::TimedOut(text)
                } else {
                    Reason::Error(text)
                }
            }
        };
        Some(Self {
            node: stream.node.clone(),
            reason,
        })
    }

    /// The message about it, if the mode has one.
    fn message(self, style: LineStyle) -> Option<String> {
        let Self { node, reason } = self;
        let host = style.name(&node);
        if let LineStyle::Pdsh { .. } = style {
            let text = match reason {
                Reason::ExitStatus(status) => format!("ssh exited with exit code {status}"),
                Reason::TimedOut(_) => "command timeout".to_string(),
                Reason::Cancelled(text) | Reason::Error(text) => text,
            };
            let start = format!("{}: {host}: ", pdsh_name());
            let lines: Vec<_> = text.lines().map(|line| format!("{start}{line}")).collect();
            return Some(lines.join("\n"));
        }
        match reason {
            Reason::ExitStatus(_) => None,
            // As ssh does for its only host.
            Reason::Cancelled(text) | Reason::TimedOut(text) | Reason::Error(text)
                if style == LineStyle::Raw =>
            {
                Some(text)
            }
            Reason::Cancelled(text) => Some(format!("{host}: {text}")),
            Reason::TimedOut(text) | Reason::Error(text) => {
                Some(format!("Command failed for {host}: {text}"))
            }
        }
    }
}

/// The tasks of the hosts, in the order of the streams, and their results.
struct Hosts {
    tasks: Vec<HostTask>,
    results: Vec<Option<Result<CommandResult>>>,
}

impl Hosts {
    fn new(tasks: Vec<HostTask>) -> Self {
        let results = tasks.iter().map(|_| None).collect();
        Self { tasks, results }
    }

    /// Take the results of the hosts that are done and whose output was taken
    /// from the channel. Returns why hosts failed.
    async fn take_finished(&mut self, manager: &mut MultiNodeStreamManager) -> Vec<Failure> {
        let mut failures = Vec::new();
        let hosts = self.tasks.iter_mut().zip(&mut self.results);
        for (stream, (task, slot)) in manager.streams_mut().iter_mut().zip(hosts) {
            if slot.is_some() || !stream.is_closed() || !task.is_finished() {
                continue;
            }
            let result = host_result(stream, task.await);
            failures.extend(Failure::of(stream, &result));
            *slot = Some(result);
        }
        failures
    }

    fn are_done(&self) -> bool {
        self.results.iter().all(Option::is_some)
    }

    fn into_results(self, manager: &MultiNodeStreamManager) -> Vec<ExecutionResult> {
        let results = self.results.into_iter().flatten();
        execution_results(manager, results)
    }
}

fn execution_results(
    manager: &MultiNodeStreamManager,
    results: impl Iterator<Item = Result<CommandResult>>,
) -> Vec<ExecutionResult> {
    let streams = manager.streams().iter();
    streams
        .zip(results)
        .map(|(stream, result)| ExecutionResult {
            node: stream.node.clone(),
            result,
            is_main_rank: false, // Set by collect_results
        })
        .collect()
}

/// The pause between two looks at the output, during which Ctrl+C is handled.
/// It is as short as possible if the last look did not take all output.
async fn wait_for_output(manager: &mut MultiNodeStreamManager, jobs: &Jobs, ctrl_c: &mut CtrlC) {
    if manager.has_more() {
        ctrl_c.wait_for(tokio::task::yield_now(), jobs).await;
        return;
    }
    let arrival = async {
        manager.arrival().await;
        tokio::time::sleep(GATHER_INTERVAL).await;
    };
    // Nothing is lost at the time limit, since what arrived is kept.
    let pause = tokio::time::timeout(POLL_INTERVAL, arrival);
    let _ = ctrl_c.wait_for(pause, jobs).await;
}

/// Shows only once why the other hosts are cancelled.
#[derive(Default)]
struct StopMessage {
    is_taken: bool,
}

impl StopMessage {
    fn take(&mut self, fail_fast: &FailFast, style: LineStyle) -> Option<String> {
        if self.is_taken {
            return None;
        }
        let message = fail_fast.known_message(style)?;
        self.is_taken = true;
        Some(message)
    }
}

/// Assembles the lines of one host.
struct HostLines {
    stdout: LineBuffer,
    stderr: LineBuffer,
}

impl HostLines {
    fn new(prefix: String) -> Self {
        let now = Instant::now();
        Self {
            stdout: LineBuffer::new(prefix.clone(), now),
            stderr: LineBuffer::new(prefix, now),
        }
    }
}

#[derive(Clone, Copy)]
enum Target {
    Stdout,
    Stderr,
}

async fn write(output: &OutputWriter, target: Target, bytes: Vec<u8>) -> Result<()> {
    match target {
        Target::Stdout => output.stdout(bytes).await,
        Target::Stderr => output.stderr(bytes).await,
    }
}

/// Queue the lines that `data`, which has just arrived, completes, and those
/// that `stream` has kept waiting for too long.
async fn write_lines(
    output: &OutputWriter,
    target: Target,
    lines: &mut LineBuffer,
    data: &[u8],
    (stream, style): (&NodeStream, LineStyle),
) -> Result<()> {
    /// Small, because every line break in it adds a prefix.
    const STEP: usize = 4096;

    let now = Instant::now();
    let mut text = Vec::new();
    for part in data.chunks(STEP) {
        lines.push(part, now, &mut text);
        if text.len() >= MAX_PIECE {
            write(output, target, std::mem::take(&mut text)).await?;
        }
    }
    if stream.is_closed() {
        lines.finish(&mut text);
    } else if !stream.has_more() && !matches!(style, LineStyle::Pdsh { .. }) {
        // pdsh waits for whole lines, on which programs such as dshbak rely.
        // The rest of the line may be among what the last look left.
        lines.print_due(now, &mut text);
    }
    write(output, target, text).await
}

impl ParallelExecutor {
    /// Print the output of all hosts as it arrives, by lines with optional
    /// [node] prefixes or, for `raw_stream`, unchanged.
    pub(super) async fn handle_stream_mode(
        &self,
        manager: &mut MultiNodeStreamManager,
        tasks: Vec<HostTask>,
        style: LineStyle,
        fail_fast: &FailFast,
        output: &OutputWriter,
        ctrl_c: &mut CtrlC,
    ) -> Result<Vec<ExecutionResult>> {
        let jobs = Jobs::new("jobs", &tasks);
        let mut hosts = Hosts::new(tasks);
        let mut lines: Vec<_> = manager
            .streams()
            .iter()
            .map(|stream| HostLines::new(style.prefix(&stream.node)))
            .collect();
        let raw_stream = style == LineStyle::Raw;
        let mut stop_message = StopMessage::default();

        loop {
            // The output of a host is queued before the next is looked at. A
            // full queue thereby fills the channels of the hosts, which wait.
            for (stream, lines) in manager.streams_mut().iter_mut().zip(&mut lines) {
                stream.poll_silently();
                let stdout = stream.take_stdout();
                let stderr = stream.take_stderr();
                let work = async {
                    if raw_stream {
                        output.stdout(stdout).await?;
                        output.stderr(stderr).await
                    } else {
                        let HostLines {
                            stdout: stdout_lines,
                            stderr: stderr_lines,
                        } = lines;
                        write_lines(
                            output,
                            Target::Stdout,
                            stdout_lines,
                            &stdout,
                            (stream, style),
                        )
                        .await?;
                        write_lines(
                            output,
                            Target::Stderr,
                            stderr_lines,
                            &stderr,
                            (stream, style),
                        )
                        .await
                    }
                };
                ctrl_c.wait_for(work, &jobs).await?;
            }

            let mut messages = Vec::from_iter(stop_message.take(fail_fast, style));
            let failures = hosts.take_finished(manager).await;
            messages.extend(failures.into_iter().filter_map(|host| host.message(style)));
            for message in messages {
                ctrl_c.wait_for(output.diagnostic(message), &jobs).await?;
            }
            output.check()?;
            if hosts.are_done() {
                break;
            }
            wait_for_output(manager, &jobs, ctrl_c).await;
        }

        self.collect_results(hosts.into_results(manager).into_iter().map(Ok).collect())
    }

    /// Show the output of all hosts in the interactive terminal UI.
    pub(super) async fn handle_tui_mode(
        &self,
        manager: &mut MultiNodeStreamManager,
        tasks: Vec<HostTask>,
        command: &str,
        fail_fast: &FailFast,
        output: &OutputWriter,
        ctrl_c: &mut Option<CtrlC>,
    ) -> Result<Vec<ExecutionResult>> {
        // Determine cluster name (use first node's host or "cluster" as default)
        let cluster_name = self
            .nodes
            .first()
            .map(|n| n.host.as_str())
            .unwrap_or("cluster");

        // Returns when the user quits, also after all hosts are done.
        let exit = tui::run_tui(manager, cluster_name, shown_command(command), self.batch).await;
        #[cfg(unix)]
        if exit.is_err() && crate::utils::tty::is_gone(std::io::stdout()) {
            // Nobody can answer a question or end the run anymore.
            crate::utils::tty::session::end_with_terminal();
        }
        let listen = || CtrlC::listen_for_command(self.batch, self.nodes.len());
        self.finish_tui_mode(exit, manager, tasks, fail_fast, output, ctrl_c, listen)
            .await
    }

    /// Collect the results after the terminal UI ended with `exit`.
    #[allow(clippy::too_many_arguments)]
    async fn finish_tui_mode(
        &self,
        exit: Result<TuiExitReason>,
        manager: &mut MultiNodeStreamManager,
        tasks: Vec<HostTask>,
        fail_fast: &FailFast,
        output: &OutputWriter,
        ctrl_c: &mut Option<CtrlC>,
        listen: impl FnOnce() -> Result<CtrlC>,
    ) -> Result<Vec<ExecutionResult>> {
        if let Err(error) = exit {
            // The hosts go on. Somebody has to take their output, or they wait
            // without end once the channels are full, and to show it.
            manager.unshare_buffers();
            let ctrl_c = ctrl_c.insert(listen()?);
            let message = format!("The terminal UI failed, continuing as with --stream: {error:#}");
            let jobs = Jobs::new("jobs", &tasks);
            ctrl_c.wait_for(output.diagnostic(message), &jobs).await?;
            return self
                .handle_stream_mode(
                    manager,
                    tasks,
                    LineStyle::Prefixed,
                    fail_fast,
                    output,
                    ctrl_c,
                )
                .await;
        }

        if let Some(message) = fail_fast.known_message(LineStyle::Prefixed) {
            output.diagnostic(message).await?;
        }
        let mut results = Vec::with_capacity(tasks.len());
        for (stream, task) in manager.streams_mut().iter_mut().zip(tasks) {
            // Also without a request to quit, a task whose output has ended is
            // about to finish.
            if stream.is_closed() || task.is_finished() {
                let task = task.await;
                // Ends, because nothing can send anymore.
                while stream.poll() || stream.has_more() {}
                results.push(host_result(stream, task));
            } else {
                task.abort();
                results.push(Err(anyhow::anyhow!(
                    "Stopped by the user before the command ended"
                )));
            }
        }
        let results = execution_results(manager, results.into_iter());
        self.collect_results(results.into_iter().map(Ok).collect())
    }

    /// Save the output of each host to `files` as it arrives.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_file_mode(
        &self,
        manager: &mut MultiNodeStreamManager,
        tasks: Vec<HostTask>,
        mut files: OutputFiles,
        fail_fast: &FailFast,
        output: &OutputWriter,
        ctrl_c: &mut CtrlC,
    ) -> Result<Vec<ExecutionResult>> {
        let jobs = Jobs::new("jobs", &tasks);
        let mut hosts = Hosts::new(tasks);
        let mut stop_message = StopMessage::default();
        loop {
            // The next host waits until this is written, so a slow disk makes the
            // hosts wait instead of filling the memory.
            for (host, stream) in manager.streams_mut().iter_mut().enumerate() {
                stream.poll_silently();
                let work = files.write(host, stream.take_stdout(), stream.take_stderr());
                ctrl_c.wait_for(work, &jobs).await;
            }
            let style = LineStyle::Prefixed;
            let mut messages = Vec::from_iter(stop_message.take(fail_fast, style));
            let failures = hosts.take_finished(manager).await;
            let finish = async {
                for (host, result) in hosts.results.iter().enumerate() {
                    if let Some(result) = result
                        && !files.has_ended(host)
                    {
                        files.finish_host(host, result).await;
                    }
                }
            };
            ctrl_c.wait_for(finish, &jobs).await;
            for error in files.take_errors() {
                output.set_failed();
                messages.push(format!("Error: {error:#}"));
            }
            messages.extend(failures.into_iter().filter_map(|host| host.message(style)));
            for message in messages {
                ctrl_c.wait_for(output.diagnostic(message), &jobs).await?;
            }
            if hosts.are_done() {
                break;
            }
            wait_for_output(manager, &jobs, ctrl_c).await;
        }

        let results = hosts.into_results(manager);
        let saved = ctrl_c.wait_for(files.finish(&results), &jobs).await;
        let report = async {
            if !self.quiet {
                output.stdout(saved.report).await?;
            }
            for error in saved.errors {
                output.set_failed();
                output.diagnostic(format!("Error: {error:#}")).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        ctrl_c.wait_for(report, &jobs).await?;
        self.collect_results(results.into_iter().map(Ok).collect())
    }
}

/// Create `output_dir` if necessary and check that files can be written there,
/// before any command runs.
pub(super) async fn prepare_output_dir(output_dir: &Path) -> Result<()> {
    use tokio::fs;

    anyhow::ensure!(
        !output_dir.exists() || output_dir.is_dir(),
        "Output path exists but is not a directory: {}",
        output_dir.display()
    );
    fs::create_dir_all(output_dir).await.with_context(|| {
        format!(
            "Failed to create output directory '{}' - Check permissions",
            output_dir.display()
        )
    })?;

    // Not a fixed name, which could be a file of the user or of another run.
    let name = format!(".bssh_test_write_{:032x}", rand::random::<u128>());
    let test_file = output_dir.join(name);
    let new = test_file.clone();
    let test = blocking(move || std::fs::File::create_new(new));
    test.await.with_context(|| {
        format!(
            "Output directory '{}' is not writable",
            output_dir.display()
        )
    })?;
    let _ = fs::remove_file(&test_file).await;

    tracing::info!(
        "Writing node outputs to directory: {}",
        output_dir.display()
    );
    Ok(())
}

#[cfg(test)]
#[path = "output_handlers_tests.rs"]
mod tests;
