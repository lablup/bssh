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

//! Core parallel executor implementation.

use anyhow::Result;
use futures::future::join_all;
use std::io::IsTerminal;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use tokio::sync::Semaphore;

use crate::commands::error_format::format_connection_error;
use crate::commands::exec::shown_command;
use crate::diagnosticln as eprintln;
use crate::node::Node;
use crate::pty::SilentTerminal;
use crate::security::{Password, SudoPassword};
use crate::ssh::client::{ArrivedOutput, CommandResult};
use crate::ssh::known_hosts::StrictHostKeyChecking;
use crate::ssh::tokio_client::{
    AddressFamily, CommandOutput, SshConnectionConfig, SshConnectionConfigResolver,
};
use crate::ssh::{CliTtyMode, SessionPolicy, SshConfig};
use crate::utils::output::OutputFiles;
use crate::utils::progress::new_multi_progress;

use super::connection_manager::ExecutionConfig;
use super::ctrl_c::{self, CtrlC, Jobs};
use super::execution_strategy::{
    create_progress_style, execute_command_task, setup_progress_bar, upload_file_task,
};
use super::fail_fast::FailFast;
use super::host_output::{HostOutput, TempFile};
use super::output_handlers::{AbortOnDrop, prepare_output_dir};
use super::output_mode::OutputMode;
use super::output_writer::{OutputWriter, WhenClosed};
use super::rank_detector::RankDetector;
use super::result_types::{ExecutionResult, UploadResult};
use super::stream_manager::ExecutionStatus;
use super::transfer::no_result;

/// What a server may send for a command with `--stream` before it is read, which is
/// also the most that waits in memory while the reader of the output is slow. The largest one is
/// that of OpenSSH, and the others together are still enough for a fast network.
const ALL_WINDOWS: usize = 64 * 1024 * 1024;
const MIN_WINDOW: usize = 256 * 1024;
const MAX_WINDOW: usize = 2 * 1024 * 1024;

/// The end of a run on all hosts.
#[derive(Default)]
pub(crate) struct Execution {
    /// In the order of the hosts.
    pub(crate) results: Vec<ExecutionResult>,
    /// What each host has printed, in normal mode. The results do not have it.
    pub(crate) outputs: Vec<HostOutput>,
    /// The place of the host whose failure ended the others (`--fail-fast`).
    pub(crate) first_failure: Option<usize>,
}

/// Parallel executor for running commands across multiple nodes.
pub struct ParallelExecutor {
    pub(crate) nodes: Vec<Node>,
    pub(crate) max_parallel: usize,
    pub(crate) key_path: Option<String>,
    /// Overrides the mode that the resolver finds for each node.
    pub(crate) strict_mode: Option<StrictHostKeyChecking>,
    pub(crate) use_agent: bool,
    pub(crate) use_password: bool,
    #[cfg(target_os = "macos")]
    pub(crate) use_keychain: bool,
    pub(crate) timeout: Option<u64>,
    pub(crate) connect_timeout: Option<u64>,
    /// Explicit caller override; dispatcher callers pass only CLI provenance.
    pub(crate) jump_hosts: Option<String>,
    pub(crate) sudo_password: Option<Arc<SudoPassword>>,
    /// SSH password collected once up-front by the dispatcher.
    ///
    /// When set, this is shared (via `Arc::clone`) with every per-node SSH
    /// connection task so a single prompt is reused across the whole cluster.
    pub(crate) ssh_password: Option<Arc<Password>>,
    pub(crate) batch: bool,
    pub(crate) fail_fast: bool,
    pub(crate) ssh_config: Option<SshConfig>,
    /// Leave out what is neither output of the hosts nor an error.
    pub(crate) quiet: bool,
    pub(crate) tty_mode: CliTtyMode,
    /// Per-host SSH connection configuration resolver.
    pub(crate) ssh_connection_config_resolver: SshConnectionConfigResolver,
}

async fn report_stream_exit_status(
    sender: &tokio::sync::mpsc::Sender<CommandOutput>,
    result: &Result<u32>,
) {
    if let Ok(exit_status) = result {
        let _ = sender.send(CommandOutput::ExitCode(*exit_status)).await;
    }
}

impl ParallelExecutor {
    /// Create a new parallel executor that checks host keys as the connection
    /// configuration of each node says, by default `accept-new`.
    pub fn new(nodes: Vec<Node>, max_parallel: usize, key_path: Option<String>) -> Self {
        Self::new_with_strict_mode(nodes, max_parallel, key_path, None)
    }

    /// Create a new parallel executor with one strict mode for all nodes. `None`
    /// leaves it to the connection configuration of each node.
    pub fn new_with_strict_mode(
        nodes: Vec<Node>,
        max_parallel: usize,
        key_path: Option<String>,
        strict_mode: impl Into<Option<StrictHostKeyChecking>>,
    ) -> Self {
        Self {
            nodes,
            max_parallel,
            key_path,
            strict_mode: strict_mode.into(),
            use_agent: false,
            use_password: false,
            #[cfg(target_os = "macos")]
            use_keychain: false,
            timeout: None,
            connect_timeout: None,
            jump_hosts: None,
            sudo_password: None,
            ssh_password: None,
            batch: false,
            fail_fast: false,
            ssh_config: None,
            quiet: false,
            tty_mode: CliTtyMode::Default,
            ssh_connection_config_resolver: SshConnectionConfigResolver::default(),
        }
    }

    /// Create a new parallel executor with strict mode and agent support.
    pub fn new_with_strict_mode_and_agent(
        mut nodes: Vec<Node>,
        max_parallel: usize,
        key_path: Option<String>,
        strict_mode: impl Into<Option<StrictHostKeyChecking>>,
        use_agent: bool,
    ) -> Self {
        Node::tell_apart(&mut nodes);
        Self {
            nodes,
            max_parallel,
            key_path,
            strict_mode: strict_mode.into(),
            use_agent,
            use_password: false,
            #[cfg(target_os = "macos")]
            use_keychain: false,
            timeout: None,
            connect_timeout: None,
            jump_hosts: None,
            sudo_password: None,
            ssh_password: None,
            batch: false,
            fail_fast: false,
            ssh_config: None,
            quiet: false,
            tty_mode: CliTtyMode::Default,
            ssh_connection_config_resolver: SshConnectionConfigResolver::default(),
        }
    }

    /// Create a new parallel executor with all authentication options.
    pub fn new_with_all_options(
        mut nodes: Vec<Node>,
        max_parallel: usize,
        key_path: Option<String>,
        strict_mode: impl Into<Option<StrictHostKeyChecking>>,
        use_agent: bool,
        use_password: bool,
    ) -> Self {
        Node::tell_apart(&mut nodes);
        Self {
            nodes,
            max_parallel,
            key_path,
            strict_mode: strict_mode.into(),
            use_agent,
            use_password,
            #[cfg(target_os = "macos")]
            use_keychain: false,
            timeout: None,
            connect_timeout: None,
            jump_hosts: None,
            sudo_password: None,
            ssh_password: None,
            batch: false,
            fail_fast: false,
            ssh_config: None,
            quiet: false,
            tty_mode: CliTtyMode::Default,
            ssh_connection_config_resolver: SshConnectionConfigResolver::default(),
        }
    }

    /// Set command execution timeout.
    pub fn with_timeout(mut self, timeout: Option<u64>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set SSH connection timeout.
    pub fn with_connect_timeout(mut self, connect_timeout: Option<u64>) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    /// Set an explicit jump-host override for connections.
    pub fn with_jump_hosts(mut self, jump_hosts: Option<String>) -> Self {
        self.jump_hosts = jump_hosts;
        self
    }

    /// Set the SSH config that gives each node its ProxyJump and its session
    /// settings, such as `RequestTTY`.
    ///
    /// `StrictHostKeyChecking` and the other settings of the connection itself
    /// come only from [`Self::with_ssh_connection_config_resolver`].
    pub fn with_ssh_config(mut self, ssh_config: Option<SshConfig>) -> Self {
        self.ssh_config = ssh_config;
        self
    }

    /// Leave out what is neither output of the hosts nor an error.
    #[must_use]
    pub fn with_quiet(mut self, quiet: bool) -> Self {
        self.quiet = quiet;
        self
    }

    pub fn with_tty_mode(mut self, tty_mode: CliTtyMode) -> Self {
        self.tty_mode = tty_mode;
        self
    }

    /// Set whether to use macOS Keychain for passphrase storage/retrieval (macOS only).
    #[cfg(target_os = "macos")]
    pub fn with_keychain(mut self, use_keychain: bool) -> Self {
        self.use_keychain = use_keychain;
        self
    }

    /// Set sudo password for automatic sudo authentication.
    ///
    /// When set, the executor will automatically detect sudo password prompts
    /// and inject the password when commands require sudo privileges.
    pub fn with_sudo_password(mut self, sudo_password: Option<Arc<SudoPassword>>) -> Self {
        self.sudo_password = sudo_password;
        self
    }

    /// Set the pre-collected SSH password.
    ///
    /// The dispatcher prompts for the password once (before any progress UI is
    /// initialized) and threads the result through here. Every per-node SSH
    /// connection task then shares this same `Arc<Password>` instead of
    /// prompting on its own — matching how `with_sudo_password` works.
    pub fn with_ssh_password(mut self, ssh_password: Option<Arc<Password>>) -> Self {
        self.ssh_password = ssh_password;
        self
    }

    /// Set batch mode for signal handling.
    ///
    /// When set to true, a single Ctrl+C will immediately terminate all jobs.
    /// When false (default), first Ctrl+C shows status, second terminates.
    pub fn with_batch_mode(mut self, batch: bool) -> Self {
        self.batch = batch;
        self
    }

    /// Enable fail-fast mode (pdsh -k compatibility).
    ///
    /// When enabled, execution stops immediately when any node fails:
    /// - Connection failure to any host
    /// - Non-zero exit code from any command
    ///
    /// Pending commands are cancelled and running commands are terminated gracefully.
    pub fn with_fail_fast(mut self, fail_fast: bool) -> Self {
        self.fail_fast = fail_fast;
        self
    }

    /// Set SSH connection configuration (keepalive settings).
    ///
    /// Configures keepalive interval and maximum attempts to prevent
    /// idle connection timeouts during long-running operations.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use bssh::executor::ParallelExecutor;
    /// use bssh::ssh::tokio_client::SshConnectionConfig;
    /// use bssh::node::Node;
    ///
    /// let nodes = vec![Node::new("example.com".to_string(), 22, "user".to_string())];
    ///
    /// let config = SshConnectionConfig::new()
    ///     .with_keepalive_interval(Some(30))
    ///     .with_keepalive_max(5);
    ///
    /// let executor = ParallelExecutor::new(nodes, 10, None)
    ///     .with_ssh_connection_config(config);
    /// ```
    pub fn with_ssh_connection_config(mut self, config: SshConnectionConfig) -> Self {
        self.ssh_connection_config_resolver = SshConnectionConfigResolver::fixed(config);
        self
    }

    /// Set a per-host SSH connection configuration resolver.
    pub fn with_ssh_connection_config_resolver(
        mut self,
        resolver: SshConnectionConfigResolver,
    ) -> Self {
        self.ssh_connection_config_resolver = resolver;
        self
    }

    /// Constrain every connection this executor opens to one IP address
    /// family (`-4` / `-6`, or the ssh_config `AddressFamily` keyword).
    ///
    /// This overrides only the address family of the current connection
    /// config, leaving keepalive and compression settings alone, so callers
    /// that never build a full `SshConnectionConfig` (the SFTP paths) can
    /// still honor the flag.
    pub fn with_address_family(mut self, family: AddressFamily) -> Self {
        self.ssh_connection_config_resolver = self
            .ssh_connection_config_resolver
            .with_cli_address_family(Some(family));
        self
    }

    pub(crate) fn connection_config_for_node(&self, node: &Node) -> SshConnectionConfig {
        self.ssh_connection_config_resolver.resolve_for_node(node)
    }

    /// Execute a command on all nodes in parallel. The results have everything that
    /// the nodes print, in memory.
    pub async fn execute(&self, command: &str) -> Result<Vec<ExecutionResult>> {
        let mut ctrl_c = CtrlC::listen_for_command(self.batch, self.nodes.len())?;
        self.execute_in_memory(command, &mut ctrl_c).await
    }

    async fn execute_in_memory(
        &self,
        command: &str,
        ctrl_c: &mut CtrlC,
    ) -> Result<Vec<ExecutionResult>> {
        let Execution {
            mut results,
            outputs,
            ..
        } = self
            .execute_until_interrupted(command, None, ctrl_c)
            .await?;
        for (result, output) in results.iter_mut().zip(outputs) {
            let (output, stderr) = output.into_buffers();
            let arrived = ArrivedOutput { output, stderr };
            result.result = match std::mem::replace(&mut result.result, Err(no_result())) {
                Ok(command) => Ok(CommandResult {
                    output: arrived.output,
                    stderr: arrived.stderr,
                    ..command
                }),
                Err(error) if arrived.output.is_empty() && arrived.stderr.is_empty() => Err(error),
                Err(error) => Err(error.context(arrived)),
            };
        }
        Ok(results)
    }

    /// [`Self::execute`] as one of several steps that share a listener. The output
    /// that is too much for the memory goes to `file`.
    pub(crate) async fn execute_until_interrupted(
        &self,
        command: &str,
        file: Option<Arc<TempFile>>,
        ctrl_c: &mut CtrlC,
    ) -> Result<Execution> {
        let fail_fast = self.new_fail_fast();
        let tty_mode = self.tty_mode;
        let semaphore = Arc::new(Semaphore::new(self.max_parallel));
        let multi_progress = new_multi_progress();
        let style = create_progress_style()?;

        let tasks: Vec<_> = self
            .nodes
            .iter()
            .enumerate()
            .map(|(index, node)| {
                let turn = (index, fail_fast.clone());
                let node = node.clone();
                let command = command.to_string();
                let key_path = self.key_path.clone();
                let strict_mode = self.strict_mode;
                let use_agent = self.use_agent;
                let use_password = self.use_password;
                #[cfg(target_os = "macos")]
                let use_keychain = self.use_keychain;
                let timeout = self.timeout;
                let connect_timeout = self.connect_timeout;
                let jump_hosts = self.jump_hosts.clone();
                let sudo_password = self.sudo_password.clone();
                let ssh_password = self.ssh_password.clone();
                let semaphore = Arc::clone(&semaphore);
                let pb = setup_progress_bar(&multi_progress, &node, style.clone(), "Connecting...");
                let output = HostOutput::new(file.clone());

                let ssh_config_ref = self.ssh_config.clone();
                let ssh_connection_config_resolver = self.ssh_connection_config_resolver.clone();
                let ssh_connection_config =
                    self.command_connection_config_for_node(&node, &OutputMode::Normal);

                tokio::spawn(async move {
                    let config = ExecutionConfig {
                        key_path: key_path.as_deref(),
                        strict_mode,
                        use_agent,
                        use_password,
                        #[cfg(target_os = "macos")]
                        use_keychain,
                        timeout,
                        connect_timeout,
                        jump_hosts: jump_hosts.as_deref(),
                        sudo_password: sudo_password.clone(),
                        ssh_password: ssh_password.clone(),
                        ssh_config: ssh_config_ref.as_ref(),
                        tty_mode,
                        ssh_connection_config: Some(&ssh_connection_config),
                        ssh_connection_config_resolver: Some(&ssh_connection_config_resolver),
                    };

                    execute_command_task(node, command, config, semaphore, turn, pb, output).await
                })
            })
            .collect();

        let jobs = Jobs::new("jobs", &tasks);
        let results = fail_fast.run_all(join_all(tasks), |message| eprintln!("\n{message}"));
        let ended = ctrl_c.wait_for(results, &jobs).await;
        let mut results = Vec::with_capacity(ended.len());
        let mut outputs = Vec::with_capacity(ended.len());
        for host in ended {
            let (result, output) = match host {
                Ok((result, output)) => (Ok(result), output),
                Err(error) => (Err(error), HostOutput::default()),
            };
            results.push(result);
            outputs.push(output);
        }
        Ok(Execution {
            results: self.collect_results(results)?,
            outputs,
            first_failure: fail_fast.first_failure(),
        })
    }

    fn hosts_at_a_time(&self) -> usize {
        self.nodes.len().min(self.max_parallel).max(1)
    }

    /// [`Self::connection_config_for_node`] for a command. If its output is printed at
    /// once, the reader may be slow: the more hosts there are at a time then, the less
    /// each may send before its output is read. All other modes take it at once, and a
    /// smaller window would make a host slow whose answers take long.
    fn command_connection_config_for_node(
        &self,
        node: &Node,
        output_mode: &OutputMode,
    ) -> SshConnectionConfig {
        let window = if output_mode.is_stream() {
            (ALL_WINDOWS / self.hosts_at_a_time()).clamp(MIN_WINDOW, MAX_WINDOW)
        } else {
            MAX_WINDOW
        };
        SshConnectionConfig {
            receive_window: window as u32,
            ..self.connection_config_for_node(node)
        }
    }

    /// The session policy of `node`, which needs an ssh_config.
    fn session_policy_for(
        &self,
        node: &Node,
        command: &str,
        connection: &SshConnectionConfig,
    ) -> Result<Option<SessionPolicy>> {
        let Some(ssh_config) = &self.ssh_config else {
            return Ok(None);
        };
        let jump_spec = self.jump_hosts.as_deref();
        let effective = ssh_config.find_node_config(node);
        let policy = SessionPolicy::resolve_with_jump_spec(
            &effective,
            node,
            (!command.is_empty()).then_some(command),
            self.tty_mode,
            std::io::stdin().is_terminal(),
            jump_spec.or_else(|| connection.jump_hosts_for_tokens()),
        )?;
        Ok(Some(if self.sudo_password.is_some() {
            policy.for_sudo(&effective, self.tty_mode)
        } else {
            policy
        }))
    }

    /// Remote terminals make the user expect that a question can be answered.
    /// Where nothing reads the input, it must at least not appear.
    fn silence_terminal(
        &self,
        command: &str,
        output_mode: &OutputMode,
    ) -> Result<Option<SilentTerminal>> {
        let is_read = output_mode.is_tui() || self.owns_stdin(output_mode);
        if is_read || !std::io::stdin().is_terminal() {
            return Ok(None);
        }
        let has_remote_terminal = self.nodes.iter().any(|node| {
            let connection = self.connection_config_for_node(node);
            // Errors are reported for the node when it is its turn.
            self.session_policy_for(node, command, &connection)
                .is_ok_and(|policy| policy.is_some_and(|policy| policy.uses_local_terminal()))
        });
        has_remote_terminal.then(SilentTerminal::open).transpose()
    }

    /// A single OpenSSH-compatible destination owns stdin. Parallel fan-out must
    /// not race multiple readers over the process input.
    fn owns_stdin(&self, output_mode: &OutputMode) -> bool {
        output_mode.is_raw_stream() && self.nodes.len() == 1
    }

    /// Upload a file to all nodes in parallel.
    pub async fn upload_file(
        &self,
        local_path: &Path,
        remote_path: &str,
    ) -> Result<Vec<UploadResult>> {
        if !local_path.is_file() {
            return self.upload_directory(local_path, remote_path).await;
        }
        self.upload_file_until_interrupted(local_path, remote_path, &mut CtrlC::listen(self.batch)?)
            .await
    }

    /// [`Self::upload_file`] for a directory, or for a path that does not exist.
    async fn upload_directory(
        &self,
        local_path: &Path,
        remote_path: &str,
    ) -> Result<Vec<UploadResult>> {
        let mut ctrl_c = CtrlC::listen(self.batch)?;
        let semaphore = Arc::new(Semaphore::new(self.max_parallel));
        let multi_progress = new_multi_progress();
        let style = create_progress_style()?;

        let tasks: Vec<_> = self
            .nodes
            .iter()
            .map(|node| {
                let node = node.clone();
                let local_path = local_path.to_path_buf();
                let remote_path = remote_path.to_string();
                let key_path = self.key_path.clone();
                let strict_mode = self.strict_mode;
                let use_agent = self.use_agent;
                let use_password = self.use_password;
                let jump_hosts = self.jump_hosts.clone();
                let connect_timeout = self.connect_timeout;
                let ssh_password = self.ssh_password.clone();
                let semaphore = Arc::clone(&semaphore);
                let pb = setup_progress_bar(&multi_progress, &node, style.clone(), "Connecting...");

                let ssh_config_ref = self.ssh_config.clone();
                let ssh_connection_config_resolver = self.ssh_connection_config_resolver.clone();
                let ssh_connection_config = self.connection_config_for_node(&node);

                tokio::spawn(upload_file_task(
                    node,
                    local_path,
                    remote_path,
                    key_path,
                    strict_mode,
                    use_agent,
                    use_password,
                    jump_hosts,
                    connect_timeout,
                    ssh_config_ref,
                    ssh_password,
                    ssh_connection_config,
                    ssh_connection_config_resolver,
                    semaphore,
                    pb,
                ))
            })
            .collect();

        let jobs = Jobs::new("uploads", &tasks);
        let results = ctrl_c.wait_for(join_all(tasks), &jobs).await;
        self.collect_upload_results(results)
    }

    /// Collect execution results, handling any task panics.
    pub(super) fn collect_results(
        &self,
        results: Vec<Result<ExecutionResult, tokio::task::JoinError>>,
    ) -> Result<Vec<ExecutionResult>> {
        // Identify main rank before collecting results
        let main_idx = RankDetector::identify_main_rank(&self.nodes);

        let mut execution_results = Vec::new();
        for (idx, result) in results.into_iter().enumerate() {
            match result {
                Ok(mut exec_result) => {
                    // Mark as main rank if this index matches
                    if Some(idx) == main_idx {
                        exec_result.is_main_rank = true;
                    }
                    execution_results.push(exec_result);
                }
                Err(e) => {
                    tracing::error!(
                        "Task failed for node {}: {}",
                        self.nodes
                            .get(idx)
                            .map(|n| n.host.as_str())
                            .unwrap_or("unknown"),
                        e
                    );
                    // Create a failed result to maintain index mapping
                    if let Some(node) = self.nodes.get(idx) {
                        let failed_result = ExecutionResult {
                            node: node.clone(),
                            result: Err(anyhow::anyhow!("Task execution failed: {e}")),
                            is_main_rank: Some(idx) == main_idx,
                        };
                        execution_results.push(failed_result);
                    }
                }
            }
        }

        Ok(execution_results)
    }

    /// Collect upload results, handling any task panics.
    fn collect_upload_results(
        &self,
        results: Vec<Result<UploadResult, tokio::task::JoinError>>,
    ) -> Result<Vec<UploadResult>> {
        let results = self.nodes.iter().zip(results).map(|(node, result)| {
            result.unwrap_or_else(|error| UploadResult {
                node: node.clone(),
                result: Err(anyhow::anyhow!("Task execution failed: {error}")),
            })
        });
        Ok(results.collect())
    }

    /// Execute a command with streaming output support
    ///
    /// This method enables real-time output streaming from all nodes with configurable
    /// output modes:
    /// - Normal: Traditional batch mode (same as execute())
    /// - Stream: Real-time with [node] prefixes
    /// - File: Save per-node output to files
    ///
    /// Only in Normal mode, the results have the output.
    ///
    /// # Arguments
    /// * `command` - The command to execute
    /// * `output_mode` - How to handle output (Normal/Stream/File)
    ///
    /// # Returns
    /// Vector of execution results, one per node
    ///
    /// # Errors
    /// [`super::StdoutClosed`] when nobody reads the standard output of this
    /// process anymore. Hosts that still run are stopped then, except in File
    /// mode, which first writes all files.
    pub async fn execute_with_streaming(
        &self,
        command: &str,
        output_mode: OutputMode,
    ) -> Result<Vec<ExecutionResult>> {
        if output_mode.is_normal() {
            let _silent = self.silence_terminal(command, &output_mode)?;
            return self.execute(command).await;
        }
        let output = OutputWriter::new(WhenClosed::of(&output_mode))?;
        let mut ctrl_c = None;
        let Execution { results, .. } = self
            .execute_with_output(command, &output_mode, &output, &mut ctrl_c)
            .await?;
        let jobs = Jobs::in_sequence("jobs", 0, results.len());
        ctrl_c::wait_for(&mut ctrl_c, output.finish(), &jobs).await?;
        Ok(results)
    }

    /// Execute a command and print through `output`, which may still have to
    /// write when this returns. `ctrl_c` receives the listener, unless the mode
    /// leaves Ctrl+C alone.
    pub(crate) async fn execute_with_output(
        &self,
        command: &str,
        output_mode: &OutputMode,
        output: &OutputWriter,
        ctrl_c: &mut Option<CtrlC>,
    ) -> Result<Execution> {
        let _silent = self.silence_terminal(command, output_mode)?;
        if output_mode.is_normal() {
            let ctrl_c = ctrl_c.insert(CtrlC::listen_for_command(self.batch, self.nodes.len())?);
            let file = Arc::new(TempFile::from_environment(self.nodes.len()));
            return self
                .execute_until_interrupted(command, Some(file), ctrl_c)
                .await;
        }
        // Without a stream, the modes below would wait for the end of one forever.
        if self.nodes.is_empty() {
            return Ok(Execution::default());
        }
        let files = match output_mode.output_dir() {
            Some(output_dir) => {
                prepare_output_dir(output_dir).await?;
                let (command, parallel) = (shown_command(command), self.hosts_at_a_time());
                Some(OutputFiles::create(output_dir, command, &self.nodes, parallel).await)
            }
            None => None,
        };

        use super::stream_manager::{
            MultiNodeStreamManager, channel_capacity, tui_channel_capacity,
        };
        use crate::ssh::SshClient;
        use crate::ssh::client::ConnectionConfig;
        use tokio::sync::mpsc;

        let fail_fast = self.new_fail_fast();
        let semaphore = Arc::new(Semaphore::new(self.max_parallel));
        let owns_stdin = self.owns_stdin(output_mode);
        let forward_stdin = owns_stdin && !std::io::stdin().is_terminal();
        let mut manager = MultiNodeStreamManager::new();
        let mut handles = Vec::new();
        // The TUI reads Ctrl+C as a key and leaves the signal alone.
        let is_tui = output_mode.is_tui();
        if !is_tui {
            *ctrl_c = Some(CtrlC::listen_for_command(self.batch, self.nodes.len())?);
        }

        // Spawn tasks for each node with streaming
        let capacity = if is_tui {
            tui_channel_capacity(self.nodes.len())
        } else {
            channel_capacity(self.nodes.len())
        };
        for (index, node) in self.nodes.iter().enumerate() {
            let (tx, rx) = mpsc::channel(capacity);
            let end = Arc::new(OnceLock::new());
            manager.add_stream_with_end(node.clone(), rx, Arc::clone(&end));
            let fail_fast = fail_fast.clone();

            let node_clone = node.clone();
            let command = command.to_string();
            let key_path = self.key_path.clone();
            let strict_mode = self.strict_mode;
            let use_agent = self.use_agent;
            let use_password = self.use_password;
            #[cfg(target_os = "macos")]
            let use_keychain = self.use_keychain;
            let timeout = self.timeout;
            let connect_timeout = self.connect_timeout;
            let jump_hosts = self.jump_hosts.clone();
            let sudo_password = self.sudo_password.clone();
            let ssh_password = self.ssh_password.clone();
            let semaphore = Arc::clone(&semaphore);
            let ssh_connection_config_resolver = self.ssh_connection_config_resolver.clone();
            let ssh_connection_config = self.command_connection_config_for_node(node, output_mode);
            let session_policy = self.session_policy_for(node, &command, &ssh_connection_config);

            let handle = tokio::spawn(async move {
                let result = async {
                    let _permit = fail_fast.acquire(&semaphore).await?;
                    let session_policy = session_policy.as_ref().map(Option::as_ref);
                    let work = async {
                        // The error of a configuration belongs to its host.
                        let session_policy = session_policy.map_err(|error| {
                            anyhow::anyhow!("{}", format_connection_error(error))
                        })?;
                        let mut client = SshClient::new(
                            node_clone.host.clone(),
                            node_clone.port,
                            node_clone.username.clone(),
                        )
                        .for_only_destination(owns_stdin);
                        let config = ConnectionConfig {
                            key_path: key_path.as_deref().map(Path::new),
                            strict_mode,
                            use_agent,
                            use_password,
                            #[cfg(target_os = "macos")]
                            use_keychain,
                            timeout_seconds: timeout,
                            connect_timeout_seconds: connect_timeout,
                            jump_hosts_spec: jump_hosts.as_deref(),
                            ssh_connection_config: Some(&ssh_connection_config),
                            ssh_connection_config_resolver: Some(&ssh_connection_config_resolver),
                            session_policy,
                            ssh_password,
                        };
                        let output = tx.clone();
                        let sudo_password = sudo_password.as_deref();
                        if owns_stdin
                            && session_policy.is_some_and(SessionPolicy::uses_local_terminal)
                        {
                            client
                                .connect_and_run_on_terminal(&config, sudo_password)
                                .await
                        } else if let Some(sudo_password) = sudo_password {
                            client
                                .connect_and_execute_with_sudo(
                                    &command,
                                    &config,
                                    output,
                                    sudo_password,
                                )
                                .await
                        } else if forward_stdin {
                            client
                                .connect_and_execute_with_output_streaming_and_stdin(
                                    &command, &config, output,
                                )
                                .await
                        } else {
                            client
                                .connect_and_execute_with_output_streaming(
                                    &command, &config, output,
                                )
                                .await
                        }
                    };
                    fail_fast
                        .run(index, &node_clone, work, |exit_status| *exit_status)
                        .await
                }
                .await;

                match &result {
                    Ok(exit_status) => {
                        tracing::debug!(
                            "Command completed for {}: exit code {exit_status}",
                            node_clone.label(),
                        );
                    }
                    Err(error) => {
                        // The TUI shows its log. The other modes report the
                        // error themselves, since a task that writes it could
                        // block a thread of the runtime.
                        if is_tui {
                            tracing::error!("Command failed for {}: {error}", node_clone.label());
                        }
                        let _ = end.set(ExecutionStatus::of_error(error));
                    }
                }
                report_stream_exit_status(&tx, &result).await;
                // Explicitly drop the channel to signal completion
                drop(tx);
                (node_clone, result)
            });

            handles.push(handle);
        }

        if is_tui {
            manager.share_buffers();
        }

        let _abort = AbortOnDrop::new(&handles);
        let results = if let Some(ctrl_c) = ctrl_c.as_mut() {
            if let Some(files) = files {
                self.handle_file_mode(&mut manager, handles, files, &fail_fast, output, ctrl_c)
                    .await?
            } else {
                let style = output_mode.line_style();
                self.handle_stream_mode(&mut manager, handles, style, &fail_fast, output, ctrl_c)
                    .await?
            }
        } else {
            self.handle_tui_mode(&mut manager, handles, command, &fail_fast, output, ctrl_c)
                .await?
        };
        Ok(Execution {
            results,
            outputs: Vec::new(),
            first_failure: fail_fast.first_failure(),
        })
    }

    /// For one run. Without other hosts, there is nothing to end.
    fn new_fail_fast(&self) -> FailFast {
        FailFast::new(self.fail_fast && self.nodes.len() > 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::SshConfig;

    /// There is no stream that could end the wait.
    #[tokio::test]
    async fn an_empty_host_list_is_not_waited_for() {
        let directory = tempfile::tempdir().unwrap();
        for mode in [
            OutputMode::Stream { no_prefix: false },
            OutputMode::File {
                path: directory.path().to_path_buf(),
                no_prefix: false,
            },
        ] {
            let executor = ParallelExecutor::new(Vec::new(), 1, None);
            let results = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                executor.execute_with_streaming("true", mode),
            )
            .await
            .expect("waits without end")
            .unwrap();
            assert!(results.is_empty());
        }
    }

    fn two_nodes() -> Vec<Node> {
        ["first", "second"]
            .map(|host| Node::new(host.to_string(), 22, "user".to_string()))
            .to_vec()
    }

    /// Panics without the hook, which would write to the terminal.
    fn panics<T>() -> T {
        std::panic::resume_unwind(Box::new("a defect"))
    }

    #[tokio::test]
    async fn a_transfer_that_panicked_is_reported_as_failed() {
        let nodes = two_nodes();
        let executor = ParallelExecutor::new(nodes.clone(), 2, None);
        let first = nodes[0].clone();
        let uploads = vec![
            tokio::spawn(async move {
                UploadResult {
                    node: first,
                    result: Ok(()),
                }
            }),
            tokio::spawn(async { panics() }),
        ];
        let uploads = executor
            .collect_upload_results(join_all(uploads).await)
            .unwrap();
        let uploads: Vec<_> = uploads
            .iter()
            .map(|upload| (&upload.node, upload.is_success()))
            .collect();
        assert_eq!(uploads, [(&nodes[0], true), (&nodes[1], false)]);
    }

    async fn assert_stream_exit_follows_output(exit_status: u32) {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(3);
        sender
            .send(CommandOutput::StdOut(bytes::Bytes::from_static(b"stdout")))
            .await
            .expect("stdout receiver open");
        sender
            .send(CommandOutput::StdErr(bytes::Bytes::from_static(b"stderr")))
            .await
            .expect("stderr receiver open");

        let result = Ok(exit_status);
        report_stream_exit_status(&sender, &result).await;
        drop(sender);

        match receiver.recv().await {
            Some(CommandOutput::StdOut(data)) => assert_eq!(data, b"stdout"[..]),
            other => panic!("stdout must be first, got {other:?}"),
        }
        match receiver.recv().await {
            Some(CommandOutput::StdErr(data)) => assert_eq!(data, b"stderr"[..]),
            other => panic!("stderr must be second, got {other:?}"),
        }
        match receiver.recv().await {
            Some(CommandOutput::ExitCode(actual)) => assert_eq!(actual, exit_status),
            other => panic!("exit status must follow output, got {other:?}"),
        }
        assert!(receiver.recv().await.is_none());
    }

    #[tokio::test]
    async fn successful_stream_exit_follows_stdout_and_stderr() {
        assert_stream_exit_follows_output(0).await;
    }

    #[tokio::test]
    async fn nonzero_stream_exit_follows_stdout_and_stderr() {
        assert_stream_exit_follows_output(23).await;
    }

    /// Only what is printed at once can wait for a slow reader. A smaller window makes
    /// a single host slow on a connection with a long way.
    #[test]
    fn only_the_hosts_of_a_stream_share_their_windows() {
        let nodes = vec![Node::new("host".to_string(), 22, "user".to_string()); 200];
        let window = |parallel, mode: &OutputMode| {
            let executor = ParallelExecutor::new(nodes.clone(), parallel, None);
            let config = executor.command_connection_config_for_node(&nodes[0], mode);
            config.receive_window / 1024
        };
        let no_prefix = false;
        let path = "output".into();
        for (parallel, expected) in [(1, 2048), (10, 2048), (100, 655), (1000, 327)] {
            for mode in [
                OutputMode::Stream { no_prefix },
                OutputMode::Pdsh { no_prefix },
            ] {
                assert_eq!(window(parallel, &mode), expected, "{mode:?}");
            }
        }
        for mode in [
            OutputMode::Normal,
            OutputMode::File { path, no_prefix },
            OutputMode::Tui,
        ] {
            assert_eq!(window(1000, &mode), 2048, "{mode:?}");
        }
    }

    #[test]
    fn connection_config_for_node_resolves_each_node_host_block() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let ssh_config = SshConfig::parse(
            r#"
Host v4node
    AddressFamily inet
    Compression yes
    ServerAliveInterval 11
    ServerAliveCountMax 2

Host v6node
    AddressFamily inet6
    Compression no
    ServerAliveInterval 22
    ServerAliveCountMax 4
"#,
        )
        .expect("valid ssh_config");

        let nodes = vec![
            Node::new("v4node".to_string(), 22, "user".to_string()),
            Node::new("v6node".to_string(), 22, "user".to_string()),
        ];
        let resolver = SshConnectionConfigResolver::new()
            .with_ssh_config(Some(ssh_config))
            .with_yaml_keepalive_interval(Some(30))
            .with_yaml_keepalive_max(Some(3));
        let executor = ParallelExecutor::new(nodes.clone(), 2, None)
            .with_ssh_connection_config_resolver(resolver);

        let v4 = executor.connection_config_for_node(&nodes[0]);
        assert_eq!(v4.address_family, AddressFamily::V4);
        assert!(v4.compression);
        assert_eq!(v4.keepalive_interval, Some(11));
        assert_eq!(v4.keepalive_max, 2);

        let v6 = executor.connection_config_for_node(&nodes[1]);
        assert_eq!(v6.address_family, AddressFamily::V6);
        assert!(!v6.compression);
        assert_eq!(v6.keepalive_interval, Some(22));
        assert_eq!(v6.keepalive_max, 4);
    }
}
