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

use anyhow::{Context as _, Result};
use futures::future::join_all;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

use crate::commands::error_format::format_connection_error;
use crate::diagnosticln as eprintln;
use crate::node::Node;
use crate::pty::SilentTerminal;
use crate::security::{Password, SudoPassword};
use crate::ssh::known_hosts::StrictHostKeyChecking;
use crate::ssh::tokio_client::local_files::Created;
use crate::ssh::tokio_client::{
    AddressFamily, CommandOutput, SftpClient, SshConnectionConfig, SshConnectionConfigResolver,
};
use crate::ssh::{CliTtyMode, SessionPolicy, SshConfig};
use crate::utils::output::local_names;
use crate::utils::progress::new_multi_progress;

use super::connection_manager::{ExecutionConfig, connect_for_transfer};
use super::ctrl_c::{self, CtrlC, Jobs};
use super::execution_strategy::{
    create_progress_style, download_file_task, execute_command_task, setup_download_progress_bar,
    setup_progress_bar, short_error, upload_file_task,
};
use super::output_handlers::{AbortOnDrop, prepare_output_dir};
use super::output_mode::OutputMode;
use super::output_writer::{OutputWriter, WhenClosed};
use super::rank_detector::RankDetector;
use super::result_types::{DownloadResult, ExecutionResult, UploadResult};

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

/// How long work in an SFTP session may take that transfers no file.
const SFTP_WORK_TIMEOUT: Duration = Duration::from_secs(300);

/// The names of the local files for each of `remote_paths` from each of `nodes`.
pub(crate) fn local_names_of(nodes: &[Node], remote_paths: &[String]) -> Vec<Vec<String>> {
    let names: Vec<_> = remote_paths
        .iter()
        .map(|path| {
            let name = Path::new(path).file_name();
            name.map_or("download".into(), |name| name.to_string_lossy())
        })
        .collect();
    let names: Vec<_> = names.iter().map(|name| name.as_ref()).collect();
    local_names(nodes, &names)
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

    /// Execute a command on all nodes in parallel.
    pub async fn execute(&self, command: &str) -> Result<Vec<ExecutionResult>> {
        // Use fail-fast execution if enabled. It leaves Ctrl+C alone.
        if self.fail_fast {
            return self.execute_with_fail_fast(command).await;
        }
        self.execute_until_interrupted(command, &mut CtrlC::listen(self.batch)?)
            .await
    }

    /// [`Self::execute`] as one of several steps that share a listener.
    pub(crate) async fn execute_until_interrupted(
        &self,
        command: &str,
        ctrl_c: &mut CtrlC,
    ) -> Result<Vec<ExecutionResult>> {
        let tty_mode = self.tty_mode;
        let semaphore = Arc::new(Semaphore::new(self.max_parallel));
        let multi_progress = new_multi_progress();
        let style = create_progress_style()?;

        let tasks: Vec<_> = self
            .nodes
            .iter()
            .map(|node| {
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

                let ssh_config_ref = self.ssh_config.clone();
                let ssh_connection_config_resolver = self.ssh_connection_config_resolver.clone();
                let ssh_connection_config = self.connection_config_for_node(&node);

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

                    execute_command_task(node, command, config, semaphore, pb).await
                })
            })
            .collect();

        let jobs = Jobs::new("jobs", &tasks);
        let results = ctrl_c.wait_for(join_all(tasks), &jobs).await;
        self.collect_results(results)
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

    /// Execute a command with fail-fast mode enabled.
    ///
    /// Stops execution immediately when any node fails (connection error or non-zero exit code).
    /// Cancels pending commands and terminates running commands gracefully.
    async fn execute_with_fail_fast(&self, command: &str) -> Result<Vec<ExecutionResult>> {
        let tty_mode = self.tty_mode;
        use tokio::sync::watch;

        let semaphore = Arc::new(Semaphore::new(self.max_parallel));
        let multi_progress = new_multi_progress();
        let style = create_progress_style()?;

        // Cancellation token: false = continue, true = cancelled
        let (cancel_tx, cancel_rx) = watch::channel(false);

        // Track all spawned task handles
        let mut handles: Vec<tokio::task::JoinHandle<ExecutionResult>> =
            Vec::with_capacity(self.nodes.len());

        let ssh_config_for_tasks = self.ssh_config.clone();
        let ssh_connection_config_resolver_for_tasks = self.ssh_connection_config_resolver.clone();

        // Spawn tasks for each node
        for node in &self.nodes {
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
            let mut cancel_rx = cancel_rx.clone();
            let ssh_config_ref = ssh_config_for_tasks.clone();
            let ssh_connection_config_resolver_ref =
                ssh_connection_config_resolver_for_tasks.clone();
            let ssh_connection_config = self.connection_config_for_node(&node);

            let handle = tokio::spawn(async move {
                // Check if already cancelled before acquiring semaphore
                if *cancel_rx.borrow() {
                    pb.finish_with_message("○ Cancelled".to_string());
                    return ExecutionResult {
                        node,
                        result: Err(anyhow::anyhow!("Execution cancelled due to fail-fast")),
                        is_main_rank: false,
                    };
                }

                // Race between semaphore acquisition and cancellation
                let permit = tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        pb.finish_with_message("○ Cancelled".to_string());
                        return ExecutionResult {
                            node,
                            result: Err(anyhow::anyhow!("Execution cancelled due to fail-fast")),
                            is_main_rank: false,
                        };
                    }
                    permit = semaphore.acquire() => {
                        match permit {
                            Ok(p) => p,
                            Err(e) => {
                                pb.finish_with_message("● Semaphore closed".to_string());
                                return ExecutionResult {
                                    node,
                                    result: Err(anyhow::anyhow!("Semaphore acquisition failed: {e}")),
                                    is_main_rank: false,
                                };
                            }
                        }
                    }
                };

                // Check cancellation again after acquiring semaphore
                if *cancel_rx.borrow() {
                    drop(permit);
                    pb.finish_with_message("○ Cancelled".to_string());
                    return ExecutionResult {
                        node,
                        result: Err(anyhow::anyhow!("Execution cancelled due to fail-fast")),
                        is_main_rank: false,
                    };
                }

                pb.set_message("Executing...".to_string());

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
                    ssh_connection_config_resolver: Some(&ssh_connection_config_resolver_ref),
                };

                // Execute the command (keeping the permit alive)
                let result = super::connection_manager::execute_on_node_with_jump_hosts(
                    node.clone(),
                    &command,
                    &config,
                )
                .await;

                // Release the permit explicitly
                drop(permit);

                // Format result
                match &result {
                    Ok(cmd_result) => {
                        if cmd_result.is_success() {
                            pb.finish_with_message("● Success".to_string());
                        } else {
                            pb.finish_with_message(format!(
                                "● Exit code: {}",
                                cmd_result.exit_status
                            ));
                        }
                    }
                    Err(e) => pb.finish_with_message(format!("● {}", short_error(e))),
                }

                ExecutionResult {
                    node,
                    result,
                    is_main_rank: false,
                }
            });

            handles.push(handle);
        }

        self.collect_until_failure(handles, &cancel_tx).await
    }

    /// Collect the results of fail-fast tasks, which are in the order of the
    /// nodes. The first failure is reported and cancels the hosts that wait.
    async fn collect_until_failure(
        &self,
        tasks: Vec<tokio::task::JoinHandle<ExecutionResult>>,
        cancel: &tokio::sync::watch::Sender<bool>,
    ) -> Result<Vec<ExecutionResult>> {
        use futures::stream::{FuturesUnordered, StreamExt as _};

        let mut results: Vec<Option<ExecutionResult>> = tasks.iter().map(|_| None).collect();
        let mut has_failed = false;
        // Hosts finish in any order, so each task keeps the index of its node.
        let mut running: FuturesUnordered<_> = tasks
            .into_iter()
            .enumerate()
            .map(|(index, task)| async move { (index, task.await) })
            .collect();
        while let Some((index, result)) = running.next().await {
            let result = result.unwrap_or_else(|error| ExecutionResult {
                node: self.nodes[index].clone(),
                result: Err(anyhow::anyhow!("Task execution failed: {error}")),
                is_main_rank: false,
            });
            if !has_failed && !result.is_success() {
                has_failed = true;
                let _ = cancel.send(true);
                let reason = match &result.result {
                    Ok(command) => format!("exit code {}", command.exit_status),
                    Err(error) => format_connection_error(error),
                };
                eprintln!(
                    "\n[fail-fast] Execution stopped: {} failed ({reason})",
                    result.node
                );
            }
            results[index] = Some(result);
        }

        self.collect_results(results.into_iter().flatten().map(Ok).collect())
    }

    /// Upload a file to all nodes in parallel.
    pub async fn upload_file(
        &self,
        local_path: &Path,
        remote_path: &str,
    ) -> Result<Vec<UploadResult>> {
        self.upload_file_until_interrupted(local_path, remote_path, &mut CtrlC::listen(self.batch)?)
            .await
    }

    /// [`Self::upload_file`] as one of several steps that share a listener.
    pub(crate) async fn upload_file_until_interrupted(
        &self,
        local_path: &Path,
        remote_path: &str,
        ctrl_c: &mut CtrlC,
    ) -> Result<Vec<UploadResult>> {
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

    /// Download a file from all nodes in parallel.
    pub async fn download_file(
        &self,
        remote_path: &str,
        local_dir: &Path,
    ) -> Result<Vec<DownloadResult>> {
        self.download_files(vec![remote_path.to_string()], local_dir)
            .await
    }

    /// Download multiple files from all nodes.
    pub async fn download_files(
        &self,
        remote_paths: Vec<String>,
        local_dir: &Path,
    ) -> Result<Vec<DownloadResult>> {
        self.download_files_until_interrupted(
            remote_paths,
            local_dir,
            &mut CtrlC::listen(self.batch)?,
        )
        .await
    }

    /// [`Self::download_files`] as one of several steps that share a listener.
    pub(crate) async fn download_files_until_interrupted(
        &self,
        remote_paths: Vec<String>,
        local_dir: &Path,
        ctrl_c: &mut CtrlC,
    ) -> Result<Vec<DownloadResult>> {
        // Known for all hosts and files before the first one is written, so that
        // no two of them get the same name.
        let local_names = local_names_of(&self.nodes, &remote_paths);
        let mut created = Created::default();
        let mut all_results = Vec::new();
        for (index, remote_path) in remote_paths.iter().enumerate() {
            let mut targets = Vec::new();
            for (node, names) in self.nodes.iter().zip(&local_names) {
                let node = node.clone();
                let local_path = local_dir.join(&names[index]);
                // Two names can still be one name for the file system.
                match created.check(&local_path, remote_path).await {
                    Ok(()) => targets.push((node, local_path)),
                    Err(error) => all_results.push(DownloadResult {
                        node,
                        result: Err(error.into()),
                    }),
                }
            }
            for result in self.download_file_to(remote_path, targets, ctrl_c).await? {
                if let Ok(local_path) = &result.result {
                    created.add(local_path, remote_path).await?;
                }
                all_results.push(result);
            }
        }
        Ok(all_results)
    }

    /// Download `remote_path` from each node of `targets` to the path with it.
    pub(crate) async fn download_file_to(
        &self,
        remote_path: &str,
        targets: Vec<(Node, PathBuf)>,
        ctrl_c: &mut CtrlC,
    ) -> Result<Vec<DownloadResult>> {
        let semaphore = Arc::new(Semaphore::new(self.max_parallel));
        let multi_progress = new_multi_progress();
        let style = create_progress_style()?;

        let nodes: Vec<_> = targets.iter().map(|(node, _)| node.clone()).collect();
        let tasks: Vec<_> = nodes
            .iter()
            .zip(targets)
            .map(|(node, (_, local_path))| {
                let pb =
                    setup_download_progress_bar(&multi_progress, node, style.clone(), remote_path);
                tokio::spawn(download_file_task(
                    node.clone(),
                    remote_path.to_string(),
                    local_path,
                    self.key_path.clone(),
                    self.strict_mode,
                    self.use_agent,
                    self.use_password,
                    self.jump_hosts.clone(),
                    self.connect_timeout,
                    self.ssh_config.clone(),
                    self.ssh_password.clone(),
                    self.connection_config_for_node(node),
                    self.ssh_connection_config_resolver.clone(),
                    Arc::clone(&semaphore),
                    pb,
                ))
            })
            .collect();

        let jobs = Jobs::new("downloads", &tasks);
        let results = ctrl_c.wait_for(join_all(tasks), &jobs).await;
        Ok(collect_download_results(nodes, results))
    }

    /// Run `work` in an SFTP session on every node, and return what it returns, in
    /// the order of the nodes. `what` is a plural noun for messages.
    pub(crate) async fn run_sftp<T, F, W>(
        &self,
        what: &'static str,
        work: F,
        ctrl_c: &mut CtrlC,
    ) -> Result<Vec<Result<T>>>
    where
        T: Send + 'static,
        F: Fn(SftpClient) -> W + Clone + Send + Sync + 'static,
        W: Future<Output = Result<T>> + Send,
    {
        let semaphore = Arc::new(Semaphore::new(self.max_parallel));
        let tasks: Vec<_> = self
            .nodes
            .iter()
            .map(|node| {
                let node = node.clone();
                let key_path = self.key_path.clone();
                let strict_mode = self.strict_mode;
                let use_agent = self.use_agent;
                let use_password = self.use_password;
                let jump_hosts = self.jump_hosts.clone();
                let connect_timeout = self.connect_timeout;
                let ssh_config = self.ssh_config.clone();
                let ssh_password = self.ssh_password.clone();
                let connection_config = self.connection_config_for_node(&node);
                let resolver = self.ssh_connection_config_resolver.clone();
                let semaphore = Arc::clone(&semaphore);
                let work = work.clone();
                tokio::spawn(async move {
                    let _permit = semaphore.acquire().await?;
                    let client = connect_for_transfer(
                        &node,
                        key_path.as_deref(),
                        strict_mode,
                        use_agent,
                        use_password,
                        jump_hosts.as_deref(),
                        connect_timeout,
                        ssh_config.as_ref(),
                        ssh_password,
                        &connection_config,
                        &resolver,
                    )
                    .await?;
                    let session = async { work(client.open_sftp().await?).await };
                    let result = tokio::time::timeout(SFTP_WORK_TIMEOUT, session).await;
                    client.flush_hostkey_updates().await;
                    result.context("The server did not answer within 5 minutes")?
                })
            })
            .collect();

        let jobs = Jobs::new(what, &tasks);
        let results = ctrl_c.wait_for(join_all(tasks), &jobs).await;
        Ok(results
            .into_iter()
            .map(|result| {
                result
                    .unwrap_or_else(|error| Err(anyhow::anyhow!("Task execution failed: {error}")))
            })
            .collect())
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
        let output = OutputWriter::new(WhenClosed::of(&output_mode))?;
        let mut ctrl_c = None;
        let results = self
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
    ) -> Result<Vec<ExecutionResult>> {
        let _silent = self.silence_terminal(command, output_mode)?;
        if output_mode.is_normal() {
            if self.fail_fast {
                return self.execute_with_fail_fast(command).await;
            }
            let ctrl_c = ctrl_c.insert(CtrlC::listen(self.batch)?);
            return self.execute_until_interrupted(command, ctrl_c).await;
        }
        // Without a stream, the modes below would wait for the end of one forever.
        if self.nodes.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(output_dir) = output_mode.output_dir() {
            prepare_output_dir(output_dir).await?;
        }

        use super::stream_manager::{CHANNEL, MultiNodeStreamManager, TUI_CHANNEL};
        use crate::ssh::SshClient;
        use crate::ssh::client::ConnectionConfig;
        use tokio::sync::mpsc;

        let semaphore = Arc::new(Semaphore::new(self.max_parallel));
        let raw_stream = output_mode.is_raw_stream();
        let owns_stdin = self.owns_stdin(output_mode);
        let forward_stdin = owns_stdin && !std::io::stdin().is_terminal();
        let mut manager = MultiNodeStreamManager::new();
        let mut handles = Vec::new();
        // The TUI reads Ctrl+C as a key and leaves the signal alone.
        let is_tui = output_mode.is_tui();
        if !is_tui {
            *ctrl_c = Some(CtrlC::listen(self.batch)?);
        }

        // Spawn tasks for each node with streaming
        let capacity = if is_tui { TUI_CHANNEL } else { CHANNEL };
        for node in &self.nodes {
            let (tx, rx) = mpsc::channel(capacity);
            manager.add_stream(node.clone(), rx);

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
            let ssh_connection_config = self.connection_config_for_node(node);
            let session_policy = self.session_policy_for(node, &command, &ssh_connection_config);

            let handle = tokio::spawn(async move {
                // Use defer pattern to ensure cleanup even on panic
                struct CleanupGuard<T> {
                    _permit: Option<T>,
                }

                impl<T> Drop for CleanupGuard<T> {
                    fn drop(&mut self) {
                        tracing::trace!("Releasing semaphore permit in cleanup guard");
                    }
                }

                // Acquire semaphore with guard
                let permit = match semaphore.acquire().await {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::error!("Failed to acquire semaphore: {}", e);
                        return (
                            node_clone,
                            Err(anyhow::anyhow!("Semaphore acquisition failed")),
                        );
                    }
                };

                let _guard = CleanupGuard {
                    _permit: Some(permit),
                };

                let mut client = SshClient::new(
                    node_clone.host.clone(),
                    node_clone.port,
                    node_clone.username.clone(),
                );

                let session_policy = match session_policy {
                    Ok(policy) => policy,
                    Err(error) => return (node_clone, Err(error)),
                };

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
                    session_policy: session_policy.as_ref(),
                    ssh_password: ssh_password.clone(),
                };

                // Execute with or without sudo password support
                let result = if owns_stdin
                    && session_policy
                        .as_ref()
                        .is_some_and(SessionPolicy::uses_local_terminal)
                {
                    let status = client
                        .connect_and_run_on_terminal(&config, sudo_password.as_deref())
                        .await;
                    (node_clone, status)
                } else if let Some(ref sudo_pwd) = sudo_password {
                    match client
                        .connect_and_execute_with_sudo(&command, &config, tx.clone(), sudo_pwd)
                        .await
                    {
                        Ok(exit_status) => {
                            tracing::debug!(
                                "Sudo command completed for {}: exit code {}",
                                node_clone.label(),
                                exit_status
                            );
                            (node_clone, Ok(exit_status))
                        }
                        Err(e) => {
                            if is_tui {
                                tracing::error!(
                                    "Sudo command failed for {}: {}",
                                    node_clone.label(),
                                    e
                                );
                            }
                            (node_clone, Err(e))
                        }
                    }
                } else {
                    let execution = if forward_stdin {
                        client
                            .connect_and_execute_with_output_streaming_and_stdin(
                                &command,
                                &config,
                                tx.clone(),
                            )
                            .await
                    } else {
                        client
                            .connect_and_execute_with_output_streaming(
                                &command,
                                &config,
                                tx.clone(),
                            )
                            .await
                    };
                    match execution {
                        Ok(exit_status) => {
                            tracing::debug!(
                                "Command completed for {}: exit code {}",
                                node_clone.label(),
                                exit_status
                            );
                            (node_clone, Ok(exit_status))
                        }
                        Err(e) => {
                            // The TUI shows its log. The other modes report the
                            // error themselves, since a task that writes it could
                            // block a thread of the runtime.
                            if is_tui {
                                tracing::error!("Command failed for {}: {}", node_clone.label(), e);
                            }
                            (node_clone, Err(e))
                        }
                    }
                };

                report_stream_exit_status(&tx, &result.1).await;
                // Explicitly drop the channel to signal completion
                drop(tx);
                result
            });

            handles.push(handle);
        }

        let _abort = AbortOnDrop::new(&handles);
        let Some(ctrl_c) = ctrl_c.as_mut() else {
            return self
                .handle_tui_mode(&mut manager, handles, command, output, ctrl_c)
                .await;
        };
        if let Some(output_dir) = output_mode.output_dir() {
            self.handle_file_mode(&mut manager, handles, output_dir, command, output, ctrl_c)
                .await
        } else {
            let no_prefix = output_mode.is_no_prefix();
            self.handle_stream_mode(&mut manager, handles, no_prefix, raw_stream, output, ctrl_c)
                .await
        }
    }
}

/// The result of the task of each node, also if it had a panic.
fn collect_download_results(
    nodes: Vec<Node>,
    results: Vec<Result<DownloadResult, tokio::task::JoinError>>,
) -> Vec<DownloadResult> {
    let results = nodes.into_iter().zip(results).map(|(node, result)| {
        result.unwrap_or_else(|error| DownloadResult {
            node,
            result: Err(anyhow::anyhow!("Task execution failed: {error}")),
        })
    });
    results.collect()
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

    /// Nodes that finish earlier must not shift the others, and a node that is
    /// listed twice has two results.
    #[tokio::test]
    async fn fail_fast_assigns_every_result_to_its_node() {
        let mut nodes = two_nodes();
        nodes.push(Node::new("third".to_string(), 22, "user".to_string()));
        nodes.push(nodes[0].clone());
        let tasks = nodes.iter().enumerate().map(|(index, node)| {
            let node = node.clone();
            tokio::spawn(async move {
                // The last but one ends last.
                let delay = [0, 50, 100, 0][index];
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                if index == 2 {
                    panics()
                }
                ExecutionResult {
                    result: Ok(crate::ssh::client::CommandResult {
                        host: node.host.clone(),
                        output: index.to_string().into_bytes(),
                        stderr: Vec::new(),
                        exit_status: 0,
                    }),
                    node,
                    is_main_rank: false,
                }
            })
        });
        let tasks = tasks.collect();
        let (cancel, is_cancelled) = tokio::sync::watch::channel(false);
        let results = ParallelExecutor::new(nodes.clone(), 4, None)
            .collect_until_failure(tasks, &cancel)
            .await
            .unwrap();
        assert!(*is_cancelled.borrow());
        assert_eq!(results.len(), nodes.len());
        for (index, (result, node)) in results.iter().zip(&nodes).enumerate() {
            assert_eq!(&result.node, node);
            match &result.result {
                Ok(command) => assert_eq!(command.output, index.to_string().into_bytes()),
                Err(error) => {
                    assert_eq!(index, 2);
                    assert!(error.to_string().starts_with("Task execution failed"));
                }
            }
        }
    }

    #[tokio::test]
    async fn a_transfer_that_panicked_is_reported_as_failed() {
        let nodes = two_nodes();
        let executor = ParallelExecutor::new(nodes.clone(), 2, None);
        let (first, second) = (nodes[0].clone(), nodes[0].clone());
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

        let downloads = vec![
            tokio::spawn(async move {
                DownloadResult {
                    node: second,
                    result: Ok("file".into()),
                }
            }),
            tokio::spawn(async { panics() }),
        ];
        let downloads = collect_download_results(nodes.clone(), join_all(downloads).await);
        let downloads: Vec<_> = downloads
            .iter()
            .map(|download| (&download.node, download.is_success()))
            .collect();
        assert_eq!(downloads, [(&nodes[0], true), (&nodes[1], false)]);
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
