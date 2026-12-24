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

//! Execution strategies and task management for parallel operations.

use crate::ui::Colorize;
use anyhow::Result;
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Semaphore;

use crate::commands::error_format::format_connection_error;
use crate::node::Node;
use crate::security::Password;
use crate::ssh::tokio_client::{SshConnectionConfig, SshConnectionConfigResolver};
use crate::ui::truncate;

use super::connection_manager::{
    ExecutionConfig, download_from_node, execute_on_node_with_jump_hosts, upload_to_node,
};
use super::result_types::{DownloadResult, ExecutionResult, UploadResult};

/// Progress bar tick rate configuration.
const PROGRESS_BAR_TICK_RATE_MS: u64 = 80;
const DOWNLOAD_PROGRESS_TICK_RATE_MS: u64 = 100;

/// Create a progress bar style for operations.
pub(crate) fn create_progress_style() -> Result<ProgressStyle> {
    ProgressStyle::default_bar()
        .template("{prefix:.bold} {spinner:.cyan} {msg}")
        .map_err(|e| anyhow::anyhow!("Failed to create progress bar template: {e}"))
        .map(|style| style.tick_chars("⣾⣽⣻⢿⡿⣟⣯⣷ "))
}

/// Format node display name for progress bars.
pub(crate) fn format_node_display(node: &Node) -> String {
    truncate(&node.to_string(), 20)
}

/// The start of `error` for the line of a progress bar. Parts of it may come
/// from the server, so it is escaped.
pub(crate) fn short_error(error: &anyhow::Error) -> String {
    let text = format_connection_error(error);
    truncate(text.lines().next().unwrap_or("Unknown error"), 50)
}

/// Execute a command task on a single node with progress tracking.
pub(crate) async fn execute_command_task(
    node: Node,
    command: String,
    config: ExecutionConfig<'_>,
    semaphore: Arc<Semaphore>,
    pb: ProgressBar,
) -> ExecutionResult {
    let _permit = match semaphore.acquire().await {
        Ok(permit) => permit,
        Err(e) => {
            pb.finish_with_message(format!("{} {}", "●".red(), "Semaphore closed".red()));
            return ExecutionResult {
                node,
                result: Err(anyhow::anyhow!("Semaphore acquisition failed: {e}")),
                is_main_rank: false, // Will be updated by caller
            };
        }
    };

    pb.set_message(format!("{}", "Executing...".blue()));

    let result = execute_on_node_with_jump_hosts(node.clone(), &command, &config).await;

    match &result {
        Ok(cmd_result) => {
            if cmd_result.is_success() {
                pb.finish_with_message(format!("{} {}", "●".green(), "Success".green()));
            } else {
                pb.finish_with_message(format!(
                    "{} Exit code: {}",
                    "●".red(),
                    cmd_result.exit_status.to_string().red()
                ));
            }
        }
        Err(e) => {
            pb.finish_with_message(format!("{} {}", "●".red(), short_error(e).red()));
        }
    }

    ExecutionResult {
        node,
        result,
        is_main_rank: false, // Will be updated by caller
    }
}

/// Upload a file task to a single node with progress tracking.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn upload_file_task(
    node: Node,
    local_path: std::path::PathBuf,
    remote_path: String,
    key_path: Option<String>,
    strict_mode: Option<crate::ssh::known_hosts::StrictHostKeyChecking>,
    use_agent: bool,
    use_password: bool,
    jump_hosts: Option<String>,
    connect_timeout: Option<u64>,
    ssh_config: Option<crate::ssh::SshConfig>,
    ssh_password: Option<Arc<Password>>,
    ssh_connection_config: SshConnectionConfig,
    ssh_connection_config_resolver: SshConnectionConfigResolver,
    semaphore: Arc<Semaphore>,
    pb: ProgressBar,
) -> UploadResult {
    let _permit = match semaphore.acquire().await {
        Ok(permit) => permit,
        Err(e) => {
            pb.finish_with_message(format!("{} {}", "●".red(), "Semaphore closed".red()));
            return UploadResult {
                node,
                result: Err(anyhow::anyhow!("Semaphore acquisition failed: {e}")),
            };
        }
    };

    pb.set_message(format!("{}", "Uploading (SFTP)...".blue()));

    let result = upload_to_node(
        node.clone(),
        &local_path,
        &remote_path,
        key_path.as_deref(),
        strict_mode,
        use_agent,
        use_password,
        jump_hosts.as_deref(),
        connect_timeout,
        ssh_config.as_ref(),
        ssh_password,
        &ssh_connection_config,
        &ssh_connection_config_resolver,
    )
    .await;

    match &result {
        Ok(()) => {
            pb.finish_with_message(format!("{} {}", "●".green(), "Uploaded".green()));
        }
        Err(e) => {
            pb.finish_with_message(format!("{} {}", "●".red(), short_error(e).red()));
        }
    }

    UploadResult { node, result }
}

/// Download a file task from a single node with progress tracking.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn download_file_task(
    node: Node,
    remote_path: String,
    local_dir: std::path::PathBuf,
    key_path: Option<String>,
    strict_mode: Option<crate::ssh::known_hosts::StrictHostKeyChecking>,
    use_agent: bool,
    use_password: bool,
    jump_hosts: Option<String>,
    connect_timeout: Option<u64>,
    ssh_config: Option<crate::ssh::SshConfig>,
    ssh_password: Option<Arc<Password>>,
    ssh_connection_config: SshConnectionConfig,
    ssh_connection_config_resolver: SshConnectionConfigResolver,
    semaphore: Arc<Semaphore>,
    pb: ProgressBar,
) -> DownloadResult {
    let _permit = match semaphore.acquire().await {
        Ok(permit) => permit,
        Err(e) => {
            pb.finish_with_message(format!("{} {}", "●".red(), "Semaphore closed".red()));
            return DownloadResult {
                node,
                result: Err(anyhow::anyhow!("Semaphore acquisition failed: {e}")),
            };
        }
    };

    pb.set_message(format!("{}", "Downloading (SFTP)...".blue()));

    // Generate unique filename for each node
    let filename = if let Some(file_name) = Path::new(&remote_path).file_name() {
        format!(
            "{}_{}",
            node.host.replace(':', "_"),
            file_name.to_string_lossy()
        )
    } else {
        format!("{}_download", node.host.replace(':', "_"))
    };
    let local_path = local_dir.join(filename);

    let result = download_from_node(
        node.clone(),
        &remote_path,
        &local_path,
        key_path.as_deref(),
        strict_mode,
        use_agent,
        use_password,
        jump_hosts.as_deref(),
        connect_timeout,
        ssh_config.as_ref(),
        ssh_password,
        &ssh_connection_config,
        &ssh_connection_config_resolver,
    )
    .await;

    match &result {
        Ok(path) => {
            pb.finish_with_message(format!("✓ Downloaded to {}", path.display()));
        }
        Err(e) => {
            pb.finish_with_message(format!("✗ Error: {}", short_error(e)));
        }
    }

    DownloadResult {
        node,
        result: result.map(|_| local_path),
    }
}

/// Setup a progress bar for a node operation.
pub(crate) fn setup_progress_bar(
    multi_progress: &MultiProgress,
    node: &Node,
    style: ProgressStyle,
    initial_message: &str,
) -> ProgressBar {
    let pb = multi_progress.add(ProgressBar::new_spinner());
    pb.set_style(style);
    let node_display = format_node_display(node);
    pb.set_prefix(format!("[{node_display}]"));
    pb.set_message(format!("{}", initial_message.cyan()));
    pb.enable_steady_tick(std::time::Duration::from_millis(PROGRESS_BAR_TICK_RATE_MS));
    pb
}

/// Setup a progress bar for download operations.
pub(crate) fn setup_download_progress_bar(
    multi_progress: &MultiProgress,
    node: &Node,
    style: ProgressStyle,
    remote_path: &str,
) -> ProgressBar {
    let pb = multi_progress.add(ProgressBar::new_spinner());
    pb.set_style(style);
    pb.set_prefix(format!("[{node}]"));
    pb.set_message(format!("Downloading {remote_path}"));
    pb.enable_steady_tick(std::time::Duration::from_millis(
        DOWNLOAD_PROGRESS_TICK_RATE_MS,
    ));
    pb
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both used to end the task with a panic.
    #[test]
    fn the_text_of_a_progress_bar_is_not_cut_through_a_character() {
        for start in ["", "x", "xx"] {
            let text = format!("{start}{}", "\u{d55c}".repeat(20));
            let error = short_error(&anyhow::anyhow!("{text}\nmore"));
            assert!(error.ends_with("\u{d55c}...") && error.len() <= 50);
            let node = Node::new(text, 22, "user".to_string());
            let node = format_node_display(&node);
            assert!(node.ends_with("\u{d55c}...") && node.len() <= 20);
        }
    }

    #[test]
    fn the_text_of_a_progress_bar_cannot_control_the_terminal() {
        let error = anyhow::anyhow!("\u{1b}[2J\rfine").context("failed");
        assert_eq!(short_error(&error), "failed: \\u{1b}[2J\\rfine");
    }
}
