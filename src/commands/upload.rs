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

use crate::ui::Colorize;
use anyhow::{Context, Result};
use std::path::Path;
use std::sync::Arc;

use crate::executor::{CtrlC, ParallelExecutor};
use crate::node::Node;
use crate::security::Password;
use crate::ssh::known_hosts::StrictHostKeyChecking;
use crate::ssh::tokio_client::SshConnectionConfigResolver;
use crate::ssh::{CliTtyMode, SshConfig};
use crate::ui::OutputFormatter;
use crate::utils::fs::{format_bytes, resolve_source_files};

pub struct FileTransferParams<'a> {
    pub nodes: Vec<Node>,
    pub max_parallel: usize,
    pub key_path: Option<&'a Path>,
    pub strict_mode: StrictHostKeyChecking,
    pub use_agent: bool,
    pub use_password: bool,
    /// Pre-collected SSH password (collected once by the dispatcher and shared
    /// with every per-node SFTP task). Honors the same single-prompt invariant
    /// as the `exec` path.
    pub ssh_password: Option<Arc<Password>>,
    pub recursive: bool,
    pub ssh_config: Option<&'a SshConfig>,
    /// Explicit CLI jump-host override. ssh_config and YAML remain in the
    /// resolver so a YAML fallback cannot override a per-host ProxyJump.
    pub jump_hosts: Option<String>,
    /// Per-host SSH connection configuration resolver.
    pub ssh_connection_config_resolver: SshConnectionConfigResolver,
    /// `--connect-timeout` override in seconds. `None` uses each host's
    /// ssh_config `ConnectTimeout`, else 30 seconds.
    pub connect_timeout: Option<u64>,
    /// `--batch`: the first Ctrl+C ends the transfer instead of reporting on it.
    pub batch: bool,
}

impl FileTransferParams<'_> {
    /// An executor for `nodes` with the connection settings of this transfer.
    pub(crate) fn executor(&self, nodes: Vec<Node>) -> ParallelExecutor {
        ParallelExecutor::new_with_all_options(
            nodes,
            self.max_parallel,
            self.key_path.map(|path| path.to_string_lossy().to_string()),
            self.strict_mode,
            self.use_agent,
            self.use_password,
        )
        .with_jump_hosts(self.jump_hosts.clone())
        .with_ssh_password(self.ssh_password.clone())
        .with_ssh_connection_config_resolver(self.ssh_connection_config_resolver.clone())
        .with_connect_timeout(self.connect_timeout)
        .with_ssh_config(self.ssh_config.cloned())
        .with_batch_mode(self.batch)
        // Its commands are read by bssh, and a terminal changes what they print.
        .with_tty_mode(CliTtyMode::Disable)
    }
}

/// A command that creates the directory `path` and its parents.
///
/// `path` holds names of local directories, which may come from anywhere.
/// Quotes, backslashes and exclamation marks stand outside of the quotes,
/// because fish and csh treat them specially inside. A line break cannot be
/// written in a way that every shell takes for text, see [`has_line_break`].
fn create_directory_command(path: &str) -> String {
    let mut quoted = String::with_capacity(path.len());
    for character in path.chars() {
        if matches!(character, '\'' | '\\' | '!') {
            quoted.push_str("'\\");
            quoted.push(character);
            quoted.push('\'');
        } else {
            quoted.push(character);
        }
    }
    format!("mkdir -p -- '{quoted}'")
}

fn has_line_break(path: &Path) -> bool {
    path.to_string_lossy().contains('\n')
}

pub async fn upload_file(
    params: FileTransferParams<'_>,
    source: &Path,
    destination: &str,
) -> Result<()> {
    // Security: Validate the local source path
    let validated_source = crate::security::validate_local_path(source)
        .with_context(|| format!("Invalid source path: {source:?}"))?;

    // Security: Validate the remote destination path
    let validated_destination = crate::security::validate_remote_path(destination)
        .with_context(|| format!("Invalid destination path: {destination}"))?;

    // Collect all files matching the pattern
    let files = resolve_source_files(&validated_source, params.recursive)?;

    if files.is_empty() {
        anyhow::bail!("No files found matching pattern: {source:?}");
    }

    // Determine destination handling based on file count
    let is_dir_destination = validated_destination.ends_with('/') || files.len() > 1;

    // Display upload summary
    println!(
        "\n{} {} {} file(s) to {} nodes {}",
        "▶".cyan(),
        "Uploading".cyan().bold(),
        files.len().to_string().yellow(),
        params.nodes.len().to_string().yellow(),
        "(SFTP)".dimmed()
    );
    for file in &files {
        let size = std::fs::metadata(file)
            .map_or_else(|_| "unknown".to_string(), |m| format_bytes(m.len()));
        println!("  {} {} ({})", "•".dimmed(), file.display(), size.yellow());
    }
    println!(
        "{} {}\n",
        "Destination:".bold(),
        validated_destination.green()
    );

    let executor = params.executor(params.nodes.clone());

    let mut total_success = 0;
    let mut total_failed = 0;

    // For recursive uploads, determine the base directory to preserve structure
    // The files carry the validated path, which is absolute without symlinks
    let base_dir = if params.recursive && validated_source.is_dir() {
        Some(validated_source.as_path())
    } else if params.recursive && !files.is_empty() {
        // For glob patterns with recursive, find common parent
        files.first().and_then(|f| f.parent())
    } else {
        None
    };

    // Before the first upload, so that nothing is left half done.
    if let Some(base) = base_dir
        && let Some(directory) = files
            .iter()
            .filter_map(|file| file.strip_prefix(base).unwrap_or(file).parent())
            .find(|directory| has_line_break(directory))
    {
        anyhow::bail!("Cannot upload {directory:?}: its name contains a line break");
    }

    // Covers all files, so that a press between two of them is not lost.
    let mut ctrl_c = CtrlC::listen(params.batch)?;

    // Upload each file
    for file in &files {
        let remote_path = if is_dir_destination {
            // If destination is a directory or multiple files
            if params.recursive {
                if let Some(base) = base_dir {
                    // Preserve directory structure for recursive uploads
                    let relative_path = file.strip_prefix(base).unwrap_or(file);
                    let remote_relative = relative_path.to_string_lossy();

                    // Create remote directory structure if needed
                    if let Some(parent) = relative_path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        let remote_dir = if validated_destination.ends_with('/') {
                            format!("{}{}", validated_destination, parent.display())
                        } else {
                            format!("{}/{}", validated_destination, parent.display())
                        };
                        // Create remote directory using SSH command
                        let mkdir_cmd = create_directory_command(&remote_dir);
                        let _ = executor
                            .execute_until_interrupted(&mkdir_cmd, &mut ctrl_c)
                            .await;
                    }

                    if validated_destination.ends_with('/') {
                        format!("{validated_destination}{remote_relative}")
                    } else {
                        format!("{validated_destination}/{remote_relative}")
                    }
                } else {
                    // No base dir, just use filename
                    let filename = file
                        .file_name()
                        .ok_or_else(|| anyhow::anyhow!("Failed to get filename from {file:?}"))?
                        .to_string_lossy();
                    if validated_destination.ends_with('/') {
                        format!("{validated_destination}{filename}")
                    } else {
                        format!("{validated_destination}/{filename}")
                    }
                }
            } else {
                // Non-recursive: just append filename
                let filename = file
                    .file_name()
                    .ok_or_else(|| anyhow::anyhow!("Failed to get filename from {file:?}"))?
                    .to_string_lossy();
                if validated_destination.ends_with('/') {
                    format!("{validated_destination}{filename}")
                } else {
                    format!("{validated_destination}/{filename}")
                }
            }
        } else {
            // Single file to specific destination
            validated_destination.clone()
        };

        println!(
            "\n{} {} {} {} {}",
            "▶".cyan(),
            "Uploading".cyan(),
            file.display(),
            "→".dimmed(),
            remote_path.green()
        );
        let results = executor
            .upload_file_until_interrupted(file, &remote_path, &mut ctrl_c)
            .await?;

        // Print results for this file
        for result in &results {
            result.print_summary();
        }

        let success_count = results.iter().filter(|r| r.is_success()).count();
        let failed_count = results.len() - success_count;

        total_success += success_count;
        total_failed += failed_count;
    }

    println!(
        "{}",
        OutputFormatter::format_summary(total_success + total_failed, total_success, total_failed)
    );

    if total_failed > 0 {
        std::process::exit(1);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory may come from an archive, and its name must not be run.
    #[test]
    fn directories_are_created_under_any_name_in_every_shell() {
        for shell in ["sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish"] {
            let Some(shell) = ["/bin", "/usr/bin"]
                .map(|directory| format!("{directory}/{shell}"))
                .into_iter()
                .find(|shell| Path::new(shell).exists())
            else {
                continue;
            };
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path();
            for name in [
                "it's; touch run; '",
                "\\'; touch run; '\\",
                "$(touch run)`touch run`!!\"",
                "-m",
                "end\\",
                "a b/c",
            ] {
                let output = std::process::Command::new(&shell)
                    .args(["-c", &create_directory_command(name)])
                    .current_dir(root)
                    .env("HOME", root)
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{shell} {name}: {output:?}");
                assert!(root.join(name).is_dir(), "{shell} {name}");
            }
            assert!(!root.join("run").exists(), "{shell}");
        }
    }

    #[test]
    fn line_breaks_are_noticed() {
        assert!(has_line_break(Path::new("a\nid")));
        assert!(!has_line_break(Path::new("a b\t")));
    }
}
