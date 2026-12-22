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
use std::collections::HashMap;
use std::path::Path;
use tokio::fs;

use crate::commands::error_format::format_connection_error;
use crate::executor::{self, CtrlC, Jobs};
use crate::ui::OutputFormatter;

use super::upload::FileTransferParams;

/// A command that lists what `pattern` matches, one path per line and
/// directories with a slash at the end. It succeeds without a match too.
///
/// Only wildcards, a leading `~` and the backslash, which takes the next
/// character literally, are special. The caller has refused all other syntax.
fn list_command(pattern: &str) -> String {
    let mut word = String::with_capacity(pattern.len());
    let mut is_escaped = false;
    for character in pattern.chars() {
        if character == ' ' && !is_escaped {
            word.push('\\');
        }
        word.push(character);
        is_escaped = character == '\\' && !is_escaped;
    }
    if is_escaped {
        word.push('\\');
    }
    format!("ls -1dp -- {word} 2>/dev/null || true")
}

/// The files in the output of [`list_command`], and the number of directories.
fn listed_files(output: &[u8]) -> (Vec<String>, usize) {
    let (directories, files): (Vec<_>, Vec<_>) = String::from_utf8_lossy(output)
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .partition(|line| line.ends_with('/'));
    (files, directories.len())
}

/// Two files that would be saved under the same name.
fn same_name(files: &[String]) -> Option<(&str, &str)> {
    let mut seen = HashMap::new();
    files.iter().find_map(|file| {
        let earlier = seen.insert(Path::new(file).file_name(), file.as_str())?;
        Some((earlier, file.as_str()))
    })
}

pub async fn download_file(
    params: FileTransferParams<'_>,
    source: &str,
    destination: &Path,
) -> Result<()> {
    // Security: Validate the remote source path. Only here it may be a pattern.
    crate::security::validate_remote_path(&source.replace(['*', '?', '[', ']'], "_"))
        .with_context(|| format!("Invalid source path: {source}"))?;
    let validated_source = source.to_string();

    // Security: Validate the local destination path
    let validated_destination = crate::security::validate_local_path(destination)
        .with_context(|| format!("Invalid destination path: {destination:?}"))?;

    // Create destination directory if it doesn't exist
    if !validated_destination.exists() {
        fs::create_dir_all(&validated_destination)
            .await
            .with_context(|| {
                format!(
                    "Failed to create destination directory: {}",
                    validated_destination.display()
                )
            })?;
    }

    let key_path_str = params.key_path.map(|p| p.to_string_lossy().to_string());
    let executor = params.executor(params.nodes.clone());
    // Covers all steps, so that a press between two of them is not lost.
    let mut ctrl_c = CtrlC::listen(params.batch)?;

    // Check if source contains glob pattern
    let has_glob = validated_source.contains('*')
        || validated_source.contains('?')
        || validated_source.contains('[');

    // Check if source is a directory (for recursive download)
    let is_directory = if params.recursive && !has_glob {
        // Use a test command to check if source is a directory
        let test_cmd = format!("test -d '{validated_source}' && echo 'dir' || echo 'file'");
        let test_results = executor
            .execute_until_interrupted(&test_cmd, &mut ctrl_c)
            .await?;
        test_results.iter().any(|r| {
            r.result
                .as_ref()
                .is_ok_and(|res| String::from_utf8_lossy(&res.output).trim() == "dir")
        })
    } else {
        false
    };

    if is_directory {
        // Recursive directory download using SFTP
        println!(
            "\n{} {} {} {} from {} nodes {}\n",
            "▶".cyan(),
            "Recursively downloading directory".cyan().bold(),
            validated_source.green(),
            "from".dimmed(),
            params.nodes.len().to_string().yellow(),
            "(SFTP)".dimmed()
        );

        let mut total_success = 0;
        let mut total_failed = 0;

        // Download the entire directory from each node
        for (completed, node) in params.nodes.iter().enumerate() {
            let node_dir = validated_destination.join(node.to_string());
            let ssh_connection_config = params
                .ssh_connection_config_resolver
                .resolve_for_host(node.config_host());

            println!(
                "\n{} {} {} {} {:?}",
                "▶".cyan(),
                "Downloading from".cyan(),
                node.to_string().bold(),
                "to".dimmed(),
                node_dir
            );

            // Use the download_dir_from_node function directly
            let download = executor::download_dir_from_node(
                node.clone(),
                &validated_source,
                &node_dir,
                key_path_str.as_deref(),
                params.strict_mode,
                params.use_agent,
                params.use_password,
                params.jump_hosts.as_deref(), // Pass jump hosts from params
                params.connect_timeout,
                params.ssh_config, // Pass ssh_config for ProxyJump resolution
                params.ssh_password.clone(),
                &ssh_connection_config,
                &params.ssh_connection_config_resolver,
            );
            let running = params.nodes.len() - completed;
            let jobs = Jobs::in_sequence("downloads", running, completed);
            let result = ctrl_c.wait_for(download, &jobs).await;

            match result {
                Ok(_) => {
                    println!(
                        "  {} {}",
                        "●".green(),
                        "Successfully downloaded directory".green()
                    );
                    total_success += 1;
                }
                Err(e) => {
                    println!(
                        "  {} {} {}",
                        "●".red(),
                        "Failed to download directory:".red(),
                        format_connection_error(&e).dimmed()
                    );
                    total_failed += 1;
                }
            }
        }

        println!(
            "{}",
            OutputFormatter::format_summary(
                total_success + total_failed,
                total_success,
                total_failed
            )
        );

        if total_failed > 0 {
            std::process::exit(1);
        }
    } else if has_glob {
        println!(
            "Resolving glob pattern '{}' for {} nodes...",
            source,
            params.nodes.len()
        );

        // The first node decides which files all of them are asked for
        let test_node = params
            .nodes
            .first()
            .ok_or_else(|| anyhow::anyhow!("No nodes available"))?;
        let glob_command = list_command(&validated_source);

        let mut glob_results = params
            .executor(vec![test_node.clone()])
            .execute_until_interrupted(&glob_command, &mut ctrl_c)
            .await?;
        let glob_result = glob_results
            .pop()
            .ok_or_else(|| anyhow::anyhow!("No result from {test_node}"))?
            .result?;

        let (remote_files, directories) = listed_files(&glob_result.output);

        if directories > 0 {
            println!(
                "{} {directories} matching directories. Use -r with the path of a directory to download it.",
                "Skipping".yellow()
            );
        }
        if remote_files.is_empty() {
            anyhow::bail!("No files found matching pattern: {validated_source}");
        }
        if let Some((first, second)) = same_name(&remote_files) {
            anyhow::bail!(
                "{first} and {second} would be saved under the same name. Use a pattern that matches only one of them"
            );
        }

        println!(
            "\n{} {} {} file(s) matching pattern:",
            "▶".cyan(),
            "Found".bold(),
            remote_files.len().to_string().yellow()
        );
        for file in &remote_files {
            println!("  {} {}", "•".dimmed(), file.cyan());
        }
        println!(
            "{} {}\n",
            "Destination:".bold(),
            validated_destination.display()
        );

        // Download each file
        let results = executor
            .download_files_until_interrupted(
                remote_files.clone(),
                &validated_destination,
                &mut ctrl_c,
            )
            .await?;

        // Print results
        let mut total_success = 0;
        let mut total_failed = 0;

        for result in &results {
            result.print_summary();
            if result.is_success() {
                total_success += 1;
            } else {
                total_failed += 1;
            }
        }

        println!(
            "{}",
            OutputFormatter::format_summary(
                total_success + total_failed,
                total_success,
                total_failed
            )
        );

        if total_failed > 0 {
            std::process::exit(1);
        }
    } else {
        // Single file download
        println!(
            "\n{} {} {} from {} nodes to {} {}\n",
            "▶".cyan(),
            "Downloading".cyan().bold(),
            validated_source.green(),
            params.nodes.len().to_string().yellow(),
            validated_destination.display(),
            "(SFTP)".dimmed()
        );

        let results = executor
            .download_file_until_interrupted(&validated_source, &validated_destination, &mut ctrl_c)
            .await?;

        // Print results
        for result in &results {
            result.print_summary();
        }

        // Print summary
        let success_count = results.iter().filter(|r| r.is_success()).count();
        let failed_count = results.len() - success_count;

        println!(
            "{}",
            OutputFormatter::format_summary(
                success_count + failed_count,
                success_count,
                failed_count
            )
        );

        if failed_count > 0 {
            std::process::exit(1);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::CliTtyMode;
    use crate::ssh::known_hosts::StrictHostKeyChecking;
    use crate::ssh::tokio_client::SshConnectionConfigResolver;

    /// What the shell of a host finds for `pattern` in `directory`.
    fn list(directory: &Path, pattern: &str) -> (Vec<String>, usize) {
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", &list_command(pattern)])
            .current_dir(directory)
            .env("HOME", directory)
            .output()
            .unwrap();
        assert!(output.status.success(), "{pattern}: {output:?}");
        listed_files(&output.stdout)
    }

    #[test]
    fn a_pattern_finds_files_with_any_name_and_no_directories() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for name in ["my logs", "my logs/old.log", "logs"] {
            std::fs::create_dir(root.join(name)).unwrap();
        }
        // The last two are what an unquoted space would find.
        for name in [
            "my logs/a.log",
            "my logs/b c.log",
            "my logs/*",
            "-l.txt",
            "my",
            "logs/x.log",
        ] {
            std::fs::write(root.join(name), "").unwrap();
        }
        for (pattern, files, directories) in [
            (
                "my logs/*.log",
                &["my logs/a.log", "my logs/b c.log"][..],
                1,
            ),
            ("my\\ logs/?.log", &["my logs/a.log"], 0),
            ("my logs/[a-b]*c.log", &["my logs/b c.log"], 0),
            ("my logs/\\*", &["my logs/*"], 0),
            ("-*.txt", &["-l.txt"], 0),
            ("my log*", &[], 1),
            ("missing*", &[], 0),
            ("missing*\\", &[], 0),
        ] {
            let found = list(root, pattern);
            assert_eq!(
                found,
                (
                    files.iter().map(|file| file.to_string()).collect(),
                    directories
                ),
                "{pattern}"
            );
        }
        let in_home = list(root, "~/my logs/a.*").0;
        assert_eq!(in_home, [root.join("my logs/a.log").to_str().unwrap()]);
    }

    #[test]
    fn files_that_would_overwrite_each_other_are_noticed() {
        let files = |paths: &[&str]| {
            paths
                .iter()
                .map(|path| path.to_string())
                .collect::<Vec<_>>()
        };
        let same = files(&["/a/app.log", "/a/other.log", "/b/app.log"]);
        assert_eq!(same_name(&same), Some(("/a/app.log", "/b/app.log")));
        assert_eq!(same_name(&files(&["/a/app.log", "/b/other.log"])), None);
    }

    /// Patterns reach the remote shell unquoted, so only wildcards may be new.
    #[tokio::test]
    async fn a_source_may_hold_wildcards_but_no_other_shell_syntax() {
        let directory = tempfile::tempdir().unwrap();
        for (source, expected) in [
            ("/logs/*.log", "No nodes available"),
            ("/logs/[ab]?", "No nodes available"),
            ("/logs/*;id", "Invalid source path"),
            ("/logs/*$(id)", "Invalid source path"),
            ("/logs/../*", "Invalid source path"),
        ] {
            let params = FileTransferParams {
                nodes: Vec::new(),
                max_parallel: 1,
                key_path: None,
                strict_mode: StrictHostKeyChecking::Yes,
                use_agent: false,
                use_password: false,
                ssh_password: None,
                recursive: false,
                ssh_config: None,
                jump_hosts: None,
                ssh_connection_config_resolver: SshConnectionConfigResolver::default(),
                connect_timeout: None,
                batch: false,
            };
            // Listed names would be quoted and changed for a terminal.
            assert_eq!(params.executor(Vec::new()).tty_mode, CliTtyMode::Disable);
            let error = download_file(params, source, directory.path())
                .await
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{source}: {error}");
        }
    }
}
