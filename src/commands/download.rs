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
use crate::executor::{self, CtrlC, DownloadResult, Jobs};
use crate::node::Node;
use crate::ssh::ssh_config::diagnostic::escape_field;
use crate::ssh::tokio_client::{RemoteKind, SftpClient};
use crate::ui::OutputFormatter;
use crate::utils::interruption;
use crate::utils::output::local_directories;
use crate::utils::stdout;

use super::remote_pattern::{Listing, find};
use super::upload::{FileTransferParams, without_home};

/// Characters that make a remote path a pattern, or belong to one.
const WILDCARDS: [char; 4] = ['*', '?', '[', ']'];

/// Two files that would be saved under the same name.
fn same_name(files: &[String]) -> Option<(&str, &str)> {
    let mut seen = HashMap::new();
    files.iter().find_map(|file| {
        let name = Path::new(file).file_name()?.to_string_lossy();
        // The usual file systems of macOS do not tell the case of names apart.
        let name = if cfg!(target_os = "macos") {
            name.to_lowercase()
        } else {
            name.into_owned()
        };
        let earlier = seen.insert(name, file.as_str())?;
        Some((earlier, file.as_str()))
    })
}

pub async fn download_file(
    params: FileTransferParams<'_>,
    source: &str,
    destination: &Path,
) -> Result<()> {
    // Security: Validate the remote source path. Only here it may be a pattern.
    crate::security::validate_remote_path(&source.replace(WILDCARDS, "_"))
        .with_context(|| format!("Invalid source path: {source}"))?;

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

    // Covers all steps, so that a press between two of them is not lost.
    let mut ctrl_c = CtrlC::listen(params.batch)?;
    stdout::go_on_when_closed();

    // SFTP starts in the home directory of the user.
    let path = without_home(source);
    let failed = if source.contains(['*', '?', '[']) {
        download_pattern(&params, path, source, &validated_destination, &mut ctrl_c).await?
    } else if params.recursive {
        download_recursively(&params, path, &validated_destination, &mut ctrl_c).await?
    } else {
        print_header(source, params.nodes.len(), &validated_destination);
        let results = params
            .executor(params.nodes.clone())
            .download_files_until_interrupted(
                vec![path.to_string()],
                &validated_destination,
                &mut ctrl_c,
            )
            .await?;
        print_results(&results, params.nodes.len(), 1)
    };
    stdout::finish();
    if failed > 0 {
        std::process::exit(interruption::exit_code(1));
    }
    Ok(())
}

fn print_header(source: &str, nodes: usize, destination: &Path) {
    crate::outln!(
        "\n{} {} {} from {} nodes to {} {}\n",
        "▶".cyan(),
        "Downloading".cyan().bold(),
        source.green(),
        nodes.to_string().yellow(),
        destination.display(),
        "(SFTP)".dimmed()
    );
}

/// Print what happened to `files` from `nodes`, and return how many failed.
fn print_results(results: &[DownloadResult], nodes: usize, files: usize) -> usize {
    for result in results {
        result.print_summary();
    }
    let success = results.iter().filter(|result| result.is_success()).count();
    let failed = results.len() - success;
    crate::outln!(
        "{}",
        OutputFormatter::format_transfer_summary(nodes, files, success, failed)
    );
    failed
}

/// Download what `source` is on each node, a directory or a file. Returns how many
/// nodes failed.
async fn download_recursively(
    params: &FileTransferParams<'_>,
    source: &str,
    destination: &Path,
    ctrl_c: &mut CtrlC,
) -> Result<usize> {
    let path = source.to_string();
    let find_kind = move |sftp: SftpClient| {
        let path = path.clone();
        async move {
            let kind = sftp.kind(&path).await;
            kind.with_context(|| format!("Cannot find out what {path} is"))
        }
    };
    let kinds = params
        .executor(params.nodes.clone())
        .run_sftp("downloads", find_kind, ctrl_c)
        .await?;

    // The names are those of all nodes, whatever the source is on each of them.
    let directory_names = local_directories(&params.nodes);
    let file_names = executor::local_names_of(&params.nodes, &[source.to_string()]);
    let mut directories = Vec::new();
    let mut files = Vec::new();
    let mut results = Vec::new();
    for (index, (node, kind)) in params.nodes.iter().zip(kinds).enumerate() {
        let node = node.clone();
        match kind {
            Ok(RemoteKind::Directory) => {
                directories.push((node, destination.join(&directory_names[index])));
            }
            Ok(_) => {
                files.push((node, destination.join(&file_names[index][0])));
            }
            Err(error) => results.push(DownloadResult {
                node,
                result: Err(error),
            }),
        }
    }

    let mut success = 0;
    let mut failed = 0;
    if !directories.is_empty() {
        crate::outln!(
            "\n{} {} {} from {} nodes {}\n",
            "▶".cyan(),
            "Recursively downloading directory".cyan().bold(),
            source.green(),
            directories.len().to_string().yellow(),
            "(SFTP)".dimmed()
        );
    }
    for (completed, (node, local_path)) in directories.iter().enumerate() {
        let jobs = Jobs::in_sequence("downloads", directories.len() - completed, completed);
        let download = download_directory(params, node, source, local_path);
        match ctrl_c.wait_for(download, &jobs).await {
            Ok(skipped) => {
                crate::outln!(
                    "  {} {}",
                    "●".green(),
                    "Successfully downloaded directory".green()
                );
                if skipped > 0 {
                    crate::warningln!(
                        "Warning: {skipped} links or special files on {node} are not downloaded"
                    );
                }
                success += 1;
            }
            Err(error) => {
                crate::outln!(
                    "  {} {} {}",
                    "●".red(),
                    "Failed to download directory:".red(),
                    format_connection_error(&error).dimmed()
                );
                failed += 1;
            }
        }
    }
    if !files.is_empty() {
        print_header(source, files.len(), destination);
        let downloaded = params
            .executor(params.nodes.clone())
            .download_file_to(source, files, ctrl_c)
            .await?;
        results.extend(downloaded);
    }
    for result in &results {
        result.print_summary();
        if result.is_success() {
            success += 1;
        } else {
            failed += 1;
        }
    }
    crate::outln!(
        "{}",
        OutputFormatter::format_summary(params.nodes.len(), success, failed)
    );
    Ok(failed)
}

/// Download the directory `source` of `node` to `local_path`. Returns how many
/// links and special files were left out.
async fn download_directory(
    params: &FileTransferParams<'_>,
    node: &Node,
    source: &str,
    local_path: &Path,
) -> Result<usize> {
    crate::outln!(
        "\n{} {} {} {} {:?}",
        "▶".cyan(),
        "Downloading from".cyan(),
        node.to_string().bold(),
        "to".dimmed(),
        local_path
    );
    let key_path = params.key_path.map(|path| path.to_string_lossy());
    let resolver = &params.ssh_connection_config_resolver;
    executor::download_dir_from_node(
        node.clone(),
        source,
        local_path,
        key_path.as_deref(),
        None,
        params.use_agent,
        params.use_password,
        params.jump_hosts.as_deref(),
        params.connect_timeout,
        params.ssh_config,
        params.ssh_password.clone(),
        &resolver.resolve_for_node(node),
        resolver,
    )
    .await
}

/// Download the files that match `pattern` on the first node from all nodes.
/// `source` is the pattern as the user gave it. Returns how many downloads failed.
async fn download_pattern(
    params: &FileTransferParams<'_>,
    pattern: &str,
    source: &str,
    destination: &Path,
    ctrl_c: &mut CtrlC,
) -> Result<usize> {
    crate::outln!(
        "Resolving glob pattern '{source}' for {} nodes...",
        params.nodes.len()
    );

    // The first node decides which files all of them are asked for
    let first_node = params
        .nodes
        .first()
        .ok_or_else(|| anyhow::anyhow!("No nodes available"))?;
    let wanted = pattern.to_string();
    let find = move |sftp: SftpClient| {
        let wanted = wanted.clone();
        async move { find(&sftp, &wanted).await }
    };
    let mut listings = params
        .executor(vec![first_node.clone()])
        .run_sftp("downloads", find, ctrl_c)
        .await?;
    let Listing {
        files,
        directories,
        ignored,
        unreadable,
    } = listings
        .pop()
        .ok_or_else(|| anyhow::anyhow!("No result from {first_node}"))?
        .with_context(|| format!("Failed to list files on {first_node}"))?;

    if let Some(path) = ignored.first() {
        let start: String = path.chars().take(100).collect();
        crate::outln!(
            "{} {} path(s) on {first_node} that are not usable names of matching files, such as \"{}\"",
            "Ignoring".yellow(),
            ignored.len(),
            escape_field(&start)
        );
    }
    if directories > 0 {
        crate::outln!(
            "{} {directories} matching directories. Use -r with the path of a directory to download it.",
            "Skipping".yellow()
        );
    }
    if files.is_empty() {
        if let Some(reason) = unreadable.first() {
            anyhow::bail!(
                "Cannot list files matching pattern {source} on {first_node}: {}",
                escape_field(reason)
            );
        }
        anyhow::bail!("No files found matching pattern: {source}");
    }
    for reason in &unreadable {
        crate::warningln!(
            "Warning: cannot read a directory on {first_node}, files may be missing: {}",
            escape_field(reason)
        );
    }
    if let Some((first, second)) = same_name(&files) {
        anyhow::bail!(
            "{first} and {second} would be saved under the same name. Use a pattern that matches only one of them"
        );
    }

    crate::outln!(
        "\n{} {} {} file(s) matching pattern:",
        "▶".cyan(),
        "Found".bold(),
        files.len().to_string().yellow()
    );
    for file in &files {
        crate::outln!("  {} {}", "•".dimmed(), file.cyan());
    }
    crate::outln!("{} {}\n", "Destination:".bold(), destination.display());

    let count = files.len();
    let results = params
        .executor(params.nodes.clone())
        .download_files_until_interrupted(files, destination, ctrl_c)
        .await?;
    Ok(print_results(&results, params.nodes.len(), count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::CliTtyMode;
    use crate::ssh::tokio_client::SshConnectionConfigResolver;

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
        let differs_in_case = files(&["/a/README", "/a/readme"]);
        assert_eq!(
            same_name(&differs_in_case).is_some(),
            cfg!(target_os = "macos")
        );
    }

    #[tokio::test]
    async fn a_source_may_hold_wildcards_but_no_other_shell_syntax() {
        let directory = tempfile::tempdir().unwrap();
        for (source, expected) in [
            ("/logs/*.log", "No nodes available"),
            ("/logs/[ab]?", "No nodes available"),
            ("/logs/*;id", "Invalid source path"),
            ("/logs/*$(id)", "Invalid source path"),
            ("/logs/*'", "Invalid source path"),
            ("/logs/*\nid", "Invalid source path"),
            ("/logs/../*", "Invalid source path"),
        ] {
            let params = FileTransferParams {
                nodes: Vec::new(),
                max_parallel: 1,
                key_path: None,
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
            assert_eq!(params.executor(Vec::new()).tty_mode, CliTtyMode::Disable);
            let error = download_file(params, source, directory.path())
                .await
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{source}: {error}");
        }
    }
}
