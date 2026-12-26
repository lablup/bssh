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
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::fs;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::commands::error_format::format_connection_error;
use crate::executor::{self, CtrlC, DownloadEvent, DownloadResult, Jobs};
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
        if !params.quiet {
            print_header(source, params.nodes.len(), &validated_destination);
        }
        let results = params
            .executor(params.nodes.clone())
            .download_files_until_interrupted(
                vec![path.to_string()],
                &validated_destination,
                None,
                &mut ctrl_c,
            )
            .await?;
        print_results(&results, params.nodes.len(), 1, params.quiet)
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

/// Print what happened to `files` from `nodes`, only errors with `quiet`, and return
/// how many failed.
fn print_results(results: &[DownloadResult], nodes: usize, files: usize, quiet: bool) -> usize {
    for result in results {
        if !quiet || !result.is_success() {
            result.print_summary();
        }
    }
    let success = results.iter().filter(|result| result.is_success()).count();
    let failed = results.len() - success;
    if !quiet {
        crate::outln!(
            "{}",
            OutputFormatter::format_transfer_summary(nodes, files, success, failed)
        );
    }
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
    let directories = local_directories(&params.nodes);
    let directories: Vec<_> = directories
        .iter()
        .map(|name| destination.join(name))
        .collect();
    let hosts = params
        .executor(params.nodes.clone())
        .start_recursive_download(source, directories.clone(), destination)?;
    let show = async |events| {
        let progress = RecursiveProgress {
            nodes: params.nodes.clone(),
            events,
            kinds: params.nodes.iter().map(|_| None).collect(),
            directories: params.nodes.iter().map(|_| None).collect(),
            files: params.nodes.iter().map(|_| None).collect(),
            quiet: params.quiet,
        };
        progress.show(source, destination, directories).await
    };
    let (success, failed) = hosts.finish("downloads", ctrl_c, show).await;
    if !params.quiet {
        crate::outln!(
            "{}",
            OutputFormatter::format_summary(params.nodes.len(), success, failed)
        );
    }
    Ok(failed)
}

/// What is known about a recursive download from several hosts. It is shown in the
/// order of the hosts, however far each one is.
struct RecursiveProgress {
    nodes: Vec<Node>,
    events: UnboundedReceiver<(usize, DownloadEvent)>,
    /// What the source is on each host.
    kinds: Vec<Option<Result<RemoteKind>>>,
    directories: Vec<Option<Result<usize>>>,
    files: Vec<Option<Result<PathBuf>>>,
    /// Show only what failed.
    quiet: bool,
}

impl RecursiveProgress {
    /// Wait until `is_known`, or until all hosts are done.
    async fn receive_until(&mut self, is_known: impl Fn(&Self) -> bool) {
        while !is_known(self) {
            match self.events.recv().await {
                Some((node, DownloadEvent::Kind(kind))) => self.kinds[node] = Some(kind),
                Some((node, DownloadEvent::Directory(result))) => {
                    self.directories[node] = Some(result);
                }
                Some((node, DownloadEvent::File(result))) => self.files[node] = Some(result),
                None => return,
            }
        }
    }

    /// Show everything while it happens. Returns how many hosts succeeded and how
    /// many failed.
    async fn show(
        mut self,
        source: &str,
        destination: &Path,
        local_paths: Vec<PathBuf>,
    ) -> (usize, usize) {
        self.receive_until(|this| this.kinds.iter().all(Option::is_some))
            .await;
        let (mut directories, mut files, mut results) = (Vec::new(), Vec::new(), Vec::new());
        for (index, kind) in std::mem::take(&mut self.kinds).into_iter().enumerate() {
            match kind.unwrap_or_else(|| Err(executor::no_result())) {
                Ok(RemoteKind::Directory) => directories.push(index),
                Ok(_) => files.push(index),
                Err(error) => results.push(DownloadResult {
                    node: self.nodes[index].clone(),
                    result: Err(error),
                }),
            }
        }

        let (mut success, mut failed) = (0, 0);
        let quiet = self.quiet;
        if !directories.is_empty() && !quiet {
            let (source, count) = (source.to_string(), directories.len());
            stdout::print_meanwhile(move || {
                crate::outln!(
                    "\n{} {} {} from {} nodes {}\n",
                    "▶".cyan(),
                    "Recursively downloading directory".cyan().bold(),
                    source.green(),
                    count.to_string().yellow(),
                    "(SFTP)".dimmed()
                );
            })
            .await;
        }
        for index in directories {
            let node = self.nodes[index].clone();
            let (name, local_path) = (node.to_string(), local_paths[index].clone());
            if !quiet {
                stdout::print_meanwhile(move || {
                    crate::outln!(
                        "\n{} {} {} {} {:?}",
                        "▶".cyan(),
                        "Downloading from".cyan(),
                        name.bold(),
                        "to".dimmed(),
                        local_path
                    );
                })
                .await;
            }
            self.receive_until(|this| this.directories[index].is_some())
                .await;
            let result = self.directories[index].take();
            let result = result.unwrap_or_else(|| Err(executor::no_result()));
            if result.is_ok() {
                success += 1;
            } else {
                failed += 1;
            }
            stdout::print_meanwhile(move || print_directory_result(&node, result, quiet)).await;
        }
        if !files.is_empty() && !quiet {
            let (source, count) = (source.to_string(), files.len());
            let destination = destination.to_path_buf();
            stdout::print_meanwhile(move || print_header(&source, count, &destination)).await;
        }
        self.receive_until(|this| files.iter().all(|index| this.files[*index].is_some()))
            .await;
        for index in files {
            let result = self.files[index].take();
            results.push(DownloadResult {
                node: self.nodes[index].clone(),
                result: result.unwrap_or_else(|| Err(executor::no_result())),
            });
        }
        success += results.iter().filter(|result| result.is_success()).count();
        failed += results.iter().filter(|result| !result.is_success()).count();
        stdout::print_meanwhile(move || {
            for result in results {
                if !quiet || !result.is_success() {
                    result.print_summary();
                }
            }
        })
        .await;
        (success, failed)
    }
}

/// Print what became of a directory of `node`. With success, this is how many entries
/// were left out.
fn print_directory_result(node: &Node, result: Result<usize>, quiet: bool) {
    match result {
        Ok(skipped) => {
            if !quiet {
                crate::outln!(
                    "  {} {}",
                    "●".green(),
                    "Successfully downloaded directory".green()
                );
            }
            if skipped > 0 {
                crate::warningln!(
                    "Warning: {skipped} links or special files on {node} are not downloaded"
                );
            }
        }
        Err(error) => {
            if quiet {
                // The line with the name of the host is not shown.
                crate::outln!("{} {}:", "●".red(), node.to_string().bold());
            }
            crate::outln!(
                "  {} {} {}",
                "●".red(),
                "Failed to download directory:".red(),
                format_connection_error(&error).dimmed()
            );
        }
    }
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
    if !params.quiet {
        crate::outln!(
            "Resolving glob pattern '{source}' for {} nodes...",
            params.nodes.len()
        );
    }

    // The first node decides which files all of them are asked for
    let first_node = params
        .nodes
        .first()
        .ok_or_else(|| anyhow::anyhow!("No nodes available"))?;
    let wanted = pattern.to_string();
    let find = move |sftp: Arc<SftpClient>| {
        let wanted = wanted.clone();
        async move { find(&sftp, &wanted).await }
    };
    let executor = params.executor(params.nodes.clone());
    let mut session = executor.transfer_session(first_node);
    let search = tokio::spawn(async move {
        let listing = session.run(find).await;
        // If there is no file to download, this was all.
        session.flush().await;
        (session, listing)
    });
    let jobs = Jobs::new("downloads", std::slice::from_ref(&search));
    let (session, listing) = ctrl_c
        .wait_for(search, &jobs)
        .await
        .with_context(|| format!("No result from {first_node}"))?;
    let Listing {
        files,
        directories,
        ignored,
        unreadable,
    } = listing.with_context(|| format!("Failed to list files on {first_node}"))?;

    if let Some(path) = ignored.first()
        && !params.quiet
    {
        let start: String = path.chars().take(100).collect();
        crate::outln!(
            "{} {} path(s) on {first_node} that are not usable names of matching files, such as \"{}\"",
            "Ignoring".yellow(),
            ignored.len(),
            escape_field(&start)
        );
    }
    if directories > 0 && !params.quiet {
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

    if !params.quiet {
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
    }

    let count = files.len();
    let results = executor
        .download_files_until_interrupted(files, destination, Some(session), ctrl_c)
        .await?;
    Ok(print_results(
        &results,
        params.nodes.len(),
        count,
        params.quiet,
    ))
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
            // Only SFTP reads the path, so a quote is part of the name.
            ("/logs/*'", "No nodes available"),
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
                quiet: false,
            };
            assert_eq!(params.executor(Vec::new()).tty_mode, CliTtyMode::Disable);
            let error = download_file(params, source, directory.path())
                .await
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{source}: {error}");
        }
    }
}
