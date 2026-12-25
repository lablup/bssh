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
use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::commands::error_format::format_connection_error;
use crate::executor::{CtrlC, ParallelExecutor, Upload, UploadEvent, UploadResult, no_result};
use crate::node::Node;
use crate::security::Password;
use crate::ssh::ssh_config::diagnostic::{escape_field, escape_path};
use crate::ssh::tokio_client::SshConnectionConfigResolver;
use crate::ssh::{CliTtyMode, SshConfig};
use crate::ui::OutputFormatter;
use crate::utils::fs::{SourceFiles, format_bytes, resolve_source_files};
use crate::utils::interruption;
use crate::utils::stdout;

pub struct FileTransferParams<'a> {
    pub nodes: Vec<Node>,
    pub max_parallel: usize,
    pub key_path: Option<&'a Path>,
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
    /// Print only errors and warnings.
    pub quiet: bool,
}

impl FileTransferParams<'_> {
    /// An executor for `nodes` with the connection settings of this transfer.
    pub(crate) fn executor(&self, nodes: Vec<Node>) -> ParallelExecutor {
        ParallelExecutor::new_with_all_options(
            nodes,
            self.max_parallel,
            self.key_path.map(|path| path.to_string_lossy().to_string()),
            None,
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

/// The path that SFTP uses for `path`. It starts in the home directory, so `~/` is
/// left out.
pub(super) fn without_home(path: &str) -> &str {
    match path.strip_prefix("~/") {
        Some("") => "./",
        Some(rest) => rest.trim_start_matches('/'),
        None => path,
    }
}

/// The directory whose structure below it is kept on the hosts.
fn base_directory(source: &Path) -> PathBuf {
    if source.is_dir() {
        return source.to_path_buf();
    }
    // For a pattern, the directories before the first wildcard.
    let is_pattern = |name: &OsStr| name.to_string_lossy().contains(['*', '?', '[']);
    let start: PathBuf = source
        .components()
        .take_while(|component| !is_pattern(component.as_os_str()))
        .collect();
    if start == source {
        source.parent().unwrap_or(source).to_path_buf()
    } else {
        start
    }
}

/// The remote path for each of `files`.
fn remote_paths(
    files: &[PathBuf],
    source: &Path,
    destination: &str,
    recursive: bool,
) -> Result<Vec<String>> {
    // How many files a directory has does not change what is made of it.
    let is_tree = recursive && source.is_dir();
    if !destination.ends_with('/') && files.len() == 1 && !is_tree {
        return Ok(vec![destination.to_string()]);
    }
    let base = recursive.then(|| base_directory(source));
    let directory = destination.trim_end_matches('/');
    files
        .iter()
        .map(|file| {
            let below_base = base.as_ref().and_then(|base| file.strip_prefix(base).ok());
            let name = match below_base {
                Some(path) if !path.as_os_str().is_empty() => path.as_os_str(),
                _ => file
                    .file_name()
                    .with_context(|| format!("Failed to get filename from {file:?}"))?,
            };
            Ok(format!("{directory}/{}", name.to_string_lossy()))
        })
        .collect()
}

/// Fail if two of `files` have the same remote path, because one would replace the
/// other. Whether the case of a name matters is only known to the hosts, so paths
/// that differ in nothing else are returned for a warning.
fn check_targets<'a>(
    files: &'a [PathBuf],
    remote_paths: &[String],
) -> Result<Option<(&'a Path, &'a Path)>> {
    let mut targets = HashMap::new();
    let mut without_case = HashMap::new();
    let mut similar = None;
    for (file, remote_path) in files.iter().zip(remote_paths) {
        if let Some(first) = targets.insert(remote_path, file) {
            anyhow::bail!(
                "{} and {} would both be uploaded to {}. Upload them to different directories",
                escape_path(first),
                escape_path(file),
                escape_field(remote_path)
            );
        }
        if let Some(first) = without_case.insert(remote_path.to_lowercase(), file) {
            similar.get_or_insert((first.as_path(), file.as_path()));
        }
    }
    Ok(similar)
}

/// The modes of the remote directories that a recursive upload makes from local ones.
/// Those that are only named by the destination have none.
fn directory_modes(
    files: &[PathBuf],
    source: &Path,
    remote_paths: &[String],
) -> HashMap<String, u32> {
    let base = base_directory(source);
    let is_tree = source.is_dir();
    let mut modes = HashMap::new();
    for (file, remote_path) in files.iter().zip(remote_paths) {
        let (mut local, mut remote) = (file.as_path(), remote_path.as_str());
        // From the file up to the source.
        while let (Some(directory), Some((parent, _))) = (local.parent(), remote.rsplit_once('/')) {
            let is_base = directory == base;
            let is_source = is_tree || !is_base;
            if !is_source || !directory.starts_with(&base) || modes.contains_key(parent) {
                break;
            }
            // Reading the files in it shows the reason of an error.
            if let Ok(metadata) = std::fs::metadata(directory) {
                modes.insert(parent.to_string(), metadata.permissions().mode() & 0o777);
            }
            if is_base {
                break;
            }
            (local, remote) = (directory, parent);
        }
    }
    modes
}

/// What is known about an upload to several hosts. It is shown in the order of the
/// files, however far each host is.
struct Progress {
    nodes: Vec<Node>,
    files: Arc<Vec<(PathBuf, String)>>,
    events: UnboundedReceiver<(usize, UploadEvent)>,
    /// Whether each host takes files, once it is known.
    ready: Vec<Option<Result<()>>>,
    /// The results of each file from each host.
    results: Vec<Vec<Option<Result<()>>>>,
    /// Hosts with directories that did not get their modes.
    mode_errors: Vec<(usize, anyhow::Error)>,
    /// Show only what failed.
    quiet: bool,
}

impl Progress {
    /// With `are_ready`, no host has to create directories first.
    fn new(
        nodes: Vec<Node>,
        files: Arc<Vec<(PathBuf, String)>>,
        events: UnboundedReceiver<(usize, UploadEvent)>,
        are_ready: bool,
        quiet: bool,
    ) -> Self {
        let none = || nodes.iter().map(|_| None).collect();
        Self {
            ready: nodes.iter().map(|_| are_ready.then_some(Ok(()))).collect(),
            results: files.iter().map(|_| none()).collect(),
            nodes,
            files,
            events,
            mode_errors: Vec::new(),
            quiet,
        }
    }

    /// Wait until `is_known`, or until all hosts are done.
    async fn receive_until(&mut self, is_known: impl Fn(&Self) -> bool) {
        while !is_known(self) {
            match self.events.recv().await {
                Some((node, UploadEvent::Ready(result))) => self.ready[node] = Some(result),
                Some((node, UploadEvent::File(file, result))) => {
                    self.results[file][node] = Some(result);
                }
                Some((node, UploadEvent::Modes(error))) => self.mode_errors.push((node, error)),
                None => return,
            }
        }
    }

    /// Show everything while it happens. Returns how many transfers succeeded and how
    /// many failed.
    async fn show(mut self) -> (usize, usize) {
        self.receive_until(|this| this.ready.iter().all(Option::is_some))
            .await;
        let mut hosts = Vec::new();
        let mut summaries = Vec::new();
        let ready = std::mem::take(&mut self.ready);
        for (index, (node, ready)) in self.nodes.iter().zip(ready).enumerate() {
            match ready.unwrap_or_else(|| Err(no_result())) {
                Ok(()) => hosts.push(index),
                Err(error) => summaries.push(UploadResult {
                    node: node.clone(),
                    result: Err(error),
                }),
            }
        }
        let mut failed = summaries.len() * self.files.len();
        let mut success = 0;
        let count = if hosts.is_empty() {
            0
        } else {
            self.files.len()
        };
        for file in 0..=count {
            let quiet = self.quiet;
            // Without all headers, a failure still tells its file.
            let failed_file = file
                .checked_sub(1)
                .filter(|_| quiet && summaries.iter().any(|summary| !summary.is_success()))
                .map(|file| self.files[file].clone());
            let next = (file < count && !quiet).then(|| self.files[file].clone());
            stdout::print_meanwhile(move || {
                if let Some((file, remote_path)) = failed_file {
                    print_header(&file, &remote_path);
                }
                for summary in summaries {
                    if !quiet || !summary.is_success() {
                        summary.print_summary();
                    }
                }
                if let Some((file, remote_path)) = next {
                    print_header(&file, &remote_path);
                }
            })
            .await;
            if file == count {
                break;
            }
            self.receive_until(|this| hosts.iter().all(|host| this.results[file][*host].is_some()))
                .await;
            summaries = Vec::new();
            for host in &hosts {
                let result = self.results[file][*host].take();
                let result = result.unwrap_or_else(|| Err(no_result()));
                *(if result.is_ok() {
                    &mut success
                } else {
                    &mut failed
                }) += 1;
                let node = self.nodes[*host].clone();
                summaries.push(UploadResult { node, result });
            }
        }
        self.receive_until(|_| false).await;
        self.mode_errors.sort_by_key(|(node, _)| *node);
        for (node, error) in self.mode_errors {
            crate::warningln!(
                "Warning: the owner can write to more directories on {} than to their sources: {}",
                self.nodes[node],
                format_connection_error(&error)
            );
        }
        (success, failed)
    }
}

fn print_header(file: &Path, remote_path: &str) {
    crate::outln!(
        "\n{} {} {} {} {}",
        "▶".cyan(),
        "Uploading".cyan(),
        escape_path(file),
        "→".dimmed(),
        escape_field(remote_path).green()
    );
}

/// The directories that hold `remote_paths`, each one once.
fn parents(remote_paths: &[String]) -> Vec<String> {
    let mut parents: Vec<_> = remote_paths
        .iter()
        .filter_map(|path| path.rsplit_once('/'))
        .map(|(parent, _)| parent.to_string())
        .filter(|parent| !parent.is_empty() && parent != ".")
        .collect();
    parents.sort_unstable();
    parents.dedup();
    parents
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
    let start = validated_destination.split('/').next().unwrap_or_default();
    // SFTP would create a directory with this name.
    anyhow::ensure!(
        start == "~" || !start.starts_with('~') || start == validated_destination,
        "Invalid destination path: {destination}: the home directory of another user is not \
         supported. Use './{destination}' if the name starts with '~'"
    );

    // Collect all files matching the pattern
    let SourceFiles {
        mut files,
        empty_directories,
        directories,
        skipped,
    } = resolve_source_files(&validated_source, params.recursive)?;
    if skipped > 0 {
        crate::warningln!(
            "Warning: {skipped} links or special files in {} are not uploaded",
            escape_path(&validated_source)
        );
    }
    if directories > 0 {
        crate::warningln!(
            "Warning: {directories} directories that match {} are not uploaded. Use -r to upload them",
            escape_path(&validated_source)
        );
    }

    if files.is_empty() {
        anyhow::bail!("No files found matching pattern: {source:?}");
    }

    // A path in each empty directory takes part in everything but the upload.
    let count = files.len();
    files.extend(empty_directories.iter().map(|path| path.join("none")));
    let mut remote_paths = remote_paths(
        &files,
        &validated_source,
        without_home(&validated_destination),
        params.recursive,
    )?;
    let directories = parents(&remote_paths);
    let modes = if params.recursive {
        directory_modes(&files, &validated_source, &remote_paths)
    } else {
        HashMap::new()
    };
    files.truncate(count);
    remote_paths.truncate(count);
    // Before the first upload, so that nothing is left half done.
    if let Some((first, second)) = check_targets(&files, &remote_paths)? {
        crate::warningln!(
            "Warning: the names of {} and {} differ only in case. A host whose file system ignores case keeps only one of them",
            escape_path(first),
            escape_path(second)
        );
    }
    stdout::go_on_when_closed();

    if !params.quiet {
        crate::outln!(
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
            crate::outln!(
                "  {} {} ({})",
                "•".dimmed(),
                escape_path(file),
                size.yellow()
            );
        }
        crate::outln!(
            "{} {}\n",
            "Destination:".bold(),
            validated_destination.green()
        );
    }

    // Covers all files, so that a press between two of them is not lost.
    let mut ctrl_c = CtrlC::listen(params.batch)?;

    // One file takes care of its directory itself.
    let directories = if files.len() > 1 || !modes.is_empty() {
        directories
    } else {
        Vec::new()
    };
    let are_ready = directories.is_empty();
    let files: Arc<Vec<_>> = Arc::new(files.into_iter().zip(remote_paths).collect());
    let hosts = params.executor(params.nodes.clone()).start_upload(Upload {
        files: Arc::clone(&files),
        directories,
        modes,
    })?;
    let show = async |events| {
        let (nodes, files) = (params.nodes.clone(), Arc::clone(&files));
        Progress::new(nodes, files, events, are_ready, params.quiet)
            .show()
            .await
    };
    let (success, failed) = hosts.finish("uploads", &mut ctrl_c, show).await;

    if !params.quiet {
        crate::outln!(
            "{}",
            OutputFormatter::format_transfer_summary(
                params.nodes.len(),
                files.len(),
                success,
                failed
            )
        );
    }
    stdout::finish();

    if failed > 0 {
        std::process::exit(interruption::exit_code(1));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn targets(source: &Path, destination: &str, recursive: bool) -> Vec<String> {
        let mut files = resolve_source_files(source, recursive).unwrap().files;
        files.sort();
        remote_paths(&files, source, destination, recursive).unwrap()
    }

    #[test]
    fn a_tree_keeps_its_structure() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for name in ["tree/one", "tree/two", "single"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
        }
        for name in ["tree/top", "tree/one/a", "tree/two/a", "single/a"] {
            std::fs::write(root.join(name), "").unwrap();
        }
        let below = ["/d/one/a", "/d/top", "/d/two/a"];
        for destination in ["/d", "/d/"] {
            assert_eq!(targets(&root.join("tree"), destination, true), below);
            assert_eq!(targets(&root.join("tree/*"), destination, true), below);
            assert_eq!(targets(&root.join("single"), destination, true), ["/d/a"]);
        }
        let pattern = root.join("tree/*/a");
        assert_eq!(targets(&pattern, "/d", true), ["/d/one/a", "/d/two/a"]);
        assert_eq!(targets(&pattern, "/d", false), ["/d/a", "/d/a"]);
        let file = root.join("tree/top");
        assert_eq!(targets(&file, "/d", true), ["/d"]);
        assert_eq!(targets(&file, "/d/", true), ["/d/top"]);
        assert_eq!(targets(&file, "/", false), ["/top"]);
    }

    #[test]
    fn the_same_target_is_noticed() {
        let files = [PathBuf::from("x/a"), PathBuf::from("y/a")];
        let paths = |second: &str| ["/d/a".to_string(), second.to_string()];
        let error = check_targets(&files, &paths("/d/a")).unwrap_err();
        for text in ["x/a", "y/a", "/d/a"] {
            assert!(error.to_string().contains(text), "{error}");
        }
        assert!(check_targets(&files, &paths("/d/A")).unwrap().is_some());
        assert!(check_targets(&files, &paths("/d/b")).unwrap().is_none());
    }

    #[test]
    fn only_directories_that_may_be_missing_are_created() {
        let paths = ["/a", "./a", "a", "/d/b/x", "/d/x", "/d/y", "d/x"];
        assert_eq!(parents(&paths.map(String::from)), ["/d", "/d/b", "d"]);
        for (path, expected) in [("~/a", "a"), ("~/", "./"), ("/~/a", "/~/a"), ("~", "~")] {
            assert_eq!(without_home(path), expected);
        }
    }
}
