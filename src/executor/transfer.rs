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

//! File transfers, each host with one connection for all its files.
//!
//! The hosts work independently of each other and report to the caller, which can
//! show the results in the order of the files.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result};
use futures::future::{FutureExt as _, join_all};
use indicatif::ProgressBar;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;

use crate::node::Node;
use crate::ssh::tokio_client::file_transfer::{
    Attempts, download_file_with, download_tree, make_directories, restrict_directories,
    upload_file_with,
};
use crate::ssh::tokio_client::local_files::Created;
use crate::ssh::tokio_client::transfer_session::{NoAnswer, TransferSession};
use crate::ssh::tokio_client::{Error, RemoteKind, SftpClient, SshConnectionConfig};
use crate::ui::Colorize;
use crate::utils::output::local_names;
use crate::utils::progress::new_multi_progress;

use super::connection_manager::connect_for_transfer;
use super::ctrl_c::{CtrlC, Jobs};
use super::execution_strategy::{create_progress_style, setup_progress_bar, short_error};
use super::parallel::ParallelExecutor;
use super::result_types::{DownloadResult, UploadResult};

/// What to upload to each host.
#[derive(Default)]
pub(crate) struct Upload {
    /// Local files and their remote paths.
    pub(crate) files: Arc<Vec<(PathBuf, String)>>,
    /// Remote directories to create before the files.
    pub(crate) directories: Vec<String>,
    /// The modes of those that are copies of local directories.
    pub(crate) modes: HashMap<String, u32>,
}

pub(crate) enum UploadEvent {
    /// The directories are there, or there will be no files. The first event, if there
    /// are directories to create.
    Ready(Result<()>),
    /// What became of the file with this index.
    File(usize, Result<()>),
    /// Some directories did not get their modes. The last event.
    Modes(anyhow::Error),
}

pub(crate) enum DownloadEvent {
    /// What the source is, before one of the others.
    Kind(Result<RemoteKind>),
    File(Result<PathBuf>),
    /// How many links and special files were left out.
    Directory(Result<usize>),
}

/// Hosts at work, which send events with the index of their node.
pub(crate) struct Hosts<E> {
    tasks: Vec<JoinHandle<()>>,
    events: mpsc::UnboundedReceiver<(usize, E)>,
}

impl<E> Hosts<E> {
    /// Give `show` the events until all hosts are done, and handle Ctrl+C meanwhile.
    pub(crate) async fn finish<T>(
        self,
        what: &'static str,
        ctrl_c: &mut CtrlC,
        show: impl AsyncFnOnce(mpsc::UnboundedReceiver<(usize, E)>) -> T,
    ) -> T {
        let jobs = Jobs::new(what, &self.tasks);
        let work = async {
            let output = show(self.events).await;
            for failed in join_all(self.tasks).await {
                if let Err(error) = failed {
                    tracing::error!("Task failed during {what}: {error}");
                }
            }
            output
        };
        ctrl_c.wait_for(work, &jobs).await
    }
}

impl<T> Hosts<(usize, Result<T>)> {
    /// The results of `files` files, each with all hosts in their order.
    async fn collect(
        self,
        files: usize,
        what: &'static str,
        ctrl_c: &mut CtrlC,
    ) -> Vec<Vec<Result<T>>> {
        let hosts = self.tasks.len();
        let mut results: Vec<Vec<_>> = (0..files)
            .map(|_| (0..hosts).map(|_| None).collect())
            .collect();
        let receive = async |mut events: mpsc::UnboundedReceiver<(usize, (usize, _))>| {
            while let Some((host, (file, result))) = events.recv().await {
                results[file][host] = Some(result);
            }
        };
        self.finish(what, ctrl_c, receive).await;
        results.into_iter().map(complete).collect()
    }
}

/// Where the task of a host reports to.
struct Reporter<E> {
    index: usize,
    /// The address in messages.
    host: String,
    /// How many hosts there are.
    hosts: usize,
    events: mpsc::UnboundedSender<(usize, E)>,
    bar: ProgressBar,
}

impl<E> Reporter<E> {
    fn send(&self, event: E) {
        // Without a receiver, the run is at its end.
        let _ = self.events.send((self.index, event));
    }

    /// Show that `done` of `count` files are through.
    fn show_progress(&self, what: &str, done: usize, count: usize) {
        let text = if count > 1 {
            format!("{what} (SFTP)... {done}/{count}")
        } else {
            format!("{what} (SFTP)...")
        };
        self.bar.set_message(format!("{}", text.blue()));
    }

    fn finish(&self, what: &str, failed: Option<String>) {
        let text = match failed {
            None => format!("{} {}", "●".green(), what.green()),
            Some(error) => format!("{} {}", "●".red(), error.red()),
        };
        self.bar.finish_with_message(text);
    }
}

/// The error that stands for a host without a result.
pub(crate) fn no_result() -> anyhow::Error {
    anyhow::anyhow!("The transfer ended without a result")
}

/// `results` of files by index, with an error for those that are missing.
fn complete<T>(results: Vec<Option<Result<T>>>) -> Vec<Result<T>> {
    let results = results.into_iter();
    results
        .map(|result| result.unwrap_or_else(|| Err(no_result())))
        .collect()
}

/// The names of the local files for each of `remote_paths` from each of `nodes`.
fn local_names_of(nodes: &[Node], remote_paths: &[String]) -> Vec<Vec<String>> {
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
    /// A session with `node`, which logs in when it is used.
    pub(crate) fn transfer_session(&self, node: &Node) -> TransferSession {
        let key_path = self.key_path.clone();
        let strict_mode = self.strict_mode;
        let (use_agent, use_password) = (self.use_agent, self.use_password);
        let jump_hosts = self.jump_hosts.clone();
        let connect_timeout = self.connect_timeout;
        let ssh_config = self.ssh_config.clone();
        let password = self.ssh_password.clone();
        let connection_config = self.connection_config_for_node(node);
        let resolver = self.ssh_connection_config_resolver.clone();
        let host = node.to_string();
        let node = node.clone();
        let settings = Arc::new((node, key_path, jump_hosts, ssh_config));
        let settings = (settings, Arc::new((connection_config, resolver)));
        let connect = move |same_server| {
            let (settings, password) = (settings.clone(), password.clone());
            async move {
                let (login, connection) = settings;
                let (node, key_path, jump_hosts, ssh_config) = &*login;
                let (connection_config, resolver) = &*connection;
                let connection_config = &SshConnectionConfig {
                    same_server,
                    ..connection_config.clone()
                };
                connect_for_transfer(
                    node,
                    key_path.as_deref(),
                    strict_mode,
                    use_agent,
                    use_password,
                    jump_hosts.as_deref(),
                    connect_timeout,
                    ssh_config.as_ref(),
                    password,
                    connection_config,
                    resolver,
                )
                .await
            }
            .boxed()
        };
        TransferSession::new(host, Box::new(connect))
    }

    /// Start a task for each node that runs `work` in its session. The first node
    /// can have one already.
    fn start<E, F, W>(&self, mut first: Option<TransferSession>, mut work: F) -> Result<Hosts<E>>
    where
        E: Send + 'static,
        F: FnMut(TransferSession, Reporter<E>) -> W,
        W: Future<Output = TransferSession> + Send + 'static,
    {
        let semaphore = Arc::new(Semaphore::new(self.max_parallel));
        let progress = new_multi_progress();
        let style = create_progress_style()?;
        let (sender, events) = mpsc::unbounded_channel();
        let tasks = self.nodes.iter().enumerate().map(|(index, node)| {
            // The first nodes come first, whatever task runs first. One of them may be
            // logged in already.
            let place = Arc::clone(&semaphore).try_acquire_owned().ok();
            let session = first.take().unwrap_or_else(|| self.transfer_session(node));
            let bar = setup_progress_bar(&progress, node, style.clone(), "Connecting...");
            let events = sender.clone();
            let hosts = self.nodes.len();
            let work = work(
                session,
                Reporter {
                    index,
                    host: node.host.clone(),
                    hosts,
                    events,
                    bar,
                },
            );
            let semaphore = Arc::clone(&semaphore);
            tokio::spawn(async move {
                let _place = match place {
                    Some(place) => Ok(place),
                    None => semaphore.acquire_owned().await,
                };
                work.await.flush().await;
            })
        });
        Ok(Hosts {
            tasks: tasks.collect(),
            events,
        })
    }

    /// Start to upload the same to all nodes.
    pub(crate) fn start_upload(&self, upload: Upload) -> Result<Hosts<UploadEvent>> {
        let upload = Arc::new(upload);
        self.start(None, |session, reporter| {
            upload_to_host(session, Arc::clone(&upload), reporter)
        })
    }

    /// [`Self::upload_file`] as one of several steps that share a listener.
    pub(crate) async fn upload_file_until_interrupted(
        &self,
        local_path: &Path,
        remote_path: &str,
        ctrl_c: &mut CtrlC,
    ) -> Result<Vec<UploadResult>> {
        let upload = Upload {
            files: Arc::new(vec![(local_path.to_path_buf(), remote_path.to_string())]),
            ..Default::default()
        };
        let mut results: Vec<_> = self.nodes.iter().map(|_| None).collect();
        let show = async |mut events: mpsc::UnboundedReceiver<_>| {
            while let Some((index, event)) = events.recv().await {
                if let UploadEvent::File(_, result) = event {
                    results[index] = Some(result);
                }
            }
        };
        let hosts = self.start_upload(upload)?;
        hosts.finish("uploads", ctrl_c, show).await;
        let nodes = self.nodes.iter().cloned();
        Ok(nodes
            .zip(complete(results))
            .map(|(node, result)| UploadResult { node, result })
            .collect())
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

    /// Download multiple files from all nodes, with one connection to each node. The
    /// results are in the order of the files, and those of a file in the order of the
    /// nodes.
    pub async fn download_files(
        &self,
        remote_paths: Vec<String>,
        local_dir: &Path,
    ) -> Result<Vec<DownloadResult>> {
        let mut ctrl_c = CtrlC::listen(self.batch)?;
        self.download_files_until_interrupted(remote_paths, local_dir, None, &mut ctrl_c)
            .await
    }

    /// [`Self::download_files`] as one of several steps that share a listener. `first`
    /// is the session with the first node, if there is one.
    pub(crate) async fn download_files_until_interrupted(
        &self,
        remote_paths: Vec<String>,
        local_dir: &Path,
        first: Option<TransferSession>,
        ctrl_c: &mut CtrlC,
    ) -> Result<Vec<DownloadResult>> {
        // Known for all hosts and files before the first one is written, so that
        // no two of them get the same name.
        let mut names = local_names_of(&self.nodes, &remote_paths).into_iter();
        let count = remote_paths.len();
        let remote_paths = Arc::new(remote_paths);
        // Two names can still be one name for the file system.
        let created = Arc::new(Mutex::new(Created::default()));
        let hosts = self.start(first, |session, reporter| {
            let names = names.next().unwrap_or_default();
            let local_paths = names.iter().map(|name| local_dir.join(name)).collect();
            let remote_paths = Arc::clone(&remote_paths);
            let created = Arc::clone(&created);
            download_from_host(session, remote_paths, local_paths, created, reporter)
        })?;
        let results = hosts.collect(count, "downloads", ctrl_c).await;
        let nodes = || self.nodes.iter().cloned();
        Ok(results
            .into_iter()
            .flat_map(|results| nodes().zip(results))
            .map(|(node, result)| DownloadResult { node, result })
            .collect())
    }

    /// Start to download from each node what `source` is there: a directory to the
    /// one of `directories` for the node, or a file to `local_dir`.
    pub(crate) fn start_recursive_download(
        &self,
        source: &str,
        directories: Vec<PathBuf>,
        local_dir: &Path,
    ) -> Result<Hosts<DownloadEvent>> {
        // The names are those of all nodes, whatever the source is on each of them.
        let names = local_names_of(&self.nodes, &[source.to_string()]);
        let mut targets = directories.into_iter().zip(names.into_iter().flatten());
        let created = Arc::new(Mutex::new(Created::default()));
        self.start(None, |session, reporter| {
            let (directory, name) = targets.next().unwrap_or_default();
            let file = local_dir.join(name);
            let created = Arc::clone(&created);
            let source = source.to_string();
            download_recursively(session, source, directory, file, created, reporter)
        })
    }
}

/// Name the file in an error of its transfer. An error of the connection itself, which
/// is not about this file, stays as it is.
fn describe(error: anyhow::Error, what: &str, transfer: &str) -> anyhow::Error {
    if error.is::<NoAnswer>() {
        error.context(format!("File {what} timeout: Transfer of {transfer}"))
    } else if error.is::<Error>() {
        error.context(format!("Failed to {what} file {transfer}"))
    } else {
        error
    }
}

async fn upload_to_host(
    mut session: TransferSession,
    upload: Arc<Upload>,
    reporter: Reporter<UploadEvent>,
) -> TransferSession {
    let count = upload.files.len();
    reporter.show_progress("Uploading", 0, count);
    let restricted = Arc::new(Mutex::new(Vec::new()));
    let mut last_error = None;
    let mut is_ready = true;
    if !upload.directories.is_empty() {
        let make = |sftp: Arc<SftpClient>| {
            let (upload, restricted) = (Arc::clone(&upload), Arc::clone(&restricted));
            async move {
                let Upload {
                    directories, modes, ..
                } = &*upload;
                Ok(make_directories(&sftp, directories, modes, &restricted).await?)
            }
        };
        let made = session.run(make).await;
        is_ready = made.is_ok();
        last_error = made.as_ref().err().map(short_error);
        reporter.send(UploadEvent::Ready(made));
    }
    for index in (0..count).take_while(|_| is_ready) {
        let (local_path, remote_path) = &upload.files[index];
        let transfer = format!("{local_path:?} to {}:{remote_path}", reporter.host);
        let attempts = Arc::new(Attempts::default());
        let send = |sftp: Arc<SftpClient>| {
            let (upload, attempts) = (Arc::clone(&upload), Arc::clone(&attempts));
            async move {
                let (local_path, remote_path) = &upload.files[index];
                Ok(upload_file_with(&sftp, local_path, remote_path, &attempts).await?)
            }
        };
        let result = session.run(send).await;
        let result = result.map_err(|error| describe(error, "upload", &transfer));
        if let Err(error) = &result {
            last_error = Some(short_error(error));
        }
        reporter.send(UploadEvent::File(index, result));
        reporter.show_progress("Uploading", index + 1, count);
    }
    // Also after an error, because the files that are there remain.
    if !restricted
        .lock()
        .is_ok_and(|directories| directories.is_empty())
    {
        let restrict = |sftp: Arc<SftpClient>| {
            let restricted = Arc::clone(&restricted);
            async move { Ok(restrict_directories(&sftp, &restricted).await?) }
        };
        if let Err(error) = session.run(restrict).await {
            reporter.send(UploadEvent::Modes(error));
        }
    }
    reporter.finish("Uploaded", last_error);
    session
}

/// Download one file as `step` of all that share `created`.
async fn download_step(
    session: &mut TransferSession,
    host: &str,
    remote_path: &str,
    local_path: &Path,
    created: &Arc<Mutex<Created>>,
    step: usize,
) -> Result<PathBuf> {
    let paths = Arc::new((remote_path.to_string(), local_path.to_path_buf()));
    let receive = |sftp: Arc<SftpClient>| {
        let (paths, created) = (Arc::clone(&paths), Arc::clone(created));
        async move {
            let (remote_path, local_path) = &*paths;
            if let Some(parent) = local_path.parent() {
                let made = tokio::fs::create_dir_all(parent).await;
                made.with_context(|| {
                    format!("Failed to create parent directory for {local_path:?}")
                })?;
            }
            Ok(download_file_with(&sftp, remote_path, local_path, created, step).await?)
        }
    };
    let received = session.run(receive).await;
    received.map_err(|error| {
        let transfer = format!("{host}:{remote_path} to {local_path:?}");
        describe(error, "download", &transfer)
    })?;
    Ok(local_path.to_path_buf())
}

async fn download_from_host(
    mut session: TransferSession,
    remote_paths: Arc<Vec<String>>,
    local_paths: Vec<PathBuf>,
    created: Arc<Mutex<Created>>,
    reporter: Reporter<(usize, Result<PathBuf>)>,
) -> TransferSession {
    let count = remote_paths.len();
    reporter.show_progress("Downloading", 0, count);
    let mut last_error = None;
    for (index, (remote_path, local_path)) in remote_paths.iter().zip(&local_paths).enumerate() {
        // Another number for each host and file.
        let step = index * reporter.hosts + reporter.index;
        let host = &reporter.host;
        let result =
            download_step(&mut session, host, remote_path, local_path, &created, step).await;
        if let Err(error) = &result {
            last_error = Some(short_error(error));
        }
        reporter.send((index, result));
        reporter.show_progress("Downloading", index + 1, count);
    }
    reporter.finish("Downloaded", last_error);
    session
}

async fn download_recursively(
    mut session: TransferSession,
    source: String,
    directory: PathBuf,
    file: PathBuf,
    created: Arc<Mutex<Created>>,
    reporter: Reporter<DownloadEvent>,
) -> TransferSession {
    reporter.show_progress("Downloading", 0, 1);
    let find_kind = |sftp: Arc<SftpClient>| {
        let path = source.clone();
        async move {
            let kind = sftp.kind(&path).await;
            kind.with_context(|| format!("Cannot find out what {path} is"))
        }
    };
    let kind = session.run(find_kind).await;
    let is_directory = kind
        .as_ref()
        .ok()
        .map(|kind| *kind == RemoteKind::Directory);
    let mut error = kind.as_ref().err().map(short_error);
    reporter.send(DownloadEvent::Kind(kind));
    match is_directory {
        Some(true) => {
            let result = download_tree(&mut session, source, directory).await;
            error = result.as_ref().err().map(short_error);
            reporter.send(DownloadEvent::Directory(result));
        }
        Some(false) => {
            let step = reporter.index;
            let host = &reporter.host;
            let result = download_step(&mut session, host, &source, &file, &created, step).await;
            error = result.as_ref().err().map(short_error);
            reporter.send(DownloadEvent::File(result));
        }
        None => {}
    }
    reporter.finish("Downloaded", error);
    session
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::ctrl_c::tests::injected;

    /// The results of the other files and hosts stay where they belong.
    #[tokio::test]
    async fn a_host_that_panicked_has_failed_with_the_rest_of_its_files() {
        let nodes: Vec<_> = ["first", "second"]
            .map(|host| Node::new(host.to_string(), 22, "user".to_string()))
            .to_vec();
        let executor = ParallelExecutor::new(nodes, 2, None);
        let work = |session, reporter: Reporter<(usize, Result<usize>)>| async move {
            reporter.send((0, Ok(reporter.index)));
            if reporter.index == 0 {
                // Without the hook, which would write to the terminal.
                std::panic::resume_unwind(Box::new("a defect"));
            }
            reporter.send((1, Ok(reporter.index)));
            session
        };
        let hosts = executor.start(None, work).unwrap();
        let (mut ctrl_c, _key) = injected(false);
        let results = hosts.collect(2, "downloads", &mut ctrl_c).await;
        let results: Vec<Vec<_>> = results
            .into_iter()
            .map(|results| results.into_iter().map(Result::ok).collect())
            .collect();
        assert_eq!(results, [[Some(0), Some(1)], [None, Some(1)]]);
    }

    /// The first host may be logged in already, and must not wait for the others.
    #[tokio::test(flavor = "multi_thread")]
    async fn hosts_get_their_places_in_order() {
        let nodes: Vec<_> = (0..100)
            .map(|index| Node::new(format!("host{index}"), 22, "user".to_string()))
            .collect();
        for _ in 0..20 {
            let executor = ParallelExecutor::new(nodes.clone(), 1, None);
            let work = |session, reporter: Reporter<()>| async move {
                reporter.send(());
                session
            };
            let mut hosts = executor.start(None, work).unwrap();
            let (first, ()) = hosts.events.recv().await.unwrap();
            assert_eq!(first, 0);
        }
    }
}
