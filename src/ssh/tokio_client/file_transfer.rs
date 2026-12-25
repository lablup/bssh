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

//! SFTP file transfer operations.
//!
//! This module provides file transfer capabilities including:
//! - Single file upload/download
//! - Recursive directory upload/download
//! - Support for glob patterns

use russh::ChannelMsg;
use russh_sftp::client::Config;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt};
use tokio::time::Instant;
use tokio_util::io::InspectReader;

use super::connection::Client;
use super::local_files::{self, Created, LocalTree, at_path};
use super::sftp_client::{RemoteFile, RemoteKind, SftpClient};
use super::transfer_session::TransferSession;

/// Maximum number of concurrent SFTP `WRITE`/`READ` requests held in flight per
/// transfer.  Mirrors OpenSSH `sftp(1)`'s default (`-R 64`) — large enough to
/// hide per-request RTT on intra-DC and intercontinental links, small enough to
/// keep peak buffer memory bounded (`MAX_INFLIGHT * MAX_WRITE_LENGTH ≈ 16 MiB`).
/// A download has a lower limit in bytes.
const MAX_INFLIGHT_REQUESTS: usize = 64;

/// How many bytes in a second a server writes to its disk at least. At the end of an
/// upload, most of the file can still be in its memory.
const SLOWEST_DISK: u64 = 10_000_000;

/// Work with `tree` where it may block.
async fn with_tree<T: Send + 'static>(
    tree: &Arc<Mutex<LocalTree>>,
    work: impl FnOnce(&mut LocalTree) -> Result<T, super::Error> + Send + 'static,
) -> Result<T, super::Error> {
    let tree = Arc::clone(tree);
    let work = move || work(&mut tree.lock().unwrap_or_else(PoisonError::into_inner));
    let task = tokio::task::spawn_blocking(work);
    task.await.map_err(std::io::Error::other)?
}

/// Download the directory `remote_dir` to `local_dir`. Returns how many links and
/// special files were left out.
pub(crate) async fn download_tree(
    session: &mut TransferSession,
    remote_dir: String,
    local_dir: PathBuf,
) -> anyhow::Result<usize> {
    let path = remote_dir.clone();
    let stat = move |sftp: Arc<SftpClient>| {
        let path = path.clone();
        async move {
            // Without it, reading the directory shows the reason.
            let attrs = sftp.try_stat(&path).await;
            let attrs = attrs.map_err(super::Error::from)?;
            Ok(attrs.and_then(|attrs| attrs.permissions))
        }
    };
    let mode = session.run(stat).await?;
    let path = remote_dir.clone();
    let tree = tokio::task::spawn_blocking(move || LocalTree::new(&local_dir, mode, &path));
    let tree = tree.await.map_err(std::io::Error::other)??;
    let tree = Arc::new(Mutex::new(tree));
    let filled = fill_tree(session, remote_dir, &tree).await;
    // Also after an error, because the files that are there remain.
    let finished = with_tree(&tree, LocalTree::set_final_modes).await;
    let skipped = filled?;
    finished?;
    Ok(skipped)
}

/// A file in the current directory of a [`LocalTree`].
///
/// A server can send a million of them, so all share the path of the directory, which
/// can be long.
struct TreeFile {
    remote_dir: Arc<str>,
    name: String,
    mode: Option<u32>,
    step: usize,
}

/// The server decides how deep the tree is, so this is a loop.
async fn fill_tree(
    session: &mut TransferSession,
    remote_dir: String,
    tree: &Arc<Mutex<LocalTree>>,
) -> anyhow::Result<usize> {
    let mut skipped = 0;
    // All entries have a number, and the root has 0.
    let mut steps = 0;
    let mut directories = vec![(remote_dir, PathBuf::new())];
    while let Some((remote_dir, local_dir)) = directories.pop() {
        let remote_dir: Arc<str> = remote_dir.into();
        let path = Arc::clone(&remote_dir);
        let read = move |sftp: Arc<SftpClient>| {
            let path = Arc::clone(&path);
            async move {
                let entries = sftp.read_dir(&*path).await;
                Ok(entries.map_err(at_path(&path))?)
            }
        };
        let entries = session.run(read).await?;
        with_tree(tree, move |tree| tree.enter(&local_dir)).await?;
        let mut files = Vec::new();
        for entry in entries {
            let name = entry.name;
            let mode = entry.attrs.permissions;
            match RemoteKind::of(&entry.attrs) {
                RemoteKind::Directory => {
                    steps += 1;
                    let remote_path = format!("{remote_dir}/{name}");
                    let (path, step) = (remote_path.clone(), steps);
                    let create = move |tree: &mut LocalTree| {
                        tree.create_directory(name.as_ref(), mode, &path, step)
                    };
                    directories.push((remote_path, with_tree(tree, create).await?));
                }
                RemoteKind::File => {
                    steps += 1;
                    let step = steps;
                    files.push(Arc::new(TreeFile {
                        remote_dir: Arc::clone(&remote_dir),
                        name,
                        mode,
                        step,
                    }));
                }
                RemoteKind::Other | RemoteKind::Unknown => skipped += 1,
            }
        }
        for file in files {
            let save = |sftp| save_in_tree(sftp, Arc::clone(tree), Arc::clone(&file));
            session.run(save).await?;
        }
    }
    Ok(skipped)
}

async fn save_in_tree(
    sftp: Arc<SftpClient>,
    tree: Arc<Mutex<LocalTree>>,
    file: Arc<TreeFile>,
) -> anyhow::Result<()> {
    let path = &format!("{}/{}", file.remote_dir, file.name);
    let source = open_source(&sftp, path, file.mode).await;
    let (mut remote_file, mode) = source.map_err(at_path(path))?;
    let (entry, remote_path) = (Arc::clone(&file), path.clone());
    let create = move |tree: &mut LocalTree| {
        tree.create_file(entry.name.as_ref(), mode, &remote_path, entry.step)
    };
    let local_file = with_tree(&tree, create).await?;
    save(&mut remote_file, local_file)
        .await
        .map_err(at_path(path))?;
    remote_file.close().await.map_err(at_path(path))?;
    Ok(())
}

/// Download `remote_path` to `local_path`, which `created` must not have from another
/// step.
pub(crate) async fn download_file_with(
    sftp: &SftpClient,
    remote_path: &str,
    local_path: &Path,
    created: Arc<Mutex<Created>>,
    step: usize,
) -> Result<(), super::Error> {
    // Some servers open a directory, and fail only after the local file exists.
    // Reading a pipe or a device may never end.
    let attrs = sftp.try_stat(remote_path).await?;
    match attrs.as_ref().map(RemoteKind::of) {
        Some(RemoteKind::Directory) => {
            return Err(super::Error::RemoteIsDirectory(remote_path.to_string()));
        }
        Some(RemoteKind::Other) => {
            return Err(super::Error::NotRegularFile(remote_path.to_string()));
        }
        _ => {}
    }

    let mode = attrs.and_then(|attrs| attrs.permissions);
    let (mut remote_file, mode) = open_source(sftp, remote_path, mode).await?;
    let (local_path, path) = (local_path.to_path_buf(), remote_path.to_string());
    let create = move || local_files::create_file(&local_path, mode, &created, &path, step);
    let local_file = tokio::task::spawn_blocking(create).await;
    let local_file = local_file.map_err(std::io::Error::other)??;
    save(&mut remote_file, local_file).await?;
    remote_file.close().await?;
    Ok(())
}

/// Open a remote file, and return it with its mode. This is `known_mode` if the
/// server does not tell the one of an open file.
async fn open_source(
    sftp: &SftpClient,
    path: &str,
    known_mode: Option<u32>,
) -> Result<(RemoteFile, Option<u32>), super::Error> {
    let mut file = sftp.open_with_flags(path, OpenFlags::READ).await?;
    let mode = match file.stat().await {
        Ok(attrs) => match RemoteKind::of(attrs) {
            RemoteKind::File => attrs.permissions,
            // Something else has taken its place.
            RemoteKind::Directory | RemoteKind::Other => {
                return Err(super::Error::NotRegularFile(path.to_string()));
            }
            RemoteKind::Unknown => known_mode,
        },
        Err(SftpError::Status(_)) => known_mode,
        Err(error) => return Err(error.into()),
    };
    Ok((file, mode))
}

/// How soon the end of a connection shows if the network works. If it takes longer, a
/// request may still be on its way to the server. Usual settings of
/// `ServerAliveInterval` take longer as well.
const PROMPT_END: Duration = Duration::from_secs(3);

/// What became of the last request to open the file of an upload.
#[derive(Clone, Copy, Default, PartialEq)]
enum Opening {
    /// There was none, or the server has refused it.
    #[default]
    None,
    /// There is no answer yet.
    Asked,
    /// The connection has ended before the answer.
    Lost,
    Done,
}

/// What earlier connections have done with the file of an upload.
#[derive(Default)]
pub(crate) struct Attempts(Mutex<Opening>);

impl Attempts {
    fn get(&self) -> Opening {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, opening: Opening) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = opening;
    }

    /// Wait for `open`, and note what became of it. If nobody waits until the end,
    /// there is no answer.
    async fn follow<T>(
        &self,
        open: impl Future<Output = Result<T, SftpError>>,
    ) -> Result<T, SftpError> {
        self.set(Opening::Asked);
        let start = Instant::now();
        let result = open.await;
        match &result {
            Ok(_) => self.set(Opening::Done),
            Err(SftpError::Status(_)) => self.set(Opening::None),
            Err(_) if start.elapsed() < PROMPT_END => self.set(Opening::Lost),
            Err(_) => {}
        }
        result
    }
}

impl Opening {
    /// Whether the file with `attrs` is what this has left of one with `mode`, and
    /// nobody can write to it because the source is read-only.
    fn has_left(self, attrs: &FileAttributes, mode: u32) -> bool {
        let Some(actual) = attrs.permissions else {
            return false;
        };
        let is_new = attrs.size == Some(0) && actual & 0o777 & !mode == 0;
        let is_own = self == Self::Done || (self == Self::Lost && is_new);
        is_own && actual & 0o200 == 0
    }
}

/// Upload `local_path` to `remote_path`, whose directory is created if it does not
/// exist. This can be repeated with the same `attempts`.
pub(crate) async fn upload_file_with(
    sftp: &SftpClient,
    local_path: &Path,
    remote_path: &str,
    attempts: &Attempts,
) -> Result<(), super::Error> {
    let earlier = attempts.get();
    if earlier == Opening::Asked {
        // This can happen long after the last use of the connection, and then also
        // after this upload.
        let text = "the connection fell silent while the file was opened, and the server \
                    may still get the request to empty the file";
        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, text).into());
    }
    let (mut local_file, metadata) = open_local(local_path).await?;
    let mode = metadata.permissions().mode() & 0o777;
    let open = || {
        let flags = OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE;
        attempts.follow(sftp.open_with_mode(remote_path, flags, Some(mode)))
    };
    let mut remote_file = match open().await {
        Ok(file) => file,
        Err(error @ SftpError::Status(_)) => {
            let left = match earlier {
                Opening::None => None,
                _ => sftp.try_stat(remote_path).await?,
            };
            let left = left.filter(|attrs| earlier.has_left(attrs, mode));
            if let Some(actual) = left.and_then(|attrs| attrs.permissions) {
                sftp.set_mode(remote_path, actual & 0o7777 | 0o200).await?;
                let file = open().await;
                sftp.set_mode(remote_path, actual & 0o7777).await?;
                file?
            } else {
                // The directory is only looked at after a failure, because a server may
                // allow the upload and not this.
                let parent = remote_path
                    .rsplit_once('/')
                    .map_or("", |(parent, _)| parent);
                if parent.is_empty() || sftp.kind(parent).await.ok() == Some(RemoteKind::Directory)
                {
                    return Err(error.into());
                }
                sftp.create_directories(parent, &HashMap::new()).await?;
                open().await?
            }
        }
        Err(error) => return Err(error.into()),
    };
    // Several requests are in flight, so that the time for each answer does not
    // add up and the file is never in memory as a whole.
    let written = remote_file
        .write_all_pipelined(&mut local_file, MAX_INFLIGHT_REQUESTS)
        .await?;
    if became_shorter(&mut local_file, written, metadata.len()).await? {
        let text = "the file became shorter while it was read";
        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, text).into());
    }
    sftp.set_patience(Duration::from_secs(written / SLOWEST_DISK));
    remote_file.sync_all().await?;
    remote_file.close().await?;
    Ok(())
}

/// Whether `file` was cut while its first `length` bytes were read, of which only
/// `count` were there. Files such as those in `/sys` always have less content than
/// they say.
async fn became_shorter(
    file: &mut tokio::fs::File,
    count: u64,
    length: u64,
) -> std::io::Result<bool> {
    Ok(count < length
        && (file.metadata().await?.len() < length
            // It has grown again since its end was read.
            || file.read(&mut [0]).await? > 0))
}

/// Create the directories for an upload. Those that get their modes at the end are
/// added to `restricted`, also if this fails.
pub(crate) async fn make_directories(
    sftp: &SftpClient,
    directories: &[String],
    modes: &HashMap<String, u32>,
    restricted: &Mutex<Vec<(String, u32)>>,
) -> Result<(), super::Error> {
    for directory in directories {
        sftp.make_directories(directory, modes, restricted).await?;
    }
    Ok(())
}

/// Give the directories of [`make_directories`] their modes. This can be repeated for
/// those that are left.
pub(crate) async fn restrict_directories(
    sftp: &SftpClient,
    restricted: &Mutex<Vec<(String, u32)>>,
) -> Result<(), super::Error> {
    let restricted = || restricted.lock().unwrap_or_else(PoisonError::into_inner);
    let mut result = Ok(());
    // The inner ones first, as the others may not let them be reached afterwards.
    loop {
        let Some((directory, mode)) = restricted().last().cloned() else {
            return result;
        };
        match sftp.restrict(&directory, mode).await {
            Ok(()) => {}
            Err(error @ SftpError::Status(_)) => {
                result = result.and(Err(at_path(&directory)(error)));
            }
            Err(error) => return Err(error.into()),
        }
        restricted().pop();
    }
}

/// Open a local file for an upload.
async fn open_local(path: &Path) -> Result<(tokio::fs::File, std::fs::Metadata), super::Error> {
    // Without waiting for the writer of a pipe that has taken its place.
    let file = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)
        .await?;
    let metadata = file.metadata().await?;
    if !metadata.is_file() {
        return Err(super::Error::NotRegularFile(path.display().to_string()));
    }
    Ok((file, metadata))
}

/// Write all of `remote_file` to `local_file`. Several requests are in flight, and
/// their chunks are put in order before they are written.
async fn save(remote_file: &mut RemoteFile, local_file: std::fs::File) -> Result<(), super::Error> {
    let mut local_file = tokio::fs::File::from_std(local_file);
    let received = remote_file
        .read_to_writer_pipelined(&mut local_file, MAX_INFLIGHT_REQUESTS)
        .await;
    // Also after an error. Something that is still being written must not get into
    // what the next connection writes.
    let written = local_file.flush().await;
    received?;
    written?;
    // A network file system may report only here that there is no space left.
    let local_file = local_file.into_std().await;
    let close = move || nix::unistd::close(local_file).map_err(std::io::Error::from);
    let closed = tokio::task::spawn_blocking(close).await;
    closed.map_err(std::io::Error::other)??;
    Ok(())
}

/// The error of a step for callers of the library.
fn into_error(error: anyhow::Error) -> super::Error {
    let error = error.downcast::<super::Error>();
    error.unwrap_or_else(|error| std::io::Error::other(format!("{error:#}")).into())
}

impl Client {
    /// Start an SFTP session that adds the number of bytes from the server to
    /// `received`. Its requests have no time limit, so all work with it has to be a
    /// step of a [`TransferSession`].
    pub(super) async fn open_counted_sftp(
        &self,
        received: Arc<AtomicU64>,
    ) -> Result<SftpClient, super::Error> {
        let mut channel = self.get_channel().await?;
        channel.request_subsystem(true, "sftp").await?;
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Success) => break,
                Some(ChannelMsg::Failure) => return Err(super::Error::RequestRefused("SFTP")),
                Some(_) => {}
                None => {
                    let error = "the server closed the session".to_string();
                    return Err(SftpError::UnexpectedBehavior(error).into());
                }
            }
        }
        let stream = InspectReader::new(channel.into_stream(), move |bytes: &[u8]| {
            received.fetch_add(bytes.len() as u64, Ordering::Relaxed);
        });
        let config = Config {
            // The time for the last of many requests depends on the connection.
            request_timeout_secs: u64::MAX,
            ..Config::default()
        };
        Ok(SftpClient::new_with_config(stream, config).await?)
    }

    /// Run `step` in an SFTP session as [`TransferSession::run`] does, but without
    /// another login.
    async fn run_sftp<T, W>(&self, step: impl Fn(Arc<SftpClient>) -> W) -> Result<T, super::Error>
    where
        W: Future<Output = anyhow::Result<T>>,
    {
        let mut session = TransferSession::of(self);
        let result = session.run(step).await;
        session.flush().await;
        result.map_err(into_error)
    }

    /// Upload a file with sftp to the remote server.
    ///
    /// `src_file_path` is the path to the file on the local machine.
    /// `dest_file_path` is the path to the file on the remote machine. Its directory
    /// is created if it does not exist. A new file has the mode of the local one, less
    /// what the mask of the server takes away.
    /// Some sshd_config does not enable sftp by default, so make sure it is enabled.
    /// A config line like a `Subsystem sftp internal-sftp` or
    /// `Subsystem sftp /usr/lib/openssh/sftp-server` is needed in the sshd_config in remote machine.
    pub async fn upload_file<T: AsRef<Path>, U: Into<String>>(
        &self,
        src_file_path: T,
        //fa993: This cannot be AsRef<Path> because of underlying lib constraints as described here
        //https://github.com/AspectUnk/russh-sftp/issues/7#issuecomment-1738355245
        dest_file_path: U,
    ) -> Result<(), super::Error> {
        let (local_path, remote_path) = (src_file_path.as_ref(), dest_file_path.into());
        let (remote_path, attempts) = (&remote_path, &Attempts::default());
        self.run_sftp(|sftp| async move {
            Ok(upload_file_with(&sftp, local_path, remote_path, attempts).await?)
        })
        .await
    }

    /// Download a file from the remote server using sftp.
    ///
    /// `remote_file_path` is the path to the file on the remote machine.
    /// `local_file_path` is the path to the file on the local machine. A new file has
    /// the mode of the remote one, less what the umask takes away. A link is an error.
    /// Some sshd_config does not enable sftp by default, so make sure it is enabled.
    /// A config line like a `Subsystem sftp internal-sftp` or
    /// `Subsystem sftp /usr/lib/openssh/sftp-server` is needed in the sshd_config in remote machine.
    pub async fn download_file<T: AsRef<Path>, U: Into<String>>(
        &self,
        remote_file_path: U,
        local_file_path: T,
    ) -> Result<(), super::Error> {
        let (remote_path, local_path) = (remote_file_path.into(), local_file_path.as_ref());
        let (remote_path, created) = (&remote_path, &Arc::default());
        self.run_sftp(|sftp| async move {
            Ok(download_file_with(&sftp, remote_path, local_path, Arc::clone(created), 0).await?)
        })
        .await
    }

    /// Upload a directory to the remote server using sftp recursively.
    ///
    /// `local_dir_path` is the path to the directory on the local machine.
    /// `remote_dir_path` is the path to the directory on the remote machine.
    /// All files and subdirectories will be uploaded recursively. New ones have the
    /// modes of the local ones, less what the mask of the server takes away.
    pub async fn upload_dir<T: AsRef<Path>, U: Into<String>>(
        &self,
        local_dir_path: T,
        remote_dir_path: U,
    ) -> Result<(), super::Error> {
        let (local_dir, remote_dir) = (local_dir_path.as_ref(), remote_dir_path.into());
        // Verify local directory exists
        if !local_dir.is_dir() {
            return Err(super::Error::IoError(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Local directory does not exist: {local_dir:?}"),
            )));
        }
        let (remote_dir, restricted) = (&remote_dir, &Mutex::default());
        self.run_sftp(|sftp| async move {
            let sent = Self::upload_dir_recursive(&sftp, local_dir, remote_dir, restricted).await;
            // After an error too, because the files that are there remain.
            let finished = restrict_directories(&sftp, restricted).await;
            sent?;
            Ok(finished?)
        })
        .await
    }

    /// Helper function to recursively upload directory contents
    fn upload_dir_recursive<'a>(
        sftp: &'a SftpClient,
        local_dir: &'a Path,
        remote_dir: &'a str,
        restricted: &'a Mutex<Vec<(String, u32)>>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), super::Error>> + Send + 'a>>
    {
        Box::pin(async move {
            let metadata = tokio::fs::metadata(local_dir).await?;
            let mode = metadata.permissions().mode();
            let modes = HashMap::from([(remote_dir.to_string(), mode)]);
            sftp.make_directories(remote_dir, &modes, restricted)
                .await?;

            let mut entries = tokio::fs::read_dir(local_dir).await?;
            while let Some(entry) = entries.next_entry().await? {
                let path = entry.path();
                let file_name = entry.file_name();
                let remote_path = format!("{remote_dir}/{}", file_name.to_string_lossy());
                // This does not follow a link.
                let kind = entry.file_type().await?;
                if kind.is_dir() {
                    Self::upload_dir_recursive(sftp, &path, &remote_path, restricted).await?;
                } else if kind.is_file() {
                    upload_file_with(sftp, &path, &remote_path, &Attempts::default()).await?;
                }
            }

            Ok(())
        })
    }

    /// Download a directory from the remote server using sftp recursively.
    ///
    /// `remote_dir_path` is the path to the directory on the remote machine.
    /// `local_dir_path` is the path to the directory on the local machine.
    /// All files and subdirectories will be downloaded recursively. New ones have the
    /// modes of the remote ones, less what the umask takes away. Links and special
    /// files are left out, and their number is returned. A link at the place of a local
    /// file or directory is an error, also at `local_dir_path`.
    pub async fn download_dir<T: AsRef<Path>, U: Into<String>>(
        &self,
        remote_dir_path: U,
        local_dir_path: T,
    ) -> Result<usize, super::Error> {
        let mut session = TransferSession::of(self);
        let local_dir = local_dir_path.as_ref().to_path_buf();
        let transfer = download_tree(&mut session, remote_dir_path.into(), local_dir).await;
        session.flush().await;
        transfer.map_err(into_error)
    }
}

#[cfg(test)]
#[path = "file_transfer_tests.rs"]
mod tests;
