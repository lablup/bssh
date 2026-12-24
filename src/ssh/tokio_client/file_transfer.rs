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

use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::OpenFlags;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncSeekExt as _, AsyncWriteExt};

use super::connection::Client;
use super::sftp_client::{RemoteFile, RemoteKind, SftpClient};

/// Maximum number of concurrent SFTP `WRITE`/`READ` requests held in flight per
/// transfer.  Mirrors OpenSSH `sftp(1)`'s default (`-R 64`) — large enough to
/// hide per-request RTT on intra-DC and intercontinental links, small enough to
/// keep peak buffer memory bounded (`MAX_INFLIGHT * MAX_WRITE_LENGTH ≈ 16 MiB`).
const MAX_INFLIGHT_REQUESTS: usize = 64;

/// The files and directories that a download has made, by the number that the
/// file system gave them, with their remote paths. It finds two remote names that
/// are one local name, whatever the rules of the file system are.
#[derive(Default)]
pub(crate) struct Created(HashMap<(u64, u64), String>);

impl Created {
    /// Fail if `local_path` exists because of another remote path.
    pub(crate) async fn check(
        &self,
        local_path: &Path,
        remote_path: &str,
    ) -> Result<(), super::Error> {
        let Ok(metadata) = tokio::fs::metadata(local_path).await else {
            return Ok(());
        };
        match self.0.get(&(metadata.dev(), metadata.ino())) {
            Some(first) => Err(super::Error::SameLocalName {
                first: first.clone(),
                second: remote_path.to_string(),
            }),
            None => Ok(()),
        }
    }

    pub(crate) async fn add(
        &mut self,
        local_path: &Path,
        remote_path: &str,
    ) -> Result<(), super::Error> {
        let metadata = tokio::fs::metadata(local_path).await?;
        let key = (metadata.dev(), metadata.ino());
        self.0.insert(key, remote_path.to_string());
        Ok(())
    }
}

/// Say that an error is about `path`.
fn at_path<E: Into<super::Error>>(path: impl ToString) -> impl FnOnce(E) -> super::Error {
    move |error| super::Error::AtPath {
        path: path.to_string(),
        source: Box::new(error.into()),
    }
}

/// Download what the directory `remote_dir` has to the existing directory
/// `local_dir`. Returns how many links and special files were left out.
///
/// The server decides how deep the tree is, so this is a loop.
async fn download_tree(
    sftp: &SftpClient,
    remote_dir: String,
    local_dir: PathBuf,
) -> Result<usize, super::Error> {
    let mut created = Created::default();
    let mut skipped = 0;
    let mut directories = vec![(remote_dir, local_dir)];
    while let Some((remote_dir, local_dir)) = directories.pop() {
        let entries = sftp.read_dir(&remote_dir).await;
        for entry in entries.map_err(at_path(&remote_dir))? {
            let remote_path = format!("{remote_dir}/{}", entry.name);
            let local_path = local_dir.join(&entry.name);
            let shown = local_path.display();
            match RemoteKind::of(&entry.attrs) {
                RemoteKind::Directory => {
                    created.check(&local_path, &remote_path).await?;
                    let made = tokio::fs::create_dir_all(&local_path).await;
                    made.map_err(at_path(shown))?;
                    created.add(&local_path, &remote_path).await?;
                    directories.push((remote_path, local_path));
                }
                RemoteKind::File => {
                    created.check(&local_path, &remote_path).await?;
                    let mut remote_file = sftp
                        .open_with_flags(&remote_path, OpenFlags::READ)
                        .await
                        .map_err(at_path(&remote_path))?;
                    let local_file = tokio::fs::File::create(&local_path).await;
                    let mut local_file = local_file.map_err(at_path(shown))?;
                    created.add(&local_path, &remote_path).await?;
                    save(&mut remote_file, &mut local_file)
                        .await
                        .map_err(at_path(&remote_path))?;
                    remote_file.close().await.map_err(at_path(&remote_path))?;
                }
                RemoteKind::Other | RemoteKind::Unknown => skipped += 1,
            }
        }
    }
    Ok(skipped)
}

/// Write all of `remote_file` to `local_file`. Several requests are in flight, and
/// their chunks are put in order before they are written.
async fn save(
    remote_file: &mut RemoteFile,
    local_file: &mut tokio::fs::File,
) -> Result<(), super::Error> {
    remote_file
        .read_to_writer_pipelined(local_file, MAX_INFLIGHT_REQUESTS)
        .await?;
    local_file.flush().await?;
    Ok(())
}

impl Client {
    /// Start an SFTP session.
    pub(crate) async fn open_sftp(&self) -> Result<SftpClient, super::Error> {
        let channel = self.get_channel().await?;
        channel.request_subsystem(true, "sftp").await?;
        Ok(SftpClient::new(channel.into_stream()).await?)
    }

    /// Upload a file with sftp to the remote server.
    ///
    /// `src_file_path` is the path to the file on the local machine.
    /// `dest_file_path` is the path to the file on the remote machine. Its directory
    /// is created if it does not exist.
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
        let transfer = async {
            // start sftp session
            let sftp = self.open_sftp().await?;

            // Stream local file with multiple SFTP WRITE requests in flight to
            // hide per-request RTT and avoid loading the entire file in memory.
            let mut local_file = tokio::fs::File::open(src_file_path)
                .await
                .map_err(super::Error::IoError)?;

            let remote_path = dest_file_path.into();
            let flags =
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE | OpenFlags::READ;
            let result = sftp
                .upload_from(&mut local_file, &remote_path, flags, MAX_INFLIGHT_REQUESTS)
                .await;
            // The directory is only looked at after a failure, because a server
            // may allow the upload and not this. A second login just for it would
            // ask for another one-time code.
            if let Err(error @ SftpError::Status(_)) = result {
                let parent = remote_path
                    .rsplit_once('/')
                    .map_or("", |(parent, _)| parent);
                if parent.is_empty() || sftp.kind(parent).await.ok() == Some(RemoteKind::Directory)
                {
                    return Err(error.into());
                }
                sftp.create_directories(parent).await?;
                local_file.rewind().await?;
                sftp.upload_from(&mut local_file, &remote_path, flags, MAX_INFLIGHT_REQUESTS)
                    .await?;
                return Ok(());
            }
            result?;
            Ok(())
        }
        .await;
        self.flush_hostkey_updates().await;
        transfer
    }

    /// Download a file from the remote server using sftp.
    ///
    /// `remote_file_path` is the path to the file on the remote machine.
    /// `local_file_path` is the path to the file on the local machine.
    /// Some sshd_config does not enable sftp by default, so make sure it is enabled.
    /// A config line like a `Subsystem sftp internal-sftp` or
    /// `Subsystem sftp /usr/lib/openssh/sftp-server` is needed in the sshd_config in remote machine.
    pub async fn download_file<T: AsRef<Path>, U: Into<String>>(
        &self,
        remote_file_path: U,
        local_file_path: T,
    ) -> Result<(), super::Error> {
        let transfer = async {
            // start sftp session
            let sftp = self.open_sftp().await?;

            // Some servers open a directory, and fail only after the local file
            // exists. Reading a pipe or a device may never end.
            let remote_file_path = remote_file_path.into();
            match sftp.kind(&remote_file_path).await {
                Ok(RemoteKind::Directory) => {
                    return Err(super::Error::RemoteIsDirectory(remote_file_path));
                }
                Ok(RemoteKind::Other) => {
                    return Err(super::Error::NotRegularFile(remote_file_path));
                }
                _ => {}
            }

            let mut remote_file = sftp
                .open_with_flags(remote_file_path, OpenFlags::READ)
                .await?;

            let mut local_file = tokio::fs::File::create(local_file_path.as_ref())
                .await
                .map_err(super::Error::IoError)?;
            save(&mut remote_file, &mut local_file).await?;
            remote_file.close().await?;

            Ok(())
        }
        .await;
        self.flush_hostkey_updates().await;
        transfer
    }

    /// Upload a directory to the remote server using sftp recursively.
    ///
    /// `local_dir_path` is the path to the directory on the local machine.
    /// `remote_dir_path` is the path to the directory on the remote machine.
    /// All files and subdirectories will be uploaded recursively.
    pub async fn upload_dir<T: AsRef<Path>, U: Into<String>>(
        &self,
        local_dir_path: T,
        remote_dir_path: U,
    ) -> Result<(), super::Error> {
        let transfer = async {
            let local_dir = local_dir_path.as_ref();
            let remote_dir = remote_dir_path.into();

            // Verify local directory exists
            if !local_dir.is_dir() {
                return Err(super::Error::IoError(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("Local directory does not exist: {local_dir:?}"),
                )));
            }

            // Start SFTP session
            let sftp = self.open_sftp().await?;

            // Create remote directory if it doesn't exist
            let _ = sftp.create_dir(&remote_dir).await; // Ignore error if already exists

            // Process directory recursively
            self.upload_dir_recursive(&sftp, local_dir, &remote_dir)
                .await?;

            Ok(())
        }
        .await;
        self.flush_hostkey_updates().await;
        transfer
    }

    /// Helper function to recursively upload directory contents
    #[allow(clippy::only_used_in_recursion)]
    fn upload_dir_recursive<'a>(
        &'a self,
        sftp: &'a SftpClient,
        local_dir: &'a Path,
        remote_dir: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), super::Error>> + Send + 'a>>
    {
        Box::pin(async move {
            // Read local directory contents
            let entries = tokio::fs::read_dir(local_dir)
                .await
                .map_err(super::Error::IoError)?;

            let mut entries = entries;
            while let Some(entry) = entries.next_entry().await.map_err(super::Error::IoError)? {
                let path = entry.path();
                let file_name = entry.file_name();
                let file_name_str = file_name.to_string_lossy();
                let remote_path = format!("{remote_dir}/{file_name_str}");

                let metadata = entry.metadata().await.map_err(super::Error::IoError)?;

                if metadata.is_dir() {
                    // Create remote directory and recurse
                    let _ = sftp.create_dir(&remote_path).await; // Ignore error if already exists
                    self.upload_dir_recursive(sftp, &path, &remote_path).await?;
                } else if metadata.is_file() {
                    // Stream local file with pipelined SFTP WRITEs.
                    let mut local_file = tokio::fs::File::open(&path)
                        .await
                        .map_err(super::Error::IoError)?;

                    sftp.upload_from(
                        &mut local_file,
                        &remote_path,
                        OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                        MAX_INFLIGHT_REQUESTS,
                    )
                    .await?;
                }
            }

            Ok(())
        })
    }

    /// Download a directory from the remote server using sftp recursively.
    ///
    /// `remote_dir_path` is the path to the directory on the remote machine.
    /// `local_dir_path` is the path to the directory on the local machine.
    /// All files and subdirectories will be downloaded recursively. Links and
    /// special files are left out, and their number is returned.
    pub async fn download_dir<T: AsRef<Path>, U: Into<String>>(
        &self,
        remote_dir_path: U,
        local_dir_path: T,
    ) -> Result<usize, super::Error> {
        let transfer = async {
            let local_dir = local_dir_path.as_ref();

            // Start SFTP session
            let sftp = self.open_sftp().await?;

            // Create local directory if it doesn't exist
            tokio::fs::create_dir_all(local_dir)
                .await
                .map_err(super::Error::IoError)?;

            download_tree(&sftp, remote_dir_path.into(), local_dir.to_path_buf()).await
        }
        .await;
        self.flush_hostkey_updates().await;
        transfer
    }
}
