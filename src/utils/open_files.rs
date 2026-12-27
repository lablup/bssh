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

//! Files that grow at the same time, of which only some are open.
//!
//! The connections of a run need their descriptors first. If there are not enough for
//! all files as well, those that were not used for the longest time are closed, and
//! opened again for the next write.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Write as _};
use std::os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use lru::LruCache;

use super::descriptors;

/// How often and how long to wait for a descriptor when none of the files has one to
/// give. Connections that end meanwhile return theirs.
const TRIES: usize = 20;
const PAUSE: Duration = Duration::from_millis(50);

/// A file that this process has created, and that may be closed between two writes.
pub(crate) struct GrowingFile {
    pub(crate) path: PathBuf,
    number: usize,
    /// Device and inode, so that nothing is written to another file that somebody has
    /// put in its place.
    identity: (u64, u64),
    length: u64,
}

pub(crate) struct OpenFiles {
    /// By the number of the file.
    open: LruCache<usize, File>,
    most: usize,
    created: usize,
    /// Files that were closed to make room, which has shown that a write had failed.
    broken: HashMap<usize, io::Error>,
}

impl OpenFiles {
    /// Keep at most `most` files open, but always one.
    pub(crate) fn new(most: usize) -> Self {
        Self {
            open: LruCache::unbounded(),
            most: most.max(1),
            created: 0,
            broken: HashMap::new(),
        }
    }

    /// Create a file with `content` that must not exist yet. This neither replaces a
    /// file nor follows a link that somebody else has put there.
    pub(crate) async fn create(
        &mut self,
        path: PathBuf,
        content: Bytes,
    ) -> io::Result<GrowingFile> {
        let length = content.len() as u64;
        let new = path.clone();
        let create = move || {
            let mut file = File::create_new(&new)?;
            file.write_all(&content)?;
            let identity = identity(&file)?;
            Ok((file, identity))
        };
        let (file, identity) = self.open(create).await?;
        let number = self.created;
        self.created += 1;
        self.open.put(number, file);
        Ok(GrowingFile {
            path,
            number,
            identity,
            length,
        })
    }

    /// Add `bytes` at the end.
    pub(crate) async fn append(
        &mut self,
        file: &mut GrowingFile,
        bytes: Vec<u8>,
    ) -> io::Result<()> {
        let (start, count) = (file.length, bytes.len() as u64);
        self.change(file, move |file| file.write_all_at(&bytes, start))
            .await?;
        file.length += count;
        Ok(())
    }

    /// Let `change` write to `file`, on a thread that may block.
    pub(crate) async fn change(
        &mut self,
        file: &GrowingFile,
        change: impl FnOnce(&File) -> io::Result<()> + Send + 'static,
    ) -> io::Result<()> {
        if let Some(error) = self.broken.remove(&file.number) {
            return Err(error);
        }
        let open = match self.open.pop(&file.number) {
            Some(open) => open,
            None => {
                let (path, identity) = (file.path.clone(), file.identity);
                self.open(move || open_again(&path, identity)).await?
            }
        };
        let (open, result) = blocking(move || {
            let result = change(&open);
            Ok((open, result))
        })
        .await?;
        self.open.put(file.number, open);
        result
    }

    /// Close `file` and tell whether all of it was written. A network file system may
    /// report only here that there is no space left.
    pub(crate) async fn close(&mut self, file: &GrowingFile) -> io::Result<()> {
        if let Some(error) = self.broken.remove(&file.number) {
            return Err(error);
        }
        match self.open.pop(&file.number) {
            Some(open) => blocking(move || Ok(nix::unistd::close(open)?)).await,
            None => Ok(()),
        }
    }

    /// Call `open` for one more file, for which others are closed if necessary.
    async fn open<T: Send + 'static>(
        &mut self,
        open: impl Fn() -> io::Result<T> + Clone + Send + 'static,
    ) -> io::Result<T> {
        while self.open.len() >= self.most {
            self.close_oldest().await;
        }
        let mut tries = 0;
        loop {
            match blocking(open.clone()).await {
                Err(error) if descriptors::is_shortage(&error) && tries < TRIES => {
                    if !self.close_oldest().await {
                        tries += 1;
                        tokio::time::sleep(PAUSE).await;
                    }
                }
                result => return result,
            }
        }
    }

    /// Returns whether there was one.
    async fn close_oldest(&mut self) -> bool {
        let Some((number, file)) = self.open.pop_lru() else {
            return false;
        };
        if let Err(error) = blocking(move || Ok(nix::unistd::close(file)?)).await {
            self.broken.insert(number, error);
        }
        true
    }
}

fn identity(file: &File) -> io::Result<(u64, u64)> {
    let status = file.metadata()?;
    Ok((status.dev(), status.ino()))
}

/// Open a file that this process has created.
fn open_again(path: &Path, expected: (u64, u64)) -> io::Result<File> {
    let file = File::options()
        .write(true)
        // Without a wait for a reader, if it is a pipe now.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if identity(&file)? != expected {
        return Err(io::Error::other("another file has taken its place"));
    }
    Ok(file)
}

/// Run `work` on a thread that may block.
pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let task = tokio::task::spawn_blocking(work);
    task.await.map_err(io::Error::other)?
}

#[cfg(test)]
#[path = "open_files_tests.rs"]
mod tests;
