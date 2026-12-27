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

//! What a host has printed, for the mode that shows it when all hosts are done.
//!
//! Each of the two streams of a host has a buffer in memory. When it is full, it
//! goes to a temporary file that all hosts of a run share, so that thousands of
//! hosts need one descriptor, and small runs no file at all. The file has no name,
//! so nothing of it stays, however this process ends.

use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::Result;
use bytes::Bytes;
use tokio::task::JoinHandle;

use crate::ssh::ssh_config::diagnostic::escape_path;
use crate::ssh::tokio_client::CommandOutput;
use crate::utils::env_vars;

/// The most that one stream of a host has in its buffer. The output of common
/// commands fits, and 500 hosts with more need about 250 MB, with a second buffer
/// for each that is being written.
const MAX_HELD: usize = 256 * 1024;

/// The most that the temporary file of a run may have, in MB. This is enough for
/// 100 MB from each of 100 hosts, and a command that prints without end does not
/// fill every disk.
const DEFAULT_LIMIT: u64 = 10 * 1024;

/// Changes [`DEFAULT_LIMIT`].
const LIMIT_VARIABLE: &str = "BSSH_MAX_TEMP_OUTPUT_MB";

/// Why the output of a host cannot be kept.
#[derive(Debug, thiserror::Error)]
pub(crate) enum StoreError {
    #[error(
        "Cannot keep the output in a temporary file in {}. Use --stream or --output-dir, or set \
         TMPDIR to another directory: {source}",
        escape_path(directory)
    )]
    Write {
        directory: PathBuf,
        source: io::Error,
    },
    #[error(
        "The output is too large for the temporary file, which may have {limit} MB for all hosts. \
         Use --stream or --output-dir, or raise {LIMIT_VARIABLE}"
    )]
    Limit { limit: u64 },
    #[error(
        "The output is too large for the temporary file in {}, because one of several hosts gets \
         at most half of the free space. Use --stream or --output-dir, or set TMPDIR to another \
         directory",
        escape_path(directory)
    )]
    Space { directory: PathBuf },
}

impl StoreError {
    /// Whether the output of the host with this `error` is incomplete for this reason.
    pub(crate) fn is_cause_of(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| cause.is::<Self>())
    }
}

/// The temporary file of a run, which exists from the first write on.
pub(crate) struct TempFile {
    directory: PathBuf,
    /// In MB.
    limit: u64,
    /// There are other hosts that may need a part of it.
    is_shared: bool,
    /// How many bytes the file system of the file still takes, if it tells.
    free_space: fn(&File) -> Option<u64>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    file: Option<Arc<File>>,
    /// Keeps a descriptor for the file, as the connections may take all others.
    reserve: Option<File>,
    /// The end of the parts that are taken. Everyone writes to a part of their own.
    end: u64,
}

impl TempFile {
    /// For the output of a number of `hosts`.
    pub(crate) fn from_environment(hosts: usize) -> Self {
        let limit = env_vars::number(LIMIT_VARIABLE, DEFAULT_LIMIT, "a number");
        Self::new(directory(), limit, hosts)
    }

    fn new(directory: PathBuf, limit: u64, hosts: usize) -> Self {
        Self {
            directory,
            limit,
            is_shared: hosts > 1,
            free_space,
            state: Mutex::new(State {
                reserve: reserve(),
                ..State::default()
            }),
        }
    }

    /// Write `bytes` and return where they are. With them, the file has `stored` bytes
    /// of their host.
    fn append(&self, bytes: &[u8], stored: u64) -> Result<u64, StoreError> {
        let limit = self.limit.saturating_mul(1024 * 1024);
        let (file, start) = {
            let mut state = self.state();
            let start = state.end;
            let length = bytes.len() as u64;
            let end = start.saturating_add(length);
            // One of several hosts gets no more than it leaves for the others, so a
            // command that prints without end on one of them takes at most half.
            let has_room = |left| !self.is_shared || stored <= left;
            if !limit.checked_sub(end).is_some_and(has_room) {
                return Err(StoreError::Limit { limit: self.limit });
            }
            let file = match &state.file {
                Some(file) => Arc::clone(file),
                None => {
                    drop(state.reserve.take());
                    let file = create_without_name(&self.directory);
                    if file.is_err() {
                        state.reserve = reserve();
                    }
                    Arc::new(file.map_err(|source| self.error(source))?)
                }
            };
            state.file = Some(Arc::clone(&file));
            // The disk may have less than the limit.
            if self.is_shared
                && let Some(free) = (self.free_space)(&file)
                && !has_room(free.saturating_sub(length))
            {
                return Err(StoreError::Space {
                    directory: self.directory.clone(),
                });
            }
            state.end = end;
            (file, start)
        };
        file.write_all_at(bytes, start)
            .map_err(|source| self.error(source))?;
        Ok(start)
    }

    /// Read `length` bytes that [`Self::append`] has written at `start`.
    fn read(&self, start: u64, length: usize) -> io::Result<Vec<u8>> {
        let file = self.state().file.clone();
        let mut bytes = vec![0; length];
        file.ok_or(io::ErrorKind::NotFound)?
            .read_exact_at(&mut bytes, start)?;
        Ok(bytes)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn error(&self, source: io::Error) -> StoreError {
        StoreError::Write {
            directory: self.directory.clone(),
            source,
        }
    }
}

/// `TMPDIR`, or that of the system. An empty value would mean the current directory.
fn directory() -> PathBuf {
    let directory = std::env::temp_dir();
    if directory.as_os_str().is_empty() {
        "/tmp".into()
    } else {
        directory
    }
}

fn reserve() -> Option<File> {
    File::open("/dev/null").ok()
}

/// How many bytes a user may still write to the file system of `file`. Some file
/// systems do not know.
#[allow(
    clippy::useless_conversion,
    clippy::unnecessary_fallible_conversions,
    reason = "the types depend on the system"
)]
fn free_space(file: &File) -> Option<u64> {
    let status = nix::sys::statfs::fstatfs(file).ok()?;
    let block = u64::try_from(status.block_size()).ok()?;
    let free = u64::try_from(status.blocks_available()).ok()?;
    (status.blocks() > 0).then(|| free.saturating_mul(block))
}

/// Create a file that only this process can open.
fn create_without_name(directory: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.read(true).write(true).mode(0o600);
    #[cfg(target_os = "linux")]
    {
        // Here, `O_EXCL` means that it can never get a name.
        let mut options = options.clone();
        options.custom_flags(libc::O_TMPFILE | libc::O_EXCL);
        match options.open(directory) {
            // Not every file system can do this.
            Err(error)
                if [libc::EOPNOTSUPP, libc::EISDIR, libc::ENOENT, libc::EINVAL]
                    .contains(&error.raw_os_error().unwrap_or(0)) => {}
            result => return result,
        }
    }
    // Neither replaces a file nor follows a link.
    let path = directory.join(format!(".bssh-{:032x}", rand::random::<u128>()));
    let file = options.create_new(true).open(&path)?;
    std::fs::remove_file(&path)?;
    Ok(file)
}

/// A buffer after an attempt to write it.
struct Written {
    buffer: Vec<u8>,
    result: Result<u64, StoreError>,
}

/// One stream of a host, in its order: the parts in the file, the one that is being
/// written, and the buffer.
#[derive(Default)]
struct Stream {
    /// Start and length. Their number is small, because each is a full buffer.
    parts: VecDeque<(u64, usize)>,
    writing: Option<JoinHandle<Written>>,
    held: Vec<u8>,
    /// How much was given to the file.
    stored: u64,
}

impl Stream {
    fn is_empty(&self) -> bool {
        self.parts.is_empty() && self.writing.is_none() && self.held.is_empty()
    }

    /// Add `data`, also if this fails or is dropped. The other stream of the host has
    /// `stored` bytes in the file.
    async fn add(
        &mut self,
        file: Option<&Arc<TempFile>>,
        data: &[u8],
        stored: u64,
    ) -> Result<(), StoreError> {
        let Some(file) = file else {
            self.held.extend_from_slice(data);
            return Ok(());
        };
        let length = self.held.len() + data.len();
        if length > MAX_HELD / 2 && length > self.held.capacity() {
            // It would otherwise grow to twice of what is needed.
            let most = length.max(MAX_HELD);
            self.held.reserve_exact(most - self.held.len());
        }
        self.held.extend_from_slice(data);
        if length <= MAX_HELD {
            return Ok(());
        }
        let free = self.settle().await?;
        let buffer = std::mem::replace(&mut self.held, free);
        self.stored += buffer.len() as u64;
        let stored = self.stored + stored;
        let file = Arc::clone(file);
        self.writing = Some(tokio::task::spawn_blocking(move || Written {
            result: file.append(&buffer, stored),
            buffer,
        }));
        Ok(())
    }

    /// Wait for the last write, and return its buffer for further use. If this is
    /// dropped meanwhile, the next call goes on.
    async fn settle(&mut self) -> Result<Vec<u8>, StoreError> {
        let Some(writing) = &mut self.writing else {
            return Ok(Vec::new());
        };
        let written = writing.await;
        self.writing = None;
        let Written { mut buffer, result } = written.map_err(|error| StoreError::Write {
            directory: directory(),
            source: io::Error::other(error),
        })?;
        match result {
            Ok(start) => {
                self.parts.push_back((start, buffer.len()));
                buffer.clear();
                Ok(buffer)
            }
            Err(error) => {
                buffer.append(&mut self.held);
                self.held = buffer;
                Err(error)
            }
        }
    }
}

/// Everything that a host has printed so far.
#[derive(Default)]
pub(crate) struct HostOutput {
    stdout: Stream,
    stderr: Stream,
    /// Without it, everything stays in memory.
    file: Option<Arc<TempFile>>,
}

impl HostOutput {
    pub(crate) fn new(file: Option<Arc<TempFile>>) -> Self {
        Self {
            file,
            ..Self::default()
        }
    }

    /// Add what has just arrived. After an error, nothing more should be added.
    pub(super) async fn add(&mut self, output: CommandOutput) -> Result<(), StoreError> {
        let file = self.file.as_ref();
        match output {
            CommandOutput::StdOut(data) => self.stdout.add(file, &data, self.stderr.stored).await,
            CommandOutput::StdErr(data) => self.stderr.add(file, &data, self.stdout.stored).await,
            // The execution returns it.
            CommandOutput::ExitCode(_) => Ok(()),
        }
    }

    /// Wait until everything is written, which has to happen before it is read.
    pub(super) async fn finish(&mut self) -> Result<(), StoreError> {
        let stdout = self.stdout.settle().await;
        self.stderr.settle().await?;
        stdout.map(drop)
    }

    pub(crate) fn has_stderr(&self) -> bool {
        !self.stderr.is_empty()
    }

    /// Take the next part of the standard output, or `None` at its end.
    pub(crate) async fn next_stdout(&mut self) -> Result<Option<Bytes>> {
        next_part(self.file.as_ref(), &mut self.stdout).await
    }

    /// The same for the standard error.
    pub(crate) async fn next_stderr(&mut self) -> Result<Option<Bytes>> {
        next_part(self.file.as_ref(), &mut self.stderr).await
    }

    /// The buffers of an output for which there is no file.
    pub(super) fn into_buffers(self) -> (Vec<u8>, Vec<u8>) {
        debug_assert!(self.file.is_none());
        (self.stdout.held, self.stderr.held)
    }
}

async fn next_part(file: Option<&Arc<TempFile>>, stream: &mut Stream) -> Result<Option<Bytes>> {
    if let (Some((start, length)), Some(file)) = (stream.parts.pop_front(), file) {
        let file = Arc::clone(file);
        let read = tokio::task::spawn_blocking(move || file.read(start, length));
        return Ok(Some(read.await??.into()));
    }
    let rest = std::mem::take(&mut stream.held);
    Ok((!rest.is_empty()).then(|| rest.into()))
}

#[cfg(test)]
#[path = "host_output_tests.rs"]
mod tests;
