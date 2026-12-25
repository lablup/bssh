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

//! Pipelined SFTP client used by bssh's file transfers.
//!
//! Built on russh-sftp's public [`RawSftpSession`], so bssh controls how many
//! requests stay in flight and how large each one is. russh-sftp's own `File`
//! pipelines too, but with a small default window (16 requests of up to
//! 32 KiB writes) that leaves WAN transfers latency-bound; these helpers keep
//! a caller-chosen depth of full-size requests outstanding instead.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures::stream::{FuturesUnordered, StreamExt};
use russh_sftp::client::Config;
use russh_sftp::client::RawSftpSession;
use russh_sftp::client::error::Error;
use russh_sftp::client::rawsession::{Limits, PendingWrite, SftpResult};
use russh_sftp::extensions;
use russh_sftp::protocol::{FileAttributes, OpenFlags, SftpHandle, StatusCode};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

/// READ reply framing: packet_len(4) + type(1) + id(4) + data_len(4).
const READ_OVERHEAD_LENGTH: u32 = 13;
/// The largest directory that [`SftpClient::read_dir`] reads. This is enough for a
/// million files, and keeps a server from filling the memory.
pub(crate) const MAX_DIRECTORY_SIZE: usize = if cfg!(test) { 1 << 20 } else { 256 << 20 };
/// How many parts of a file may wait for the one before them. A server that answers
/// each request with a few bytes, but not the first one, would fill the memory.
const MAX_WAITING_PARTS: usize = if cfg!(test) { 1 << 10 } else { 1 << 16 };
/// How much of a file may be on its way at once. All of it can be in memory if the
/// server or the local disk is slow. The SSH channel lets a side send half of this at a
/// time, so more would hardly make a transfer faster.
const MAX_AHEAD: u64 = 4 << 20;
/// The smallest request for data after a server gave less than it was asked for.
const MIN_READ_LENGTH: usize = 32 << 10;
/// How much of a file the first requests of an upload carry.
const FIRST_WRITE_LENGTH: usize = 32 << 10;
/// What a server has to do in a certain time to count as busy. This is less than one
/// usual request for the content of a file.
pub(super) const MIN_PROGRESS: u64 = 32 << 10;
/// How long a handle that is no longer needed may take to close.
const CLOSE_LIMIT: Duration = Duration::from_secs(10);
/// WRITE request framing without the handle bytes: packet_len(4) + type(1) +
/// id(4) + handle_len(4) + offset(8) + data_len(4).
const WRITE_OVERHEAD_LENGTH: u32 = 25;

/// Transfer parameters negotiated when the session starts.
#[derive(Debug, Clone, Copy)]
struct Negotiated {
    max_packet_len: u32,
    limits: Option<Limits>,
    /// Whether the server offers `fsync@openssh.com` version 1.
    fsync: bool,
}

/// What the server has done for a session: the bytes of files that it has sent or
/// taken, and [`MIN_PROGRESS`] for each other answer. Bytes on the connection do not
/// count, because they can belong to no answer, or to one that never ends.
#[derive(Clone, Default)]
struct Progress(Arc<AtomicU64>);

impl Progress {
    fn add(&self, bytes: u64) {
        self.0.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Wait for the answer to a request that is not about the content of a file.
    async fn after<T>(&self, answer: impl Future<Output = T>) -> T {
        let answer = answer.await;
        self.add(MIN_PROGRESS);
        answer
    }
}

/// An SFTP session with pipelined file transfers.
pub struct SftpClient {
    session: Arc<RawSftpSession>,
    negotiated: Negotiated,
    progress: Progress,
    /// See [`Self::patience`].
    extra_secs: AtomicU64,
}

/// One entry returned by [`SftpClient::read_dir`], excluding `.` and `..`. The
/// name is a single path component.
#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub attrs: FileAttributes,
}

/// What a remote path is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteKind {
    File,
    Directory,
    /// A pipe, a socket, or a device.
    Other,
    /// A link in a directory listing, or an entry whose type the server does not
    /// tell. [`SftpClient::kind`] never returns this.
    Unknown,
}

impl RemoteKind {
    pub fn of(attrs: &FileAttributes) -> Self {
        let kind = attrs.file_type();
        if attrs.permissions.is_none() || kind.is_symlink() {
            Self::Unknown
        } else if kind.is_dir() {
            Self::Directory
        } else if kind.is_file() {
            Self::File
        } else {
            Self::Other
        }
    }
}

impl SftpClient {
    /// Start an SFTP session on `stream` with russh-sftp's default client config.
    pub async fn new<S>(stream: S) -> SftpResult<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new_with_config(stream, Config::default()).await
    }

    /// Start an SFTP session, negotiating `limits@openssh.com` and
    /// `fsync@openssh.com` when offered.
    pub async fn new_with_config<S>(stream: S, cfg: Config) -> SftpResult<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let max_packet_len = cfg.max_packet_len;
        let mut session = RawSftpSession::new_with_config(stream, cfg);
        let version = session.init().await?;
        let has_extension =
            |name: &str, ver: &str| version.extensions.get(name).is_some_and(|v| v == ver);
        let mut negotiated = Negotiated {
            max_packet_len,
            limits: None,
            fsync: has_extension(extensions::FSYNC, "1"),
        };

        if has_extension(extensions::LIMITS, "1") {
            let limits = Limits::from(session.limits().await?);
            session.set_limits(limits);
            negotiated.limits = Some(limits);
            if let Some(packet_len) = limits.packet_len {
                negotiated.max_packet_len = u32::try_from(packet_len)
                    .map_or(negotiated.max_packet_len, |len| {
                        len.min(negotiated.max_packet_len)
                    });
            }
        }

        Ok(Self {
            session: Arc::new(session),
            negotiated,
            progress: Progress::default(),
            extra_secs: AtomicU64::new(0),
        })
    }

    /// A number that grows by at least [`MIN_PROGRESS`] with each answer, or with this
    /// many bytes of a file.
    pub(super) fn progress(&self) -> u64 {
        self.progress.0.load(Ordering::Relaxed)
    }

    /// How much longer than usual the server may need for its next answer.
    pub(super) fn patience(&self) -> Duration {
        Duration::from_secs(self.extra_secs.load(Ordering::Relaxed))
    }

    /// Set [`Self::patience`].
    pub(super) fn set_patience(&self, extra: Duration) {
        self.extra_secs.store(extra.as_secs(), Ordering::Relaxed);
    }

    /// Set the per-request response timeout in seconds.
    pub fn set_timeout(&self, secs: u64) {
        self.session.set_timeout(secs);
    }

    /// Open `path` read-only.
    pub async fn open(&self, path: impl Into<String>) -> SftpResult<RemoteFile> {
        self.open_with_flags(path, OpenFlags::READ).await
    }

    /// Create or truncate `path` for writing.
    pub async fn create(&self, path: impl Into<String>) -> SftpResult<RemoteFile> {
        self.open_with_flags(
            path,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await
    }

    /// Open `path` with explicit flags.
    pub async fn open_with_flags(
        &self,
        path: impl Into<String>,
        flags: OpenFlags,
    ) -> SftpResult<RemoteFile> {
        self.open_with_mode(path, flags, None).await
    }

    /// Open `path` with explicit flags. If this creates the file, it has `mode` less
    /// what the mask of the server takes away.
    pub async fn open_with_mode(
        &self,
        path: impl Into<String>,
        flags: OpenFlags,
        mode: Option<u32>,
    ) -> SftpResult<RemoteFile> {
        let attrs = only_mode(mode);
        let opened = self.session.open(path, flags, attrs);
        let handle = self.progress.after(opened).await?.handle;
        Ok(RemoteFile {
            session: Arc::clone(&self.session),
            progress: self.progress.clone(),
            handle,
            negotiated: self.negotiated,
            attrs: None,
            pos: 0,
            closed: false,
        })
    }

    /// Upload `reader` to `remote` opened with `flags`: pipelined WRITEs, then
    /// `fsync@openssh.com` when the server offers it, then a confirmed close.
    /// Returns the number of bytes written.
    pub async fn upload_from<R>(
        &self,
        reader: &mut R,
        remote: impl Into<String>,
        flags: OpenFlags,
        max_inflight: usize,
    ) -> SftpResult<u64>
    where
        R: AsyncRead + Unpin,
    {
        self.upload_with_mode(reader, remote, flags, None, max_inflight)
            .await
    }

    /// [`Self::upload_from`] with the mode of a new file, as for
    /// [`Self::open_with_mode`].
    pub async fn upload_with_mode<R>(
        &self,
        reader: &mut R,
        remote: impl Into<String>,
        flags: OpenFlags,
        mode: Option<u32>,
        max_inflight: usize,
    ) -> SftpResult<u64>
    where
        R: AsyncRead + Unpin,
    {
        let mut file = self.open_with_mode(remote, flags, mode).await?;
        let written = file.write_all_pipelined(reader, max_inflight).await?;
        file.sync_all().await?;
        file.close().await?;
        Ok(written)
    }

    /// The attributes of `path`, or of what it links to.
    pub async fn stat(&self, path: &str) -> SftpResult<FileAttributes> {
        Ok(self.progress.after(self.session.stat(path)).await?.attrs)
    }

    /// [`Self::stat`], or nothing if the server does not tell.
    pub(super) async fn try_stat(&self, path: &str) -> SftpResult<Option<FileAttributes>> {
        match self.stat(path).await {
            Ok(attrs) => Ok(Some(attrs)),
            Err(Error::Status(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Set the mode of `path`.
    pub async fn set_mode(&self, path: &str, mode: u32) -> SftpResult<()> {
        let attrs = only_mode(Some(mode));
        let set = self.session.setstat(path, attrs);
        self.progress.after(set).await.map(|_| ())
    }

    /// What `path` is, or what it links to.
    pub async fn kind(&self, path: &str) -> SftpResult<RemoteKind> {
        Ok(match RemoteKind::of(&self.stat(path).await?) {
            // Reading it as a file shows whether it is one.
            RemoteKind::Unknown => RemoteKind::File,
            kind => kind,
        })
    }

    /// Create the directory `path` and its parents if they are missing. The error
    /// names the path that is the reason.
    ///
    /// A new directory has its mode in `modes`, if it has one, less what the mask of
    /// the server takes away. The owner can write to it in any case. If its mode does
    /// not allow that, it is returned with the mode for [`Self::set_mode`] when all
    /// files are there.
    pub async fn create_directories(
        &self,
        path: &str,
        modes: &HashMap<String, u32>,
    ) -> Result<Vec<(String, u32)>, super::Error> {
        let restricted = Mutex::default();
        self.make_directories(path, modes, &restricted).await?;
        let mut final_modes = Vec::new();
        for (directory, mode) in restricted
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
        {
            let final_mode = self.final_mode(&directory, mode).await.unwrap_or(mode);
            final_modes.push((directory, final_mode));
        }
        Ok(final_modes)
    }

    /// [`Self::create_directories`] that adds the directories whose owner has more
    /// access than their mode allows to `restricted`, also if this fails. They have
    /// their mode in `modes` there, for [`Self::restrict`].
    pub(super) async fn make_directories(
        &self,
        path: &str,
        modes: &HashMap<String, u32>,
        restricted: &Mutex<Vec<(String, u32)>>,
    ) -> Result<(), super::Error> {
        let restricted = || restricted.lock().unwrap_or_else(PoisonError::into_inner);
        let mut missing = Vec::new();
        let mut current = path.trim_end_matches('/');
        // The root and the directory where the session starts always exist.
        while !current.is_empty() {
            match self.kind(current).await {
                Ok(RemoteKind::Directory) => break,
                Ok(_) => {
                    return Err(super::Error::RemoteDirectory {
                        path: current.to_string(),
                        reason: "it exists and is not a directory".to_string(),
                    });
                }
                // It may exist if the server refuses to tell.
                Err(Error::Status(status)) => {
                    let is_refused = status.status_code == StatusCode::PermissionDenied;
                    missing.push((current, is_refused));
                }
                Err(error) => return Err(error.into()),
            }
            current = current.rsplit_once('/').map_or("", |(parent, _)| parent);
            current = current.trim_end_matches('/');
        }
        for (directory, is_refused) in missing.into_iter().rev() {
            let mode = modes.get(directory).map(|mode| mode & 0o777);
            let more = mode.map_or(0, more_for_owner);
            let attrs = only_mode(mode.map(|mode| mode | more));
            // Before the request, because its answer may be lost.
            if let Some(mode) = mode.filter(|_| more != 0) {
                restricted().push((directory.to_string(), mode));
            }
            let made = self.session.mkdir(directory, attrs);
            let made = self.progress.after(made).await;
            let Err(error) = made else { continue };
            if more != 0 && matches!(error, Error::Status(_)) {
                restricted().pop();
            }
            // Another client may have been faster. After a refusal, the upload
            // shows whether the directory can be used.
            if !is_refused && self.kind(directory).await.ok() != Some(RemoteKind::Directory) {
                if !matches!(error, Error::Status(_)) {
                    return Err(error.into());
                }
                return Err(super::Error::RemoteDirectory {
                    path: directory.to_string(),
                    reason: error.to_string(),
                });
            }
        }
        Ok(())
    }

    /// What is left of the mode of `directory` without the access that its owner has
    /// only during the upload. `mode` is the one of its source.
    async fn final_mode(&self, directory: &str, mode: u32) -> SftpResult<u32> {
        let actual = self.stat(directory).await?.permissions;
        Ok(actual.map_or(mode, |actual| actual & 0o7777 & !more_for_owner(mode)))
    }

    /// Give a directory of [`Self::make_directories`] its final mode.
    pub(super) async fn restrict(&self, directory: &str, mode: u32) -> SftpResult<()> {
        let mode = match self.final_mode(directory, mode).await {
            // The server may allow the change and not this.
            Err(Error::Status(_)) => mode,
            mode => mode?,
        };
        self.set_mode(directory, mode).await
    }

    /// Create a remote directory.
    pub async fn create_dir(&self, path: impl Into<String>) -> SftpResult<()> {
        let made = self.session.mkdir(path, FileAttributes::empty());
        self.progress.after(made).await.map(|_| ())
    }

    /// List a remote directory, excluding `.` and `..`.
    ///
    /// Fails if the server sends a name that is not a single path component. A
    /// caller that joins it to a local directory would leave that directory. Also
    /// fails if the list has no end.
    pub async fn read_dir(&self, path: impl Into<String>) -> SftpResult<Vec<DirEntry>> {
        let opened = self.session.opendir(path);
        let handle = self.progress.after(opened).await?.handle;
        let mut entries = Vec::new();
        let mut size = 0;
        let listing = loop {
            match self.progress.after(self.session.readdir(&handle)).await {
                // OpenSSH takes this as the end too.
                Ok(name) if name.files.is_empty() => break Ok(entries),
                Ok(name) => {
                    for file in name.files {
                        size += size_of::<DirEntry>() + file.filename.len();
                        if file.filename == "." || file.filename == ".." {
                            continue;
                        }
                        entries.push(DirEntry {
                            name: file.filename,
                            attrs: file.attrs,
                        });
                    }
                    if size > MAX_DIRECTORY_SIZE {
                        let error = "the directory has too many entries".to_owned();
                        break Err(Error::UnexpectedBehavior(error));
                    }
                }
                Err(Error::Status(status)) if status.status_code == StatusCode::Eof => {
                    break Ok(entries);
                }
                Err(error) => break Err(error),
            }
        };
        let closed = self.progress.after(self.session.close(handle)).await;
        let entries = listing?;
        closed?;
        if let Some(entry) = entries.iter().find(|entry| !is_component(&entry.name)) {
            return Err(Error::UnexpectedBehavior(format!(
                "the server sent {:?} as the name of a file in a directory",
                entry.name
            )));
        }
        Ok(entries)
    }

    /// Close the SFTP channel stream.
    pub async fn close(&self) -> SftpResult<()> {
        self.session.close_session()
    }
}

/// The access of the owner that an upload into a directory with `mode` lacks.
fn more_for_owner(mode: u32) -> u32 {
    0o300 & !mode
}

/// Attributes for a request that sets nothing but the mode.
fn only_mode(mode: Option<u32>) -> FileAttributes {
    FileAttributes {
        permissions: mode,
        ..FileAttributes::empty()
    }
}

fn is_component(name: &str) -> bool {
    !name.is_empty() && !name.contains(['/', '\0'])
}

/// An open remote file handle with pipelined transfer helpers.
///
/// Call [`RemoteFile::close`] to release the handle and observe the server's
/// reply. A handle dropped without it is closed in the background.
pub struct RemoteFile {
    session: Arc<RawSftpSession>,
    progress: Progress,
    handle: SftpHandle,
    negotiated: Negotiated,
    /// The answer to [`Self::stat`], until the content is read.
    attrs: Option<FileAttributes>,
    pos: u64,
    closed: bool,
}

impl RemoteFile {
    /// The attributes of this file, whatever its path stands for by now.
    pub async fn stat(&mut self) -> SftpResult<&FileAttributes> {
        let answer = self.session.fstat(&self.handle);
        let attrs = self.progress.after(answer).await?.attrs;
        Ok(self.attrs.insert(attrs))
    }

    fn effective_read_len(&self) -> SftpResult<usize> {
        let packet_payload = self
            .negotiated
            .max_packet_len
            .saturating_sub(READ_OVERHEAD_LENGTH);
        let advertised = self
            .negotiated
            .limits
            .and_then(|limits| limits.read_len)
            .unwrap_or(u64::from(packet_payload));
        let effective = advertised
            .min(u64::from(packet_payload))
            .min(u64::from(u32::MAX));

        if effective == 0 {
            return Err(Error::UnexpectedBehavior(
                "effective SFTP read payload length is zero".to_owned(),
            ));
        }

        Ok(effective as usize)
    }

    fn effective_write_len(&self) -> SftpResult<usize> {
        let handle_len = u32::try_from(self.handle.as_bytes().len()).map_err(|_| {
            Error::UnexpectedBehavior("SFTP handle length exceeds protocol limit".to_owned())
        })?;
        let overhead = WRITE_OVERHEAD_LENGTH
            .checked_add(handle_len)
            .ok_or_else(|| {
                Error::UnexpectedBehavior(
                    "SFTP write packet overhead exceeds protocol limit".to_owned(),
                )
            })?;
        let packet_payload = self.negotiated.max_packet_len.saturating_sub(overhead);
        let advertised = self
            .negotiated
            .limits
            .and_then(|limits| limits.write_len)
            .unwrap_or(u64::from(packet_payload));
        let effective = advertised
            .min(u64::from(packet_payload))
            .min(u64::from(u32::MAX));

        if effective == 0 {
            return Err(Error::UnexpectedBehavior(
                "effective SFTP write payload length is zero".to_owned(),
            ));
        }

        Ok(effective as usize)
    }

    /// Streams `reader` to this remote file with up to `max_inflight` concurrent
    /// SFTP `WRITE` requests in flight. Each request carries up to the negotiated
    /// `write_len` (or the per-handle packet ceiling when no limit is advertised).
    ///
    /// This hides the per-request RTT by driving the reader and dispatching
    /// WRITEs in lockstep, mirroring how OpenSSH's `sftp` client behaves (~64
    /// outstanding requests by default).
    ///
    /// `reader` is wrapped in a [`BufReader`] sized to one request, so each
    /// chunk is framed straight from that buffer without a per-chunk
    /// allocation. Callers that already hold an [`AsyncBufRead`] can use
    /// [`Self::write_all_pipelined_buf`] to skip the extra buffer.
    ///
    /// On success returns the number of bytes streamed and advances the file
    /// position. Memory usage is bounded by `max_inflight * chunk_size`.
    pub async fn write_all_pipelined<R>(
        &mut self,
        reader: &mut R,
        max_inflight: usize,
    ) -> SftpResult<u64>
    where
        R: AsyncRead + Unpin,
    {
        let chunk_size = self.effective_write_len()?;
        let mut reader = BufReader::with_capacity(chunk_size, reader);
        self.write_all_pipelined_buf(&mut reader, max_inflight)
            .await
    }

    /// Like [`Self::write_all_pipelined`], but dispatches each WRITE directly
    /// from `reader`'s own buffer with russh-sftp's borrowed
    /// [`RawSftpSession::write_nowait`], so the data is copied once, into the
    /// outgoing frame. A slice longer than one request is split.
    ///
    /// At most `max_inflight` acknowledgements for [`MAX_AHEAD`] bytes are
    /// outstanding. When the window is full the oldest one is awaited before the
    /// reader is polled again, so a slow server throttles the upload instead of
    /// letting requests pile up.
    ///
    /// A request holds what the server takes in about a second. The answers show
    /// that it is there, and would be too rare on a slow connection otherwise.
    ///
    /// The first failed acknowledgement, in request order, is returned.
    pub async fn write_all_pipelined_buf<R>(
        &mut self,
        reader: &mut R,
        max_inflight: usize,
    ) -> SftpResult<u64>
    where
        R: AsyncBufRead + Unpin,
    {
        if max_inflight == 0 {
            return Err(Error::UnexpectedBehavior(
                "max_inflight must be at least 1".to_owned(),
            ));
        }

        let largest = self.effective_write_len()?;
        let mut chunk_size = largest.min(FIRST_WRITE_LENGTH);

        let start = Instant::now();
        let mut total: u64 = 0;
        let mut acknowledged: u64 = 0;
        let mut offset = self.pos;
        let mut in_flight: VecDeque<(PendingWrite, u64)> = VecDeque::new();

        loop {
            let is_full = in_flight.len() >= max_inflight
                || total - acknowledged + chunk_size as u64 > MAX_AHEAD;
            if is_full && let Some((oldest, count)) = in_flight.pop_front() {
                oldest.await?;
                self.progress.add(count);
                acknowledged += count;
                let in_a_second = acknowledged as f64 / start.elapsed().as_secs_f64();
                chunk_size = largest.min(FIRST_WRITE_LENGTH.max(in_a_second as usize));
                continue;
            }

            let buf = reader.fill_buf().await?;
            if buf.is_empty() {
                break;
            }
            let n = buf.len().min(chunk_size);
            let pending = self
                .session
                .write_nowait(self.handle.as_bytes(), offset, &buf[..n])?;
            reader.consume(n);
            in_flight.push_back((pending, n as u64));

            offset += n as u64;
            total += n as u64;
        }

        while let Some((pending, count)) = in_flight.pop_front() {
            pending.await?;
            self.progress.add(count);
        }

        self.pos = offset;
        Ok(total)
    }

    /// Streams the remote file from the current position to `writer` using up to
    /// `max_inflight` concurrent SFTP `READ` requests. Each request asks for up
    /// to the negotiated `read_len`, capped at the packet ceiling.
    ///
    /// Like [`Self::write_all_pipelined`], this hides per-request RTT. Chunks
    /// are reassembled in offset order before being written to `writer`, so the
    /// output is identical to a sequential read. The current file size is used to
    /// avoid speculative reads beyond EOF, and an empty reply before it is an
    /// error. Files such as those in `/proc` have a size of zero in spite of their
    /// content, so without a size the transfer goes on until EOF. A short read is
    /// always retried for the missing range, and later requests are as short.
    ///
    /// At most [`MAX_AHEAD`] bytes are asked for ahead of the writer.
    ///
    /// Returns the number of bytes streamed and advances the file position.
    pub async fn read_to_writer_pipelined<W>(
        &mut self,
        writer: &mut W,
        max_inflight: usize,
    ) -> SftpResult<u64>
    where
        W: AsyncWrite + Unpin,
    {
        if max_inflight == 0 {
            return Err(Error::UnexpectedBehavior(
                "max_inflight must be at least 1".to_owned(),
            ));
        }

        let mut chunk_size = self.effective_read_len()?;
        if self.attrs.is_none() {
            let _ = self.stat().await;
        }
        let file_end = self
            .attrs
            .take()
            .and_then(|attrs| attrs.size)
            .filter(|&size| size >= self.pos && size > 0);
        // Without a size, most files are empty, so the first request is alone.
        let mut window = if file_end.is_some() { max_inflight } else { 1 };

        let mut total: u64 = 0;
        let mut next_offset = self.pos;
        let mut next_to_write = self.pos;
        let mut pending: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut in_flight = FuturesUnordered::new();
        let mut eof = false;
        let read_request =
            |session: Arc<RawSftpSession>, handle: SftpHandle, off: u64, len: u32| async move {
                match session.read(handle, off, len).await {
                    Ok(data) => SftpResult::Ok((off, len, Some(data.data))),
                    Err(Error::Status(s)) if s.status_code == StatusCode::Eof => {
                        SftpResult::Ok((off, len, None))
                    }
                    Err(e) => Err(e),
                }
            };

        loop {
            while !eof
                && in_flight.len() + pending.len() < window
                && (in_flight.is_empty()
                    || next_offset - next_to_write + chunk_size as u64 <= MAX_AHEAD)
                && file_end.is_none_or(|end| next_offset < end)
            {
                let session = Arc::clone(&self.session);
                let handle = self.handle.clone();
                let off = next_offset;
                let len = file_end.map_or(chunk_size as u64, |end| {
                    (end - next_offset).min(chunk_size as u64)
                }) as u32;

                in_flight.push(read_request(session, handle, off, len));

                next_offset += u64::from(len);
            }

            match in_flight.next().await {
                Some(Ok((off, len, Some(data)))) => {
                    if data.is_empty() {
                        if file_end.is_some_and(|end| off < end) {
                            return Err(Error::UnexpectedBehavior(format!(
                                "unexpected empty read before file size at offset {off}"
                            )));
                        }
                        eof = true;
                    } else {
                        if data.len() > len as usize {
                            return Err(Error::UnexpectedBehavior(format!(
                                "read returned more data than requested at offset {off}: requested {len} bytes, received {} bytes",
                                data.len()
                            )));
                        }

                        let got_end = off.saturating_add(data.len() as u64);
                        if file_end.is_some_and(|end| got_end > end) {
                            return Err(Error::UnexpectedBehavior(format!(
                                "read returned data past known EOF at offset {off}: requested {len} bytes, received {} bytes",
                                data.len()
                            )));
                        }
                        self.progress.add(data.len() as u64);
                        window = max_inflight.min(window.saturating_mul(2));
                        // This is at most `len`, as checked above.
                        let missing = len - data.len() as u32;
                        if missing > 0 && file_end.is_none_or(|end| got_end < end) {
                            let session = Arc::clone(&self.session);
                            let handle = self.handle.clone();
                            in_flight.push(read_request(session, handle, got_end, missing));
                            chunk_size = chunk_size.min(data.len().max(MIN_READ_LENGTH));
                        }

                        pending.insert(off, data);
                        if pending.len() > MAX_WAITING_PARTS {
                            return Err(Error::UnexpectedBehavior(format!(
                                "no answer to the request at offset {next_to_write}, but many short ones to later requests"
                            )));
                        }
                    }
                }
                Some(Ok((off, _, None))) => {
                    if file_end.is_some_and(|end| off < end) {
                        return Err(Error::UnexpectedBehavior(format!(
                            "unexpected EOF before file size at offset {off}"
                        )));
                    }
                    eof = true;
                }
                Some(Err(e)) => return Err(e),
                None => break,
            }

            while let Some(chunk) = pending.remove(&next_to_write) {
                let n = chunk.len() as u64;
                writer.write_all(&chunk).await?;
                next_to_write += n;
                total += n;
            }
        }

        self.pos = next_to_write;
        Ok(total)
    }

    /// Ask the server to flush this file to stable storage with
    /// `fsync@openssh.com`. A no-op when the server does not offer it.
    pub async fn sync_all(&self) -> SftpResult<()> {
        if !self.negotiated.fsync {
            return Ok(());
        }
        let synced = self.session.fsync(&self.handle);
        self.progress.after(synced).await.map(|_| ())
    }

    /// Close the handle and wait for the server to confirm it.
    pub async fn close(mut self) -> SftpResult<()> {
        self.closed = true;
        let closed = self.session.close(&self.handle);
        self.progress.after(closed).await.map(|_| ())
    }
}

impl Drop for RemoteFile {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        // Release the server-side handle even when a transfer failed midway.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let session = Arc::clone(&self.session);
            let handle = std::mem::take(&mut self.handle);
            runtime.spawn(async move {
                // Without a limit, a server that does not answer keeps the session.
                let _ = tokio::time::timeout(CLOSE_LIMIT, session.close(handle)).await;
            });
        }
    }
}

#[cfg(test)]
#[path = "sftp_client_tests.rs"]
mod tests;
