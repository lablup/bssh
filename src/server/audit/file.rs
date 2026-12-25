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

//! File-based audit exporter implementation.
//!
//! This module provides a file-based audit exporter that writes audit events
//! in JSON Lines format.
//!
//! The file is opened again when it was moved or removed, so programs such as
//! `logrotate` can rotate it without a signal. Several servers can write to one
//! file: each record is appended as a whole, and what is left of one that the
//! disk had no room for is removed, or ended with a line break.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use tokio::sync::oneshot;

use super::event::AuditEvent;
use super::exporter::{AuditExporter, Unsent};

/// How long another server may keep the file locked. It needs far less, and the
/// lock only helps to clean up after an error.
const LOCK_TIME: Duration = Duration::from_secs(1);

/// Why the audit log cannot be at `path`, as far as that can be told without
/// creating anything.
pub fn problem(path: &Path) -> Option<String> {
    if path.as_os_str().is_empty() {
        return Some("is empty".into());
    }
    let error = match path.symlink_metadata() {
        Ok(metadata) if metadata.is_symlink() => return Some("is a symbolic link".into()),
        Ok(metadata) if !metadata.is_file() => return Some("is not a regular file".into()),
        Ok(_) => access(path, true).err(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // The missing directories are created.
            let mut parents =
                path.ancestors()
                    .skip(1)
                    .map(|parent| match parent.as_os_str().is_empty() {
                        true => Path::new("."),
                        false => parent,
                    });
            let parent = parents.find(|parent| parent.symlink_metadata().is_ok())?;
            if !parent.is_dir() {
                return Some(format!(
                    "is below {}, which is no directory",
                    parent.display()
                ));
            }
            access(parent, false).err()
        }
        Err(error) => Some(error),
    };
    error.map(|error| format!("cannot be opened: {error}"))
}

/// Where a file is, however its path is written. The file itself may be missing.
pub fn location(path: &Path) -> PathBuf {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    match (parent.canonicalize(), path.file_name()) {
        (Ok(parent), Some(name)) => parent.join(name),
        _ => path.to_path_buf(),
    }
}

/// How users without the rights of this program can change the log at `path`, or
/// put another one in its place.
#[cfg(unix)]
pub fn exposure(path: &Path) -> Option<String> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let own = nix::unistd::geteuid().as_raw();
    let is_other = |owner: u32| owner != own && owner != 0;
    if let Ok(metadata) = path.symlink_metadata()
        && is_other(metadata.uid())
    {
        return Some(format!("{} belongs to another user", path.display()));
    }
    // Missing directories belong to the server later.
    let is_there = |directory: &&Path| directory.symlink_metadata().is_ok();
    let absolute = std::path::absolute(path).ok()?;
    let existing = absolute.ancestors().skip(1).find(is_there)?;
    let is_own = Some(existing) == absolute.parent();
    let real = existing.canonicalize().ok()?;
    real.ancestors().enumerate().find_map(|(depth, directory)| {
        let metadata = directory.metadata().ok()?;
        let mode = metadata.permissions().mode() & 0o7777;
        // Further up, only somebody who can move directories of others matters, and
        // groups there are those of the system.
        let is_open = match is_own && depth == 0 {
            true => mode & 0o022 != 0,
            false => mode & 0o1002 == 0o002,
        };
        (is_other(metadata.uid()) || is_open).then(|| {
            format!(
                "other users can replace the file, because they can write to {} (mode {mode:o}); \
                 use a directory of the server alone",
                directory.display()
            )
        })
    })
}

#[cfg(not(unix))]
pub fn exposure(_path: &Path) -> Option<String> {
    None
}

/// Whether this program can write to a file, or create one in a directory.
#[cfg(unix)]
fn access(path: &Path, is_file: bool) -> io::Result<()> {
    use nix::unistd::AccessFlags;
    let flags = match is_file {
        true => AccessFlags::R_OK | AccessFlags::W_OK,
        false => AccessFlags::W_OK | AccessFlags::X_OK,
    };
    Ok(nix::unistd::access(path, flags)?)
}

#[cfg(not(unix))]
fn access(_path: &Path, _is_file: bool) -> io::Result<()> {
    Ok(())
}

/// Open the file at `path` to append to it. A new one is private from its start,
/// with the directories that it needs. A symbolic link is not followed, because
/// somebody else may have made it.
fn open(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder.recursive(true).create(parent)?;
    }
    let mut options = OpenOptions::new();
    // The end of the last record is read.
    options.create(true).append(true).read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // A pipe would wait for its reader.
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|error| match path.symlink_metadata() {
            Ok(metadata) if metadata.is_symlink() => io::Error::other("it is a symbolic link"),
            _ => error,
        })?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("it is not a regular file"));
    }
    Ok(file)
}

/// Whether `path` still leads to `file`.
#[cfg(unix)]
fn is_at(file: &File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let id = |metadata: std::fs::Metadata| (metadata.dev(), metadata.ino());
    match (file.metadata(), path.symlink_metadata()) {
        (Ok(own), Ok(there)) => id(own) == id(there),
        _ => false,
    }
}

#[cfg(not(unix))]
fn is_at(_file: &File, path: &Path) -> bool {
    path.exists()
}

/// The open file, for one thread.
struct Log {
    path: PathBuf,
    file: File,
    /// Somebody kept the lock for longer than a server does.
    is_lock_kept: bool,
}

/// Unlocks when it is dropped.
struct Lock<'a>(&'a File);

impl<'a> Lock<'a> {
    /// `None` if somebody else keeps it for longer than `time`, or if the file
    /// system has no locks.
    fn of(file: &'a File, time: Duration) -> Option<Self> {
        let end = Instant::now() + time;
        loop {
            match file.try_lock() {
                Ok(()) => return Some(Self(file)),
                Err(TryLockError::WouldBlock) if Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return None,
            }
        }
    }
}

impl Drop for Lock<'_> {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// The last byte of a file, or `None` if it is empty.
fn last_byte(file: &File, length: u64) -> io::Result<Option<u8>> {
    let Some(last) = length.checked_sub(1) else {
        return Ok(None);
    };
    let mut byte = [0];
    #[cfg(unix)]
    std::os::unix::fs::FileExt::read_exact_at(file, &mut byte, last)?;
    #[cfg(windows)]
    std::os::windows::fs::FileExt::seek_read(file, &mut byte, last)?;
    Ok(Some(byte[0]))
}

impl Log {
    /// Append `data`. `ends` are the positions behind each record.
    fn append(&mut self, data: &[u8], ends: &[usize]) -> Result<(), Unsent> {
        if !is_at(&self.file, &self.path) {
            self.file = open(&self.path).with_context(|| self.cannot("open"))?;
        }
        // Everybody who can read the file can lock it, which must not slow each
        // batch down.
        let time = match self.is_lock_kept {
            true => Duration::ZERO,
            false => LOCK_TIME,
        };
        let lock = Lock::of(&self.file, time);
        self.is_lock_kept = lock.is_none();
        let begin = self.file.metadata().map_err(anyhow::Error::from)?.len();
        // A server may have ended in the middle of a record.
        let is_open =
            last_byte(&self.file, begin).is_ok_and(|last| last.is_some_and(|b| b != b'\n'));
        if is_open {
            (&self.file).write_all(b"\n").map_err(anyhow::Error::from)?;
        }
        let begin = begin + u64::from(is_open);

        let mut done = 0;
        let error = loop {
            match (&self.file).write(&data[done..]) {
                Ok(0) => break io::ErrorKind::WriteZero.into(),
                Ok(count) => done += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => break error,
            }
            if done == data.len() {
                return Ok(());
            }
        };
        let written = ends.iter().take_while(|end| **end <= done).count();
        let whole = written.checked_sub(1).map_or(0, |last| ends[last]);
        // Without the lock, the end may belong to another server.
        if done > whole && lock.is_some() {
            let end = begin + whole as u64;
            // Otherwise the next write ends the line.
            let _ = self.file.set_len(end);
        }
        let error = anyhow::Error::from(error).context(self.cannot("write to"));
        Err(Unsent { written, error })
    }

    fn cannot(&self, what: &str) -> String {
        format!("Cannot {what} {}", self.path.display())
    }
}

type Job = Box<dyn FnOnce(&mut Log) + Send>;

/// File-based audit exporter that writes events in JSON Lines format.
///
/// Each event is written as a single JSON object on its own line, making it
/// easy to parse and process with standard tools.
///
/// The writes are made by a thread of its own. A disk that does not answer stops
/// neither the sessions nor the end of the server.
///
/// # Example
///
/// ```no_run
/// use bssh::server::audit::file::FileExporter;
/// use std::path::Path;
///
/// # fn example() -> anyhow::Result<()> {
/// let exporter = FileExporter::new(Path::new("/var/log/bssh/audit.log"))?;
/// # Ok(())
/// # }
/// ```
pub struct FileExporter {
    jobs: mpsc::Sender<Job>,
}

impl FileExporter {
    /// Create a new file exporter.
    ///
    /// The file is opened in append mode and created if it doesn't exist.
    /// On Unix systems, files are created with mode 0o600 (owner read/write only)
    /// and directories with mode 0o700 (owner read/write/execute only).
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be opened or created, or if `path` is
    /// a symbolic link or no regular file.
    pub fn new(path: &Path) -> Result<Self> {
        let file =
            open(path).with_context(|| format!("Cannot open the audit log {}", path.display()))?;
        let mut log = Log {
            path: path.to_path_buf(),
            file,
            is_lock_kept: false,
        };
        let (jobs, receiver) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("audit-log".into())
            .spawn(move || {
                for job in receiver {
                    job(&mut log);
                }
            })
            .context("Cannot start the thread for the audit log")?;
        Ok(Self { jobs })
    }

    /// Run `work` in the thread.
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Log) -> T + Send + 'static,
    ) -> Result<T> {
        let (reply, result) = oneshot::channel();
        let job = move |log: &mut Log| drop(reply.send(work(log)));
        let _ = self.jobs.send(Box::new(job));
        result
            .await
            .context("The thread for the audit log has ended")
    }
}

#[async_trait]
impl AuditExporter for FileExporter {
    async fn export_batch(&self, events: &[AuditEvent]) -> Result<usize, Unsent> {
        let mut data = Vec::new();
        let mut ends = Vec::with_capacity(events.len());
        for event in events {
            serde_json::to_writer(&mut data, event).map_err(anyhow::Error::from)?;
            data.push(b'\n');
            ends.push(data.len());
        }
        if data.is_empty() {
            return Ok(0);
        }
        self.run(move |log| log.append(&data, &ends)).await??;
        Ok(0)
    }

    async fn close(&self) -> Result<()> {
        let sync = |log: &mut Log| log.file.sync_all();
        Ok(self.run(sync).await??)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;
    use crate::server::audit::event::{EventResult, EventType};
    use tempfile::TempDir;

    fn event(user: &str) -> AuditEvent {
        AuditEvent::new(EventType::FileUploaded, user, "session").with_result(EventResult::Success)
    }

    fn users(path: &Path) -> Vec<String> {
        let content = std::fs::read_to_string(path).unwrap();
        let user = |line: &str| {
            let event: AuditEvent = serde_json::from_str(line).unwrap();
            event.user
        };
        content.lines().map(user).collect()
    }

    #[tokio::test]
    async fn files_are_private_and_appended_to() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("new/logs/audit.log");
        for user in ["first", "second"] {
            let exporter = FileExporter::new(&path).unwrap();
            let events = [event(user), event("other")];
            assert_eq!(exporter.export_batch(&events).await.unwrap(), 0);
            exporter.close().await.unwrap();
        }
        assert_eq!(users(&path), ["first", "other", "second", "other"]);
        let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
    }

    #[tokio::test]
    async fn a_moved_file_is_replaced() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("audit.log");
        let moved = directory.path().join("audit.log.1");
        let exporter = FileExporter::new(&path).unwrap();
        exporter.export_batch(&[event("1")]).await.unwrap();
        std::fs::rename(&path, &moved).unwrap();
        exporter.export_batch(&[event("2")]).await.unwrap();
        std::fs::remove_file(&path).unwrap();
        exporter.export_batch(&[event("3")]).await.unwrap();
        // As with `copytruncate`
        std::fs::File::create(&path).unwrap();
        exporter.export_batch(&[event("4")]).await.unwrap();
        assert_eq!(
            (users(&moved), users(&path)),
            (vec!["1".into()], vec!["4".into()])
        );

        // Nobody can lead it to another file.
        let other = directory.path().join("other");
        std::fs::write(&other, "content").unwrap();
        std::fs::remove_file(&path).unwrap();
        symlink(&other, &path).unwrap();
        let error = exporter.export_batch(&[event("5")]).await.unwrap_err();
        assert!(error.to_string().contains("symbolic link"), "{error}");
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "content");
        std::fs::remove_file(&path).unwrap();
        exporter.export_batch(&[event("5")]).await.unwrap();
        assert_eq!(users(&path), ["5"]);
    }

    #[test]
    fn only_a_regular_file_can_be_the_log() {
        let directory = TempDir::new().unwrap();
        let path = |name: &str| directory.path().join(name);
        std::fs::write(path("file"), "").unwrap();
        symlink(path("file"), path("link")).unwrap();
        nix::unistd::mkfifo(&path("pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        for (name, expected) in [
            ("file", None),
            ("new/directory/file", None),
            ("link", Some("symbolic link")),
            ("pipe", Some("not a regular file")),
            (".", Some("not a regular file")),
            ("file/below", Some("directory")),
        ] {
            let problem = problem(&path(name));
            let error = FileExporter::new(&path(name)).err();
            match expected {
                None => assert!(problem.is_none() && error.is_none(), "{name}: {problem:?}"),
                Some(text) => {
                    let problem = problem.unwrap().to_lowercase();
                    assert!(
                        problem.contains(text) || problem.contains("cannot"),
                        "{problem}"
                    );
                    assert!(error.is_some(), "{name}");
                }
            }
        }
        assert!(problem(Path::new("")).is_some());
    }

    #[test]
    fn directories_of_others_are_an_exposure() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("audit.log");
        for (mode, is_exposed) in [
            (0o700, false),
            (0o755, false),
            (0o770, true),
            (0o1777, true),
        ] {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(directory.path(), mode.clone()).unwrap();
            assert_eq!(exposure(&path).is_some(), is_exposed, "{mode:?}");
        }
        assert_eq!(exposure(&directory.path().join("none/audit.log")), None);
    }

    /// Who can move a directory can put another one in its place.
    #[test]
    fn directories_above_are_an_exposure_too() {
        let directory = TempDir::new().unwrap();
        let parent = directory.path().join("parent");
        std::fs::create_dir_all(parent.join("logs")).unwrap();
        for (mode, is_exposed) in [
            (0o755, false),
            // As `/var/log` of some systems, which belongs to a group of the system
            (0o775, false),
            (0o777, true),
            // There, nobody can move what belongs to others.
            (0o1777, false),
        ] {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(&parent, mode.clone()).unwrap();
            for log in ["logs/audit.log", "logs/new/audit.log"] {
                let exposure = exposure(&parent.join(log));
                assert_eq!(exposure.is_some(), is_exposed, "{mode:?} {exposure:?}");
            }
        }
    }

    /// The same file, in other words
    #[test]
    fn a_file_has_one_location() {
        let directory = TempDir::new().unwrap();
        std::fs::create_dir(directory.path().join("other")).unwrap();
        let plain = location(&directory.path().join("audit.log"));
        assert_eq!(
            location(&directory.path().join("other/../audit.log")),
            plain
        );
        assert_ne!(location(&directory.path().join("other/audit.log")), plain);
        assert_eq!(location(Path::new("/none/a")), Path::new("/none/a"));
    }

    /// What is left of a server that was killed.
    #[tokio::test]
    async fn a_record_that_was_cut_off_stays_alone() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("audit.log");
        std::fs::write(&path, "{\"id\":").unwrap();
        let exporter = FileExporter::new(&path).unwrap();
        exporter.export_batch(&[event("next")]).await.unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        let (cut, rest) = content.split_once('\n').unwrap();
        assert_eq!(cut, "{\"id\":");
        assert_eq!(
            serde_json::from_str::<AuditEvent>(rest).unwrap().user,
            "next"
        );
    }

    /// Everybody who can read the file can lock it.
    #[tokio::test]
    async fn a_lock_of_others_does_not_slow_each_batch_down() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("audit.log");
        let exporter = FileExporter::new(&path).unwrap();
        let other = File::open(&path).unwrap();
        other.lock().unwrap();
        exporter.export_batch(&[event("0")]).await.unwrap();
        let begin = Instant::now();
        for _ in 0..9 {
            exporter.export_batch(&[event("1")]).await.unwrap();
        }
        let time = begin.elapsed();
        assert!(time < 5 * LOCK_TIME, "{time:?}");
        assert_eq!(users(&path).len(), 10);
    }

    /// Two servers with one file, each with its own descriptor.
    #[tokio::test(flavor = "multi_thread")]
    async fn servers_can_share_a_file() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("audit.log");
        let write = |user: &'static str| {
            let exporter = FileExporter::new(&path).unwrap();
            tokio::spawn(async move {
                for _ in 0..200 {
                    let long = "x".repeat(3000);
                    let events = [event(user).with_details(&long), event(user)];
                    exporter.export_batch(&events).await.unwrap();
                }
            })
        };
        let (first, second) = tokio::join!(write("first"), write("second"));
        first.and(second).unwrap();
        let users = users(&path);
        let count = |user: &str| users.iter().filter(|name| *name == user).count();
        assert_eq!((count("first"), count("second")), (400, 400));
    }
}
