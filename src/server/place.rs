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

//! Files as SFTP and SCP use them, so that what is used is what was checked.
//!
//! With a root or a filter, a path is followed here step by step: each directory
//! is opened from the one before, and never through a symbolic link. The links on
//! the way are read and followed as the system would. The result is an open
//! directory and a name in it, which all later operations use without following
//! a link. Somebody who changes a directory or a link in the meantime can make a
//! request fail, but cannot lead it to another file.
//!
//! Without a root and a filter there is nothing to check, and the system follows
//! the path itself.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::{AT_FDCWD, AtFlags, OFlag, openat, readlinkat, renameat};
use nix::sys::stat::{
    FchmodatFlags, FileStat, Mode, SFlag, UtimensatFlags, fchmod, fchmodat, fstatat, mkdirat,
    utimensat,
};
use nix::sys::time::TimeSpec;
use nix::unistd::{Gid, Uid, UnlinkatFlags, fchownat, linkat, symlinkat, unlinkat};

use super::audit::{EventType, FileReporter};
use super::filter::gate::{Names, Refused, Review};
use super::filter::path::normalize_path;
use super::filter::{Operation, TransferGate};

/// As many symbolic links as Linux follows in one path.
const MAX_LINKS: usize = 40;

/// The length that a path of the system cannot have, also after links.
#[allow(clippy::unnecessary_cast)]
const MAX_PATH: usize = libc::PATH_MAX as usize;

/// The length of all names of one file together. Each open file keeps them, and
/// the rules are for each of them, so many links in long paths would take much
/// memory and time.
const MAX_NAMES: usize = 32 * 1024;

/// Opens a directory only to find something in it, which needs no right to read
/// it.
#[cfg(any(target_os = "linux", target_os = "android"))]
const SEARCH: OFlag = OFlag::O_PATH;
#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
const SEARCH: OFlag = OFlag::from_bits_retain(libc::O_SEARCH);
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd"
)))]
const SEARCH: OFlag = OFlag::O_RDONLY;

/// How long an open waits for a program that has a lease on the file. Linux takes
/// the lease back after 45 seconds, if nobody changed that.
const LEASE_TIME: Duration = Duration::from_secs(60);

/// What to do with a symbolic link at the end of a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Last {
    /// Use its target.
    Follow,
    /// Use the link itself.
    Keep,
}

/// Why a client cannot use a file.
#[derive(Debug, thiserror::Error)]
pub(super) enum Problem {
    /// The filter refuses it.
    #[error("Permission denied")]
    Refused,
    /// The system does, or the file is outside the root.
    #[error(transparent)]
    System(#[from] io::Error),
}

impl From<Refused> for Problem {
    fn from(_: Refused) -> Self {
        Self::Refused
    }
}

impl From<Errno> for Problem {
    fn from(error: Errno) -> Self {
        Self::System(error.into())
    }
}

/// Run something that waits for the disk. If it panics, nothing is allowed.
pub(super) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Problem> + Send + 'static,
) -> Result<T, Problem> {
    let task = tokio::task::spawn_blocking(work).await;
    task.unwrap_or_else(|error| Err(io::Error::other(error).into()))
}

/// Where the files of one user are, and what the user may do with them.
#[derive(Clone, Default)]
pub(super) struct Area {
    pub root: Option<PathBuf>,
    pub gate: TransferGate,
    pub audit: FileReporter,
}

impl Area {
    /// Find a file for `operation`. `path` is the one on the host, with links.
    pub(super) fn find(
        &self,
        operation: Operation,
        path: &Path,
        last: Last,
    ) -> Result<Place, Problem> {
        if self.root.is_none() && !self.gate.is_active() {
            return Ok(Place::unchecked(path.to_path_buf()));
        }
        // The path of the root can be a link, but for the user it is a directory.
        let last = match &self.root {
            Some(root) if root == path => Last::Follow,
            _ => last,
        };
        let place = match Place::find(path, last) {
            Ok(place) => place,
            // The error could tell what is there.
            Err(error) if self.gate.is_active() => {
                return Err(self.gate.fail(operation, path, error).into());
            }
            Err(error) => return Err(error.into()),
        };
        if let Some(root) = &self.root {
            let root = Place::find(root, Last::Follow)?;
            let real_root = root.names.path();
            if !place.names.path().starts_with(real_root) {
                tracing::warn!(
                    event = "symlink_escape_attempt",
                    requested = ?path,
                    root = ?real_root,
                    "Security: symlink escape attempt blocked"
                );
                let message = "Access denied: path outside root";
                self.audit.suspicious(path, message);
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, message).into());
            }
            // Everybody who has this root would lose it. The system refuses the
            // same for its own root.
            if matches!(operation, Operation::Delete | Operation::Rename)
                && place.names.path() == real_root
            {
                return Err(Errno::EBUSY.into());
            }
        }
        Ok(place)
    }

    /// The size for a rule, if there is one that needs it and this is a regular
    /// file.
    pub(super) fn size(&self, operation: Operation, place: &Place) -> Result<Option<u64>, Problem> {
        if !self.gate.uses_sizes() {
            return Ok(None);
        }
        match place.stat(Last::Keep) {
            Ok(stat) => Ok(regular_size(&stat)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(self.gate.fail(operation, place.names.path(), error).into()),
        }
    }

    /// Find a file, and decide about one operation on it.
    pub(super) fn find_allowed(
        &self,
        operation: Operation,
        path: &Path,
        last: Last,
    ) -> Result<Place, Problem> {
        let place = self.find(operation, path, last)?;
        let size = self.size(operation, &place)?;
        self.gate.check(operation, &place.names, size)?;
        Ok(place)
    }

    /// Move something. What is in a directory moves with it, so each entry is
    /// checked before.
    ///
    /// # Errors
    ///
    /// Something has the new name, unless `replaces`. Then it is gone afterwards,
    /// so the filter has to allow that too.
    pub(super) fn rename(&self, old: &Path, new: &Path, replaces: bool) -> Result<(), Problem> {
        let event = self.audit.begin(EventType::FileRenamed, old, Some(new));
        let result = self.rename_unreported(old, new, replaces);
        let has_replaced = matches!(result, Ok(true));
        let note = has_replaced.then_some("It replaced what had this name");
        event.end(&result, note);
        result.map(drop)
    }

    /// The result is whether this has replaced something, for the audit log.
    fn rename_unreported(&self, old: &Path, new: &Path, replaces: bool) -> Result<bool, Problem> {
        let mut replaces = replaces;
        let operation = Operation::Rename;
        let old = self.find(operation, old, Last::Keep)?;
        let new = self.find(operation, new, Last::Keep)?;
        if self.gate.is_active() {
            let check = |review: &mut Review<'_>, old: &Names, new: &Names, size| {
                review.check(Operation::Rename, old, Some(new), size)?;
                review.check(Operation::Delete, old, None, size)?;
                review.check(Operation::Upload, new, None, size)
            };
            let mut review = self.gate.review();
            let size = self.size(operation, &old)?;
            check(&mut review, &old.names, &new.names, size)?;
            if replaces {
                match new.stat(Last::Keep) {
                    Ok(stat) => {
                        review.check(Operation::Delete, &new.names, None, regular_size(&stat))?;
                    }
                    // What appears there from now on was not checked.
                    Err(error) if error.kind() == io::ErrorKind::NotFound => replaces = false,
                    Err(error) => return Err(error.into()),
                }
            }
            let entries = old.each_below(|path, stat| {
                let (old, new) = (old.names.join(path), new.names.join(path));
                // No request can use such a path, and rules for it take long.
                if is_too_long(old.path()) || is_too_long(new.path()) {
                    return Err(Errno::ENAMETOOLONG.into());
                }
                check(&mut review, &old, &new, regular_size(stat)).map_err(Problem::from)
            });
            match entries {
                Ok(()) => {}
                Err(Problem::Refused) => return Err(Problem::Refused),
                Err(Problem::System(error)) if error.kind() == io::ErrorKind::NotFound => {
                    return Err(Problem::System(error));
                }
                Err(Problem::System(error)) => {
                    return Err(self.gate.fail(operation, old.names.path(), error).into());
                }
            }
            review.finish();
        }
        if !replaces {
            old.rename_to_new(&new)?;
            return Ok(false);
        }
        let id = |place: &Place| {
            let stat = place.stat(Last::Keep).ok()?;
            Some((stat.st_dev, stat.st_ino))
        };
        let replaced = self.audit.is_active().then(|| id(&new)).flatten();
        // A file can have both names.
        let has_replaced = replaced.is_some() && replaced != id(&old);
        old.rename_to(&new)?;
        Ok(has_replaced)
    }
}

/// The size, if rules for sizes hold for this.
pub(super) fn regular_size(stat: &FileStat) -> Option<u64> {
    is_type(stat, SFlag::S_IFREG).then(|| u64::try_from(stat.st_size).unwrap_or(0))
}

pub(super) fn is_type(stat: &FileStat, kind: SFlag) -> bool {
    stat.st_mode & SFlag::S_IFMT.bits() == kind.bits()
}

/// The permission bits of a mode that a client sent.
pub(super) fn mode_bits(mode: u32) -> Mode {
    // 16 bits hold them on each system.
    #[allow(clippy::unnecessary_cast)]
    Mode::from_bits_truncate((mode & 0o7777) as nix::sys::stat::mode_t)
}

/// The place that opening `path` reaches, which need not exist. Unlike
/// [`std::fs::canonicalize`], this also follows a symbolic link to a place that
/// does not exist, because creating a file does the same.
pub(super) fn real_path(path: &Path) -> io::Result<PathBuf> {
    let place = Place::find(path, Last::Follow)?;
    Ok(place.names.path().to_path_buf())
}

/// What a name is in.
enum Directory {
    /// Nothing was checked, and the name is a whole path.
    Any,
    /// This directory.
    Open(Arc<OwnedFd>),
    /// One that does not exist.
    Missing,
}

/// A file or a name for a new one.
pub(super) struct Place {
    directory: Directory,
    name: OsString,
    pub names: Names,
}

/// The parts of a path, the last one first. `..` stays, because it depends on the
/// links before.
fn parts(path: &Path) -> Vec<OsString> {
    let parts = path.components().rev().filter_map(|part| match part {
        Component::Normal(name) => Some(name.to_os_string()),
        Component::ParentDir => Some("..".into()),
        _ => None,
    });
    // What has a slash behind it has to be a directory.
    let text = path.as_os_str().as_bytes();
    let is_directory = text.ends_with(b"/") || text.ends_with(b"/.");
    let last = is_directory.then(|| ".".into());
    last.into_iter().chain(parts).collect()
}

/// Whether the system would refuse this path if a client gave it.
pub(super) fn is_too_long(path: &Path) -> bool {
    path.as_os_str().len() >= MAX_PATH
}

/// The directories on the way to a file, each opened in the one before and never
/// through a link.
///
/// Of a long way, only the first and the last ones stay open, because all
/// connections share the descriptors of the server. The others are opened again
/// by their names when they are needed.
struct Way {
    top: Arc<OwnedFd>,
    top_path: PathBuf,
    flags: OFlag,
    steps: Vec<Step>,
}

struct Step {
    name: OsString,
    path: PathBuf,
    open: Option<Arc<OwnedFd>>,
}

impl Way {
    /// So many of the last directories stay open. Tests use short paths.
    const OPEN: usize = if cfg!(test) { 2 } else { 16 };

    /// `access` is for the directories below `top`.
    fn new(top: OwnedFd, top_path: PathBuf, access: OFlag) -> Self {
        Self {
            top: Arc::new(top),
            top_path,
            flags: access | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW,
            steps: Vec::new(),
        }
    }

    /// The path of the last directory.
    fn path(&self) -> &Path {
        let last = self.steps.last();
        last.map_or(&self.top_path, |step| &step.path)
    }

    /// The last directory.
    fn directory(&mut self) -> nix::Result<Arc<OwnedFd>> {
        let is_open = |step: &Step| step.open.is_some();
        let closed = self.steps.iter().rposition(is_open).map_or(0, |at| at + 1);
        let open = closed.checked_sub(1).map(|at| &self.steps[at].open);
        let mut directory = Arc::clone(open.and_then(Option::as_ref).unwrap_or(&self.top));
        let count = self.steps.len();
        for (index, step) in self.steps.iter_mut().enumerate().skip(closed) {
            let next = open_at(directory.as_fd(), &step.name, self.flags)?;
            directory = Arc::new(next);
            if index + Self::OPEN >= count {
                step.open = Some(Arc::clone(&directory));
            }
        }
        Ok(directory)
    }

    /// Go on to a directory in the last one.
    fn enter(&mut self, name: OsString, directory: OwnedFd, path: PathBuf) {
        self.steps.push(Step {
            name,
            path,
            open: Some(Arc::new(directory)),
        });
        if let Some(index) = self.steps.len().checked_sub(Self::OPEN + 1) {
            self.steps[index].open = None;
        }
    }
}

fn open_at(directory: BorrowedFd<'_>, name: &OsStr, flags: OFlag) -> nix::Result<OwnedFd> {
    create_at(directory, name, flags, 0o666)
}

/// Like [`open_at`], with the mode of a file that is new.
fn create_at(
    directory: BorrowedFd<'_>,
    name: &OsStr,
    flags: OFlag,
    mode: u32,
) -> nix::Result<OwnedFd> {
    let mode = mode_bits(mode);
    loop {
        match openat(directory, name, flags | OFlag::O_CLOEXEC, mode) {
            Err(Errno::EINTR) => {}
            result => return result,
        }
    }
}

/// The path that the system has for an open directory. It is the one on the
/// disk, also if the client wrote it in upper case or as another volume.
#[cfg(target_os = "macos")]
fn path_on_disk(directory: &OwnedFd, _path: PathBuf) -> nix::Result<PathBuf> {
    let mut found = PathBuf::new();
    nix::fcntl::fcntl(directory, nix::fcntl::FcntlArg::F_GETPATH(&mut found))?;
    Ok(found)
}

#[cfg(not(target_os = "macos"))]
fn path_on_disk(_directory: &OwnedFd, path: PathBuf) -> nix::Result<PathBuf> {
    Ok(path)
}

/// Like [`path_on_disk`], for the last name of a path if it is a directory that
/// can be opened. For all else, only the spelling can differ, which the filter
/// knows.
#[cfg(target_os = "macos")]
fn last_path_on_disk(directory: &OwnedFd, name: &OsStr) -> nix::Result<Option<PathBuf>> {
    let flags = SEARCH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW;
    let last = open_at(directory.as_fd(), name, flags).ok();
    last.map(|last| path_on_disk(&last, PathBuf::new()))
        .transpose()
}

#[cfg(not(target_os = "macos"))]
fn last_path_on_disk(_directory: &OwnedFd, _name: &OsStr) -> nix::Result<Option<PathBuf>> {
    Ok(None)
}

/// Whether files have other names than their own in here: by their number, as in
/// `/.vol` of macOS, or as the open files of this server, as in `/dev/fd`. On Linux
/// the latter is in the directory of this process in `/proc`, with its memory.
fn has_other_names(parent: &Path, name: &OsStr) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let is_number = name.as_bytes().iter().all(u8::is_ascii_digit);
        // Each thread has such a directory as well.
        parent == Path::new("/proc")
            && is_number
            && Path::new("/proc/self/task").join(name).exists()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let names: &[&str] = match parent.to_str() {
            Some("/") if cfg!(target_os = "macos") => &[".vol", ".file", ".nofollow", ".resolve"],
            Some("/dev") => &["fd"],
            _ => &[],
        };
        let name = name.to_string_lossy();
        names.iter().any(|other| name.eq_ignore_ascii_case(other))
    }
}

impl Place {
    /// A path that the system follows by itself.
    fn unchecked(path: PathBuf) -> Self {
        Self {
            directory: Directory::Any,
            name: path.clone().into(),
            names: Names::new(path),
        }
    }

    /// Follow a path to an open directory and a name in it.
    pub(super) fn find(path: &Path, last: Last) -> io::Result<Self> {
        let path = std::path::absolute(path)?;
        let mut names = Names::new(normalize_path(&path));
        let mut pending = parts(&path);
        let top = open_at(AT_FDCWD, OsStr::new("/"), SEARCH | OFlag::O_DIRECTORY)?;
        let mut way = Way::new(top, "/".into(), SEARCH);
        let mut links = 0;
        let mut length = 0;
        while let Some(name) = pending.pop() {
            if name == ".." {
                // The one above the top is the top.
                way.steps.pop();
                continue;
            }
            // All before the last part are opened as directories.
            if name == "." {
                continue;
            }
            let is_last = pending.is_empty();
            let directory = way.directory()?;
            if has_other_names(way.path(), &name) {
                return Err(Errno::EACCES.into());
            }
            let here = way.path().join(&name);
            // Links could make it longer without an end.
            if is_too_long(&here) {
                return Err(Errno::ENAMETOOLONG.into());
            }
            let mut is_missing = false;
            if !is_last {
                match open_at(directory.as_fd(), &name, way.flags) {
                    Ok(next) => {
                        // A thread of the server may have got this number just now.
                        if has_other_names(way.path(), &name) {
                            return Err(Errno::EACCES.into());
                        }
                        let here = path_on_disk(&next, here)?;
                        way.enter(name, next, here);
                        continue;
                    }
                    Err(Errno::ENOENT) => is_missing = true,
                    // It may be a link.
                    Err(Errno::ELOOP | Errno::ENOTDIR | Errno::EMLINK) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            let target = match (is_missing, is_last && last == Last::Keep) {
                (false, false) => match readlinkat(&directory, &*name) {
                    Ok(target) => Some(target),
                    Err(Errno::EINVAL) if is_last => None,
                    Err(Errno::EINVAL) => return Err(Errno::ENOTDIR.into()),
                    Err(Errno::ENOENT) => {
                        is_missing = !is_last;
                        None
                    }
                    Err(error) => return Err(error.into()),
                },
                _ => None,
            };
            if let Some(target) = target {
                links += 1;
                if links > MAX_LINKS || target.is_empty() {
                    return Err(Errno::ELOOP.into());
                }
                // The name of the file through this link, not of the link. It grows
                // with each link, which has no limit in the system.
                let mut through = here;
                through.extend(pending.iter().rev());
                length += through.as_os_str().len();
                if is_too_long(&through) || length > MAX_NAMES {
                    return Err(Errno::ENAMETOOLONG.into());
                }
                names.push(normalize_path(&through));
                let target = Path::new(&target);
                if target.is_absolute() {
                    way.steps.clear();
                }
                pending.extend(parts(target));
                continue;
            }
            if is_missing {
                // The rest is what a client would have to create.
                pending.retain(|name| name != ".");
                pending.reverse();
                if pending.iter().any(|name| name == "..") {
                    return Err(Errno::ENOENT.into());
                }
                let mut place = here;
                place.extend(&pending);
                if is_too_long(&place) {
                    return Err(Errno::ENAMETOOLONG.into());
                }
                names.push(place);
                return Ok(Self {
                    directory: Directory::Missing,
                    name: pending.pop().unwrap_or(name),
                    names,
                });
            }
            names.push(here);
            if let Some(path) = last_path_on_disk(&directory, &name)? {
                names.push(path);
            }
            return Ok(Self {
                directory: Directory::Open(directory),
                name,
                names,
            });
        }
        // The path is `/`, or it ended with a slash, or a link with `..`.
        names.push(way.path().to_path_buf());
        Ok(Self {
            directory: Directory::Open(way.directory()?),
            name: ".".into(),
            names,
        })
    }

    /// An entry of the directory with these names, which is open.
    pub(super) fn entry(directory: OwnedFd, names: &Names, name: &OsStr) -> Self {
        Self {
            directory: Directory::Open(Arc::new(directory)),
            name: name.to_os_string(),
            names: names.join(Path::new(name)),
        }
    }

    fn at(&self) -> io::Result<(BorrowedFd<'_>, &OsStr)> {
        match &self.directory {
            Directory::Any => Ok((AT_FDCWD, &self.name)),
            Directory::Open(directory) => Ok((directory.as_fd(), &self.name)),
            Directory::Missing => Err(Errno::ENOENT.into()),
        }
    }

    /// Links were followed before, so there is none.
    fn is_followed(&self) -> bool {
        !matches!(self.directory, Directory::Any)
    }

    /// Open it, and never a link that took its place after the check. A pipe or a
    /// device never waits for its other end, neither here nor when it is used.
    pub(super) fn open(&self, flags: OFlag) -> io::Result<File> {
        self.open_new(flags, 0o666)
    }

    /// Like [`Self::open`]. If this creates the file, it has `mode` from its start,
    /// less the mask of the server.
    pub(super) fn open_new(&self, mut flags: OFlag, mode: u32) -> io::Result<File> {
        if self.is_followed() {
            flags |= OFlag::O_NOFOLLOW;
        }
        flags |= OFlag::O_NONBLOCK;
        let (directory, name) = self.at()?;
        let end = Instant::now() + LEASE_TIME;
        loop {
            match create_at(directory, name, flags, mode) {
                // Another program has a lease on this file, which the system takes
                // back meanwhile. Without the flag, this would wait for ever if a
                // pipe took the place of the file.
                Err(Errno::EWOULDBLOCK)
                    if Instant::now() < end
                        && regular_size(&self.stat(Last::Follow)?).is_some() =>
                {
                    std::thread::sleep(Duration::from_millis(50));
                }
                result => return Ok(result?.into()),
            }
        }
    }

    pub(super) fn open_directory(&self) -> io::Result<OwnedFd> {
        let directory = self.open(OFlag::O_RDONLY | OFlag::O_DIRECTORY)?;
        Ok(directory.into())
    }

    pub(super) fn stat(&self, last: Last) -> io::Result<FileStat> {
        let (directory, name) = self.at()?;
        let follow = last == Last::Follow && !self.is_followed();
        let flags = match follow {
            true => AtFlags::empty(),
            false => AtFlags::AT_SYMLINK_NOFOLLOW,
        };
        let stat = fstatat(directory, name, flags)?;
        if last == Last::Follow && is_type(&stat, SFlag::S_IFLNK) {
            return Err(Errno::ELOOP.into());
        }
        Ok(stat)
    }

    /// It has `mode` from its start, less the mask of the server.
    pub(super) fn create_directory(&self, mode: u32) -> io::Result<()> {
        let (directory, name) = self.at()?;
        Ok(mkdirat(directory, name, mode_bits(mode))?)
    }

    pub(super) fn remove(&self, flags: UnlinkatFlags) -> io::Result<()> {
        let (directory, name) = self.at()?;
        Ok(unlinkat(directory, name, flags)?)
    }

    fn rename_to(&self, new: &Self) -> io::Result<()> {
        let ((old_directory, old), (new_directory, new)) = (self.at()?, new.at()?);
        Ok(renameat(old_directory, old, new_directory, new)?)
    }

    /// Like [`Self::rename_to`], but fail if something has the new name. As in
    /// OpenSSH, a second name for a file cannot replace anything. Other things can
    /// only be looked at before.
    fn rename_to_new(&self, new: &Self) -> io::Result<()> {
        // Two of them are the same on Linux.
        const NO_LINK: [Errno; 5] = [
            Errno::EPERM,
            Errno::EMLINK,
            Errno::ENOSYS,
            Errno::ENOTSUP,
            Errno::EOPNOTSUPP,
        ];
        if is_type(&self.stat(Last::Keep)?, SFlag::S_IFREG) {
            let ((old_directory, old), (new_directory, name)) = (self.at()?, new.at()?);
            match linkat(old_directory, old, new_directory, name, AtFlags::empty()) {
                Ok(()) => {
                    let removed = self.remove(UnlinkatFlags::NoRemoveDir);
                    if removed.is_err() {
                        let _ = new.remove(UnlinkatFlags::NoRemoveDir);
                    }
                    return removed;
                }
                // Not each file system has links, and Linux may refuse them for the
                // files of others.
                Err(error) if NO_LINK.contains(&error) => {}
                Err(error) => return Err(error.into()),
            }
        }
        match new.stat(Last::Keep) {
            Ok(_) => Err(Errno::EEXIST.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => self.rename_to(new),
            Err(error) => Err(error),
        }
    }

    pub(super) fn create_link(&self, target: &Path) -> io::Result<()> {
        let (directory, name) = self.at()?;
        Ok(symlinkat(target, directory, name)?)
    }

    pub(super) fn read_link(&self) -> io::Result<PathBuf> {
        let (directory, name) = self.at()?;
        Ok(readlinkat(directory, name)?.into())
    }

    /// Change the permissions, which needs no right to read the file.
    pub(super) fn set_mode(&self, mode: u32) -> io::Result<()> {
        let mode = mode_bits(mode);
        let (directory, name) = self.at()?;
        if !self.is_followed() {
            let flags = FchmodatFlags::FollowSymlink;
            return Ok(fchmodat(directory, name, mode, flags)?);
        }
        match fchmodat(directory, name, mode, FchmodatFlags::NoFollowSymlink) {
            // Old versions of Linux cannot do this without /proc.
            Err(Errno::EOPNOTSUPP | Errno::ENOSYS | Errno::EINVAL | Errno::ENOENT) => {
                let file = self.open(OFlag::O_RDONLY)?;
                Ok(fchmod(&file, mode)?)
            }
            result => Ok(result?),
        }
    }

    pub(super) fn set_times(&self, accessed: TimeSpec, modified: TimeSpec) -> io::Result<()> {
        let (directory, name) = self.at()?;
        let flags = match self.is_followed() {
            true => UtimensatFlags::NoFollowSymlink,
            false => UtimensatFlags::FollowSymlink,
        };
        Ok(utimensat(directory, name, &accessed, &modified, flags)?)
    }

    pub(super) fn set_owner(&self, user: Uid, group: Gid) -> io::Result<()> {
        let (directory, name) = self.at()?;
        let flags = match self.is_followed() {
            true => AtFlags::AT_SYMLINK_NOFOLLOW,
            false => AtFlags::empty(),
        };
        Ok(fchownat(directory, name, Some(user), Some(group), flags)?)
    }

    pub(super) fn set_size(&self, size: u64) -> io::Result<()> {
        self.open(OFlag::O_WRONLY)?.set_len(size)
    }

    /// Call `check` for everything below this, if it is a directory. Links are
    /// not followed.
    fn each_below(
        &self,
        mut check: impl FnMut(&Path, &FileStat) -> Result<(), Problem>,
    ) -> Result<(), Problem> {
        if !is_type(&self.stat(Last::Keep)?, SFlag::S_IFDIR) {
            return Ok(());
        }
        let mut way = Way::new(self.open_directory()?, PathBuf::new(), OFlag::O_RDONLY);
        // The names of directories, and how many are on the way to each.
        let mut pending = Vec::new();
        loop {
            let depth = way.steps.len();
            let mut listing = Listing::new(way.directory()?.try_clone()?)?;
            while let Some((name, stat)) = listing.next()? {
                let stat = stat?;
                check(&way.path().join(&name), &stat)?;
                if is_type(&stat, SFlag::S_IFDIR) {
                    pending.push((depth, name));
                }
            }
            let Some((depth, name)) = pending.pop() else {
                return Ok(());
            };
            way.steps.truncate(depth);
            let next = open_at(way.directory()?.as_fd(), &name, way.flags)?;
            let path = way.path().join(&name);
            way.enter(name, next, path);
        }
    }
}

/// An entry of a directory, with what it is.
pub(super) type Entry = (OsString, nix::Result<FileStat>);

/// Reads an open directory in parts, because it may have millions of entries.
pub(super) struct Listing(nix::dir::OwningIter);

impl Listing {
    pub(super) fn new(directory: OwnedFd) -> io::Result<Self> {
        Ok(Self(nix::dir::Dir::from_fd(directory)?.into_iter()))
    }

    /// The next entry without `.` and `..`, or `None` at the end. An entry that was
    /// removed in the meantime is left out.
    pub(super) fn next(&mut self) -> io::Result<Option<Entry>> {
        while let Some(entry) = self.0.next() {
            let entry = entry?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if name == "." || name == ".." {
                continue;
            }
            let stat = fstatat(self.as_fd(), name, AtFlags::AT_SYMLINK_NOFOLLOW);
            if stat != Err(Errno::ENOENT) {
                return Ok(Some((name.to_os_string(), stat)));
            }
        }
        Ok(None)
    }

    /// Up to `most` entries, and none only at the end.
    pub(super) fn part(&mut self, most: usize) -> io::Result<Vec<Entry>> {
        let entries = std::iter::from_fn(|| self.next().transpose());
        entries.take(most).collect()
    }
}

impl AsFd for Listing {
    fn as_fd(&self) -> BorrowedFd<'_> {
        // SAFETY: the directory is open as long as `self` is.
        unsafe { BorrowedFd::borrow_raw(self.0.as_raw_fd()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// The directory of a test without links in its own path.
    fn directory() -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(directory.path()).unwrap();
        (directory, path)
    }

    #[test]
    fn a_path_is_followed_as_the_system_does() {
        let (_guard, base) = directory();
        std::fs::create_dir_all(base.join("a/b/c")).unwrap();
        std::fs::create_dir(base.join("d")).unwrap();
        std::fs::write(base.join("a/file"), "").unwrap();
        for (target, link) in [
            ("a/b", "to-b"),
            ("../../d", "a/b/up"),
            ("to-b/c", "twice"),
            ("a/new", "to-new"),
            ("none/new", "to-none"),
            ("to-b/..", "ends-above"),
            ("loop", "loop"),
            ("a/file/", "slash"),
            ("a/file/.", "dot"),
        ] {
            symlink(target, base.join(link)).unwrap();
        }
        symlink(base.join("a"), base.join("absolute")).unwrap();
        for (path, last, expected) in [
            ("a/file", Last::Follow, Some("a/file")),
            ("to-b/c", Last::Follow, Some("a/b/c")),
            ("to-b", Last::Follow, Some("a/b")),
            ("to-b", Last::Keep, Some("to-b")),
            ("to-b/up/x", Last::Follow, Some("d/x")),
            ("twice", Last::Follow, Some("a/b/c")),
            ("to-new", Last::Follow, Some("a/new")),
            ("to-none", Last::Follow, Some("none/new")),
            ("absolute/file", Last::Follow, Some("a/file")),
            ("ends-above", Last::Follow, Some("a")),
            ("x/y/z", Last::Follow, Some("x/y/z")),
            ("loop", Last::Keep, Some("loop")),
            ("loop", Last::Follow, None),
            ("a/file/x", Last::Follow, None),
            // Only a directory can have a slash behind it.
            ("a/file/", Last::Follow, None),
            ("slash", Last::Follow, None),
            ("dot", Last::Follow, None),
            ("slash", Last::Keep, Some("slash")),
            ("to-b/", Last::Keep, Some("a/b")),
            ("to-b/.", Last::Follow, Some("a/b")),
            ("x/y/", Last::Follow, Some("x/y")),
        ] {
            let place = Place::find(&base.join(path), last);
            let place = place.map(|place| place.names.path().to_path_buf()).ok();
            assert_eq!(place, expected.map(|path| base.join(path)), "{path}");
            // On macOS, a file may have a slash behind it for `canonicalize`.
            if last == Last::Follow
                && base.join(path).metadata().is_ok()
                && let Ok(real) = std::fs::canonicalize(base.join(path))
            {
                assert_eq!(place, Some(real), "{path}");
            }
        }
        let place = Place::find(&base.join("twice/new/file"), Last::Follow).unwrap();
        let names = ["twice/new/file", "to-b/c/new/file", "a/b/c/new/file"];
        assert!(place.names.all().eq(names.map(|name| base.join(name))));
        let root = Place::find(Path::new("/../.."), Last::Follow).unwrap();
        assert_eq!(root.names.path(), Path::new("/"));
        assert!(root.stat(Last::Follow).is_ok());
    }

    /// Between the check and the use, somebody puts a link in the place of a file
    /// and of a directory.
    #[test]
    fn a_link_that_comes_later_is_not_followed() {
        let (_guard, base) = directory();
        for name in ["open", "secret"] {
            std::fs::create_dir(base.join(name)).unwrap();
            std::fs::write(base.join(name).join("file"), name).unwrap();
        }
        let find = || Place::find(&base.join("open/file"), Last::Follow).unwrap();

        // The directory: the one that was checked is used.
        let place = find();
        std::fs::rename(base.join("open"), base.join("moved")).unwrap();
        symlink("secret", base.join("open")).unwrap();
        let content = std::io::read_to_string(place.open(OFlag::O_RDONLY).unwrap()).unwrap();
        assert_eq!(content, "open");
        place.remove(UnlinkatFlags::NoRemoveDir).unwrap();
        assert!(base.join("secret/file").exists() && !base.join("moved/file").exists());

        // The file: nothing is used.
        std::fs::remove_file(base.join("open")).unwrap();
        std::fs::rename(base.join("moved"), base.join("open")).unwrap();
        std::fs::write(base.join("open/file"), "open").unwrap();
        let secret = base.join("secret/file");
        let before = secret.metadata().unwrap();
        let place = find();
        std::fs::remove_file(base.join("open/file")).unwrap();
        symlink("../secret/file", base.join("open/file")).unwrap();
        for flags in [
            OFlag::O_RDONLY,
            OFlag::O_WRONLY | OFlag::O_TRUNC,
            OFlag::O_WRONLY | OFlag::O_CREAT,
        ] {
            assert!(place.open(flags).is_err(), "{flags:?}");
        }
        assert!(place.stat(Last::Follow).is_err());
        assert!(place.set_size(0).is_err());
        let _ = place.set_mode(0o777);
        let _ = place.set_times(TimeSpec::new(1, 0), TimeSpec::new(1, 0));
        let after = secret.metadata().unwrap();
        assert_eq!(after.permissions(), before.permissions());
        assert_eq!(after.modified().unwrap(), before.modified().unwrap());
        assert_eq!(std::fs::read_to_string(secret).unwrap(), "secret");
    }

    /// Two threads exchange a directory and a file with links that lead out of what
    /// is allowed, while two others use both. No request may reach the outside.
    #[test]
    fn a_race_with_links_leads_nowhere_else() {
        use std::os::unix::fs::MetadataExt as _;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        const ROUNDS: usize = 400;

        for has_root in [true, false] {
            let (_guard, base) = directory();
            for name in ["root/dir", "root/files", "outside"] {
                std::fs::create_dir_all(base.join(name)).unwrap();
            }
            for name in ["root/dir/file", "root/files/file"] {
                std::fs::write(base.join(name), "inside").unwrap();
            }
            let secret = base.join("outside/file");
            std::fs::write(&secret, "outside").unwrap();
            symlink("../outside", base.join("root/dir-link")).unwrap();
            symlink("../../outside/file", base.join("root/files/link")).unwrap();
            let state = |path: &Path| {
                let it = path.metadata().unwrap();
                (it.mode(), it.mtime(), it.ino(), it.len())
            };
            let before = state(&secret);

            let gate = match has_root {
                true => TransferGate::default(),
                false => {
                    let rule = serde_json::json!({
                        "enabled": true,
                        "rules": [{ "path_prefix": base.join("outside"), "action": "deny" }],
                    });
                    let policy = super::super::filter::FilterPolicy::from_config(
                        &serde_json::from_value(rule).unwrap(),
                    );
                    let log = Arc::new(super::super::filter::ServerLog);
                    TransferGate::new(Arc::new(policy.unwrap()), "user", log)
                }
            };
            let area = Area {
                root: has_root.then(|| base.join("root")),
                gate,
                audit: FileReporter::default(),
            };
            let is_over = AtomicBool::new(false);
            let (reached, failed) = (AtomicUsize::new(0), AtomicUsize::new(0));
            let exchange = |one: &str, other: &str, third: &str| {
                let [one, other, third] = [one, other, third].map(|name| base.join(name));
                while !is_over.load(Ordering::Relaxed) {
                    for (from, to) in [(&one, &third), (&other, &one), (&third, &other)] {
                        std::fs::rename(from, to).unwrap();
                    }
                }
            };
            let work = |name: &str| {
                let directory = base.join("root").join(name);
                let file = directory.join("file");
                let new = directory.join("new");
                let find =
                    |operation, path: &Path| area.find_allowed(operation, path, Last::Follow);
                let is_inside = |result: Result<String, Problem>| match result {
                    Ok(content) => {
                        assert!(content.is_empty() || content == "inside", "{content}");
                        reached.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        failed.fetch_add(1, Ordering::Relaxed);
                    }
                };
                let write = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_TRUNC;
                for _ in 0..ROUNDS {
                    is_inside(find(Operation::Download, &file).and_then(|place| {
                        Ok(std::io::read_to_string(place.open(OFlag::O_RDONLY)?)?)
                    }));
                    is_inside(find(Operation::Upload, &file).and_then(|place| {
                        use std::io::Write as _;
                        place.open(write)?.write_all(b"inside")?;
                        Ok(String::new())
                    }));
                    let _ = find(Operation::SetStat, &file).map(|place| {
                        let time = TimeSpec::new(1, 0);
                        let _ = (place.set_mode(0o640), place.set_times(time, time));
                        place.set_size(6)
                    });
                    let _ = find(Operation::Upload, &new).map(|place| place.open(write));
                    let _ = area.rename(&new, &directory.join("new-2"), true);
                    let _ = area
                        .find_allowed(Operation::Delete, &directory.join("new-2"), Last::Keep)
                        .map(|place| place.remove(UnlinkatFlags::NoRemoveDir));
                    let _ =
                        find(Operation::CreateDir, &new).map(|place| place.create_directory(0o777));
                    let _ = find(Operation::Delete, &new)
                        .map(|place| place.remove(UnlinkatFlags::RemoveDir));
                    let _ = find(Operation::Delete, &new)
                        .map(|place| place.remove(UnlinkatFlags::NoRemoveDir));
                }
            };
            std::thread::scope(|scope| {
                scope.spawn(|| exchange("root/dir", "root/dir-link", "root/third"));
                scope.spawn(|| exchange("root/files/file", "root/files/link", "root/fourth"));
                let workers = ["dir", "files"].map(|name| scope.spawn(move || work(name)));
                let results = workers.map(|worker| worker.join());
                is_over.store(true, Ordering::Relaxed);
                assert!(results.iter().all(Result::is_ok));
            });

            assert_eq!(state(&secret), before);
            assert_eq!(std::fs::read_to_string(&secret).unwrap(), "outside");
            let names = std::fs::read_dir(base.join("outside")).unwrap();
            assert_eq!(names.count(), 1, "something is new outside");
            let (reached, failed) = (reached.into_inner(), failed.into_inner());
            eprintln!("root: {has_root}, reached: {reached}, failed: {failed}");
            assert!(reached > 0 && failed > 0);
        }
    }

    /// A root as somebody writes it who does not look at the case.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_root_may_be_in_another_case() {
        let (_guard, base) = directory();
        std::fs::create_dir(base.join("data")).unwrap();
        std::fs::write(base.join("data/file"), "").unwrap();
        std::fs::write(base.join("other"), "").unwrap();
        let root = base.join("DATA");
        if !root.exists() {
            eprintln!("skipped: this file system has different names for each case");
            return;
        }
        let area = Area {
            root: Some(root.clone()),
            gate: TransferGate::default(),
            audit: FileReporter::default(),
        };
        let find = |path: PathBuf| area.find(Operation::Stat, &path, Last::Follow);
        for path in [root.clone(), root.join("file"), base.join("data")] {
            assert!(find(path.clone()).is_ok(), "{}", path.display());
        }
        assert!(find(base.join("other")).is_err());
    }

    /// The last part of a path has its name on the disk as well, and there is no
    /// way to a file by a number.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_directory_has_one_name() {
        let volume = Path::new("/System/Volumes/Data/Users");
        for last in [Last::Follow, Last::Keep] {
            let place = Place::find(volume, last).unwrap();
            assert_eq!(place.names.path(), Path::new("/Users"));
        }
        let (_guard, base) = directory();
        std::fs::create_dir(base.join("data")).unwrap();
        if base.join("DATA").exists() {
            let place = Place::find(&base.join("DATA"), Last::Follow).unwrap();
            let names = [base.join("DATA"), base.join("data")];
            assert!(place.names.all().eq(names));
        }
        let file = File::open("/etc/hosts").unwrap();
        let number = std::os::fd::AsRawFd::as_raw_fd(&file);
        for path in [
            format!("/dev/fd/{number}"),
            format!("/DEV/FD/{number}"),
            "/dev/stdin".into(),
            "/.vol/1/2".into(),
        ] {
            assert!(
                Place::find(Path::new(&path), Last::Follow).is_err(),
                "{path}"
            );
        }
    }

    /// Each thread has the memory of the whole program, also if it is not in the
    /// list of `/proc`.
    #[cfg(target_os = "linux")]
    #[test]
    fn no_thread_of_this_program_is_a_file() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let (end, wait) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            // SAFETY: it has no conditions.
            sender.send(unsafe { libc::gettid() }).unwrap();
            wait.recv().unwrap_err();
        });
        let find = |path: String| Place::find(Path::new(&path), Last::Follow);
        let number = receiver.recv().unwrap();
        for name in [number.to_string(), "self".into(), "thread-self".into()] {
            for file in ["", "/status"] {
                let error = find(format!("/proc/{name}{file}")).err();
                let error = error.and_then(|error| error.raw_os_error());
                assert_eq!(error, Some(libc::EACCES), "{name}{file}");
            }
        }
        assert!(find("/proc/1/status".into()).is_ok());
        drop(end);
        thread.join().unwrap();
    }

    /// Following a path takes a descriptor for each directory in it, and links can
    /// make it much longer than its text.
    #[test]
    fn a_path_is_not_longer_than_the_system_allows() {
        let (_guard, base) = directory();
        let name = "d".repeat(200);
        let mut top = open_at(AT_FDCWD, base.as_os_str(), SEARCH | OFlag::O_DIRECTORY).unwrap();
        for _ in 0..=MAX_PATH / name.len() {
            mkdirat(&top, name.as_str(), Mode::S_IRWXU).unwrap();
            symlinkat(name.as_str(), &top, "next").unwrap();
            top = open_at(top.as_fd(), OsStr::new(&name), SEARCH | OFlag::O_DIRECTORY).unwrap();
        }
        let path = |count| {
            let names = std::iter::repeat_n("next", count);
            base.join(names.collect::<PathBuf>())
        };
        Place::find(&path(2), Last::Follow).unwrap();
        let error = Place::find(&path(MAX_PATH / name.len() + 1), Last::Follow);
        let error = error.err().map(|error| error.raw_os_error());
        assert_eq!(error, Some(Some(libc::ENAMETOOLONG)));
    }

    /// Each link on the way to a file gives it one more name.
    #[test]
    fn all_names_together_have_a_limit() {
        let (_guard, base) = directory();
        let mut long = base.clone();
        while long.as_os_str().len() < MAX_PATH - 300 {
            long.push("d".repeat(200));
        }
        std::fs::create_dir_all(&long).unwrap();
        for number in 1..MAX_LINKS {
            let link = long.join(format!("link-{number}"));
            symlink(format!("link-{}", number - 1), link).unwrap();
        }
        std::fs::write(long.join("link-0"), "").unwrap();
        let find = |number| {
            let place = Place::find(&long.join(format!("link-{number}")), Last::Follow);
            let count = place.map(|place| place.names.all().count());
            count.map_err(|error| error.raw_os_error())
        };
        assert_eq!(find(5), Ok(6));
        assert_eq!(find(MAX_LINKS - 1), Err(Some(libc::ENAMETOOLONG)));
    }

    /// Only the last directories on the way are open. The others are opened again,
    /// and never through a link.
    #[test]
    fn a_way_opens_its_directories_again() {
        let (_guard, base) = directory();
        std::fs::create_dir_all(base.join("a/b/c/d/e")).unwrap();
        let top = open_at(AT_FDCWD, base.as_os_str(), SEARCH | OFlag::O_DIRECTORY).unwrap();
        let mut way = Way::new(top, PathBuf::new(), SEARCH);
        let names = ["a", "b", "c", "d", "e"];
        for name in names {
            let next = open_at(
                way.directory().unwrap().as_fd(),
                OsStr::new(name),
                way.flags,
            );
            let path = way.path().join(name);
            way.enter(name.into(), next.unwrap(), path);
        }
        let open = |way: &Way| {
            let steps = way.steps.iter().filter(|step| step.open.is_some());
            steps.map(|step| step.name.clone()).collect::<Vec<_>>()
        };
        assert_eq!(open(&way), ["d", "e"]);
        way.steps.truncate(3);
        assert_eq!(open(&way), [""; 0]);
        let number = |directory: Arc<OwnedFd>| nix::sys::stat::fstat(&directory).unwrap().st_ino;
        let expected = nix::sys::stat::stat(&base.join("a/b/c")).unwrap().st_ino;
        assert_eq!(number(way.directory().unwrap()), expected);
        assert_eq!(open(&way), ["b", "c"]);

        way.steps.truncate(1);
        std::fs::rename(base.join("a"), base.join("moved")).unwrap();
        symlink("moved", base.join("a")).unwrap();
        assert!(way.directory().is_err());
    }

    /// Opening a named pipe waits for its other end, unless it is told not to.
    #[test]
    fn nothing_waits_for_the_other_end_of_a_pipe() {
        let (_guard, base) = directory();
        let pipe = base.join("pipe");
        nix::unistd::mkfifo(&pipe, Mode::S_IRWXU).unwrap();
        for is_followed in [false, true] {
            let find = move |path: &Path| match is_followed {
                true => Place::find(path, Last::Follow).unwrap(),
                false => Place::unchecked(path.to_path_buf()),
            };
            type Work = fn(Place) -> io::Result<()>;
            let works: [(&str, Work); 3] = [
                ("read", |place| place.open(OFlag::O_RDONLY).map(drop)),
                ("write", |place| place.open(OFlag::O_WRONLY).map(drop)),
                ("size", |place| place.set_size(1)),
            ];
            for (name, work) in works {
                let (sender, receiver) = std::sync::mpsc::channel();
                let pipe = pipe.clone();
                // It is left behind if it waits.
                std::thread::spawn(move || sender.send(work(find(&pipe))));
                let result = receiver.recv_timeout(Duration::from_secs(20));
                let result = result.unwrap_or_else(|_| panic!("{name}: it waits"));
                assert_eq!(result.is_ok(), name == "read", "{name}: {result:?}");
            }
        }
    }

    /// A directory without the right to read it, and a file without any.
    #[test]
    fn no_right_to_read_is_needed() {
        use std::os::unix::fs::PermissionsExt as _;
        let (_guard, base) = directory();
        let set = |name: &str, mode| {
            let permissions = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(base.join(name), permissions).unwrap();
        };
        std::fs::create_dir(base.join("closed")).unwrap();
        std::fs::write(base.join("closed/file"), "x").unwrap();
        set("closed/file", 0);
        set("closed", 0o300);
        let place = Place::find(&base.join("closed/file"), Last::Follow).unwrap();
        let times = [1, 2].map(|seconds| TimeSpec::new(seconds, 0));
        place.set_times(times[0], times[1]).unwrap();
        place.set_mode(0o600).unwrap();
        assert_eq!(place.stat(Last::Follow).unwrap().st_mtime, 2);
        let content = std::io::read_to_string(place.open(OFlag::O_RDONLY).unwrap()).unwrap();
        assert_eq!(content, "x");
        set("closed", 0o700);
    }

    /// Paths and links at random, compared with what the system does with them:
    /// the same file, or an error of the same kind. With a root, nothing outside
    /// is found, and everything that needs no way through the outside is.
    /// `BSSH_TEST_TREES` is the number of trees for a longer run.
    #[test]
    fn random_paths_lead_where_the_system_leads() {
        use rand::RngExt as _;
        use std::os::unix::fs::MetadataExt as _;
        const NAMES: [&str; 4] = ["a", "b", "c", "d"];

        fn below(directory: &Path, found: &mut Vec<u64>) {
            found.push(directory.symlink_metadata().unwrap().ino());
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                match path.symlink_metadata().unwrap().is_dir() {
                    true => below(&path, found),
                    false => found.push(path.symlink_metadata().unwrap().ino()),
                }
            }
        }

        let trees = std::env::var("BSSH_TEST_TREES").ok();
        let trees = trees.map_or(20, |trees| trees.parse().unwrap());
        let mut random = rand::rng();
        let (mut found, mut refused, mut other) = (0, 0, 0);
        for _ in 0..trees {
            let (_guard, base) = directory();
            let root = base.join("root");
            std::fs::create_dir(&root).unwrap();
            let mut directories = vec![base.clone(), root.clone()];
            let path = |random: &mut rand::rngs::ThreadRng, special: bool| {
                let mut path = String::new();
                for _ in 0..random.random_range(1..6) {
                    path += match random.random_range(0..12) {
                        0..3 if special => "../",
                        3 if special => "./",
                        4 => "root/",
                        _ => "",
                    };
                    path += NAMES[random.random_range(0..NAMES.len())];
                    path += "/";
                }
                if !special || random.random_range(0..8) > 0 {
                    path.pop();
                }
                path
            };
            for _ in 0..random.random_range(5..40) {
                let parent = &directories[random.random_range(0..directories.len())];
                let new = parent.join(NAMES[random.random_range(0..NAMES.len())]);
                // Some of them exist already.
                match random.random_range(0..10) {
                    0..4 => {
                        if std::fs::create_dir(&new).is_ok() {
                            directories.push(new);
                        }
                    }
                    4 => drop(File::create_new(&new)),
                    kind => {
                        let target = PathBuf::from(path(&mut random, true));
                        let target = match kind {
                            9 => base.join(target),
                            _ => target,
                        };
                        let _ = symlink(target, &new);
                    }
                }
            }
            let mut inside = Vec::new();
            below(&root, &mut inside);
            let inside: std::collections::HashSet<_> = inside.into_iter().collect();
            let area = Area {
                root: Some(root.clone()),
                gate: TransferGate::default(),
                audit: FileReporter::default(),
            };
            for _ in 0..200 {
                let top = [&base, &root][random.random_range(0..2)];
                let path = top.join(path(&mut random, false));
                for last in [Last::Follow, Last::Keep] {
                    let system = match last {
                        Last::Follow => path.metadata(),
                        Last::Keep => path.symlink_metadata(),
                    };
                    let what = || format!("{last:?} {} in {}", path.display(), base.display());
                    let place = Place::find(&path, last);
                    let here = place.as_ref().map(|place| place.stat(last));
                    match (&system, here) {
                        (Ok(system), Ok(Ok(here))) => assert_eq!(here.st_ino, system.ino()),
                        (Err(system), Ok(Err(here))) => {
                            assert_eq!(here.kind(), system.kind(), "{}", what());
                            // A new file would be there.
                            let real = real_place(&path);
                            if let (Last::Follow, Ok(real)) = (last, real) {
                                assert_eq!(place.unwrap().names.path(), real, "{}", what());
                            }
                        }
                        (Err(system), Err(here)) => {
                            assert_eq!(here.kind(), system.kind(), "{}", what());
                        }
                        (system, here) => panic!("{}: {system:?} {here:?}", what()),
                    }
                    let checked = area.find(Operation::Stat, &path, last);
                    let checked = checked.map(|place| place.stat(last));
                    #[cfg(target_os = "linux")]
                    if let Some(ino) = beneath(&root, &path, last) {
                        let here = checked.as_ref().unwrap().as_ref().unwrap();
                        assert_eq!(here.st_ino, ino, "{}", what());
                    }
                    match checked {
                        Ok(Ok(here)) => {
                            assert!(inside.contains(&here.st_ino), "{}", what());
                            assert_eq!(here.st_ino, system.unwrap().ino(), "{}", what());
                            found += 1;
                        }
                        Err(Problem::System(error))
                            if error.kind() == io::ErrorKind::PermissionDenied =>
                        {
                            if let Ok(system) = system {
                                assert!(!inside.contains(&system.ino()), "{}", what());
                            }
                            refused += 1;
                        }
                        _ => {
                            assert!(system.is_err(), "{}", what());
                            other += 1;
                        }
                    }
                }
            }
        }
        eprintln!("inside: {found}, refused: {refused}, other errors: {other}");
        assert!(found > 0 && refused > 0 && other > 0);
    }

    /// The place that `path` leads to, found by the system as far as it exists.
    fn real_place(path: &Path) -> io::Result<PathBuf> {
        fn follow(path: &Path, links: &mut usize) -> io::Result<PathBuf> {
            match std::fs::canonicalize(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                result => return result,
            }
            // `None` for a path that ends with `..`, which needs an existing parent.
            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                return Err(io::ErrorKind::NotFound.into());
            };
            let parent = follow(parent, links)?;
            let place = parent.join(name);
            match std::fs::read_link(&place) {
                Ok(target) => {
                    *links += 1;
                    if *links > MAX_LINKS {
                        return Err(io::Error::other("too many symbolic links"));
                    }
                    follow(&parent.join(target), links)
                }
                Err(_) => Ok(place),
            }
        }
        follow(path, &mut 0)
    }

    /// Links to places that do not exist, each with a long way behind it. The
    /// system stops at the first one.
    #[test]
    fn links_cannot_make_a_path_long_without_an_end() {
        let (_guard, base) = directory();
        let way = PathBuf::from_iter(std::iter::repeat_n("a", MAX_PATH / 2 - 100));
        for number in 0..MAX_LINKS - 1 {
            let target = Path::new(&format!("link-{}", number + 1)).join(&way);
            symlink(target, base.join(format!("link-{number}"))).unwrap();
        }
        let start = base.join("link-0");
        for path in [start.clone(), start.join("a")] {
            // The stack of the threads that do this in the server.
            let work = std::thread::Builder::new().stack_size(2 << 20);
            let find = move || real_path(&path).map_err(|error| error.raw_os_error());
            let result = work.spawn(find).unwrap().join().unwrap();
            assert_eq!(result, Err(Some(libc::ENAMETOOLONG)));
        }
    }

    /// What Linux finds if it may not leave `root` on the way.
    #[cfg(target_os = "linux")]
    fn beneath(root: &Path, path: &Path, last: Last) -> Option<u64> {
        use nix::fcntl::{OpenHow, ResolveFlag, openat2};
        let path = path.strip_prefix(root).ok()?;
        let path = match path.as_os_str().is_empty() {
            true => Path::new("."),
            false => path,
        };
        let mut flags = OFlag::O_PATH | OFlag::O_CLOEXEC;
        if last == Last::Keep {
            flags |= OFlag::O_NOFOLLOW;
        }
        let how = OpenHow::new()
            .flags(flags)
            .resolve(ResolveFlag::RESOLVE_BENEATH);
        let root = File::open(root).unwrap();
        // Old versions of Linux and some containers do not have this call.
        let file = openat2(&root, path, how).ok()?;
        Some(nix::sys::stat::fstat(&file).unwrap().st_ino)
    }
}
