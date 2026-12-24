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
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nix::errno::Errno;
use nix::fcntl::{AT_FDCWD, AtFlags, OFlag, openat, readlinkat, renameat};
use nix::sys::stat::{
    FchmodatFlags, FileStat, Mode, SFlag, UtimensatFlags, fchmod, fchmodat, fstatat, mkdirat,
    utimensat,
};
use nix::sys::time::TimeSpec;
use nix::unistd::{UnlinkatFlags, symlinkat, unlinkat};

use super::filter::gate::{Names, Refused, Review};
use super::filter::path::normalize_path;
use super::filter::{Operation, TransferGate};

/// As many symbolic links as Linux follows in one path.
const MAX_LINKS: usize = 40;

/// The length that a path of the system cannot have, also after links.
#[allow(clippy::unnecessary_cast)]
const MAX_PATH: usize = libc::PATH_MAX as usize;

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

/// What to do with a symbolic link at the end of a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Last {
    /// Use its target.
    Follow,
    /// Use the link itself.
    Keep,
}

/// Why a client cannot use a file.
#[derive(Debug)]
pub(super) enum Problem {
    /// The filter refuses it.
    Refused,
    /// The system does, or the file is outside the root.
    System(io::Error),
}

impl From<Refused> for Problem {
    fn from(_: Refused) -> Self {
        Self::Refused
    }
}

impl From<io::Error> for Problem {
    fn from(error: io::Error) -> Self {
        Self::System(error)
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
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, message).into());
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
    pub(super) fn rename(&self, old: &Path, new: &Path) -> Result<(), Problem> {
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
            let entries = old.each_below(|path, stat| {
                let (old, new) = (old.names.join(path), new.names.join(path));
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
        old.rename_to(&new)?;
        Ok(())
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

/// Seconds since 1970, as clients send them.
fn time(seconds: u64) -> TimeSpec {
    // The limit is far in the future, and keeps the number positive.
    TimeSpec::from_duration(Duration::from_secs(seconds.min(1 << 40)))
}

/// Set the times of an open file.
pub(super) fn set_times(file: impl AsFd, accessed: u64, modified: u64) -> io::Result<()> {
    Ok(nix::sys::stat::futimens(
        file,
        &time(accessed),
        &time(modified),
    )?)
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

/// The parts of a path. `..` stays, because it depends on the links before.
fn parts(path: &Path) -> Vec<OsString> {
    let parts = path.components().rev().filter_map(|part| match part {
        Component::Normal(name) => Some(name.to_os_string()),
        Component::ParentDir => Some("..".into()),
        _ => None,
    });
    parts.collect()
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
/// `/.vol` of macOS, or as the open files of this server, as in `/dev/fd`. On
/// Linux the latter are links, which are followed as all others.
fn has_other_names(parent: &Path, name: &OsStr) -> bool {
    let names: &[&str] = match parent.to_str() {
        Some("/") if cfg!(target_os = "macos") => &[".vol", ".file", ".nofollow", ".resolve"],
        Some("/dev") if cfg!(not(any(target_os = "linux", target_os = "android"))) => &["fd"],
        _ => &[],
    };
    let name = name.to_string_lossy();
    names.iter().any(|other| name.eq_ignore_ascii_case(other))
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
        let mut directories = vec![(top, PathBuf::from("/"))];
        let mut links = 0;
        while let Some(name) = pending.pop() {
            if name == ".." {
                // The one above the top is the top.
                if directories.len() > 1 {
                    directories.pop();
                }
                continue;
            }
            let is_last = pending.is_empty();
            let Some((directory, parent)) = directories.last() else {
                return Err(Errno::ENOENT.into());
            };
            if has_other_names(parent, &name) {
                return Err(Errno::EACCES.into());
            }
            let here = parent.join(&name);
            // Each directory on the way takes a descriptor.
            if here.as_os_str().len() >= MAX_PATH {
                return Err(Errno::ENAMETOOLONG.into());
            }
            let mut is_missing = false;
            if !is_last {
                let flags = SEARCH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW;
                match open_at(directory.as_fd(), &name, flags) {
                    Ok(next) => {
                        let here = path_on_disk(&next, here)?;
                        directories.push((next, here));
                        continue;
                    }
                    Err(Errno::ENOENT) => is_missing = true,
                    // It may be a link.
                    Err(Errno::ELOOP | Errno::ENOTDIR | Errno::EMLINK) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            let target = match (is_missing, is_last && last == Last::Keep) {
                (false, false) => match readlinkat(directory, &*name) {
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
                // The name of the file through this link, not of the link.
                let rest = pending.iter().rev();
                let through = rest.fold(here, |path, name| path.join(name));
                names.push(normalize_path(&through));
                let target = Path::new(&target);
                if target.is_absolute() {
                    directories.truncate(1);
                }
                pending.extend(parts(target));
                continue;
            }
            if is_missing {
                // The rest is what a client would have to create.
                pending.reverse();
                if pending.iter().any(|name| name == "..") {
                    return Err(Errno::ENOENT.into());
                }
                let place = pending.iter().fold(here, |path, name| path.join(name));
                names.push(place);
                return Ok(Self {
                    directory: Directory::Missing,
                    name: pending.pop().unwrap_or(name),
                    names,
                });
            }
            names.push(here);
            let (directory, _) = directories.pop().ok_or(Errno::ENOENT)?;
            if let Some(path) = last_path_on_disk(&directory, &name)? {
                names.push(path);
            }
            return Ok(Self {
                directory: Directory::Open(Arc::new(directory)),
                name,
                names,
            });
        }
        // The path is `/`, or a link ended with `..`.
        let (directory, path) = directories.pop().ok_or(Errno::ENOENT)?;
        names.push(path);
        Ok(Self {
            directory: Directory::Open(Arc::new(directory)),
            name: ".".into(),
            names,
        })
    }

    /// An entry of this directory, which is open.
    pub(super) fn entry(&self, directory: &Arc<OwnedFd>, name: &OsStr) -> Self {
        Self {
            directory: Directory::Open(Arc::clone(directory)),
            name: name.to_os_string(),
            names: self.names.join(Path::new(name)),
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
        let (directory, name) = self.at()?;
        let file = match create_at(directory, name, flags | OFlag::O_NONBLOCK, mode) {
            // Another program has a lease on this file, which the system takes
            // back while we wait.
            Err(Errno::EWOULDBLOCK) if regular_size(&self.stat(Last::Follow)?).is_some() => {
                create_at(directory, name, flags, mode)
            }
            result => result,
        };
        Ok(file?.into())
    }

    pub(super) fn open_directory(&self) -> io::Result<Arc<OwnedFd>> {
        let directory = self.open(OFlag::O_RDONLY | OFlag::O_DIRECTORY)?;
        Ok(Arc::new(directory.into()))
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

    pub(super) fn set_times(&self, accessed: u64, modified: u64) -> io::Result<()> {
        let (directory, name) = self.at()?;
        let flags = match self.is_followed() {
            true => UtimensatFlags::NoFollowSymlink,
            false => UtimensatFlags::FollowSymlink,
        };
        let (accessed, modified) = (time(accessed), time(modified));
        Ok(utimensat(directory, name, &accessed, &modified, flags)?)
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
        let top = self.open_directory()?;
        let mut pending = vec![PathBuf::new()];
        while let Some(path) = pending.pop() {
            // Opened again from the top, so that a deep tree does not take all
            // descriptors.
            let mut directory = Arc::clone(&top);
            for name in &path {
                let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW;
                directory = Arc::new(open_at(directory.as_fd(), name, flags)?);
            }
            for (name, stat) in entries(&directory)? {
                let (path, stat) = (path.join(name), stat?);
                check(&path, &stat)?;
                if is_type(&stat, SFlag::S_IFDIR) {
                    pending.push(path);
                }
            }
        }
        Ok(())
    }
}

/// An entry of a directory, with what it is.
type Entry = (OsString, nix::Result<FileStat>);

/// What is in a directory, without `.` and `..`. An entry that was removed in the
/// meantime is left out.
pub(super) fn entries(directory: &OwnedFd) -> io::Result<Vec<Entry>> {
    let mut reader = nix::dir::Dir::from_fd(directory.try_clone()?)?;
    let mut entries = Vec::new();
    for entry in reader.iter() {
        let entry = entry?;
        let name = OsStr::from_bytes(entry.file_name().to_bytes());
        if name == "." || name == ".." {
            continue;
        }
        let stat = fstatat(directory, name, AtFlags::AT_SYMLINK_NOFOLLOW);
        if stat != Err(Errno::ENOENT) {
            entries.push((name.to_os_string(), stat));
        }
    }
    Ok(entries)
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
        ] {
            let place = Place::find(&base.join(path), last);
            let place = place.map(|place| place.names.path().to_path_buf()).ok();
            assert_eq!(place, expected.map(|path| base.join(path)), "{path}");
            if last == Last::Follow
                && let Ok(real) = std::fs::canonicalize(base.join(path))
            {
                assert_eq!(place, Some(real), "{path}");
            }
        }
        let place = Place::find(&base.join("twice/new/file"), Last::Follow).unwrap();
        let names = ["twice/new/file", "to-b/c/new/file", "a/b/c/new/file"];
        assert_eq!(place.names.all(), names.map(|name| base.join(name)));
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
        let _ = place.set_times(1, 1);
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
                        let _ = (place.set_mode(0o640), place.set_times(1, 1));
                        place.set_size(6)
                    });
                    let _ = find(Operation::Upload, &new).map(|place| place.open(write));
                    let _ = area.rename(&new, &directory.join("new-2"));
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
            assert_eq!(place.names.all(), [base.join("DATA"), base.join("data")]);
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
        place.set_times(1, 2).unwrap();
        place.set_mode(0o600).unwrap();
        assert_eq!(place.stat(Last::Follow).unwrap().st_mtime, 2);
        let content = std::io::read_to_string(place.open(OFlag::O_RDONLY).unwrap()).unwrap();
        assert_eq!(content, "x");
        set("closed", 0o700);
    }
}
