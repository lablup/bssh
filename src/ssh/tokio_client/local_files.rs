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

//! Local files and directories that a download creates.
//!
//! As with `scp` and `sftp` of OpenSSH without `-p`, a new one has the access mode
//! of its source, less what the umask takes away, from its start. One that exists
//! keeps its mode.
//!
//! Links are not followed. Others may be able to write to the directory of a
//! download, as to `/tmp`, and must not decide where the data goes.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use nix::errno::Errno;
use nix::fcntl::{AT_FDCWD, AtFlags, OFlag, openat};
use nix::sys::stat::{Mode, SFlag, fchmod, fstatat, mkdirat};

use super::Error;

/// Say that an error is about `path`.
pub(super) fn at_path<E: Into<Error>>(path: impl ToString) -> impl FnOnce(E) -> Error {
    move |error| Error::AtPath {
        path: path.to_string(),
        source: Box::new(error.into()),
    }
}

/// The files and directories that a download has made, by the number that the
/// file system gave them, with their remote paths. It finds two remote names that
/// are one local name, whatever the rules of the file system are.
///
/// Each has the number of the step that made it, which may run twice.
#[derive(Default)]
pub(crate) struct Created(HashMap<(u64, u64), (String, usize)>);

impl Created {
    /// Fail if the open file or directory exists because of another step.
    fn check_and_add(
        &mut self,
        found: &Found,
        remote_path: &str,
        step: usize,
    ) -> Result<(), Error> {
        let id = (found.metadata.dev(), found.metadata.ino());
        match self.0.get(&id) {
            // A new one can have the number of one that somebody has removed.
            Some((first, first_step)) if !found.is_new && *first_step != step => {
                Err(Error::SameLocalName {
                    first: first.clone(),
                    second: remote_path.to_string(),
                })
            }
            _ => {
                self.0.insert(id, (remote_path.to_string(), step));
                Ok(())
            }
        }
    }
}

/// What a step has found at the path of a file or directory.
struct Found {
    metadata: Metadata,
    /// Whether the step has made it.
    is_new: bool,
}

/// Open the local file `path` for the content of the remote file `remote_path` with
/// the mode `source_mode`, if the server tells it.
pub(super) fn create_file(
    path: &Path,
    source_mode: Option<u32>,
    created: &Mutex<Created>,
    remote_path: &str,
    step: usize,
) -> Result<File, Error> {
    let (file, found) = open_file(AT_FDCWD, path.as_os_str(), path, source_mode)?;
    // Before the content of another remote file is gone.
    created
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .check_and_add(&found, remote_path, step)?;
    empty(file, &found, path)
}

/// Remove the content of `file`.
fn empty(file: File, found: &Found, shown: &Path) -> Result<File, Error> {
    // Most files are new.
    if found.metadata.len() > 0 {
        file.set_len(0).map_err(at_path(shown.display()))?;
    }
    Ok(file)
}

/// A directory on its way from a server to the local file system. All of this blocks.
///
/// If it is dropped, for example at a time limit, its directories get their modes too.
pub(super) struct LocalTree {
    path: PathBuf,
    root: File,
    created: Created,
    /// The directory of [`Self::enter`], with its path below the root.
    current: (File, PathBuf),
    /// The modes that directories below the root get at the end.
    final_modes: Vec<(PathBuf, u32)>,
}

impl LocalTree {
    /// Create `path` for the directory `remote_path`. Only directories above `path`
    /// may be links.
    pub(super) fn new(
        path: &Path,
        source_mode: Option<u32>,
        remote_path: &str,
    ) -> Result<Self, Error> {
        // A slash at the end would follow a link.
        let mut path: PathBuf = path.components().collect();
        if path.as_os_str().is_empty() {
            path.push(".");
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(at_path(parent.display()))?;
        }
        let mut created = Created::default();
        let (root, found, final_mode) =
            make_directory(AT_FDCWD, path.as_os_str(), &path, source_mode)?;
        created.check_and_add(&found, remote_path, 0)?;
        let current = root.try_clone()?;
        Ok(Self {
            path,
            root,
            created,
            current: (current, PathBuf::new()),
            final_modes: final_mode
                .map(|mode| (PathBuf::new(), mode))
                .into_iter()
                .collect(),
        })
    }

    /// Go to the directory `relative` of [`Self::create_directory`].
    pub(super) fn enter(&mut self, relative: &Path) -> Result<(), Error> {
        self.current = (self.open(relative)?, relative.to_path_buf());
        Ok(())
    }

    /// Open a directory below the root. Any part of its path may have been replaced
    /// since it was made.
    fn open(&self, relative: &Path) -> Result<File, Error> {
        let mut directory = self.root.try_clone()?;
        let mut shown = self.path.clone();
        for name in relative {
            shown.push(name);
            directory = open_directory(directory.as_fd(), name, &shown)?;
        }
        Ok(directory)
    }

    /// Create a directory in the current one, and return its path below the root.
    /// `step` is a number above 0 that no other entry of the tree has.
    pub(super) fn create_directory(
        &mut self,
        name: &OsStr,
        source_mode: Option<u32>,
        remote_path: &str,
        step: usize,
    ) -> Result<PathBuf, Error> {
        let (parent, relative) = &self.current;
        let relative = relative.join(name);
        let shown = self.path.join(&relative);
        let (_, found, final_mode) = make_directory(parent.as_fd(), name, &shown, source_mode)?;
        self.created.check_and_add(&found, remote_path, step)?;
        self.final_modes
            .extend(final_mode.map(|mode| (relative.clone(), mode)));
        Ok(relative)
    }

    /// [`create_file`] in the current directory. This can be repeated with the
    /// same `step`.
    pub(super) fn create_file(
        &mut self,
        name: &OsStr,
        source_mode: Option<u32>,
        remote_path: &str,
        step: usize,
    ) -> Result<File, Error> {
        let (parent, relative) = &self.current;
        let shown = self.path.join(relative).join(name);
        let (file, found) = open_file(parent.as_fd(), name, &shown, source_mode)?;
        // Before the content of another remote file is gone.
        self.created.check_and_add(&found, remote_path, step)?;
        empty(file, &found, &shown)
    }

    /// Take away the access that directories had only until all is in them.
    pub(super) fn set_final_modes(&mut self) -> Result<(), Error> {
        let mut result = Ok(());
        // The inner ones first, as the others may not let them be reached afterwards.
        while let Some((relative, mode)) = self.final_modes.pop() {
            let set = self.open(&relative).and_then(|directory| {
                fchmod(directory, mode_of(mode))
                    .map_err(io::Error::from)
                    .map_err(at_path(self.path.join(&relative).display()))
            });
            result = result.and(set);
        }
        result
    }
}

impl Drop for LocalTree {
    fn drop(&mut self) {
        let _ = self.set_final_modes();
    }
}

fn mode_of(mode: u32) -> Mode {
    // The type is that of the system.
    Mode::from_bits_truncate(mode as nix::libc::mode_t)
}

/// `openat` with the messages of a download.
fn open(
    directory: BorrowedFd<'_>,
    name: &OsStr,
    shown: &Path,
    flags: OFlag,
    mode: u32,
) -> Result<File, Error> {
    // Other programs could not use a longer path.
    let opened = if shown.as_os_str().len() >= nix::libc::PATH_MAX as usize {
        Err(Errno::ENAMETOOLONG)
    } else {
        let flags = flags | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        openat(directory, name, flags, mode_of(mode))
    };
    opened.map(File::from).map_err(|error| {
        let found = fstatat(directory, name, AtFlags::AT_SYMLINK_NOFOLLOW);
        let kind = found.map(|status| SFlag::from_bits_truncate(status.st_mode) & SFlag::S_IFMT);
        match kind {
            Ok(SFlag::S_IFLNK) => Error::LocalLink(shown.display().to_string()),
            // A pipe without a reader, or a socket.
            Ok(SFlag::S_IFIFO | SFlag::S_IFSOCK) => {
                Error::NotRegularFile(shown.display().to_string())
            }
            _ => at_path(shown.display())(io::Error::from(error)),
        }
    })
}

/// Open a file with its content, which only a regular file may have.
fn open_file(
    directory: BorrowedFd<'_>,
    name: &OsStr,
    shown: &Path,
    source_mode: Option<u32>,
) -> Result<(File, Found), Error> {
    // The owner can write to it, or the next download would fail.
    let mode = source_mode.map_or(0o666, |mode| mode & 0o777) | 0o200;
    // Without waiting for the reader of a pipe.
    let flags = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_NONBLOCK;
    let new = open(directory, name, shown, flags | OFlag::O_EXCL, mode);
    let is_new = new.is_ok();
    // Also if there is no new one because of an error, which comes again.
    let file = new.or_else(|_| open(directory, name, shown, flags, mode))?;
    let metadata = file.metadata().map_err(at_path(shown.display()))?;
    if !metadata.is_file() {
        return Err(Error::NotRegularFile(shown.display().to_string()));
    }
    Ok((file, Found { metadata, is_new }))
}

fn open_directory(directory: BorrowedFd<'_>, name: &OsStr, shown: &Path) -> Result<File, Error> {
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY;
    open(directory, name, shown, flags, 0)
}

/// Create the directory `name` if it does not exist, and open it. The owner has all
/// access to a new one until the transfer ends. If its source does not allow that,
/// the last value is the mode for the end.
fn make_directory(
    parent: BorrowedFd<'_>,
    name: &OsStr,
    shown: &Path,
    source_mode: Option<u32>,
) -> Result<(File, Found, Option<u32>), Error> {
    let mode = source_mode.map_or(0o777, |mode| mode & 0o777);
    let is_new = match mkdirat(parent, name, mode_of(mode | 0o700)) {
        Ok(()) => true,
        // Also for `.` and `/`.
        Err(Errno::EEXIST | Errno::EISDIR) => false,
        Err(error) => return Err(at_path(shown.display())(io::Error::from(error))),
    };
    let directory = open_directory(parent, name, shown)?;
    let metadata = directory.metadata().map_err(at_path(shown.display()))?;
    let missing = 0o700 & !mode;
    // The umask has been applied already.
    let final_mode =
        (is_new && missing != 0).then(|| metadata.permissions().mode() & 0o7777 & !missing);
    Ok((directory, Found { metadata, is_new }, final_mode))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The directories of a tree can be replaced while a server is slow.
    #[test]
    fn a_directory_that_becomes_a_link_is_not_followed() {
        let work = tempfile::tempdir().unwrap();
        let other = work.path().join("other");
        std::fs::create_dir_all(other.join("inner")).unwrap();
        let path = work.path().join("tree");
        let mut tree = LocalTree::new(&path, Some(0o755), "/tree").unwrap();
        let sub = OsStr::new("sub");
        let sub = tree
            .create_directory(sub, Some(0o555), "/tree/sub", 1)
            .unwrap();
        tree.enter(&sub).unwrap();
        let inner = OsStr::new("inner");
        let inner = tree.create_directory(inner, None, "/tree/sub/inner", 2);
        let inner = inner.unwrap();

        std::fs::rename(path.join("sub"), path.join("moved")).unwrap();
        std::os::unix::fs::symlink(&other, path.join("sub")).unwrap();
        for relative in [&sub, &inner] {
            let error = tree.enter(relative).unwrap_err().to_string();
            assert!(error.contains("tree/sub is a link"), "{error}");
        }
        assert!(tree.set_final_modes().is_err());
        let mode = std::fs::metadata(&other).unwrap().permissions().mode();
        assert_ne!(mode & 0o777, 0o555);

        // What was opened before stays the directory of the tree.
        let file = OsStr::new("file");
        tree.create_file(file, None, "/tree/sub/file", 3).unwrap();
        assert!(path.join("moved/file").exists());
        assert!(!other.join("file").exists());
    }

    #[test]
    fn an_end_before_all_files_are_there_leaves_no_directory_open() {
        let work = tempfile::tempdir().unwrap();
        let path = work.path().join("tree");
        let mut tree = LocalTree::new(&path, Some(0o500), "/tree").unwrap();
        let name = OsStr::new("sub");
        tree.create_directory(name, Some(0o400), "/tree/sub", 1)
            .unwrap();
        let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&path), mode(&path.join("sub"))), (0o700, 0o700));
        drop(tree);
        assert_eq!((mode(&path), mode(&path.join("sub"))), (0o500, 0o400));
        let mode = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(&path, mode).unwrap();
    }

    /// Somebody may take the files away while the rest is on its way, and the file
    /// system may give their numbers to new ones.
    #[test]
    fn a_new_file_is_not_mistaken_for_one_that_is_gone() {
        let work = tempfile::tempdir().unwrap();
        let path = work.path().join("tree");
        let mut tree = LocalTree::new(&path, None, "/tree").unwrap();
        let single = Mutex::default();
        for step in 1..200 {
            let (name, remote) = (format!("{step}"), format!("/tree/{step}"));
            let is_directory = step % 3 == 0;
            if is_directory {
                let made = tree.create_directory(name.as_ref(), None, &remote, step);
                made.unwrap();
                std::fs::remove_dir(path.join(&name)).unwrap();
                continue;
            }
            let file = if step % 3 == 1 {
                tree.create_file(name.as_ref(), None, &remote, step)
            } else {
                create_file(&path.join(&name), None, &single, &remote, step)
            };
            drop(file.unwrap());
            std::fs::remove_file(path.join(&name)).unwrap();
        }
    }

    #[test]
    fn two_names_for_one_file_are_noticed_before_it_is_changed() {
        let work = tempfile::tempdir().unwrap();
        let path = work.path().join("tree");
        let mut tree = LocalTree::new(&path, None, "/tree").unwrap();
        let mut create = |name: &str, remote: &str, step| {
            let file = tree.create_file(name.as_ref(), None, remote, step);
            file.map(|_| ())
        };
        create("first", "/tree/first", 1).unwrap();
        std::fs::write(path.join("first"), "part").unwrap();
        // Again after the connection was lost.
        create("first", "/tree/first", 1).unwrap();
        std::fs::write(path.join("first"), "text").unwrap();
        // One file with two names, as `a` and `A` are on some file systems.
        std::fs::hard_link(path.join("first"), path.join("second")).unwrap();
        let error = create("second", "/tree/second", 2).unwrap_err().to_string();
        assert!(error.contains("/tree/first and /tree/second"), "{error}");
        assert_eq!(std::fs::read_to_string(path.join("first")).unwrap(), "text");
    }
}
