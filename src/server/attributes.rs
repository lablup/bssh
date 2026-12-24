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

//! Changing the attributes of files, for SFTP and SCP.

use std::io;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use nix::fcntl::AT_FDCWD;
use nix::sys::stat::{FchmodatFlags, Mode, UtimensatFlags, fchmod, fchmodat, futimens, utimensat};
use nix::sys::time::TimeSpec;
use nix::unistd::{Gid, Uid, chown, fchown, ftruncate, truncate};

/// What to change.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Changes {
    /// The length in bytes.
    pub size: Option<u64>,
    /// The permission bits. Others, such as the type of the file, are ignored.
    pub mode: Option<u32>,
    pub accessed: Option<TimeSpec>,
    pub modified: Option<TimeSpec>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

/// The file whose attributes change.
pub(super) enum Target {
    /// The place that this reaches, also through a link.
    Path(PathBuf),
    /// An open file, which may have another name by now.
    File(std::fs::File),
}

/// All permission bits, as `chmod` takes them.
const MODE_BITS: u32 = 0o7777;

fn offset(size: u64) -> io::Result<i64> {
    i64::try_from(size).map_err(|_| io::Error::from_raw_os_error(nix::libc::EFBIG))
}

fn mode(bits: u32) -> Mode {
    // `mode_t` is `u16` on macOS.
    Mode::from_bits_truncate((bits & MODE_BITS) as nix::libc::mode_t)
}

/// Set times of `path`, or of the place that it links to.
pub(super) fn set_times(path: &Path, accessed: TimeSpec, modified: TimeSpec) -> io::Result<()> {
    let flags = UtimensatFlags::FollowSymlink;
    Ok(utimensat(AT_FDCWD, path, &accessed, &modified, flags)?)
}

impl Changes {
    /// Make all changes, in the order of OpenSSH. Each is tried, also after
    /// another one has failed. This blocks.
    ///
    /// # Errors
    ///
    /// The first change that failed.
    pub fn apply(&self, target: &Target) -> io::Result<()> {
        let mut results = Vec::new();
        if let Some(size) = self.size {
            results.push(offset(size).and_then(|size| match target {
                Target::Path(path) => Ok(truncate(path, size)?),
                Target::File(file) => Ok(ftruncate(file, size)?),
            }));
        }
        if let Some(bits) = self.mode {
            let mode = mode(bits);
            results.push(
                match target {
                    Target::Path(path) => {
                        fchmodat(AT_FDCWD, path, mode, FchmodatFlags::FollowSymlink)
                    }
                    Target::File(file) => fchmod(file.as_fd(), mode),
                }
                .map_err(io::Error::from),
            );
        }
        if self.accessed.is_some() || self.modified.is_some() {
            let accessed = self.accessed.unwrap_or(TimeSpec::UTIME_OMIT);
            let modified = self.modified.unwrap_or(TimeSpec::UTIME_OMIT);
            results.push(match target {
                Target::Path(path) => set_times(path, accessed, modified),
                Target::File(file) => {
                    futimens(file.as_fd(), &accessed, &modified).map_err(io::Error::from)
                }
            });
        }
        if self.uid.is_some() || self.gid.is_some() {
            let (uid, gid) = (self.uid.map(Uid::from_raw), self.gid.map(Gid::from_raw));
            results.push(
                match target {
                    Target::Path(path) => chown(path, uid, gid),
                    Target::File(file) => fchown(file.as_fd(), uid, gid),
                }
                .map_err(io::Error::from),
            );
        }
        results.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    #[test]
    fn each_change_takes_effect_by_path_and_by_file() {
        let directory = tempfile::tempdir().unwrap();
        for by_path in [true, false] {
            let path = directory.path().join(format!("file-{by_path}"));
            std::fs::write(&path, "0123456789").unwrap();
            let target = if by_path {
                Target::Path(path.clone())
            } else {
                Target::File(std::fs::File::options().write(true).open(&path).unwrap())
            };
            let changes = Changes {
                size: Some(4),
                mode: Some(0o100640),
                accessed: Some(TimeSpec::new(1_000_000_000, 0)),
                modified: Some(TimeSpec::new(1_100_000_000, 0)),
                ..Changes::default()
            };
            changes.apply(&target).unwrap();
            let metadata = std::fs::metadata(&path).unwrap();
            assert_eq!((metadata.len(), metadata.mode()), (4, 0o100640));
            assert_eq!(
                (metadata.atime(), metadata.mtime()),
                (1_000_000_000, 1_100_000_000)
            );
        }
    }

    /// The others are made nevertheless.
    #[test]
    fn a_change_that_fails_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("file");
        std::fs::write(&path, "0123456789").unwrap();
        let changes = Changes {
            size: Some(u64::MAX),
            mode: Some(0o600),
            ..Changes::default()
        };
        let error = changes.apply(&Target::Path(path.clone())).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(nix::libc::EFBIG));
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    }
}
