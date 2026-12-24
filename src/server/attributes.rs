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
use std::os::fd::BorrowedFd;

use nix::sys::stat::{fchmod, futimens};
use nix::sys::time::TimeSpec;
use nix::unistd::{Gid, Uid, fchown, ftruncate};

use super::place::{Place, mode_bits};

/// What to change.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Changes {
    /// The length in bytes.
    pub size: Option<u64>,
    /// The permission bits. Others, such as the type of the file, are ignored.
    pub mode: Option<u32>,
    /// When it was used and changed last.
    pub times: Option<(TimeSpec, TimeSpec)>,
    /// The numbers of the user and the group.
    pub owner: Option<(u32, u32)>,
}

/// The file whose attributes change.
pub(super) enum Changed<'a> {
    /// One that was found by its path.
    Place(&'a Place),
    /// An open file, which may have another name by now.
    File(BorrowedFd<'a>),
}

impl Changed<'_> {
    fn set_size(&self, size: u64) -> io::Result<()> {
        match self {
            Self::Place(place) => place.set_size(size),
            Self::File(file) => {
                let size = i64::try_from(size).map_err(|_| nix::errno::Errno::EFBIG)?;
                Ok(ftruncate(file, size)?)
            }
        }
    }

    fn set_mode(&self, mode: u32) -> io::Result<()> {
        match self {
            Self::Place(place) => place.set_mode(mode),
            Self::File(file) => Ok(fchmod(file, mode_bits(mode))?),
        }
    }

    fn set_times(&self, (accessed, modified): (TimeSpec, TimeSpec)) -> io::Result<()> {
        match self {
            Self::Place(place) => place.set_times(accessed, modified),
            Self::File(file) => Ok(futimens(file, &accessed, &modified)?),
        }
    }

    fn set_owner(&self, (user, group): (u32, u32)) -> io::Result<()> {
        let (user, group) = (Uid::from_raw(user), Gid::from_raw(group));
        match self {
            Self::Place(place) => place.set_owner(user, group),
            Self::File(file) => Ok(fchown(file, Some(user), Some(group))?),
        }
    }
}

impl Changes {
    /// Make all changes, in the order of the server of OpenSSH. Each is tried,
    /// also after another one has failed. This blocks.
    ///
    /// # Errors
    ///
    /// The last change that failed.
    pub fn apply(&self, file: &Changed<'_>) -> io::Result<()> {
        let results = [
            self.size.map(|size| file.set_size(size)),
            self.mode.map(|mode| file.set_mode(mode)),
            self.times.map(|times| file.set_times(times)),
            self.owner.map(|owner| file.set_owner(owner)),
        ];
        let error = results.into_iter().flatten().rfind(Result::is_err);
        error.unwrap_or(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::place::Last;
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::MetadataExt as _;

    #[test]
    fn each_change_takes_effect_by_path_and_by_file() {
        let directory = tempfile::tempdir().unwrap();
        for by_path in [true, false] {
            let path = directory.path().join(format!("file-{by_path}"));
            std::fs::write(&path, "0123456789").unwrap();
            let place = Place::find(&path, Last::Follow).unwrap();
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            let changed = match by_path {
                true => Changed::Place(&place),
                false => Changed::File(file.as_fd()),
            };
            let changes = Changes {
                size: Some(4),
                mode: Some(0o100640),
                times: Some((
                    TimeSpec::new(1_000_000_000, 0),
                    TimeSpec::new(1_100_000_000, 0),
                )),
                ..Changes::default()
            };
            changes.apply(&changed).unwrap();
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
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        let error = changes.apply(&Changed::File(file.as_fd())).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(nix::libc::EFBIG));
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    }

    /// Nobody can lead a change of the owner to another file with a link that
    /// comes after the check.
    #[test]
    fn the_owner_of_the_target_of_a_later_link_stays() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("file");
        std::fs::write(&path, "").unwrap();
        let place = Place::find(&path, Last::Follow).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        let changes = Changes {
            owner: Some((metadata.uid(), metadata.gid())),
            ..Changes::default()
        };
        changes.apply(&Changed::Place(&place)).unwrap();
        // The system would report the missing target if it followed the link.
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("missing", &path).unwrap();
        changes.apply(&Changed::Place(&place)).unwrap();
        assert!(std::fs::metadata(&path).is_err());
    }
}
