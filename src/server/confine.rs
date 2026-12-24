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

//! Keeping SFTP and SCP inside a configured root directory.

use std::io;
use std::path::{Path, PathBuf};

/// As many symbolic links as Linux follows in one path.
const MAX_LINKS: usize = 40;

/// The place that opening `path` reaches, which need not exist. Unlike
/// [`std::fs::canonicalize`], this also follows a symbolic link to a place that
/// does not exist, because creating a file does the same.
pub(super) fn real_path(path: &Path) -> io::Result<PathBuf> {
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

/// The place that opening `path` reaches, or `None` if this is not inside
/// `root`. Without an existing `root` nothing can be reached there, and `path` is
/// returned as it is.
pub(super) fn resolve_inside(root: &Path, path: &Path) -> Option<PathBuf> {
    let Ok(root) = std::fs::canonicalize(root) else {
        return Some(path.to_path_buf());
    };
    let place = real_path(path).ok()?;
    place.starts_with(root).then_some(place)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn links_out_of_the_root_are_followed_also_to_missing_files() {
        let directory = tempfile::tempdir().unwrap();
        let base = directory.path();
        let root = base.join("root");
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::create_dir(base.join("other")).unwrap();
        std::fs::write(base.join("other/file"), "").unwrap();
        symlink(&root, base.join("link-to-root")).unwrap();
        symlink("dir/new", root.join("inside")).unwrap();
        symlink(base.join("other/file"), root.join("file")).unwrap();
        symlink(base.join("other/new"), root.join("new")).unwrap();
        symlink(".", root.join("here")).unwrap();
        symlink("here/../../other", root.join("other")).unwrap();
        symlink(root.join("other/new"), root.join("twice")).unwrap();
        symlink("loop", root.join("loop")).unwrap();

        let real_root = std::fs::canonicalize(&root).unwrap();
        for root in [&root, &base.join("link-to-root")] {
            let resolve = |path: &str| resolve_inside(root, &root.join(path));
            for (path, place) in [
                ("", ""),
                ("dir", "dir"),
                ("inside", "dir/new"),
                ("dir/a/b", "dir/a/b"),
                ("here/dir/new", "dir/new"),
            ] {
                assert_eq!(resolve(path), Some(real_root.join(place)), "{path}");
            }
            for path in ["file", "new", "other", "other/new", "twice", "loop"] {
                assert_eq!(resolve(path), None, "{path}");
            }
        }
    }
}
