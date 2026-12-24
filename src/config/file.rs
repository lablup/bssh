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

//! Reading a configuration file, and whose file it is.

use anyhow::{Context, Result, anyhow, bail};
use std::fs::Metadata;
use std::io::ErrorKind;
use std::path::Path;
use tokio::fs;
use tokio::io::AsyncReadExt as _;

use crate::ssh::ssh_config::diagnostic::escape_path;

/// Far more than a configuration needs. Its text is parsed twice and kept in
/// memory.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

/// A configuration file that exists.
pub(super) struct ConfigFile {
    pub(super) text: Result<String>,
    /// Why somebody other than the user and root may have made or changed it, as
    /// in "it belongs to ...".
    pub(super) doubt: Option<String>,
}

impl ConfigFile {
    /// Read a file, or return `None` if it does not exist.
    ///
    /// A pipe, such as `<(command)`, is only read with `may_be_pipe`. In the
    /// current directory one could make every run there wait.
    pub(super) async fn read(path: &Path, may_be_pipe: bool) -> Option<Self> {
        let (text, metadata) = match open(path, may_be_pipe).await {
            // Of the opened file, which stays the same if the path changes.
            Ok(file) => match file.metadata().await {
                Ok(metadata) => (read_text(file, &metadata, may_be_pipe).await, Ok(metadata)),
                Err(error) => (Err(error.into()), fs::metadata(path).await),
            },
            Err(error) => match explain_failure(path, error).await {
                Some(error) => (Err(error), fs::metadata(path).await),
                None => return None,
            },
        };
        // The owner of a link chose the file, also one that belongs to the user.
        let link = fs::symlink_metadata(path).await;
        let doubt = metadata
            .ok()
            .and_then(|metadata| why_doubtful(&metadata))
            .or_else(|| why_doubtful(&link.ok()?));
        let failed = || format!("Failed to read configuration file {}", escape_path(path));
        Some(Self {
            text: text.with_context(failed),
            doubt,
        })
    }
}

async fn open(path: &Path, may_be_pipe: bool) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    // Opening a pipe waits for its writer otherwise.
    #[cfg(unix)]
    if !may_be_pipe {
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    #[cfg(not(unix))]
    let _ = may_be_pipe;
    options.open(path).await
}

async fn read_text(file: fs::File, metadata: &Metadata, may_be_pipe: bool) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;

        if !may_be_pipe && metadata.file_type().is_fifo() {
            bail!("it is a named pipe");
        }
    }
    #[cfg(not(unix))]
    let _ = (metadata, may_be_pipe);

    let mut text = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut text).await?;
    if text.len() as u64 > MAX_BYTES {
        bail!("it is larger than {} MiB", MAX_BYTES / (1024 * 1024));
    }
    String::from_utf8(text).map_err(|_| anyhow!("it is not valid UTF-8"))
}

/// Why a file cannot be opened, or `None` if it does not exist.
async fn explain_failure(path: &Path, error: std::io::Error) -> Option<anyhow::Error> {
    if error.kind() == ErrorKind::NotFound {
        // A link to a missing file gives the same error, but somebody made it.
        return match fs::symlink_metadata(path).await {
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => Some(error.into()),
            Ok(_) => Some(anyhow!("it is a symbolic link to a missing file")),
        };
    }
    // Service accounts can have `/dev/null` as their home, which has no files.
    #[cfg(unix)]
    if error.kind() == ErrorKind::NotADirectory
        && path
            .ancestors()
            .any(|parent| parent == Path::new("/dev/null"))
    {
        return None;
    }
    Some(error.into())
}

/// Why somebody other than the user and root may have made or changed a file.
fn why_doubtful(metadata: &Metadata) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        // SAFETY: getuid has no preconditions and always succeeds.
        let user = unsafe { libc::getuid() };
        let is_link = metadata.file_type().is_symlink();
        // The mode of links means nothing, and that of devices such as
        // `/dev/null` does not protect their content.
        let mode = metadata.is_file().then(|| metadata.mode() & 0o777);
        describe_doubt(user, metadata.uid(), is_link, mode)
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        None
    }
}

/// This is the check of ssh_config files, except that the group may write. With
/// the umask 002, which is common where every user has a group of their own, all
/// files are like that.
#[cfg(unix)]
fn describe_doubt(user: u32, owner: u32, is_link: bool, mode: Option<u32>) -> Option<String> {
    if owner != 0 && owner != user {
        let it = if is_link { "the link" } else { "it" };
        return Some(format!(
            "{it} belongs to the user with the ID {owner}, and bssh runs with the ID {user}"
        ));
    }
    mode.filter(|mode| mode & 0o002 != 0)
        .map(|mode| format!("everybody can change it (mode {mode:o})"))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::time::Duration;

    async fn read(path: &Path, may_be_pipe: bool) -> ConfigFile {
        let reading = ConfigFile::read(path, may_be_pipe);
        let file = tokio::time::timeout(Duration::from_secs(60), reading).await;
        file.expect("reading does not wait").expect("a file")
    }

    fn write(path: &Path, mode: u32) {
        std::fs::write(path, "clusters: {}\n").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn files_of_the_user_and_of_root_are_not_doubtful() {
        const USER: u32 = 1000;
        for (user, owner, mode, expected) in [
            (USER, USER, 0o644, ""),
            (USER, USER, 0o664, ""),
            (USER, 0, 0o644, ""),
            (USER, 0, 0o666, "everybody can change it (mode 666)"),
            (USER, 1001, 0o600, "it belongs to the user with the ID 1001"),
            // As with `sudo` in the directory of a user.
            (0, USER, 0o600, "it belongs to the user with the ID 1000"),
        ] {
            let doubt = describe_doubt(user, owner, false, Some(mode)).unwrap_or_default();
            assert_eq!(doubt.is_empty(), expected.is_empty(), "{doubt}");
            assert!(doubt.starts_with(expected), "{doubt}");
        }
        let link = describe_doubt(USER, 1001, true, None).unwrap();
        assert!(link.starts_with("the link belongs to"), "{link}");
        assert_eq!(describe_doubt(USER, USER, true, None), None);
    }

    #[tokio::test]
    async fn the_target_of_a_link_counts() {
        let directory = tempfile::tempdir().unwrap();
        let (file, link) = (directory.path().join("file"), directory.path().join("link"));
        symlink("file", &link).unwrap();
        for (mode, is_doubtful) in [(0o600, false), (0o664, false), (0o646, true)] {
            write(&file, mode);
            for path in [&file, &link] {
                let read = read(path, false).await;
                assert_eq!(read.text.unwrap(), "clusters: {}\n");
                assert_eq!(read.doubt.is_some(), is_doubtful, "{path:?} {mode:o}");
            }
        }
        symlink("/dev/null", directory.path().join("null")).unwrap();
        let null = read(&directory.path().join("null"), false).await;
        assert_eq!((null.text.unwrap().as_str(), null.doubt), ("", None));
    }

    /// Without a writer, opening it would wait forever.
    #[tokio::test]
    async fn a_named_pipe_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pipe");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let error = read(&path, false).await.text.unwrap_err();
        assert!(format!("{error:#}").contains("named pipe"), "{error:#}");
    }

    #[tokio::test]
    async fn the_size_is_limited() {
        let endless = Path::new("/dev/zero");
        for may_be_pipe in [false, true] {
            let error = read(endless, may_be_pipe).await.text.unwrap_err();
            assert!(format!("{error:#}").contains("16 MiB"), "{error:#}");
        }
    }
}
