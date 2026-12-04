// Copyright 2026 Lablup Inc. and Jeongkyu Shin
// SPDX-License-Identifier: Apache-2.0

//! Staged key files and the process-wide registry of named ones.

use super::noreplace;
use anyhow::{Context, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Named staged files that still exist under their temporary name.
static NAMED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Lock the registry of named staged files.
///
/// Holding the guard keeps interrupt cleanup from running in the middle of a
/// create or a move, and keeps new files from being staged after cleanup.
pub(super) fn registry() -> MutexGuard<'static, Vec<PathBuf>> {
    NAMED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Remove every registered staged file.
#[cfg(unix)]
pub(super) fn remove_all(registry: &mut Vec<PathBuf>) {
    for path in registry.drain(..) {
        let _ = fs::remove_file(path);
    }
}

/// A key file written in full and waiting to be moved into place.
#[derive(Debug)]
pub(super) enum Staged {
    /// A `.bssh-keygen-<hex>` file in the destination directory.
    Named(PathBuf),
    /// An `O_TMPFILE` inode in the destination directory, with no name yet.
    #[cfg(target_os = "linux")]
    Unnamed { file: File, dir: PathBuf },
}

impl Drop for Staged {
    // Irrefutable where only named staging exists.
    #[allow(irrefutable_let_patterns)]
    fn drop(&mut self) {
        if let Self::Named(path) = self {
            let mut registry = registry();
            let _ = fs::remove_file(&*path);
            registry.retain(|entry| entry != path);
        }
    }
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn options(mode: u32) -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    options
}

/// Create and register a new named file in `dir`.
fn create_named(dir: &Path, mode: u32) -> io::Result<(File, Staged)> {
    let mut registry = registry();
    let path = dir.join(format!(".bssh-keygen-{:032x}", rand::random::<u128>()));
    let file = options(mode).create_new(true).open(&path)?;
    registry.push(path.clone());
    Ok((file, Staged::Named(path)))
}

/// Stage `content` for `path` in a named file (the portable fallback).
pub(super) fn stage_named(path: &Path, content: &[u8], public: bool) -> Result<Staged> {
    let (mut file, staged) = create_named(parent_dir(path), mode(public))
        .with_context(|| format!("Cannot create temporary key file for {}", path.display()))?;
    write_content(&mut file, content, public)?;
    Ok(staged)
}

/// Stage `content` for `path`: unnamed where the platform allows it,
/// otherwise in a registered named file.
pub(super) fn stage(path: &Path, content: &[u8], public: bool) -> Result<Staged> {
    #[cfg(target_os = "linux")]
    if let Some(mut file) = unnamed::open(parent_dir(path), mode(public)) {
        write_content(&mut file, content, public)?;
        let dir = parent_dir(path).to_path_buf();
        return Ok(Staged::Unnamed { file, dir });
    }
    stage_named(path, content, public)
}

fn mode(public: bool) -> u32 {
    if public { 0o644 } else { 0o600 }
}

fn write_content(file: &mut File, content: &[u8], public: bool) -> Result<()> {
    file.write_all(content)?;
    if public {
        file.write_all(b"\n")?;
    }
    file.sync_all()?;
    Ok(())
}

impl Staged {
    /// Move the staged file to `dest`, replacing it only with `overwrite`.
    pub(super) fn publish(&self, dest: &Path, overwrite: bool) -> io::Result<()> {
        match self {
            Self::Named(temp) => {
                // Hold the registry so cleanup cannot remove the file mid-move.
                let _registry = registry();
                if overwrite {
                    fs::rename(temp, dest)
                } else {
                    noreplace::rename(temp, dest)
                }
            }
            #[cfg(target_os = "linux")]
            Self::Unnamed { file, dir } => {
                if !overwrite {
                    // linkat never replaces, so this is the atomic no-replace
                    // publish; other failures retry through a named file.
                    match unnamed::link(file, dest) {
                        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {}
                        result => return result,
                    }
                }
                unnamed::name(file, dir)?.publish(dest, overwrite)
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod unnamed {
    use super::{Staged, create_named, registry};
    use std::ffi::CString;
    use std::fs::File;
    use std::io::{self, Seek};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;

    /// Open an `O_TMPFILE` inode in `dir`, or `None` where it is unsupported
    /// or cannot be linked later because `/proc` is not mounted.
    pub(super) fn open(dir: &Path, mode: u32) -> Option<File> {
        if !Path::new("/proc/self/fd").is_dir() {
            return None;
        }
        let mut options = super::options(mode);
        options.custom_flags(libc::O_TMPFILE | libc::O_CLOEXEC);
        options.open(dir).ok()
    }

    /// Give the unnamed inode the name `dest`; fails if `dest` exists.
    pub(super) fn link(file: &File, dest: &Path) -> io::Result<()> {
        let source = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
        let target = CString::new(dest.as_os_str().as_bytes())?;
        // SAFETY: both arguments are NUL-terminated strings that outlive the
        // call, and AT_FDCWD is a valid directory descriptor for linkat.
        let result = unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                source.as_ptr(),
                libc::AT_FDCWD,
                target.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Give the inode a registered temporary name, copying the content into
    /// a new named file when it cannot be linked.
    pub(super) fn name(file: &File, dir: &Path) -> io::Result<Staged> {
        {
            let mut registry = registry();
            let path = dir.join(format!(".bssh-keygen-{:032x}", rand::random::<u128>()));
            if link(file, &path).is_ok() {
                registry.push(path.clone());
                return Ok(Staged::Named(path));
            }
        }
        let mode = file.metadata().map(|metadata| {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode() & 0o777
        })?;
        let (mut copy, staged) = create_named(dir, mode)?;
        let mut source = file;
        source.rewind()?;
        io::copy(&mut source, &mut copy)?;
        copy.sync_all()?;
        Ok(staged)
    }
}
