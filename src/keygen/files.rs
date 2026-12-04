// Copyright 2026 Lablup Inc. and Jeongkyu Shin
// SPDX-License-Identifier: Apache-2.0

//! Key file publication shared by every key generator.
//!
//! Key material is never written into an existing inode. Each file is staged
//! in a fresh file in the destination directory (mode 0600 for private keys
//! on Unix), synced, and then moved into place. Moving replaces the directory
//! entry, so a symlink or hard link at the destination is never followed and
//! an old file's permissions never carry over to a new key.
//!
//! On Linux a staged file is created with `O_TMPFILE` where the filesystem
//! supports it. For a new key it stays unnamed until it is linked to its
//! destination, so even `SIGKILL` leaves nothing behind. When replacing an
//! existing key (and in the copy fallback) the inode is first linked to a
//! registered `.bssh-keygen-<hex>` name and then renamed. Elsewhere the file
//! is named from the start. Registered names are tracked in a process-wide
//! registry; [`install_interrupt_cleanup`] removes them on SIGINT, SIGTERM,
//! SIGHUP, and SIGQUIT. A named staged file can still be left behind by
//! `SIGKILL` or a power loss, and on Windows by Ctrl+C. After a successful
//! publish the destination directory is synced on Unix.
//!
//! A new key is published without replacing anything, so
//! a file that appears after the preflight check is refused rather than
//! overwritten.

mod interrupt;
mod noreplace;
mod staged;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, ensure};
use staged::{Staged, stage};
use std::fs;
use std::path::{Path, PathBuf};

pub use interrupt::install_interrupt_cleanup;

/// Path of the public half that belongs to the private key at `path`.
pub fn public_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".pub");
    name.into()
}

/// Refuse a non-regular destination, and an existing one unless `overwrite`.
///
/// Uses `symlink_metadata`, so a symlink (dangling or not) is refused rather
/// than followed. A missing path is accepted.
pub fn check_path(path: &Path, overwrite: bool) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.is_file() && !metadata.file_type().is_symlink(),
                "Refusing non-regular key destination: {}",
                path.display()
            );
            ensure!(overwrite, "Key file already exists: {}", path.display());
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("Cannot inspect key destination"),
    }
}

/// Refuse non-regular destinations and check both halves of a key pair.
pub fn check_output(path: &Path, overwrite: bool) -> Result<()> {
    check_path(path, overwrite)?;
    check_path(&public_path(path), overwrite)
}

/// Create a missing key directory, including parents, owner-only on Unix.
pub fn create_private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("Failed to create directory: {}", path.display()))
}

/// Move a staged file to `path`.
///
/// With `overwrite`, rename replaces the directory entry. Without it, the
/// move atomically refuses a destination that appeared after the preflight
/// check.
fn publish(staged: &Staged, path: &Path, overwrite: bool) -> Result<()> {
    staged
        .publish(path, overwrite)
        .with_context(|| format!("Failed to save key file: {}", path.display()))?;
    sync_parent_dir(path);
    Ok(())
}

/// Flush the directory entry of a published file to disk (Unix only).
///
/// Best effort: the key is already in place, and filesystems that reject
/// directory fsync (`EINVAL`, unsupported) are not an error.
fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if let Ok(dir) = fs::File::open(dir) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Write a private key and its public half (a newline is appended).
///
/// Both halves are staged before either is published, so a failure to stage
/// the public key leaves neither file behind. Without `overwrite`, an
/// existing file at either path is refused, including one created after the
/// preflight check.
pub fn write_pair(path: &Path, private: &[u8], public: &[u8], overwrite: bool) -> Result<()> {
    check_output(path, overwrite)?;
    let pub_path = public_path(path);
    let private_temp = stage(path, private, false)?;
    let public_temp = stage(&pub_path, public, true)?;
    if overwrite {
        check_output(path, true)?;
    }
    publish_pair(&private_temp, &public_temp, path, &pub_path, overwrite)
}

/// Publish both staged halves.
///
/// When replacing, the public half goes first: if it cannot be saved (for
/// example a locked or concurrently replaced `.pub`), no new private key has
/// been published. A new key is published private half first, because the
/// no-replace move may find either destination taken by another writer.
fn publish_pair(
    private_temp: &Staged,
    public_temp: &Staged,
    path: &Path,
    pub_path: &Path,
    overwrite: bool,
) -> Result<()> {
    if overwrite {
        publish(public_temp, pub_path, true)?;
        return publish(private_temp, path, true).with_context(|| {
            format!(
                "Cannot save private key; public key replaced at {}",
                pub_path.display()
            )
        });
    }
    publish(private_temp, path, false)?;
    // Do not unlink a published private path on failure: another writer
    // could have replaced that directory entry in the meantime.
    publish(public_temp, pub_path, false).with_context(|| {
        format!(
            "Cannot save public key; private key retained at {}",
            path.display()
        )
    })
}

/// Write a single private key file (mode 0600 on Unix), such as a host key.
pub fn write_private(path: &Path, private: &[u8], overwrite: bool) -> Result<()> {
    check_path(path, overwrite)?;
    let staged = stage(path, private, false)?;
    if overwrite {
        check_path(path, true)?;
    }
    publish(&staged, path, overwrite)
}
