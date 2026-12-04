// Copyright 2026 Lablup Inc. and Jeongkyu Shin
// SPDX-License-Identifier: Apache-2.0

//! Key file publication shared by every key generator.
//!
//! Key material is never written into an existing inode. Each file is staged
//! in a fresh `create_new` file in the destination directory (mode 0600 for
//! private keys on Unix), synced, and then moved into place. Moving replaces
//! the directory entry, so a symlink or hard link at the destination is never
//! followed and an old file's permissions never carry over to a new key.

use anyhow::{Context, Result, ensure};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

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

struct Temporary(PathBuf);
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn stage(path: &Path, content: &[u8], public: bool) -> Result<Temporary> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temporary = parent.join(format!(".bssh-keygen-{:032x}", rand::random::<u128>()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if public { 0o644 } else { 0o600 });
    }
    let mut file = options
        .open(&temporary)
        .with_context(|| format!("Cannot create temporary key file for {}", path.display()))?;
    let temporary = Temporary(temporary);
    file.write_all(content)?;
    if public {
        file.write_all(b"\n")?;
    }
    file.sync_all()?;
    Ok(temporary)
}

/// Move a staged file to `path`.
///
/// With `overwrite`, rename replaces the directory entry. Without it,
/// `hard_link` atomically refuses a destination that appeared after the
/// preflight check.
fn publish(staged: &Temporary, path: &Path, overwrite: bool) -> Result<()> {
    if overwrite {
        fs::rename(&staged.0, path)
    } else {
        fs::hard_link(&staged.0, path)
    }
    .with_context(|| format!("Failed to save key file: {}", path.display()))
}

/// Write a private key and its public half (a newline is appended).
///
/// Both halves are staged before either is published, so a failure to stage
/// the public key leaves neither file behind.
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
/// been published. A new key is published private half first, because
/// `hard_link` may find either destination taken by another writer.
fn publish_pair(
    private_temp: &Temporary,
    public_temp: &Temporary,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A `.pub` that cannot be replaced after the preflight check (here a
    /// non-empty directory) must not leave a new private key behind.
    #[test]
    fn replacing_pair_leaves_no_private_key_when_public_publish_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id_ed25519");
        let pub_path = public_path(&path);
        let private_temp = stage(&path, b"private", false).unwrap();
        let public_temp = stage(&pub_path, b"public", true).unwrap();
        fs::create_dir(&pub_path).unwrap();
        fs::write(pub_path.join("occupied"), "x").unwrap();

        assert!(publish_pair(&private_temp, &public_temp, &path, &pub_path, true).is_err());
        assert!(!path.exists(), "orphaned private key left behind");
    }
}
