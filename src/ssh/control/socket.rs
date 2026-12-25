// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//! Secure publication and cleanup of a Unix control socket.

#[cfg(unix)]
mod unix {
    use std::fs::{self, Metadata};
    use std::io;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result};
    use tokio::net::{UnixListener, UnixStream};

    use super::super::validate_control_socket_path;
    use crate::utils::socket_file::{RemovalAtExit, SignalsHeldBack};
    use crate::utils::tty::ENDING;

    #[derive(Debug)]
    pub struct ControlSocketGuard {
        path: PathBuf,
        device: u64,
        inode: u64,
        _removal: RemovalAtExit,
    }

    struct TemporarySocketGuard(Option<PathBuf>);

    impl TemporarySocketGuard {
        fn new(path: PathBuf) -> Self {
            Self(Some(path))
        }

        fn disarm(&mut self) {
            self.0 = None;
        }
    }

    impl Drop for TemporarySocketGuard {
        fn drop(&mut self) {
            if let Some(path) = self.0.take() {
                let _ = fs::remove_file(path);
            }
        }
    }

    impl ControlSocketGuard {
        fn published(path: PathBuf, metadata: &Metadata, removal: RemovalAtExit) -> Self {
            Self {
                path,
                device: metadata.dev(),
                inode: metadata.ino(),
                _removal: removal,
            }
        }

        fn still_owns_path(&self) -> bool {
            fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
                metadata.file_type().is_socket()
                    && metadata.dev() == self.device
                    && metadata.ino() == self.inode
            })
        }
    }

    impl Drop for ControlSocketGuard {
        fn drop(&mut self) {
            if self.still_owns_path()
                && let Err(error) = fs::remove_file(&self.path)
                && error.kind() != io::ErrorKind::NotFound
            {
                tracing::warn!(
                    path = %self.path.display(),
                    "Could not remove owned control socket: {error}"
                );
            }
        }
    }

    /// How long to wait for a master that has no time for a new client, and for
    /// how long in all.
    const BUSY_PAUSE: Duration = Duration::from_millis(50);
    const BUSY_LIMIT: Duration = Duration::from_secs(3);

    pub async fn connect_control_socket(path: &Path) -> io::Result<UnixStream> {
        validate_control_socket_path(path)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let start = Instant::now();
        let stream = loop {
            match UnixStream::connect(path).await {
                // Too many others wait. A blocking connect(2) would wait too.
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if start.elapsed() > BUSY_LIMIT {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    tokio::time::sleep(BUSY_PAUSE).await;
                }
                result => break result?,
            }
        };
        verify_same_user(&stream)?;
        Ok(stream)
    }

    pub fn verify_same_user(stream: &UnixStream) -> io::Result<()> {
        let peer_uid = stream.peer_cred()?.uid();
        // SAFETY: geteuid() has no preconditions and only reads process credentials.
        let effective_uid = unsafe { libc::geteuid() };
        if peer_uid != effective_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "control socket peer uid {peer_uid} does not match current uid {effective_uid}"
                ),
            ));
        }
        Ok(())
    }

    /// What [`probe_control_socket`] found at a control path.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ControlPathState {
        Free,
        /// Something listens there, or there is no socket but something else.
        InUse,
        /// Nothing listens there anymore, as after a master that was killed. The
        /// numbers tell this socket from a later one at the same path.
        Stale {
            device: u64,
            inode: u64,
        },
    }

    /// Whether something listens at `path`.
    pub async fn probe_control_socket(path: &Path) -> io::Result<ControlPathState> {
        /// Some systems also refuse a connection when too many others wait.
        const ATTEMPTS: u32 = 4;

        let mut stale = None;
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(BUSY_PAUSE).await;
            }
            let found = match fs::symlink_metadata(path) {
                Ok(metadata)
                    if !metadata.file_type().is_socket() && !metadata.file_type().is_symlink() =>
                {
                    return Ok(ControlPathState::InUse);
                }
                Ok(metadata) => ControlPathState::Stale {
                    device: metadata.dev(),
                    inode: metadata.ino(),
                },
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Ok(ControlPathState::Free);
                }
                Err(error) => return Err(error),
            };
            match connect_control_socket(path).await {
                Ok(_) => return Ok(ControlPathState::InUse),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Ok(match fs::symlink_metadata(path) {
                        // A link whose target is missing.
                        Ok(_) => ControlPathState::InUse,
                        Err(_) => ControlPathState::Free,
                    });
                }
                Err(error) if error.raw_os_error() == Some(libc::ENOTSOCK) => {
                    return Ok(ControlPathState::InUse);
                }
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {}
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                    return Ok(ControlPathState::InUse);
                }
                Err(error) => return Err(error),
            }
            stale = Some(found);
        }
        Ok(stale.unwrap_or(ControlPathState::Free))
    }

    /// Remove a refused socket only when it is still the exact same socket owned
    /// by this uid, whose numbers [`probe_control_socket`] returned. Regular
    /// files, symlinks, replacement sockets, and foreign sockets are never
    /// removed.
    pub fn remove_stale_control_socket(path: &Path, device: u64, inode: u64) -> Result<bool> {
        let first = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error).context("Could not inspect stale control socket"),
        };
        if (first.dev(), first.ino()) != (device, inode) {
            return Ok(false);
        }
        // SAFETY: geteuid() has no preconditions and only reads process credentials.
        let effective_uid = unsafe { libc::geteuid() };
        if !first.file_type().is_socket() || first.uid() != effective_uid {
            return Ok(false);
        }
        let second = fs::symlink_metadata(path)
            .with_context(|| format!("Could not re-check control socket '{}'", path.display()))?;
        if !second.file_type().is_socket()
            || second.uid() != effective_uid
            || first.dev() != second.dev()
            || first.ino() != second.ino()
        {
            return Ok(false);
        }
        fs::remove_file(path).with_context(|| {
            format!("Could not remove stale control socket '{}'", path.display())
        })?;
        Ok(true)
    }

    /// Bind with a private temporary pathname, chmod it before publication, and
    /// hard-link it into place. No client can reach the socket while its mode is
    /// broader than 0600.
    pub fn bind_control_socket(path: &Path) -> Result<(UnixListener, ControlSocketGuard)> {
        validate_control_socket_path(path)?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        // A signal may come at any time.
        let _held_back = SignalsHeldBack::new(&ENDING)?;
        let mut last_collision = None;
        for attempt in 0..32_u32 {
            let temporary = parent.join(format!(".bssh-mux-{}-{attempt}", std::process::id()));
            if validate_control_socket_path(&temporary).is_err() {
                anyhow::bail!(
                    "ControlPath directory '{}' leaves no room for a safe temporary socket; shorten it or use %C",
                    parent.display()
                );
            }
            let listener = match std::os::unix::net::UnixListener::bind(&temporary) {
                Ok(listener) => listener,
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                    last_collision = Some(error);
                    continue;
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("Could not bind control socket '{}'", temporary.display())
                    });
                }
            };
            let mut cleanup_temporary = TemporarySocketGuard::new(temporary.clone());
            fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))
                .context("Could not restrict control socket permissions")?;
            let removal = fs::symlink_metadata(&temporary)
                .and_then(|metadata| RemovalAtExit::new(&[path, &temporary], &metadata))
                .context("Could not prepare the removal of the control socket")?;
            fs::hard_link(&temporary, path).with_context(|| {
                format!(
                    "Could not publish control socket '{}'; another master may already own it",
                    path.display()
                )
            })?;
            let metadata =
                fs::symlink_metadata(path).context("Could not inspect published control socket")?;
            fs::remove_file(&temporary)
                .context("Could not remove temporary control socket link")?;
            cleanup_temporary.disarm();
            listener
                .set_nonblocking(true)
                .context("Could not make control socket nonblocking")?;
            let listener = UnixListener::from_std(listener)
                .context("Could not register control socket with Tokio")?;
            return Ok((
                listener,
                ControlSocketGuard::published(path.to_path_buf(), &metadata, removal),
            ));
        }
        Err(last_collision.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::AddrInUse, "temporary socket collision")
        }))
        .context("Could not allocate a temporary control socket")
    }
}
#[cfg(unix)]
pub use unix::{
    ControlPathState, ControlSocketGuard, bind_control_socket, connect_control_socket,
    probe_control_socket, remove_stale_control_socket, verify_same_user,
};

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

    use tempfile::TempDir;

    use super::*;

    #[tokio::test]
    async fn published_socket_is_private_same_user_and_owned_cleanup_is_exact() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("control");
        let (listener, guard) = bind_control_socket(&path).unwrap();
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

        let connect = connect_control_socket(&path);
        let accept = listener.accept();
        let (client, accepted) = tokio::join!(connect, accept);
        // Keep both endpoints connected while querying peer credentials.
        // macOS getpeereid can return ENOTCONN once the peer has closed.
        let client = client.unwrap();
        let (server, _) = accepted.unwrap();
        verify_same_user(&server).unwrap();
        drop((client, server));

        drop(guard);
        assert!(!path.exists());
    }

    #[test]
    fn stale_cleanup_preserves_regular_files_and_symlinks() {
        let directory = TempDir::new().unwrap();
        let regular = directory.path().join("regular");
        fs::write(&regular, b"do not remove").unwrap();
        let remove = |path| {
            let metadata = fs::symlink_metadata(path).unwrap();
            remove_stale_control_socket(path, metadata.dev(), metadata.ino()).unwrap()
        };
        assert!(!remove(&regular));
        assert_eq!(fs::read(&regular).unwrap(), b"do not remove");

        let symlink = directory.path().join("symlink");
        std::os::unix::fs::symlink(&regular, &symlink).unwrap();
        assert!(!remove(&symlink));
        assert!(
            fs::symlink_metadata(&symlink)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[tokio::test]
    async fn only_the_socket_that_was_found_stale_is_removed() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("stale");
        let probe = || probe_control_socket(&path);
        assert_eq!(probe().await.unwrap(), ControlPathState::Free);
        let bind = || std::os::unix::net::UnixListener::bind(&path).unwrap();
        let listener = bind();
        assert_eq!(probe().await.unwrap(), ControlPathState::InUse);
        // Another file, so that the next one cannot get the same number.
        fs::hard_link(&path, directory.path().join("kept")).unwrap();
        drop(listener);
        let ControlPathState::Stale { device, inode } = probe().await.unwrap() else {
            panic!("it is not in use");
        };

        // Another client is faster and has become the master already.
        fs::remove_file(&path).unwrap();
        let listener = bind();
        assert!(!remove_stale_control_socket(&path, device, inode).unwrap());
        assert_eq!(probe().await.unwrap(), ControlPathState::InUse);

        drop(listener);
        let ControlPathState::Stale { device, inode } = probe().await.unwrap() else {
            panic!("it is not in use");
        };
        assert!(remove_stale_control_socket(&path, device, inode).unwrap());
        assert!(!path.exists());
    }
}

#[cfg(not(unix))]
mod unsupported {
    use std::io;
    use std::path::Path;

    use anyhow::Result;

    #[derive(Debug)]
    pub struct ControlSocketGuard;

    pub async fn connect_control_socket(_path: &Path) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "connection multiplexing requires Unix-domain sockets",
        ))
    }

    pub fn bind_control_socket(_path: &Path) -> Result<((), ControlSocketGuard)> {
        anyhow::bail!("connection multiplexing requires Unix-domain sockets")
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ControlPathState {
        Free,
        InUse,
        Stale { device: u64, inode: u64 },
    }

    pub async fn probe_control_socket(_path: &Path) -> io::Result<ControlPathState> {
        Ok(ControlPathState::Free)
    }

    pub fn remove_stale_control_socket(_path: &Path, _device: u64, _inode: u64) -> Result<bool> {
        Ok(false)
    }
}

#[cfg(not(unix))]
pub use unsupported::{
    ControlPathState, ControlSocketGuard, bind_control_socket, connect_control_socket,
    probe_control_socket, remove_stale_control_socket,
};
