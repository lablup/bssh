// Copyright 2026 Lablup Inc. and Jeongkyu Shin
// SPDX-License-Identifier: Apache-2.0

//! Moving a file into place without replacing an existing destination.
//!
//! The steps are tried in order, moving on only when a step reports that the
//! filesystem or OS does not support it:
//!
//! 1. An atomic no-replace rename: `renameat2(RENAME_NOREPLACE)` on Linux,
//!    `renamex_np(RENAME_EXCL)` on macOS, and `MoveFileExW` without
//!    `MOVEFILE_REPLACE_EXISTING` on Windows.
//! 2. `hard_link`, which also never replaces. The source name is left in
//!    place for the caller to remove.
//! 3. A final `symlink_metadata` check followed by a plain rename. This is
//!    only reached on filesystems that support neither of the above (for
//!    example FAT or exFAT on some systems), and leaves a small window in
//!    which a file created between the check and the rename is replaced.

use std::fs;
use std::io;
use std::path::Path;

/// One way to move `from` to `to` without replacing `to`.
pub(super) type Step = fn(&Path, &Path) -> io::Result<()>;

/// The steps used for every no-replace publish, in order of preference.
pub(super) const STEPS: [Step; 3] = [atomic_rename, hard_link, checked_rename];

/// Move `from` to `to`, failing with `AlreadyExists` if `to` exists.
pub(super) fn rename(from: &Path, to: &Path) -> io::Result<()> {
    rename_with(&STEPS, from, to)
}

/// Try `steps` in order, falling through only on unsupported-operation errors.
pub(super) fn rename_with(steps: &[Step], from: &Path, to: &Path) -> io::Result<()> {
    let mut last = io::Error::from(io::ErrorKind::Unsupported);
    for step in steps {
        match step(from, to) {
            Err(error) if is_unsupported(&error) => last = error,
            result => return result,
        }
    }
    Err(last)
}

/// Whether `error` means the operation is unsupported here, rather than
/// that it failed (for example because the destination exists).
pub(super) fn is_unsupported(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(unix)]
    {
        // ENOTSUP and EOPNOTSUPP are the same value on some platforms.
        let unsupported = [
            libc::EPERM,
            libc::ENOTSUP,
            libc::EOPNOTSUPP,
            libc::EINVAL,
            libc::ENOSYS,
        ];
        error
            .raw_os_error()
            .is_some_and(|code| unsupported.contains(&code))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED};
        matches!(
            error.raw_os_error(),
            Some(code) if code == ERROR_INVALID_FUNCTION as i32 || code == ERROR_NOT_SUPPORTED as i32
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

#[cfg(unix)]
fn c_path(path: &Path) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    Ok(std::ffi::CString::new(path.as_os_str().as_bytes())?)
}

#[cfg(target_os = "linux")]
fn atomic_rename(from: &Path, to: &Path) -> io::Result<()> {
    const RENAME_NOREPLACE: libc::c_uint = 1;
    let (from, to) = (c_path(from)?, c_path(to)?);
    // SAFETY: both paths are NUL-terminated strings that outlive the call;
    // the raw syscall works with any libc and reports ENOSYS on old kernels.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn atomic_rename(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = (c_path(from)?, c_path(to)?);
    // SAFETY: both paths are NUL-terminated strings that outlive the call.
    let result = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(windows)]
fn atomic_rename(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};

    let wide = |path: &Path| {
        path.as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<u16>>()
    };
    let (from, to) = (wide(from), wide(to));
    // SAFETY: both pointers refer to NUL-terminated UTF-16 buffers that stay
    // alive for the call. Without MOVEFILE_REPLACE_EXISTING the move fails
    // with ERROR_ALREADY_EXISTS when the destination exists.
    let moved = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if moved == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn atomic_rename(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

fn hard_link(from: &Path, to: &Path) -> io::Result<()> {
    fs::hard_link(from, to)
}

/// Last resort: check, then rename. Racy; see the module documentation.
pub(super) fn checked_rename(from: &Path, to: &Path) -> io::Result<()> {
    match fs::symlink_metadata(to) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "destination already exists",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::rename(from, to),
        Err(error) => Err(error),
    }
}
