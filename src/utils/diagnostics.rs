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

//! Routing for bssh-owned diagnostics.
//!
//! This deliberately does not replace file descriptor 2. Remote command
//! stderr is written through `executor::output_writer` and must remain visible
//! to the caller even when `ssh -E` compatibility logging is enabled.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use tracing_subscriber::fmt::MakeWriter;

static LOG_FILE: Mutex<Option<File>> = Mutex::new(None);
static QUIET_WARNINGS: AtomicBool = AtomicBool::new(false);
static MAY_LEAVE_WORKER: AtomicBool = AtomicBool::new(false);

/// Select whether non-error diagnostics should be suppressed.
///
/// Errors continue to use [`write_line`] and are always emitted. This switch
/// is intentionally process-wide because the CLI initializes it once before
/// any configuration warnings are produced.
pub fn set_quiet_warnings(quiet: bool) {
    QUIET_WARNINGS.store(quiet, Ordering::Relaxed);
}

/// Let a diagnostic that waits for its reader hand the other tasks of its
/// runtime thread to another thread.
///
/// Only for programs that run bssh on a multi-threaded runtime and never in a
/// `LocalSet`, where handing tasks over panics. Nothing tells the two apart
/// beforehand, so this is off unless the program asks for it.
pub fn allow_leaving_workers() {
    MAY_LEAVE_WORKER.store(true, Ordering::Relaxed);
}

/// Open `path` as the destination for subsequent bssh diagnostics.
///
/// OpenSSH's `-E` option appends to an existing file. Opening is completed
/// before tracing or application initialization so failures are reported on
/// stderr and terminate the process instead of silently falling back.
pub fn set_log_file(path: &Path) -> Result<()> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    options.mode(0o600);

    let file = options
        .open(path)
        .with_context(|| format!("Cannot open log file {}", path.display()))?;

    let mut destination = LOG_FILE
        .lock()
        .map_err(|_| anyhow::anyhow!("diagnostic log lock is poisoned"))?;
    *destination = Some(file);
    Ok(())
}

/// Return whether diagnostics currently target an explicitly selected file.
pub fn has_log_file() -> bool {
    LOG_FILE
        .lock()
        .map(|destination| destination.is_some())
        .unwrap_or(false)
}

/// Nobody may read standard error, and then this never returns. The caller waits,
/// but with [`allow_leaving_workers`] no other task of the runtime does, such as
/// the one that hears Ctrl+C.
fn write(bytes: &[u8]) -> io::Result<()> {
    if MAY_LEAVE_WORKER.load(Ordering::Relaxed) && may_block() {
        leaving_the_worker(|| write_now(bytes))
    } else {
        write_now(bytes)
    }
}

fn leaving_the_worker<T>(work: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};

    let is_worker = Handle::try_current()
        .is_ok_and(|runtime| runtime.runtime_flavor() == RuntimeFlavor::MultiThread);
    if is_worker {
        tokio::task::block_in_place(work)
    } else {
        work()
    }
}

/// Whether a write may have to wait for a reader or another writer.
///
/// That is so for everything but a file on disk. Asking a pipe whether it is
/// ready does not help: other tasks may fill it before the write, and a named
/// pipe on macOS says yes although the write then waits.
fn may_block() -> bool {
    let Ok(destination) = LOG_FILE.try_lock() else {
        return true;
    };
    #[cfg(unix)]
    {
        use std::os::fd::AsFd as _;

        let is_on_disk = match destination.as_ref() {
            Some(file) => is_regular_file(file.as_fd()),
            None => is_regular_file(io::stderr().as_fd()),
        };
        !is_on_disk
    }
    #[cfg(not(unix))]
    {
        let _ = destination;
        true
    }
}

#[cfg(unix)]
fn is_regular_file(descriptor: std::os::fd::BorrowedFd<'_>) -> bool {
    use nix::sys::stat::{SFlag, fstat};

    fstat(descriptor).is_ok_and(|status| {
        SFlag::from_bits_truncate(status.st_mode) & SFlag::S_IFMT == SFlag::S_IFREG
    })
}

fn write_now(bytes: &[u8]) -> io::Result<()> {
    let mut destination = LOG_FILE
        .lock()
        .map_err(|_| io::Error::other("diagnostic log lock is poisoned"))?;
    if let Some(file) = destination.as_mut() {
        file.write_all(bytes)?;
        file.flush()
    } else {
        let mut stderr = io::stderr().lock();
        stderr.write_all(bytes)?;
        stderr.flush()
    }
}

/// Write one human-facing diagnostic line to the configured destination.
pub fn write_line(arguments: fmt::Arguments<'_>) {
    let mut line = String::new();
    if fmt::write(&mut line, arguments).is_ok() {
        line.push('\n');
        let _ = write(line.as_bytes());
    }
}

/// Write one warning unless OpenSSH-compatible quiet mode is active.
pub fn write_warning_line(arguments: fmt::Arguments<'_>) {
    if !QUIET_WARNINGS.load(Ordering::Relaxed) {
        write_line(arguments);
    }
}

/// A tracing writer that emits each formatted event as one diagnostic write.
#[derive(Debug, Default)]
pub struct DiagnosticWriter {
    buffer: Vec<u8>,
}

impl Write for DiagnosticWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.buffer.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        let result = write(&self.buffer);
        if result.is_ok() {
            self.buffer.clear();
        }
        result
    }
}

impl Drop for DiagnosticWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

/// Factory used by `tracing_subscriber` for diagnostic events.
#[derive(Debug, Clone, Copy, Default)]
pub struct DiagnosticMakeWriter;

impl<'a> MakeWriter<'a> for DiagnosticMakeWriter {
    type Writer = DiagnosticWriter;

    fn make_writer(&'a self) -> Self::Writer {
        DiagnosticWriter::default()
    }
}

#[macro_export]
macro_rules! diagnosticln {
    ($($argument:tt)*) => {
        $crate::utils::diagnostics::write_line(format_args!($($argument)*))
    };
}

#[macro_export]
macro_rules! warningln {
    ($($argument:tt)*) => {
        $crate::utils::diagnostics::write_warning_line(format_args!($($argument)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program that uses the library may do this, and must not panic.
    #[test]
    fn a_message_can_be_written_in_a_local_set() {
        let runtime = tokio::runtime::Builder::new_multi_thread().build().unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            write_line(format_args!(" "));
        });
    }

    #[cfg(unix)]
    #[test]
    fn only_files_on_disk_never_block() {
        use std::os::fd::AsFd as _;

        assert!(is_regular_file(tempfile::tempfile().unwrap().as_fd()));
        let (_reader, writer) = io::pipe().unwrap();
        assert!(!is_regular_file(writer.as_fd()));
        assert!(!is_regular_file(File::open("/dev/null").unwrap().as_fd()));
    }

    #[test]
    fn a_worker_is_left_only_where_that_is_possible() {
        assert_eq!(leaving_the_worker(|| 1), 1);
        let single = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert_eq!(single.block_on(async { leaving_the_worker(|| 2) }), 2);
        let multi = tokio::runtime::Builder::new_multi_thread().build().unwrap();
        assert_eq!(multi.block_on(async { leaving_the_worker(|| 3) }), 3);
    }
}
