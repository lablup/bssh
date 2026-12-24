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
use std::io::{self, IsTerminal as _, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context, Result};
use tracing_subscriber::fmt::MakeWriter;

use crate::ssh::ssh_config::diagnostic::escape_field;

mod queue;

use queue::Wait;
pub(crate) use queue::{abandon_rest, hold_writers, release_writers};

static LOG_FILE: Mutex<Option<Arc<File>>> = Mutex::new(None);
static QUIET_WARNINGS: AtomicBool = AtomicBool::new(false);
static MAY_LEAVE_WORKER: AtomicBool = AtomicBool::new(false);

/// What would have gone to the terminal while [`HeldFromTerminal`] exists.
static HELD: Mutex<Option<Vec<u8>>> = Mutex::new(None);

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
/// Such diagnostics are then written by a thread of their own, and Ctrl+C ends
/// the wait for them while hosts are processed. An exit writes the lines that
/// Ctrl+C left, and gives others that still wait only a short time.
///
/// Only for programs that run bssh on a multi-threaded runtime and never in a
/// `LocalSet`, where handing tasks over panics. Nothing tells the two apart
/// beforehand, so this is off unless the program asks for it.
pub fn allow_leaving_workers() {
    queue::finish_at_exit();
    MAY_LEAVE_WORKER.store(true, Ordering::Relaxed);
}

/// Give Ctrl+C its default action back, unless it is ignored.
///
/// A handler that tokio installed stays for the rest of the process. When nothing
/// listens anymore, bssh would not react to Ctrl+C while a last message waits
/// for its reader.
#[cfg(unix)]
pub fn restore_ctrl_c() {
    use nix::sys::signal::{SigHandler, Signal, signal};

    // SAFETY: neither action runs code of this process.
    unsafe {
        if let Ok(SigHandler::SigIgn) = signal(Signal::SIGINT, SigHandler::SigDfl) {
            let _ = signal(Signal::SIGINT, SigHandler::SigIgn);
        }
    }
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
    *destination = Some(Arc::new(file));
    Ok(())
}

/// Write no more diagnostics, except to the file of [`set_log_file`].
///
/// For a process in the background, whose standard error may still belong to a
/// remote command or to a reader that waits for its end.
#[cfg(unix)]
pub fn discard_unless_in_file() -> Result<()> {
    if has_log_file() {
        return Ok(());
    }
    set_log_file(Path::new("/dev/null"))
}

/// Return whether diagnostics currently target an explicitly selected file.
pub fn has_log_file() -> bool {
    LOG_FILE
        .lock()
        .map(|destination| destination.is_some())
        .unwrap_or(false)
}

/// Nobody may read standard error, and then this never returns. The caller waits,
/// but with [`allow_leaving_workers`] no other task of the runtime does, and
/// [`release_writers`] ends the wait.
fn write(bytes: &[u8], wait: Wait) -> io::Result<()> {
    if MAY_LEAVE_WORKER.load(Ordering::Relaxed) {
        let destination = LOG_FILE
            .lock()
            .map_err(|_| io::Error::other("diagnostic log lock is poisoned"))?
            .clone();
        if let Some(result) = write_on_thread(destination, bytes, wait) {
            return result;
        }
    }
    write_now(bytes)
}

/// `None` if the caller should write the bytes itself.
fn write_on_thread(
    destination: Option<Arc<File>>,
    bytes: &[u8],
    wait: Wait,
) -> Option<io::Result<()>> {
    if !MAY_LEAVE_WORKER.load(Ordering::Relaxed) || !may_block(destination.as_deref()) {
        return None;
    }
    let is_written = queue::add(destination, bytes, wait)?;
    Some(leaving_the_worker(|| is_written.recv().unwrap_or(Ok(()))))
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
fn may_block(log_file: Option<&File>) -> bool {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd as _;

        let is_on_disk = match log_file {
            Some(file) => is_regular_file(file.as_fd()),
            None => is_regular_file(io::stderr().as_fd()),
        };
        !is_on_disk
    }
    #[cfg(not(unix))]
    {
        let _ = log_file;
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
    let destination = LOG_FILE
        .lock()
        .map_err(|_| io::Error::other("diagnostic log lock is poisoned"))?;
    write_to(destination.as_deref(), bytes)
}

/// Write to `file`, or to standard error.
fn write_to(file: Option<&File>, bytes: &[u8]) -> io::Result<()> {
    if let Some(mut file) = file {
        file.write_all(bytes)?;
        return file.flush();
    }
    // The lock is held during the write, so the screen changes before or after it.
    let mut held = io::stderr()
        .is_terminal()
        .then(|| HELD.lock().unwrap_or_else(PoisonError::into_inner));
    if let Some(held) = held.as_mut().and_then(|held| held.as_mut()) {
        held.extend_from_slice(bytes);
        return Ok(());
    }
    let mut stderr = io::stderr().lock();
    stderr.write_all(bytes)?;
    stderr.flush()
}

/// Keeps diagnostics off the terminal while something else draws on it, and
/// writes them when it is dropped. On another screen they would damage the
/// picture and be lost with it. A log file, or standard error that is not a
/// terminal, still gets them at once.
pub(crate) struct HeldFromTerminal(());

impl HeldFromTerminal {
    pub(crate) fn hold() -> Self {
        HELD.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_default();
        Self(())
    }
}

impl Drop for HeldFromTerminal {
    fn drop(&mut self) {
        let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(bytes) = held.take().filter(|bytes| !bytes.is_empty()) {
            let mut stderr = io::stderr().lock();
            let _ = stderr.write_all(&bytes);
            let _ = stderr.flush();
        }
    }
}

/// `text` of a server or a client for the terminal: only line breaks and tabs
/// keep their effect, all other control characters are escaped.
pub fn printable(text: &str) -> String {
    let mut printable = String::with_capacity(text.len());
    for part in text.replace("\r\n", "\n").split_inclusive(['\n', '\t']) {
        let words = part.strip_suffix(['\n', '\t']).unwrap_or(part);
        printable.push_str(&escape_field(words));
        printable.push_str(&part[words.len()..]);
    }
    printable
}

/// Write what a server says before the login. As in OpenSSH, it goes to standard
/// error also if there is a log file.
pub(crate) fn write_banner(banner: &str) {
    let banner = printable(banner);
    let bytes = banner.as_bytes();
    if write_on_thread(None, bytes, Wait::UntilReleased).is_none() {
        let _ = write_to(None, bytes);
    }
}

/// Write one human-facing diagnostic line to the configured destination.
pub fn write_line(arguments: fmt::Arguments<'_>) {
    write_line_and_wait(arguments, Wait::UntilReleased);
}

/// Write a message and return when it is written, also after
/// [`release_writers`].
pub(crate) fn write_message(arguments: fmt::Arguments<'_>) {
    write_line_and_wait(arguments, Wait::UntilWritten);
}

fn write_line_and_wait(arguments: fmt::Arguments<'_>, wait: Wait) {
    let mut line = String::new();
    if fmt::write(&mut line, arguments).is_ok() {
        line.push('\n');
        let _ = write(line.as_bytes(), wait);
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
        let result = write(&self.buffer, Wait::UntilReleased);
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

    #[test]
    fn a_text_of_the_server_cannot_control_the_terminal() {
        let banner = "Hello\tthere\r\n한글\n\u{1b}]0;title\u{7}\u{9b}2J\rover\n\nend";
        let shown = printable(banner);
        assert!(shown.starts_with("Hello\tthere\n한글\n"), "{shown:?}");
        assert!(shown.ends_with("over\n\nend"), "{shown:?}");
        let is_kept = |character| matches!(character, '\n' | '\t');
        assert!(!shown.replace(is_kept, "").contains(char::is_control));
    }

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
