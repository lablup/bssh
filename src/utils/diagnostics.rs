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

use std::collections::{BTreeSet, VecDeque};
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

use queue::{Kind, Wait};
pub(crate) use queue::{abandon_rest, hold_writers, release_writers};

static LOG_FILE: Mutex<Option<Arc<File>>> = Mutex::new(None);
static QUIET_WARNINGS: AtomicBool = AtomicBool::new(false);
static MAY_LEAVE_WORKER: AtomicBool = AtomicBool::new(false);

/// What would have gone to the terminal while [`HeldFromTerminal`] exists.
static HELD: Mutex<Option<Held>> = Mutex::new(None);

/// How much of the log to keep for the terminal, whatever the number of lines.
const MAX_HELD_LOG_BYTES: usize = 4 * 1024 * 1024;

/// How much of the text of servers and other programs to keep for the terminal.
/// They can send it without end.
const MAX_HELD_FOREIGN_BYTES: usize = 256 * 1024;

/// What bssh itself tells the user, which is all kept, and the end of the rest.
#[derive(Default)]
struct Held {
    lines: VecDeque<(Kind, Vec<u8>)>,
    /// How many [`HeldFromTerminal`] hold everything, and how many are for a
    /// question.
    screens: usize,
    questions: usize,
    max_log_lines: usize,
    log: Amount,
    foreign: Amount,
}

/// How much of one kind is held.
#[derive(Default)]
struct Amount {
    lines: usize,
    bytes: usize,
    dropped: usize,
}

impl Held {
    /// Keep a line, or return `false` if it may appear now.
    fn keep(&mut self, kind: Kind, line: &[u8]) -> bool {
        if self.screens == 0 && kind == Kind::Message {
            return false;
        }
        if self.screens > 0 && kind != Kind::Log {
            show_in_log_panel(line);
        }
        self.lines.push_back((kind, line.to_vec()));
        let (amount, max_lines, max_bytes) = match kind {
            Kind::Message => return true,
            Kind::Foreign => (&mut self.foreign, usize::MAX, MAX_HELD_FOREIGN_BYTES),
            Kind::Log => (&mut self.log, self.max_log_lines, MAX_HELD_LOG_BYTES),
        };
        amount.lines += 1;
        amount.bytes += line.len();
        while amount.lines > max_lines || amount.bytes > max_bytes {
            let oldest = self.lines.iter().position(|(of, _)| *of == kind);
            let Some((_, line)) = oldest.and_then(|index| self.lines.remove(index)) else {
                break;
            };
            amount.lines -= 1;
            amount.bytes -= line.len();
            amount.dropped += 1;
        }
        true
    }

    fn into_bytes(self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (dropped, what) in [
            (
                self.log.dropped,
                "older log messages are left out. Use -E FILE to keep all.",
            ),
            (
                self.foreign.dropped,
                "older messages of servers or of ProxyCommand are left out.",
            ),
        ] {
            if dropped > 0 {
                bytes.extend_from_slice(format!("{dropped} {what}\n").as_bytes());
            }
        }
        for (_, line) in self.lines {
            bytes.extend_from_slice(&line);
        }
        bytes
    }
}

/// Let the TUI show a message that waits for its end. Some ask for something, such
/// as the touch of a security key.
fn show_in_log_panel(message: &[u8]) {
    use crate::ui::tui::log_buffer::LogEntry;

    let Some(buffer) = crate::utils::get_log_buffer() else {
        return;
    };
    let mut buffer = buffer.lock().unwrap_or_else(PoisonError::into_inner);
    for line in String::from_utf8_lossy(message).lines() {
        let line = escape_field(line.trim_end()).into_owned();
        if !line.is_empty() {
            buffer.push(LogEntry::new(tracing::Level::WARN, "bssh".into(), line));
        }
    }
}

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
    restore_default(nix::sys::signal::Signal::SIGINT);
}

/// The same for all signals that ask a program to end.
#[cfg(unix)]
pub(crate) fn restore_ending_signals() {
    use nix::sys::signal::Signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};

    for ending in [SIGHUP, SIGINT, SIGQUIT, SIGTERM] {
        restore_default(ending);
    }
}

#[cfg(unix)]
fn restore_default(of: nix::sys::signal::Signal) {
    use nix::sys::signal::{SigHandler, signal};

    // SAFETY: neither action runs code of this process.
    unsafe {
        if let Ok(SigHandler::SigIgn) = signal(of, SigHandler::SigDfl) {
            let _ = signal(of, SigHandler::SigIgn);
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

/// Where the messages of a program that bssh starts belong: with its own ones.
pub(crate) fn stderr_of_children() -> io::Result<std::process::Stdio> {
    let log_file = LOG_FILE.lock().unwrap_or_else(PoisonError::into_inner);
    Ok(match log_file.as_deref() {
        Some(file) => file.try_clone()?.into(),
        None => std::process::Stdio::inherit(),
    })
}

/// Nobody may read standard error, and then this never returns. The caller waits,
/// but with [`allow_leaving_workers`] no other task of the runtime does, and
/// [`release_writers`] ends the wait.
fn write(kind: Kind, bytes: &[u8], wait: Wait) -> io::Result<()> {
    if MAY_LEAVE_WORKER.load(Ordering::Relaxed) {
        let destination = LOG_FILE
            .lock()
            .map_err(|_| io::Error::other("diagnostic log lock is poisoned"))?
            .clone();
        if let Some(result) = write_on_thread(destination, kind, bytes, wait) {
            return result;
        }
    }
    write_now(kind, bytes)
}

/// `None` if the caller should write the bytes itself.
fn write_on_thread(
    destination: Option<Arc<File>>,
    kind: Kind,
    bytes: &[u8],
    wait: Wait,
) -> Option<io::Result<()>> {
    if !MAY_LEAVE_WORKER.load(Ordering::Relaxed) || !may_block(destination.as_deref()) {
        return None;
    }
    let is_written = queue::add(destination, kind, bytes, wait)?;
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

fn write_now(kind: Kind, bytes: &[u8]) -> io::Result<()> {
    let destination = LOG_FILE
        .lock()
        .map_err(|_| io::Error::other("diagnostic log lock is poisoned"))?;
    write_to(destination.as_deref(), kind, bytes)
}

/// Write to `file`, or to standard error.
///
/// Only here it is known whether something else draws on the terminal, because
/// the line may have waited in the queue. Tasks do not look for themselves: the
/// lock is held as long as the terminal takes no output, and Ctrl+C could not end
/// their wait for it.
fn write_to(file: Option<&File>, kind: Kind, bytes: &[u8]) -> io::Result<()> {
    if let Some(mut file) = file {
        file.write_all(bytes)?;
        return file.flush();
    }
    // The lock is held during the write, so the screen changes before or after it.
    let mut held = io::stderr()
        .is_terminal()
        .then(|| HELD.lock().unwrap_or_else(PoisonError::into_inner));
    if let Some(held) = held.as_mut().and_then(|held| held.as_mut())
        && held.keep(kind, bytes)
    {
        return Ok(());
    }
    write_to_stderr(bytes, held.is_some() && terminal_is_raw())
}

fn write_to_stderr(bytes: &[u8], is_raw: bool) -> io::Result<()> {
    let bytes = if is_raw {
        std::borrow::Cow::Owned(with_carriage_returns(bytes))
    } else {
        std::borrow::Cow::Borrowed(bytes)
    };
    let mut stderr = io::stderr().lock();
    stderr.write_all(&bytes)?;
    stderr.flush()
}

/// Change the terminal while no line is written to it. A line that was prepared
/// for the old mode would otherwise be written in the new one.
pub(crate) fn between_lines<T>(change: impl FnOnce() -> T) -> T {
    let _no_writer = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    change()
}

/// Whether the terminal of standard error starts no new line at a line feed, as
/// during a remote shell.
fn terminal_is_raw() -> bool {
    #[cfg(unix)]
    {
        use nix::sys::termios::{OutputFlags, tcgetattr};

        tcgetattr(io::stderr()).is_ok_and(|mode| !mode.output_flags.contains(OutputFlags::OPOST))
    }
    #[cfg(not(unix))]
    false
}

fn with_carriage_returns(bytes: &[u8]) -> Vec<u8> {
    let mut lines = Vec::with_capacity(bytes.len() + 2);
    for &byte in bytes {
        if byte == b'\n' && lines.last() != Some(&b'\r') {
            lines.push(b'\r');
        }
        lines.push(byte);
    }
    lines
}

/// Keeps diagnostics off the terminal while something else draws on it, and
/// writes them when it is dropped. On another screen they would damage the
/// picture and be lost with it. A log file, or standard error that is not a
/// terminal, still gets them at once.
pub(crate) struct HeldFromTerminal {
    is_screen: bool,
}

impl HeldFromTerminal {
    pub(crate) fn hold() -> Self {
        // Reads the environment, which may print a warning, before the lock.
        let max_log_lines = crate::ui::tui::log_buffer::configured_max_entries();
        let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        let held = held.get_or_insert_default();
        held.screens += 1;
        held.max_log_lines = max_log_lines;
        Self { is_screen: true }
    }

    /// Hold the log and what others say, while the user answers a question. The
    /// lines of other hosts would hide it. Messages of bssh may be urgent, such as
    /// the request to touch a security key.
    #[cfg(unix)]
    pub(crate) fn hold_log() -> Self {
        let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        let held = held.get_or_insert_default();
        held.questions += 1;
        if held.screens == 0 {
            held.max_log_lines = usize::MAX;
        }
        Self { is_screen: false }
    }
}

impl Drop for HeldFromTerminal {
    fn drop(&mut self) {
        let mut lock = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(held) = lock.as_mut() else {
            return;
        };
        if self.is_screen {
            held.screens -= 1;
        } else {
            held.questions -= 1;
        }
        if held.screens > 0 || held.questions > 0 {
            return;
        }
        let bytes = lock.take().map(Held::into_bytes).unwrap_or_default();
        if !bytes.is_empty() {
            let _ = write_to_stderr(&bytes, terminal_is_raw());
        }
    }
}

/// Wait while the user answers a question at the terminal, which the output of
/// other hosts would hide. Not for a thread that a question needs.
pub(crate) fn wait_for_answer() {
    const INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);
    let is_open = || {
        let held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        held.as_ref().is_some_and(|held| held.questions > 0)
    };
    while is_open() {
        std::thread::sleep(INTERVAL);
    }
}

/// Print the log that an open question kept, when the process exits without
/// waiting for its answer. The TUI still has its own screen then, if it runs.
fn print_held_log() {
    // Whoever has the lock now waits for the terminal.
    let Ok(mut lock) = HELD.try_lock() else {
        return;
    };
    if let Some(held) = lock.take_if(|held| held.screens == 0) {
        #[cfg(unix)]
        restore_ctrl_c();
        let _ = write_to_stderr(&held.into_bytes(), terminal_is_raw());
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

/// Write `text` to standard error, also if there is a log file, as OpenSSH does
/// for the answers to its options. That nobody reads it is no error.
pub fn write_answer(text: &str) {
    let _ = io::stderr().write_all(text.as_bytes());
}

/// Write what a server says before the login. As in OpenSSH, it goes to standard
/// error also if there is a log file.
pub(crate) fn write_banner(banner: &str) {
    let banner = printable(banner);
    let bytes = banner.as_bytes();
    if write_on_thread(None, Kind::Foreign, bytes, Wait::UntilReleased).is_none() {
        let _ = write_to(None, Kind::Foreign, bytes);
    }
}

/// Write what a program that bssh runs prints to standard error, unchanged.
pub(crate) fn write_of_program(bytes: &[u8]) {
    let _ = write(Kind::Foreign, bytes, Wait::UntilReleased);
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
        let _ = write(Kind::Message, line.as_bytes(), wait);
    }
}

/// Log a warning only the first time in a run, for what every host repeats.
macro_rules! log_warning_once {
    ($($arg:tt)*) => {{
        let message = format!($($arg)*);
        if $crate::utils::diagnostics::is_new_warning(&message) {
            tracing::warn!("{message}");
        }
    }};
}
pub(crate) use log_warning_once;

/// Whether this is the first call with this message.
pub(crate) fn is_new_warning(message: &str) -> bool {
    static LOGGED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    let mut logged = LOGGED.lock().unwrap_or_else(PoisonError::into_inner);
    !logged.contains(message) && logged.insert(message.to_string())
}

/// Write a message only the first time in a run, for what every host repeats.
pub(crate) fn write_line_once(message: &str) {
    if is_new_warning(message) {
        write_line(format_args!("{message}"));
    }
}

/// [`write_line_once`] unless OpenSSH-compatible quiet mode is active.
pub(crate) fn write_warning_line_once(message: &str) {
    if !QUIET_WARNINGS.load(Ordering::Relaxed) {
        write_line_once(message);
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
        let result = write(Kind::Log, &self.buffer, Wait::UntilReleased);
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

    #[test]
    fn only_the_log_is_shortened_while_the_terminal_is_in_use() {
        let mut held = Held {
            max_log_lines: 2,
            ..Default::default()
        };
        assert!(!held.keep(Kind::Message, b"during a question"));
        held.screens = 1;
        assert!(held.keep(Kind::Message, b"message\n"));
        for line in ["1\n", "2\n", "3\n"] {
            assert!(held.keep(Kind::Log, line.as_bytes()));
        }
        let expected = "1 older log messages are left out. Use -E FILE to keep all.\n\
                        message\n2\n3\n";
        assert_eq!(String::from_utf8(held.into_bytes()).unwrap(), expected);
    }

    #[test]
    fn a_server_cannot_fill_the_memory_or_hide_a_question() {
        let mut held = Held {
            questions: 1,
            ..Default::default()
        };
        assert!(held.keep(Kind::Foreign, b"banner of another host\n"));
        held.screens = 1;
        assert!(held.keep(Kind::Message, b"message\n"));
        let banner = [b'x'; 1000];
        for _ in 0..1000 {
            assert!(held.keep(Kind::Foreign, &banner));
        }
        let text = String::from_utf8(held.into_bytes()).unwrap();
        assert!(text.contains("message\n"));
        assert!(
            text.contains("older messages of servers"),
            "{}",
            &text[..100]
        );
        assert!(
            text.ends_with('x') && text.len() < 300_000,
            "{}",
            text.len()
        );
    }

    #[test]
    fn a_line_feed_gets_one_carriage_return() {
        assert_eq!(with_carriage_returns(b"a\nb\r\n"), b"a\r\nb\r\n");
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
