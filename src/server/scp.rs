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

//! SCP (Secure Copy Protocol) server implementation.
//!
//! This module provides the SCP protocol handler for the bssh server,
//! enabling file transfers via the `scp` command.
//!
//! # Protocol Overview
//!
//! SCP is not a standalone protocol but rather a command-line tool that
//! communicates over SSH. When a client runs `scp file user@host:path`,
//! the SSH server receives an exec request for `scp -t path` (upload/sink mode)
//! or `scp -f path` (download/source mode).
//!
//! # Security
//!
//! The handler implements path traversal prevention to ensure clients
//! cannot access files outside their designated root directory, and asks the
//! filter for each file and directory. See `place` for how a path is followed.
//!
//! # Example
//!
//! ```no_run
//! use bssh::server::scp::{ScpHandler, ScpMode};
//! use bssh::shared::auth_types::UserInfo;
//! use std::path::PathBuf;
//!
//! let user = UserInfo::new("testuser");
//! // Without chroot (OpenSSH-compatible behavior):
//! let handler = ScpHandler::new(
//!     ScpMode::Sink,
//!     PathBuf::from("/tmp/upload"),
//!     user.clone(),
//!     None,
//!     PathBuf::from("/home/testuser"),
//! );
//!
//! // With chroot:
//! let handler = ScpHandler::new(
//!     ScpMode::Sink,
//!     PathBuf::from("/tmp/upload"),
//!     user,
//!     Some(PathBuf::from("/srv/scp")),
//!     PathBuf::from("/home/testuser"),
//! );
//! ```

use std::ffi::{OsStr, OsString};
use std::os::fd::AsFd as _;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use bytes::{Buf as _, Bytes};
use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::sys::stat::{FileStat, SFlag, fstat};
use nix::sys::time::TimeSpec;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use super::attributes::{Changed, Changes};
use super::audit::{EventType, FileAudit, FileReporter};
use super::confine::resolve_inside;
use super::exec::loggable;
use super::filter::gate::Names;
use super::filter::{Operation, TransferGate};
use super::place::{
    Area, Entry, Last, Listing, Place, Problem, blocking, is_too_long, is_type, regular_size,
};
use super::program_io::{ChannelOutput, ClientInput, OutputStream};
use super::reason::reason_of_system;
use crate::shared::auth_types::UserInfo;

/// The name of the command that a client sends.
const PROGRAM: &str = "scp";

/// SCP protocol status codes.
const SCP_OK: u8 = 0;
const SCP_WARNING: u8 = 1;
const SCP_ERROR: u8 = 2;

/// Buffer size for file transfers (64 KB).
const BUFFER_SIZE: usize = 64 * 1024;

/// Maximum line length for SCP protocol headers (64 KB).
/// This prevents DoS via unbounded buffer growth.
const MAX_LINE_LENGTH: usize = 64 * 1024;

/// The data from the client, in lines, answers and file contents. One part of
/// [`ClientInput`] can hold many of them, or a piece of one.
struct Reader {
    input: ClientInput,
    /// Has arrived and is not used yet.
    data: Bytes,
}

impl Reader {
    /// Wait until there is unused data. `false` when the client sends no more.
    async fn fill(&mut self) -> bool {
        while self.data.is_empty() {
            match self.input.next().await {
                Some(data) => self.data = data,
                None => return false,
            }
        }
        true
    }

    /// Between 1 and `max` bytes, or `None` when the client sends no more.
    async fn take(&mut self, max: usize) -> Option<Bytes> {
        if !self.fill().await {
            return None;
        }
        Some(self.data.split_to(self.data.len().min(max)))
    }

    /// A line without its end, or `None` when the client sends no more.
    async fn line(&mut self) -> Result<Option<Vec<u8>>> {
        let mut line = Vec::new();
        while self.fill().await {
            let end = self.data.iter().position(|byte| *byte == b'\n');
            line.extend_from_slice(&self.data.split_to(end.unwrap_or(self.data.len())));
            if line.len() > MAX_LINE_LENGTH {
                anyhow::bail!("Line too long (max {MAX_LINE_LENGTH} bytes)");
            }
            if end.is_some() {
                self.data.advance(1);
                return Ok(Some(line));
            }
        }
        // The rest without a line end counts as well.
        Ok(Some(line).filter(|line| !line.is_empty()))
    }

    /// The answer of the client, or the message if it could not read or write one
    /// file. Any other error ends the transfer.
    async fn answer(&mut self) -> Result<Option<String>> {
        let answer = self.take(1).await.context("Connection closed")?;
        if answer[..] == [SCP_OK] {
            return Ok(None);
        }
        let message = self.line().await?.unwrap_or_default();
        let message = String::from_utf8_lossy(&message).into_owned();
        if answer[..] == [SCP_WARNING] {
            return Ok(Some(message));
        }
        anyhow::bail!("Client error: {message}")
    }

    /// Drop `count` bytes of a file.
    async fn skip(&mut self, mut count: u64) -> Result<()> {
        while count > 0 {
            count -= self.part_of(count).await?.len() as u64;
        }
        Ok(())
    }

    /// The next part of a file, of which `remaining` bytes are missing.
    async fn part_of(&mut self, remaining: u64) -> Result<Bytes> {
        let max = usize::try_from(remaining).unwrap_or(usize::MAX);
        let part = self.take(max).await;
        part.context("Connection closed while receiving file")
    }
}

/// A file or directory for the client.
#[derive(Clone, Debug)]
struct Target {
    /// On the host, with links as they are.
    path: PathBuf,
    /// As the client gave it. Only this one goes into messages for the client.
    shown: PathBuf,
}

impl Target {
    /// An entry of this directory.
    fn join(&self, name: impl AsRef<Path>) -> Self {
        Self {
            path: self.path.join(&name),
            shown: self.shown.join(&name),
        }
    }
}

/// When a file was used and changed last.
#[derive(Clone, Copy, Debug)]
struct Times {
    accessed: TimeSpec,
    modified: TimeSpec,
}

/// A directory that the client sends. It is not kept open, because a client can
/// enter thousands of them.
struct Entered {
    target: Target,
    /// Set after everything is in it, because its content would change or need
    /// them.
    mode: Option<u32>,
    times: Option<Times>,
}

/// A directory that is sent to the client, and what is left of it.
struct Sent {
    names: Names,
    target: Target,
    /// The device and the number of the directory.
    id: (libc::dev_t, libc::ino_t),
    listing: Listing,
    /// The next part of the list.
    next: std::vec::IntoIter<Entry>,
}

impl Sent {
    /// The next entry, or `None` at the end.
    async fn next(mut self) -> Result<(Self, std::io::Result<Option<Entry>>), Problem> {
        /// Reading each entry on its own takes longer.
        const PART: usize = 100;

        if let Some(entry) = self.next.next() {
            return Ok((self, Ok(Some(entry))));
        }
        blocking(move || {
            let part = self.listing.part(PART);
            let entry = part.map(|part| {
                self.next = part.into_iter();
                self.next.next()
            });
            Ok((self, entry))
        })
        .await
    }
}

/// The time preservation header. The protocol has no times before 1970.
fn times_header(stat: &FileStat) -> String {
    let (modified, accessed) = (stat.st_mtime.max(0), stat.st_atime.max(0));
    format!("T{modified} 0 {accessed} 0\n")
}

/// Why something failed, for the client. An error that does not come from the
/// system may contain paths of the server.
fn reason(problem: &Problem) -> String {
    let words = match problem {
        Problem::Refused => None,
        Problem::System(error) => reason_of_system(error),
    };
    words.unwrap_or_else(|| "Permission denied".to_string())
}

/// SCP operation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScpMode {
    /// Source mode (-f): Server sends files to client (download).
    Source,
    /// Sink mode (-t): Server receives files from client (upload).
    Sink,
}

impl std::fmt::Display for ScpMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScpMode::Source => write!(f, "source"),
            ScpMode::Sink => write!(f, "sink"),
        }
    }
}

/// Result of parsing an SCP command.
#[derive(Debug, Clone)]
pub struct ScpCommand {
    /// The operation mode (source or sink).
    pub mode: ScpMode,
    /// The target path for the operation.
    pub path: PathBuf,
    /// Whether recursive mode is enabled (-r).
    pub recursive: bool,
    /// Whether to preserve times (-p).
    pub preserve_times: bool,
    /// Whether the target is expected to be a directory (-d).
    pub target_is_directory: bool,
    /// Verbose mode (-v).
    pub verbose: bool,
}

impl ScpCommand {
    /// Parse an SCP command string.
    ///
    /// The command format is: `scp [-r] [-p] [-d] [-v] (-t|-f) [--] path`
    ///
    /// Words are split and unquoted as in a shell, and `~/` is the home of the
    /// user. Nothing else is expanded: a `*` or `$HOME` in the path is part of a
    /// name.
    ///
    /// # Arguments
    ///
    /// * `command` - The full command (e.g., "scp -t /tmp/upload"), which need not
    ///   be UTF-8
    ///
    /// # Returns
    ///
    /// Returns `Ok(ScpCommand)` if the command is a valid SCP command,
    /// or `Err` if parsing fails.
    ///
    /// # Example
    ///
    /// ```
    /// use bssh::server::scp::{ScpCommand, ScpMode};
    ///
    /// let cmd = ScpCommand::parse("scp -t -r /tmp/upload").unwrap();
    /// assert_eq!(cmd.mode, ScpMode::Sink);
    /// assert!(cmd.recursive);
    /// ```
    pub fn parse(command: impl AsRef<[u8]>) -> Result<Self> {
        let words = words(command.as_ref()).context("The command has an open quote")?;
        let mut words = words.into_iter();
        if words.next().as_deref() != Some(PROGRAM) {
            anyhow::bail!("Not an SCP command");
        }

        let mut mode = None;
        let mut recursive = false;
        let mut preserve_times = false;
        let mut target_is_directory = false;
        let mut verbose = false;
        let mut paths = Vec::new();
        let mut has_flags = true;
        for word in words {
            if !has_flags || !word.starts_with('-') || word == "-" {
                paths.push(word);
                continue;
            }
            if word == "--" {
                has_flags = false;
            }
            // Handle combined flags like "-tpr"
            for flag in word.chars() {
                match flag {
                    't' => mode = Some(ScpMode::Sink),
                    'f' => mode = Some(ScpMode::Source),
                    'r' => recursive = true,
                    'p' => preserve_times = true,
                    'd' => target_is_directory = true,
                    'v' => verbose = true,
                    // Ignore other flags we don't care about
                    _ => {}
                }
            }
        }

        let mode = mode.context("Missing -t or -f flag")?;
        let path = match <[String; 1]>::try_from(paths) {
            Ok([path]) => match path.strip_prefix('~') {
                // Relative paths start at the home of the user.
                Some("") => ".".into(),
                Some(rest) if rest.starts_with('/') => bytes(&format!(".{rest}")),
                _ => bytes(&path),
            },
            Err(paths) if paths.is_empty() => anyhow::bail!("Missing path argument"),
            // Serving only the first one would look like a success.
            Err(_) => anyhow::bail!("Only one path can be served at a time"),
        };

        Ok(Self {
            mode,
            path,
            recursive,
            preserve_times,
            target_is_directory,
            verbose,
        })
    }

    /// Check if a command string is an SCP command, which is one whose first
    /// word is `scp`, also in quotes.
    ///
    /// Everything else that starts an `scp` is an ordinary command, such as
    /// `/usr/bin/scp`, `env scp` or `sh -c scp`.
    pub fn is_scp_command(command: impl AsRef<[u8]>) -> bool {
        let command = command.as_ref();
        match words(command) {
            Ok(words) => words.first().is_some_and(|word| word == PROGRAM),
            // The shell would complain as well, so nothing else is lost.
            Err(_) => {
                let mut words = command.split(u8::is_ascii_whitespace);
                words.find(|word| !word.is_empty()) == Some(PROGRAM.as_bytes())
            }
        }
    }
}

/// The words of a command, in which each character stands for one byte. A shell
/// gives a meaning only to ASCII.
fn words(command: &[u8]) -> Result<Vec<String>, shell_words::ParseError> {
    let command: String = command.iter().copied().map(char::from).collect();
    shell_words::split(&command)
}

/// The path for one of the [`words`].
fn bytes(word: &str) -> PathBuf {
    let bytes = word.chars().filter_map(|char| u8::try_from(char).ok());
    OsString::from_vec(bytes.collect()).into()
}

/// Normalize a path's `..` and `.` components without touching the filesystem.
fn normalize_components(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            Component::RootDir => out.push("/"),
            Component::Prefix(p) => out.push(p.as_os_str()),
        }
    }
    out
}

/// Resolve a client-supplied SCP path against a chroot root.
///
/// Under chroot the client's `/` is the chroot root (OpenSSH `ChrootDirectory`
/// re-rooting semantics, matching `sftp.root`):
///
/// - Both absolute and relative client paths are re-anchored under `root`, so
///   `/subdir` maps to `<root>/subdir` and plain `/` maps to `root`.
/// - A host-looking path such as `/etc/passwd` is confined to
///   `<root>/etc/passwd`, never the host file.
/// - `..` traversal is clamped to `root` (it can never escape).
fn resolve_chroot_scp(requested: &Path, root: &Path, user: &str) -> Result<PathBuf> {
    // Re-anchor the client path under `root`: a leading "/" denotes the chroot
    // root (not a host-absolute path), so absolute and relative paths alike
    // walk from `root`, dropping "." and clamping ".." so traversal cannot
    // escape the chroot.
    let mut resolved = root.to_path_buf();
    for component in requested.components() {
        match component {
            Component::Normal(c) => resolved.push(c),
            Component::CurDir => {}
            Component::ParentDir => {
                // Refuse to pop past the chroot root so traversal cannot
                // escape. `resolved` is always rooted at `root` (initialized
                // to `root`, only extended via `Normal` pushes), so popping
                // when `resolved != root` always stays inside or at `root`.
                if resolved != root {
                    resolved.pop();
                }
            }
            Component::RootDir | Component::Prefix(_) => {}
        }
    }

    if !resolved.starts_with(root) {
        tracing::warn!(
            event = "path_traversal_attempt",
            user = %user,
            requested = %requested.display(),
            resolved = %resolved.display(),
            root = %root.display(),
            "Security: path traversal attempt blocked"
        );
        anyhow::bail!("Access denied: path outside root");
    }

    Ok(resolved)
}

/// Resolve a client-supplied SCP path without a chroot.
///
/// Absolute paths are used verbatim. Relative paths join with `cwd`
/// (the user's home directory). `..` is normalized but not clamped.
/// This matches OpenSSH `scp -t` behavior on a non-restricted account.
fn resolve_no_chroot_scp(requested: &Path, cwd: &Path) -> PathBuf {
    let joined = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        cwd.join(requested)
    };
    normalize_components(&joined)
}

/// A number of a header, which has only digits. `None` also for one that is too
/// large for the size of a file, as with OpenSSH.
fn number(digits: &[u8], radix: u32) -> Option<u64> {
    let digits = std::str::from_utf8(digits).ok()?;
    if digits.starts_with(['+', '-']) {
        return None;
    }
    let number = i64::from_str_radix(digits, radix).ok()?;
    u64::try_from(number).ok()
}

/// The header of a file or directory. The name may be any bytes, but a line
/// break would end the header, so it is written as `scp` of OpenSSH does.
fn header(kind: char, mode: u32, size: u64, name: &OsStr) -> Vec<u8> {
    let mut header = format!("{kind}{mode:04o} {size} ").into_bytes();
    for byte in name.as_bytes() {
        match byte {
            b'\n' => header.extend_from_slice(b"\\^J"),
            byte => header.push(*byte),
        }
    }
    header.push(b'\n');
    header
}

/// SCP server handler.
///
/// Implements the SCP protocol for file transfer operations with
/// security controls to prevent path traversal attacks.
pub struct ScpHandler {
    /// The SCP mode (source or sink).
    mode: ScpMode,
    /// The target path for the operation.
    target_path: PathBuf,
    /// Current user information.
    user_info: UserInfo,
    /// Optional chroot root, and the filter.
    ///
    /// A root confines all transfers to it (chroot semantics). Without one, SCP
    /// runs without chroot: absolute paths are honored
    /// verbatim and relative paths resolve from `cwd`. This matches OpenSSH.
    area: Area,
    /// Base directory for resolving relative client paths.
    ///
    /// Set to the chroot root when chroot is enabled, or to the user's home
    /// directory when chroot is disabled.
    cwd: PathBuf,
    /// Whether recursive mode is enabled.
    recursive: bool,
    /// Whether to preserve times.
    preserve_times: bool,
    /// Whether the client signaled the destination is a directory (`-d`/`-r`).
    ///
    /// Used by `receive_file` to decide whether to append the source filename
    /// to a single-file destination.
    target_is_directory: bool,
    /// The times of the next file.
    stored_times: Option<Times>,
    /// Something was not transferred, and one of both sides has told the other.
    has_errors: bool,
}

impl ScpHandler {
    /// Create a new SCP handler.
    ///
    /// # Arguments
    ///
    /// * `mode` - The SCP mode (source or sink)
    /// * `target_path` - The target path for the operation
    /// * `user_info` - Information about the authenticated user
    /// * `root_dir` - Optional chroot root. When `None`, no chroot is applied.
    /// * `home_dir` - The user's home directory; used as the base for relative
    ///   paths when chroot is disabled.
    pub fn new(
        mode: ScpMode,
        target_path: PathBuf,
        user_info: UserInfo,
        root_dir: Option<PathBuf>,
        home_dir: PathBuf,
    ) -> Self {
        let cwd = root_dir.clone().unwrap_or_else(|| home_dir.clone());

        tracing::debug!(
            user = %user_info.username,
            mode = %mode,
            path = %loggable(&target_path.to_string_lossy()),
            chroot = ?root_dir.as_ref().map(|p| p.display().to_string()),
            cwd = %cwd.display(),
            "Creating SCP handler"
        );

        Self {
            mode,
            target_path,
            user_info,
            area: Area {
                root: root_dir,
                gate: TransferGate::default(),
                audit: FileReporter::default(),
            },
            cwd,
            recursive: false,
            preserve_times: false,
            target_is_directory: false,
            stored_times: None,
            has_errors: false,
        }
    }

    /// Ask `gate` for each file and directory.
    pub fn with_filter(mut self, gate: TransferGate) -> Self {
        self.area.gate = gate;
        self
    }

    /// Write the results of operations to the audit log.
    pub(super) fn with_audit(mut self, audit: FileReporter) -> Self {
        self.area.audit = audit;
        self
    }

    /// Create a handler from a parsed SCP command.
    pub fn from_command(
        cmd: &ScpCommand,
        user_info: UserInfo,
        root_dir: Option<PathBuf>,
        home_dir: PathBuf,
    ) -> Self {
        let mut handler = Self::new(cmd.mode, cmd.path.clone(), user_info, root_dir, home_dir);
        handler.recursive = cmd.recursive;
        handler.preserve_times = cmd.preserve_times;
        handler.target_is_directory = cmd.target_is_directory;
        handler
    }

    /// Resolve a client path to an absolute filesystem path.
    ///
    /// Behavior depends on whether a chroot `root_dir` is configured.
    ///
    /// ## With chroot (`root_dir = Some(root)`):
    /// - The client's `/` is the chroot root, so both absolute and relative
    ///   client paths are re-anchored under `root` (OpenSSH `ChrootDirectory`
    ///   semantics, matching `sftp.root`): `/subdir` resolves to
    ///   `<root>/subdir`, and a host-looking `/etc/passwd` is confined to
    ///   `<root>/etc/passwd`.
    /// - `..` traversal is clamped to `root` (cannot escape).
    /// - Symbolic links are followed, also to a place that does not exist, and
    ///   the result must be inside `root`.
    ///
    /// ## Without chroot (`root_dir = None`):
    /// - Absolute paths are used verbatim.
    /// - Relative paths are joined with `cwd` (user home directory).
    /// - Filesystem permissions remain the access boundary, matching OpenSSH.
    pub fn resolve_path(&self, path: &Path) -> Result<PathBuf> {
        let resolved = self.host_path(path)?;
        let resolved = match self.area.root.as_deref() {
            Some(root) => resolve_inside(root, &resolved)
                .context("Access denied: symlink target outside root")?,
            None => std::fs::canonicalize(&resolved).unwrap_or(resolved),
        };
        tracing::trace!(
            requested = %path.display(),
            resolved = %resolved.display(),
            "Resolved path"
        );
        Ok(resolved)
    }

    /// The path on the host for one of a client, with links as they are.
    fn host_path(&self, path: &Path) -> Result<PathBuf> {
        match self.area.root.as_deref() {
            Some(root) => resolve_chroot_scp(path, root, &self.user_info.username),
            None => Ok(resolve_no_chroot_scp(path, &self.cwd)),
        }
    }

    /// What the client asked for.
    fn target(&self) -> Result<Target> {
        Ok(Target {
            path: self.host_path(&self.target_path)?,
            shown: self.target_path.clone(),
        })
    }

    /// Run the SCP protocol.
    ///
    /// This method handles the main SCP protocol loop, reading commands
    /// from the client and sending/receiving files accordingly.
    ///
    /// # Arguments
    ///
    /// * `input` - The data from the client
    /// * `output` - The SSH channel for the data to the client
    ///
    /// # Returns
    ///
    /// Returns the exit code (0 for success, non-zero for failure).
    pub async fn run(mut self, input: ClientInput, output: &ChannelOutput) -> i32 {
        let mut input = Reader {
            input,
            data: Bytes::new(),
        };
        tracing::info!(
            user = %self.user_info.username,
            mode = %self.mode,
            path = %loggable(&self.target_path.to_string_lossy()),
            recursive = %self.recursive,
            "Starting SCP session"
        );

        let result = match self.mode {
            ScpMode::Sink => self.run_sink(output, &mut input).await,
            ScpMode::Source => self.run_source(output, &mut input).await,
        };

        match result {
            Ok(()) => {
                tracing::info!(
                    user = %self.user_info.username,
                    mode = %self.mode,
                    "SCP session completed successfully"
                );
                0
            }
            Err(e) => {
                tracing::error!(
                    user = %self.user_info.username,
                    mode = %self.mode,
                    error = %e,
                    "SCP session failed"
                );
                1
            }
        }
    }

    /// Run sink mode (receive files from client).
    async fn run_sink(&mut self, output: &ChannelOutput, input: &mut Reader) -> Result<()> {
        let mut top = self.target()?;
        let is_directory = match self.is_target_directory(&top.path).await {
            Ok(is_directory) => is_directory,
            Err(problem) => {
                not_received(&self.area.audit, &top.path, &problem);
                return self.refuse_path(output, problem).await;
            }
        };
        if !is_directory && self.target_path.as_os_str().as_bytes().ends_with(b"/") {
            // `name/` is no name for a new file. The system says so.
            top.path.push("");
        }

        // Send initial ready signal
        self.send_ok(output).await?;

        // The directories that the client is in, without the target.
        let mut entered: Vec<Entered> = Vec::new();

        loop {
            // Read until we have a complete line or command
            let line = match input.line().await {
                Ok(Some(line)) => line,
                Ok(None) => break, // EOF
                Err(e) => return self.end_with_error(output, e).await,
            };

            if line.is_empty() {
                continue;
            }

            let first_byte = line[0];
            let text = String::from_utf8_lossy(&line[1..]);

            match first_byte {
                b'C' | b'D' => {
                    let (mode, size, name) = match Self::parse_header(&line) {
                        Ok(header) => header,
                        Err(e) => return self.end_with_error(output, e).await,
                    };
                    // The target is a directory for the files, or the new name
                    // of the only one.
                    let target = match entered.last() {
                        Some(directory) => directory.target.join(name),
                        None if is_directory => top.join(name),
                        None => top.clone(),
                    };
                    // Without `-d`, the client does not know whether its target
                    // is a directory, and a refusal does not say so.
                    let refused = match entered.is_empty() && !self.target_is_directory {
                        true => top.shown.clone(),
                        false => target.shown.clone(),
                    };
                    if first_byte == b'C' {
                        self.receive_file(mode, size, target, &refused, output, input)
                            .await?;
                        continue;
                    }
                    if !self.recursive {
                        let error = anyhow::anyhow!("Recursive mode not enabled");
                        return self.end_with_error(output, error).await;
                    }
                    let shown = target.shown.clone();
                    match self.enter_directory(mode, target).await {
                        Ok(directory) => {
                            entered.push(directory);
                            self.send_ok(output).await?;
                        }
                        // The client leaves it out then.
                        Err(Problem::Refused) => {
                            self.report(output, &refused, &Problem::Refused).await?;
                        }
                        Err(problem) => self.report(output, &shown, &problem).await?,
                    }
                }
                b'E' => {
                    // End of directory
                    if let Some(Entered {
                        target,
                        mode,
                        times,
                    }) = entered.pop()
                        && let Err(problem) = self.leave_directory(target.path, mode, times).await
                    {
                        self.report(output, &target.shown, &problem).await?;
                        continue;
                    }
                    self.send_ok(output).await?;
                }
                b'T' => {
                    // Preserve times: T<mtime> 0 <atime> 0
                    if self.preserve_times {
                        self.stored_times = match Self::parse_times(&text) {
                            Ok(times) => Some(times),
                            Err(e) => return self.end_with_error(output, e).await,
                        };
                    }
                    self.send_ok(output).await?;
                }
                SCP_WARNING => {
                    // The client could not open a file and goes on with the next.
                    tracing::warn!("SCP client error: {text}");
                    self.has_errors = true;
                }
                SCP_ERROR => anyhow::bail!("Client error: {text}"),
                _ => {
                    tracing::warn!("Unknown SCP command: {:?}", line.escape_ascii());
                    let error = anyhow::anyhow!("Unknown command");
                    return self.end_with_error(output, error).await;
                }
            }
        }

        if !entered.is_empty() {
            anyhow::bail!("Connection closed inside a directory");
        }
        self.result()
    }

    /// Whether the files go into the target. Otherwise it is the name of the only
    /// one.
    ///
    /// # Errors
    ///
    /// The target is outside the root, or has to be a directory and is none. The
    /// filter decides later for each file, and somebody who may not look at the
    /// target does not learn what it is.
    async fn is_target_directory(&self, path: &Path) -> Result<bool, Problem> {
        let (area, path) = (self.area.clone(), path.to_path_buf());
        let has_to_be = self.target_is_directory;
        blocking(move || {
            let find = || area.find(Operation::Upload, &path, Last::Follow);
            let is_directory = match area.root {
                None => path.is_dir(),
                Some(_) => {
                    let stat = find()?.stat(Last::Follow);
                    stat.is_ok_and(|stat| is_type(&stat, SFlag::S_IFDIR))
                }
            };
            if is_directory || !has_to_be {
                return Ok(is_directory);
            }
            let place = match find() {
                Err(Problem::Refused) => return Ok(true),
                place => place?,
            };
            if !area.gate.would_allow(Operation::Stat, &place.names, None) {
                return Ok(true);
            }
            // The error for a missing one is that of the system.
            place.stat(Last::Follow)?;
            Err(Errno::ENOTDIR.into())
        })
        .await
    }

    /// The end of a transfer that went on to its end.
    fn result(&self) -> Result<()> {
        anyhow::ensure!(!self.has_errors, "Not all files were transferred");
        Ok(())
    }

    /// The mode, the size and the name of a file or directory header:
    /// `C<mode> <size> <name>`.
    fn parse_header(header: &[u8]) -> Result<(u32, u64, &OsStr)> {
        let parts: Vec<&[u8]> = header[1..].splitn(3, |byte| *byte == b' ').collect();
        let [mode, size, name] = parts[..] else {
            anyhow::bail!("Invalid header");
        };
        let mode = number(mode, 8).and_then(|mode| u32::try_from(mode).ok());
        let mode = mode.context("Invalid mode")?;
        let size = number(size, 10).context("Invalid size")?;

        // Security: validate the name
        if name.is_empty() || name.contains(&b'/') || name == b".." || name == b"." {
            anyhow::bail!("Invalid filename");
        }
        // Security: mask mode to only allow standard permission bits
        // Prevents setuid (04000), setgid (02000), and sticky (01000) bits
        Ok((mode & 0o777, size, OsStr::from_bytes(name)))
    }

    /// Receive a single file.
    ///
    /// The client learns of an error of the file, and goes on with the next
    /// one. Any other error ends the transfer. `refused` is the name for a file
    /// that the filter refuses.
    async fn receive_file(
        &mut self,
        mode: u32,
        size: u64,
        target: Target,
        refused: &Path,
        output: &ChannelOutput,
        input: &mut Reader,
    ) -> Result<()> {
        let times = self.stored_times.take();
        let Target { path, shown } = target;
        tracing::info!(
            user = %self.user_info.username,
            path = %path.display(),
            size = %size,
            mode = format!("{:04o}", mode),
            "Receiving file"
        );

        // The client sends the data only after it knows that there is a place
        // for them.
        let (area, new, keeps) = (self.area.clone(), path.clone(), self.preserve_times);
        let create = move || {
            let result = Self::create_file(&area, &new, mode, size, keeps);
            let audit = FileAudit::open(&area.audit, &new, true, &result, |it| &it.0);
            Ok((result?, audit))
        };
        let ((file, mode), mut audit) = match blocking(create).await {
            Ok(created) => created,
            Err(Problem::Refused) => {
                return self.report(output, refused, &Problem::Refused).await;
            }
            Err(problem) => return self.report(output, &shown, &problem).await,
        };
        let mut file = File::from_std(file);
        self.send_ok(output).await?;

        // Receive file data
        let mut remaining = size;
        let mut received = Ok(());
        let mut written = Ok(());
        while remaining > 0 && written.is_ok() {
            let data = match input.part_of(remaining).await {
                Ok(data) => data,
                Err(error) => {
                    received = Err(error);
                    break;
                }
            };
            remaining -= data.len() as u64;
            written = file.write_all(&data).await;
        }
        if written.is_ok() {
            written = file.flush().await;
        }
        match &written {
            Ok(()) => audit.written(size - remaining),
            Err(error) => {
                // A part of the last data can be in the file.
                audit.written(file.stream_position().await.unwrap_or(0));
                audit.failed(error);
            }
        }
        received?;
        // The client sends the rest nevertheless.
        input.skip(remaining).await?;

        let changes = Self::changes(mode, times);
        let file = file.into_std().await;
        let finished = blocking(move || {
            written?;
            changes.apply(&Changed::File(file.as_fd()))?;
            // Some file systems tell only now that there is no room.
            Ok(nix::unistd::close(file)?)
        });
        let finished = finished.await;
        if let Err(problem) = &finished {
            audit.failed(problem);
        }

        // After the data, the client tells whether it could read the whole file,
        // and goes on with the next one.
        if let Some(message) = input.answer().await? {
            tracing::warn!(path = %path.display(), %message, "The client could not read all");
            audit.failed(&"The client could not read the whole file");
            self.has_errors = true;
        }
        audit.close(None);
        if let Err(problem) = finished {
            return self.report(output, &shown, &problem).await;
        }

        // Send success
        self.send_ok(output).await?;

        tracing::info!(
            user = %self.user_info.username,
            path = %path.display(),
            "File received successfully"
        );

        Ok(())
    }

    /// What is set after the content.
    fn changes(mode: Option<u32>, times: Option<Times>) -> Changes {
        Changes {
            mode,
            times: times.map(|times| (times.accessed, times.modified)),
            ..Changes::default()
        }
    }

    /// Open the file at `path` for new content of this `size`. The result has
    /// the mode that the file gets after its content.
    ///
    /// As with OpenSSH, a file that is there keeps its mode unless `keeps_mode`,
    /// and a new one gets that of the client less the mask of the server. It is
    /// never open to more users than that, also not before its content is
    /// complete.
    fn create_file(
        area: &Area,
        path: &Path,
        mode: u32,
        size: u64,
        keeps_mode: bool,
    ) -> Result<(std::fs::File, Option<u32>), Problem> {
        // The name may be that of a link.
        let place = area.find(Operation::Upload, path, Last::Follow)?;
        let mut review = area.gate.review();
        review.check(Operation::Upload, &place.names, None, Some(size))?;
        if keeps_mode {
            review.check(Operation::SetStat, &place.names, None, Some(size))?;
        }
        review.finish();

        let is_new = place.stat(Last::Follow).is_err();
        let until_filled = mode | 0o200;
        let flags = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_TRUNC;
        let file = place.open_new(flags, until_filled)?;
        let mode = if keeps_mode {
            Some(mode)
        } else if is_new && mode != until_filled {
            Some(mode & permissions(&fstat(&file)?))
        } else {
            None
        };
        Ok((file, mode))
    }

    /// Enter a directory (create if needed).
    async fn enter_directory(&mut self, mode: u32, target: Target) -> Result<Entered, Problem> {
        tracing::debug!(
            user = %self.user_info.username,
            path = %target.path.display(),
            mode = format!("{:04o}", mode),
            "Entering directory"
        );
        let times = self.stored_times.take();
        let (area, keeps_mode) = (self.area.clone(), self.preserve_times);
        let event = (area.audit).begin(EventType::DirectoryCreated, &target.path, None);
        let mut is_created = false;
        let enter = move |is_created: &mut bool| {
            // The name may be that of a link.
            let place = area.find(Operation::CreateDir, &target.path, Last::Follow)?;
            // Without a filter, creating it tells whether it exists. With one, the
            // answer tells it only to those who may look.
            let is_new = !area.gate.is_active()
                || !area.gate.would_allow(Operation::Stat, &place.names, None)
                || place.stat(Last::Follow).is_err();
            let mut review = area.gate.review();
            if is_new {
                review.check(Operation::CreateDir, &place.names, None, None)?;
            }
            if keeps_mode {
                review.check(Operation::SetStat, &place.names, None, None)?;
            }
            review.finish();

            // Without the bits of the owner, nothing could be put into it.
            let until_filled = mode | 0o700;
            let created = match is_new {
                true => place.create_directory(until_filled),
                false => Err(Errno::EEXIST.into()),
            };
            *is_created = created.is_ok();
            let later = match created {
                Ok(()) if keeps_mode => Some(mode),
                Ok(()) if mode != until_filled => {
                    Some(mode & permissions(&place.stat(Last::Follow)?))
                }
                Ok(()) => None,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if !is_type(&place.stat(Last::Follow)?, SFlag::S_IFDIR) {
                        return Err(Errno::ENOTDIR.into());
                    }
                    keeps_mode.then_some(mode)
                }
                Err(error) => return Err(error.into()),
            };
            Ok(Entered {
                target,
                mode: later,
                times,
            })
        };
        blocking(move || {
            let result = enter(&mut is_created);
            if is_created || result.is_err() {
                event.end(&result, None);
            }
            result
        })
        .await
    }

    /// Give a directory its times and mode, which its content would have
    /// changed or needed.
    async fn leave_directory(
        &self,
        path: PathBuf,
        mode: Option<u32>,
        times: Option<Times>,
    ) -> Result<(), Problem> {
        if mode.is_none() && times.is_none() {
            return Ok(());
        }
        let area = self.area.clone();
        // The mode without `-p` belongs to a directory that was made here.
        let operation = match self.preserve_times {
            true => Operation::SetStat,
            false => Operation::CreateDir,
        };
        let event = (area.audit).begin(EventType::AttributesChanged, &path, None);
        let leave = move || {
            let place = area.find(operation, &path, Last::Follow)?;
            // This was reported at the begin of the directory.
            if !area.gate.would_allow(operation, &place.names, None) {
                return Err(Problem::Refused);
            }
            Ok(Self::changes(mode, times).apply(&Changed::Place(&place))?)
        };
        blocking(move || {
            let result = leave();
            // Without `-p`, the mode is a part of the creation.
            if operation == Operation::SetStat || result.is_err() {
                event.end(&result, None);
            }
            result
        })
        .await
    }

    /// The times of a header, which follow its `T`:
    /// `<mtime> <microseconds> <atime> <microseconds>`.
    fn parse_times(times: &str) -> Result<Times> {
        let parts = times.split_whitespace().map(str::parse::<i64>);
        let parts: Vec<i64> = parts.collect::<Result<_, _>>().context("Invalid times")?;
        let time = |seconds: i64, microseconds: i64| {
            let is_valid = seconds >= 0 && (0..1_000_000).contains(&microseconds);
            is_valid.then(|| TimeSpec::new(seconds as _, (microseconds * 1000) as _))
        };
        let times = match parts[..] {
            [modified, modified_micros, accessed, accessed_micros] => {
                time(modified, modified_micros).zip(time(accessed, accessed_micros))
            }
            _ => None,
        };
        let (modified, accessed) = times.context("Invalid times")?;
        Ok(Times { accessed, modified })
    }

    /// Run source mode (send files to client).
    async fn run_source(&mut self, output: &ChannelOutput, input: &mut Reader) -> Result<()> {
        // Wait for ready signal from client
        if let Some(message) = input.answer().await? {
            anyhow::bail!("Client error: {message}");
        }

        // Resolve the source path, and check if it exists
        let target = self.target()?;
        let (area, path) = (self.area.clone(), target.path.clone());
        let recursive = self.recursive;
        let found = blocking(move || Self::look(&area, &path, recursive)).await;
        let (place, is_directory) = match found {
            Ok((place, Some(is_directory))) => (place, is_directory),
            Ok((_, None)) => {
                self.warn(output, &target.shown, NOT_REGULAR).await?;
                anyhow::bail!("{NOT_REGULAR}");
            }
            Err(problem) => return self.refuse_path(output, problem).await,
        };
        if is_directory {
            self.send_directory(output, place, target, input).await?;
        } else {
            self.send_file(output, place, &target.shown, input).await?;
        }
        self.result()
    }

    /// Find something to send, and whether it is a directory. That is `None` for
    /// what is neither a directory nor a regular file.
    fn look(area: &Area, path: &Path, recursive: bool) -> Result<(Place, Option<bool>), Problem> {
        let result = Self::look_at(area, path, recursive);
        not_sent(&area.audit, path, &result);
        result
    }

    fn look_at(
        area: &Area,
        path: &Path,
        recursive: bool,
    ) -> Result<(Place, Option<bool>), Problem> {
        let place = area.find(Operation::Download, path, Last::Follow)?;
        let refuse = |operation| area.gate.check(operation, &place.names, None);
        let stat = match place.stat(Last::Follow) {
            Ok(stat) => stat,
            Err(error) => {
                // Whether it exists is no answer for a name that is refused.
                refuse(Operation::Download)?;
                return Err(error.into());
            }
        };
        // Neither is what it is instead.
        let kind = if is_type(&stat, SFlag::S_IFREG) {
            Some(false)
        } else if is_type(&stat, SFlag::S_IFDIR) {
            if !recursive {
                refuse(Operation::ListDir)?;
                return Err(Errno::EISDIR.into());
            }
            Some(true)
        } else {
            refuse(Operation::Download)?;
            None
        };
        Ok((place, kind))
    }

    /// Whether the client agrees to the last header. Otherwise it leaves out
    /// this file or directory, and has said why.
    async fn is_accepted(&mut self, shown: &Path, input: &mut Reader) -> Result<bool> {
        let Some(message) = input.answer().await? else {
            return Ok(true);
        };
        tracing::warn!(path = %shown.display(), %message, "The client refuses a file");
        self.has_errors = true;
        Ok(false)
    }

    /// Announce a file or directory. The result is that of [`Self::is_accepted`].
    ///
    /// The name is the one that the client asked for, also if it is that of a
    /// link, because the client compares them. A path such as `.` has only a name
    /// on the host.
    async fn announce(
        &mut self,
        output: &ChannelOutput,
        kind: char,
        stat: &FileStat,
        size: u64,
        (shown, path): (&Path, &Path),
        input: &mut Reader,
    ) -> Result<bool> {
        // Send time if preserving
        if self.preserve_times {
            self.send_data(output, times_header(stat).as_bytes())
                .await?;
            if !self.is_accepted(shown, input).await? {
                return Ok(false);
            }
        }
        let name = shown.file_name().or(path.file_name()).unwrap_or_default();
        let header = header(kind, permissions(stat), size, name);
        self.send_data(output, &header).await?;
        self.is_accepted(shown, input).await
    }

    /// Send a single file to the client. It learns of an error of the file. Any
    /// other error ends the transfer.
    async fn send_file(
        &mut self,
        output: &ChannelOutput,
        place: Place,
        shown: &Path,
        input: &mut Reader,
    ) -> Result<()> {
        let gate = self.area.gate.clone();
        let path = place.names.path().to_path_buf();
        let audit = self.area.audit.clone();
        // Before the header, so that the client creates no file in vain.
        let open = move |place: &Place| {
            // A file that the filter refuses by its name is not opened. For its
            // size, the one of the open file counts.
            let names = &place.names;
            if gate.uses_sizes() {
                let size = regular_size(&place.stat(Last::Follow)?);
                gate.review()
                    .check(Operation::Download, names, None, size)?;
            } else {
                gate.check(Operation::Download, names, None)?;
            }
            let file = place.open(OFlag::O_RDONLY)?;
            let stat = fstat(&file)?;
            if gate.uses_sizes() {
                gate.check(Operation::Download, names, regular_size(&stat))?;
            }
            Ok((file, stat))
        };
        let open = move || {
            let result = open(&place);
            let audit = FileAudit::open(&audit, &place.names, false, &result, |it| &it.0);
            Ok((result?, audit))
        };
        let ((file, stat), mut audit) = match blocking(open).await {
            Ok(opened) => opened,
            Err(problem) => return self.report(output, shown, &problem).await,
        };
        let mut file = File::from_std(file);
        let size = u64::try_from(stat.st_size).unwrap_or(0);

        tracing::info!(
            user = %self.user_info.username,
            path = %path.display(),
            size = %size,
            "Sending file"
        );
        let names = (shown, &*path);
        if !self
            .announce(output, 'C', &stat, size, names, input)
            .await?
        {
            audit.failed(&"The client refused the file");
            return Ok(());
        }

        // Exactly as many bytes as announced, also if the file changes meanwhile
        // or cannot be read: the client waits for all of them.
        let mut buffer = vec![0u8; BUFFER_SIZE];
        let mut remaining = size;
        let mut failure = None;
        while remaining > 0 {
            let count = usize::try_from(remaining).unwrap_or(usize::MAX);
            let part = &mut buffer[..count.min(BUFFER_SIZE)];
            let mut count = part.len();
            if failure.is_none() {
                failure = match file.read(part).await {
                    Ok(0) => Some("The file became shorter while it was sent".to_string()),
                    Ok(read) => {
                        count = read;
                        audit.read(size - remaining, read as u64);
                        None
                    }
                    Err(error) => Some(reason(&error.into())),
                };
                if let Some(reason) = &failure {
                    audit.failed(reason);
                    part.fill(0);
                }
            }
            let sending = self.send_data(output, &part[..count]);
            input.input.during(sending).await?;
            remaining -= count as u64;
        }

        // Tell whether these were the bytes of the file
        match &failure {
            None => self.send_ok(output).await?,
            Some(reason) => self.warn(output, shown, reason).await?,
        }

        // Wait for final acknowledgment
        let is_accepted = self.is_accepted(shown, input).await?;
        if !is_accepted {
            audit.failed(&"The client could not write the file");
        }
        audit.close(None);
        if is_accepted && failure.is_none() {
            tracing::info!(
                user = %self.user_info.username,
                path = %path.display(),
                "File sent successfully"
            );
        }

        Ok(())
    }

    /// Send a directory and everything in it. The client learns of an entry that
    /// cannot be sent, and gets the others.
    async fn send_directory(
        &mut self,
        output: &ChannelOutput,
        place: Place,
        target: Target,
        input: &mut Reader,
    ) -> Result<()> {
        // The directories that the client has entered, as many as a path can have.
        let mut sent = Vec::new();
        self.begin_directory(output, place, target, &mut sent, input)
            .await?;
        while let Some(last) = sent.pop() {
            let (last, entry) = last.next().await?;
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    let result = Err::<(), _>(error.into());
                    let audit = &self.area.audit;
                    audit.done(EventType::DirectoryListed, &last.names, None, &result);
                    if let Err(problem) = result {
                        self.report(output, &last.target.shown, &problem).await?;
                    }
                    None
                }
            };
            let Some((name, stat)) = entry else {
                // Send end of directory marker
                self.send_data(output, b"E\n").await?;
                self.is_accepted(&last.target.shown, input).await?;
                continue;
            };
            let target = last.target.join(&name);
            let directory = last.listing.as_fd().try_clone_to_owned()?;
            let entry = Place::entry(directory, &last.names, &name);
            sent.push(last);
            let is_link = matches!(&stat, Ok(stat) if is_type(stat, SFlag::S_IFLNK));
            let kind = match stat {
                Ok(stat) if is_type(&stat, SFlag::S_IFLNK) => {
                    let entered = sent.iter().map(|directory| directory.id).collect();
                    self.follow(&target.path, entered).await
                }
                Ok(_) if is_too_long(entry.names.path()) => Err(Errno::ENAMETOOLONG.into()),
                Ok(stat) if is_type(&stat, SFlag::S_IFDIR) => Ok((entry, Some(true))),
                Ok(stat) if is_type(&stat, SFlag::S_IFREG) => Ok((entry, Some(false))),
                // What it is is no answer for a name that is refused.
                Ok(_) => {
                    let gate = &self.area.gate;
                    let checked = gate.check(Operation::Download, &entry.names, None);
                    checked.map(|()| (entry, None)).map_err(Problem::from)
                }
                Err(error) => Err(error.into()),
            };
            // `look` has done this for links.
            if !is_link {
                not_sent(&self.area.audit, &target.path, &kind);
            }
            match kind {
                Ok((place, Some(true))) => {
                    self.begin_directory(output, place, target, &mut sent, input)
                        .await?;
                }
                Ok((place, Some(false))) => {
                    self.send_file(output, place, &target.shown, input).await?;
                }
                Ok((_, None)) => self.warn(output, &target.shown, NOT_REGULAR).await?,
                Err(problem) => self.report(output, &target.shown, &problem).await?,
            }
        }
        Ok(())
    }

    /// What a link in a directory leads to, as OpenSSH sends it. The rules and the
    /// root hold as for a path that the client asks for.
    ///
    /// # Errors
    ///
    /// Also a link to one of the directories in `entered`, whose content is
    /// just being sent. OpenSSH sends it again and again, until a path has too many
    /// links for the system.
    async fn follow(
        &self,
        path: &Path,
        entered: Vec<(libc::dev_t, libc::ino_t)>,
    ) -> Result<(Place, Option<bool>), Problem> {
        let (area, path) = (self.area.clone(), path.to_path_buf());
        blocking(move || {
            let (place, kind) = Self::look(&area, &path, true)?;
            if kind == Some(true) {
                let id = id(&place.stat(Last::Follow)?);
                if entered.contains(&id) {
                    // Somebody who may not list it does not learn what it is.
                    area.gate.check(Operation::ListDir, &place.names, None)?;
                    let result = Err(Errno::ELOOP.into());
                    not_sent(&area.audit, &path, &result);
                    return result;
                }
            }
            Ok((place, kind))
        })
        .await
    }

    /// Announce a directory, and add it to `sent`. If it is left out with
    /// everything in it, one side has told the other why.
    async fn begin_directory(
        &mut self,
        output: &ChannelOutput,
        place: Place,
        target: Target,
        sent: &mut Vec<Sent>,
        input: &mut Reader,
    ) -> Result<()> {
        let gate = self.area.gate.clone();
        let audit = &self.area.audit;
        let event = audit.begin(EventType::DirectoryListed, &place.names, None);
        let open = move || {
            gate.check(Operation::ListDir, &place.names, None)?;
            let listing = Listing::new(place.open_directory()?)?;
            let stat = fstat(&listing)?;
            // The place keeps the directory open that this one is in.
            Ok((place.names, listing, stat))
        };
        let (names, listing, stat) = match blocking(event.record(open)).await {
            Ok(opened) => opened,
            Err(problem) => {
                return self.report(output, &target.shown, &problem).await;
            }
        };
        let path = names.path();

        tracing::debug!(
            user = %self.user_info.username,
            path = %path.display(),
            "Sending directory"
        );
        let shown = (&*target.shown, path);
        if self.announce(output, 'D', &stat, 0, shown, input).await? {
            sent.push(Sent {
                names,
                target,
                id: id(&stat),
                listing,
                next: Vec::new().into_iter(),
            });
        }
        Ok(())
    }

    /// Send data to the channel.
    async fn send_data(&self, output: &ChannelOutput, data: &[u8]) -> Result<()> {
        output
            .send(OutputStream::Stdout, Bytes::copy_from_slice(data))
            .await
            .context("Failed to send data")
    }

    /// Send OK status.
    async fn send_ok(&self, output: &ChannelOutput) -> Result<()> {
        self.send_data(output, &[SCP_OK]).await
    }

    /// Tell the client why the transfer ends, which is an error of the protocol.
    async fn end_with_error(&self, output: &ChannelOutput, error: anyhow::Error) -> Result<()> {
        let message = format!("{}scp: {error}\n", char::from(SCP_ERROR));
        self.send_data(output, message.as_bytes()).await?;
        Err(error)
    }

    /// Tell the client what is wrong with one file or directory. The transfer
    /// goes on, and ends with a failure.
    async fn report(
        &mut self,
        output: &ChannelOutput,
        shown: &Path,
        problem: &Problem,
    ) -> Result<()> {
        tracing::debug!(path = ?shown, "{problem}");
        self.warn(output, shown, &reason(problem)).await
    }

    /// Like [`Self::report`], with a reason of the server itself.
    async fn warn(&mut self, output: &ChannelOutput, shown: &Path, reason: &str) -> Result<()> {
        self.has_errors = true;
        tracing::warn!(
            user = %self.user_info.username,
            path = %loggable(&shown.to_string_lossy()),
            "SCP cannot transfer a file: {reason}"
        );
        let path = shown.to_string_lossy().replace('\n', "\\^J");
        let message = format!("{}scp: {path}: {reason}\n", char::from(SCP_WARNING));
        self.send_data(output, message.as_bytes()).await
    }

    /// Tell the client why the path that it asked for cannot be used, which
    /// ends the transfer.
    async fn refuse_path(&mut self, output: &ChannelOutput, problem: Problem) -> Result<()> {
        let path = self.target_path.clone();
        self.report(output, &path, &problem).await?;
        Err(problem.into())
    }
}

/// Report that nothing is received, and why.
fn not_received(audit: &FileReporter, path: &Path, problem: &Problem) {
    let reason = std::io::Error::other(problem.to_string());
    if !matches!(problem, Problem::Refused) {
        let result = Err::<(), _>(reason.into());
        audit.done(EventType::FileOpenWrite, path, None, &result);
    }
}

/// Report something that is not sent, and why.
fn not_sent(audit: &FileReporter, path: &Path, found: &Result<(Place, Option<bool>), Problem>) {
    let kind = EventType::FileOpenRead;
    match found {
        Ok((_, Some(_))) => {}
        Ok((_, None)) => {
            let error = std::io::Error::other(NOT_REGULAR);
            audit.done(kind, path, None, &Err::<(), _>(error.into()));
        }
        Err(_) => audit.done(kind, path, None, found),
    }
}

/// What tells a file from all others.
fn id(stat: &FileStat) -> (libc::dev_t, libc::ino_t) {
    (stat.st_dev, stat.st_ino)
}

/// The permission bits that the protocol has.
fn permissions(stat: &FileStat) -> u32 {
    // The type of `st_mode` depends on the system.
    #[allow(clippy::useless_conversion)]
    let mode = u32::from(stat.st_mode);
    mode & 0o777
}

/// Only files and directories can be copied.
const NOT_REGULAR: &str = "Not a regular file";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scp_command_parse_sink() {
        let cmd = ScpCommand::parse("scp -t /tmp/upload").unwrap();
        assert_eq!(cmd.mode, ScpMode::Sink);
        assert_eq!(cmd.path, PathBuf::from("/tmp/upload"));
        assert!(!cmd.recursive);
        assert!(!cmd.preserve_times);
    }

    #[test]
    fn test_scp_command_parse_source() {
        let cmd = ScpCommand::parse("scp -f /home/user/file.txt").unwrap();
        assert_eq!(cmd.mode, ScpMode::Source);
        assert_eq!(cmd.path, PathBuf::from("/home/user/file.txt"));
    }

    #[test]
    fn test_scp_command_parse_recursive() {
        let cmd = ScpCommand::parse("scp -r -t /tmp/upload").unwrap();
        assert_eq!(cmd.mode, ScpMode::Sink);
        assert!(cmd.recursive);
    }

    #[test]
    fn test_scp_command_parse_preserve_times() {
        let cmd = ScpCommand::parse("scp -p -t /tmp/upload").unwrap();
        assert_eq!(cmd.mode, ScpMode::Sink);
        assert!(cmd.preserve_times);
    }

    #[test]
    fn test_scp_command_parse_combined_flags() {
        let cmd = ScpCommand::parse("scp -rpt /tmp/upload").unwrap();
        assert_eq!(cmd.mode, ScpMode::Sink);
        assert!(cmd.recursive);
        assert!(cmd.preserve_times);
    }

    #[test]
    fn test_scp_command_parse_all_flags() {
        let cmd = ScpCommand::parse("scp -r -p -d -v -t /tmp/upload").unwrap();
        assert_eq!(cmd.mode, ScpMode::Sink);
        assert!(cmd.recursive);
        assert!(cmd.preserve_times);
        assert!(cmd.target_is_directory);
        assert!(cmd.verbose);
    }

    #[test]
    fn test_scp_command_parse_missing_mode() {
        let result = ScpCommand::parse("scp /tmp/upload");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("-t or -f"));
    }

    #[test]
    fn test_scp_command_parse_missing_path() {
        let result = ScpCommand::parse("scp -t");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("path"));
    }

    #[test]
    fn test_scp_command_parse_not_scp() {
        let result = ScpCommand::parse("ls -la");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Not an SCP"));
    }

    #[test]
    fn paths_are_words_of_a_shell() {
        for (command, path) in [
            ("scp -t 'a b'", "a b"),
            ("scp -t \"/a b/it's\"", "/a b/it's"),
            ("scp -r -t a\\ b", "a b"),
            ("scp -f -- -name", "-name"),
            ("scp -t -", "-"),
            ("scp\t-f\t*.txt", "*.txt"),
            ("'scp' -f $HOME", "$HOME"),
            ("scp -t ~", "."),
            ("scp -t ~/a", "./a"),
            ("scp -t ~other/a", "~other/a"),
            // These run no other command.
            ("scp -f a;id", "a;id"),
            ("scp -f `id`", "`id`"),
        ] {
            let found = ScpCommand::parse(command).unwrap().path;
            assert_eq!(found, Path::new(path), "{command}");
        }
        for (command, problem) in [
            ("scp -f a b", "Only one path"),
            ("scp -f a; id", "Only one path"),
            ("scp -t a\nid", "Only one path"),
            ("scp -t 'a", "open quote"),
            ("scp -t --", "Missing path"),
            ("scp -- -t a", "Missing -t or -f"),
        ] {
            let error = ScpCommand::parse(command).unwrap_err().to_string();
            assert!(error.contains(problem), "{command}: {error}");
        }
    }

    #[test]
    fn test_scp_command_is_scp_command() {
        for command in [
            "scp",
            "scp\t-t a",
            "\"scp\" -t a",
            "s\\cp -t a",
            "scp -t 'a",
        ] {
            assert!(ScpCommand::is_scp_command(command), "{command}");
        }
        for command in [
            "/bin/scp -t a",
            "env scp -t a",
            "sh -c 'scp -t a'",
            "A=1 scp",
            "",
        ] {
            assert!(!ScpCommand::is_scp_command(command), "{command}");
        }
        assert!(ScpCommand::is_scp_command("scp -t /tmp"));
        assert!(ScpCommand::is_scp_command("scp -f /home/user/file"));
        assert!(ScpCommand::is_scp_command("  scp -t /tmp  "));
        assert!(!ScpCommand::is_scp_command("ls -la"));
        assert!(!ScpCommand::is_scp_command("scpfoo"));
    }

    /// Build a handler with chroot enabled at `/home/testuser`.
    fn chroot_handler(target_path: PathBuf) -> ScpHandler {
        let user = UserInfo::new("testuser");
        ScpHandler::new(
            ScpMode::Sink,
            target_path,
            user,
            Some(PathBuf::from("/home/testuser")),
            PathBuf::from("/home/testuser"),
        )
    }

    /// Build a handler with no chroot, home dir at `/home/testuser`.
    fn no_chroot_handler(target_path: PathBuf) -> ScpHandler {
        let user = UserInfo::new("testuser");
        ScpHandler::new(
            ScpMode::Sink,
            target_path,
            user,
            None,
            PathBuf::from("/home/testuser"),
        )
    }

    #[test]
    fn chroot_relative_path_resolves_under_root() {
        let handler = chroot_handler(PathBuf::from("/tmp"));
        let result = handler
            .resolve_path(Path::new("documents/file.txt"))
            .unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/documents/file.txt"));
    }

    #[test]
    fn chroot_absolute_path_is_reanchored_under_root() {
        // Under chroot the client's "/" IS the chroot root, so an absolute
        // client path like "/file.bin" means "<root>/file.bin" and is
        // re-anchored under the root (matching sftp.root and OpenSSH
        // ChrootDirectory), not treated as a host path.
        let handler = chroot_handler(PathBuf::from("/file.bin"));
        let result = handler.resolve_path(Path::new("/file.bin")).unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/file.bin"));

        let result = handler
            .resolve_path(Path::new("/documents/file.txt"))
            .unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/documents/file.txt"));
    }

    #[test]
    fn chroot_absolute_host_path_is_confined_not_escaped() {
        // A client cannot reach the host filesystem: an absolute path is
        // confined under the chroot, so "/etc/passwd" maps to
        // "<root>/etc/passwd" (which does not exist) rather than the host's
        // /etc/passwd. Rejecting absolute paths outright, as before, also broke
        // every legitimate SCP path under chroot; re-anchoring both fixes that
        // and unifies SCP with sftp.root.
        let handler = chroot_handler(PathBuf::from("/etc/passwd"));
        assert_eq!(
            handler.resolve_path(Path::new("/etc/passwd")).unwrap(),
            PathBuf::from("/home/testuser/etc/passwd")
        );
        assert_eq!(
            handler.resolve_path(Path::new("/tmp/file.bin")).unwrap(),
            PathBuf::from("/home/testuser/tmp/file.bin")
        );
        // `..` cannot climb above the root even when prefixed with the host path.
        assert_eq!(
            handler
                .resolve_path(Path::new("/home/testuser/../../etc/passwd"))
                .unwrap(),
            PathBuf::from("/home/testuser/etc/passwd")
        );
    }

    #[test]
    fn chroot_relative_traversal_is_clamped_to_root() {
        let handler = chroot_handler(PathBuf::from("/tmp"));
        let result = handler.resolve_path(Path::new("../etc/passwd")).unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/etc/passwd"));
        assert!(result.starts_with("/home/testuser"));
    }

    #[test]
    fn no_chroot_absolute_path_used_verbatim() {
        // OpenSSH-compatible: absolute paths are not re-rooted.
        let handler = no_chroot_handler(PathBuf::from("/home/work/file.bin"));
        let result = handler
            .resolve_path(Path::new("/home/work/file.bin"))
            .unwrap();
        assert_eq!(result, PathBuf::from("/home/work/file.bin"));

        let handler = no_chroot_handler(PathBuf::from("/tmp/file.bin"));
        let result = handler.resolve_path(Path::new("/tmp/file.bin")).unwrap();
        assert_eq!(result, PathBuf::from("/tmp/file.bin"));
    }

    #[test]
    fn no_chroot_relative_path_resolves_from_home() {
        let handler = no_chroot_handler(PathBuf::from("documents/file.txt"));
        let result = handler
            .resolve_path(Path::new("documents/file.txt"))
            .unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/documents/file.txt"));
    }

    #[test]
    fn from_command_threads_chroot_and_target_is_directory() {
        let cmd = ScpCommand::parse("scp -rp -d -t /tmp/upload").unwrap();
        let user = UserInfo::new("testuser");
        let handler = ScpHandler::from_command(
            &cmd,
            user,
            Some(PathBuf::from("/home/testuser")),
            PathBuf::from("/home/testuser"),
        );
        assert_eq!(handler.mode, ScpMode::Sink);
        assert!(handler.recursive);
        assert!(handler.preserve_times);
        assert!(handler.target_is_directory);
    }

    #[test]
    fn test_scp_mode_display() {
        assert_eq!(format!("{}", ScpMode::Source), "source");
        assert_eq!(format!("{}", ScpMode::Sink), "sink");
    }

    #[test]
    fn test_handler_parse_times() {
        let times = ScpHandler::parse_times("1234567890 5 1234567800 0").unwrap();
        assert_eq!(times.modified, TimeSpec::new(1_234_567_890, 5000));
        assert_eq!(times.accessed, TimeSpec::new(1_234_567_800, 0));
        for header in ["", "1 0 2", "1 0 -2 0", "1 1000000 2 0", "1 0 2 0 3"] {
            assert!(ScpHandler::parse_times(header).is_err(), "{header}");
        }
    }

    /// Not every name of Linux is UTF-8.
    #[test]
    fn names_are_bytes() {
        let name = OsStr::from_bytes(b"caf\xe9 \xb0\xa1");
        let line = header('C', 0o4640, 7, name);
        assert_eq!(line, b"C4640 7 caf\xe9 \xb0\xa1\n");
        let parsed = ScpHandler::parse_header(line.trim_ascii_end()).unwrap();
        assert_eq!(parsed, (0o640, 7, name));
        assert_eq!(header('D', 0o7, 0, OsStr::new("a\nb")), b"D0007 0 a\\^Jb\n");
        for line in [
            "C0644 1 ",
            "C0644 1",
            "C0644 x a",
            "C0644  a",
            "C9 1 a",
            "C+644 1 a",
            "C-644 1 a",
            "C40000000000 1 a",
            "C0644 1 ..",
        ] {
            assert!(ScpHandler::parse_header(line.as_bytes()).is_err(), "{line}");
        }
    }
}
