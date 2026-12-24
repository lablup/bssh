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
//! cannot access files outside their designated root directory.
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

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use bytes::{Buf as _, Bytes};
use nix::sys::time::TimeSpec;
use tokio::fs::{self, DirBuilder, File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::attributes::{Changes, Target, set_times};
use super::confine::resolve_inside;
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

/// A file or directory of a transfer.
#[derive(Clone, Debug)]
struct Place {
    /// On the server.
    path: PathBuf,
    /// As the client gave it. Only this one goes into messages for the client.
    shown: PathBuf,
}

impl Place {
    /// The name that the client asks for, which can be that of a link. A path
    /// such as `dir/..` ends with none.
    fn name(&self) -> &OsStr {
        let name = self.shown.file_name().or(self.path.file_name());
        name.unwrap_or_default()
    }

    /// An entry of this directory.
    fn join(&self, name: impl AsRef<Path>) -> Self {
        Self {
            path: self.path.join(&name),
            shown: self.shown.join(&name),
        }
    }
}

/// A directory that is received.
struct Directory {
    place: Place,
    /// Set after everything is in it.
    mode: Option<u32>,
    times: Option<Times>,
}

/// When a file was used and changed last.
#[derive(Clone, Copy, Debug)]
struct Times {
    accessed: TimeSpec,
    modified: TimeSpec,
}

/// The time preservation header of `metadata`. The protocol has no times before
/// 1970.
fn times_header(metadata: &std::fs::Metadata) -> String {
    let (modified, accessed) = (metadata.mtime().max(0), metadata.atime().max(0));
    format!("T{modified} 0 {accessed} 0\n")
}

/// Why something failed, for the client. An error that does not come from the
/// system may contain paths of the server.
fn reason(error: &anyhow::Error) -> String {
    if let Some(ForClient(reason)) = error.downcast_ref() {
        return (*reason).to_string();
    }
    let error = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>());
    error
        .and_then(reason_of_system)
        .unwrap_or_else(|| "Permission denied".to_string())
}

/// A reason of the server itself, without a path.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct ForClient(&'static str);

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
    /// * `command` - The full command string (e.g., "scp -t /tmp/upload")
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
    pub fn parse(command: &str) -> Result<Self> {
        let words = shell_words::split(command).context("The command has an open quote")?;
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
                Some(rest) if rest.starts_with('/') => format!(".{rest}").into(),
                _ => path.into(),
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
    pub fn is_scp_command(command: &str) -> bool {
        match shell_words::split(command) {
            Ok(words) => words.first().is_some_and(|word| word == PROGRAM),
            // The shell would complain as well, so nothing else is lost.
            Err(_) => command.split_ascii_whitespace().next() == Some(PROGRAM),
        }
    }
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
    /// Optional chroot root.
    ///
    /// `Some(path)` confines all transfers to `path` (chroot semantics).
    /// `None` (default) runs without chroot: absolute paths are honored
    /// verbatim and relative paths resolve from `cwd`. This matches OpenSSH.
    root_dir: Option<PathBuf>,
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
            path = %target_path.display(),
            chroot = ?root_dir.as_ref().map(|p| p.display().to_string()),
            cwd = %cwd.display(),
            "Creating SCP handler"
        );

        Self {
            mode,
            target_path,
            user_info,
            root_dir,
            cwd,
            recursive: false,
            preserve_times: false,
            target_is_directory: false,
            stored_times: None,
            has_errors: false,
        }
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
        let resolved = match self.root_dir.as_deref() {
            Some(root) => {
                self.inside_root(resolve_chroot_scp(path, root, &self.user_info.username)?)?
            }
            None => {
                let resolved = resolve_no_chroot_scp(path, &self.cwd);
                std::fs::canonicalize(&resolved).unwrap_or(resolved)
            }
        };
        tracing::trace!(
            requested = %path.display(),
            resolved = %resolved.display(),
            "Resolved path"
        );
        Ok(resolved)
    }

    /// The place that `path` reaches, which must be inside the root if there is
    /// one.
    fn inside_root(&self, path: PathBuf) -> Result<PathBuf> {
        let Some(root) = self.root_dir.as_deref() else {
            return Ok(path);
        };
        resolve_inside(root, &path).ok_or_else(|| {
            tracing::warn!(
                event = "symlink_escape_attempt",
                user = %self.user_info.username,
                path = %path.display(),
                root = %root.display(),
                "Security: symlink escape attempt blocked"
            );
            anyhow::anyhow!("Access denied: symlink target outside root")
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
            path = %self.target_path.display(),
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
        let mut top = match self.resolve_path(&self.target_path) {
            Ok(path) => Place {
                path,
                shown: self.target_path.clone(),
            },
            Err(error) => return self.refuse_path(output, error).await,
        };
        if !top.path.is_dir() {
            if self.target_is_directory {
                // The error for a missing one is that of the system.
                let error = match fs::metadata(&top.path).await {
                    Ok(_) => std::io::Error::from_raw_os_error(nix::libc::ENOTDIR),
                    Err(error) => error,
                };
                return self.refuse_path(output, error.into()).await;
            }
            if self.target_path.as_os_str().as_bytes().ends_with(b"/") {
                // `name/` is no name for a new file. The system says so.
                top.path.push("");
            }
        }

        // Send initial ready signal
        self.send_ok(output).await?;

        // The directories that the client is in, without the target.
        let mut open: Vec<Directory> = Vec::new();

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
                    let place = match open.last() {
                        Some(directory) => directory.place.join(name),
                        None if top.path.is_dir() => top.join(name),
                        None => top.clone(),
                    };
                    if first_byte == b'C' {
                        self.receive_file(mode, size, place, output, input).await?;
                        continue;
                    }
                    if !self.recursive {
                        let error = anyhow::anyhow!("Recursive mode not enabled");
                        return self.end_with_error(output, error).await;
                    }
                    let times = self.stored_times.take();
                    match self.enter_directory(mode, times, place.clone()).await {
                        Ok(directory) => {
                            open.push(directory);
                            self.send_ok(output).await?;
                        }
                        // The client leaves it out then.
                        Err(e) => self.report(output, &place.shown, &e).await?,
                    }
                }
                b'E' => {
                    // End of directory
                    if let Some(directory) = open.pop()
                        && let Err(e) = self.leave_directory(&directory).await
                    {
                        self.report(output, &directory.place.shown, &e).await?;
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

        if !open.is_empty() {
            anyhow::bail!("Connection closed inside a directory");
        }
        self.result()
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
    /// one. Any other error ends the transfer.
    async fn receive_file(
        &mut self,
        mode: u32,
        size: u64,
        place: Place,
        output: &ChannelOutput,
        input: &mut Reader,
    ) -> Result<()> {
        let times = self.stored_times.take();
        // The client sends the data only after it knows that there is a place
        // for them.
        let (mut file, path, mode) = match self.create_file(mode, size, &place.path).await {
            Ok(created) => created,
            Err(e) => return self.report(output, &place.shown, &e).await,
        };
        self.send_ok(output).await?;

        // Receive file data
        let mut remaining = size;
        let mut written = Ok(());
        while remaining > 0 {
            let data = input.part_of(remaining).await?;
            remaining -= data.len() as u64;
            if let Err(error) = file.write_all(&data).await {
                written = Err(error);
                break;
            }
        }
        // The client sends the rest nevertheless.
        input.skip(remaining).await?;
        if written.is_ok() {
            written = file.flush().await;
        }

        let changes = Changes {
            mode,
            accessed: times.map(|times| times.accessed),
            modified: times.map(|times| times.modified),
            ..Changes::default()
        };
        let file = file.into_std().await;
        let finished = tokio::task::spawn_blocking(move || {
            written?;
            let target = Target::File(file);
            changes.apply(&target)?;
            // Some file systems tell only now that there is no room.
            match target {
                Target::File(file) => Ok(nix::unistd::close(file)?),
                Target::Path(_) => Ok::<_, std::io::Error>(()),
            }
        });
        let finished = finished.await.context("Cannot finish the file")?;

        // After the data, the client tells whether it could read the whole file,
        // and goes on with the next one.
        if let Some(message) = input.answer().await? {
            tracing::warn!(path = %path.display(), %message, "The client could not read all");
            self.has_errors = true;
        }
        if let Err(error) = finished {
            return self.report(output, &place.shown, &error.into()).await;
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

    /// Open the file at `path` for new content of this `size`. The result has
    /// the mode that the file gets after its content.
    ///
    /// As with OpenSSH, a file that is there keeps its mode without `-p`, and a
    /// new one gets that of the client less the mask of the server. It is never
    /// open to more users than that, also not before its content is complete.
    async fn create_file(
        &self,
        mode: u32,
        size: u64,
        path: &Path,
    ) -> Result<(File, PathBuf, Option<u32>)> {
        // The name may be that of a link. Without chroot, the OS handles access
        // checks.
        let mut target_path = self.inside_root(path.to_path_buf())?;
        if path.as_os_str().as_bytes().ends_with(b"/") {
            target_path.push("");
        }

        tracing::info!(
            user = %self.user_info.username,
            path = %target_path.display(),
            size = %size,
            mode = format!("{:04o}", mode),
            "Receiving file"
        );

        let is_new = fs::metadata(&target_path).await.is_err();
        let until_filled = mode | 0o200;
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(until_filled)
            .open(&target_path)
            .await?;
        let mode = if self.preserve_times {
            Some(mode)
        } else if is_new && mode != until_filled {
            Some(mode & file.metadata().await?.permissions().mode())
        } else {
            None
        };
        Ok((file, target_path, mode))
    }

    /// Enter a directory (create if needed).
    async fn enter_directory(
        &self,
        mode: u32,
        times: Option<Times>,
        place: Place,
    ) -> Result<Directory> {
        // The name may be that of a link. Without chroot, the OS enforces access
        // via filesystem perms.
        let path = self.inside_root(place.path)?;
        let mut directory = Directory {
            place: Place {
                path,
                shown: place.shown,
            },
            mode: None,
            times,
        };
        let path = &directory.place.path;

        tracing::debug!(
            user = %self.user_info.username,
            path = %path.display(),
            mode = format!("{:04o}", mode),
            "Entering directory"
        );

        // Create directory atomically - handles race conditions safely
        // If directory already exists, that's fine; we just continue
        // Without the bits of the owner, nothing could be put into it.
        let until_filled = mode | 0o700;
        match DirBuilder::new().mode(until_filled).create(path).await {
            Ok(()) => {
                directory.mode = if self.preserve_times {
                    Some(mode)
                } else if mode != until_filled {
                    Some(mode & fs::metadata(path).await?.permissions().mode())
                } else {
                    None
                };
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if !fs::metadata(path).await?.is_dir() {
                    return Err(std::io::Error::from_raw_os_error(nix::libc::ENOTDIR).into());
                }
                directory.mode = self.preserve_times.then_some(mode);
            }
            Err(e) => return Err(e.into()),
        }

        Ok(directory)
    }

    /// Give a directory its times and mode, which its content would have
    /// changed or needed.
    async fn leave_directory(&self, directory: &Directory) -> Result<()> {
        let path = &directory.place.path;
        if let Some(times) = directory.times {
            set_times(path, times.accessed, times.modified)?;
        }
        if let Some(mode) = directory.mode {
            fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).await?;
        }
        Ok(())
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
        let found = async {
            let source = self.resolve_path(&self.target_path)?;
            let metadata = fs::symlink_metadata(&source).await?;
            anyhow::Ok((source, metadata))
        };
        let (path, metadata) = match found.await {
            Ok(found) => found,
            Err(error) => return self.refuse_path(output, error).await,
        };
        let source = Place {
            path,
            shown: self.target_path.clone(),
        };

        if metadata.is_dir() {
            if self.recursive {
                self.send_directory(output, &source, input).await?;
            } else {
                let error = std::io::Error::from_raw_os_error(nix::libc::EISDIR);
                return self.refuse_path(output, error.into()).await;
            }
        } else if metadata.is_file() {
            self.send_file(output, &source, input).await?;
        } else {
            let error = ForClient("Not a regular file");
            return self.refuse_path(output, error.into()).await;
        }

        self.result()
    }

    /// Whether the client agrees to the last header. Otherwise it leaves out
    /// this file or directory, and has said why.
    async fn is_accepted(&mut self, place: &Place, input: &mut Reader) -> Result<bool> {
        let Some(message) = input.answer().await? else {
            return Ok(true);
        };
        tracing::warn!(path = %place.path.display(), %message, "The client refuses a file");
        self.has_errors = true;
        Ok(false)
    }

    /// Send a single file to the client. It learns of an error of the file. Any
    /// other error ends the transfer.
    async fn send_file(
        &mut self,
        output: &ChannelOutput,
        place: &Place,
        input: &mut Reader,
    ) -> Result<()> {
        let path = &place.path;
        // Before the header, so that the client creates no file in vain.
        let opened = async {
            let file = File::open(path).await?;
            let metadata = file.metadata().await?;
            anyhow::Ok((file, metadata))
        };
        let (mut file, metadata) = match opened.await {
            Ok(opened) => opened,
            Err(error) => return self.report(output, &place.shown, &error).await,
        };
        let size = metadata.len();
        let mode = metadata.permissions().mode() & 0o777;

        tracing::info!(
            user = %self.user_info.username,
            path = %path.display(),
            size = %size,
            mode = format!("{:04o}", mode),
            "Sending file"
        );

        // Send time if preserving
        if self.preserve_times {
            let times = times_header(&metadata);
            self.send_data(output, times.as_bytes()).await?;
            if !self.is_accepted(place, input).await? {
                return Ok(());
            }
        }

        // Send file header
        let header = header('C', mode, size, place.name());
        self.send_data(output, &header).await?;

        // Wait for acknowledgment
        if !self.is_accepted(place, input).await? {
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
            let count = if failure.is_some() {
                part.len()
            } else {
                let read = file.read(part).await;
                let error = match read {
                    Ok(0) => ForClient("The file became shorter while it was sent").into(),
                    Ok(count) => {
                        let sending = self.send_data(output, &part[..count]);
                        input.input.during(sending).await?;
                        remaining -= count as u64;
                        continue;
                    }
                    Err(error) => anyhow::Error::from(error),
                };
                failure = Some(error);
                part.fill(0);
                part.len()
            };
            let sending = self.send_data(output, &part[..count]);
            input.input.during(sending).await?;
            remaining -= count as u64;
        }

        // Tell whether these were the bytes of the file
        match &failure {
            None => self.send_ok(output).await?,
            Some(error) => self.report(output, &place.shown, error).await?,
        }

        // Wait for final acknowledgment
        if self.is_accepted(place, input).await? && failure.is_none() {
            tracing::info!(
                user = %self.user_info.username,
                path = %path.display(),
                "File sent successfully"
            );
        }

        Ok(())
    }

    /// Send a directory and its contents recursively. The client learns of an
    /// entry that cannot be sent, and gets the others.
    async fn send_directory(
        &mut self,
        output: &ChannelOutput,
        place: &Place,
        input: &mut Reader,
    ) -> Result<()> {
        let path = &place.path;
        let opened = async {
            let metadata = fs::metadata(path).await?;
            anyhow::Ok((metadata, fs::read_dir(path).await?))
        };
        let (metadata, mut entries) = match opened.await {
            Ok(opened) => opened,
            Err(error) => return self.report(output, &place.shown, &error).await,
        };
        let mode = metadata.permissions().mode() & 0o777;

        tracing::debug!(
            user = %self.user_info.username,
            path = %path.display(),
            mode = format!("{:04o}", mode),
            "Sending directory"
        );

        // Send time if preserving
        if self.preserve_times {
            let times = times_header(&metadata);
            self.send_data(output, times.as_bytes()).await?;
            if !self.is_accepted(place, input).await? {
                return Ok(());
            }
        }

        // Send directory header
        let header = header('D', mode, 0, place.name());
        self.send_data(output, &header).await?;

        // Wait for acknowledgment
        if !self.is_accepted(place, input).await? {
            return Ok(());
        }

        // Send directory contents
        loop {
            let entry = match entries.next_entry().await {
                Ok(Some(entry)) => entry,
                Ok(None) => break,
                Err(error) => {
                    self.report(output, &place.shown, &error.into()).await?;
                    break;
                }
            };
            let entry_place = place.join(entry.file_name());
            let entry_meta = match fs::symlink_metadata(&entry_place.path).await {
                Ok(metadata) => metadata,
                Err(error) => {
                    self.report(output, &entry_place.shown, &error.into())
                        .await?;
                    continue;
                }
            };

            // Skip symlinks for security
            if entry_meta.is_symlink() {
                tracing::debug!(
                    path = %entry_place.path.display(),
                    "Skipping symlink"
                );
                continue;
            }

            if entry_meta.is_dir() {
                // Recurse into subdirectory
                // Use Box::pin to allow recursion
                Box::pin(self.send_directory(output, &entry_place, input)).await?;
            } else if entry_meta.is_file() {
                self.send_file(output, &entry_place, input).await?;
            } else {
                let error = ForClient("Not a regular file").into();
                self.report(output, &entry_place.shown, &error).await?;
            }
        }

        // Send end of directory marker
        self.send_data(output, b"E\n").await?;
        self.is_accepted(place, input).await?;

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
        error: &anyhow::Error,
    ) -> Result<()> {
        self.has_errors = true;
        tracing::warn!(
            user = %self.user_info.username,
            path = %shown.display(),
            "SCP cannot transfer a file: {error:#}"
        );
        let path = shown.to_string_lossy().replace('\n', "\\^J");
        let reason = reason(error);
        let message = format!("{}scp: {path}: {reason}\n", char::from(SCP_WARNING));
        self.send_data(output, message.as_bytes()).await
    }

    /// Tell the client why the path that it asked for cannot be used, which
    /// ends the transfer.
    async fn refuse_path(&mut self, output: &ChannelOutput, error: anyhow::Error) -> Result<()> {
        let path = self.target_path.clone();
        self.report(output, &path, &error).await?;
        Err(error)
    }
}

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
