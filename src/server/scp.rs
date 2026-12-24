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

use std::os::fd::AsFd as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::{Buf as _, Bytes};
use nix::fcntl::OFlag;
use nix::sys::stat::{FileStat, SFlag, fstat};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::audit::{Audit, EventType, FileAudit};
use super::confine::resolve_inside;
use super::filter::{Operation, TransferGate};
use super::place::{
    Area, Entry, Last, Listing, Place, Problem, blocking, is_too_long, is_type, regular_size,
    set_times,
};
use super::program_io::{ChannelOutput, ClientInput, OutputStream};
use crate::shared::auth_types::UserInfo;

/// The name of the command that a client sends.
const PROGRAM: &str = "scp";

/// SCP protocol status codes.
const SCP_OK: u8 = 0;
const SCP_WARNING: u8 = 1;
const SCP_ERROR: u8 = 2;

/// Maximum file size for SCP transfers (10 GB).
const MAX_FILE_SIZE: u64 = 10 * 1024 * 1024 * 1024;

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
    async fn line(&mut self) -> Result<Option<String>> {
        let mut line = Vec::new();
        while self.fill().await {
            let end = self.data.iter().position(|byte| *byte == b'\n');
            line.extend_from_slice(&self.data.split_to(end.unwrap_or(self.data.len())));
            if line.len() > MAX_LINE_LENGTH {
                anyhow::bail!("Line too long (max {MAX_LINE_LENGTH} bytes)");
            }
            if end.is_some() {
                self.data.advance(1);
                return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
            }
        }
        // The rest without a line end counts as well.
        let has_rest = !line.is_empty();
        Ok(has_rest.then(|| String::from_utf8_lossy(&line).into_owned()))
    }

    /// The answer of the client, or the message if it could not read or write one
    /// file. Any other error ends the transfer.
    async fn answer(&mut self) -> Result<Option<String>> {
        let answer = self.take(1).await.context("Connection closed")?;
        if answer[..] == [SCP_OK] {
            return Ok(None);
        }
        let message = self.line().await?.unwrap_or_default();
        if answer[..] == [SCP_WARNING] {
            return Ok(Some(message));
        }
        anyhow::bail!("Client error: {message}")
    }

    /// Wait until the client agrees.
    async fn confirmation(&mut self) -> Result<()> {
        match self.answer().await? {
            None => Ok(()),
            Some(message) => anyhow::bail!("Client error: {message}"),
        }
    }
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

/// A line break would end the header, so it is written as `scp` of OpenSSH does.
fn name_for_header(name: &str) -> String {
    name.replace('\n', "\\^J")
}

/// A file or directory for the client: its path on the host, with links as they
/// are, and the one that the client gave.
#[derive(Clone, Debug)]
struct Target {
    path: PathBuf,
    shown: PathBuf,
}

impl Target {
    fn join(&self, name: &str) -> Self {
        Self {
            path: self.path.join(name),
            shown: self.shown.join(name),
        }
    }
}

/// When a file was modified and used, in seconds since 1970.
type Times = (u64, u64);

/// A directory that the client sends, whose times are set after its content.
///
/// It is not kept open, because a client can enter thousands of them.
struct Entered {
    target: Target,
    times: Option<Times>,
}

/// A directory that is sent to the client, and what is left of it.
struct Sent {
    place: Place,
    shown: PathBuf,
    listing: Listing,
    /// The next part of the list.
    next: std::vec::IntoIter<Entry>,
}

impl Sent {
    async fn next(mut self) -> Result<(Self, Option<Entry>), Problem> {
        /// Reading each entry on its own takes longer.
        const PART: usize = 100;

        if let Some(entry) = self.next.next() {
            return Ok((self, Some(entry)));
        }
        blocking(move || {
            self.next = self.listing.part(PART)?.into_iter();
            let entry = self.next.next();
            Ok((self, entry))
        })
        .await
    }
}

/// The mode and name of a file or directory, and its times as a client wants
/// them.
///
/// The name is the one that the client asked for, also if it is that of a link,
/// because the client compares them. `.` has only a name on the host.
fn header(kind: char, stat: &FileStat, size: u64, shown: &Path, path: &Path) -> (String, String) {
    let name = shown.file_name().or(path.file_name()).unwrap_or_default();
    let name = name.to_string_lossy();
    let time = |seconds| u64::try_from(seconds).unwrap_or(0);
    (
        format!("T{} 0 {} 0\n", time(stat.st_mtime), time(stat.st_atime)),
        format!(
            "{kind}{:04o} {size} {}\n",
            stat.st_mode & 0o777,
            name_for_header(&name)
        ),
    )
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
    /// Stored times for the next file (mtime, atime).
    stored_times: Option<Times>,
    /// Something was refused, or could not be read.
    is_incomplete: bool,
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
            area: Area {
                root: root_dir,
                gate: TransferGate::default(),
                audit: Audit::default(),
            },
            cwd,
            recursive: false,
            preserve_times: false,
            target_is_directory: false,
            stored_times: None,
            is_incomplete: false,
        }
    }

    /// Ask `gate` for each file and directory.
    pub fn with_filter(mut self, gate: TransferGate) -> Self {
        self.area.gate = gate;
        self
    }

    /// Write the results of operations to the audit log.
    pub(super) fn with_audit(mut self, audit: Audit) -> Self {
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
        let target = self.target()?;
        let (area, path) = (self.area.clone(), target.path.clone());
        // A path outside the root ends the transfer here. The filter decides for
        // each file.
        let is_directory = blocking(move || {
            if area.root.is_none() {
                return Ok(path.is_dir());
            }
            let place = area.find(Operation::Upload, &path, Last::Follow)?;
            let stat = place.stat(Last::Follow);
            Ok(stat.is_ok_and(|stat| is_type(&stat, SFlag::S_IFDIR)))
        });
        let is_directory = match is_directory.await {
            Ok(is_directory) => is_directory,
            Err(problem) => return self.refuse_path(output, problem).await,
        };
        // Without this, the path is that of a single file.
        let is_directory = is_directory || self.target_is_directory || self.recursive;

        // Send initial ready signal
        self.send_ok(output).await?;

        // The directories that the client has entered
        let mut entered: Vec<Entered> = Vec::new();

        loop {
            // Read until we have a complete line or command
            let line = match input.line().await {
                Ok(Some(line)) => line,
                Ok(None) => break, // EOF
                Err(e) => {
                    self.send_error(output, &e.to_string()).await?;
                    return Err(e);
                }
            };

            if line.is_empty() {
                continue;
            }

            let first_byte = line.as_bytes()[0];

            match first_byte {
                b'C' => {
                    // File: C<mode> <size> <filename>
                    // At top level we honor the single-file vs. directory
                    // distinction. Inside a recursively descended directory,
                    // the filename always joins to the current directory.
                    let directory = entered.last().map_or(&target, |entered| &entered.target);
                    let has_name = is_directory || !entered.is_empty();
                    if let Err(e) = self
                        .receive_file(&line, directory, has_name, output, input)
                        .await
                    {
                        tracing::error!("Error receiving file: {}", e);
                        self.send_error(output, &e.to_string()).await?;
                        return Err(e);
                    }
                }
                b'D' => {
                    // Directory: D<mode> 0 <dirname>
                    if !self.recursive {
                        self.send_error(output, "Recursive mode not enabled")
                            .await?;
                        anyhow::bail!("Recursive mode not enabled");
                    }

                    let directory = entered.last().map_or(&target, |entered| &entered.target);
                    match self.enter_directory(&line, directory, output).await {
                        Ok(Some(directory)) => {
                            entered.push(directory);
                            self.send_ok(output).await?;
                        }
                        // The client goes on after this directory.
                        Ok(None) => {}
                        Err(e) => {
                            self.send_error(output, &e.to_string()).await?;
                            return Err(e);
                        }
                    }
                }
                b'E' => {
                    // End of directory
                    if let Some(Entered {
                        target,
                        times: Some((modified, accessed)),
                    }) = entered.pop()
                    {
                        let (area, path) = (self.area.clone(), target.path);
                        let set = blocking(move || {
                            let operation = Operation::SetStat;
                            let place = area.find(operation, &path, Last::Follow)?;
                            // This was reported at the begin of the directory.
                            if !area.gate.would_allow(operation, &place.names, None) {
                                return Err(Problem::Refused);
                            }
                            Ok(place.set_times(accessed, modified)?)
                        });
                        if set.await.is_err() {
                            let message = "Cannot set the times";
                            self.warn(output, &target.shown, message).await?;
                            continue;
                        }
                    }
                    self.send_ok(output).await?;
                }
                b'T' => {
                    // Preserve times: T<mtime> 0 <atime> 0
                    if self.preserve_times
                        && let Err(e) = self.parse_times(&line)
                    {
                        tracing::warn!("Error parsing times: {}", e);
                    }
                    self.send_ok(output).await?;
                }
                SCP_WARNING => {
                    // The client could not open a file and goes on with the next.
                    tracing::warn!("SCP client error: {}", &line[1..]);
                    self.is_incomplete = true;
                }
                SCP_ERROR => anyhow::bail!("Client error: {}", &line[1..]),
                _ => {
                    tracing::warn!("Unknown SCP command: {:?}", line);
                    self.send_error(output, "Unknown command").await?;
                }
            }
        }

        if self.is_incomplete {
            anyhow::bail!("Not everything was copied");
        }
        Ok(())
    }

    /// Receive a single file.
    ///
    /// Without `has_name`, `directory` is the file itself: at top level, the
    /// destination might be either a file (e.g. `scp local.bin
    /// host:/tmp/dest.bin`) or a directory (e.g. `scp local.bin
    /// host:/tmp/dest/`); the source filename should only be appended in the
    /// directory case.
    async fn receive_file(
        &mut self,
        header: &str,
        directory: &Target,
        has_name: bool,
        output: &ChannelOutput,
        input: &mut Reader,
    ) -> Result<()> {
        // Parse header: C<mode> <size> <filename>
        // Remove the 'C' prefix
        let header = &header[1..];
        let parts: Vec<&str> = header.splitn(3, ' ').collect();

        if parts.len() != 3 {
            anyhow::bail!("Invalid file header: {}", header);
        }

        let raw_mode = u32::from_str_radix(parts[0], 8)
            .with_context(|| format!("Invalid mode: {}", parts[0]))?;
        // Security: mask mode to only allow standard permission bits
        // Prevents setuid (04000), setgid (02000), and sticky (01000) bits
        let mode = raw_mode & 0o777;

        let size: u64 = parts[1]
            .parse()
            .with_context(|| format!("Invalid size: {}", parts[1]))?;
        let filename = parts[2].trim();

        // Security: validate filename
        if filename.contains('/') || ["", ".", ".."].contains(&filename) {
            anyhow::bail!("Invalid filename");
        }

        // Check file size limit
        if size > MAX_FILE_SIZE {
            tracing::warn!(
                event = "file_size_exceeded",
                user = %self.user_info.username,
                size = %size,
                max_size = %MAX_FILE_SIZE,
                "Security: file size limit exceeded"
            );
            anyhow::bail!("File too large");
        }

        let target = match has_name {
            true => directory.join(filename),
            false => directory.clone(),
        };
        // Without these options, the client does not know that this is a directory,
        // and a refusal does not say so.
        let is_asked_for = self.target_is_directory || self.recursive;
        let shown = match is_asked_for {
            true => &target.shown,
            false => &directory.shown,
        };
        let times = self.stored_times.take();
        let (area, path) = (self.area.clone(), target.path.clone());
        let (audit, asked) = (area.audit.clone(), path.clone());
        let find = move || {
            // The name may be that of a link.
            let place = area.find(Operation::Upload, &path, Last::Follow)?;
            let mut review = area.gate.review();
            review.check(Operation::Upload, &place.names, None, Some(size))?;
            if times.is_some() {
                review.check(Operation::SetStat, &place.names, None, Some(size))?;
            }
            review.finish();
            Ok(place)
        };
        // A success is written when the file is open.
        let find = audit.record_failure(EventType::FileOpenWrite, asked, find);
        let place = match blocking(find).await {
            Ok(place) => place,
            // The client goes on with the next file.
            Err(Problem::Refused) => return self.refuse(output, shown).await,
            Err(Problem::System(error)) => return Err(error.into()),
        };
        let target_path = target.path;

        tracing::info!(
            user = %self.user_info.username,
            path = %target_path.display(),
            size = %size,
            mode = format!("{:04o}", mode),
            "Receiving file"
        );

        // Send ready signal
        self.send_ok(output).await?;

        // Create/open the file
        let (audit, asked) = (self.area.audit.clone(), target_path.clone());
        let open = move || {
            let flags = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_TRUNC;
            // As with SFTP, a private file is private before its data arrives.
            let result = place.open_new(flags, mode).map_err(Problem::from);
            let audit = FileAudit::open(&audit, &asked, true, &result);
            Ok((result?, audit))
        };
        let opened = blocking(open).await;
        let (file, mut audit) =
            opened.with_context(|| format!("Failed to create file: {}", target_path.display()))?;
        let mut file = File::from_std(file);

        // Receive file data
        let mut remaining = size;
        while remaining > 0 {
            let max = usize::try_from(remaining).unwrap_or(usize::MAX);
            let data = input
                .take(max)
                .await
                .context("Connection closed while receiving file")?;
            let write = file.write_all(&data).await;
            write.inspect_err(|error| audit.failed(error))?;
            audit.written(data.len() as u64);
            remaining -= data.len() as u64;
        }

        let flush = file.flush().await;
        flush.inspect_err(|error| audit.failed(error))?;

        // Set permissions
        let mode = file.set_permissions(std::fs::Permissions::from_mode(mode));
        mode.await.inspect_err(|error| audit.failed(error))?;
        let has_times = match times {
            Some((modified, accessed)) => set_times(&file, accessed, modified).is_ok(),
            None => true,
        };
        drop(file);

        // After the data, the client tells whether it could read the whole file,
        // and goes on with the next one.
        if let Some(message) = input.answer().await? {
            tracing::warn!(path = %target_path.display(), %message, "The client could not read all");
            audit.failed(&"The client could not read the whole file");
            self.is_incomplete = true;
        }
        audit.close(None);

        if !has_times {
            let message = "Cannot set the times";
            return self.warn(output, &target.shown, message).await;
        }

        // Send success
        self.send_ok(output).await?;

        tracing::info!(
            user = %self.user_info.username,
            path = %target_path.display(),
            "File received successfully"
        );

        Ok(())
    }

    /// Enter a directory (create if needed). `None` if the filter refuses it.
    async fn enter_directory(
        &mut self,
        header: &str,
        directory: &Target,
        output: &ChannelOutput,
    ) -> Result<Option<Entered>> {
        // Parse header: D<mode> 0 <dirname>
        let header = &header[1..]; // Remove 'D'
        let parts: Vec<&str> = header.splitn(3, ' ').collect();

        if parts.len() != 3 {
            anyhow::bail!("Invalid directory header: {}", header);
        }

        let mode = u32::from_str_radix(parts[0], 8)
            .with_context(|| format!("Invalid mode: {}", parts[0]))?;
        let dirname = parts[2].trim();

        // Security: validate dirname
        if dirname.contains('/') || ["", ".", ".."].contains(&dirname) {
            anyhow::bail!("Invalid directory name: {}", dirname);
        }

        let target = directory.join(dirname);

        // Mask mode to only allow standard permission bits (no setuid/setgid/sticky)
        let safe_mode = mode & 0o777;

        tracing::debug!(
            user = %self.user_info.username,
            path = %target.path.display(),
            mode = format!("{:04o}", safe_mode),
            "Entering directory"
        );

        let times = self.stored_times.take();
        let (area, path) = (self.area.clone(), target.path.clone());
        let (audit, asked) = (area.audit.clone(), path.clone());
        let enter = move || {
            // The name may be that of a link.
            let place = area.find(Operation::CreateDir, &path, Last::Follow)?;
            // Without a filter, creating it tells whether it exists. With one, the
            // answer tells it only to those who may look.
            let is_new = !area.gate.is_active()
                || !area.gate.would_allow(Operation::Stat, &place.names, None)
                || place.stat(Last::Follow).is_err();
            let mut review = area.gate.review();
            if is_new {
                review.check(Operation::CreateDir, &place.names, None, None)?;
            }
            if times.is_some() {
                review.check(Operation::SetStat, &place.names, None, None)?;
            }
            review.finish();
            if !is_new {
                return Ok(());
            }
            match place.create_directory(safe_mode) {
                Ok(()) => {
                    place.set_mode(safe_mode)?;
                    let kind = EventType::DirectoryCreated;
                    area.audit.done(kind, &path, None, &Ok(()));
                }
                // Directory already exists, which is acceptable
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
            Ok(())
        };
        let enter = audit.record_failure(EventType::DirectoryCreated, asked, enter);
        match blocking(enter).await {
            Ok(()) => Ok(Some(Entered { target, times })),
            Err(Problem::Refused) => {
                self.refuse(output, &target.shown).await?;
                Ok(None)
            }
            Err(Problem::System(error)) => Err(error.into()),
        }
    }

    /// Parse time preservation header.
    fn parse_times(&mut self, header: &str) -> Result<()> {
        // Format: T<mtime> 0 <atime> 0
        let header = &header[1..]; // Remove 'T'
        let parts: Vec<&str> = header.split_whitespace().collect();

        if parts.len() >= 3 {
            let mtime: u64 = parts[0].parse()?;
            let atime: u64 = parts[2].parse()?;
            self.stored_times = Some((mtime, atime));
        }

        Ok(())
    }

    /// Run source mode (send files to client).
    async fn run_source(&mut self, output: &ChannelOutput, input: &mut Reader) -> Result<()> {
        // Wait for ready signal from client
        input.confirmation().await?;

        // Resolve the source path, and check if it exists
        let target = self.target()?;
        let (area, path) = (self.area.clone(), target.path.clone());
        let audit = area.audit.clone();
        let find = move || {
            let place = area.find(Operation::Download, &path, Last::Follow)?;
            match place.stat(Last::Follow) {
                Ok(stat) => Ok((place, stat)),
                Err(error) => {
                    // Whether it exists is no answer for a name that is refused.
                    area.gate.check(Operation::Download, &place.names, None)?;
                    Err(error.into())
                }
            }
        };
        let refused = |reason: &str| {
            let result = Err::<(), _>(std::io::Error::other(reason).into());
            audit.done(EventType::FileOpenRead, &target.path, None, &result);
        };
        let path = target.path.clone();
        let find = audit
            .clone()
            .record_failure(EventType::FileOpenRead, path, find);
        let (place, stat) = match blocking(find).await {
            Ok(found) => found,
            Err(problem) => return self.refuse_path(output, problem).await,
        };

        let is_directory = is_type(&stat, SFlag::S_IFDIR);
        let is_file = is_type(&stat, SFlag::S_IFREG);
        if !is_file && !(is_directory && self.recursive) {
            // What it is instead is no answer for a name that is refused.
            let operation = match is_directory {
                true => Operation::ListDir,
                false => Operation::Download,
            };
            let gate = &self.area.gate;
            if gate.check(operation, &place.names, None).is_err() {
                return self.refuse_path(output, Problem::Refused).await;
            }
        }
        if is_directory {
            if self.recursive {
                self.send_directory(output, place, &target.shown, input)
                    .await?;
            } else {
                refused("It is a directory");
                self.send_error(output, "Is a directory").await?;
                anyhow::bail!("Source is a directory but recursive mode not enabled");
            }
        } else if is_file {
            self.send_file(output, place, &target.shown, input).await?;
        } else {
            refused("It is not a regular file");
            self.send_error(output, "Not a regular file").await?;
            anyhow::bail!("Source is not a regular file");
        }

        if self.is_incomplete {
            anyhow::bail!("Not everything was copied");
        }
        Ok(())
    }

    /// Send the times, if the client wants them, and the header.
    async fn send_header(
        &self,
        output: &ChannelOutput,
        (times, header): (String, String),
        input: &mut Reader,
    ) -> Result<()> {
        if self.preserve_times {
            self.send_data(output, times.as_bytes()).await?;
            input.confirmation().await?;
        }
        self.send_data(output, header.as_bytes()).await?;

        // Wait for acknowledgment
        input.confirmation().await
    }

    /// Send a single file to the client.
    async fn send_file(
        &mut self,
        output: &ChannelOutput,
        place: Place,
        shown: &Path,
        input: &mut Reader,
    ) -> Result<()> {
        let gate = self.area.gate.clone();
        let path = place.names.path().to_path_buf();
        let (audit, asked) = (self.area.audit.clone(), place.names.asked().to_path_buf());
        let open = move || {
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
            let result = open();
            let audit = FileAudit::open(&audit, &asked, false, &result);
            Ok((result?, audit))
        };
        let ((file, stat), mut audit) = match blocking(open).await {
            Ok(opened) => opened,
            Err(Problem::Refused) => return self.refuse(output, shown).await,
            Err(Problem::System(error)) => return Err(error.into()),
        };
        let size = u64::try_from(stat.st_size).unwrap_or(0);

        tracing::info!(
            user = %self.user_info.username,
            path = %path.display(),
            size = %size,
            "Sending file"
        );
        self.send_header(output, header('C', &stat, size, shown, &path), input)
            .await?;

        // Exactly as many bytes as announced, also if the file changes meanwhile
        let mut file = File::from_std(file).take(size);
        let mut buffer = vec![0u8; BUFFER_SIZE];
        let mut remaining = size;
        while remaining > 0 {
            let read = file.read(&mut buffer).await;
            let n = read.inspect_err(|error| audit.failed(error))?;
            if n == 0 {
                let reason = "The file became shorter while it was sent";
                audit.failed(&reason);
                anyhow::bail!(reason);
            }
            self.send_data(output, &buffer[..n]).await?;
            audit.read(n as u64);
            remaining -= n as u64;
        }

        // Send trailing null byte
        self.send_data(output, &[SCP_OK]).await?;

        // Wait for final acknowledgment
        input.confirmation().await?;
        audit.close(None);

        tracing::info!(
            user = %self.user_info.username,
            path = %path.display(),
            "File sent successfully"
        );

        Ok(())
    }

    /// Send a directory and everything in it.
    async fn send_directory(
        &mut self,
        output: &ChannelOutput,
        place: Place,
        shown: &Path,
        input: &mut Reader,
    ) -> Result<()> {
        // The directories that the client has entered, as many as a path can have.
        let first = self.begin_directory(output, place, shown, input).await?;
        let mut sent = Vec::from_iter(first);
        while let Some(last) = sent.pop() {
            let (last, entry) = last.next().await?;
            let Some((name, stat)) = entry else {
                self.send_data(output, b"E\n").await?;
                input.confirmation().await?;
                continue;
            };
            let stat = stat?;
            let directory = Arc::new(last.listing.as_fd().try_clone_to_owned()?);
            let entry = last.place.entry(&directory, &name);
            let shown = last.shown.join(&name);
            sent.push(last);
            let is_directory = is_type(&stat, SFlag::S_IFDIR);
            if !is_directory && !is_type(&stat, SFlag::S_IFREG) {
                // Other files, and symlinks for security, are skipped.
            } else if is_too_long(entry.names.path()) {
                self.warn(output, &shown, "File name too long").await?;
            } else if is_directory {
                sent.extend(self.begin_directory(output, entry, &shown, input).await?);
            } else {
                self.send_file(output, entry, &shown, input).await?;
            }
        }
        Ok(())
    }

    /// Announce a directory. `None` if the filter refuses it, with everything in it.
    async fn begin_directory(
        &mut self,
        output: &ChannelOutput,
        place: Place,
        shown: &Path,
        input: &mut Reader,
    ) -> Result<Option<Sent>> {
        let gate = self.area.gate.clone();
        let (audit, asked) = (self.area.audit.clone(), place.names.asked().to_path_buf());
        let open = move || {
            gate.check(Operation::ListDir, &place.names, None)?;
            let listing = Listing::new(place.open_directory()?)?;
            let stat = fstat(&listing)?;
            Ok((place, listing, stat))
        };
        let open = audit.record(EventType::DirectoryListed, asked, None, open);
        let (place, listing, stat) = match blocking(open).await {
            Ok(opened) => opened,
            Err(Problem::Refused) => {
                self.refuse(output, shown).await?;
                return Ok(None);
            }
            Err(Problem::System(error)) => return Err(error.into()),
        };
        let path = place.names.path();

        tracing::debug!(
            user = %self.user_info.username,
            path = %path.display(),
            "Sending directory"
        );
        self.send_header(output, header('D', &stat, 0, shown, path), input)
            .await?;
        Ok(Some(Sent {
            place,
            shown: shown.to_path_buf(),
            listing,
            next: Vec::new().into_iter(),
        }))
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

    /// Send error status with message.
    async fn send_error(&self, output: &ChannelOutput, message: &str) -> Result<()> {
        let error_msg = format!("{}{}\n", char::from(SCP_ERROR), message);
        self.send_data(output, error_msg.as_bytes()).await
    }

    /// Tell the client about a problem with one file. Both sides go on with the
    /// next one, and fail at the end.
    async fn warn(&mut self, output: &ChannelOutput, shown: &Path, reason: &str) -> Result<()> {
        self.is_incomplete = true;
        let path = name_for_header(&shown.to_string_lossy());
        let message = format!("{}scp: {path}: {reason}\n", char::from(SCP_WARNING));
        self.send_data(output, message.as_bytes()).await
    }

    /// Tell the client that the filter refuses one file or directory.
    async fn refuse(&mut self, output: &ChannelOutput, shown: &Path) -> Result<()> {
        self.warn(output, shown, "Permission denied").await
    }

    /// Tell the client why the path that it asked for cannot be used, in the
    /// words of OpenSSH. Otherwise its `scp` fails without a message.
    async fn refuse_path(&mut self, output: &ChannelOutput, problem: Problem) -> Result<()> {
        use std::io::ErrorKind;
        let error = match problem {
            Problem::Refused => {
                let shown = self.target_path.clone();
                self.refuse(output, &shown).await?;
                anyhow::bail!("The filter refuses the path");
            }
            Problem::System(error) => error,
        };
        let reason = match error.kind() {
            ErrorKind::NotFound => "No such file or directory",
            // Other reasons may contain paths of the server.
            _ => "Permission denied",
        };
        let path = name_for_header(&self.target_path.to_string_lossy());
        let message = format!("scp: {path}: {reason}");
        self.send_error(output, &message).await?;
        Err(error.into())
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
        let user = UserInfo::new("testuser");
        let mut handler = ScpHandler::new(
            ScpMode::Sink,
            PathBuf::from("/tmp"),
            user,
            Some(PathBuf::from("/home/testuser")),
            PathBuf::from("/home/testuser"),
        );

        handler.parse_times("T1234567890 0 1234567800 0").unwrap();
        assert_eq!(handler.stored_times, Some((1234567890, 1234567800)));
    }
}
