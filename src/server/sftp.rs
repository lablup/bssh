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

//! SFTP server handler implementation.
//!
//! This module provides the SFTP subsystem handler for the bssh server,
//! implementing the `russh_sftp::server::Handler` trait.
//!
//! # Security
//!
//! The handler implements path traversal prevention to ensure clients
//! cannot access files outside their designated root directory, and asks the
//! filter before each operation. See `place` for how a path is followed.
//!
//! # Example
//!
//! ```no_run
//! use bssh::server::sftp::SftpHandler;
//! use bssh::shared::auth_types::UserInfo;
//! use std::path::PathBuf;
//!
//! let user = UserInfo::new("testuser");
//! // Without chroot (OpenSSH-compatible behavior):
//! let handler = SftpHandler::new(user.clone(), None, PathBuf::from("/home/testuser"));
//!
//! // With chroot:
//! let handler = SftpHandler::new(
//!     user,
//!     Some(PathBuf::from("/srv/sftp")),
//!     PathBuf::from("/home/testuser"),
//! );
//! ```

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::SeekFrom;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nix::fcntl::OFlag;
use nix::sys::stat::{FileStat, fstat};
use nix::sys::time::TimeSpec;
use nix::unistd::UnlinkatFlags;
use russh_sftp::{
    extensions::{self, LimitsExtension, PosixRenameExtension},
    protocol::{
        self, Attrs, Data, ExtendedReply, FileAttributes, Handle, Name, OpenFlags, Packet,
        SftpHandle, Status, StatusCode, Version,
    },
};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::Mutex;

use super::attributes::{Changed, Changes};
use super::audit::{EventType, FileAudit, FileReporter};
use super::confine::resolve_inside;
use super::exec::loggable;
use super::filter::gate::Names;
use super::filter::{FilterResult, Operation, TransferGate};
use super::place::{Area, Last, Listing, Place, Problem, blocking, regular_size};
use crate::shared::auth_types::UserInfo;

/// Error type for SFTP operations.
///
/// This wrapper type converts to `StatusCode` for the SFTP handler trait.
#[derive(Debug, Clone)]
pub struct SftpError {
    /// The status code for the error.
    pub code: StatusCode,
    /// Human-readable error message.
    pub message: String,
}

impl SftpError {
    /// Create a new SFTP error.
    pub fn new(code: StatusCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Create an "operation not supported" error.
    pub fn not_supported() -> Self {
        Self::new(StatusCode::OpUnsupported, "Operation not supported")
    }

    /// Create a "no such file" error.
    pub fn no_such_file(path: &Path) -> Self {
        Self::new(
            StatusCode::NoSuchFile,
            format!("No such file: {}", path.display()),
        )
    }

    /// Create a "permission denied" error.
    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PermissionDenied, message)
    }

    /// Create an "invalid handle" error.
    pub fn invalid_handle() -> Self {
        Self::new(StatusCode::Failure, "Invalid handle")
    }

    /// Create a generic failure error.
    #[allow(dead_code)]
    pub fn failure(message: impl Into<String>) -> Self {
        Self::new(StatusCode::Failure, message)
    }

    /// Create an EOF error.
    pub fn eof() -> Self {
        Self::new(StatusCode::Eof, "End of file")
    }
}

impl std::fmt::Display for SftpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for SftpError {}

impl From<std::io::Error> for SftpError {
    fn from(err: std::io::Error) -> Self {
        use std::io::ErrorKind;
        let code = match err.kind() {
            ErrorKind::NotFound => StatusCode::NoSuchFile,
            ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
            ErrorKind::UnexpectedEof => StatusCode::Eof,
            _ => StatusCode::Failure,
        };
        Self::new(code, err.to_string())
    }
}

impl From<Problem> for SftpError {
    fn from(problem: Problem) -> Self {
        match problem {
            Problem::Refused => Self::permission_denied("Permission denied"),
            Problem::System(error) => error.into(),
        }
    }
}

impl From<SftpError> for StatusCode {
    fn from(err: SftpError) -> Self {
        err.code
    }
}

// russh-sftp 2.3.0 changed `server::Handler::Error` to require `Into<StatusReply>`
// (was `Into<StatusCode>`). StatusReply carries an error message, so this also
// surfaces our human-readable message in the SSH_FXP_STATUS reply.
impl From<SftpError> for russh_sftp::server::StatusReply {
    fn from(err: SftpError) -> Self {
        russh_sftp::server::StatusReply::new(err.code).with_message(err.message)
    }
}

/// An open file or directory handle.
enum OpenHandle {
    /// An open file.
    File {
        file: File,
        names: Names,
        flags: OpenFlags,
        /// Tracked logical file position, used to elide redundant seeks for
        /// strictly sequential reads and writes (SFTP clients address every
        /// transfer chunk by absolute offset, so bulk transfers would
        /// otherwise pay one seek per chunk). `None` means the position is
        /// unknown (append mode, or an interrupted operation) and the next
        /// positioned operation must seek.
        pos: Option<u64>,
        /// What the filter said about the last size of the file.
        upload: FilterResult,
        /// Counts the bytes for the audit log.
        audit: FileAudit,
    },
    /// An open directory listing.
    Dir {
        /// `None` while a part of it is read.
        listing: Option<Listing>,
        names: Names,
        /// `.` and `..`, until they are sent.
        special: Vec<protocol::File>,
    },
}

/// Maximum number of open handles per session to prevent resource exhaustion.
const MAX_HANDLES: usize = 1000;

/// Maximum read buffer size per request.  Matches the SFTP standard
/// `MAX_READ_LENGTH` (255 KiB) used by `russh-sftp` and OpenSSH
/// `sftp-server`.  The previous 64 KiB cap silently truncated client `READ`
/// requests for 256 KiB chunks down to 64 KiB, multiplying request count 4×
/// for the same byte stream and dragging down sustained download throughput.
/// Memory exposure remains bounded because handles are capped at
/// [`MAX_HANDLES`] per session and each in-flight read uses a single
/// per-request buffer of this size.
const MAX_READ_SIZE: u32 = 261120;

/// Version string required by OpenSSH's `limits@openssh.com` extension.
const LIMITS_EXTENSION_VERSION: &str = "1";

/// The one of `posix-rename@openssh.com`, without which `sftp` does not use it.
const POSIX_RENAME_VERSION: &str = "1";

/// Maximum write payload size advertised to clients via `limits@openssh.com`.
///
/// The server's packet reader still enforces the true frame ceiling from
/// `sftp_loop::Config::max_client_packet_len`; advertising the same
/// 255 KiB payload ceiling used for reads leaves room for SFTP write packet
/// overhead and keeps pipelined uploads below that frame ceiling.
const MAX_ADVERTISED_WRITE_SIZE: u32 = MAX_READ_SIZE;

/// The way to open a file for the flags of a request.
///
/// # Errors
///
/// Combinations that the standard library does not allow either.
fn open_flags(flags: OpenFlags) -> std::io::Result<OFlag> {
    let has = |flag| flags.contains(flag);
    let (write, append) = (has(OpenFlags::WRITE), has(OpenFlags::APPEND));
    let access = match (has(OpenFlags::READ), write || append) {
        (true, false) => OFlag::O_RDONLY,
        (false, true) => OFlag::O_WRONLY,
        (true, true) => OFlag::O_RDWR,
        (false, false) => return Err(nix::errno::Errno::EINVAL.into()),
    };
    let (create, truncate) = (has(OpenFlags::CREATE), has(OpenFlags::TRUNCATE));
    let exclude = has(OpenFlags::EXCLUDE);
    let is_valid = if append {
        !truncate || exclude
    } else {
        write || !(create || truncate || exclude)
    };
    if !is_valid {
        return Err(nix::errno::Errno::EINVAL.into());
    }
    let mut open = access;
    if append {
        open |= OFlag::O_APPEND;
    }
    if exclude {
        open |= OFlag::O_CREAT | OFlag::O_EXCL;
    } else {
        if create {
            open |= OFlag::O_CREAT;
        }
        if truncate {
            open |= OFlag::O_TRUNC;
        }
    }
    Ok(open)
}

/// Whether a file is opened to change it.
fn is_upload(flags: OpenFlags) -> bool {
    let changes = OpenFlags::WRITE
        | OpenFlags::APPEND
        | OpenFlags::CREATE
        | OpenFlags::TRUNCATE
        | OpenFlags::EXCLUDE;
    flags.intersects(changes)
}

fn open_event(flags: OpenFlags) -> EventType {
    match is_upload(flags) {
        true => EventType::FileOpenWrite,
        false => EventType::FileOpenRead,
    }
}

/// Open a file if the filter allows all that `flags` ask for. Nothing is created
/// or cut off before. A new file gets `mode`, less the mask of the server.
fn open_file(
    area: &Area,
    path: &Path,
    flags: OpenFlags,
    mode: u32,
) -> Result<(std::fs::File, Names, FilterResult), Problem> {
    let reads = flags.contains(OpenFlags::READ);
    let writes = is_upload(flags);
    let main = if writes {
        Operation::Upload
    } else {
        Operation::Download
    };
    // With this flag, the system takes a link as a file that exists.
    let last = match flags.contains(OpenFlags::EXCLUDE) {
        true => Last::Keep,
        false => Last::Follow,
    };
    let place = area.find(main, path, last)?;
    let truncates = flags.contains(OpenFlags::TRUNCATE);
    let review = |existing: Option<u64>, is_new: bool| {
        let mut review = area.gate.review();
        if reads || !writes {
            review.check(Operation::Download, &place.names, None, existing)?;
        }
        if writes {
            let begins_empty = is_new || truncates && existing.is_some();
            let size = if begins_empty { Some(0) } else { existing };
            review.check(Operation::Upload, &place.names, None, size)?;
        }
        Ok::<_, Problem>(review)
    };
    if !area.gate.uses_sizes() {
        let result = review(None, false)?.finish();
        let file = place.open_new(open_flags(flags)?, mode)?;
        return Ok((file, place.names, result));
    }

    // The size of the file that is open counts. It is cut off after that.
    let existing = area.size(main, &place)?;
    let is_new = match place.stat(Last::Keep) {
        Ok(_) => false,
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    };
    // Dropped, because the next one has the result.
    drop(review(existing, is_new)?);
    let mut open = open_flags(flags)?;
    let truncates_later = open.contains(OFlag::O_TRUNC);
    open.remove(OFlag::O_TRUNC);
    let file = place.open_new(open, mode)?;
    let result = review(regular_size(&fstat(&file)?), false)?.finish();
    if truncates_later {
        file.set_len(0)?;
    }
    Ok((file, place.names, result))
}

/// Decide about changes of the attributes of a file.
fn review_attributes(
    gate: &TransferGate,
    names: &Names,
    size: Option<u64>,
    attrs: &FileAttributes,
) -> Result<(), Problem> {
    let mut review = gate.review();
    review.check(Operation::SetStat, names, None, size)?;
    if attrs.size.is_some() {
        // Only a regular file has a size for a rule.
        review.check(Operation::Upload, names, None, size.and(attrs.size))?;
    }
    review.finish();
    Ok(())
}

/// The changes that a client asks for. The protocol has both times only together,
/// and the user only with the group.
fn changes(attrs: &FileAttributes) -> Changes {
    let time = |seconds: u32| TimeSpec::new(seconds.into(), 0);
    Changes {
        size: attrs.size,
        mode: attrs.permissions,
        times: attrs.atime.map(time).zip(attrs.mtime.map(time)),
        owner: attrs.uid.zip(attrs.gid),
    }
}

/// The reply for a request that was done.
fn done(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: String::new(),
        language_tag: "en".to_string(),
    }
}

/// Normalize a path's `..` and `.` components without touching the filesystem.
///
/// This is a logical normalization that does not follow symlinks. Used as
/// a building block for both chrooted and non-chrooted resolution.
fn normalize_components(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            Component::ParentDir => {
                // Pop only normal components; never above the root prefix.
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

/// Resolve a client-supplied path against a chroot root.
///
/// Under chroot the client's coordinate space is rooted at `/` == `root`
/// (this is what `realpath` reports and what the client sends back), so both
/// absolute and relative client paths are interpreted relative to `root`
/// (OpenSSH `ChrootDirectory` re-rooting semantics):
///
/// - A leading `/` denotes the chroot root, not a host-absolute path, so
///   `/subdir` maps to `<root>/subdir` and plain `/` maps to `root`.
/// - Relative paths are joined with `root`.
/// - `..` traversal is clamped to `root` (it can never escape), and a
///   host-looking path such as `/etc/passwd` is confined to `<root>/etc/passwd`
///   rather than reaching the host filesystem.
fn resolve_chroot(requested: &Path, root: &Path) -> Result<PathBuf, SftpError> {
    use std::path::Component;

    // Treat empty path the same as "." to keep parity with no-chroot mode.
    let requested = if requested.as_os_str().is_empty() {
        Path::new(".")
    } else {
        requested
    };

    // Under chroot the client's coordinate space is rooted at "/" == root:
    // `realpath` reports paths relative to the chroot (e.g. "/subdir"), and the
    // client sends them straight back that way. So BOTH absolute ("/subdir",
    // "/hello.txt") and relative ("subdir") client paths are interpreted
    // relative to `root` — a leading "/" denotes the chroot root, NOT a
    // host-absolute path. (The previous code treated an absolute client path as
    // a host path and rejected anything not starting with `root`, so every
    // `cd`/`get`/`open` failed while only bare `/` and `readdir` worked; see
    // issue #214.) Walk the components starting from `root`, ignoring any
    // RootDir/Prefix, dropping `.`, and clamping `..` so traversal can never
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
            // A leading "/" is the client's view of the chroot root; relative
            // paths shouldn't carry a prefix. Ignore both safely.
            Component::RootDir | Component::Prefix(_) => {}
        }
    }

    if !resolved.starts_with(root) {
        tracing::warn!(
            event = "path_traversal_blocked",
            requested = %requested.display(),
            resolved = %resolved.display(),
            root = %root.display(),
            "Resolved path escaped chroot"
        );
        return Err(SftpError::permission_denied(
            "Access denied: path outside root",
        ));
    }

    tracing::trace!(
        requested = %requested.display(),
        resolved = %resolved.display(),
        "Resolved relative path under chroot"
    );
    Ok(resolved)
}

/// Resolve a client-supplied path without a chroot.
///
/// - Absolute paths are used verbatim, after normalizing `.` and `..`.
/// - Relative paths join with `cwd` (the user's home directory by default)
///   and are normalized the same way.
///
/// This matches OpenSSH `sftp-server` semantics: filesystem permissions are
/// the only access boundary.
fn resolve_no_chroot(requested: &Path, cwd: &Path) -> PathBuf {
    let requested = if requested.as_os_str().is_empty() {
        Path::new(".")
    } else {
        requested
    };

    let joined = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        cwd.join(requested)
    };
    let normalized = normalize_components(&joined);
    tracing::trace!(
        requested = %requested.display(),
        resolved = %normalized.display(),
        "Resolved path (no chroot)"
    );
    normalized
}

/// SFTP server handler.
///
/// Implements the SFTP protocol for file transfer operations with
/// security controls to prevent path traversal attacks.
pub struct SftpHandler {
    /// Current user information.
    user_info: UserInfo,

    /// Optional chroot root for SFTP operations, and the filter.
    ///
    /// With a root, all client paths are confined to this directory. Without
    /// one, the handler runs without chroot (OpenSSH-compatible), using `cwd` as
    /// the base for relative paths and honoring absolute client paths verbatim.
    area: Area,

    /// Base directory for resolving relative client paths.
    ///
    /// With a root, this is set to the chroot root. Without one, this is the user's home directory and
    /// matches OpenSSH's `chdir` behavior on session start.
    cwd: PathBuf,

    /// Open file and directory handles (shared for async access).
    handles: Arc<Mutex<HashMap<SftpHandle, OpenHandle>>>,

    /// Counter for generating unique handle IDs.
    handle_counter: u64,
}

impl SftpHandler {
    /// Create a new SFTP handler.
    ///
    /// # Arguments
    ///
    /// * `user_info` - Information about the authenticated user
    /// * `root_dir` - Optional chroot root. When `None`, no chroot is applied.
    /// * `home_dir` - The user's home directory; used as the base for relative
    ///   paths when chroot is disabled.
    pub fn new(user_info: UserInfo, root_dir: Option<PathBuf>, home_dir: PathBuf) -> Self {
        let cwd = root_dir.clone().unwrap_or_else(|| home_dir.clone());

        tracing::debug!(
            user = %user_info.username,
            chroot = ?root_dir.as_ref().map(|p| p.display().to_string()),
            cwd = %cwd.display(),
            "Creating SFTP handler"
        );

        Self {
            user_info,
            area: Area {
                root: root_dir,
                gate: TransferGate::default(),
                audit: FileReporter::default(),
            },
            cwd,
            handles: Arc::new(Mutex::new(HashMap::new())),
            handle_counter: 0,
        }
    }

    /// Ask `gate` before each operation.
    pub fn with_filter(mut self, gate: TransferGate) -> Self {
        self.area.gate = gate;
        self
    }

    /// Write the results of operations to the audit log.
    pub(super) fn with_audit(mut self, audit: FileReporter) -> Self {
        self.area.audit = audit;
        self
    }

    /// The path on the host for one of a client, with links as they are, and what
    /// is needed to use it in another thread.
    fn host_path(&self, path: &str) -> Result<(Area, PathBuf), SftpError> {
        let path = Self::resolve_lexically(path, self.area.root.as_deref(), &self.cwd)?;
        Ok((self.area.clone(), path))
    }

    /// Run `work` with the names and the descriptor of an open handle.
    async fn with_handle<T: Send + 'static>(
        &self,
        handle: &SftpHandle,
        work: impl FnOnce(&TransferGate, &Names, BorrowedFd<'_>) -> Result<T, Problem> + Send + 'static,
    ) -> Result<T, SftpError> {
        let handles = self.handles.lock().await;
        let (file, names) = match handles.get(handle) {
            Some(OpenHandle::File { file, names, .. }) => (file.as_fd(), names),
            Some(OpenHandle::Dir {
                listing: Some(listing),
                names,
                ..
            }) => (listing.as_fd(), names),
            _ => return Err(SftpError::invalid_handle()),
        };
        let (file, names) = (file.try_clone_to_owned()?, names.clone());
        drop(handles);
        let gate = self.area.gate.clone();
        Ok(blocking(move || work(&gate, &names, file.as_fd())).await?)
    }

    /// Build the SFTP version reply with extensions supported by this server.
    fn version_with_extensions() -> Version {
        let mut version = Version::new();
        version.extensions.insert(
            extensions::LIMITS.to_owned(),
            LIMITS_EXTENSION_VERSION.to_owned(),
        );
        version.extensions.insert(
            extensions::POSIX_RENAME.to_owned(),
            POSIX_RENAME_VERSION.to_owned(),
        );
        version
    }

    /// Rename a file or directory.
    async fn move_to(
        &self,
        id: u32,
        oldpath: &str,
        newpath: &str,
        replaces: bool,
    ) -> Result<Status, SftpError> {
        let (area, old) = self.host_path(oldpath)?;
        let (_, new) = self.host_path(newpath)?;
        let user = self.user_info.username.clone();
        let work = move || {
            area.rename(&old, &new, replaces)?;
            tracing::info!(
                user = %user,
                from = %old.display(),
                to = %new.display(),
                "Renamed file/directory"
            );
            Ok(done(id))
        };
        Ok(blocking(work).await?)
    }

    /// Build the limits advertised through OpenSSH's `limits@openssh.com`.
    fn limits_extension() -> LimitsExtension {
        let server_config = super::sftp_loop::Config::default();
        let max_write_len =
            (MAX_ADVERTISED_WRITE_SIZE as usize).min(server_config.max_write_coalesce_len);

        LimitsExtension {
            max_packet_len: u64::from(server_config.max_client_packet_len),
            max_read_len: u64::from(MAX_READ_SIZE),
            max_write_len: max_write_len as u64,
            max_open_handles: MAX_HANDLES as u64,
        }
    }

    /// Generate a new unique handle ID.
    fn new_handle(&mut self) -> SftpHandle {
        self.handle_counter += 1;
        SftpHandle::from(format!("h{}", self.handle_counter))
    }

    /// Resolve a client path to an absolute filesystem path.
    ///
    /// Behavior depends on whether a chroot `root_dir` is configured.
    ///
    /// ## With chroot (`root_dir = Some(root)`):
    /// - The client's `/` is the chroot root, so both absolute and relative
    ///   client paths are re-anchored under `root` (OpenSSH `ChrootDirectory`
    ///   semantics): `/subdir` resolves to `<root>/subdir`.
    /// - A host-looking path such as `/etc/passwd` is confined to
    ///   `<root>/etc/passwd`, never the host file.
    /// - `..` traversal is clamped to `root` (cannot escape).
    /// - Symbolic links are followed, also to a place that does not exist, and
    ///   the result must be inside `root`.
    ///
    /// ## Without chroot (`root_dir = None`):
    /// - Absolute paths are used verbatim.
    /// - Relative paths are joined with `cwd` (the user's home directory).
    /// - `..` traversal is normalized but not clamped (filesystem permissions
    ///   remain the access boundary, matching OpenSSH).
    fn resolve_path_static(
        path: &str,
        root_dir: Option<&Path>,
        cwd: &Path,
    ) -> Result<PathBuf, SftpError> {
        Self::resolve_reported(path, root_dir, cwd, &FileReporter::default())
    }

    /// Like [`Self::resolve_path_static`], and `audit` learns of a path that leads
    /// out of the root.
    fn resolve_reported(
        path: &str,
        root_dir: Option<&Path>,
        cwd: &Path,
        audit: &FileReporter,
    ) -> Result<PathBuf, SftpError> {
        let resolved = Self::resolve_lexically(path, root_dir, cwd)?;
        // Links inside the root may lead out of it, which the text of a path does
        // not show.
        if let Some(root) = root_dir
            && resolve_inside(root, &resolved).is_none()
        {
            tracing::warn!(
                event = "symlink_escape_attempt",
                requested = %resolved.display(),
                root = %root.display(),
                "Security: symlink escape attempt blocked"
            );
            let reason = "Access denied: path outside root";
            audit.suspicious(&resolved, reason);
            return Err(SftpError::permission_denied(reason));
        }
        Ok(resolved)
    }

    /// The path without a look at links on the disk.
    fn resolve_lexically(
        path: &str,
        root_dir: Option<&Path>,
        cwd: &Path,
    ) -> Result<PathBuf, SftpError> {
        match root_dir {
            Some(root) => resolve_chroot(Path::new(path), root),
            None => Ok(resolve_no_chroot(Path::new(path), cwd)),
        }
    }

    /// Resolve a client path to an absolute filesystem path.
    ///
    /// See [`Self::resolve_path_static`] for the full semantics. This is the
    /// instance-method wrapper used throughout the handler trait impl.
    pub fn resolve_path(&self, path: &str) -> Result<PathBuf, SftpError> {
        Self::resolve_path_static(path, self.area.root.as_deref(), &self.cwd)
    }

    /// Validate that a symlink's resolved target stays inside the chroot, if
    /// chroot is enabled.
    ///
    /// Returns `Ok(())` when:
    /// - chroot is disabled (no enforcement applies), or
    /// - the resolved target lives under `root_dir`.
    ///
    /// Returns `permission_denied` when the target escapes a configured chroot.
    fn ensure_target_in_root(
        root_dir: Option<&Path>,
        resolved_target: &Path,
    ) -> Result<(), SftpError> {
        match root_dir {
            Some(root) if !resolved_target.starts_with(root) => Err(SftpError::permission_denied(
                "Symlink target outside allowed directory",
            )),
            _ => Ok(()),
        }
    }

    /// The attributes of a file as SFTP has them.
    fn attributes(stat: &FileStat) -> FileAttributes {
        // Times before 1970 and after 2106 have no number in this protocol.
        let time = |seconds| u32::try_from(seconds).unwrap_or(0);
        // The type of `st_mode` depends on the system.
        #[allow(clippy::useless_conversion)]
        let permissions = u32::from(stat.st_mode);
        FileAttributes {
            size: Some(u64::try_from(stat.st_size).unwrap_or(0)),
            uid: Some(stat.st_uid),
            user: None,
            gid: Some(stat.st_gid),
            group: None,
            permissions: Some(permissions),
            atime: Some(time(stat.st_atime)),
            mtime: Some(time(stat.st_mtime)),
        }
    }

    /// Reply to a request for the attributes of a path.
    async fn attributes_of(&self, id: u32, path: &str, last: Last) -> Result<Attrs, SftpError> {
        let (area, path) = self.host_path(path)?;
        let work = move || {
            let place = area.find_allowed(Operation::Stat, &path, last)?;
            Ok(Self::attributes(&place.stat(last)?))
        };
        let attrs = blocking(work).await?;
        Ok(Attrs { id, attrs })
    }

    /// An entry of a list, without its attributes if the filter does not allow
    /// `stat` for it. Clients need the type to go on with it.
    fn listed(gate: &TransferGate, name: &OsStr, names: &Names, stat: &FileStat) -> protocol::File {
        let mut attrs = Self::attributes(stat);
        if !gate.would_allow(Operation::Stat, names, regular_size(stat)) {
            attrs = FileAttributes {
                permissions: attrs.permissions.map(|mode| mode & 0o170_000),
                ..FileAttributes::empty()
            };
        }
        let filename = name.to_string_lossy().into_owned();
        protocol::File {
            longname: Self::build_longname(&filename, &attrs),
            filename,
            attrs,
        }
    }

    /// Build a long name string for directory listing (like "ls -l").
    fn build_longname(filename: &str, attrs: &FileAttributes) -> String {
        let perms = attrs.permissions.unwrap_or(0);
        let is_dir = (perms & 0o40000) != 0;
        let is_link = (perms & 0o120000) == 0o120000;

        let file_type = if is_link {
            'l'
        } else if is_dir {
            'd'
        } else {
            '-'
        };

        let perm_str = format!(
            "{}{}{}{}{}{}{}{}{}",
            if perms & 0o400 != 0 { 'r' } else { '-' },
            if perms & 0o200 != 0 { 'w' } else { '-' },
            if perms & 0o100 != 0 { 'x' } else { '-' },
            if perms & 0o040 != 0 { 'r' } else { '-' },
            if perms & 0o020 != 0 { 'w' } else { '-' },
            if perms & 0o010 != 0 { 'x' } else { '-' },
            if perms & 0o004 != 0 { 'r' } else { '-' },
            if perms & 0o002 != 0 { 'w' } else { '-' },
            if perms & 0o001 != 0 { 'x' } else { '-' },
        );

        let size = attrs.size.unwrap_or(0);
        let uid = attrs.uid.unwrap_or(0);
        let gid = attrs.gid.unwrap_or(0);

        format!("{file_type}{perm_str}  1 {uid:5} {gid:5} {size:10} Jan  1 00:00 {filename}")
    }
}

impl russh_sftp::server::Handler for SftpHandler {
    type Error = SftpError;

    fn unimplemented(&self) -> Self::Error {
        SftpError::not_supported()
    }

    /// Handle SFTP version negotiation.
    fn init(
        &mut self,
        version: u32,
        _extensions: HashMap<String, String>,
    ) -> impl std::future::Future<Output = Result<Version, Self::Error>> + Send {
        tracing::info!(
            user = %self.user_info.username,
            version = version,
            "SFTP session initialized"
        );

        async move { Ok(SftpHandler::version_with_extensions()) }
    }

    /// Handle SFTP extension requests.
    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> Result<Packet, Self::Error> {
        if request == extensions::POSIX_RENAME {
            let paths = russh_sftp::de::from_bytes(&mut data.into());
            let PosixRenameExtension { oldpath, newpath } =
                paths.map_err(|_| SftpError::new(StatusCode::BadMessage, "Invalid request"))?;
            let status = self.move_to(id, &oldpath, &newpath, true).await?;
            return Ok(Packet::Status(status));
        }
        if request != extensions::LIMITS {
            return Err(SftpError::not_supported());
        }

        let data = russh_sftp::ser::to_bytes(&SftpHandler::limits_extension())
            .map(|bytes| bytes.to_vec())
            .map_err(|err| SftpError::failure(err.to_string()))?;

        Ok(Packet::ExtendedReply(ExtendedReply { id, data }))
    }

    /// Open a file.
    fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> impl std::future::Future<Output = Result<Handle, Self::Error>> + Send {
        let path_result = self.host_path(&filename);
        let handle_id = self.new_handle();
        let handles = Arc::clone(&self.handles);

        tracing::debug!(
            user = %self.user_info.username,
            path = %filename,
            flags = ?pflags,
            handle = ?handle_id,
            "Opening file"
        );

        async move {
            let (area, path) = path_result?;
            // Check handle limit before acquiring lock
            {
                let handles_guard = handles.lock().await;
                if handles_guard.len() >= MAX_HANDLES {
                    let full = std::io::Error::other("Too many open handles");
                    let result = Err::<(), _>(full.into());
                    area.audit.done(open_event(pflags), &path, None, &result);
                    return Err(SftpError::new(StatusCode::Failure, "Too many open handles"));
                }
            }

            // A new file gets the mode that the client asks for, less what the mask
            // of the server takes away, as with OpenSSH. So a private file is
            // private from its start.
            let mode = attrs.permissions.map_or(0o666, |mode| mode & 0o777);
            let open = move || {
                let result = open_file(&area, &path, pflags, mode);
                let is_upload = is_upload(pflags);
                let audit = FileAudit::open(&area.audit, &path, is_upload, &result, |it| &it.0);
                Ok((result?, audit))
            };
            let ((file, names, upload), audit) = blocking(open).await?;

            // Store the handle. Append-mode files carry no tracked position:
            // the kernel writes at EOF regardless of the cursor, so seek
            // elision must not apply.
            let pos = if pflags.contains(OpenFlags::APPEND) {
                None
            } else {
                Some(0)
            };
            handles.lock().await.insert(
                handle_id.clone(),
                OpenHandle::File {
                    file: File::from_std(file),
                    names,
                    flags: pflags,
                    pos,
                    upload,
                    audit,
                },
            );

            Ok(Handle {
                id,
                handle: handle_id,
            })
        }
    }

    /// Read data from an open file.
    fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> impl std::future::Future<Output = Result<Data, Self::Error>> + Send {
        let handles = Arc::clone(&self.handles);

        async move {
            // Cap read size to prevent memory exhaustion. The client asks for the
            // rest then, so this would be in the log for each part of a file.
            let capped_len = len.min(MAX_READ_SIZE);
            if len > MAX_READ_SIZE {
                tracing::debug!(
                    handle = ?handle,
                    requested = len,
                    capped = capped_len,
                    "Read size exceeds maximum, capping to MAX_READ_SIZE"
                );
            }

            let mut handles_guard = handles.lock().await;
            let handle_entry = handles_guard.get_mut(&handle);

            let (file, pos, audit) = match handle_entry {
                Some(OpenHandle::File {
                    file, pos, audit, ..
                }) => (file, pos, audit),
                _ => return Err(SftpError::invalid_handle()),
            };

            // Seek only when the file cursor is not already at the requested
            // offset (sequential bulk reads hit the fast path). Mark the
            // position unknown while operations are in flight so an error
            // path can never leave a stale tracked position behind.
            let need_seek = *pos != Some(offset);
            *pos = None;
            if need_seek {
                let seek = file.seek(SeekFrom::Start(offset)).await;
                seek.inspect_err(|error| audit.failed(error))?;
            }

            // Read data
            let mut buffer = vec![0u8; capped_len as usize];
            let read = file.read(&mut buffer).await;
            let bytes_read = read.inspect_err(|error| audit.failed(error))?;

            if bytes_read == 0 {
                return Err(SftpError::eof());
            }

            audit.read(offset, bytes_read as u64);
            // A device may take any offset.
            *pos = offset.checked_add(bytes_read as u64);

            buffer.truncate(bytes_read);

            tracing::trace!(
                handle = ?handle,
                offset = offset,
                requested = len,
                read = bytes_read,
                "Read data from file"
            );

            Ok(Data { id, data: buffer })
        }
    }

    /// Write data to an open file.
    fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> impl std::future::Future<Output = Result<Status, Self::Error>> + Send {
        let handles = Arc::clone(&self.handles);
        let gate = self.area.gate.clone();
        let data_len = data.len();

        async move {
            let mut handles_guard = handles.lock().await;
            let handle_entry = handles_guard.get_mut(&handle);

            let (file, flags, pos, names, upload, audit) = match handle_entry {
                Some(OpenHandle::File {
                    file,
                    flags,
                    pos,
                    names,
                    upload,
                    audit,
                }) => (file, *flags, pos, names, upload, audit),
                _ => return Err(SftpError::invalid_handle()),
            };

            if gate.uses_sizes() {
                let stat = fstat(&*file).map_err(Problem::from)?;
                let size = regular_size(&stat).map(|size| {
                    let begin = match flags.contains(OpenFlags::APPEND) {
                        true => size,
                        false => offset,
                    };
                    size.max(begin.saturating_add(data_len as u64))
                });
                let checked = gate.check_growth(names, size, upload);
                let checked = checked.inspect_err(|_| audit.refused());
                checked.map_err(Problem::from)?;
            }

            // A tokio file accepts data before it is written, and reports a
            // failure to the next call. `flush` waits for this write, so that
            // the reply is about it.
            let write = async {
                if flags.contains(OpenFlags::APPEND) {
                    // O_APPEND writes always land at EOF regardless of the file
                    // cursor, so seeking is pointless and the position stays
                    // untracked (`None`, set at open time).
                    file.write_all(&data).await?;
                    file.flush().await?;
                } else {
                    // Seek only when the cursor is not already at the requested
                    // offset; sequential uploads take the fast path. The tracked
                    // position is cleared first so a failed seek or partial
                    // write leaves it unknown rather than stale.
                    let need_seek = *pos != Some(offset);
                    *pos = None;
                    if need_seek {
                        file.seek(SeekFrom::Start(offset)).await?;
                    }
                    file.write_all(&data).await?;
                    file.flush().await?;
                    *pos = offset.checked_add(data.len() as u64);
                }
                Ok::<_, std::io::Error>(())
            };
            if let Err(error) = write.await {
                audit.failed(&error);
                // A part of the data can be in the file.
                if audit.is_active()
                    && !flags.contains(OpenFlags::APPEND)
                    && let Ok(position) = file.stream_position().await
                {
                    audit.written(position.saturating_sub(offset));
                }
                return Err(error.into());
            }
            audit.written(data_len as u64);

            tracing::trace!(
                handle = ?handle,
                offset = offset,
                written = data_len,
                "Wrote data to file"
            );

            Ok(Status {
                id,
                status_code: StatusCode::Ok,
                error_message: String::new(),
                language_tag: "en".to_string(),
            })
        }
    }

    /// Close an open file or directory handle.
    fn close(
        &mut self,
        id: u32,
        handle: SftpHandle,
    ) -> impl std::future::Future<Output = Result<Status, Self::Error>> + Send {
        let handles = Arc::clone(&self.handles);
        let user = self.user_info.username.clone();

        tracing::debug!(
            user = %user,
            handle = ?handle,
            "Closing handle"
        );

        async move {
            let removed = handles.lock().await.remove(&handle);
            let removed = removed.ok_or_else(SftpError::invalid_handle)?;
            let OpenHandle::File {
                file,
                flags,
                mut audit,
                ..
            } = removed
            else {
                return Ok(done(id));
            };
            // Only written data can be lost here, so nothing else needs the time of
            // another thread.
            if !is_upload(flags) && !audit.is_active() {
                return Ok(done(id));
            }
            let file = file.into_std().await;
            let close = move || {
                let stat = audit.is_active().then(|| fstat(&file).ok()).flatten();
                // Some file systems tell only now that there is no room.
                let result = nix::unistd::close(file).map_err(Problem::from);
                if let Err(problem) = &result {
                    audit.failed(problem);
                }
                audit.close(stat.as_ref().and_then(regular_size));
                result
            };
            blocking(close).await?;
            Ok(done(id))
        }
    }

    /// Open a directory for listing.
    fn opendir(
        &mut self,
        id: u32,
        path: String,
    ) -> impl std::future::Future<Output = Result<Handle, Self::Error>> + Send {
        let resolved = self.host_path(&path);
        let handle_id = self.new_handle();
        let handles = Arc::clone(&self.handles);

        tracing::debug!(
            user = %self.user_info.username,
            path = %path,
            handle = ?handle_id,
            "Opening directory"
        );

        async move {
            let (area, path) = resolved?;
            // Check handle limit before acquiring lock
            {
                let handles_guard = handles.lock().await;
                if handles_guard.len() >= MAX_HANDLES {
                    let full = std::io::Error::other("Too many open handles");
                    let result = Err::<(), _>(full.into());
                    area.audit
                        .done(EventType::DirectoryListed, &path, None, &result);
                    return Err(SftpError::new(StatusCode::Failure, "Too many open handles"));
                }
            }

            let event = area.audit.begin(EventType::DirectoryListed, &path, None);
            let list = move || {
                let place = area.find_allowed(Operation::ListDir, &path, Last::Follow)?;
                let listing = Listing::new(place.open_directory()?)?;
                let own = fstat(&listing)?;
                // With chroot, the root is its own parent, so that the listing
                // tells nothing about what is outside.
                let is_root = match &area.root {
                    Some(root) => {
                        let root = nix::sys::stat::stat(root)?;
                        (root.st_dev, root.st_ino) == (own.st_dev, own.st_ino)
                    }
                    None => false,
                };
                let parent = match is_root {
                    true => own,
                    false => {
                        let flags = nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW;
                        nix::sys::stat::fstatat(&listing, "..", flags).unwrap_or(own)
                    }
                };
                let names = &place.names;
                let listed = |name: &str, names: &Names, stat| {
                    SftpHandler::listed(&area.gate, name.as_ref(), names, stat)
                };
                // The parent comes first, because the last one is sent first.
                let special = vec![
                    listed("..", &names.parent(), &parent),
                    listed(".", names, &own),
                ];
                Ok((listing, place.names, special))
            };
            let (listing, names, special) = blocking(event.record(list)).await?;

            // Store the directory handle
            handles.lock().await.insert(
                handle_id.clone(),
                OpenHandle::Dir {
                    listing: Some(listing),
                    names,
                    special,
                },
            );

            Ok(Handle {
                id,
                handle: handle_id,
            })
        }
    }

    /// Read entries from an open directory.
    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        // As OpenSSH does.
        const BATCH_SIZE: usize = 100;

        let mut handles = self.handles.lock().await;
        let Some(OpenHandle::Dir {
            listing,
            names,
            special,
        }) = handles.get_mut(&handle)
        else {
            return Err(SftpError::invalid_handle());
        };
        let mut files: Vec<_> = std::iter::from_fn(|| special.pop()).collect();
        let names = names.clone();
        let mut listing = listing.take().ok_or_else(SftpError::invalid_handle)?;
        drop(handles);

        let (gate, audit) = (self.area.gate.clone(), self.area.audit.clone());
        let read = move || {
            let mut read = || {
                while files.len() < BATCH_SIZE {
                    let Some((name, stat)) = listing.next()? else {
                        break;
                    };
                    // An entry that cannot be looked at is left out.
                    if let Ok(stat) = stat {
                        let names = names.join(Path::new(&name));
                        files.push(Self::listed(&gate, &name, &names, &stat));
                    }
                }
                Ok::<_, Problem>(())
            };
            let result = read();
            // The success is that of `opendir`.
            if result.is_err() {
                audit.done(EventType::DirectoryListed, &names, None, &result);
            }
            Ok((listing, result.map(|()| files)))
        };
        let (read, files) = blocking(read).await?;
        let mut handles = self.handles.lock().await;
        if let Some(OpenHandle::Dir { listing, .. }) = handles.get_mut(&handle) {
            *listing = Some(read);
        }
        let files = files?;
        tracing::trace!(
            handle = ?handle,
            returned = files.len(),
            "Read directory entries"
        );
        if files.is_empty() {
            return Err(SftpError::eof());
        }
        Ok(Name { id, files })
    }

    /// Get file attributes by path (follows symlinks).
    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.attributes_of(id, &path, Last::Follow).await
    }

    /// Get file attributes by path (does not follow symlinks).
    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.attributes_of(id, &path, Last::Keep).await
    }

    /// Get file attributes by handle.
    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let work = |gate: &TransferGate, names: &Names, file: BorrowedFd<'_>| {
            let stat = fstat(file)?;
            gate.check(Operation::Stat, names, regular_size(&stat))?;
            Ok(SftpHandler::attributes(&stat))
        };
        let attrs = self.with_handle(&handle, work).await?;
        Ok(Attrs { id, attrs })
    }

    /// Resolve the real/canonical path.
    fn realpath(
        &mut self,
        id: u32,
        path: String,
    ) -> impl std::future::Future<Output = Result<Name, Self::Error>> + Send {
        let area = self.area.clone();
        let root_dir = area.root.clone();
        let has_filter = area.gate.is_active();
        let (asked, root, cwd) = (path.clone(), root_dir.clone(), self.cwd.clone());
        let audit = area.audit.clone();
        let resolve = move || {
            Ok(Self::resolve_reported(
                &asked,
                root.as_deref(),
                &cwd,
                &audit,
            ))
        };

        async move {
            let full_path = blocking(resolve).await??;

            // Return path the way the client should see it. With chroot,
            // strip the root prefix so the client sees a path rooted at "/".
            // Without chroot, expose the resolved absolute path verbatim.
            let display_path = match root_dir.as_ref() {
                Some(root) if full_path == *root => "/".to_string(),
                Some(root) => full_path
                    .strip_prefix(root)
                    .map(|p| format!("/{}", p.display()))
                    .unwrap_or_else(|_| full_path.display().to_string()),
                None => full_path.display().to_string(),
            };

            // Get attributes if the path exists. With a filter they need a
            // request for them, which is checked.
            let look = move || {
                let place = area.find(Operation::Stat, &full_path, Last::Follow)?;
                Ok(place.stat(Last::Follow)?)
            };
            let stat = match has_filter {
                true => None,
                false => blocking(look).await.ok(),
            };
            let attrs =
                stat.map_or_else(FileAttributes::empty, |stat| SftpHandler::attributes(&stat));

            tracing::trace!(
                requested = %path,
                resolved = %display_path,
                "Resolved real path"
            );

            Ok(Name {
                id,
                files: vec![russh_sftp::protocol::File {
                    filename: display_path,
                    longname: String::new(),
                    attrs,
                }],
            })
        }
    }

    /// Create a directory.
    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let (area, path) = self.host_path(&path)?;
        let user = self.user_info.username.clone();
        let event = area.audit.begin(EventType::DirectoryCreated, &path, None);
        let work = move || {
            let place = area.find_allowed(Operation::CreateDir, &path, Last::Keep)?;
            // The mask of the server takes away from the mode that the client asks
            // for, as with OpenSSH. Clients ask for a directory that everybody can
            // write to.
            place.create_directory(attrs.permissions.map_or(0o777, |mode| mode & 0o777))?;
            tracing::info!(user = %user, path = %path.display(), "Created directory");
            Ok(done(id))
        };
        Ok(blocking(event.record(work)).await?)
    }

    /// Remove a directory.
    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        let (area, path) = self.host_path(&path)?;
        let user = self.user_info.username.clone();
        let event = area.audit.begin(EventType::DirectoryDeleted, &path, None);
        let work = move || {
            let place = area.find_allowed(Operation::Delete, &path, Last::Keep)?;
            place.remove(UnlinkatFlags::RemoveDir)?;
            tracing::info!(user = %user, path = %path.display(), "Removed directory");
            Ok(done(id))
        };
        Ok(blocking(event.record(work)).await?)
    }

    /// Remove a file.
    async fn remove(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        let (area, path) = self.host_path(&path)?;
        let user = self.user_info.username.clone();
        let event = area.audit.begin(EventType::FileDeleted, &path, None);
        let work = move || {
            let place = area.find_allowed(Operation::Delete, &path, Last::Keep)?;
            place.remove(UnlinkatFlags::NoRemoveDir)?;
            tracing::info!(user = %user, path = %path.display(), "Removed file");
            Ok(done(id))
        };
        Ok(blocking(event.record(work)).await?)
    }

    /// Rename a file or directory. As with OpenSSH, only the extension
    /// `posix-rename@openssh.com` replaces what has the new name.
    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        self.move_to(id, &oldpath, &newpath, false).await
    }

    /// Set file attributes by path: the size, the permissions, the times and the
    /// owner. SFTP has no way to say that only some of them were set.
    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let (area, path) = self.host_path(&path)?;
        let event = area.audit.begin(EventType::AttributesChanged, &path, None);
        let work = move || {
            let place = area.find(Operation::SetStat, &path, Last::Follow)?;
            let size = area.size(Operation::SetStat, &place)?;
            review_attributes(&area.gate, &place.names, size, &attrs)?;
            changes(&attrs).apply(&Changed::Place(&place))?;
            Ok(done(id))
        };
        Ok(blocking(event.record(work)).await?)
    }

    /// Set file attributes by handle.
    async fn fsetstat(
        &mut self,
        id: u32,
        handle: SftpHandle,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        // The file that was opened, also if its name belongs to another one now.
        let change = move |gate: &TransferGate, names: &Names, file: BorrowedFd<'_>| {
            review_attributes(gate, names, regular_size(&fstat(file)?), &attrs)?;
            changes(&attrs).apply(&Changed::File(file))?;
            Ok(())
        };
        let audit = self.area.audit.clone();
        let work = move |gate: &TransferGate, names: &Names, file: BorrowedFd<'_>| {
            let result = change(gate, names, file);
            audit.done(EventType::AttributesChanged, names, None, &result);
            result
        };
        self.with_handle(&handle, work).await?;
        Ok(done(id))
    }

    /// Read a symbolic link.
    async fn readlink(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let (area, path) = self.host_path(&path)?;
        let work = move || {
            let place = area.find_allowed(Operation::ReadLink, &path, Last::Keep)?;
            let target = place.read_link()?;

            // With chroot: redact targets outside the chroot and rewrite
            // in-chroot targets to a chroot-relative path.
            // Without chroot: pass the link target through verbatim, the same
            // way OpenSSH does.
            Ok(match (area.root.as_ref(), target.is_absolute()) {
                (Some(root), true) => {
                    let real = |path: &Path| std::fs::canonicalize(path).ok();
                    let roots = [Some(root.clone()), real(root)];
                    let targets = [Some(target.clone()), real(&target)];
                    let inside = targets.iter().flatten().find_map(|target| {
                        let mut roots = roots.iter().flatten();
                        roots.find_map(|root| target.strip_prefix(root).ok())
                    });
                    match inside {
                        Some(inside) => Path::new("/").join(inside),
                        None => {
                            tracing::warn!(
                                symlink = %path.display(),
                                target = %target.display(),
                                "readlink: Symlink target outside root, redacting"
                            );
                            PathBuf::from("[target outside root]")
                        }
                    }
                }
                // Without chroot, or for relative targets: pass the link
                // target through unchanged (matches OpenSSH behavior).
                _ => target,
            })
        };
        let target = blocking(work).await?;
        Ok(Name {
            id,
            files: vec![russh_sftp::protocol::File {
                filename: target.display().to_string(),
                longname: String::new(),
                attrs: FileAttributes::empty(),
            }],
        })
    }

    /// Create a symbolic link.
    ///
    /// The target comes first, as OpenSSH and the clients made for it send it,
    /// and not the link, as the draft of the protocol has it.
    async fn symlink(
        &mut self,
        id: u32,
        targetpath: String,
        linkpath: String,
    ) -> Result<Status, Self::Error> {
        let (area, link_path) = self.host_path(&linkpath)?;
        let link_target = self.link_target(&link_path, &targetpath)?;
        let user = self.user_info.username.clone();
        let audit = &area.audit;
        let event = audit.begin(EventType::LinkCreated, &link_path, Some(&link_target));
        let work = move || {
            let place = area.find(Operation::Symlink, &link_path, Last::Keep)?;
            if area.gate.is_active() {
                // The place that the link leads to, from where it really is.
                let real = place.names.path();
                let target = real.parent().unwrap_or(real).join(&link_target);
                let target = Place::find(&target, Last::Follow)
                    .map_err(|error| area.gate.fail(Operation::Symlink, &target, error))?;
                let mut review = area.gate.review();
                let names = (&place.names, Some(&target.names));
                review.check(Operation::Symlink, names.0, names.1, None)?;
                review.finish();
            }
            place.create_link(&link_target)?;
            tracing::info!(
                user = %user,
                link = %link_path.display(),
                target = %link_target.display(),
                "Created symbolic link"
            );
            Ok(done(id))
        };
        Ok(blocking(event.record(work)).await?)
    }
}

impl SftpHandler {
    /// Validate the target of a new symbolic link, and decide what to store on
    /// disk.
    ///
    /// With chroot, both absolute and relative targets must resolve inside the
    /// chroot. Without chroot, mirror OpenSSH and let the kernel + filesystem
    /// permissions enforce access.
    fn link_target(&self, link_path: &Path, targetpath: &str) -> Result<PathBuf, SftpError> {
        let target = Path::new(targetpath);
        let Some(root) = self.area.root.as_deref() else {
            return Ok(target.to_path_buf());
        };
        if target.is_absolute() {
            // The client's absolute target is chroot-relative ("/" == root).
            // Re-anchor it under `root` (clamping `..`) and store the
            // re-anchored path, NOT the raw client string. Otherwise
            // `symlink /etc/passwd /link` would write an on-disk link to the
            // host's real `/etc/passwd`: since bssh has no kernel `chroot(2)`, a
            // raw absolute target escapes the virtual jail. Re-anchoring
            // confines it to `<root>/etc/passwd`.
            let resolved = resolve_chroot(target, root)?;
            Self::ensure_target_in_root(Some(root), &resolved)?;
            return Ok(resolved);
        }
        // Relative target: combine with the link's parent directory (or fall
        // back to cwd) and ensure the result stays in the chroot.
        let mut resolved = link_path.parent().unwrap_or(&self.cwd).to_path_buf();
        let mut is_inside = true;
        for component in target.components() {
            use std::path::Component;
            match component {
                Component::Normal(name) => resolved.push(name),
                Component::ParentDir => {
                    is_inside &= resolved.pop() && resolved.starts_with(root);
                }
                _ => {}
            }
        }
        if !is_inside || !resolved.starts_with(root) {
            tracing::warn!(
                user = %self.user_info.username,
                link = %loggable(&link_path.to_string_lossy()),
                target = %loggable(targetpath),
                "Relative symlink target escapes chroot"
            );
            let reason = "The target of a new link is outside the root";
            self.area.audit.suspicious(link_path, reason);
            return Err(SftpError::permission_denied(
                "Symlink target must be within root directory",
            ));
        }
        Ok(target.to_path_buf())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a handler with chroot enabled at `/home/testuser`.
    fn chroot_handler() -> SftpHandler {
        let user = UserInfo::new("testuser");
        SftpHandler::new(
            user,
            Some(PathBuf::from("/home/testuser")),
            PathBuf::from("/home/testuser"),
        )
    }

    /// Build a handler with no chroot, home dir at `/home/testuser`.
    fn no_chroot_handler() -> SftpHandler {
        let user = UserInfo::new("testuser");
        SftpHandler::new(user, None, PathBuf::from("/home/testuser"))
    }

    // --- Chroot mode tests --------------------------------------------------

    #[test]
    fn chroot_relative_path_resolves_under_root() {
        let handler = chroot_handler();
        let result = handler.resolve_path("documents/file.txt").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/documents/file.txt"));
    }

    #[test]
    fn chroot_absolute_path_is_reanchored_under_root() {
        // Under chroot the client's "/" IS the chroot root, so an absolute
        // client path like "/file.bin" means "<root>/file.bin" and must be
        // re-anchored under the root — not treated as a host path. Treating it
        // as a host path (and rejecting anything not under root) is exactly what
        // broke `cd`/`get` for real clients; see issue #214.
        let handler = chroot_handler();
        let result = handler.resolve_path("/file.bin").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/file.bin"));

        let result = handler.resolve_path("/documents/file.txt").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/documents/file.txt"));
    }

    #[test]
    fn chroot_absolute_at_root_resolves_to_root() {
        // The client's view of the chroot root is bare "/".
        let handler = chroot_handler();
        let result = handler.resolve_path("/").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser"));
    }

    #[test]
    fn chroot_absolute_host_path_is_confined_not_escaped() {
        // A client cannot reach the host filesystem: an absolute path is
        // confined under the chroot, so "/etc/passwd" maps to
        // "<root>/etc/passwd" (which likely does not exist) rather than the
        // host's /etc/passwd. This is the containment guarantee — the previous
        // "reject absolute outside root" behavior was both wrong (broke #214)
        // and unnecessary for confinement.
        let handler = chroot_handler();
        assert_eq!(
            handler.resolve_path("/etc/passwd").unwrap(),
            PathBuf::from("/home/testuser/etc/passwd")
        );
        assert_eq!(
            handler.resolve_path("/tmp/file.bin").unwrap(),
            PathBuf::from("/home/testuser/tmp/file.bin")
        );
        // `..` cannot climb above the root even when prefixed with the host path.
        assert_eq!(
            handler
                .resolve_path("/home/testuser/../../etc/passwd")
                .unwrap(),
            PathBuf::from("/home/testuser/etc/passwd")
        );
    }

    #[test]
    fn chroot_relative_traversal_is_clamped_to_root() {
        let handler = chroot_handler();
        // "../etc/passwd" tries to escape, gets clamped at root, then etc/passwd
        let result = handler.resolve_path("../etc/passwd").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/etc/passwd"));
        assert!(result.starts_with("/home/testuser"));

        // Multiple parent refs all get clamped
        let result = handler
            .resolve_path("../../../../../../../etc/passwd")
            .unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/etc/passwd"));
        assert!(result.starts_with("/home/testuser"));
    }

    #[test]
    fn chroot_relative_in_bounds_double_dots_work() {
        let handler = chroot_handler();
        let result = handler.resolve_path("a/b/../c").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/a/c"));
    }

    #[test]
    fn chroot_root_path_resolves_to_chroot() {
        let handler = chroot_handler();
        let result = handler.resolve_path("/").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser"));
        let result = handler.resolve_path(".").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser"));
    }

    // --- No-chroot mode tests -----------------------------------------------

    #[test]
    fn no_chroot_absolute_path_used_verbatim() {
        // OpenSSH-compatible: absolute paths are not re-rooted.
        let handler = no_chroot_handler();
        let result = handler.resolve_path("/etc/passwd").unwrap();
        assert_eq!(result, PathBuf::from("/etc/passwd"));

        let result = handler.resolve_path("/tmp/file.bin").unwrap();
        assert_eq!(result, PathBuf::from("/tmp/file.bin"));

        let result = handler.resolve_path("/home/testuser/file.bin").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/file.bin"));
    }

    #[test]
    fn no_chroot_relative_path_resolves_from_home() {
        let handler = no_chroot_handler();
        let result = handler.resolve_path("documents/file.txt").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/documents/file.txt"));
    }

    #[test]
    fn no_chroot_relative_double_dots_normalize() {
        // Without chroot, `..` normalizes against the cwd (home directory)
        // exactly as the kernel would. This matches OpenSSH's sftp-server.
        let handler = no_chroot_handler();
        let result = handler.resolve_path("../testuser/file.txt").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/file.txt"));
    }

    #[test]
    fn no_chroot_dot_resolves_to_home() {
        let handler = no_chroot_handler();
        let result = handler.resolve_path(".").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser"));
        let result = handler.resolve_path("").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser"));
    }

    #[test]
    fn no_chroot_handler_creates_with_explicit_home() {
        let user = UserInfo::new("alice");
        let handler = SftpHandler::new(user, None, PathBuf::from("/home/alice"));
        let result = handler.resolve_path("file.txt").unwrap();
        assert_eq!(result, PathBuf::from("/home/alice/file.txt"));
    }

    #[test]
    fn test_sftp_error_conversion() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let sftp_err: SftpError = io_err.into();
        assert_eq!(sftp_err.code, StatusCode::NoSuchFile);

        let io_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access denied");
        let sftp_err: SftpError = io_err.into();
        assert_eq!(sftp_err.code, StatusCode::PermissionDenied);
    }

    #[test]
    fn test_new_handle_uniqueness() {
        let mut handler = chroot_handler();

        let h1 = handler.new_handle();
        let h2 = handler.new_handle();
        let h3 = handler.new_handle();

        assert_ne!(h1, h2);
        assert_ne!(h2, h3);
        assert_ne!(h1, h3);
    }

    #[test]
    fn test_build_longname() {
        let attrs = FileAttributes {
            size: Some(1024),
            uid: Some(1000),
            user: None,
            gid: Some(1000),
            group: None,
            permissions: Some(0o100644), // Regular file with rw-r--r--
            atime: None,
            mtime: None,
        };

        let longname = SftpHandler::build_longname("test.txt", &attrs);
        assert!(longname.contains("test.txt"));
        assert!(longname.contains("rw-r--r--"));
        assert!(longname.contains("1024"));
    }

    #[test]
    fn test_build_longname_directory() {
        let attrs = FileAttributes {
            size: Some(4096),
            uid: Some(1000),
            user: None,
            gid: Some(1000),
            group: None,
            permissions: Some(0o40755), // Directory with rwxr-xr-x
            atime: None,
            mtime: None,
        };

        let longname = SftpHandler::build_longname("mydir", &attrs);
        assert!(longname.starts_with('d'));
        assert!(longname.contains("rwxr-xr-x"));
    }

    #[test]
    fn test_build_longname_symlink() {
        let attrs = FileAttributes {
            size: Some(20),
            uid: Some(1000),
            user: None,
            gid: Some(1000),
            group: None,
            permissions: Some(0o120777), // Symlink with lrwxrwxrwx
            atime: None,
            mtime: None,
        };

        let longname = SftpHandler::build_longname("link", &attrs);
        assert!(longname.starts_with('l'));
        assert!(longname.contains("rwxrwxrwx"));
    }

    #[test]
    fn test_build_longname_no_permissions() {
        let attrs = FileAttributes {
            size: Some(0),
            uid: None,
            user: None,
            gid: None,
            group: None,
            permissions: None,
            atime: None,
            mtime: None,
        };

        let longname = SftpHandler::build_longname("unknown", &attrs);
        // Should handle missing permissions gracefully
        assert!(longname.contains("unknown"));
        // With no permissions, defaults to 0, so all dashes
        assert!(longname.starts_with('-'));
    }

    #[test]
    fn test_resolve_path_empty_string() {
        let handler = chroot_handler();

        // Empty string should resolve to root
        let result = handler.resolve_path("").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser"));
    }

    #[test]
    fn test_resolve_path_special_characters() {
        let handler = chroot_handler();

        // Path with spaces
        let result = handler.resolve_path("my documents/file name.txt").unwrap();
        assert_eq!(
            result,
            PathBuf::from("/home/testuser/my documents/file name.txt")
        );

        // Path with unicode characters
        let result = handler.resolve_path("documents/test-file.txt").unwrap();
        assert_eq!(
            result,
            PathBuf::from("/home/testuser/documents/test-file.txt")
        );
    }

    #[test]
    fn test_resolve_path_encoded_traversal() {
        let handler = chroot_handler();

        // Encoded patterns should be treated as literal path components
        // (the path component itself is ".." not percent encoding)
        let result = handler.resolve_path("%2e%2e/etc/passwd").unwrap();
        // %2e%2e is treated as a literal directory name, not decoded
        assert_eq!(result, PathBuf::from("/home/testuser/%2e%2e/etc/passwd"));
        assert!(result.starts_with("/home/testuser"));
    }

    #[test]
    fn test_resolve_path_multiple_slashes() {
        let handler = chroot_handler();

        // Relative path with consecutive slashes - normalization collapses them.
        let result = handler.resolve_path("documents///file.txt").unwrap();
        assert!(result.starts_with("/home/testuser"));
        assert!(result.to_string_lossy().contains("documents"));
        assert!(result.to_string_lossy().contains("file.txt"));

        // An absolute (chroot-relative) path with multiple slashes collapses
        // them and re-anchors under the chroot root.
        let result = handler.resolve_path("/documents///file.txt").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/documents/file.txt"));
    }

    #[test]
    fn test_resolve_path_dot_only() {
        let handler = chroot_handler();

        // Single dot
        let result = handler.resolve_path(".").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser"));

        // Double dot clamped to root
        let result = handler.resolve_path("..").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser"));
    }

    #[test]
    fn test_resolve_path_alternating_dots() {
        let handler = chroot_handler();

        // Alternating . and ..
        let result = handler.resolve_path("./a/../b/./c/../d").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/b/d"));
        assert!(result.starts_with("/home/testuser"));
    }

    #[test]
    fn test_sftp_error_helpers() {
        // Test all error helper methods
        let err = SftpError::not_supported();
        assert_eq!(err.code, StatusCode::OpUnsupported);

        let err = SftpError::no_such_file(Path::new("/test/path"));
        assert_eq!(err.code, StatusCode::NoSuchFile);
        assert!(err.message.contains("/test/path"));

        let err = SftpError::permission_denied("custom message");
        assert_eq!(err.code, StatusCode::PermissionDenied);
        assert_eq!(err.message, "custom message");

        let err = SftpError::invalid_handle();
        assert_eq!(err.code, StatusCode::Failure);

        let err = SftpError::failure("generic failure");
        assert_eq!(err.code, StatusCode::Failure);
        assert_eq!(err.message, "generic failure");

        let err = SftpError::eof();
        assert_eq!(err.code, StatusCode::Eof);
    }

    #[test]
    fn test_sftp_error_display() {
        let err = SftpError::new(StatusCode::NoSuchFile, "test error message");
        let display = format!("{}", err);
        assert!(display.contains("test error message"));
    }

    #[test]
    fn test_sftp_error_to_status_code() {
        let err = SftpError::permission_denied("test");
        let code: StatusCode = err.into();
        assert_eq!(code, StatusCode::PermissionDenied);
    }

    #[test]
    fn test_sftp_error_from_io_eof() {
        let io_err = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof");
        let sftp_err: SftpError = io_err.into();
        assert_eq!(sftp_err.code, StatusCode::Eof);
    }

    #[test]
    fn test_sftp_error_from_io_other() {
        let io_err = std::io::Error::other("other error");
        let sftp_err: SftpError = io_err.into();
        assert_eq!(sftp_err.code, StatusCode::Failure);
    }

    #[test]
    fn no_chroot_handler_treats_relative_under_home() {
        // With no chroot, relative paths resolve from the home directory.
        let user = UserInfo::new("testuser");
        let handler = SftpHandler::new(user, None, PathBuf::from("/home/testuser"));

        let result = handler.resolve_path("etc/passwd").unwrap();
        assert_eq!(result, PathBuf::from("/home/testuser/etc/passwd"));

        // Absolute paths are honored verbatim.
        let result = handler.resolve_path("/etc/passwd").unwrap();
        assert_eq!(result, PathBuf::from("/etc/passwd"));
    }

    #[test]
    fn resolve_path_static_chroot_mode() {
        let root = PathBuf::from("/chroot/jail");
        let cwd = root.clone();

        // Relative path joined with chroot root.
        let result = SftpHandler::resolve_path_static("test.txt", Some(&root), &cwd).unwrap();
        assert_eq!(result, PathBuf::from("/chroot/jail/test.txt"));

        // Relative `..` clamped to chroot root.
        let result = SftpHandler::resolve_path_static("../escape", Some(&root), &cwd).unwrap();
        assert_eq!(result, PathBuf::from("/chroot/jail/escape"));

        // Bare "/" is the client's view of the chroot root.
        let result = SftpHandler::resolve_path_static("/", Some(&root), &cwd).unwrap();
        assert_eq!(result, PathBuf::from("/chroot/jail"));

        // Absolute client paths are chroot-relative ("/" == root), so they are
        // re-anchored under the chroot rather than treated as host paths.
        // Regression test for #214: `cd /subdir`, `get /hello.txt` must resolve
        // to `<root>/subdir` and `<root>/hello.txt`, not be rejected.
        let result = SftpHandler::resolve_path_static("/subdir/file", Some(&root), &cwd).unwrap();
        assert_eq!(result, PathBuf::from("/chroot/jail/subdir/file"));

        let result = SftpHandler::resolve_path_static("/hello.txt", Some(&root), &cwd).unwrap();
        assert_eq!(result, PathBuf::from("/chroot/jail/hello.txt"));

        // A host-looking absolute path cannot escape: it is confined under the
        // chroot (the client's `/etc/passwd` maps to `<root>/etc/passwd`, never
        // the host's /etc/passwd).
        let result = SftpHandler::resolve_path_static("/etc/passwd", Some(&root), &cwd).unwrap();
        assert_eq!(result, PathBuf::from("/chroot/jail/etc/passwd"));

        // `..` escape attempts stay clamped to the root, absolute or not.
        let result =
            SftpHandler::resolve_path_static("/../../etc/passwd", Some(&root), &cwd).unwrap();
        assert_eq!(result, PathBuf::from("/chroot/jail/etc/passwd"));
    }

    #[test]
    fn resolve_path_static_no_chroot_mode() {
        let cwd = PathBuf::from("/home/alice");

        // Relative path joined with cwd.
        let result = SftpHandler::resolve_path_static("test.txt", None, &cwd).unwrap();
        assert_eq!(result, PathBuf::from("/home/alice/test.txt"));

        // Absolute path honored verbatim.
        let result = SftpHandler::resolve_path_static("/etc/passwd", None, &cwd).unwrap();
        assert_eq!(result, PathBuf::from("/etc/passwd"));
    }

    #[test]
    fn ensure_target_in_root_allows_no_chroot() {
        // No chroot: every target is allowed; filesystem permissions apply.
        SftpHandler::ensure_target_in_root(None, Path::new("/anywhere/at/all")).unwrap();
    }

    #[test]
    fn ensure_target_in_root_rejects_chroot_escape() {
        let root = PathBuf::from("/chroot/jail");
        let err =
            SftpHandler::ensure_target_in_root(Some(&root), Path::new("/etc/passwd")).unwrap_err();
        assert_eq!(err.code, StatusCode::PermissionDenied);
    }

    #[test]
    fn ensure_target_in_root_allows_inside_chroot() {
        let root = PathBuf::from("/chroot/jail");
        SftpHandler::ensure_target_in_root(Some(&root), Path::new("/chroot/jail/file")).unwrap();
    }

    #[test]
    fn attributes_of_a_file() {
        // Create a temporary file to get real metadata
        use std::fs::File;
        use std::io::Write;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let file_path = dir.path().join("test.txt");
        {
            let mut file = File::create(&file_path).unwrap();
            writeln!(file, "test content").unwrap();
        }

        let stat = nix::sys::stat::stat(&file_path).unwrap();
        let attrs = SftpHandler::attributes(&stat);

        assert!(attrs.size.is_some());
        assert!(attrs.uid.is_some());
        assert!(attrs.gid.is_some());
        assert!(attrs.permissions.is_some());
        assert!(attrs.mtime.is_some());
        assert!(attrs.atime.is_some());
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn chroot_symlink_absolute_target_is_reanchored_not_host() {
        // Security guard (#214 follow-up): under chroot an absolute symlink
        // target is chroot-relative ("/" == root) and must be stored re-anchored
        // under the root. Storing the raw client target would make
        // `symlink /etc/passwd /link` write an on-disk link to the host's real
        // /etc/passwd, escaping the virtual jail (bssh has no `chroot(2)`).
        use russh_sftp::server::Handler;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let chroot = dir.path().to_path_buf();
        let mut handler = SftpHandler::new(
            UserInfo::new("testuser"),
            Some(chroot.clone()),
            chroot.clone(),
        );

        handler
            .symlink(1, "/etc/passwd".to_string(), "/link".to_string())
            .await
            .expect("symlink creation should succeed");

        let on_disk = std::fs::read_link(chroot.join("link")).unwrap();
        // The stored target is confined under the chroot, never the host path.
        assert_eq!(on_disk, chroot.join("etc/passwd"));
        assert!(on_disk.starts_with(&chroot));
        assert_ne!(on_disk, PathBuf::from("/etc/passwd"));
    }

    /// A handler for `directory`, and a file in it that is open for writing.
    async fn file_to_write(directory: &Path) -> (SftpHandler, SftpHandle) {
        use russh_sftp::server::Handler as _;

        let user = UserInfo::new("testuser");
        let mut handler = SftpHandler::new(user, None, directory.to_path_buf());
        let flags = OpenFlags::CREATE | OpenFlags::WRITE;
        let handle = handler
            .open(1, "file".to_string(), flags, FileAttributes::default())
            .await
            .unwrap();
        (handler, handle.handle)
    }

    /// Whether this is a process for one test, which `name` is. Otherwise, run the
    /// test there.
    fn is_own_process(name: &str) -> bool {
        const VARIABLE: &str = "BSSH_TEST_OWN_PROCESS";
        if std::env::var_os(VARIABLE).is_some() {
            return true;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("server::sftp::tests::{name}")])
            .env(VARIABLE, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{text}");
        assert!(text.contains("1 passed"), "{text}");
        false
    }

    /// As with a network file system, which tells only at the end that a write has
    /// failed.
    #[test]
    fn a_close_that_fails_is_not_reported_as_done() {
        use std::os::fd::AsRawFd as _;

        use russh_sftp::server::Handler as _;

        // Another test could get the number of the descriptor.
        const NAME: &str = "a_close_that_fails_is_not_reported_as_done";
        if !is_own_process(NAME) {
            return;
        }
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let directory = tempfile::tempdir().unwrap();
            let (mut handler, handle) = file_to_write(directory.path()).await;
            let descriptor = match handler.handles.lock().await.get(&handle) {
                Some(OpenHandle::File { file, .. }) => file.as_raw_fd(),
                _ => panic!("no file"),
            };
            nix::unistd::close(descriptor).unwrap();
            assert!(handler.close(2, handle).await.is_err());
        });
    }

    /// The client takes the reply as the end of the write.
    #[tokio::test]
    async fn written_data_is_in_the_file_before_the_reply() {
        use russh_sftp::server::Handler as _;

        let directory = tempfile::tempdir().unwrap();
        let (mut handler, handle) = file_to_write(directory.path()).await;
        for count in 1..=500 {
            handler
                .write(2, handle.clone(), count - 1, vec![b'x'])
                .await
                .unwrap();
            let size = std::fs::metadata(directory.path().join("file"))
                .unwrap()
                .len();
            assert_eq!(size, count);
        }
        handler.close(3, handle).await.unwrap();
    }

    /// Otherwise a client reports success for a file that lacks its end, for
    /// example on a full disk.
    #[test]
    fn a_write_that_fails_is_not_reported_as_done() {
        use russh_sftp::server::Handler as _;

        // The limit applies to the whole process.
        const NAME: &str = "a_write_that_fails_is_not_reported_as_done";
        if !is_own_process(NAME) {
            return;
        }
        let limit = nix::libc::rlimit {
            rlim_cur: 1000,
            rlim_max: 1000,
        };
        // SAFETY: `limit` is valid during the call, and ignoring a signal runs
        // no code.
        unsafe {
            nix::libc::signal(nix::libc::SIGXFSZ, nix::libc::SIG_IGN);
            assert_eq!(nix::libc::setrlimit(nix::libc::RLIMIT_FSIZE, &limit), 0);
        }
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let directory = tempfile::tempdir().unwrap();
            let (mut handler, handle) = file_to_write(directory.path()).await;
            let written = handler.write(2, handle.clone(), 0, vec![b'x'; 1000]).await;
            assert!(written.is_ok());
            let written = handler.write(3, handle, 1000, vec![b'x'; 10]).await;
            assert!(written.is_err());
        });
    }
}
