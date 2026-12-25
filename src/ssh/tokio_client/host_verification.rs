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

//! Trust On First Use (TOFU) host key verification.
//!
//! Implements the `accept-new` host key checking mode (#239): a host key that
//! matches any key recorded for the host is accepted, an unknown host is
//! recorded in the known_hosts file and accepted, and a key offered for a host
//! that has recorded keys, none of which match, is rejected with an
//! OpenSSH-style warning. Host trust is checked without writes during the
//! initial server-key callback; after the negotiated key type is verified,
//! staged updates recheck trust under the process/file locks and add their lines
//! at the end of the known_hosts file. New files are private, and failed
//! negotiations cannot create TOFU records.
//!
//! The files are read by [`known_hosts_file`](super::known_hosts_file). All modes
//! go through [`KeyCheck`], so they agree on which keys verify and which count as
//! changed.

use crate::diagnosticln as eprintln;

use russh::keys::{Algorithm, HashAlg, PublicKey};

use super::error::{Error, KnownHostsPlace};
use super::host_key_question::NewKey;
use super::known_hosts_file::{
    COMMAND_OUTPUT, HostName, KeyResult, KnownHostsLookup, Purpose, Stamp, StoredLine, Unreadable,
    append_lines, look_up, stamp,
};
pub(crate) use super::known_hosts_file::{ensure_readable, known_hosts_entry_name};
use crate::ssh::ssh_config::diagnostic::escape_path;
use crate::utils::diagnostics::is_new_warning;
use std::sync::Mutex as StdMutex;
use std::{
    collections::{HashMap, HashSet},
    fs::{File, OpenOptions, TryLockError},
    io,
    path::{Path, PathBuf},
    sync::{LazyLock, PoisonError},
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

/// Serializes every known_hosts check-then-record sequence in this process.
///
/// bssh connects to many nodes in parallel, so several first-time connections
/// to the same new host can run concurrently. Without serialization each of
/// them would observe "unknown host" and append its own entry, and a reader
/// could also observe a half-written line. Holding one lock across the whole
/// check+record critical section makes the sequence atomic within the
/// process: whichever connection wins the race records the key, and the rest
/// re-run the check under the lock and see the entry as already known.
///
/// This is a `tokio::sync::Mutex`, because the wait for the lock file is inside
/// the critical section. It parks contending tasks instead of blocking runtime
/// worker threads.
pub(super) static KNOWN_HOSTS_LOCK: Mutex<()> = Mutex::const_new(());

/// Host keys accepted earlier in this process, keyed by normalized host and
/// port.
///
/// This is a second line of defense for `accept-new`: when no known_hosts path
/// can be determined, this is the only trust state available; when a
/// known_hosts file exists, it catches a conflicting key that another process
/// appended after this run already accepted a different key.
static PROCESS_HOST_PINS: LazyLock<Mutex<HashMap<ProcessPinKey, PublicKey>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(test)]
static FILE_LOCK_ACQUISITIONS: LazyLock<StdMutex<Vec<String>>> =
    LazyLock::new(|| StdMutex::new(Vec::new()));

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProcessPinKey {
    hostname: String,
    port: u16,
    trust_scope: Option<String>,
}

impl ProcessPinKey {
    fn new(hostname: &str, port: u16, trust_scope: Option<&str>) -> Self {
        Self {
            hostname: hostname.to_string(),
            port,
            trust_scope: trust_scope.map(str::to_string),
        }
    }
}

pub(super) struct KnownHostsFileLock {
    file: File,
}

impl Drop for KnownHostsFileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn known_hosts_lock_path(known_hosts_path: &str) -> PathBuf {
    let path = Path::new(known_hosts_path);
    let filename = path
        .file_name()
        .map(|name| format!("{}.lock", name.to_string_lossy()))
        .unwrap_or_else(|| ".known_hosts.lock".to_string());
    match path.parent() {
        Some(parent) => parent.join(filename),
        None => PathBuf::from(filename),
    }
}

/// Create the directory of a lock file. Only a missing last part of the path is
/// created, and only for the user.
fn create_lock_directory(directory: &Path) -> io::Result<()> {
    // The empty path is the current directory.
    if directory.as_os_str().is_empty() || directory.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        match std::fs::DirBuilder::new().mode(0o700).create(directory) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            result => result,
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(directory)
}

/// How long a new key waits for the lock file. It is only held while a program
/// stores a key, so a program that holds it longer hangs.
///
/// This is less than the 30 seconds that a connection has by default, so that the
/// message is about the lock.
const LOCK_LIMIT: Duration = Duration::from_secs(25);
/// The same if the connection does not depend on it.
pub(super) const SHORT_LOCK_LIMIT: Duration = Duration::from_secs(3);

/// How long a new key may wait for the lock file with this `ConnectTimeout`,
/// which also counts the time of the key exchange.
pub(super) fn lock_limit(connect_timeout: Option<Duration>) -> Duration {
    connect_timeout.map_or(LOCK_LIMIT, |limit| LOCK_LIMIT.min(limit / 6 * 5))
}

/// Take the lock file of a known_hosts file, which must be free `limit` after
/// `start`. The error says what is wrong.
pub(super) async fn lock_known_hosts_file(
    known_hosts_path: &str,
    start: Instant,
    limit: Duration,
) -> Result<KnownHostsFileLock, String> {
    /// After this time, the user is told.
    const NOTICE: Duration = Duration::from_secs(2);
    const MAX_DELAY: Duration = Duration::from_millis(50);
    /// Lock files that were not free in time. The many hosts of a run do not all
    /// wait for them.
    static STUCK: StdMutex<Option<HashSet<PathBuf>>> = StdMutex::new(None);

    let lock_path = known_hosts_lock_path(known_hosts_path);
    let shown = escape_path(&lock_path);
    let file = open_lock_file(&lock_path)?;
    let was_stuck = {
        let stuck = STUCK.lock().unwrap_or_else(PoisonError::into_inner);
        (stuck.as_ref()).is_some_and(|stuck| stuck.contains(&lock_path))
    };
    let limit = if was_stuck { limit / 25 } else { limit };
    let mut may_tell = limit > NOTICE * 2;
    let mut delay = Duration::from_millis(1);
    loop {
        match file.try_lock() {
            Ok(()) => break,
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(error)) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(TryLockError::Error(error)) => return Err(format!("cannot lock {shown}: {error}")),
        }
        let waited = start.elapsed();
        if waited >= limit {
            let mut stuck = STUCK.lock().unwrap_or_else(PoisonError::into_inner);
            stuck.get_or_insert_default().insert(lock_path.clone());
            let time = if was_stuck {
                String::new()
            } else {
                format!(" within {} seconds", limit.as_secs())
            };
            return Err(format!("another program has not unlocked {shown}{time}"));
        }
        if may_tell && waited >= NOTICE {
            may_tell = false;
            crate::warningln!("bssh waits until another program unlocks {shown}.");
        }
        tokio::time::sleep(delay.min(limit - waited)).await;
        delay = (delay * 2).min(MAX_DELAY);
    }
    #[cfg(test)]
    FILE_LOCK_ACQUISITIONS
        .lock()
        .unwrap()
        .push(known_hosts_path.to_string());

    Ok(KnownHostsFileLock { file })
}

fn open_lock_file(path: &Path) -> Result<File, String> {
    let fail = |action: &str, path: &Path, error: io::Error| {
        format!("cannot {action} {}: {error}", escape_path(path))
    };
    if let Some(parent) = path.parent() {
        create_lock_directory(parent).map_err(|error| fail("create", parent, error))?;
    }

    let existed = path.exists();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|error| fail("write", path, error))?;

    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
            tracing::warn!("Failed to set mode 0600 on {}: {e}", path.display());
        }
    }
    Ok(file)
}

/// Tell once in a run that the keys of hosts are not stored in a file.
pub(super) fn warn_not_stored(known_hosts_path: &str, problem: &str) {
    let path = escape_path(Path::new(known_hosts_path));
    let subject = format!("host keys are not stored in {path}");
    if is_new_warning(&subject) {
        crate::warningln!("Warning: {subject}: {problem}.");
    }
}

async fn verify_process_pin(
    hostname: &str,
    port: u16,
    trust_scope: Option<&str>,
    server_public_key: &PublicKey,
) -> Result<(), Error> {
    let pins = PROCESS_HOST_PINS.lock().await;
    match pins.get(&ProcessPinKey::new(hostname, port, trust_scope)) {
        Some(pinned) if pinned != server_public_key => {
            print_process_pin_changed_warning(hostname, port, server_public_key);
            Err(Error::HostKeyChanged {
                host: hostname.to_string(),
                port,
                place: None,
            })
        }
        _ => Ok(()),
    }
}

async fn remember_process_pin(
    hostname: &str,
    port: u16,
    trust_scope: Option<&str>,
    server_public_key: &PublicKey,
) {
    PROCESS_HOST_PINS
        .lock()
        .await
        .entry(ProcessPinKey::new(hostname, port, trust_scope))
        .or_insert_with(|| server_public_key.clone());
}

/// How the result of a check counts, as `StrictHostKeyChecking` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CheckMode {
    Strict,
    /// A new key is stored once the user has agreed to it.
    Ask,
    AcceptNew,
    NoCheck,
}

impl CheckMode {
    /// Whether the first key of a host counts for the rest of the run.
    fn pins_first_key(self) -> bool {
        matches!(self, Self::Ask | Self::AcceptNew)
    }

    /// Whether a known_hosts file that cannot be read is a reason to refuse a key.
    pub fn unreadable(self) -> Unreadable {
        match self {
            Self::NoCheck => Unreadable::IsSkipped,
            Self::Strict | Self::Ask | Self::AcceptNew => Unreadable::IsError,
        }
    }
}

/// What is known about a key that is not refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Verdict {
    Known {
        /// The file with the key, or `None` if only `KnownHostsCommand` has it.
        file: Option<String>,
        /// The key is stored for the host without its port.
        without_port: bool,
    },
    New,
    /// Another key is stored, which `StrictHostKeyChecking no` accepts.
    Changed(ChangedKey),
    /// Only keys that cannot be read are stored, which `StrictHostKeyChecking no`
    /// accepts.
    Unusable,
}

/// The line with another key than the offered one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ChangedKey {
    place: KnownHostsPlace,
    /// The type of the stored key, as in messages.
    stored_type: String,
}

impl ChangedKey {
    fn new(line: &StoredLine) -> Self {
        let stored_type = line.key.as_ref().map(algorithm_display_name);
        Self {
            place: KnownHostsPlace::new(line),
            stored_type: stored_type.unwrap_or_default(),
        }
    }

    pub fn of(self, hostname: &str, port: u16) -> Changed {
        Changed::Yes {
            host: hostname.to_ascii_lowercase(),
            port,
            place: self.place,
        }
    }
}

/// A key, and the known_hosts files to compare it with.
#[derive(Debug, Clone, Copy)]
pub(super) struct KeyCheck<'a> {
    pub key: &'a PublicKey,
    pub files: &'a [String],
    pub mode: CheckMode,
}

impl KeyCheck<'_> {
    fn look_up(
        &self,
        host: &HostName,
        command_output: Option<&[u8]>,
    ) -> Result<KnownHostsLookup, Error> {
        let unreadable = self.mode.unreadable();
        look_up(host, self.files, command_output, Purpose::Key, unreadable)
            .map_err(|unreadable| unreadable.report(self.files))
    }

    /// Look a host up in the files and in `command_output`, the output of
    /// `KnownHostsCommand` for it. Every reason to refuse the key is an error,
    /// except that it is new.
    pub fn run(
        &self,
        hostname: &str,
        port: u16,
        command_output: Option<&[u8]>,
    ) -> Result<Verdict, Error> {
        if self.mode != CheckMode::NoCheck {
            ensure_recordable_hostname(hostname)?;
        }
        let host = HostName::new(hostname, Some(port));
        let lookup = self.look_up(&host, command_output)?;
        match lookup.check(self.key) {
            KeyResult::Revoked(line) => Err(reject_revoked_key(&host, hostname, port, line)),
            KeyResult::Found { line, without_port } => Ok(Verdict::Known {
                file: line.file.map(|index| self.files[index].clone()),
                without_port,
            }),
            KeyResult::New => Ok(Verdict::New),
            KeyResult::Changed(line) => {
                let changed = ChangedKey::new(line);
                if self.mode == CheckMode::NoCheck {
                    return Ok(Verdict::Changed(changed));
                }
                self.warn_about_changed_key(hostname, port, &changed);
                Err(Error::HostKeyChanged {
                    host: hostname.to_ascii_lowercase(),
                    port,
                    place: Some(changed.place),
                })
            }
            KeyResult::Unusable(line) if self.mode == CheckMode::NoCheck => {
                line.warn_if_unreadable(&host);
                Ok(Verdict::Unusable)
            }
            KeyResult::Unusable(line) => {
                let problem = line.key.as_ref().err().cloned().unwrap_or_default();
                Err(Error::HostKeyUnusable {
                    host: host.as_str().to_string(),
                    place: KnownHostsPlace::new(line),
                    problem,
                })
            }
        }
    }

    /// Only look for a `@revoked` line, which counts whoever else vouches for the
    /// key.
    pub fn ensure_not_revoked(
        &self,
        hostname: &str,
        port: u16,
        command_output: Option<&[u8]>,
    ) -> Result<(), Error> {
        let host = HostName::new(hostname, Some(port));
        let lookup = self.look_up(&host, command_output)?;
        match lookup.revocation(self.key) {
            Some(line) => Err(reject_revoked_key(&host, hostname, port, line)),
            None => Ok(()),
        }
    }

    /// With `StrictHostKeyChecking no`, many hosts can have changed keys, for
    /// example containers that get the addresses of older ones. Then only the
    /// first warning is a long one.
    pub fn warn_about_changed_key(&self, hostname: &str, port: u16, changed: &ChangedKey) {
        /// As many hosts have a warning of their own.
        const MAX_WARNINGS: usize = 10;
        static HOSTS: StdMutex<Option<HashSet<String>>> = StdMutex::new(None);

        let hostname = hostname.to_ascii_lowercase();
        if self.mode != CheckMode::NoCheck {
            return print_host_key_changed_warning(&hostname, port, self.key, changed);
        }
        let entry = known_hosts_entry_name(&hostname, port);
        let position = {
            let mut hosts = HOSTS.lock().unwrap_or_else(PoisonError::into_inner);
            let hosts = hosts.get_or_insert_default();
            // Another connection to the same host.
            if !hosts.insert(entry.clone()) {
                return;
            }
            hosts.len()
        };
        if position == 1 {
            return print_host_key_changed_warning(&hostname, port, self.key, changed);
        }
        let text = format!(
            "the host key of '{entry}' has changed too. The {} key is {}, and {} has another one.",
            algorithm_display_name(self.key),
            self.key.fingerprint(HashAlg::Sha256),
            changed.place,
        );
        if position <= MAX_WARNINGS {
            eprintln!("Warning: {text}");
            return;
        }
        if position == MAX_WARNINGS + 1 {
            eprintln!("Warning: the host keys of more hosts have changed. -v shows them.");
        }
        tracing::info!("Warning: {text}");
    }

    /// Tell that the key of an address, which `CheckHostIP` looks up, is another
    /// one. With `StrictHostKeyChecking no` that changes nothing.
    pub fn warn_about_address(&self, hostname: &str, address: &str, changed: &ChangedKey) {
        eprintln!(
            "Warning: the {} host key for '{hostname}' differs from the key for the IP address '{address}' in {}.",
            algorithm_display_name(self.key),
            changed.place
        );
    }

    /// The error for a key that is new, with strict checking.
    pub fn unknown_host_error(&self, hostname: &str, port: u16) -> Error {
        Error::HostKeyUnknown {
            key_type: algorithm_display_name(self.key),
            host: hostname.to_ascii_lowercase(),
            port,
        }
    }
}

/// Print a loud warning. `StrictHostKeyChecking no` does not accept such a key
/// either.
fn reject_revoked_key(host: &HostName, hostname: &str, port: u16, line: &StoredLine) -> Error {
    let place = KnownHostsPlace::new(line);
    let entry = host.as_str();
    eprintln!(
        "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
         @    WARNING: REVOKED HOST KEY!                           @\n\
         @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
         The key offered by '{entry}' matches a key explicitly revoked at {place}.\n\
         This most likely means the key has been compromised. Connecting is refused.\n\
         Do not remove the @revoked entry unless you are certain the revocation itself was a mistake."
    );
    Error::HostKeyRevoked {
        host: hostname.to_ascii_lowercase(),
        port,
        place,
    }
}

/// Longest hostname accepted in a known_hosts entry. A DNS name cannot exceed
/// 253 characters, so this only bounds the line length against a hostname that
/// could never have resolved anyway.
const MAX_KNOWN_HOSTS_HOSTNAME_LEN: usize = 255;

/// Reject a hostname that cannot be represented as a known_hosts entry.
///
/// An entry is written as `{host} <key>` (or `[{host}]:{port} <key>`) with no
/// escaping, a blank ends the host field, `,` separates its names, a line that
/// begins with `#` is a comment, and `|1|` begins a hashed name. A hostname
/// carrying any of those, or any whitespace or control character, therefore
/// does not round-trip: it can forge a second entry that pins the offered key for a host the user never
/// named, silently pin one key for a whole list of hosts, or write a line that
/// can never match again, in which case every later connection is a fresh first
/// use that accepts any key and appends yet another entry.
///
/// Nothing validates the hostname on the way here. `validate_hostname` is
/// reached only from `-H/--hosts` and is then overwritten by the unvalidated
/// `~/.ssh/config` `HostName`; `Config::from_backendai_env` only trims the
/// platform-supplied `BACKENDAI_CLUSTER_HOSTS` value; `AuthContext::new`
/// rejects only NUL, LF and CR; and the port-forwarding path in
/// `commands::exec` skips `AuthContext` entirely. So the check belongs at the
/// point of use, where every connection path passes through.
///
/// A hostname that cannot be recorded also cannot be verified on any later
/// connection, so this fails closed rather than connecting unverified.
fn ensure_recordable_hostname(hostname: &str) -> Result<(), Error> {
    // `*`, `?` and `!` make patterns, so the entry would match other hosts.
    const REJECTED: [char; 7] = ['#', ',', '|', '*', '?', '!', '\\'];

    let problem = if hostname.is_empty() {
        Some("it is empty")
    } else if hostname.len() > MAX_KNOWN_HOSTS_HOSTNAME_LEN {
        Some("it is too long")
    } else if hostname
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        Some("it contains whitespace or a control character")
    } else if hostname.contains(REJECTED) {
        Some("it contains a known_hosts metacharacter")
    } else {
        None
    };

    match problem {
        None => Ok(()),
        Some(problem) => Err(Error::HostKeyRefused(format!(
            "the name of the host cannot be stored in known_hosts, because {problem}"
        ))),
    }
}

/// Host-key trust changes staged until the negotiated key type is checked.
/// Dropping this value has no persistent or process-pin side effects.
#[derive(Debug, Clone, Default)]
pub(super) struct HostKeyTrust {
    updates: Vec<HostKeyUpdate>,
    pub verified_key: Option<PublicKey>,
    pub rotation_allowed: bool,
    /// A certificate authority, `KnownHostsCommand` or DNS vouches for the key,
    /// so it is not new although no known_hosts file may have it.
    pub vouched: bool,
    /// The user has to agree to the key before it is used.
    pub question: Option<NewKey>,
    /// What `StrictHostKeyChecking no` accepted although another key is stored.
    pub changed: Changed,
}

/// Whether another key is stored for a host, which `StrictHostKeyChecking no`
/// accepts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) enum Changed {
    #[default]
    No,
    /// Only a known_hosts file of the destination has another key for this jump
    /// host.
    InFileOfDestination,
    Yes {
        host: String,
        port: u16,
        place: KnownHostsPlace,
    },
}

#[derive(Debug, Clone)]
struct HostKeyUpdate {
    /// The names whose key is new.
    identities: Vec<(String, u16)>,
    key: PublicKey,
    paths: Vec<String>,
    /// The name of the host itself is new, not only its address.
    is_new_host: bool,
    write_path: Option<String>,
    hash: bool,
    /// See `SshConnectionConfig::hides_info`.
    hides_info: bool,
    mode: CheckMode,
    /// See [`lock_limit`].
    lock_limit: Duration,
}

/// What became of a [`HostKeyUpdate`].
enum Outcome {
    Stored,
    /// The host is accepted all the same.
    NotStored,
    /// Another key was stored meanwhile.
    Changed(Changed),
}

impl HostKeyUpdate {
    /// The files that one key in memory stands for.
    fn pin_scope(&self) -> Option<String> {
        (!self.paths.is_empty()).then(|| self.paths.join("\0"))
    }
}

impl HostKeyTrust {
    /// Store the key later for each of `identities` whose verdict is
    /// [`Verdict::New`]. Nothing is stored if one of them has another key. The
    /// first one is the name of the host, about which the user may be asked, and
    /// the other one its address.
    ///
    /// This takes no file lock, because that may create a lock file or a
    /// directory before the key's negotiated type has been checked.
    pub async fn stage(
        &mut self,
        check: KeyCheck<'_>,
        identities: &[(&str, u16, Verdict)],
        write_path: Option<&str>,
        hash: bool,
        hides_info: bool,
        lock_limit: Duration,
    ) -> Result<(), Error> {
        let mut update = HostKeyUpdate {
            identities: Vec::new(),
            key: check.key.clone(),
            paths: check.files.to_vec(),
            is_new_host: matches!(identities, [(_, _, Verdict::New), ..]),
            write_path: write_path.map(str::to_owned),
            hash,
            hides_info,
            mode: check.mode,
            lock_limit,
        };
        if check.mode == CheckMode::Strict {
            return Ok(());
        }
        let scope = update.pin_scope();
        for (index, (hostname, port, verdict)) in identities.iter().enumerate() {
            let hostname = hostname.to_ascii_lowercase();
            if check.mode.pins_first_key() {
                verify_process_pin(&hostname, *port, scope.as_deref(), check.key).await?;
            }
            match verdict {
                Verdict::New => {
                    if check.mode == CheckMode::Ask && index == 0 {
                        self.question = Some(NewKey {
                            hostname: hostname.clone(),
                            port: *port,
                            key: check.key.clone(),
                            files: check.files.to_vec(),
                        });
                    }
                    update.identities.push((hostname, *port));
                }
                Verdict::Known { .. } => {}
                Verdict::Changed(_) | Verdict::Unusable => return Ok(()),
            }
        }
        if !update.identities.is_empty() {
            self.updates.push(update);
        }
        Ok(())
    }

    /// Use the key for this connection only.
    pub fn forget(&mut self) {
        self.updates.clear();
    }

    /// Store the key. All names are checked again while the locks are held,
    /// because another connection may have stored a key since [`Self::stage`].
    ///
    /// The caller has checked that the user agrees to it.
    pub async fn commit(&mut self) -> Result<(), Error> {
        for update in std::mem::take(&mut self.updates) {
            match update.commit().await? {
                Outcome::Stored => {}
                // `UpdateHostKeys` could not store its keys either.
                Outcome::NotStored => self.rotation_allowed = false,
                Outcome::Changed(changed) => self.changed = changed,
            }
        }
        Ok(())
    }
}

impl HostKeyUpdate {
    async fn commit(&self) -> Result<Outcome, Error> {
        /// How often another program may change the file while it is read or
        /// written.
        const MAX_ATTEMPTS: usize = 10;

        // Without a file, `accept-new` keeps the key in memory, and `no` does not.
        if self.write_path.is_none() && self.mode == CheckMode::NoCheck {
            return Ok(Outcome::Stored);
        }
        // The lookup has skipped a file that cannot be read, and told the user. The
        // file and its lock are not touched.
        if self.mode.unreadable() == Unreadable::IsSkipped
            && (self.write_path.as_deref()).is_some_and(|path| stamp(Path::new(path)).is_err())
        {
            return Ok(Outcome::NotStored);
        }
        let start = Instant::now();
        let limit = if self.must_be_stored() {
            self.lock_limit
        } else {
            self.lock_limit.min(SHORT_LOCK_LIMIT)
        };
        let _guard = KNOWN_HOSTS_LOCK.lock().await;
        let _file_lock = match &self.write_path {
            Some(path) => match lock_known_hosts_file(path, start, limit).await {
                Ok(lock) => Some(lock),
                Err(problem) => return self.not_stored(path, &problem),
            },
            None => None,
        };
        let mut attempts = 0;
        let new = loop {
            attempts += 1;
            // `ssh` does not take the lock, so the file can change at any time.
            let before = self
                .write_path
                .as_deref()
                .map(|path| stamp(Path::new(path)));
            let new = match self.still_new().await? {
                Ok(new) => new,
                Err(outcome) => return Ok(outcome),
            };
            let (Some(path), false) = (&self.write_path, new.is_empty()) else {
                break new;
            };
            let recorded = match before.transpose() {
                Ok(before) => {
                    let before = before.flatten();
                    record_host_identities(&new, &self.key, path, before.as_ref(), self.hash)
                        .inspect(|is_recorded| {
                            if *is_recorded && !self.hides_info {
                                tell_about_new_identities(&new, &self.key);
                            }
                        })
                }
                Err(error) => {
                    let path = escape_path(Path::new(path));
                    Err(format!("cannot read {path}: {error}"))
                }
            };
            let problem = match recorded {
                Ok(true) => break new,
                Ok(false) if attempts < MAX_ATTEMPTS => continue,
                Ok(false) => "another program changes the file all the time".to_string(),
                Err(problem) => problem,
            };
            return self.not_stored(path, &problem);
        };
        if self.mode.pins_first_key() {
            let scope = self.pin_scope();
            for (hostname, port) in new {
                remember_process_pin(hostname, port, scope.as_deref(), &self.key).await;
            }
        }
        Ok(Outcome::Stored)
    }

    /// Whether the host is refused if its key cannot be stored. Else it would be
    /// new each time, and `accept-new` would accept any key. As in OpenSSH, the
    /// address of a host with a known key does not matter, and `no` goes on.
    fn must_be_stored(&self) -> bool {
        self.is_new_host && self.mode != CheckMode::NoCheck
    }

    fn not_stored(&self, path: &str, problem: &str) -> Result<Outcome, Error> {
        if !self.must_be_stored() {
            warn_not_stored(path, problem);
            return Ok(Outcome::NotStored);
        }
        let name = (self.identities.first())
            .map(|(hostname, port)| known_hosts_entry_name(hostname, *port))
            .unwrap_or_default();
        Err(Error::HostKeyRefused(format!(
            "the key of '{name}' is new and cannot be stored: {problem}. Set UserKnownHostsFile to a file that can be written, or add the key to a known_hosts file beforehand"
        )))
    }

    /// The names whose key is still new, or the reason to store none.
    async fn still_new(&self) -> Result<Result<Vec<(&str, u16)>, Outcome>, Error> {
        let check = KeyCheck {
            key: &self.key,
            files: &self.paths,
            mode: self.mode,
        };
        let scope = self.pin_scope();
        let mut new = Vec::new();
        for (hostname, port) in &self.identities {
            ensure_recordable_hostname(hostname)?;
            let verdict = check.run(hostname, *port, None)?;
            if self.mode.pins_first_key() {
                verify_process_pin(hostname, *port, scope.as_deref(), &self.key).await?;
            }
            match verdict {
                Verdict::New => new.push((hostname.as_str(), *port)),
                Verdict::Known { .. } => {}
                Verdict::Unusable => return Ok(Err(Outcome::Stored)),
                Verdict::Changed(changed) => {
                    check.warn_about_changed_key(hostname, *port, &changed);
                    return Ok(Err(Outcome::Changed(changed.of(hostname, *port))));
                }
            }
        }
        Ok(Ok(new))
    }
}

/// Add a line for each name, unless the file has changed since it had the stamp
/// `since`. The caller holds the locks.
fn record_host_identities(
    identities: &[(&str, u16)],
    server_public_key: &PublicKey,
    known_hosts_path: &str,
    since: Option<&Stamp>,
    hash_known_hosts: bool,
) -> Result<bool, String> {
    let names = identities
        .iter()
        .map(|(hostname, port)| HostName::new(hostname, Some(*port)))
        .collect::<Vec<_>>();
    let mut lines = String::new();
    for name in &names {
        lines +=
            &super::hostkey_rotation::host_key_lines(&[name], server_public_key, hash_known_hosts)?;
    }
    if !append_lines(known_hosts_path, lines.as_bytes(), since)? {
        return Ok(false);
    }
    Ok(true)
}

fn tell_about_new_identities(identities: &[(&str, u16)], server_public_key: &PublicKey) {
    for (hostname, port) in identities {
        eprintln!(
            "Permanently added '{}' ({}) to the list of known hosts.",
            HostName::new(hostname, Some(*port)).as_str(),
            algorithm_display_name(server_public_key)
        );
    }
}

/// OpenSSH-style short algorithm name for user-facing messages
/// (e.g. `ED25519` rather than `ssh-ed25519`).
pub(super) fn algorithm_display_name(key: &PublicKey) -> String {
    match key.algorithm() {
        Algorithm::Ed25519 => "ED25519".to_string(),
        Algorithm::Rsa { .. } => "RSA".to_string(),
        Algorithm::Ecdsa { .. } => "ECDSA".to_string(),
        Algorithm::Dsa => "DSA".to_string(),
        Algorithm::SkEd25519 => "ED25519-SK".to_string(),
        Algorithm::SkEcdsaSha2NistP256 => "ECDSA-SK".to_string(),
        Algorithm::MlDsa44Ed25519 => "MLDSA44-ED25519".to_string(),
        Algorithm::MlDsa87P384 => "MLDSA87-P384".to_string(),
        other => other.as_str().to_uppercase(),
    }
}

/// What the user can do about the line with the other key, if the change is
/// right.
///
/// The command names the entry as known_hosts records it, so that it works for
/// other ports. Both arguments are double quoted, because zsh refuses an
/// unquoted `[host]:port` as a pattern without a match, and because the path may
/// contain spaces. It removes the whole line, so it is not for shared ones. There
/// is no command if a shell would read something else than the two names.
pub(crate) fn changed_key_remedy(host: &str, port: u16, place: Option<&KnownHostsPlace>) -> String {
    let is_plain = |text: &str| !text.contains(['"', '$', '`', '\\', '!', '\'']);
    match place {
        None => "run bssh again".to_string(),
        Some(place) if place.path == COMMAND_OUTPUT => {
            format!("correct the output of {COMMAND_OUTPUT}")
        }
        Some(place) if place.is_shared => {
            format!("correct {place}, which other hosts may use too")
        }
        Some(place) if !is_plain(&place.path) || !is_plain(host) => {
            format!("remove the old entry at {place}")
        }
        Some(place) => format!(
            "remove the old entry with 'ssh-keygen -f \"{}\" -R \"{}\"'",
            place.path,
            known_hosts_entry_name(host, port)
        ),
    }
}

/// Print the loud OpenSSH-style warning for a changed host key. The stored line
/// is never modified.
fn print_host_key_changed_warning(
    hostname: &str,
    port: u16,
    server_public_key: &PublicKey,
    changed: &ChangedKey,
) {
    let algo = algorithm_display_name(server_public_key);
    let stored = &changed.stored_type;
    let fingerprint = server_public_key.fingerprint(HashAlg::Sha256);
    let place = &changed.place;
    let path = &place.path;
    let remedy = changed_key_remedy(hostname, port, Some(place));
    eprintln!(
        "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
         @    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n\
         @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
         IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\n\
         Someone could be eavesdropping on you right now (man-in-the-middle attack)!\n\
         It is also possible that a host key has just been changed.\n\
         The fingerprint for the {algo} key sent by the remote host is\n\
         {fingerprint}.\n\
         Please contact your system administrator.\n\
         Add correct host key in {path} to get rid of this message.\n\
         Offending {stored} key in {place}\n\
         If the key change is expected, {remedy}."
    );
}

fn print_process_pin_changed_warning(hostname: &str, port: u16, server_public_key: &PublicKey) {
    let algo = algorithm_display_name(server_public_key);
    let fingerprint = server_public_key.fingerprint(HashAlg::Sha256);
    let entry_name = known_hosts_entry_name(hostname, port);
    eprintln!(
        "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
         @    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n\
         @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
         The key offered by '{entry_name}' differs from a host key already accepted earlier in this bssh process.\n\
         The fingerprint for the {algo} key sent by the remote host is\n\
         {fingerprint}.\n\
         Connecting is refused because this may indicate a mid-run man-in-the-middle attack or a conflicting known_hosts update from another process."
    );
}

/// Checks of a key without a connection.
#[cfg(test)]
pub(super) mod test_support {
    use super::*;

    /// Check a key for all of `names`, and store it where it is new and `mode`
    /// allows that. `false` if it is new with strict checking.
    pub async fn check_names(
        check: KeyCheck<'_>,
        names: &[(&str, u16)],
        write_path: Option<&str>,
        hash: bool,
    ) -> Result<bool, super::Error> {
        let mut identities = Vec::new();
        for (hostname, port) in names {
            let verdict = check.run(hostname, *port, None)?;
            if verdict == Verdict::New && check.mode == CheckMode::Strict {
                return Ok(false);
            }
            identities.push((*hostname, *port, verdict));
        }
        let mut trust = HostKeyTrust::default();
        trust
            .stage(check, &identities, write_path, hash, false, LOCK_LIMIT)
            .await?;
        trust.commit().await?;
        Ok(true)
    }

    pub async fn verify_accept_new(
        hostname: &str,
        port: u16,
        key: &PublicKey,
        path: &str,
    ) -> Result<bool, super::Error> {
        let check = KeyCheck {
            key,
            files: &[path.to_string()],
            mode: CheckMode::AcceptNew,
        };
        check_names(check, &[(hostname, port)], Some(path), false).await
    }

    pub async fn verify_strict(
        hostname: &str,
        port: u16,
        key: &PublicKey,
        path: &str,
    ) -> Result<bool, super::Error> {
        let check = KeyCheck {
            key,
            files: &[path.to_string()],
            mode: CheckMode::Strict,
        };
        check_names(check, &[(hostname, port)], None, false).await
    }

    /// Add a line for a host.
    pub fn record_host_key(hostname: &str, port: u16, key: &PublicKey, path: &str) {
        use std::io::Write as _;

        let name = known_hosts_entry_name(hostname, port);
        let mut options = std::fs::OpenOptions::new();
        let mut file = options.append(true).create(true).open(path).unwrap();
        writeln!(file, "{name} {}", key.to_openssh().unwrap()).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::ssh::tokio_client::{ClientHandler, Error, ServerCheckMethod};
    use russh::keys::PrivateKey;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn generate_key() -> PrivateKey {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .expect("ed25519 key generation should not fail")
    }

    /// A fixed RSA public key, used wherever a test needs a key of a *different*
    /// algorithm than [`generate_key`]'s ED25519.
    ///
    /// This is a checked-in fixture rather than `PrivateKey::random(..,
    /// Algorithm::Rsa { .. })` because ssh-key always generates 4096-bit RSA and
    /// the pure-Rust prime search costs minutes in an unoptimized test build.
    /// Only the public half is ever needed.
    const RSA_PUBLIC_KEY_FIXTURE: &str = "AAAAB3NzaC1yc2EAAAADAQABAAABAQDHQLu1Tz0J6aMlXcWUot3RKzgkfGen5V0tlCTDCmvUsqdkNZyKjbXLz725KrF8D4KZadci68LKgJ1oqyMKnjFRH40l3JMlNUQaWSo7wROStyax3cyJB+h//z9l8BB/6diq2JZk1UOl0DflsFtKc1p0KgmUhG6hY/Gu8CZQx8L1Y0N2SC1L4LRgx0gYvGt3MisAyvjl5Hah2d3GVi+PS9Jb2Ckmfrr4JQ3BEO0x4vhJWUGn2D1Nh5asTIvW/7v5k6DfkUWY8unQv5Wu/aEOC9NfuIWX8dS5mClvm8g8HVZ7gXW7zwvCq5a7cKn3IggMehzdTG1nN/dtLUCh3FTJt7iV";

    fn rsa_public_key() -> PublicKey {
        let key = russh::keys::parse_public_key_base64(RSA_PUBLIC_KEY_FIXTURE)
            .expect("the RSA fixture must parse");
        assert!(
            matches!(key.algorithm(), Algorithm::Rsa { .. }),
            "the fixture must be an RSA key so it differs from generate_key()"
        );
        key
    }

    /// Non-empty known_hosts lines.
    fn entry_lines(path: &Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(str::to_string)
            .collect()
    }

    fn temp_known_hosts() -> (TempDir, PathBuf, String) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("known_hosts");
        let path_str = path.to_str().unwrap().to_string();
        (dir, path, path_str)
    }

    /// Wrap a plain host key the way russh 0.63 hands it to
    /// `Handler::check_server_key`, which now takes a `PublicKeyOrCertificate`.
    fn host_key(key: &PublicKey) -> russh::keys::PublicKeyOrCertificate {
        russh::keys::PublicKeyOrCertificate::from(key.clone())
    }

    /// Build the OpenSSH *host certificate* form of `check_server_key`'s
    /// argument: `subject`'s public key signed by `ca`, valid forever for
    /// principal `node1.example.com`.
    fn host_certificate(
        subject: &PrivateKey,
        ca: &PrivateKey,
    ) -> russh::keys::PublicKeyOrCertificate {
        let mut builder = russh::keys::ssh_key::certificate::Builder::new_with_random_nonce(
            &mut rand::rng(),
            subject.public_key(),
            0,
            u64::MAX,
        )
        .expect("certificate builder should accept a valid validity window");
        builder.key_id("bssh-test").unwrap();
        builder
            .cert_type(russh::keys::ssh_key::certificate::CertType::Host)
            .unwrap();
        builder.valid_principal("node1.example.com").unwrap();
        russh::keys::PublicKeyOrCertificate::Certificate(
            builder.sign(ca).expect("signing with an ED25519 CA works"),
        )
    }

    /// A path may come from a file that others can write, and is no command.
    #[test]
    fn a_command_is_only_suggested_if_a_shell_reads_it_literally() {
        let remedy = |path: &str, host: &str| {
            let place = KnownHostsPlace {
                path: path.into(),
                line: 7,
                is_shared: false,
            };
            changed_key_remedy(host, 2222, Some(&place))
        };
        assert_eq!(
            remedy("/a b/known_hosts", "node"),
            "remove the old entry with 'ssh-keygen -f \"/a b/known_hosts\" -R \"[node]:2222\"'"
        );
        for special in ["$(id)", "`id`", "a\"b", "a\\b", "a!b", "a'b"] {
            let path = format!("/{special}/known_hosts");
            let expected = format!("remove the old entry at {path}:7");
            assert_eq!(remedy(&path, "node"), expected);
            assert!(!remedy("/known_hosts", special).contains("ssh-keygen"));
        }
    }

    #[test]
    fn only_the_last_directory_of_a_lock_file_is_created() {
        let folder = TempDir::new().unwrap();
        let path = |name: &str| folder.path().join(name);
        create_lock_directory(Path::new("")).unwrap();
        create_lock_directory(folder.path()).unwrap();
        create_lock_directory(&path("new")).unwrap();
        create_lock_directory(&path("new")).unwrap();
        #[cfg(unix)]
        {
            create_lock_directory(&path("missing/new")).unwrap_err();
            assert!(!path("missing").exists());
            use std::os::unix::fs::PermissionsExt as _;
            let mode = path("new").metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    #[tokio::test]
    async fn test_accept_new_records_unknown_host_and_accepts() {
        let (_dir, path, path_str) = temp_known_hosts();
        let key = generate_key();

        // First connection: file does not exist yet, host is unknown.
        let result = verify_accept_new("node1.example.com", 22, key.public_key(), &path_str).await;
        assert!(matches!(result, Ok(true)), "unknown host must be accepted");

        let lines = entry_lines(&path);
        assert_eq!(lines.len(), 1, "exactly one entry must be recorded");
        assert!(
            lines[0].starts_with("node1.example.com "),
            "port 22 must be recorded as the bare hostname, got: {}",
            lines[0]
        );
        assert!(lines[0].contains("ssh-ed25519"));
    }

    #[tokio::test]
    async fn test_accept_new_fresh_file_does_not_start_with_blank_line() {
        let (_dir, path, path_str) = temp_known_hosts();
        let key = generate_key();

        let result = verify_accept_new("node1.example.com", 22, key.public_key(), &path_str).await;
        assert!(matches!(result, Ok(true)));

        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(
            !contents.starts_with('\n'),
            "fresh known_hosts must not start with a blank line, got {contents:?}"
        );
    }

    #[tokio::test]
    async fn test_accept_new_second_connection_does_not_duplicate() {
        let (_dir, path, path_str) = temp_known_hosts();
        let key = generate_key();

        for _ in 0..3 {
            let result =
                verify_accept_new("node1.example.com", 22, key.public_key(), &path_str).await;
            assert!(matches!(result, Ok(true)));
        }

        assert_eq!(
            entry_lines(&path).len(),
            1,
            "repeat connections with the same key must not append duplicates"
        );
    }

    #[tokio::test]
    async fn test_accept_new_rejects_changed_key_and_keeps_entry() {
        let (_dir, path, path_str) = temp_known_hosts();
        let original = generate_key();
        let imposter = generate_key();

        let result =
            verify_accept_new("node1.example.com", 22, original.public_key(), &path_str).await;
        assert!(matches!(result, Ok(true)));
        let recorded = entry_lines(&path);

        // Same host now presents a different key: must be rejected with the
        // dedicated changed-key error, not accepted and not re-recorded.
        let result =
            verify_accept_new("node1.example.com", 22, imposter.public_key(), &path_str).await;
        match result {
            Err(Error::HostKeyChanged { host, port, place }) => {
                assert_eq!(host, "node1.example.com");
                assert_eq!(port, 22);
                assert_eq!(place.unwrap().path, path_str);
            }
            other => panic!("expected HostKeyChanged, got {other:?}"),
        }

        assert_eq!(
            entry_lines(&path),
            recorded,
            "the conflicting entry must not be overwritten or appended to"
        );
    }

    #[tokio::test]
    async fn test_accept_new_rejects_alternate_algorithm_key_for_known_host() {
        let (_dir, path, path_str) = temp_known_hosts();
        let pinned = generate_key();

        let result =
            verify_accept_new("node1.example.com", 22, pinned.public_key(), &path_str).await;
        assert!(matches!(result, Ok(true)));
        let recorded = entry_lines(&path);
        assert_eq!(recorded.len(), 1, "the ED25519 key must be pinned first");

        // The host is known, just not with an RSA key, so the key is not new.
        let result = verify_accept_new("node1.example.com", 22, &rsa_public_key(), &path_str).await;
        match result {
            Err(Error::HostKeyChanged { host, port, place }) => {
                assert_eq!(host, "node1.example.com");
                assert_eq!(port, 22);
                assert_eq!(place.unwrap().path, path_str);
            }
            other => {
                panic!("expected HostKeyChanged for an alternate-algorithm key, got {other:?}")
            }
        }

        assert_eq!(
            entry_lines(&path),
            recorded,
            "no second entry may be appended for an already-pinned host"
        );
    }

    #[tokio::test]
    async fn test_accept_new_accepts_key_matching_any_recorded_entry() {
        let (_dir, path, path_str) = temp_known_hosts();
        let stale = generate_key();
        let current = generate_key();

        // Two ED25519 entries for one host: a stale key kept beside the rotated
        // one. OpenSSH's `check_key_in_hostkeys` returns HOST_OK as soon as
        // *any* key recorded for the host matches, so both of these keys
        // verify.
        std::fs::write(
            &path,
            format!(
                "node1.example.com {}\nnode1.example.com {}\n",
                stale.public_key().to_openssh().unwrap(),
                current.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();
        let recorded = entry_lines(&path);
        assert_eq!(recorded.len(), 2, "the fixture must hold two entries");

        let result =
            verify_accept_new("node1.example.com", 22, current.public_key(), &path_str).await;
        assert!(
            matches!(result, Ok(true)),
            "a key matching the second entry must be accepted, got {result:?}"
        );
        assert_eq!(
            entry_lines(&path),
            recorded,
            "an already-recorded key must not be appended again"
        );

        // The stale key is still a recorded key for the host, so OpenSSH keeps
        // accepting it until the operator removes that entry.
        let result =
            verify_accept_new("node1.example.com", 22, stale.public_key(), &path_str).await;
        assert!(
            matches!(result, Ok(true)),
            "a key matching the first entry must be accepted, got {result:?}"
        );
        assert_eq!(entry_lines(&path), recorded);
    }

    #[tokio::test]
    async fn test_accept_new_known_match_avoids_file_lock() {
        let (_dir, path, path_str) = temp_known_hosts();
        let key = generate_key();
        std::fs::write(
            &path,
            format!(
                "node1.example.com {}\n",
                key.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();

        FILE_LOCK_ACQUISITIONS.lock().unwrap().clear();
        let result = verify_accept_new("node1.example.com", 22, key.public_key(), &path_str).await;
        assert!(matches!(result, Ok(true)));
        let acquisitions = FILE_LOCK_ACQUISITIONS.lock().unwrap();
        assert!(
            !acquisitions.iter().any(|path| path == &path_str),
            "a definite known-host match must return before acquiring the file lock"
        );
    }

    #[tokio::test]
    async fn test_accept_new_accepts_per_host_key_beside_shared_cluster_entry() {
        let (_dir, path, path_str) = temp_known_hosts();
        let shared = generate_key();
        let own = generate_key();

        // Cluster-style known_hosts: one comma-separated line pins a shared key
        // for every node, and a later line pins node2's own key. OpenSSH
        // matches the host against both lines and accepts either key.
        std::fs::write(
            &path,
            format!(
                "node1,node2,node3 {}\nnode2 {}\n",
                shared.public_key().to_openssh().unwrap(),
                own.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();
        let recorded = entry_lines(&path);

        let result = verify_accept_new("node2", 22, own.public_key(), &path_str).await;
        assert!(
            matches!(result, Ok(true)),
            "node2's own pinned key must be accepted, got {result:?}"
        );
        assert_eq!(
            entry_lines(&path),
            recorded,
            "nothing may be appended for an already-pinned host"
        );
    }

    #[tokio::test]
    async fn test_accept_new_conflict_reports_the_last_line() {
        let (_dir, path, path_str) = temp_known_hosts();
        let stale = generate_key();
        let imposter = generate_key();

        // As in OpenSSH, the last line with another key is the offending one.
        std::fs::write(
            &path,
            format!(
                "node1.example.com {}\nnode1.example.com {}\n",
                rsa_public_key().to_openssh().unwrap(),
                stale.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();
        let recorded = entry_lines(&path);
        assert_eq!(recorded.len(), 2, "the fixture must hold two entries");

        let result =
            verify_accept_new("node1.example.com", 22, imposter.public_key(), &path_str).await;
        match result {
            Err(Error::HostKeyChanged { host, port, place }) => {
                assert_eq!(host, "node1.example.com");
                assert_eq!(port, 22);
                assert_eq!(
                    place.unwrap().line,
                    2,
                    "the last entry must be reported as the offending one"
                );
            }
            other => panic!("expected HostKeyChanged, got {other:?}"),
        }

        assert_eq!(
            entry_lines(&path),
            recorded,
            "a conflicting key must not be recorded"
        );
    }

    /// All lines count, as in editors and `ssh-keygen -F`.
    #[tokio::test]
    async fn test_conflict_line_counts_comments_and_empty_lines() {
        let (_dir, path, path_str) = temp_known_hosts();
        let (stale, imposter) = (generate_key(), generate_key());
        let entry = stale.public_key().to_openssh().unwrap();
        for (before, expected) in [
            ("", 1),
            ("# one\n", 2),
            ("# one\n\n#two\n", 4),
            ("other ssh-ed25519 AAAA\n#\n#\n", 4),
            ("\n\n", 3),
        ] {
            std::fs::write(&path, format!("{before}node1.example.com {entry}\n# end\n")).unwrap();
            let key = imposter.public_key();
            let accept_new = verify_accept_new("node1.example.com", 22, key, &path_str).await;
            let strict = verify_strict("node1.example.com", 22, key, &path_str).await;
            for result in [accept_new, strict] {
                match result {
                    Err(Error::HostKeyChanged { place, .. }) => {
                        assert_eq!(place.unwrap().line, expected);
                    }
                    other => panic!("expected HostKeyChanged, got {other:?}"),
                }
            }
        }
    }

    // `@revoked` / `@cert-authority` marker lines.

    #[tokio::test]
    async fn test_accept_new_rejects_revoked_key() {
        let (_dir, path, path_str) = temp_known_hosts();
        let revoked = generate_key();

        std::fs::write(
            &path,
            format!(
                "@revoked node1.example.com {}\n",
                revoked.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();

        let result =
            verify_accept_new("node1.example.com", 22, revoked.public_key(), &path_str).await;
        match result {
            Err(Error::HostKeyRevoked { host, port, place }) => {
                assert_eq!(host, "node1.example.com");
                assert_eq!(port, 22);
                assert_eq!((place.path, place.line), (path_str.clone(), 1));
            }
            other => panic!("expected HostKeyRevoked, got {other:?}"),
        }
        assert_eq!(
            entry_lines(&path).len(),
            1,
            "the revoked key must not be recorded"
        );
    }

    #[tokio::test]
    async fn test_accept_new_revoked_entry_for_different_key_does_not_block() {
        let (_dir, path, path_str) = temp_known_hosts();
        let revoked = generate_key();
        let genuine = generate_key();

        std::fs::write(
            &path,
            format!(
                "@revoked node1.example.com {}\n",
                revoked.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();

        // A `@revoked` line matching the host but holding a *different* key
        // revokes that other key, not the one offered now, so it must not
        // block this connection: as far as ordinary TOFU is concerned this
        // host is still unknown and the genuine key is recorded normally.
        let result =
            verify_accept_new("node1.example.com", 22, genuine.public_key(), &path_str).await;
        assert!(
            matches!(result, Ok(true)),
            "a key that is not the revoked one must not be blocked, got {result:?}"
        );
        assert_eq!(
            entry_lines(&path).len(),
            2,
            "the genuine key must be recorded alongside the @revoked marker"
        );
    }

    #[tokio::test]
    async fn test_accept_new_cert_authority_line_does_not_block_plain_key_tofu() {
        let (_dir, path, path_str) = temp_known_hosts();
        let key = generate_key();

        std::fs::write(
            &path,
            "@cert-authority *.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ\n",
        )
        .unwrap();

        // A CA line vouches for certificates only: a plain key offered by a
        // host it names still goes through ordinary TOFU and is recorded like
        // any other unknown host, as OpenSSH does.
        let result = verify_accept_new("node1.example.com", 22, key.public_key(), &path_str).await;
        assert!(
            matches!(result, Ok(true)),
            "a @cert-authority marker must not block TOFU, got {result:?}"
        );
        assert_eq!(
            entry_lines(&path).len(),
            2,
            "the offered key must still be recorded alongside the @cert-authority line"
        );
    }

    #[tokio::test]
    async fn test_accept_new_revoked_marker_matches_comma_list_and_glob() {
        let revoked = generate_key();

        let (_dir, path, path_str) = temp_known_hosts();
        std::fs::write(
            &path,
            format!(
                "@revoked node2,node1.example.com,node3 {}\n",
                revoked.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();
        let result =
            verify_accept_new("node1.example.com", 22, revoked.public_key(), &path_str).await;
        assert!(
            matches!(result, Err(Error::HostKeyRevoked { .. })),
            "the comma-list form must match, got {result:?}"
        );

        let (_dir2, path2, path2_str) = temp_known_hosts();
        std::fs::write(
            &path2,
            format!(
                "@revoked *.example.com {}\n",
                revoked.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();
        let result =
            verify_accept_new("node1.example.com", 22, revoked.public_key(), &path2_str).await;
        assert!(
            matches!(result, Err(Error::HostKeyRevoked { .. })),
            "the glob form must match, got {result:?}"
        );
    }

    #[tokio::test]
    async fn test_accept_new_revoked_marker_matches_non_standard_port_entry_form() {
        let (_dir, path, path_str) = temp_known_hosts();
        let revoked = generate_key();
        std::fs::write(
            &path,
            format!(
                "@revoked [node1.example.com]:2222 {}\n",
                revoked.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();

        let result =
            verify_accept_new("node1.example.com", 2222, revoked.public_key(), &path_str).await;
        assert!(
            matches!(result, Err(Error::HostKeyRevoked { .. })),
            "the [host]:port marker form must match, got {result:?}"
        );
    }

    #[tokio::test]
    async fn test_accept_new_revoked_marker_without_port_still_matches_non_standard_port() {
        // `@revoked` errs toward matching: a marker line commonly omits the
        // port, and failing to honor a revocation is worse than an
        // unnecessary rejection.
        let (_dir, path, path_str) = temp_known_hosts();
        let revoked = generate_key();
        std::fs::write(
            &path,
            format!(
                "@revoked node1.example.com {}\n",
                revoked.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();

        let result =
            verify_accept_new("node1.example.com", 2222, revoked.public_key(), &path_str).await;
        assert!(
            matches!(result, Err(Error::HostKeyRevoked { .. })),
            "a port-less @revoked pattern must still match a non-standard port connection, got {result:?}"
        );
    }

    #[tokio::test]
    async fn test_strict_mode_rejects_revoked_key() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (_dir, path, path_str) = temp_known_hosts();
        let revoked = generate_key();
        std::fs::write(
            &path,
            format!(
                "@revoked node1.example.com {}\n",
                revoked.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();

        let mut handler = handler_for(ServerCheckMethod::KnownHostsFile(path_str));
        let result = handler
            .verify_server_key(&host_key(revoked.public_key()))
            .await;
        assert!(
            matches!(result, Err(Error::HostKeyRevoked { .. })),
            "strict mode must also honor @revoked, got {result:?}"
        );
    }

    // Hostname case normalization.

    #[tokio::test]
    async fn test_accept_new_hostname_matching_is_case_insensitive() {
        let (_dir, path, path_str) = temp_known_hosts();
        let key = generate_key();

        let result = verify_accept_new("NODE1.example.com", 22, key.public_key(), &path_str).await;
        assert!(matches!(result, Ok(true)));
        let recorded = entry_lines(&path);
        assert_eq!(recorded.len(), 1);
        assert!(
            recorded[0].starts_with("node1.example.com "),
            "the recorded entry must use the normalized (lowercase) hostname, got: {}",
            recorded[0]
        );

        // A differently-cased spelling of the same host must hit the same
        // pin instead of looking unknown and recording a second entry.
        let result = verify_accept_new("node1.example.com", 22, key.public_key(), &path_str).await;
        assert!(matches!(result, Ok(true)));
        assert_eq!(
            entry_lines(&path),
            recorded,
            "differently-cased hostnames must resolve to the same pin"
        );

        // A changed key offered under yet another casing must still be
        // caught as a conflict, not treated as a fresh first use.
        let imposter = generate_key();
        let result =
            verify_accept_new("Node1.Example.Com", 22, imposter.public_key(), &path_str).await;
        assert!(
            matches!(result, Err(Error::HostKeyChanged { .. })),
            "a changed key under a different casing must still be caught, got {result:?}"
        );
        assert_eq!(entry_lines(&path), recorded);
    }

    #[tokio::test]
    async fn test_strict_mode_hostname_matching_is_case_insensitive() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (_dir, _path, path_str) = temp_known_hosts();
        let key = generate_key();

        record_host_key("node1.example.com", 22, key.public_key(), &path_str);

        let mut handler = ClientHandler::new(
            "NODE1.example.com".to_string(),
            "127.0.0.1:22".parse().unwrap(),
            ServerCheckMethod::KnownHostsFile(path_str),
        );
        let result = handler.verify_server_key(&host_key(key.public_key())).await;
        assert!(
            matches!(result, Ok(true)),
            "strict mode must match an existing pin regardless of hostname casing, got {result:?}"
        );
    }

    #[tokio::test]
    async fn test_changed_key_error_carries_connection_port() {
        // The client-facing guidance messages build `ssh-keygen -R
        // "[host]:port"` out of this port, so it has to be the port the
        // connection actually used rather than a default 22.
        let (_dir, _path, path_str) = temp_known_hosts();
        let original = generate_key();
        let imposter = generate_key();

        let result =
            verify_accept_new("node1.example.com", 2222, original.public_key(), &path_str).await;
        assert!(matches!(result, Ok(true)));

        let result =
            verify_accept_new("node1.example.com", 2222, imposter.public_key(), &path_str).await;
        match result {
            Err(Error::HostKeyChanged { host, port, place }) => {
                assert_eq!(host, "node1.example.com");
                assert_eq!(port, 2222, "the error must carry the connection port");
                assert_eq!(place.unwrap().path, path_str);
            }
            other => panic!("expected HostKeyChanged, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_accept_new_concurrent_first_connections_record_one_entry() {
        let (_dir, path, path_str) = temp_known_hosts();
        let key = std::sync::Arc::new(generate_key());

        let mut handles = Vec::new();
        for _ in 0..8 {
            let key = std::sync::Arc::clone(&key);
            let path_str = path_str.clone();
            handles.push(tokio::spawn(async move {
                verify_accept_new("node1.example.com", 22, key.public_key(), &path_str).await
            }));
        }
        for handle in handles {
            let result = handle.await.unwrap();
            assert!(
                matches!(result, Ok(true)),
                "every racer must be accepted, got {result:?}"
            );
        }

        assert_eq!(
            entry_lines(&path).len(),
            1,
            "parallel first-time connections must record exactly one entry"
        );
    }

    /// A dangling symlink must fail closed and must not be written through.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_accept_new_dangling_symlink_known_hosts_fails_closed() {
        let (dir, path, path_str) = temp_known_hosts();
        let target = dir.path().join("missing-target");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let key = generate_key();

        let result = verify_accept_new("node1.example.com", 22, key.public_key(), &path_str).await;

        assert!(
            matches!(result, Err(Error::HostKeyRefused(_))),
            "a dangling known_hosts symlink must be refused, got {result:?}"
        );
        assert!(
            !target.exists(),
            "nothing may be written through the symlink"
        );
    }

    #[tokio::test]
    async fn test_accept_new_process_pin_detects_external_conflicting_append() {
        let (_dir, path, path_str) = temp_known_hosts();
        let original = generate_key();
        let imposter = generate_key();

        let result =
            verify_accept_new("node1.example.com", 22, original.public_key(), &path_str).await;
        assert!(matches!(result, Ok(true)));

        std::fs::write(
            &path,
            format!(
                "{}\nnode1.example.com {}\n",
                entry_lines(&path).join("\n"),
                imposter.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();

        let result =
            verify_accept_new("node1.example.com", 22, imposter.public_key(), &path_str).await;
        assert!(
            matches!(result, Err(Error::HostKeyChanged { place: None, .. })),
            "a key appended by another process must not override this process's existing pin, got {result:?}"
        );
    }

    async fn accept_new_in_memory(key: &PublicKey) -> Result<bool, Error> {
        let check = KeyCheck {
            key,
            files: &[],
            mode: CheckMode::AcceptNew,
        };
        check_names(check, &[("memory-only.example.com", 22)], None, false).await
    }

    #[tokio::test]
    async fn test_accept_new_in_memory_rejects_changed_key_in_same_run() {
        let original = generate_key();
        let imposter = generate_key();

        let result = accept_new_in_memory(original.public_key()).await;
        assert!(matches!(result, Ok(true)));

        let result = accept_new_in_memory(imposter.public_key()).await;
        assert!(
            matches!(result, Err(Error::HostKeyChanged { place: None, .. })),
            "process-only accept-new must reject a changed key in the same run, got {result:?}"
        );
    }

    #[tokio::test]
    async fn test_accept_new_rejects_existing_directory_known_hosts_path() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("known_hosts");
        std::fs::create_dir(&path).unwrap();
        let path_str = path.to_str().unwrap().to_string();
        let key = generate_key();

        let result = verify_accept_new("node1.example.com", 22, key.public_key(), &path_str).await;
        assert!(
            matches!(result, Err(Error::HostKeyRefused(_))),
            "an existing non-file known_hosts path must fail closed, got {result:?}"
        );
    }

    #[tokio::test]
    async fn test_strict_mode_rejects_existing_directory_known_hosts_path() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("known_hosts");
        std::fs::create_dir(&path).unwrap();
        let path_str = path.to_str().unwrap().to_string();
        let key = generate_key();

        let result = verify_strict("node1.example.com", 22, key.public_key(), &path_str).await;
        assert!(
            matches!(result, Err(Error::HostKeyRefused(_))),
            "strict mode must fail closed for an existing non-file known_hosts path, got {result:?}"
        );
    }

    #[tokio::test]
    async fn test_known_hosts_file_lock_blocks_independent_handles() {
        let (_dir, _path, path_str) = temp_known_hosts();
        let lock = |limit| lock_known_hosts_file(&path_str, Instant::now(), limit);
        let first = lock(LOCK_LIMIT).await.expect("lock must be acquired");
        let mut second = std::pin::pin!(lock(LOCK_LIMIT));
        tokio::select! {
            _ = &mut second => panic!("the second file handle must wait for the first"),
            () = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
        drop(first);
        second
            .await
            .expect("the second lock must acquire after the first is released");
    }

    /// The hosts of a run share the wait. A lock that gets free is used at once.
    #[tokio::test]
    async fn test_known_hosts_file_lock_wait_has_a_limit() {
        let (_dir, _path, path_str) = temp_known_hosts();
        let lock = |start, limit| lock_known_hosts_file(&path_str, start, limit);
        let start = Instant::now();
        let first = lock(start, LOCK_LIMIT).await.unwrap();
        let limit = Duration::from_millis(1500);
        let error = lock(start, limit).await.err().unwrap();
        assert!(
            error.contains("known_hosts.lock within 1 seconds"),
            "{error}"
        );
        assert!(start.elapsed() >= limit);

        let error = lock(Instant::now(), limit).await.err().unwrap();
        assert!(error.ends_with("known_hosts.lock"), "{error}");
        drop(first);
        lock(start, Duration::ZERO).await.unwrap();
    }

    #[test]
    fn the_lock_limit_is_below_the_connect_timeout() {
        let limit = |seconds| lock_limit(Some(Duration::from_secs(seconds)));
        assert_eq!(lock_limit(None), LOCK_LIMIT);
        assert_eq!(limit(30), LOCK_LIMIT);
        assert_eq!(limit(u64::MAX), LOCK_LIMIT);
        assert_eq!(limit(6), Duration::from_secs(5));
    }

    #[tokio::test]
    async fn test_accept_new_non_standard_port_round_trips() {
        let (_dir, path, path_str) = temp_known_hosts();
        let key = generate_key();

        let result =
            verify_accept_new("node1.example.com", 2222, key.public_key(), &path_str).await;
        assert!(matches!(result, Ok(true)));

        let lines = entry_lines(&path);
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].starts_with("[node1.example.com]:2222 "),
            "non-standard ports must use the [host]:port form, got: {}",
            lines[0]
        );

        // The recorded entry must round-trip through the checker.
        let result =
            verify_accept_new("node1.example.com", 2222, key.public_key(), &path_str).await;
        assert!(matches!(result, Ok(true)));
        assert_eq!(entry_lines(&path).len(), 1, "round trip must not duplicate");

        // A different key on the same host:port is a changed key.
        let imposter = generate_key();
        let result =
            verify_accept_new("node1.example.com", 2222, imposter.public_key(), &path_str).await;
        assert!(matches!(result, Err(Error::HostKeyChanged { .. })));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_accept_new_created_dir_and_file_get_restrictive_modes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        // Both the .ssh directory and the file are created by the recording.
        let ssh_dir = dir.path().join(".ssh");
        let path = ssh_dir.join("known_hosts");
        let path_str = path.to_str().unwrap().to_string();
        let key = generate_key();

        let result = verify_accept_new("node1.example.com", 22, key.public_key(), &path_str).await;
        assert!(matches!(result, Ok(true)));

        let dir_mode = std::fs::metadata(&ssh_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "created .ssh directory must be 0700");
        let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "created known_hosts must be 0600");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_accept_new_preserves_preexisting_dir_and_file_modes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let ssh_dir = dir.path().join(".ssh");
        std::fs::create_dir(&ssh_dir).unwrap();
        std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = ssh_dir.join("known_hosts");
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let path_str = path.to_str().unwrap().to_string();
        let key = generate_key();

        let result = verify_accept_new("node1.example.com", 22, key.public_key(), &path_str).await;
        assert!(matches!(result, Ok(true)));

        let dir_mode = std::fs::metadata(&ssh_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o755, "pre-existing directory mode must be kept");
        let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o644, "pre-existing file mode must be kept");
    }

    #[test]
    fn test_known_hosts_entry_name_forms() {
        assert_eq!(known_hosts_entry_name("host", 22), "host");
        assert_eq!(known_hosts_entry_name("host", 2222), "[host]:2222");
    }

    // Strict (`yes`) mode behavior through the real handler entry point.

    fn handler_for(check: ServerCheckMethod) -> ClientHandler {
        ClientHandler::new(
            "node1.example.com".to_string(),
            "127.0.0.1:22".parse().unwrap(),
            check,
        )
    }

    #[tokio::test]
    async fn test_strict_mode_missing_known_hosts_rejects_unknown_host() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // Regression test for #239's second defect: a missing known_hosts
        // file in strict mode must behave as an empty file (unknown host
        // rejected), never as disabled verification.
        let (_dir, _path, path_str) = temp_known_hosts();
        let key = generate_key();

        let mut handler = handler_for(ServerCheckMethod::KnownHostsFile(path_str));
        let result = handler.verify_server_key(&host_key(key.public_key())).await;
        assert!(
            matches!(result, Ok(false)),
            "unknown host must be rejected in strict mode, got {result:?}"
        );
    }

    #[tokio::test]
    async fn test_strict_mode_reports_changed_key_specifically() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (_dir, _path, path_str) = temp_known_hosts();
        let original = generate_key();
        let imposter = generate_key();

        record_host_key("node1.example.com", 22, original.public_key(), &path_str);

        let mut handler = handler_for(ServerCheckMethod::KnownHostsFile(path_str.clone()));
        let result = handler
            .verify_server_key(&host_key(imposter.public_key()))
            .await;
        assert!(
            matches!(result, Err(Error::HostKeyChanged { .. })),
            "strict mode must report a changed key specifically, got {result:?}"
        );

        // The original key still verifies.
        let mut handler = handler_for(ServerCheckMethod::KnownHostsFile(path_str));
        let result = handler
            .verify_server_key(&host_key(original.public_key()))
            .await;
        assert!(matches!(result, Ok(true)));
    }

    #[tokio::test]
    async fn test_strict_mode_accepts_key_matching_any_recorded_entry() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (_dir, path, path_str) = temp_known_hosts();
        let stale = generate_key();
        let current = generate_key();

        // Strict mode shares the lookup with accept-new, so both modes agree on
        // what "changed" means. A stale ED25519 entry kept beside the rotated
        // one is a layout OpenSSH accepts, and short-circuiting on the
        // non-matching same-algorithm line would reject the connection here just
        // as it did in accept-new.
        std::fs::write(
            &path,
            format!(
                "node1.example.com {}\nnode1.example.com {}\n",
                stale.public_key().to_openssh().unwrap(),
                current.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();

        let mut handler = handler_for(ServerCheckMethod::KnownHostsFile(path_str));
        let result = handler
            .verify_server_key(&host_key(current.public_key()))
            .await;
        assert!(
            matches!(result, Ok(true)),
            "strict mode must accept a key matching any recorded entry, got {result:?}"
        );
    }

    #[tokio::test]
    async fn test_no_check_accepts_without_touching_filesystem() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (_dir, path, _path_str) = temp_known_hosts();
        let key = generate_key();

        let mut handler = handler_for(ServerCheckMethod::NoCheck);
        let result = handler.verify_server_key(&host_key(key.public_key())).await;
        assert!(matches!(result, Ok(true)));
        assert!(!path.exists(), "NoCheck must not create a known_hosts file");
    }

    #[tokio::test]
    async fn test_accept_new_through_client_handler() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // The handler arm must reach the TOFU path end to end.
        let (_dir, path, path_str) = temp_known_hosts();
        let key = generate_key();

        let mut handler = handler_for(ServerCheckMethod::AcceptNewKnownHostsFile(path_str));
        let result = handler.verify_server_key(&host_key(key.public_key())).await;
        assert!(matches!(result, Ok(true)));
        assert_eq!(entry_lines(&path).len(), 1);
    }

    // Hostnames that cannot be written back out as a known_hosts entry.

    #[tokio::test]
    async fn test_accept_new_rejects_hostnames_that_cannot_be_recorded() {
        let key = generate_key();
        let over_long = "a".repeat(300);

        // The hostname goes into the entry without escaping, a blank ends the
        // host field, ',' separates its names, a line that begins with '#' is a
        // comment, and '|1|' begins a hashed name. None of these hostnames survives that
        // round trip, so recording one is worse than refusing to connect.
        let unrecordable = [
            // The dangerous one: the embedded newline ends the forged entry and
            // starts a second line, so the server gets its own key pinned for
            // `[node1]:2200`, a host the user never named. Every later
            // connection to node1 then trusts the attacker's key or is refused
            // as a changed key.
            "victim]:2200 ssh-ed25519 AAAA\n[node1",
            // A space makes `plaintext` the key type, which then
            // fails to parse, so the host stays permanently unconnectable with
            // only a generic "Server check failed".
            "evil.example.com plaintext",
            "evil.example.com\tplaintext",
            // A line whose first byte is '#' is a comment, so the entry can
            // never match again: every connection is a fresh first use that
            // accepts whatever key is offered and appends yet another entry,
            // growing the file without bound.
            "#node1.example.com",
            // A comma writes a host list, silently pinning one server's key for
            // every name in it.
            "node1,node2",
            // '|1|' begins a hashed name.
            "node1|node2",
            // OpenSSH reads this as a pattern and would match hosts the entry
            // was never meant to cover.
            "*.example.com",
            "",
            over_long.as_str(),
        ];

        for hostname in unrecordable {
            let (_dir, path, path_str) = temp_known_hosts();
            let result = verify_accept_new(hostname, 2200, key.public_key(), &path_str).await;
            assert!(
                matches!(result, Err(Error::HostKeyRefused(_))),
                "hostname {hostname:?} must be refused, got {result:?}"
            );
            assert!(
                !path.exists(),
                "hostname {hostname:?} must not cause anything to be written"
            );
        }
    }

    #[tokio::test]
    async fn test_accept_new_still_records_normal_and_ipv6_hostnames() {
        let key = generate_key();

        // Regression guard for the rejection set above: IPv6 literals, zone
        // identifiers, the bracketed form and ordinary DNS names all have to
        // keep working, so the character set may not grow past what actually
        // breaks the known_hosts round trip.
        for hostname in [
            "node1.example.com",
            "host-1.sub.example.com",
            "10.0.0.1",
            "::1",
            "fe80::1%eth0",
            "[::1]",
        ] {
            let (_dir, path, path_str) = temp_known_hosts();
            let result = verify_accept_new(hostname, 22, key.public_key(), &path_str).await;
            assert!(
                matches!(result, Ok(true)),
                "hostname {hostname:?} must still be accepted, got {result:?}"
            );
            assert_eq!(
                entry_lines(&path).len(),
                1,
                "hostname {hostname:?} must record exactly one entry"
            );
        }
    }

    #[tokio::test]
    async fn test_strict_mode_rejects_hostname_that_cannot_be_recorded() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // Strict mode never records, so it cannot be poisoned, but it shares
        // the guard so both modes fail for the same stated reason instead of
        // reporting a misleading "not in known_hosts" for a hostname that
        // could never have matched a well-formed entry anyway.
        let (_dir, _path, path_str) = temp_known_hosts();
        let key = generate_key();

        // `handler_for` hardcodes a valid hostname, so build the handler here.
        let mut handler = ClientHandler::new(
            "evil.example.com plaintext".to_string(),
            "127.0.0.1:22".parse().unwrap(),
            ServerCheckMethod::KnownHostsFile(path_str),
        );
        let result = handler.verify_server_key(&host_key(key.public_key())).await;
        assert!(
            matches!(result, Err(Error::HostKeyRefused(_))),
            "strict mode must refuse an unrecordable hostname, got {result:?}"
        );
    }

    // Host certificates.

    /// A host certificate signed by a CA that known_hosts trusts for the host
    /// is accepted, and the certified key becomes the verified server key.
    #[tokio::test]
    async fn test_host_certificate_from_trusted_ca_is_accepted() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let ca = generate_key();
        let subject = generate_key();
        let cert = host_certificate(&subject, &ca);

        let (_dir, path, path_str) = temp_known_hosts();
        std::fs::write(
            &path,
            format!(
                "@cert-authority *.example.com {}\n",
                ca.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();

        for check in [
            ServerCheckMethod::KnownHostsFile(path_str.clone()),
            ServerCheckMethod::KnownHostsFiles(vec![path_str.clone()]),
            ServerCheckMethod::AcceptNewKnownHostsFile(path_str.clone()),
        ] {
            let mut handler = handler_for(check.clone());
            let result = handler.verify_server_key(&cert).await;
            assert!(
                matches!(result, Ok(true)),
                "{check:?} must accept a certificate from a trusted CA, got {result:?}"
            );
            assert_eq!(
                handler
                    .verified_server_key
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|key| key.key_data().clone()),
                Some(subject.public_key().key_data().clone()),
                "the certified key is the verified server key"
            );
            assert!(
                !handler
                    .rotation_allowed
                    .load(std::sync::atomic::Ordering::Acquire),
                "UpdateHostKeys is disabled for certificate-authenticated hosts"
            );
        }
        assert_eq!(
            entry_lines(&path).len(),
            1,
            "accepting a certificate must not record its key as a plain entry"
        );
    }

    /// With no `@cert-authority` line for the host, the certificate is
    /// downgraded to its plain key and checked like any other host key.
    #[tokio::test]
    async fn test_host_certificate_without_matching_ca_uses_plain_key_rules() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let ca = generate_key();
        let subject = generate_key();
        let cert = host_certificate(&subject, &ca);

        let (_dir, path, path_str) = temp_known_hosts();
        std::fs::write(
            &path,
            format!(
                "node1.example.com {}\n",
                subject.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();
        let mut handler = handler_for(ServerCheckMethod::KnownHostsFile(path_str.clone()));
        let result = handler.verify_server_key(&cert).await;
        assert!(
            matches!(result, Ok(true)),
            "a pinned plain key accepts the downgraded certificate, got {result:?}"
        );

        let (_dir, _unknown_path, unknown_str) = temp_known_hosts();
        let mut handler = handler_for(ServerCheckMethod::KnownHostsFile(unknown_str));
        let result = handler.verify_server_key(&cert).await;
        assert!(
            matches!(result, Ok(false)),
            "strict checking refuses the downgraded key of an unknown host, got {result:?}"
        );
    }

    /// A trusted CA never rescues a certificate that fails validation: the
    /// certificate is refused even when its plain key is pinned.
    #[tokio::test]
    async fn test_host_certificate_with_trusted_ca_but_wrong_principal_is_refused() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let ca = generate_key();
        let subject = generate_key();
        let mut builder = russh::keys::ssh_key::certificate::Builder::new_with_random_nonce(
            &mut rand::rng(),
            subject.public_key(),
            0,
            u64::MAX,
        )
        .unwrap();
        builder
            .cert_type(russh::keys::ssh_key::certificate::CertType::Host)
            .unwrap();
        builder.valid_principal("other.example.com").unwrap();
        let cert = russh::keys::PublicKeyOrCertificate::Certificate(builder.sign(&ca).unwrap());

        let (_dir, path, path_str) = temp_known_hosts();
        std::fs::write(
            &path,
            format!(
                "@cert-authority node1.example.com {}\nnode1.example.com {}\n",
                ca.public_key().to_openssh().unwrap(),
                subject.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();
        let mut handler = handler_for(ServerCheckMethod::AcceptNewKnownHostsFile(path_str));
        let result = handler.verify_server_key(&cert).await;
        assert!(
            matches!(result, Err(Error::HostKeyRefused(_))),
            "a trusted CA must not accept a certificate for another principal, got {result:?}"
        );
    }

    /// `NoCheck` means the user turned host verification off entirely, so it
    /// stays permissive for certificates too.
    #[tokio::test]
    async fn test_host_certificate_is_accepted_under_no_check() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let ca = generate_key();
        let subject = generate_key();
        let cert = host_certificate(&subject, &ca);

        let mut handler = handler_for(ServerCheckMethod::NoCheck);
        let result = handler.verify_server_key(&cert).await;
        assert!(
            matches!(result, Ok(true)),
            "NoCheck disables verification for certificates too, got {result:?}"
        );
    }

    /// bssh advertises the certificate form of every default host key
    /// algorithm, as OpenSSH does, so a server holding a host certificate
    /// presents it and the validation above applies.
    #[test]
    fn test_bssh_advertises_default_host_key_certificates() {
        let config = crate::ssh::tokio_client::SshConnectionConfig::default().to_russh_config();
        assert_eq!(
            config.preferred.host_key_certificates.as_ref(),
            crate::ssh::tokio_client::algorithms::default_host_key_certificates(),
        );
    }

    #[tokio::test]
    async fn test_host_key_alias_changes_lookup_identity_at_non_default_port() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (_alias_dir, _alias_path, alias_store) = temp_known_hosts();
        let (_target_dir, _target_path, target_store) = temp_known_hosts();
        let key = generate_key();
        record_host_key(
            "trust-alias.example.com",
            22,
            key.public_key(),
            &alias_store,
        );
        record_host_key(
            "connection-target.example.com",
            4242,
            key.public_key(),
            &target_store,
        );

        let mut alias_handler = ClientHandler::new(
            "connection-target.example.com".into(),
            "127.0.0.1:4242".parse().unwrap(),
            ServerCheckMethod::HostKeyAlias {
                alias: "trust-alias.example.com".into(),
                method: Box::new(ServerCheckMethod::KnownHostsFiles(vec![
                    alias_store.clone(),
                ])),
            },
        );
        assert!(matches!(
            alias_handler
                .verify_server_key(&host_key(key.public_key()))
                .await,
            Ok(true)
        ));

        let mut target_against_alias_store = ClientHandler::new(
            "connection-target.example.com".into(),
            "127.0.0.1:4242".parse().unwrap(),
            ServerCheckMethod::KnownHostsFiles(vec![alias_store]),
        );
        assert!(matches!(
            target_against_alias_store
                .verify_server_key(&host_key(key.public_key()))
                .await,
            Ok(false)
        ));

        let mut target_handler = ClientHandler::new(
            "connection-target.example.com".into(),
            "127.0.0.1:4242".parse().unwrap(),
            ServerCheckMethod::KnownHostsFiles(vec![target_store.clone()]),
        );
        assert!(matches!(
            target_handler
                .verify_server_key(&host_key(key.public_key()))
                .await,
            Ok(true)
        ));

        let mut alias_against_target_store = ClientHandler::new(
            "connection-target.example.com".into(),
            "127.0.0.1:4242".parse().unwrap(),
            ServerCheckMethod::HostKeyAlias {
                alias: "trust-alias.example.com".into(),
                method: Box::new(ServerCheckMethod::KnownHostsFiles(vec![target_store])),
            },
        );
        assert!(matches!(
            alias_against_target_store
                .verify_server_key(&host_key(key.public_key()))
                .await,
            Ok(false)
        ));
    }

    #[tokio::test]
    async fn test_host_key_alias_accept_new_records_unbracketed_alias() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (_dir, path, path_str) = temp_known_hosts();
        let key = generate_key();
        let mut handler = ClientHandler::new(
            "connection-target.example.com".into(),
            "127.0.0.1:4242".parse().unwrap(),
            ServerCheckMethod::HostKeyAlias {
                alias: "record-alias.example.com".into(),
                method: Box::new(ServerCheckMethod::AcceptNewKnownHostsFiles {
                    files: vec![path_str.clone()],
                    write_path: Some(path_str),
                }),
            },
        );

        assert!(matches!(
            handler.verify_server_key(&host_key(key.public_key())).await,
            Ok(true)
        ));
        let lines = entry_lines(&path);
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].starts_with("record-alias.example.com "),
            "HostKeyAlias must be recorded verbatim without port brackets: {}",
            lines[0]
        );
        assert!(!lines[0].contains("connection-target.example.com"));
        assert!(!lines[0].starts_with("[record-alias.example.com]:4242 "));
    }

    #[tokio::test]
    async fn test_known_hosts_files_distinguishes_matching_and_empty_user_store() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (_matching_dir, _matching_path, matching) = temp_known_hosts();
        let (_empty_dir, _empty_path, empty) = temp_known_hosts();
        let expected = generate_key();
        record_host_key("explicit.example.com", 22, expected.public_key(), &matching);

        let mut matching_handler = ClientHandler::new(
            "explicit.example.com".into(),
            "127.0.0.1:22".parse().unwrap(),
            ServerCheckMethod::KnownHostsFiles(vec![matching]),
        );
        assert!(matches!(
            matching_handler
                .verify_server_key(&host_key(expected.public_key()))
                .await,
            Ok(true)
        ));

        let mut empty_handler = ClientHandler::new(
            "explicit.example.com".into(),
            "127.0.0.1:22".parse().unwrap(),
            ServerCheckMethod::KnownHostsFiles(vec![empty]),
        );
        assert!(matches!(
            empty_handler
                .verify_server_key(&host_key(expected.public_key()))
                .await,
            Ok(false)
        ));
    }

    #[tokio::test]
    async fn test_known_hosts_files_accepts_match_after_earlier_conflict() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (_first_dir, _first_path, first) = temp_known_hosts();
        let (_second_dir, _second_path, second) = temp_known_hosts();
        let expected = generate_key();
        let conflicting = generate_key();
        record_host_key("multi.example.com", 22, conflicting.public_key(), &first);
        record_host_key("multi.example.com", 22, expected.public_key(), &second);

        let mut handler = ClientHandler::new(
            "multi.example.com".into(),
            "127.0.0.1:22".parse().unwrap(),
            ServerCheckMethod::KnownHostsFiles(vec![first, second]),
        );
        assert!(matches!(
            handler
                .verify_server_key(&host_key(expected.public_key()))
                .await,
            Ok(true)
        ));
    }

    #[tokio::test]
    async fn test_known_hosts_files_with_no_stores_fails_closed_as_unknown() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let key = generate_key();
        let mut handler = handler_for(ServerCheckMethod::KnownHostsFiles(Vec::new()));
        assert!(matches!(
            handler.verify_server_key(&host_key(key.public_key())).await,
            Ok(false)
        ));
    }

    #[tokio::test]
    async fn test_accept_new_files_records_only_explicit_user_write_path() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (_user_dir, user_path, user) = temp_known_hosts();
        let (_global_dir, global_path, global) = temp_known_hosts();
        let (_second_user_dir, second_user_path, second_user) = temp_known_hosts();
        let key = generate_key();
        let mut handler = handler_for(ServerCheckMethod::AcceptNewKnownHostsFiles {
            files: vec![user.clone(), second_user, global],
            write_path: Some(user),
        });

        assert!(matches!(
            handler.verify_server_key(&host_key(key.public_key())).await,
            Ok(true)
        ));
        assert_eq!(entry_lines(&user_path).len(), 1);
        assert!(
            !second_user_path.exists(),
            "only the first user store may receive a learned key"
        );
        assert!(!global_path.exists(), "global store must remain read-only");
    }

    #[tokio::test]
    async fn test_accept_new_files_uses_global_match_without_writing_user_file() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let (_user_dir, user_path, user) = temp_known_hosts();
        let (_global_dir, _global_path, global) = temp_known_hosts();
        let key = generate_key();
        record_host_key("global-match.example.com", 22, key.public_key(), &global);
        let mut handler = ClientHandler::new(
            "global-match.example.com".into(),
            "127.0.0.1:22".parse().unwrap(),
            ServerCheckMethod::AcceptNewKnownHostsFiles {
                files: vec![user.clone(), global],
                write_path: Some(user),
            },
        );

        assert!(matches!(
            handler.verify_server_key(&host_key(key.public_key())).await,
            Ok(true)
        ));
        assert!(
            !user_path.exists(),
            "a later matching read store must prevent first-use recording"
        );
    }

    #[tokio::test]
    async fn test_accept_new_files_without_write_path_keeps_process_pin() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let original = generate_key();
        let changed = generate_key();
        let method = ServerCheckMethod::AcceptNewKnownHostsFiles {
            files: Vec::new(),
            write_path: None,
        };
        let mut first = ClientHandler::new(
            "memory-only-multifile.example.com".into(),
            "127.0.0.1:22".parse().unwrap(),
            method.clone(),
        );
        assert!(matches!(
            first
                .verify_server_key(&host_key(original.public_key()))
                .await,
            Ok(true)
        ));

        let mut second = ClientHandler::new(
            "memory-only-multifile.example.com".into(),
            "127.0.0.1:22".parse().unwrap(),
            method,
        );
        assert!(matches!(
            second
                .verify_server_key(&host_key(changed.public_key()))
                .await,
            Err(Error::HostKeyChanged { .. })
        ));
    }
}

#[cfg(test)]
mod policy_extension_tests {
    use super::test_support::*;
    use super::*;
    use russh::keys::{Algorithm, PrivateKey};
    use tempfile::tempdir;

    fn key() -> PublicKey {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone()
    }

    #[tokio::test]
    async fn hashed_accept_new_write_is_found_on_relookup() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        let offered = key();

        let path = path.to_string_lossy().into_owned();
        let check = KeyCheck {
            key: &offered,
            files: std::slice::from_ref(&path),
            mode: CheckMode::AcceptNew,
        };
        let names = [("hash.example", 2222)];
        assert!(check_names(check, &names, Some(&path), true).await.unwrap());

        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(contents.starts_with("|1|"));
        assert!(!contents.contains("hash.example"));
        assert!(
            verify_strict("hash.example", 2222, &offered, &path)
                .await
                .unwrap()
        );
    }

    fn check_output(output: &str, hostname: &str, key: &PublicKey) -> Result<Verdict, String> {
        let check = KeyCheck {
            key,
            files: &[],
            mode: CheckMode::Strict,
        };
        let result = check.run(hostname, 22, Some(output.as_bytes()));
        result.map_err(|error| error.to_string())
    }

    const BY_COMMAND: Result<Verdict, String> = Ok(Verdict::Known {
        file: None,
        without_port: false,
    });

    #[test]
    fn command_output_honors_wildcards_negation_and_revocation() {
        let offered = key();
        let openssh = offered.to_openssh().unwrap();
        let wildcard = format!("*.example,!blocked.example {openssh}\n");
        assert_eq!(
            check_output(&wildcard, "node.example", &offered),
            BY_COMMAND
        );
        assert_eq!(
            check_output(&wildcard, "blocked.example", &offered),
            Ok(Verdict::New)
        );

        let revoked = format!("@revoked node.example {openssh}\n");
        let error = check_output(&revoked, "node.example", &offered).unwrap_err();
        assert!(error.contains("revoked") && error.contains("KnownHostsCommand:1"));
    }

    #[test]
    fn command_output_canonicalizes_hashed_hostnames_and_aliases() {
        let (pinned, changed) = (key(), key());
        let hashed = super::super::known_hosts_file::hash_host_name("node.example").unwrap();
        let output = format!("{hashed} {}\n", pinned.to_openssh().unwrap());
        assert_eq!(check_output(&output, "Node.Example", &pinned), BY_COMMAND);
        let error = check_output(&output, "NODE.EXAMPLE", &changed).unwrap_err();
        assert!(error.contains("has changed") && error.contains("KnownHostsCommand:1"));
    }

    #[test]
    fn command_output_with_an_unusable_key_is_refused() {
        let offered = key();
        let encoded = offered.to_openssh().unwrap();
        let blob = encoded.split_whitespace().nth(1).unwrap();
        for output in [
            format!("node.example ssh-rsa {blob}\n"),
            "node.example ssh-ed25519\n".to_string(),
        ] {
            let error = check_output(&output, "node.example", &offered).unwrap_err();
            assert!(
                error.contains("KnownHostsCommand:1 cannot be used"),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn accept_all_learns_unknown_identity_without_replacing_conflict() {
        for hash_known_hosts in [false, true] {
            let directory = tempdir().unwrap();
            let path = directory.path().join("known_hosts");
            std::fs::write(&path, "something\n").unwrap();
            let path_string = path.to_string_lossy().into_owned();
            let paths = vec![path_string.clone()];
            let offered = key();

            let check = KeyCheck {
                key: &offered,
                files: &paths,
                mode: CheckMode::NoCheck,
            };
            check_names(
                check,
                &[("node.example", 22)],
                Some(&path_string),
                hash_known_hosts,
            )
            .await
            .unwrap();

            let learned = std::fs::read_to_string(&path).unwrap();
            assert_eq!(learned.lines().count(), 2);
            assert!(learned.starts_with("something\n"));
            assert!(
                verify_strict("node.example", 22, &offered, &path_string)
                    .await
                    .unwrap()
            );

            let changed = key();
            let check = KeyCheck {
                key: &changed,
                files: &paths,
                mode: CheckMode::NoCheck,
            };
            check_names(
                check,
                &[("node.example", 22)],
                Some(&path_string),
                hash_known_hosts,
            )
            .await
            .unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), learned);
        }
    }
}
