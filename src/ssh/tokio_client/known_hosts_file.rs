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

//! Lines of known_hosts files, read with the rules of OpenSSH.
//!
//! All lookups of host keys go through [`look_up`]: the check of a key, the
//! order of key types in the negotiation, certificate authorities, revoked
//! keys, jump hosts, `UpdateHostKeys` and the output of `KnownHostsCommand`.
//! The rules are those of `hostfile.c` and `match.c`, except for these lines:
//!
//! - `@revoked` for a host counts for each of its ports, and a negated pattern
//!   does not limit it.
//! - A tab may follow a marker, also if the line has spaces later.
//! - A hashed name may be one of several names.
//! - A pattern may be longer than 1023 characters.
//! - If a host only has lines with keys that cannot be read, its key is not new,
//!   but refused. A certificate is such a key, except after `@revoked`.

use std::collections::{HashMap, HashSet};
use std::fs::{File, Metadata};
use std::io::{self, Read as _, Write as _};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hmac::{Hmac, KeyInit as _, Mac as _};
use russh::keys::{Algorithm, Certificate, PublicKey};
use sha1::Sha1;

use crate::ssh::ssh_config::diagnostic::escape_path;

/// Names the output of `KnownHostsCommand` in messages, where a file has its path.
pub(super) const COMMAND_OUTPUT: &str = "KnownHostsCommand";

// ------------------------------------------------------------------- the name

/// The host as it appears in known_hosts: `[host]:port`, or the bare name for
/// port 22.
pub(crate) fn known_hosts_entry_name(hostname: &str, port: u16) -> String {
    if port == 22 {
        hostname.to_string()
    } else {
        format!("[{hostname}]:{port}")
    }
}

/// The names under which a host can be stored, in lower case.
#[derive(Debug, Clone)]
pub(super) struct HostName {
    name: String,
    /// The name without its port, if `name` has one.
    bare: Option<String>,
}

impl HostName {
    /// `port` is `None` for a `HostKeyAlias`, which is the same for every port.
    pub fn new(hostname: &str, port: Option<u16>) -> Self {
        let hostname = hostname.to_ascii_lowercase();
        match port {
            None | Some(22) => Self {
                name: hostname,
                bare: None,
            },
            Some(port) => Self {
                name: known_hosts_entry_name(&hostname, port),
                bare: Some(hostname),
            },
        }
    }

    pub fn as_str(&self) -> &str {
        &self.name
    }
}

// ------------------------------------------------------------------ the lines

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Marker {
    CertAuthority,
    Revoked,
}

/// A line that names hosts and a key.
#[derive(Debug, Clone)]
struct Line {
    number: usize,
    marker: Option<Marker>,
    hosts: Range<usize>,
    /// Key type, key and comment.
    rest: Range<usize>,
    /// The whole line without its line break.
    raw: Range<usize>,
}

/// An index over the lines that are revoked, or over those that are not.
#[derive(Debug, Clone, Default)]
struct Index {
    /// Lines that match only these names, unless a pattern excludes one.
    exact: HashMap<Box<[u8]>, Vec<usize>>,
    /// Lines with patterns or hashed names, which have to be tried one by one.
    tried: Vec<usize>,
}

/// How many entries of [`Index::tried`] a name was compared with, and the lines
/// that match it.
type Tried = (usize, Vec<usize>);

/// The parsed lines of a file, or of the output of `KnownHostsCommand`. Keys are
/// decoded when they are needed.
#[derive(Debug, Default)]
pub(super) struct KnownHostsFile {
    bytes: Vec<u8>,
    lines: Vec<Line>,
    line_count: usize,
    /// For lines with and without `@revoked`.
    revoked: Index,
    others: Index,
    /// Results for names, so that a hash is computed only once.
    results: Mutex<HashMap<(Box<str>, bool), Tried>>,
}

impl KnownHostsFile {
    pub fn parse(bytes: Vec<u8>) -> Self {
        let mut file = Self {
            bytes,
            ..Self::default()
        };
        file.parse_from(0);
        file
    }

    /// Add whole lines at the end.
    fn append(&mut self, lines: &[u8]) {
        if self.bytes.last().is_some_and(|last| *last != b'\n') {
            self.bytes.push(b'\n');
        }
        let start = self.bytes.len();
        self.bytes.extend_from_slice(lines);
        self.parse_from(start);
    }

    fn parse_from(&mut self, mut start: usize) {
        while start < self.bytes.len() {
            let rest = &self.bytes[start..];
            let length = rest.iter().position(|byte| *byte == b'\n');
            let length = length.unwrap_or(rest.len());
            self.line_count += 1;
            if let Some(line) = parse_line(&rest[..length], start, self.line_count) {
                self.add_to_index(&line);
                self.lines.push(line);
            }
            start += length + 1;
        }
    }

    fn add_to_index(&mut self, line: &Line) {
        let position = self.lines.len();
        let index = match line.marker {
            Some(Marker::Revoked) => &mut self.revoked,
            _ => &mut self.others,
        };
        let field = &self.bytes[line.hosts.clone()];
        let names = || field.split(|byte| *byte == b',');
        let mut positive = names().filter(|name| !name.starts_with(b"!"));
        if positive.any(|name| is_pattern(name) || name.starts_with(HASH_MAGIC)) {
            index.tried.push(position);
            return;
        }
        for name in names().filter(|name| !name.starts_with(b"!")) {
            let lines = index
                .exact
                .entry(name.to_ascii_lowercase().into())
                .or_default();
            if lines.last() != Some(&position) {
                lines.push(position);
            }
        }
    }

    /// The lines that match `name`, which is in lower case, in their order.
    fn matching(&self, name: &str, revoked: bool) -> impl Iterator<Item = &Line> {
        let index = if revoked { &self.revoked } else { &self.others };
        let mut found: Vec<_> = index
            .exact
            .get(name.as_bytes())
            .into_iter()
            .flatten()
            .copied()
            .filter(|position| self.line_matches(*position, name))
            .collect();
        if !index.tried.is_empty() {
            found.extend(self.try_lines(name, revoked, &index.tried));
            found.sort_unstable();
        }
        found.into_iter().map(|position| &self.lines[position])
    }

    fn try_lines(&self, name: &str, revoked: bool, lines: &[usize]) -> Vec<usize> {
        let results = || self.results.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (name.into(), revoked);
        let (tried, mut found) = results().get(&key).cloned().unwrap_or_default();
        if tried < lines.len() {
            let new = lines[tried..].iter().copied();
            found.extend(new.filter(|position| self.line_matches(*position, name)));
            results().insert(key, (lines.len(), found.clone()));
        }
        found
    }

    fn line_matches(&self, position: usize, name: &str) -> bool {
        let line = &self.lines[position];
        field_matches(
            &self.bytes[line.hosts.clone()],
            name.as_bytes(),
            line.marker,
        )
    }

    /// The names and patterns of a line.
    fn names(&self, line: &Line) -> impl Iterator<Item = &[u8]> {
        self.bytes[line.hosts.clone()].split(|byte| *byte == b',')
    }

    /// The key of a line in base64, which may not be valid.
    fn encoded_key(&self, line: &Line) -> &[u8] {
        fields(&self.bytes[line.rest.clone()]).1
    }

    fn key(&self, line: &Line) -> Result<PublicKey, String> {
        let (key_type, encoded) = fields(&self.bytes[line.rest.clone()]);
        match line.marker {
            Some(Marker::Revoked) => read_revoked_key(key_type, encoded),
            _ => read_key(key_type, encoded),
        }
    }
}

/// `line` begins at `start` in the file.
fn parse_line(line: &[u8], start: usize, number: usize) -> Option<Line> {
    let raw = start..start + line.len();
    // As for a string in C.
    let end = line.iter().position(|byte| *byte == 0);
    let mut line = &line[..end.unwrap_or(line.len())];
    while let Some(shorter) = line.strip_suffix(b"\r") {
        line = shorter;
    }
    let position = |rest: &[u8]| line.len() - rest.len();

    let mut rest = skip_blanks(line);
    let mut marker = None;
    if rest.starts_with(b"@") {
        let (name, after) = split_at_blank(rest);
        marker = Some(match name {
            b"@cert-authority" => Marker::CertAuthority,
            b"@revoked" => Marker::Revoked,
            _ => return None,
        });
        rest = skip_blanks(after);
    }
    if rest.is_empty() || rest.starts_with(b"@") || (marker.is_none() && rest.starts_with(b"#")) {
        return None;
    }
    let (hosts, after) = split_at_blank(rest);
    let hosts_start = position(rest);
    let rest = skip_blanks(after);
    if rest.is_empty() || rest.starts_with(b"#") {
        return None;
    }
    let shift = |range: Range<usize>| start + range.start..start + range.end;
    Some(Line {
        number,
        marker,
        hosts: shift(hosts_start..hosts_start + hosts.len()),
        rest: shift(position(rest)..line.len()),
        raw,
    })
}

fn is_blank(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

fn skip_blanks(text: &[u8]) -> &[u8] {
    let blanks = text.iter().take_while(|byte| is_blank(byte)).count();
    &text[blanks..]
}

fn split_at_blank(text: &[u8]) -> (&[u8], &[u8]) {
    text.split_at(text.iter().position(is_blank).unwrap_or(text.len()))
}

/// The first two fields.
fn fields(text: &[u8]) -> (&[u8], &[u8]) {
    let (first, rest) = split_at_blank(text);
    (first, split_at_blank(skip_blanks(rest)).0)
}

const WRONG_TYPE: &str = "it is not of the type that the line names";
const INVALID: &str = "its content is not valid";

fn decode(encoded: &[u8]) -> Result<Vec<u8>, String> {
    if encoded.is_empty() {
        return Err("it is missing".into());
    }
    // A blank ends the field. OpenSSH skips all other white space in it.
    let is_space = |byte: &u8| matches!(byte, b'\r' | b'\x0b' | b'\x0c');
    let encoded: Vec<u8> = (encoded.iter().copied())
        .filter(|byte| !is_space(byte))
        .collect();
    let blob = BASE64.decode(encoded);
    blob.map_err(|_| "it is not valid base64".into())
}

/// Read a key that is revoked. As in OpenSSH, it may be in a certificate, which
/// then counts for its key.
pub(super) fn read_revoked_key(key_type: &[u8], encoded: &[u8]) -> Result<PublicKey, String> {
    let algorithm = std::str::from_utf8(key_type)
        .ok()
        .and_then(|name| Algorithm::new_certificate(name).ok())
        .filter(super::algorithms::is_host_key_algorithm);
    let Some(algorithm) = algorithm else {
        return read_key(key_type, encoded);
    };
    let certificate = Certificate::from_bytes(&decode(encoded)?).map_err(|_| INVALID)?;
    let key = PublicKey::new(certificate.public_key().clone(), "");
    let is_named_type = match algorithm {
        Algorithm::Rsa { .. } => matches!(key.algorithm(), Algorithm::Rsa { .. }),
        other => key.algorithm() == other,
    };
    if !is_named_type {
        return Err(WRONG_TYPE.into());
    }
    Ok(key)
}

fn read_key(key_type: &[u8], encoded: &[u8]) -> Result<PublicKey, String> {
    let algorithm = std::str::from_utf8(key_type)
        .ok()
        .and_then(|name| Algorithm::new(name).ok())
        .filter(super::algorithms::is_host_key_algorithm)
        .ok_or("bssh does not support its type")?;
    let blob = decode(encoded)?;
    // Look at the type first, because a certificate is no key of a host.
    let name = blob
        .split_first_chunk::<4>()
        .and_then(|(length, rest)| rest.get(..u32::from_be_bytes(*length) as usize));
    let plain_name = match algorithm {
        Algorithm::Rsa { .. } => "ssh-rsa",
        ref other => other.as_str(),
    };
    if name != Some(plain_name.as_bytes()) {
        return Err(WRONG_TYPE.into());
    }
    PublicKey::from_bytes(&blob).map_err(|_| INVALID.into())
}

// --------------------------------------------------------------- the matching

const HASH_MAGIC: &[u8] = b"|1|";

fn is_pattern(name: &[u8]) -> bool {
    name.iter().any(|byte| matches!(byte, b'*' | b'?'))
}

/// Whether a host field matches `name`, which is in lower case.
fn field_matches(field: &[u8], name: &[u8], marker: Option<Marker>) -> bool {
    let mut matches = false;
    for pattern in field.split(|byte| *byte == b',') {
        let (pattern, is_negated) = match pattern.strip_prefix(b"!") {
            Some(pattern) => (pattern, true),
            None => (pattern, false),
        };
        let is_hashed = pattern.starts_with(HASH_MAGIC);
        // OpenSSH knows no negated hashes. One can only take trust from an
        // authority here, and does not make another key of the host new.
        let counts = match marker {
            Some(Marker::Revoked) => false,
            Some(Marker::CertAuthority) => true,
            None => !is_hashed,
        };
        if is_negated && !counts {
            continue;
        }
        let matches_pattern = if is_hashed {
            hash_matches(pattern, name)
        } else {
            glob(name, pattern, false)
        };
        if matches_pattern && is_negated {
            return false;
        }
        matches |= matches_pattern;
    }
    matches
}

fn hash_matches(hashed: &[u8], name: &[u8]) -> bool {
    let mut parts = hashed[HASH_MAGIC.len()..].split(|byte| *byte == b'|');
    let (Some(salt), Some(hash), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let (Ok(salt), Ok(hash)) = (BASE64.decode(salt), BASE64.decode(hash)) else {
        return false;
    };
    salt.len() == 20
        && Hmac::<Sha1>::new_from_slice(&salt)
            .is_ok_and(|hmac| hmac.chain_update(name).verify_slice(&hash).is_ok())
}

/// Hash `name`, as `HashKnownHosts` stores it.
pub(super) fn hash_host_name(name: &str) -> Result<String, String> {
    let mut salt = [0_u8; 20];
    rand::fill(&mut salt);
    let hmac = Hmac::<Sha1>::new_from_slice(&salt).map_err(|_| "invalid HMAC salt".to_string())?;
    let digest = hmac.chain_update(name).finalize().into_bytes();
    Ok(format!(
        "|1|{}|{}",
        BASE64.encode(salt),
        BASE64.encode(digest)
    ))
}

/// Compare a name with a pattern as `match_pattern` of OpenSSH does. The names
/// in a certificate are compared this way.
pub(super) fn glob_match_case_sensitive(text: &str, pattern: &str) -> bool {
    glob(text.as_bytes(), pattern.as_bytes(), true)
}

/// `*` matches any text, and `?` one character.
///
/// Patterns can come from a peer (the names in a certificate), so this must not
/// recurse per `*` or backtrack exponentially. Only the most recent `*` is ever
/// retried, which bounds the work by `text.len() * pattern.len()`.
fn glob(text: &[u8], pattern: &[u8], case_sensitive: bool) -> bool {
    let same = |a: u8, b: u8| a == b || (!case_sensitive && a.eq_ignore_ascii_case(&b));
    let (mut ti, mut pi) = (0, 0);
    // Position of the last `*` seen and the text index it is currently
    // assumed to stop at.
    let mut star = None;
    while ti < text.len() {
        match pattern.get(pi) {
            Some(b'*') => {
                star = Some((pi, ti));
                pi += 1;
            }
            Some(&c) if c == b'?' || same(c, text[ti]) => {
                ti += 1;
                pi += 1;
            }
            _ => match star {
                Some((star_pi, star_ti)) => {
                    pi = star_pi + 1;
                    ti = star_ti + 1;
                    star = Some((star_pi, star_ti + 1));
                }
                None => return false,
            },
        }
    }
    pattern[pi..].iter().all(|c| *c == b'*')
}

// ------------------------------------------------------------------ the files

/// What changes when a file is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Stamp {
    length: u64,
    modified: Option<SystemTime>,
    /// Device and inode.
    #[cfg(unix)]
    identity: (u64, u64),
    /// Also changes with the name and the permissions.
    #[cfg(unix)]
    status_changed: (i64, i64),
}

impl Stamp {
    pub fn new(metadata: &Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;
        Self {
            length: metadata.len(),
            modified: metadata.modified().ok(),
            #[cfg(unix)]
            identity: (metadata.dev(), metadata.ino()),
            #[cfg(unix)]
            status_changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }

    /// Whether this can be the same file after it got its final name.
    fn is_renamed(&self, new: &Self) -> bool {
        let same = self.length == new.length && self.modified == new.modified;
        #[cfg(unix)]
        let same = same && self.identity == new.identity;
        same
    }

    /// Whether the file changed so recently that another change can leave the
    /// time as it is.
    fn is_recent(&self) -> bool {
        const TICK: Duration = Duration::from_millis(50);
        /// Some file systems, also on a network, only store (even) seconds.
        const COARSE_TICK: Duration = Duration::from_secs(2);
        let now = SystemTime::now();
        self.modified.is_none_or(|modified| {
            let since_epoch = modified.duration_since(SystemTime::UNIX_EPOCH);
            let has_fraction = since_epoch.is_ok_and(|time| time.subsec_nanos() != 0);
            let age = now.duration_since(modified);
            age.unwrap_or_else(|error| error.duration())
                < if has_fraction { TICK } else { COARSE_TICK }
        })
    }
}

/// The copy of a file, and the state of the file that it shows.
#[derive(Debug)]
struct Loaded {
    stamp: Stamp,
    /// The copy has to be read again even if the stamp stays the same.
    is_uncertain: bool,
    file: KnownHostsFile,
}

impl Loaded {
    fn shows(&self, stamp: &Stamp) -> bool {
        !self.is_uncertain && self.stamp == *stamp
    }
}

#[derive(Debug, Default)]
struct Slot {
    loaded: Option<Loaded>,
    #[cfg(test)]
    reads: usize,
}

impl Slot {
    /// Read the file if it changed. `None` if there is no such file.
    fn refresh(&mut self, path: &Path) -> io::Result<Option<&KnownHostsFile>> {
        let Some((file, stamp)) = open(path)? else {
            self.loaded = None;
            return Ok(None);
        };
        if !self.loaded.as_ref().is_some_and(|copy| copy.shows(&stamp)) {
            self.loaded = None;
            let Some((bytes, stamp)) = read_whole_lines((file, stamp), || open(path))? else {
                return Ok(None);
            };
            // A change while the file is read makes this stamp an old one.
            let is_uncertain = stamp.is_recent();
            #[cfg(test)]
            {
                self.reads += 1;
            }
            self.loaded = Some(Loaded {
                stamp,
                is_uncertain,
                file: KnownHostsFile::parse(bytes),
            });
        }
        Ok(self.loaded.as_ref().map(|copy| &copy.file))
    }
}

/// One copy of each file for the run.
static FILES: LazyLock<Mutex<HashMap<PathBuf, Arc<RwLock<Slot>>>>> = LazyLock::new(Mutex::default);

fn slot(path: &Path) -> Arc<RwLock<Slot>> {
    let mut files = FILES.lock().unwrap_or_else(PoisonError::into_inner);
    Arc::clone(files.entry(path.to_owned()).or_default())
}

fn not_a_file() -> io::Error {
    io::Error::other("not a regular file")
}

/// The copy of a file stays in memory, so there has to be a limit. This is room
/// for more than a million hosts.
const MAX_FILE_SIZE: u64 = 256 * 1024 * 1024;

fn too_large() -> io::Error {
    let limit = MAX_FILE_SIZE / (1024 * 1024);
    io::Error::other(format!("it is larger than {limit} MiB"))
}

/// Open a file to read it. `None` if there is no such file.
///
/// The stamp is that of the open file. On NFS, opening a file is also what asks
/// the server for its current state.
///
/// Only a regular file is used. A named pipe can block forever, and a device may
/// have no end.
fn open(path: &Path) -> io::Result<Option<(File, Stamp)>> {
    let is_symlink =
        || std::fs::symlink_metadata(path).is_ok_and(|entry| entry.file_type().is_symlink());
    let open = || {
        // Opening a device can have an effect, so look first.
        if !std::fs::metadata(path)?.is_file() {
            return Err(not_a_file());
        }
        let mut options = File::options();
        options.read(true);
        #[cfg(unix)]
        {
            // In case that a named pipe has taken its place meanwhile.
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = options.open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(not_a_file());
        }
        if metadata.len() > MAX_FILE_SIZE {
            return Err(too_large());
        }
        Ok((file, Stamp::new(&metadata)))
    };
    match open() {
        Err(error) if error.kind() == io::ErrorKind::NotFound && !is_symlink() => Ok(None),
        result => result.map(Some),
    }
}

/// Read a file that may grow meanwhile.
fn read_all(file: File) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(MAX_FILE_SIZE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_SIZE {
        return Err(too_large());
    }
    Ok(bytes)
}

/// The content of another file with keys, under the same conditions.
pub(super) fn read_key_list(path: &Path) -> io::Result<Vec<u8>> {
    match open(path)? {
        Some((file, _)) => read_all(file),
        // With the text of the system.
        None => Err(io::Error::from_raw_os_error(libc::ENOENT)),
    }
}

/// Read a file. If it has just changed and the last line has no end, another
/// program may be writing that line, so look again for a moment. Half a line would
/// be a key that cannot be read.
fn read_whole_lines(
    first: (File, Stamp),
    open_again: impl Fn() -> io::Result<Option<(File, Stamp)>>,
) -> io::Result<Option<(Vec<u8>, Stamp)>> {
    const PAUSE: Duration = Duration::from_millis(2);
    const MAX_PAUSES: usize = 5;

    let (mut file, mut stamp) = first;
    let mut pauses = 0;
    loop {
        let bytes = read_all(file)?;
        let is_whole = bytes.last().is_none_or(|last| *last == b'\n');
        if is_whole || pauses == MAX_PAUSES || !stamp.is_recent() {
            return Ok(Some((bytes, stamp)));
        }
        pauses += 1;
        std::thread::sleep(PAUSE);
        let Some(again) = open_again()? else {
            return Ok(None);
        };
        (file, stamp) = again;
    }
}

/// The current state of a file. `None` if there is no such file.
pub(super) fn stamp(path: &Path) -> io::Result<Option<Stamp>> {
    Ok(open(path)?.map(|(_, stamp)| stamp))
}

/// Use the current content of a file. `None` if there is no such file.
fn with_file<T>(path: &Path, usage: impl FnOnce(&KnownHostsFile) -> T) -> io::Result<Option<T>> {
    let slot = slot(path);
    if let Some(stamp) = stamp(path)? {
        let slot = slot.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(copy) = slot.loaded.as_ref().filter(|copy| copy.shows(&stamp)) {
            return Ok(Some(usage(&copy.file)));
        }
    }
    let mut slot = slot.write().unwrap_or_else(PoisonError::into_inner);
    Ok(slot.refresh(path)?.map(usage))
}

/// Whether a file can be used, or does not exist.
pub(crate) fn ensure_readable(path: &str) -> io::Result<bool> {
    Ok(stamp(Path::new(path))?.is_some())
}

/// Add lines at the end of a file, and return whether that was done. Nothing is
/// done if the file has changed since it had the stamp `since`, because the lines
/// may not be right anymore. `ssh` changes it without the lock of bssh.
///
/// As in OpenSSH, the lines are written behind the others. So a line that `ssh`
/// adds at the same moment stays, and so do the owner, the access rights and all
/// names of the file, also in a directory that cannot be written.
///
/// The caller holds the locks for writing.
pub(super) fn append_lines(
    path: &str,
    lines: &[u8],
    since: Option<&Stamp>,
) -> Result<bool, String> {
    let path = Path::new(path);
    let shown = escape_path(path);
    let slot = slot(path);
    let mut slot = slot.write().unwrap_or_else(PoisonError::into_inner);
    slot.refresh(path)
        .map_err(|error| format!("cannot read {shown}: {error}"))?;
    if slot.loaded.as_ref().map(|copy| &copy.stamp) != since {
        return Ok(false);
    }

    let mut options = File::options();
    options.append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(libc::O_NONBLOCK);
    }
    let file = match options.create_new(since.is_none()).open(path) {
        Ok(file) => file,
        // Another program has made or removed the file.
        Err(error) if since.is_none() && error.kind() == io::ErrorKind::AlreadyExists => {
            return Ok(false);
        }
        Err(error) if since.is_some() && error.kind() == io::ErrorKind::NotFound => {
            return Ok(false);
        }
        Err(error) => return Err(format!("cannot write {shown}: {error}")),
    };
    let state = || file.metadata().map(|metadata| Stamp::new(&metadata));
    let cannot_write = |error: io::Error| format!("cannot write {shown}: {error}");
    let before = state().map_err(cannot_write)?;
    if since.is_some_and(|since| *since != before) {
        return Ok(false);
    }

    let mut added = Vec::with_capacity(lines.len() + 1);
    let last = slot.loaded.as_ref().and_then(|copy| copy.file.bytes.last());
    if last.is_some_and(|last| *last != b'\n') {
        added.push(b'\n');
    }
    added.extend_from_slice(lines);
    append_or_undo(&file, &added, before.length).map_err(cannot_write)?;

    let mut copy = slot.loaded.take();
    let after = state().map_err(cannot_write)?;
    match stamp(path) {
        Ok(Some(now)) if now == after => {}
        // Another program has changed the file since. The lines are in it, unless
        // it has replaced the file.
        #[cfg(unix)]
        Ok(Some(now)) => return Ok(now.identity == after.identity),
        #[cfg(not(unix))]
        Ok(Some(_)) => return Ok(true),
        _ => return Ok(false),
    }
    if after.length == before.length + added.len() as u64 {
        let mut file = copy.take().map(|copy| copy.file).unwrap_or_default();
        file.append(lines);
        slot.loaded = Some(Loaded {
            stamp: after,
            is_uncertain: false,
            file,
        });
    }
    Ok(true)
}

/// Write `added` at the end of a file that had `length` bytes. If the disk is
/// full, take back the part that was written, because half a line would be a key
/// that cannot be read.
fn append_or_undo(mut file: &File, added: &[u8], length: u64) -> io::Result<()> {
    let mut written = 0;
    let result = loop {
        match file.write(&added[written..]) {
            Ok(0) => break Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => written += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => break Err(error),
        }
        if written == added.len() {
            break sync(file);
        }
    };
    // Unless another program has added lines meanwhile.
    if result.is_err()
        && written > 0
        && (file.metadata()).is_ok_and(|now| now.len() == length + written as u64)
        && let Err(error) = file.set_len(length)
    {
        tracing::warn!("Cannot remove an incomplete line from a known_hosts file: {error}");
    }
    result
}

/// Hand the content to the disk or the file server, which may only then report
/// that there is no room. `sync_all` would also wait for the cache of the disk on
/// macOS, which takes long if many hosts are new.
fn sync(file: &File) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        // SAFETY: the descriptor belongs to `file`, which is open.
        if unsafe { libc::fsync(file.as_raw_fd()) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            // Not every file system can do this.
            Some(libc::EINVAL | libc::ENOSYS | libc::ENOTSUP) => Ok(()),
            _ => Err(error),
        }
    }
    #[cfg(not(unix))]
    file.sync_all()
}

/// Replace the content `old` of a file, where `None` is a file that does not
/// exist. The caller holds the locks for writing.
pub(super) fn replace_content(path: &str, old: Option<&[u8]>, new: Vec<u8>) -> Result<(), String> {
    let is_done = write(path, |loaded| {
        let current = loaded.as_ref().map(|copy| copy.file.bytes.as_slice());
        (current == old).then(|| KnownHostsFile::parse(new))
    })?;
    if is_done {
        Ok(())
    } else {
        Err(format!("another program has changed {path} meanwhile"))
    }
}

/// Write a changed copy of a file, and keep it as the new copy. Return `false`
/// if `change` returns nothing, or if another program changes the file before it
/// is replaced.
fn write(
    path: &str,
    change: impl FnOnce(Option<Loaded>) -> Option<KnownHostsFile>,
) -> Result<bool, String> {
    let path = Path::new(path);
    let fail = |error: io::Error| format!("could not read {}: {error}", path.display());
    let slot = slot(path);
    let mut slot = slot.write().unwrap_or_else(PoisonError::into_inner);
    slot.refresh(path).map_err(fail)?;
    let old = slot.loaded.take();
    let before = old.as_ref().map(|copy| copy.stamp.clone());
    let Some(file) = change(old) else {
        return Ok(false);
    };

    // Keep a symbolic link, and replace the file behind it.
    let is_symlink =
        std::fs::symlink_metadata(path).is_ok_and(|entry| entry.file_type().is_symlink());
    let target = if is_symlink {
        std::fs::canonicalize(path)
            .map_err(|error| format!("could not resolve {}: {error}", path.display()))?
    } else {
        path.to_owned()
    };
    let is_unchanged = || stamp(path).is_ok_and(|now| now == before);
    let written = super::hostkey_rotation::atomic_replace(&target, &file.bytes, is_unchanged)?;
    let Some(written) = written else {
        return Ok(false);
    };
    if let Ok(Some(stamp)) = stamp(path)
        && written.is_renamed(&stamp)
    {
        slot.loaded = Some(Loaded {
            stamp,
            is_uncertain: false,
            file,
        });
    }
    Ok(true)
}

// ----------------------------------------------------------------- the lookup

/// A line that matches a host.
#[derive(Debug, Clone)]
pub(super) struct StoredLine {
    /// The position of its file in the list, or `None` for `KnownHostsCommand`.
    pub file: Option<usize>,
    /// The path of the file, without control characters, or [`COMMAND_OUTPUT`].
    pub path: Arc<str>,
    pub line: usize,
    /// The line has other names too, or a pattern.
    pub is_shared: bool,
    /// The key, or why it cannot be read.
    pub key: Result<PublicKey, String>,
}

impl StoredLine {
    fn has(&self, key: &PublicKey) -> bool {
        let stored = self.key.as_ref();
        stored.is_ok_and(|stored| stored.key_data() == key.key_data())
    }
}

/// A file that exists but cannot be read.
#[derive(Debug)]
pub(super) struct UnreadableFile {
    /// Its position in the list.
    pub index: usize,
    pub error: io::Error,
}

impl UnreadableFile {
    /// The error for the user. `files` is the list of the lookup.
    pub fn report(self, files: &[String]) -> super::Error {
        let path = escape_path(Path::new(&files[self.index]));
        super::Error::HostKeyRefused(format!(
            "cannot read {path}: {}. Correct this, or use other files with UserKnownHostsFile and GlobalKnownHostsFile",
            self.error
        ))
    }
}

/// What the lines for a host say about a key.
#[derive(Debug, Clone, Copy)]
pub(super) enum KeyResult<'a> {
    /// The key is revoked.
    Revoked(&'a StoredLine),
    Found {
        /// The first line with the key. Files come before `KnownHostsCommand`.
        line: &'a StoredLine,
        /// The line has the name of the host without its port.
        without_port: bool,
    },
    /// The last line with another key.
    Changed(&'a StoredLine),
    /// All keys for the host are unreadable. This is the last of them.
    Unusable(&'a StoredLine),
    New,
}

/// The lines for one host in a list of files and in the output of
/// `KnownHostsCommand`, which comes last.
#[derive(Debug, Default)]
pub(super) struct KnownHostsLookup {
    keys: Vec<StoredLine>,
    /// Lines for the name without its port, which count if `keys` is empty.
    keys_without_port: Vec<StoredLine>,
    authorities: Vec<StoredLine>,
    revoked: Vec<StoredLine>,
}

/// What a lookup is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Purpose {
    Key,
    /// Also find all lines with an authority of the host.
    Certificate,
}

/// What a lookup does with a file that exists but cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unreadable {
    /// End with an error, because the file can have another key for the host, or
    /// revoke its key.
    IsError,
    /// Go on with the other files, as OpenSSH does. This is for
    /// `StrictHostKeyChecking no`, which accepts any key that is not revoked.
    IsSkipped,
}

/// Find the lines for a host.
pub(super) fn look_up(
    host: &HostName,
    files: &[String],
    command_output: Option<&[u8]>,
    purpose: Purpose,
    unreadable: Unreadable,
) -> Result<KnownHostsLookup, UnreadableFile> {
    let mut lookup = KnownHostsLookup::default();
    let mut skipped = Vec::new();
    let paths: Vec<Arc<str>> = files
        .iter()
        .map(|path| escape_path(Path::new(path)).into())
        .collect();
    let mut in_all_files = |usage: &mut dyn FnMut(Source<'_>)| {
        for (index, path) in files.iter().enumerate() {
            let usage = |file: &KnownHostsFile| {
                usage(Source {
                    file,
                    index: Some(index),
                    path: &paths[index],
                });
            };
            match with_file(Path::new(path), usage) {
                Ok(_) => {}
                Err(error) if unreadable == Unreadable::IsSkipped => skipped.push((path, error)),
                Err(error) => return Err(UnreadableFile { index, error }),
            }
        }
        Ok(())
    };

    in_all_files(&mut |source| lookup.add(host, source))?;
    if let Some(output) = command_output {
        lookup.add(
            host,
            Source {
                file: &KnownHostsFile::parse(output.to_vec()),
                index: None,
                path: &COMMAND_OUTPUT.into(),
            },
        );
    }
    if let Some(bare) = &host.bare
        && (lookup.keys.is_empty() || purpose == Purpose::Certificate)
    {
        in_all_files(&mut |source| lookup.add_without_port(bare, source))?;
    }
    warn_about_skipped_files(&skipped);
    lookup.warn_about_unreadable_keys(host);
    Ok(lookup)
}

/// Tell the user about files that are not used, once in a run.
fn warn_about_skipped_files(skipped: &[(&String, io::Error)]) {
    static WARNED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

    if skipped.is_empty() {
        return;
    }
    let mut warned = WARNED.lock().unwrap_or_else(PoisonError::into_inner);
    let problems: Vec<_> = skipped
        .iter()
        .filter(|(path, _)| warned.insert((*path).clone()))
        .map(|(path, error)| format!("cannot read {}: {error}", escape_path(Path::new(path))))
        .collect();
    let rest = match problems.len() {
        0 => return,
        1 => "this file, and stores no key in it",
        _ => "these files, and stores no key in them",
    };
    crate::warningln!(
        "Warning: {}. StrictHostKeyChecking is no, so bssh goes on without {rest}.",
        problems.join("; ")
    );
}

/// A file or the output of a command, as part of a list.
struct Source<'a> {
    file: &'a KnownHostsFile,
    index: Option<usize>,
    path: &'a Arc<str>,
}

impl Source<'_> {
    fn stored(&self, line: &Line) -> StoredLine {
        let mut names = self.file.names(line);
        let has_one_name = names.next().is_some_and(|name| !is_pattern(name));
        StoredLine {
            file: self.index,
            path: Arc::clone(self.path),
            line: line.number,
            is_shared: !has_one_name || names.next().is_some(),
            key: self.file.key(line),
        }
    }
}

impl KnownHostsLookup {
    fn add(&mut self, host: &HostName, source: Source<'_>) {
        for line in source.file.matching(&host.name, false) {
            let lines = match line.marker {
                Some(_) => &mut self.authorities,
                None => &mut self.keys,
            };
            lines.push(source.stored(line));
        }
        // A line for both names counts once.
        let mut numbers = HashSet::new();
        for name in [Some(&host.name), host.bare.as_ref()].into_iter().flatten() {
            for line in source.file.matching(name, true) {
                if numbers.insert(line.number) {
                    self.revoked.push(source.stored(line));
                }
            }
        }
    }

    fn add_without_port(&mut self, name: &str, source: Source<'_>) {
        for line in source.file.matching(name, false) {
            let lines = match line.marker {
                Some(_) => &mut self.authorities,
                None => &mut self.keys_without_port,
            };
            lines.push(source.stored(line));
        }
    }

    /// The `@revoked` line for a key.
    pub fn revocation(&self, key: &PublicKey) -> Option<&StoredLine> {
        self.revoked.iter().find(|line| line.has(key))
    }

    /// The `@cert-authority` line for the key that signed a certificate.
    pub fn authority(&self, key: &PublicKey) -> Option<&StoredLine> {
        self.authorities.iter().find(|line| line.has(key))
    }

    pub fn check(&self, key: &PublicKey) -> KeyResult<'_> {
        if let Some(line) = self.revocation(key) {
            return KeyResult::Revoked(line);
        }
        if let Some(line) = self.keys.iter().find(|line| line.has(key)) {
            return KeyResult::Found {
                line,
                without_port: false,
            };
        }
        if let Some(line) = self.keys.iter().rfind(|line| line.key.is_ok()) {
            return KeyResult::Changed(line);
        }
        if let Some(line) = self.keys.last() {
            return KeyResult::Unusable(line);
        }
        match self.keys_without_port.iter().find(|line| line.has(key)) {
            Some(line) => KeyResult::Found {
                line,
                without_port: true,
            },
            None => KeyResult::New,
        }
    }

    #[cfg(test)]
    pub fn keys(&self) -> &[StoredLine] {
        &self.keys
    }

    /// The last line with a key of the same type as `key`.
    pub fn key_of_same_type(&self, key: &PublicKey) -> Option<&StoredLine> {
        let has_same_type = |line: &&StoredLine| {
            let stored = line.key.as_ref();
            stored.is_ok_and(|stored| stored.algorithm() == key.algorithm())
        };
        self.keys.iter().rfind(has_same_type)
    }

    /// The first line whose key cannot be read.
    pub fn unreadable_key(&self) -> Option<&StoredLine> {
        self.keys.iter().find(|line| line.key.is_err())
    }

    /// The types of the keys for the host. As in OpenSSH, the first key of a type
    /// decides, and the type does not count if that key is revoked.
    pub fn key_types(&self) -> Vec<Algorithm> {
        let lines = if self.keys.is_empty() {
            &self.keys_without_port
        } else {
            &self.keys
        };
        let mut seen = Vec::new();
        let mut types = Vec::new();
        for key in lines.iter().filter_map(|line| line.key.as_ref().ok()) {
            let key_type = key.algorithm();
            if seen.contains(&key_type) {
                continue;
            }
            if self.revocation(key).is_none() {
                types.push(key_type.clone());
            }
            seen.push(key_type);
        }
        types
    }

    /// Whether there is an authority for the host.
    pub fn has_authority(&self) -> bool {
        self.authorities.iter().any(|line| line.key.is_ok())
    }

    fn warn_about_unreadable_keys(&self, host: &HostName) {
        // If there is no other key, this is the result of the check.
        let has_key = self.keys.iter().any(|line| line.key.is_ok());
        let keys = self.keys.iter().filter(|_| has_key);
        for line in keys.chain(&self.authorities).chain(&self.revoked) {
            line.warn_if_unreadable(host);
        }
    }
}

impl StoredLine {
    /// Print a warning if the key cannot be read, once in a run.
    pub fn warn_if_unreadable(&self, host: &HostName) {
        /// A file can have very many such lines.
        const MAX_WARNINGS: usize = 20;
        static WARNED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

        let Err(problem) = &self.key else {
            return;
        };
        let place = format!("{}:{}", self.path, self.line);
        // The output of a command is another one for each host.
        let key = match self.file {
            Some(_) => place.clone(),
            None => format!("{place} {}", host.name),
        };
        let mut warned = WARNED.lock().unwrap_or_else(PoisonError::into_inner);
        if warned.len() <= MAX_WARNINGS && warned.insert(key) {
            if warned.len() > MAX_WARNINGS {
                crate::diagnosticln!(
                    "Warning: there are more keys in known_hosts files that are not used."
                );
                return;
            }
            crate::diagnosticln!(
                "Warning: the key in {place} for '{}' is not used, because {problem}.",
                host.name
            );
        }
    }
}

// ----------------------------------------------------------- UpdateHostKeys

/// The change of a file by `UpdateHostKeys`.
#[derive(Debug)]
pub(super) struct KeyUpdate {
    pub path: String,
    /// `None` if there is no such file yet.
    pub original: Option<Vec<u8>>,
    pub rewritten: Vec<u8>,
}

/// Change `files` so that `names` have the keys `wanted`, and no others. This
/// fails if a line that would have to change is not only for these names.
///
/// `new_lines` makes the lines for names that lack a key. They go to the first
/// file.
pub(super) fn plan_key_update(
    files: &[String],
    names: &[HostName],
    wanted: &[PublicKey],
    new_lines: impl Fn(&[&HostName], &PublicKey) -> Result<String, String>,
) -> Result<Vec<KeyUpdate>, String> {
    // A key that can be read has only one form in base64.
    let wanted_encoded = wanted
        .iter()
        .map(|key| key.to_bytes().map(|blob| BASE64.encode(blob).into_bytes()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("could not encode desired host key: {error}"))?;
    let position = |encoded: &[u8]| wanted_encoded.iter().position(|key| key == encoded);

    // Every step has to see the same lines.
    let mut snapshots = Vec::with_capacity(files.len());
    for path in files {
        let bytes = with_file(Path::new(path), |file| file.bytes.clone())
            .map_err(|error| format!("could not read {path}: {error}"))?;
        let file = KnownHostsFile::parse(bytes.clone().unwrap_or_default());
        snapshots.push((path, bytes, file));
    }
    let refuse = |problem: &str, path: &str, line: &Line| {
        let number = line.number;
        Err(format!(
            "refusing host-key update: {problem} at {path}:{number}"
        ))
    };

    let mut obsolete = HashSet::new();
    // For each name, the wanted keys that it has.
    let mut present = vec![vec![false; wanted.len()]; names.len()];
    // The lines for the names, by file and number.
    let mut own_lines = HashSet::new();
    for (index, (path, _, file)) in snapshots.iter().enumerate() {
        for (name, present) in names.iter().zip(&mut present) {
            let revoked = file.matching(&name.name, true);
            for line in file.matching(&name.name, false).chain(revoked) {
                if line.marker.is_some() {
                    return refuse("marker", path, line);
                }
                if !file.is_only_for(line, names) {
                    return refuse("complex host specification", path, line);
                }
                if file.key(line).is_err() {
                    return refuse("malformed matching entry", path, line);
                }
                let encoded = file.encoded_key(line);
                match position(encoded) {
                    Some(key) => present[key] = true,
                    None => {
                        obsolete.insert(encoded);
                    }
                }
                own_lines.insert((index, line.number));
            }
        }
    }

    let mut updates = Vec::with_capacity(files.len());
    for (index, (path, original, file)) in snapshots.iter().enumerate() {
        let mut rewritten = Vec::with_capacity(file.bytes.len());
        let mut copied = 0;
        for line in &file.lines {
            let encoded = file.encoded_key(line);
            if own_lines.contains(&(index, line.number)) {
                if position(encoded).is_none() {
                    rewritten.extend_from_slice(&file.bytes[copied..line.raw.start]);
                    copied = (line.raw.end + 1).min(file.bytes.len());
                }
            } else if position(encoded).is_some() {
                let problem = "an announced key is shared by another identity";
                return refuse(problem, path, line);
            } else if obsolete.contains(encoded) {
                let problem = "an obsolete key is shared by another identity";
                return refuse(problem, path, line);
            }
        }
        rewritten.extend_from_slice(&file.bytes[copied..]);
        updates.push(KeyUpdate {
            path: path.to_string(),
            original: original.clone(),
            rewritten,
        });
    }

    let Some(first) = updates.first_mut().map(|update| &mut update.rewritten) else {
        return Ok(updates);
    };
    for (index, key) in wanted.iter().enumerate() {
        let lacking = names.iter().zip(&present).filter(|(_, keys)| !keys[index]);
        let lacking: Vec<_> = lacking.map(|(name, _)| name).collect();
        if !lacking.is_empty() {
            if first.last().is_some_and(|last| *last != b'\n') {
                first.push(b'\n');
            }
            first.extend_from_slice(new_lines(&lacking, key)?.as_bytes());
        }
    }
    Ok(updates)
}

impl KnownHostsFile {
    /// Whether a line has just one name, or just the two of `names`.
    fn is_only_for(&self, line: &Line, names: &[HostName]) -> bool {
        let field: Vec<_> = self.names(line).collect();
        let matches = |pattern: &[u8], name: &HostName| {
            field_matches(pattern, name.name.as_bytes(), line.marker)
        };
        let is_simple = |pattern: &&[u8]| !pattern.starts_with(b"!") && !is_pattern(pattern);
        field.iter().all(is_simple)
            && match field.len() {
                1 => true,
                2 => {
                    names.len() == 2
                        && field
                            .iter()
                            .all(|pattern| names.iter().any(|name| matches(pattern, name)))
                        && names
                            .iter()
                            .all(|name| field.iter().any(|pattern| matches(pattern, name)))
                }
                _ => false,
            }
    }
}

#[cfg(test)]
#[path = "known_hosts_file_tests.rs"]
mod tests;
