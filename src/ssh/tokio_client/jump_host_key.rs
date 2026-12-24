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

//! The key of a jump host and the known_hosts files of the destination.
//!
//! A jump host does not use the files of `-o UserKnownHostsFile` and
//! `-o GlobalKnownHostsFile`. If its key is new to its own files, one of these can
//! still know better: it may have another key for the jump host, or revoke the
//! offered one. Such a key is refused. Messages explain this, and other results
//! that these options would have changed.

use std::borrow::Cow;
use std::collections::HashSet;
use std::path::Path;
use std::sync::{LazyLock, Mutex, PoisonError};

use russh::keys::{Certificate, HashAlg, PublicKey, PublicKeyOrCertificate};

use super::connection::SshConnectionConfig;
use super::host_certificate::is_vouched_for_by;
use super::host_verification::{StoredKey, algorithm_display_name, stored_key};
use crate::ssh::known_hosts::{StrictHostKeyChecking, expand_known_hosts_path};
use crate::ssh::ssh_config::DestinationHostKeyOptions;
use crate::ssh::ssh_config::diagnostic::{escape_field, escape_path};

/// A known_hosts file of the destination.
#[derive(Debug, Clone)]
struct GivenFile {
    /// The option that names it.
    option: &'static str,
    path: String,
}

/// What the files of the destination say about the key of a jump host.
enum Finding<'a> {
    Trusted(&'a GivenFile),
    /// Another key of the same type.
    Other(&'a GivenFile, usize),
    /// Only keys of other types.
    OtherType(&'a GivenFile, usize),
    Revoked(&'a GivenFile, usize),
    Nothing,
}

/// The key that a jump host offers.
struct OfferedKey<'a> {
    key: PublicKey,
    certificate: Option<&'a Certificate>,
}

impl<'a> OfferedKey<'a> {
    fn new(key: &'a PublicKeyOrCertificate) -> Self {
        match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => Self {
                key: key.clone(),
                certificate: None,
            },
            PublicKeyOrCertificate::Certificate(certificate) => Self {
                key: PublicKey::new(certificate.public_key().clone(), ""),
                certificate: Some(certificate),
            },
        }
    }

    /// Type and fingerprint. The server cannot put any text of its own in here.
    fn description(&self) -> String {
        format!(
            "{} key {}",
            algorithm_display_name(&self.key),
            self.key.fingerprint(HashAlg::Sha256)
        )
    }
}

/// The settings of the destination, ready for a look into their files.
#[derive(Debug, Clone)]
pub(super) struct JumpHostKeyCheck {
    options: DestinationHostKeyOptions,
    /// Name and port as in known_hosts.
    host: (String, u16),
    files: Vec<GivenFile>,
    /// The files that the jump host uses. New keys go to the first user file.
    own_files: Vec<String>,
    own_user_file: Option<String>,
    mode: StrictHostKeyChecking,
    ca_signature_algorithms: Vec<String>,
}

impl JumpHostKeyCheck {
    /// `None` if there is nothing to look at, as for a destination.
    pub(super) fn new(
        config: &SshConnectionConfig,
        (hostname, port): (&str, u16),
        user: &str,
        own_files: &[String],
        own_user_files: &[String],
        ca_signature_algorithms: &[String],
    ) -> Option<Self> {
        let options = config.destination_host_key_options.clone()?;
        let expand = |option, templates: &[String]| {
            let paths = templates.iter().filter_map(|template| {
                expand_known_hosts_path(template, config, hostname, port, user)
            });
            paths
                .map(|path| GivenFile { option, path })
                .collect::<Vec<_>>()
        };
        let mut files = expand("UserKnownHostsFile", &options.user_known_hosts_file);
        files.extend(expand(
            "GlobalKnownHostsFile",
            &options.global_known_hosts_file,
        ));
        let matters = !files.is_empty()
            || options.known_hosts_command
            || options.weaker_mode
            || options.destination_is_strict;
        let host = config
            .host_key_alias
            .as_ref()
            .map_or((hostname, port), |alias| (alias, 22));
        matters.then(|| Self {
            options,
            host: (host.0.to_owned(), host.1),
            files,
            own_files: own_files.to_vec(),
            own_user_file: own_user_files.first().cloned(),
            mode: config.strict_host_key_checking,
            ca_signature_algorithms: ca_signature_algorithms.to_vec(),
        })
    }

    /// Check a key that the settings of the jump host accept. It is refused if it
    /// is new to the jump host, and a file of the destination has another key of
    /// the same type for it or revokes the key.
    ///
    /// `vouched` is [`HostKeyTrust::vouched`]. With `StrictHostKeyChecking no`, as
    /// in OpenSSH, another key is no reason to refuse this one.
    ///
    /// [`HostKeyTrust::vouched`]: super::host_verification::HostKeyTrust::vouched
    pub(super) fn ensure_not_contradicted(
        &self,
        key: &PublicKeyOrCertificate,
        vouched: bool,
    ) -> Result<(), super::Error> {
        let key = &OfferedKey::new(key);
        let name = self.name();
        let is_new = || {
            let is_trusted = |path: &String| self.is_trusted_by(path, key);
            !vouched && !self.own_files.iter().any(is_trusted)
        };
        let is_checked = self.mode != StrictHostKeyChecking::No;

        match self.look_up(key) {
            Finding::Revoked(file, line) if is_new() => {
                report(&format!(
                    "Jump host '{name}' is refused: {} marks its {} as revoked. The key may be stolen. Give the jump host a new key, and remove the line only if the revocation was a mistake.",
                    place(file, line),
                    key.description(),
                ));
                Err(self.refusal(file, line, true))
            }
            Finding::Revoked(file, line) => {
                report(&format!(
                    "WARNING: {} marks the {} of jump host '{name}' as revoked, but its own settings trust the key. The key may be stolen. To refuse it, add the same line to a known_hosts file of the jump host.",
                    place(file, line),
                    key.description(),
                ));
                Ok(())
            }
            Finding::Other(file, line) if is_checked && is_new() => {
                let own = match &self.own_user_file {
                    Some(path) => format!(
                        "or add the key to {}, which the jump host uses",
                        escape_path(Path::new(path))
                    ),
                    None => format!(
                        "or set UserKnownHostsFile in a 'Host {name}' block of ssh_config to a file with the key"
                    ),
                };
                report(&format!(
                    "Jump host '{name}' is refused: {} has another key for it, and its own known_hosts files have none. Someone may be intercepting the connection.\nIt sent the {}. Compare this with a trusted source. If it is right, correct line {line}, {own}.",
                    place(file, line),
                    key.description(),
                ));
                Err(self.refusal(file, line, false))
            }
            Finding::OtherType(file, line) if is_checked && is_new() => {
                report(&format!(
                    "WARNING: the {} of jump host '{name}' is accepted as new, but {} has a key of another type for it. Compare the key with a trusted source. {}",
                    key.description(),
                    place(file, line),
                    self.advice(file.option),
                ));
                Ok(())
            }
            _ => {
                if self.options.destination_is_strict
                    && self.options.jump_host_has_default_mode
                    && is_new()
                {
                    report(&format!(
                        "WARNING: the {} of jump host '{name}' is accepted as new. StrictHostKeyChecking yes in ssh_config is for the destination only. To refuse unknown keys of the jump host too, set it in a 'Host {name}' block, or use --strict-host-key-checking=yes.",
                        key.description(),
                    ));
                }
                Ok(())
            }
        }
    }

    /// Tell the user if a setting that the jump host does not use explains why
    /// its key was refused.
    pub(super) fn explain_refusal(&self, key: &PublicKeyOrCertificate) {
        let key = &OfferedKey::new(key);
        let name = self.name();
        let reason = if let Finding::Trusted(file) = self.look_up(key) {
            format!(
                "but its key is trusted in {}. {}",
                escape_path(Path::new(&file.path)),
                self.advice(file.option)
            )
        } else if self.options.known_hosts_command {
            format!(
                "and the command of -o KnownHostsCommand was not asked for its key. {}",
                self.advice("KnownHostsCommand")
            )
        } else if self.options.weaker_mode {
            "and -o StrictHostKeyChecking applies to the destination only, unless it is yes. The jump host uses its own setting in ssh_config, or accept-new.".to_owned()
        } else {
            return;
        };
        report(&format!("Jump host '{name}' is refused, {reason}"));
    }

    /// A revoked key counts first, and then any file that trusts the key, as
    /// among the files of one host.
    fn look_up(&self, key: &OfferedKey<'_>) -> Finding<'_> {
        let authority = key
            .certificate
            .map(|certificate| PublicKey::new(certificate.signature_key().clone(), ""));
        let (mut other, mut other_type, mut trusted) = (None, None, None);
        for file in &self.files {
            if let Some(authority) = &authority
                && let StoredKey::Revoked { line } = self.stored(&file.path, authority)
            {
                return Finding::Revoked(file, line);
            }
            match self.stored(&file.path, &key.key) {
                StoredKey::Revoked { line } => return Finding::Revoked(file, line),
                StoredKey::Same => trusted = trusted.or(Some(file)),
                StoredKey::Other { line } => other = other.or(Some((file, line))),
                StoredKey::OtherType { line } => other_type = other_type.or(Some((file, line))),
                StoredKey::Unknown => {}
            }
            if self.is_certified_by(&file.path, key) {
                trusted = trusted.or(Some(file));
            }
        }
        match (trusted, other, other_type) {
            (Some(file), _, _) => Finding::Trusted(file),
            (None, Some((file, line)), _) => Finding::Other(file, line),
            (None, None, Some((file, line))) => Finding::OtherType(file, line),
            (None, None, None) => Finding::Nothing,
        }
    }

    fn stored(&self, path: &str, key: &PublicKey) -> StoredKey {
        stored_key(&self.host.0, self.host.1, key, path)
    }

    fn is_certified_by(&self, path: &str, key: &OfferedKey<'_>) -> bool {
        key.certificate.is_some_and(|certificate| {
            is_vouched_for_by(
                path,
                certificate,
                &self.host.0,
                self.host.1,
                &self.ca_signature_algorithms,
            )
        })
    }

    fn is_trusted_by(&self, path: &str, key: &OfferedKey<'_>) -> bool {
        self.stored(path, &key.key) == StoredKey::Same || self.is_certified_by(path, key)
    }

    fn name(&self) -> Cow<'_, str> {
        escape_field(&self.options.jump_host)
    }

    fn advice(&self, option: &str) -> String {
        format!(
            "-o {option} applies to the destination only. To use it for the jump host too, set {option} in a 'Host {}' block of ssh_config.",
            self.name()
        )
    }

    fn refusal(&self, file: &GivenFile, line: usize, revoked: bool) -> super::Error {
        super::Error::JumpHostKeyRefused {
            jump_host: self.name().into_owned(),
            option: file.option,
            file: escape_path(Path::new(&file.path)).into_owned(),
            line,
            revoked,
        }
    }
}

fn place(file: &GivenFile, line: usize) -> String {
    format!(
        "{}:{line} (-o {})",
        escape_path(Path::new(&file.path)),
        file.option
    )
}

/// Print a message once in a run, because many hosts can share a jump host.
fn report(message: &str) {
    static REPORTED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

    let is_new = REPORTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(message.to_owned());
    if is_new {
        crate::diagnosticln!("{message}");
    }
}

#[cfg(test)]
#[path = "jump_host_key_tests.rs"]
mod tests;
