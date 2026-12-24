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
//! still know better, because it has another key for the jump host. Such a key is
//! refused, as OpenSSH refuses it for a host that uses the file. A key that one of
//! them revokes is always refused. Messages explain this, and other results that
//! these options would have changed.

use std::borrow::Cow;
use std::collections::HashSet;
use std::path::Path;
use std::sync::{LazyLock, Mutex, PoisonError};

use russh::keys::{Algorithm, Certificate, HashAlg, PublicKey, PublicKeyOrCertificate};

use super::connection::SshConnectionConfig;
use super::error::JumpHostKeyRefusal;
use super::host_certificate::check_certificate;
use super::host_verification::algorithm_display_name;
use super::known_hosts_file::{
    HostName, KeyResult, KnownHostsLookup, Purpose, StoredLine, Unreadable, UnreadableFile, look_up,
};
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
    Against(Objection<'a>),
    Nothing,
}

/// What speaks against a key.
struct Objection<'a> {
    reason: JumpHostKeyRefusal,
    file: &'a GivenFile,
    line: Option<usize>,
    /// What is wrong with the certificate or the file.
    detail: String,
}

impl<'a> Objection<'a> {
    fn new(reason: JumpHostKeyRefusal, file: &'a GivenFile, line: usize) -> Self {
        Self {
            reason,
            file,
            line: Some(line),
            detail: String::new(),
        }
    }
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

    fn authority(&self) -> Option<PublicKey> {
        self.certificate
            .map(|certificate| PublicKey::new(certificate.signature_key().clone(), ""))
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

/// What the files of the destination have against a key that is not refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Contradiction {
    None,
    /// The key must not be stored.
    Irrelevant,
    /// The key must not be stored, and it counts as changed.
    Changed,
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
                // `check_configured_file` has reported an error.
                expand_known_hosts_path(template, config, hostname, port, user).ok()?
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

    /// The types of the keys that the files have for the jump host, and whether
    /// they have an authority for it. A file that cannot be used counts later,
    /// when the key is checked.
    pub(super) fn known_algorithms(&self) -> (Vec<Algorithm>, bool) {
        let host = HostName::new(&self.host.0, Some(self.host.1));
        self.look_up_in(&self.given_paths(), &host)
            .map(|lookup| (lookup.key_types(), lookup.has_authority()))
            .unwrap_or_default()
    }

    /// Check a key that the settings of the jump host accept, and tell how far it
    /// may be used. `address` is the one that `CheckHostIP` of the jump host
    /// checks, with its port, and `vouched` is [`HostKeyTrust::vouched`].
    ///
    /// The key is refused if a file of the destination revokes it. If it is new to
    /// the jump host, it is also refused if such a file has another key for it.
    /// `StrictHostKeyChecking no` accepts the other key, as in OpenSSH, but does
    /// not store it, and counts it as changed. It also goes on without a file that
    /// cannot be read, which is a reason to refuse the key in the other modes.
    ///
    /// [`HostKeyTrust::vouched`]: super::host_verification::HostKeyTrust::vouched
    pub(super) fn ensure_not_contradicted(
        &self,
        key: &PublicKeyOrCertificate,
        address: Option<(&str, u16)>,
        vouched: bool,
    ) -> Result<Contradiction, super::Error> {
        let key = &OfferedKey::new(key);
        let is_new = || !vouched && !self.is_trusted_by_own_files(key);

        let Finding::Against(objection) = self.look_up(key, address) else {
            if self.options.destination_is_strict
                && self.options.jump_host_has_default_mode
                && is_new()
            {
                let name = self.name();
                report(&format!(
                    "WARNING: the {} of jump host '{name}' is accepted as new. StrictHostKeyChecking yes or ask in ssh_config is for the destination only. To refuse unknown keys of the jump host too, set it in a 'Host {name}' block, or use --strict-host-key-checking=yes.",
                    key.description(),
                ));
            }
            return Ok(Contradiction::None);
        };
        if !objection.reason.is_final() {
            let is_other_key = matches!(
                objection.reason,
                JumpHostKeyRefusal::AnotherKey | JumpHostKeyRefusal::AnotherType
            );
            let is_new = is_new();
            if self.mode == StrictHostKeyChecking::No {
                if !is_new || !is_other_key {
                    return Ok(Contradiction::Irrelevant);
                }
                report(&format!(
                    "WARNING: {} has another key for it than jump host '{}' sent, the {}, and its own known_hosts files have none. Someone may be intercepting the connection. StrictHostKeyChecking is no, so it goes on, but without a password.",
                    objection.place(),
                    self.name(),
                    key.description(),
                ));
                return Ok(Contradiction::Changed);
            }
            if !is_new {
                return Ok(Contradiction::None);
            }
        }
        report(&self.explanation(&objection, key));
        Err(super::Error::JumpHostKeyRefused {
            jump_host: self.name().into_owned(),
            option: objection.file.option,
            file: escape_path(Path::new(&objection.file.path)).into_owned(),
            line: objection.line,
            reason: objection.reason,
        })
    }

    /// Why a key is refused, and what the user can do.
    fn explanation(&self, objection: &Objection<'_>, key: &OfferedKey<'_>) -> String {
        let name = self.name();
        let place = objection.place();
        let detail = escape_field(&objection.detail);
        let problem = match objection.reason {
            JumpHostKeyRefusal::Revoked => {
                return format!(
                    "Jump host '{name}' is refused: {place} marks its {} as revoked. The key may be stolen. Give the jump host a new key, and remove the line only if the revocation was a mistake.",
                    key.description(),
                );
            }
            JumpHostKeyRefusal::RevokedAuthority => {
                return format!(
                    "Jump host '{name}' is refused: {place} marks the authority that signed its host certificate as revoked. Give the jump host a certificate of another authority, and remove the line only if the revocation was a mistake.",
                );
            }
            JumpHostKeyRefusal::UnreadableFile => {
                return format!(
                    "Jump host '{name}' is refused: cannot read {place}: {detail}. The file may revoke the key of the jump host. Correct the file or the option.",
                );
            }
            JumpHostKeyRefusal::AnotherKey => {
                "has another key for it, and its own known_hosts files have none. Someone may be intercepting the connection.".to_owned()
            }
            JumpHostKeyRefusal::AnotherType => {
                "has a key of another type for it, and its own known_hosts files have none. Someone may be intercepting the connection.".to_owned()
            }
            JumpHostKeyRefusal::UnusableKey => {
                "has a key for it that cannot be read, and its own known_hosts files have none.".to_owned()
            }
            JumpHostKeyRefusal::InvalidCertificate => format!(
                "trusts the authority of its host certificate, but not the certificate ({detail}), and its own known_hosts files do not have the key."
            ),
        };
        let own = match &self.own_user_file {
            Some(path) => format!(
                "add the key to {}, which the jump host uses",
                escape_path(Path::new(path))
            ),
            None => format!(
                "set UserKnownHostsFile in a 'Host {name}' block of ssh_config to a file with the key"
            ),
        };
        let correction = match (objection.reason, objection.line) {
            (JumpHostKeyRefusal::InvalidCertificate, _) | (_, None) => own,
            (_, Some(line)) => format!("correct line {line}, or {own}"),
        };
        format!(
            "Jump host '{name}' is refused: {place} {problem}\nIt sent the {}. Compare this with a trusted source. If it is right, {correction}.",
            key.description(),
        )
    }

    /// Tell the user if a setting that the jump host does not use explains why
    /// its key was refused.
    pub(super) fn explain_refusal(&self, key: &PublicKeyOrCertificate) {
        let key = &OfferedKey::new(key);
        let name = self.name();
        let reason = if let Finding::Trusted(file) = self.look_up(key, None) {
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
            "and -o StrictHostKeyChecking applies to the destination only, unless it is yes or ask. The jump host uses its own setting in ssh_config, or accept-new.".to_owned()
        } else {
            return;
        };
        report(&format!("Jump host '{name}' is refused, {reason}"));
    }

    /// Look into each file for the name of the jump host and for `address`.
    fn look_up(&self, key: &OfferedKey<'_>, address: Option<(&str, u16)>) -> Finding<'_> {
        let by_name = self.compare((&self.host.0, self.host.1), key);
        let is_final =
            |finding: &Finding<'_>| matches!(finding, Finding::Against(o) if o.reason.is_final());
        let Some(address) = address.filter(|_| !is_final(&by_name)) else {
            return by_name;
        };
        // A certificate is for the name only.
        let key = &OfferedKey {
            key: key.key.clone(),
            certificate: None,
        };
        let by_address = self.compare(address, key);
        match (&by_name, &by_address) {
            (Finding::Against(_), other) if !is_final(other) => by_name,
            (_, Finding::Against(_)) => by_address,
            _ => by_name,
        }
    }

    fn look_up_in(
        &self,
        files: &[String],
        host: &HostName,
    ) -> Result<KnownHostsLookup, UnreadableFile> {
        let unreadable = match self.mode {
            StrictHostKeyChecking::No => Unreadable::IsSkipped,
            _ => Unreadable::IsError,
        };
        look_up(host, files, None, Purpose::Certificate, unreadable)
    }

    fn given_paths(&self) -> Vec<String> {
        self.files.iter().map(|file| file.path.clone()).collect()
    }

    /// Revocation counts first, then the authority of a certificate, then a key
    /// that cannot be read, and then any line that has the key.
    fn compare(&self, (hostname, port): (&str, u16), key: &OfferedKey<'_>) -> Finding<'_> {
        let host = HostName::new(hostname, Some(port));
        let lookup = match self.look_up_in(&self.given_paths(), &host) {
            Ok(lookup) => lookup,
            Err(UnreadableFile { index, error }) => {
                return Finding::Against(Objection {
                    reason: JumpHostKeyRefusal::UnreadableFile,
                    file: &self.files[index],
                    line: None,
                    detail: error.to_string(),
                });
            }
        };
        let file = |line: &StoredLine| &self.files[line.file.unwrap_or_default()];
        let against = |reason, line: &StoredLine| Objection::new(reason, file(line), line.line);

        let authority = key.authority();
        for (reason, key) in [
            (JumpHostKeyRefusal::RevokedAuthority, authority.as_ref()),
            (JumpHostKeyRefusal::Revoked, Some(&key.key)),
        ] {
            if let Some(line) = key.and_then(|key| lookup.revocation(key)) {
                return Finding::Against(against(reason, line));
            }
        }
        match self.certification(&lookup, hostname, key) {
            Some((line, Ok(()))) => return Finding::Trusted(file(line)),
            Some((line, Err(detail))) => {
                return Finding::Against(Objection {
                    detail,
                    ..against(JumpHostKeyRefusal::InvalidCertificate, line)
                });
            }
            None => {}
        }
        if let Some(line) = lookup.unreadable_key() {
            return Finding::Against(against(JumpHostKeyRefusal::UnusableKey, line));
        }
        match lookup.check(&key.key) {
            KeyResult::Found { line, .. } => Finding::Trusted(file(line)),
            KeyResult::Changed(line) => Finding::Against(match lookup.key_of_same_type(&key.key) {
                Some(line) => against(JumpHostKeyRefusal::AnotherKey, line),
                None => against(JumpHostKeyRefusal::AnotherType, line),
            }),
            KeyResult::Unusable(line) => {
                Finding::Against(against(JumpHostKeyRefusal::UnusableKey, line))
            }
            KeyResult::Revoked(line) => {
                Finding::Against(against(JumpHostKeyRefusal::Revoked, line))
            }
            KeyResult::New => Finding::Nothing,
        }
    }

    /// The line with the authority of the certificate for a host, and what is
    /// wrong with the certificate.
    fn certification<'b>(
        &self,
        lookup: &'b KnownHostsLookup,
        hostname: &str,
        key: &OfferedKey<'_>,
    ) -> Option<(&'b StoredLine, Result<(), String>)> {
        let (certificate, authority) = (key.certificate?, key.authority()?);
        let line = lookup.authority(&authority)?;
        let hostname = &hostname.to_ascii_lowercase();
        let algorithms = &self.ca_signature_algorithms;
        let result = check_certificate(certificate, hostname, &authority, algorithms);
        Some((line, result))
    }

    /// Whether the files of the jump host have the key.
    fn is_trusted_by_own_files(&self, key: &OfferedKey<'_>) -> bool {
        let host = HostName::new(&self.host.0, Some(self.host.1));
        self.look_up_in(&self.own_files, &host).is_ok_and(|lookup| {
            matches!(lookup.check(&key.key), KeyResult::Found { .. })
                || self
                    .certification(&lookup, &self.host.0, key)
                    .is_some_and(|(_, result)| result.is_ok())
        })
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
}

impl Objection<'_> {
    fn place(&self) -> String {
        let line = self.line.map(|line| format!(":{line}")).unwrap_or_default();
        format!(
            "{}{line} (-o {})",
            escape_path(Path::new(&self.file.path)),
            self.file.option
        )
    }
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
