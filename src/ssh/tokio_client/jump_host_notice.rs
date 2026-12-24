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

//! Messages about the key of a jump host when options of the command line, which
//! it does not use, would have led to another result.

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex, PoisonError};

use russh::keys::{PublicKey, PublicKeyOrCertificate};

use super::connection::SshConnectionConfig;
use super::host_certificate::names_authority_of;
use super::host_verification::{StoredKey, stored_key};
use crate::ssh::ssh_config::UnusedHostKeyOptions;

/// How the check of a host key ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    /// Accepted although the jump host was not known.
    AcceptedAsNew,
    /// Unknown, or another key is stored.
    Refused,
}

/// The options that a jump host does not use, ready for a look into their files.
#[derive(Debug, Clone)]
pub(super) struct JumpHostNotice {
    options: UnusedHostKeyOptions,
    /// Name and port as in known_hosts.
    host: (String, u16),
    /// The keyword of each file, and its path.
    files: Vec<(&'static str, String)>,
    /// The files that the jump host uses.
    own_files: Vec<String>,
}

impl JumpHostNotice {
    /// `own_files` are the known_hosts files that the jump host uses.
    pub(super) fn new(
        config: &SshConnectionConfig,
        hostname: &str,
        port: u16,
        user: &str,
        own_files: &[String],
    ) -> Option<Self> {
        let options = config.unused_host_key_options.clone()?;
        let expand = |keyword, templates: &[String]| {
            let paths = templates.iter().filter_map(|template| {
                crate::ssh::known_hosts::expand_known_hosts_path(
                    template, config, hostname, port, user,
                )
            });
            paths.map(|path| (keyword, path)).collect::<Vec<_>>()
        };
        let mut files = expand("UserKnownHostsFile", &options.user_known_hosts_file);
        files.extend(expand(
            "GlobalKnownHostsFile",
            &options.global_known_hosts_file,
        ));
        let host = config
            .host_key_alias
            .as_ref()
            .map_or((hostname, port), |alias| (alias, 22));
        Some(Self {
            options,
            host: (host.0.to_owned(), host.1),
            files,
            own_files: own_files.to_vec(),
        })
    }

    /// Tell the user, once in a run, if an unused option explains the outcome.
    pub(super) fn report(&self, key: &PublicKeyOrCertificate, outcome: Outcome) {
        static REPORTED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

        let Some(message) = self.message(key, outcome) else {
            return;
        };
        let is_new = REPORTED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(message.clone());
        if is_new {
            crate::diagnosticln!("{message}");
        }
    }

    fn message(&self, key: &PublicKeyOrCertificate, outcome: Outcome) -> Option<String> {
        let name = &self.options.jump_host;
        let advice = |keyword: &str| {
            format!(
                "-o {keyword} applies to the destination only. To use it for the jump host too, set {keyword} in a 'Host {name}' block of ssh_config."
            )
        };
        let (plain, certificate) = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => (key.clone(), None),
            PublicKeyOrCertificate::Certificate(certificate) => (
                PublicKey::new(certificate.public_key().clone(), ""),
                Some(certificate),
            ),
        };
        let (host, port) = (self.host.0.as_str(), self.host.1);
        let find = |wanted: &[StoredKey]| {
            self.files.iter().find_map(|(keyword, path)| {
                let found = stored_key(host, port, &plain, path);
                wanted.contains(&found).then_some((*keyword, path, found))
            })
        };

        if outcome == Outcome::AcceptedAsNew {
            let is_known = |path: &String| stored_key(host, port, &plain, path) == StoredKey::Same;
            // The right key may be in another one of the files.
            if self.own_files.iter().any(is_known)
                || find(&[StoredKey::Revoked]).is_none() && find(&[StoredKey::Same]).is_some()
            {
                return None;
            }
            let (keyword, path, found) =
                find(&[StoredKey::Revoked]).or_else(|| find(&[StoredKey::Other]))?;
            let reason = if found == StoredKey::Revoked {
                "marks this key as revoked"
            } else {
                "has another key for it"
            };
            return Some(format!(
                "WARNING: the host key of jump host '{name}' is accepted as new, but {path} {reason}. {}",
                advice(keyword)
            ));
        }

        let trusts = self.files.iter().find(|(_, path)| {
            certificate.is_some_and(|certificate| names_authority_of(certificate, host, port, path))
        });
        let trusts = trusts
            .map(|(keyword, path)| (*keyword, path))
            .or_else(|| find(&[StoredKey::Same]).map(|(keyword, path, _)| (keyword, path)));
        if let Some((keyword, path)) = trusts {
            return Some(format!(
                "Jump host '{name}' is refused, but its key is trusted in {path}. {}",
                advice(keyword)
            ));
        }
        if self.options.known_hosts_command {
            return Some(format!(
                "Jump host '{name}' is refused, and the command of -o KnownHostsCommand was not asked for its key. {}",
                advice("KnownHostsCommand")
            ));
        }
        self.options.strict_host_key_checking.then(|| {
            format!(
                "Jump host '{name}' is refused. -o StrictHostKeyChecking applies to the destination only, unless it is yes. The jump host uses its own setting in ssh_config, or accept-new."
            )
        })
    }
}
