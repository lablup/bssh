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

//! OpenSSH host certificate validation.
//!
//! A server may prove its identity with a `*-cert-v01@openssh.com`
//! certificate instead of a bare key. The certificate is accepted only when
//! every check OpenSSH's `check_host_cert` performs passes:
//!
//! - a `@cert-authority` line naming the host, in a known_hosts file or in
//!   the `KnownHostsCommand` output, carries the key that signed the
//!   certificate;
//! - neither that CA key nor the certified key is revoked by a `@revoked`
//!   line in either source or by any of the `RevokedHostKeys` files;
//! - the certificate is a host certificate whose principals include the host
//!   name (or `HostKeyAlias`), it carries no critical options, and it is
//!   inside its validity window;
//! - the CA signed it with an algorithm permitted by `CASignatureAlgorithms`,
//!   and the signature verifies.
//!
//! When no `@cert-authority` line matches the CA, the certified key is
//! checked as a plain host key, exactly as OpenSSH downgrades the
//! certificate ("No matching CA found. Retry with plain key"). A certificate
//! whose CA is trusted but that fails any other check is rejected outright;
//! bssh does not downgrade such a certificate to its plain key, except with
//! `StrictHostKeyChecking no`, which accepts any key that is not revoked.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use russh::keys::PublicKey;
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::ssh_key::{Certificate, HashAlg};

use super::error::KnownHostsPlace;
use super::host_verification::known_hosts_entry_name;
use super::known_hosts_file::{
    HostName, Purpose, glob_match_case_sensitive, look_up, read_revoked_key,
};
use crate::ssh::ssh_config::diagnostic::escape_path;

/// Outcome of validating a presented host certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CertificateVerdict {
    /// A trusted CA signed the certificate and every check passed.
    Accepted,
    /// No `@cert-authority` line names this host with the signing key; the
    /// caller continues with the certified key as a plain host key.
    NoMatchingAuthority,
    /// The signing key is trusted, but not the certificate, for this reason.
    Invalid(String),
}

/// Magic prefix of an OpenSSH key revocation list (KRL) file.
const KRL_MAGIC: &[u8] = b"SSHKRL\n\0";

/// Validate `certificate` for `hostname`/`port` against the configured
/// known_hosts files, the `KnownHostsCommand` output (consulted after the
/// files, as OpenSSH loads it into the same host-key set), and the
/// `RevokedHostKeys` files.
pub(super) fn verify_host_certificate(
    certificate: &Certificate,
    hostname: &str,
    port: u16,
    known_hosts_paths: &[String],
    command_output: Option<&[u8]>,
    ca_signature_algorithms: &[String],
    revoked_host_keys: &[String],
) -> Result<CertificateVerdict, super::Error> {
    let host = HostName::new(hostname, Some(port));
    let hostname = hostname.to_ascii_lowercase();
    let ca_key = PublicKey::new(certificate.signature_key().clone(), "");
    let certified_key = PublicKey::new(certificate.public_key().clone(), "");
    let lookup = look_up(
        &host,
        known_hosts_paths,
        command_output,
        Purpose::Certificate,
    )
    .map_err(|unreadable| unreadable.report(known_hosts_paths))?;

    // Revocation is checked before trust: a revoked CA or certified key is a
    // hard stop even when no CA line would have matched.
    for key in [&ca_key, &certified_key] {
        if let Some(line) = lookup.revocation(key) {
            return Err(reject_revoked(&hostname, port, KnownHostsPlace::new(line)));
        }
    }
    for path in revoked_host_keys {
        ensure_not_revoked_by_file(path, &[&ca_key, &certified_key], &hostname, port)?;
    }

    let Some(line) = lookup.authority(&ca_key) else {
        return Ok(CertificateVerdict::NoMatchingAuthority);
    };
    let place = KnownHostsPlace::new(line);
    tracing::debug!(
        "Host '{hostname}' certificate CA matches @cert-authority at {place}; validating certificate '{}'",
        certificate.key_id()
    );

    let result = check_certificate(certificate, &hostname, &ca_key, ca_signature_algorithms);
    Ok(match result {
        Ok(()) => CertificateVerdict::Accepted,
        Err(reason) => CertificateVerdict::Invalid(reason),
    })
}

/// Check everything about a certificate but the trust in its CA, `ca_key`.
/// `hostname` is in lowercase. The error is the reason for a refusal.
pub(super) fn check_certificate(
    certificate: &Certificate,
    hostname: &str,
    ca_key: &PublicKey,
    ca_signature_algorithms: &[String],
) -> Result<(), String> {
    if certificate.cert_type() != CertType::Host {
        return Err("Certificate invalid: not a host certificate".into());
    }
    let signature_algorithm = certificate.signature().algorithm().to_string();
    if !ca_signature_algorithms.contains(&signature_algorithm) {
        return Err(format!(
            "Certificate signature algorithm {signature_algorithm} is not permitted by CASignatureAlgorithms"
        ));
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    if now < certificate.valid_after() {
        return Err("Certificate invalid: not yet valid".into());
    }
    if now >= certificate.valid_before() {
        return Err("Certificate invalid: expired".into());
    }
    // The signature is verified before any principal is read. Until then the
    // certificate is whatever the peer sent: anyone can copy a trusted CA's
    // public key into it, so its principals are untrusted input.
    let ca_fingerprint = ca_key.fingerprint(HashAlg::Sha256);
    if let Err(error) = certificate.validate_at(now, [&ca_fingerprint]) {
        return Err(format!(
            "Certificate invalid: signature verification failed ({error})"
        ));
    }
    if certificate.valid_principals().is_empty() {
        return Err("Certificate lacks principal list".into());
    }
    // OpenSSH 10.3 `sshkey_cert_check_host` matches host principals as
    // case-sensitive patterns (`match_pattern`), not only as literal names.
    if !certificate
        .valid_principals()
        .iter()
        .any(|principal| glob_match_case_sensitive(hostname, principal))
    {
        return Err("Certificate invalid: name is not a listed principal".into());
    }
    if !certificate.critical_options().is_empty() {
        return Err("Certificate contains unsupported critical options(s)".into());
    }
    Ok(())
}

/// Reject any of `keys` that the `RevokedHostKeys` file at `path` lists.
/// The file is read once for all keys.
///
/// Only the plain-text key list format is supported. A binary KRL cannot be
/// evaluated by bssh, so a KRL file fails closed: every host key is refused
/// until the file is replaced with a key list. An unreadable file or line also
/// fails closed, since the revocation policy cannot be applied.
pub(super) fn ensure_not_revoked_by_file(
    path: &str,
    keys: &[&PublicKey],
    hostname: &str,
    port: u16,
) -> Result<(), super::Error> {
    let contents = match std::fs::read(path) {
        Ok(contents) => contents,
        Err(error) => {
            tracing::error!("Cannot read RevokedHostKeys file {path}: {error}; refusing host key");
            return Err(super::Error::ServerCheckFailed);
        }
    };
    if contents.starts_with(KRL_MAGIC) {
        tracing::error!(
            "RevokedHostKeys file {path} is a binary KRL, which bssh cannot evaluate; refusing host key"
        );
        return Err(super::Error::ServerCheckFailed);
    }
    let text = String::from_utf8_lossy(&contents);
    for (index, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split_whitespace();
        let revoked = match (fields.next().unwrap_or_default(), fields.next()) {
            (key_type, Some(key)) => read_revoked_key(key_type.as_bytes(), key.as_bytes()),
            (key, None) => russh::keys::parse_public_key_base64(key)
                .map_err(|_| "it is not a public key".to_owned()),
        };
        let place = KnownHostsPlace {
            path: escape_path(Path::new(path)).into_owned(),
            line: index + 1,
            is_shared: true,
        };
        match revoked {
            Ok(revoked) if keys.iter().any(|key| revoked.key_data() == key.key_data()) => {
                return Err(reject_revoked(hostname, port, place));
            }
            Ok(_) => {}
            Err(problem) => {
                tracing::error!("Cannot read the key in {place}: {problem}; refusing host key");
                crate::diagnosticln!(
                    "Every host key is refused, because the key in {place} of RevokedHostKeys cannot be read: {problem}. Correct or remove this line."
                );
                return Err(super::Error::ServerCheckFailed);
            }
        }
    }
    Ok(())
}

pub(super) fn reject(hostname: &str, reason: &str) -> super::Error {
    tracing::error!("Refusing host certificate for '{hostname}': {reason}");
    crate::diagnosticln!("{}", crate::utils::diagnostics::printable(reason));
    super::Error::ServerCheckFailed
}

fn reject_revoked(hostname: &str, port: u16, place: KnownHostsPlace) -> super::Error {
    let entry = known_hosts_entry_name(hostname, port);
    tracing::error!("Refusing host key for '{entry}': revoked by {place}");
    crate::diagnosticln!("Host key for '{entry}' is revoked by {place}; connecting is refused");
    super::Error::HostKeyRevoked {
        host: hostname.to_string(),
        port,
        place,
    }
}

#[cfg(test)]
#[path = "host_certificate_tests.rs"]
mod tests;
