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

//! ML-DSA composite key generation
//!
//! Composite keys pair a post-quantum ML-DSA key with a classical key, as
//! specified in draft-ietf-sshm-composite-sigs. A signature verifies only if
//! both component signatures verify, so the key stays secure as long as
//! either component is unbroken.
//!
//! - `mldsa44-ed25519` (`ssh-mldsa44-ed25519`): ML-DSA-44 with Ed25519. OpenSSH
//!   10.6 and later implement it.
//! - `mldsa87-p384` (`ssh-mldsa87-p384`): ML-DSA-87 with ECDSA P-384. OpenSSH
//!   does not implement it yet.

use super::{GeneratedKey, write_key_pair};
use anyhow::{Context, Result};
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use ssh_key::LineEnding;
use std::path::Path;

/// Composite ML-DSA key types, named as `ssh-keygen -t` names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaKeyType {
    /// ML-DSA-44 with Ed25519.
    MlDsa44Ed25519,
    /// ML-DSA-87 with ECDSA P-384.
    MlDsa87P384,
}

impl MlDsaKeyType {
    /// Parse a `-t` key type name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "mldsa44-ed25519" => Some(Self::MlDsa44Ed25519),
            "mldsa87-p384" => Some(Self::MlDsa87P384),
            _ => None,
        }
    }

    /// The `-t` key type name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519 => "mldsa44-ed25519",
            Self::MlDsa87P384 => "mldsa87-p384",
        }
    }

    /// The default identity file name under `~/.ssh`.
    #[must_use]
    pub fn default_file_name(self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519 => "id_mldsa44_ed25519",
            Self::MlDsa87P384 => "id_mldsa87_p384",
        }
    }

    /// The SSH key algorithm.
    #[must_use]
    pub fn algorithm(self) -> Algorithm {
        match self {
            Self::MlDsa44Ed25519 => Algorithm::MlDsa44Ed25519,
            Self::MlDsa87P384 => Algorithm::MlDsa87P384,
        }
    }
}

/// Generate a composite ML-DSA key pair, replacing existing key files only
/// with `overwrite`.
///
/// # Errors
///
/// Returns an error when either destination exists without `overwrite` or is
/// not a regular file, and when generation or writing fails.
pub fn generate_with_overwrite(
    key_type: MlDsaKeyType,
    output_path: &Path,
    comment: Option<&str>,
    overwrite: bool,
) -> Result<GeneratedKey> {
    tracing::info!(
        key_type = key_type.name(),
        "Generating ML-DSA composite key pair"
    );

    let keypair = PrivateKey::random(&mut rand::rng(), key_type.algorithm())
        .with_context(|| format!("Failed to generate {} key", key_type.name()))?;

    let public_key = keypair.public_key();
    let fingerprint = format!("{}", public_key.fingerprint(HashAlg::Sha256));

    let private_key_pem = keypair
        .to_openssh(LineEnding::LF)
        .context("Failed to encode private key to OpenSSH format")?;

    let comment_str = comment.unwrap_or("bssh-keygen");
    let public_key_base64 = public_key
        .to_openssh()
        .context("Failed to encode public key to OpenSSH format")?;
    let public_key_openssh = format!("{public_key_base64} {comment_str}");

    write_key_pair(
        output_path,
        &private_key_pem,
        &public_key_openssh,
        overwrite,
    )?;

    tracing::info!(
        path = %output_path.display(),
        fingerprint = %fingerprint,
        key_type = key_type.name(),
        "Generated ML-DSA composite key"
    );

    Ok(GeneratedKey {
        private_key_pem: private_key_pem.to_string(),
        public_key_openssh,
        fingerprint,
        key_type: key_type.name().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generates_both_composite_types_that_load_and_sign() {
        let temp_dir = tempdir().unwrap();
        for (key_type, prefix) in [
            (MlDsaKeyType::MlDsa44Ed25519, "ssh-mldsa44-ed25519 "),
            (MlDsaKeyType::MlDsa87P384, "ssh-mldsa87-p384 "),
        ] {
            let path = temp_dir.path().join(key_type.default_file_name());
            let key = generate_with_overwrite(key_type, &path, Some("pq@test"), false).unwrap();
            assert!(key.public_key_openssh.starts_with(prefix));
            assert!(key.public_key_openssh.ends_with("pq@test"));
            assert_eq!(key.key_type, key_type.name());

            let loaded = russh::keys::load_secret_key(&path, None).unwrap();
            assert_eq!(loaded.algorithm(), key_type.algorithm());
            let signature = loaded.sign("file", HashAlg::Sha512, b"message").unwrap();
            loaded
                .public_key()
                .verify("file", b"message", &signature)
                .unwrap();

            // Without overwrite the existing pair is left in place.
            assert!(generate_with_overwrite(key_type, &path, None, false).is_err());
        }
    }

    #[test]
    fn key_type_names_round_trip() {
        for key_type in [MlDsaKeyType::MlDsa44Ed25519, MlDsaKeyType::MlDsa87P384] {
            assert_eq!(MlDsaKeyType::from_name(key_type.name()), Some(key_type));
        }
        assert_eq!(MlDsaKeyType::from_name("mldsa44"), None);
    }
}
