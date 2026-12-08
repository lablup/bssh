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

//! SSH key generation module
//!
//! This module provides functionality for generating SSH key pairs in OpenSSH format,
//! supporting ECDSA (NIST P-256, P-384, and P-521), Ed25519, RSA, and the
//! post-quantum ML-DSA composite types (`mldsa44-ed25519`, `mldsa87-p384`).
//! `bssh-keygen` generates ECDSA P-384 by default, following OpenSSH.
//!
//! # Example
//!
//! ```no_run
//! use bssh::keygen::{generate_ecdsa, generate_ed25519, generate_rsa};
//! use std::path::Path;
//!
//! // Generate an ECDSA P-384 key
//! let result = generate_ecdsa(Path::new("/tmp/id_ecdsa"), 384, Some("user@host")).unwrap();
//! println!("Fingerprint: {}", result.fingerprint);
//!
//! // Generate an Ed25519 key
//! let result = generate_ed25519(Path::new("/tmp/id_ed25519"), Some("user@host")).unwrap();
//! println!("Fingerprint: {}", result.fingerprint);
//!
//! // Generate an RSA key
//! let result = generate_rsa(Path::new("/tmp/id_rsa"), 4096, Some("user@host")).unwrap();
//! println!("Fingerprint: {}", result.fingerprint);
//! ```

pub mod ecdsa;
pub mod ed25519;
pub mod files;
pub mod mldsa;
pub mod rsa;
pub mod security_key;

use anyhow::{Context, Result};
use std::path::Path;

/// Result of key generation containing the key material and metadata
#[derive(Debug, Clone)]
pub struct GeneratedKey {
    /// Private key in OpenSSH PEM format
    pub private_key_pem: String,
    /// Public key in OpenSSH format (type base64 comment)
    pub public_key_openssh: String,
    /// SHA256 fingerprint of the public key
    pub fingerprint: String,
    /// Key type (ed25519, ecdsa-BITS, rsa-BITS, mldsa44-ed25519, or mldsa87-p384)
    pub key_type: String,
}

/// Generate an ECDSA key pair on a NIST curve
///
/// ECDSA P-384 is the default key type of `bssh-keygen`, matching OpenSSH.
///
/// # Arguments
///
/// * `output_path` - Path where the private key will be written (public key goes to path.pub)
/// * `bits` - Curve size in bits: 256 (P-256), 384 (P-384), or 521 (P-521)
/// * `comment` - Optional comment to include in the key (defaults to "bssh-keygen")
///
/// # Returns
///
/// Returns `GeneratedKey` containing the key material and fingerprint
///
/// # Errors
///
/// Returns an error, without writing any file, if `bits` is not 256, 384, or 521,
/// and returns an error if key generation or writing fails.
pub fn generate_ecdsa(
    output_path: &Path,
    bits: u32,
    comment: Option<&str>,
) -> Result<GeneratedKey> {
    ecdsa::generate(output_path, bits, comment)
}

/// Generate an Ed25519 key pair
///
/// Ed25519 keys offer strong security with a compact key size and fast
/// key generation and signing.
///
/// # Arguments
///
/// * `output_path` - Path where the private key will be written (public key goes to path.pub)
/// * `comment` - Optional comment to include in the key (defaults to "bssh-keygen")
///
/// # Returns
///
/// Returns `GeneratedKey` containing the key material and fingerprint
pub fn generate_ed25519(output_path: &Path, comment: Option<&str>) -> Result<GeneratedKey> {
    ed25519::generate(output_path, comment)
}

/// Generate an RSA key pair
///
/// RSA keys are supported for compatibility with older systems.
///
/// # Arguments
///
/// * `output_path` - Path where the private key will be written (public key goes to path.pub)
/// * `bits` - Key size in bits (minimum 2048, maximum 16384, recommended 4096)
/// * `comment` - Optional comment to include in the key (defaults to "bssh-keygen")
///
/// # Returns
///
/// Returns `GeneratedKey` containing the key material and fingerprint
///
/// # Errors
///
/// Returns an error if:
/// - Key size is less than 2048 bits
/// - Key size exceeds 16384 bits
/// - Key generation fails
pub fn generate_rsa(output_path: &Path, bits: u32, comment: Option<&str>) -> Result<GeneratedKey> {
    rsa::generate(output_path, bits, comment)
}

/// Generate a software key pair, replacing existing key files only with
/// `overwrite`.
///
/// `key_type` is `ecdsa`, `ed25519`, `rsa`, `mldsa44-ed25519`, or
/// `mldsa87-p384`; `bits` is ignored for the fixed-size types.
/// The `generate_*` functions above always replace existing regular files.
/// Without `overwrite`, an existing file at either path is refused, including
/// one created after the caller checked for it, and is left unchanged.
///
/// # Errors
///
/// Returns an error for an unknown key type or an invalid size, when either
/// destination exists without `overwrite` or is not a regular file, and when
/// generation or writing fails.
pub fn generate_with_overwrite(
    key_type: &str,
    output_path: &Path,
    bits: u32,
    comment: Option<&str>,
    overwrite: bool,
) -> Result<GeneratedKey> {
    match key_type {
        "ecdsa" => ecdsa::generate_with_overwrite(output_path, bits, comment, overwrite),
        "ed25519" => ed25519::generate_with_overwrite(output_path, comment, overwrite),
        "rsa" => rsa::generate_with_overwrite(output_path, bits, comment, overwrite),
        other => match mldsa::MlDsaKeyType::from_name(other) {
            Some(mldsa_type) => {
                mldsa::generate_with_overwrite(mldsa_type, output_path, comment, overwrite)
            }
            None => anyhow::bail!("Unknown key type: {key_type}"),
        },
    }
}

/// Write a generated key pair, replacing existing regular files only with
/// `overwrite`.
///
/// Symlinks and other non-regular files at either path are refused.
pub(crate) fn write_key_pair(
    path: &Path,
    private_key: &str,
    public_key: &str,
    overwrite: bool,
) -> Result<()> {
    files::write_pair(
        path,
        private_key.as_bytes(),
        public_key.as_bytes(),
        overwrite,
    )
    .with_context(|| format!("Failed to write key pair: {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_generate_ed25519() {
        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("id_ed25519");

        let result = generate_ed25519(&key_path, Some("test@example.com"));
        assert!(result.is_ok());

        let key = result.unwrap();
        assert!(
            key.private_key_pem
                .contains("-----BEGIN OPENSSH PRIVATE KEY-----")
        );
        assert!(key.public_key_openssh.starts_with("ssh-ed25519 "));
        assert!(key.public_key_openssh.contains("test@example.com"));
        assert!(key.fingerprint.starts_with("SHA256:"));
        assert_eq!(key.key_type, "ed25519");

        // Verify files were created
        assert!(key_path.exists());
        let pub_path = temp_dir.path().join("id_ed25519.pub");
        assert!(pub_path.exists());
    }

    #[test]
    fn test_generate_rsa() {
        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("id_rsa");

        let result = generate_rsa(&key_path, 2048, Some("test@example.com"));
        assert!(result.is_ok());

        let key = result.unwrap();
        assert!(
            key.private_key_pem
                .contains("-----BEGIN OPENSSH PRIVATE KEY-----")
        );
        assert!(key.public_key_openssh.starts_with("ssh-rsa "));
        assert!(key.public_key_openssh.contains("test@example.com"));
        assert!(key.fingerprint.starts_with("SHA256:"));
        assert_eq!(key.key_type, "rsa-2048");

        // Verify files were created
        assert!(key_path.exists());
        let pub_path = temp_dir.path().join("id_rsa.pub");
        assert!(pub_path.exists());
    }

    #[test]
    fn test_generate_rsa_invalid_bits() {
        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("id_rsa");

        // Too small
        let result = generate_rsa(&key_path, 1024, None);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("2048"));

        // Too large
        let result = generate_rsa(&key_path, 32768, None);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("16384"));
    }

    #[test]
    fn test_default_comment() {
        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("id_ed25519");

        let result = generate_ed25519(&key_path, None);
        assert!(result.is_ok());

        let key = result.unwrap();
        assert!(key.public_key_openssh.contains("bssh-keygen"));
    }

    #[test]
    #[cfg(unix)]
    fn test_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("id_ed25519");

        let result = generate_ed25519(&key_path, None);
        assert!(result.is_ok());

        // Private key should be 0600
        let metadata = fs::metadata(&key_path).unwrap();
        let permissions = metadata.permissions();
        assert_eq!(permissions.mode() & 0o777, 0o600);
    }

    /// Modulus size of the RSA key written to `path`.
    fn rsa_modulus_bits(path: &Path) -> u32 {
        let key = russh::keys::PrivateKey::read_openssh_file(path).unwrap();
        key.public_key().key_data().rsa().unwrap().key_size()
    }

    #[test]
    fn test_rsa_bits_set_modulus_size() {
        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("id_rsa");
        let key = generate_rsa(&key_path, 2048, None).unwrap();
        assert_eq!(key.key_type, "rsa-2048");
        assert_eq!(rsa_modulus_bits(&key_path), 2048);
    }

    #[test]
    #[cfg(unix)]
    fn test_existing_world_readable_key_is_replaced_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        type Generate = fn(&Path) -> Result<GeneratedKey>;
        let generators: [(&str, Generate); 3] = [
            ("id_ed25519", |path| generate_ed25519(path, None)),
            ("id_rsa", |path| generate_rsa(path, 2048, None)),
            ("id_ecdsa", |path| generate_ecdsa(path, 384, None)),
        ];
        for (name, generate) in generators {
            let temp_dir = tempdir().unwrap();
            let key_path = temp_dir.path().join(name);
            fs::write(&key_path, "old key").unwrap();
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();

            let key = generate(&key_path).unwrap();
            let mode = fs::metadata(&key_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{name} private key mode");
            assert_eq!(fs::read_to_string(&key_path).unwrap(), key.private_key_pem);
        }
    }

    #[test]
    fn test_generate_without_overwrite_keeps_existing_files() {
        for key_type in ["ecdsa", "ed25519", "rsa"] {
            let temp_dir = tempdir().unwrap();
            let key_path = temp_dir.path().join("key");
            let bits = if key_type == "rsa" { 2048 } else { 256 };
            fs::write(&key_path, "planted").unwrap();
            assert!(generate_with_overwrite(key_type, &key_path, bits, None, false).is_err());
            assert_eq!(fs::read_to_string(&key_path).unwrap(), "planted");
            assert!(!temp_dir.path().join("key.pub").exists());

            generate_with_overwrite(key_type, &key_path, bits, None, true).unwrap();
            assert_ne!(fs::read_to_string(&key_path).unwrap(), "planted");
        }
    }

    #[test]
    fn test_public_path_failure_leaves_no_private_key() {
        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("id_ed25519");
        fs::create_dir(temp_dir.path().join("id_ed25519.pub")).unwrap();

        assert!(generate_ed25519(&key_path, None).is_err());
        assert!(!key_path.exists());
        // No staged temporary file is left behind either.
        assert_eq!(fs::read_dir(temp_dir.path()).unwrap().count(), 1);
    }

    #[test]
    #[cfg(unix)]
    fn test_symlinks_at_either_path_are_refused() {
        use std::os::unix::fs::symlink;

        // Dangling link at the private path: nothing is created at its target.
        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("id_ed25519");
        let target = temp_dir.path().join("target");
        symlink(&target, &key_path).unwrap();
        assert!(generate_ed25519(&key_path, None).is_err());
        assert!(!target.exists());

        // Link at the public path: its target is left unchanged.
        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("id_ed25519");
        let target = temp_dir.path().join("target");
        fs::write(&target, "keep").unwrap();
        symlink(&target, temp_dir.path().join("id_ed25519.pub")).unwrap();
        assert!(generate_ed25519(&key_path, None).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        assert!(!key_path.exists());
    }
}
