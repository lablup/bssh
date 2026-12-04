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

//! ECDSA key generation
//!
//! Generates ECDSA keys on the NIST P-256, P-384, and P-521 curves
//! (`ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`).
//! P-384 is the default key type of `bssh-keygen`, matching OpenSSH.

use super::{GeneratedKey, write_key_pair};
use anyhow::{Context, Result, bail};
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use ssh_key::{EcdsaCurve, LineEnding};
use std::path::Path;

/// Default ECDSA curve size in bits (NIST P-384)
pub const DEFAULT_ECDSA_BITS: u32 = 384;

/// Map a bit size to its NIST curve, rejecting any unsupported size.
fn curve_for_bits(bits: u32) -> Result<EcdsaCurve> {
    match bits {
        256 => Ok(EcdsaCurve::NistP256),
        384 => Ok(EcdsaCurve::NistP384),
        521 => Ok(EcdsaCurve::NistP521),
        _ => bail!("ECDSA key size must be 256, 384, or 521 bits. Got: {bits}"),
    }
}

/// Validate an ECDSA bit size without generating anything.
///
/// # Errors
///
/// Returns an error if `bits` is not 256, 384, or 521.
pub fn validate_bits(bits: u32) -> Result<()> {
    curve_for_bits(bits).map(|_| ())
}

/// Generate an ECDSA SSH key pair
///
/// # Arguments
///
/// * `output_path` - Path where the private key will be written
/// * `bits` - Curve size in bits: 256, 384, or 521
/// * `comment` - Optional comment to include in the public key
///
/// # Returns
///
/// Returns `GeneratedKey` containing the private key, public key, and fingerprint
///
/// # Errors
///
/// Returns an error before touching any file if `bits` is not a supported curve size.
pub fn generate(output_path: &Path, bits: u32, comment: Option<&str>) -> Result<GeneratedKey> {
    generate_with_overwrite(output_path, bits, comment, true)
}

/// Like [`generate`], but an existing key file is replaced only with
/// `overwrite`. Without it, a file at either path is refused, including one
/// created while the key is being generated.
pub fn generate_with_overwrite(
    output_path: &Path,
    bits: u32,
    comment: Option<&str>,
    overwrite: bool,
) -> Result<GeneratedKey> {
    let curve = curve_for_bits(bits)?;

    tracing::info!(bits = bits, "Generating ECDSA key pair");

    let keypair = PrivateKey::random(&mut rand::rng(), Algorithm::Ecdsa { curve })
        .context("Failed to generate ECDSA key")?;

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
        bits = bits,
        fingerprint = %fingerprint,
        "Generated ECDSA key"
    );

    Ok(GeneratedKey {
        private_key_pem: private_key_pem.to_string(),
        public_key_openssh,
        fingerprint,
        key_type: format!("ecdsa-{bits}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    const CASES: [(u32, EcdsaCurve, &str); 3] = [
        (256, EcdsaCurve::NistP256, "ecdsa-sha2-nistp256 "),
        (384, EcdsaCurve::NistP384, "ecdsa-sha2-nistp384 "),
        (521, EcdsaCurve::NistP521, "ecdsa-sha2-nistp521 "),
    ];

    #[test]
    fn test_generate_each_curve_round_trips() {
        for (bits, curve, prefix) in CASES {
            let temp_dir = tempdir().unwrap();
            let key_path = temp_dir.path().join("id_ecdsa");

            let key = generate(&key_path, bits, Some("test@example.com")).unwrap();
            assert_eq!(key.key_type, format!("ecdsa-{bits}"));
            assert!(key.fingerprint.starts_with("SHA256:"));

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&key_path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "P-{bits} private key mode");
            }

            let private = fs::read_to_string(&key_path).unwrap();
            assert_eq!(private, key.private_key_pem);
            let parsed = PrivateKey::from_openssh(&private).unwrap();
            assert_eq!(parsed.algorithm(), Algorithm::Ecdsa { curve });
            assert_eq!(
                parsed.public_key().fingerprint(HashAlg::Sha256).to_string(),
                key.fingerprint
            );

            let public = fs::read_to_string(temp_dir.path().join("id_ecdsa.pub")).unwrap();
            assert!(public.starts_with(prefix), "{public}");
            assert!(public.ends_with(" test@example.com\n"), "{public}");
            assert_eq!(public.trim_end(), key.public_key_openssh);
        }
    }

    #[test]
    fn test_default_comment() {
        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("id_ecdsa");
        let key = generate(&key_path, DEFAULT_ECDSA_BITS, None).unwrap();
        assert!(key.public_key_openssh.ends_with(" bssh-keygen"));
    }

    #[test]
    fn test_invalid_bits_create_no_file() {
        for bits in [0, 224, 4096, 2048] {
            let temp_dir = tempdir().unwrap();
            let key_path = temp_dir.path().join("id_ecdsa");
            let error = generate(&key_path, bits, None).unwrap_err().to_string();
            assert_eq!(
                error,
                format!("ECDSA key size must be 256, 384, or 521 bits. Got: {bits}")
            );
            assert!(validate_bits(bits).is_err());
            assert_eq!(fs::read_dir(temp_dir.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn test_ssh_keygen_reports_curve_size() {
        let available = std::process::Command::new("ssh-keygen")
            .arg("-?")
            .output()
            .is_ok();
        if !available {
            println!("skipping: ssh-keygen not found on PATH");
            return;
        }
        for (bits, _, _) in CASES {
            let temp_dir = tempdir().unwrap();
            let key_path = temp_dir.path().join("id_ecdsa");
            generate(&key_path, bits, None).unwrap();
            let output = std::process::Command::new("ssh-keygen")
                .arg("-l")
                .arg("-f")
                .arg(temp_dir.path().join("id_ecdsa.pub"))
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let line = String::from_utf8(output.stdout).unwrap();
            assert!(line.starts_with(&format!("{bits} SHA256:")), "{line}");
            assert!(line.trim_end().ends_with("(ECDSA)"), "{line}");
        }
    }
}
