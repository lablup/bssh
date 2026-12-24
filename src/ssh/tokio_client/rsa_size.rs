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

//! The smallest RSA key that a connection accepts, `RequiredRSASize`.
//!
//! This is `sshkey_check_rsa_length` of OpenSSH. All keys that bssh gets from a
//! server or offers to one pass through here.

use std::fmt;

use russh::keys::PublicKeyOrCertificate;
use russh::keys::ssh_key::Certificate;
use russh::keys::ssh_key::public::{KeyData, RsaPublicKey};

/// The default, and the least that any setting can allow
/// (`SSH_RSA_MINIMUM_MODULUS_SIZE`).
pub const MIN_RSA_BITS: u32 = 1024;

/// russh cannot verify a signature of a larger key.
const MAX_RSA_BITS: u32 = 8192;

/// An RSA key that is too small to be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaSizeProblem {
    /// The size of the key.
    pub bits: u32,
    /// The size that it needs.
    pub limit: u32,
    /// It is the key of the authority that signed a certificate.
    pub is_authority: bool,
}

impl fmt::Display for RsaSizeProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { bits, limit, .. } = self;
        let key = if self.is_authority {
            "RSA key of the certificate authority"
        } else {
            "RSA"
        };
        // Nothing can lower this one, so a setting is no help.
        let name = if *limit == MIN_RSA_BITS {
            "the minimum"
        } else {
            "RequiredRSASize"
        };
        write!(
            formatter,
            "Invalid key length ({key}, {bits} bits, {name} is {limit})"
        )
    }
}

/// The length of the modulus. `RsaPublicKey::key_size` counts whole bytes, so it
/// says 2048 for a key of 2041 bits.
fn bits(key: &RsaPublicKey) -> u32 {
    let modulus = key.n().as_bytes();
    // The parser removes zeros in front. They must never make a key look larger.
    let start = modulus.iter().take_while(|byte| **byte == 0).count();
    let modulus = &modulus[start..];
    let Some(first) = modulus.first() else {
        return 0;
    };
    let bytes = u32::try_from(modulus.len()).unwrap_or(u32::MAX / 8);
    bytes.saturating_mul(8) - first.leading_zeros()
}

/// The size of `key` if it is too large to verify its signatures.
pub(crate) fn bits_above_maximum(key: &KeyData) -> Option<u32> {
    let KeyData::Rsa(key) = key else {
        return None;
    };
    Some(bits(key)).filter(|bits| *bits > MAX_RSA_BITS)
}

/// Fail if `key` is an RSA key with fewer bits than `required`, or than
/// [`MIN_RSA_BITS`].
pub(crate) fn check_key(key: &KeyData, required: u32) -> Result<(), RsaSizeProblem> {
    let limit = required.max(MIN_RSA_BITS);
    match key {
        KeyData::Rsa(key) => {
            let bits = bits(key);
            if bits < limit {
                return Err(RsaSizeProblem {
                    bits,
                    limit,
                    is_authority: false,
                });
            }
            Ok(())
        }
        KeyData::Certificate(certificate) => check_certificate(certificate, required),
        _ => Ok(()),
    }
}

/// [`check_key`] for the certified key. As in OpenSSH, `required` does not apply
/// to the key of the authority, which only needs [`MIN_RSA_BITS`].
pub(crate) fn check_certificate(
    certificate: &Certificate,
    required: u32,
) -> Result<(), RsaSizeProblem> {
    check_key(certificate.public_key(), required)?;
    check_key(certificate.signature_key(), MIN_RSA_BITS).map_err(|problem| RsaSizeProblem {
        is_authority: true,
        ..problem
    })
}

/// [`check_key`] for what a server presents.
pub(crate) fn check_host_key(
    key: &PublicKeyOrCertificate,
    required: u32,
) -> Result<(), RsaSizeProblem> {
    match key {
        PublicKeyOrCertificate::PublicKey { key, .. } => check_key(key.key_data(), required),
        PublicKeyOrCertificate::Certificate(certificate) => {
            check_certificate(certificate, required)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use russh::keys::ssh_key::certificate::{Builder, CertType};
    use russh::keys::ssh_key::{EcdsaCurve, Mpint};
    use russh::keys::{Algorithm, PrivateKey, PublicKey};

    use super::*;

    /// A public key with a modulus of `bits` bits, and no private half.
    pub(crate) fn rsa_key(bits: u32) -> PublicKey {
        let mut modulus = vec![0xff; bits.div_ceil(8) as usize];
        modulus[0] >>= modulus.len() as u32 * 8 - bits;
        let exponent = Mpint::from_bytes(&[1, 0, 1]).unwrap();
        let key = RsaPublicKey::new(exponent, Mpint::from_bytes(&modulus).unwrap()).unwrap();
        PublicKey::new(KeyData::Rsa(key), "")
    }

    fn check(key: &PublicKey, required: u32) -> Result<(), RsaSizeProblem> {
        check_key(key.key_data(), required)
    }

    #[test]
    fn the_length_of_the_modulus_counts() {
        for size in [1023, 1024, 1025, 2040, 2041, 2047, 2048, 3072] {
            let key = rsa_key(size);
            assert_eq!(
                check(&key, size),
                if size < 1024 { check(&key, 0) } else { Ok(()) }
            );
            let problem = check(&key, 4096).unwrap_err();
            assert_eq!((problem.bits, problem.limit), (size, 4096));
            for limit in [0, 512, 1024, 2047, 2048, 3072] {
                let is_good = size >= limit.max(1024);
                assert_eq!(check(&key, limit).is_ok(), is_good, "{size}, {limit}");
            }
        }
        let KeyData::Rsa(key) = rsa_key(2041).key_data().clone() else {
            unreachable!();
        };
        assert_eq!(key.key_size(), 2048, "the reason for a function of our own");
    }

    /// A server can make the number longer than it is.
    #[test]
    fn zeros_in_front_do_not_count() {
        let parse = |modulus: &[u8]| {
            let part = |bytes: &[u8]| [&(bytes.len() as u32).to_be_bytes(), bytes].concat();
            let key = [part(b"ssh-rsa"), part(&[1, 0, 1]), part(modulus)].concat();
            PublicKey::from_bytes(&key)
        };
        let modulus = [vec![0; 1900], vec![0xff; 128]].concat();
        let problem = check(&parse(&modulus).unwrap(), 2048).unwrap_err();
        assert_eq!(problem.bits, 1024);
        // The parser takes no more than 16384 bits, as in OpenSSH.
        assert!(parse(&[0x7f; 2048]).is_ok());
        for length in [2049, 1 << 17] {
            assert!(parse(&vec![0x7f; length]).is_err(), "{length}");
        }
    }

    #[test]
    fn other_types_have_no_limit() {
        let curve = EcdsaCurve::NistP256;
        for algorithm in [Algorithm::Ed25519, Algorithm::Ecdsa { curve }] {
            let key = PrivateKey::random(&mut rand::rng(), algorithm).unwrap();
            assert_eq!(check(key.public_key(), u32::MAX), Ok(()));
        }
    }

    /// A certificate for `subject` that names `authority`. Its signature is of
    /// another key, which the size does not depend on.
    pub(crate) fn certificate(
        subject: &PublicKey,
        authority: &PublicKey,
        kind: CertType,
    ) -> Certificate {
        let signer = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let mut builder =
            Builder::new_with_random_nonce(&mut rand::rng(), subject, 0, u64::MAX).unwrap();
        builder.cert_type(kind).unwrap();
        builder.all_principals_valid().unwrap();
        let bytes = builder.sign(&signer).unwrap().to_bytes().unwrap();
        // The key of the signer is a string in it.
        let old = signer.public_key().to_bytes().unwrap();
        let new = authority.to_bytes().unwrap();
        let with_length = |key: &[u8]| [&(key.len() as u32).to_be_bytes(), key].concat();
        let (old, new) = (with_length(&old), with_length(&new));
        let start = bytes
            .windows(old.len())
            .position(|part| part == old)
            .unwrap();
        let changed = [&bytes[..start], &new, &bytes[start + old.len()..]].concat();
        Certificate::from_bytes(&changed).unwrap()
    }

    #[test]
    fn the_setting_does_not_apply_to_an_authority() {
        for (subject, authority, refused) in [
            (2048, 1024, None),
            (2048, 1023, Some((1023, 1024, true))),
            (2047, 4096, Some((2047, 2048, false))),
            (1024, 1023, Some((1024, 2048, false))),
        ] {
            let certificate = certificate(&rsa_key(subject), &rsa_key(authority), CertType::Host);
            let refused = refused.map(|(bits, limit, is_authority)| RsaSizeProblem {
                bits,
                limit,
                is_authority,
            });
            assert_eq!(check_certificate(&certificate, 2048).err(), refused);
            let presented = PublicKeyOrCertificate::Certificate(certificate);
            assert_eq!(check_host_key(&presented, 2048).err(), refused);
        }
    }

    #[test]
    fn the_message_names_a_setting_only_if_it_is_the_reason() {
        let text = |bits, limit| check(&rsa_key(bits), limit).unwrap_err().to_string();
        assert_eq!(
            text(1024, 2048),
            "Invalid key length (RSA, 1024 bits, RequiredRSASize is 2048)"
        );
        assert_eq!(
            text(1023, 512),
            "Invalid key length (RSA, 1023 bits, the minimum is 1024)"
        );
        let certificate = certificate(&rsa_key(2048), &rsa_key(1000), CertType::User);
        assert_eq!(
            check_certificate(&certificate, 2048)
                .unwrap_err()
                .to_string(),
            "Invalid key length (RSA key of the certificate authority, 1000 bits, the minimum is 1024)"
        );
    }
}
