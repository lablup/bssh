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

//! Reads private keys.
//!
//! russh reads most formats. It does not notice that a PKCS#8 key is encrypted,
//! and would spend any time and memory that the file asks for, so encrypted
//! PKCS#8 keys are decrypted here.

use std::path::Path;

use base64::Engine as _;
use pkcs8::der::asn1::{AnyRef, OctetStringRef, UintRef};
use pkcs8::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};
use pkcs8::pkcs5::pbes2::{self, EncryptionScheme, Kdf, Pbkdf2Params, Pbkdf2Prf, Salt};
use pkcs8::{AlgorithmIdentifierRef, ObjectIdentifier, PrivateKeyInfoRef, SecretDocument};
use russh::keys::{Error as KeyError, PrivateKey, ssh_key};
use zeroize::Zeroizing;

use super::ssh_config::diagnostic::{escape_field, escape_path};
use super::tokio_client::Error;

/// What RFC 8018 suggests for very critical keys. This takes a few seconds.
const MAX_ITERATIONS: u64 = 10_000_000;
/// The limit of OpenSSL, in bytes.
const MAX_SCRYPT_MEMORY: u64 = 32 << 20;
/// `N * r * p`: 64 times as much as OpenSSL uses.
const MAX_SCRYPT_WORK: u64 = 1 << 23;

const EC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// The names of the NIST curves and the primes of their fields.
const CURVES: [(ObjectIdentifier, &str); 3] = [
    (
        ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7"),
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    ),
    (
        ObjectIdentifier::new_unwrap("1.3.132.0.34"),
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
         ffffffff0000000000000000ffffffff",
    ),
    (
        ObjectIdentifier::new_unwrap("1.3.132.0.35"),
        "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
         ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ),
];

/// Why a private key cannot be used.
#[derive(Debug)]
enum Problem {
    Key(KeyError),
    /// No passphrase helps.
    Unsupported(String),
    /// Other users may read the file, which has this mode.
    TooOpen(u32),
}

impl<E: Into<KeyError>> From<E> for Problem {
    fn from(error: E) -> Self {
        Self::Key(error.into())
    }
}

impl Problem {
    fn unsupported(what: impl std::fmt::Display) -> Self {
        Self::Unsupported(format!("its encryption is not supported ({what})"))
    }

    fn too_expensive(what: impl std::fmt::Display) -> Self {
        Self::Unsupported(format!(
            "its encryption needs too much time or memory ({what})"
        ))
    }

    /// `key` is the name of the key in messages.
    fn into_error(self, key: impl FnOnce() -> String) -> Error {
        match self {
            Self::TooOpen(mode) => Error::KeyFileTooOpen { key: key(), mode },
            Self::Key(error) => Error::KeyInvalid(error),
            Self::Unsupported(reason) => Error::KeyEncryptionUnsupported { key: key(), reason },
        }
    }
}

/// As in OpenSSH, the user's own file must be closed to all others. A file of
/// somebody else, such as of root, has the permissions that its owner chose.
#[cfg(unix)]
fn check_permissions(metadata: &std::fs::Metadata) -> Result<(), Problem> {
    use std::os::unix::fs::MetadataExt as _;

    // SAFETY: getuid has no arguments, dereferences no pointers, and cannot fail.
    let is_own = metadata.uid() == unsafe { libc::getuid() };
    if is_own && metadata.is_file() && metadata.mode() & 0o077 != 0 {
        return Err(Problem::TooOpen(metadata.mode() & 0o777));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_metadata: &std::fs::Metadata) -> Result<(), Problem> {
    Ok(())
}

/// Whether a file is too large for a key, which a login would read for every host.
pub(crate) fn is_too_large(metadata: &std::fs::Metadata) -> bool {
    metadata.len() > 1024 * 1024
}

/// Read the private key in the file `path`. An encrypted key without a
/// `passphrase` is the error [`KeyError::KeyIsEncrypted`], unless bssh could not
/// decrypt it anyway.
pub(crate) async fn load(
    path: &Path,
    passphrase: Option<&Zeroizing<String>>,
) -> Result<PrivateKey, Error> {
    let file = path.to_owned();
    let passphrase = passphrase.cloned();
    // The passphrase of a file may be made slow to check.
    tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(file)?;
        let metadata = file.metadata()?;
        check_permissions(&metadata)?;
        if is_too_large(&metadata) {
            return Err(std::io::Error::other("the file is too large for a key").into());
        }
        let text = Zeroizing::new(std::io::read_to_string(file)?);
        read(
            &text,
            passphrase.as_ref().map(|passphrase| passphrase.as_str()),
        )
    })
    .await
    .unwrap_or_else(|error| Err(std::io::Error::other(error).into()))
    .map_err(|problem| problem.into_error(|| format!("\"{}\"", escape_path(path))))
}

/// Like [`load`], for the content of a file.
pub(crate) async fn decode(
    text: Zeroizing<String>,
    passphrase: Option<Zeroizing<String>>,
) -> Result<PrivateKey, Error> {
    tokio::task::spawn_blocking(move || {
        read(
            &text,
            passphrase.as_ref().map(|passphrase| passphrase.as_str()),
        )
    })
    .await
    .unwrap_or_else(|error| Err(std::io::Error::other(error).into()))
    .map_err(|problem| problem.into_error(|| "in memory".to_string()))
}

fn read(text: &str, passphrase: Option<&str>) -> Result<PrivateKey, Problem> {
    let mut lines = text.lines();
    let label = lines.find_map(|line| {
        let label = line.strip_prefix("-----BEGIN ")?.strip_suffix("-----")?;
        label.ends_with("PRIVATE KEY").then_some(label)
    });
    let mut content = lines.take_while(|line| !line.starts_with("-----END "));
    match label {
        Some("ENCRYPTED PRIVATE KEY") => {
            let der = decode_base64(content)?;
            let (parameters, encrypted) = encryption(&der)?;
            let passphrase = passphrase.ok_or(KeyError::KeyIsEncrypted)?;
            decrypt(&parameters, encrypted, passphrase)
        }
        // A passphrase is not needed.
        Some("PRIVATE KEY") => Ok(decode_info(&decode_base64(content)?)?),
        Some(label) => {
            let cipher = content.find_map(|line| line.strip_prefix("DEK-Info: "));
            let cipher = cipher.map(|info| info.split(',').next().unwrap_or(info));
            match cipher {
                // The only one that russh knows.
                Some("AES-128-CBC") if label == "RSA PRIVATE KEY" => {}
                Some(cipher) => {
                    let cipher: String = cipher.chars().take(40).collect();
                    let what = format!("{} in the format {label}", escape_field(&cipher));
                    return Err(Problem::unsupported(what));
                }
                None => {}
            }
            // russh would take this for an encrypted key with a passphrase.
            let passphrase = passphrase.filter(|_| label != "EC PRIVATE KEY");
            Ok(russh::keys::decode_secret_key(text, passphrase)?)
        }
        None => Ok(russh::keys::decode_secret_key(text, passphrase)?),
    }
}

fn decode_base64<'a>(lines: impl Iterator<Item = &'a str>) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let text = Zeroizing::new(lines.collect::<String>());
    let content = base64::engine::general_purpose::STANDARD.decode(text.as_bytes());
    let content = content.map_err(|_| KeyError::CouldNotReadKey)?;
    Ok(Zeroizing::new(content))
}

/// Decode a `PrivateKeyInfo`, which is a PKCS#8 key without encryption.
///
/// `ssh-keygen` of macOS describes the curve of an ECDSA key, but russh knows
/// curves only by their names in this format.
fn decode_info(der: &[u8]) -> Result<PrivateKey, KeyError> {
    if let Ok(mut info) = PrivateKeyInfoRef::from_der(der)
        && info.algorithm.oid == EC_KEY
        && let Some(parameters) = info.algorithm.parameters
        && parameters.tag() == Tag::Sequence
    {
        let curve = curve_name(parameters)?;
        info.algorithm.parameters = Some((&curve).into());
        let named = SecretDocument::encode_msg(&info)?;
        return russh::keys::pkcs8::decode_pkcs8(named.as_bytes(), None);
    }
    russh::keys::pkcs8::decode_pkcs8(der, None)
}

/// The NIST curve over the prime field in `parameters`, which are X9.62
/// `ECParameters`. The rest is not compared: a key of another curve over the same
/// field does not fit to its public half.
fn curve_name(parameters: AnyRef<'_>) -> Result<ObjectIdentifier, KeyError> {
    let mut reader = SliceReader::new(parameters.value())?;
    let _version = u8::decode(&mut reader)?;
    let prime = AnyRef::decode(&mut reader)?.sequence(|field| {
        let _kind: ObjectIdentifier = field.decode()?;
        UintRef::decode(field)
    })?;
    let hex: String = prime
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let curve = CURVES.iter().find(|(_, prime)| *prime == hex);
    Ok(curve.ok_or(KeyError::CouldNotReadKey)?.0)
}

/// The parameters and the content of an `EncryptedPrivateKeyInfo`.
///
/// The conversions of `pkcs5` are not used, because they panic for some values
/// and check no cost.
fn encryption(der: &[u8]) -> Result<(pbes2::Parameters, &[u8]), Problem> {
    let (scheme, encrypted) = AnyRef::from_der(der)?.sequence(|reader| {
        let scheme = AlgorithmIdentifierRef::decode(reader)?;
        let encrypted = <&OctetStringRef>::decode(reader)?;
        Ok::<_, Problem>((scheme, encrypted.as_bytes()))
    })?;
    if scheme.oid != pbes2::PBES2_OID {
        return Err(Problem::unsupported(format_args!("scheme {}", scheme.oid)));
    }
    let (derivation, cipher) = parameters(&scheme)?.sequence(|reader| {
        let derivation = AlgorithmIdentifierRef::decode(reader)?;
        let cipher = AlgorithmIdentifierRef::decode(reader)?;
        Ok::<_, Problem>((derivation, cipher))
    })?;
    let encryption = encryption_scheme(&cipher)?;
    let kdf = key_derivation(&derivation)?;
    if let Some(length) = kdf.key_length()
        && usize::from(length) != encryption.key_size()
    {
        return Err(KeyError::CouldNotReadKey.into());
    }
    Ok((pbes2::Parameters { kdf, encryption }, encrypted))
}

fn parameters<'a>(algorithm: &AlgorithmIdentifierRef<'a>) -> Result<AnyRef<'a>, Problem> {
    let parameters = algorithm.parameters;
    parameters.ok_or_else(|| KeyError::CouldNotReadKey.into())
}

fn encryption_scheme(cipher: &AlgorithmIdentifierRef<'_>) -> Result<EncryptionScheme, Problem> {
    fn iv<const N: usize>(cipher: &AlgorithmIdentifierRef<'_>) -> Result<[u8; N], Problem> {
        let iv = parameters(cipher)?.decode_as::<&OctetStringRef>()?;
        let iv = iv.as_bytes().try_into();
        iv.map_err(|_| KeyError::CouldNotReadKey.into())
    }

    Ok(match cipher.oid {
        pbes2::AES_128_CBC_OID => EncryptionScheme::Aes128Cbc { iv: iv(cipher)? },
        pbes2::AES_192_CBC_OID => EncryptionScheme::Aes192Cbc { iv: iv(cipher)? },
        pbes2::AES_256_CBC_OID => EncryptionScheme::Aes256Cbc { iv: iv(cipher)? },
        pbes2::DES_EDE3_CBC_OID => EncryptionScheme::DesEde3Cbc { iv: iv(cipher)? },
        oid => return Err(Problem::unsupported(format_args!("cipher {oid}"))),
    })
}

fn key_derivation(derivation: &AlgorithmIdentifierRef<'_>) -> Result<Kdf, Problem> {
    match derivation.oid {
        pbes2::PBKDF2_OID => parameters(derivation)?.sequence(|reader| {
            let salt = salt(reader)?;
            let iterations = u64::decode(reader)?;
            let key_length = Option::<u16>::decode(reader)?;
            let prf = match Option::<AlgorithmIdentifierRef<'_>>::decode(reader)? {
                None => Pbkdf2Prf::default(),
                Some(prf) => prf
                    .try_into()
                    .map_err(|_| Problem::unsupported(format_args!("PRF {}", prf.oid)))?,
            };
            if iterations > MAX_ITERATIONS {
                return Err(Problem::too_expensive(format_args!(
                    "{iterations} iterations of PBKDF2"
                )));
            }
            let iteration_count = u32::try_from(iterations)
                .ok()
                .filter(|count| *count > 0)
                .ok_or(KeyError::CouldNotReadKey)?;
            Ok(Kdf::Pbkdf2(Pbkdf2Params {
                salt,
                iteration_count,
                key_length,
                prf,
            }))
        }),
        pbes2::SCRYPT_OID => parameters(derivation)?.sequence(|reader| {
            let salt = salt(reader)?;
            let cost_parameter = u64::decode(reader)?;
            let block_size = u16::decode(reader)?;
            let parallelization = u16::decode(reader)?;
            let key_length = Option::<u16>::decode(reader)?;
            let n = cost_parameter;
            let (r, p) = (u64::from(block_size), u64::from(parallelization));
            if n < 2 || !n.is_power_of_two() || r == 0 || p == 0 {
                return Err(KeyError::CouldNotReadKey.into());
            }
            let blocks = n.saturating_add(2).saturating_add(p);
            if blocks.saturating_mul(128 * r) > MAX_SCRYPT_MEMORY
                || n.saturating_mul(r * p) > MAX_SCRYPT_WORK
            {
                return Err(Problem::too_expensive(format_args!(
                    "scrypt with N={n}, r={r}, p={p}"
                )));
            }
            Ok(Kdf::Scrypt(pbes2::ScryptParams {
                salt,
                cost_parameter,
                block_size,
                parallelization,
                key_length,
            }))
        }),
        oid => Err(Problem::unsupported(format_args!("key derivation {oid}"))),
    }
}

fn salt(reader: &mut SliceReader<'_>) -> Result<Salt, Problem> {
    let salt = <&OctetStringRef>::decode(reader)?.as_bytes();
    // `Salt::new` panics for a longer one.
    if salt.len() > Salt::MAX_LEN {
        return Err(Problem::unsupported(format_args!(
            "a salt of {} bytes",
            salt.len()
        )));
    }
    Ok(Salt::new(salt)?)
}

fn decrypt(
    parameters: &pbes2::Parameters,
    encrypted: &[u8],
    passphrase: &str,
) -> Result<PrivateKey, Problem> {
    // As for a key in the OpenSSH format. A wrong passphrase can also give
    // content that only looks decrypted.
    let wrong_passphrase = || KeyError::from(ssh_key::Error::Crypto);
    let mut buffer = Zeroizing::new(encrypted.to_vec());
    let der = parameters
        .decrypt_in_place(passphrase, &mut buffer)
        .map_err(|_| wrong_passphrase())?;
    PrivateKeyInfoRef::from_der(der).map_err(|_| wrong_passphrase())?;
    Ok(decode_info(der)?)
}

#[cfg(test)]
#[path = "private_key_tests.rs"]
mod tests;
