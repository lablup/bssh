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

use pkcs8::der::asn1::{Null, OctetString};
use pkcs8::der::{Encode as _, SecretDocument};
use russh::keys::{Algorithm, PublicKey};

use super::*;

const SECRET: Option<&str> = Some("secret");

/// A file of `tests/fixtures/encrypted_keys`. They were made with
/// `openssl pkcs8 -topk8` 3.6 or `ssh-keygen -m PKCS8` of macOS, and the
/// passphrase is "secret".
macro_rules! file {
    ($name:literal) => {
        include_str!(concat!("../../tests/fixtures/encrypted_keys/", $name))
    };
}

fn public(text: &str) -> PublicKey {
    PublicKey::from_openssh(text).unwrap()
}

#[track_caller]
fn assert_is_encrypted(text: &str) {
    let result = read(text, None);
    assert!(
        matches!(result, Err(Problem::Key(KeyError::KeyIsEncrypted))),
        "{result:?}"
    );
}

#[track_caller]
fn unsupported(text: &str) -> String {
    // Before anybody is asked for a passphrase, and with one.
    let [reason, same] = [None, SECRET].map(|passphrase| match read(text, passphrase) {
        Err(Problem::Unsupported(reason)) => reason,
        result => panic!("{result:?}"),
    });
    assert_eq!(reason, same);
    reason
}

#[track_caller]
fn assert_malformed(text: &str) {
    for passphrase in [None, SECRET] {
        match read(text, passphrase) {
            Err(Problem::Key(KeyError::CouldNotReadKey | KeyError::Der(_))) => {}
            result => panic!("{result:?}"),
        }
    }
}

#[test]
fn keys_of_openssl_and_ssh_keygen_are_decrypted() {
    let ed25519 = file!("ed25519.pub");
    for (text, expected) in [
        // This one leaves out the default of the PRF.
        (file!("ed25519.aes-128-cbc.hmacWithSHA1.pem"), ed25519),
        (file!("ed25519.aes-192-cbc.hmacWithSHA224.pem"), ed25519),
        (file!("ed25519.aes-256-cbc.hmacWithSHA256.pem"), ed25519),
        (file!("ed25519.des-ede3-cbc.hmacWithSHA384.pem"), ed25519),
        (file!("ed25519.aes-256-cbc.hmacWithSHA512.pem"), ed25519),
        (file!("ed25519.scrypt.pem"), ed25519),
        // These describe the curve instead of naming it.
        (file!("ecdsa256.macos.pem"), file!("ecdsa256.pub")),
        (file!("ecdsa384.macos.pem"), file!("ecdsa384.pub")),
        (file!("ecdsa521.macos.pem"), file!("ecdsa521.pub")),
    ] {
        assert_is_encrypted(text);
        let key = read(text, SECRET).unwrap();
        assert_eq!(key.public_key(), &public(expected));

        let crlf = text.replace('\n', "\r\n");
        assert_eq!(read(&crlf, SECRET).unwrap(), key);
        // After a certificate, as in files for web servers.
        let text = format!("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n{text}");
        assert_is_encrypted(&text);
        let result = read(&text, Some("Secret"));
        let is_wrong = matches!(
            result,
            Err(Problem::Key(KeyError::SshKey(ssh_key::Error::Crypto)))
        );
        assert!(is_wrong, "{result:?}");
    }
}

#[test]
fn other_encryptions_are_named_before_a_passphrase_is_needed() {
    for (text, expected) in [
        (file!("ed25519.pbes1.pem"), "scheme 1.2.840.113549.1.12.1.3"),
        (
            file!("ed25519.camellia.pem"),
            "cipher 1.2.392.200011.61.1.1.1.4",
        ),
        (file!("ed25519.prf512256.pem"), "PRF 1.2.840.113549.2.13"),
    ] {
        assert_eq!(
            unsupported(text),
            format!("its encryption is not supported ({expected})")
        );
    }
}

/// The older PEM formats.
#[test]
fn only_one_cipher_works_in_the_older_formats() {
    let pem = |label: &str, cipher: &str| {
        format!(
            "-----BEGIN {label}-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: {cipher},\
             00112233445566778899AABBCCDDEEFF\n\nAAAA\n-----END {label}-----\n"
        )
    };
    assert_is_encrypted(&pem("RSA PRIVATE KEY", "AES-128-CBC"));
    for (label, cipher) in [
        ("RSA PRIVATE KEY", "DES-EDE3-CBC"),
        ("RSA PRIVATE KEY", "AES-256-CBC"),
        ("EC PRIVATE KEY", "AES-128-CBC"),
    ] {
        let expected = format!("its encryption is not supported ({cipher} in the format {label})");
        assert_eq!(unsupported(&pem(label, cipher)), expected);
    }
    let long = format!("\u{1b}[2J{}", "A".repeat(1000));
    let reason = unsupported(&pem("RSA PRIVATE KEY", &long));
    assert!(reason.len() < 120 && !reason.contains('\u{1b}'), "{reason}");
}

/// A key without encryption, with and without a needless passphrase.
#[test]
fn a_plain_key_ignores_the_passphrase() {
    let ecdsa = Algorithm::Ecdsa {
        curve: russh::keys::EcdsaCurve::NistP256,
    };
    for algorithm in [Algorithm::Ed25519, ecdsa] {
        let key = PrivateKey::random(&mut rand::rng(), algorithm).unwrap();
        let mut pem = Vec::new();
        russh::keys::encode_pkcs8_pem(&key, &mut pem).unwrap();
        let openssh = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        for text in [std::str::from_utf8(&pem).unwrap(), &openssh] {
            for passphrase in [None, SECRET] {
                let read = read(text, passphrase).unwrap();
                assert_eq!(read.public_key().key_data(), key.public_key().key_data());
            }
        }
    }
}

// -------------------------------------------------------- made-up parameters

const PBKDF2: ObjectIdentifier = pbes2::PBKDF2_OID;
const SCRYPT: ObjectIdentifier = pbes2::SCRYPT_OID;
const AES: ObjectIdentifier = pbes2::AES_256_CBC_OID;

fn sequence(parts: &[&dyn DynEncode]) -> Vec<u8> {
    let content: Vec<u8> = parts.iter().flat_map(|part| part.der()).collect();
    pkcs8::der::Any::new(Tag::Sequence, content)
        .unwrap()
        .to_der()
        .unwrap()
}

trait DynEncode {
    fn der(&self) -> Vec<u8>;
}

impl<T: pkcs8::der::Encode> DynEncode for T {
    fn der(&self) -> Vec<u8> {
        self.to_der().unwrap()
    }
}

/// Already encoded.
struct Raw(Vec<u8>);

impl DynEncode for Raw {
    fn der(&self) -> Vec<u8> {
        self.0.clone()
    }
}

fn bytes(count: usize) -> OctetString {
    OctetString::new(vec![7; count]).unwrap()
}

/// An encrypted key with these parameters and `content`.
fn key_file(kdf: ObjectIdentifier, parameters: Vec<u8>, iv: usize, content: usize) -> String {
    key_file_with_cipher(kdf, parameters, AES, iv, content)
}

fn key_file_with_cipher(
    kdf: ObjectIdentifier,
    parameters: Vec<u8>,
    cipher: ObjectIdentifier,
    iv: usize,
    content: usize,
) -> String {
    let kdf = sequence(&[&kdf, &Raw(parameters)]);
    let cipher = sequence(&[&cipher, &bytes(iv)]);
    let scheme = sequence(&[
        &pbes2::PBES2_OID,
        &Raw(sequence(&[&Raw(kdf), &Raw(cipher)])),
    ]);
    let file = sequence(&[&Raw(scheme), &bytes(content)]);
    let text = base64::engine::general_purpose::STANDARD.encode(file);
    format!("-----BEGIN ENCRYPTED PRIVATE KEY-----\n{text}\n-----END ENCRYPTED PRIVATE KEY-----\n")
}

fn scrypt(n: u64, r: u32, p: u32) -> String {
    key_file(SCRYPT, sequence(&[&bytes(8), &n, &r, &p]), 16, 64)
}

fn pbkdf2(iterations: u64) -> String {
    key_file(PBKDF2, sequence(&[&bytes(8), &iterations]), 16, 64)
}

/// The numbers come from the file, and nothing is computed before this check.
#[test]
fn the_cost_of_a_key_has_a_limit() {
    for text in [
        pbkdf2(1),
        pbkdf2(MAX_ITERATIONS),
        scrypt(2, 1, 1),
        scrypt(16384, 8, 1),
        scrypt(131072, 1, 1),
        scrypt(16384, 8, 64),
    ] {
        assert_is_encrypted(&text);
    }
    for (text, expected) in [
        (
            pbkdf2(MAX_ITERATIONS + 1),
            "10000001 iterations of PBKDF2".to_string(),
        ),
        (
            pbkdf2(u64::MAX),
            format!("{} iterations of PBKDF2", u64::MAX),
        ),
        (
            // OpenSSL refuses this as well.
            scrypt(32768, 8, 1),
            "scrypt with N=32768, r=8, p=1".to_string(),
        ),
        (
            scrypt(16384, 8, 65),
            "scrypt with N=16384, r=8, p=65".to_string(),
        ),
        (
            scrypt(2, 65535, 65535),
            "scrypt with N=2, r=65535, p=65535".to_string(),
        ),
        (
            scrypt(1 << 63, 65535, 65535),
            format!("scrypt with N={}, r=65535, p=65535", 1_u64 << 63),
        ),
    ] {
        assert_eq!(
            unsupported(&text),
            format!("its encryption needs too much time or memory ({expected})")
        );
    }
}

/// Several of these would make the crates that decrypt panic.
#[test]
fn malformed_parameters_are_an_error() {
    let salt = bytes(8);
    for text in [
        pbkdf2(0),
        scrypt(0, 8, 1),
        scrypt(1, 8, 1),
        scrypt(16383, 8, 1),
        scrypt(16384, 0, 1),
        scrypt(16384, 8, 0),
        scrypt(16384, 65536, 1),
        // The initialization vector.
        key_file(PBKDF2, sequence(&[&salt, &2048_u32]), 15, 64),
        key_file(PBKDF2, sequence(&[&salt, &2048_u32]), 0, 64),
        key_file_with_cipher(
            PBKDF2,
            sequence(&[&salt, &2048_u32]),
            pbes2::DES_EDE3_CBC_OID,
            7,
            64,
        ),
        // The length of the derived key.
        key_file(PBKDF2, sequence(&[&salt, &2048_u32, &16_u16]), 16, 64),
        key_file(
            SCRYPT,
            sequence(&[&salt, &2_u8, &1_u8, &1_u8, &33_u8]),
            16,
            64,
        ),
        // Missing, surplus and other values.
        key_file(PBKDF2, sequence(&[&salt]), 16, 64),
        key_file(PBKDF2, sequence(&[&2048_u32, &salt]), 16, 64),
        key_file(PBKDF2, sequence(&[&salt, &2048_u32, &Null, &Null]), 16, 64),
        key_file(PBKDF2, Null.to_der().unwrap(), 16, 64),
        key_file(PBKDF2, Vec::new(), 16, 64),
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\n".to_string(),
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA*\n".to_string(),
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIGbMFcG\n".to_string(),
    ] {
        assert_malformed(&text);
    }
    let long_salt = key_file(PBKDF2, sequence(&[&bytes(33), &2048_u32]), 16, 64);
    assert_eq!(
        unsupported(&long_salt),
        "its encryption is not supported (a salt of 33 bytes)"
    );
    // The content is no whole number of blocks.
    for content in [0, 15, 65] {
        let text = key_file(PBKDF2, sequence(&[&salt, &1_u8]), 16, content);
        assert!(read(&text, SECRET).is_err());
    }
}

#[test]
fn data_after_the_key_is_an_error() {
    let text = file!("ed25519.aes-256-cbc.hmacWithSHA256.pem");
    let lines = text.lines().filter(|line| !line.starts_with('-'));
    let mut der = decode_base64(lines).unwrap().to_vec();
    assert!(encryption(&der).is_ok());
    der.push(0);
    assert!(encryption(&der).is_err());
}

/// Any byte of the parameters can have any value.
#[test]
fn changed_parameters_never_panic() {
    for text in [
        file!("ed25519.des-ede3-cbc.hmacWithSHA384.pem"),
        file!("ed25519.scrypt.pem"),
        file!("ed25519.pbes1.pem"),
    ] {
        let lines = text.lines().filter(|line| !line.starts_with('-'));
        let der = decode_base64(lines).unwrap();
        for index in 0..der.len() {
            for value in 0..=u8::MAX {
                let mut changed = der.to_vec();
                changed[index] = value;
                let _ = encryption(&changed);
            }
            assert!(encryption(&der[..index]).is_err());
        }
    }
}

/// The public half in the file has to fit to the curve that bssh takes for it.
#[test]
fn a_described_curve_has_to_be_a_known_one() {
    let field = |prime: &str| {
        let prime: Vec<u8> = (0..prime.len() / 2)
            .map(|index| u8::from_str_radix(&prime[2 * index..2 * index + 2], 16).unwrap())
            .collect();
        let kind = ObjectIdentifier::new_unwrap("1.2.840.10045.1.1");
        let field = sequence(&[&kind, &UintRef::new(&prime).unwrap()]);
        sequence(&[&1_u8, &Raw(field), &Null])
    };
    let name = |parameters: &[u8]| curve_name(AnyRef::from_der(parameters).unwrap());
    for (curve, prime) in CURVES {
        assert_eq!(name(&field(prime)).unwrap(), curve);
    }
    // secp256k1 is as large as P-256.
    let other = format!("{}fffffffefffffc2f", "f".repeat(48));
    assert!(name(&field(&other)).is_err());
    assert!(name(&sequence(&[&1_u8])).is_err());

    // P-256 with the public half of another key.
    let key = |public: &str| {
        let mut point = public_point(public);
        point.insert(0, 0);
        let point = pkcs8::der::Any::new(Tag::BitString, point).unwrap();
        let point = pkcs8::der::asn1::ContextSpecific {
            tag_number: pkcs8::der::TagNumber(1),
            tag_mode: pkcs8::der::TagMode::Explicit,
            value: point,
        };
        let secret = OctetString::new([&[0; 31][..], &[1]].concat()).unwrap();
        let secret = OctetString::new(sequence(&[&1_u8, &secret, &point])).unwrap();
        let algorithm = sequence(&[&EC_KEY, &Raw(field(CURVES[0].1))]);
        let der = sequence(&[&0_u8, &Raw(algorithm), &secret]);
        SecretDocument::try_from(der).unwrap()
    };
    // The generator belongs to the secret number 1.
    let generator = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
                     4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
    decode_info(key(generator).as_bytes()).unwrap();
    let other = "04c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5\
                 1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a";
    assert!(decode_info(key(other).as_bytes()).is_err());
}

fn public_point(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|index| u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).unwrap())
        .collect()
}

#[tokio::test]
async fn a_problem_names_the_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("a\nkey");
    let error = load(&path, None).await.unwrap_err();
    assert!(matches!(error, Error::KeyInvalid(KeyError::IO(_))));

    crate::test_helpers::write_private(&path, file!("ed25519.camellia.pem"));
    let expected = format!(
        "The key \"{}/a\\nkey\" is not used: its encryption is not supported (cipher \
         1.2.392.200011.61.1.1.1.4). This converts it: ssh-keygen -p -f FILE",
        directory.path().display()
    );
    assert_eq!(load(&path, None).await.unwrap_err().to_string(), expected);

    let text = Zeroizing::new(file!("ed25519.pbes1.pem").to_string());
    let error = decode(text, None).await.unwrap_err().to_string();
    assert!(
        error.starts_with("The key in memory is not used: "),
        "{error}"
    );
    let secret = Some(Zeroizing::new("secret".to_string()));
    let text = Zeroizing::new(file!("ed25519.scrypt.pem").to_string());
    let key = decode(text, secret).await.unwrap();
    assert_eq!(key.public_key(), &public(file!("ed25519.pub")));
}
