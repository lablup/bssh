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

//! SSH query options handler (-Q option)

use bssh::diagnosticln as eprintln;

/// Key types bssh can verify and authenticate with, as `(plain, certificate)`
/// name pairs in the order the reference `ssh -Q key` prints them. The
/// FIDO `sk-*` and composite ML-DSA certificate names do not derive from
/// their plain names by suffixing, so the table spells both out.
const KEY_TYPES: &[(&str, &str)] = &[
    ("ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"),
    (
        "sk-ssh-ed25519@openssh.com",
        "sk-ssh-ed25519-cert-v01@openssh.com",
    ),
    ("ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert"),
    // OpenSSH does not implement mldsa87-p384; bssh lists it with mldsa44.
    ("ssh-mldsa87-p384", "ssh-mldsa87-p384-cert"),
    (
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    ),
    (
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    ),
    (
        "ecdsa-sha2-nistp521",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    ),
    (
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    ),
    ("ssh-rsa", "ssh-rsa-cert-v01@openssh.com"),
];

/// Signature algorithms (`-Q key-sig`): the key types plus the SHA-2 RSA
/// variants. OpenSSH also lists `webauthn-sk-ecdsa-sha2-nistp256@openssh.com`
/// here; bssh cannot verify WebAuthn signatures and leaves it out.
const SIGNATURE_TYPES: &[(&str, &str)] = &[
    ("rsa-sha2-256", "rsa-sha2-256-cert-v01@openssh.com"),
    ("rsa-sha2-512", "rsa-sha2-512-cert-v01@openssh.com"),
];

fn plain_names(pairs: &[(&'static str, &'static str)]) -> Vec<&'static str> {
    pairs.iter().map(|(plain, _)| *plain).collect::<Vec<_>>()
}

fn certificate_names(pairs: &[(&'static str, &'static str)]) -> Vec<&'static str> {
    pairs
        .iter()
        .map(|(_, certificate)| *certificate)
        .collect::<Vec<_>>()
}

/// `ssh -Q key` interleaves each plain name with its certificate form.
fn interleaved_names(pairs: &[(&'static str, &'static str)]) -> Vec<&'static str> {
    pairs
        .iter()
        .flat_map(|(plain, certificate)| [*plain, *certificate])
        .collect::<Vec<_>>()
}

fn key_sig_names() -> Vec<&'static str> {
    let mut names = interleaved_names(KEY_TYPES);
    names.extend(interleaved_names(SIGNATURE_TYPES));
    names
}

pub fn is_supported_query(query: &str) -> bool {
    matches!(
        query.to_ascii_lowercase().as_str(),
        "cipher"
            | "cipher-auth"
            | "mac"
            | "kex"
            | "kexalgorithms"
            | "compression"
            | "key"
            | "key-plain"
            | "key-cert"
            | "key-sig"
            | "protocol-version"
            | "help"
    )
}

/// Handle SSH query options (-Q)
pub fn handle_query(query: &str) {
    match query.to_ascii_lowercase().as_str() {
        "cipher" => {
            bssh::outln!(
                "{}",
                bssh::ssh::tokio_client::supported_cipher_names().join("\n")
            );
        }
        "cipher-auth" => {
            bssh::outln!("aes128-gcm@openssh.com\naes256-gcm@openssh.com");
            bssh::outln!("chacha20-poly1305@openssh.com");
        }
        "mac" => {
            bssh::outln!(
                "{}",
                bssh::ssh::tokio_client::supported_mac_names().join("\n")
            );
        }
        "kex" | "kexalgorithms" => {
            bssh::outln!(
                "{}",
                bssh::ssh::tokio_client::supported_kex_names().join("\n")
            );
        }
        "compression" => {
            bssh::outln!("none\nzlib@openssh.com");
        }
        "key-plain" => bssh::outln!("{}", plain_names(KEY_TYPES).join("\n")),
        "key-cert" => bssh::outln!("{}", certificate_names(KEY_TYPES).join("\n")),
        "key" => bssh::outln!("{}", interleaved_names(KEY_TYPES).join("\n")),
        "key-sig" => bssh::outln!("{}", key_sig_names().join("\n")),
        "protocol-version" => {
            bssh::outln!("2");
        }
        "help" => {
            bssh::outln!("Available query options:");
            bssh::outln!("  cipher            - Supported ciphers");
            bssh::outln!("  cipher-auth       - Authenticated encryption ciphers");
            bssh::outln!("  mac               - Supported MAC algorithms");
            bssh::outln!(
                "  kex               - Supported key exchange algorithms (also: kexalgorithms)"
            );
            bssh::outln!("  compression       - Supported compression algorithms");
            bssh::outln!("  key               - Supported key types");
            bssh::outln!("  key-plain         - Key types without certificates");
            bssh::outln!("  key-cert          - Certificate types only");
            bssh::outln!("  key-sig           - Supported signature algorithms");
            bssh::outln!("  protocol-version  - SSH protocol version");
        }
        _ => {
            eprintln!("Unknown query option: {query}");
            eprintln!("Use 'bssh -Q help' to see available options");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openssh_kex_algorithms_keyword_is_a_case_insensitive_query_alias() {
        for query in ["kex", "KexAlgorithms", "kexalgorithms"] {
            assert!(is_supported_query(query));
        }
    }

    /// Reference lists from OpenSSH 10.6p1 `ssh -Q`, minus the
    /// `webauthn-sk-*` signature names bssh does not verify, plus
    /// `ssh-mldsa87-p384`, which OpenSSH does not implement.
    #[test]
    fn key_queries_match_the_reference_client_order() {
        assert!(is_supported_query("key-cert"));
        assert_eq!(
            plain_names(KEY_TYPES),
            [
                "ssh-ed25519",
                "sk-ssh-ed25519@openssh.com",
                "ssh-mldsa44-ed25519",
                "ssh-mldsa87-p384",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
                "sk-ecdsa-sha2-nistp256@openssh.com",
                "ssh-rsa",
            ]
        );
        assert_eq!(
            certificate_names(KEY_TYPES),
            [
                "ssh-ed25519-cert-v01@openssh.com",
                "sk-ssh-ed25519-cert-v01@openssh.com",
                "ssh-mldsa44-ed25519-cert",
                "ssh-mldsa87-p384-cert",
                "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                "ecdsa-sha2-nistp384-cert-v01@openssh.com",
                "ecdsa-sha2-nistp521-cert-v01@openssh.com",
                "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
                "ssh-rsa-cert-v01@openssh.com",
            ]
        );
        assert_eq!(
            &interleaved_names(KEY_TYPES)[..4],
            [
                "ssh-ed25519",
                "ssh-ed25519-cert-v01@openssh.com",
                "sk-ssh-ed25519@openssh.com",
                "sk-ssh-ed25519-cert-v01@openssh.com",
            ]
        );
        assert_eq!(
            &key_sig_names()[18..],
            [
                "rsa-sha2-256",
                "rsa-sha2-256-cert-v01@openssh.com",
                "rsa-sha2-512",
                "rsa-sha2-512-cert-v01@openssh.com",
            ]
        );
        assert_eq!(key_sig_names().len(), 22);
        assert!(!key_sig_names().iter().any(|name| name.contains("webauthn")));
    }

    #[test]
    fn compression_query_is_supported() {
        assert!(is_supported_query("compression"));
        assert!(is_supported_query("COMPRESSION"));
    }
}
