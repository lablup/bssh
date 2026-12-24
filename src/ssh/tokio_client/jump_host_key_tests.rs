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

use std::fs;

use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::ssh_key::{EcdsaCurve, HashAlg::Sha256};
use russh::keys::{Algorithm, PrivateKey};
use tempfile::TempDir;

use super::super::Error;
use super::*;

const HOST: &str = "bastion.example";
const PORT: u16 = 2222;

fn new_key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

fn line(mark: &str, key: &PrivateKey) -> String {
    let key = key.public_key().to_openssh().unwrap();
    format!("{mark}[{HOST}]:{PORT} {key}\n")
}

fn certificate(key: &PrivateKey, ca: &PrivateKey, principal: &str) -> Certificate {
    let mut builder =
        Builder::new_with_random_nonce(&mut rand::rng(), key.public_key(), 0, u64::MAX).unwrap();
    builder.cert_type(CertType::Host).unwrap();
    builder.valid_principal(principal).unwrap();
    builder.sign(ca).unwrap()
}

/// A certificate by nobody that names `ca` as its authority.
fn forged(key: &PrivateKey, ca: &PrivateKey) -> Certificate {
    let own_ca = new_key();
    let [own, copied] = [&own_ca, ca].map(|key| {
        let key = key.public_key().key_data().ed25519().unwrap();
        key.as_ref().to_vec()
    });
    let mut blob = certificate(key, &own_ca, HOST).to_bytes().unwrap();
    let place = blob
        .windows(own.len())
        .position(|part| part == own)
        .unwrap();
    blob[place..place + own.len()].copy_from_slice(&copied);
    let forged = Certificate::from_bytes(&blob).unwrap();
    assert_eq!(forged.signature_key(), ca.public_key().key_data());
    forged
}

struct Files {
    directory: TempDir,
    mode: StrictHostKeyChecking,
}

impl Files {
    /// `given` is the file of the destination, `own` the one of the jump host.
    fn new(given: &str, own: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("given"), given).unwrap();
        fs::write(directory.path().join("own"), own).unwrap();
        Self {
            directory,
            mode: StrictHostKeyChecking::AcceptNew,
        }
    }

    fn path(&self, name: &str) -> String {
        self.directory.path().join(name).to_str().unwrap().into()
    }

    fn check(&self) -> JumpHostKeyCheck {
        let config = SshConnectionConfig {
            strict_host_key_checking: self.mode,
            destination_host_key_options: Some(DestinationHostKeyOptions {
                jump_host: "bastion".into(),
                user_known_hosts_file: vec![self.path("given")],
                ..Default::default()
            }),
            ..Default::default()
        };
        let own = [self.path("own")];
        let algorithms = super::super::algorithms::resolve_ca_signature_algorithms(&[]).unwrap();
        JumpHostKeyCheck::new(&config, (HOST, PORT), "user", &own, &own, &algorithms).unwrap()
    }

    /// `None` if the key is accepted, else the line and whether it is revoked.
    fn refusal(&self, key: impl Into<PublicKeyOrCertificate>) -> Option<(usize, bool)> {
        self.refusal_unless_vouched(key, false)
    }

    fn refusal_unless_vouched(
        &self,
        key: impl Into<PublicKeyOrCertificate>,
        vouched: bool,
    ) -> Option<(usize, bool)> {
        match self.check().ensure_not_contradicted(&key.into(), vouched) {
            Ok(()) => None,
            Err(Error::JumpHostKeyRefused {
                jump_host,
                option,
                file,
                line,
                revoked,
            }) => {
                assert_eq!(
                    (jump_host.as_str(), option),
                    ("bastion", "UserKnownHostsFile")
                );
                assert_eq!(file, self.path("given"));
                Some((line, revoked))
            }
            Err(error) => panic!("{error}"),
        }
    }
}

#[test]
fn a_new_key_is_compared_with_the_keys_of_its_type() {
    let (key, other) = (new_key(), new_key());
    let curve = EcdsaCurve::NistP256;
    let ecdsa = PrivateKey::random(&mut rand::rng(), Algorithm::Ecdsa { curve }).unwrap();
    let offered = || key.public_key().clone();
    let (same, other) = (line("", &key), line("", &other));
    let (ecdsa, revoked) = (line("", &ecdsa), line("@revoked ", &key));
    for (given, own, expected) in [
        ("", "", None),
        (&*same, "", None),
        (&other, "", Some((1, false))),
        // The line number counts comments and empty lines.
        (&format!("# comment\n\n#\n{other}"), "", Some((4, false))),
        // The entry of the same type is the one to correct.
        (&format!("{ecdsa}{other}"), "", Some((2, false))),
        (&ecdsa, "", None),
        // One right key is enough.
        (&format!("{other}{same}"), "", None),
        (&format!("#\n{same}{revoked}"), "", Some((3, true))),
        (&line("@revoked ", &new_key()), "", None),
        // The jump host knows the key.
        (&other, &same, None),
        (&revoked, &same, None),
        // Its file has other hosts only.
        (&other, "elsewhere ssh-ed25519 AAAA\n", Some((1, false))),
        // Port 22 is another host for a key, but a revoked key is a revoked key.
        (&other.replace(&format!("[{HOST}]:{PORT}"), HOST), "", None),
        (
            &revoked.replace(&format!("[{HOST}]:{PORT}"), HOST),
            "",
            Some((1, true)),
        ),
    ] {
        let mut files = Files::new(given, own);
        assert_eq!(files.refusal(offered()), expected, "{given} {own}");
        // DNS or a command may know the key of the jump host.
        assert_eq!(files.refusal_unless_vouched(offered(), true), None);
        files.mode = StrictHostKeyChecking::No;
        let expected = expected.filter(|(_, revoked)| *revoked);
        assert_eq!(files.refusal(offered()), expected, "no: {given} {own}");
    }
    // A missing file says nothing, and neither does a directory.
    let files = Files::new("", "");
    fs::remove_file(files.path("given")).unwrap();
    assert_eq!(files.refusal(offered()), None);
    fs::create_dir(files.path("given")).unwrap();
    assert_eq!(files.refusal(offered()), None);
}

#[test]
fn a_certificate_counts_only_if_it_is_valid() {
    let (key, ca) = (new_key(), new_key());
    let other = line("", &new_key());
    let authority = line("@cert-authority ", &ca);
    let given = format!("{authority}{other}");
    let refused = Some((2, false));
    for (certificate, expected) in [
        (certificate(&key, &ca, HOST), None),
        (certificate(&key, &ca, "elsewhere"), refused),
        (certificate(&key, &new_key(), HOST), refused),
        // Anyone can copy the public key of the authority into a certificate.
        (forged(&key, &ca), refused),
    ] {
        let files = Files::new(&given, "");
        assert_eq!(files.refusal(certificate.clone()), expected);
        // The authority may be known to the jump host only.
        let files = Files::new(&other, &authority);
        let expected = expected.map(|_| (1, false));
        assert_eq!(files.refusal(certificate), expected);
    }

    // Both the key and the authority can be revoked, also if nothing is checked.
    for mode in [StrictHostKeyChecking::AcceptNew, StrictHostKeyChecking::No] {
        for revoked in [&key, &ca] {
            let mut files = Files::new(&line("@revoked ", revoked), "");
            files.mode = mode;
            let certificate = certificate(&key, &ca, HOST);
            assert_eq!(files.refusal(certificate), Some((1, true)));
        }
    }
}

#[test]
fn a_host_key_alias_of_the_jump_host_is_looked_up_without_the_port() {
    let key = new_key();
    let other = new_key().public_key().to_openssh().unwrap();
    for (name, is_refused) in [("alias", true), ("[alias]:2222", false), (HOST, false)] {
        let files = Files::new(&format!("{name} {other}\n"), "");
        let config = SshConnectionConfig {
            host_key_alias: Some("alias".into()),
            destination_host_key_options: Some(DestinationHostKeyOptions {
                jump_host: "bastion".into(),
                global_known_hosts_file: vec![files.path("given")],
                ..Default::default()
            }),
            ..Default::default()
        };
        let check = JumpHostKeyCheck::new(&config, (HOST, PORT), "user", &[], &[], &[]).unwrap();
        let result = check.ensure_not_contradicted(&key.public_key().clone().into(), false);
        assert_eq!(result.is_err(), is_refused, "{name}");
    }
}

#[test]
fn there_is_nothing_to_check_without_a_setting_of_the_destination() {
    let check = |options: Option<DestinationHostKeyOptions>| {
        let config = SshConnectionConfig {
            destination_host_key_options: options,
            ..Default::default()
        };
        JumpHostKeyCheck::new(&config, (HOST, PORT), "user", &[], &[], &[])
    };
    assert!(check(None).is_none());
    assert!(check(Some(DestinationHostKeyOptions::default())).is_none());
    // A file that holds nothing by definition.
    let options = DestinationHostKeyOptions {
        user_known_hosts_file: vec!["/dev/null".into()],
        global_known_hosts_file: vec!["none".into()],
        ..Default::default()
    };
    assert!(check(Some(options)).is_none());
}

/// Names and paths come from the command line and from ssh_config.
#[test]
fn an_error_contains_no_control_characters() {
    let file = GivenFile {
        option: "UserKnownHostsFile",
        path: "/tmp/\u{1b}[2Jfile\n".into(),
    };
    let mut check = Files::new("", "").check();
    check.options.jump_host = "bas\u{1b}[31mtion\r".into();
    for text in [
        check.refusal(&file, 3, false).to_string(),
        check.advice(file.option),
        place(&file, 3),
        OfferedKey::new(&new_key().public_key().clone().into()).description(),
    ] {
        assert!(!text.contains(char::is_control), "{text:?}");
    }
    let key = new_key().public_key().clone();
    let shown = OfferedKey::new(&key.clone().into()).description();
    assert_eq!(shown, format!("ED25519 key {}", key.fingerprint(Sha256)));
}
