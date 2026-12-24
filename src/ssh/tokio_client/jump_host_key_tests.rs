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
use super::JumpHostKeyRefusal::*;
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

fn ecdsa_key() -> PrivateKey {
    let curve = EcdsaCurve::NistP256;
    PrivateKey::random(&mut rand::rng(), Algorithm::Ecdsa { curve }).unwrap()
}

fn certificate(key: &PrivateKey, ca: &PrivateKey, principal: &str) -> Certificate {
    certificate_until(u64::MAX, key, ca, principal)
}

fn certificate_until(end: u64, key: &PrivateKey, ca: &PrivateKey, principal: &str) -> Certificate {
    let mut builder =
        Builder::new_with_random_nonce(&mut rand::rng(), key.public_key(), 0, end).unwrap();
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

    /// `None` if the key is accepted, else the line and the reason.
    fn refusal(&self, key: impl Into<PublicKeyOrCertificate>) -> Option<Refusal> {
        self.check_key(key, None, false).err()
    }

    /// How far the key may be used, or why it is refused.
    fn check_key(
        &self,
        key: impl Into<PublicKeyOrCertificate>,
        address: Option<(&str, u16)>,
        vouched: bool,
    ) -> Result<Contradiction, Refusal> {
        let result = self
            .check()
            .ensure_not_contradicted(&key.into(), address, vouched);
        result.map_err(|error| match error {
            Error::JumpHostKeyRefused {
                jump_host,
                option,
                file,
                line,
                reason,
            } => {
                assert_eq!(
                    (jump_host.as_str(), option),
                    ("bastion", "UserKnownHostsFile")
                );
                assert_eq!(file, self.path("given"));
                (line, reason)
            }
            error => panic!("{error}"),
        })
    }
}

type Refusal = (Option<usize>, JumpHostKeyRefusal);

#[test]
fn a_new_key_is_compared_with_the_keys_of_the_file() {
    let (key, other) = (new_key(), new_key());
    let offered = || key.public_key().clone();
    let (same, other) = (line("", &key), line("", &other));
    let (ecdsa, revoked) = (line("", &ecdsa_key()), line("@revoked ", &key));
    let name = format!("[{HOST}]:{PORT}");
    let with_name = |text: &str, new: &str| text.replace(&name, new);
    let hashed = |text: &str| {
        let hash = super::super::known_hosts_file::hash_host_name(&name).unwrap();
        with_name(text, &hash)
    };
    let unusable = format!("{name} ssh-ed25519 AAAA\n");
    for (given, own, expected) in [
        ("", "", None),
        (&*same, "", None),
        (&other, "", Some((1, AnotherKey))),
        // The line number counts comments and empty lines.
        (
            &format!("# comment\n\n#\n{other}"),
            "",
            Some((4, AnotherKey)),
        ),
        (&ecdsa, "", Some((1, AnotherType))),
        // The entry of the same type is the one to correct.
        (&format!("{ecdsa}{other}"), "", Some((2, AnotherKey))),
        // One right key is enough.
        (&format!("{other}{same}"), "", None),
        (&format!("{ecdsa}{same}"), "", None),
        (&format!("#\n{same}{revoked}"), "", Some((3, Revoked))),
        (&line("@revoked ", &new_key()), "", None),
        // The jump host knows the key.
        (&other, &same, None),
        (&ecdsa, &same, None),
        (&unusable, &same, None),
        (&revoked, &same, Some((1, Revoked))),
        // Its file has other hosts only.
        (
            &other,
            "elsewhere ssh-ed25519 AAAA\n",
            Some((1, AnotherKey)),
        ),
        // Port 22 is another host for a key, but a revoked key is a revoked key.
        (&with_name(&other, HOST), "", None),
        (&with_name(&revoked, HOST), "", Some((1, Revoked))),
        (&with_name(&other, "[bastion.example]:2223"), "", None),
        // Every way to write the name.
        (&hashed(&other), "", Some((1, AnotherKey))),
        (&hashed(&same), "", None),
        (&hashed(&revoked), "", Some((1, Revoked))),
        (
            &with_name(&other, &format!("a,{name}")),
            "",
            Some((1, AnotherKey)),
        ),
        (
            &with_name(&other, &name.to_uppercase()),
            "",
            Some((1, AnotherKey)),
        ),
        (&other.replace(' ', "\t"), "", Some((1, AnotherKey))),
        (&other.replace('\n', "\r\n"), "", Some((1, AnotherKey))),
        (&with_name(&revoked, "*.example"), "", Some((1, Revoked))),
        (&with_name(&other, &format!("!{name}")), "", None),
        // Nobody knows what a broken line means.
        (&unusable, "", Some((1, UnusableKey))),
        (&format!("{same}{unusable}"), "", Some((2, UnusableKey))),
        (
            &same.replace("ssh-ed25519", "ssh-rsa"),
            "",
            Some((1, UnusableKey)),
        ),
        ("elsewhere ssh-ed25519 AAAA\n", "", None),
    ] {
        let mut files = Files::new(given, own);
        let expected = expected.map(|(line, reason)| (Some(line), reason));
        assert_eq!(files.refusal(offered()), expected, "{given} {own}");
        // DNS or a command may know the key of the jump host.
        let revoked = expected.filter(|(_, reason)| *reason == Revoked);
        let result = files.check_key(offered(), None, true);
        assert_eq!(result.err(), revoked, "vouched: {given} {own}");
        files.mode = StrictHostKeyChecking::No;
        let result = files.check_key(offered(), None, false);
        assert_eq!(result.err(), revoked, "no: {given} {own}");
        // A key that the file contradicts is used, but not stored. Only another
        // key in the file makes it a changed one.
        if revoked.is_none() && own.is_empty() {
            let expected = match expected {
                None => Contradiction::None,
                Some((_, UnusableKey)) => Contradiction::Irrelevant,
                Some(_) => Contradiction::Changed,
            };
            assert_eq!(result, Ok(expected), "no: {given}");
        }
    }
}

/// The file may revoke the key, so this counts also if the key is known, but not
/// with `StrictHostKeyChecking no`.
#[test]
fn a_file_that_cannot_be_read_is_a_reason_to_refuse() {
    let key = new_key();
    let offered = || key.public_key().clone();
    for mode in [
        StrictHostKeyChecking::Yes,
        StrictHostKeyChecking::Ask,
        StrictHostKeyChecking::AcceptNew,
        StrictHostKeyChecking::No,
    ] {
        let mut files = Files::new("", &line("", &key));
        files.mode = mode;
        let expected = (mode != StrictHostKeyChecking::No).then_some((None, UnreadableFile));
        let given = files.path("given");
        // Bytes that are not UTF-8 only matter for their own line.
        fs::write(&given, b"\xff \xff\n").unwrap();
        assert_eq!(files.refusal(offered()), None);
        // A missing file says nothing.
        fs::remove_file(&given).unwrap();
        assert_eq!(files.refusal(offered()), None);
        fs::create_dir(&given).unwrap();
        assert_eq!(files.refusal(offered()), expected);
        fs::remove_dir(&given).unwrap();
        #[cfg(unix)]
        for target in ["nowhere", "/dev/zero"] {
            std::os::unix::fs::symlink(target, &given).unwrap();
            assert_eq!(files.refusal(offered()), expected);
            assert_eq!(files.check().known_algorithms(), (vec![], false));
            fs::remove_file(&given).unwrap();
        }
    }
}

/// With `StrictHostKeyChecking no`, the other files count as always.
#[test]
fn a_file_that_cannot_be_read_does_not_hide_the_others() {
    let key = new_key();
    let mut files = Files::new("", "");
    files.mode = StrictHostKeyChecking::No;
    let bad = files.path("bad");
    fs::create_dir(&bad).unwrap();
    let (other, revoked) = (line("", &ecdsa_key()), line("@revoked ", &key));
    let nistp256 = Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    };
    for (given, own, expected) in [
        ("", "", Ok(Contradiction::None)),
        (&*other, "", Ok(Contradiction::Changed)),
        (&other, &*line("", &key), Ok(Contradiction::Irrelevant)),
        (&revoked, &line("", &key), Err((Some(1), Revoked))),
    ] {
        fs::write(files.path("given"), given).unwrap();
        fs::write(files.path("own"), own).unwrap();
        let mut check = files.check();
        check.files.insert(0, check.files[0].clone());
        check.files[0].path = bad.clone();
        check.own_files.insert(0, bad.clone());
        if given == other {
            assert_eq!(check.known_algorithms(), (vec![nistp256.clone()], false));
        }
        let offered = key.public_key().clone().into();
        let result = check.ensure_not_contradicted(&offered, None, false);
        let result = result.map_err(|error| match error {
            Error::JumpHostKeyRefused { line, reason, .. } => (line, reason),
            error => panic!("{error}"),
        });
        assert_eq!(result, expected, "{given} {own}");
    }
}

#[test]
fn the_types_of_the_stored_keys_are_known() {
    let (key, ecdsa) = (line("", &new_key()), line("", &ecdsa_key()));
    let revoked = line("@revoked ", &new_key());
    let authority = line("@cert-authority ", &new_key());
    let nistp256 = Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    };
    for (given, expected) in [
        ("", vec![]),
        (&*ecdsa, vec![nistp256.clone()]),
        (&format!("{ecdsa}{key}"), vec![nistp256, Algorithm::Ed25519]),
        (&revoked, vec![]),
        (&key.replace(HOST, "elsewhere"), vec![]),
    ] {
        for has_authority in [false, true] {
            let mut given = given.to_string();
            if has_authority {
                given += &authority;
            }
            let files = Files::new(&given, "");
            let expected = (expected.clone(), has_authority);
            assert_eq!(files.check().known_algorithms(), expected, "{given}");
        }
    }
}

#[test]
fn an_address_counts_like_the_name() {
    let key = new_key();
    let offered = || key.public_key().clone();
    let own = line("", &key);
    let on_address = |text: String| text.replace(HOST, "192.0.2.1");
    let other = on_address(line("", &new_key()));
    let revoked = on_address(line("@revoked ", &key));
    let address = Some(("192.0.2.1", PORT));
    for (given, own, expected) in [
        (&other, "", Err((Some(1), AnotherKey))),
        (&other, &*own, Ok(Contradiction::None)),
        // The name is right, but not the address.
        (&format!("{own}{other}"), "", Err((Some(2), AnotherKey))),
        (&revoked, &own, Err((Some(1), Revoked))),
        // A final reason counts first.
        (
            &format!("{}{revoked}", line("", &new_key())),
            "",
            Err((Some(2), Revoked)),
        ),
    ] {
        let files = Files::new(given, own);
        assert_eq!(files.check_key(offered(), address, false), expected);
    }
    let files = Files::new(&other, "");
    assert_eq!(
        files.check_key(offered(), None, false),
        Ok(Contradiction::None)
    );
    // A certificate is not for the address.
    let ca = new_key();
    let given = on_address(line("@cert-authority ", &ca));
    let files = Files::new(&given, "");
    let certificate = certificate(&key, &ca, HOST);
    assert_eq!(
        files.check_key(certificate, address, false),
        Ok(Contradiction::None)
    );
}

#[test]
fn a_certificate_counts_only_if_it_is_valid() {
    let (key, ca) = (new_key(), new_key());
    let other = line("", &new_key());
    let authority = line("@cert-authority ", &ca);
    let given = format!("{authority}{other}");
    let invalid = Some((Some(1), InvalidCertificate));
    for (certificate, expected) in [
        (certificate(&key, &ca, HOST), None),
        (certificate(&key, &ca, "elsewhere"), invalid),
        (certificate_until(1, &key, &ca, HOST), invalid),
        // Anyone can copy the public key of the authority into a certificate.
        (forged(&key, &ca), invalid),
        (
            certificate(&key, &new_key(), HOST),
            Some((Some(2), AnotherKey)),
        ),
    ] {
        let mut files = Files::new(&given, "");
        assert_eq!(files.refusal(certificate.clone()), expected);
        files.mode = StrictHostKeyChecking::No;
        assert_eq!(files.refusal(certificate.clone()), None);
        // The file has nothing else about the jump host.
        let files = Files::new(&authority, "");
        let expected_alone = expected.filter(|(_, reason)| *reason == InvalidCertificate);
        assert_eq!(files.refusal(certificate.clone()), expected_alone);
        // The jump host may know the key itself.
        let files = Files::new(&given, &line("", &key));
        assert_eq!(files.refusal(certificate.clone()), None);
        // The authority may be known to the jump host only.
        let files = Files::new(&other, &authority);
        let expected = expected.map(|_| (Some(1), AnotherKey));
        assert_eq!(files.refusal(certificate), expected);
    }

    // Both the key and the authority can be revoked, whatever the jump host knows.
    for mode in [StrictHostKeyChecking::AcceptNew, StrictHostKeyChecking::No] {
        for (revoked, reason) in [(&key, Revoked), (&ca, RevokedAuthority)] {
            for own in ["", &*line("", &key), &authority] {
                let mut files = Files::new(&line("@revoked ", revoked), own);
                files.mode = mode;
                let certificate = certificate(&key, &ca, HOST);
                let result = files.check_key(certificate, None, !own.is_empty());
                assert_eq!(result, Err((Some(1), reason)), "{own}");
            }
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
        let key = key.public_key().clone().into();
        let result = check.ensure_not_contradicted(&key, None, false);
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

/// Names and paths come from the command line and from ssh_config, and a part of
/// the detail from the server.
#[test]
fn a_message_contains_no_control_characters() {
    let files = Files::new("", "");
    let mut check = files.check();
    check.options.jump_host = "bas\u{1b}[31mtion\r".into();
    check.own_user_file = Some("/tmp/\u{1b}[2Jown\n".into());
    let file = GivenFile {
        option: "UserKnownHostsFile",
        path: files.path("\u{1b}[2Jfile\n"),
    };
    fs::create_dir(&file.path).unwrap();
    let key = new_key().public_key().clone();
    let offered = key.clone().into();
    let shown = OfferedKey::new(&offered);
    let mut texts = vec![check.advice(file.option), shown.description()];
    for reason in [
        Revoked,
        RevokedAuthority,
        AnotherKey,
        AnotherType,
        UnusableKey,
        InvalidCertificate,
        UnreadableFile,
    ] {
        let objection = Objection {
            detail: "bad\u{1b}[2J\n".into(),
            ..Objection::new(reason, &file, 3)
        };
        let text = check.explanation(&objection, &shown);
        assert!(text.contains(":3 (-o UserKnownHostsFile)"), "{text}");
        assert!(text.starts_with("Jump host 'bas"), "{text}");
        texts.push(text.replacen('\n', "", 1));
    }
    check.files = vec![file.clone()];
    let error = check.ensure_not_contradicted(&offered, None, false);
    texts.push(error.unwrap_err().to_string());
    for text in texts {
        assert!(!text.contains(char::is_control), "{text:?}");
    }
    let expected = format!("ED25519 key {}", key.fingerprint(Sha256));
    assert_eq!(shown.description(), expected);
}
