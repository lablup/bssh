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

//! End-to-end tests of ECDSA generation through the real `bssh-keygen` binary.

use std::path::Path;
use std::process::{Command, Output, Stdio};

use russh::keys::{Algorithm, PrivateKey};
use ssh_key::EcdsaCurve;

fn keygen(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bssh-keygen"))
        .args(args)
        .env("HOME", home)
        .stdin(Stdio::null())
        .output()
        .expect("failed to run bssh-keygen")
}

fn algorithm(path: &Path) -> Algorithm {
    PrivateKey::read_openssh_file(path).unwrap().algorithm()
}

#[test]
fn default_type_writes_ecdsa_p384_to_id_ecdsa() {
    let home = tempfile::tempdir().unwrap();
    let output = keygen(home.path(), &["-y", "-q"]);
    assert!(output.status.success(), "{output:?}");

    let private = home.path().join(".ssh/id_ecdsa");
    let public = std::fs::read_to_string(home.path().join(".ssh/id_ecdsa.pub")).unwrap();
    assert!(public.starts_with("ecdsa-sha2-nistp384 "), "{public}");
    assert_eq!(
        algorithm(&private),
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384
        }
    );
    assert!(!home.path().join(".ssh/id_ed25519").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&private).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let mode = std::fs::metadata(home.path().join(".ssh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }
}

#[test]
fn explicit_ecdsa_type_and_bits_select_the_curve() {
    let home = tempfile::tempdir().unwrap();
    for (type_arg, bits, curve, prefix) in [
        ("ecdsa", "256", EcdsaCurve::NistP256, "ecdsa-sha2-nistp256 "),
        ("ECDSA", "384", EcdsaCurve::NistP384, "ecdsa-sha2-nistp384 "),
        ("ecdsa", "521", EcdsaCurve::NistP521, "ecdsa-sha2-nistp521 "),
    ] {
        let key = home.path().join(format!("k{bits}"));
        let key_arg = key.to_str().unwrap();
        let output = keygen(
            home.path(),
            &[
                "-t", type_arg, "-b", bits, "-f", key_arg, "-C", "me@host", "-y",
            ],
        );
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("SHA256:"), "{stdout}");

        assert_eq!(algorithm(&key), Algorithm::Ecdsa { curve });
        let public = std::fs::read_to_string(format!("{key_arg}.pub")).unwrap();
        assert!(public.starts_with(prefix), "{public}");
        assert!(public.ends_with(" me@host\n"), "{public}");
    }
}

#[test]
fn ecdsa_without_bits_defaults_to_p384() {
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("k");
    let output = keygen(
        home.path(),
        &["-t", "ecdsa", "-f", key.to_str().unwrap(), "-y", "-q"],
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        algorithm(&key),
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384
        }
    );
}

#[test]
fn invalid_ecdsa_bits_fail_before_any_file_or_prompt() {
    let home = tempfile::tempdir().unwrap();

    // A missing parent directory must not be created either.
    let key = home.path().join("sub/k");
    let output = keygen(
        home.path(),
        &[
            "-t",
            "ecdsa",
            "-b",
            "4096",
            "-f",
            key.to_str().unwrap(),
            "-y",
        ],
    );
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ECDSA key size must be 256, 384, or 521 bits. Got: 4096"),
        "{stderr}"
    );
    assert!(!home.path().join("sub").exists());

    // Default path: neither ~/.ssh nor a key appears.
    let output = keygen(home.path(), &["-b", "2048", "-y"]);
    assert!(!output.status.success(), "{output:?}");
    assert!(!home.path().join(".ssh").exists());

    // An existing file is neither prompted for nor touched.
    let existing = home.path().join("existing");
    std::fs::write(&existing, "keep").unwrap();
    let output = keygen(
        home.path(),
        &["-t", "ecdsa", "-b", "224", "-f", existing.to_str().unwrap()],
    );
    assert!(!output.status.success(), "{output:?}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("Overwrite"));
    assert_eq!(std::fs::read_to_string(&existing).unwrap(), "keep");
    assert!(!home.path().join("existing.pub").exists());
}

#[test]
fn ed25519_still_ignores_bits() {
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("k");
    let output = keygen(
        home.path(),
        &[
            "-t",
            "ed25519",
            "-b",
            "384",
            "-f",
            key.to_str().unwrap(),
            "-y",
            "-q",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(algorithm(&key), Algorithm::Ed25519);
}

#[test]
fn security_key_options_are_rejected_for_ecdsa() {
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("k");
    let output = keygen(
        home.path(),
        &[
            "-t",
            "ecdsa",
            "-O",
            "resident",
            "-f",
            key.to_str().unwrap(),
            "-y",
        ],
    );
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("-w and -O require"));
    assert!(!key.exists());
}

#[test]
fn ssh_keygen_reads_cli_generated_p384_key() {
    if Command::new("ssh-keygen").arg("-?").output().is_err() {
        println!("skipping: ssh-keygen not found on PATH");
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("k384");
    let output = keygen(home.path(), &["-f", key.to_str().unwrap(), "-y", "-q"]);
    assert!(output.status.success(), "{output:?}");
    let output = Command::new("ssh-keygen")
        .arg("-l")
        .arg("-f")
        .arg(home.path().join("k384.pub"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let line = String::from_utf8(output.stdout).unwrap();
    assert!(line.starts_with("384 SHA256:"), "{line}");
    assert!(line.trim_end().ends_with("(ECDSA)"), "{line}");
}
