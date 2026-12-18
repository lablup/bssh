// Copyright 2026 Lablup Inc. and Jeongkyu Shin
// SPDX-License-Identifier: Apache-2.0

//! Key file safety and RSA key size through the real `bssh-keygen` and
//! `bssh-server gen-host-key` binaries. Every run uses a temporary HOME and
//! an explicit output path, so the real `~/.ssh` is never touched.

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use russh::keys::PrivateKey;

fn run(binary: &str, home: &Path, args: &[&str]) -> Output {
    Command::new(binary)
        .args(args)
        .env("HOME", home)
        .stdin(Stdio::null())
        .output()
        .expect("failed to run binary")
}

fn keygen(home: &Path, args: &[&str]) -> Output {
    run(env!("CARGO_BIN_EXE_bssh-keygen"), home, args)
}

fn server(home: &Path, args: &[&str]) -> Output {
    run(env!("CARGO_BIN_EXE_bssh-server"), home, args)
}

fn path_arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn rsa_modulus_bits(path: &Path) -> u32 {
    let key = PrivateKey::read_openssh_file(path).unwrap();
    key.public_key().key_data().rsa().unwrap().key_size()
}

/// `ssh-keygen -l` reports the size first; skipped when it is not installed.
fn assert_ssh_keygen_reports_bits(public: &Path, bits: u32) {
    let Ok(output) = Command::new("ssh-keygen")
        .arg("-l")
        .arg("-f")
        .arg(public)
        .output()
    else {
        println!("skipping ssh-keygen check: not found on PATH");
        return;
    };
    assert!(output.status.success(), "{output:?}");
    let line = String::from_utf8(output.stdout).unwrap();
    assert!(line.starts_with(&format!("{bits} SHA256:")), "{line}");
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
fn world_readable_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, "old key").unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

#[test]
#[cfg(unix)]
fn keygen_replaces_world_readable_key_with_owner_only_file() {
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("id_ed25519");
    world_readable_file(&key);

    let output = keygen(
        home.path(),
        &["-t", "ed25519", "-f", path_arg(&key), "-y", "-q"],
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(mode(&key), 0o600);
    assert!(
        fs::read_to_string(&key)
            .unwrap()
            .contains("BEGIN OPENSSH PRIVATE KEY")
    );
}

#[test]
#[cfg(unix)]
fn gen_host_key_replaces_world_readable_key_with_owner_only_file() {
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("ssh_host_ed25519_key");
    world_readable_file(&key);

    for flag in ["-y", "--force"] {
        world_readable_file(&key);
        let output = server(home.path(), &["gen-host-key", "-o", path_arg(&key), flag]);
        assert!(output.status.success(), "{flag}: {output:?}");
        assert_eq!(mode(&key), 0o600);
        assert!(PrivateKey::read_openssh_file(&key).is_ok());
    }
}

#[test]
#[cfg(unix)]
fn gen_host_key_refuses_existing_key_without_yes() {
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("ssh_host_ed25519_key");
    world_readable_file(&key);

    let output = server(home.path(), &["gen-host-key", "-o", path_arg(&key)]);
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(path_arg(&key)), "{stderr}");
    assert!(stderr.contains("-y"), "{stderr}");
    assert_eq!(fs::read_to_string(&key).unwrap(), "old key");
    assert_eq!(mode(&key), 0o644);
}

#[test]
#[cfg(unix)]
fn gen_host_key_creates_missing_key_without_flag() {
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("ssh_host_ed25519_key");

    let output = server(home.path(), &["gen-host-key", "-o", path_arg(&key)]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(mode(&key), 0o600);
    assert!(PrivateKey::read_openssh_file(&key).is_ok());
}

#[test]
#[cfg(unix)]
fn gen_host_key_refuses_dangling_symlink_even_with_yes() {
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("ssh_host_ed25519_key");
    let target = home.path().join("elsewhere");
    std::os::unix::fs::symlink(&target, &key).unwrap();

    for extra in [&["-y"][..], &[][..]] {
        let mut args = vec!["gen-host-key", "-o", path_arg(&key)];
        args.extend_from_slice(extra);
        let output = server(home.path(), &args);
        assert!(!output.status.success(), "{output:?}");
        assert!(!target.exists(), "key written through the link");
    }
}

#[test]
#[cfg(unix)]
fn keygen_refuses_dangling_symlink_at_output() {
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("id_ed25519");
    let target = home.path().join("elsewhere");
    std::os::unix::fs::symlink(&target, &key).unwrap();

    for extra in [&["-y"][..], &[][..]] {
        let mut args = vec!["-t", "ed25519", "-f", path_arg(&key), "-q"];
        args.extend_from_slice(extra);
        let output = keygen(home.path(), &args);
        assert!(!output.status.success(), "{output:?}");
        assert!(!target.exists(), "key written through the link");
    }
}

#[test]
#[cfg(unix)]
fn keygen_refuses_symlink_to_existing_file_even_with_yes() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("target");
    fs::write(&target, "keep").unwrap();

    for link_name in ["id_ed25519", "id_ed25519.pub"] {
        let key = home.path().join("id_ed25519");
        let link = home.path().join(link_name);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        for extra in [&["-y"][..], &[][..]] {
            let mut args = vec!["-t", "ed25519", "-f", path_arg(&key), "-q"];
            args.extend_from_slice(extra);
            let output = keygen(home.path(), &args);
            assert!(!output.status.success(), "{link_name}: {output:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("non-regular"), "{stderr}");
            assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        }
        fs::remove_file(&link).unwrap();
        assert!(!key.exists(), "{link_name}: private key written");
    }
}

#[test]
fn keygen_leaves_no_private_key_when_public_half_cannot_be_written() {
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("id_ed25519");
    fs::create_dir(home.path().join("id_ed25519.pub")).unwrap();

    let output = keygen(
        home.path(),
        &["-t", "ed25519", "-f", path_arg(&key), "-y", "-q"],
    );
    assert!(!output.status.success(), "{output:?}");
    assert!(!key.exists(), "orphaned private key left behind");
}

#[test]
#[cfg(unix)]
fn keygen_creates_missing_parent_directories_owner_only() {
    let home = tempfile::tempdir().unwrap();
    let outer = home.path().join("keys");
    let key = outer.join("nested").join("id_ed25519");

    let output = keygen(home.path(), &["-t", "ed25519", "-f", path_arg(&key), "-q"]);
    assert!(output.status.success(), "{output:?}");
    assert!(key.exists());
    assert_eq!(mode(&outer), 0o700);
    assert_eq!(mode(&outer.join("nested")), 0o700);
}

#[test]
fn keygen_rsa_bits_set_the_modulus_size() {
    let home = tempfile::tempdir().unwrap();
    for bits in [2048, 3072] {
        let key = home.path().join(format!("id_rsa_{bits}"));
        let bits_arg = bits.to_string();
        let output = keygen(
            home.path(),
            &["-t", "rsa", "-b", &bits_arg, "-f", path_arg(&key), "-q"],
        );
        assert!(output.status.success(), "{output:?}");
        assert_eq!(rsa_modulus_bits(&key), bits);
        assert_ssh_keygen_reports_bits(&home.path().join(format!("id_rsa_{bits}.pub")), bits);
    }
}

#[test]
fn keygen_rsa_defaults_to_4096_bits() {
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("id_rsa");
    let output = keygen(home.path(), &["-t", "rsa", "-f", path_arg(&key), "-q"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(rsa_modulus_bits(&key), 4096);
}

#[test]
fn gen_host_key_rsa_bits_set_the_modulus_size() {
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("ssh_host_rsa_key");
    let output = server(
        home.path(),
        &[
            "gen-host-key",
            "-t",
            "rsa",
            "--bits",
            "3072",
            "-o",
            path_arg(&key),
        ],
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(rsa_modulus_bits(&key), 3072);
}
