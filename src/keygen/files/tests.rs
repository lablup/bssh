// Copyright 2026 Lablup Inc. and Jeongkyu Shin
// SPDX-License-Identifier: Apache-2.0

use super::noreplace::{self, Step};
use super::staged::stage_named;
use super::*;
use std::io;

/// Names in `dir` left by staging.
fn staged_names(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".bssh-keygen-"))
        .collect()
}

/// A `.pub` that cannot be replaced after the preflight check (here a
/// non-empty directory) must not leave a new private key behind.
#[test]
fn replacing_pair_leaves_no_private_key_when_public_publish_fails() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("id_ed25519");
    let pub_path = public_path(&path);
    let private_temp = stage(&path, b"private", false).unwrap();
    let public_temp = stage(&pub_path, b"public", true).unwrap();
    fs::create_dir(&pub_path).unwrap();
    fs::write(pub_path.join("occupied"), "x").unwrap();

    assert!(publish_pair(&private_temp, &public_temp, &path, &pub_path, true).is_err());
    assert!(!path.exists(), "orphaned private key left behind");
}

/// Success, refusal, and failure all leave no staged file behind, through
/// both the platform staging path and the named fallback.
#[test]
fn publishing_leaves_no_staged_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("id_ed25519");
    write_pair(&path, b"private", b"public", false).unwrap();
    assert!(write_pair(&path, b"other", b"other", false).is_err());
    write_private(&dir.path().join("host"), b"host", false).unwrap();
    for overwrite in [false, true] {
        let target = dir.path().join(format!("named-{overwrite}"));
        let staged = stage_named(&target, b"named", false).unwrap();
        publish(&staged, &target, overwrite).unwrap();
        drop(staged);
    }
    assert_eq!(staged_names(dir.path()), Vec::<String>::new());
    assert_eq!(fs::read(&path).unwrap(), b"private");
}

/// A destination created after the preflight check is refused in
/// no-overwrite mode and left unchanged.
#[test]
fn new_pair_refuses_destination_created_after_preflight() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("id_ed25519");
    let pub_path = public_path(&path);
    check_output(&path, false).unwrap();
    let private_temp = stage(&path, b"private", false).unwrap();
    let public_temp = stage(&pub_path, b"public", true).unwrap();
    fs::write(&path, "planted").unwrap();

    assert!(publish_pair(&private_temp, &public_temp, &path, &pub_path, false).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "planted");
    assert!(!pub_path.exists());
}

fn unsupported(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

fn exists(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::AlreadyExists))
}

fn unreachable_step(_: &Path, _: &Path) -> io::Result<()> {
    panic!("step after a definitive failure must not run");
}

/// When the atomic rename and hard links are unsupported, the move falls
/// back to the checked rename, which still refuses an existing destination.
#[test]
fn no_replace_falls_back_when_earlier_steps_are_unsupported() {
    let dir = tempfile::tempdir().unwrap();
    let (from, to) = (dir.path().join("from"), dir.path().join("to"));
    let steps: [Step; 3] = [unsupported, unsupported, noreplace::checked_rename];

    fs::write(&from, "new").unwrap();
    fs::write(&to, "old").unwrap();
    let error = noreplace::rename_with(&steps, &from, &to).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read_to_string(&to).unwrap(), "old");

    fs::remove_file(&to).unwrap();
    noreplace::rename_with(&steps, &from, &to).unwrap();
    assert_eq!(fs::read_to_string(&to).unwrap(), "new");
    assert!(!from.exists());
}

/// A failure that is not "unsupported" ends the chain, and an all-unsupported
/// chain reports the last error.
#[test]
fn no_replace_stops_at_definitive_failure() {
    let dir = tempfile::tempdir().unwrap();
    let (from, to) = (dir.path().join("from"), dir.path().join("to"));
    let error = noreplace::rename_with(&[exists, unreachable_step], &from, &to).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    let error = noreplace::rename_with(&[unsupported, unsupported], &from, &to).unwrap_err();
    assert!(noreplace::is_unsupported(&error));
}

#[test]
#[cfg(unix)]
fn unsupported_errors_are_classified() {
    for code in [libc::EPERM, libc::ENOTSUP, libc::EINVAL, libc::ENOSYS] {
        assert!(noreplace::is_unsupported(&io::Error::from_raw_os_error(
            code
        )));
    }
    for code in [libc::EEXIST, libc::EXDEV, libc::EACCES, libc::ENOENT] {
        assert!(!noreplace::is_unsupported(&io::Error::from_raw_os_error(
            code
        )));
    }
}

/// Every step, and the chain, refuses to replace an existing destination.
#[test]
fn no_replace_steps_never_replace_existing_destination() {
    let dir = tempfile::tempdir().unwrap();
    let (from, to) = (dir.path().join("from"), dir.path().join("to"));
    fs::write(&from, "new").unwrap();
    fs::write(&to, "old").unwrap();
    for step in noreplace::STEPS {
        assert!(step(&from, &to).is_err());
        assert_eq!(fs::read_to_string(&to).unwrap(), "old");
    }
    assert!(noreplace::rename(&from, &to).is_err());
    assert_eq!(fs::read_to_string(&to).unwrap(), "old");
    assert_eq!(fs::read_to_string(&from).unwrap(), "new");
}

/// SIGTERM between staging and publishing removes the staged private key.
///
/// The test re-runs itself as a child process that stages a named file and
/// waits; the parent then sends SIGTERM and inspects the directory.
#[test]
#[cfg(unix)]
fn sigterm_between_stage_and_publish_removes_staged_key() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const CHILD: &str = "BSSH_KEYGEN_STAGED_CLEANUP_CHILD";
    if let Some(dir) = std::env::var_os(CHILD) {
        let dir = PathBuf::from(dir);
        install_interrupt_cleanup().unwrap();
        let _staged = stage_named(&dir.join("id_ed25519"), b"secret", false).unwrap();
        fs::write(dir.join("ready"), "").unwrap();
        std::thread::sleep(Duration::from_secs(30));
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    /// Kills and reaps the child on drop, so no failure path leaves it running.
    struct KillOnDrop(std::process::Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "keygen::files::tests::sigterm_between_stage_and_publish_removes_staged_key",
            "--test-threads=1",
        ])
        .env(CHILD, dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(KillOnDrop)
        .unwrap();
    let child = &mut child.0;
    let deadline = Instant::now() + Duration::from_secs(20);
    while !dir.path().join("ready").exists() {
        if child.try_wait().unwrap().is_some() || Instant::now() > deadline {
            let _ = child.kill();
            panic!("child did not reach the staged state");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        staged_names(dir.path()).len(),
        1,
        "precondition: file staged"
    );

    let pid = nix::unistd::Pid::from_raw(child.id() as i32);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("child did not exit after SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.signal(), Some(libc::SIGTERM));
    assert_eq!(staged_names(dir.path()), Vec::<String>::new());
}
