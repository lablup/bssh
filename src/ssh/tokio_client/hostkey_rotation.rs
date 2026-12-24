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

//! Verified OpenSSH host-key rotation and atomic known_hosts updates.
//!
//! A line whose key stays valid is not touched. Lines with obsolete keys are
//! removed, and lines with new keys are added at the end of the first file.

#[cfg(unix)]
use std::fs::File;
use std::{
    collections::HashSet,
    fs::OpenOptions,
    io::{self, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use russh::keys::PublicKey;

use super::host_verification::{
    KNOWN_HOSTS_LOCK, SHORT_LOCK_LIMIT, lock_known_hosts_file, warn_not_stored,
};
use super::known_hosts_file::{
    HostName, KeyUpdate, Stamp, hash_host_name, plan_key_update, replace_content,
};

pub(crate) const MAX_ANNOUNCED_KEYS: usize = 64;

/// Reject announcements that are too large to prove or that repeat a key.
pub(crate) fn validate_announced_keys(keys: &[PublicKey]) -> Result<(), String> {
    if keys.len() > MAX_ANNOUNCED_KEYS {
        return Err(format!(
            "server announced {} host keys, exceeding the {MAX_ANNOUNCED_KEYS}-key limit",
            keys.len()
        ));
    }
    let mut seen = HashSet::new();
    for key in keys {
        // The proof is for all keys, so it would fail without a hint at this one.
        if let Some(bits) = super::rsa_size::bits_above_maximum(key.key_data()) {
            return Err(format!(
                "bssh cannot verify an RSA key of {bits} bits, so known_hosts is not updated"
            ));
        }
        let key_blob = key
            .to_bytes()
            .map_err(|error| format!("could not encode announced key: {error}"))?;
        if !seen.insert(key_blob) {
            return Err("server announced a duplicate host key".to_string());
        }
    }
    Ok(())
}

/// Rewrite known_hosts only when russh verified the server's
/// `hostkeys-prove-00@openssh.com` reply for every announced key.
pub(crate) async fn apply_hostkeys_proof(
    known_hosts_paths: &[String],
    identities: &[(&str, u16)],
    current_key: &PublicKey,
    announced_keys: &[PublicKey],
    proof: Result<(), russh::Error>,
    hash_known_hosts: bool,
) -> Result<(), String> {
    match proof {
        Ok(()) => {}
        Err(russh::Error::RequestDenied) => {
            return Err("server refused to prove the announced host keys".to_string());
        }
        Err(russh::Error::WrongServerSig) => {
            return Err("host-key proof signature did not verify".to_string());
        }
        Err(error) => return Err(format!("host-key proof failed: {error}")),
    }
    rotate_proven_host_keys(
        known_hosts_paths,
        identities,
        current_key,
        announced_keys,
        hash_known_hosts,
    )
    .await
}

pub(crate) async fn rotate_proven_host_keys(
    known_hosts_paths: &[String],
    identities: &[(&str, u16)],
    current_key: &PublicKey,
    proven_keys: &[PublicKey],
    hash_known_hosts: bool,
) -> Result<(), String> {
    if known_hosts_paths.is_empty() {
        return Err("no writable user known_hosts file is configured".to_string());
    }
    if identities.is_empty() {
        return Err("no known-host identity is available for rotation".to_string());
    }

    let identities = identities
        .iter()
        .map(|(hostname, port)| HostName::new(hostname, Some(*port)))
        .collect::<Vec<_>>();
    let mut desired = Vec::with_capacity(proven_keys.len() + 1);
    desired.push(current_key.clone());
    for key in proven_keys {
        if !desired.iter().any(|existing| existing == key) {
            desired.push(key.clone());
        }
    }

    let mut unique_paths = Vec::new();
    for path in known_hosts_paths {
        if !unique_paths.contains(path) {
            unique_paths.push(path.clone());
        }
    }
    let mut lock_paths = unique_paths.clone();
    lock_paths.sort();

    let start = Instant::now();
    let _process_guard = KNOWN_HOSTS_LOCK.lock().await;
    let mut file_guards = Vec::with_capacity(lock_paths.len());
    for path in &lock_paths {
        match lock_known_hosts_file(path, start, SHORT_LOCK_LIMIT).await {
            Ok(lock) => file_guards.push(lock),
            Err(problem) => {
                // The same for every host.
                warn_not_stored(path, &problem);
                return Ok(());
            }
        }
    }

    let updates = plan_key_update(&unique_paths, &identities, &desired, |names, key| {
        host_key_lines(names, key, hash_known_hosts)
    })?;
    if let Err(problem) = commit_rewrites(updates) {
        warn_not_stored(&unique_paths[0], &problem);
    }
    Ok(())
}

/// The lines that store a key: one for all names, or one for each hashed name.
pub(super) fn host_key_lines(
    names: &[&HostName],
    key: &PublicKey,
    hash_known_hosts: bool,
) -> Result<String, String> {
    let key = PublicKey::new(key.key_data().clone(), "")
        .to_openssh()
        .map_err(|error| format!("could not format host key: {error}"))?;
    let names = names.iter().map(|name| name.as_str());
    let fields = if hash_known_hosts {
        names.map(hash_host_name).collect::<Result<Vec<_>, _>>()?
    } else {
        vec![names.collect::<Vec<_>>().join(",")]
    };
    let lines = fields
        .iter()
        .map(|field| format!("{field} {}\n", key.trim_end()));
    Ok(lines.collect())
}

fn commit_rewrites(plans: Vec<KeyUpdate>) -> Result<(), String> {
    let mut committed = Vec::<KeyUpdate>::new();
    for plan in plans {
        if plan.original.as_deref().unwrap_or_default() == plan.rewritten.as_slice() {
            continue;
        }
        let original = plan.original.as_deref();
        if let Err(error) = replace_content(&plan.path, original, plan.rewritten.clone()) {
            let rollback_errors = rollback_rewrites(&committed);
            return if rollback_errors.is_empty() {
                Err(error)
            } else {
                Err(format!(
                    "{error}; rollback also failed: {}",
                    rollback_errors.join("; ")
                ))
            };
        }
        committed.push(plan);
    }
    Ok(())
}

fn rollback_rewrites(committed: &[KeyUpdate]) -> Vec<String> {
    let mut errors = Vec::new();
    for plan in committed.iter().rev() {
        let result = if let Some(original) = &plan.original {
            replace_content(&plan.path, Some(&plan.rewritten), original.clone())
        } else {
            match std::fs::remove_file(&plan.path) {
                Ok(()) => {
                    #[cfg(unix)]
                    if let Err(error) = sync_parent_directory(Path::new(&plan.path)) {
                        errors.push(error);
                    }
                    Ok(())
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(format!("could not remove {}: {error}", plan.path)),
            }
        };
        if let Err(error) = result {
            errors.push(error);
        }
    }
    errors
}

fn create_private_parent(parent: &Path) -> Result<(), std::io::Error> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(parent)
}

/// Replace a file, and return the state of the new one before it got its name.
/// `None` if `may_replace`, which is asked last, does not allow it.
pub(super) fn atomic_replace(
    path: &Path,
    contents: &[u8],
    may_replace: impl FnOnce() -> bool,
) -> Result<Option<Stamp>, String> {
    // A file that the user has write-protected stays as it is.
    let mut options = OpenOptions::new();
    options.append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    match options.open(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(format!("cannot write {}: {error}", path.display()));
        }
        _ => {}
    }
    let parent = directory_of(path);
    create_private_parent(&parent)
        .map_err(|error| format!("could not create {}: {error}", parent.display()))?;
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "known_hosts filename is not valid UTF-8".to_string())?;
    let mut random = [0_u8; 8];
    rand::fill(&mut random);
    let temporary = parent.join(format!(
        ".{filename}.bssh.{}.{:016x}.tmp",
        std::process::id(),
        u64::from_ne_bytes(random)
    ));

    let result = write_temporary(&temporary, path, contents, may_replace);
    if !matches!(result, Ok(Some(_))) {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn write_temporary(
    temporary: &Path,
    destination: &Path,
    contents: &[u8],
    may_replace: impl FnOnce() -> bool,
) -> Result<Option<Stamp>, String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(temporary)
        .map_err(|error| format!("could not create {}: {error}", temporary.display()))?;
    file.write_all(contents)
        .map_err(|error| format!("could not write {}: {error}", temporary.display()))?;
    // Existing known_hosts permissions belong to the user. New files start
    // private, and an atomic replacement inherits the existing file's mode.
    match std::fs::metadata(destination) {
        Ok(metadata) => {
            #[cfg(unix)]
            keep_owner(&file, &metadata);
            file.set_permissions(metadata.permissions())
                .map_err(|error| {
                    format!(
                        "could not preserve {} permissions: {error}",
                        destination.display()
                    )
                })?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "could not inspect {}: {error}",
                destination.display()
            ));
        }
    }
    file.sync_all()
        .map_err(|error| format!("could not sync {}: {error}", temporary.display()))?;
    let stamp = file
        .metadata()
        .map(|metadata| Stamp::new(&metadata))
        .map_err(|error| format!("could not inspect {}: {error}", temporary.display()))?;
    drop(file);

    if !may_replace() {
        return Ok(None);
    }
    replace_file(temporary, destination)?;
    #[cfg(unix)]
    sync_parent_directory(destination)?;
    Ok(Some(stamp))
}

/// Give the new file the owner and the group of the old one. Only root can give
/// a file to another user, so that `sudo bssh` leaves the file of a user to them.
#[cfg(unix)]
fn keep_owner(file: &File, old: &std::fs::Metadata) {
    use std::os::unix::fs::{MetadataExt as _, fchown};
    let Ok(new) = file.metadata() else {
        return;
    };
    for (uid, gid) in [
        (None, (new.gid() != old.gid()).then(|| old.gid())),
        ((new.uid() != old.uid()).then(|| old.uid()), None),
    ] {
        if (uid.is_some() || gid.is_some())
            && let Err(error) = fchown(file, uid, gid)
        {
            tracing::debug!("cannot keep the owner of known_hosts: {error}");
        }
    }
}

#[cfg(not(windows))]
fn replace_file(temporary: &Path, destination: &Path) -> Result<(), String> {
    std::fs::rename(temporary, destination).map_err(|error| {
        format!(
            "could not atomically replace {} with {}: {error}",
            destination.display(),
            temporary.display()
        )
    })
}

#[cfg(windows)]
fn replace_file(temporary: &Path, destination: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    let source = temporary
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let target = destination
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    // SAFETY: both pointers refer to NUL-terminated UTF-16 buffers that remain alive for the call.
    let moved = unsafe {
        MoveFileExW(
            source.as_ptr(),
            target.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        Err(format!(
            "could not atomically replace {}: {}",
            destination.display(),
            io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}

/// The directory with a file. A path can be only a name.
pub(super) fn directory_of(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_owned(),
        _ => PathBuf::from("."),
    }
}

#[cfg(unix)]
fn sync_parent_directory(destination: &Path) -> Result<(), String> {
    let parent = directory_of(destination);
    File::open(&parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("could not sync {}: {error}", parent.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey};
    use tempfile::tempdir;

    /// The keys that a file has for a host at port 22, with their lines.
    fn stored_keys(hostname: &str, path: &std::path::Path) -> Vec<(usize, PublicKey)> {
        use super::super::known_hosts_file::{Purpose, Unreadable, look_up};

        let host = HostName::new(hostname, None);
        let files = [path.to_string_lossy().into_owned()];
        let lookup = look_up(&host, &files, None, Purpose::Key, Unreadable::IsError).unwrap();
        lookup
            .keys()
            .iter()
            .filter_map(|line| Some((line.line, line.key.clone().ok()?)))
            .collect()
    }

    fn private_key() -> PrivateKey {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
    }

    #[test]
    fn announcement_validation_rejects_duplicates_and_oversized_sets() {
        let first = private_key().public_key().clone();
        let second = private_key().public_key().clone();
        assert!(validate_announced_keys(&[first.clone(), second]).is_ok());
        assert!(validate_announced_keys(&[first.clone(), first]).is_err());

        let oversized = (0..=MAX_ANNOUNCED_KEYS)
            .map(|_| private_key().public_key().clone())
            .collect::<Vec<_>>();
        assert!(validate_announced_keys(&oversized).is_err());
    }

    #[test]
    fn an_announced_key_that_cannot_be_verified_is_named() {
        use super::super::rsa_size::tests::rsa_key;

        let announce =
            |bits| validate_announced_keys(&[private_key().public_key().clone(), rsa_key(bits)]);
        assert_eq!(announce(8192), Ok(()));
        assert_eq!(
            announce(8193).unwrap_err(),
            "bssh cannot verify an RSA key of 8193 bits, so known_hosts is not updated"
        );
    }

    #[tokio::test]
    async fn proven_rotation_adds_removes_hashes_and_relooks_up() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        let current = private_key().public_key().clone();
        let old = private_key().public_key().clone();
        let new = private_key().public_key().clone();
        std::fs::write(
            &path,
            format!(
                "node.example {}\nnode.example {}\nother.example {}\n",
                current.to_openssh().unwrap(),
                old.to_openssh().unwrap(),
                private_key().public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();

        rotate_proven_host_keys(
            &[path.to_string_lossy().into_owned()],
            &[("node.example", 22)],
            &current,
            std::slice::from_ref(&new),
            true,
        )
        .await
        .unwrap();

        let contents = std::fs::read_to_string(&path).unwrap();
        // The line whose key stays valid is kept as it is.
        assert_eq!(contents.matches("node.example ").count(), 1);
        assert!(contents.contains("other.example "));
        assert_eq!(contents.matches("|1|").count(), 1);
        let found = stored_keys("node.example", &path);
        assert!(found.iter().any(|(_, key)| key == &current));
        assert!(found.iter().any(|(_, key)| key == &new));
        assert!(!found.iter().any(|(_, key)| key == &old));
    }

    #[tokio::test]
    async fn multi_file_rotation_updates_host_and_address_without_stale_keys() {
        let directory = tempdir().unwrap();
        let first = directory.path().join("known_hosts");
        let second = directory.path().join("known_hosts.extra");
        let current = private_key().public_key().clone();
        let old = private_key().public_key().clone();
        let new = private_key().public_key().clone();
        let old_line = format!("node.example,192.0.2.10 {}\n", old.to_openssh().unwrap());
        std::fs::write(
            &first,
            format!(
                "node.example,192.0.2.10 {}\n{old_line}",
                current.to_openssh().unwrap()
            ),
        )
        .unwrap();
        std::fs::write(&second, &old_line).unwrap();

        rotate_proven_host_keys(
            &[
                first.to_string_lossy().into_owned(),
                second.to_string_lossy().into_owned(),
            ],
            &[("node.example", 22), ("192.0.2.10", 22)],
            &current,
            std::slice::from_ref(&new),
            false,
        )
        .await
        .unwrap();

        let first_contents = std::fs::read_to_string(&first).unwrap();
        let second_contents = std::fs::read_to_string(&second).unwrap();
        assert_eq!(first_contents.lines().count(), 2);
        assert!(
            first_contents
                .lines()
                .all(|line| line.starts_with("node.example,192.0.2.10 "))
        );
        assert!(!first_contents.contains(&old.to_openssh().unwrap()));
        assert!(second_contents.is_empty());
        for identity in ["node.example", "192.0.2.10"] {
            let found = stored_keys(identity, &first);
            assert!(found.iter().any(|(_, key)| key == &current));
            assert!(found.iter().any(|(_, key)| key == &new));
        }
    }

    #[tokio::test]
    async fn complex_or_shared_entries_skip_the_entire_update() {
        let directory = tempdir().unwrap();
        let first = directory.path().join("known_hosts");
        let second = directory.path().join("known_hosts.extra");
        let current = private_key().public_key().clone();
        let old = private_key().public_key().clone();
        let new = private_key().public_key().clone();
        let first_original = format!(
            "*.example {}\nnode.example {}\n",
            old.to_openssh().unwrap(),
            current.to_openssh().unwrap()
        );
        let second_original = format!("other.example {}\n", old.to_openssh().unwrap());
        std::fs::write(&first, &first_original).unwrap();
        std::fs::write(&second, &second_original).unwrap();

        assert!(
            rotate_proven_host_keys(
                &[
                    first.to_string_lossy().into_owned(),
                    second.to_string_lossy().into_owned(),
                ],
                &[("node.example", 22)],
                &current,
                std::slice::from_ref(&new),
                false,
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read_to_string(first).unwrap(), first_original);
        assert_eq!(std::fs::read_to_string(second).unwrap(), second_original);
    }

    #[cfg(unix)]
    #[test]
    fn a_replaced_file_keeps_its_mode_and_group() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, chown};

        let directory = tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        std::fs::write(&path, "old\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let mut groups = vec![0; 256];
        // SAFETY: the buffer has room for as many groups as the call is told.
        let count = unsafe { libc::getgroups(groups.len() as _, groups.as_mut_ptr()) };
        groups.truncate(count.max(0) as usize);
        let own = std::fs::metadata(&path).unwrap().gid();
        // The user may be in no other group.
        let other = (groups.into_iter())
            .find(|group| *group != own && chown(&path, None, Some(*group)).is_ok());

        atomic_replace(&path, b"new\n", || true).unwrap();

        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new\n");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o640);
        assert_eq!(metadata.gid(), other.unwrap_or(own));
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_written_is_not_replaced() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        std::fs::write(&path, "old\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        if OpenOptions::new().append(true).open(&path).is_ok() {
            return; // root
        }
        let error = atomic_replace(&path, b"new\n", || true).unwrap_err();
        assert!(error.starts_with("cannot write"), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), b"old\n");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_name_without_a_directory_is_in_the_current_one() {
        for (path, directory) in [("name", "."), ("a/name", "a"), ("/name", "/")] {
            assert_eq!(directory_of(Path::new(path)), Path::new(directory));
        }
    }

    #[tokio::test]
    async fn marker_entry_aborts_the_entire_update() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        let current = private_key().public_key().clone();
        let next = private_key().public_key().clone();
        let original = format!(
            "@revoked node.example {}\nnode.example {}\n",
            current.to_openssh().unwrap(),
            current.to_openssh().unwrap()
        );
        std::fs::write(&path, &original).unwrap();

        assert!(
            rotate_proven_host_keys(
                &[path.to_string_lossy().into_owned()],
                &[("node.example", 22)],
                &current,
                std::slice::from_ref(&next),
                false,
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read_to_string(path).unwrap(), original);
    }

    #[tokio::test]
    async fn obsolete_key_shared_by_another_identity_aborts_the_entire_update() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        let current = private_key().public_key().clone();
        let obsolete = private_key().public_key().clone();
        let next = private_key().public_key().clone();
        let original = format!(
            "node.example {}\nnode.example {}\nother.example {}\n",
            current.to_openssh().unwrap(),
            obsolete.to_openssh().unwrap(),
            obsolete.to_openssh().unwrap()
        );
        std::fs::write(&path, &original).unwrap();

        assert!(
            rotate_proven_host_keys(
                &[path.to_string_lossy().into_owned()],
                &[("node.example", 22)],
                &current,
                std::slice::from_ref(&next),
                false,
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read_to_string(path).unwrap(), original);
    }

    #[tokio::test]
    async fn malicious_unproven_announcement_leaves_every_file_unchanged() {
        let directory = tempdir().unwrap();
        let first = directory.path().join("known_hosts");
        let second = directory.path().join("known_hosts.extra");
        let current = private_key();
        let announced = private_key();
        let original = format!(
            "node.example {}\n",
            current.public_key().to_openssh().unwrap()
        );
        std::fs::write(&first, &original).unwrap();
        std::fs::write(&second, &original).unwrap();
        let paths = [
            first.to_string_lossy().into_owned(),
            second.to_string_lossy().into_owned(),
        ];

        for proof in [
            Err(russh::Error::WrongServerSig),
            Err(russh::Error::RequestDenied),
            Err(russh::Error::Disconnect),
        ] {
            assert!(
                apply_hostkeys_proof(
                    &paths,
                    &[("node.example", 22)],
                    current.public_key(),
                    std::slice::from_ref(announced.public_key()),
                    proof,
                    false,
                )
                .await
                .is_err()
            );
        }
        assert_eq!(std::fs::read_to_string(first).unwrap(), original);
        assert_eq!(std::fs::read_to_string(second).unwrap(), original);
    }

    #[tokio::test]
    async fn verified_proof_rotates_the_announced_keys() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        let current = private_key().public_key().clone();
        let announced = private_key().public_key().clone();
        std::fs::write(
            &path,
            format!("node.example {}\n", current.to_openssh().unwrap()),
        )
        .unwrap();

        apply_hostkeys_proof(
            &[path.to_string_lossy().into_owned()],
            &[("node.example", 22)],
            &current,
            std::slice::from_ref(&announced),
            Ok(()),
            false,
        )
        .await
        .unwrap();

        let found = stored_keys("node.example", &path);
        assert!(found.iter().any(|(_, key)| key == &current));
        assert!(found.iter().any(|(_, key)| key == &announced));
    }

    #[tokio::test]
    async fn concurrent_rotations_leave_one_complete_parseable_file() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        let current = private_key().public_key().clone();
        let next = private_key().public_key().clone();
        std::fs::write(
            &path,
            format!("node.example {}\n", current.to_openssh().unwrap()),
        )
        .unwrap();
        let paths = vec![path.to_string_lossy().into_owned()];

        let first = rotate_proven_host_keys(
            &paths,
            &[("node.example", 22)],
            &current,
            std::slice::from_ref(&next),
            false,
        );
        let second = rotate_proven_host_keys(
            &paths,
            &[("node.example", 22)],
            &current,
            std::slice::from_ref(&next),
            false,
        );
        let (first, second) = tokio::join!(first, second);
        first.unwrap();
        second.unwrap();

        let found = stored_keys("node.example", &path);
        assert_eq!(found.len(), 2);
        assert!(found.iter().any(|(_, key)| key == &current));
        assert!(found.iter().any(|(_, key)| key == &next));
    }
    #[tokio::test]
    async fn hashed_host_and_address_are_written_as_separate_openssh_rows() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        let current = private_key().public_key().clone();
        let next = private_key().public_key().clone();
        std::fs::write(
            &path,
            format!(
                "node.example,192.0.2.10 {}\n",
                current.to_openssh().unwrap()
            ),
        )
        .unwrap();

        rotate_proven_host_keys(
            &[path.to_string_lossy().into_owned()],
            &[("node.example", 22), ("192.0.2.10", 22)],
            &current,
            std::slice::from_ref(&next),
            true,
        )
        .await
        .unwrap();

        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents.lines().count(), 3);
        assert!(contents.starts_with("node.example,192.0.2.10 "));
        assert!(contents.lines().skip(1).all(|line| line.starts_with("|1|")
            && !line.split_whitespace().next().unwrap().contains(',')));
        for identity in ["node.example", "192.0.2.10"] {
            let found = stored_keys(identity, &path);
            assert!(found.iter().any(|(_, key)| key == &current));
            assert!(found.iter().any(|(_, key)| key == &next));
        }
    }

    #[tokio::test]
    async fn malformed_matching_entry_aborts_but_unrelated_malformed_entry_is_preserved() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("known_hosts");
        let current = private_key().public_key().clone();
        let next = private_key().public_key().clone();
        let malformed = "node.example ssh-ed25519 not-base64\n";
        std::fs::write(&path, malformed).unwrap();

        assert!(
            rotate_proven_host_keys(
                &[path.to_string_lossy().into_owned()],
                &[("node.example", 22)],
                &current,
                std::slice::from_ref(&next),
                false,
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), malformed);

        let unrelated = format!(
            "other.example ssh-ed25519 not-base64\nnode.example {}\n",
            current.to_openssh().unwrap()
        );
        std::fs::write(&path, &unrelated).unwrap();
        rotate_proven_host_keys(
            &[path.to_string_lossy().into_owned()],
            &[("node.example", 22)],
            &current,
            std::slice::from_ref(&next),
            false,
        )
        .await
        .unwrap();
        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(contents.starts_with("other.example ssh-ed25519 not-base64\n"));
    }
}
