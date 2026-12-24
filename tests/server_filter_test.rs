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

//! The filter for file transfers, with the program `bssh-server`, the OpenSSH
//! clients, bssh, and single SFTP requests.

#![cfg(unix)]

use std::fmt::Debug;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;
use std::process::{Command, Stdio};

use russh_sftp::client::RawSftpSession;
use russh_sftp::client::error::Error;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use serde_json::{Value, json};

#[allow(dead_code)]
#[path = "common/bssh_server.rs"]
mod bssh_server;
// Not files of their own in `tests`, because each of them is another large program.
#[path = "server_filter/like_openssh.rs"]
mod like_openssh;
#[path = "server_filter/robustness.rs"]
mod robustness;
#[path = "common/unused_port.rs"]
mod unused_port;
use bssh_server::{Client, Files, Running, Server, USER, connect, has_openssh, run};

fn filter(rules: Value) -> Value {
    json!({ "filter": { "enabled": true, "rules": rules } })
}

/// The files below `home/data`.
fn write(files: &Files, name: &str, content: &str) {
    files.write(&format!("home/data/{name}"), content);
}

fn directory(files: &Files, name: &str) {
    std::fs::create_dir_all(files.path("home/data").join(name)).unwrap();
}

fn content(files: &Files, name: &str) -> Option<String> {
    std::fs::read_to_string(files.path("home/data").join(name)).ok()
}

fn exists(files: &Files, name: &str) -> bool {
    files
        .path("home/data")
        .join(name)
        .symlink_metadata()
        .is_ok()
}

fn mode(files: &Files, name: &str) -> u32 {
    let metadata = files.path("home/data").join(name).metadata().unwrap();
    metadata.permissions().mode() & 0o777
}

/// An SFTP session whose requests are sent one by one.
struct Sftp {
    session: RawSftpSession,
    _client: Client,
}

impl std::ops::Deref for Sftp {
    type Target = RawSftpSession;

    fn deref(&self) -> &RawSftpSession {
        &self.session
    }
}

impl Sftp {
    async fn start(server: &Server) -> Self {
        Self::of(connect(server, USER).await).await
    }

    async fn of(client: Client) -> Self {
        let channel = client.channel_open_session().await.unwrap();
        channel.request_subsystem(true, "sftp").await.unwrap();
        let session = RawSftpSession::new(channel.into_stream());
        session.set_timeout(bssh_server::LIMIT.as_secs());
        session.init().await.unwrap();
        Self {
            session,
            _client: client,
        }
    }

    /// Open a file, and return its handle.
    async fn file(&self, path: &str, flags: OpenFlags) -> Result<String, Error> {
        let handle = self.open(path, flags, FileAttributes::empty()).await?;
        Ok(String::from_utf8(handle.handle.as_ref().to_vec()).unwrap())
    }
}

#[track_caller]
fn refused<T: Debug>(what: &str, result: Result<T, Error>) {
    match result {
        Err(Error::Status(status)) if status.status_code == StatusCode::PermissionDenied => {
            assert_eq!(status.error_message, "Permission denied", "{what}");
        }
        other => panic!("{what}: {other:?}"),
    }
}

#[track_caller]
fn works<T>(what: &str, result: Result<T, Error>) -> T {
    result.unwrap_or_else(|error| panic!("{what}: {error}"))
}

fn attributes(change: impl FnOnce(&mut FileAttributes)) -> FileAttributes {
    let mut attributes = FileAttributes::empty();
    change(&mut attributes);
    attributes
}

const NEW: OpenFlags = OpenFlags::WRITE
    .union(OpenFlags::CREATE)
    .union(OpenFlags::TRUNCATE);

/// Each operation has a rule for names that begin with `no-` and its name.
#[tokio::test(flavor = "multi_thread")]
async fn each_sftp_request_has_its_operations() {
    let rules: Vec<_> = [
        "upload",
        "download",
        "delete",
        "rename",
        "createdir",
        "listdir",
        "stat",
        "setstat",
        "symlink",
        "readlink",
    ]
    .map(|operation| {
        json!({
            "name": format!("rule-{operation}"),
            "pattern": format!("no-{operation}*"),
            "operations": [operation],
            "action": "deny",
        })
    })
    .into();
    let files = Files::new();
    directory(&files, "");
    for name in [
        "yes",
        "yes-2",
        "yes-3",
        "yes-4",
        "no-download",
        "no-upload",
        "no-stat",
        "no-setstat",
        "no-delete",
        "no-rename",
    ] {
        write(&files, name, "content");
    }
    for name in [
        "no-listdir",
        "no-delete-directory",
        "tree/a/b",
        "tree/a/c",
        "allowed-tree/a",
    ] {
        directory(&files, name);
    }
    write(&files, "tree/a/b/no-delete", "content");
    write(&files, "allowed-tree/a/file", "content");
    let link = |target: &str, name: &str| {
        symlink(target, files.path("home/data").join(name)).unwrap();
    };
    link("yes", "no-readlink");
    link("yes", "link");
    let server = Server::start_with(files, filter(rules.into()));
    let files = &server.files;
    let sftp = Sftp::start(&server).await;
    let path = |name: &str| files.text(&format!("home/data/{name}"));
    let (read, write_only) = (OpenFlags::READ, OpenFlags::WRITE);

    // Reading
    let handle = works("read", sftp.file(&path("yes"), read).await);
    assert_eq!(
        &*sftp.read(&*handle, 0, 100).await.unwrap().data,
        b"content"
    );
    refused("read", sftp.file(&path("no-download"), read).await);
    works("write", sftp.file(&path("no-download"), write_only).await);
    works("read", sftp.file(&path("no-upload"), read).await);

    // Writing, with each flag
    let handle = works("write", sftp.file(&path("new"), NEW).await);
    works("write", sftp.write(&*handle, 0, b"new".to_vec()).await);
    assert_eq!(content(files, "new").unwrap(), "new");
    for flags in [
        NEW,
        write_only,
        OpenFlags::APPEND,
        write_only | OpenFlags::APPEND,
        read | write_only,
        read | OpenFlags::TRUNCATE,
        read | OpenFlags::CREATE,
        NEW | OpenFlags::EXCLUDE,
    ] {
        for name in ["no-upload", "no-upload-new"] {
            let what = format!("{name} {flags:?}");
            refused(&what, sftp.file(&path(name), flags).await);
        }
    }
    refused(
        "read and write",
        sftp.file(&path("no-download"), read | write_only).await,
    );
    assert_eq!(content(files, "no-upload").unwrap(), "content");
    assert_eq!(content(files, "no-download").unwrap(), "content");
    assert!(!exists(files, "no-upload-new"));

    // Directories
    works("opendir", sftp.opendir(path("")).await);
    refused("opendir", sftp.opendir(path("no-listdir")).await);
    works(
        "mkdir",
        sftp.mkdir(path("directory"), attributes(|_| {})).await,
    );
    refused(
        "mkdir",
        sftp.mkdir(path("no-createdir"), attributes(|_| {})).await,
    );
    assert!(exists(files, "directory") && !exists(files, "no-createdir"));

    // Attributes, also with a handle from before
    let no_stat = works("open", sftp.file(&path("no-stat"), read).await);
    let handle = works("open", sftp.file(&path("yes"), read).await);
    works("stat", sftp.stat(path("yes")).await);
    works("lstat", sftp.lstat(path("yes")).await);
    works("fstat", sftp.fstat(&*handle).await);
    refused("stat", sftp.stat(path("no-stat")).await);
    refused("lstat", sftp.lstat(path("no-stat")).await);
    refused("fstat", sftp.fstat(&*no_stat).await);
    // Nobody learns whether it exists.
    refused("stat", sftp.stat(path("no-stat-missing")).await);

    let private = attributes(|it| it.permissions = Some(0o640));
    let short = attributes(|it| it.size = Some(3));
    let writable = read | write_only;
    let handle = works("open", sftp.file(&path("yes"), writable).await);
    let no_setstat = works("open", sftp.file(&path("no-setstat"), writable).await);
    works("setstat", sftp.setstat(path("yes"), private.clone()).await);
    assert_eq!(mode(files, "yes"), 0o640);
    works("setstat", sftp.setstat(path("yes"), short.clone()).await);
    assert_eq!(content(files, "yes").unwrap(), "con");
    works(
        "fsetstat",
        sftp.fsetstat(&*handle, attributes(|it| it.size = Some(1)))
            .await,
    );
    assert_eq!(content(files, "yes").unwrap(), "c");
    for change in [private.clone(), short.clone()] {
        refused(
            "setstat",
            sftp.setstat(path("no-setstat"), change.clone()).await,
        );
        refused("fsetstat", sftp.fsetstat(&*no_setstat, change).await);
    }
    works("setstat", sftp.setstat(path("no-upload"), private).await);
    refused("setstat", sftp.setstat(path("no-upload"), short).await);
    assert_eq!(mode(files, "no-setstat"), 0o600);
    assert_eq!(content(files, "no-setstat").unwrap(), "content");
    assert_eq!(content(files, "no-upload").unwrap(), "content");

    // Removing
    works("remove", sftp.remove(path("yes-2")).await);
    works("rmdir", sftp.rmdir(path("directory")).await);
    refused("remove", sftp.remove(path("no-delete")).await);
    refused("rmdir", sftp.rmdir(path("no-delete-directory")).await);
    assert!(!exists(files, "yes-2") && !exists(files, "directory"));
    assert!(exists(files, "no-delete") && exists(files, "no-delete-directory"));

    // Moving
    works("rename", sftp.rename(path("yes-3"), path("moved")).await);
    assert!(exists(files, "moved") && !exists(files, "yes-3"));
    for (old, new) in [
        ("no-rename", "target"),
        ("no-delete", "target"),
        ("yes-4", "no-rename-2"),
        ("yes-4", "no-upload-2"),
        // Something in it may not be removed from there.
        ("tree", "target"),
        ("tree/a", "target"),
    ] {
        let what = format!("{old} to {new}");
        refused(&what, sftp.rename(path(old), path(new)).await);
        assert!(exists(files, old) && !exists(files, new), "{what}");
    }
    works(
        "rename",
        sftp.rename(path("allowed-tree"), path("target")).await,
    );
    assert!(exists(files, "target/a/file"));

    // Links
    works("symlink", sftp.symlink("yes", path("link-2")).await);
    works("readlink", sftp.readlink(path("link")).await);
    refused("symlink", sftp.symlink("yes", path("no-symlink")).await);
    refused(
        "symlink",
        sftp.symlink(path("link-3"), "no-symlink-2").await,
    );
    refused(
        "symlink",
        sftp.symlink(path("link-3"), "target/../no-symlink-2").await,
    );
    refused("readlink", sftp.readlink(path("no-readlink")).await);
    assert!(exists(files, "link-2"));
    assert!(!exists(files, "no-symlink") && !exists(files, "link-3"));

    // It only returns a name.
    let name = works("realpath", sftp.realpath(path("no-stat")).await);
    assert_eq!(name.files[0].filename, path("no-stat"));
    assert_eq!(name.files[0].attrs.size, None);

    for rule in ["rule-upload", "rule-delete", "rule-stat", "rule-readlink"] {
        server.log_with(rule);
    }
}

/// None of them is a way around the filter.
#[tokio::test(flavor = "multi_thread")]
async fn extensions_that_change_files_are_not_served() {
    let files = Files::new();
    directory(&files, "");
    write(&files, "a.key", "secret");
    let server = Server::start_with(
        files,
        filter(json!([{ "pattern": "*.key", "action": "deny" }])),
    );
    let sftp = Sftp::start(&server).await;
    let path = |name: &str| server.files.text(&format!("home/data/{name}"));
    let string = |text: &str| {
        let length = u32::try_from(text.len()).unwrap();
        [&length.to_be_bytes(), text.as_bytes()].concat()
    };
    let two = [string(&path("a.key")), string(&path("b.txt"))].concat();
    for name in [
        "hardlink@openssh.com",
        "copy-data",
        "copy-file",
        "lsetstat@openssh.com",
        "statvfs@openssh.com",
        "fstatvfs@openssh.com",
        "fsync@openssh.com",
        "expand-path@openssh.com",
        "users-groups-by-id@openssh.com",
        "unknown",
    ] {
        let reply = sftp.extended(name, two.clone()).await.unwrap();
        let russh_sftp::protocol::Packet::Status(status) = reply else {
            panic!("{name}: {reply:?}");
        };
        assert_eq!(status.status_code, StatusCode::OpUnsupported, "{name}");
    }
    assert!(exists(&server.files, "a.key") && !exists(&server.files, "b.txt"));
}

/// The rules hold for the path on the host, however the client names it.
#[tokio::test(flavor = "multi_thread")]
async fn rules_hold_for_the_real_path() {
    for has_root in [false, true] {
        let files = Files::new();
        for name in ["real/secret", "open"] {
            directory(&files, name);
        }
        write(&files, "real/secret/file", "secret");
        write(&files, "real/a.key", "secret");
        write(&files, "open/file", "open");
        write(&files, "open/named.txt", "open");
        let link = |target: &str, name: &str| {
            symlink(target, files.path("home/data").join(name)).unwrap();
        };
        link("../real/a.key", "open/plain.txt");
        link("../real/secret", "open/directory");
        link("plain.txt", "open/twice");
        link("../real/secret/new", "open/dangling");
        link("named.txt", "open/link.key");
        link("real", "alias");
        // Given with a link.
        let prefix = files.text("home/data/alias/secret");
        let mut change = filter(json!([
            { "path_prefix": prefix, "action": "deny" },
            { "pattern": "*.key", "action": "deny" },
        ]));
        if has_root {
            change["sftp"] = json!({ "root": files.text("home/data") });
        }
        let server = Server::start_with(files, change);
        let files = &server.files;
        let sftp = Sftp::start(&server).await;
        let path = |name: &str| match has_root {
            true => format!("/{name}"),
            false => files.text(&format!("home/data/{name}")),
        };
        let read = OpenFlags::READ;
        works("read", sftp.file(&path("open/file"), read).await);
        for name in [
            "real/secret/file",
            "real/a.key",
            "real/../real//secret/./file",
            "open/plain.txt",
            "open/twice",
            "open/directory/file",
            "alias/secret/file",
            // The link has the name of a key.
            "open/link.key",
        ] {
            let what = format!("root {has_root}: {name}");
            refused(&what, sftp.file(&path(name), read).await);
            refused(&what, sftp.stat(path(name)).await);
            refused(&what, sftp.file(&path(name), NEW).await);
            if !name.contains("../") {
                let slash = format!("{}/", path(name));
                refused(&what, sftp.file(&slash, read).await);
            }
        }
        for name in ["open/directory/new", "open/dangling", "alias/secret/new"] {
            refused(name, sftp.file(&path(name), NEW).await);
        }
        refused(
            "mkdir",
            sftp.mkdir(path("open/directory/new"), attributes(|_| {}))
                .await,
        );
        refused("opendir", sftp.opendir(path("open/directory")).await);
        refused(
            "rename",
            sftp.rename(path("open/file"), path("open/directory/new"))
                .await,
        );
        // What is below has a rule, not the directory.
        refused("rename", sftp.rename(path("real"), path("other")).await);
        assert!(exists(files, "real/secret/file") && !exists(files, "real/secret/new"));
        assert_eq!(content(files, "real/secret/file").unwrap(), "secret");
        assert_eq!(content(files, "real/a.key").unwrap(), "secret");
        // A link can be removed without a right for its target.
        works("remove", sftp.remove(path("open/twice")).await);
        works("read", sftp.file(&path("open/named.txt"), read).await);
    }
}

/// On macOS, names that differ in case or in the form of their characters are
/// the same file.
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn rules_hold_for_each_spelling_of_a_name() {
    let files = Files::new();
    directory(&files, "Private");
    write(&files, "a.key", "secret");
    write(&files, "Private/file", "secret");
    write(&files, "b.txt", "open");
    let prefix = files.text("home/data/Private");
    let server = Server::start_with(
        files,
        filter(json!([
            { "pattern": "*.key", "action": "deny" },
            { "pattern": "geh\u{e4}im*", "action": "deny" },
            { "directory": ".Git", "action": "deny" },
            { "path_prefix": prefix, "action": "deny" },
        ])),
    );
    let sftp = Sftp::start(&server).await;
    let path = |name: &str| server.files.text(&format!("home/data/{name}"));
    for name in [
        "A.KEY",
        "a.\u{212a}ey",
        "PRIVATE/file",
        "private/FILE",
        "new.KEY",
        "geha\u{308}im.txt",
        "GEH\u{c4}IM.txt",
        ".gIt/config",
    ] {
        refused(name, sftp.file(&path(name), OpenFlags::READ).await);
        refused(name, sftp.file(&path(name), NEW).await);
    }
    works("read", sftp.file(&path("B.TXT"), OpenFlags::READ).await);
    // The same file by its number, and by another name of the volume.
    let metadata = server.files.path("home/data/a.key").metadata().unwrap();
    use std::os::unix::fs::MetadataExt as _;
    let number = format!("/.vol/{}/{}", metadata.dev(), metadata.ino());
    refused(&number, sftp.file(&number, OpenFlags::READ).await);
    let real = std::fs::canonicalize(server.files.path("home/data/Private/file")).unwrap();
    let volume = format!("/System/Volumes/Data{}", real.display());
    refused(&volume, sftp.file(&volume, OpenFlags::READ).await);
}

/// What only some names are allowed for has the same names. macOS writes some of
/// them with decomposed characters, which nobody does in a configuration.
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn an_allowed_name_may_be_spelled_differently() {
    let files = Files::new();
    let prefix = files.text("home/data/\u{c790}\u{b8cc}");
    std::fs::create_dir_all(&prefix).unwrap();
    std::fs::write(format!("{prefix}/a.txt"), "open").unwrap();
    std::fs::write(format!("{prefix}/b.key"), "secret").unwrap();
    write(&files, "\u{e4}1.txt", "open");
    write(&files, "a1.txt", "secret");
    let server = Server::start_with(
        files,
        json!({ "filter": { "enabled": true, "default_action": "deny", "rules": [
            { "pattern": "*.key", "action": "deny" },
            { "path_prefix": prefix, "action": "allow" },
            { "pattern": "[\u{e4}\u{f6}]?.txt", "action": "allow" },
        ] } }),
    );
    let sftp = Sftp::start(&server).await;
    let path = |name: &str| server.files.text(&format!("home/data/{name}"));
    // Both syllables, in their parts.
    let decomposed = "\u{110c}\u{1161}\u{1105}\u{116d}";
    for name in [
        "\u{c790}\u{b8cc}/a.txt",
        &format!("{decomposed}/a.txt"),
        &format!("{decomposed}/A.TXT"),
        "\u{e4}1.txt",
        "a\u{308}1.txt",
        "\u{c4}1.TXT",
    ] {
        works(name, sftp.file(&path(name), OpenFlags::READ).await);
    }
    for name in [
        &format!("{decomposed}/b.key"),
        &format!("{decomposed}/B.KEY"),
        "a1.txt",
        "A1.txt",
        "\u{308}1.txt",
    ] {
        refused(name, sftp.file(&path(name), OpenFlags::READ).await);
    }
}

/// Conditions of one rule, sizes, users, the order, and the default action.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_applies_when_all_its_conditions_match() {
    let files = Files::new();
    directory(&files, "limited");
    for name in ["a.txt", "limited/a.txt", "limited/a.bin", "a.bin"] {
        write(&files, name, "content");
    }
    write(&files, "small.dat", "123");
    write(&files, "large.dat", "1234567890ab");
    let limited = files.text("home/data/limited");
    let server = Server::start_with(
        files,
        json!({ "filter": { "enabled": true, "default_action": "deny", "rules": [
            { "pattern": "*.txt", "path_prefix": limited, "action": "deny" },
            { "pattern": "*.bin", "users": ["other"], "action": "deny" },
            { "extensions": ["bin"], "directory": "limited", "users": [USER], "action": "deny" },
            { "pattern": "*.dat", "min_size": 10, "action": "deny" },
            { "pattern": "*.tiny", "max_size": 5, "action": "deny" },
            {
                "composite": { "type": "and", "matchers": [
                    { "pattern": "*.dat", "not": { "path_prefix": limited } },
                ] },
                "action": "allow",
            },
            { "extensions": ["TXT", "bin"], "action": "log", "name": "seen" },
        ] } }),
    );
    let files = &server.files;
    let sftp = Sftp::start(&server).await;
    let path = |name: &str| files.text(&format!("home/data/{name}"));
    let read = OpenFlags::READ;
    works("read", sftp.file(&path("a.txt"), read).await);
    works("read", sftp.file(&path("a.bin"), read).await);
    refused("read", sftp.file(&path("limited/a.txt"), read).await);
    refused("read", sftp.file(&path("limited/a.bin"), read).await);
    refused("default", sftp.file(&path("other"), NEW).await);
    refused("limited", sftp.file(&path("limited/a.dat"), NEW).await);
    server.log_with("seen");

    works("read", sftp.file(&path("small.dat"), read).await);
    refused("read", sftp.file(&path("large.dat"), read).await);
    // An upload begins with an empty file.
    refused("tiny", sftp.file(&path("a.tiny"), NEW).await);
    refused(
        "append",
        sftp.file(&path("large.dat"), OpenFlags::APPEND).await,
    );
    let handle = works("write", sftp.file(&path("new.dat"), NEW).await);
    works("write", sftp.write(&*handle, 0, b"1234".to_vec()).await);
    works("write", sftp.write(&*handle, 4, b"56789".to_vec()).await);
    refused("write", sftp.write(&*handle, 9, b"0".to_vec()).await);
    refused("hole", sftp.write(&*handle, 1 << 40, b"0".to_vec()).await);
    refused("end", sftp.write(&*handle, u64::MAX, b"0".to_vec()).await);
    let long = attributes(|it| it.size = Some(10));
    refused("fsetstat", sftp.fsetstat(&*handle, long.clone()).await);
    refused("setstat", sftp.setstat(path("new.dat"), long).await);
    works("write", sftp.write(&*handle, 0, b"abc".to_vec()).await);
    assert_eq!(content(files, "new.dat").unwrap(), "abc456789");
    let append = OpenFlags::APPEND;
    let handle = works("append", sftp.file(&path("small.dat"), append).await);
    works("append", sftp.write(&*handle, 0, b"456789".to_vec()).await);
    refused("append", sftp.write(&*handle, 0, b"0".to_vec()).await);
    assert_eq!(content(files, "small.dat").unwrap(), "123456789");
    // Refused before it is made shorter.
    works("shorter", sftp.file(&path("large.dat"), NEW).await);
    assert_eq!(content(files, "large.dat").unwrap(), "");
}

fn is_root() -> bool {
    // SAFETY: it has no conditions.
    unsafe { libc::geteuid() == 0 }
}

/// A directory that cannot be read may contain something that is refused.
#[tokio::test(flavor = "multi_thread")]
async fn an_error_of_the_check_refuses() {
    if is_root() {
        eprintln!("skipped: everything is readable for root");
        return;
    }
    let files = Files::new();
    directory(&files, "tree/closed");
    symlink("loop", files.path("home/data/loop")).unwrap();
    files.set_mode("home/data/tree/closed", 0o300);
    let server = Server::start_with(
        files,
        filter(json!([{ "pattern": "*.key", "action": "deny" }])),
    );
    let sftp = Sftp::start(&server).await;
    let path = |name: &str| server.files.text(&format!("home/data/{name}"));
    refused("rename", sftp.rename(path("tree"), path("new")).await);
    refused("loop", sftp.file(&path("loop"), OpenFlags::READ).await);
    assert!(exists(&server.files, "tree/closed") && !exists(&server.files, "new"));
    server.files.set_mode("home/data/tree/closed", 0o700);
    works("rename", sftp.rename(path("tree"), path("new")).await);
    // Only what the disk says, not what the filter says.
    match sftp.file(&path("missing"), OpenFlags::READ).await {
        Err(Error::Status(status)) => assert_eq!(status.status_code, StatusCode::NoSuchFile),
        other => panic!("{other:?}"),
    }
}

/// What the tests with `scp` and bssh copy: one file and one directory are
/// refused, with everything in it.
fn tree(files: &Files, top: &str) {
    for name in ["tree/sub/deep", "tree/private/deep"] {
        std::fs::create_dir_all(files.path(top).join(name)).unwrap();
    }
    for name in [
        "a.key",
        "b.txt",
        "tree/a.key",
        "tree/b.txt",
        "tree/private/c.txt",
        "tree/private/deep/d.txt",
        "tree/sub/e.txt",
        "tree/sub/deep/f.key",
        "tree/sub/deep/z.txt",
    ] {
        files.write(&format!("{top}/{name}"), name);
    }
}

fn all_names(directory: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(place) = pending.pop() {
        for entry in std::fs::read_dir(place).unwrap() {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(directory).unwrap();
            names.push(name.display().to_string());
            if path.is_dir() {
                pending.push(path);
            }
        }
    }
    names.sort();
    names
}

/// A copy of `tree` without what is refused.
const ALLOWED: &[&str] = &["b.txt", "sub", "sub/deep", "sub/deep/z.txt", "sub/e.txt"];

/// With both protocols, both directions, and times.
#[test]
fn scp_copies_what_is_allowed() {
    if !has_openssh() {
        return;
    }
    let rules = json!([
        { "pattern": "*.key", "operations": ["upload", "download"], "action": "deny" },
        { "pattern": "private", "operations": ["createdir", "listdir"], "action": "deny" },
    ]);
    for protocol in ["-O", "-s"] {
        for options in ["-r", "-rp"] {
            let files = Files::new();
            tree(&files, "local");
            tree(&files, "home/remote");
            for name in ["home/uploads", "downloads"] {
                std::fs::create_dir(files.path(name)).unwrap();
            }
            let server = Server::start_with(files, filter(rules.clone()));
            let what = format!("{protocol} {options}");

            for arguments in [
                // Up
                ["local/a.key", "local/b.txt", "{host}:uploads"],
                [options, "local/tree", "{host}:uploads"],
                // Down
                ["{host}:remote/a.key", "{host}:remote/b.txt", "downloads"],
                [options, "{host}:remote/tree", "downloads"],
            ] {
                let arguments = [&[protocol][..], &arguments].concat();
                let (status, _, errors) = run(server.copy("scp", &arguments));
                assert_eq!(status, Some(1), "{arguments:?}: {errors}");
                assert!(errors.contains("a.key"), "{arguments:?}: {errors}");
                let denied = errors.to_lowercase().matches("permission denied").count();
                assert!(denied >= 1, "{arguments:?}: {errors}");
            }
            for target in ["home/uploads", "downloads"] {
                let mut expected = vec!["b.txt".to_string(), "tree".to_string()];
                expected.extend(ALLOWED.iter().map(|name| format!("tree/{name}")));
                expected.sort();
                let names = all_names(&server.files.path(target));
                // Over SFTP, the client makes the directory before it asks.
                let names: Vec<_> = names
                    .into_iter()
                    .filter(|name| name != "tree/private" || protocol == "-O")
                    .collect();
                assert_eq!(names, expected, "{what}: {target}");
                let copied = std::fs::read(server.files.path(target).join("tree/b.txt"));
                assert_eq!(copied.unwrap(), b"tree/b.txt");
            }
            let (status, _, errors) =
                run(server.copy("scp", &[protocol, "local/b.txt", "{host}:uploads/c.txt"]));
            assert_eq!(status, Some(0), "{what}: {errors}");
        }
    }
}

/// The sizes of files that are copied, the name that the client sees, and links.
#[test]
fn scp_has_the_rules_of_sftp() {
    if !has_openssh() {
        return;
    }
    for has_root in [false, true] {
        let files = Files::new();
        for name in ["real", "old", "new"] {
            directory(&files, name);
        }
        files.write("large.dat", &"x".repeat(100_000));
        files.write("small.dat", "x");
        files.write("time.txt", "x");
        write(&files, "large.dat", &"x".repeat(100_000));
        write(&files, "small.dat", "x");
        write(&files, "real/a.key", "secret");
        write(&files, "real/b.txt", "text");
        symlink("a.key", files.path("home/data/real/plain")).unwrap();
        symlink("real", files.path("home/data/link")).unwrap();
        let protected = files.text("home/data/real");
        let mut change = filter(json!([
            { "min_size": 1000, "action": "deny", "name": "too-large" },
            { "pattern": "*.key", "action": "deny" },
            { "path_prefix": protected, "operations": ["upload"], "action": "deny" },
            { "pattern": "time*", "operations": ["setstat"], "action": "deny" },
        ]));
        if has_root {
            change["scp"] = json!({ "root": files.text("home/data") });
        }
        let server = Server::start_with(files, change);
        let place = if has_root { "/" } else { "data/" };
        let copy = |arguments: &[&str]| {
            let arguments: Vec<_> = arguments
                .iter()
                .map(|text| text.replace("{at}", &format!("{{host}}:{place}")))
                .collect();
            let arguments: Vec<_> = std::iter::once("-O")
                .chain(arguments.iter().map(String::as_str))
                .collect();
            run(server.copy("scp", &arguments))
        };
        for (arguments, name) in [
            (&["large.dat", "{at}new/large.dat"][..], "new/large.dat"),
            (&["large.dat", "{at}new"], "new"),
            (&["{at}large.dat", "got"], "large.dat"),
            (&["{at}real/a.key", "got"], "real/a.key"),
            (&["{at}real/plain", "got"], "real/plain"),
            (&["{at}missing.key", "got"], "missing.key"),
            (&["small.dat", "{at}link"], "link"),
            (&["small.dat", "large.dat", "{at}link"], "link/small.dat"),
            (&["small.dat", "{at}link/new"], "link/new"),
            (&["small.dat", "{at}real/b.txt"], "real/b.txt"),
            (&["-p", "time.txt", "{at}new"], "new"),
            (&["-p", "time.txt", "{at}new/time"], "new/time"),
        ] {
            let (status, _, errors) = copy(arguments);
            assert_eq!(status, Some(1), "{arguments:?}: {errors}");
            let message = format!("scp: {place}{name}: Permission denied");
            assert_eq!(errors.matches(&message).count(), 1, "{message}: {errors}");
            assert!(!errors.contains("too-large"), "{errors}");
            let local = server.files.path("");
            assert!(!errors.contains(&*local.to_string_lossy()), "{errors}");
        }
        for arguments in [
            &["small.dat", "{at}new"][..],
            &["time.txt", "{at}new"],
            &["-p", "small.dat", "{at}old"],
            &["{at}small.dat", "small"],
            &["{at}link/b.txt", "text"],
        ] {
            let (status, _, errors) = copy(arguments);
            assert_eq!(status, Some(0), "{arguments:?}: {errors}");
        }
        let files = &server.files;
        assert_eq!(
            all_names(&files.path("home/data/new")),
            ["small.dat", "time.txt"]
        );
        assert_eq!(content(files, "real/b.txt").unwrap(), "text");
        assert!(!files.path("got").exists());
        server.log_with("too-large");
    }
}

/// `sftp` shows the message and goes on.
#[test]
fn an_sftp_client_goes_on_after_a_refusal() {
    if !has_openssh() {
        return;
    }
    let files = Files::new();
    directory(&files, "");
    for name in ["a.key", "b.txt"] {
        files.write(name, name);
        write(&files, &format!("old-{name}"), name);
    }
    let rules = json!([{
        "name": "keys",
        "pattern": "*.key",
        "operations": ["upload", "download", "delete", "rename", "symlink"],
        "action": "deny",
    }]);
    let server = Server::start_with(files, filter(rules));
    let commands = "\
-put a.key data/a.key
-get data/old-a.key got.key
-rm data/old-a.key
-rename data/old-a.key data/free
-ln -s old-a.key data/link
ln -s c.txt data/to-c
put b.txt data/b.txt
get data/old-b.txt got.txt
rm data/old-b.txt
rename data/b.txt data/c.txt
";
    server.files.write("batch", commands);
    let (status, output, errors) = run(server.copy("sftp", &["-b", "batch", "{host}"]));
    assert_eq!(status, Some(0), "{output}{errors}");
    let denied = errors.to_lowercase().matches("permission denied").count();
    assert_eq!(denied, 5, "{errors}");
    assert!(!errors.contains("keys"), "{errors}");
    let names = all_names(&server.files.path("home/data"));
    assert_eq!(names, ["c.txt", "old-a.key", "to-c"]);
    let target = std::fs::read_link(server.files.path("home/data/to-c")).unwrap();
    assert_eq!(target, Path::new("c.txt"));
    assert!(server.files.path("got.txt").exists() && !server.files.path("got.key").exists());
}

/// Without a filter, with a root and with a filter, attributes are really set,
/// and a handle means the file that was opened.
#[tokio::test(flavor = "multi_thread")]
async fn attributes_and_handles_work() {
    for (has_root, has_filter) in [(false, false), (true, false), (false, true)] {
        let what = format!("root: {has_root}, filter: {has_filter}");
        let files = Files::new();
        directory(&files, "");
        write(&files, "a", "content");
        let mut change = json!({});
        if has_root {
            change["sftp"] = json!({ "root": files.text("home/data") });
        }
        if has_filter {
            change = filter(json!([{ "pattern": "*.key", "action": "deny" }]));
        }
        let server = Server::start_with(files, change);
        let files = &server.files;
        let sftp = Sftp::start(&server).await;
        let path = |name: &str| match has_root {
            true => format!("/{name}"),
            false => files.text(&format!("home/data/{name}")),
        };
        let times = |accessed, modified| {
            attributes(|it| (it.atime, it.mtime) = (Some(accessed), Some(modified)))
        };
        let modified = |name: &str| {
            let metadata = files.path("home/data").join(name).metadata().unwrap();
            std::os::unix::fs::MetadataExt::mtime(&metadata)
        };
        works(&what, sftp.setstat(path("a"), times(1, 2)).await);
        assert_eq!(modified("a"), 2, "{what}");
        let size = |size| attributes(|it| it.size = Some(size));
        works(&what, sftp.setstat(path("a"), size(3)).await);
        assert_eq!(content(files, "a").unwrap(), "con", "{what}");

        let handle = works(&what, sftp.file(&path("a"), OpenFlags::WRITE).await);
        works(&what, sftp.rename(path("a"), path("b")).await);
        write(files, "a", "another");
        works(&what, sftp.fsetstat(&*handle, size(2)).await);
        works(&what, sftp.fsetstat(&*handle, times(3, 4)).await);
        let found = works(&what, sftp.fstat(&*handle).await).attrs;
        assert_eq!((found.size, found.mtime), (Some(2), Some(4)), "{what}");
        assert_eq!(content(files, "a").unwrap(), "another", "{what}");
        assert_eq!(
            (content(files, "b").unwrap(), modified("b")),
            ("co".into(), 4)
        );
    }
}

/// `scp -p` keeps the times of files and directories.
#[test]
fn scp_keeps_times() {
    if !has_openssh() {
        return;
    }
    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    for protocol in ["-O", "-s"] {
        let files = Files::new();
        std::fs::create_dir_all(files.path("tree/sub")).unwrap();
        files.write("tree/sub/file", "content");
        for name in ["home/uploads", "downloads"] {
            std::fs::create_dir(files.path(name)).unwrap();
        }
        for name in ["tree/sub/file", "tree/sub"] {
            let file = std::fs::File::open(files.path(name)).unwrap();
            file.set_modified(old).unwrap();
        }
        let server = Server::start_with(files, json!({}));
        for arguments in [
            [protocol, "-rp", "tree", "{host}:uploads"],
            [protocol, "-rp", "{host}:uploads/tree", "downloads"],
        ] {
            let (status, output, errors) = run(server.copy("scp", &arguments));
            assert_eq!(status, Some(0), "{arguments:?}: {output}{errors}");
        }
        for top in ["home/uploads", "downloads"] {
            for name in ["tree/sub/file", "tree/sub"] {
                let path = server.files.path(top).join(name);
                let modified = path.metadata().unwrap().modified().unwrap();
                assert_eq!(modified, old, "{protocol}: {}", path.display());
            }
        }
    }
}

/// A private file is private before its content arrives, with each way to find
/// it.
#[tokio::test(flavor = "multi_thread")]
async fn new_files_have_their_mode_from_the_start() {
    for kind in ["plain", "root", "filter"] {
        let files = Files::new();
        directory(&files, "");
        let change = match kind {
            "root" => json!({ "sftp": { "root": files.text("home/data") } }),
            "filter" => filter(json!([{ "min_size": 1_000_000, "action": "deny" }])),
            _ => json!({}),
        };
        let server = Server::start_with(files, change);
        let (top, host_top) = match kind {
            "root" => (String::new(), String::new()),
            _ => (server.files.text("home/data"), "data".to_string()),
        };
        let sftp = Sftp::start(&server).await;
        let private = |mode| attributes(|it| it.permissions = Some(mode));
        let file = format!("{top}/by-sftp");
        works(kind, sftp.session.open(file, NEW, private(0o100_400)).await);
        let new = format!("{top}/directory");
        works(kind, sftp.session.mkdir(new, private(0o1700)).await);
        assert_eq!(mode(&server.files, "by-sftp"), 0o400, "{kind}");
        assert_eq!(mode(&server.files, "directory"), 0o700, "{kind}");
        if !has_openssh() {
            continue;
        }
        let mut client = server.ssh(&[], &format!("scp -t {host_top}/by-scp"));
        client.stdin(Stdio::piped());
        let mut client = Running::start(client);
        let mut input = client.process.stdin.take().unwrap();
        std::io::Write::write_all(&mut input, b"C0600 7 name\n").unwrap();
        let path = server.files.path("home/data/by-scp");
        client.wait_for("no file", |_| path.exists());
        assert_eq!(mode(&server.files, "by-scp"), 0o600, "{kind}");
        std::io::Write::write_all(&mut input, b"content\0").unwrap();
        drop(input);
        assert_eq!(client.finish().status.code(), Some(0), "{kind}");
        assert_eq!(content(&server.files, "by-scp").unwrap(), "content");
    }
}

/// As the server of OpenSSH: an attribute that cannot be set does not keep the
/// others from being set, and is the answer.
#[tokio::test(flavor = "multi_thread")]
async fn each_attribute_is_set_on_its_own() {
    let files = Files::new();
    directory(&files, "directory");
    write(&files, "a", "content");
    let server = Server::start_with(files, json!({}));
    let sftp = Sftp::start(&server).await;
    let path = |name: &str| server.files.text(&format!("home/data/{name}"));
    let change = |mode| {
        attributes(|it| {
            it.size = Some(1);
            it.permissions = Some(mode);
            (it.atime, it.mtime) = (Some(1), Some(2));
        })
    };
    // A directory has no size, and a file that is open for reading keeps it.
    let handle = works("open", sftp.file(&path("a"), OpenFlags::READ).await);
    let results = [
        ("a", 0o640, sftp.fsetstat(&*handle, change(0o640)).await),
        (
            "directory",
            0o710,
            sftp.setstat(path("directory"), change(0o710)).await,
        ),
    ];
    for (name, expected, result) in results {
        assert!(matches!(result, Err(Error::Status(_))), "{name}");
        assert_eq!(mode(&server.files, name), expected, "{name}");
        let metadata = server.files.path("home/data").join(name).metadata();
        let modified = std::os::unix::fs::MetadataExt::mtime(&metadata.unwrap());
        assert_eq!(modified, 2, "{name}");
    }
    assert_eq!(content(&server.files, "a").unwrap(), "content");
}

/// A named pipe has no other end here. No request waits for one, and the server
/// can end.
#[tokio::test(flavor = "multi_thread")]
async fn a_named_pipe_holds_nobody_up() {
    for kind in ["plain", "root", "filter"] {
        let files = Files::new();
        directory(&files, "");
        write(&files, "file", "content");
        files.write("local", "x");
        let pipe = files.path("home/data/pipe");
        nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let change = match kind {
            "root" => json!({ "sftp": { "root": files.text("home/data") } }),
            "filter" => filter(json!([{ "pattern": "*.key", "action": "deny" }])),
            _ => json!({}),
        };
        let server = Server::start_with(files, change);
        let sftp = Sftp::start(&server).await;
        let path = |name: &str| match kind {
            "root" => format!("/{name}"),
            _ => server.files.text(&format!("home/data/{name}")),
        };
        sftp.session.set_timeout(20);
        let failed = |what: &str, result: Result<(), Error>| {
            let is_answer = matches!(result, Err(Error::Status(_)));
            assert!(is_answer, "{kind}: {what}: {result:?}");
        };
        let handle = works("open", sftp.file(&path("pipe"), OpenFlags::READ).await);
        failed("read", sftp.read(&*handle, 0, 1).await.map(drop));
        works("close", sftp.close(handle).await);
        failed("write", sftp.file(&path("pipe"), NEW).await.map(drop));
        let size = attributes(|it| it.size = Some(1));
        failed("size", sftp.setstat(path("pipe"), size).await.map(drop));
        works("after", sftp.file(&path("file"), OpenFlags::READ).await);
        if has_openssh() {
            let target = match kind {
                "root" => "{host}:pipe",
                _ => "{host}:data/pipe",
            };
            let (status, _, errors) = run(server.copy("scp", &["-O", "local", target]));
            assert_eq!(status, Some(1), "{kind}: {errors}");
        }
        drop(sftp);
        let Server { program, .. } = server;
        let process = nix::unistd::Pid::from_raw(program.process.id().try_into().unwrap());
        nix::sys::signal::kill(process, nix::sys::signal::Signal::SIGTERM).unwrap();
        program.finish();
    }
}

/// What the filter refuses to show is not in a list or in an answer of SCP
/// either.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_does_not_tell_what_is_there() {
    let files = Files::new();
    for name in ["open/sub", "closed/there", "tree"] {
        directory(&files, name);
    }
    std::fs::create_dir(files.path("there")).unwrap();
    std::fs::create_dir(files.path("missing")).unwrap();
    files.write("local", "x");
    write(&files, "open/a.key", "secret");
    write(&files, "open/b.txt", "text");
    let closed = files.text("home/data/closed");
    let rules = json!([
        { "pattern": "*.key", "action": "deny" },
        { "pattern": "sub", "operations": ["stat"], "action": "deny" },
        { "path_prefix": closed, "action": "deny" },
    ]);
    let server = Server::start_with(files, filter(rules));
    let sftp = Sftp::start(&server).await;
    let path = |name: &str| server.files.text(&format!("home/data/{name}"));

    // The list has the names, and the type that a client needs to go on.
    let handle = works("opendir", sftp.opendir(path("open")).await).handle;
    let entries = works("readdir", sftp.readdir(handle).await).files;
    let find = |name: &str| {
        let entry = entries.iter().find(|entry| entry.filename == name);
        entry.unwrap_or_else(|| panic!("no {name}")).attrs.clone()
    };
    let (key, sub, text) = (find("a.key"), find("sub"), find("b.txt"));
    assert_eq!((key.size, key.mtime, key.uid), (None, None, None));
    assert_eq!(key.permissions, Some(0o100_000));
    assert_eq!((sub.size, sub.permissions), (None, Some(0o040_000)));
    assert_eq!((text.size, text.permissions), (Some(4), Some(0o100_600)));
    assert!(text.mtime.is_some() && find(".").mtime.is_some());

    if !has_openssh() {
        return;
    }
    // The answer for a directory is the same as for one that is not there.
    let answers = ["there", "missing"].map(|name| {
        let target = format!("{{host}}:data/closed/{name}");
        let one = run(server.copy("scp", &["-O", "local", &target]));
        let tree = run(server.copy("scp", &["-O", "-r", name, "{host}:data/closed"]));
        [one, tree].map(|(status, _, errors)| {
            let messages = errors.lines().filter(|line| line.starts_with("scp:"));
            let messages: String = messages.collect();
            (status, messages.replace(name, "NAME"))
        })
    });
    assert_eq!(answers[0], answers[1]);
    assert_eq!(
        answers[0][0],
        (
            Some(1),
            "scp: data/closed/NAME: Permission denied".to_string()
        )
    );
}

/// With each way to find a file, `scp` gets the name that it asked for.
#[test]
fn scp_downloads_a_link_by_its_name() {
    if !has_openssh() {
        return;
    }
    for kind in ["plain", "root", "filter"] {
        let files = Files::new();
        directory(&files, "real");
        write(&files, "real/file", "content");
        for (target, name) in [("real/file", "to-file"), ("real", "to-directory")] {
            symlink(target, files.path("home/data").join(name)).unwrap();
        }
        let change = match kind {
            "root" => json!({ "scp": { "root": files.text("home/data") } }),
            "filter" => filter(json!([{ "pattern": "*.key", "action": "deny" }])),
            _ => json!({}),
        };
        let server = Server::start_with(files, change);
        let top = if kind == "root" { "" } else { "data/" };
        for name in ["to-file", "to-directory"] {
            let source = format!("{{host}}:{top}{name}");
            let (status, _, errors) = run(server.copy("scp", &["-O", "-r", &source, "."]));
            assert_eq!(status, Some(0), "{kind}: {name}: {errors}");
        }
        for name in ["to-file", "to-directory/file"] {
            let copy = std::fs::read_to_string(server.files.path(name));
            assert_eq!(copy.unwrap(), "content", "{kind}: {name}");
        }
    }
}

/// The client of this project shows that a transfer was refused.
#[test]
fn bssh_reports_a_refused_transfer() {
    let files = Files::new();
    directory(&files, "");
    for name in ["a.key", "b.txt"] {
        files.write(name, name);
        write(&files, &format!("old-{name}"), name);
    }
    let rules = json!([{ "pattern": "*.key", "action": "deny" }]);
    let server = Server::start_with(files, filter(rules));
    let files = &server.files;
    let data = files.text("home/data");
    let bssh = |arguments: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bssh"));
        files.isolate(&mut command);
        let host = format!("{USER}@127.0.0.1:{}", server.address.port());
        command
            .args(["-F", "/dev/null", "-i", &files.text("id")])
            .args(["-o", "StrictHostKeyChecking=no"])
            .args([
                "-o",
                &format!("UserKnownHostsFile={}", files.text("known_hosts")),
            ])
            .args(["-H", &host])
            .args(arguments)
            .stdin(Stdio::null());
        run(command)
    };
    for (command, name, source, target) in [
        ("upload", "a.key", "a.key".into(), format!("{data}/a.key")),
        (
            "download",
            "a.key",
            format!("{data}/old-a.key"),
            files.text("got"),
        ),
        ("upload", "b.txt", "b.txt".into(), format!("{data}/b.txt")),
        (
            "download",
            "b.txt",
            format!("{data}/old-b.txt"),
            files.text("got"),
        ),
    ] {
        std::fs::create_dir_all(files.path("got")).unwrap();
        let (status, output, errors) = bssh(&[command, &source, &target]);
        let shown = output + &errors;
        if name == "a.key" {
            assert_ne!(status, Some(0), "{command}: {shown}");
            assert!(shown.contains("ermission denied"), "{command}: {shown}");
        } else {
            assert_eq!(status, Some(0), "{command}: {shown}");
        }
    }
    assert_eq!(
        all_names(&files.path("home/data")),
        ["b.txt", "old-a.key", "old-b.txt"]
    );
    let got = all_names(&files.path("got"));
    assert_eq!(got.len(), 1, "{got:?}");
}

/// The text about what the filter cannot do.
const LIMITS: &str = "The filter covers the built-in SFTP subsystem and the built-in SCP. \
    The server cannot look into programs that it starts: scp called by its path or inside a \
    longer command, sftp-server started as a command, rsync, cat, and everything in a shell. \
    Those have the rights of the account that runs the server. For rules that must hold for \
    commands and shells too, use the file permissions of the operating system.";

/// Words without the marks of Markdown, YAML comments and man pages.
fn words(text: &str) -> String {
    let mut text = text.to_string();
    for mark in ["`", "\\fB", "\\fR", "*", "\n# ", "\n  # "] {
        let replacement = if mark.starts_with('\n') { " " } else { "" };
        text = text.replace(mark, replacement);
    }
    let text = text.replace("\\-", "-");
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A command is not filtered, and the start and the documents say so.
#[test]
fn commands_are_not_filtered() {
    if !has_openssh() {
        return;
    }
    let files = Files::new();
    directory(&files, "");
    write(&files, "a.key", "secret");
    let rules = json!([{ "pattern": "*.key", "action": "deny" }]);
    let server = Server::start_with(files, filter(rules));
    let (status, output, _) = run(server.ssh(&[], "cat data/a.key"));
    assert_eq!((status, &*output), (Some(0), "secret"));
    server.log_with(LIMITS);

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for document in [
        "docs/security.md",
        "docs/architecture/server-configuration.md",
        "docs/audit-logging.md",
        "docs/man/bssh-server.8",
        "src/server/config/template.yaml",
    ] {
        let text = std::fs::read_to_string(root.join(document)).unwrap();
        assert!(words(&text).contains(LIMITS), "{document}");
    }
}
