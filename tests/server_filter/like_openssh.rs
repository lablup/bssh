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

//! What `scp -O` and `sftp` do with the server of OpenSSH, for each way to find
//! a file.

use std::os::unix::fs::{MetadataExt as _, symlink};
use std::process::Stdio;

use russh_sftp::protocol::{Packet, StatusCode};
use serde_json::json;

use super::bssh_server::{Files, Running, Server, has_openssh, run};
use super::robustness::{KINDS, assert_status, change, files, remote, words_of};
use super::{Sftp, content, directory, exists, filter, refused, works};

/// With the directories that it is in.
fn write_below(files: &Files, name: &str, content: &str) {
    std::fs::create_dir_all(files.path(name).parent().unwrap()).unwrap();
    files.write(name, content);
}

fn write(files: &Files, name: &str, content: &str) {
    write_below(files, &format!("home/data/{name}"), content);
}

/// A link is copied as what it leads to, by its own name.
#[test]
fn a_recursive_download_follows_links() {
    if !has_openssh() {
        return;
    }
    for kind in KINDS {
        let files = files();
        files.write("home/outside", "outside");
        write(&files, "secret.key", "secret");
        write(&files, "other/file", "other");
        write(&files, "tree/file", "content");
        write(&files, "tree/sub/inner", "inner");
        nix::unistd::mkfifo(&files.path("home/data/pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        for (target, name) in [
            ("file", "to-file"),
            ("to-file", "to-link"),
            ("sub", "to-sub"),
            ("../other", "to-other"),
            // Each of these comes back to a directory that is not finished.
            (".", "self"),
            ("..", "sub/up"),
            ("../tree", "../other/back"),
            ("round", "round"),
            // These are no files, or not for everybody.
            ("missing", "to-missing"),
            ("../pipe", "to-pipe"),
            ("../../outside", "to-outside"),
            ("../secret.key", "to-secret"),
        ] {
            symlink(target, files.path("home/data/tree").join(name)).unwrap();
        }
        let change = change(kind, &files);
        let server = Server::start_with(files, change);
        let source = format!("{{host}}:{}", remote(kind, "tree"));
        let (status, _, errors) = run(server.copy("scp", &["-O", "-r", &source, "."]));
        assert_eq!(status, Some(1), "{kind}: {errors}");

        let copy = |name: &str| {
            let path = server.files.path("tree").join(name);
            assert!(!path.is_symlink(), "{kind}: {name}");
            std::fs::read_to_string(path).ok()
        };
        for (name, expected) in [
            ("file", Some("content")),
            ("to-file", Some("content")),
            ("to-link", Some("content")),
            ("sub/inner", Some("inner")),
            ("to-sub/inner", Some("inner")),
            ("to-other/file", Some("other")),
            ("to-outside", (kind != "root").then_some("outside")),
            ("to-secret", (kind != "filter").then_some("secret")),
            ("self", None),
            ("sub/up", None),
            ("to-other/back", None),
            ("to-missing", None),
            ("to-pipe", None),
        ] {
            assert_eq!(copy(name).as_deref(), expected, "{kind}: {name}: {errors}");
        }
        for name in ["self", "sub/up", "to-other/back"] {
            assert!(!server.files.path("tree").join(name).exists(), "{name}");
        }
        let loops = &*words_of(nix::libc::ELOOP);
        let mut expected = vec![
            ("self", loops),
            ("sub/up", loops),
            ("to-sub/up", loops),
            ("to-other/back", loops),
            ("to-missing", "No such file or directory"),
            ("to-pipe", "Not a regular file"),
            // The filter cannot check it, so it refuses it.
            (
                "round",
                if kind == "filter" {
                    "Permission denied"
                } else {
                    loops
                },
            ),
        ];
        match kind {
            "root" => expected.push(("to-outside", "Permission denied")),
            "filter" => expected.push(("to-secret", "Permission denied")),
            _ => {}
        }
        for (name, reason) in &expected {
            assert!(
                errors.contains(&format!("/{name}: {reason}")),
                "{kind}: {name}: {errors}"
            );
        }
        let lines = errors.lines().filter(|line| line.starts_with("scp: "));
        assert_eq!(lines.count(), expected.len(), "{kind}: {errors}");
    }
}

/// The rules hold for the name of a link, for what it leads to, and for what is
/// in a directory behind it.
#[test]
fn rules_hold_for_links_in_a_recursive_download() {
    if !has_openssh() {
        return;
    }
    let files = files();
    write(&files, "tree/file", "content");
    write(&files, "private/file", "private");
    write(&files, "other/a.key", "key");
    write(&files, "other/b.txt", "text");
    for (target, name) in [
        ("file", "link.key"),
        ("../private", "to-private"),
        ("../private/file", "to-file"),
        ("../other", "to-other"),
    ] {
        symlink(target, files.path("home/data/tree").join(name)).unwrap();
    }
    let rules = json!([
        { "pattern": "*.key", "action": "deny" },
        { "path_prefix": files.text("home/data/private"), "action": "deny" },
    ]);
    let server = Server::start_with(files, filter(rules));
    let arguments = ["-O", "-r", "{host}:data/tree", "."];
    let (status, _, errors) = run(server.copy("scp", &arguments));
    assert_eq!(status, Some(1), "{errors}");
    let mut names = Vec::new();
    for name in ["tree", "tree/to-other"] {
        for entry in server.files.path(name).read_dir().unwrap() {
            names.push(entry.unwrap().file_name().into_string().unwrap());
        }
    }
    names.sort();
    assert_eq!(names, ["b.txt", "file", "to-other"], "{errors}");
    for name in ["link.key", "to-private", "to-file", "to-other/a.key"] {
        assert!(
            errors.contains(&format!("/{name}: Permission denied")),
            "{name}: {errors}"
        );
    }
}

#[test]
fn a_recursive_upload_can_give_a_new_name() {
    if !has_openssh() {
        return;
    }
    for kind in KINDS {
        let files = files();
        write_below(&files, "tree/sub/file", "content");
        directory(&files, "exists");
        write(&files, "file", "stays");
        let change = change(kind, &files);
        let server = Server::start_with(files, change);
        let upload = |options: &[&str], source: &str, target: &str| {
            // The shell of the server takes the quotes away.
            let target = format!("{{host}}:'{}'", remote(kind, target));
            let arguments = [&["-O", "-r"], options, &[source, &target]].concat();
            let (status, _, errors) = run(server.copy("scp", &arguments));
            (status, errors)
        };
        for options in [&[][..], &["-p"]] {
            for (target, copy) in [
                ("newname", "newname/sub/file"),
                ("exists", "exists/tree/sub/file"),
                (" two  spaces ", " two  spaces /sub/file"),
            ] {
                let (status, errors) = upload(options, "tree", target);
                assert_eq!(status, Some(0), "{kind}: {target:?}: {errors}");
                let found = content(&server.files, copy);
                assert_eq!(found.as_deref(), Some("content"), "{kind}: {copy:?}");
            }
            std::fs::remove_dir_all(server.files.path("home/data/newname")).unwrap();
        }
        // A directory does not replace a file.
        let (status, errors) = upload(&[], "tree", "file");
        assert_eq!(status, Some(1), "{kind}: {errors}");
        assert!(errors.contains("Not a directory"), "{kind}: {errors}");
        assert_eq!(content(&server.files, "file").unwrap(), "stays", "{kind}");
    }
}

/// Spaces at the start and the end of a name belong to it.
#[test]
fn names_keep_their_spaces() {
    if !has_openssh() {
        return;
    }
    let names = [" a", "b ", "  c  d  "];
    for kind in KINDS {
        let files = files();
        for name in names {
            write_below(&files, &format!("tree/{name}"), name);
            write_below(&files, &format!("tree2/{name}/{name}"), name);
        }
        let change = change(kind, &files);
        let server = Server::start_with(files, change);
        let target = format!("{{host}}:{}", remote(kind, ""));
        let arguments = ["-O", "-r", "tree", "tree2", &target];
        let (status, _, errors) = run(server.copy("scp", &arguments));
        assert_eq!(status, Some(0), "{kind}: {errors}");
        std::fs::create_dir(server.files.path("back")).unwrap();
        let source = format!("{{host}}:{}", remote(kind, "tree"));
        let (status, _, errors) = run(server.copy("scp", &["-O", "-r", &source, "back"]));
        assert_eq!(status, Some(0), "{kind}: {errors}");
        for name in names {
            for path in [
                format!("home/data/tree/{name}"),
                format!("home/data/tree2/{name}/{name}"),
                format!("back/tree/{name}"),
            ] {
                let found = std::fs::read_to_string(server.files.path(&path));
                assert_eq!(found.ok().as_deref(), Some(name), "{kind}: {path:?}");
            }
        }
    }
}

fn two_strings(first: &str, second: &str) -> Vec<u8> {
    let string = |text: &str| {
        let length = u32::try_from(text.len()).unwrap();
        [&length.to_be_bytes(), text.as_bytes()].concat()
    };
    [string(first), string(second)].concat()
}

async fn posix_rename(
    sftp: &Sftp,
    old: &str,
    new: &str,
) -> Result<(), russh_sftp::client::error::Error> {
    let data = two_strings(old, new);
    let reply = sftp.extended("posix-rename@openssh.com", data).await?;
    match reply {
        Packet::Status(status) if status.status_code == StatusCode::Ok => Ok(()),
        Packet::Status(status) => Err(status.into()),
        other => panic!("{other:?}"),
    }
}

/// Only the extension replaces what has the new name.
#[tokio::test(flavor = "multi_thread")]
async fn a_rename_replaces_nothing() {
    for kind in KINDS {
        let files = files();
        for name in ["file", "target", "directory/file"] {
            write(&files, name, name);
        }
        directory(&files, "empty");
        symlink("missing", files.path("home/data/link")).unwrap();
        let change = change(kind, &files);
        let server = Server::start_with(files, change);
        let sftp = Sftp::start(&server).await;
        let path = |name: &str| match kind {
            "root" => format!("/{name}"),
            _ => server.files.text(&format!("home/data/{name}")),
        };
        for (old, new) in [
            ("file", "target"),
            ("file", "file"),
            ("file", "link"),
            ("file", "directory"),
            ("link", "target"),
            ("directory", "empty"),
            ("directory", "link"),
        ] {
            let what = format!("{kind}: {old} to {new}");
            let result = sftp.rename(path(old), path(new)).await;
            assert_status(&what, result, StatusCode::Failure);
        }
        for name in ["file", "target", "directory/file"] {
            let found = content(&server.files, name);
            assert_eq!(found.as_deref(), Some(name), "{kind}");
        }
        assert!(server.files.path("home/data/link").is_symlink(), "{kind}");
        let missing = sftp.rename(path("missing"), path("new")).await;
        assert_status(kind, missing, StatusCode::NoSuchFile);

        let inode = |name: &str| {
            let path = server.files.path("home/data").join(name);
            path.symlink_metadata().unwrap().ino()
        };
        for (old, new) in [("file", "new"), ("link", "link-2"), ("directory", "moved")] {
            let before = inode(old);
            works(old, sftp.rename(path(old), path(new)).await);
            assert!(!exists(&server.files, old), "{kind}: {old}");
            assert_eq!(inode(new), before, "{kind}: {old}");
        }

        works(
            kind,
            posix_rename(&sftp, &path("new"), &path("target")).await,
        );
        assert!(!exists(&server.files, "new"), "{kind}");
        assert_eq!(content(&server.files, "target").unwrap(), "file", "{kind}");
        works(
            kind,
            posix_rename(&sftp, &path("moved"), &path("empty")).await,
        );
        assert!(exists(&server.files, "empty/file"), "{kind}");
        let result = posix_rename(&sftp, &path("target"), &path("empty")).await;
        assert_status(kind, result, StatusCode::Failure);
        let half = path("target").into_bytes();
        let reply = sftp.extended("posix-rename@openssh.com", half).await;
        assert!(
            matches!(&reply, Ok(Packet::Status(status)) if status.status_code == StatusCode::BadMessage),
            "{kind}: {reply:?}"
        );
    }
}

/// What the extension replaces is gone, as after a removal.
#[tokio::test(flavor = "multi_thread")]
async fn rules_hold_for_a_rename_that_replaces() {
    let files = files();
    for name in ["file", "no-delete", "target", "no-rename", "big"] {
        write(&files, name, name);
    }
    write(&files, "big", &"x".repeat(100));
    let deny = |operation: &str| {
        let pattern = format!("no-{operation}*");
        json!({ "pattern": pattern, "operations": [operation], "action": "deny" })
    };
    let rules = json!([
        deny("delete"),
        deny("rename"),
        deny("upload"),
        { "min_size": 50, "operations": ["delete"], "action": "deny" },
    ]);
    let server = Server::start_with(files, filter(rules));
    let sftp = Sftp::start(&server).await;
    let path = |name: &str| server.files.text(&format!("home/data/{name}"));
    for (old, new) in [
        ("file", "no-delete"),
        ("file", "no-rename"),
        ("file", "no-upload"),
        ("file", "big"),
        ("no-delete", "target"),
        ("no-rename", "target"),
    ] {
        let what = format!("{old} to {new}");
        refused(&what, posix_rename(&sftp, &path(old), &path(new)).await);
        assert!(exists(&server.files, old), "{what}");
    }
    assert_eq!(content(&server.files, "target").unwrap(), "target");
    // Nothing is removed there.
    let new = path("no-delete-new");
    works("a new name", posix_rename(&sftp, &path("file"), &new).await);
    works(
        "replace",
        posix_rename(&sftp, &path("target"), &path("target")).await,
    );
}

/// `sftp` uses the extension if the server has it, and the request of the
/// protocol with `rename -l`.
#[test]
fn sftp_can_replace_a_file_with_rename() {
    if !has_openssh() {
        return;
    }
    let files = files();
    for name in ["one", "two", "three"] {
        write(&files, name, name);
    }
    let server = Server::start_with(files, json!({}));
    let batch = |commands: &str| {
        std::fs::write(server.files.path("batch"), commands).unwrap();
        let mut sftp = server.copy("sftp", &["-b", "batch", "{host}:data"]);
        sftp.stdin(Stdio::null());
        Running::start(sftp).finish()
    };
    assert!(batch("rename one two\n").status.success());
    assert_eq!(content(&server.files, "two").unwrap(), "one");
    assert!(!batch("rename -l two three\n").status.success());
    assert_eq!(content(&server.files, "two").unwrap(), "one");
    assert_eq!(content(&server.files, "three").unwrap(), "three");
    assert!(batch("rename -l two four\n").status.success());
    assert_eq!(content(&server.files, "four").unwrap(), "one");
}

/// One line for each event, also if a command has many or is a whole script.
#[test]
fn commands_in_the_log_are_short() {
    if !has_openssh() {
        return;
    }
    let server = Server::start_prepared(files(), json!({}), |program| {
        program.arg("-v");
    });
    let rest = format!(" \u{1b}[2J\u{7}# {}", "x".repeat(20_000));
    let lines = format!("\n# INFO forged{rest}");
    let path = format!(" 'a{rest}'");
    for (command, rest, expected) in [
        ("echo done #", &rest, 0),
        ("echo done | cat #", &rest, 0),
        ("echo done > copy #", &rest, 0),
        ("echo done", &lines, 0),
        ("scp", &lines, 1),
        ("scp -f missing", &lines, 1),
        ("scp -f", &path, 1),
        ("scp -t", &path, 0),
    ] {
        let (status, _, errors) = run(server.ssh(&["-n"], &format!("{command}{rest}")));
        assert_eq!(status, Some(expected), "{command}: {errors}");
    }
    let (status, ..) = run(server.ssh(&["-n", "-s"], &format!("other{lines}")));
    assert_ne!(status, Some(0));
    let log = server.log_until(|log| log.contains("Rejecting the subsystem"));
    assert!(log.contains("echo done"), "{log}");
    for line in log.lines() {
        assert!(line.len() < 2_000, "{} bytes: {}", line.len(), &line[..200]);
        assert!(!line.trim_start().starts_with("# INFO"), "{line}");
        assert!(!line.contains("\u{1b}[2J"), "{line:?}");
    }
}

/// The same for a path of `sftp` that is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_link_in_the_log_is_short() {
    let files = files();
    let change = change("root", &files);
    let server = Server::start_with(files, change);
    let sftp = Sftp::start(&server).await;
    // The target comes first, as OpenSSH sends it.
    let up = "../".repeat(20_000);
    let result = sftp.symlink(up, format!("/{}", "x/".repeat(10_000))).await;
    assert_status("link", result, StatusCode::PermissionDenied);
    let log = server.log_until(|log| log.contains("escapes chroot"));
    for line in log.lines() {
        assert!(line.len() < 2_000, "{} bytes: {}", line.len(), &line[..200]);
    }
}
