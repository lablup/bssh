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

use std::path::Path;

use super::*;
use crate::server::sftp::SftpHandler;
use crate::shared::auth_types::UserInfo;

/// What a server finds for `pattern` when sessions start in `directory`. With
/// `is_root`, it is also the root directory.
async fn list(directory: &Path, is_root: bool, pattern: &str) -> Listing {
    let (client, server) = tokio::io::duplex(1 << 16);
    let root = is_root.then(|| directory.to_path_buf());
    let handler = SftpHandler::new(UserInfo::new("user"), root, directory.to_path_buf());
    crate::server::sftp_loop::run(server, handler).await;
    let sftp = SftpClient::new(client).await.unwrap();
    find(&sftp, pattern).await.unwrap()
}

fn listing(files: &[&str], directories: usize) -> Listing {
    Listing {
        files: files.iter().map(|file| file.to_string()).collect(),
        directories,
        ..Default::default()
    }
}

#[tokio::test]
async fn a_pattern_finds_files_with_any_name_and_no_directories() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for name in ["my logs", "my logs/old.log", "logs"] {
        std::fs::create_dir(root.join(name)).unwrap();
    }
    for name in [
        "my logs/a.log",
        "my logs/b c.log",
        "my logs/*",
        "-l.txt",
        "my",
        "logs/x.log",
        "logs/.hidden",
    ] {
        std::fs::write(root.join(name), "").unwrap();
    }
    for (pattern, files, directories) in [
        (
            "my logs/*.log",
            &["my logs/a.log", "my logs/b c.log"][..],
            1,
        ),
        ("my\\ logs/?.log", &["my logs/a.log"], 0),
        ("my logs/[a-b]*c.log", &["my logs/b c.log"], 0),
        ("my logs/\\*", &["my logs/*"], 0),
        ("-*.txt", &["-l.txt"], 0),
        ("my log*", &[], 1),
        ("missing*", &[], 0),
        ("missing*\\", &[], 0),
        ("~/my logs/a.*", &[], 0),
        // `my` is a file, and only one of the directories has this file.
        ("*/x.log", &["logs/x.log"], 0),
        (
            "*/*.log",
            &["logs/x.log", "my logs/a.log", "my logs/b c.log"],
            1,
        ),
        ("l*/", &[], 1),
        ("logs/.*", &["logs/.hidden"], 0),
        // Never the directory itself or its parent.
        (".*/my", &[], 0),
        ("logs/.[.]/my logs/*", &[], 0),
        ("logs/\\.\\./m*", &[], 0),
    ] {
        let mut found = list(&root, false, pattern).await;
        // A directory that the pattern names and that is missing has a reason.
        if pattern.starts_with('~') {
            assert_eq!(found.unreadable.len(), 1, "{found:?}");
            found.unreadable.clear();
        }
        assert_eq!(found, listing(files, directories), "{pattern}");

        let absolute = format!("{}/{pattern}", root.display());
        let expected: Vec<_> = files
            .iter()
            .map(|file| format!("{}/{file}", root.display()))
            .collect();
        assert_eq!(list(&root, false, &absolute).await.files, expected);
        let expected: Vec<_> = files.iter().map(|file| format!("/{file}")).collect();
        let found = list(&root, true, &format!("/{pattern}")).await;
        assert_eq!(found.files, expected, "{pattern}");
    }
}

#[tokio::test]
async fn links_pipes_and_strange_names_are_told_apart() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::create_dir(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/a.log"), "").unwrap();
    std::fs::write(root.join("b\x1b[2J.log"), "").unwrap();
    for (link, target) in [("link", "sub"), ("c.log", "sub/a.log"), ("d.log", "none")] {
        std::os::unix::fs::symlink(target, root.join(link)).unwrap();
    }
    nix::unistd::mkfifo(&root.join("e.log"), nix::sys::stat::Mode::S_IRUSR).unwrap();

    let found = list(root, false, "*.log").await;
    assert_eq!(found.files, ["c.log", "d.log"]);
    assert_eq!(found.ignored, ["b\x1b[2J.log", "e.log"]);
    assert_eq!(list(root, false, "l*/*.log").await.files, ["link/a.log"]);
}

#[tokio::test]
async fn a_directory_that_cannot_be_read_has_a_reason() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("file"), "").unwrap();
    for pattern in ["none/*", "file/*"] {
        let found = list(directory.path(), false, pattern).await;
        assert!(found.files.is_empty());
        assert_eq!(found.unreadable.len(), 1, "{pattern}");
        let name = pattern.split('/').next().unwrap();
        assert!(found.unreadable[0].starts_with(name), "{found:?}");
    }
}

/// Each directory is small enough, but there are many of them.
#[tokio::test]
async fn names_of_all_directories_together_have_a_limit() {
    let directory = tempfile::tempdir().unwrap();
    let parent = "x".repeat(200);
    for index in 0..60 {
        let path = directory.path().join(format!("{parent}{index}"));
        std::fs::create_dir(&path).unwrap();
        for file in 0..100 {
            std::fs::write(path.join(file.to_string()), "").unwrap();
        }
    }
    let list = async |pattern| {
        let (client, server) = tokio::io::duplex(1 << 16);
        let home = directory.path().to_path_buf();
        let handler = SftpHandler::new(UserInfo::new("user"), None, home);
        crate::server::sftp_loop::run(server, handler).await;
        find(&SftpClient::new(client).await.unwrap(), pattern).await
    };
    assert_eq!(list("*/1*").await.unwrap().files.len(), 60 * 11);
    let error = list("*/*").await.unwrap_err().to_string();
    assert!(error.contains("too many names"), "{error}");
}

#[test]
fn components_match_as_in_a_shell() {
    for (pattern, name) in [
        ("*", "\u{65e5}\u{672c} \u{8a9e}.log"),
        ("*a*b*", "xaabab"),
        ("**", "a"),
        (".*c", ".bashrc"),
        ("[[:alpha:]]x", "bx"),
        ("[]a]x", "]x"),
        ("[[]x", "[x"),
        ("[\\]]x", "]x"),
        ("[a", "[a"),
        ("a\\?", "a?"),
        ("[a-c]", "b"),
        ("[a-]", "-"),
        ("[!a-c]", "d"),
        ("[^a]", "\u{65e5}"),
        ("[!]]", "a"),
        ("[a-c[:digit:]_]", "7"),
        ("[\u{3041}-\u{3096}]", "\u{3042}"),
    ] {
        assert!(component_matches(pattern, name), "{pattern} {name}");
    }
    for (pattern, name) in [
        ("*.log", ".log"),
        ("*.log", "a.txt"),
        ("*", ".profile"),
        ("[!a]*", ".profile"),
        ("[.]*", ".profile"),
        (".*", ".."),
        (".*", "."),
        ("a?b", "ab"),
        ("[a]", "ab"),
        ("[a]", "b"),
        ("[!a]", "a"),
        ("[!]]", "]"),
        ("[a-c]", "d"),
        ("[c-a]", "b"),
        ("[a-c]", "B"),
        ("[[:digit:]]", "\u{0667}"),
        ("[[:unknown:]]", "a"),
        ("\\*", "a"),
    ] {
        assert!(!component_matches(pattern, name), "{pattern} {name}");
    }
}
