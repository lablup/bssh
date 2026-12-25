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

//! File transfers with several hosts and files: the names of the results, the
//! types of remote paths, and missing directories. Also how nodes with the same
//! address are named, and a closed standard output. All with the real program.

#![cfg(unix)]

#[path = "common/client.rs"]
mod client;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Instant;

use client::{Client, LIMIT, pause};
use russh::keys::PrivateKey;
use ssh_server::{Log, TestServer, new_key};
use terminal::{Reply, Workspace};
use unused_port::{is_taken, unused_port};

/// Hosts `a` and `b`, which have the directories `a` and `b` as SFTP root.
struct Setup {
    work: Workspace,
    ports: [u16; 2],
    /// What the servers received.
    log: Log,
}

type Outcome = (Option<i32>, String, String);

fn write(path: PathBuf, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

/// The files below `directory` with their content, and the empty directories.
fn tree(directory: &Path) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if entry.path().is_dir() {
            let below = tree(&entry.path());
            if below.is_empty() {
                entries.push((format!("{name}/"), String::new()));
            }
            let below = below.into_iter();
            entries.extend(below.map(|(path, content)| (format!("{name}/{path}"), content)));
        } else {
            let content = std::fs::read_to_string(entry.path()).unwrap();
            entries.push((name, content));
        }
    }
    entries.sort();
    entries
}

fn assert_tree(directory: &Path, expected: &[(&str, &str)], context: &dyn std::fmt::Debug) {
    let mut expected: Vec<_> = expected
        .iter()
        .map(|(name, content)| (name.to_string(), content.to_string()))
        .collect();
    expected.sort();
    assert_eq!(tree(directory), expected, "{context:#?}");
}

impl Setup {
    async fn new() -> Self {
        let work = Workspace::new();
        work.write_key("id", &new_key());
        let mut ports = [0; 2];
        let log = Log::default();
        for (name, port) in ["a", "b"].iter().zip(&mut ports) {
            let root = work.root.join(name);
            write(root.join("data.txt"), &format!("data of {name}"));
            write(root.join("logs/one.log"), &format!("one of {name}"));
            write(root.join("logs/two.log"), &format!("two of {name}"));
            write(root.join("logs/sub/three.log"), &format!("three of {name}"));
            let server = TestServer {
                files: Some(root.canonicalize().unwrap()),
                log: Log::clone(&log),
                ..Default::default()
            };
            *port = server.start().await;
        }
        let hosts = [("a", ports[0]), ("b", ports[1])];
        work.config(&hosts, "    IdentityFile ~/id\n    IdentitiesOnly yes");
        Self { work, ports, log }
    }

    async fn run(&self, args: &[&str]) -> Outcome {
        let (code, stdout, stderr) = Client::start(&self.work, args).finish().await;
        (code, String::from_utf8(stdout).unwrap(), stderr)
    }

    /// Download `source` from `hosts` into a new directory.
    async fn download(&self, hosts: &str, options: &[&str], source: &str) -> (Outcome, PathBuf) {
        let output = self.work.root.join("output");
        let _ = std::fs::remove_dir_all(&output);
        std::fs::create_dir(&output).unwrap();
        let args = [&["-H", hosts, "download"], options, &[source, "output"]].concat();
        (self.run(&args).await, output)
    }
}

/// The user may name any own file, and people write names in their language.
#[tokio::test(flavor = "multi_thread")]
async fn usual_paths_are_accepted() {
    let setup = Setup::new().await;
    write(setup.work.root.join("a..b"), "local");
    std::fs::create_dir(setup.work.root.join("here")).unwrap();
    for (source, destination) in [
        ("a..b", "/one"),
        ("here/../a..b", "/자료 é+#1%.txt"),
        ("here//../a..b", "/three"),
    ] {
        let (code, stdout, stderr) = setup.run(&["-H", "a", "upload", source, destination]).await;
        assert_eq!(code, Some(0), "{source}: {stdout}{stderr}");
        let copy = setup.work.root.join("a").join(&destination[1..]);
        assert_eq!(std::fs::read_to_string(copy).unwrap(), "local");
    }
    let args = ["-H", "a", "download", "/one", "here/../new"];
    let (code, stdout, stderr) = setup.run(&args).await;
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert_eq!(tree(&setup.work.root.join("new")).len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_download_has_its_own_file() {
    let setup = Setup::new().await;
    let [a, b] = setup.ports;
    // The same address with other ports, with other users, and the same twice.
    let two_ports = "a,b".to_string();
    let two_users = format!("x@127.0.0.1:{a},y@127.0.0.1:{a},b");
    let twice = format!("a,tester@127.0.0.1:{a}");
    // Addresses that occur once
    let single = format!("tester@127.0.0.1:{a},tester@localhost:{b}");
    for (hosts, files, directories, servers) in [
        (
            two_ports,
            vec![format!("127.0.0.1_{a}"), format!("127.0.0.1_{b}")],
            vec![
                format!("tester@127.0.0.1:{a}"),
                format!("tester@127.0.0.1:{b}"),
            ],
            &["a", "b"][..],
        ),
        (
            two_users,
            vec![
                format!("x@127.0.0.1_{a}"),
                format!("y@127.0.0.1_{a}"),
                format!("127.0.0.1_{b}"),
            ],
            vec![
                format!("x@127.0.0.1:{a}"),
                format!("y@127.0.0.1:{a}"),
                format!("tester@127.0.0.1:{b}"),
            ],
            &["a", "a", "b"],
        ),
        (
            twice,
            vec![
                format!("tester@127.0.0.1_{a}"),
                format!("tester@127.0.0.1_{a}_2"),
            ],
            vec![
                format!("tester@127.0.0.1:{a}"),
                format!("tester@127.0.0.1:{a}_2"),
            ],
            &["a", "a"],
        ),
        (
            single,
            vec!["127.0.0.1".to_string(), "localhost".to_string()],
            vec![
                format!("tester@127.0.0.1:{a}"),
                format!("tester@localhost:{b}"),
            ],
            &["a", "b"],
        ),
    ] {
        for (options, source, paths) in [
            (&[][..], "/data.txt", &[("data.txt", "data")][..]),
            // A file is copied as without `-r`.
            (&["-r"], "/data.txt", &[("data.txt", "data")]),
            (
                &[],
                "/logs/*.log",
                &[("one.log", "one"), ("two.log", "two")],
            ),
            (
                &["-r"],
                "/logs",
                &[
                    ("one.log", "one"),
                    ("two.log", "two"),
                    ("sub/three.log", "three"),
                ],
            ),
        ] {
            let (outcome, output) = setup.download(&hosts, options, source).await;
            assert_eq!(outcome.0, Some(0), "{hosts} {source}: {outcome:#?}");
            let is_directory = source == "/logs";
            let mut expected = Vec::new();
            for (index, server) in servers.iter().enumerate() {
                for (path, content) in paths {
                    let name = if is_directory {
                        format!("{}/{path}", directories[index])
                    } else {
                        format!("{}_{path}", files[index])
                    };
                    expected.push((name, format!("{content} of {server}")));
                }
            }
            expected.sort();
            assert_eq!(tree(&output), expected, "{hosts} {source}: {outcome:#?}");
        }

        // `--output-dir` uses the same names.
        let output = setup.work.root.join("results");
        let _ = std::fs::remove_dir_all(&output);
        let args = ["-H", &hosts, "--output-dir", "results", "both"];
        let outcome = setup.run(&args).await;
        assert_eq!(outcome.0, Some(0), "{outcome:#?}");
        let mut names: Vec<_> = tree(&output)
            .into_iter()
            .filter_map(|(name, _)| {
                // The time stands between the name and the extension.
                let name = name.strip_suffix(".stdout")?;
                let parts: Vec<_> = name.rsplitn(3, '_').collect();
                Some(parts[2].to_string())
            })
            .collect();
        names.sort();
        let mut expected = files.clone();
        expected.sort();
        assert_eq!(names, expected, "{hosts}: {outcome:#?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directory_needs_an_option() {
    let setup = Setup::new().await;
    let (outcome, output) = setup.download("a,b", &[], "/logs").await;
    assert_eq!(outcome.0, Some(1));
    let message = "/logs is a directory. Use -r to download it";
    assert_eq!(outcome.1.matches(message).count(), 2, "{outcome:#?}");
    assert_tree(&output, &[], &outcome);
    // Each host is asked for the type of its own path.
    std::fs::remove_dir_all(setup.work.root.join("b/logs")).unwrap();
    write(setup.work.root.join("b/logs"), "a file");
    let (outcome, output) = setup.download("a,b", &["-r"], "/logs").await;
    assert_eq!(outcome.0, Some(0), "{outcome:#?}");
    let [a, b] = setup.ports;
    let directory = |name: &str| format!("tester@127.0.0.1:{a}/{name}");
    let expected = [
        (&*directory("one.log"), "one of a"),
        (&*directory("two.log"), "two of a"),
        (&*directory("sub/three.log"), "three of a"),
        (&*format!("127.0.0.1_{b}_logs"), "a file"),
    ];
    assert_tree(&output, &expected, &outcome);

    std::fs::remove_file(setup.work.root.join("b/logs")).unwrap();
    let (outcome, _) = setup.download("a,b", &["-r"], "/logs").await;
    assert_eq!(outcome.0, Some(1), "{outcome:#?}");
    assert!(outcome.1.contains("1 successful"), "{outcome:#?}");
    assert!(outcome.1.contains("1 failed"), "{outcome:#?}");
    assert!(
        outcome.1.contains("Cannot find out what /logs is"),
        "{outcome:#?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pattern_without_files_has_a_reason() {
    let setup = Setup::new().await;
    for (pattern, message) in [
        (
            "/logs/*.txt",
            "No files found matching pattern: /logs/*.txt",
        ),
        (
            "/none/*.txt",
            "Cannot list files matching pattern /none/*.txt",
        ),
        ("/l*s", "Use -r with the path of a directory to download it"),
    ] {
        let (outcome, output) = setup.download("a", &[], pattern).await;
        assert_eq!(outcome.0, Some(1), "{outcome:#?}");
        let text = format!("{}{}", outcome.1, outcome.2);
        assert!(text.contains(message), "{pattern}: {outcome:#?}");
        assert_tree(&output, &[], &outcome);
    }
}

/// Names that a server sends for the files of one directory.
#[tokio::test(flavor = "multi_thread")]
async fn names_from_a_server_neither_collide_nor_lead_elsewhere() {
    for (names, is_refused) in [
        // The same file on some file systems, and two on others.
        (&["a.log", "A.log"][..], cfg!(target_os = "macos")),
        (&["\u{e9}.log", "e\u{301}.log"], cfg!(target_os = "macos")),
        (&["a.log", "a.log"], true),
        (&["a.log", "../evil.log"], true),
        (&["a.log", "/tmp/evil.log"], true),
    ] {
        let server = TestServer {
            names,
            ..Default::default()
        };
        let work = ssh_server::workspace(server.start().await, 1);
        std::fs::create_dir(work.root.join("output")).unwrap();
        let run = async |args: &[&str]| {
            let args = [&["-H", "a", "download"], args, &["output"]].concat();
            let (code, stdout, stderr) = Client::start(&work, &args).finish().await;
            (code, String::from_utf8(stdout).unwrap() + &stderr)
        };
        let (code, output) = run(&["-r", "/logs"]).await;
        let expected = if is_refused { 1 } else { 0 };
        assert_eq!(code, Some(expected), "{names:?}: {output}");
        if names[1].ends_with("evil.log") {
            assert!(!output.contains("Successfully"), "{output}");
        } else if is_refused {
            assert!(
                output.contains("would be saved under the same name"),
                "{output}"
            );
        }
        // Only what was asked for may appear.
        assert!(!work.root.join("evil.log").exists());
        assert!(!work.root.join("output/evil.log").exists());
        for (name, content) in tree(&work.root.join("output")) {
            let is_first = content == format!("/logs/{}", names[0]) || name.ends_with('/');
            assert!(is_first || !is_refused, "{name}: {content}");
        }

        let (code, output) = run(&["/logs/*.log"]).await;
        // A name that is there twice is one file for a pattern.
        let expected = i32::from(is_refused && names[1] != "a.log");
        assert_eq!(code, Some(expected), "{names:?}: {output}");
        assert!(!work.root.join("evil.log").exists());
        // The files of a pattern are in order, and the first one is kept.
        let first = format!("/logs/{}", names.iter().min().unwrap());
        for (name, content) in tree(&work.root.join("output")) {
            let is_first = name.contains('/') || content == first;
            assert!(is_first || !is_refused, "{name}: {content}");
        }
    }
}

/// A name with a line break could show a message that bssh did not write.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_in_an_error_stays_on_its_line() {
    let server = TestServer {
        names: &["a\nforged.log", "a\nforged.log"],
        ..Default::default()
    };
    let work = ssh_server::workspace(server.start().await, 1);
    let args = ["-H", "a", "download", "-r", "/logs", "output"];
    let (code, stdout, stderr) = Client::start(&work, &args).finish().await;
    let shown = String::from_utf8(stdout).unwrap() + &stderr;
    assert_eq!(code, Some(1), "{shown}");
    assert!(shown.contains("/logs/a\\nforged.log and "), "{shown}");
    let is_forged = |line: &str| line.trim_start().starts_with("forged");
    assert!(!shown.lines().any(is_forged), "{shown}");
}

/// Files such as those in `/proc` say that they have no size.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_without_a_size_is_complete() {
    let server = TestServer {
        names: &[ssh_server::UNSIZED],
        ..Default::default()
    };
    let work = ssh_server::workspace(server.start().await, 1);
    let source = format!("/logs/{}", ssh_server::UNSIZED);
    for args in [&[source.as_str()][..], &["/logs/*"], &["-r", "/logs"]] {
        let output = work.root.join("output");
        std::fs::create_dir(&output).unwrap();
        let args = [&["-H", "a", "download"], args, &["output"]].concat();
        let (code, _, stderr) = Client::start(&work, &args).finish().await;
        assert_eq!(code, Some(0), "{args:?}: {stderr}");
        let contents: Vec<_> = tree(&output).into_iter().map(|file| file.1).collect();
        assert_eq!(contents, [source.as_str()], "{args:?}");
        std::fs::remove_dir_all(output).unwrap();
    }
}

fn make_fifo(path: &Path) {
    let made = Command::new("mkfifo").arg(path).status().unwrap();
    assert!(made.success());
}

/// Links could lead anywhere, and a pipe may never end.
#[tokio::test(flavor = "multi_thread")]
async fn links_and_special_files_are_left_out_with_a_message() {
    let setup = Setup::new().await;
    let logs = setup.work.root.join("a/logs");
    std::os::unix::fs::symlink("one.log", logs.join("link.log")).unwrap();
    std::os::unix::fs::symlink("nothing", logs.join("sub/broken.log")).unwrap();
    std::os::unix::fs::symlink("..", logs.join("sub/up")).unwrap();
    make_fifo(&logs.join("pipe"));

    let ((code, stdout, stderr), output) = setup.download("a,b", &["-r"], "logs").await;
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    let warnings: Vec<_> = stderr.lines().filter(|l| l.contains("Warning")).collect();
    assert_eq!(warnings.len(), 1, "{stderr}");
    assert!(warnings[0].contains("4 links or special files"), "{stderr}");
    let port = setup.ports[0].to_string();
    assert!(warnings[0].contains(&port), "{stderr}");
    assert_eq!(tree(&output).len(), 6, "{:?}", tree(&output));

    for options in [&[][..], &["-r"]] {
        let ((code, stdout, stderr), output) = setup.download("a", options, "logs/pipe").await;
        let shown = stdout + &stderr;
        assert_eq!(code, Some(1), "{options:?}: {shown}");
        assert!(shown.contains("not a regular file"), "{options:?}: {shown}");
        assert!(tree(&output).is_empty(), "{options:?}: {:?}", tree(&output));
    }

    let source = setup.work.root.join("a/logs");
    let source = source.canonicalize().unwrap();
    let args = ["-H", "b", "upload", "-r", source.to_str().unwrap(), "copy"];
    let (code, stdout, stderr) = setup.run(&args).await;
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stderr.contains("Warning: 4 links or special files"),
        "{stderr}"
    );
    assert_eq!(tree(&setup.work.root.join("b/copy")).len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_error_names_the_file_in_the_directory() {
    let setup = Setup::new().await;
    let secret = setup.work.root.join("a/logs/sub/three.log");
    let set_mode = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&secret, mode).unwrap();
    };
    set_mode(0);
    if std::fs::File::open(&secret).is_err() {
        let ((code, stdout, stderr), _) = setup.download("a", &["-r"], "logs").await;
        let shown = stdout + &stderr;
        assert_eq!(code, Some(1), "{shown}");
        assert!(shown.contains("logs/sub/three.log: "), "{shown}");
    }
    set_mode(0o600);

    // A local directory where a file should go.
    let ((code, _, stderr), output) = setup.download("a", &["-r"], "logs").await;
    assert_eq!(code, Some(0), "{stderr}");
    let host = std::fs::read_dir(&output).unwrap().next().unwrap().unwrap();
    let taken = host.path().join("one.log");
    std::fs::remove_file(&taken).unwrap();
    std::fs::create_dir(&taken).unwrap();
    let (code, stdout, stderr) = setup
        .run(&["-H", "a", "download", "-r", "logs", "output"])
        .await;
    let shown = stdout + &stderr;
    assert_eq!(code, Some(1), "{shown}");
    assert!(shown.contains("one.log: "), "{shown}");
    assert!(taken.is_dir());
}

/// The path limit of the system is the only one.
#[tokio::test(flavor = "multi_thread")]
async fn a_deep_tree_is_downloaded() {
    const LEVELS: usize = 300;
    let setup = Setup::new().await;
    let mut deep = setup.work.root.join("a/deep");
    deep.extend(std::iter::repeat_n("d", LEVELS));
    write(deep.join("file"), "deep");
    let ((code, stdout, stderr), output) = setup.download("a", &["-r"], "deep").await;
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    let files = tree(&output);
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].0.matches("d/").count(), LEVELS);
    assert_eq!(files[0].1, "deep");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_creates_missing_directories() {
    let setup = Setup::new().await;
    let root = &setup.work.root;
    for name in ["tree/top.log", "tree/other.log", "tree/sub/deep/x.log"] {
        write(root.join(name), name);
    }
    let top = ("top.log", "tree/top.log");
    let other = ("other.log", "tree/other.log");
    let deep = ("sub/deep/x.log", "tree/sub/deep/x.log");
    for (args, below, expected) in [
        (&["tree/top.log", "/new/dir/"][..], "new/dir", &[top][..]),
        (&["tree/top.log", "/new/dir/top.log"], "new/dir", &[top]),
        (&["tree/top.log", "new/dir/"], "new/dir", &[top]),
        (&["tree/top.log", "~/new/dir/"], "new/dir", &[top]),
        (&["tree/*.log", "/new/"], "new", &[top, other]),
        (&["tree/*.log", "/new"], "new", &[top, other]),
        (&["-r", "tree", "/new/"], "new", &[top, other, deep]),
        (&["-r", "tree", "/new"], "new", &[top, other, deep]),
        (
            &["-r", "tree/sub", "/new"],
            "new",
            &[("deep/x.log", deep.1)],
        ),
        (&["-r", "tree/*", "/new"], "new", &[top, other, deep]),
    ] {
        let outcome = setup.run(&[&["-H", "a,b", "upload"], args].concat()).await;
        assert_eq!(outcome.0, Some(0), "{args:?}: {outcome:#?}");
        for host in ["a", "b"] {
            assert_tree(&root.join(host).join(below), expected, &(args, &outcome));
            let created = root.join(host).join(below.split('/').next().unwrap());
            std::fs::remove_dir_all(created).unwrap();
        }
    }

    // One file needs only one login, which may ask for a one-time code.
    let connections = || {
        let log = std::mem::take(&mut *setup.log.lock().unwrap());
        log.iter().filter(|event| *event == "connected").count()
    };
    connections();
    let args = ["-H", "a", "upload", "tree/top.log", "/one/dir/"];
    let outcome = setup.run(&args).await;
    assert_eq!(outcome.0, Some(0), "{outcome:#?}");
    assert_eq!(connections(), 1, "{outcome:#?}");

    // The reason is shown, and the other host is not affected.
    write(root.join("a/new"), "a file");
    let args = ["-H", "a,b", "upload", "tree/*.log", "/new/dir/"];
    let outcome = setup.run(&args).await;
    assert_eq!(outcome.0, Some(1), "{outcome:#?}");
    let message = "Cannot create the remote directory /new: it exists and is not a directory";
    assert!(outcome.1.contains(message), "{outcome:#?}");
    assert_tree(&root.join("b/new/dir"), &[top, other], &outcome);
    for text in [
        "2 nodes",
        "2 files",
        "2 transfers successful",
        "2 transfers failed",
    ] {
        assert!(outcome.1.contains(text), "{text}: {outcome:#?}");
    }
    let args = ["-H", "a", "upload", "tree/top.log", "/new/dir/"];
    let outcome = setup.run(&args).await;
    assert_eq!(outcome.0, Some(1), "{outcome:#?}");
    assert!(outcome.1.contains(message), "{outcome:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn two_files_with_the_same_target_are_refused() {
    let setup = Setup::new().await;
    let root = &setup.work.root;
    write(root.join("sub/a.log"), "first");
    write(root.join("sub2/a.log"), "second");
    let args = ["-H", "a", "upload", "*/a.log", "/new/"];
    let outcome = setup.run(&args).await;
    assert_eq!(outcome.0, Some(1), "{outcome:#?}");
    for name in ["sub/a.log", "sub2/a.log", "/new/a.log"] {
        assert!(outcome.2.contains(name), "{outcome:#?}");
    }
    assert!(!root.join("a/new").exists());

    // With `-r`, they keep their directories.
    let args = ["-H", "a", "upload", "-r", "sub*/a.log", "/new/"];
    let outcome = setup.run(&args).await;
    assert_eq!(outcome.0, Some(0), "{outcome:#?}");
    let expected = [("sub/a.log", "first"), ("sub2/a.log", "second")];
    assert_tree(&root.join("a/new"), &expected, &outcome);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_summary_counts_nodes_and_files() {
    let setup = Setup::new().await;
    let (outcome, _) = setup.download("a,b", &[], "/logs/*.log").await;
    for text in ["2 nodes", "2 files", "4 transfers successful"] {
        assert!(outcome.1.contains(text), "{text}: {outcome:#?}");
    }
    write(setup.work.root.join("one"), "");
    let outcome = setup.run(&["-H", "a,b", "upload", "one", "/one"]).await;
    for text in ["2 nodes", "2 successful"] {
        assert!(outcome.1.contains(text), "{text}: {outcome:#?}");
    }
}

// -------------------------------------------------------------- real servers

/// A server program, which is killed when this is dropped.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Server {
    /// `command` makes the program for a port, and `listening` is what it says when
    /// it has the port.
    async fn start(command: impl Fn(u16) -> Command, listening: &str) -> (Self, u16) {
        for _ in 0..5 {
            let port = unused_port();
            if let Some(server) = Self::start_on(command(port), listening).await {
                return (server, port);
            }
        }
        panic!("the server found no free port");
    }

    /// `None` if another process has taken the port.
    async fn start_on(mut command: Command, listening: &str) -> Option<Self> {
        command.stdin(Stdio::null()).stdout(Stdio::null());
        let log = tempfile::NamedTempFile::new().unwrap();
        command.stderr(log.reopen().unwrap());
        let mut server = Self(command.spawn().unwrap());
        let start = Instant::now();
        let log = || std::fs::read_to_string(log.path()).unwrap();
        while !log().contains(listening) {
            let is_running = server.0.try_wait().unwrap().is_none();
            if is_taken(&log()) {
                return None;
            }
            assert!(is_running && start.elapsed() < LIMIT, "{}", log());
            pause(20).await;
        }
        Some(server)
    }
}

/// Copy the files below `files` in all ways. The server shows them below `shown`.
async fn check_transfers(work: &Workspace, user: &str, port: u16, files: &Path, shown: &str) {
    write(files.join("logs/one.log"), "one");
    write(files.join("logs/two.txt"), "two");
    write(files.join("logs/sub/three.log"), "three");
    write(work.root.join("new.log"), "new");
    let host = format!("{user}@127.0.0.1:{port}");
    let run = async |args: &[&str]| {
        let args = [&["-H", &host], args].concat();
        let (code, stdout, stderr) = Client::start(work, &args).finish().await;
        (code, String::from_utf8(stdout).unwrap(), stderr)
    };
    let output = work.root.join("output");
    let directory = format!("{shown}/logs");
    let pattern = format!("{shown}/l*/*.log");
    for (args, expected) in [
        (
            &["-r", &directory][..],
            vec![
                (format!("{host}/one.log"), "one"),
                (format!("{host}/two.txt"), "two"),
                (format!("{host}/sub/three.log"), "three"),
            ],
        ),
        (&[&pattern], vec![("127.0.0.1_one.log".to_string(), "one")]),
    ] {
        let _ = std::fs::remove_dir_all(&output);
        let outcome = run(&[&["download"], args, &["output"]].concat()).await;
        assert_eq!(outcome.0, Some(0), "{args:?}: {outcome:#?}");
        let expected: Vec<_> = expected
            .iter()
            .map(|(name, text)| (&**name, *text))
            .collect();
        assert_tree(&output, &expected, &outcome);
    }
    let _ = std::fs::remove_dir_all(&output);
    let outcome = run(&["download", &directory, "output"]).await;
    assert_eq!(outcome.0, Some(1), "{outcome:#?}");
    assert!(outcome.1.contains("is a directory. Use -r"), "{outcome:#?}");
    assert!(!output.exists() || tree(&output).is_empty());

    let target = format!("{shown}/new/dir/");
    let outcome = run(&["upload", "new.log", &target]).await;
    assert_eq!(outcome.0, Some(0), "{outcome:#?}");
    assert_tree(&files.join("new/dir"), &[("new.log", "new")], &outcome);

    // The modes, there and back.
    let modes = [
        ("sub/one", 0o600),
        ("sub/two", 0o4755),
        ("sub", 0o555),
        ("", 0o700),
    ];
    write(work.root.join("source/sub/one"), "one");
    write(work.root.join("source/sub/two"), "two");
    for (name, mode) in modes {
        set_mode(&work.root.join("source").join(name), mode);
    }
    let copy = format!("{shown}/copy");
    let outcome = run(&["upload", "-r", "source", &copy]).await;
    assert_eq!(outcome.0, Some(0), "{outcome:#?}");
    let outcome = run(&["download", "-r", &copy, "output"]).await;
    assert_eq!(outcome.0, Some(0), "{outcome:#?}");
    let roots = [files.join("copy"), output.join(&host)];
    for root in &roots {
        for (name, mode) in modes {
            let path = root.join(name);
            let actual = path.metadata().unwrap().permissions().mode() & 0o7777;
            // The usual mask takes nothing else away.
            assert_eq!(actual, mode & 0o755, "{}: {outcome:#?}", path.display());
        }
    }
    // So that all can be removed.
    for root in roots.into_iter().chain([work.root.join("source")]) {
        set_mode(&root.join("sub"), 0o700);
    }
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A client whose key is also in `authorized_keys`, and a host key.
fn server_workspace() -> (Workspace, PrivateKey) {
    let work = Workspace::new();
    let key = new_key();
    work.write_key("id", &key);
    work.write_key("host", &new_key());
    work.config(&[], "    IdentityFile ~/id\n    IdentitiesOnly yes");
    (work, key)
}

#[tokio::test(flavor = "multi_thread")]
async fn transfers_work_with_the_server_of_this_project() {
    for has_root in [false, true] {
        let (work, key) = server_workspace();
        let root = work.root.display();
        for name in ["home", "keys", "keys/tester", "files"] {
            std::fs::create_dir(work.root.join(name)).unwrap();
            set_mode(&work.root.join(name), 0o700);
        }
        let public = key.public_key().to_openssh().unwrap();
        work.write_private("keys/tester/authorized_keys", &public);
        let sftp = if has_root {
            format!("sftp:\n  root: {root}/files\n")
        } else {
            String::new()
        };
        let config = format!(
            "server:\n  host_keys: [\"{root}/host\"]\nauth:\n  methods: [publickey]\n  \
             publickey:\n    authorized_keys_dir: {root}/keys\n{sftp}"
        );
        work.write_private("server.yaml", &config);
        let command = |port: u16| {
            let mut command = work.program(env!("CARGO_BIN_EXE_bssh-server"));
            command
                .env("HOME", work.root.join("home"))
                .args(["-v", "-c", "server.yaml", "-b", "127.0.0.1", "-p"])
                .arg(port.to_string());
            command
        };
        let (_server, port) = Server::start(command, "SSH server listening").await;
        let files = work.root.join("files");
        let shown = if has_root {
            ""
        } else {
            files.to_str().unwrap()
        };
        check_transfers(&work, "tester", port, &files, shown).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn transfers_work_with_openssh() {
    let sshd = Path::new("/usr/sbin/sshd");
    if !sshd.exists() {
        return;
    }
    let user = Command::new("/usr/bin/id").arg("-un").output().unwrap();
    let user = String::from_utf8(user.stdout).unwrap();
    let (work, key) = server_workspace();
    let public = key.public_key().to_openssh().unwrap();
    work.write_private("authorized_keys", &public);
    let root = work.root.display();
    // Only SFTP, so that no file in the home of the user has an effect.
    let config = format!(
        "ListenAddress 127.0.0.1\nHostKey {root}/host\nPidFile none\n\
         AuthorizedKeysFile {root}/authorized_keys\nStrictModes no\n\
         PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitUserRC no\n\
         Subsystem sftp internal-sftp\nForceCommand internal-sftp\n"
    );
    let config = work.write_private("sshd_config", &config);
    let mut check = work.program("/usr/sbin/sshd");
    check.arg("-t").arg("-f").arg(&config);
    if !check.output().unwrap().status.success() {
        // It needs directories that only its package creates.
        return;
    }
    let command = |port: u16| {
        let mut command = work.program("/usr/sbin/sshd");
        command.args(["-D", "-e", "-p", &port.to_string(), "-f"]);
        command.arg(&config);
        command
    };
    let (_server, port) = Server::start(command, "Server listening on").await;
    let files = work.root.join("files");
    check_transfers(&work, user.trim(), port, &files, files.to_str().unwrap()).await;
}

// ------------------------------------------------------------------- output

#[tokio::test(flavor = "multi_thread")]
async fn nodes_with_the_same_address_have_their_own_labels() {
    let setup = Setup::new().await;
    let [a, b] = setup.ports;
    let labels = [format!("127.0.0.1:{a}"), format!("127.0.0.1:{b}")];
    let outcome = setup.run(&["-H", "a,b", "--stream", "both"]).await;
    let mut lines: Vec<_> = outcome
        .1
        .lines()
        .filter(|line| line.contains("out"))
        .collect();
    lines.sort_unstable();
    let mut expected = labels.clone().map(|label| format!("[{label}] out"));
    expected.sort();
    assert_eq!(lines, expected, "{outcome:#?}");

    let hosts = format!("x@127.0.0.1:{a},y@127.0.0.1:{a}");
    let outcome = setup.run(&["-H", &hosts, "--stream", "both"]).await;
    for user in ["x", "y"] {
        let line = format!("[{user}@127.0.0.1:{a}] out");
        assert!(outcome.1.contains(&line), "{outcome:#?}");
    }
    // An alias has the address, port and user of another name.
    let hosts = format!("a,127.0.0.1:{a}");
    let outcome = setup
        .run(&["-H", &hosts, "-l", "x", "--stream", "both"])
        .await;
    for name in ["a".to_string(), format!("127.0.0.1:{a}")] {
        let line = format!("[x@127.0.0.1:{a} ({name})] out");
        assert!(outcome.1.contains(&line), "{outcome:#?}");
    }
    let outcome = setup.run(&["-H", "a", "--stream", "both"]).await;
    assert!(outcome.1.contains("[127.0.0.1] out"), "{outcome:#?}");

    let replies = vec![("All tasks completed", Reply::Type("q"))];
    let command = setup.work.command(&["-H", "a,b", "both"]);
    let (_, screen) = setup.work.run_command_on_tty(command, replies).await;
    for label in labels {
        assert!(screen.contains(&label), "{label}: {screen}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_closed_standard_output_ends_a_command_without_a_panic() {
    let setup = Setup::new().await;
    write(setup.work.root.join("one"), "new");
    let config = "clusters:\n  web:\n    nodes: [a]\n";
    write(setup.work.root.join("config.yaml"), config);
    let run = async |args: &[&str]| {
        let mut command = setup.work.command(args);
        if args[0] == "-G" {
            // The options of the test are not for this.
            command = setup.work.program(env!("CARGO_BIN_EXE_bssh"));
            command.args(args);
        }
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        command
            .stdin(Stdio::null())
            .stdout(writer)
            .stderr(Stdio::piped());
        let mut command = tokio::process::Command::from(command);
        // `output` would replace the standard output.
        let client = command.kill_on_drop(true).spawn().unwrap();
        let output = tokio::time::timeout(LIMIT, client.wait_with_output()).await;
        let output = output.unwrap().unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        (output.status.code(), stderr)
    };
    let (expected, _) = run(&["-H", "a,b", "--stream", "both"]).await;
    assert_eq!(expected, Some(141));
    for args in [
        &["-H", "a,b", "ping"][..],
        &["-H", "a,b", "download", "/data.txt", "output"],
        &["-H", "a,b", "download", "/logs/*.log", "output"],
        &["-H", "a,b", "download", "-r", "/logs", "output"],
        &["-H", "a,b", "upload", "one", "/one"],
        &["--config", "config.yaml", "list"],
        &[
            "-H",
            "a,b",
            "network-ping",
            "--count",
            "1",
            "--timeout",
            "1",
        ],
        &["cache-stats"],
        &["-H", "a,b", "interactive"],
        &["-H", "a", "interactive"],
        &["-G", "a"],
    ] {
        let (code, stderr) = run(args).await;
        assert_eq!(code, expected, "{args:?}: {stderr}");
        assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
    }
    // The files are the result, and are complete.
    assert_eq!(tree(&setup.work.root.join("output")).len(), 2 + 4 + 6);
    for host in ["a", "b"] {
        let content = std::fs::read_to_string(setup.work.root.join(host).join("one"));
        assert_eq!(content.unwrap(), "new");
    }
}
