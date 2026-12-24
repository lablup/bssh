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

//! The access modes of the files and directories that a transfer creates, and what
//! already is at their place. With the real program.

#![cfg(unix)]

#[path = "common/client.rs"]
mod client;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use client::{Client, LIMIT, pause};
use ssh_server::{Log, PRIVATE_UNSIZED, READ_REST, TestServer, new_key};
use terminal::Workspace;

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mode(path: &Path) -> u32 {
    let metadata = std::fs::symlink_metadata(path);
    let metadata = metadata.unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    metadata.permissions().mode() & 0o7777
}

/// The bits that a new file of this process does not get, as with its children.
fn umask() -> u32 {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("new");
    std::fs::create_dir(&path).unwrap();
    0o777 & !mode(&path)
}

fn write(path: &Path, content: &str, mode: u32) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
    set_mode(path, mode);
}

/// Two hosts, `a` and `b`, with the directories `a` and `b` as SFTP root, which are
/// served as by bssh-server.
struct Setup {
    work: Workspace,
    ports: [u16; 2],
    log: Log,
}

/// Lets the workspace be removed.
impl Drop for Setup {
    fn drop(&mut self) {
        let root = &self.work.root;
        let _ = Command::new("chmod")
            .arg("-R")
            .arg("u+rwx")
            .arg(root)
            .status();
    }
}

impl Setup {
    async fn new() -> Self {
        let work = Workspace::new();
        work.write_key("id", &new_key());
        let mut ports = [0; 2];
        let log = Log::default();
        for (name, port) in ["a", "b"].iter().zip(&mut ports) {
            let root = work.root.join(name);
            std::fs::create_dir(&root).unwrap();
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

    fn path(&self, name: &str) -> PathBuf {
        self.work.root.join(name)
    }

    /// The name of a download from host `index` or of its directory.
    fn output(&self, index: usize, name: &str) -> PathBuf {
        self.path(&format!("output/127.0.0.1_{}_{name}", self.ports[index]))
    }

    fn output_directory(&self, index: usize) -> PathBuf {
        self.path(&format!("output/tester@127.0.0.1:{}", self.ports[index]))
    }

    async fn run(&self, args: &[&str]) -> (Option<i32>, String) {
        let args = [&["-H", "a,b"], args].concat();
        let (code, stdout, stderr) = Client::start(&self.work, &args).finish().await;
        (code, String::from_utf8(stdout).unwrap() + &stderr)
    }

    async fn succeed(&self, args: &[&str]) -> String {
        let (code, shown) = self.run(args).await;
        assert_eq!(code, Some(0), "{args:?}: {shown}");
        shown
    }
}

/// Modes of files and the bits of them that a copy gets.
const MODES: [(&str, u32, u32); 6] = [
    ("private", 0o600, 0o600),
    ("group", 0o640, 0o640),
    ("program", 0o755, 0o755),
    ("open", 0o666, 0o666),
    ("setuid", 0o4755, 0o755),
    ("setgid", 0o2750, 0o750),
];

#[tokio::test(flavor = "multi_thread")]
async fn a_download_has_the_mode_of_its_source() {
    let setup = Setup::new().await;
    let umask = umask();
    for host in ["a", "b"] {
        for (name, mode, _) in MODES {
            write(&setup.path(&format!("{host}/files/{name}")), name, mode);
        }
        // The owner can always write to a copy, or the next run could not.
        write(&setup.path(&format!("{host}/files/fixed")), "fixed", 0o440);
    }
    let modes = || MODES.into_iter().chain([("fixed", 0o440, 0o640)]);
    // Twice, because the files exist the second time.
    for _ in 0..2 {
        setup.succeed(&["download", "/files/*", "output"]).await;
        setup.succeed(&["download", "-r", "/files", "output"]).await;
        for index in [0, 1] {
            for (name, _, expected) in modes() {
                let below = setup.output_directory(index).join(name);
                for path in [setup.output(index, name), below] {
                    assert_eq!(mode(&path), expected & !umask, "{}", path.display());
                    assert_eq!(std::fs::read_to_string(&path).unwrap(), name);
                }
            }
        }
    }
    std::fs::remove_dir_all(setup.path("output")).unwrap();
    for (name, _, expected) in modes() {
        let source = format!("/files/{name}");
        for options in [&[][..], &["-r"]] {
            let args = [&["download"], options, &[&source, "output"]].concat();
            setup.succeed(&args).await;
            for index in [0, 1] {
                let path = setup.output(index, name);
                assert_eq!(mode(&path), expected & !umask, "{args:?}");
                std::fs::remove_file(path).unwrap();
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_has_the_mode_of_its_source() {
    let setup = Setup::new().await;
    let umask = umask();
    let modes = || MODES.into_iter().chain([("fixed", 0o440, 0o440)]);
    for (name, mode, _) in modes() {
        write(&setup.path(&format!("files/{name}")), name, mode);
    }
    setup.succeed(&["upload", "files/*", "/pattern/"]).await;
    setup.succeed(&["upload", "-r", "files", "/tree"]).await;
    for (name, _, expected) in modes() {
        let source = format!("files/{name}");
        setup.succeed(&["upload", &source, "/single/"]).await;
        for host in ["a", "b"] {
            for directory in ["pattern", "tree", "single"] {
                let path = setup.path(&format!("{host}/{directory}/{name}"));
                assert_eq!(mode(&path), expected & !umask, "{}", path.display());
                assert_eq!(std::fs::read_to_string(&path).unwrap(), name);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_exists_keeps_its_mode() {
    let setup = Setup::new().await;
    write(&setup.path("new"), "new", 0o600);
    for host in ["a", "b"] {
        write(&setup.path(&format!("{host}/new")), "new", 0o600);
        write(
            &setup.path(&format!("{host}/there")),
            "a longer text",
            0o664,
        );
        write(&setup.path(&format!("{host}/dir/new")), "new", 0o600);
        set_mode(&setup.path(&format!("{host}/dir")), 0o700);
    }
    for index in [0, 1] {
        write(&setup.output(index, "new"), "a longer text", 0o664);
        let directory = setup.output_directory(index);
        write(&directory.join("new"), "a longer text", 0o664);
        set_mode(&directory, 0o775);
    }
    setup.succeed(&["upload", "new", "/there"]).await;
    setup.succeed(&["download", "/new", "output"]).await;
    setup.succeed(&["download", "-r", "/dir", "output"]).await;
    let mut files = vec![setup.path("a/there"), setup.path("b/there")];
    for index in [0, 1] {
        files.push(setup.output(index, "new"));
        files.push(setup.output_directory(index).join("new"));
        assert_eq!(mode(&setup.output_directory(index)), 0o775);
    }
    for file in files {
        assert_eq!(mode(&file), 0o664, "{}", file.display());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "new");
    }
}

/// The directories of a tree with a file in each.
fn make_directories(root: &Path) {
    for (name, _) in DIRECTORIES {
        write(&root.join(name).join("file"), name, 0o644);
    }
    // The inner ones first, because the others do not let them be reached.
    for (name, mode) in DIRECTORIES.iter().rev() {
        set_mode(&root.join(name), *mode);
    }
}

const DIRECTORIES: [(&str, u32); 6] = [
    ("", 0o750),
    ("private", 0o700),
    ("fixed", 0o555),
    ("fixed/inner", 0o500),
    ("fixed/inner/open", 0o777),
    ("sticky", 0o1777),
];

fn check_directories(root: &Path) {
    let umask = umask();
    for (name, source) in DIRECTORIES {
        let path = root.join(name);
        assert_eq!(mode(&path), source & 0o777 & !umask, "{}", path.display());
        let content = std::fs::read_to_string(path.join("file")).unwrap();
        assert_eq!(content, name);
    }
}

/// Also of those that nobody can write to, with all that is in them.
#[tokio::test(flavor = "multi_thread")]
async fn a_directory_has_the_mode_of_its_source() {
    let setup = Setup::new().await;
    make_directories(&setup.path("tree"));
    setup.succeed(&["upload", "-r", "tree", "/new/copy"]).await;
    for host in ["a", "b"] {
        check_directories(&setup.path(&format!("{host}/new/copy")));
        // Nobody asked for this one.
        let parent = setup.path(&format!("{host}/new"));
        assert_eq!(mode(&parent), 0o777 & !umask());
    }
    setup
        .succeed(&["download", "-r", "/new/copy", "output"])
        .await;
    for index in [0, 1] {
        check_directories(&setup.output_directory(index));
    }
    // Directories without a file are copied too, in both directions.
    let empty = setup.path("tree/sticky/none/empty");
    std::fs::create_dir_all(&empty).unwrap();
    set_mode(&empty, 0o500);
    symlink("none", setup.path("tree/sticky/link")).unwrap();
    setup.succeed(&["upload", "-r", "tree", "/empty"]).await;
    setup.succeed(&["upload", "-r", "tree/s*", "/empty2"]).await;
    let args = ["download", "-r", "/empty/sticky", "output"];
    setup.succeed(&args).await;
    for index in [0, 1] {
        let host = setup.path(["a", "b"][index]);
        for copy in [
            host.join("empty/sticky/none/empty"),
            host.join("empty2/sticky/none/empty"),
            setup.output_directory(index).join("none/empty"),
        ] {
            assert_eq!(mode(&copy), 0o500, "{}", copy.display());
            assert_eq!(std::fs::read_dir(copy).unwrap().count(), 0);
        }
    }
    // A pattern makes no copy of the directory in which it looks.
    setup
        .succeed(&["upload", "-r", "tree/f*", "/pattern"])
        .await;
    assert_eq!(mode(&setup.path("a/pattern")), 0o777 & !umask());
    assert_eq!(mode(&setup.path("a/pattern/fixed")), 0o555 & !umask());
}

/// The mode is not left open if a file in the directory fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_directory_gets_its_mode_after_an_error() {
    let setup = Setup::new().await;
    for host in ["a", "b"] {
        let root = setup.path(&format!("{host}/tree"));
        write(&root.join("fixed/file"), "", 0);
        set_mode(&root.join("fixed"), 0o555);
        if std::fs::File::open(root.join("fixed/file")).is_ok() {
            // This user may read everything.
            return;
        }
    }
    let (code, shown) = setup.run(&["download", "-r", "/tree", "output"]).await;
    assert_eq!(code, Some(1), "{shown}");
    for index in [0, 1] {
        let path = setup.output_directory(index).join("fixed");
        assert_eq!(mode(&path), 0o555 & !umask(), "{shown}");
    }
}

/// The umask of the user counts, and not only the mode of the source.
#[tokio::test(flavor = "multi_thread")]
async fn the_umask_applies_to_downloads() {
    let setup = Setup::new().await;
    write(&setup.path("a/dir/file"), "", 0o666);
    set_mode(&setup.path("a/dir"), 0o577);
    for source in [&["/dir/file"][..], &["-r", "/dir"]] {
        let command = setup.work.command(&["-H", "a", "download"]);
        let mut shell = setup.work.program("/bin/sh");
        shell.args(["-c", "umask 027 && exec \"$@\"", "sh"]);
        shell.arg(command.get_program()).args(command.get_args());
        shell.args(source).arg("output");
        let (code, _, stderr) = Client::spawn(shell, false).finish().await;
        assert_eq!(code, Some(0), "{source:?}: {stderr}");
    }
    let directory = setup.output_directory(0);
    assert_eq!(mode(&setup.path("output/127.0.0.1_file")), 0o640);
    assert_eq!(mode(&directory.join("file")), 0o640);
    assert_eq!(mode(&directory), 0o550);
}

/// The local file is private before its first byte, not only at the end.
#[tokio::test(flavor = "multi_thread")]
async fn a_private_file_is_never_open_to_others() {
    let server = TestServer {
        names: &[PRIVATE_UNSIZED],
        busy_with: READ_REST,
        ..Default::default()
    };
    let work = ssh_server::workspace(server.start().await, 1);
    let source = format!("/logs/{PRIVATE_UNSIZED}");
    for args in [&[source.as_str()][..], &["-r", "/logs"]] {
        let args = [&["-H", "a", "download"], args, &["output"]].concat();
        let mut client = Client::start(&work, &args);
        let start = Instant::now();
        let is_started = ssh_server::has_received(&[Log::clone(&server.log)], READ_REST, 1);
        while !is_started() {
            assert!(start.elapsed() < LIMIT, "{args:?}");
            assert_eq!(client.child.try_wait().unwrap(), None, "{args:?}");
            pause(10).await;
        }
        let mut find = Command::new("find");
        find.arg(work.root.join("output")).args(["-type", "f"]);
        let found = String::from_utf8(find.output().unwrap().stdout).unwrap();
        let files: Vec<_> = found.lines().collect();
        assert_eq!(files.len(), 1, "{args:?}: {found}");
        assert_eq!(mode(Path::new(files[0])), 0o600, "{args:?}");
        drop(client);
        server.log.lock().unwrap().clear();
        std::fs::remove_dir_all(work.root.join("output")).unwrap();
    }
}

/// Somebody else can put a link into a directory such as `/tmp`.
#[tokio::test(flavor = "multi_thread")]
async fn a_download_does_not_write_through_links() {
    let setup = Setup::new().await;
    let other = setup.path("other");
    write(&other.join("file"), "keep", 0o600);
    write(&setup.path("a/dir/file"), "new", 0o644);
    write(&setup.path("a/dir/sub/file"), "new", 0o644);
    std::fs::create_dir(setup.path("output")).unwrap();
    let plain = setup.path("output/127.0.0.1_file");
    let directory = setup.output_directory(0);
    for (link, target, source) in [
        (plain.clone(), "file", &["/dir/file"][..]),
        (plain.clone(), "file", &["/dir/f*"]),
        (plain.clone(), "missing", &["/dir/file"]),
        (directory.clone(), "", &["-r", "/dir"]),
        (directory.join("file"), "file", &["-r", "/dir"]),
        (directory.join("sub"), "", &["-r", "/dir"]),
    ] {
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(other.join(target), &link).unwrap();
        let args = [&["-H", "a", "download"], source, &["output"]].concat();
        let (code, stdout, stderr) = Client::start(&setup.work, &args).finish().await;
        let shown = String::from_utf8(stdout).unwrap() + &stderr;
        assert_eq!(code, Some(1), "{args:?}: {shown}");
        // The path is relative to the directory of the command.
        let link_path = link.strip_prefix(&setup.work.root).unwrap();
        let message = format!("{} is a link", link_path.display());
        assert!(shown.contains(&message), "{message}: {shown}");
        assert_eq!(std::fs::read_to_string(other.join("file")).unwrap(), "keep");
        assert_eq!(std::fs::read_dir(&other).unwrap().count(), 1, "{args:?}");
        // Other files may have arrived first: the order of a directory differs.
        std::fs::remove_dir_all(setup.path("output")).unwrap();
    }

    // The directory that the user names may be a link.
    symlink(&other, setup.path("output")).unwrap();
    setup.succeed(&["download", "-r", "/", "output"]).await;
    let copy = setup.output_directory(0).join("dir/sub/file");
    assert_eq!(std::fs::read_to_string(copy).unwrap(), "new");
}

/// Opening a pipe that nobody reads would never end.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_pipe_is_no_place_for_a_file() {
    let setup = Setup::new().await;
    write(&setup.path("a/dir/file"), "new", 0o644);
    let directory = setup.output_directory(0);
    std::fs::create_dir_all(&directory).unwrap();
    for (path, source) in [
        (setup.path("output/127.0.0.1_file"), &["/dir/file"][..]),
        (directory.join("file"), &["-r", "/dir"]),
    ] {
        let made = Command::new("mkfifo").arg(&path).status().unwrap();
        assert!(made.success());
        let args = [&["-H", "a", "download"], source, &["output"]].concat();
        let (code, stdout, stderr) = Client::start(&setup.work, &args).finish().await;
        let shown = String::from_utf8(stdout).unwrap() + &stderr;
        assert_eq!(code, Some(1), "{args:?}: {shown}");
        assert!(shown.contains("not a regular file"), "{args:?}: {shown}");
    }
}

/// A new mode needs one more login, which may ask for a one-time code, only if a
/// directory cannot be written to.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_logs_in_only_as_often_as_it_must() {
    let setup = Setup::new().await;
    write(&setup.path("tree/one"), "", 0o644);
    write(&setup.path("tree/two"), "", 0o644);
    let connections = || {
        let log = std::mem::take(&mut *setup.log.lock().unwrap());
        log.iter().filter(|event| *event == "connected").count()
    };
    for (mode, expected) in [(0o755, 3), (0o555, 4)] {
        set_mode(&setup.path("tree"), mode);
        let target = format!("/{mode}");
        let args = ["-H", "a", "upload", "-r", "tree", &target];
        connections();
        let (code, _, stderr) = Client::start(&setup.work, &args).finish().await;
        assert_eq!(code, Some(0), "{stderr}");
        assert_eq!(connections(), expected, "{mode:o}");
    }
}
