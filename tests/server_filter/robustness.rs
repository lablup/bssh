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

//! File transfers with unusual trees, names and numbers, which one client can
//! ask for and all others have to live with.

use std::path::Path;
use std::process::Stdio;

use russh_sftp::client::error::Error;
use russh_sftp::protocol::{OpenFlags, StatusCode};
use serde_json::{Value, json};

use super::bssh_server::{self, Files, Running, Server, has_openssh, run};
use super::{Sftp, filter};

/// Ways to find a file: by the system, below a root, and with a filter.
pub(super) const KINDS: [&str; 3] = ["plain", "root", "filter"];

pub(super) fn change(kind: &str, files: &Files) -> Value {
    let top = files.text("home/data");
    match kind {
        "root" => json!({ "sftp": { "root": top }, "scp": { "root": top } }),
        "filter" => filter(json!([{ "pattern": "*.key", "action": "deny" }])),
        _ => json!({}),
    }
}

/// The path of something in `home/data` for `scp`.
pub(super) fn remote(kind: &str, name: &str) -> String {
    match kind {
        "root" => format!("/{name}"),
        _ => format!("data/{name}"),
    }
}

/// Files with the directory `home/data`.
pub(super) fn files() -> Files {
    let files = Files::new();
    std::fs::create_dir(files.path("home/data")).unwrap();
    files
}

/// The words of the system for an error, which are not the same everywhere.
pub(super) fn words_of(code: i32) -> String {
    let text = std::io::Error::from_raw_os_error(code).to_string();
    text.split(" (os error").next().unwrap().to_string()
}

#[track_caller]
pub(super) fn assert_status(
    what: &str,
    result: Result<impl std::fmt::Debug, Error>,
    expected: StatusCode,
) {
    match result {
        Err(Error::Status(status)) if status.status_code == expected => {}
        other => panic!("{what}: {other:?}"),
    }
}

/// `scp` in the server, with these bytes from the client.
fn scp(server: &Server, arguments: &str, input: &[u8]) -> (Option<i32>, Vec<u8>) {
    std::fs::write(server.files.path("input"), input).unwrap();
    let mut client = server.ssh(&[], &format!("scp {arguments}"));
    client.stdin(std::fs::File::open(server.files.path("input")).unwrap());
    let output = Running::start(client).finish();
    (output.status.code(), output.stdout)
}

/// Directories in each other. Their path can be longer than the system allows,
/// so each step uses only the top of it.
struct DeepTree {
    top: std::path::PathBuf,
    depth: usize,
}

impl DeepTree {
    fn new(top: std::path::PathBuf, depth: usize) -> Self {
        let next = top.with_extension("next");
        std::fs::create_dir(&top).unwrap();
        for _ in 1..depth {
            std::fs::create_dir(&next).unwrap();
            std::fs::rename(&top, next.join("d")).unwrap();
            std::fs::rename(&next, &top).unwrap();
        }
        Self { top, depth }
    }
}

impl Drop for DeepTree {
    fn drop(&mut self) {
        let next = self.top.with_extension("next");
        for _ in 1..self.depth {
            let _ = std::fs::rename(self.top.join("d"), &next);
            let _ = std::fs::remove_dir(&self.top);
            let _ = std::fs::rename(&next, &self.top);
        }
    }
}

/// The client gets the directories whose path the system allows, and learns that
/// there are more.
#[tokio::test(flavor = "multi_thread")]
async fn a_deep_tree_is_copied_as_far_as_paths_go() {
    if !has_openssh() {
        return;
    }
    // Each level takes two characters.
    #[allow(clippy::unnecessary_cast)]
    let most = libc::PATH_MAX as usize / 2;
    for kind in KINDS {
        let files = files();
        let change = change(kind, &files);
        let server = Server::start_with(files, change);
        let tree = DeepTree::new(server.files.path("home/data/deep"), most + 10);
        // The client agrees to everything.
        let yes = vec![0; 3 * most];
        let source = format!("-r -f {}", remote(kind, "deep"));
        let (status, output) = scp(&server, &source, &yes);
        let output = String::from_utf8_lossy(&output);
        assert_eq!(status, Some(1), "{kind}: {output}{}", server.log());
        let lines = |start: char| {
            let lines = output.lines().filter(move |line| line.starts_with(start));
            lines.collect::<Vec<_>>()
        };
        let entered = lines('D').len();
        assert!(entered > most / 2 && entered < most, "{kind}: {entered}");
        assert_eq!(lines('E').len(), entered, "{kind}");
        let warnings = lines('\u{1}');
        assert_eq!(warnings.len(), 1, "{kind}: {warnings:?}");
        let expected = format!(": {}", words_of(libc::ENAMETOOLONG));
        assert!(warnings[0].ends_with(&expected), "{kind}: {warnings:?}");

        // Rules for paths that nobody can use would take long.
        let sftp = Sftp::start(&server).await;
        let path = |name: &str| match kind {
            "root" => format!("/{name}"),
            _ => server.files.text(&format!("home/data/{name}")),
        };
        let moved = sftp.rename(path("deep"), path("moved")).await;
        assert_eq!(moved.is_ok(), kind != "filter", "{kind}: {moved:?}");
        if moved.is_ok() {
            sftp.rename(path("moved"), path("deep")).await.unwrap();
        }
        drop(tree);
    }
}

/// Give a server only so many descriptors.
fn limit_descriptors(command: &mut std::process::Command, count: libc::rlim_t) {
    use std::os::unix::process::CommandExt as _;
    let limit = libc::rlimit {
        rlim_cur: count,
        rlim_max: count,
    };
    // SAFETY: the call is async-signal-safe, and only reads the structure.
    unsafe {
        command.pre_exec(move || match libc::setrlimit(libc::RLIMIT_NOFILE, &limit) {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        });
    }
}

/// Each directory that is being sent needs one descriptor, and not another one
/// for the directory that it is in.
#[test]
fn a_recursive_download_needs_few_descriptors() {
    const DEPTH: usize = 75;
    if !has_openssh() {
        return;
    }
    for kind in KINDS {
        let files = files();
        let deep: std::path::PathBuf = std::iter::repeat_n("d", DEPTH).collect();
        std::fs::create_dir_all(files.path("home/data").join(deep)).unwrap();
        let change = change(kind, &files);
        let server = Server::start_prepared(files, change, |command| {
            limit_descriptors(command, 120);
        });
        let source = format!("-r -f {}", remote(kind, "d"));
        let (status, output) = scp(&server, &source, &[0; 3 * DEPTH]);
        let output = String::from_utf8_lossy(&output);
        assert_eq!(status, Some(0), "{kind}: {output}{}", server.log());
        assert_eq!(output.matches("D0").count(), DEPTH, "{kind}: {output}");
    }
}

/// The root belongs to whoever set it up, and is a directory also if its path is a
/// link.
#[tokio::test(flavor = "multi_thread")]
async fn the_root_itself_stays() {
    for link in [false, true] {
        for has_filter in [false, true] {
            let what = format!("link: {link}, filter: {has_filter}");
            let files = files();
            let data = files.path("home/data");
            let root = match link {
                true => files.path("home/link"),
                false => data.clone(),
            };
            if link {
                std::os::unix::fs::symlink("data", &root).unwrap();
            }
            let mut change = match has_filter {
                true => filter(json!([{ "pattern": "*.key", "action": "deny" }])),
                false => json!({}),
            };
            change["sftp"] = json!({ "root": root });
            let server = Server::start_with(files, change);
            let sftp = Sftp::start(&server).await;

            let found = sftp.lstat("/").await.expect(&what);
            assert!(found.attrs.is_dir(), "{what}");
            // It is empty, so the system would remove it.
            assert_status(&what, sftp.rmdir("/").await, StatusCode::Failure);
            assert_status(&what, sftp.remove("/").await, StatusCode::Failure);
            let moved = sftp.rename("/", "/new").await;
            assert_status(&what, moved, StatusCode::Failure);
            assert!(data.is_dir(), "{what}");
            assert_eq!(root.is_symlink(), link, "{what}");

            sftp.mkdir("/below", Default::default()).await.expect(&what);
            let moved = sftp.rename("/below", "/").await;
            assert_status(&what, moved, StatusCode::Failure);
            sftp.rmdir("/below").await.expect(&what);
        }
    }
}

/// The directories on the way to a file do not all stay open.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_path_needs_few_descriptors() {
    const DEPTH: usize = 300;
    if !has_openssh() {
        return;
    }
    for kind in KINDS {
        let files = files();
        let change = change(kind, &files);
        let server = Server::start_prepared(files, change, |command| {
            limit_descriptors(command, 100);
        });
        let upload = |name: &str| {
            let mut input = format!("D0755 0 {name}\n");
            input += &"D0755 0 d\n".repeat(DEPTH);
            input += "C0644 1 file\nx\0";
            input += &"E\n".repeat(DEPTH + 1);
            input
        };
        let target = format!("-r -t {}", remote(kind, ""));
        let (status, output) = scp(&server, &target, upload("tree").as_bytes());
        let output = String::from_utf8_lossy(&output);
        assert_eq!(status, Some(0), "{kind}: {output}{}", server.log());
        let deep: std::path::PathBuf = std::iter::repeat_n("d", DEPTH).collect();
        let file = Path::new("tree").join(deep).join("file");
        let content = std::fs::read(server.files.path("home/data").join(&file));
        assert_eq!(content.unwrap(), b"x", "{kind}");

        let sftp = Sftp::start(&server).await;
        let top = match kind {
            "root" => String::new(),
            _ => server.files.text("home/data"),
        };
        let found = sftp.stat(format!("{top}/{}", file.display())).await;
        assert_eq!(found.unwrap().attrs.size, Some(1), "{kind}");
        sftp.rename(format!("{top}/tree"), format!("{top}/moved"))
            .await
            .unwrap();
    }
}

/// A list has each name once, and can be read again only by opening it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_list_comes_in_parts() {
    const COUNT: usize = 1234;
    for kind in KINDS {
        let files = files();
        let names: Vec<_> = (0..COUNT).map(|number| format!("{number:05}")).collect();
        for name in &names {
            files.write(&format!("home/data/{name}"), "");
        }
        let change = change(kind, &files);
        let server = Server::start_with(files, change);
        let sftp = Sftp::start(&server).await;
        let path = match kind {
            "root" => "/".into(),
            _ => server.files.text("home/data"),
        };
        let handle = sftp.opendir(path).await.unwrap().handle;
        let mut found = Vec::new();
        loop {
            match sftp.readdir(handle.clone()).await {
                Ok(part) => {
                    assert!((1..=100).contains(&part.files.len()), "{kind}");
                    found.extend(part.files.into_iter().map(|file| file.filename));
                }
                Err(Error::Status(status)) if status.status_code == StatusCode::Eof => break,
                Err(error) => panic!("{kind}: {error}"),
            }
        }
        assert_eq!(found[..2], [".", ".."], "{kind}");
        found.sort();
        assert_eq!(found[2..], names, "{kind}");
        let again = sftp.readdir(handle.clone()).await;
        assert_status(kind, again, StatusCode::Eof);
        assert!(sftp.fstat(handle.clone()).await.is_ok(), "{kind}");
        sftp.close(handle.clone()).await.unwrap();
        assert!(sftp.readdir(handle).await.is_err(), "{kind}");
    }
}

/// A number of kilobytes that the system knows about the server.
#[cfg(target_os = "linux")]
fn kilobytes(server: &Server, name: &str) -> u64 {
    let status = format!("/proc/{}/status", server.program.process.id());
    let status = std::fs::read_to_string(status).unwrap();
    let line = status.lines().find_map(|line| line.strip_prefix(name));
    let number = line.unwrap().trim_start_matches(':').trim();
    number.trim_end_matches(" kB").parse().unwrap()
}

/// Each link on the way gives one more name to everything in the tree, and each
/// name of the lowest directories is long.
#[cfg(target_os = "linux")]
#[test]
fn a_deep_tree_behind_links_takes_little_memory() {
    const LINKS: usize = 38;
    const DEPTH: usize = 1800;
    if !has_openssh() {
        return;
    }
    for kind in ["root", "filter"] {
        let files = files();
        let change = change(kind, &files);
        let server = Server::start_with(files, change);
        let _tree = DeepTree::new(server.files.path("home/data/deep"), DEPTH);
        let long: std::path::PathBuf = std::iter::repeat_n("l".repeat(200), 3).collect();
        let long = Path::new("home/data").join(long);
        std::fs::create_dir_all(server.files.path("").join(&long)).unwrap();
        for number in 1..=LINKS {
            let link = server.files.path("").join(&long).join(format!("{number}"));
            let target = match number {
                1 => "../../../deep".to_string(),
                _ => format!("{}", number - 1),
            };
            std::os::unix::fs::symlink(target, link).unwrap();
        }
        let before = kilobytes(&server, "VmHWM");
        let name = long
            .strip_prefix("home/data")
            .unwrap()
            .join(LINKS.to_string());
        let source = format!("-r -f {}", remote(kind, name.to_str().unwrap()));
        let (status, output) = scp(&server, &source, &vec![0; 3 * DEPTH]);
        let output = String::from_utf8_lossy(&output);
        assert_eq!(status, Some(0), "{kind}: {output}{}", server.log());
        assert_eq!(output.matches("D0").count(), DEPTH, "{kind}");
        let used = kilobytes(&server, "VmHWM") - before;
        assert!(used < 80_000, "{kind}: {used} kB");
    }
}

/// Only what is sent is in the memory of the server, not the list of each
/// directory that is open.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn open_directories_take_little_memory() {
    let files = files();
    for number in 0..5000 {
        files.write(&format!("home/data/{number:0100}"), "");
    }
    let server = Server::start_with(files, json!({}));
    let sftp = Sftp::start(&server).await;
    let before = kilobytes(&server, "VmRSS");
    for _ in 0..100 {
        let handle = sftp.opendir(server.files.text("home/data")).await.unwrap();
        sftp.readdir(handle.handle).await.unwrap();
    }
    let used = kilobytes(&server, "VmRSS").saturating_sub(before);
    assert!(used < 50_000, "{used} kB");
}

/// The offset after the last one does not exist.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_can_be_read_at_each_offset() {
    let server = Server::start(json!({}));
    let sftp = Sftp::start(&server).await;
    sftp.set_timeout(20);
    let handle = sftp.file("/dev/zero", OpenFlags::READ).await.unwrap();
    for offset in [0, 1 << 40, u64::MAX - 10, u64::MAX] {
        // Not all systems allow each of them.
        match sftp.read(&*handle, offset, 100).await {
            Ok(data) => assert_eq!(data.data[..], [0; 100], "{offset}"),
            Err(Error::Status(_)) => {}
            Err(error) => panic!("{offset}: {error}"),
        }
    }
    sftp.close(handle).await.unwrap();
}

/// A file or directory without a name would be the directory that it is in.
#[test]
fn an_empty_name_is_refused() {
    use std::os::unix::fs::MetadataExt as _;
    if !has_openssh() {
        return;
    }
    for kind in KINDS {
        let files = files();
        let change = change(kind, &files);
        let server = Server::start_with(files, change);
        let data = server.files.path("home/data");
        let modified = || data.metadata().unwrap().mtime();
        let before = modified();
        for line in ["C0600 1 ", "D0700 0 ", "D0700 0 ."] {
            let input = format!("T1 0 1 0\n{line}\nE\n");
            let target = format!("-r -p -t {}", remote(kind, ""));
            let (status, output) = scp(&server, &target, input.as_bytes());
            let output = String::from_utf8_lossy(&output);
            assert_eq!(status, Some(1), "{kind}: {line:?}: {output}");
            assert_eq!(modified(), before, "{kind}: {line:?}");
        }
    }
}

/// The client waits for the end of `scp` then, so nothing more comes.
#[test]
fn an_upload_that_ends_within_a_line_ends() {
    if !has_openssh() {
        return;
    }
    let server = Server::start_with(files(), json!({}));
    for input in ["C0644 1 file\nx\0?", "C0644 1 file\nx\0T1 0 1", "?"] {
        let (status, _) = scp(&server, "-p -t data", input.as_bytes());
        assert!(status.is_some(), "{input:?}");
    }
    assert!(server.files.path("home/data/file").exists());
}

/// A file system that takes the names of a user in upper and lower case as the
/// same finds the keys for each of them. A rule holds for all.
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_for_a_user_holds_for_each_spelling() {
    use bssh_server::USER;
    use russh::keys::{PrivateKey, PrivateKeyWithHashAlg};
    let files = files();
    files.write("home/data/a.key", "secret");
    files.write("home/data/b.txt", "text");
    let rules = json!([{ "pattern": "*.key", "users": [USER], "action": "deny" }]);
    let server = Server::start_with(files, filter(rules));
    for user in [USER.to_string(), USER.to_uppercase()] {
        let key = PrivateKey::read_openssh_file(server.files.path("id")).unwrap();
        let key = PrivateKeyWithHashAlg::new(std::sync::Arc::new(key), None);
        let config = std::sync::Arc::new(russh::client::Config::default());
        let client = russh::client::connect(config, server.address, bssh_server::AnyKey);
        let mut client = client.await.unwrap();
        let login = client.authenticate_publickey(&user, key).await.unwrap();
        if user != USER && !login.success() {
            eprintln!("skipped: this file system has different names for each case");
            continue;
        }
        let sftp = Sftp::of(client).await;
        let path = |name: &str| server.files.text(&format!("home/data/{name}"));
        let refused = sftp.file(&path("a.key"), OpenFlags::READ).await;
        assert_status(&user, refused, StatusCode::PermissionDenied);
        sftp.file(&path("b.txt"), OpenFlags::READ).await.unwrap();
    }
}

/// The server itself is in `/proc`, with its memory and the files that it has
/// open. A rule for a file means these ways to it as well.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn the_process_of_the_server_is_not_a_file() {
    let rules = json!([{ "pattern": "*.key", "action": "deny" }]);
    for has_filter in [true, false] {
        // SAFETY: it has no conditions.
        if !has_filter && unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root may read everything");
            continue;
        }
        let change = match has_filter {
            true => filter(rules.clone()),
            false => json!({}),
        };
        let server = Server::start_with(files(), change);
        let sftp = Sftp::start(&server).await;
        let pid = server.program.process.id();
        for path in [
            "/proc/self/mem".into(),
            "/proc/self/environ".into(),
            "/proc/thread-self/mem".into(),
            "/proc/self/task/../mem".into(),
            format!("/proc/{pid}/mem"),
            format!("/proc/{pid}/task/{pid}/mem"),
        ] {
            let result = sftp.file(&path, OpenFlags::READ).await;
            assert_status(&path, result, StatusCode::PermissionDenied);
        }
        if has_filter {
            for path in ["/proc/self", "/proc/self/fd", "/dev/fd"] {
                let result = sftp.opendir(path).await;
                assert_status(path, result, StatusCode::PermissionDenied);
            }
        }
        // Others are as before.
        let other = format!("/proc/{}/status", std::process::id());
        sftp.file(&other, OpenFlags::READ).await.unwrap();
        sftp.file("/proc/uptime", OpenFlags::READ).await.unwrap();
    }
}

/// Another program has a lease on a file. An open waits until it gives that back,
/// but the end of the server does not.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_file_with_a_lease_does_not_hold_up_the_end() {
    use std::os::fd::AsRawFd as _;
    use std::time::{Duration, Instant};
    // The crate does not have it.
    const F_SETSIG: libc::c_int = 10;

    for kind in KINDS {
        let files = files();
        files.write("home/data/leased", "content");
        let leased = files.path("home/data/leased");
        let change = change(kind, &files);
        let mut server = Server::start_with(files, change);
        let path = match kind {
            "root" => "/leased".to_string(),
            _ => server.files.text("home/data/leased"),
        };
        let lease = || {
            let file = std::fs::File::options()
                .read(true)
                .write(true)
                .open(&leased)
                .unwrap();
            // The usual signal would end this program.
            // SAFETY: the calls have numbers only.
            let has_lease = unsafe {
                let fd = file.as_raw_fd();
                libc::fcntl(fd, F_SETSIG, libc::SIGWINCH) == 0
                    && libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK) == 0
            };
            has_lease.then_some(file)
        };
        let Some(first) = lease() else {
            eprintln!("skipped: there are no leases here");
            return;
        };
        // The system asks for it when somebody opens the file.
        let wait_for_open = |file: &std::fs::File| {
            let end = Instant::now() + bssh_server::LIMIT;
            // SAFETY: the call has numbers only.
            while unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLEASE) } == libc::F_WRLCK {
                assert!(Instant::now() < end, "{kind}: nobody opens the file");
                std::thread::sleep(Duration::from_millis(10));
            }
        };

        let sftp = std::sync::Arc::new(Sftp::start(&server).await);
        let open = || {
            let (sftp, path) = (std::sync::Arc::clone(&sftp), path.clone());
            tokio::spawn(async move { sftp.file(&path, OpenFlags::READ).await })
        };
        let opened = open();
        wait_for_open(&first);
        drop(first);
        let handle = opened.await.unwrap().unwrap();
        sftp.close(handle).await.unwrap();

        let second = lease().unwrap();
        let _opened = open();
        wait_for_open(&second);
        let begin = Instant::now();
        let pid = nix::unistd::Pid::from_raw(server.program.process.id().try_into().unwrap());
        nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
        server.program.wait_for("the end", |program| {
            program.stderr.text().contains("Server stopped")
        });
        let status = server.program.process.wait().unwrap();
        // The system takes the lease back after 45 seconds.
        assert!(begin.elapsed() < Duration::from_secs(30), "{kind}");
        assert_eq!(status.code(), Some(0), "{kind}");
        drop(second);
    }
}

/// `scp` and `sftp` of OpenSSH with a tree of many files.
#[test]
fn many_files_are_copied() {
    if !has_openssh() {
        return;
    }
    for (kind, protocol) in [("plain", "-O"), ("filter", "-O"), ("filter", "-s")] {
        let files = files();
        for directory in 0..3 {
            std::fs::create_dir_all(files.path(&format!("tree/{directory}"))).unwrap();
            for number in 0..150 {
                files.write(&format!("tree/{directory}/{number}"), &number.to_string());
            }
        }
        let change = change(kind, &files);
        let server = Server::start_with(files, change);
        for arguments in [
            [protocol, "-r", "tree", "{host}:data"],
            [protocol, "-r", "{host}:data/tree", "copy"],
        ] {
            let mut command = server.copy("scp", &arguments);
            command.stdin(Stdio::null());
            let (status, _, errors) = run(command);
            assert_eq!(status, Some(0), "{kind} {protocol}: {errors}");
        }
        for directory in 0..3 {
            for number in 0..150 {
                let path = format!("copy/{directory}/{number}");
                let content = std::fs::read_to_string(server.files.path(&path));
                assert_eq!(content.unwrap(), number.to_string(), "{path}");
            }
        }
    }
}
