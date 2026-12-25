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

//! How often file transfers log in, and what they do when a connection, a file or a
//! host fails. With the real program.

#![cfg(unix)]

#[path = "common/client.rs"]
mod client;
#[path = "common/door.rs"]
mod door;
#[path = "common/own_server.rs"]
mod own_server;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bssh::server::auth::hash_password;
use bssh::server::config::{ServerConfig, UserDefinition};

use nix::sys::signal::Signal;
use russh::keys::{Algorithm, EcdsaCurve};
use tokio::task::JoinHandle;

use client::{Client, wait_until};
use door::{Door, Fate};
use ssh_server::{Log, TestServer, new_key};
use terminal::{RUN_CLIENT, Reply, Workspace, echoes};

const FILES: usize = 100;
/// Of each file.
const SIZE: usize = 5000;
/// About the middle of a transfer of all files.
const MIDDLE: usize = FILES * SIZE / 2;

type Outcome = (Option<i32>, String, String);

/// Hosts with a directory of their own as SFTP root, all reached through doors.
struct Setup {
    work: Workspace,
    doors: Vec<Door>,
    logs: Vec<Log>,
    /// The users that logged in to each host.
    users: Vec<Log>,
}

/// Lets the workspace be removed.
impl Drop for Setup {
    fn drop(&mut self) {
        let mut chmod = std::process::Command::new("chmod");
        let _ = chmod.arg("-R").arg("u+rwx").arg(&self.work.root).status();
    }
}

/// How many clients have connected to the server of `log` since the last call.
fn logins(log: &Log) -> usize {
    let events = std::mem::take(&mut *log.lock().unwrap());
    events.iter().filter(|event| *event == "connected").count()
}

fn content(index: usize) -> Vec<u8> {
    let line = format!("{index:09}\n");
    line.bytes().cycle().take(SIZE).collect()
}

/// The path of a file below the tree.
fn name(index: usize) -> String {
    format!("d{}/f{index:03}", index % 3)
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mode(path: &Path) -> u32 {
    path.metadata().unwrap().permissions().mode() & 0o777
}

fn make_tree(root: &Path) {
    for index in 0..FILES {
        let path = root.join(name(index));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content(index)).unwrap();
    }
    // Nobody can write to it, so it gets its mode at the end.
    set_mode(&root.join("d1"), 0o555);
}

/// How many files `path_of` leads to that are complete.
fn count_complete(path_of: impl Fn(usize) -> PathBuf) -> usize {
    (0..FILES)
        .filter(|index| std::fs::read(path_of(*index)).is_ok_and(|bytes| bytes == content(*index)))
        .count()
}

impl Setup {
    /// One host for each of `fates`, which are those of its first connections.
    async fn new(hosts: &[(&str, &[Fate])], options: &str) -> Self {
        Self::with_host_keys(hosts, options, Algorithm::Ed25519).await
    }

    /// The same with host keys of another type.
    async fn with_host_keys(hosts: &[(&str, &[Fate])], options: &str, host_key: Algorithm) -> Self {
        let work = Workspace::new();
        work.write_key("id", &new_key());
        let (mut doors, mut logs, mut ports) = (Vec::new(), Vec::new(), Vec::new());
        let mut users = Vec::new();
        for (name, fates) in hosts {
            let root = work.root.join(name);
            std::fs::create_dir(&root).unwrap();
            let server = TestServer {
                files: Some(root.canonicalize().unwrap()),
                host_key: host_key.clone(),
                ..Default::default()
            };
            let door = Door::new(server.start().await, fates).await;
            ports.push((*name, door.port));
            logs.push(server.log);
            users.push(server.users);
            doors.push(door);
        }
        work.config(
            &ports,
            &format!("    IdentityFile ~/id\n    IdentitiesOnly yes\n{options}"),
        );
        make_tree(&work.root.join("tree"));
        Self {
            work,
            doors,
            logs,
            users,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.work.root.join(name)
    }

    /// Run the program while all doors are open.
    async fn run(&self, args: &[&str]) -> Outcome {
        self.doors.iter().for_each(Door::open);
        let (code, stdout, stderr) = Client::start(&self.work, args).finish().await;
        (code, String::from_utf8(stdout).unwrap(), stderr)
    }

    /// The copies of the files from a host whose downloads are at `start`.
    fn count_downloads(&self, start: &str) -> usize {
        count_complete(|index| {
            let name = name(index);
            let file = name.rsplit('/').next().unwrap();
            let path = if start.contains(':') {
                format!("output/{start}/{name}")
            } else {
                format!("output/{start}_{file}")
            };
            self.path(&path)
        })
    }
}

/// All ways to copy the tree, and whether they are downloads.
const WAYS: [(&[&str], bool); 4] = [
    (&["upload", "-r", "tree", "/copy"], false),
    (&["upload", "tree/*/f*", "/copy/"], false),
    (&["download", "-r", "/tree", "output"], true),
    (&["download", "/tree/*/f*", "output"], true),
];

#[tokio::test(flavor = "multi_thread")]
async fn each_host_has_one_login_for_all_files() {
    let options = "\nHost b\n    ProxyJump jump";
    let hosts = [("a", &[][..]), ("b", &[]), ("jump", &[])];
    let setup = Setup::new(&hosts, options).await;
    for host in ["a", "b"] {
        make_tree(&setup.path(&format!("{host}/tree")));
    }
    let mut failed = Vec::new();
    for (way, _) in WAYS {
        let outcome = setup.run(&[&["-H", "a,b"], way].concat()).await;
        assert_eq!(outcome.0, Some(0), "{way:?}: {outcome:#?}");
        let logins: Vec<_> = setup.logs.iter().map(logins).collect();
        if logins != [1, 1, 1] {
            failed.push((way, logins));
        }
        if way[0] == "upload" {
            for host in ["a", "b"] {
                let copy = setup.path(&format!("{host}/copy"));
                let count = count_complete(|index| {
                    let name = name(index);
                    copy.join(if way[1] == "-r" { &name } else { &name[3..] })
                });
                assert_eq!(count, FILES, "{way:?}");
                if way[1] == "-r" {
                    assert_eq!(mode(&copy.join("d1")), 0o555);
                    set_mode(&copy.join("d1"), 0o755);
                }
                std::fs::remove_dir_all(copy).unwrap();
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The connection is lost in the middle, and the second one brings the rest.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_connection_is_opened_again_once() {
    let runs = WAYS.map(|(way, is_download)| async move {
        let fates = [Fate::HangUpAfterBytes(MIDDLE)];
        let setup = Setup::new(&[("a", &fates)], "").await;
        make_tree(&setup.path("a/tree"));
        let outcome = setup.run(&[&["-H", "a"], way].concat()).await;
        assert_eq!(outcome.0, Some(0), "{way:?}: {outcome:#?}");
        assert_eq!(setup.doors[0].connections(), 2, "{way:?}: {outcome:#?}");
        assert!(
            outcome.2.contains("was lost. Connecting again"),
            "{outcome:#?}"
        );
        let is_tree = way[1] == "-r";
        let port = setup.doors[0].port;
        let count = if is_download && is_tree {
            let start = format!("tester@127.0.0.1:{port}");
            let directory = setup.path(&format!("output/{start}/d1"));
            assert_eq!(mode(&directory), 0o555, "{outcome:#?}");
            setup.count_downloads(&start)
        } else if is_download {
            setup.count_downloads("127.0.0.1")
        } else {
            let copy = setup.path("a/copy");
            if is_tree {
                assert_eq!(mode(&copy.join("d1")), 0o555, "{outcome:#?}");
            }
            count_complete(|index| {
                let name = name(index);
                copy.join(if is_tree { &name } else { &name[3..] })
            })
        };
        assert_eq!(count, FILES, "{way:?}: {outcome:#?}");
    });
    futures::future::join_all(runs).await;
}

/// Without a second connection, or after the loss of that one too, each file that
/// did not arrive is a failure, and none is asked for on its own.
#[tokio::test(flavor = "multi_thread")]
async fn the_rest_fails_without_a_connection() {
    let lost = Fate::HangUpAfterBytes(MIDDLE);
    let lost_early = Fate::HangUpAfterBytes(MIDDLE / 2);
    for (second, message) in [
        (Fate::Refuse, "was lost, and connecting again failed"),
        (lost_early, "was lost, and is not opened again"),
    ] {
        for (way, is_download) in [WAYS[1], WAYS[3]] {
            let fates = [lost.clone(), second.clone()];
            let setup = Setup::new(&[("a", &fates), ("b", &[])], "").await;
            for host in ["a", "b"] {
                make_tree(&setup.path(&format!("{host}/tree")));
            }
            let outcome = setup.run(&[&["-H", "a,b"], way].concat()).await;
            assert_eq!(outcome.0, Some(1), "{way:?}: {outcome:#?}");
            assert_eq!(setup.doors[0].connections(), 2, "{way:?}: {outcome:#?}");
            let counts = ["a", "b"].map(|host| {
                if is_download {
                    let index = usize::from(host == "b");
                    let port = setup.doors[index].port;
                    setup.count_downloads(&format!("127.0.0.1_{port}"))
                } else {
                    count_complete(|index| {
                        setup.path(&format!("{host}/copy/{}", &name(index)[3..]))
                    })
                }
            });
            // The other host is not affected.
            assert_eq!(counts[1], FILES, "{way:?}: {outcome:#?}");
            assert!((1..FILES).contains(&counts[0]), "{way:?}: {counts:?}");
            // The last file may be complete without an answer that says so.
            let failed = outcome.1.matches(message).count();
            assert!(
                failed == FILES - counts[0] || failed == FILES - counts[0] + 1,
                "{way:?}: {failed} failed, {counts:?}: {outcome:#?}"
            );
            let summary = format!("{failed} transfers failed");
            assert!(outcome.1.contains(&summary), "{way:?}: {outcome:#?}");
        }
    }
}

/// The first connection has made the file, and nobody can open it to write any more.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_file_is_continued() {
    let fates = [Fate::HangUpAfterBytes(MIDDLE)];
    let setup = Setup::new(&[("a", &fates)], "").await;
    let file = setup.path("large/file");
    std::fs::create_dir(setup.path("large")).unwrap();
    let bytes = vec![7; MIDDLE * 3];
    std::fs::write(&file, &bytes).unwrap();
    set_mode(&file, 0o440);
    set_mode(&setup.path("large"), 0o500);
    let outcome = setup
        .run(&["-H", "a", "upload", "-r", "large", "/copy"])
        .await;
    assert_eq!(outcome.0, Some(0), "{outcome:#?}");
    assert_eq!(setup.doors[0].connections(), 2, "{outcome:#?}");
    let copy = setup.path("a/copy/file");
    assert!(std::fs::read(&copy).unwrap() == bytes);
    assert_eq!(mode(&copy), 0o440);
    assert_eq!(mode(&setup.path("a/copy")), 0o500);
}

/// An error of one file is no reason to leave out the others.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_fails_does_not_end_the_others() {
    let setup = Setup::new(&[("a", &[])], "").await;
    make_tree(&setup.path("a/tree"));
    // A directory in the place of a file, and a file that nobody may read.
    std::fs::create_dir_all(setup.path("a/copy/d1/f040")).unwrap();
    let args = ["-H", "a", "upload", "-r", "tree", "/copy"];
    let outcome = setup.run(&args).await;
    assert_eq!(outcome.0, Some(1), "{outcome:#?}");
    assert!(outcome.1.contains("1 transfers failed"), "{outcome:#?}");
    let copy = setup.path("a/copy");
    assert_eq!(count_complete(|index| copy.join(name(index))), FILES - 1);
    assert_eq!(logins(&setup.logs[0]), 1, "{outcome:#?}");

    // The directory was there, so only a new one shows the mode after an error.
    set_mode(&setup.path("tree/d1/f040"), 0);
    if std::fs::File::open(setup.path("tree/d1/f040")).is_ok() {
        // This user may read everything.
        return;
    }
    let args = ["-H", "a", "upload", "-r", "tree", "/copy2"];
    let outcome = setup.run(&args).await;
    assert_eq!(outcome.0, Some(1), "{outcome:#?}");
    let copy = setup.path("a/copy2");
    assert_eq!(count_complete(|index| copy.join(name(index))), FILES - 1);
    assert_eq!(mode(&copy.join("d1")), 0o555, "{outcome:#?}");
    assert_eq!(logins(&setup.logs[0]), 1, "{outcome:#?}");

    set_mode(&setup.path("a/tree/d1/f040"), 0);
    let args = ["-H", "a", "download", "/tree/*/f*", "output"];
    let outcome = setup.run(&args).await;
    assert_eq!(outcome.0, Some(1), "{outcome:#?}");
    assert!(outcome.1.contains("1 transfers failed"), "{outcome:#?}");
    assert_eq!(setup.count_downloads("127.0.0.1"), FILES - 1);
    assert_eq!(logins(&setup.logs[0]), 1, "{outcome:#?}");
}

/// A name can stand for several hosts. Those that have a part of the files each would
/// look like a success. The other one must not even get a password.
#[tokio::test(flavor = "multi_thread")]
async fn another_host_does_not_get_the_rest() {
    let curve = EcdsaCurve::NistP256;
    let ecdsa = Algorithm::Ecdsa { curve };
    let runs = [
        (WAYS[0], Algorithm::Ed25519, false),
        (WAYS[3], Algorithm::Ed25519, false),
        // The first server would have shown its known key again.
        (WAYS[0], ecdsa.clone(), false),
        // Nothing but the key tells the servers apart.
        (WAYS[0], Algorithm::Ed25519, true),
        (WAYS[0], ecdsa, true),
    ]
    .map(|((way, is_download), key, has_jump_host)| async move {
        // The second connection to `a` gets to the server of `b`.
        let lost = Fate::HangUpAfterBytes(MIDDLE);
        let other = Setup::with_host_keys(&[("b", &[])], "", key.clone()).await;
        make_tree(&other.path("b/tree"));
        let fates = [lost, Fate::ForwardTo(other.doors[0].target)];
        let setup = Setup::new(&[("a", &fates)], "").await;
        make_tree(&setup.path("a/tree"));
        let jump_host = TestServer::default().start().await;
        let jump_host = format!("tester@127.0.0.1:{jump_host}");
        let options: &[&str] = if has_jump_host {
            &["-H", "a", "-J", &jump_host]
        } else {
            &["-H", "a"]
        };
        let outcome = setup.run(&[options, way].concat()).await;
        assert_eq!(outcome.0, Some(1), "{way:?} {key}: {outcome:#?}");
        let shown = "was lost, and connecting again failed";
        assert!(outcome.1.contains(shown), "{way:?} {key}: {outcome:#?}");
        if key == Algorithm::Ed25519 {
            let shown = "the server has another host key, so it may be another host";
            assert!(outcome.1.contains(shown), "{way:?}: {outcome:#?}");
        }
        assert_eq!(setup.doors[0].connections(), 2, "{way:?}: {outcome:#?}");
        assert_eq!(logins(&other.logs[0]), 1, "{way:?}: {outcome:#?}");
        let users = other.users[0].lock().unwrap().clone();
        assert!(users.is_empty(), "{way:?} {key}: {users:?}");
        assert!(!other.path("b/copy").exists(), "{way:?}: {outcome:#?}");
        if is_download {
            let count = setup.count_downloads("127.0.0.1");
            assert!((1..FILES).contains(&count), "{way:?}: {count}");
        }
    });
    futures::future::join_all(runs).await;
}

/// Something else answers at another address of the name by then, or the addresses
/// come in another order.
#[tokio::test(flavor = "multi_thread")]
async fn the_second_connection_goes_to_the_address_of_the_first() {
    let setup = Setup::new(&[("a", &[Fate::HangUpAfterBytes(MIDDLE)])], "").await;
    let door = &setup.doors[0];
    let settings = format!(
        "Host a\n    HostName localhost\n    Port {}\n    User tester\n    IdentityFile ~/id\n    IdentitiesOnly yes\n",
        door.port
    );
    setup.work.write_private("ssh_config", &settings);
    let client = Client::start(&setup.work, &["-H", "a", "upload", "-r", "tree", "/copy"]);
    // Here, only the IPv4 address has a server.
    wait_until(|| door.connections() == 1).await;
    let other = std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, door.port));
    door.open();
    let (code, stdout, stderr) = client.finish().await;
    let stdout = String::from_utf8(stdout).unwrap();
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert_eq!(door.connections(), 2, "{stderr}");
    let copy = setup.path("a/copy");
    assert_eq!(count_complete(|index| copy.join(name(index))), FILES);
    // Or this would not show anything, as on a machine without IPv6.
    if let Ok(other) = other {
        other.set_nonblocking(true).unwrap();
        assert!(other.accept().is_err(), "{stderr}");
    }
}

/// How a run of [`WAYS`] has ended, whose files are those of [`make_small_tree`].
fn check_the_truth(setup: &Setup, way: &[&str], outcome: &Outcome) {
    let is_download = way[0] == "download";
    let is_tree = way[1] == "-r";
    let port = setup.doors[0].port;
    let copy = |index: usize| {
        let name = name(index);
        setup.path(&match (is_download, is_tree) {
            (false, true) => format!("a/copy/{name}"),
            (false, false) => format!("a/copy/{}", &name[3..]),
            (true, true) => format!("output/tester@127.0.0.1:{port}/{name}"),
            (true, false) => format!("output/127.0.0.1_{}", &name[3..]),
        })
    };
    let is_complete = |index| std::fs::read(copy(index)).is_ok_and(|it| it == small(index));
    let missing: Vec<_> = (0..SMALL_FILES)
        .filter(|index| !is_complete(*index))
        .collect();
    match outcome.0 {
        Some(0) => assert!(missing.is_empty(), "{way:?}: {missing:?}: {outcome:#?}"),
        code => assert_eq!(code, Some(1), "{way:?}: {outcome:#?}"),
    }
    if outcome.0 == Some(0) && is_tree {
        let directory = copy(1).parent().unwrap().to_path_buf();
        assert_eq!(mode(&directory), 0o555, "{way:?}: {outcome:#?}");
    }
    // Each file with a success is there, also if others failed.
    let mut file = "";
    let mut successes = 0;
    for line in outcome.1.lines() {
        if let Some((_, target)) = line.split_once(" → ") {
            file = target;
        } else if line.contains("uploaded successfully") {
            let index = (0..SMALL_FILES).find(|index| copy(*index).ends_with(&file[1..]));
            assert!(is_complete(index.unwrap()), "{file}: {outcome:#?}");
            successes += 1;
        } else if let Some((_, path)) = line.split_once("File downloaded to ") {
            let index = (0..SMALL_FILES).find(|index| path.contains(&name(*index)[3..]));
            assert!(is_complete(index.unwrap()), "{path}: {outcome:#?}");
            successes += 1;
        }
    }
    if !(is_download && is_tree) && outcome.0 == Some(0) {
        assert_eq!(successes, SMALL_FILES, "{way:?}: {outcome:#?}");
    }
}

const SMALL_FILES: usize = 9;

/// Content of very different sizes, one with several requests.
fn small(index: usize) -> Vec<u8> {
    let size = [0, 1, 70_000, 5000][index % 4] * (index + 1);
    let line = format!("{index:09}\n");
    line.bytes().cycle().take(size).collect()
}

fn make_small_tree(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
    for index in 0..SMALL_FILES {
        let path = root.join(name(index));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, small(index)).unwrap();
    }
    set_mode(&root.join("d1"), 0o555);
}

/// Whatever was on its way at the end of a connection: the exit status and the results
/// of the files say what is there.
#[tokio::test(flavor = "multi_thread")]
async fn the_result_is_true_wherever_a_connection_ends() {
    use futures::StreamExt as _;

    /// How many places for each way.
    const PLACES: usize = 14;

    let run = |way: &'static [&'static str], fates: Vec<Fate>| async move {
        let setup = Setup::new(&[("a", &fates)], "").await;
        for tree in ["tree", "a/tree"] {
            set_mode_if_there(&setup.path(tree).join("d1"), 0o755);
            make_small_tree(&setup.path(tree));
        }
        let outcome = setup.run(&[&["-H", "a"], way].concat()).await;
        check_the_truth(&setup, way, &outcome);
        (outcome.0, setup.doors[0].traffic())
    };
    let mut runs = Vec::new();
    for (way, _) in WAYS {
        let (code, traffic) = run(way, Vec::new()).await;
        assert_eq!(code, Some(0), "{way:?}");
        for place in 0..PLACES {
            let end = |place| Fate::HangUpAfterBytes(traffic * place / PLACES);
            // Every third one is lost again.
            let mut fates = vec![end(place)];
            if place % 3 == 2 {
                fates.push(end(PLACES - place));
            }
            runs.push(run(way, fates));
        }
    }
    let codes: Vec<_> = futures::stream::iter(runs)
        .buffer_unordered(8)
        .map(|(code, _)| code)
        .collect()
        .await;
    // Both kinds of ends have been there.
    for code in [0, 1] {
        assert!(codes.contains(&Some(code)), "{codes:?}");
    }
}

fn set_mode_if_there(path: &Path, mode: u32) {
    if path.exists() {
        set_mode(path, mode);
    }
}

/// A server that takes only the password `secret` of `tester`.
async fn start_password_server(work: &Workspace) -> (SocketAddr, JoinHandle<anyhow::Result<()>>) {
    let user = UserDefinition {
        name: "tester".into(),
        password_hash: hash_password("secret").unwrap(),
        shell: Some("/bin/sh".into()),
        home: Some(work.root.clone()),
        env: Default::default(),
    };
    let config = ServerConfig::builder()
        .host_key(work.write_key("host", &new_key()))
        .allow_publickey_auth(false)
        .allow_password_auth(true)
        .password_users(vec![user])
        .build();
    own_server::start(config).await
}

/// A code can be used only once, and nobody waits for thousands of questions.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_is_asked_for_again_only_after_a_loss() {
    const QUESTION: &str = "tester@127.0.0.1's password: ";
    let work = Workspace::new();
    make_tree(&work.root.join("tree"));
    let (address, _server) = start_password_server(&work).await;

    let doors = [&[][..], &[Fate::HangUpAfterBytes(MIDDLE)]];
    let doors = doors.map(|fates| Door::new(address.port(), fates));
    let doors = futures::future::join_all(doors).await;
    doors.iter().for_each(Door::open);
    work.config(&[("a", doors[0].port), ("b", doors[1].port)], "");
    for (host, questions) in [("a", 1), ("b", 2)] {
        let copy = work.root.join(format!("copy-{host}"));
        let args = ["-H", host, "upload", "-r", "tree", copy.to_str().unwrap()];
        let replies = vec![(QUESTION, "secret\n"); questions];
        let (success, terminal) = work.run_on_tty(&args, &replies).await;
        assert!(success, "{terminal}");
        assert_eq!(terminal.matches(QUESTION).count(), questions, "{terminal}");
        assert_eq!(count_complete(|index| copy.join(name(index))), FILES);
        set_mode(&copy.join("d1"), 0o755);
    }
    set_mode(&work.root.join("tree/d1"), 0o755);

    // Nobody can answer.
    let args = ["-H", "a", "upload", "-r", "tree", "nowhere"];
    let (success, output) = work.run(&args).await;
    assert!(!success, "{output}");
    let summary = format!("{FILES} transfers failed");
    assert!(output.contains(&summary), "{output}");
}

/// The terminal is as before, whatever ends the program.
#[tokio::test(flavor = "multi_thread")]
async fn a_signal_ends_the_question_after_a_loss() {
    const QUESTION: &str = "tester@127.0.0.1's password: ";
    let runs = [
        (None, "status=130"),
        (Some(Signal::SIGTERM), "status=143"),
        (Some(Signal::SIGHUP), "status=129"),
    ]
    .map(|(signal, status)| async move {
        let work = Workspace::new();
        make_tree(&work.root.join("tree"));
        set_mode(&work.root.join("tree/d1"), 0o755);
        let (address, _server) = start_password_server(&work).await;
        let door = Door::new(address.port(), &[Fate::HangUpAfterBytes(MIDDLE)]).await;
        door.open();
        work.config(&[("a", door.port)], "");
        let copy = work.root.join("copy");
        let args = ["-H", "a", "upload", "-r", "tree", copy.to_str().unwrap()];
        let end = signal.map_or(Reply::Type("\x03"), Reply::Signal);
        let replies = vec![(QUESTION, Reply::Type("secret\n")), (QUESTION, end)];
        let output = work.run_in_shell(RUN_CLIENT, &args, replies).await;
        assert!(output.contains(status), "{signal:?}: {output}");
        assert!(echoes(&output), "{signal:?}: {output}");
        assert_eq!(output.matches(QUESTION).count(), 2, "{output}");
        assert_eq!(door.connections(), 2, "{output}");
    });
    futures::future::join_all(runs).await;
}

/// The second connection is made while nothing answers there, or the first one has
/// fallen silent.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_ends_a_transfer_that_waits_for_the_network() {
    let lost = Fate::HangUpAfterBytes(MIDDLE);
    let silent = Fate::SilentAfterBytes(MIDDLE);
    for (fates, connections) in [(vec![lost, Fate::Ignore], 2), (vec![silent], 1)] {
        for (way, _) in [WAYS[0], WAYS[3]] {
            let setup = Setup::new(&[("a", &fates)], "").await;
            make_tree(&setup.path("a/tree"));
            let door = &setup.doors[0];
            door.open();
            let args = [&["-H", "a", "--batch"], way].concat();
            let mut client = Client::start(&setup.work, &args);
            let is_quiet = || door.is_quiet_for(Duration::from_millis(500));
            wait_until(|| door.connections() == connections && is_quiet()).await;
            client.interrupt();
            assert_eq!(client.exit_code().await, Some(130), "{way:?}");
        }
    }
}

/// The file is known before a host has its turn.
#[tokio::test(flavor = "multi_thread")]
async fn one_file_is_named_before_the_first_answer() {
    let setup = Setup::new(&[("a", &[]), ("b", &[])], "").await;
    let args = [
        "-H",
        "a,b",
        "--parallel",
        "1",
        "upload",
        "tree/d0/f000",
        "/copy",
    ];
    let mut client = Client::start(&setup.work, &args);
    client.read_until("tree/d0/f000 → /copy").await;
    setup.doors.iter().for_each(Door::open);
    let (code, _, stderr) = client.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
}

/// The first host gets all files while the second one does not even answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_host_does_not_hold_up_the_others() {
    let setup = Setup::new(&[("a", &[]), ("b", &[])], "").await;
    make_tree(&setup.path("a/tree"));
    make_tree(&setup.path("b/tree"));
    setup.doors[0].open();
    let copy = setup.path("a/copy");
    let args = ["-H", "a,b", "upload", "-r", "tree", "/copy"];
    let client = Client::start(&setup.work, &args);
    wait_until(|| count_complete(|index| copy.join(name(index))) == FILES).await;
    setup.doors[1].open();
    let (code, stdout, stderr) = client.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    // By file, with the hosts in their order.
    let stdout = String::from_utf8(stdout).unwrap();
    let shown: Vec<_> = stdout
        .lines()
        .skip_while(|line| !line.contains("Destination:"))
        .filter(|line| line.contains(" → ") || line.contains("uploaded successfully"))
        .collect();
    assert_eq!(shown.len(), FILES * 3, "{stdout}");
    for lines in shown.chunks(3) {
        assert!(lines[0].contains(" → "), "{lines:?}");
        for (line, door) in lines[1..].iter().zip(&setup.doors) {
            assert!(line.contains(&door.port.to_string()), "{lines:?}");
        }
    }
}

/// Nobody reads the output, which is longer than any pipe.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_ends_a_transfer_whose_output_is_not_read() {
    let setup = Setup::new(&[("a", &[]), ("b", &[])], "").await;
    setup.doors[0].open();
    // A part of each line, so that the output is longer than a pipe takes.
    let name_of_copy = ["x".repeat(200).as_str(); 3].join("/");
    let destination = format!("/{name_of_copy}");
    let args = ["-H", "a,b", "--batch", "upload", "-r", "tree", &destination];
    let mut client = Client::start(&setup.work, &args);
    // Up to here it is read, so that the list of the files is through.
    client.read_until("Destination:").await;
    let copy = setup.path(&format!("a/{name_of_copy}"));
    wait_until(|| copy.join(name(0)).exists()).await;
    setup.doors[1].open();
    let other = setup.path(&format!("b/{name_of_copy}"));
    wait_until(|| count_complete(|index| other.join(name(index))) == FILES).await;
    client.interrupt();
    assert_eq!(client.exit_code().await, Some(130));
}
