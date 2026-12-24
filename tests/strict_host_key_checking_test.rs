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

//! End-to-end tests of `StrictHostKeyChecking`, and of errors in the default
//! configuration files: the real program against in-process servers.
//!
//! The configuration is always the default one, `~/.ssh/config` of a temporary
//! `HOME`, unless a test is about something else.

#![cfg(unix)]

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/terminal.rs"]
mod terminal;

use login_server::{Mode as Login, events, new_key, start_server_with_key};
use russh::keys::PrivateKey;
use terminal::{Reply, Workspace};

/// Where the tests find a system-wide file. Only debug builds read the variable.
const SYSTEM_CONFIG: &str = "BSSH_TEST_SYSTEM_SSH_CONFIG";

/// The ways to run something on several hosts.
const MODES: [&str; 10] = [
    "exec",
    "stream",
    "output-dir",
    "tui",
    "interactive",
    "upload",
    "download",
    "download -r",
    "ping",
    "pdsh",
];

/// Algorithm and key, as in known_hosts.
fn public(key: &PrivateKey) -> String {
    let public = key.public_key().to_openssh().unwrap();
    let fields: Vec<_> = public.split_whitespace().take(2).collect();
    fields.join(" ")
}

struct Host {
    port: u16,
    key: String,
    log: Arc<Mutex<Vec<String>>>,
}

impl Host {
    async fn start() -> Self {
        let key = new_key();
        let (port, log) = start_server_with_key(Login::AcceptKey, key.clone(), None).await;
        Self {
            port,
            key: public(&key),
            log,
        }
    }

    fn was_used(&self) -> bool {
        !events(&self.log).is_empty()
    }
}

/// The servers `one` and `two`. In a cluster they are named `127.0.0.1` and
/// `localhost`, because ssh_config gives no address to the nodes of a cluster.
struct Network {
    work: Workspace,
    one: Host,
    two: Host,
}

impl Network {
    /// `one` and `two` are lines for the block of each host.
    async fn start(one: &str, two: &str) -> Self {
        let network = Self {
            work: Workspace::new(),
            one: Host::start().await,
            two: Host::start().await,
        };
        network.configure("", one, two);
        let cluster = format!(
            "clusters:\n  web:\n    nodes:\n      - tester@127.0.0.1:{}\n      - tester@localhost:{}\n",
            network.one.port, network.two.port
        );
        network.work.write_private("cluster.yaml", &cluster);
        network.work.write_private("payload", "data");
        network
    }

    fn configure(&self, first: &str, one: &str, two: &str) {
        let identity = self.work.write_key("identity", &new_key());
        let config = format!(
            "{first}\nHost one 127.0.0.1\n HostName 127.0.0.1\n Port {}\n {one}\nHost two localhost\n HostName 127.0.0.1\n Port {}\n {two}\nHost *\n User tester\n IdentityFile {}\n",
            self.one.port,
            self.two.port,
            identity.display()
        );
        fs::create_dir_all(self.work.root.join(".ssh")).unwrap();
        self.work.write_private(".ssh/config", &config);
    }

    /// Run bssh in `mode` on both hosts.
    async fn run(&self, mode: &str, from_cluster: bool, options: &[&str]) -> (bool, String) {
        run_mode(&self.work, mode, from_cluster, "one,two", options).await
    }

    async fn run_args(&self, args: &[&str]) -> (bool, String) {
        run_args(&self.work, args).await
    }

    fn known_hosts(&self) -> String {
        fs::read_to_string(self.work.root.join(".ssh/known_hosts")).unwrap_or_default()
    }

    /// Store wrong keys for both hosts, under all of their names.
    fn store_other_keys(&self) {
        let mut lines = String::new();
        for host in [&self.one, &self.two] {
            for name in ["127.0.0.1", "localhost"] {
                lines += &format!("[{name}]:{} {}\n", host.port, public(&new_key()));
            }
        }
        self.work.write_private(".ssh/known_hosts", &lines);
    }

    /// Whether the last run used `host` and stored its key. Forgets both.
    fn take_result(&self) -> [(bool, bool); 2] {
        let stored = self.known_hosts();
        let _ = fs::remove_file(self.work.root.join(".ssh/known_hosts"));
        [&self.one, &self.two].map(|host| {
            let result = (host.was_used(), stored.contains(&host.key));
            host.log.lock().unwrap().clear();
            result
        })
    }
}

/// Compare, and describe a difference. All modes run before a test fails.
fn compare<T: PartialEq + std::fmt::Debug>(actual: T, expected: T, context: &str) -> Vec<String> {
    if actual == expected {
        return Vec::new();
    }
    vec![format!("{actual:?} instead of {expected:?}: {context}")]
}

fn assert_no_failures(failures: Vec<Vec<String>>) {
    let failures = failures.concat();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

const REFUSED: (bool, bool) = (false, false);
const STORED: (bool, bool) = (true, true);
/// Connected although another key is stored.
const UNCHECKED: (bool, bool) = (true, false);

async fn run_args(work: &Workspace, args: &[&str]) -> (bool, String) {
    let mut command = work.program(env!("CARGO_BIN_EXE_bssh"));
    // The file of this machine must not change the result.
    command.env(SYSTEM_CONFIG, work.root.join("system_config"));
    command.args(args);
    work.run_without_tty(command, Stdio::null()).await
}

async fn run_mode(
    work: &Workspace,
    mode: &str,
    from_cluster: bool,
    hosts: &str,
    options: &[&str],
) -> (bool, String) {
    let path = |name: &str| work.root.join(name).to_str().unwrap().to_string();
    let (cluster, payload, root) = (path("cluster.yaml"), path("payload"), path(""));
    let mut args = match (mode, from_cluster) {
        ("pdsh", _) => vec!["--pdsh-compat", "-w", hosts],
        (_, false) => vec!["-H", hosts],
        (_, true) => vec!["--config", &cluster, "--cluster", "web"],
    };
    args.extend(options);
    args.extend(match mode {
        "exec" | "tui" | "pdsh" => vec!["true"],
        "stream" => vec!["--stream", "true"],
        "output-dir" => vec!["--output-dir", "output", "true"],
        "interactive" => vec!["interactive"],
        "upload" => vec!["upload", &payload, "/tmp/unused"],
        "download" => vec!["download", "/tmp/unused", &root],
        "download -r" => vec!["download", "-r", "/tmp/unused", &root],
        "ping" => vec!["ping"],
        _ => unreachable!(),
    });
    if mode != "tui" {
        return run_args(work, &args).await;
    }
    let mut command = work.program(env!("CARGO_BIN_EXE_bssh"));
    command
        .env(SYSTEM_CONFIG, work.root.join("system_config"))
        .args(&args);
    let replies = vec![("All tasks completed", Reply::Type("q"))];
    work.run_command_on_tty(command, replies).await
}

/// All modes with `-H`, and with a YAML cluster where that is possible.
fn every_mode() -> impl Iterator<Item = (&'static str, bool)> {
    let with_cluster = MODES.into_iter().filter(|mode| *mode != "pdsh");
    MODES
        .into_iter()
        .map(|mode| (mode, false))
        .chain(with_cluster.map(|mode| (mode, true)))
}

// ------------------------------------------------- each host has its own value

#[tokio::test(flavor = "multi_thread")]
async fn every_mode_uses_the_value_of_each_host() {
    let runs = every_mode().map(|(mode, from_cluster)| async move {
        let network = Network::start(
            "StrictHostKeyChecking yes",
            "StrictHostKeyChecking accept-new",
        )
        .await;
        let (_, output) = network.run(mode, from_cluster, &[]).await;
        let result = network.take_result();
        let context = format!("{mode}, cluster {from_cluster}: {output}");
        compare(result, [REFUSED, STORED], &context)
    });
    assert_no_failures(futures::future::join_all(runs).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_mode_refuses_unknown_hosts_with_strict_checking() {
    let runs = every_mode().map(|(mode, from_cluster)| async move {
        let network = Network::start("", "").await;
        let from_option = ["-o", "StrictHostKeyChecking=yes"];
        let mut failures = Vec::new();
        for from_config in [true, false] {
            let options = match (from_config, mode) {
                (true, _) => {
                    network.configure("StrictHostKeyChecking yes", "", "");
                    &[][..]
                }
                // pdsh has no such option.
                (false, "pdsh") => continue,
                (false, _) => {
                    network.configure("", "", "");
                    &from_option
                }
            };
            let (success, output) = network.run(mode, from_cluster, options).await;
            let result = network.take_result();
            let context = format!("{mode}, cluster {from_cluster}, config {from_config}: {output}");
            failures.extend(compare(result, [REFUSED, REFUSED], &context));
            failures.extend(compare(success, false, &context));
        }
        failures
    });
    assert_no_failures(futures::future::join_all(runs).await);
}

/// `no` turns the check off for one host, and the other one still refuses a
/// changed key.
#[tokio::test(flavor = "multi_thread")]
async fn every_mode_checks_changed_keys_unless_the_host_has_no() {
    let runs = every_mode().map(|(mode, from_cluster)| async move {
        let network = Network::start("StrictHostKeyChecking no", "").await;
        network.store_other_keys();
        let (_, output) = network.run(mode, from_cluster, &[]).await;
        let context = format!("{mode}, cluster {from_cluster}: {output}");
        let mut failures = compare(network.take_result(), [UNCHECKED, REFUSED], &context);

        network.configure("", "", "");
        network.store_other_keys();
        let (_, output) = network.run(mode, from_cluster, &[]).await;
        let context = format!("{mode}, cluster {from_cluster}: {output}");
        failures.extend(compare(network.take_result(), [REFUSED, REFUSED], &context));
        failures
    });
    assert_no_failures(futures::future::join_all(runs).await);
}

/// The same name with two users has two values, as `Match user` says.
#[tokio::test(flavor = "multi_thread")]
async fn a_match_block_for_the_user_selects_the_value() {
    let network = Network::start("", "").await;
    network.configure(
        "Match user careful\n StrictHostKeyChecking yes\nMatch user tester\n StrictHostKeyChecking accept-new",
        "",
        "",
    );
    let hosts = "careful@one,tester@two";
    let (_, output) = run_mode(&network.work, "exec", false, hosts, &[]).await;
    assert_eq!(network.take_result(), [REFUSED, STORED], "{output}");

    let cluster = format!(
        "clusters:\n  web:\n    nodes:\n      - careful@127.0.0.1:{}\n      - host: 127.0.0.1\n        port: {}\n        user: tester\n",
        network.one.port, network.two.port
    );
    network.work.write_private("cluster.yaml", &cluster);
    for mode in ["exec", "interactive", "download -r"] {
        let (_, output) = network.run(mode, true, &[]).await;
        let context = format!("{mode}: {output}");
        assert_eq!(network.take_result(), [REFUSED, STORED], "{context}");
    }
}

/// If a cluster names no user, the `User` of ssh_config selects the blocks.
#[tokio::test(flavor = "multi_thread")]
async fn a_cluster_without_a_user_selects_the_block_of_the_configured_user() {
    let network = Network::start("User careful", "User careful").await;
    network.configure(
        "Match originalhost 127.0.0.1,localhost\n User careful\nMatch user careful\n StrictHostKeyChecking yes",
        "",
        "",
    );
    let cluster = format!(
        "clusters:\n  web:\n    nodes:\n      - 127.0.0.1:{}\n      - host: localhost\n        port: {}\n",
        network.one.port, network.two.port
    );
    network.work.write_private("cluster.yaml", &cluster);
    for mode in ["exec", "interactive", "download -r"] {
        let (_, output) = network.run(mode, true, &[]).await;
        let context = format!("{mode}: {output}");
        assert_eq!(network.take_result(), [REFUSED, REFUSED], "{context}");
    }
}

/// The value belongs to the name that was typed, the alias only to known_hosts.
#[tokio::test(flavor = "multi_thread")]
async fn a_host_key_alias_does_not_select_the_value() {
    let network = Network::start("HostKeyAlias relaxed", "HostKeyAlias strict").await;
    network.configure(
        "Host relaxed two\n StrictHostKeyChecking accept-new\nHost strict one\n StrictHostKeyChecking yes",
        "HostKeyAlias relaxed",
        "HostKeyAlias strict",
    );
    let (_, output) = network.run("exec", false, &[]).await;
    assert!(network.known_hosts().starts_with("strict "), "{output}");
    assert_eq!(network.take_result(), [REFUSED, STORED], "{output}");
}

// ------------------------------------------------------------ order and values

/// The hosts of a run with one destination, and of one with several hosts.
const TARGETS: [&[&str]; 2] = [&["one"], &["-H", "one"]];

#[tokio::test(flavor = "multi_thread")]
async fn the_flag_wins_over_the_option_and_the_option_over_ssh_config() {
    let network = Network::start("", "").await;
    for target in TARGETS {
        for (flag, option, config, expected) in [
            (Some("accept-new"), Some("yes"), "yes", STORED),
            (Some("tofu"), None, "yes", STORED),
            (Some("yes"), Some("accept-new"), "no", REFUSED),
            (Some("no"), Some("yes"), "yes", UNCHECKED),
            (None, Some("accept-new"), "yes", STORED),
            (None, Some("yes"), "accept-new", REFUSED),
            (None, Some("no"), "yes", UNCHECKED),
            (None, None, "yes", REFUSED),
        ] {
            network.configure(&format!("StrictHostKeyChecking {config}"), "", "");
            let flag = flag.map(|value| format!("--strict-host-key-checking={value}"));
            let option = option.map(|value| format!("-oStrictHostKeyChecking={value}"));
            let mut args: Vec<_> = flag.iter().chain(&option).map(String::as_str).collect();
            args.extend(target);
            args.push("true");
            if expected == UNCHECKED {
                network.store_other_keys();
            }
            let (_, output) = network.run_args(&args).await;
            let [result, _] = network.take_result();
            assert_eq!(result, expected, "{args:?} over {config}: {output}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_spelling_has_its_meaning_in_all_places() {
    let network = Network::start("", "").await;
    for target in TARGETS {
        for (value, unknown, changed) in [
            ("yes", REFUSED, REFUSED),
            ("true", REFUSED, REFUSED),
            ("True", REFUSED, REFUSED),
            ("no", STORED, UNCHECKED),
            ("off", STORED, UNCHECKED),
            ("false", STORED, UNCHECKED),
            ("accept-new", STORED, REFUSED),
            // There is nobody to ask.
            ("ask", REFUSED, REFUSED),
        ] {
            for place in ["flag", "option", "config"] {
                network.configure("", "", "");
                let mut args = Vec::new();
                match place {
                    "flag" => args.push(format!("--strict-host-key-checking={value}")),
                    "option" => args.push(format!("-oStrictHostKeyChecking={value}")),
                    _ => network.configure(&format!("StrictHostKeyChecking {value}"), "", ""),
                }
                let mut args: Vec<_> = args.iter().map(String::as_str).collect();
                args.extend(target);
                args.push("true");
                let (_, output) = network.run_args(&args).await;
                let [result, _] = network.take_result();
                assert_eq!(result, unknown, "{place} {value} {target:?}: {output}");

                network.store_other_keys();
                let (_, output) = network.run_args(&args).await;
                let [result, _] = network.take_result();
                assert_eq!(result, changed, "{place} {value} {target:?}: {output}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_value_is_an_error_that_names_its_source() {
    let network = Network::start("", "").await;
    for target in TARGETS {
        // `tofu` is only for the flag.
        for (place, value, source) in [
            ("flag", "bogus", "--strict-host-key-checking"),
            ("flag", "", "--strict-host-key-checking"),
            ("option", "bogus", "-o option #1"),
            ("option", "tofu", "-o option #1"),
            ("config", "bogus", "/.ssh/config, line 1"),
            ("config", "tofu", "/.ssh/config, line 1"),
            // The block is for a host that is not used.
            ("other", "bogus", "/.ssh/config, line 2"),
        ] {
            network.configure("", "", "");
            let mut args = Vec::new();
            match place {
                "flag" => args.push(format!("--strict-host-key-checking={value}")),
                "option" => args.push(format!("-oStrictHostKeyChecking={value}")),
                "config" => network.configure(&format!("StrictHostKeyChecking {value}"), "", ""),
                _ => {
                    let block = format!("Host other\n StrictHostKeyChecking {value}");
                    network.configure(&block, "", "");
                }
            }
            let mut args: Vec<_> = args.iter().map(String::as_str).collect();
            args.extend(target);
            args.push("true");
            let (success, output) = network.run_args(&args).await;
            let context = format!("{place} {value} {target:?}: {output}");
            assert_eq!(network.take_result(), [REFUSED, REFUSED], "{context}");
            assert!(!success, "{context}");
            assert!(output.contains(source), "{context}");
            assert!(output.contains("accept-new"), "{context}");
        }
    }
}

// ------------------------------------------------------------------ jump hosts

/// `yes` on the command line and the flag are for jump hosts too. The setting of
/// the destination in ssh_config is not, and no option weakens the check.
/// `ExitOnForwardFailure no` lets a jump host go on whose key has changed.
/// `jump_host_options_test` has the settings of the jump host itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_is_not_less_strict_than_accept_new_without_the_flag() {
    let network = Network::start("", "").await;
    // `two` is the jump host of `one`.
    for (option, flag, own, unknown, changed) in [
        ("no", "", "", STORED, REFUSED),
        ("yes", "", "", REFUSED, REFUSED),
        ("ask", "", "", REFUSED, REFUSED),
        ("no", "no", "", STORED, UNCHECKED),
        ("yes", "no", "", STORED, UNCHECKED),
        ("", "", "no", STORED, REFUSED),
        ("", "", "yes", STORED, REFUSED),
    ] {
        for target in ["-H", ""] {
            let line = |value: &str| match value {
                "" => String::new(),
                value => format!("StrictHostKeyChecking {value}"),
            };
            network.configure("", &line(own), "ExitOnForwardFailure no");
            let (option, flag) = (line(option), format!("--strict-host-key-checking={flag}"));
            let mut args = vec!["-J", "two"];
            if !option.is_empty() {
                args.extend(["-o", &option]);
            }
            if !flag.ends_with('=') {
                args.push(&flag);
            }
            args.extend([target, "one", "true"].iter().filter(|arg| !arg.is_empty()));
            let (_, output) = network.run_args(&args).await;
            let [_, result] = network.take_result();
            assert_eq!(result, unknown, "{own} {args:?}: {output}");

            network.store_other_keys();
            let (_, output) = network.run_args(&args).await;
            let [_, result] = network.take_result();
            assert_eq!(result, changed, "{own} {args:?}: {output}");
        }
    }
}

// ------------------------------------------------------------- broken defaults

/// A port that takes connections, for clients that must not make one.
struct Untouched(TcpListener);

impl Untouched {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        Self(listener)
    }

    fn port(&self) -> u16 {
        self.0.local_addr().unwrap().port()
    }

    /// The system keeps connections until they are accepted.
    fn is_untouched(&self) -> bool {
        let would_block = std::io::ErrorKind::WouldBlock;
        self.0
            .accept()
            .is_err_and(|error| error.kind() == would_block)
    }
}

/// Files that break the default configuration, and what the message says.
struct Broken {
    name: &'static str,
    files: &'static [(&'static str, &'static str, u32)],
    message: &'static [&'static str],
}

const BROKEN: [Broken; 9] = [
    Broken {
        name: "invalid line",
        files: &[(".ssh/config", "# comment\nPort notaport\n", 0o600)],
        message: &["/.ssh/config, line 2", "Port notaport"],
    },
    Broken {
        name: "invalid line in an included file",
        files: &[
            (".ssh/config", "Host *\n Include extra\n", 0o600),
            (".ssh/extra", "\n\nPort notaport\n", 0o600),
        ],
        message: &["/.ssh/extra, line 3", "Port notaport"],
    },
    Broken {
        name: "invalid Include",
        files: &[(".ssh/config", "\nInclude \"extra\n", 0o600)],
        message: &["/.ssh/config, line 2"],
    },
    Broken {
        name: "unreadable file",
        files: &[(".ssh/config", "", 0o000)],
        message: &["/.ssh/config", "Permission denied"],
    },
    Broken {
        name: "unreadable included file",
        files: &[
            (".ssh/config", "Include extra\n", 0o600),
            (".ssh/extra", "", 0o000),
        ],
        message: &["/.ssh/extra", "Permission denied"],
    },
    Broken {
        name: "writable for others",
        files: &[(".ssh/config", "", 0o666)],
        message: &["Bad permissions", "/.ssh/config"],
    },
    Broken {
        name: "unreadable directory",
        files: &[(".ssh/config", "", 0o600), (".ssh", "", 0o000)],
        message: &["/.ssh/config", "Permission denied"],
    },
    Broken {
        name: "invalid line in the system-wide file",
        files: &[
            (".ssh/config", "", 0o600),
            ("system_config", "Port notaport\n", 0o644),
        ],
        message: &["/system_config, line 1", "Port notaport"],
    },
    Broken {
        name: "unreadable system-wide file",
        files: &[("system_config", "", 0o000)],
        message: &["/system_config", "Permission denied"],
    },
];

impl Broken {
    fn applies(&self) -> bool {
        // The system-wide path is fixed in release builds, and root reads all.
        // SAFETY: the call has no arguments and cannot fail.
        let is_root = unsafe { libc::geteuid() } == 0;
        let system = self.files.iter().any(|(name, ..)| *name == "system_config");
        let unreadable = self.files.iter().any(|(_, _, mode)| *mode == 0);
        !(system && !cfg!(debug_assertions) || unreadable && is_root)
    }

    fn write(&self) -> Workspace {
        let work = Workspace::new();
        fs::create_dir(work.root.join(".ssh")).unwrap();
        for (name, content, mode) in self.files {
            let path = work.root.join(name);
            if !path.is_dir() {
                fs::write(&path, content).unwrap();
            }
            fs::set_permissions(&path, fs::Permissions::from_mode(*mode)).unwrap();
        }
        work
    }

    /// Allow the removal of the workspace.
    fn restore(work: &Workspace) {
        let mode = fs::Permissions::from_mode(0o700);
        fs::set_permissions(work.root.join(".ssh"), mode).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_broken_default_configuration_stops_every_mode_before_a_connection() {
    let mut failures = Vec::new();
    for broken in BROKEN.iter().filter(|broken| broken.applies()) {
        let single = ("single", false);
        let runs = every_mode()
            .chain([single])
            .map(|(mode, from_cluster)| async move {
                let work = broken.write();
                let server = Untouched::new();
                let host = format!("tester@127.0.0.1:{}", server.port());
                let cluster = format!("clusters:\n  web:\n    nodes:\n      - {host}\n");
                work.write_private("cluster.yaml", &cluster);
                work.write_private("payload", "data");
                let (success, output) = match mode {
                    "single" => run_args(&work, &[&host, "true"]).await,
                    _ => run_mode(&work, mode, from_cluster, &host, &[]).await,
                };
                Broken::restore(&work);
                let context = format!("{}: {mode}, cluster {from_cluster}: {output}", broken.name);
                let mut failures = compare(server.is_untouched(), true, &context);
                failures.extend(compare(success, false, &context));
                for part in broken.message {
                    let context = format!("{part:?} in {context}");
                    failures.extend(compare(output.contains(part), true, &context));
                }
                failures
            });
        failures.extend(futures::future::join_all(runs).await);
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_list_of_clusters_does_not_need_an_ssh_config() {
    for broken in BROKEN.iter().filter(|broken| broken.applies()) {
        let work = broken.write();
        let cluster = "clusters:\n  web:\n    nodes:\n      - node.invalid\n";
        let cluster = work.write_private("cluster.yaml", cluster);
        let args = ["--config", cluster.to_str().unwrap(), "list"];
        let (success, output) = run_args(&work, &args).await;
        Broken::restore(&work);
        assert!(success && output.contains("web"), "{output}");
    }
}

/// Neither a missing file nor a missing `~/.ssh` is an error, and neither is an
/// `Include` that finds nothing.
#[tokio::test(flavor = "multi_thread")]
async fn missing_files_are_no_errors() {
    let network = Network::start("", "").await;
    let config = network.work.root.join(".ssh/config");
    let with_include = format!(
        "Include missing /nonexistent/*\n{}",
        fs::read_to_string(&config).unwrap()
    );
    network.work.write_private(".ssh/config", &with_include);
    let (success, output) = network.run("exec", false, &[]).await;
    assert!(success, "{output}");

    let identity = network.work.root.join("identity");
    for path in [".ssh/config", ".ssh"] {
        let _ = network.take_result();
        let path = network.work.root.join(path);
        if path.is_dir() {
            fs::remove_dir_all(path).unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
        let options = ["-i", identity.to_str().unwrap()];
        let (success, output) = network.run("exec", true, &options).await;
        assert!(success, "{output}");
    }
}

/// A tab may follow `Host` and `Match`. An Include in such a block must not end
/// the block.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_with_a_tab_keeps_its_settings_after_an_include() {
    let network = Network::start("", "").await;
    let config = fs::read_to_string(network.work.root.join(".ssh/config")).unwrap();
    network
        .work
        .write_private(".ssh/extra", "HashKnownHosts no\n");
    for scope in [
        "Host\tother",
        "Match\toriginalhost other",
        "Host\tother\n HashKnownHosts no",
    ] {
        let block = format!("{scope}\n Include extra\n StrictHostKeyChecking no\n");
        network
            .work
            .write_private(".ssh/config", &format!("{block}{config}"));
        for from_cluster in [false, true] {
            network.store_other_keys();
            let (_, output) = network.run("exec", from_cluster, &[]).await;
            for (connected, _) in network.take_result() {
                assert!(!connected, "{scope:?}: {output}");
            }
        }
        network.store_other_keys();
        let (_, output) = network.run_args(&["one", "true"]).await;
        assert!(!network.take_result()[0].0, "{scope:?}: {output}");
    }
}

// --------------------------------------- valid files that must not be errors

/// The system-wide files in `tests/fixtures/ssh_config`, with all that they
/// include.
const SYSTEMS: [&str; 12] = [
    "debian-12",
    "debian-13",
    "fedora-45",
    "macos-27",
    "opensuse-leap-16.0",
    "opensuse-tumbleweed",
    "rhel-10",
    "rhel-8",
    "rhel-9",
    "ubuntu-22.04",
    "ubuntu-24.04",
    "ubuntu-26.04",
];

/// Copy the files of `system` into `root`, where their `Include` lines then
/// look for each other. Returns the main file.
fn install_system(work: &Workspace, system: &str) -> std::path::PathBuf {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ssh_config")
        .join(system);
    let root = work.root.join(system);
    let mut directories = vec![source.clone()];
    while let Some(directory) = directories.pop() {
        let target = root.join(directory.strip_prefix(&source).unwrap());
        fs::create_dir_all(&target).unwrap();
        for entry in fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                directories.push(path);
                continue;
            }
            let include = format!("Include {}/", root.display());
            let content = fs::read_to_string(&path)
                .unwrap()
                .replace("Include /", &include);
            let file = target.join(path.file_name().unwrap());
            work.write_private(file.to_str().unwrap(), &content);
        }
    }
    ["etc/ssh/ssh_config", "usr/etc/ssh/ssh_config"]
        .map(|name| root.join(name))
        .into_iter()
        .find(|path| path.exists())
        .unwrap()
}

/// The files that systems install must neither stop a run nor lose their
/// settings, and an unchanged system must not print a warning on each run.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn files_of_common_systems_apply_to_all_hosts() {
    let runs = SYSTEMS.into_iter().map(|system| async move {
        let network = Network::start("", "").await;
        let main_file = install_system(&network.work, system);
        let content = fs::read_to_string(&main_file).unwrap();
        let mut failures = Vec::new();
        for (last, expected) in [
            ("", STORED),
            ("Host *\n StrictHostKeyChecking yes\n", REFUSED),
        ] {
            // The quote of a comment has no end in the file of systemd.
            let content = format!("# Don't\n{content}HashKnownHosts no\n{last}");
            // The first value counts.
            let content = content.replace("HashKnownHosts yes", "HashKnownHosts no");
            network
                .work
                .write_private(main_file.to_str().unwrap(), &content);
            let _ = fs::remove_file(network.work.root.join("system_config"));
            std::os::unix::fs::symlink(&main_file, network.work.root.join("system_config"))
                .unwrap();

            let mut outputs = Vec::new();
            for from_cluster in [false, true] {
                let (_, output) = network.run("exec", from_cluster, &[]).await;
                let context = format!("{system}, cluster {from_cluster}: {output}");
                failures.extend(compare(network.take_result(), [expected; 2], &context));
                outputs.push(context);
            }
            let (_, output) = network.run_args(&["one", "true"]).await;
            let context = format!("{system}, one host: {output}");
            failures.extend(compare(network.take_result()[0], expected, &context));
            outputs.push(context);

            let (success, output) = network.run_args(&["-G", "one"]).await;
            let context = format!("{system}, -G: {output}");
            failures.extend(compare(success, true, &context));
            // From the crypto policy.
            let policy = match system {
                name if name.starts_with(['d', 'u']) => "\\nciphers chacha20-poly1305@openssh.com,",
                "macos-27" => {
                    "\\nciphers aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,"
                }
                _ => {
                    "\\nciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr,aes"
                }
            };
            failures.extend(compare(output.contains(policy), true, &context));
            outputs.push(context);

            for output in outputs {
                // The output is escaped.
                let warnings: Vec<_> = output
                    .split("\\n")
                    .filter(|line| {
                        ["WARN", "Warning", "Unknown SSH", "Unsupported SSH", "Ignoring"]
                            .iter()
                            .any(|word| line.contains(word))
                    })
                    // bssh does not check the size, and must say so.
                    .filter(|line| !line.contains("'requiredrsasize'"))
                    .collect();
                failures.extend(compare(warnings, vec![], &output));
            }
        }
        failures
    });
    assert_no_failures(futures::future::join_all(runs).await);
}

/// What bssh leaves out of the files of a system is visible with `-v`.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn skipped_names_are_shown_with_v() {
    let network = Network::start("", "").await;
    let main_file = install_system(&network.work, "rhel-9");
    std::os::unix::fs::symlink(&main_file, network.work.root.join("system_config")).unwrap();
    for args in [&["-v", "-H", "one,two", "true"][..], &["-v", "one", "true"]] {
        let (_, output) = network.run_args(args).await;
        network.take_result();
        for part in [
            "Ignoring MAC names that bssh does not implement: umac-128-etm@openssh.com,umac-128@openssh.com",
            "Unsupported SSH config option 'gssapiauthentication'",
        ] {
            assert!(output.contains(part), "{part:?} in {output}");
        }
    }
}

// ------------------------- settings that several hosts cannot have completely

/// `%h` and similar tokens have no value before the hosts are known. The others
/// do, so `%d` works.
#[tokio::test(flavor = "multi_thread")]
async fn tokens_of_an_include_path_do_not_lose_the_file() {
    let network = Network::start("", "").await;
    let config = fs::read_to_string(network.work.root.join(".ssh/config")).unwrap();
    fs::create_dir(network.work.root.join(".ssh/hosts")).unwrap();
    let include = |path: &str| {
        let config = format!("\nInclude {path}\n{config}");
        network.work.write_private(".ssh/config", &config);
    };
    let strict = "StrictHostKeyChecking yes\n";
    network.work.write_private(".ssh/extra", strict);
    network.work.write_private(".ssh/100%", strict);
    for path in ["%d/.ssh/extra", "100%%"] {
        include(path);
        for from_cluster in [false, true] {
            let (_, output) = network.run("exec", from_cluster, &[]).await;
            let context = format!("{path}: {output}");
            assert_eq!(network.take_result(), [REFUSED; 2], "{context}");
        }
    }

    // Nothing is lost while there is no file.
    include("hosts/%h");
    let (_, output) = network.run("exec", false, &[]).await;
    assert_eq!(network.take_result(), [STORED; 2], "{output}");
    network.work.write_private(".ssh/hosts/one", strict);
    for (path, message) in [
        ("hosts/%h", "one destination"),
        ("hosts/%Z", "%Z"),
        ("hosts/one%", "Incomplete"),
    ] {
        include(path);
        for (mode, from_cluster) in [("exec", false), ("exec", true), ("pdsh", false)] {
            let (success, output) = network.run(mode, from_cluster, &[]).await;
            let context = format!("{path}: {output}");
            assert_eq!(network.take_result(), [REFUSED; 2], "{context}");
            assert!(!success, "{context}");
            for part in ["/.ssh/config, line 2", message] {
                assert!(output.contains(part), "{part:?} in {context}");
            }
        }
    }
    include("hosts/%h");
    let (_, output) = network.run_args(&["one", "true"]).await;
    assert_eq!(network.take_result()[0], REFUSED, "{output}");
}

/// Several hosts have no shell for `Match exec`. A block that is lost for this
/// reason is reported once, and only if the condition was needed.
#[tokio::test(flavor = "multi_thread")]
async fn a_match_exec_that_needs_a_shell_is_a_warning_with_several_hosts() {
    let network = Network::start("", "").await;
    for (condition, warned) in [
        ("originalhost one,127.0.0.1 exec \"true | cat\"", true),
        ("originalhost one,127.0.0.1 exec \"/bin/sh -c true\"", true),
        ("originalhost one,127.0.0.1 exec \"test -d $HOME\"", true),
        ("originalhost one,127.0.0.1 exec \"test -d ~\"", true),
        ("originalhost one,127.0.0.1 exec \"! false\"", true),
        ("originalhost one,127.0.0.1 exec \"test a = '$b'\"", false),
        ("originalhost one,127.0.0.1 exec \"false\"", false),
        ("originalhost other exec \"true | cat\"", false),
    ] {
        let block = format!("Match {condition}\n StrictHostKeyChecking yes");
        network.configure(&block, "", "");
        for from_cluster in [false, true] {
            let (_, output) = network.run("exec", from_cluster, &[]).await;
            let context = format!("{condition}: {output}");
            assert_eq!(network.take_result(), [STORED; 2], "{context}");
            let count = output.matches("Warning: Match exec").count();
            assert_eq!(count, usize::from(warned), "{context}");
        }
    }
    // One destination has a shell.
    network.configure(
        "Match originalhost one exec \"true | cat\"\n StrictHostKeyChecking yes",
        "",
        "",
    );
    let (_, output) = network.run_args(&["one", "true"]).await;
    assert_eq!(network.take_result()[0], REFUSED, "{output}");
    assert!(!output.contains("Match exec"), "{output}");
}

// ------------------------------------------------------------ system-wide file

/// `~/.ssh/config` used to hide the system-wide file from runs with several
/// hosts. The first value counts, so the one of the user wins.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn the_system_wide_file_applies_after_the_one_of_the_user() {
    let network = Network::start("", "StrictHostKeyChecking accept-new").await;
    let system = "Host *\n StrictHostKeyChecking yes\n";
    network.work.write_private("system_config", system);
    for (mode, from_cluster) in every_mode() {
        let (_, output) = network.run(mode, from_cluster, &[]).await;
        let context = format!("{mode}, cluster {from_cluster}: {output}");
        assert_eq!(network.take_result(), [REFUSED, STORED], "{context}");
    }

    // A `Match final` block of one file counts after the blocks of both.
    network.configure("Match final\n StrictHostKeyChecking accept-new", "", "");
    let (_, output) = network.run("exec", false, &[]).await;
    assert_eq!(network.take_result(), [REFUSED, REFUSED], "{output}");
}

// ------------------------------------------------------- Includes of a -F file

const YES: &str = "Host one 127.0.0.1\n StrictHostKeyChecking yes\n";
const NEW: &str = "Host one 127.0.0.1\n StrictHostKeyChecking accept-new\n";

/// Write `files`, and `given/config` with `include` before the usual blocks.
/// Returns the path for `-F`.
async fn network_with_include(include: &str, files: &[(&str, &str)]) -> (Network, String) {
    let network = Network::start("", "").await;
    let blocks = fs::read_to_string(network.work.root.join(".ssh/config")).unwrap();
    for directory in [".ssh/sub", "given"] {
        fs::create_dir_all(network.work.root.join(directory)).unwrap();
    }
    for (name, content) in files {
        network.work.write_private(name, content);
    }
    let include = include.replace("ROOT", network.work.root.to_str().unwrap());
    let given = network
        .work
        .write_private("given/config", &format!("{include}\n{blocks}"));
    // Nothing may come from the default file.
    network.work.write_private(".ssh/config", "Port 1\n");
    let given = given.to_str().unwrap().to_string();
    (network, given)
}

/// As in OpenSSH, relative paths start at `~/.ssh`, also in included files, no
/// matter where those are. Files in other places have the wrong value.
#[tokio::test(flavor = "multi_thread")]
async fn relative_includes_of_a_given_file_start_at_the_ssh_directory() {
    let cases: [(&str, &[(&str, &str)]); 4] = [
        (
            "Include extra",
            &[(".ssh/extra", YES), ("given/extra", NEW)],
        ),
        (
            "Include sub/*.conf",
            &[(".ssh/sub/a.conf", YES), ("given/extra", NEW)],
        ),
        (
            "Include sub/outer",
            &[
                (".ssh/sub/outer", "Include extra\n"),
                (".ssh/extra", YES),
                (".ssh/sub/extra", NEW),
                ("given/extra", NEW),
            ],
        ),
        (
            "Include ROOT/given/outer",
            &[
                ("given/outer", "Include extra\n"),
                (".ssh/extra", YES),
                ("given/extra", NEW),
            ],
        ),
    ];
    let mut failures = Vec::new();
    for (include, files) in cases {
        // pdsh has no option for a file.
        let runs = every_mode()
            .filter(|(mode, _)| *mode != "pdsh")
            .chain([("single", false)])
            .map(|(mode, from_cluster)| async move {
                let (network, given) = network_with_include(include, files).await;
                let (_, output) = match mode {
                    "single" => network.run_args(&["-F", &given, "one", "true"]).await,
                    _ => network.run(mode, from_cluster, &["-F", &given]).await,
                };
                let context = format!("{include}: {mode}, cluster {from_cluster}: {output}");
                // A single destination does not use the second host.
                let two = if mode == "single" { REFUSED } else { STORED };
                let mut failures = compare(network.take_result(), [REFUSED, two], &context);
                failures.extend(compare(output.contains("matches no file"), false, &context));
                failures
            });
        failures.extend(futures::future::join_all(runs).await);
    }
    assert_no_failures(failures);
}

/// Runs with several hosts used to look beside the file. If only that place has
/// a match, its settings do not apply any more, and a warning says so.
#[tokio::test(flavor = "multi_thread")]
async fn an_include_that_only_matches_beside_a_given_file_is_a_warning() {
    let nested: &[(&str, &str)] = &[(".ssh/outer", "\nInclude extra\n"), ("given/extra", YES)];
    for (include, files, warned) in [
        (
            "Include extra",
            &[("given/extra", YES)][..],
            Some("/given/config:1"),
        ),
        (
            "Include ext*",
            &[("given/extra", YES)],
            Some("/given/config:1"),
        ),
        ("Include outer", nested, Some("/.ssh/outer:2")),
        (
            "Include extra",
            &[(".ssh/extra", NEW), ("given/extra", YES)],
            None,
        ),
        ("Include extra", &[], None),
        ("Include ROOT/missing", &[("given/missing", YES)], None),
    ] {
        let (network, given) = network_with_include(include, files).await;
        // The file is found under the name of a link, too.
        let link = network.work.root.join("link");
        std::os::unix::fs::symlink(&given, &link).unwrap();
        for path in [&given, link.to_str().unwrap()] {
            for from_cluster in [false, true] {
                let (_, output) = network.run("exec", from_cluster, &["-F", path]).await;
                let context = format!("{include} {files:?} {path}: {output}");
                assert_eq!(network.take_result(), [STORED, STORED], "{context}");
                assert_eq!(
                    output.matches("matches no file").count(),
                    usize::from(warned.is_some()),
                    "{context}"
                );
                let Some(place) = warned else { continue };
                let pattern = include.split(' ').nth(1).unwrap().replace("outer", "extra");
                for part in [&format!("'{pattern}'"), place, "/.ssh,", "/given,"] {
                    assert!(output.contains(part), "{part:?} in {context}");
                }
            }
        }
    }
}

/// Relative paths of the system-wide file start at its directory.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn relative_includes_of_the_system_wide_file_start_at_its_directory() {
    let network = Network::start("", "").await;
    fs::create_dir(network.work.root.join("etc")).unwrap();
    network
        .work
        .write_private("system_config", "Include etc/outer\n");
    network.work.write_private("etc/outer", "Include extra\n");
    network.work.write_private("extra", YES);
    network.work.write_private("etc/extra", NEW);
    network.work.write_private(".ssh/extra", NEW);
    for from_cluster in [false, true] {
        let (_, output) = network.run("exec", from_cluster, &[]).await;
        assert_eq!(network.take_result(), [REFUSED, STORED], "{output}");
    }
}

/// Flags become options too, but the user did not type those.
#[tokio::test(flavor = "multi_thread")]
async fn errors_count_only_the_options_that_the_user_typed() {
    let network = Network::start("", "").await;
    let flags = ["-p", "22", "-l", "tester", "-C", "-J", "two"];
    let options = ["-o", "User=x", "-o", "StrictHostKeyChecking=bogus"];
    for target in [&["one"][..], &["-H", "one"], &["-G", "one"]] {
        for file in [&[][..], &["-F", "none"]] {
            let args = [&flags[..], &options, file, target].concat();
            let (success, output) = network.run_args(&args).await;
            assert!(!success, "{args:?}: {output}");
            assert!(output.contains("-o option #2"), "{args:?}: {output}");
        }

        // A flag has no number.
        let args = [&["-m", "bogus", "-o", "User=x"][..], target].concat();
        let (success, output) = network.run_args(&args).await;
        assert!(!success, "{args:?}: {output}");
        assert!(output.contains("bogus"), "{args:?}: {output}");
        assert!(!output.contains("-o option"), "{args:?}: {output}");
    }
}
