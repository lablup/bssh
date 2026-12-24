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

//! Which hosts the options of the command line name: lists, host files, patterns
//! and clusters, with the real program and in-process servers.

#![cfg(unix)]

#[path = "common/client.rs"]
mod client;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use std::path::Path;
use std::process::Stdio;

use bssh::cli::{Cli, PdshCli};
use bssh::hostlist::HostLists;
use bssh::node::Node;
use clap::Parser as _;
use client::Client;
use ssh_server::{TestServer, new_key};
use terminal::Workspace;

/// A home with some hosts in `~/.ssh/config`, which have servers of their own.
struct Setup {
    work: Workspace,
    names: Vec<&'static str>,
    servers: Vec<TestServer>,
    ports: Vec<u16>,
}

struct Outcome {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    /// The hosts that had a connection.
    contacted: Vec<&'static str>,
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            code,
            stdout,
            stderr,
            contacted,
        } = self;
        write!(
            f,
            "{code:?} {contacted:?}\n--- stdout\n{stdout}\n--- stderr\n{stderr}"
        )
    }
}

impl Setup {
    async fn new(names: &[&'static str]) -> Self {
        let work = Workspace::new();
        work.write_key("id", &new_key());
        std::fs::create_dir(work.root.join(".ssh")).unwrap();
        let mut setup = Self {
            work,
            names: names.to_vec(),
            servers: Vec::new(),
            ports: Vec::new(),
        };
        let mut hosts = String::new();
        for name in names {
            let server = TestServer::default();
            let port = server.start().await;
            hosts.push_str(&format!(
                "Host {name}\n  HostName 127.0.0.1\n  Port {port}\n"
            ));
            setup.servers.push(server);
            setup.ports.push(port);
        }
        setup.ssh_config(&format!("{hosts}Host *\n  User tester"));
        setup
    }

    /// Write `~/.ssh/config`, whose last block applies to all hosts.
    fn ssh_config(&self, content: &str) {
        let config = format!(
            "{content}\n  IdentityFile ~/id\n  IdentitiesOnly yes\n  StrictHostKeyChecking no\n"
        );
        self.work.write_private(".ssh/config", &config);
    }

    fn write(&self, name: &str, content: impl AsRef<[u8]>) {
        std::fs::write(self.work.root.join(name), content).unwrap();
    }

    async fn run(&self, args: &[&str]) -> Outcome {
        self.run_with_input(args, None).await
    }

    /// Run with the file `input` as standard input.
    async fn run_with_input(&self, args: &[&str], input: Option<&str>) -> Outcome {
        let mut command = self.work.program(env!("CARGO_BIN_EXE_bssh"));
        command.args(args);
        let (code, stdout, stderr) = match input {
            None => Client::spawn(command, false).finish().await,
            Some(input) => {
                let input = std::fs::File::open(self.work.root.join(input)).unwrap();
                command
                    .stdin(input)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let mut command = tokio::process::Command::from(command);
                let output = command.kill_on_drop(true).output();
                let output = tokio::time::timeout(client::LIMIT, output).await;
                let output = output.unwrap().unwrap();
                let stderr = String::from_utf8(output.stderr).unwrap();
                (output.status.code(), output.stdout, stderr)
            }
        };
        let mut contacted = Vec::new();
        for (name, server) in self.names.iter().zip(&self.servers) {
            let log = std::mem::take(&mut *server.log.lock().unwrap());
            let count = log.iter().filter(|event| *event == "connected").count();
            contacted.extend(std::iter::repeat_n(*name, count));
        }
        Outcome {
            code,
            stdout: String::from_utf8(stdout).unwrap(),
            stderr,
            contacted,
        }
    }

    /// Run a command on `expected`, with bssh and with the pdsh mode, whose query
    /// has to show the same hosts.
    async fn check(&self, hosts: &str, exclude: Option<&str>, expected: &[&str]) {
        let mut bssh = vec!["--stream", "-H", hosts];
        let mut pdsh = vec!["--pdsh-compat", "-w", hosts];
        if let Some(exclude) = exclude {
            bssh.extend(["--exclude", exclude]);
            pdsh.extend(["-x", exclude]);
        }
        let what = format!("{hosts} without {exclude:?}");
        let query = self.run(&[&pdsh[..], &["-q"]].concat()).await;
        assert_eq!(query.code, Some(0), "{what}: {query}");
        assert!(query.contacted.is_empty(), "{what}: {query}");
        let shown: Vec<_> = query.stdout.lines().collect();
        assert_eq!(shown, expected, "{what}: {query}");
        for args in [bssh, pdsh] {
            let run = self.run(&[&args[..], &["true"]].concat()).await;
            assert_eq!(run.code, Some(0), "{args:?}: {run}");
            assert_eq!(run.contacted, expected, "{args:?}: {run}");
        }
    }

    /// Every way to use these lists ends with status 1 and a message with `text`,
    /// and connects to no host.
    async fn check_error(&self, hosts: &str, other: &[&str], text: &str) {
        let in_pdsh: Vec<_> = other
            .iter()
            .map(|arg| if *arg == "--exclude" { "-x" } else { *arg })
            .collect();
        let mut runs = vec![[&["-H", hosts][..], other, &["true"]].concat()];
        if !other.contains(&"--filter") {
            let start = ["--pdsh-compat", "-w", hosts];
            runs.push([&start[..], &in_pdsh, &["true"]].concat());
            runs.push([&start[..], &in_pdsh, &["-q"]].concat());
        }
        for args in runs {
            let run = self.run(&args).await;
            assert_eq!(run.code, Some(1), "{args:?}: {run}");
            assert!(run.stderr.contains(text), "{args:?}: {run}");
            assert_eq!(run.stdout, "", "{args:?}");
            assert!(run.contacted.is_empty(), "{args:?}: {run}");
        }
    }
}

const NODES: [&str; 5] = ["node1", "node2", "node3", "node5", "node10"];

#[tokio::test(flavor = "multi_thread")]
async fn lists_in_brackets_reach_their_hosts() {
    let setup = Setup::new(&NODES).await;
    for (hosts, exclude, expected) in [
        ("node[1,3,5]", None, &["node1", "node3", "node5"][..]),
        ("node[1-3,5]", None, &["node1", "node2", "node3", "node5"]),
        ("node[1-3]", Some("node[2,3]"), &["node1"]),
        ("node[1,3],node10", Some("node[3,5]"), &["node1", "node10"]),
        ("node1,node1,node[1,2]", None, &["node1", "node2"]),
    ] {
        // `node5` is no host of the fourth list, but another of the range is.
        setup.check(hosts, exclude, expected).await;
    }
    for args in [
        &["-H", "node1", "-H", "node[1,2]"][..],
        &["-H", "node[1-3]", "--filter", "node[1,2]"],
        &[
            "-H",
            "node[1-3,5]",
            "--exclude",
            "node3",
            "--exclude",
            "node[5]",
        ],
    ] {
        let run = setup.run(&[args, &["--stream", "true"]].concat()).await;
        assert_eq!(run.contacted, ["node1", "node2"], "{args:?}: {run}");
        assert_eq!(run.code, Some(0), "{args:?}: {run}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_file_stands_for_its_hosts() {
    let setup = Setup::new(&NODES).await;
    let port = setup.ports[3];
    let content = format!(
        "\u{feff}# all hosts\r\n\r\n  node[1,2] # a range\r\nnode3\r\nother@127.0.0.1:{port}\r\n"
    );
    setup.write("hosts", &content);
    let expected = ["node1", "node2", "node3", "node5"];
    let absolute = format!("^{}", setup.work.root.join("hosts").display());
    for (hosts, input) in [
        ("^hosts", None),
        ("^~/hosts", None),
        (absolute.as_str(), None),
        ("^/dev/stdin", Some("hosts")),
        ("node10,^hosts,node1", None),
        // Standard input can be read only once.
        ("^/dev/stdin,node10,^/dev/stdin", Some("hosts")),
    ] {
        let mut expected = expected.to_vec();
        expected.extend(hosts.contains("node10").then_some("node10"));
        for args in [
            &["--stream", "-H", hosts][..],
            &["--pdsh-compat", "-w", hosts],
        ] {
            let args = [args, &["true"]].concat();
            let run = setup.run_with_input(&args, input).await;
            assert_eq!(run.contacted, expected, "{args:?}: {run}");
            assert_eq!(run.code, Some(0), "{args:?}: {run}");
        }
    }
    let users = setup.servers[3].users.lock().unwrap().clone();
    assert!(users.iter().all(|user| user == "other"), "{users:?}");

    // The entries take the place of the item.
    let args = ["--pdsh-compat", "-w", "node10,^hosts,node5", "-q"];
    let query = setup.run(&args).await;
    let address = format!("other@127.0.0.1:{port}");
    let expected = ["node10", "node1", "node2", "node3", &address, "node5"];
    assert_eq!(query.stdout.lines().collect::<Vec<_>>(), expected);

    setup.write("some", "node1\nnode[3,7] # one of them is gone\n*10\n");
    let all = "node[1-3],node10";
    setup.check(all, Some("^some"), &["node2"]).await;
    let args = ["-H", all, "--filter", "^some", "--stream", "true"];
    let run = setup.run(&args).await;
    assert_eq!(run.contacted, ["node1", "node3", "node10"], "{run}");
    setup.write("empty", "# nothing\n");
    setup.check("node1", Some("^empty"), &["node1"]).await;
}

/// A server that listens on the IPv6 loopback address, if there is one.
#[tokio::test(flavor = "multi_thread")]
async fn a_host_file_may_have_ipv6_addresses() {
    let setup = Setup::new(&["node1"]).await;
    let Ok(port) = setup.servers[0]
        .start_at(std::net::Ipv6Addr::LOCALHOST.into())
        .await
    else {
        return;
    };
    let host = format!("[::1]:{port}");
    setup.write("hosts", format!("{host}\n"));
    let run = setup.run(&["-H", "^hosts", "true"]).await;
    assert_eq!(run.contacted, ["node1"], "{run}");
    for exclude in ["::1", "[::1]", &host] {
        let args = [
            "-H",
            "node1,^hosts",
            "--stream",
            "--exclude",
            exclude,
            "true",
        ];
        let run = setup.run(&args).await;
        assert_eq!(run.contacted, ["node1"], "{exclude}: {run}");
        assert!(!run.stdout.contains("::1"), "{exclude}: {run}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_error_in_a_host_file_names_its_line_and_stops_the_run() {
    let setup = Setup::new(&["node1", "node2"]).await;
    for (line, text) in [
        ("web 1", "hosts:2: Invalid hostname 'web 1'"),
        ("a[1-3", "hosts:2: "),
        ("a[1-3", "unclosed bracket"),
        ("us er@a", "hosts:2: Invalid username"),
        ("a:70000", "hosts:2: Invalid host 'a:70000'"),
        ("2001:db8::1", "must be enclosed in brackets"),
        ("^more", "hosts:2: '^more' is not supported"),
        ("#include more", "hosts:2: #include is not supported"),
        ("-node2", "hosts:2: '-node2' is not a host"),
    ] {
        setup.write("hosts", format!("node1\n{line}\nnode2\n"));
        setup.check_error("node2,^hosts", &[], text).await;
        // A list of hosts to leave out must not lose an entry silently.
        if !["web 1", "us er@a"].contains(&line) {
            setup
                .check_error("node1,node2", &["--exclude", "^hosts"], text)
                .await;
            setup
                .check_error("node1,node2", &["--filter", "^hosts"], text)
                .await;
        }
    }
    setup.write("hosts", b"node1\nw\xffeb\n");
    for (hosts, other) in [
        ("^hosts", &[][..]),
        ("node1,node2", &["--exclude", "^hosts"]),
        ("node1,node2", &["--filter", "^hosts"]),
    ] {
        let text = "hosts:2: the text is not UTF-8";
        setup.check_error(hosts, other, text).await;
    }
    setup.write("hosts", "node1\nweb 1\n");
    for option in ["--exclude", "--filter"] {
        setup
            .check_error("node1,node2", &[option, "^hosts"], "hosts:2: ")
            .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_file_that_cannot_be_used_stops_the_run() {
    use std::os::unix::fs::PermissionsExt as _;

    let setup = Setup::new(&["node1", "node2"]).await;
    let root = &setup.work.root;
    std::fs::create_dir(root.join("directory")).unwrap();
    setup.write("secret", "node1\n");
    let nobody = std::fs::Permissions::from_mode(0o0);
    std::fs::set_permissions(root.join("secret"), nobody).unwrap();
    setup.write(
        "large",
        [b"node1\n".to_vec(), vec![b' '; 1024 * 1024]].concat(),
    );
    setup.write("long", format!("node1{}", "\n".repeat(100_001)));
    let mut cases = vec![
        ("^missing", "missing"),
        ("^directory", "directory"),
        ("^large", "larger than 1 MiB"),
        ("^long", "more than 100000 lines"),
        ("^", "needs the path of a file"),
    ];
    // Root may read everything.
    if std::fs::File::open(root.join("secret")).is_err() {
        cases.push(("^secret", "permission denied"));
    }
    for (file, text) in cases {
        setup.check_error(&format!("node2,{file}"), &[], text).await;
        for option in ["--exclude", "--filter"] {
            setup
                .check_error("node1,node2", &[option, file], text)
                .await;
        }
    }
    setup.write("empty", "# nothing\n\n");
    setup.check_error("^empty", &[], "empty has no hosts").await;

    setup.write("many", "a[1-60000]\nb[1-40001]\n");
    let text = "many:2: the list has more than 100000 hosts";
    setup.check_error("^many", &[], text).await;
    setup
        .check_error("node1,node2", &["--exclude", "^many"], text)
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_no_host_stops_the_run() {
    let setup = Setup::new(&["node1", "node2"]).await;
    for (hosts, text) in [
        ("-", "Use '^/dev/stdin'"),
        ("node1,-", "Use '^/dev/stdin'"),
        ("node1,/node.*/", "Regular expressions are not supported"),
        ("node*", "Invalid hostname 'node*'"),
        ("node[A-C]", "invalid number 'A'"),
        ("node[1-100001]", "more than 100000 hosts"),
        ("node[1-60000],a[1-60000]", "more than 100000 hosts"),
        (",", "The list of hosts is empty"),
    ] {
        setup.check_error(hosts, &[], text).await;
    }
    for (args, text) in [
        (
            &["-H", "node[1-2],-node2", "true"][..],
            "Use --exclude to leave out 'node2'",
        ),
        (
            &["--pdsh-compat", "-w", "node[1-2],-node2", "-q"],
            "Use -x to leave out 'node2'",
        ),
    ] {
        let run = setup.run(args).await;
        assert_eq!(run.code, Some(1), "{run}");
        assert!(run.stderr.contains(text), "{run}");
        assert!(run.contacted.is_empty() && run.stdout.is_empty(), "{run}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_is_left_out_by_its_name_and_its_address() {
    let setup = Setup::new(&["a1", "b1"]).await;
    let port = setup.ports[1];
    let with_port = format!("127.0.0.1:{port}");
    let with_user = format!("tester@b1:{port}");
    for exclude in [
        "b1",
        "B1",
        "b*",
        "tester@b1",
        "b[1,2]",
        &with_port,
        &with_user,
        &format!("*:{port}"),
    ] {
        setup.check("a1,b1", Some(exclude), &["a1"]).await;
        let args = ["-H", "a1,b1", "--filter", exclude, "--stream", "true"];
        let run = setup.run(&args).await;
        assert_eq!(run.contacted, ["b1"], "{exclude}: {run}");
    }
    for (option, value) in [("--filter", "a*"), ("--filter", "a1")] {
        let args = ["-H", "a1,b1", option, value, "true"];
        let run = setup.run(&args).await;
        assert_eq!(run.contacted, ["a1"], "{value}: {run}");
    }
    // The address of both.
    let args = ["--exclude", "127.0.0.1"];
    setup
        .check_error("a1,b1", &args, "All 2 hosts were excluded")
        .await;
}

/// Each of these needs its own list of hosts, or gets it in its own way.
#[tokio::test(flavor = "multi_thread")]
async fn no_mode_contacts_a_host_that_is_left_out() {
    let setup = Setup::new(&["a1", "b1"]).await;
    setup.write("file", "data");
    setup.write("config.yaml", "clusters:\n  web:\n    nodes: [a1, b1]\n");
    for hosts in [
        &["-H", "a1,b1"][..],
        &["--config", "config.yaml", "--cluster", "web"],
    ] {
        for exclusion in [&["--exclude", "b1"][..], &["--filter", "a1"]] {
            for (options, action) in [
                (&[][..], &["true"][..]),
                (&["--stream"], &["true"]),
                (&["--output-dir", "output"], &["true"]),
                (&[], &["ping"]),
                (&[], &["upload", "file", "/x"]),
                (&[], &["upload", "-r", "file", "/x/"]),
                (&[], &["download", "/x", "."]),
                (&[], &["download", "/x*", "."]),
                (&[], &["download", "-r", "/x", "."]),
                (&[], &["interactive"]),
            ] {
                let args = [hosts, exclusion, options, action].concat();
                let run = setup.run(&args).await;
                assert!(run.contacted.contains(&"a1"), "{args:?}: {run}");
                assert!(!run.contacted.contains(&"b1"), "{args:?}: {run}");
            }
            let args = [hosts, exclusion, &["true"]].concat();
            let command = {
                let mut command = setup.work.program(env!("CARGO_BIN_EXE_bssh"));
                command.args(&args);
                command
            };
            let replies = vec![("All tasks completed", terminal::Reply::Type("q"))];
            setup.work.run_command_on_tty(command, replies).await;
            let after = setup.run(&["--version"]).await;
            assert_eq!(after.contacted, ["a1"], "TUI {args:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_means_the_whole_name() {
    let setup = Setup::new(&NODES).await;
    let hosts = "node[1,2],node10";
    setup
        .check(hosts, Some("node1"), &["node2", "node10"])
        .await;
    setup.check(hosts, Some("*node1*"), &["node2"]).await;
    for args in [
        &["-H", hosts, "--exclude", "node1", "true"][..],
        &["--pdsh-compat", "-w", hosts, "-x", "node1", "-q"],
    ] {
        let run = setup.run(args).await;
        for text in ["Warning: ", "node10", "'*node1*'"] {
            assert!(run.stderr.contains(text), "{text}: {run}");
        }
    }
    let args = ["-H", hosts, "--exclude", "node2", "true"];
    let run = setup.run(&args).await;
    assert!(!run.stderr.contains("Warning"), "{run}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pattern_that_matches_no_host_stops_the_run() {
    let setup = Setup::new(&["node1", "node2"]).await;
    setup.write("others", "db1\ndb2\n");
    for pattern in [
        "db",
        "db*",
        "node",
        "node[3-5]",
        "node1:1",
        "root@node1",
        "^others",
    ] {
        for option in ["--exclude", "--filter"] {
            let text = format!("'{pattern}' matches no host");
            setup
                .check_error("node1,node2", &[option, pattern], &text)
                .await;
            // Also if another one matches.
            let both = format!("node1,{pattern}");
            setup
                .check_error("node1,node2", &[option, &both], &text)
                .await;
        }
    }
    for option in ["--exclude", "--filter"] {
        setup
            .check_error("node1,node2", &[option, ""], "cannot be empty")
            .await;
    }
    let args = ["--exclude", "node[12]"];
    let run = setup
        .run(&["-H", "node1,node2", "--exclude", "node[12]", "true"])
        .await;
    assert!(run.stderr.contains("is not clear"), "{args:?} {run}");
    assert!(run.contacted.is_empty(), "{run}");
}

/// The steps of the order in which the port and the user of a node of a cluster
/// are found. Each case has all sources from its own on.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_of_a_cluster_takes_its_login_from_the_first_source() {
    let setup = Setup::new(&["entry", "option", "cluster", "defaults", "config"]).await;
    let port = |index: usize| setup.ports[index];
    let ssh_config = |port: Option<u16>| {
        let login = port.map_or(String::new(), |port| format!("  Port {port}\n  User u4\n"));
        setup.ssh_config(&format!("Host a1\n  HostName 127.0.0.1\n{login}Host *"));
    };
    ssh_config(Some(port(4)));
    let config = |node: &str, first: usize| {
        let mut text = String::new();
        if first <= 3 {
            text.push_str(&format!("defaults:\n  user: u3\n  port: {}\n", port(3)));
        }
        text.push_str(&format!("clusters:\n  web:\n    nodes:\n      - {node}\n"));
        if first <= 2 {
            text.push_str(&format!("    user: u2\n    port: {}\n", port(2)));
        }
        setup.write("config.yaml", text);
    };
    let option_port = port(1).to_string();
    let with_o = format!("Port={option_port}");
    let by_flags = ["-p", &option_port, "-l", "u1"];
    let by_options = ["-o", &with_o, "-o", "User=u1"];
    let complete = format!("{{host: a1, port: {}, user: u0}}", port(0));
    let simple = format!("u0@a1:{}", port(0));
    let only_port = format!("a1:{}", port(0));
    for (node, first, options, server, user) in [
        (complete.as_str(), 0, &by_flags[..], 0, "u0"),
        (&simple, 0, &by_flags, 0, "u0"),
        // Each value is looked up separately.
        (&only_port, 0, &by_flags, 0, "u1"),
        ("u0@a1", 0, &by_flags, 1, "u0"),
        ("a1", 1, &by_flags, 1, "u1"),
        ("a1", 1, &by_options, 1, "u1"),
        ("a1", 2, &[], 2, "u2"),
        ("a1", 3, &[], 3, "u3"),
        ("a1", 4, &[], 4, "u4"),
    ] {
        config(node, first);
        let start = ["--config", "config.yaml", "--cluster", "web"];
        let run = setup.run(&[&start, options, &["true"]].concat()).await;
        let what = format!("{node} from {first} with {options:?}: {run}");
        assert_eq!(run.contacted, [setup.names[server]], "{what}");
        assert_eq!(run.code, Some(0), "{what}");
        let users = std::mem::take(&mut *setup.servers[server].users.lock().unwrap());
        assert_eq!(users, [user], "{what}");
    }

    // Without any of them, the local user and port 22, which has no test server.
    ssh_config(None);
    config("a1", 4);
    let mut command = setup.work.program(env!("CARGO_BIN_EXE_bssh"));
    command.env("USER", "somebody");
    command.args(["--config", "config.yaml", "list"]);
    let (code, stdout, stderr) = Client::spawn(command, false).finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(String::from_utf8(stdout).unwrap().contains("a1"));
}

/// Patterns mean the name in the configuration file and the address.
#[tokio::test(flavor = "multi_thread")]
async fn nodes_of_a_cluster_are_left_out_too() {
    let setup = Setup::new(&["a1", "b1"]).await;
    setup.write("config.yaml", "clusters:\n  web:\n    nodes: [a1, b1]\n");
    let address = format!("127.0.0.1:{}", setup.ports[1]);
    let start = ["--config", "config.yaml", "--cluster", "web"];
    for exclude in ["b1", "b*", &address] {
        let args = [&start[..], &["--exclude", exclude, "true"]].concat();
        let run = setup.run(&args).await;
        assert_eq!(run.contacted, ["a1"], "{exclude}: {run}");
    }
    let run = setup
        .run(&[&start[..], &["--exclude", "c1", "true"]].concat())
        .await;
    assert_eq!(run.code, Some(1), "{run}");
    assert!(run.contacted.is_empty(), "{run}");
}

// ------------------------------------------------------------ documentation

/// The commands of the documents, with the place of each.
fn documented_commands() -> Vec<(String, String)> {
    use clap::CommandFactory as _;

    let help = |mut command: clap::Command| command.render_long_help().to_string();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut texts = vec![
        ("bssh --help".to_string(), help(Cli::command())),
        ("pdsh --help".to_string(), help(PdshCli::command())),
    ];
    for path in [
        "README.md",
        "docs/man/bssh.1",
        "docs/pdsh-examples.md",
        "docs/pdsh-migration.md",
        "docs/pdsh-options.md",
    ] {
        let text = std::fs::read_to_string(root.join(path)).unwrap();
        texts.push((path.to_string(), text));
    }
    let mut commands = Vec::new();
    for (name, text) in texts {
        for (index, line) in text.lines().enumerate() {
            let place = format!("{name}:{}", index + 1);
            // The options in the man page, as in `-H "a[1-2]" \[->] a1, a2`.
            if let Some((option, _)) = line.split_once(" \\[->]") {
                let command = if option.starts_with("-H") {
                    format!("bssh {option} true")
                } else {
                    format!("bssh -H any {option} true")
                };
                commands.push((place, command));
                continue;
            }
            let line = line.trim_start_matches(".B ").replace("\\-", "-");
            // Tables have commands in backquotes.
            for part in line.split('`') {
                let start = ["bssh ", "pdsh "]
                    .iter()
                    .filter_map(|program| part.find(program))
                    .filter(|start| {
                        let before = part[..*start].trim();
                        // An assignment to a variable may precede it.
                        before.is_empty() || !before.contains(' ') && before.contains('=')
                    })
                    .min();
                if let Some(start) = start {
                    commands.push((place.clone(), part[start..].to_string()));
                }
            }
        }
    }
    commands
}

/// The words of `command` up to a redirection or another command.
fn words(command: &str) -> Vec<String> {
    let words = shell_words::split(command).unwrap_or_default();
    let is_end = |word: &String| {
        ["|", "||", "&", "&&", ";", "\\"].contains(&word.as_str())
            || word.starts_with(['#', '>', '<'])
    };
    let end = words.iter().position(is_end).unwrap_or(words.len());
    words[..end].to_vec()
}

/// Every list of hosts and every pattern in the documentation is valid, and the
/// patterns mean hosts of their list.
#[test]
fn the_examples_of_the_documentation_work() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(&file, "web1\ndb1\nnode5\nhost5\n").unwrap();
    let file = format!("^{}", file.path().display());
    // A file of an example does not exist here.
    let with_file = |list: &String| {
        let items = list.split(',').map(|item| {
            if item.starts_with('^') {
                file.as_str()
            } else {
                item
            }
        });
        items.collect::<Vec<_>>().join(",")
    };
    let mut failed = Vec::new();
    let mut counts = [0; 3];
    for (place, command) in documented_commands() {
        // A variable, or a place for a value in a description
        if command.contains(['$', '<']) {
            continue;
        }
        let words = words(&command);
        if !words.iter().any(|word| {
            ["-H", "--hosts", "-w", "-x", "--filter", "--exclude"].contains(&word.as_str())
        }) {
            continue;
        }
        let is_pdsh = words[0] == "pdsh"
            || words.iter().any(|word| word == "--pdsh-compat")
            || command.contains(" -w ");
        let parsed = if is_pdsh {
            let words = words.iter().filter(|word| *word != "--pdsh-compat");
            PdshCli::try_parse_from(words).map(|cli| cli.to_bssh_cli())
        } else {
            Cli::try_parse_from(&words)
        };
        let result = parsed.map_err(|error| error.to_string()).and_then(|cli| {
            let mut lists = HostLists::default();
            let nodes = cli.hosts.as_ref().map(|values| {
                let values: Vec<_> = values.iter().map(with_file).collect();
                let hosts = lists.hosts(&values, "-x").map_err(|e| e.to_string())?;
                hosts
                    .iter()
                    .map(|host| Node::parse(host, None).map_err(|e| e.to_string()))
                    .collect::<Result<Vec<_>, _>>()
            });
            let nodes = nodes.transpose()?;
            counts[0] += usize::from(nodes.is_some());
            let filter = cli.filter.clone().map(|value| vec![value]);
            for (index, (option, values)) in [("--filter", filter), ("--exclude", cli.exclude)]
                .into_iter()
                .enumerate()
            {
                let Some(values) = values else { continue };
                counts[index + 1] += 1;
                let values: Vec<_> = values.iter().map(with_file).collect();
                let selector = lists
                    .patterns(&values, option, index == 1)
                    .map_err(|error| error.to_string())?;
                // The options in the man page stand alone, with any host.
                let nodes = nodes.as_ref().filter(|nodes| nodes[0].host != "any");
                if let Some(nodes) = nodes {
                    let mut selection = selector.start();
                    nodes.iter().for_each(|node| _ = selection.means(node));
                    selection.check(nodes).map_err(|error| error.to_string())?;
                }
            }
            Ok(())
        });
        if let Err(error) = result {
            failed.push(format!("{place}: {command}\n  {error}"));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    // Fewer would mean that the examples were not found.
    assert!(
        counts[0] > 60 && counts[1] > 8 && counts[2] > 20,
        "{counts:?}"
    );
}
