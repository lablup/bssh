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

//! `jump_host` in config.yaml, of a node, a cluster and `defaults`: the real
//! program in every mode, against in-process servers that record each login.

#![cfg(unix)]

use std::fs;
use std::process::Stdio;

#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/terminal.rs"]
mod terminal;

use login_server::{Mode, RunningServer, new_key, start_recording_server};
use russh::keys::PrivateKey;
use terminal::{Reply, Workspace};

/// The ways to run something on the nodes of a cluster.
const MODES: [&str; 9] = [
    "exec",
    "stream",
    "output-dir",
    "tui",
    "interactive",
    "ping",
    "upload",
    "download",
    "download -r",
];

/// The ways to use a single destination.
const SINGLE: [(&str, &[&str]); 4] = [
    ("command", &["target", "true"]),
    ("shell", &["target"]),
    ("-W", &["-W", "127.0.0.1:1", "target"]),
    (
        "ControlMaster",
        &["-o", "ControlMaster=yes", "-S", "control", "target", "true"],
    ),
];

/// Three servers on the loopback address. ssh_config has `bastion`, `inner` and
/// `target`, each with a port and a user. Nobody listens at `closed`.
struct Network {
    work: Workspace,
    bastion: RunningServer,
    inner: RunningServer,
    target: RunningServer,
    closed: u16,
    /// The key of `Host *`.
    identity: PrivateKey,
}

struct Outcome {
    success: bool,
    output: String,
    /// `NAME:USER` of each server that was used, in the order of the path.
    path: Vec<String>,
}

impl Network {
    async fn start() -> Self {
        let server = || start_recording_server(Mode::AcceptKey, new_key(), None);
        let closed = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let network = Self {
            work: Workspace::new(),
            bastion: server().await,
            inner: server().await,
            target: server().await,
            closed: closed.local_addr().unwrap().port(),
            identity: new_key(),
        };
        network.work.write_key("identity", &network.identity);
        network.work.write_private("payload", "data");
        fs::create_dir(network.work.root.join(".ssh")).unwrap();
        network.configure_ssh("");
        network
    }

    /// `first` precedes all blocks of ssh_config.
    fn configure_ssh(&self, first: &str) {
        let mut config = format!("{first}\n");
        for (name, server, user) in [
            ("bastion", &self.bastion, "hopuser"),
            ("inner", &self.inner, "inneruser"),
            ("target", &self.target, "tuser"),
        ] {
            let port = server.port;
            config += &format!("Host {name}\n HostName 127.0.0.1\n Port {port}\n User {user}\n");
        }
        config += "Host *\n IdentityFile ~/identity\n GlobalKnownHostsFile none\n";
        self.work.write_private(".ssh/config", &config);
    }

    /// Write a configuration file. `BASTION`, `INNER`, `TARGET` and `CLOSED`
    /// stand for the ports.
    fn configure(&self, config: &str) {
        let mut config = config.to_string();
        for (name, port) in [
            ("BASTION", self.bastion.port),
            ("INNER", self.inner.port),
            ("TARGET", self.target.port),
            ("CLOSED", self.closed),
        ] {
            config = config.replace(name, &port.to_string());
        }
        self.work.write_private(".config/bssh/config.yaml", &config);
    }

    async fn run(&self, args: &[&str]) -> Outcome {
        self.run_with(&[], args).await
    }

    async fn run_with(&self, variables: &[(&str, &str)], args: &[&str]) -> Outcome {
        let mut command = self.work.program(env!("CARGO_BIN_EXE_bssh"));
        command.envs(variables.iter().copied()).args(args);
        let (success, output) = self.work.run_without_tty(command, Stdio::null()).await;
        self.outcome(success, output)
    }

    /// Run in `mode` on the hosts that `selection` names.
    async fn run_mode(&self, mode: &str, selection: &[&str]) -> Outcome {
        let mut args = selection.to_vec();
        args.extend(match mode {
            "exec" | "tui" => &["true"][..],
            "stream" => &["--stream", "true"],
            "output-dir" => &["--output-dir", "output", "true"],
            "upload" => &["upload", "payload", "/tmp/unused"],
            "download" => &["download", "/tmp/unused", "."],
            "download -r" => &["download", "-r", "/tmp/unused", "."],
            "interactive" => &["interactive"],
            "ping" => &["ping"],
            _ => unreachable!(),
        });
        if mode != "tui" {
            return self.run(&args).await;
        }
        let mut command = self.work.program(env!("CARGO_BIN_EXE_bssh"));
        command.args(&args);
        let replies = vec![("All tasks completed", Reply::Type("q"))];
        let (success, output) = self.work.run_command_on_tty(command, replies).await;
        self.outcome(success, output)
    }

    /// Take the recorded logins and forget them.
    fn outcome(&self, success: bool, output: String) -> Outcome {
        let servers = [
            ("bastion", &self.bastion),
            ("inner", &self.inner),
            ("target", &self.target),
        ];
        let mut path = Vec::new();
        for (name, server) in servers {
            // A recursive download logs in more than once.
            let mut users = std::mem::take(&mut *server.users.lock().unwrap());
            users.sort();
            users.dedup();
            path.extend(users.iter().map(|user| format!("{name}:{user}")));
        }
        Outcome {
            success,
            output,
            path,
        }
    }

    fn take_keys(&self, server: &RunningServer) -> Vec<String> {
        let keys = std::mem::take(&mut *server.keys.lock().unwrap());
        keys.iter().map(|key| key.to_openssh().unwrap()).collect()
    }
}

fn public(key: &PrivateKey) -> String {
    key.public_key().to_openssh().unwrap()
}

/// A cluster whose only node has these lines, and the cluster those.
fn cluster(of_node: &str, of_cluster: &str) -> String {
    format!(
        "clusters:\n  web:\n    nodes:\n      - host: 127.0.0.1\n        port: TARGET\n        user: tuser\n{of_node}\n{of_cluster}\n"
    )
}

const WEB: [&str; 2] = ["--cluster", "web"];
const THROUGH_BASTION: [&str; 2] = ["bastion:hopuser", "target:tuser"];
const DIRECT: [&str; 1] = ["target:tuser"];

/// Describe a wrong path. All cases run before a test fails.
fn compare(outcome: &Outcome, expected: &[&str], context: &str) -> Option<String> {
    (outcome.path != expected).then(|| {
        format!(
            "{context}: {:?} instead of {expected:?}: {}",
            outcome.path, outcome.output
        )
    })
}

fn assert_none(failures: Vec<String>) {
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn every_mode_uses_the_jump_host_of_the_node_before_the_others() {
    let network = Network::start().await;
    let elsewhere = "    jump_host: 127.0.0.1:CLOSED\ndefaults:\n  jump_host: 127.0.0.1:CLOSED";
    network.configure(&cluster("        jump_host: '@bastion'", elsewhere));
    let mut failures = Vec::new();
    for mode in MODES {
        let outcome = network.run_mode(mode, &WEB).await;
        failures.extend(compare(&outcome, &THROUGH_BASTION, mode));
    }
    assert_none(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_mode_uses_the_key_of_the_jump_host() {
    let network = Network::start().await;
    let own_key = new_key();
    network.work.write_key("own_key", &own_key);
    let jump_host = "{ host: 127.0.0.1, port: BASTION, user: hopuser, ssh_key: '${KEYS}/own_key' }";
    let mut failures = Vec::new();
    let mut check = |outcome: Outcome, context: String| {
        failures.extend(compare(&outcome, &THROUGH_BASTION, &context));
        for (name, server, key) in [
            ("jump host", &network.bastion, &own_key),
            ("target", &network.target, &network.identity),
        ] {
            let mut keys = network.take_keys(server);
            keys.dedup();
            if keys != [public(key)] {
                failures.push(format!("{context}: another key for the {name}"));
            }
        }
    };

    network.configure(&cluster(
        &format!("        jump_host: {}", jump_host.replace("${KEYS}", "~")),
        "",
    ));
    for mode in MODES {
        check(network.run_mode(mode, &WEB).await, mode.to_string());
    }

    let keys = [("KEYS", network.work.root.to_str().unwrap())];
    for (level, config) in [
        (
            "node",
            cluster(&format!("        jump_host: {jump_host}"), ""),
        ),
        (
            "cluster",
            cluster("", &format!("    jump_host: {jump_host}")),
        ),
        (
            "defaults",
            cluster("", &format!("defaults:\n  jump_host: {jump_host}")),
        ),
    ] {
        network.configure(&config);
        let outcome = network
            .run_with(&keys, &[&WEB[..], &["true"]].concat())
            .await;
        check(outcome, level.to_string());
        if level == "defaults" {
            for (mode, args) in SINGLE {
                check(network.run_with(&keys, args).await, mode.to_string());
            }
        }
    }
    assert_none(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn hosts_of_the_command_line_use_the_jump_host_of_defaults() {
    let network = Network::start().await;
    network.configure("defaults:\n  jump_host: '@bastion'\n");
    let mut failures = Vec::new();
    for mode in MODES {
        let outcome = network.run_mode(mode, &["-H", "target"]).await;
        failures.extend(compare(&outcome, &THROUGH_BASTION, mode));
    }
    for (mode, args) in SINGLE {
        let outcome = network.run(args).await;
        failures.extend(compare(&outcome, &THROUGH_BASTION, mode));
    }
    let pdsh = ["--pdsh-compat", "-w", "target", "true"];
    failures.extend(compare(&network.run(&pdsh).await, &THROUGH_BASTION, "pdsh"));
    assert_none(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_form_works_at_every_level() {
    let network = Network::start().await;
    let two = &["bastion:hopuser", "inner:inneruser", "target:tuser"][..];
    let one = &THROUGH_BASTION[..];
    let forms = [
        ("hopuser@127.0.0.1:BASTION", one),
        ("bastion", one),
        ("bastion,inner", two),
        (
            "hopuser@127.0.0.1:BASTION, ssh://inneruser@127.0.0.1:INNER",
            two,
        ),
        ("${HOP}", one),
        ("$HOP,inner", two),
        ("'@bastion'", one),
        ("{ ssh_config_host: bastion }", one),
        ("{ host: 127.0.0.1, port: BASTION, user: hopuser }", one),
        ("{ host: \"${HOP}\", port: 'BASTION' }", one),
        ("{ host: 'bastion,inner' }", two),
        ("''", &DIRECT),
        ("none", &DIRECT),
        ("\"${NOWHERE}\"", &DIRECT),
    ];
    let variables = [("HOP", "bastion"), ("NOWHERE", "none")];
    let mut failures = Vec::new();
    for (form, expected) in forms {
        for (level, config) in [
            (
                "node",
                cluster(
                    &format!("        jump_host: {form}"),
                    "    jump_host: inner",
                ),
            ),
            (
                "cluster",
                cluster(
                    "",
                    &format!("    jump_host: {form}\ndefaults:\n  jump_host: inner"),
                ),
            ),
            (
                "defaults",
                // A key without a value changes nothing.
                cluster(
                    "        jump_host:",
                    &format!("    jump_host:\ndefaults:\n  jump_host: {form}"),
                ),
            ),
        ] {
            network.configure(&config);
            let args = [&WEB[..], &["true"]].concat();
            let outcome = network.run_with(&variables, &args).await;
            let context = format!("{form} in {level}");
            if !outcome.success {
                failures.push(format!("{context} fails"));
            }
            failures.extend(compare(&outcome, expected, &context));
        }
    }
    assert_none(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_command_line_and_ssh_config_win() {
    let network = Network::start().await;
    let through_inner = &["inner:inneruser", "target:tuser"][..];
    let proxy_jump = |value: &str| format!("Host 127.0.0.1\n ProxyJump {value}\n");
    let proxy_command = "Host 127.0.0.1\n ProxyCommand nc %h %p\n";
    let mut failures = Vec::new();
    // The value of the node is not used in most cases, so it may be unusable.
    for (value, is_usable) in [("bastion", true), ("${NOT_SET}", false), ("'a b'", false)] {
        network.configure(&cluster(&format!("        jump_host: {value}"), ""));
        for (options, ssh_config, expected) in [
            (&["-J", "inner"][..], String::new(), through_inner),
            (&["-J", "none"], String::new(), &DIRECT),
            (&["-J", "inner"], proxy_jump("bastion"), through_inner),
            (&[], proxy_jump("inner"), through_inner),
            (&[], proxy_jump("none"), &DIRECT),
            (&[], proxy_command.to_string(), &DIRECT),
            (&["-o", "ProxyJump=inner"], String::new(), through_inner),
        ] {
            network.configure_ssh(&ssh_config);
            for mode in ["exec", "ping", "upload"] {
                let selection = [options, &WEB].concat();
                let outcome = network.run_mode(mode, &selection).await;
                let context = format!("{value}, {options:?}, {ssh_config:?}, {mode}");
                failures.extend(compare(&outcome, expected, &context));
            }
        }
        // Another host has no influence.
        network.configure_ssh("Host other\n ProxyJump inner\n");
        let outcome = network.run_mode("exec", &WEB).await;
        let expected: &[&str] = if is_usable { &THROUGH_BASTION } else { &[] };
        failures.extend(compare(&outcome, expected, value));
    }
    assert_none(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn tokens_name_the_jump_host() {
    let network = Network::start().await;
    network.configure(&cluster(
        "        jump_host: { host: bastion, ssh_key: ~/identity }",
        "",
    ));
    for mode in ["exec", "stream", "output-dir", "tui"] {
        let selection = [&["-o", "SetEnv=JUMP=%j"][..], &WEB].concat();
        let outcome = network.run_mode(mode, &selection).await;
        let sent = std::mem::take(&mut *network.target.environment.lock().unwrap());
        assert_eq!(sent, ["JUMP=bastion"], "{mode}: {}", outcome.output);
    }
}

/// One node each with the jump host of the node, of the cluster and none, all
/// at the same address.
#[tokio::test(flavor = "multi_thread")]
async fn nodes_with_one_address_have_their_own_jump_hosts() {
    let network = Network::start().await;
    let node = |user: &str, more: &str| {
        format!("      - {{ host: 127.0.0.1, port: TARGET, user: {user}{more} }}\n")
    };
    network.configure(&format!(
        "clusters:\n  web:\n    jump_host: bastion\n    nodes:\n{}{}{}",
        node("one", ", jump_host: inner"),
        node("two", ""),
        node("three", ", jump_host: ''"),
    ));
    let mut failures = Vec::new();
    for mode in MODES {
        let outcome = network.run_mode(mode, &WEB).await;
        let expected = [
            "bastion:hopuser",
            "inner:inneruser",
            "target:one",
            "target:three",
            "target:two",
        ];
        // An interactive run is at one node only.
        if mode != "interactive" {
            failures.extend(compare(&outcome, &expected, mode));
        }
    }
    for (filter, expected) in [
        ("one@*", &["inner:inneruser", "target:one"][..]),
        ("two@*", &["bastion:hopuser", "target:two"]),
        ("three@*", &["target:three"]),
    ] {
        let selection = [&WEB[..], &["--filter", filter]].concat();
        for mode in ["exec", "interactive"] {
            let outcome = network.run_mode(mode, &selection).await;
            failures.extend(compare(&outcome, expected, filter));
        }
    }
    assert_none(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_that_cannot_be_used_is_an_error() {
    let network = Network::start().await;
    let values = [
        ("'${NOT_SET}'", "NOT_SET is not set"),
        ("'${EMPTY}'", "empty"),
        ("'${EMPTY},'", "empty"),
        ("'bastion,${EMPTY}'", "empty"),
        ("','", ""),
        ("'@'", "empty"),
        ("{ ssh_config_host: '' }", "empty"),
        ("{ host: '' }", "empty"),
        ("{ host: '', user: hopuser, port: 22 }", ""),
        ("{ host: none }", "none"),
        ("{ host: 'bastion,inner', user: hopuser }", "one host"),
        ("{ host: bastion, port: 0 }", ""),
        (
            "{ host: bastion, ssh_key: '${NOT_SET}/key' }",
            "NOT_SET is not set",
        ),
        ("'bastion:x'", ""),
        ("'bastion:99999'", ""),
        ("'two words'", ""),
        ("\"\\e[31mred\"", ""),
    ];
    let mut failures = Vec::new();
    for (value, reason) in values {
        let of_node = cluster(&format!("        jump_host: {value}"), "");
        let of_cluster = cluster("", &format!("    jump_host: {value}"));
        let of_defaults = format!("defaults:\n  jump_host: {value}\n");
        let web = &["--cluster", "web", "true"][..];
        for (config, place, args) in [
            (&of_node, "Cluster 'web', node 1", web),
            (
                &of_node,
                "Cluster 'web', node 1",
                &["--cluster", "web", "ping"],
            ),
            (&of_cluster, "Cluster 'web'", web),
            (&of_defaults, "defaults", &["target", "true"]),
            (&of_defaults, "defaults", &["-H", "target", "true"]),
        ] {
            network.configure(config);
            let outcome = network.run_with(&[("EMPTY", "")], args).await;
            let context = format!("{value} for {place}, {args:?}");
            failures.extend(compare(&outcome, &[], &context));
            let output = &outcome.output;
            let is_complete = [place, "jump_host", reason, "config.yaml"]
                .iter()
                .all(|text| output.contains(text));
            if outcome.success || !is_complete || output.contains("\\x1b[31m") {
                failures.push(format!("{context}: wrong message: {output}"));
            }
        }
    }
    assert_none(failures);
}

/// Without a user anywhere, all modes and `-G` agree, for jump hosts too.
#[tokio::test(flavor = "multi_thread")]
async fn every_mode_has_the_same_default_user() {
    let network = Network::start().await;
    let config = fs::read_to_string(network.work.root.join(".ssh/config")).unwrap();
    let config = config
        .lines()
        .filter(|line| !line.starts_with(" User "))
        .map(|line| format!("{line}\n"))
        .collect::<String>();
    network.work.write_private(".ssh/config", &config);
    // As in OpenSSH, the environment does not matter.
    let user = whoami::username().unwrap();
    let mut failures = Vec::new();
    for variables in [
        &[][..],
        &[("USER", "")],
        &[("USER", "someone"), ("LOGNAME", "someone")],
    ] {
        let expected = [format!("bastion:{user}"), format!("target:{user}")];
        let expected = expected.each_ref().map(String::as_str);
        for (mode, args) in SINGLE.into_iter().chain([
            ("-H", &["-H", "target", "true"][..]),
            ("-H interactive", &["-H", "target", "interactive"]),
        ]) {
            let args = [&["-J", "bastion"], args].concat();
            let outcome = network.run_with(variables, &args).await;
            failures.extend(compare(
                &outcome,
                &expected,
                &format!("{variables:?} {mode}"),
            ));
        }
        let shown = network.run_with(variables, &["-G", "target"]).await.output;
        if !shown.contains(&format!("\\nuser {user}\\n"))
            && !shown.contains(&format!("\"user {user}\\n"))
        {
            failures.push(format!("{variables:?} -G: {shown}"));
        }
    }
    assert_none(failures);
}
