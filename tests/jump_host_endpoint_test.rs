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

//! End-to-end tests of the port, user and `HostName` of the destination with
//! jump hosts: the real program against in-process servers, each with its own
//! host key.
//!
//! The servers record who logs in, and known_hosts shows the name and port of
//! every host that was contacted.

#![cfg(unix)]

use std::fs;
use std::process::{Command, Stdio};

#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/terminal.rs"]
mod terminal;

use login_server::{Mode, RunningServer, events, new_key, start_recording_server};
use terminal::Workspace;

const BSSH: &str = env!("CARGO_BIN_EXE_bssh");

struct Host {
    server: RunningServer,
    /// Algorithm and key, as in known_hosts.
    key: String,
}

impl Host {
    async fn start() -> Self {
        let key = new_key();
        let public = key.public_key().to_openssh().unwrap();
        let fields: Vec<_> = public.split_whitespace().take(2).collect();
        Self {
            server: start_recording_server(Mode::AcceptKey, key, None).await,
            key: fields.join(" "),
        }
    }

    fn port(&self) -> u16 {
        self.server.port
    }

    fn users(&self) -> Vec<String> {
        self.server.users.lock().unwrap().clone()
    }

    /// The line in known_hosts after a connection to `host`.
    fn stored_as(&self, host: &str) -> String {
        format!("[{host}]:{} {}", self.port(), self.key)
    }
}

/// `bastion` and `inner` have their own port and user in ssh_config.
struct Network {
    work: Workspace,
    bastion: Host,
    inner: Host,
    target: Host,
}

impl Network {
    /// `target` has the port of its server, and `own` in its block.
    async fn start(own: &str) -> Self {
        Self::start_with(None, own, "").await
    }

    /// `port` is the one of `target` in ssh_config, if not that of its server.
    /// `more` follows all blocks of single hosts.
    async fn start_with(port: Option<u16>, own: &str, more: &str) -> Self {
        let network = Self {
            work: Workspace::new(),
            bastion: Host::start().await,
            inner: Host::start().await,
            target: Host::start().await,
        };
        let work = &network.work;
        let mut config = String::new();
        for (name, port, own) in [
            ("bastion", network.bastion.port(), "User hopuser"),
            ("inner", network.inner.port(), "User inneruser"),
            ("target", port.unwrap_or(network.target.port()), own),
        ] {
            config += &format!("Host {name}\n HostName 127.0.0.1\n Port {port}\n {own}\n");
        }
        config += &format!(
            "{more}\nHost *\n AddressFamily inet\n IdentityFile {}\n UserKnownHostsFile {}\n GlobalKnownHostsFile none\n",
            work.write_key("identity", &new_key()).display(),
            work.root.join("known_hosts").display()
        );
        fs::create_dir(work.root.join(".ssh")).unwrap();
        work.write_private(".ssh/config", &config);
        network
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = self.work.program(BSSH);
        command
            .arg("-F")
            .arg(self.work.root.join(".ssh/config"))
            .args(args);
        command
    }

    async fn run(&self, args: &[&str]) -> (bool, String) {
        let command = self.command(args);
        self.work.run_without_tty(command, Stdio::null()).await
    }

    /// Each host was contacted once, with the right name, port and user.
    fn assert_path(&self, hops: usize, target: (&str, &str), context: &str) {
        let (user, name) = target;
        let mut expected = vec![self.target.stored_as(name)];
        for (index, (host, hop_user)) in [(&self.bastion, "hopuser"), (&self.inner, "inneruser")]
            .into_iter()
            .enumerate()
        {
            if index < hops {
                expected.push(host.stored_as("127.0.0.1"));
                assert_eq!(host.users(), [hop_user], "hop {index}: {context}");
                assert_eq!(events(&host.server.log), ["key", "jump"], "{context}");
            } else {
                assert!(host.users().is_empty(), "hop {index}: {context}");
            }
        }
        expected.sort();
        assert_eq!(
            known_hosts(&self.work, "known_hosts"),
            expected,
            "{context}"
        );
        assert_eq!(self.target.users(), [user], "{context}");
    }
}

/// The sorted lines of a known_hosts file, without comments.
fn known_hosts(work: &Workspace, file: &str) -> Vec<String> {
    let content = fs::read_to_string(work.root.join(file)).unwrap_or_default();
    let mut lines: Vec<_> = content
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<_> = line.split_whitespace().take(3).collect();
            fields.join(" ")
        })
        .collect();
    lines.sort();
    lines
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.local_addr().unwrap().port()
}

/// The first hop used to be the server of the destination.
#[tokio::test(flavor = "multi_thread")]
async fn the_port_of_the_destination_is_not_used_for_a_jump_host() {
    let network = Network::start_with(Some(1), "User tuser", "").await;
    let port = network.target.port().to_string();
    let (success, output) = network
        .run(&["-p", &port, "-J", "bastion", "target", "true"])
        .await;
    network.assert_path(1, ("tuser", "127.0.0.1"), &output);
    assert!(success, "{output}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_user_of_the_destination_is_not_used_for_a_jump_host() {
    let network = Network::start("User tuser").await;
    let (success, output) = network
        .run(&["-l", "cliuser", "-J", "bastion", "target", "true"])
        .await;
    network.assert_path(1, ("cliuser", "127.0.0.1"), &output);
    assert!(success, "{output}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_host_name_of_the_destination_is_not_used_for_a_jump_host() {
    let network = Network::start("User tuser").await;
    let option = "HostName=localhost";
    let (success, output) = network
        .run(&["-o", option, "-J", "bastion", "target", "true"])
        .await;
    network.assert_path(1, ("tuser", "localhost"), &output);
    assert!(success, "{output}");
}

/// The first hop has its port and user in the specification, so only the second
/// one can take them from the destination.
#[tokio::test(flavor = "multi_thread")]
async fn a_later_jump_host_does_not_use_the_values_of_the_destination() {
    for option in ["Port=PORT", "User=cliuser", "HostName=localhost"] {
        let network = Network::start("User tuser").await;
        let option = option.replace("PORT", &network.target.port().to_string());
        let jump = format!("hopuser@bastion:{},inner", network.bastion.port());
        let (success, output) = network
            .run(&["-o", &option, "-J", &jump, "target", "true"])
            .await;
        let context = format!("{option}: {output}");
        assert_eq!(network.bastion.users(), ["hopuser"], "{context}");
        assert_eq!(network.inner.users(), ["inneruser"], "{context}");
        let stored = known_hosts(&network.work, "known_hosts");
        let inner = network.inner.stored_as("127.0.0.1");
        assert!(stored.contains(&inner), "{stored:?} {context}");
        assert!(success, "{context}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_spelling_applies_to_the_destination_only() {
    // PORT stands for the port of the server.
    for (args, user, name) in [
        (
            &["-p", "PORT", "-l", "cliuser", "target"][..],
            "cliuser",
            "127.0.0.1",
        ),
        (&["cliuser@target:PORT"], "cliuser", "127.0.0.1"),
        (&["ssh://cliuser@target:PORT"], "cliuser", "127.0.0.1"),
        (
            &["-o", "Port=PORT", "-o", "User=cliuser", "target"],
            "cliuser",
            "127.0.0.1",
        ),
        (
            &[
                "-o",
                "Port PORT",
                "-o",
                "User cliuser",
                "-o",
                "HostName localhost",
                "target",
            ],
            "cliuser",
            "localhost",
        ),
        (
            &[
                "-o",
                "port = PORT",
                "-o",
                "hostname=\"localhost\"",
                "target",
            ],
            "tuser",
            "localhost",
        ),
    ] {
        let network = Network::start_with(Some(1), "User tuser", "").await;
        let port = network.target.port().to_string();
        let args: Vec<_> = args.iter().map(|arg| arg.replace("PORT", &port)).collect();
        let mut all = vec!["-J", "bastion,inner"];
        all.extend(args.iter().map(String::as_str));
        all.push("true");
        let (success, output) = network.run(&all).await;
        network.assert_path(2, (user, name), &format!("{args:?}: {output}"));
        assert!(success, "{args:?}: {output}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_mode_and_chain_keeps_the_values_of_the_jump_hosts() {
    for hops in [1, 2] {
        for from_config in [false, true] {
            for (mode, last) in [
                ("exec", "exec"),
                ("interactive", "shell"),
                ("upload", "sftp"),
                ("download", "sftp"),
                ("forward", "exec"),
            ] {
                let chain = ["bastion", "bastion,inner"][hops - 1];
                let own = if from_config {
                    format!("User tuser\n ProxyJump {chain}")
                } else {
                    "User tuser".to_owned()
                };
                let network = Network::start_with(Some(1), &own, "").await;
                let work = &network.work;
                let local = work.write_private("payload", "data");
                let (local, root) = (local.to_str().unwrap(), work.root.to_str().unwrap());
                let forward = format!("{}:127.0.0.1:1", free_port());
                let port = network.target.port().to_string();
                let mut args = vec!["-p", &port, "-l", "cliuser", "-o", "HostName=localhost"];
                if !from_config {
                    args.extend(["-J", chain]);
                }
                args.extend(match mode {
                    "exec" => vec!["target", "true"],
                    "interactive" => vec!["target"],
                    "upload" => vec!["-H", "target", "upload", local, "/tmp/unused"],
                    "download" => vec!["-H", "target", "download", "/tmp/unused", root],
                    _ => vec!["-L", &forward, "target", "true"],
                });
                // The servers refuse transfers after the login.
                let (_, output) = if mode == "interactive" {
                    let command = network.command(&args);
                    work.run_command_on_tty(command, Vec::new()).await
                } else {
                    network.run(&args).await
                };
                let context = format!("{mode} through {chain}, {from_config}: {output}");
                network.assert_path(hops, ("cliuser", "localhost"), &context);
                let log = events(&network.target.server.log);
                assert_eq!(log, ["key", last], "{context}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn values_of_the_jump_specification_win_one_by_one() {
    let network = Network::start_with(Some(1), "", "").await;
    let port = network.target.port().to_string();
    let args = ["-p", &port, "-l", "cliuser", "-J", "spec@bastion", "target"];
    let (success, output) = network.run(&[&args[..], &["true"]].concat()).await;
    assert!(success, "{output}");
    assert_eq!(network.bastion.users(), ["spec"], "{output}");
    assert_eq!(network.target.users(), ["cliuser"], "{output}");

    // The port of another server than the one of `Host bastion`.
    let network = Network::start_with(Some(1), "", "").await;
    let port = network.target.port().to_string();
    let jump = format!("bastion:{}", network.inner.port());
    let args = ["-p", &port, "-l", "cliuser", "-J", &jump, "target", "true"];
    let (success, output) = network.run(&args).await;
    assert!(success, "{output}");
    assert!(network.bastion.users().is_empty(), "{output}");
    assert_eq!(network.inner.users(), ["hopuser"], "{output}");
    assert_eq!(network.target.users(), ["cliuser"], "{output}");
}

/// Without ssh_config, the values of the command line still form a block.
#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_without_an_ssh_config_uses_its_specification() {
    let network = Network::start("").await;
    let port = network.target.port().to_string();
    let jump = format!("spec@127.0.0.1:{}", network.bastion.port());
    let mut command = network.work.program(BSSH);
    command
        .args(["-F", "none", "-p", &port, "-l", "cliuser", "-i"])
        .arg(network.work.root.join("identity"))
        .args(["-o", "HostName=localhost", "-J", &jump, "target", "true"]);
    let run = network.work.run_without_tty(command, Stdio::null());
    let (success, output) = run.await;
    assert!(success, "{output}");
    assert_eq!(network.bastion.users(), ["spec"], "{output}");
    assert_eq!(network.target.users(), ["cliuser"], "{output}");
    let mut expected = [
        network.bastion.stored_as("127.0.0.1"),
        network.target.stored_as("localhost"),
    ];
    expected.sort();
    assert_eq!(known_hosts(&network.work, ".ssh/known_hosts"), expected);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_from_the_yaml_configuration_and_ping_keep_their_values() {
    for command in ["true", "ping"] {
        let network = Network::start("").await;
        let port = network.target.port().to_string();
        // ssh_config does not give names to the nodes of a cluster.
        let cluster = format!(
            "clusters:\n  web:\n    nodes:\n      - cliuser@127.0.0.1:{port}\n    jump_host: bastion\n"
        );
        let cluster = network.work.write_private("cluster.yaml", &cluster);
        let mut args = vec!["-p", &port, "-l", "cliuser", "--config"];
        args.extend([cluster.to_str().unwrap(), "--cluster", "web", command]);
        let (success, output) = network.run(&args).await;
        let context = format!("{command}: {output}");
        network.assert_path(1, ("cliuser", "127.0.0.1"), &context);
        assert!(success, "{context}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_user_of_pdsh_mode_is_not_used_for_a_jump_host() {
    let network = Network::start("User tuser\n ProxyJump bastion,inner").await;
    let mut command = network.work.program(BSSH);
    command.args(["--pdsh-compat", "-w", "target", "-l", "cliuser", "true"]);
    let run = network.work.run_without_tty(command, Stdio::null());
    let (success, output) = run.await;
    network.assert_path(2, ("cliuser", "127.0.0.1"), &output);
    assert!(success, "{output}");
}

/// With `-H`, `Match` blocks are evaluated for each jump host. Its own user
/// selects them, not the one of the destination.
#[tokio::test(flavor = "multi_thread")]
async fn warnings_about_a_jump_host_follow_its_own_values() {
    let blocks = [
        ("cliuser", "VisualHostKey"),
        ("hopuser", "ForwardX11"),
        ("spec", "GatewayPorts"),
    ];
    let more: String = blocks
        .iter()
        .map(|(user, option)| format!("Match originalhost bastion user {user}\n {option} yes\n"))
        .collect();
    for (jump, expected) in [("bastion", "ForwardX11"), ("spec@bastion", "GatewayPorts")] {
        let network = Network::start_with(None, "User tuser", &more).await;
        let args = ["-l", "cliuser", "-J", jump, "-H", "target", "true"];
        let (success, output) = network.run(&args).await;
        assert!(success, "{output}");
        for (_, option) in blocks {
            let warning = format!("option '{}'", option.to_lowercase());
            assert_eq!(
                output.contains(&warning),
                option == expected,
                "{jump} {option}: {output}"
            );
        }
    }
}

/// `Match` blocks for the user of the specification apply to every hop.
#[tokio::test(flavor = "multi_thread")]
async fn the_user_of_the_jump_specification_selects_the_settings_of_each_hop() {
    let more = "Match user spec\n UserKnownHostsFile ~/.ssh/for_spec\nMatch user hopuser,inneruser,cliuser\n UserKnownHostsFile ~/.ssh/for_others";
    let network = Network::start_with(None, "User tuser", more).await;
    let jump = "spec@bastion,spec@inner";
    let args = ["-J", jump, "-H", "target", "true"];
    let (success, output) = network.run(&args).await;
    assert!(success, "{output}");
    for hop in [&network.bastion, &network.inner] {
        assert_eq!(hop.users(), ["spec"], "{output}");
    }
    let mut expected = [&network.bastion, &network.inner].map(|hop| hop.stored_as("127.0.0.1"));
    expected.sort();
    assert_eq!(known_hosts(&network.work, ".ssh/for_spec"), expected);
    assert!(known_hosts(&network.work, ".ssh/for_others").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_printed_configuration_of_the_destination_has_the_command_line_values() {
    let network = Network::start("User tuser\n ProxyJump bastion").await;
    let args = ["-G", "-p", "1299", "-l", "cliuser", "-o", "HostName=x"];
    let (success, output) = network.run(&[&args[..], &["target"]].concat()).await;
    assert!(success, "{output}");
    for line in ["user cliuser", "hostname x", "port 1299"] {
        assert!(output.contains(&format!("{line}\\n")), "{line}: {output}");
    }
}
