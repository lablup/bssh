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

//! End-to-end tests of `%j` and `%C`. As in OpenSSH, `%j` is the name of the
//! last jump host without its user and port, and `%C` contains this name.

#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Stdio;

#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/terminal.rs"]
mod terminal;

use login_server::{Mode, RunningServer, new_key, start_recording_server};
use terminal::Workspace;

struct Network {
    work: Workspace,
    /// `outer`, `inner` and `target`
    servers: Vec<RunningServer>,
}

impl Network {
    /// `content` before the settings of the hosts. `ROOT` is the directory.
    async fn new(content: &str) -> Self {
        let work = Workspace::new();
        work.write_key("identity", &new_key());
        let mut servers = Vec::new();
        let mut config = format!("{content}\n");
        for name in ["outer", "inner", "target"] {
            let server = start_recording_server(Mode::AcceptKey, new_key(), None).await;
            config.push_str(&format!("Host {name}\n Port {}\n", server.port));
            servers.push(server);
        }
        config.push_str(
            "Host *\n HostName 127.0.0.1\n User tester\n AddressFamily inet\n IdentityFile ROOT/identity\n UserKnownHostsFile ROOT/known-%j\n GlobalKnownHostsFile none\n",
        );
        let config = config.replace("ROOT", work.root.to_str().unwrap());
        work.write_private("ssh_config", &config);
        Self { work, servers }
    }

    async fn run(&self, args: &[&str]) -> (bool, String) {
        let mut command = self.work.program(env!("CARGO_BIN_EXE_bssh"));
        command
            .arg("-F")
            .arg(self.work.root.join("ssh_config"))
            .args(args);
        self.work.run_without_tty(command, Stdio::null()).await
    }

    /// The value of a keyword that `bssh -G` prints.
    async fn dumped(&self, keyword: &str, args: &[&str]) -> String {
        let (success, output) = self.run(&[&["-G"][..], args].concat()).await;
        assert!(success, "{output}");
        let mut lines = output.split("\\n");
        let value = lines.find_map(|line| line.strip_prefix(keyword)?.strip_prefix(' '));
        value.unwrap_or_else(|| panic!("{output}")).to_string()
    }
}

/// The values of `%n`, `%j` and `%C` that `KnownHostsCommand` and `LocalCommand`
/// get, and the names of the files of `UserKnownHostsFile`.
#[tokio::test(flavor = "multi_thread")]
async fn each_host_has_the_name_of_the_jump_host_before_it() {
    for (extra, jump) in [
        ("", "u1@outer:OUTER,u2@inner:INNER"),
        ("", "outer,ssh://u2@inner:INNER"),
        ("Host inner\n ProxyJump u1@outer:OUTER", "u2@inner"),
    ] {
        let network = Network::new("Host *\n KnownHostsCommand ROOT/look %n j=%j %C\n PermitLocalCommand yes\n LocalCommand echo '%n j=%j %C' >> ROOT/log\n SetEnv JUMP=%j\n")
        .await;
        let root = network.work.root.display();
        let look = format!("#!/bin/sh\necho \"$@\" >> {root}/log\n");
        let look = network.work.write_private("look", &look);
        fs::set_permissions(look, fs::Permissions::from_mode(0o700)).unwrap();
        let ports = |text: &str| {
            text.replace("OUTER", &network.servers[0].port.to_string())
                .replace("INNER", &network.servers[1].port.to_string())
        };
        let path = network.work.root.join("ssh_config");
        let config = fs::read_to_string(&path).unwrap();
        fs::write(&path, format!("{}\n{config}", ports(extra))).unwrap();
        let jump = ports(jump);

        let args = ["-J", &jump, "target", "true"];
        let (success, output) = network.run(&args).await;
        assert!(success, "{extra} {jump}: {output}");

        let log = fs::read_to_string(network.work.root.join("log")).unwrap();
        let mut hashes = BTreeMap::<_, BTreeSet<_>>::new();
        for line in log.lines() {
            let (names, hash) = line.rsplit_once(' ').unwrap();
            hashes.entry(names).or_default().insert(hash);
        }
        let names: Vec<_> = hashes.keys().copied().collect();
        assert_eq!(
            names,
            ["inner j=outer", "outer j=", "target j=inner"],
            "{jump}"
        );
        let hash = network
            .dumped("controlpath", &["-J", &jump, "-S", "/x/%C", "target"])
            .await;
        let expected = BTreeSet::from([hash.trim_start_matches("/x/")]);
        assert_eq!(hashes["target j=inner"], expected, "{jump}");

        for name in ["known-", "known-outer", "known-inner"] {
            assert!(
                network.work.root.join(name).is_file(),
                "{jump} {name}: {output}"
            );
        }
        let environment = network.servers[2].environment.lock().unwrap().clone();
        assert_eq!(environment, ["JUMP=inner"], "{jump}");
    }
}

/// `-O check` names the socket that it looks for, and `-G` prints it, too.
#[tokio::test(flavor = "multi_thread")]
async fn the_control_socket_has_the_name_of_the_last_jump_host() {
    let network = Network::new("").await;
    let template = format!("{}/s-%j-%C", network.work.root.display());
    let mut sockets = BTreeMap::new();
    for (jump, name) in [
        ("none", ""),
        ("inner", "inner"),
        ("user@inner:1", "inner"),
        ("ssh://user@inner:1", "inner"),
        ("outer,inner", "inner"),
        ("inner,outer", "outer"),
        ("inner,[::1]:22", "::1"),
    ] {
        let args = ["-J", jump, "-S", &template, "target"];
        let dumped = network.dumped("controlpath", &args).await;
        let (success, output) = network.run(&[&args[..], &["-O", "check"]].concat()).await;
        assert!(!success, "{jump}: {output}");
        assert!(output.contains(&dumped), "{jump}: {dumped}: {output}");
        let socket = dumped.rsplit('/').next().unwrap();
        assert!(
            socket.starts_with(&format!("s-{name}-")),
            "{jump}: {socket}"
        );
        sockets
            .entry(name)
            .or_insert_with(BTreeSet::new)
            .insert(dumped);
    }
    // One name for each last jump host, and a different one without any.
    assert_eq!(sockets.len(), 4);
    for (name, paths) in &sockets {
        assert_eq!(paths.len(), 1, "{name}");
    }

    let (success, output) = network
        .run(&["-J", "inner:port", "-S", &template, "-O", "check", "target"])
        .await;
    assert!(!success && output.contains("inner:port"), "{output}");
}
