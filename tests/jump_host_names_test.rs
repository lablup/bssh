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

//! End-to-end tests of hosts whose names only the jump host can look up: the real
//! program against in-process servers, one of which works as the jump host.

#![cfg(unix)]

use std::fs;
use std::process::Stdio;

#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use ssh_server::{BEHIND_HOP, Log, TestServer, new_key};
use terminal::Workspace;

const KNOWN_HOSTS: &str = ".ssh/known_hosts";

/// `bastion` is the only host that this machine can look up.
struct Network {
    work: Workspace,
    bastion: Log,
    inner: TestServer,
    inner_port: u16,
    second_port: u16,
}

impl Network {
    async fn start() -> Self {
        let bastion = TestServer::default();
        let inner = TestServer {
            files: Some(std::env::temp_dir()),
            ..TestServer::default()
        };
        let work = Workspace::new();
        work.write_key("id", &new_key());
        fs::create_dir(work.root.join(".ssh")).unwrap();
        let port = bastion.start().await;
        work.config(
            &[("bastion", port)],
            "    IdentityFile ~/id\n    IdentitiesOnly yes\nHost inet6* 127.0.0.1\n    AddressFamily inet6",
        );
        Self {
            inner_port: inner.start().await,
            second_port: TestServer::default().start().await,
            work,
            bastion: bastion.log,
            inner,
        }
    }

    fn name(&self) -> String {
        format!("inner{BEHIND_HOP}")
    }

    fn known_hosts(&self) -> String {
        fs::read_to_string(self.work.root.join(KNOWN_HOSTS)).unwrap_or_default()
    }

    /// Runs the program with the default host key checking.
    async fn run(&self, args: &[&str], input: &str) -> (bool, String) {
        let mut command = self.work.program(env!("CARGO_BIN_EXE_bssh"));
        command.arg("-F").arg(self.work.root.join("ssh_config"));
        command.args(args);
        let path = self.work.write_private("input", input);
        let input = Stdio::from(fs::File::open(path).unwrap());
        self.work.run_without_tty(command, input).await
    }

    fn logins(&self) -> usize {
        self.inner.users.lock().unwrap().len()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_mode_reaches_a_host_that_only_the_jump_host_knows() {
    let network = Network::start().await;
    let port = network.inner_port.to_string();
    let name = network.name();
    let inet6 = format!("inet6{BEHIND_HOP}");
    let on_list = format!("{name}:{port}");
    let two = format!("{on_list},second{BEHIND_HOP}:{}", network.second_port);
    fs::write(network.work.root.join("file"), "data").unwrap();
    let remote = tempfile::NamedTempFile::new().unwrap();
    let remote = format!("/{}", remote.path().file_name().unwrap().display());

    let single = ["-J", "bastion", "-p", &port, &name];
    let listed = ["-J", "bastion", "-H", &on_list];
    let several = ["-J", "bastion", "-H", &two];
    let ways: [(&[&str], &[&str], &str); 14] = [
        (&single, &["true"], ""),
        (&["-4"], &["-J", "bastion", "-p", &port, &name, "true"], ""),
        (&["-J", "bastion", "-p", &port, &inet6], &["true"], ""),
        (&["-tt"], &["-J", "bastion", "-p", &port, &name, "true"], ""),
        (&single, &[], "exit\n"),
        (
            &["-o", "ProxyJump=bastion", "-p", &port, &name],
            &["true"],
            "",
        ),
        (&listed, &["true"], ""),
        (&several, &["true"], ""),
        (&several, &["--stream", "true"], ""),
        (&several, &["--output-dir", "output", "true"], ""),
        (&listed, &["interactive"], "exit\n"),
        (&listed, &["upload", "file", &remote], ""),
        (&listed, &["download", &remote, "copy"], ""),
        (&several, &["ping"], ""),
    ];
    for (options, rest, input) in ways {
        let before = network.logins();
        let args = [options, rest].concat();
        let (is_success, output) = network.run(&args, input).await;
        assert!(is_success, "{args:?}: {output}");
        assert!(network.logins() > before, "{args:?}: {output}");
        assert!(!output.contains("0.0.0.0"), "{args:?}: {output}");
    }
    // The jump host got the name, and known_hosts has it.
    let request = format!("connect to {on_list}");
    assert!(network.bastion.lock().unwrap().contains(&request));
    let stored = network.known_hosts();
    assert_eq!(stored.matches(&format!("[{name}]:{port} ")).count(), 1);
    assert!(!stored.contains("0.0.0.0"), "{stored}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_jump_host_may_be_known_only_to_the_first() {
    let network = Network::start().await;
    let hops = format!("bastion,{}:{}", network.name(), network.inner_port);
    let port = network.second_port.to_string();
    let target = format!("target{BEHIND_HOP}");
    let args = ["-J", &hops, "-p", &port, &target, "true"];
    let (is_success, output) = network.run(&args, "").await;
    assert!(is_success, "{output}");
    let received = network.inner.log.lock().unwrap().clone();
    assert!(
        received.contains(&format!("connect to {target}:{port}")),
        "{received:?}"
    );
    assert_eq!(network.known_hosts().lines().count(), 3);
}

/// The key counts for the name, as nothing knows the address.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_key_of_a_host_behind_a_hop_is_refused() {
    let network = Network::start().await;
    let port = network.inner_port.to_string();
    let entry = format!("[{}]:{port}", network.name());
    let args = ["-J", "bastion", "-p", &port, &network.name(), "true"];
    let list = format!("{}:{port}", network.name());
    let on_list = ["-J", "bastion", "-H", &list, "true"];

    // A new key is refused with strict checking, and not stored.
    let strict = [&["-o", "StrictHostKeyChecking=yes"], &args[..]].concat();
    network.work.write_private(KNOWN_HOSTS, "");
    let (is_success, output) = network.run(&strict, "").await;
    assert!(!is_success && network.logins() == 0, "{output}");

    // The right one is stored under the name, and then accepted.
    let (is_success, output) = network.run(&args, "").await;
    assert!(is_success, "{output}");
    let stored = network.known_hosts();
    let line = stored.lines().find(|line| line.starts_with(&entry));
    let line = line.unwrap_or_else(|| panic!("{stored}"));
    let (is_success, output) = network.run(&strict, "").await;
    assert!(is_success && network.logins() == 2, "{output}");

    let wrong = new_key().public_key().to_openssh().unwrap();
    let changed = stored.replace(line, &format!("{entry} {wrong}"));
    network.work.write_private(KNOWN_HOSTS, &changed);
    for args in [&args[..], &on_list, &strict] {
        let (is_success, output) = network.run(args, "").await;
        assert!(!is_success, "{args:?}: {output}");
        assert!(
            output.contains("REMOTE HOST IDENTIFICATION HAS CHANGED"),
            "{output}"
        );
        assert!(output.contains(&network.name()), "{output}");
    }
    assert_eq!(network.logins(), 2);
    assert_eq!(network.known_hosts(), changed);
}

/// The address that this machine finds for the name may be that of another host.
#[tokio::test(flavor = "multi_thread")]
async fn the_address_of_a_host_behind_a_hop_is_not_looked_up() {
    let network = Network::start().await;
    let port = network.inner_port.to_string();
    let wrong = new_key().public_key().to_openssh().unwrap();
    let other = format!("[127.0.0.1]:{port} {wrong}\n[::1]:{port} {wrong}\n");
    network.work.write_private(KNOWN_HOSTS, &other);
    let options = [
        "-o",
        "CheckHostIP=yes",
        "-o",
        "AddressFamily=any",
        "-J",
        "bastion",
        "-p",
        &port,
    ];
    let (is_success, output) = network
        .run(&[&options[..], &["localhost", "true"]].concat(), "")
        .await;
    assert!(is_success, "{output}");
    let stored = network.known_hosts();
    let added = stored
        .strip_prefix(&other)
        .unwrap_or_else(|| panic!("{stored}"));
    assert!(added.contains(&format!("[localhost]:{port} ")), "{stored}");
    assert!(!added.contains("[::1]"), "{stored}");

    // An address that is given as such is the name.
    let (is_success, output) = network
        .run(&[&options[..], &["127.0.0.1", "true"]].concat(), "")
        .await;
    assert!(!is_success && output.contains("HAS CHANGED"), "{output}");
}

/// The jump host cannot be told the family, so only a given address is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_forced_family_excludes_a_given_address_of_the_other_one() {
    let network = Network::start().await;
    let port = network.inner_port.to_string();
    let args = ["-J", "bastion", "-p", &port, "127.0.0.1", "true"];
    let (is_success, output) = network.run(&args, "").await;
    assert!(!is_success && network.logins() == 0, "{output}");
    assert!(
        output.contains("no IPv6 address found for 127.0.0.1"),
        "{output}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_that_the_jump_host_does_not_know_is_an_error() {
    let network = Network::start().await;
    let args = ["-J", "bastion", "nobody.invalid", "true"];
    let (_, output) = network.run(&args, "").await;
    assert!(
        output.contains("ExitStatus(unix_wait_status(65280))"),
        "{output}"
    );
    assert!(output.contains("nobody.invalid"), "{output}");
}
