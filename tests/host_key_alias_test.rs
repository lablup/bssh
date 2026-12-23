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

//! End-to-end tests of `-o HostKeyAlias` with jump hosts: the real program
//! against in-process servers, each with its own host key.
//!
//! Host keys are always checked, against files in the temporary `HOME`.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/terminal.rs"]
mod terminal;

use login_server::{Mode, events, new_key, start_server_with_key};
use terminal::Workspace;

const ALIAS: [&str; 2] = ["-o", "HostKeyAlias=destination"];
/// The other spelling of the same option.
const ALIAS_WITH_SPACE: [&str; 2] = ["-o", "HostKeyAlias destination"];

struct Host {
    name: &'static str,
    port: u16,
    /// Algorithm and key, as in known_hosts.
    key: String,
    log: Arc<Mutex<Vec<String>>>,
}

impl Host {
    async fn start(name: &'static str) -> Self {
        let key = new_key();
        let (port, log) = start_server_with_key(Mode::AcceptKey, key.clone()).await;
        let public = key.public_key().to_openssh().unwrap();
        let fields: Vec<_> = public.split_whitespace().take(2).collect();
        Self {
            name,
            port,
            key: fields.join(" "),
            log,
        }
    }

    /// The name in known_hosts without an alias.
    fn real_name(&self) -> String {
        format!("[127.0.0.1]:{}", self.port)
    }

    /// The line that stores the key of this host under `name`.
    fn stored_as(&self, name: &str) -> String {
        format!("{name} {}", self.key)
    }
}

/// `own` has lines for the block of one host, `common` has lines for all hosts.
fn configure(work: &Workspace, hosts: &[&Host], own: &[(&str, &str)], common: &str) {
    let mut config = String::new();
    for host in hosts {
        config += &format!(
            "Host {}\n    HostName 127.0.0.1\n    Port {}\n",
            host.name, host.port
        );
        for (_, line) in own.iter().filter(|(name, _)| *name == host.name) {
            config += &format!("    {line}\n");
        }
    }
    let identity = work.write_key("identity", &new_key());
    config += &format!(
        "Host *\n    User tester\n    IdentityFile {}\n    {common}\n    UserKnownHostsFile {}\n    GlobalKnownHostsFile none\n",
        identity.display(),
        work.root.join("known_hosts").display()
    );
    work.write_private("ssh_config", &config);
}

/// Run a client that checks host keys as `strict` says.
async fn run(work: &Workspace, strict: &str, args: &[&str]) -> (bool, String) {
    let mut command = work.program(env!("CARGO_BIN_EXE_bssh"));
    command
        .arg("-F")
        .arg(work.root.join("ssh_config"))
        .arg(format!("--strict-host-key-checking={strict}"))
        .args(args);
    work.run_without_tty(command, Stdio::null()).await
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

fn sorted<const N: usize>(mut lines: [String; N]) -> [String; N] {
    lines.sort();
    lines
}

/// The jump host used to be recorded as `destination`, and the destination was
/// then refused as a host with a changed key.
#[tokio::test(flavor = "multi_thread")]
async fn a_first_connection_records_each_host_under_its_own_name() {
    for alias in [ALIAS, ALIAS_WITH_SPACE] {
        let work = Workspace::new();
        let (bastion, target) = (Host::start("bastion").await, Host::start("target").await);
        configure(&work, &[&bastion, &target], &[], "");
        let args = [&["-J", "bastion"][..], &alias, &["target", "true"]].concat();
        let (success, output) = run(&work, "accept-new", &args).await;
        let stored = known_hosts(&work, "known_hosts");
        let expected = sorted([
            bastion.stored_as(&bastion.real_name()),
            target.stored_as("destination"),
        ]);
        assert_eq!(stored, expected, "{alias:?}: {output}");
        assert!(success, "{output}");
        assert_eq!(events(&bastion.log), ["key", "jump"]);
        assert_eq!(events(&target.log), ["key", "exec"]);
    }
}

/// The keys come from direct connections, so nothing about jump hosts is needed
/// to say which entries are right.
#[tokio::test(flavor = "multi_thread")]
async fn keys_of_direct_connections_are_found_through_a_jump_host() {
    for alias in [ALIAS, ALIAS_WITH_SPACE] {
        let work = Workspace::new();
        let (bastion, target) = (Host::start("bastion").await, Host::start("target").await);
        configure(&work, &[&bastion, &target], &[], "");
        let (success, output) = run(&work, "accept-new", &["bastion", "true"]).await;
        assert!(success, "{output}");
        let to_target = [&alias[..], &["target", "true"]].concat();
        let (success, output) = run(&work, "accept-new", &to_target).await;
        assert!(success, "{output}");
        let stored = known_hosts(&work, "known_hosts");
        let expected = sorted([
            bastion.stored_as(&bastion.real_name()),
            target.stored_as("destination"),
        ]);
        assert_eq!(stored, expected);

        let args = [&["-J", "bastion"], &to_target[..]].concat();
        let (success, output) = run(&work, "yes", &args).await;
        assert!(success, "{alias:?}: {output}");
        assert_eq!(known_hosts(&work, "known_hosts"), stored);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_mode_and_chain_uses_the_alias_for_the_destination_only() {
    for hops in [&["bastion"][..], &["bastion", "inner"]] {
        for from_config in [false, true] {
            for (mode, last) in [
                ("exec", "exec"),
                ("interactive", "shell"),
                ("upload", "sftp"),
                ("download", "sftp"),
            ] {
                let work = Workspace::new();
                let (bastion, inner) = (Host::start("bastion").await, Host::start("inner").await);
                let target = Host::start("target").await;
                let chain = hops.join(",");
                let jump = format!("ProxyJump {chain}");
                let own = [("target", jump.as_str())];
                let own = if from_config { &own[..] } else { &[] };
                configure(&work, &[&bastion, &inner, &target], own, "");
                let local = work.write_private("payload", "data");
                let (local, root) = (local.to_str().unwrap(), work.root.to_str().unwrap());

                let mut args = ALIAS.to_vec();
                if !from_config {
                    args.extend(["-J", &chain]);
                }
                args.extend(match mode {
                    "exec" => vec!["target", "true"],
                    "interactive" => vec!["target"],
                    "upload" => vec!["-H", "target", "upload", local, "/tmp/unused"],
                    _ => vec!["-H", "target", "download", "/tmp/unused", root],
                });
                // The servers refuse transfers after the login.
                let (_, output) = run(&work, "accept-new", &args).await;
                let mut expected = vec![
                    bastion.stored_as(&bastion.real_name()),
                    target.stored_as("destination"),
                ];
                if hops.len() == 2 {
                    expected.push(inner.stored_as(&inner.real_name()));
                }
                expected.sort();
                let stored = known_hosts(&work, "known_hosts");
                assert_eq!(stored, expected, "{mode} through {chain}: {output}");
                assert_eq!(events(&target.log), ["key", last], "{output}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_keeps_the_alias_of_its_own_block() {
    let own = [
        ("bastion", "HostKeyAlias first"),
        ("inner", "HostKeyAlias second"),
    ];
    for alias in [ALIAS, ALIAS_WITH_SPACE] {
        let work = Workspace::new();
        let (bastion, inner) = (Host::start("bastion").await, Host::start("inner").await);
        let target = Host::start("target").await;
        configure(&work, &[&bastion, &inner, &target], &own, "");
        let args = [&["-J", "bastion,inner"][..], &alias, &["target", "true"]].concat();
        let (success, output) = run(&work, "accept-new", &args).await;
        let expected = sorted([
            bastion.stored_as("first"),
            inner.stored_as("second"),
            target.stored_as("destination"),
        ]);
        assert_eq!(known_hosts(&work, "known_hosts"), expected, "{output}");
        assert!(success, "{output}");
        let (success, output) = run(&work, "yes", &args).await;
        assert!(success, "{output}");

        // A right key under any other name does not help.
        for wrong in ["first", "second"] {
            let (entry, other) = if wrong == "first" {
                (&bastion, &inner)
            } else {
                (&inner, &bastion)
            };
            let stored = expected.join("\n").replace(
                &entry.stored_as(wrong),
                &[
                    entry.stored_as("destination"),
                    entry.stored_as(&entry.real_name()),
                    other.stored_as(wrong),
                ]
                .join("\n"),
            );
            work.write_private("known_hosts", &format!("{stored}\n"));
            let before = events(&target.log);
            let (success, output) = run(&work, "accept-new", &args).await;
            assert!(!success, "{wrong}: {output}");
            assert_eq!(events(&target.log), before, "{wrong}: {output}");
        }
    }
}

/// Names of files and arguments follow the same value. A jump host without an
/// alias has the ones it has without `-o HostKeyAlias`.
#[tokio::test(flavor = "multi_thread")]
async fn percent_tokens_of_a_jump_host_do_not_name_the_destination() {
    for (own, name) in [(None, "bastion"), (Some("HostKeyAlias first"), "first")] {
        for alias in [&ALIAS[..], &ALIAS_WITH_SPACE, &[]] {
            let work = Workspace::new();
            let (bastion, target) = (Host::start("bastion").await, Host::start("target").await);
            let own: Vec<_> = own.into_iter().map(|line| ("bastion", line)).collect();
            let root = work.root.display();
            let common = format!(
                "UserKnownHostsFile {root}/known_%k\n    RevokedHostKeys {root}/revoked_%k"
            );
            configure(&work, &[&bastion, &target], &own, &common);
            let shown_target = if alias.is_empty() {
                "target"
            } else {
                "destination"
            };
            // A file that is missing refuses every key.
            work.write_private(&format!("revoked_{name}"), "");
            work.write_private(&format!("revoked_{shown_target}"), &bastion.key);
            let args = [&["-J", "bastion"][..], alias, &["target", "true"]].concat();
            let (success, output) = run(&work, "accept-new", &args).await;
            assert!(success, "{name} {alias:?}: {output}");
            let mut files: Vec<_> = fs::read_dir(&work.root)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|file| file.starts_with("known_") && !file.ends_with(".lock"))
                .collect();
            files.sort();
            let expected = sorted([format!("known_{name}"), format!("known_{shown_target}")]);
            assert_eq!(files, expected, "{output}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn known_hosts_command_of_a_jump_host_does_not_name_the_destination() {
    for own in [None, Some("HostKeyAlias first")] {
        let work = Workspace::new();
        let (bastion, target) = (Host::start("bastion").await, Host::start("target").await);
        let bastion_name = own.map_or_else(|| bastion.real_name(), |_| "first".to_owned());
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> '{}/calls'\ncat <<'END'\n{}\n{}\n{}\nEND\n",
            work.root.display(),
            bastion.stored_as(&bastion_name),
            target.stored_as(&target.real_name()),
            target.stored_as("destination"),
        );
        let program = work.write_private("lookup", &script);
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        let common = format!(
            "UserKnownHostsFile none\n    KnownHostsCommand {} %H %k",
            program.display()
        );
        let own: Vec<_> = own.into_iter().map(|line| ("bastion", line)).collect();
        configure(&work, &[&bastion, &target], &own, &common);

        let mut without_option = None;
        for alias in [&[][..], &ALIAS, &ALIAS_WITH_SPACE] {
            let _ = fs::remove_file(work.root.join("calls"));
            let args = [&["-J", "bastion"][..], alias, &["target", "true"]].concat();
            let (success, output) = run(&work, "yes", &args).await;
            assert!(success, "{own:?} {alias:?}: {output}");
            let calls = fs::read_to_string(work.root.join("calls")).unwrap();
            let (of_bastion, of_target): (Vec<_>, Vec<_>) = calls
                .lines()
                .map(str::to_owned)
                .partition(|call| call.starts_with(&format!("{bastion_name} ")));
            assert!(!of_bastion.is_empty(), "{calls}");
            if !own.is_empty() {
                assert!(of_bastion.iter().all(|call| call == "first first"));
            }
            if !alias.is_empty() {
                assert!(!of_target.is_empty(), "{calls}");
                assert!(
                    of_target
                        .iter()
                        .all(|call| call == "destination destination")
                );
            }
            assert_eq!(
                without_option.get_or_insert(of_bastion.clone()),
                &of_bastion
            );
        }
    }
}

/// An alias switches `CheckHostIP` off, so the one of the destination must not do
/// that for a jump host.
#[tokio::test(flavor = "multi_thread")]
async fn the_address_of_a_jump_host_without_an_alias_is_checked() {
    let work = Workspace::new();
    let (bastion, target) = (Host::start("bastion").await, Host::start("target").await);
    let common = "CheckHostIP yes\n    AddressFamily inet";
    configure(&work, &[&bastion, &target], &[], common);
    let path = work.root.join("ssh_config");
    let config = fs::read_to_string(&path).unwrap();
    fs::write(
        &path,
        config.replace("HostName 127.0.0.1", "HostName localhost"),
    )
    .unwrap();
    let (success, output) = run(&work, "accept-new", &["bastion", "true"]).await;
    assert!(success, "{output}");
    let direct = known_hosts(&work, "known_hosts");
    let address = bastion.real_name();
    assert!(direct.concat().contains(&address), "{direct:?}");
    fs::remove_file(work.root.join("known_hosts")).unwrap();

    let args = [&["-J", "bastion"][..], &ALIAS, &["target", "true"]].concat();
    let (success, output) = run(&work, "accept-new", &args).await;
    let mut expected = direct;
    expected.push(target.stored_as("destination"));
    expected.sort();
    assert_eq!(known_hosts(&work, "known_hosts"), expected, "{output}");
    assert!(success, "{output}");
}

/// The alias is the one that `-G` prints, however the option is written.
#[tokio::test(flavor = "multi_thread")]
async fn every_spelling_of_the_option_gives_the_destination_the_same_alias() {
    for options in [
        &["HostKeyAlias=destination"][..],
        &["HostKeyAlias destination"],
        &["hostkeyalias = destination"],
        &["HostKeyAlias=\"destination\""],
        // The first value wins.
        &["HostKeyAlias destination", "HostKeyAlias=other"],
    ] {
        let work = Workspace::new();
        let target = Host::start("target").await;
        configure(&work, &[&target], &[("target", "HostKeyAlias own")], "");
        let mut args: Vec<_> = options.iter().flat_map(|option| ["-o", option]).collect();
        args.push("target");
        let mut show = work.program(env!("CARGO_BIN_EXE_bssh"));
        show.arg("-G")
            .arg("-F")
            .arg(work.root.join("ssh_config"))
            .args(&args);
        let (success, output) = work.run_without_tty(show, Stdio::null()).await;
        assert!(success, "{output}");
        assert!(
            output.contains("hostkeyalias destination\\n"),
            "{options:?}: {output}"
        );
        args.push("true");
        let (success, output) = run(&work, "accept-new", &args).await;
        assert!(success, "{output}");
        let expected = [target.stored_as("destination")];
        let stored = known_hosts(&work, "known_hosts");
        assert_eq!(stored, expected, "{options:?}: {output}");
    }
}
