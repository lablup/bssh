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

//! End-to-end tests of `RequiredRSASize`: the real program against in-process
//! servers and a real `sshd`.
//!
//! The configuration is always the default one, `~/.ssh/config` of a temporary
//! `HOME`. The server accepts every key, so a key that it did not see was not
//! offered.

#![cfg(unix)]

use std::fs;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::OnceLock;

#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/openssh.rs"]
mod openssh;
#[path = "common/system_config.rs"]
#[cfg(debug_assertions)]
mod system_config;
#[path = "common/terminal.rs"]
mod terminal;

use futures::future::join_all;
use login_server::{
    Mode, RunningServer, events, new_key, start_recording_server, start_server_with_keys,
};
use openssh::{Agent, Sshd, encrypt, rsa_key};
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::{Certificate, PrivateKey, PublicKey};
use terminal::{CLIENT_TIMEOUT, Reply, Workspace};

/// What every refusal of a key with `bits` says.
fn reason(bits: u32, limit: u32) -> String {
    format!("Invalid key length (RSA, {bits} bits, RequiredRSASize is {limit})")
}

/// The same few keys for all tests. The first index of a size is for hosts.
fn key(bits: u32) -> &'static PrivateKey {
    static KEYS: [OnceLock<PrivateKey>; 4] = [const { OnceLock::new() }; 4];
    let index = [1024, 2047, 2048, 3072]
        .iter()
        .position(|size| *size == bits)
        .unwrap();
    KEYS[index].get_or_init(|| rsa_key(bits))
}

/// Algorithm and key, as in known_hosts.
fn public(key: &PublicKey) -> String {
    let public = key.to_openssh().unwrap();
    let fields: Vec<_> = public.split_whitespace().take(2).collect();
    fields.join(" ")
}

async fn host(key: &PrivateKey) -> RunningServer {
    start_recording_server(Mode::AcceptKey, key.clone(), None).await
}

fn was_used(host: &RunningServer) -> bool {
    !events(&host.log).is_empty()
}

struct Site {
    work: Workspace,
}

struct Run {
    code: Option<i32>,
    /// Both outputs.
    output: String,
}

impl Run {
    #[track_caller]
    fn assert_once(&self, text: &str) {
        let count = self.output.matches(text).count();
        assert_eq!(count, 1, "{text:?} in {}", self.output);
    }

    #[track_caller]
    fn assert_absent(&self, text: &str) {
        assert!(!self.output.contains(text), "{text:?} in {}", self.output);
    }
}

impl Site {
    /// Each host has a name, a port and its own lines. `common` applies to all.
    fn new(hosts: &[(&str, u16, &str)], common: &str) -> Self {
        let site = Self {
            work: Workspace::new(),
        };
        fs::create_dir(site.path(".ssh")).unwrap();
        site.work.write_key("identity", &new_key());
        site.work.write_private("payload", "data");
        site.configure(hosts, common);
        site
    }

    fn configure(&self, hosts: &[(&str, u16, &str)], common: &str) {
        let mut config = String::new();
        for (name, port, own) in hosts {
            config += &format!("Host {name}\n HostName 127.0.0.1\n Port {port}\n {own}\n");
        }
        let root = self.work.root.display().to_string();
        let common = common.replace("ROOT", &root);
        config += &format!("Host *\n User tester\n {common}\n IdentityFile {root}/identity\n");
        self.work.write_private(".ssh/config", &config);
    }

    fn path(&self, name: &str) -> PathBuf {
        self.work.root.join(name)
    }

    fn command(&self, args: &[&str]) -> std::process::Command {
        let mut command = self.work.program(env!("CARGO_BIN_EXE_bssh"));
        // The file of this machine must not change the result.
        command.env("BSSH_TEST_SYSTEM_SSH_CONFIG", self.path("system_config"));
        if let Some(agent) = &self.work.agent {
            command.env("SSH_AUTH_SOCK", agent);
        }
        command.args(args);
        command
    }

    async fn run(&self, args: &[&str]) -> Run {
        let mut command = tokio::process::Command::from(self.command(args));
        command.stdin(Stdio::null()).kill_on_drop(true);
        let output = tokio::time::timeout(CLIENT_TIMEOUT, command.output())
            .await
            .expect("the program did not finish")
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        Run {
            code: output.status.code(),
            output: String::from_utf8(text).unwrap(),
        }
    }

    fn known_hosts(&self) -> String {
        fs::read_to_string(self.path(".ssh/known_hosts")).unwrap_or_default()
    }

    fn write_known_hosts(&self, content: &str) {
        self.work.write_private(".ssh/known_hosts", content);
    }

    /// An `IdentityFile` line for `key`.
    fn identity(&self, name: &str, key: &PrivateKey) -> String {
        format!("IdentityFile {}", self.work.write_key(name, key).display())
    }
}

fn line(port: u16, key: &PrivateKey) -> String {
    format!("[127.0.0.1]:{port} {}\n", public(key.public_key()))
}

fn certificate(
    subject: &PrivateKey,
    authority: &PrivateKey,
    kind: CertType,
    principal: &str,
) -> Certificate {
    let mut builder =
        Builder::new_with_random_nonce(&mut rand::rng(), subject.public_key(), 0, u64::MAX)
            .unwrap();
    builder.cert_type(kind).unwrap();
    builder.valid_principal(principal).unwrap();
    builder.sign(authority).unwrap()
}

// ------------------------------------------------------------------ host keys

/// The crypto policy of these systems sets 2048.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn the_policy_of_a_system_applies_to_host_keys() {
    let systems = [
        ("fedora-45", true),
        ("opensuse-leap-16.0", true),
        ("opensuse-tumbleweed", true),
        ("rhel-10", true),
        ("rhel-9", true),
        ("rhel-8", false),
        ("debian-13", false),
    ];
    join_all(systems.map(|(system, has_policy)| async move {
        let (small, large) = (host(key(1024)).await, host(key(2048)).await);
        let hosts = [("one", small.port, ""), ("two", large.port, "")];
        let site = Site::new(&hosts, "HashKnownHosts no");
        let main_file = system_config::install_system(&site.work, system);
        std::os::unix::fs::symlink(main_file, site.path("system_config")).unwrap();
        for args in [&["one", "true"][..], &["-H", "one,two", "true"]] {
            let run = site.run(args).await;
            let context = format!("{system}, {args:?}: {}", run.output);
            assert_eq!(was_used(&small), !has_policy, "{context}");
            assert_eq!(run.code == Some(0), !has_policy, "{context}");
            let stored = site.known_hosts();
            assert_eq!(
                stored.contains(&line(small.port, key(1024))),
                !has_policy,
                "{context}"
            );
            if has_policy {
                run.assert_once(&reason(1024, 2048));
            }
            assert!(!run.output.contains("requiredrsasize"), "{context}");
        }
        assert!(was_used(&large), "{system}");
        assert!(site.known_hosts().contains(&line(large.port, key(2048))));

        let run = site.run(&["-G", "one"]).await;
        let expected = if has_policy { 2048 } else { 1024 };
        run.assert_once(&format!("requiredrsasize {expected}\n"));

        // The file of the user is read first.
        let own = "RequiredRSASize 1024";
        site.configure(&[("one", small.port, own)], "HashKnownHosts no");
        let run = site.run(&["one", "true"]).await;
        assert_eq!(run.code, Some(0), "{system}: {}", run.output);
        assert!(was_used(&small), "{system}");
    }))
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn every_mode_refuses_a_small_host_key_of_one_host() {
    let modes: [&[&str]; 9] = [
        &["-H", "one,two", "true"],
        &["-H", "one,two", "--stream", "true"],
        &["-H", "one,two", "--output-dir", "output", "true"],
        &["-H", "one,two", "interactive"],
        &["-H", "one,two", "upload", "payload", "/tmp/unused"],
        &["-H", "one,two", "download", "/tmp/unused", "."],
        &["-H", "one,two", "ping"],
        &["--pdsh-compat", "-w", "one,two", "true"],
        &["-L", "0:localhost:1", "one", "true"],
    ];
    join_all(modes.map(|args| async move {
        let (one, two) = (host(key(2047)).await, host(key(2047)).await);
        let hosts = [
            ("one", one.port, "RequiredRSASize 2048"),
            ("two", two.port, "RequiredRSASize 2047"),
        ];
        let site = Site::new(&hosts, "RequiredRSASize 4096");
        let run = site.run(args).await;
        let context = format!("{args:?}: {}", run.output);
        assert!(!was_used(&one), "{context}");
        assert_eq!(was_used(&two), args.contains(&"one,two"), "{context}");
        // Interactive mode goes on with the hosts it has reached.
        if !args.contains(&"interactive") {
            assert_ne!(run.code, Some(0), "{context}");
        }
        assert!(run.output.contains(&reason(2047, 2048)), "{context}");
        assert!(
            run.output.contains(&format!("[127.0.0.1]:{}", one.port)),
            "{context}"
        );
        assert!(!site.known_hosts().contains(&line(one.port, key(2047))));
    }))
    .await;
}

/// The size counts before everything else that knows or trusts the key.
#[tokio::test(flavor = "multi_thread")]
async fn no_setting_and_no_file_makes_a_small_host_key_good() {
    for (own, is_known) in [
        ("StrictHostKeyChecking no", false),
        ("StrictHostKeyChecking no", true),
        ("StrictHostKeyChecking yes", true),
        ("", true),
        ("KnownHostsCommand ROOT/look %I", false),
    ] {
        let server = host(key(1024)).await;
        let limit = format!("RequiredRSASize 2048\n {own}");
        let site = Site::new(&[("one", server.port, "")], &limit);
        // Knows the key, and notes for what it is called.
        let script = format!(
            "#!/bin/sh\necho $1 >> {root}/calls\ncat {root}/answer\n",
            root = site.work.root.display()
        );
        site.work.write_private("look", &script);
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        fs::set_permissions(site.path("look"), mode).unwrap();
        let known = line(server.port, key(1024));
        site.work.write_private("answer", &known);
        if is_known {
            site.write_known_hosts(&known);
        }
        let before = site.known_hosts();
        for args in [&["one", "true"][..], &["-H", "one", "true"]] {
            let run = site.run(args).await;
            let context = format!("{own}, {args:?}: {}", run.output);
            assert!(!was_used(&server), "{context}");
            run.assert_once(&reason(1024, 2048));
            for text in ["ssh-keygen", "accept-new", "password"] {
                run.assert_absent(text);
            }
            if args[0] == "one" {
                assert_eq!(run.code, Some(255), "{context}");
            }
            assert_eq!(site.known_hosts(), before, "{context}");
        }
        if own.contains("look") {
            let calls = fs::read_to_string(site.path("calls")).unwrap();
            assert!(calls.lines().all(|call| call == "ORDER"), "{calls}");
        }
    }
}

/// As in OpenSSH, bssh asks for the types of the known keys first, in its own
/// order. So an old line with a small key is in the way only if it is the only one.
#[tokio::test(flavor = "multi_thread")]
async fn a_known_good_key_is_reached_next_to_a_small_one() {
    let good = new_key();
    for (known, is_reached) in [
        (vec![key(1024), &good], true),
        (vec![&good, key(1024)], true),
        (vec![], true),
        (vec![key(1024)], false),
    ] {
        let keys = vec![key(1024).clone(), good.clone()];
        let (port, log) = start_server_with_keys(Mode::AcceptKey, keys, None).await;
        let site = Site::new(&[("one", port, "RequiredRSASize 2048")], "");
        let known: String = known.into_iter().map(|key| line(port, key)).collect();
        site.write_known_hosts(&known);
        let run = site.run(&["one", "true"]).await;
        let context = format!("{known:?}: {}", run.output);
        assert_eq!(!events(&log).is_empty(), is_reached, "{context}");
        assert_eq!(run.code == Some(0), is_reached, "{context}");
        if !is_reached {
            run.assert_once(&reason(1024, 2048));
        }
        if !known.is_empty() {
            assert_eq!(site.known_hosts(), known, "{context}");
        }
    }
}

/// The limit is for the key that a certificate certifies, as in OpenSSH. The key
/// of the authority only needs 1024 bits.
#[tokio::test(flavor = "multi_thread")]
async fn a_host_certificate_does_not_hide_a_small_key() {
    let (small_ca, large_ca) = (key(1024), key(3072));
    for (subject, authority, is_good) in [
        (key(1024), large_ca, false),
        (key(2047), small_ca, false),
        (key(2048), small_ca, true),
    ] {
        let signed = certificate(subject, authority, CertType::Host, "127.0.0.1");
        let server = start_recording_server(Mode::AcceptKey, subject.clone(), Some(signed)).await;
        let site = Site::new(&[("one", server.port, "RequiredRSASize 2048")], "");
        let known = format!(
            "@cert-authority [127.0.0.1]:{} {}\n",
            server.port,
            public(authority.public_key())
        );
        site.write_known_hosts(&known);
        let run = site.run(&["one", "true"]).await;
        assert_eq!(was_used(&server), is_good, "{}", run.output);
        assert_eq!(run.code == Some(0), is_good, "{}", run.output);
        if !is_good {
            run.assert_once("RequiredRSASize is 2048");
        }
        // Accepted as a certificate, or not at all.
        assert_eq!(site.known_hosts(), known, "{}", run.output);
    }
}

/// A key below 1024 bits is refused without a setting, and a lower one has no
/// effect. No program creates such a key, so this only shows the default.
#[tokio::test(flavor = "multi_thread")]
async fn the_smallest_key_needs_no_setting() {
    for own in ["", "RequiredRSASize 512", "RequiredRSASize 0"] {
        let server = host(key(1024)).await;
        let site = Site::new(&[("one", server.port, own)], "");
        let run = site.run(&["one", "true"]).await;
        assert_eq!(run.code, Some(0), "{own}: {}", run.output);
        run.assert_absent("RSASize");
    }
}

// ----------------------------------------------------------------- jump hosts

#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_has_its_own_limit_unless_the_command_line_is_stricter() {
    let (low, high) = ("RequiredRSASize 1024", "RequiredRSASize 2048");
    let cases = [
        // Lines for the jump host and for the target, options, and which of the
        // two is refused.
        (low, high, "", Some("target")),
        (high, low, "", Some("bastion")),
        (low, low, "", None),
        ("", "", "", None),
        ("", "", "2048", Some("bastion")),
        (low, low, "2048", Some("bastion")),
        // It lowers the limit of the target only.
        (high, high, "1024", Some("bastion")),
        (low, high, "1024", None),
        (high, low, "512", Some("bastion")),
    ];
    let ways: [&[&str]; 2] = [&["target", "true"], &["-H", "target", "true"]];
    let runs = cases
        .into_iter()
        .flat_map(|case| ways.map(|way| (case, way)));
    join_all(runs.map(|((jump, own, option, refused), way)| async move {
        let (bastion, target) = (host(key(1024)).await, host(key(1024)).await);
        let hosts = [
            ("bastion", bastion.port, jump),
            ("target", target.port, own),
        ];
        let site = Site::new(&hosts, "");
        let option = format!("RequiredRSASize={option}");
        let options: &[&str] = if option.ends_with('=') {
            &[]
        } else {
            &["-o", &option]
        };
        let args = [&["-J", "bastion"], options, way].concat();
        let run = site.run(&args).await;
        let context = format!("{jump:?}, {own:?}, {args:?}: {}", run.output);
        assert_eq!(was_used(&bastion), refused != Some("bastion"), "{context}");
        assert_eq!(was_used(&target), refused.is_none(), "{context}");
        assert_eq!(run.code == Some(0), refused.is_none(), "{context}");
        match refused {
            Some("bastion") => run.assert_once("jump host 'bastion': Invalid key length"),
            Some(_) => run.assert_once(&format!(
                "'[127.0.0.1]:{}': Invalid key length",
                target.port
            )),
            None => {}
        }
    }))
    .await;
}

/// A second jump host is reached through a channel, unlike the first one.
#[tokio::test(flavor = "multi_thread")]
async fn a_later_jump_host_uses_its_own_limit() {
    let (first, second) = (host(key(1024)).await, host(key(1024)).await);
    let target = host(key(1024)).await;
    let hosts = [
        ("first", first.port, ""),
        ("second", second.port, "RequiredRSASize 2048"),
        ("target", target.port, ""),
    ];
    let site = Site::new(&hosts, "");
    let run = site.run(&["-J", "first,second", "target", "true"]).await;
    assert!(was_used(&first), "{}", run.output);
    assert!(!was_used(&second) && !was_used(&target), "{}", run.output);
    run.assert_once("jump host 'second': Invalid key length");
}

/// The key for a jump host has the limit of the jump host.
#[tokio::test(flavor = "multi_thread")]
async fn a_user_key_has_the_limit_of_the_host_it_is_for() {
    let (low, high) = ("RequiredRSASize 1024", "RequiredRSASize 2048");
    for (jump, own) in [(low, high), (high, low)] {
        let (bastion, target) = (host(&new_key()).await, host(&new_key()).await);
        let hosts = [
            ("bastion", bastion.port, jump),
            ("target", target.port, own),
        ];
        let site = Site::new(&hosts, "");
        let identity = site.identity("small", key(1024));
        site.configure(&hosts, &identity);
        let run = site.run(&["-J", "bastion", "target", "true"]).await;
        assert_eq!(run.code, Some(0), "{}", run.output);
        run.assert_once(&reason(1024, 2048));
        for (host, limit) in [(&bastion, jump), (&target, own)] {
            let keys = host.keys.lock().unwrap();
            let is_small = keys[0].key_data() == key(1024).public_key().key_data();
            assert_eq!((keys.len(), is_small), (1, limit == low), "{}", run.output);
        }
    }
}

// ------------------------------------------------------------------ user keys

/// The keys that the servers saw, and whether the last one is not a small one.
fn assert_only_the_next_key_was_used(hosts: &[&RunningServer], context: &str) {
    for host in hosts {
        let keys = host.keys.lock().unwrap();
        assert_eq!(keys.len(), 1, "{context}");
        assert!(keys[0].algorithm().is_ed25519(), "{context}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_small_key_file_is_not_offered_and_named_once() {
    for (bits, limit) in [(1024, 2048), (2047, 2048), (2048, 3072)] {
        let (one, two) = (host(&new_key()).await, host(&new_key()).await);
        let hosts = [("one", one.port, ""), ("two", two.port, "")];
        let site = Site::new(&hosts, "");
        let common = format!(
            "RequiredRSASize {limit}\n {}",
            site.identity("small", key(bits))
        );
        site.configure(&hosts, &common);
        let run = site.run(&["-H", "one,two", "true"]).await;
        assert_eq!(run.code, Some(0), "{}", run.output);
        assert_only_the_next_key_was_used(&[&one, &two], &run.output);
        let message = format!(
            "load pubkey \"{}\": {}",
            site.path("small").display(),
            reason(bits, limit)
        );
        run.assert_once(&message);

        // As for other messages about a key, -q hides it.
        let run = site.run(&["-q", "one", "true"]).await;
        assert_eq!((run.code, run.output.as_str()), (Some(0), ""));
    }
}

/// Every way to name a key: `-i`, a default name, and the public file of a key
/// in the agent.
#[tokio::test(flavor = "multi_thread")]
async fn a_small_key_is_not_offered_however_it_is_named() {
    let large_enough = host(&new_key()).await;
    let limit = "RequiredRSASize 2048";
    let hosts = [("one", large_enough.port, limit)];

    let site = Site::new(&hosts, "");
    let small = site.work.write_key("small", key(1024));
    let run = site
        .run(&["-i", small.to_str().unwrap(), "one", "true"])
        .await;
    assert_eq!(run.code, Some(0), "{}", run.output);
    assert_only_the_next_key_was_used(&[&large_enough], &run.output);
    run.assert_once(&reason(1024, 2048));

    let server = host(&new_key()).await;
    let mut site = Site::new(&[("one", server.port, limit)], "");
    let small = site.work.write_key("small", key(1024));
    let agent = Agent::start(&site.work.root, &[&small]);
    site.work.agent = Some(agent.socket.clone());
    fs::remove_file(&small).unwrap();
    let small = site
        .work
        .write_private("small.pub", &key(1024).public_key().to_openssh().unwrap());
    let common = format!("IdentitiesOnly yes\n IdentityFile {}", small.display());
    site.configure(&[("one", server.port, limit)], &common);
    let run = site.run(&["one", "true"]).await;
    assert_eq!(run.code, Some(0), "{}", run.output);
    assert_only_the_next_key_was_used(&[&server], &run.output);
    run.assert_once(&reason(1024, 2048));

    // `~/.ssh/id_rsa` is tried without a line in the configuration.
    let server = host(&new_key()).await;
    let site = Site::new(&[], "");
    site.work.write_key(".ssh/id_rsa", key(1024));
    let config = format!(
        "Host one\n HostName 127.0.0.1\n Port {}\n User tester\n {limit}\n",
        server.port
    );
    site.work.write_private(".ssh/config", &config);
    let run = site.run(&["one", "true"]).await;
    assert_eq!(run.code, Some(255), "{}", run.output);
    assert!(!was_used(&server), "{}", run.output);
    assert!(run.output.contains(&reason(1024, 2048)), "{}", run.output);
}

/// Such a file does not say how large its key is, and the public file next to it
/// may be of another key. bssh has to look at the private key then.
#[tokio::test(flavor = "multi_thread")]
async fn a_small_private_key_is_found_behind_another_public_key() {
    type Write = fn(&std::path::Path, &str);
    let (pem, pkcs8): (Write, Write) = (openssh::write_as_pem, openssh::write_as_pkcs8);
    for (write_key, is_encrypted, other) in [
        (pem, false, true),
        (pem, true, true),
        (pem, true, false),
        (pkcs8, false, false),
        (pkcs8, true, true),
        (pkcs8, true, false),
    ] {
        let server = host(&new_key()).await;
        let limit = "RequiredRSASize 2048\n PreferredAuthentications publickey";
        let hosts = [("one", server.port, limit)];
        let site = Site::new(&hosts, "");
        let identity = site.identity("small", key(1024));
        let passphrase = if is_encrypted { "secret" } else { "" };
        write_key(&site.path("small"), passphrase);
        if other {
            write_public(&site, "small.pub", key(2048));
        }
        site.configure(&hosts, &identity);
        let command = site.command(&["one", "true"]);
        let replies = if is_encrypted {
            vec![("passphrase", Reply::Type("secret\n"))]
        } else {
            vec![]
        };
        let (success, output) = site.work.run_command_on_tty(command, replies).await;
        let context = format!("{is_encrypted}, {other}: {output}");
        assert!(success, "{context}");
        assert_only_the_next_key_was_used(&[&server], &context);
        assert!(output.contains(&reason(1024, 2048)), "{context}");
    }
}

/// The certified key counts, and the key of the authority needs 1024 bits.
#[tokio::test(flavor = "multi_thread")]
async fn a_user_certificate_has_the_same_limit() {
    for (bits, is_good) in [(1024, false), (2048, true)] {
        let server = host(&new_key()).await;
        let hosts = [("one", server.port, "RequiredRSASize 2048")];
        let site = Site::new(&hosts, "");
        let identity = site.identity("small", key(bits));
        let signed = certificate(key(bits), key(1024), CertType::User, "tester");
        site.work
            .write_private("small-cert.pub", &signed.to_openssh().unwrap());
        site.configure(&hosts, &identity);
        let run = site.run(&["one", "true"]).await;
        assert_eq!(run.code, Some(0), "{}", run.output);
        if is_good {
            run.assert_absent("Invalid key length");
            let keys = server.keys.lock().unwrap();
            assert_eq!(keys.len(), 1);
            assert_eq!(keys[0].key_data(), key(bits).public_key().key_data());
            continue;
        }
        assert_only_the_next_key_was_used(&[&server], &run.output);
        for name in ["small-cert.pub", "small"] {
            let path = site.path(name);
            run.assert_once(&format!("load pubkey \"{}\"", path.display()));
        }
    }
}

/// The agent often holds keys for other hosts, so this is no news for the user.
#[tokio::test(flavor = "multi_thread")]
async fn a_small_key_of_the_agent_is_left_out_quietly() {
    for bits in [1024, 2047] {
        let server = host(&new_key()).await;
        let limit = "RequiredRSASize 2048";
        let mut site = Site::new(&[], "");
        let small = site.work.write_key("small", key(bits));
        let next = site.path("identity");
        let agent = Agent::start(&site.work.root, &[&small, &next]);
        site.work.agent = Some(agent.socket.clone());
        let config = format!(
            "Host one\n HostName 127.0.0.1\n Port {}\n User tester\n {limit}\n",
            server.port
        );
        site.work.write_private(".ssh/config", &config);
        let run = site.run(&["one", "true"]).await;
        assert_eq!(run.code, Some(0), "{}", run.output);
        assert_only_the_next_key_was_used(&[&server], &run.output);
        run.assert_absent("Invalid key length");

        let run = site.run(&["-vv", "one", "true"]).await;
        assert!(run.output.contains(&reason(bits, 2048)), "{}", run.output);

        // Nothing else is left.
        drop(agent);
        fs::remove_file(site.path("agent.sock")).unwrap_or_default();
        let agent = Agent::start(&site.work.root, &[&small]);
        site.work.agent = Some(agent.socket.clone());
        server.keys.lock().unwrap().clear();
        let run = site.run(&["one", "true"]).await;
        assert_eq!(run.code, Some(255), "{}", run.output);
        assert!(server.keys.lock().unwrap().is_empty());
        assert!(run.output.contains(&reason(bits, 2048)), "{}", run.output);
        run.assert_absent("were rejected");
    }
}

/// With `AddKeysToAgent`, a small key is neither used from the agent nor added.
#[tokio::test(flavor = "multi_thread")]
async fn a_small_key_is_not_added_to_the_agent() {
    let server = host(&new_key()).await;
    let hosts = [("one", server.port, "RequiredRSASize 2048")];
    let mut site = Site::new(&hosts, "");
    let agent = Agent::start(&site.work.root, &[]);
    site.work.agent = Some(agent.socket.clone());
    let common = format!("AddKeysToAgent yes\n {}", site.identity("small", key(1024)));
    site.configure(&hosts, &common);
    let run = site.run(&["one", "true"]).await;
    assert_eq!(run.code, Some(0), "{}", run.output);
    let mut list = site.work.program("/usr/bin/ssh-add");
    list.env("SSH_AUTH_SOCK", &agent.socket).arg("-L");
    let list = String::from_utf8(list.output().unwrap().stdout).unwrap();
    assert!(list.starts_with("ssh-ed25519 "), "{list}");
    assert_eq!(list.lines().count(), 1, "{list}");
}

/// Nobody is asked for the passphrase of a key that will not be used.
#[tokio::test(flavor = "multi_thread")]
async fn an_encrypted_small_key_asks_for_no_passphrase() {
    let server = host(&new_key()).await;
    let hosts = [("one", server.port, "RequiredRSASize 2048")];
    let site = Site::new(&hosts, "PreferredAuthentications publickey");
    let common = format!(
        "PreferredAuthentications publickey\n {}",
        site.identity("small", key(1024))
    );
    encrypt(&site.path("small"), "secret");
    site.configure(&hosts, &common);
    fs::remove_file(site.path("identity")).unwrap();
    let command = site.command(&["one", "true"]);
    let replies = vec![("passphrase", Reply::Type("secret\n"))];
    let (success, output) = site.work.run_command_on_tty(command, replies).await;
    assert!(!success, "{output}");
    assert!(!output.contains("passphrase"), "{output}");
    assert!(!was_used(&server), "{output}");
    // Once as a message, and once as the reason of the failure.
    let count = output.matches(&reason(1024, 2048)).count();
    assert_eq!(count, 2, "{output}");
}

/// The user can still log in with a password, also where bssh asks for it only
/// after the keys have failed.
#[tokio::test(flavor = "multi_thread")]
async fn a_small_key_leaves_the_password() {
    for args in [
        &["one", "true"][..],
        &["one"],
        &["-H", "one", "interactive", "--single-node"],
    ] {
        let server = start_recording_server(Mode::Code, new_key(), None).await;
        let hosts = [("one", server.port, "RequiredRSASize 2048")];
        let site = Site::new(&hosts, "");
        fs::remove_file(site.path("identity")).unwrap();
        let common = format!(
            "PreferredAuthentications publickey,password\n {}",
            site.identity("small", key(1024))
        );
        site.configure(&hosts, &common);
        let command = site.command(args);
        let replies = vec![("password: ", Reply::Type("fallback\n"))];
        let (_, output) = site.work.run_command_on_tty(command, replies).await;
        let log = events(&server.log);
        assert_eq!(
            log.first().unwrap(),
            "password fallback",
            "{args:?}: {output}"
        );
        assert!(output.contains(&reason(1024, 2048)), "{args:?}: {output}");
    }
}

// ------------------------------------------------------------- a real server

/// Files with the public keys, which `sshd` and `ssh-add` read.
fn write_public(site: &Site, name: &str, key: &PrivateKey) -> String {
    let line = key.public_key().to_openssh().unwrap() + "\n";
    site.work.write_private(name, &line);
    line
}

#[tokio::test(flavor = "multi_thread")]
async fn a_real_server_with_a_small_key_is_refused() {
    let site = Site::new(&[], "");
    let small = site.work.write_key("host-small", key(1024));
    let authorized = site.path("authorized");
    fs::write(&authorized, write_public(&site, "rsa.pub", key(1024))).unwrap();
    let options = "RequiredRSASize 1024";
    let Some(server) = Sshd::start(&site.work.root, &[&small], &authorized, options) else {
        return;
    };
    let common = format!("IdentitiesOnly yes\n {}", site.identity("rsa", key(1024)));
    let login = |limit: u32| {
        let own = format!("User {}\n RequiredRSASize {limit}", Sshd::user());
        site.configure(&[("one", server.port, &own)], &common);
        site.run(&["one", "echo in"])
    };
    let run = login(2048).await;
    assert_eq!(run.code, Some(255), "{}", run.output);
    run.assert_once(&reason(1024, 2048));
    assert_eq!(site.known_hosts(), "");
    assert!(!server.log().contains("Accepted"), "{}", server.log());

    let run = login(1024).await;
    assert_eq!(run.code, Some(0), "{}", run.output);
    assert!(run.output.contains("in\n"), "{}", run.output);
    assert!(site.known_hosts().contains(&line(server.port, key(1024))));

    // The key is known now.
    assert_eq!(login(2048).await.code, Some(255));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_real_server_does_not_see_a_small_user_key() {
    let site = Site::new(&[], "");
    let host_key = site.work.write_key("host-large", key(3072));
    let authorized = site.path("authorized");
    let keys = [1024, 2048].map(|bits| write_public(&site, &format!("{bits}.pub"), key(bits)));
    fs::write(&authorized, keys.concat()).unwrap();
    let options = "RequiredRSASize 1024";
    let Some(server) = Sshd::start(&site.work.root, &[&host_key], &authorized, options) else {
        return;
    };
    let common = format!(
        "IdentitiesOnly yes\n {}\n {}",
        site.identity("small", key(1024)),
        site.identity("large", key(2048)),
    );
    let fingerprint = |bits| {
        let hash = russh::keys::HashAlg::Sha256;
        key(bits).public_key().fingerprint(hash).to_string()
    };
    for (limit, used, unused) in [(2048, 2048, 1024), (1024, 1024, 2048)] {
        let before = server.log().len();
        let own = format!("User {}\n RequiredRSASize {limit}", Sshd::user());
        site.configure(&[("one", server.port, &own)], &common);
        let run = site.run(&["one", "true"]).await;
        assert_eq!(run.code, Some(0), "{}", run.output);
        let log = server.log()[before..].to_owned();
        assert!(log.contains(&fingerprint(used)), "{log}");
        assert!(!log.contains(&fingerprint(unused)), "{log}");
    }
}

/// A key that the next connection would refuse is of no use in known_hosts, also
/// if it is there already.
#[tokio::test(flavor = "multi_thread")]
async fn update_host_keys_stores_no_small_key() {
    let site = Site::new(&[], "");
    let first = new_key();
    let host_keys = [
        site.work.write_key("host-first", &first),
        site.work.write_key("host-small", key(1024)),
        site.work.write_key("host-large", key(2048)),
    ];
    let host_keys: Vec<_> = host_keys.iter().map(PathBuf::as_path).collect();
    let authorized = site.path("authorized");
    fs::write(&authorized, write_public(&site, "rsa.pub", key(3072))).unwrap();
    let options = "RequiredRSASize 1024";
    let Some(server) = Sshd::start(&site.work.root, &host_keys, &authorized, options) else {
        return;
    };
    for (limit, stores_small) in [(2048, false), (1024, true)] {
        let own = format!(
            "User {}\n RequiredRSASize {limit}\n UpdateHostKeys yes\n HostKeyAlgorithms ssh-ed25519,rsa-sha2-512",
            Sshd::user()
        );
        let common = format!("IdentitiesOnly yes\n {}", site.identity("rsa", key(3072)));
        site.configure(&[("one", server.port, &own)], &common);
        let known = line(server.port, &first);
        for known in [known.clone(), known + &line(server.port, key(1024))] {
            site.write_known_hosts(&known);
            let run = site.run(&["one", "true"]).await;
            assert_eq!(run.code, Some(0), "{}", run.output);
            let stored = site.known_hosts();
            assert!(stored.contains(&line(server.port, &first)), "{stored}");
            assert!(stored.contains(&line(server.port, key(2048))), "{stored}");
            assert_eq!(
                stored.contains(&line(server.port, key(1024))),
                stores_small,
                "{limit}, {known}: {stored}"
            );
        }
    }
}
