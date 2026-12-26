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

//! End-to-end tests of how known_hosts files are read: the real program against
//! in-process servers. `known_hosts_file` has more forms of lines, and compares
//! them with OpenSSH.

#![cfg(unix)]

use std::fs;
use std::net::TcpListener;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/terminal.rs"]
mod terminal;

use base64::Engine as _;
use futures::StreamExt as _;
use hmac::{Hmac, KeyInit as _, Mac as _};
use login_server::{Mode, events, new_key, start_server_with_keys};
use russh::keys::ssh_key::EcdsaCurve;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::{Algorithm, Certificate, PrivateKey};
use terminal::Workspace;

/// The default files, in the order in which they count.
const DEFAULT: &str = ".ssh/known_hosts";
const DEFAULT_FILES: [&str; 4] = [
    DEFAULT,
    ".ssh/known_hosts2",
    "system_known_hosts",
    "system_known_hosts2",
];

/// Algorithm and key, as in known_hosts.
fn public(key: &PrivateKey) -> String {
    let public = key.public_key().to_openssh().unwrap();
    let fields: Vec<_> = public.split_whitespace().take(2).collect();
    fields.join(" ")
}

/// A certificate for the server `node.example`, valid until `end`.
fn certificate(key: &PrivateKey, authority: &PrivateKey, end: u64) -> Certificate {
    let mut builder =
        Builder::new_with_random_nonce(&mut rand::rng(), key.public_key(), 0, end).unwrap();
    builder.cert_type(CertType::Host).unwrap();
    builder.valid_principal("node.example").unwrap();
    builder.sign(authority).unwrap()
}

/// A name as `HashKnownHosts yes` stores it.
fn hashed(name: &str) -> String {
    let salt = [7_u8; 20];
    let hmac = Hmac::<sha1::Sha1>::new_from_slice(&salt).unwrap();
    let hash = hmac.chain_update(name).finalize().into_bytes();
    let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    format!("|1|{}|{}", encode(&salt), encode(&hash))
}

struct Host {
    port: u16,
    log: Arc<Mutex<Vec<String>>>,
}

impl Host {
    async fn start(keys: Vec<PrivateKey>, certificate: Option<Certificate>) -> Self {
        let (port, log) = start_server_with_keys(Mode::AcceptKey, keys, certificate).await;
        Self { port, log }
    }

    fn name(&self) -> String {
        format!("[127.0.0.1]:{}", self.port)
    }

    fn was_used(&self) -> bool {
        !events(&self.log).is_empty()
    }
}

/// A home directory with a configuration for `target` and `bastion`.
struct Client {
    work: Workspace,
}

impl Client {
    fn new(bastion: (&Host, &str), target: (&Host, &str)) -> Self {
        let work = Workspace::new();
        fs::create_dir(work.root.join(".ssh")).unwrap();
        let identity = work.write_key("identity", &new_key());
        let mut config = String::new();
        for (name, (host, lines)) in [("bastion", bastion), ("target", target)] {
            config += &format!(
                "Host {name}\n HostName 127.0.0.1\n Port {}\n {lines}\n",
                host.port
            );
        }
        config += &format!(
            "Host *\n User tester\n IdentityFile {}\n",
            identity.display()
        );
        let config = config.replace("ROOT", work.root.to_str().unwrap());
        work.write_private(".ssh/config", &config);
        Self { work }
    }

    fn path(&self, name: &str) -> String {
        self.work.root.join(name).to_str().unwrap().to_owned()
    }

    fn write(&self, name: &str, content: impl AsRef<[u8]>) {
        fs::write(self.work.root.join(name), content).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.work.root.join(name)).unwrap_or_default()
    }

    async fn run(&self, args: &[&str]) -> (bool, String) {
        let root = self.path("");
        let args = args
            .iter()
            .map(|arg| arg.replace("ROOT/", &root).replace("ROOT", &root));
        let mut command = self.work.program(env!("CARGO_BIN_EXE_bssh"));
        command.args(args);
        self.work.run_without_tty(command, Stdio::null()).await
    }
}

/// Run all cases, a few at once, and name every one that failed.
async fn all<F: Future<Output = Vec<String>>>(cases: impl IntoIterator<Item = F>) {
    let failures: Vec<_> = futures::stream::iter(cases)
        .buffer_unordered(8)
        .collect()
        .await;
    let failures = failures.concat();
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

// ------------------------------------------------------------------ the forms

/// What a file says about the key of the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Is {
    Found,
    /// The number of the line with another key.
    Changed(usize),
    Unusable(usize),
    Revoked(usize),
    New,
}

/// Where the lines are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// The default file of the destination.
    Destination,
    /// The own file of a jump host.
    JumpHost,
    /// The file that `-o UserKnownHostsFile` names, for a jump host.
    Given,
    Command,
}

const PLACES: [Place; 4] = [
    Place::Destination,
    Place::JumpHost,
    Place::Given,
    Place::Command,
];

/// Check `content` for a host named `name` in one place. Both servers have the
/// same key. Returns what went wrong.
async fn check_lines(
    servers: &[Host; 2],
    alias: Option<&str>,
    (label, content, expected): (&str, Vec<u8>, Is),
    place: Place,
) -> Vec<String> {
    let [bastion, target] = servers;
    let own = alias.map_or_else(String::new, |alias| format!("HostKeyAlias {alias}"));
    let looked_up = if matches!(place, Place::JumpHost | Place::Given) {
        bastion
    } else {
        target
    };
    let name = alias.map_or_else(|| looked_up.name(), str::to_lowercase);
    let known = "HostKeyAlias other-name\n UserKnownHostsFile ROOT/other";
    let (client, args, file, store): (_, &[&str], _, _) = match place {
        Place::Destination => (
            Client::new((bastion, ""), (target, &own)),
            &["target", "true"],
            DEFAULT,
            DEFAULT,
        ),
        Place::JumpHost => (
            Client::new(
                (bastion, &format!("{own}\n UserKnownHostsFile ROOT/own")),
                (target, known),
            ),
            &["-J", "bastion", "target", "true"],
            "own",
            "own",
        ),
        Place::Given => (
            Client::new((bastion, &own), (target, &own)),
            &[
                "-J",
                "bastion",
                "-o",
                "UserKnownHostsFile=ROOT/given",
                "target",
                "true",
            ],
            "given",
            "given",
        ),
        Place::Command => (
            Client::new(
                (bastion, ""),
                (
                    target,
                    &format!("{own}\n KnownHostsCommand /bin/cat ROOT/output"),
                ),
            ),
            &["target", "true"],
            "output",
            DEFAULT,
        ),
    };
    client.write(file, &content);
    let (success, output) = client.run(args).await;
    let path = match place {
        Place::Command => "KnownHostsCommand".to_string(),
        _ => client.path(file),
    };
    let stored = client.read(store);
    let added = match store == file {
        true => stored
            .strip_prefix(&content[..])
            .unwrap_or(b"file was changed"),
        false => &stored,
    };
    let added = String::from_utf8_lossy(added).trim_start().to_string();
    let is_stored = added.starts_with(&format!("{name} "));
    // The jump host itself never writes to the given file, but the destination
    // does. It has the same name if there is an alias.
    let is_for_target = place == Place::Given && alias.is_none();
    let refused = |words: [&str; 2], line: usize| {
        !success
            && added.is_empty()
            && words.iter().any(|word| output.contains(word))
            && output.contains(&format!("{path}:{line}"))
    };
    let is_right = match expected {
        Is::Found | Is::New if is_for_target => success && !is_stored,
        Is::Found => success && added.is_empty(),
        Is::New => success && is_stored && added.lines().count() == 1,
        Is::Changed(line) => refused(["has changed", "another key is stored"], line),
        Is::Unusable(line) => refused(["cannot be used", "an unusable key is stored"], line),
        Is::Revoked(line) => refused(["is explicitly revoked", "it is revoked"], line),
    };
    if is_right {
        return Vec::new();
    }
    vec![format!(
        "{label:?} for {place:?}: not {expected:?}, stored {added:?}, {output}"
    )]
}

/// Replace `KEY` by the key of the servers, and `OTHER` by another one.
fn fill(line: &str, key: &str, other: &str) -> Vec<u8> {
    let long = "x".repeat(100_000);
    let mut content = Vec::new();
    let line = line
        .replace("KEY", key)
        .replace("OTHER", other)
        .replace("LONG", &long);
    for (index, part) in line.split("BYTES").enumerate() {
        if index > 0 {
            content.extend_from_slice(b"\xff\xc3\x28");
        }
        content.extend_from_slice(part.as_bytes());
    }
    content
}

async fn two_servers(key: &PrivateKey) -> [Host; 2] {
    [
        Host::start(vec![key.clone()], None).await,
        Host::start(vec![key.clone()], None).await,
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn every_form_of_a_line_counts_in_every_place() {
    let key = new_key();
    let servers = &two_servers(&key).await;
    let (key, other) = (&public(&key), &public(&new_key()));
    let hash = hashed("node.example");
    let other_hash = hashed("other.example");
    let of_wrong_type = key.replacen("ssh-ed25519", "ssh-rsa", 1);
    let rows = [
        ("node.example KEY\n", Is::Found),
        ("node.example OTHER\n", Is::Changed(1)),
        ("other.example OTHER\n", Is::New),
        // Patterns and lists.
        ("*.example KEY\n", Is::Found),
        ("*.example OTHER\n", Is::Changed(1)),
        ("nod?.example OTHER\n", Is::Changed(1)),
        ("node?.example OTHER\n", Is::New),
        ("* OTHER\n", Is::Changed(1)),
        ("a,node.example,b KEY\n", Is::Found),
        ("a,node.example,b OTHER\n", Is::Changed(1)),
        ("*.example,!node.example OTHER\n", Is::New),
        ("!node.example,*.example OTHER\n", Is::New),
        ("!other.example,*.example OTHER\n", Is::Changed(1)),
        ("!other.example OTHER\n", Is::New),
        // Letter case.
        ("NODE.Example KEY\n", Is::Found),
        ("NODE.Example OTHER\n", Is::Changed(1)),
        ("*.EXAMPLE OTHER\n", Is::Changed(1)),
        // Hashed names.
        ("HASH KEY\n", Is::Found),
        ("HASH OTHER\n", Is::Changed(1)),
        ("HASX OTHER\n", Is::New),
        ("HASH,b OTHER\n", Is::Changed(1)),
        ("|1|bad|bad OTHER\n", Is::New),
        // Blanks and ends of lines.
        ("node.example\tKEY\n", Is::Found),
        ("node.example\tOTHER\n", Is::Changed(1)),
        (" \t node.example \t OTHER\n", Is::Changed(1)),
        ("node.example OTHER comment of words\n", Is::Changed(1)),
        ("node.example KEY\r\n", Is::Found),
        ("node.example OTHER\r\n", Is::Changed(1)),
        ("node.example KEY", Is::Found),
        ("node.example OTHER", Is::Changed(1)),
        ("node.example OTHER LONG\n", Is::Changed(1)),
        ("LONG,node.example OTHER\n", Is::Changed(1)),
        // Lines that do not count, and the number of the line.
        ("#node.example OTHER\n", Is::New),
        (" # node.example OTHER\n", Is::New),
        ("node.example\n", Is::New),
        ("# a\n\n \t\nnode.example OTHER\n# b\n", Is::Changed(4)),
        (
            "node.example OTHER\n*.example OTHER\nb KEY\n",
            Is::Changed(2),
        ),
        ("node.example OTHER\nnode.example KEY\n", Is::Found),
        ("node.example KEY\nnode.example OTHER\n", Is::Found),
        (
            "# BYTES\nb BYTES\nnode.example OTHER BYTES\n",
            Is::Changed(3),
        ),
        ("BYTES OTHER\nnode.example KEY BYTES\nBYTES\n", Is::Found),
        // Markers.
        ("@revoked node.example KEY\n", Is::Revoked(1)),
        ("@revoked\tnode.example\tKEY\n", Is::Revoked(1)),
        (
            "node.example KEY\n @revoked *.example KEY\n",
            Is::Revoked(2),
        ),
        ("@revoked HASH KEY\n", Is::Revoked(1)),
        ("@revoked *,!node.example KEY\n", Is::Revoked(1)),
        ("@revoked node.example OTHER\n", Is::New),
        ("@cert-authority node.example OTHER\n", Is::New),
        ("@Revoked node.example KEY\n", Is::New),
        ("@revoked @revoked node.example KEY\n", Is::New),
        (
            "@cert-authority node.example KEY\nnode.example OTHER\n",
            Is::Changed(2),
        ),
        // Keys that cannot be read.
        ("node.example ssh-ed25519 AAAA\n", Is::Unusable(1)),
        ("node.example ssh-ed25519\n", Is::Unusable(1)),
        ("\n*.example WRONG\n", Is::Unusable(2)),
        ("node.example new-type AAAA\nnode.example KEY\n", Is::Found),
        ("node.example OTHER\nnode.example x y\n", Is::Changed(1)),
        ("other.example x y\n", Is::New),
    ];
    let cases = rows
        .into_iter()
        .flat_map(|row| PLACES.map(|place| (row, place)));
    all(cases.map(|((line, mut expected), place)| {
        let (hash, other_hash, wrong) = (&hash, &other_hash, &of_wrong_type);
        async move {
            // The files given for a jump host have rules of their own.
            if place == Place::Given && line.contains("new-type") {
                expected = Is::Unusable(1);
            }
            if place == Place::Given && line.ends_with("x y\n") && expected != Is::New {
                expected = Is::Unusable(2);
            }
            let filled = line
                .replace("HASH", hash)
                .replace("HASX", other_hash)
                .replace("WRONG", wrong);
            let content = fill(&filled, key, other);
            // The name is in another case than in the file.
            let alias = Some("node.EXAMPLE");
            check_lines(servers, alias, (line, content, expected), place).await
        }
    }))
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_port_is_part_of_the_name() {
    let key = new_key();
    let servers = &two_servers(&key).await;
    let (key, other) = (&public(&key), &public(&new_key()));
    let rows = [
        ("[127.0.0.1]:PORT KEY\n", Is::Found),
        ("[127.0.0.1]:PORT OTHER\n", Is::Changed(1)),
        ("[127.0.0.*]:PORT KEY\n", Is::Found),
        ("[127.0.0.*]:PORT OTHER\n", Is::Changed(1)),
        ("[127.0.0.1]:* OTHER\n", Is::Changed(1)),
        ("* OTHER\n", Is::Changed(1)),
        ("HASH KEY\n", Is::Found),
        ("HASH OTHER\n", Is::Changed(1)),
        ("[127.0.0.1]:22 OTHER\n", Is::New),
        ("127.0.0.* OTHER\n", Is::New),
        ("127.0.0.1 OTHER\n", Is::New),
        ("127.0.0.1 ssh-ed25519 AAAA\n", Is::New),
        // The name without its port.
        ("127.0.0.1 KEY\n", Is::Found),
        ("127.0.0.* KEY\n", Is::Found),
        ("BARE KEY\n", Is::Found),
        ("127.0.0.1 KEY\n[127.0.0.1]:PORT OTHER\n", Is::Changed(2)),
        ("@revoked 127.0.0.1 KEY\n", Is::Revoked(1)),
        ("@revoked [127.0.0.1]:PORT KEY\n", Is::Revoked(1)),
    ];
    let cases = rows
        .into_iter()
        .flat_map(|row| PLACES.map(|place| (row, place)));
    all(cases.map(|((line, mut expected), place)| async move {
        let is_bare = line.starts_with("127.0.0.") || line.starts_with("BARE");
        if place == Place::Command && is_bare && expected == Is::Found {
            expected = Is::New;
        }
        let [bastion, target] = servers;
        let host = match place {
            Place::JumpHost | Place::Given => bastion,
            _ => target,
        };
        let filled = line
            .replace("HASH", &hashed(&host.name()))
            .replace("BARE", &hashed("127.0.0.1"))
            .replace("PORT", &host.port.to_string());
        let content = fill(&filled, key, other);
        check_lines(servers, None, (line, content, expected), place).await
    }))
    .await;
}

// ------------------------------------------------------------------ the modes

/// Without a question, strict checking names the host and the type of its key.
#[tokio::test(flavor = "multi_thread")]
async fn strict_checking_names_the_unknown_host() {
    let key = new_key();
    let [bastion, target] = &two_servers(&key).await;
    let client = Client::new((bastion, ""), (target, ""));
    let strict = "StrictHostKeyChecking=yes";
    for (host, args) in [
        (target, &["-o", strict, "target", "true"][..]),
        (target, &["-o", strict, "-H", "target", "true"]),
        (bastion, &["-J", "bastion", "-o", strict, "target", "true"]),
    ] {
        let (success, output) = client.run(args).await;
        let message = format!(
            "No ED25519 host key is known for {} and you have requested strict checking.",
            host.name()
        );
        assert!(!success && output.contains(&message), "{args:?}: {output}");
        assert!(!output.contains("negotiation failed"), "{output}");
    }
    assert!(!bastion.was_used() && !target.was_used());
}

#[tokio::test(flavor = "multi_thread")]
async fn without_checking_only_a_new_key_is_stored() {
    let key = new_key();
    let servers = &two_servers(&key).await;
    let (key, other) = (&public(&key), &public(&new_key()));
    let rows = [
        // Whether the host is used, and whether its key is stored.
        ("", true, true),
        ("other.example OTHER\n", true, true),
        ("*.example KEY\n", true, false),
        ("*.example OTHER\n", true, false),
        ("node.example\tOTHER\n", true, false),
        ("node.example ssh-ed25519 AAAA\n", true, false),
        ("@cert-authority *.example OTHER\n", true, true),
        ("@revoked *.example KEY\n", false, false),
    ];
    all(rows.map(|(line, is_used, is_stored)| async move {
        let own = "HostKeyAlias node.example\n StrictHostKeyChecking no";
        let client = Client::new((&servers[0], ""), (&servers[1], own));
        let content = fill(line, key, other);
        client.write(DEFAULT, &content);
        let (success, output) = client.run(&["target", "true"]).await;
        let mut expected = content;
        if is_stored {
            expected.extend_from_slice(format!("node.example {key}\n").as_bytes());
        }
        if success == is_used && client.read(DEFAULT) == expected {
            return Vec::new();
        }
        vec![format!("{line:?}: {output}")]
    }))
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_key_gives_one_warning_beside_a_readable_one() {
    let key = new_key();
    let [bastion, target] = &two_servers(&key).await;
    let client = Client::new((bastion, ""), (target, ""));
    let content = format!("* ssh-ed25519 AAAA\n* {}\n", public(&key));
    client.write(DEFAULT, &content);
    let (success, output) = client.run(&["-H", "target,bastion", "true"]).await;
    assert!(success, "{output}");
    let warning = format!("the key in {}:1", client.path(DEFAULT));
    assert_eq!(output.matches(&warning).count(), 1, "{output}");
    assert_eq!(client.read(DEFAULT), content.as_bytes());
}

// ------------------------------------------------------------------ the files

#[tokio::test(flavor = "multi_thread")]
async fn all_default_files_are_read() {
    let key = new_key();
    let [bastion, target] = &two_servers(&key).await;
    let (key, other) = (public(&key), public(&new_key()));
    let own = "HostKeyAlias node.example";
    for (index, file) in DEFAULT_FILES.into_iter().enumerate() {
        let client = Client::new((bastion, ""), (target, own));
        // An earlier file has another key.
        if index > 0 {
            client.write(DEFAULT, format!("*.example {other}\n"));
        }
        client.write(file, format!("node.* {key}\n"));
        let (success, output) = client.run(&["target", "true"]).await;
        assert!(success, "{file}: {output}");

        let files = DEFAULT_FILES.map(|file| client.read(file));
        client.write(file, format!("#\n@revoked * {key}\n"));
        let (success, output) = client.run(&["target", "true"]).await;
        let place = format!("{}:2", client.path(file));
        assert!(!success && output.contains(&place), "{file}: {output}");

        client.write(file, format!("*.example {other}\n"));
        let (success, output) = client.run(&["target", "true"]).await;
        let place = format!("{}:1", client.path(file));
        assert!(!success && output.contains(&place), "{file}: {output}");
        for (file, content) in DEFAULT_FILES.into_iter().zip(files).skip(index + 1) {
            assert_eq!(client.read(file), content, "{file}");
        }
    }
}

/// A new key goes to the first file of the user only.
#[tokio::test(flavor = "multi_thread")]
async fn each_option_replaces_only_its_own_files() {
    let key = new_key();
    let [bastion, target] = &two_servers(&key).await;
    let key = public(&key);
    let own = "HostKeyAlias node.example";
    let line = format!("node.example {key}\n");
    let user = "UserKnownHostsFile=ROOT/given ROOT/second";
    let global = "GlobalKnownHostsFile=ROOT/given";
    for (option, file, is_read, store) in [
        (user, DEFAULT, false, "given"),
        (user, DEFAULT_FILES[1], false, "given"),
        (user, DEFAULT_FILES[2], true, "given"),
        (user, DEFAULT_FILES[3], true, "given"),
        (user, "second", true, "given"),
        (global, DEFAULT, true, DEFAULT),
        (global, DEFAULT_FILES[1], true, DEFAULT),
        (global, DEFAULT_FILES[2], false, DEFAULT),
        (global, DEFAULT_FILES[3], false, DEFAULT),
        (global, "given", true, DEFAULT),
    ] {
        let client = Client::new((bastion, ""), (target, own));
        client.write(file, &line);
        let args = ["-o", option, "target", "true"];
        let (success, output) = client.run(&args).await;
        assert!(success, "{output}");
        for name in DEFAULT_FILES.into_iter().chain(["given", "second"]) {
            let is_expected = name == file || (!is_read && name == store);
            let expected = if is_expected { line.as_str() } else { "" };
            let content = String::from_utf8(client.read(name)).unwrap();
            assert_eq!(content, expected, "{option} with {file}: {name}");
        }

        // The dump names the files that are used.
        let (_, output) = client.run(&["-G", "-o", option, "target"]).await;
        assert_eq!(
            output.contains(&client.path(file)),
            is_read,
            "{option}: {output}"
        );
    }
}

/// Files that nobody named may be out of the user's control. All others have to
/// be readable, because they may revoke the key.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_default_system_file_may_be_unreadable() {
    let key = new_key();
    let [bastion, target] = &two_servers(&key).await;
    for (file, options, is_ignored) in [
        (DEFAULT_FILES[2], &[][..], true),
        (DEFAULT_FILES[3], &[], true),
        (DEFAULT_FILES[0], &[], false),
        (DEFAULT_FILES[1], &[], false),
        ("given", &["-o", "GlobalKnownHostsFile=ROOT/given"], false),
        ("given", &["-o", "UserKnownHostsFile=ROOT/given"], false),
    ] {
        let client = Client::new((bastion, ""), (target, ""));
        fs::create_dir(client.work.root.join(file)).unwrap();
        let args = [&["-v"], options, &["target", "true"]].concat();
        let (success, output) = client.run(&args).await;
        assert_eq!(success, is_ignored, "{file}: {output}");
        assert!(output.contains(&client.path(file)), "{file}: {output}");
        assert!(!output.contains("KnownHostsCommand"), "{output}");
    }
}

// -------------------------------------------------------------- types of keys

fn rsa_key(work: &Workspace) -> PrivateKey {
    let path = work.root.join("rsa");
    let status = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "rsa", "-b", "2048", "-N", "", "-f"])
        .arg(&path)
        .status()
        .unwrap();
    assert!(status.success());
    PrivateKey::read_openssh_file(&path).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_is_asked_for_the_type_of_the_stored_key() {
    let work = Workspace::new();
    let algorithm = Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    };
    let ecdsa = PrivateKey::random(&mut rand::rng(), algorithm).unwrap();
    let rsa = rsa_key(&work);
    let keys = vec![new_key(), ecdsa.clone(), rsa.clone()];
    let host = &Host::start(keys, None).await;
    let names = [
        host.name(),
        "[127.*]:*".to_string(),
        hashed(&host.name()),
        "127.0.0.1".to_string(),
    ];
    for key in [&ecdsa, &rsa] {
        for name in &names {
            for blank in [" ", "\t"] {
                let client = Client::new((host, ""), (host, ""));
                let content = format!("{name}{blank}{}\n", public(key));
                client.write(DEFAULT, &content);
                let (success, output) = client.run(&["target", "true"]).await;
                assert!(success, "{content}: {output}");
                assert_eq!(client.read(DEFAULT), content.as_bytes());
            }
        }
    }
}

/// Without a check too, and also if another file cannot be read. Else the server
/// would send a key of another type, which counts as a changed one.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_cannot_be_read_does_not_hide_the_type_of_the_stored_key() {
    let algorithm = Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    };
    let ecdsa = PrivateKey::random(&mut rand::rng(), algorithm).unwrap();
    let host = &Host::start(vec![new_key(), ecdsa.clone()], None).await;
    for lines in ["", "HostKeyAlias alias"] {
        let client = Client::new((host, "StrictHostKeyChecking no"), (host, lines));
        fs::create_dir(client.work.root.join("bad")).unwrap();
        let name = if lines.is_empty() {
            host.name()
        } else {
            "alias".to_string()
        };
        client.write("good", format!("{name} {}\n", public(&ecdsa)));
        for files in ["ROOT/bad ROOT/good", "ROOT/good ROOT/bad"] {
            let files = format!("UserKnownHostsFile={files}");
            for way in [&["target"][..], &["-J", "bastion", "target"]] {
                let mode = ["-o", "StrictHostKeyChecking=no", "-o", &files];
                let args = [&mode[..], way, &["true"]].concat();
                let (success, output) = client.run(&args).await;
                assert!(success, "{args:?}: {output}");
                assert!(!output.contains("HAS CHANGED"), "{args:?}: {output}");
                assert!(output.contains("goes on without"), "{args:?}: {output}");
            }
        }
    }
}

/// A trusted authority in a file that can be read still counts.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_cannot_be_read_does_not_hide_an_authority() {
    let (key, authority) = (new_key(), new_key());
    let certificate = certificate(&key, &authority, u64::MAX);
    let host = &Host::start(vec![key.clone()], Some(certificate)).await;
    let lines = "HostKeyAlias node.example\n StrictHostKeyChecking no";
    let client = Client::new((host, ""), (host, lines));
    fs::create_dir(client.work.root.join("bad")).unwrap();
    // The authority vouches for a key that another line contradicts.
    let trusted = format!("@cert-authority * {}\n", public(&authority));
    let other = format!("node.example {}\n", public(&new_key()));
    for (content, is_changed) in [(trusted + &other, false), (other, true)] {
        client.write("good", &content);
        let files = "UserKnownHostsFile=ROOT/bad ROOT/good";
        let (success, output) = client.run(&["-o", files, "target", "true"]).await;
        assert!(success, "{content}: {output}");
        assert_eq!(output.contains("HAS CHANGED"), is_changed, "{output}");
        assert_eq!(client.read("good"), content.as_bytes(), "{output}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_or_a_revoked_key_does_not_hide_a_stored_key() {
    let algorithm = Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    };
    let ecdsa = &PrivateKey::random(&mut rand::rng(), algorithm).unwrap();
    let (first, authority) = (new_key(), new_key());
    let certified = certificate(&first, &authority, u64::MAX);
    let keys = vec![first.clone(), ecdsa.clone()];
    let plain = &Host::start(keys.clone(), None).await;
    let certified = &Host::start(keys, Some(certified)).await;
    let (first, authority) = (public(&first), public(&authority));
    let ecdsa = public(ecdsa);
    let rows = [
        (plain, format!("node.example {ecdsa}\n@revoked * {first}\n")),
        (
            plain,
            format!("node.example {first}\nnode.example {ecdsa}\n@revoked * {first}\n"),
        ),
        (certified, format!("node.example {ecdsa}\n")),
        (
            certified,
            format!("node.example {ecdsa}\n@revoked * {first}\n"),
        ),
        (certified, format!("node.example {first}\n")),
        // The certificate is asked for if any authority is trusted.
        (
            certified,
            format!("node.example {ecdsa}\n@cert-authority *.example {authority}\n"),
        ),
    ];
    all(rows.iter().map(|(host, lines)| async move {
        let own = "HostKeyAlias node.example\n StrictHostKeyChecking yes";
        let client = Client::new((host, own), (host, own));
        client.write(DEFAULT, lines);
        let mut failures = Vec::new();
        for args in [
            &["target", "true"][..],
            &["-J", "bastion", "target", "true"],
        ] {
            let (success, output) = client.run(args).await;
            if !success {
                failures.push(format!("{args:?} with {lines}: {output}"));
            }
        }
        failures
    }))
    .await;
}

// --------------------------------------------------------------- the address

#[tokio::test(flavor = "multi_thread")]
async fn only_a_file_makes_the_address_worth_storing() {
    let key = new_key();
    let [bastion, target] = &two_servers(&key).await;
    let key = public(&key);
    let (port, name) = (target.port, target.name());
    for (known_to_command, stored) in [
        (false, format!("[localhost]:{port} {key}\n{name} {key}\n")),
        (true, String::new()),
    ] {
        let own = "KnownHostsCommand /bin/cat ROOT/output\n CheckHostIP yes";
        let client = Client::new((bastion, ""), (target, own));
        let config = String::from_utf8(client.read(".ssh/config")).unwrap();
        let config = config.replace(
            &format!("Host target\n HostName 127.0.0.1\n Port {port}\n"),
            &format!("Host target\n HostName localhost\n AddressFamily inet\n Port {port}\n"),
        );
        client.write(".ssh/config", config);
        client.write("output", "");
        if known_to_command {
            client.write("output", format!("[localhost]:{port} {key}\n"));
        }
        let (success, output) = client.run(&["target", "true"]).await;
        assert!(success, "{output}");
        assert_eq!(String::from_utf8_lossy(&client.read(DEFAULT)), stored);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_address_is_looked_up_like_the_name() {
    let key = new_key();
    let [bastion, target] = &two_servers(&key).await;
    let (key, other) = (public(&key), public(&new_key()));
    let own = "HostName localhost\n AddressFamily inet\n CheckHostIP yes";
    let port = target.port;
    let name = format!("[localhost]:{port} {key}\n");
    let cases = [
        // The names in the second line, its key, and whether it is refused.
        (format!("[127.0.0.*]:{port}"), &other, true),
        (format!("a,[127.0.0.1]:{port},b"), &other, true),
        (format!("[127.0.0.1]:{port}"), &other, true),
        (hashed(&target.name()), &other, true),
        (format!("[127.0.0.*]:{port}"), &key, false),
        (format!("a,[127.0.0.1]:{port},b"), &key, false),
    ];
    for (names, key, is_refused) in cases {
        let client = Client::new((bastion, ""), (target, ""));
        let config = String::from_utf8(client.read(".ssh/config")).unwrap();
        let config = config.replace(
            &format!("Host target\n HostName 127.0.0.1\n Port {port}\n"),
            &format!("Host target\n {own}\n Port {port}\n"),
        );
        client.write(".ssh/config", config);
        let content = format!("{name}{names} {key}\n");
        client.write(DEFAULT, &content);
        let (success, output) = client.run(&["target", "true"]).await;
        assert_eq!(success, !is_refused, "{names}: {output}");
        let place = format!("{}:2", client.path(DEFAULT));
        assert_eq!(output.contains(&place), is_refused, "{names}: {output}");
        assert_eq!(client.read(DEFAULT), content.as_bytes(), "{names}");
    }
}

// --------------------------------------------------------------- certificates

#[tokio::test(flavor = "multi_thread")]
async fn markers_count_for_a_certificate() {
    let (key, authority) = (new_key(), new_key());
    let certificate = certificate(&key, &authority, u64::MAX);
    let whole = &certificate.to_openssh().unwrap();
    let host = &Host::start(vec![key.clone()], Some(certificate)).await;
    let (key, authority) = (&public(&key), &public(&authority));
    let hash = &hashed("node.example");
    let trusted = "@cert-authority *.example $CA\n";
    let rows = [
        // The lines, and the text of the refusal, if any.
        (trusted.to_string(), None),
        ("@cert-authority\tnode.example\t$CA\n".to_string(), None),
        ("  @cert-authority NODE.example $CA\n".to_string(), None),
        ("@cert-authority $HASH $CA\n".to_string(), None),
        (
            "@cert-authority *.example,!node.example $CA\n".to_string(),
            Some("is known"),
        ),
        ("@Cert-Authority * $CA\n".to_string(), Some("is known")),
        (
            "@cert-authority @cert-authority * $CA\n".to_string(),
            Some("is known"),
        ),
        (
            "@cert-authority * ssh-ed25519 AAAA\n".to_string(),
            Some("is known"),
        ),
        (format!("{trusted}@revoked node.example $CA\n"), Some(":2")),
        (format!("{trusted}@revoked * $KEY\n"), Some(":2")),
        (format!("{trusted}@revoked\t$HASH\t$CA\n"), Some(":2")),
        (
            format!("{trusted}@revoked *,!node.example $CA\n"),
            Some(":2"),
        ),
        (format!("{trusted}@revoked * $CERTIFICATE\n"), Some(":2")),
    ];
    all(rows.into_iter().map(|(lines, refusal)| async move {
        let own = "HostKeyAlias node.example\n StrictHostKeyChecking yes";
        let client = Client::new((host, ""), (host, own));
        let content = lines
            .replace("$CERTIFICATE", whole)
            .replace("$CA", authority)
            .replace("$KEY", key)
            .replace("$HASH", hash);
        client.write(DEFAULT, content);
        let (success, output) = client.run(&["target", "true"]).await;
        let is_right = match refusal {
            None => success,
            Some(":2") => !success && output.contains(&format!("{}:2", client.path(DEFAULT))),
            Some(text) => !success && output.contains(text),
        };
        if is_right {
            return Vec::new();
        }
        vec![format!("{lines}: {output}")]
    }))
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn without_checking_a_certificate_is_only_worth_its_key() {
    let (key, authority) = (new_key(), new_key());
    let valid = certificate(&key, &authority, u64::MAX);
    let expired = certificate(&key, &authority, 1);
    let valid = &Host::start(vec![key.clone()], Some(valid)).await;
    let expired = &Host::start(vec![key.clone()], Some(expired)).await;
    let (key, authority) = (&public(&key), &public(&authority));
    let other = &public(&new_key());
    let trusted = &format!("@cert-authority * {authority}\n");
    let rows = [
        // Whether the key is stored.
        (valid, String::new(), true),
        (valid, format!("@cert-authority * {other}\n"), true),
        (valid, trusted.clone(), false),
        (expired, trusted.clone(), true),
        (valid, format!("* {key}\n"), false),
        (valid, format!("* {other}\n"), false),
    ];
    all(rows.into_iter().map(|(host, lines, is_stored)| async move {
        let own = "HostKeyAlias node.example\n StrictHostKeyChecking no";
        let client = Client::new((host, ""), (host, own));
        client.write(DEFAULT, &lines);
        let (success, output) = client.run(&["target", "true"]).await;
        let stored = String::from_utf8(client.read(DEFAULT)).unwrap();
        let mut expected = lines.clone();
        if is_stored {
            expected += &format!("node.example {key}\n");
        }
        if success && stored == expected {
            return Vec::new();
        }
        vec![format!("{lines:?}: {stored:?}, {output}")]
    }))
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_with_revoked_keys_has_to_be_readable_in_full() {
    let key = new_key();
    let certificate = certificate(&key, &new_key(), u64::MAX);
    let [bastion, target] = &two_servers(&key).await;
    let (key, other) = (&public(&key), &public(&new_key()));
    let certificate = &certificate.to_openssh().unwrap();
    let blob = key.split(' ').nth(1).unwrap();
    let rows = [
        // The content, and the line that refuses the key, if any.
        (format!("# a comment\n\n \t{other} comment\n"), None),
        (format!("{other}\r\n\r\n"), None),
        (format!("{other}\n\t{key}\tcomment\n"), Some(2)),
        (format!("{blob}\n"), Some(1)),
        (format!("{other}\n{certificate}\n"), Some(2)),
        (format!("{other}\nssh-new AAAA\n"), Some(2)),
        (format!("{other}\nssh-ed25519 {}\n", &blob[..40]), Some(2)),
        ("node.example\n".to_string(), Some(1)),
    ];
    all(rows.iter().map(|(content, line)| async move {
        let mut failures = Vec::new();
        for mode in ["yes", "no"] {
            let own = format!(
                "HostKeyAlias node.example\n RevokedHostKeys ROOT/revoked\n StrictHostKeyChecking {mode}"
            );
            let client = Client::new((bastion, ""), (target, &own));
            client.write(DEFAULT, format!("node.example {key}\n"));
            client.write("revoked", content);
            let (success, output) = client.run(&["target", "true"]).await;
            let is_right = match line {
                None => success,
                Some(line) => {
                    !success && output.contains(&format!("{}:{line}", client.path("revoked")))
                }
            };
            if !is_right {
                failures.push(format!("{mode}, {content:?}: {output}"));
            }
        }
        failures
    }))
    .await;
}

/// As in OpenSSH, bssh does not connect without a file that the user names. The
/// file could refuse the key.
#[tokio::test(flavor = "multi_thread")]
async fn a_path_without_a_meaning_ends_the_run_before_any_connection() {
    // Nobody accepts a connection to them, but the system does.
    let start = || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let log = Arc::default();
        (listener, Host { port, log })
    };
    let ((listener_a, bastion), (listener_b, target)) = (start(), start());
    let limit = "ConnectTimeout 2\n StrictHostKeyChecking no";
    let mut failures = Vec::new();
    let mut check = |args: &[&str], (success, output): (bool, String), texts: &[&str]| {
        let is_connected = [&listener_a, &listener_b]
            .iter()
            .any(|listener| listener.accept().is_ok());
        let is_said_once = |text: &&str| output.matches(*text).count() == 1;
        if success || is_connected || !texts.iter().all(is_said_once) {
            failures.push(format!("{args:?}, {is_connected}, {texts:?}: {output}"));
        }
    };
    for option in [
        "UserKnownHostsFile",
        "GlobalKnownHostsFile",
        "RevokedHostKeys",
    ] {
        let client = Client::new((&bastion, limit), (&target, limit));
        for (path, reason) in [
            ("${BSSH_NOT_SET}/keys", "variable BSSH_NOT_SET is not set"),
            ("ROOT/good ROOT/${BSSH_NOT_SET}", "BSSH_NOT_SET is not set"),
            ("ROOT/${BSSH_NOT_SET", "missing the closing '}'"),
            ("ROOT/${not-set}", "'not-set' is no name of a variable"),
            ("ROOT/%Z", "%Z is not supported"),
            ("ROOT/keys%", "incomplete token"),
            ("~no-such-user-1/keys", "No such user 'no-such-user-1'"),
        ] {
            let given = format!("{option}={path}");
            let args = ["-o", &given, "target", "true"];
            let named = format!("{option} '");
            let texts = [reason, &named, "'target'"];
            check(&args, client.run(&args).await, &texts);
        }

        // The option of one host or jump host is enough, in every mode.
        let bad = format!("{limit}\n {option} ${{BSSH_NOT_SET}}/keys");
        let texts = ["BSSH_NOT_SET is not set", option, "'bastion'"];
        let client = Client::new((&bastion, &bad), (&target, limit));
        for args in [
            &["-J", "bastion", "target", "true"][..],
            &["-H", "target,bastion", "true"],
            &["--stream", "-H", "target,bastion", "true"],
            &["-H", "target,bastion", "ping"],
            &[
                "-H",
                "target,bastion",
                "upload",
                "ROOT/.ssh/config",
                "/tmp/",
            ],
            &["-H", "target,bastion", "download", "/tmp/x", "ROOT"],
            &["-H", "target,bastion", "interactive"],
        ] {
            check(args, client.run(args).await, &texts);
        }
        let client = Client::new((&bastion, limit), (&target, &bad));
        let args = ["-J", "bastion", "target", "true"];
        check(&args, client.run(&args).await, &[texts[0], "'target'"]);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_path_without_a_meaning_only_matters_to_its_host() {
    let key = new_key();
    let [bastion, target] = &two_servers(&key).await;
    let bad = "UserKnownHostsFile ${BSSH_NOT_SET}/a\n GlobalKnownHostsFile ${BSSH_NOT_SET}/b\n RevokedHostKeys ${BSSH_NOT_SET}/c";
    let good = "UserKnownHostsFile ${HOME}/%%-%p-$x\n StrictHostKeyChecking yes";
    let client = Client::new((bastion, bad), (target, good));
    let store = format!("%-{}-$x", target.port);
    client.write(&store, format!("{} {}\n", target.name(), public(&key)));
    let (success, output) = client.run(&["target", "true"]).await;
    assert!(success, "{output}");
    assert!(target.was_used() && !bastion.was_used(), "{output}");
    assert!(!output.contains("BSSH_NOT_SET"), "{output}");
    // This command makes no login.
    let args = ["-H", "bastion", "network-ping", "--count", "1"];
    let (_, output) = client.run(&args).await;
    assert!(!output.contains("BSSH_NOT_SET"), "{output}");
}
