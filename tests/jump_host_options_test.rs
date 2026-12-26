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

//! End-to-end tests of what `-o` options mean for jump hosts: the real program
//! against in-process servers, each with its own host key.
//!
//! `ssh_config::jump_host` has a test over all keywords. Here are the options
//! whose effect a server or a file shows.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/terminal.rs"]
mod terminal;

use futures::future::join_all;
use login_server::{Mode, events, new_key, start_server_with_key, start_server_with_keys};
use russh::keys::ssh_key::EcdsaCurve;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::{Algorithm, Certificate, PrivateKey};
use terminal::{Reply, Workspace};

/// The file that the options name.
const GIVEN: &str = "given";
/// The default file.
const DEFAULT: &str = ".ssh/known_hosts";

/// One destination, and the same with the code for several hosts.
const WAYS: [&[&str]; 2] = [&["target"], &["-H", "target"]];

/// The same on a terminal, where `-H` alone starts the TUI, which waits for a key.
const WAYS_ON_TTY: [&[&str]; 2] = [&["target"], &["--stream", "-H", "target"]];

/// Algorithm and key, as in known_hosts.
fn public(key: &PrivateKey) -> String {
    let public = key.public_key().to_openssh().unwrap();
    let fields: Vec<_> = public.split_whitespace().take(2).collect();
    fields.join(" ")
}

fn ecdsa_key() -> PrivateKey {
    let algorithm = Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    };
    PrivateKey::random(&mut rand::rng(), algorithm).unwrap()
}

struct Host {
    port: u16,
    key: String,
    log: Arc<Mutex<Vec<String>>>,
}

impl Host {
    async fn start(mode: Mode, key: PrivateKey, certificate: Option<Certificate>) -> Self {
        let (port, log) = start_server_with_key(mode, key.clone(), certificate).await;
        Self {
            port,
            key: public(&key),
            log,
        }
    }

    async fn plain() -> Self {
        Self::start(Mode::AcceptKey, new_key(), None).await
    }

    /// A host with an Ed25519 key, which is offered first, and an ECDSA key.
    async fn with_two_keys(ecdsa: &PrivateKey) -> Self {
        let key = new_key();
        let keys = vec![key.clone(), ecdsa.clone()];
        let (port, log) = start_server_with_keys(Mode::AcceptKey, keys, None).await;
        Self {
            port,
            key: public(&key),
            log,
        }
    }

    fn name(&self) -> String {
        format!("[127.0.0.1]:{}", self.port)
    }

    /// The line that stores `key` for this host.
    fn line(&self, key: &str) -> String {
        format!("{} {key}\n", self.name())
    }

    fn events(&self) -> Vec<String> {
        events(&self.log)
    }

    fn was_used(&self) -> bool {
        !self.events().is_empty()
    }
}

struct Network {
    work: Workspace,
    bastion: Host,
    inner: Host,
    target: Host,
}

impl Network {
    async fn start() -> Self {
        Self::start_with(Host::plain().await, Host::plain().await).await
    }

    async fn start_with(bastion: Host, target: Host) -> Self {
        let network = Self {
            work: Workspace::new(),
            bastion,
            inner: Host::plain().await,
            target,
        };
        fs::create_dir(network.work.root.join(".ssh")).unwrap();
        network.work.write_key("identity", &new_key());
        network.configure("", "", "");
        network
    }

    /// Lines for the blocks of `bastion`, `inner` and `target`.
    fn configure(&self, bastion: &str, inner: &str, target: &str) {
        let identity = self.path("identity");
        self.configure_with(
            bastion,
            inner,
            target,
            &format!("IdentityFile {identity}\n"),
        );
    }

    fn configure_with(&self, bastion: &str, inner: &str, target: &str, common: &str) {
        let mut config = String::new();
        for (name, host, own) in [
            ("bastion", &self.bastion, bastion),
            ("inner", &self.inner, inner),
            ("target", &self.target, target),
        ] {
            config += &format!(
                "Host {name}\n HostName 127.0.0.1\n Port {}\n {own}\n",
                host.port
            );
        }
        config += &format!("Host *\n User tester\n {common}\n");
        self.work.write_private(".ssh/config", &config);
    }

    fn path(&self, name: &str) -> String {
        self.work.root.join(name).to_str().unwrap().to_owned()
    }

    fn write(&self, name: &str, content: &str) {
        self.work.write_private(name, content);
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.work.root.join(name)).unwrap_or_default()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = self.work.program(env!("CARGO_BIN_EXE_bssh"));
        command.args(args);
        command
    }

    async fn run(&self, args: &[&str]) -> (bool, String) {
        let command = self.command(args);
        self.work.run_without_tty(command, Stdio::null()).await
    }

    /// `true` on `target`, through `bastion`.
    async fn jump(&self, options: &[&str], way: &[&str]) -> (bool, String) {
        self.run(&jump_args(options, way)).await
    }
}

fn jump_args<'a>(options: &[&'a str], way: &[&'a str]) -> Vec<&'a str> {
    [&["-J", "bastion"][..], options, way, &["true"]].concat()
}

/// Run all cases at once, and name every one that failed.
async fn all<F: Future<Output = Vec<String>>>(cases: impl IntoIterator<Item = F>) {
    let failures = join_all(cases).await.concat();
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

// ------------------------------------------------------- StrictHostKeyChecking

/// Whether a host was used, and its key was stored.
type Outcome = (bool, bool);
const REFUSED: Outcome = (false, false);
const STORED: Outcome = (true, true);
/// Used although another key is stored.
const UNCHECKED: Outcome = (true, false);
/// Without this, a jump host whose key has changed is refused also with
/// `StrictHostKeyChecking no`, because it is only good for forwarding.
const GOES_ON: &str = "ExitOnForwardFailure no";

#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_has_its_own_mode_unless_the_command_line_is_stricter() {
    let cases = [
        // Options, lines for the jump host and for the target, and what happens
        // to an unknown and to a changed key of the jump host.
        (
            &["-o", "StrictHostKeyChecking=no"][..],
            "",
            "",
            STORED,
            REFUSED,
        ),
        (
            &["-o", "StrictHostKeyChecking=off"],
            "",
            "",
            STORED,
            REFUSED,
        ),
        (
            &["-o", "StrictHostKeyChecking false"],
            "",
            "",
            STORED,
            REFUSED,
        ),
        (
            // There is nobody to ask.
            &["-o", "StrictHostKeyChecking=ask"],
            "",
            "",
            REFUSED,
            REFUSED,
        ),
        (
            &["-o", "StrictHostKeyChecking=ask"],
            "no",
            "",
            REFUSED,
            REFUSED,
        ),
        (
            &["-o", "StrictHostKeyChecking=no"],
            "yes",
            "",
            REFUSED,
            REFUSED,
        ),
        (
            &["-o", "StrictHostKeyChecking=accept-new"],
            "yes",
            "",
            REFUSED,
            REFUSED,
        ),
        (
            &["-o", "StrictHostKeyChecking=accept-new"],
            "no",
            "",
            STORED,
            UNCHECKED,
        ),
        (
            &["-o", "StrictHostKeyChecking=yes"],
            "",
            "",
            REFUSED,
            REFUSED,
        ),
        (
            &["-o", "StrictHostKeyChecking=true"],
            "no",
            "",
            REFUSED,
            REFUSED,
        ),
        (
            &["-o", "StrictHostKeyChecking=yes"],
            "accept-new",
            "",
            REFUSED,
            REFUSED,
        ),
        (&[], "yes", "", REFUSED, REFUSED),
        (&[], "no", "", STORED, UNCHECKED),
        (&[], "", "no", STORED, REFUSED),
        (&[], "", "yes", STORED, REFUSED),
        // The flag is for all hosts, with every value.
        (
            &["--strict-host-key-checking=no"],
            "yes",
            "",
            STORED,
            UNCHECKED,
        ),
        (
            &["--strict-host-key-checking=yes"],
            "no",
            "",
            REFUSED,
            REFUSED,
        ),
        (
            &["--strict-host-key-checking=accept-new"],
            "yes",
            "",
            STORED,
            REFUSED,
        ),
        (
            &["--strict-host-key-checking=accept-new"],
            "no",
            "",
            STORED,
            REFUSED,
        ),
    ];
    let runs = cases
        .into_iter()
        .flat_map(|case| WAYS.map(|way| (case, way)));
    all(runs.map(|((options, own, target, unknown, changed), way)| async move {
        let network = Network::start().await;
        let line = |mode: &str| match mode {
            "" => String::new(),
            mode => format!("StrictHostKeyChecking {mode}"),
        };
        let own_lines = format!("{GOES_ON}\n {}", line(own));
        network.configure(&own_lines, "", &line(target));
        let mut failures = Vec::new();
        for (kind, stored, expected) in [
            ("unknown", String::new(), unknown),
            ("changed", network.bastion.line(&public(&new_key())), changed),
        ] {
            network.write(DEFAULT, &stored);
            network.bastion.log.lock().unwrap().clear();
            let (_, output) = network.jump(options, way).await;
            let stored = network.read(DEFAULT).contains(&network.bastion.key);
            let result = (network.bastion.was_used(), stored);
            if result != expected {
                failures.push(format!(
                    "{options:?} {way:?}, jump host {own:?}, target {target:?}, {kind} key: {result:?} instead of {expected:?}: {output}"
                ));
            }
        }
        failures
    }))
    .await;
}

/// The hops of a chain do not share a mode.
#[tokio::test(flavor = "multi_thread")]
async fn each_jump_host_of_a_chain_has_its_own_mode() {
    let network = Network::start().await;
    let args = ["-J", "bastion,inner", "-o", "StrictHostKeyChecking=no"];
    for way in WAYS {
        let args = [&args[..], way, &["true"]].concat();
        for (bastion, inner, uses_inner) in [("no", "yes", false), ("no", "no", true)] {
            network.configure(
                &format!("{GOES_ON}\n StrictHostKeyChecking {bastion}"),
                &format!("{GOES_ON}\n StrictHostKeyChecking {inner}"),
                "",
            );
            let hosts = [&network.bastion, &network.inner];
            let other = hosts.map(|host| host.line(&public(&new_key())));
            network.write(DEFAULT, &other.concat());
            network.inner.log.lock().unwrap().clear();
            let (success, output) = network.run(&args).await;
            assert_eq!(network.inner.was_used(), uses_inner, "{output}");
            assert_eq!(success, uses_inner, "{output}");
            assert!(network.bastion.was_used(), "{output}");
        }
    }
}

/// Every mode connects through the same code, also with the jump host in
/// ssh_config, which is the only way for pdsh.
#[tokio::test(flavor = "multi_thread")]
async fn every_mode_uses_the_settings_of_the_jump_host() {
    let modes = [
        "exec",
        "several",
        "stream",
        "interactive",
        "multiple interactive",
        "upload",
        "download",
        "ping",
        "pdsh",
        "stdio",
    ];
    all(modes.map(|mode| async move {
        let network = Network::start().await;
        let (payload, root) = (network.path("payload"), network.path(""));
        network.write("payload", "data");
        let args: &[&str] = match mode {
            "exec" => &["target", "true"],
            "several" => &["-H", "target", "true"],
            "stream" => &["-H", "target", "--stream", "true"],
            "interactive" => &["target"],
            "multiple interactive" => &["-H", "target", "interactive"],
            "upload" => &["-H", "target", "upload", &payload, "/tmp/unused"],
            "download" => &["-H", "target", "download", "/tmp/unused", &root],
            "ping" => &["-H", "target", "ping"],
            "pdsh" => &["--pdsh-compat", "-w", "target", "true"],
            _ => &["-W", "127.0.0.1:1", "target"],
        };
        let option = format!("UserKnownHostsFile={}", network.path(GIVEN));
        let mut failures = Vec::new();
        for (own, outcome) in [
            ("StrictHostKeyChecking yes", REFUSED),
            ("StrictHostKeyChecking accept-new", STORED),
        ] {
            network.configure(own, "", "ProxyJump bastion\n StrictHostKeyChecking no");
            let options: &[&str] = match mode {
                "pdsh" => &[],
                _ => &["-o", &option, "-o", "StrictHostKeyChecking=no"],
            };
            let (_, output) = network.run(&[options, args].concat()).await;
            let stored = network.read(DEFAULT).contains(&network.bastion.key);
            let result = (network.bastion.was_used(), stored);
            if result != outcome {
                failures.push(format!(
                    "{mode}, {own}: {result:?} instead of {outcome:?}: {output}"
                ));
            }
        }
        if network.read(GIVEN).contains(&network.bastion.key) {
            failures.push(format!("{mode}: the key is in the file of the destination"));
        }
        failures
    }))
    .await;
}

// -------------------------------------------------------------- trusted keys

/// The options for the file, and the name that a message uses.
fn file_options(network: &Network) -> [(Vec<String>, &'static str); 2] {
    let given = network.path(GIVEN);
    [
        (
            vec![format!("UserKnownHostsFile={given}")],
            "UserKnownHostsFile",
        ),
        (
            vec![
                format!("GlobalKnownHostsFile={given}"),
                format!("UserKnownHostsFile={}", network.path("empty")),
            ],
            "GlobalKnownHostsFile",
        ),
    ]
}

fn as_options<'a>(values: &'a [String], strict: &'a str) -> Vec<&'a str> {
    let mut options: Vec<_> = values.iter().flat_map(|value| ["-o", value]).collect();
    if !strict.is_empty() {
        options.extend(["-o", strict]);
    }
    options
}

/// The message names the option, the file, and where to set it instead.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_in_the_file_of_the_destination_is_unknown_for_a_jump_host() {
    let network = Network::start().await;
    for way in WAYS {
        for (values, keyword) in file_options(&network) {
            let both = [&network.bastion, &network.target].map(|host| host.line(&host.key));
            network.write(GIVEN, &both.concat());
            network.write("empty", "");
            network.write(DEFAULT, "");
            network.bastion.log.lock().unwrap().clear();

            let options = as_options(&values, "StrictHostKeyChecking=yes");
            let (success, output) = network.jump(&options, way).await;
            assert!(!success && !network.bastion.was_used(), "{output}");
            for part in [
                format!("-o {keyword} "),
                network.path(GIVEN),
                "'Host bastion'".to_owned(),
            ] {
                assert!(output.contains(&part), "{part}: {output}");
            }

            // The same with a wrong key in the file of the jump host.
            network.write(DEFAULT, &network.bastion.line(&public(&new_key())));
            let options = as_options(&values, "");
            let (success, output) = network.jump(&options, way).await;
            assert!(!success && !network.bastion.was_used(), "{output}");
            assert!(output.contains(&format!("-o {keyword} ")), "{output}");

            // The advice works.
            network.configure(&values.join("\n ").replace('=', " "), "", "");
            let options = as_options(&values, "StrictHostKeyChecking=yes");
            let (success, output) = network.jump(&options, way).await;
            assert!(success, "{output}");
            assert!(!output.contains("'Host bastion'"), "{output}");
            network.configure("", "", "");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_key_of_a_jump_host_is_stored_in_its_own_file() {
    let network = Network::start().await;
    let (bastion, target) = (&network.bastion, &network.target);
    for way in WAYS {
        for own in [DEFAULT, "own"] {
            for (values, _) in file_options(&network) {
                let given = if values.len() == 1 { GIVEN } else { "empty" };
                for file in [DEFAULT, "own", GIVEN, "empty"] {
                    network.write(file, "");
                }
                let line = format!("UserKnownHostsFile {}", network.path(own));
                network.configure(if own == DEFAULT { "" } else { &line }, "", "");
                let (success, output) = network.jump(&as_options(&values, ""), way).await;
                assert!(success, "{output}");
                assert_eq!(network.read(own), bastion.line(&bastion.key), "{output}");
                assert_eq!(network.read(given), target.line(&target.key), "{output}");
                assert!(!output.contains("'Host bastion'"), "{output}");
            }
        }
        // A file that keeps nothing does not switch the check off.
        network.configure("", "", "");
        network.write(DEFAULT, &bastion.line(&public(&new_key())));
        bastion.log.lock().unwrap().clear();
        let options = as_options(
            &["UserKnownHostsFile=/dev/null".into()],
            "StrictHostKeyChecking=no",
        )
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
        let options: Vec<_> = options.iter().map(String::as_str).collect();
        let (success, output) = network.jump(&options, way).await;
        assert!(!success && !bastion.was_used(), "{output}");
        assert!(output.contains("HAS CHANGED"), "{output}");
        assert!(output.contains("-o StrictHostKeyChecking "), "{output}");
    }
}

/// The start of the messages about a jump host that was refused.
const REFUSED_TEXT: &str = "Jump host 'bastion' is refused: ";

/// The files of the destination used to protect a jump host. A key that is new to
/// its own files is still refused if they have another one, or revoke it.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_key_that_a_file_of_the_destination_contradicts_is_refused() {
    let network = Network::start().await;
    let bastion = &network.bastion;
    let other = bastion.line(&public(&new_key()));
    let revoked = format!("@revoked {}", bastion.line(&bastion.key));
    for way in WAYS {
        for (values, keyword) in file_options(&network) {
            for (own, strict) in [
                ("", ""),
                ("StrictHostKeyChecking accept-new", ""),
                ("", "StrictHostKeyChecking=no"),
            ] {
                for line in [&other, &revoked] {
                    network.configure(own, "", "");
                    // Lines that begin with # count too.
                    network.write(GIVEN, &format!("# one\n\n# three\n{line}"));
                    network.write("empty", "");
                    network.write(DEFAULT, "");
                    bastion.log.lock().unwrap().clear();
                    let options = as_options(&values, strict);
                    let (success, output) = network.jump(&options, way).await;
                    assert!(!success && !bastion.was_used(), "{output}");
                    assert_eq!(network.read(DEFAULT), "", "{output}");
                    for part in [
                        format!("{}:4 (-o {keyword})", network.path(GIVEN)),
                        REFUSED_TEXT.to_owned(),
                    ] {
                        assert!(output.contains(&part), "{part}: {output}");
                    }

                    // The advice works: the own file decides once it has the key.
                    // A revoked key stays refused.
                    let is_revoked = line == &revoked;
                    let advice = format!("add the key to {}", network.path(DEFAULT));
                    assert_eq!(output.contains(&advice), !is_revoked, "{output}");
                    network.write(DEFAULT, &bastion.line(&bastion.key));
                    let (success, output) = network.jump(&options, way).await;
                    assert_eq!(success, !is_revoked, "{output}");
                    assert_eq!(bastion.was_used(), !is_revoked, "{output}");
                    assert_eq!(output.contains(REFUSED_TEXT), is_revoked, "{output}");
                    assert_eq!(output.contains(&network.path(GIVEN)), is_revoked);
                }
            }
        }
    }
}

/// `no` for the jump host accepts another key, as in OpenSSH, but not a revoked
/// one. The other key is not stored, or later runs would trust it.
#[tokio::test(flavor = "multi_thread")]
async fn an_unchecked_jump_host_is_refused_only_for_a_revoked_key() {
    let network = Network::start().await;
    let bastion = &network.bastion;
    let given = format!("UserKnownHostsFile={}", network.path(GIVEN));
    let known = bastion.line(&bastion.key);
    let other = bastion.line(&public(&new_key()));
    let other_type = bastion.line(&public(&ecdsa_key()));
    let revoked = format!("@revoked {known}");
    for way in WAYS {
        for (own, flag) in [
            ("StrictHostKeyChecking no", &[][..]),
            ("", &["--strict-host-key-checking=no"]),
        ] {
            network.configure(own, "", "");
            for (line, own, accepted, stored) in [
                ("", "", true, known.as_str()),
                (&other, "", true, ""),
                (&other_type, "", true, ""),
                (&other, &known, true, &known),
                (&revoked, "", false, ""),
                (&revoked, &known, false, &known),
            ] {
                network.write(GIVEN, line);
                network.write(DEFAULT, own);
                bastion.log.lock().unwrap().clear();
                let options = [&["-o", &given][..], flag].concat();
                let (success, output) = network.jump(&options, way).await;
                assert_eq!(success, accepted, "{line}: {output}");
                assert_eq!(bastion.was_used(), accepted, "{line}: {output}");
                assert_eq!(output.contains(REFUSED_TEXT), !accepted, "{output}");
                assert_eq!(network.read(DEFAULT), stored, "{line}: {output}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_without_another_key_for_the_jump_host_changes_nothing() {
    let network = Network::start().await;
    let (bastion, target) = (&network.bastion, &network.target);
    let other = public(&new_key());
    // The same name with another port is another host.
    let unrelated = format!(
        "{}127.0.0.1 {other}\nbastion {other}\n@revoked {}",
        target.line(&target.key),
        bastion.line(&other)
    );
    for way in WAYS {
        for (content, files) in [
            (Some(unrelated.as_str()), &["UserKnownHostsFile=given"][..]),
            (Some(""), &["UserKnownHostsFile=given"]),
            (None, &["UserKnownHostsFile=given"]),
            (None, &["UserKnownHostsFile=/dev/null"]),
            (None, &["UserKnownHostsFile=none"]),
            (
                Some(&bastion.line(&other)),
                &["UserKnownHostsFile=given", "GlobalKnownHostsFile=right"],
            ),
        ] {
            let _ = fs::remove_file(network.path(GIVEN));
            if let Some(content) = content {
                network.write(GIVEN, content);
            }
            network.write("right", &bastion.line(&bastion.key));
            network.write(DEFAULT, "");
            let files = files.iter().map(|file| {
                let file = file.replace("=given", &format!("={}", network.path(GIVEN)));
                file.replace("=right", &format!("={}", network.path("right")))
            });
            let files: Vec<_> = files.collect();
            let (success, output) = network.jump(&as_options(&files, ""), way).await;
            assert!(success, "{files:?} {output}");
            assert_eq!(network.read(DEFAULT), bastion.line(&bastion.key));
            assert!(!output.contains("'bastion'"), "{files:?} {output}");
        }
    }
}

/// As in OpenSSH, a known host that offers only a key of another type is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_key_of_another_type_than_in_the_file_is_refused() {
    let network = Network::start().await;
    let bastion = &network.bastion;
    for way in WAYS {
        for (values, keyword) in file_options(&network) {
            for strict in ["", "StrictHostKeyChecking=no"] {
                let line = bastion.line(&public(&ecdsa_key()));
                network.write(GIVEN, &format!("# one\n{line}"));
                network.write("empty", "");
                network.write(DEFAULT, "");
                bastion.log.lock().unwrap().clear();
                let options = as_options(&values, strict);
                let (success, output) = network.jump(&options, way).await;
                assert!(!success && !bastion.was_used(), "{output}");
                assert_eq!(network.read(DEFAULT), "", "{output}");
                for part in [
                    format!("{}:2 (-o {keyword})", network.path(GIVEN)),
                    format!("add the key to {}", network.path(DEFAULT)),
                    REFUSED_TEXT.to_owned(),
                    "of another type".to_owned(),
                ] {
                    assert!(output.contains(&part), "{part}: {output}");
                }
                network.write(DEFAULT, &bastion.line(&bastion.key));
                let (success, output) = network.jump(&options, way).await;
                assert!(success, "{output}");
                assert!(!output.contains(&network.path(GIVEN)), "{output}");
            }
        }
    }
}

/// A jump host with a key of each type is asked for the one that the file knows.
#[tokio::test(flavor = "multi_thread")]
async fn the_type_of_key_in_the_file_is_preferred_for_a_jump_host() {
    let ecdsa = ecdsa_key();
    let bastion = Host::with_two_keys(&ecdsa).await;
    let network = Network::start_with(bastion, Host::plain().await).await;
    let bastion = &network.bastion;
    let ed25519 = bastion.line(&bastion.key);
    let ecdsa = bastion.line(&public(&ecdsa));
    let other = bastion.line(&public(&ecdsa_key()));
    for way in WAYS {
        for (values, _) in file_options(&network) {
            for (given, own, lines, accepted, stored) in [
                ("", "", "", true, ed25519.as_str()),
                (&ecdsa, "", "", true, &ecdsa),
                (&other, "", "", false, ""),
                // What the jump host has in its own file comes first.
                (&ecdsa, &ed25519, "", true, &ed25519),
                (&ed25519, &ecdsa, "", true, &ecdsa),
                // Its own setting decides what is offered at all.
                (&ecdsa, "", "HostKeyAlgorithms ssh-ed25519", false, ""),
                (&ecdsa, "", "StrictHostKeyChecking no", true, &ecdsa),
            ] {
                network.configure(lines, "", "");
                network.write(GIVEN, given);
                network.write("empty", "");
                network.write(DEFAULT, own);
                bastion.log.lock().unwrap().clear();
                let (success, output) = network.jump(&as_options(&values, ""), way).await;
                let case = format!("{given:?} {own:?} {lines}: {output}");
                assert_eq!(success, accepted, "{case}");
                assert_eq!(bastion.was_used(), accepted, "{case}");
                assert_eq!(network.read(DEFAULT), stored, "{case}");
            }
        }
    }
}

/// Every mode refuses such a key. pdsh has no `-o`, so there the file can only
/// be the one of the jump host.
#[tokio::test(flavor = "multi_thread")]
async fn every_mode_refuses_a_contradicted_or_revoked_key() {
    let modes = [
        "exec",
        "several",
        "stream",
        "output-dir",
        "interactive",
        "multiple interactive",
        "upload",
        "download",
        "ping",
        "pdsh",
        "stdio",
    ];
    all(modes.map(|mode| async move {
        let network = Network::start().await;
        let bastion = &network.bastion;
        let (payload, root) = (network.path("payload"), network.path(""));
        let results = network.path("results");
        network.write("payload", "data");
        let args: &[&str] = match mode {
            "exec" => &["target", "true"],
            "several" => &["-H", "target", "true"],
            "stream" => &["-H", "target", "--stream", "true"],
            "output-dir" => &["-H", "target", "--output-dir", &results, "true"],
            "interactive" => &["target"],
            "multiple interactive" => &["-H", "target", "interactive"],
            "upload" => &["-H", "target", "upload", &payload, "/tmp/unused"],
            "download" => &["-H", "target", "download", "/tmp/unused", &root],
            "ping" => &["-H", "target", "ping"],
            "pdsh" => &["--pdsh-compat", "-w", "target", "true"],
            _ => &["-W", "127.0.0.1:1", "target"],
        };
        let given = network.path(GIVEN);
        let option = format!("UserKnownHostsFile={given}");
        let own = format!("UserKnownHostsFile {given}");
        let mut failures = Vec::new();
        for (line, text) in [
            (bastion.line(&public(&new_key())), "another key"),
            (bastion.line(&public(&ecdsa_key())), "another type"),
            (
                format!("@revoked {}", bastion.line(&bastion.key)),
                "revoked",
            ),
        ] {
            network.write(GIVEN, &line);
            let options: &[&str] = match mode {
                "pdsh" => &[],
                _ => &["-o", &option],
            };
            let own = if mode == "pdsh" { &own } else { "" };
            network.configure(own, "", "ProxyJump bastion");
            let (success, output) = network.run(&[options, args].concat()).await;
            let explained = output.matches(REFUSED_TEXT).count();
            let is_explained = match mode {
                "pdsh" => output.contains("CHANGED") || output.contains("REVOKED"),
                _ => explained == 1 && output.contains(text),
            };
            if success || bastion.was_used() || !is_explained {
                failures.push(format!("{mode}, {text}: {output}"));
            }
            if !network.read(DEFAULT).is_empty() || network.read(GIVEN) != line {
                failures.push(format!("{mode}, {text}: a key was stored"));
            }
        }
        failures
    }))
    .await;
}

/// `~`, tokens and variables stand for values of the jump host.
#[tokio::test(flavor = "multi_thread")]
async fn a_given_file_is_found_however_it_is_named() {
    let network = Network::start().await;
    let bastion = &network.bastion;
    let port = bastion.port;
    let other = bastion.line(&public(&new_key()));
    let (file, relative) = (format!("given.{port}"), "given.127.0.0.1");
    for (value, file) in [
        ("~/given.%p", &*file),
        ("%d/given.%p", &file),
        ("${HOME}/given.%h", relative),
        ("/dev/null ~/given.%h", relative),
        ("~/missing ~/given.%h", relative),
    ] {
        for option in ["UserKnownHostsFile", "GlobalKnownHostsFile"] {
            for (line, accepted) in [("", true), (&other, false)] {
                network.write(file, line);
                network.write(DEFAULT, "");
                bastion.log.lock().unwrap().clear();
                let option = format!("{option}={value}");
                let (success, output) = network.jump(&["-o", &option], WAYS[0]).await;
                assert_eq!(bastion.was_used(), accepted, "{option}: {output}");
                assert_eq!(success, accepted, "{option}: {output}");
                let place = format!("{}:1", network.path(file));
                assert_eq!(output.contains(&place), !accepted, "{output}");
            }
        }
    }
}

/// The destination is refused with such a file too. A named pipe without a
/// writer must not block the run. As for a destination, a jump host with
/// `StrictHostKeyChecking no` goes on without the file.
#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_is_refused_if_a_file_of_the_destination_cannot_be_read() {
    let network = Network::start().await;
    let bastion = &network.bastion;
    let known = bastion.line(&bastion.key);
    let pipe = network.work.root.join("pipe");
    nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRWXU).unwrap();
    fs::create_dir(network.path("directory")).unwrap();
    std::os::unix::fs::symlink("nowhere", network.path("dangling")).unwrap();
    // The same is true without a jump host.
    for file in [&network.path("pipe"), "/dev/zero"] {
        let option = format!("UserKnownHostsFile={file}");
        let (success, output) = network.run(&["-o", &option, "target", "true"]).await;
        assert!(!success && !network.target.was_used(), "{file}: {output}");
    }
    for way in WAYS {
        for file in ["pipe", "directory", "dangling"] {
            for (own, mode) in [
                ("", ""),
                (&known, ""),
                (&known, "StrictHostKeyChecking yes"),
            ] {
                network.configure(mode, "", "");
                network.write(DEFAULT, own);
                bastion.log.lock().unwrap().clear();
                let option = format!("UserKnownHostsFile={}", network.path(file));
                let (success, output) = network.jump(&["-o", &option], way).await;
                assert!(!success && !bastion.was_used(), "{file}: {output}");
                let place = format!("{} (-o UserKnownHostsFile)", network.path(file));
                for part in [REFUSED_TEXT, &place] {
                    assert!(output.contains(part), "{part}: {output}");
                }
                assert_eq!(network.read(DEFAULT), own, "{file}: {output}");
            }
            let given = format!("UserKnownHostsFile={}", network.path(file));
            for (option, is_reached) in [
                ("ForwardX11=no", false),
                // This is for all hosts.
                ("--strict-host-key-checking=no", true),
            ] {
                network.configure("StrictHostKeyChecking no", "", "");
                network.write(DEFAULT, "");
                bastion.log.lock().unwrap().clear();
                network.target.log.lock().unwrap().clear();
                let options = match is_reached {
                    true => vec!["-o", &given, option],
                    false => vec!["-o", &given, "-o", option],
                };
                let (success, output) = network.jump(&options, way).await;
                assert!(bastion.was_used(), "{file}: {output}");
                assert_eq!(success, is_reached, "{file}: {output}");
                assert_eq!(network.target.was_used(), is_reached, "{output}");
                assert!(!output.contains(REFUSED_TEXT), "{file}: {output}");
                let warning = "StrictHostKeyChecking is no, so bssh goes on without";
                assert_eq!(output.matches(warning).count(), 1, "{file}: {output}");
                // The own file of the jump host can be used.
                assert_eq!(network.read(DEFAULT), known, "{file}: {output}");
            }
        }
        // An entry that cannot be read is no reason once the key is known.
        for (own, mode, accepted) in [
            ("", "", false),
            (known.as_str(), "", true),
            ("", "StrictHostKeyChecking no", true),
        ] {
            network.configure(mode, "", "");
            network.write(DEFAULT, own);
            network.write(GIVEN, &bastion.line("ssh-ed25519 AAAA"));
            bastion.log.lock().unwrap().clear();
            let option = format!("UserKnownHostsFile={}", network.path(GIVEN));
            let (success, output) = network.jump(&["-o", &option], way).await;
            assert_eq!(success, accepted, "{output}");
            assert_eq!(bastion.was_used(), accepted, "{output}");
            assert_eq!(output.contains(REFUSED_TEXT), !accepted, "{output}");
        }
    }
}

/// With `CheckHostIP yes` of the jump host, the address counts like the name.
#[tokio::test(flavor = "multi_thread")]
async fn the_address_of_a_jump_host_is_looked_up_if_its_settings_say_so() {
    let network = Network::start().await;
    let bastion = &network.bastion;
    let other = bastion.line(&public(&new_key()));
    let revoked = format!("@revoked {}", bastion.line(&bastion.key));
    let given = format!("UserKnownHostsFile={}", network.path(GIVEN));
    let name = format!("[localhost]:{} {}\n", bastion.port, bastion.key);
    for way in WAYS {
        for (check, line, own, accepted) in [
            ("no", &other, "", true),
            ("yes", &other, "", false),
            ("yes", &revoked, "", false),
            // The jump host is known by its name.
            ("yes", &other, &name, true),
            ("yes", &revoked, &name, false),
        ] {
            network.configure(&format!("CheckHostIP {check}"), "", "");
            let config = network.read(".ssh/config");
            let config = config.replacen("HostName 127.0.0.1", "HostName localhost", 1);
            network.write(".ssh/config", &format!("AddressFamily inet\n{config}"));
            network.write(GIVEN, line);
            network.write(DEFAULT, own);
            bastion.log.lock().unwrap().clear();
            let (success, output) = network.jump(&["-o", &given], way).await;
            assert_eq!(success, accepted, "{check} {line} {own}: {output}");
            assert_eq!(bastion.was_used(), accepted, "{output}");
            assert_eq!(output.contains(REFUSED_TEXT), !accepted, "{output}");
        }
    }
}

/// The jump host and the destination with its name have their own files.
#[tokio::test(flavor = "multi_thread")]
async fn one_host_can_be_jump_host_and_destination_in_a_run() {
    let network = Network::start().await;
    let (bastion, target) = (&network.bastion, &network.target);
    let given = format!("UserKnownHostsFile={}", network.path(GIVEN));
    let args = [
        "-J",
        "bastion",
        "-o",
        &given,
        "-H",
        "bastion,target",
        "true",
    ];
    // The second run finds every key.
    for _ in 0..2 {
        let (success, output) = network.run(&args).await;
        assert!(success, "{output}");
        assert_eq!(
            network.read(DEFAULT),
            bastion.line(&bastion.key),
            "{output}"
        );
        let stored = network.read(GIVEN);
        let mut stored: Vec<_> = stored.split_inclusive('\n').collect();
        let mut expected = [bastion, target].map(|host| host.line(&host.key));
        stored.sort();
        expected.sort();
        assert_eq!(stored, expected, "{output}");
    }

    // A key that is revoked for the destination is revoked for the jump host.
    network.write(GIVEN, &format!("@revoked {}", bastion.line(&bastion.key)));
    bastion.log.lock().unwrap().clear();
    let (success, output) = network.run(&args).await;
    assert!(!success && !bastion.was_used(), "{output}");
    assert_eq!(output.matches(REFUSED_TEXT).count(), 1, "{output}");
}

/// Also for a later hop, and once for all hosts behind the same jump host.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_jump_host_is_explained_once_in_a_run() {
    const HOSTS: usize = 6;

    let network = Network::start().await;
    let hosts = add_targets(&network, HOSTS);
    network.write(GIVEN, &network.inner.line(&public(&new_key())));
    let given = format!("UserKnownHostsFile={}", network.path(GIVEN));
    let args = ["-J", "bastion,inner", "-o", &given, "-H", &hosts, "true"];
    let (success, output) = network.run(&args).await;
    assert!(!success, "{output}");
    assert!(network.bastion.was_used(), "{output}");
    assert!(!network.inner.was_used(), "{output}");
    let explained = output.matches("Jump host 'inner' is refused: ").count();
    assert_eq!(explained, 1, "{output}");
    // Each host has the reason in its result.
    let place = format!("{}:1 (-o UserKnownHostsFile)", network.path(GIVEN));
    assert_eq!(output.matches(&place).count(), 1 + HOSTS, "{output}");
}

/// `yes` in the block of the destination does not cover its jump hosts. OpenSSH
/// would ask about the new key, but bssh stores it, so it says that.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_jump_host_is_reported_if_only_the_destination_is_strict() {
    let network = Network::start().await;
    let (bastion, target) = (&network.bastion, &network.target);
    let line = |mode: &str| match mode {
        "" => String::new(),
        mode => format!("StrictHostKeyChecking {mode}"),
    };
    const TEXT: &str = "of jump host 'bastion' is accepted as new. StrictHostKeyChecking yes";
    for way in WAYS {
        for (own, of_target, options, reported) in [
            ("", "yes", &[][..], true),
            ("", "yes", &["-o", "Compression=no"], true),
            ("accept-new", "yes", &[], false),
            ("no", "yes", &[], false),
            ("", "accept-new", &[], false),
            ("", "", &[], false),
            ("", "yes", &["--strict-host-key-checking=accept-new"], false),
            ("", "yes", &["-o", "StrictHostKeyChecking=no"], false),
        ] {
            network.configure(&line(own), "", &line(of_target));
            network.write(DEFAULT, &target.line(&target.key));
            let (success, output) = network.jump(options, way).await;
            assert!(success, "{output}");
            assert_eq!(
                output.matches(TEXT).count(),
                usize::from(reported),
                "{own:?} {of_target:?} {options:?}: {output}"
            );
            assert!(network.read(DEFAULT).contains(&bastion.key), "{output}");
            let (success, output) = network.jump(options, way).await;
            assert!(success, "{output}");
            assert!(!output.contains(TEXT), "{output}");
        }
    }
}

/// Blocks of `count` more destinations with the address of `target`.
fn add_targets(network: &Network, count: usize) -> String {
    let port = network.target.port;
    let blocks: String = (0..count)
        .map(|index| format!("Host t{index}\n HostName 127.0.0.1\n Port {port}\n"))
        .collect();
    network.write(".ssh/config", &(blocks + &network.read(".ssh/config")));
    let hosts: Vec<_> = (0..count).map(|index| format!("t{index}")).collect();
    hosts.join(",")
}

/// The parts of the output before, on and after the alternate screen.
fn around_the_tui(output: &str) -> (String, String) {
    let (mut outside, mut inside) = (String::new(), String::new());
    for (index, part) in output.split("\x1b[?1049h").enumerate() {
        match part.split_once("\x1b[?1049l") {
            Some((shown, rest)) if index > 0 => {
                inside += shown;
                outside += rest;
            }
            _ => outside += part,
        }
    }
    (outside, inside)
}

/// A message for the user is neither lost with the screen of the TUI, nor drawn
/// into it, nor repeated for each host.
#[tokio::test(flavor = "multi_thread")]
async fn messages_about_a_jump_host_appear_once_in_the_tui_and_with_files() {
    const ACCEPTED: &str = "of jump host 'bastion' is accepted as new. StrictHostKeyChecking yes";
    const HOSTS: usize = 4;

    for (given, text) in [("", ACCEPTED), ("other", REFUSED_TEXT)] {
        for mode in ["tui", "--output-dir"] {
            let network = Network::start().await;
            let (bastion, target) = (&network.bastion, &network.target);
            let hosts = add_targets(&network, HOSTS);
            let config = network.read(".ssh/config");
            let strict = "Host t*\n StrictHostKeyChecking yes\n UserKnownHostsFile";
            let targets = network.path("targets");
            network.write(".ssh/config", &format!("{strict} {targets}\n{config}"));
            network.write("targets", &target.line(&target.key));
            let line = bastion.line(&public(&new_key()));
            network.write(GIVEN, if given.is_empty() { "" } else { &line });
            let option = format!("GlobalKnownHostsFile={}", network.path(GIVEN));
            let args = ["-J", "bastion", "-o", &option, "-H", &hosts];
            let directory = network.path("results");
            let (success, output) = if mode == "tui" {
                let command = network.command(&[&args[..], &["true"]].concat());
                let replies = vec![("All tasks completed", Reply::Type("q"))];
                let work = &network.work;
                let (success, output) = work.run_command_on_tty(command, replies).await;
                let (outside, inside) = around_the_tui(&output);
                assert!(inside.contains("All tasks completed"), "{output:?}");
                assert!(!inside.contains("ump host 'bastion' is"), "{output:?}");
                assert!(!inside.contains("Permanently added"), "{output:?}");
                (success, outside)
            } else {
                let args = [&args[..], &["--output-dir", &directory, "true"]].concat();
                network.run(&args).await
            };
            assert_eq!(success, given.is_empty(), "{output}");
            assert_eq!(output.matches(text).count(), 1, "{mode}: {output}");
            let added = output.matches("Permanently added").count();
            assert_eq!(added, usize::from(given.is_empty()), "{mode}: {output}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn known_hosts_command_is_not_asked_about_a_jump_host() {
    let network = Network::start().await;
    let (bastion, target) = (&network.bastion, &network.target);
    let script = |calls: &str| {
        format!(
            "#!/bin/sh\necho \"$1\" >> '{}'\ncat <<'END'\n{}{}END\n",
            network.path(calls),
            bastion.line(&bastion.key),
            target.line(&target.key)
        )
    };
    for name in ["lookup", "own-lookup"] {
        network.write(name, &script(&format!("{name}-calls")));
        let mode = fs::Permissions::from_mode(0o700);
        fs::set_permissions(network.path(name), mode).unwrap();
    }
    let option = format!("KnownHostsCommand={} %H", network.path("lookup"));
    let options = ["-o", &option, "-o", "StrictHostKeyChecking=yes"];
    for way in WAYS {
        network.configure("", "", "");
        network.write("lookup-calls", "");
        network.write(DEFAULT, "");
        bastion.log.lock().unwrap().clear();
        let (success, output) = network.jump(&options, way).await;
        assert!(!success && !bastion.was_used(), "{output}");
        assert_eq!(network.read("lookup-calls"), "", "{output}");
        assert!(output.contains("-o KnownHostsCommand "), "{output}");

        network.write("own-lookup-calls", "");
        let own = format!("KnownHostsCommand {} %H", network.path("own-lookup"));
        network.configure(&own, "", "");
        let (success, output) = network.jump(&options, way).await;
        assert!(success, "{output}");
        assert!(!network.read("lookup-calls").contains(&bastion.name()));
        assert!(network.read("own-lookup-calls").contains(&bastion.name()));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_of_a_jump_host_are_stored_as_its_own_settings_say() {
    let network = Network::start().await;
    let bastion = &network.bastion;
    let entries = |network: &Network| {
        let stored = network.read(DEFAULT);
        let lines = stored.lines().filter(|line| line.contains(&bastion.key));
        lines
            .map(|line| line.split(' ').next().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    for way in WAYS {
        for (option, own, hashed) in [
            ("HashKnownHosts=yes", "", false),
            ("HashKnownHosts=no", "HashKnownHosts yes", true),
        ] {
            network.write(DEFAULT, "");
            network.configure(own, "", "");
            let (success, output) = network.jump(&["-o", option], way).await;
            assert!(success, "{output}");
            let entries = entries(&network);
            assert_eq!(entries.len(), 1, "{output}");
            assert_eq!(entries[0].starts_with("|1|"), hashed, "{entries:?}");
        }
        // The name and the address are stored only with `CheckHostIP`.
        for (option, own, expected) in [
            ("CheckHostIP=yes", "", 1),
            ("CheckHostIP=no", "CheckHostIP yes", 2),
        ] {
            network.write(DEFAULT, "");
            network.configure(own, "", "");
            let config = network.read(".ssh/config");
            let config = config.replacen("HostName 127.0.0.1", "HostName localhost", 1);
            network.write(".ssh/config", &format!("AddressFamily inet\n{config}"));
            let (success, output) = network.jump(&["-o", option], way).await;
            assert!(success, "{output}");
            // Both names may be in one line.
            let names: Vec<_> = entries(&network)
                .iter()
                .flat_map(|names| names.split(','))
                .map(str::to_owned)
                .collect();
            assert_eq!(names.len(), expected, "{option} {names:?}: {output}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn algorithms_for_the_key_of_the_destination_do_not_limit_a_jump_host() {
    let target = Host::start(Mode::AcceptKey, ecdsa_key(), None).await;
    let network = Network::start_with(Host::plain().await, target).await;
    for way in WAYS {
        for (option, own, accepted) in [
            ("ecdsa-sha2-nistp256", "", true),
            ("ecdsa-sha2-nistp256", "ssh-ed25519", true),
            (
                "ecdsa-sha2-nistp256,ssh-ed25519",
                "ecdsa-sha2-nistp256",
                false,
            ),
        ] {
            let line = format!("HostKeyAlgorithms {own}");
            network.configure(if own.is_empty() { "" } else { &line }, "", "");
            let option = format!("HostKeyAlgorithms={option}");
            let (success, output) = network.jump(&["-o", &option], way).await;
            assert_eq!(success, accepted, "{option} {own}: {output}");
        }
    }

    // The authority of the jump host signs with Ed25519.
    let (key, ca) = (new_key(), new_key());
    let mut builder =
        Builder::new_with_random_nonce(&mut rand::rng(), key.public_key(), 0, u64::MAX).unwrap();
    builder.cert_type(CertType::Host).unwrap();
    builder.valid_principal("127.0.0.1").unwrap();
    let certificate = builder.sign(&ca).unwrap();
    let bastion = Host::start(Mode::AcceptKey, key, Some(certificate)).await;
    let network = Network::start_with(bastion, Host::plain().await).await;
    let authority = format!("@cert-authority {}", network.bastion.line(&public(&ca)));
    for way in WAYS {
        for (option, own, accepted) in [
            ("ecdsa-sha2-nistp256", "", true),
            (
                "ssh-ed25519",
                "CASignatureAlgorithms ecdsa-sha2-nistp256",
                false,
            ),
        ] {
            network.write(DEFAULT, &authority);
            network.configure(own, "", "");
            let option = format!("CASignatureAlgorithms={option}");
            let (success, output) = network.jump(&["-o", &option], way).await;
            assert_eq!(success, accepted, "{option} {own}: {output}");
        }

        // An authority in the file of the destination is named like a key.
        network.write(DEFAULT, "");
        network.write(GIVEN, &authority);
        network.configure("", "", "");
        let option = format!("UserKnownHostsFile={}", network.path(GIVEN));
        let options = ["-o", &option, "-o", "StrictHostKeyChecking=yes"];
        let (success, output) = network.jump(&options, way).await;
        assert!(!success, "{output}");
        assert!(output.contains("-o UserKnownHostsFile "), "{output}");
    }
}

/// Both lists count, so neither place can take a key off the other one.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_either_list_revokes_is_refused_for_a_jump_host() {
    let network = Network::start().await;
    network.write("with", &format!("{}\n", network.bastion.key));
    network.write("without", &format!("{}\n", public(&new_key())));
    let (with, without) = (network.path("with"), network.path("without"));
    for way in WAYS {
        for (option, own, accepted) in [
            (with.as_str(), "", false),
            (&with, "none", false),
            (&with, &without, false),
            (&without, &with, false),
            ("none", &with, false),
            ("/dev/null", &with, false),
            (&without, &without, true),
            (&without, "none", true),
            ("none", "", true),
        ] {
            // Also refused if nothing else is checked.
            for strict in ["yes", "no"] {
                let own = match own {
                    "" => String::new(),
                    list => format!("RevokedHostKeys {list}\n "),
                };
                let lines = [&network.bastion, &network.target].map(|host| host.line(&host.key));
                network.write(DEFAULT, &lines.concat());
                network.configure(&format!("{own}StrictHostKeyChecking {strict}"), "", "");
                network.bastion.log.lock().unwrap().clear();
                let revoked = format!("RevokedHostKeys={option}");
                let (_, output) = network.jump(&["-o", &revoked], way).await;
                assert_eq!(
                    network.bastion.was_used(),
                    accepted,
                    "{option} {own}: {output}"
                );
            }
        }
    }
}

// --------------------------------------------------------------------- login

/// The jump host uses its key although the option is about the password of the
/// destination.
#[tokio::test(flavor = "multi_thread")]
async fn login_methods_of_the_destination_are_not_those_of_a_jump_host() {
    let network = Network::start().await;
    for way in WAYS {
        for (option, own, other) in [
            (
                "PreferredAuthentications=password",
                "PreferredAuthentications password",
                "PreferredAuthentications=publickey",
            ),
            (
                "PubkeyAuthentication=no",
                "PubkeyAuthentication no",
                "PubkeyAuthentication=yes",
            ),
            (
                "PubkeyAcceptedAlgorithms=rsa-sha2-512",
                "PubkeyAcceptedAlgorithms rsa-sha2-512",
                "PubkeyAcceptedAlgorithms=ssh-ed25519",
            ),
        ] {
            for (option, own, bastion, target) in [
                (option, "", "key", "password fallback"),
                (other, own, "password fallback", "key"),
            ] {
                network.configure(own, "", "");
                for host in [&network.bastion, &network.target] {
                    host.log.lock().unwrap().clear();
                }
                let args = jump_args(&["--password", "-o", option], way);
                let mut command = network.command(&args);
                command.env("BSSH_PASSWORD", "fallback");
                let (success, output) = network.work.run_without_tty(command, Stdio::null()).await;
                assert!(success, "{option} {own}: {output}");
                assert_eq!(
                    network.bastion.events(),
                    [bastion, "jump"],
                    "{option} {own}"
                );
                assert_eq!(network.target.events(), [target, "exec"], "{option} {own}");
            }
        }
    }
}

/// Without a terminal, only the given password is left for a jump host that
/// refuses the key.
#[tokio::test(flavor = "multi_thread")]
async fn password_authentication_of_a_jump_host_is_its_own_setting() {
    let bastion = Host::start(Mode::Code, new_key(), None).await;
    let network = Network::start_with(bastion, Host::plain().await).await;
    for way in WAYS {
        for (option, own, accepted) in [
            ("PasswordAuthentication=no", "", true),
            (
                "PasswordAuthentication=yes",
                "PasswordAuthentication no",
                false,
            ),
        ] {
            network.configure(own, "", "");
            network.bastion.log.lock().unwrap().clear();
            let args = jump_args(&["--password", "-o", option], way);
            let mut command = network.command(&args);
            command.env("BSSH_PASSWORD", "fallback");
            let (success, output) = network.work.run_without_tty(command, Stdio::null()).await;
            assert_eq!(success, accepted, "{option} {own}: {output}");
            let log = network.bastion.events();
            let sent = log.contains(&"password fallback".to_owned());
            assert_eq!(sent, accepted, "{log:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_asks_as_its_own_settings_say() {
    let bastion = Host::start(Mode::Code, new_key(), None).await;
    let network = Network::start_with(bastion, Host::plain().await).await;
    // Each reply follows its own question.
    let wrong_then_right = ["1\n", "2\n", "123456\n"];
    for way in WAYS_ON_TTY {
        for (option, own, replies, accepted) in [
            (
                "KbdInteractiveAuthentication=no",
                "",
                &wrong_then_right[2..],
                true,
            ),
            (
                "KbdInteractiveAuthentication=yes",
                "KbdInteractiveAuthentication no\n PasswordAuthentication no",
                &[],
                false,
            ),
            ("NumberOfPasswordPrompts=1", "", &wrong_then_right, true),
            (
                "NumberOfPasswordPrompts=3",
                "NumberOfPasswordPrompts 1\n PasswordAuthentication no",
                &wrong_then_right[..1],
                false,
            ),
            // Nothing is asked, so no reply is needed.
            ("BatchMode=yes", "", &[], false),
            ("BatchMode=yes", "BatchMode no", &[], false),
            ("BatchMode=no", "BatchMode yes", &[], false),
        ] {
            network.configure(own, "", "");
            let args = jump_args(&["-o", option], way);
            let typed = replies.iter().map(|text| ("Code: ", Reply::Type(text)));
            let command = network.command(&args);
            let (success, screen) = network
                .work
                .run_command_on_tty(command, typed.collect())
                .await;
            assert_eq!(success, accepted, "{option} {own}: {screen}");
            assert_eq!(screen.matches("Code: ").count(), replies.len(), "{screen}");
            assert!(!screen.contains("assword: "), "{option} {own}: {screen}");
        }
    }
}

/// `--password` asks unless no host of the run may use a password.
#[tokio::test(flavor = "multi_thread")]
async fn the_password_is_not_asked_for_if_batch_mode_covers_the_jump_host() {
    let network = Network::start().await;
    for way in WAYS_ON_TTY {
        for (option, own, asked) in [
            ("BatchMode=yes", "BatchMode no", false),
            ("BatchMode=no", "BatchMode yes", true),
        ] {
            network.configure(own, "", "");
            let args = jump_args(&["--password", "-o", option], way);
            let replies = if asked { &["fallback\n"][..] } else { &[] };
            let typed = replies
                .iter()
                .map(|text| ("all hosts): ", Reply::Type(text)));
            let command = network.command(&args);
            let (success, screen) = network
                .work
                .run_command_on_tty(command, typed.collect())
                .await;
            assert!(success, "{option} {own}: {screen}");
            assert_eq!(screen.contains("Enter SSH password"), asked, "{screen}");
        }
    }
}

/// `--password` and the keys of the user go to a jump host only as far as these
/// options allow, although they stand on the command line.
#[tokio::test(flavor = "multi_thread")]
async fn batch_mode_and_identities_only_limit_what_a_jump_host_gets() {
    let bastion = Host::start(Mode::Code, new_key(), None).await;
    let network = Network::start_with(bastion, Host::plain().await).await;
    let bastion = &network.bastion;
    network.work.write_key(".ssh/id_ed25519", &new_key());
    for way in WAYS {
        for (option, own, expected) in [
            // The key that ssh_config names for it, and not the default one, then the
            // password.
            (
                "Compression=no",
                "",
                &["key", "password fallback", "jump"][..],
            ),
            ("BatchMode=yes", "", &["key"]),
            ("BatchMode=yes", "BatchMode no", &["key"]),
            (
                "IdentitiesOnly=yes",
                "",
                &["key", "password fallback", "jump"],
            ),
            ("IdentitiesOnly=yes", "BatchMode yes", &["key"]),
            (
                "IdentitiesOnly=yes",
                "BatchMode yes\n IdentitiesOnly no",
                &["key"],
            ),
        ] {
            network.configure(own, "", "");
            bastion.log.lock().unwrap().clear();
            let args = jump_args(&["--password", "-o", option], way);
            let mut command = network.command(&args);
            command.env("BSSH_PASSWORD", "fallback");
            let (_, output) = network.work.run_without_tty(command, Stdio::null()).await;
            assert_eq!(bastion.events(), expected, "{option} {own}: {output}");
        }
    }
}

/// Logins through a bastion depend on these options.
#[tokio::test(flavor = "multi_thread")]
async fn identities_of_the_command_line_are_offered_to_a_jump_host() {
    let network = Network::start().await;
    let identity = network.path("identity");
    let option = format!("IdentityFile={identity}");
    network.configure_with("", "", "", "");
    for way in WAYS {
        for options in [&["-i", &identity][..], &["-o", &option]] {
            network.bastion.log.lock().unwrap().clear();
            let (success, output) = network.jump(options, way).await;
            assert!(success, "{output}");
            assert_eq!(network.bastion.events(), ["key", "jump"], "{output}");
        }
    }
}

/// A cipher that only the option allows: both connections fail without it.
#[tokio::test(flavor = "multi_thread")]
async fn transport_options_reach_a_jump_host() {
    let network = Network::start().await;
    let common = format!(
        "IdentityFile {}\n ConnectTimeout 1",
        network.path("identity")
    );
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    network.configure_with("Compression no\n Ciphers aes128-ctr", "", "", &common);
    let config = network.read(".ssh/config");
    let bastion = format!("Port {}", network.bastion.port);
    let unanswered = format!("Port {}", silent.local_addr().unwrap().port());
    for way in WAYS {
        let options = ["-v", "-c", "aes256-ctr", "-o", "LogLevel=DEBUG"];
        let (success, output) = network.jump(&options, way).await;
        assert!(success, "{output}");
        let used = output.matches("cipher: aes256-ctr").count();
        assert!(used >= 2, "{output}");
        assert!(!output.contains("cipher: aes128-ctr"), "{output}");

        network.write(".ssh/config", &config.replacen(&bastion, &unanswered, 1));
        let (success, output) = network.jump(&["-o", "ConnectTimeout=2"], way).await;
        assert!(!success, "{output}");
        assert!(output.contains("2 seconds"), "{output}");
        network.write(".ssh/config", &config);
    }
}

/// `-o ProxyJump` names the way to the destination, and the jump host keeps the
/// `ProxyCommand` that ssh_config gives it.
#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_keeps_its_own_proxy_command() {
    let network = Network::start().await;
    let command = network.path("command");
    network.write("command", "#!/bin/sh\necho used >> \"$1\"\n");
    fs::set_permissions(&command, fs::Permissions::from_mode(0o700)).unwrap();
    let marker = network.path("marker");
    network.configure(&format!("ProxyCommand {command} {marker}"), "", "");
    for way in WAYS {
        network.write("marker", "");
        let args = [&["-o", "ProxyJump=bastion"][..], way, &["true"]].concat();
        let (success, output) = network.run(&args).await;
        // The command makes no connection.
        assert!(!success, "{output}");
        assert_eq!(network.read("marker"), "used\n", "{output}");
        assert!(!network.bastion.was_used(), "{output}");
    }
}
