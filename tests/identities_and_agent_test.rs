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

//! Which keys and which agent a login uses, with agents and servers of its own.

#![cfg(unix)]

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use russh::keys::signature::Signer as _;
use russh::keys::ssh_key::Signature;
use russh::keys::{Algorithm, PrivateKey};
use serde_json::json;

#[allow(dead_code)]
#[path = "common/bssh_server.rs"]
mod bssh_server;
#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/openssh.rs"]
mod openssh;
#[path = "common/unused_port.rs"]
mod unused_port;

use bssh_server::{Files, Server, USER, run};
use login_server::{Mode, RunningServer, new_key, start_recording_server};
use openssh::Agent;

const DENIED: &str = "Permission denied (publickey)";

/// The home of a user with the default key `default`, and with other keys.
struct Client {
    files: Files,
}

impl Client {
    fn new() -> Self {
        let files = Files::new();
        fs::create_dir(files.path("home/.ssh")).unwrap();
        files.set_mode("home/.ssh", 0o700);
        // Whoever runs this must not be asked.
        files.script("askpass", "echo asked >> \"$HOME/asked\"\nexit 1");
        let client = Self { files };
        for name in ["home/.ssh/id_ed25519", "named", "other"] {
            client.new_key(name, new_key());
        }
        client
    }

    /// The files `name` and `name.pub`.
    fn new_key(&self, name: &str, key: PrivateKey) {
        self.files
            .write(name, &key.to_openssh(Default::default()).unwrap());
        let public = key.public_key().to_openssh().unwrap();
        self.files.write(&format!("{name}.pub"), &public);
    }

    /// Answer every question with `answer`.
    fn answer(&self, answer: &str) {
        let script = format!("echo asked >> \"$HOME/asked\"\necho {answer}");
        self.files.script("askpass", &script);
    }

    /// How many questions there were since the last call.
    fn questions(&self) -> usize {
        let path = self.files.path("home/asked");
        let asked = fs::read_to_string(&path).unwrap_or_default();
        let _ = fs::remove_file(path);
        asked.lines().count()
    }

    /// A server in this process that takes only the key in the file `key`.
    async fn own_server(&self, key: &Path) -> RunningServer {
        let public = russh::keys::load_public_key(key.with_extension("pub")).unwrap();
        let server = start_recording_server(Mode::AcceptKey, new_key(), None).await;
        *server.only_key.lock().unwrap() = Some(public);
        server
    }

    fn default_key(&self) -> PathBuf {
        self.files.path("home/.ssh/id_ed25519")
    }

    /// A server that takes only the key in the file `key`.
    fn server(&self, key: &Path) -> Server {
        let files = Files::new();
        let public = fs::read_to_string(key.with_extension("pub")).unwrap();
        files.write("keys/tester/authorized_keys", &public);
        // Many logins fail here, and all of them come from one address.
        Server::start_with(files, json!({ "security": { "max_auth_attempts": 10000 } }))
    }

    /// An agent with the socket `NAME/agent.sock`.
    fn agent(&self, name: &str, keys: &[&str]) -> Agent {
        let directory = self.files.path(name);
        fs::create_dir(&directory).unwrap();
        let keys: Vec<_> = keys.iter().map(|key| self.files.path(key)).collect();
        let keys: Vec<_> = keys.iter().map(PathBuf::as_path).collect();
        Agent::start(&directory, &keys)
    }

    /// `ssh_config` with the hosts `here`, `there` and so on.
    fn configure(&self, servers: &[(&str, &Server)], settings: &str) {
        let ports = servers
            .iter()
            .map(|(name, server)| (*name, server.address.port()))
            .collect::<Vec<_>>();
        self.configure_ports(&ports, settings);
    }

    fn configure_ports(&self, ports: &[(&str, u16)], settings: &str) {
        let mut config = settings.to_string();
        for (name, port) in ports {
            config += &format!("\nHost {name}\n  HostName 127.0.0.1\n  Port {port}\n");
        }
        config += &format!(
            "\nHost *\n  User {USER}\n  StrictHostKeyChecking no\n  UserKnownHostsFile {}\n  GlobalKnownHostsFile /dev/null\n  PreferredAuthentications publickey\n",
            self.files.text("known_hosts")
        );
        self.files.write("ssh_config", &config);
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let mut bssh = Command::new(env!("CARGO_BIN_EXE_bssh"));
        self.files.isolate(&mut bssh);
        bssh.env("SSH_ASKPASS", self.files.path("askpass"))
            .env("SSH_ASKPASS_REQUIRE", "force")
            .args(["-F", "ssh_config"])
            .args(arguments);
        bssh
    }

    /// The status and the messages of a run.
    fn run(&self, arguments: &[&str]) -> (Option<i32>, String) {
        self.run_with(arguments, &[])
    }

    fn run_with(&self, arguments: &[&str], environment: &[(&str, &Path)]) -> (Option<i32>, String) {
        let mut command = self.command(arguments);
        command.envs(environment.iter().copied());
        let (code, stdout, stderr) = run(command);
        (code, format!("{arguments:?}: {code:?}\n{stdout}{stderr}"))
    }

    fn was_asked(&self) -> bool {
        self.files.path("home/asked").exists()
    }
}

/// As with ssh, the default keys are only there for users who name none.
#[test]
fn default_keys_are_only_used_if_no_other_key_is_named() {
    let client = Client::new();
    let server = client.server(&client.default_key());
    client.configure(&[("here", &server)], "");

    for options in [
        &[][..],
        &["-i", "home/.ssh/id_ed25519"],
        &["-i", "named", "-i", "home/.ssh/id_ed25519"],
        &["-o", "IdentitiesOnly=yes"],
        // A certificate is no key.
        &["-o", "CertificateFile=missing-cert.pub"],
    ] {
        let (code, shown) = client.run(&[options, &["here", "echo reached"]].concat());
        assert_eq!(code, Some(0), "{shown}");
        assert!(shown.contains("reached"), "{shown}");
    }

    // An option without its file is as good as none, and a setting is not.
    let (code, shown) = client.run(&["-i", "missing", "here", "echo reached"]);
    assert_eq!(code, Some(0), "{shown}");
    let warning = "Warning: Identity file missing not accessible: No such file or directory.";
    assert_eq!(shown.matches(warning).count(), 1, "{shown}");

    client.files.write("upload", "content");
    for options in [
        &["-i", "named"][..],
        &["-i", "missing", "-i", "named"],
        &["-o", "IdentityFile=named"],
        &["-o", "IdentityFile=none", "-o", "IdentityFile=named"],
        &["-o", "IdentityFile=missing"],
        &["-o", "ControlMaster=auto", "-S", "control", "-i", "named"],
    ] {
        let (code, shown) = client.run(&[options, &["here", "echo reached"]].concat());
        assert_eq!(code, Some(255), "{shown}");
        let named = if options.contains(&"IdentityFile=missing") {
            "missing (not accessible)"
        } else {
            "named"
        };
        let line = shown
            .lines()
            .find(|line| line.starts_with("bssh: Files of keys that were tried: "))
            .unwrap_or_else(|| panic!("{shown}"));
        assert!(line.contains(named), "{shown}");
        assert!(line.contains(".ssh/id_ed25519"), "{shown}");
    }
    // All other ways to connect.
    for arguments in [
        &["-i", "named", "-H", "here", "echo reached"][..],
        &["-i", "named", "-H", "here", "upload", "upload", "/tmp/"],
        &["-i", "named", "-H", "here", "ping"],
        &["-i", "named", "-W", "127.0.0.1:1", "here"],
        &["-i", "named", "-s", "here", "sftp"],
    ] {
        let (code, shown) = client.run(arguments);
        assert_ne!(code, Some(0), "{shown}");
        assert!(shown.contains("that were tried: "), "{shown}");
    }

    // The same in the two files of settings.
    client.configure(&[("here", &server)], "Host here\n  IdentityFile named\n");
    let (code, shown) = client.run(&["here", "true"]);
    assert_eq!(code, Some(255), "{shown}");
    assert!(shown.contains(DENIED), "{shown}");
    client.configure(&[("here", &server)], "");
    for (key, expected) in [("named", false), ("home/.ssh/id_ed25519", true)] {
        client.files.write(
            "config.yaml",
            &format!(
                "clusters:\n  one:\n    nodes: [here]\n    ssh_key: {}\n",
                client.files.text(key)
            ),
        );
        let arguments = ["--config", "config.yaml", "--cluster", "one", "true"];
        let (code, shown) = client.run(&arguments);
        assert_eq!(code == Some(0), expected, "{shown}");
        assert_eq!(shown.contains("that were tried: "), !expected, "{shown}");
    }
}

/// A key for the destination does not say with which one to log in to a jump host.
#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_keeps_the_default_keys_until_a_key_is_named_for_it() {
    let client = Client::new();
    let jump = client.own_server(&client.default_key()).await;
    let server = client.server(&client.files.path("named"));
    let ports = [("jump", jump.port), ("here", server.address.port())];
    for (settings, expected) in [
        ("", true),
        ("Host here\n  IdentityFile named\n", true),
        ("Host jump\n  IdentityFile other\n", false),
        ("Host jump\n  IdentityFile none\n", false),
        ("Host jump\n  IdentityFile home/.ssh/id_ed25519\n", true),
    ] {
        client.configure_ports(&ports, settings);
        for key in [&["-i", "named"][..], &["-o", "IdentityFile=named"]] {
            let (code, shown) = client.run(&[key, &["-J", "jump", "here", "true"]].concat());
            assert_eq!(code == Some(0), expected, "{settings}{shown}");
        }
    }
}

/// Every form of `IdentityAgent`, for a destination and for a jump host.
#[tokio::test(flavor = "multi_thread")]
async fn identity_agent_selects_the_agent() {
    let client = Client::new();
    let server = client.own_server(&client.files.path("named")).await;
    let usual = client.agent("usual", &["other"]);
    let own = client.agent("own", &["named"]);
    let directory = client.files.path("own");
    let home = client.files.path("home");
    std::os::unix::fs::symlink(&own.socket, home.join("agent-here")).unwrap();
    let environment = [
        ("SSH_AUTH_SOCK", usual.socket.as_path()),
        ("OWN", &own.socket),
        ("OWN_DIRECTORY", &directory),
    ];
    let path = own.socket.to_str().unwrap();
    client.configure_ports(&[("here", server.port)], "");
    for (agent, expected) in [
        (path, true),
        ("$OWN", true),
        ("${OWN_DIRECTORY}/agent.sock", true),
        ("~/agent-%n", true),
        ("SSH_AUTH_SOCK", false),
        ("$SSH_AUTH_SOCK", false),
        ("none", false),
        ("$NEVER_SET", false),
        ("/nonexistent/agent", false),
    ] {
        let option = format!("IdentityAgent={agent}");
        let (code, shown) = client.run_with(&["-o", &option, "here", "true"], &environment);
        assert_eq!(code, Some(if expected { 0 } else { 255 }), "{shown}");
        assert!(!shown.contains("nsupported"), "{shown}");
        client.configure_ports(
            &[("here", server.port)],
            &format!("Host here\n  {option}\n"),
        );
        let (code, shown) = client.run_with(&["-H", "here", "true"], &environment);
        assert_eq!(code == Some(0), expected, "{agent}: {shown}");
        client.configure_ports(&[("here", server.port)], "");
    }

    // Another agent never takes the place of one that cannot be reached.
    let environment = [("SSH_AUTH_SOCK", own.socket.as_path())];
    for agent in ["none", "/nonexistent/agent", "$NEVER_SET"] {
        let option = format!("IdentityAgent={agent}");
        let options = ["-v", "-o", &option, "-i", "other", "here", "true"];
        let (code, shown) = client.run_with(&options, &environment);
        assert_eq!(code, Some(255), "{shown}");
        let message = "ssh_get_authentication_socket: No such file or directory";
        let is_told = agent.starts_with('/');
        assert_eq!(
            shown.matches(message).count(),
            usize::from(is_told),
            "{shown}"
        );
        // As with ssh, only `-v` tells that.
        let (_, shown) = client.run_with(&options[1..], &environment);
        assert!(!shown.contains(message), "{shown}");
    }

    let jump = client.own_server(&client.files.path("named")).await;
    let ports = [("jump", jump.port), ("here", server.port)];
    let environment = [("SSH_AUTH_SOCK", usual.socket.as_path())];
    for (of_jump, of_host, expected) in [
        (path, path, true),
        (path, "none", false),
        ("none", path, false),
    ] {
        client.configure_ports(
            &ports,
            &format!(
                "Host jump\n  IdentityAgent {of_jump}\nHost here\n  IdentityAgent {of_host}\n"
            ),
        );
        let (code, shown) = client.run_with(&["-J", "jump", "here", "true"], &environment);
        assert_eq!(code == Some(0), expected, "{of_jump} {of_host}: {shown}");
    }
}

/// The key that a login adds goes to the agent that the login uses.
#[test]
fn keys_are_added_to_the_agent_of_identity_agent() {
    let client = Client::new();
    let server = client.server(&client.default_key());
    let usual = client.agent("usual", &[]);
    let own = client.agent("own", &[]);
    client.configure(&[("here", &server)], "AddKeysToAgent yes\n");
    let option = format!("IdentityAgent={}", own.socket.display());
    let environment = [("SSH_AUTH_SOCK", usual.socket.as_path())];
    let (code, shown) = client.run_with(&["-o", &option, "here", "true"], &environment);
    assert_eq!(code, Some(0), "{shown}");
    for (agent, expected) in [(&own, true), (&usual, false)] {
        let output = Command::new("/usr/bin/ssh-add")
            .env_clear()
            .env("SSH_AUTH_SOCK", &agent.socket)
            .arg("-L")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(output.status.success(), expected, "{output:?}");
    }
}

/// The commands of a login get its agent, and a proxy command does not.
#[test]
fn a_command_of_the_login_gets_its_agent() {
    let client = Client::new();
    let server = client.server(&client.default_key());
    let script = "echo \"for host keys $SSH_AUTH_SOCK.\" >> \"$HOME/log\"";
    client.files.script("host-keys", script);
    client.configure(
        &[("here", &server)],
        &format!(
            "PermitLocalCommand yes\nLocalCommand echo \"agent $SSH_AUTH_SOCK.\"\nKnownHostsCommand {}\n",
            client.files.text("host-keys")
        ),
    );
    let environment = [("SSH_AUTH_SOCK", Path::new("/usual"))];
    for (option, expected) in [
        ("IdentityAgent=/own", "agent /own."),
        ("IdentityAgent=none", "agent ."),
        ("IdentityAgent=SSH_AUTH_SOCK", "agent /usual."),
    ] {
        let (code, shown) = client.run_with(&["-o", option, "here", "true"], &environment);
        assert_eq!(code, Some(0), "{shown}");
        assert!(shown.contains(expected), "{shown}");
        let log = client.files.path("home/log");
        let shown = fs::read_to_string(&log).unwrap();
        fs::remove_file(log).unwrap();
        let expected = expected.replace("agent", "for host keys");
        assert!(shown.lines().all(|line| line == expected), "{shown}");
    }
}

/// `ForwardAgent yes` forwards the agent of `IdentityAgent`, and nothing without it.
#[test]
#[cfg(target_os = "linux")]
fn the_agent_of_identity_agent_is_forwarded() {
    let client = Client::new();
    let usual = client.agent("usual", &["other"]);
    let own = client.agent("own", &["named"]);
    let directory = client.files.path("sshd");
    fs::create_dir(&directory).unwrap();
    let host_key = client.files.path("host");
    let keys = client.files.path("home/.ssh/id_ed25519.pub");
    let Some(sshd) = openssh::Sshd::start(&directory, &[&host_key], &keys, "") else {
        return;
    };
    client.files.write(
        "ssh_config",
        &format!(
            "Host jump here\n  HostName 127.0.0.1\n  Port {}\n  User {}\n  StrictHostKeyChecking no\n  UserKnownHostsFile {}\n  GlobalKnownHostsFile /dev/null\n",
            sshd.port,
            openssh::Sshd::user(),
            client.files.text("known_hosts")
        ),
    );
    let public = |name: &str| {
        let text = fs::read_to_string(client.files.path(&format!("{name}.pub"))).unwrap();
        text.split(' ').nth(1).unwrap().trim().to_string()
    };
    let (of_usual, of_own) = (public("other"), public("named"));
    let usual_path = usual.socket.to_str().unwrap();
    let own_path = own.socket.to_str().unwrap();
    let environment = [("SSH_AUTH_SOCK", usual.socket.as_path())];
    for (forward, agent, expected) in [
        ("yes", own_path, Some(&of_own)),
        ("yes", "SSH_AUTH_SOCK", Some(&of_usual)),
        ("yes", "none", None),
        ("yes", "/nonexistent/agent", None),
        (usual_path, own_path, Some(&of_usual)),
        (usual_path, "none", None),
        ("$SSH_AUTH_SOCK", own_path, Some(&of_own)),
    ] {
        for way in [&[][..], &["-J", "jump"]] {
            let forward = format!("ForwardAgent={forward}");
            let agent = format!("IdentityAgent={agent}");
            let command = "echo socket=$SSH_AUTH_SOCK.; ssh-add -L";
            let options = ["-o", &forward, "-o", &agent];
            let arguments = [&options[..], way, &["here", command]].concat();
            let (_, shown) = client.run_with(&arguments, &environment);
            assert_eq!(shown.contains("socket=."), expected.is_none(), "{shown}");
            for key in [&of_usual, &of_own] {
                assert_eq!(shown.contains(key), expected == Some(key), "{shown}");
            }
        }
    }
}

/// The agent has the key without its passphrase, so nobody is asked for that.
#[test]
fn a_key_that_the_agent_holds_needs_no_passphrase() {
    let client = Client::new();
    let server = client.server(&client.files.path("named"));
    client.configure(&[("here", &server)], "");
    // The agent gets the keys before they have a passphrase.
    let agent = client.agent("own", &["named"]);
    openssh::encrypt(&client.files.path("other"), "secret");
    let environment = [("SSH_AUTH_SOCK", agent.socket.as_path())];
    let login = |options: &[&str]| {
        for more in [&[][..], &["-o", "IdentitiesOnly=yes"]] {
            let arguments = [options, more, &["here", "true"]].concat();
            let (code, shown) = client.run_with(&arguments, &environment);
            assert_eq!(code, Some(0), "{shown}");
            assert!(!client.was_asked(), "{shown}");
        }
    };
    openssh::encrypt(&client.files.path("named"), "secret");
    login(&["-i", "named"]);
    // A key that the agent does not hold is not needed.
    login(&["-i", "other", "-i", "named"]);
    // The file itself shows its public key.
    fs::rename(client.files.path("named.pub"), client.files.path("away")).unwrap();
    login(&["-i", "named"]);
    fs::rename(client.files.path("away"), client.files.path("named.pub")).unwrap();
    // The same for a default key.
    for name in ["", ".pub"] {
        let from = client.files.path(&format!("named{name}"));
        fs::copy(
            from,
            client.files.path(&format!("home/.ssh/id_ed25519{name}")),
        )
        .unwrap();
    }
    login(&[]);

    // Without the agent, there is a question.
    let (code, shown) = client.run(&["-i", "named", "here", "true"]);
    assert_eq!(code, Some(255), "{shown}");
    assert!(client.was_asked(), "{shown}");
}

/// Servers count the keys that they refuse, so a key has to come at the same place as
/// with ssh. The orders here are those of OpenSSH 10.3.
#[test]
fn keys_are_offered_in_the_order_of_openssh() {
    let client = Client::new();
    let last = client.default_key();
    for name in ["first", "second", "third", "agent1", "agent2"] {
        client.new_key(name, new_key());
    }
    client.new_key("home/.ssh/id_rsa", openssh::rsa_key(2048));
    let curve = russh::keys::EcdsaCurve::NistP256;
    let ecdsa = PrivateKey::random(&mut rand::rng(), Algorithm::Ecdsa { curve }).unwrap();
    client.new_key("home/.ssh/id_ecdsa", ecdsa);
    let first_agent = client.agent("one", &["agent1", "second"]);
    let only_key = client.agent("two", &["agent1", "third"]);
    openssh::certify(&client.files.path("third"), &client.files.path("other"));
    let with_certificate = client.agent("three", &["third", "agent1"]);
    let turned = client.agent("four", &["agent2", "second", "first"]);
    let other_default = client.agent("five", &["agent1", "home/.ssh/id_ecdsa"]);

    let directory = client.files.path("sshd");
    fs::create_dir(&directory).unwrap();
    let Some(sshd) = openssh::Sshd::start(
        &directory,
        &[&client.files.path("host")],
        &last.with_extension("pub"),
        "MaxAuthTries 100",
    ) else {
        return;
    };
    let names = [
        "first",
        "second",
        "third",
        "agent1",
        "agent2",
        "home/.ssh/id_rsa",
        "home/.ssh/id_ecdsa",
        "home/.ssh/id_ed25519",
    ];
    let names = names.map(|name| {
        let public = client.files.path(&format!("{name}.pub"));
        let key = russh::keys::load_public_key(public).unwrap();
        let name = match name.rsplit('/').next().unwrap() {
            "id_ed25519" => "last",
            name => name.trim_start_matches("id_"),
        };
        (key.fingerprint(Default::default()).to_string(), name)
    });
    let offered = |log: &str| {
        let offers = log.lines().filter_map(|line| {
            let line = line.split_once("ed publickey for ")?.1;
            let (_, key) = line.split_once(" ssh2: ")?;
            let (_, name) = names.iter().find(|(print, _)| key.contains(print))?;
            let is_certificate = key.contains("-CERT ");
            Some(format!(
                "{name}{}",
                if is_certificate { "-cert" } else { "" }
            ))
        });
        offers.collect::<Vec<_>>().join(" ")
    };
    let last = last.to_str().unwrap();
    let one = Some(&first_agent);
    for (options, settings, agent, expected) in [
        // The usual files, and with an agent.
        (&[][..], "", None, "rsa ecdsa last"),
        (&[], "", one, "agent1 second rsa ecdsa last"),
        (&[], "", Some(&other_default), "ecdsa agent1 rsa last"),
        // Named files that the agent holds, all other keys of the agent, and the rest.
        (
            &["-i", "first", "-i", last],
            "",
            one,
            "agent1 second first last",
        ),
        (
            &["-i", "first", "-i", "second", "-i", last],
            "",
            one,
            "second agent1 first last",
        ),
        // Those that the agent holds come in its order.
        (
            &["-i", "first", "-i", "second", "-i", last],
            "",
            Some(&turned),
            "second first agent2 last",
        ),
        (
            &["-i", "first", "-i", "third", "-i", "second", "-i", last],
            "IdentitiesOnly yes\n",
            Some(&turned),
            "second first third third-cert last",
        ),
        // The command line comes before the file, in its own order.
        (
            &["-i", "first"],
            "IdentityFile second\nIdentityFile home/.ssh/id_ed25519\n",
            None,
            "first second last",
        ),
        (
            &[
                "-o",
                "IdentityFile=first",
                "-i",
                "second",
                "-oIdentityFile=third",
            ],
            "IdentityFile home/.ssh/id_ed25519\n",
            None,
            "first second third third-cert last",
        ),
        // A certificate that belongs to a file comes after its key.
        (
            &["-i", "third", "-i", last],
            "",
            None,
            "third third-cert last",
        ),
        (
            &["-i", "third", "-i", last],
            "",
            Some(&only_key),
            "third agent1 third-cert last",
        ),
        (
            &["-i", "third", "-i", last],
            "",
            Some(&with_certificate),
            "third third-cert agent1 last",
        ),
        // One that is named comes first.
        (
            &["-i", "first", "-i", "third", "-i", last],
            "CertificateFile third-cert.pub\n",
            Some(&only_key),
            "third-cert third agent1 first last",
        ),
    ] {
        client.configure_ports(&[("here", sshd.port)], settings);
        let user = openssh::Sshd::user();
        for mode in [&["here"][..], &["-H", "here"]] {
            let before = sshd.log().len();
            let login = ["-l", &user][..].to_vec();
            let arguments = [options, &login, mode, &["true"]].concat();
            let environment = agent.map(|agent| ("SSH_AUTH_SOCK", agent.socket.as_path()));
            let (_, shown) = client.run_with(&arguments, environment.as_slice());
            assert_eq!(offered(&sshd.log()[before..]), expected, "{shown}");
        }
    }
}

/// As with ssh, an RSA key is one attempt, with the first algorithm that both sides
/// know, from a file and from the agent.
#[tokio::test(flavor = "multi_thread")]
async fn an_rsa_key_is_offered_once() {
    let client = Client::new();
    client.new_key("rsa", openssh::rsa_key(2048));
    let agent = client.agent("own", &["rsa"]);
    let server = client.own_server(&client.files.path("named")).await;
    client.configure_ports(&[("here", server.port)], "");
    let public = russh::keys::load_public_key(client.files.path("rsa.pub")).unwrap();
    for (options, expected) in [
        (&[][..], "rsa-sha2-512"),
        (
            &["-o", "PubkeyAcceptedAlgorithms=rsa-sha2-256,ssh-ed25519"],
            "rsa-sha2-256",
        ),
    ] {
        for environment in [&[][..], &[("SSH_AUTH_SOCK", agent.socket.as_path())]] {
            server.offers.lock().unwrap().clear();
            let arguments = [options, &["-i", "rsa", "-i", "named", "here", "true"]].concat();
            let (code, shown) = client.run_with(&arguments, environment);
            assert_eq!(code, Some(0), "{shown}");
            let offers = server.offers.lock().unwrap();
            let offers = offers.iter().filter(|(key, _)| key == &public);
            let algorithms: Vec<_> = offers.map(|(_, algorithm)| algorithm.as_str()).collect();
            assert_eq!(algorithms, [expected], "{shown}");
        }
    }
}

/// As with ssh, nobody is asked for the passphrase of a key that the server does not
/// take.
#[tokio::test(flavor = "multi_thread")]
async fn the_passphrase_is_asked_for_after_the_server_takes_the_key() {
    let client = Client::new();
    client.answer("secret");
    openssh::certify(&client.files.path("named"), &client.files.path("other"));
    openssh::encrypt(&client.files.path("named"), "secret");
    client.new_key("pem", openssh::rsa_key(2048));
    openssh::write_as_pkcs8(&client.files.path("pem"), "secret");
    let other = client.own_server(&client.files.path("other")).await;
    let named = client.own_server(&client.files.path("named")).await;
    let pem = client.own_server(&client.files.path("pem")).await;
    let ports = [
        ("other", other.port),
        ("named", named.port),
        ("pem", pem.port),
    ];
    client.configure_ports(&ports, "");
    let keys = ["-i", "named", "-i", "pem", "-i", "other"];
    for (host, questions) in [("other", 0), ("named", 1), ("pem", 1)] {
        for mode in [&[host][..], &["-H", host]] {
            let (code, shown) = client.run(&[&keys, mode, &["true"]].concat());
            assert_eq!(code, Some(0), "{shown}");
            assert_eq!(client.questions(), questions, "{host}: {shown}");
        }
    }
    // Nobody can be asked, so these keys are no use, and take no attempt.
    let offers = std::mem::take(&mut *other.offers.lock().unwrap());
    assert!(offers.len() > 6, "{offers:?}");
    let arguments = [&keys[..], &["-o", "BatchMode=yes", "other", "true"]].concat();
    let (code, shown) = client.run(&arguments);
    assert_eq!(code, Some(0), "{shown}");
    assert_eq!(client.questions(), 0, "{shown}");
    let public = russh::keys::load_public_key(client.files.path("other.pub")).unwrap();
    let offers = other.offers.lock().unwrap().clone();
    assert!(offers.iter().all(|(key, _)| key == &public), "{offers:?}");

    // The public key of another file: the server takes it, and nobody can sign.
    fs::copy(client.files.path("other.pub"), client.files.path("pem.pub")).unwrap();
    let (code, shown) = client.run(&["-i", "pem", "-i", "named", "other", "true"]);
    assert_eq!(code, Some(255), "{shown}");
    assert_eq!(client.questions(), 1, "{shown}");
    assert!(shown.contains("does not belong to"), "{shown}");
    assert!(shown.contains(DENIED), "{shown}");
}

/// The first host adds the key to the agent, and the others wait for that.
#[tokio::test(flavor = "multi_thread")]
async fn parallel_hosts_ask_once_for_a_key_that_is_added_to_the_agent() {
    let client = Client::new();
    client.answer("secret");
    openssh::encrypt(&client.files.path("named"), "secret");
    let server = client.own_server(&client.files.path("named")).await;
    let ports = ["one", "two", "three", "four"].map(|name| (name, server.port));
    let agent = client.agent("own", &[]);
    let environment = [("SSH_AUTH_SOCK", agent.socket.as_path())];
    client.configure_ports(&ports, "AddKeysToAgent yes\nIdentityFile named\n");
    let (code, shown) = client.run_with(&["-H", "one,two,three,four", "true"], &environment);
    assert_eq!(code, Some(0), "{shown}");
    assert_eq!(client.questions(), 1, "{shown}");
    assert_eq!(server.users.lock().unwrap().len(), 4, "{shown}");
}

/// An agent that answers as a test wants.
struct ScriptedAgent {
    socket: PathBuf,
    /// How often it was asked for its keys.
    listings: Arc<AtomicUsize>,
}

impl ScriptedAgent {
    /// It answers the request for its keys with `listing`, signs with `signer`, and
    /// `pause` comes before each answer.
    fn start(
        directory: &Path,
        listing: Vec<u8>,
        signer: Option<&PrivateKey>,
        pause: Duration,
    ) -> Self {
        let socket = directory.join("scripted.sock");
        let _ = fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let listings = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&listings);
        let signer = signer.cloned();
        // It ends with the test, which waits for every program that could use it.
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let (listing, signer) = (listing.clone(), signer.clone());
                let count = Arc::clone(&count);
                std::thread::spawn(move || {
                    let mut length = [0; 4];
                    while stream.read_exact(&mut length).is_ok() {
                        let mut request = vec![0; u32::from_be_bytes(length) as usize];
                        stream.read_exact(&mut request).unwrap();
                        let answer = match request[0] {
                            11 => {
                                count.fetch_add(1, Ordering::SeqCst);
                                listing.clone()
                            }
                            13 => signer.as_ref().map_or(vec![5], |key| sign(key, &request)),
                            _ => vec![5],
                        };
                        std::thread::sleep(pause);
                        if stream.write_all(&string(&answer)).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Self { socket, listings }
    }
}

/// `text` with its length in front, as in every message of SSH.
fn string(text: &[u8]) -> Vec<u8> {
    [&(text.len() as u32).to_be_bytes(), text].concat()
}

/// The answer to a `request` for a signature with `key`.
fn sign(key: &PrivateKey, request: &[u8]) -> Vec<u8> {
    let take = |text: &[u8]| {
        let (length, rest) = text.split_first_chunk().unwrap();
        let (text, rest) = rest.split_at(u32::from_be_bytes(*length) as usize);
        (text.to_vec(), rest.to_vec())
    };
    let (_, rest) = take(&request[1..]);
    let (data, _) = take(&rest);
    let signature: Signature = key.try_sign(&data).unwrap();
    [vec![14], string(&Vec::try_from(signature).unwrap())].concat()
}

/// The answer of an agent with these keys and comments.
fn listing(keys: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut answer = vec![12];
    answer.extend((keys.len() as u32).to_be_bytes());
    for (key, comment) in keys {
        answer.extend([string(key), string(comment)].concat());
    }
    answer
}

fn public_key(path: &Path) -> Vec<u8> {
    let public = russh::keys::load_public_key(path.with_extension("pub")).unwrap();
    public.to_bytes().unwrap()
}

/// The comment of a key is often a path or a name in the encoding of the system that made
/// it. Neither that nor a key that bssh cannot read hides the other keys.
#[tokio::test(flavor = "multi_thread")]
async fn one_entry_of_an_agent_does_not_hide_the_others() {
    let client = Client::new();
    let key = client.files.path("named");
    let server = client.own_server(&key).await;
    client.configure_ports(&[("here", server.port)], "");
    let public = public_key(&key);
    let private = russh::keys::load_secret_key(&key, None).unwrap();
    let half = &public[..public.len() / 2];
    for keys in [
        &[(public.as_slice(), &b"J\xf6rg"[..])][..],
        &[(half, b""), (&public, b"")],
        &[(b"", b""), (&public, b"")],
        &[(&string(b"ssh-new@example.com"), b""), (&public, b"")],
    ] {
        let directory = client.files.path("home");
        let agent = ScriptedAgent::start(&directory, listing(keys), Some(&private), Duration::ZERO);
        let environment = [("SSH_AUTH_SOCK", agent.socket.as_path())];
        let (code, shown) = client.run_with(&["here", "true"], &environment);
        assert_eq!(code, Some(0), "{keys:?}: {shown}");
    }
}

/// An agent that does not list its keys is asked once in a login, as with ssh, and does
/// not keep bssh from the files.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_lists_no_keys_is_asked_once() {
    let client = Client::new();
    client.new_key("third", new_key());
    let server = client.own_server(&client.files.path("named")).await;
    client.configure_ports(&[("here", server.port)], "");
    let public = public_key(&client.files.path("named"));
    let too_many = listing(&vec![(public.as_slice(), &b""[..]); 2049]);
    let mut cut = listing(&[(&public, b"")]);
    cut.truncate(40);
    for answer in [vec![5], vec![], vec![12], cut, too_many] {
        let directory = client.files.path("home");
        let agent = ScriptedAgent::start(&directory, answer.clone(), None, Duration::ZERO);
        let environment = [("SSH_AUTH_SOCK", agent.socket.as_path())];
        let options = ["-i", "other", "-i", "third", "-i", "named"];
        let arguments = [&options[..], &["here", "true"]].concat();
        let (code, shown) = client.run_with(&arguments, &environment);
        let start = &answer[..answer.len().min(9)];
        assert_eq!(code, Some(0), "{start:?}: {shown}");
        assert_eq!(agent.listings.swap(0, Ordering::SeqCst), 1, "{start:?}");
        let (code, shown) = client.run_with(&["-i", "other", "here", "true"], &environment);
        assert_eq!(code, Some(255), "{shown}");
        assert!(shown.contains("does not list its keys"), "{shown}");
    }
}

/// The limit is for all steps up to the list of the keys, not for each of them.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_agent_has_one_limit_for_all_its_answers() {
    let client = Client::new();
    let key = client.files.path("named");
    let server = client.own_server(&key).await;
    client.configure_ports(&[("here", server.port)], "");
    let listing = listing(&[(&public_key(&key), b"")]);
    let directory = client.files.path("home");
    // Two answers, each within the 5 seconds for an agent that is not known yet.
    let agent = ScriptedAgent::start(&directory, listing, None, Duration::from_secs(3));
    let environment = [("SSH_AUTH_SOCK", agent.socket.as_path())];
    let (code, shown) = client.run_with(&["here", "true"], &environment);
    assert_eq!(code, Some(255), "{shown}");
    assert!(shown.contains("does not answer"), "{shown}");
}

/// Only the first logins of a run wait the whole time for an agent that does not answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_agent_does_not_hold_up_every_host() {
    let client = Client::new();
    let server = client.own_server(&client.files.path("named")).await;
    let names = ["a", "b", "c", "d", "e", "f"];
    client.configure_ports(&names.map(|name| (name, server.port)), "");
    let socket = client.files.path("home/silent.sock");
    // Nobody accepts the connections.
    let _listener = UnixListener::bind(&socket).unwrap();
    let environment = [("SSH_AUTH_SOCK", socket.as_path())];
    let hosts = names.join(",");
    let start = std::time::Instant::now();
    let arguments = ["--parallel", "1", "-i", "named", "-H", &hosts, "true"];
    let (code, shown) = client.run_with(&arguments, &environment);
    let time = start.elapsed();
    assert_eq!(code, Some(0), "{shown}");
    // 5 seconds, and five times 1 second. Without the short limit, it takes 30.
    assert!(time > Duration::from_secs(5), "{time:?}: {shown}");
    assert!(time < Duration::from_secs(25), "{time:?}: {shown}");
}

/// The passphrase of an encrypted key file is asked for once per run, across
/// parallel hosts, sequential hosts, symlinks, and jump hosts, without an agent.
#[tokio::test(flavor = "multi_thread")]
async fn the_passphrase_of_a_key_file_is_asked_once_per_run() {
    let client = Client::new();
    let key = client.files.path("named");
    let other = client.files.path("other");
    let server = client.own_server(&key).await;
    openssh::encrypt(&key, "secret");

    let link = client.files.path("named_link");
    std::os::unix::fs::symlink(&key, &link).unwrap();

    client.answer("secret");

    let names = ["a", "b", "c", "d"];
    let mut extra = format!(
        "IdentityAgent none\nIdentitiesOnly yes\nIdentityFile {}\n",
        key.display()
    );
    extra.push_str(&format!("Host d\n  IdentityFile {}\n", link.display()));
    client.configure_ports(&names.map(|name| (name, server.port)), &extra);

    let hosts = names.join(",");
    for args in [
        vec!["--parallel", "4", "-H", &hosts, "true"],
        vec!["--parallel", "1", "-H", &hosts, "true"],
        vec!["-J", "a", "b", "true"],
    ] {
        let (code, shown) = client.run(&args);
        assert_eq!(code, Some(0), "{args:?}: {shown}");
        assert_eq!(client.questions(), 1, "{args:?}: {shown}");
    }

    // When the user fails to unlock a key the server accepts, later hosts do not
    // ask for it again and fall back to the next identity.
    let any_key_server = start_recording_server(Mode::AcceptKey, new_key(), None).await;
    client.answer("wrong");
    client.configure_ports(
        &[
            ("a", any_key_server.port),
            ("b", any_key_server.port),
            ("c", any_key_server.port),
        ],
        &format!(
            "IdentityAgent none\nIdentitiesOnly yes\nNumberOfPasswordPrompts 1\nIdentityFile {}\nIdentityFile {}\n",
            key.display(),
            other.display()
        ),
    );
    let (code, shown) = client.run(&["--parallel", "1", "-H", "a,b,c", "true"]);
    assert_eq!(code, Some(0), "{shown}");
    assert_eq!(client.questions(), 1, "{shown}");
}

/// A key that the agent refuses to sign with is not taken from its file either, so a login
/// that fails for this reason has to say so.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_login_names_an_agent_that_refused_to_sign() {
    let client = Client::new();
    let key = client.files.path("named");
    let server = client.own_server(&key).await;
    client.configure_ports(&[("here", server.port)], "");
    let listing = listing(&[(&public_key(&key), b"")]);
    let directory = client.files.path("home");
    let agent = ScriptedAgent::start(&directory, listing, None, Duration::ZERO);
    let environment = [("SSH_AUTH_SOCK", agent.socket.as_path())];
    let (code, shown) = client.run_with(&["-i", "named", "here", "true"], &environment);
    assert_eq!(code, Some(255), "{shown}");
    let socket = agent.socket.to_str().unwrap();
    let expected = format!("the one at '{socket}' refused to sign with a key");
    assert!(shown.contains(&expected), "{shown}");
}

/// A file that is named by mistake, such as an image of a disk, is not read into memory
/// for every host.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_is_too_large_for_a_key_is_left_out() {
    let client = Client::new();
    let server = client.own_server(&client.files.path("named")).await;
    client.configure_ports(&[("here", server.port)], "");
    client.files.write("image", "");
    client.files.set_mode("image", 0o600);
    let image = fs::File::options()
        .write(true)
        .open(client.files.path("image"))
        .unwrap();
    // It takes no space on most systems.
    image.set_len(20 << 20).unwrap();
    let (code, shown) = client.run(&["-i", "image", "-i", "named", "here", "true"]);
    assert_eq!(code, Some(0), "{shown}");
    assert!(shown.contains("too large for a key"), "{shown}");
}

/// The home directory of any user, as the shell expands it.
#[test]
fn the_home_directory_of_another_user_is_known() {
    let client = Client::new();
    client.files.write("ssh_config", "");
    let user = nix::unistd::User::from_name("root").unwrap().unwrap();
    let home = user.dir.display();
    for option in ["UserKnownHostsFile", "ControlPath", "IdentityAgent"] {
        let setting = format!("{option}=~root/file");
        let (code, shown) = client.run(&["-G", "-o", &setting, "here"]);
        assert_eq!(code, Some(0), "{shown}");
        let line = format!("{} {home}/file\n", option.to_lowercase());
        assert!(shown.contains(&line), "{line}: {shown}");
        let setting = format!("{option}=~no-such-user/file");
        for arguments in [
            &["-G", "-o", &setting, "here"][..],
            &["-o", &setting, "-M", "127.0.0.1:1", "true"],
        ] {
            let (code, shown) = client.run(arguments);
            assert_ne!(code, Some(0), "{shown}");
            assert!(shown.contains("No such user 'no-such-user'"), "{shown}");
        }
    }
}

/// Nothing was denied if there was nothing to try.
#[test]
fn a_login_without_any_key_says_what_is_missing() {
    let client = Client::new();
    let server = client.server(&client.default_key());
    client.configure(&[("here", &server)], "");
    let empty = client.agent("empty", &[]);
    openssh::encrypt(&client.default_key(), "secret");
    let away = client.files.path("away");
    fs::rename(client.files.path("home/.ssh"), &away).unwrap();

    let environment = [("SSH_AUTH_SOCK", empty.socket.as_path())];
    let empty_path = empty.socket.to_str().unwrap();
    for (options, environment, expected) in [
        (
            &[][..],
            &[][..],
            &["~/.ssh has none of", "SSH_AUTH_SOCK is not set"][..],
        ),
        (&[], &environment, &[empty_path, "has no keys"]),
        (
            &["-o", "IdentityFile=missing"],
            &[],
            &["missing (not accessible)", "SSH_AUTH_SOCK is not set"],
        ),
        (
            &["-o", "IdentityAgent=/nonexistent/agent"],
            &environment,
            &["nothing answers at '/nonexistent/agent'"],
        ),
        (
            &["-o", "IdentityFile=none", "-o", "IdentityAgent=none"],
            &environment,
            &[
                "because of IdentityFile none",
                "because of IdentityAgent none",
            ],
        ),
    ] {
        let arguments = [options, &["here", "true"]].concat();
        let (code, shown) = client.run_with(&arguments, environment);
        assert_eq!(code, Some(255), "{shown}");
        assert!(!shown.contains("Permission denied"), "{shown}");
        assert!(shown.contains("no key to offer"), "{shown}");
        for expected in expected {
            assert!(shown.contains(expected), "{expected}: {shown}");
        }
    }
    // A key that the server does not take was denied.
    let (code, shown) = client.run(&["-i", "other", "here", "true"]);
    assert_eq!(code, Some(255), "{shown}");
    assert!(shown.contains(DENIED), "{shown}");
}

/// In a session of Backend.AI, launchers name one node, and users all of them.
#[test]
fn a_node_of_a_backendai_session_is_a_destination() {
    let client = Client::new();
    let main = client.server(&client.default_key());
    let sub = client.server(&client.default_key());
    // These tests may run in such a session, which has a key of its own.
    let identity = format!("IdentityFile {}\n", client.default_key().display());
    client.configure(&[("main1", &main), ("sub1", &sub)], &identity);
    let environment = [
        ("BACKENDAI_CLUSTER_HOSTS", Path::new("main1,sub1")),
        ("BACKENDAI_CLUSTER_HOST", Path::new("main1")),
    ];
    let logins = |server: &Server| server.log().matches("authentication successful").count();
    let has = |shown: &str, text: &str| shown.lines().any(|line| line == text);

    for arguments in [
        &["sub1", "echo", "reached"][..],
        &["-x", "sub1", "echo reached"],
        &["-l", USER, "sub1", "echo reached"],
        &["tester@sub1", "echo reached"],
    ] {
        let before = logins(&main);
        let (code, shown) = client.run_with(arguments, &environment);
        assert_eq!(code, Some(0), "{shown}");
        // Without the name of a node, as the output of ssh.
        assert!(has(&shown, "reached"), "{shown}");
        assert_eq!(logins(&main), before, "{shown}");
    }
    // Everything else is a command for all nodes.
    for command in [
        &["echo reached"][..],
        &["echo", "sub1"],
        &["echo tester@sub1"],
        &["/bin/echo", "sub1"],
        &["sub12", "echo"],
    ] {
        // They always use the port of a session, where nothing listens here.
        let (_, shown) = client.run_with(command, &environment);
        let start = format!("Executing on 2 nodes:\n  {}\n", command.join(" "));
        assert!(shown.contains(&start), "{shown}");
    }
    // `-s` with a destination, as from scp and sftp.
    let options = ["-x", "-oClearAllForwardings=yes", "-s", "--"];
    let (code, shown) = client.run_with(&[&options[..], &["sub1", "sftp"]].concat(), &environment);
    assert_eq!(code, Some(0), "{shown}");

    // The port of a session, if nothing else says one.
    client
        .files
        .write("ssh_config", "ProxyCommand echo port=%p >&2\n");
    for (options, port) in [
        (&[][..], 2200),
        (&["-p", "77"], 77),
        (&["-o", "Port=78"], 78),
    ] {
        let (_, shown) = client.run_with(&[options, &["sub1", "true"]].concat(), &environment);
        assert!(shown.contains(&format!("port={port}")), "{shown}");
    }
}

/// Servers with the version line of bssh-server get the variable, and need not answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_of_bssh_is_offered_the_question_of_sudo() {
    let client = Client::new();
    let server = client.own_server(&client.default_key()).await;
    client.configure_ports(&[("here", server.port)], "");
    client.files.script("askpass", "echo secret");
    let (code, shown) = client.run(&["-tt", "--sudo-password", "here", "sudo true"]);
    assert_eq!(code, Some(0), "{shown}");
    let environment = server.environment.lock().unwrap().join("\n");
    assert!(
        environment.contains("SUDO_PROMPT=[sudo "),
        "{environment:?}"
    );
}

/// A reader that is gone is no reason for a panic.
#[test]
fn bssh_keygen_ends_quietly_if_nobody_reads_its_output() {
    let client = Client::new();
    let mut keygen = Command::new(env!("CARGO_BIN_EXE_bssh-keygen"));
    client.files.isolate(&mut keygen);
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    keygen.args(["-t", "ed25519", "-f", "new"]).stdout(writer);
    let (_, _, stderr) = run(keygen);
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert!(!stderr.contains("failed printing"), "{stderr}");
    let mode = fs::metadata(client.files.path("new"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}
