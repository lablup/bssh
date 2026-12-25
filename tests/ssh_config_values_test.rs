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

//! Values of ssh_config that are usual with OpenSSH, and files that they name,
//! with the real program, a temporary home and in-process servers.

#![cfg(unix)]

#[path = "common/client.rs"]
mod client;
#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use client::{Client, two_hosts};
use login_server::{Mode, start_recording_server};
use ssh_server::{Log, TestServer, new_key};
use terminal::Workspace;

struct Setup {
    work: Workspace,
    logs: [Log; 2],
    /// The configuration of the hosts `a` and `b`.
    config: String,
}

type Outcome = (Option<i32>, String, String);

impl Setup {
    async fn new() -> Self {
        let (work, logs) = two_hosts(TestServer::default()).await;
        let config = fs::read_to_string(work.root.join("ssh_config")).unwrap();
        Self { work, logs, config }
    }

    /// Put `lines` before the settings of the hosts.
    fn configure(&self, lines: &str) {
        let content = format!("{lines}\n{}", self.config);
        self.work.write_private("ssh_config", &content);
    }

    async fn run(&self, args: &[&str]) -> Outcome {
        self.run_with(&[], args).await
    }

    async fn run_with(&self, variables: &[(&str, &str)], args: &[&str]) -> Outcome {
        let mut command = if args.contains(&"-G") {
            // It does not know the options of bssh.
            let mut command = self.work.program(env!("CARGO_BIN_EXE_bssh"));
            command.arg("-F").arg(self.work.root.join("ssh_config"));
            command.args(args);
            command
        } else {
            self.work.command(args)
        };
        command.envs(variables.iter().copied());
        let (code, stdout, stderr) = Client::spawn(command, false).finish().await;
        (code, String::from_utf8(stdout).unwrap(), stderr)
    }

    async fn assert_works(&self, variables: &[(&str, &str)], args: &[&str]) -> String {
        let (code, stdout, stderr) = self.run_with(variables, args).await;
        assert_eq!(code, Some(0), "{args:?}: {stderr}");
        assert!(!stdout.is_empty(), "{args:?}: {stderr}");
        stderr
    }

    fn connections(&self) -> usize {
        let count = |log: &Log| {
            let events = std::mem::take(&mut *log.lock().unwrap());
            events.iter().filter(|event| *event == "connected").count()
        };
        self.logs.iter().map(count).sum()
    }
}

/// OpenSSH ignores such a key, too.
#[tokio::test(flavor = "multi_thread")]
async fn a_private_key_that_others_can_read_is_not_used() {
    let setup = Setup::new().await;
    let key = setup.work.root.join("id");
    for mode in [0o644, 0o640, 0o602] {
        fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
        let (code, _, stderr) = setup.run(&["a", "both"]).await;
        assert_eq!(code, Some(255), "{mode:o}: {stderr}");
        let expected = format!("permissions {mode:04o} are too open");
        assert!(stderr.contains(&expected), "{stderr}");
        assert!(stderr.contains("chmod 600"), "{stderr}");
    }
    let (code, stdout, stderr) = setup.run(&["-H", "a,b", "both"]).await;
    assert_ne!(code, Some(0), "{stderr}");
    assert!(format!("{stdout}{stderr}").contains("too open"), "{stderr}");

    // The next key counts.
    let good = setup
        .work
        .write_private("good", &fs::read_to_string(&key).unwrap());
    let good = good.to_str().unwrap();
    setup.assert_works(&[], &["-i", good, "a", "both"]).await;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o400)).unwrap();
    setup.assert_works(&[], &["a", "both"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_path_may_contain_any_environment_variable() {
    let setup = Setup::new().await;
    let key = fs::read_to_string(setup.work.root.join("id")).unwrap();
    fs::remove_file(setup.work.root.join("id")).unwrap();
    setup.work.write_private("keys/one", &key);
    let directory = setup.work.root.join("keys");
    let variables = [("BSSH_TEST_KEYS", directory.to_str().unwrap())];

    setup.configure("Host a\n    IdentityFile ${BSSH_TEST_KEYS}/one");
    let stderr = setup.assert_works(&variables, &["a", "both"]).await;
    assert!(!stderr.contains("WARN"), "{stderr}");
    let (_, stdout, _) = setup.run_with(&variables, &["-G", "a"]).await;
    let expected = format!("identityfile {}/one", directory.display());
    assert!(
        stdout.contains(&expected) || stdout.contains("${BSSH_TEST_KEYS}/one"),
        "{stdout}"
    );

    // An unset one is an error for the host that uses it.
    let (code, _, stderr) = setup.run(&["a", "both"]).await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("${BSSH_TEST_KEYS} is not set"), "{stderr}");
    assert_eq!(setup.connections(), 1);
    let (_, _, stderr) = setup.run(&["b", "both"]).await;
    assert!(!stderr.contains("BSSH_TEST_KEYS"), "{stderr}");

    // Another way to write a dollar, after characters of several bytes.
    setup.configure("Host b\n    IdentityFile /tmp/키키키키키키$a");
    let args = ["-i", "keys/one", "a", "both"];
    let stderr = setup.assert_works(&[], &args).await;
    assert!(!stderr.contains("panicked"), "{stderr}");
}

/// Directories have such names, and `/dev/null` is a usual way to name no key.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_may_be_in_any_directory() {
    let setup = Setup::new().await;
    let key = fs::read_to_string(setup.work.root.join("id")).unwrap();
    for name in ["dev/id", "bin/id", "sys/id"] {
        setup.work.write_private(name, &key);
        let path = setup.work.root.join(name);
        let path = path.to_str().unwrap();
        setup.configure(&format!("Host a\n    IdentityFile {path}"));
        setup.assert_works(&[], &["a", "both"]).await;
    }
    setup.configure("IdentityFile /dev/null");
    setup.assert_works(&[], &["a", "both"]).await;
}

/// OpenSSH also goes on with the keys.
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_that_cannot_be_used_does_not_end_the_login() {
    let setup = Setup::new().await;
    setup
        .work
        .write_private("damaged-cert.pub", "ssh-ed25519-cert AAAA\n");
    for file in ["missing-cert.pub", "damaged-cert.pub", "id_ed25519.pub"] {
        let path = setup.work.root.join(file);
        let option = format!("CertificateFile={}", path.display());
        for args in [&["a", "both"][..], &["-H", "a,b", "both"]] {
            let args = [&["-o", &option], args].concat();
            let stderr = setup.assert_works(&[], &args).await;
            let warnings = stderr.matches("is not used").count();
            assert_eq!(warnings, 1, "{args:?}: {stderr}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_included_directory_has_no_options() {
    let setup = Setup::new().await;
    let directory = setup.work.root.join("conf.d");
    fs::create_dir_all(directory.join("old")).unwrap();
    setup
        .work
        .write_private("conf.d/site", "Host a\n    SetEnv SITE=1\n");
    setup.configure(&format!("Include {}/*", directory.display()));
    let stderr = setup.assert_works(&[], &["a", "both"]).await;
    assert!(!stderr.contains("directory"), "{stderr}");
    let (_, stdout, _) = setup.run(&["-G", "a"]).await;
    assert!(stdout.contains("setenv SITE=1"), "{stdout}");

    // Probably a mistake.
    setup.configure(&format!("Include {}", directory.display()));
    let stderr = setup.assert_works(&[], &["-H", "a,b", "both"]).await;
    assert_eq!(stderr.matches("is a directory").count(), 1, "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_can_be_refused_by_ssh_config() {
    let setup = Setup::new().await;
    setup.configure("Host b\n    RefuseConnection \"use a instead\"");
    let stderr = setup.assert_works(&[], &["a", "both"]).await;
    assert!(!stderr.contains("RefuseConnection"), "{stderr}");
    setup.connections();
    for args in [
        &["b", "both"][..],
        &["-H", "a,b", "both"],
        &["-H", "a,b", "ping"],
        &["-J", "b", "a", "both"],
        &["-W", "localhost:1", "b"],
        &["-G", "b"],
    ] {
        let (code, _, stderr) = setup.run(args).await;
        assert!(!matches!(code, Some(0) | None), "{args:?}: {stderr}");
        let expected = "ssh_config:2: RefuseConnection: use a instead";
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }
    assert_eq!(setup.connections(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn values_of_openssh_are_accepted() {
    let setup = Setup::new().await;
    for value in ["no-pq-kex", "yes", "no"] {
        setup.configure(&format!("WarnWeakCrypto {value}"));
        setup.assert_works(&[], &["a", "both"]).await;
    }
    // Only the first line counts, as for other options.
    setup.configure("SetEnv ONE=1 TWO=2\nSetEnv THREE=3\nHost a\n    SetEnv FOUR=4");
    let (_, stdout, _) = setup.run(&["-G", "a"]).await;
    let lines = stdout.lines().filter(|line| line.starts_with("setenv"));
    assert_eq!(lines.collect::<Vec<_>>(), ["setenv ONE=1", "setenv TWO=2"]);
}

/// The user did not choose the size of each variable.
#[tokio::test(flavor = "multi_thread")]
async fn a_variable_that_cannot_be_sent_does_not_end_the_run() {
    let key = new_key();
    let server = start_recording_server(Mode::AcceptKey, new_key(), None).await;
    let work = Workspace::new();
    work.write_key("id", &key);
    work.config(
        &[("a", server.port)],
        "    IdentityFile ~/id\n    IdentitiesOnly yes\n    SendEnv BSSH_TEST_L* BSSH_TEST_SH*",
    );
    let mut command = work.command(&["a", "true"]);
    command
        .env("BSSH_TEST_LONG", "x".repeat(40_000))
        .env("BSSH_TEST_SHORT", "sent");
    let (code, _, stderr) = Client::spawn(command, false).finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.contains("BSSH_TEST_LONG is not sent"), "{stderr}");
    let sent = server.environment.lock().unwrap().clone();
    assert_eq!(sent, ["BSSH_TEST_SHORT=sent"]);
}

/// It is not a socket, so nothing can be shared there.
#[tokio::test(flavor = "multi_thread")]
async fn another_file_at_the_control_path_stays_and_does_not_end_the_run() {
    let setup = Setup::new().await;
    let file = setup.work.write_private("cm/file", "content");
    let link = setup.work.root.join("cm/link");
    std::os::unix::fs::symlink("nowhere", &link).unwrap();
    for path in [&file, &link] {
        let path = path.to_str().unwrap();
        for master in ["yes", "auto", "no"] {
            let option = format!("ControlMaster={master}");
            let args = ["-S", path, "-o", &option, "a", "both"];
            let stderr = setup.assert_works(&[], &args).await;
            let is_told = stderr.contains("already exists, disabling multiplexing");
            assert_eq!(is_told, master != "no", "{args:?}: {stderr}");
        }
    }
    assert_eq!(fs::read_to_string(&file).unwrap(), "content");
    assert!(link.is_symlink());
}

/// Only a single destination shares a connection. The others say so.
#[tokio::test(flavor = "multi_thread")]
async fn options_for_a_control_master_give_a_warning_where_they_do_nothing() {
    let setup = Setup::new().await;
    let socket = setup.work.root.join("socket");
    let socket = socket.to_str().unwrap();
    for (args, is_told) in [
        (&["-M", "-S", socket, "-H", "a", "both"][..], true),
        (&["-S", socket, "-H", "a,b", "ping"], true),
        (&["-S", "none", "-H", "a", "both"], false),
        (&["-S", socket, "a", "both"], false),
    ] {
        let stderr = setup.assert_works(&[], args).await;
        let warning = "-M, -S and -O have no effect";
        assert_eq!(stderr.contains(warning), is_told, "{args:?}: {stderr}");
    }
}

/// The option is about the keys of an agent. The usual files are still tried.
#[tokio::test(flavor = "multi_thread")]
async fn identities_only_without_a_file_uses_the_usual_files() {
    let setup = Setup::new().await;
    let key = fs::read_to_string(setup.work.root.join("id")).unwrap();
    setup.work.write_private(".ssh/id_ed25519", &key);
    let config = setup.config.replace("    IdentityFile ~/id\n", "");
    assert_ne!(config, setup.config);
    setup.work.write_private("ssh_config", &config);
    setup.assert_works(&[], &["a", "both"]).await;

    // But not next to others.
    let args = ["-o", "IdentityFile=/missing", "a", "both"];
    let (code, _, stderr) = setup.run(&args).await;
    assert_eq!(code, Some(255), "{stderr}");
}
