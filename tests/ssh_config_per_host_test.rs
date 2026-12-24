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

//! End-to-end tests of `Match` blocks and `Include` paths with tokens: each
//! destination and each jump host has its own evaluation of ssh_config.
//!
//! The real program connects to in-process servers. They record who logs in,
//! so a port shows which settings were used.

#![cfg(unix)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/terminal.rs"]
mod terminal;

use login_server::{Mode, RunningServer, events, new_key, start_recording_server};
use terminal::Workspace;

const BSSH: &str = env!("CARGO_BIN_EXE_bssh");

struct Setup {
    work: Workspace,
    log: PathBuf,
}

impl Setup {
    fn new() -> Self {
        let work = Workspace::new();
        fs::create_dir(work.root.join(".ssh")).unwrap();
        fs::create_dir(work.root.join(".ssh/conf.d")).unwrap();
        work.write_key("identity", &new_key());
        let log = work.root.join("exec.log");
        Self { work, log }
    }

    /// `content` before the settings that every host needs. `LOG` stands for the
    /// file that commands write to.
    fn config(&self, content: &str) {
        let content = content.replace("LOG", self.log.to_str().unwrap());
        let root = self.work.root.display();
        self.work.write_private(
            ".ssh/config",
            &format!(
                "{content}\nMatch all\n AddressFamily inet\n IdentityFile {root}/identity\n UserKnownHostsFile {root}/known_hosts\n GlobalKnownHostsFile none\n"
            ),
        );
    }

    fn include(&self, name: &str, content: &str) {
        self.work.write_private(&format!(".ssh/{name}"), content);
    }

    async fn run(&self, args: &[&str]) -> (bool, String) {
        let mut command: Command = self.work.program(BSSH);
        command
            .arg("-F")
            .arg(self.work.root.join(".ssh/config"))
            .args(args);
        self.work.run_without_tty(command, Stdio::null()).await
    }

    /// The lines that commands wrote, sorted, because hosts are not in order.
    fn logged(&self) -> Vec<String> {
        let content = fs::read_to_string(&self.log).unwrap_or_default();
        let mut lines: Vec<_> = content.lines().map(str::to_string).collect();
        lines.sort();
        lines
    }

    fn has_no_known_host(&self) -> bool {
        !self.work.root.join("known_hosts").exists()
    }
}

async fn server() -> RunningServer {
    start_recording_server(Mode::AcceptKey, new_key(), None).await
}

fn users(server: &RunningServer) -> Vec<String> {
    server.users.lock().unwrap().clone()
}

/// The table of the issue. `spec` has the port of another server.
#[tokio::test(flavor = "multi_thread")]
async fn match_user_sees_the_user_of_the_jump_host() {
    for (args, uses_block) in [
        (&["-l", "spec", "-J", "bastion", "target"][..], false),
        (&["-J", "spec@bastion", "target"], true),
        (&["-l", "spec", "-J", "bastion", "-H", "target"], false),
        (&["-J", "spec@bastion", "-H", "target"], true),
    ] {
        let (block, bastion, target) = (server().await, server().await, server().await);
        let setup = Setup::new();
        setup.config(&format!(
            "Host target\n HostName 127.0.0.1\n Port {}\nMatch user spec\n Port {}\nHost bastion\n HostName 127.0.0.1\n Port {}\n",
            target.port, block.port, bastion.port
        ));
        let (success, output) = setup.run(&[args, &["true"]].concat()).await;
        assert!(success, "{args:?}: {output}");
        assert_eq!(users(&block).len(), usize::from(uses_block), "{args:?}");
        assert_eq!(users(&bastion).len(), usize::from(!uses_block), "{args:?}");
        assert_eq!(users(&target).len(), 1, "{args:?}");
    }
}

/// The command runs once for each host, with the values that it has there.
#[tokio::test(flavor = "multi_thread")]
async fn match_exec_runs_once_for_each_host_with_its_own_values() {
    for multiple in [false, true] {
        let (one, two) = (server().await, server().await);
        let (target, other) = (server().await, server().await);
        let setup = Setup::new();
        setup.config(&format!(
            "Match exec \"echo '%n %h %p %r j=%j' >> LOG\"\n LogLevel INFO\nHost bastion inner target other\n HostName 127.0.0.1\nHost bastion inner\n Port 1\n User configured\nHost target\n Port {}\nHost other\n Port {}\n",
            target.port, other.port
        ));
        let jump = format!("a@bastion:{},b@inner:{}", one.port, two.port);
        let mut args = vec!["-l", "me", "-J", &jump];
        args.extend(match multiple {
            true => ["-H", "target,other", "true"],
            false => ["target", "true", ""],
        });
        args.retain(|argument| !argument.is_empty());
        let (success, output) = setup.run(&args).await;
        assert!(success, "{output}");
        let mut expected = vec![
            format!("bastion bastion {} a j=", one.port),
            format!("inner inner {} b j=bastion", two.port),
            "target target 22 me j=inner".to_string(),
        ];
        if multiple {
            expected.push("other other 22 me j=inner".to_string());
        }
        expected.sort();
        assert_eq!(setup.logged(), expected, "{output}");
        // A new connection for each destination, but one evaluation.
        let logins = if multiple { 2 } else { 1 };
        assert_eq!(users(&one), vec!["a"; logins]);
        assert_eq!(users(&two), vec!["b"; logins]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn match_exec_with_shell_syntax_works_with_several_hosts() {
    let (one, two) = (server().await, server().await);
    let setup = Setup::new();
    setup.config(&format!(
        "Match exec \"test '%n' = one && true\"\n Port {}\n User first\nMatch exec \"[ %n != one ] | cat; test %n = two\"\n Port {}\n User second\nHost one two\n HostName 127.0.0.1\n",
        one.port, two.port
    ));
    let (success, output) = setup.run(&["-H", "one,two", "true"]).await;
    assert!(success, "{output}");
    assert!(!output.contains("Warning"), "{output}");
    assert_eq!(users(&one), ["first"], "{output}");
    assert_eq!(users(&two), ["second"], "{output}");
}

/// Also in a nested file, and for the jump host with its own name.
#[tokio::test(flavor = "multi_thread")]
async fn an_include_with_a_token_loads_the_file_of_each_host() {
    for mode in ["exec", "upload", "single"] {
        let (bastion, one, two) = (server().await, server().await, server().await);
        let setup = Setup::new();
        setup.config("Include nested.conf\nHost *\n HostName 127.0.0.1\n");
        setup.include("nested.conf", "Include conf.d/%h\n");
        for (name, server) in [("bastion", &bastion), ("one", &one), ("two", &two)] {
            let content = format!("Port {}\nUser user-{name}\n", server.port);
            setup.include(&format!("conf.d/{name}"), &content);
        }
        setup.include("conf.d/unused", "This is not valid\n");
        let payload = setup.work.write_private("payload", "data");
        let payload = payload.to_str().unwrap();
        let mut args = vec!["-J", "bastion"];
        args.extend(match mode {
            "exec" => vec!["-H", "one,two", "true"],
            "upload" => vec!["-H", "one,two", "upload", payload, "/tmp/unused"],
            _ => vec!["one", "true"],
        });
        // The servers refuse transfers after the login.
        let (_, output) = setup.run(&args).await;
        assert_eq!(users(&one), ["user-one"], "{mode}: {output}");
        let expected: &[&str] = if mode == "single" { &[] } else { &["user-two"] };
        assert_eq!(users(&two), expected, "{mode}: {output}");
        let hop = users(&bastion);
        assert!(!hop.is_empty(), "{mode}: {output}");
        assert!(hop.iter().all(|user| user == "user-bastion"), "{hop:?}");
    }
}

/// An error in what one host or hop needs stops the run, with its name.
#[tokio::test(flavor = "multi_thread")]
async fn an_error_for_one_host_stops_the_run_before_any_connection() {
    for (line, name) in [
        ("Include conf.d/%h", "bad"),
        ("Match originalhost bad exec \"kill -9 $$\"", "bad"),
    ] {
        for args in [
            &["-H", "good,bad", "true"][..],
            &["-J", "bad", "good", "true"],
            &["-J", "bad", "-H", "good", "true"],
        ] {
            let good = server().await;
            let setup = Setup::new();
            setup.config(&format!(
                "{line}\nMatch all\n HostName 127.0.0.1\n Port {}\n",
                good.port
            ));
            setup.include("conf.d/bad", "Port none\n");
            let (success, output) = setup.run(args).await;
            assert!(!success, "{line} {args:?}: {output}");
            assert!(output.contains(name), "{line} {args:?}: {output}");
            assert!(output.contains("line 1"), "{line} {args:?}: {output}");
            assert!(users(&good).is_empty(), "{line} {args:?}: {output}");
            assert!(setup.has_no_known_host(), "{line} {args:?}: {output}");
        }
    }
}

/// `IdentitiesOnly`, the key and `StrictHostKeyChecking` come from the block of
/// each host.
#[tokio::test(flavor = "multi_thread")]
async fn authentication_and_host_key_settings_come_from_the_block_of_each_host() {
    // The block with a strict check stops the login at that host.
    for (strict, reaches_bastion) in [("bastion", false), ("target", true)] {
        let (bastion, target) = (server().await, server().await);
        let setup = Setup::new();
        setup.config(&format!(
            "Match originalhost {strict} user hopuser,targetuser\n StrictHostKeyChecking yes\nMatch host 127.0.0.1\n LogLevel INFO\n"
        ));
        // The user is known only after the blocks of the hosts.
        let config = fs::read_to_string(setup.work.root.join(".ssh/config")).unwrap();
        setup.work.write_private(
            ".ssh/config",
            &format!(
                "Host bastion\n HostName 127.0.0.1\n Port {}\n User hopuser\nHost target\n HostName 127.0.0.1\n Port {}\n User targetuser\n{config}",
                bastion.port, target.port
            ),
        );
        let (success, output) = setup.run(&["-J", "bastion", "target", "true"]).await;
        assert!(!success, "{strict}: {output}");
        assert_eq!(
            users(&bastion).len(),
            usize::from(reaches_bastion),
            "{strict}: {output}"
        );
        assert!(users(&target).is_empty(), "{strict}: {output}");
    }
}

/// OpenSSH starts the first jump host without `-J`, so its own `ProxyCommand`
/// applies. For a later one, `-J` names the way.
#[tokio::test(flavor = "multi_thread")]
async fn the_first_jump_host_uses_its_own_proxy_command() {
    for jump in ["bastion", "bastion,inner"] {
        let (bastion, inner, target) = (server().await, server().await, server().await);
        let setup = Setup::new();
        setup.config(&format!(
            "Host bastion\n HostName 192.0.2.1\n ProxyCommand sh -c 'echo %n >> LOG; exec nc 127.0.0.1 {}'\nHost inner\n HostName 127.0.0.1\n Port {}\n ProxyCommand false\nHost target\n HostName 127.0.0.1\n Port {}\n",
            bastion.port, inner.port, target.port
        ));
        let (success, output) = setup.run(&["-J", jump, "target", "true"]).await;
        assert!(success, "{jump}: {output}");
        assert_eq!(setup.logged(), ["bastion"], "{jump}: {output}");
        assert_eq!(events(&bastion.log), ["key", "jump"], "{jump}: {output}");
        assert_eq!(users(&target).len(), 1, "{jump}: {output}");
    }
}

/// `-P` sets the tag of the destination. A jump host has only its own `Tag`.
#[tokio::test(flavor = "multi_thread")]
async fn a_tag_selects_blocks_of_its_own_host() {
    let (bastion, target) = (server().await, server().await);
    let setup = Setup::new();
    setup.config(&format!(
        "Host bastion\n HostName 127.0.0.1\n Port {}\n Tag hop\nHost target\n HostName 127.0.0.1\n Port {}\nMatch tagged cli\n User from-cli\nMatch tagged hop\n User from-hop\n",
        bastion.port, target.port
    ));
    let args = ["-P", "cli", "-J", "bastion", "target", "true"];
    let (success, output) = setup.run(&args).await;
    assert!(success, "{output}");
    assert_eq!(users(&bastion), ["from-hop"], "{output}");
    assert_eq!(users(&target), ["from-cli"], "{output}");
}
