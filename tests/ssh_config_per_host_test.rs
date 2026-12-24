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

/// The servers and ssh_config for a connection through `outer` and `inner`.
struct Route {
    setup: Setup,
    outer: RunningServer,
    inner: RunningServer,
    target: RunningServer,
}

impl Route {
    /// `content` before the addresses of the hosts.
    async fn new(content: &str) -> Self {
        let (outer, inner, target) = (server().await, server().await, server().await);
        let setup = Setup::new();
        let mut config = content.to_string();
        for (name, server) in [("outer", &outer), ("inner", &inner), ("target", &target)] {
            config.push_str(&format!(
                "\nHost {name}\n HostName 127.0.0.1\n Port {}\n User user-{name}\n",
                server.port
            ));
        }
        setup.config(&config);
        setup.work.write_private(
            "bssh.yaml",
            &format!(
                "clusters:\n  direct:\n    nodes:\n      - {{host: 127.0.0.1, port: {port}, user: yaml}}\n  jump:\n    nodes:\n      - {{host: 127.0.0.1, port: {port}, user: yaml}}\n    jump_host: inner\n",
                port = target.port
            ),
        );
        Self {
            setup,
            outer,
            inner,
            target,
        }
    }

    fn has_no_login(&self) -> bool {
        [&self.outer, &self.inner, &self.target]
            .iter()
            .all(|server| server.log.lock().unwrap().is_empty())
    }
}

/// OpenSSH starts `inner` as an `ssh` without `-J`, which follows its settings.
#[tokio::test(flavor = "multi_thread")]
async fn a_jump_host_is_reached_through_its_own_jump_hosts() {
    const FROM_FILE: &str = "Host target\n ProxyJump inner\nHost inner\n ProxyJump outer";
    const JUMP_ONLY: &str = "Host inner\n ProxyJump outer";
    let upload = ["-H", "target", "upload", "bssh.yaml", "/tmp/unused"];
    for (content, args) in [
        (FROM_FILE, &["target", "true"][..]),
        (FROM_FILE, &["-H", "target", "true"]),
        (FROM_FILE, &["-H", "target", "ping"]),
        (FROM_FILE, &upload),
        (JUMP_ONLY, &["-J", "inner", "target", "true"]),
        (JUMP_ONLY, &["-J", "inner", "-H", "target", "true"]),
        (
            JUMP_ONLY,
            &["--config", "bssh.yaml", "--cluster", "jump", "true"],
        ),
    ] {
        let route = Route::new(content).await;
        // The server refuses the upload after the login.
        let (_, output) = route.setup.run(args).await;
        for (server, name) in [(&route.outer, "outer"), (&route.inner, "inner")] {
            assert_eq!(events(&server.log), ["key", "jump"], "{args:?}: {output}");
            assert_eq!(users(server), [format!("user-{name}")], "{args:?}");
        }
        assert_eq!(users(&route.target).len(), 1, "{args:?}: {output}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_interactive_session_uses_the_jump_hosts_of_a_jump_host() {
    let route = Route::new("Host target\n ProxyJump inner\nHost inner\n ProxyJump outer").await;
    let mut command = route.setup.work.program(BSSH);
    command
        .arg("-F")
        .arg(route.setup.work.root.join(".ssh/config"))
        .arg("target");
    let (_, output) = route.setup.work.run_command_on_tty(command, vec![]).await;
    for server in [&route.outer, &route.inner] {
        assert_eq!(events(&server.log), ["key", "jump"], "{output}");
    }
    assert_eq!(events(&route.target.log), ["key", "shell"], "{output}");
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_jump_none_connects_to_a_jump_host_directly() {
    let content = "Host inner\n ProxyJump none\nHost inner target\n ProxyJump inner";
    let route = Route::new(content).await;
    let (success, output) = route.setup.run(&["target", "true"]).await;
    assert!(success, "{output}");
    assert_eq!(events(&route.inner.log), ["key", "jump"], "{output}");
    assert_eq!(users(&route.target).len(), 1, "{output}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_that_cannot_be_used_stops_the_run_before_any_connection() {
    for (content, parts) in [
        ("Host *\n ProxyJump inner", ["lead back", "'inner'"]),
        (
            "Host target\n ProxyJump inner\nHost inner\n ProxyJump 1,2,3,4,5,6,7,8,9,10",
            ["maximum allowed: 10", "'inner'"],
        ),
        ("Host target\n ProxyJump a:0", ["a:0", "'target'"]),
    ] {
        for args in [
            &["target", "true"][..],
            // The first host could be connected already.
            &["-H", "127.0.0.1,target", "true"],
        ] {
            let route = Route::new(content).await;
            let (success, output) = route.setup.run(args).await;
            assert!(!success, "{content} {args:?}: {output}");
            for part in parts {
                assert!(output.contains(part), "{content} {args:?}: {output}");
            }
            assert!(route.has_no_login(), "{content} {args:?}: {output}");
        }
    }
}

/// Neither an error nor a command of a host that is left out matters.
#[tokio::test(flavor = "multi_thread")]
async fn hosts_that_are_left_out_are_not_evaluated() {
    for (args, is_evaluated) in [
        (&["--exclude", "bad"][..], false),
        (&["--exclude", "b*"], false),
        (&["--exclude", "ba*,b[a]d"], false),
        (&["--exclude", "bad", "--filter", "good"], false),
        (&["--filter", "good"], false),
        (&["--filter", "g*"], false),
        // The pattern means a host that is not used anyway.
        (&["--filter", "good", "--exclude", "192.0.2.1"], false),
        (&["--exclude", "bad,192.0.2.1"], false),
        // Only the settings say what this means.
        (&["--exclude", "192.0.2.1"], true),
        (&["--filter", "127.0.0.1"], true),
        (&["--filter", "from-good@*"], true),
    ] {
        let good = server().await;
        let setup = Setup::new();
        setup.config(&format!(
            "Match originalhost bad exec \"echo %n >> LOG; false\"\nHost good\n HostName 127.0.0.1\n Port {}\n User from-good\nHost bad\n HostName 192.0.2.1\n",
            good.port
        ));
        fs::write(
            setup.work.root.join("bssh.yaml"),
            "clusters:\n  c:\n    nodes: [good, bad]\n",
        )
        .unwrap();
        let cluster = ["--config", "bssh.yaml", "--cluster", "c"];
        let expected: &[&str] = if is_evaluated { &["bad"] } else { &[] };
        let args = [&cluster[..], args, &["true"]].concat();
        let (success, output) = setup.run(&args).await;
        assert!(success, "{args:?}: {output}");
        assert_eq!(setup.logged(), expected, "{args:?}: {output}");
        let _ = fs::remove_file(&setup.log);
        let args = [&["-H", "good,bad"], &args[4..]].concat();
        let (success, output) = setup.run(&args).await;
        assert!(success, "{args:?}: {output}");
        assert_eq!(users(&good), ["from-good"; 2], "{args:?}: {output}");
        assert_eq!(setup.logged(), expected, "{args:?}: {output}");
        if !is_evaluated {
            setup.config(&format!(
                "Match originalhost bad exec \"kill -9 $$\"\nHost good\n HostName 127.0.0.1\n Port {}\nHost bad\n HostName 192.0.2.1\n",
                good.port
            ));
            let (success, output) = setup.run(&args).await;
            assert!(success, "{args:?}: {output}");
        }
    }
}

/// `-f` starts a second process, which connects.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_runs_once_with_a_process_in_the_background() {
    let (bastion, target) = (server().await, server().await);
    let setup = Setup::new();
    // The second result would be another one.
    setup.config(&format!(
        "Match originalhost target exec \"echo %n >> LOG; test $(wc -l < LOG) -eq 1\"\n HostName 127.0.0.1\n Port {}\nMatch originalhost bastion exec \"echo %n >> LOG\"\n HostName 127.0.0.1\n Port {}\n",
        target.port, bastion.port
    ));
    let args = ["-f", "-J", "bastion", "target", "true"];
    let (success, output) = setup.run(&args).await;
    assert!(success, "{output}");
    assert_eq!(setup.logged(), ["bastion", "target"], "{output}");
    assert_eq!(users(&target).len(), 1, "{output}");
}

/// OpenSSH goes on without the file, which could leave out a stricter setting.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_variable_in_an_include_is_an_error_for_the_hosts_of_the_line() {
    for (args, success) in [
        (&["good", "true"][..], true),
        (&["-H", "good", "true"], true),
        (&["bad", "true"], false),
        (&["-H", "good,bad", "true"], false),
        (&["-J", "bad", "good", "true"], false),
    ] {
        let good = server().await;
        let setup = Setup::new();
        setup.config(&format!(
            "Host bad\n Include ${{BSSH_TEST_NOT_SET}}/conf\nHost *\n HostName 127.0.0.1\n Port {}\n",
            good.port
        ));
        let (has_run, output) = setup.run(args).await;
        assert_eq!(has_run, success, "{args:?}: {output}");
        assert_eq!(users(&good).len(), usize::from(success), "{args:?}");
        if !success {
            for part in ["BSSH_TEST_NOT_SET", "'bad'", "line 2"] {
                assert!(output.contains(part), "{args:?}: {output}");
            }
        }
    }
}

/// The names can become part of the shell command of a `ProxyCommand`.
#[tokio::test(flavor = "multi_thread")]
async fn names_with_shell_characters_are_refused_in_every_mode() {
    const NAME: &str = "x$(touch${IFS}LOG)";
    for source in ["host", "user", "jump_host", "jump_user"] {
        let target = server().await;
        let setup = Setup::new();
        setup.config(&format!(
            "Match originalhost {}\n ProxyCommand sh -c 'true %n %h %r; exec nc 127.0.0.1 {}'\n",
            // A `ProxyCommand` of the destination would hide the jump host.
            if source.starts_with("jump") {
                "*,!host"
            } else {
                "*"
            },
            target.port
        ));
        let name = NAME.replace("LOG", setup.log.to_str().unwrap());
        let (host, user, jump) = match source {
            "host" => (name.as_str(), "user", String::new()),
            "user" => ("host", name.as_str(), String::new()),
            "jump_host" => ("host", "user", name.clone()),
            _ => ("host", "user", format!("{name}@jump")),
        };
        let mut content =
            format!("clusters:\n  c:\n    nodes:\n      - {{host: '{host}', user: '{user}'}}\n");
        if !jump.is_empty() {
            content.push_str(&format!("    jump_host: '{jump}'\n"));
        }
        let content = setup.work.write_private("bssh.yaml", &content);
        let content = content.to_str().unwrap();
        let jumps = ["-J", &jump];
        let mut runs = vec![vec!["--config", content, "--cluster", "c", "true"]];
        let destination = format!("{user}@{host}");
        let with_jump = if jump.is_empty() { &[][..] } else { &jumps };
        for last in [
            vec!["-l", user, host, "true"],
            vec![&destination, "true"],
            vec!["-H", &destination, "true"],
        ] {
            runs.push([with_jump, &last].concat());
        }
        for args in runs {
            let (success, output) = setup.run(&args).await;
            assert!(!success, "{args:?}: {output}");
            assert!(!setup.log.exists(), "{args:?}: {output}");
            assert!(target.log.lock().unwrap().is_empty(), "{args:?}: {output}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_can_ask_a_question_on_the_terminal() {
    let target = server().await;
    let setup = Setup::new();
    setup.config(&format!(
        "Match exec \"echo Question > /dev/tty; read answer < /dev/tty; test $answer = yes\"\n HostName 127.0.0.1\n Port {}\n",
        target.port
    ));
    let mut command = setup.work.program(BSSH);
    command
        .arg("-F")
        .arg(setup.work.root.join(".ssh/config"))
        .args(["target", "true"]);
    let replies = vec![("Question", terminal::Reply::Type("yes\n"))];
    let (success, output) = setup.work.run_command_on_tty(command, replies).await;
    assert!(success, "{output}");
    assert_eq!(users(&target).len(), 1, "{output}");
}

/// The command keeps the pipe open for as long as one of its processes lives.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_ends_the_commands_of_all_hosts() {
    use std::io::Read as _;

    let setup = Setup::new();
    nix::unistd::mkfifo(&setup.log, nix::sys::stat::Mode::S_IRWXU).unwrap();
    setup.config(
        "Match exec \"exec 3> LOG; echo %n >&3; echo started > /dev/tty; sleep 90; true\"\n",
    );
    let pipe = setup.log.clone();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        fs::File::open(pipe)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        let _ = sender.send(text);
    });
    let mut command = setup.work.program(BSSH);
    command
        .arg("-F")
        .arg(setup.work.root.join(".ssh/config"))
        .args(["-H", "one,two", "true"]);
    let replies = vec![
        ("started", terminal::Reply::Type("")),
        ("started", terminal::Reply::Type("\u{3}")),
    ];
    let (success, output) = setup.work.run_command_on_tty(command, replies).await;
    assert!(!success, "{output}");
    let names = receiver
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("a command still runs: {output}"));
    let mut names: Vec<_> = names.lines().collect();
    names.sort_unstable();
    assert_eq!(names, ["one", "two"], "{output}");
}

/// As in OpenSSH, `ProxyJump none` and `-J none` leave the place open for a
/// `ProxyCommand` that comes later.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_command_after_proxy_jump_none_is_used() {
    for args in [
        &["after-none", "true"][..],
        &["-H", "after-none", "true"],
        &["-J", "after-none", "target", "true"],
        &["-J", "none", "command", "true"],
        &["-J", "none", "-H", "command", "true"],
    ] {
        let (proxied, target) = (server().await, server().await);
        let setup = Setup::new();
        setup.config(&format!(
            "Host after-none\n ProxyJump none\nHost after-none command\n ProxyCommand nc 127.0.0.1 {}\nHost target\n Port {}\nHost *\n HostName 127.0.0.1\n Port 1\n",
            proxied.port, target.port
        ));
        let (success, output) = setup.run(args).await;
        assert!(success, "{args:?}: {output}");
        assert_eq!(users(&proxied).len(), 1, "{args:?}: {output}");
    }
}

/// It makes no login, but the address family comes from ssh_config.
#[tokio::test(flavor = "multi_thread")]
async fn network_ping_of_a_cluster_reports_an_error_in_ssh_config() {
    let route = Route::new("Match exec \"kill -9 $$\"\n AddressFamily inet6").await;
    let ping = ["network-ping", "--count", "1", "--timeout", "1"];
    let args = ["--config", "bssh.yaml", "--cluster", "direct"];
    let (success, output) = route.setup.run(&[&args[..], &ping].concat()).await;
    assert!(!success, "{output}");
    assert!(output.contains("line 1"), "{output}");
    assert!(!output.contains("Network Ping"), "{output}");
}

/// As in OpenSSH. All commands end before the first connection, so the output
/// cannot come between the output of the hosts.
#[tokio::test(flavor = "multi_thread")]
async fn the_error_output_of_a_command_is_shown() {
    let target = server().await;
    let setup = Setup::new();
    setup.config(&format!(
        "Match exec \"echo output; echo message for %n >&2\"\n HostName 127.0.0.1\n Port {}\n",
        target.port
    ));
    let log = setup.work.root.join("bssh.log");
    let log = log.to_str().unwrap();
    for (args, count) in [
        (&["one", "true"][..], 1),
        (&["-f", "one", "true"], 1),
        (&["-H", "one,two", "true"], 2),
        (&["-J", "one", "-H", "two", "true"], 2),
    ] {
        let messages = |text: &str| text.matches("message for ").count();
        let (success, output) = setup.run(args).await;
        assert!(success, "{args:?}: {output}");
        assert_eq!(messages(&output), count, "{args:?}: {output}");
        assert!(!output.contains("output"), "{args:?}: {output}");

        let _ = fs::remove_file(log);
        let args = [&["-E", log][..], args].concat();
        let (success, output) = setup.run(&args).await;
        assert!(success, "{args:?}: {output}");
        assert_eq!(messages(&output), 0, "{args:?}: {output}");
        let logged = fs::read_to_string(log).unwrap();
        assert_eq!(messages(&logged), count, "{args:?}: {logged}");
    }
}

impl Setup {
    /// Run bssh from a script in which `$0` is the program and `$1` ssh_config.
    async fn run_script(&self, script: &str) -> (bool, String) {
        let mut command = self.work.program("/bin/bash");
        command
            .args(["-c", script, BSSH])
            .arg(self.work.root.join(".ssh/config"));
        self.work.run_without_tty(command, Stdio::null()).await
    }
}

/// OpenSSH closes them all. They may be secret, and a process that stays in the
/// background would keep them open.
#[tokio::test(flavor = "multi_thread")]
async fn programs_get_no_descriptors_of_the_caller() {
    let target = server().await;
    let setup = Setup::new();
    let look = "for i in 7 8 9; do test -e /dev/fd/$i && echo $i; done; true";
    setup.config(&format!(
        "Match exec \"({look}) >> LOG\"\n HostName 127.0.0.1\n ProxyCommand sh -c '({look}) >> LOG; exec nc 127.0.0.1 {}'\n",
        target.port
    ));
    for options in ["", "-f"] {
        let script = format!(
            "exec 7</dev/null 8>/dev/null 9</etc/hosts; exec \"$0\" -F \"$1\" {options} target true"
        );
        let (success, output) = setup.run_script(&script).await;
        assert!(success, "{options}: {output}");
        assert_eq!(setup.logged(), [""; 0], "{options}: {output}");
        assert!(setup.log.exists(), "{options}: {output}");
    }
}

/// `-f` starts a second process, which cannot read a pipe again.
#[tokio::test(flavor = "multi_thread")]
async fn a_configuration_from_a_pipe_is_an_error_with_a_second_process() {
    for (options, success) in [("", true), ("-f", false)] {
        let target = server().await;
        let setup = Setup::new();
        setup.config(&format!(
            "HostName 127.0.0.1\nPort {}\nUser from-file\n",
            target.port
        ));
        let script = format!("exec \"$0\" -F <(cat \"$1\") {options} target.invalid true");
        let (has_run, output) = setup.run_script(&script).await;
        assert_eq!(has_run, success, "{options}: {output}");
        let expected: &[&str] = if success { &["from-file"] } else { &[] };
        assert_eq!(users(&target), expected, "{options}: {output}");
        assert_eq!(
            output.contains("SSH config"),
            !success,
            "{options}: {output}"
        );
    }
}

/// The background process gets the results of the commands in a file.
#[tokio::test(flavor = "multi_thread")]
async fn no_file_with_results_is_left_during_a_run_in_the_background() {
    let target = server().await;
    let setup = Setup::new();
    setup.config(&format!(
        "Match exec \"true\"\n HostName 127.0.0.1\n ProxyCommand sh -c 'ls -A $(dirname $BSSH_INTERNAL_BACKGROUND_SOCKET) >> LOG; exec nc 127.0.0.1 {}'\n",
        target.port
    ));
    let (success, output) = setup.run(&["-f", "target", "true"]).await;
    assert!(success, "{output}");
    assert_eq!(setup.logged(), ["s"], "{output}");
}

/// The settings of a login and of its sockets have tokens, too. Each host has
/// its own values, also a jump host.
#[tokio::test(flavor = "multi_thread")]
async fn tokens_in_users_keys_and_socket_paths_have_the_values_of_each_host() {
    let (jump, one, two) = (server().await, server().await, server().await);
    let setup = Setup::new();
    let keys = ["jump", "one", "two"].map(|name| {
        let key = new_key();
        setup.work.write_key(&format!("id_{name}-u-{name}"), &key);
        key.public_key().clone()
    });
    let hosts = format!(
        "Host jump\n Port {}\nHost one\n Port {}\n ProxyJump jump\nHost two\n Port {}\n",
        jump.port, one.port, two.port
    );
    setup.config(&format!(
        "{hosts}Host *\n HostName 127.0.0.1\n User u-%n\n IdentitiesOnly yes\n IdentityFile {}/id_%n-%r\n",
        setup.work.root.display()
    ));
    let (success, output) = setup.run(&["-H", "one,two", "true"]).await;
    assert!(success, "{output}");
    for ((server, name), key) in [(&jump, "jump"), (&one, "one"), (&two, "two")]
        .into_iter()
        .zip(keys)
    {
        assert_eq!(users(server), [format!("u-{name}")]);
        assert_eq!(server.keys.lock().unwrap()[..], [key], "{name}");
    }

    let root = setup.work.root.display();
    setup.config(&format!(
        "{hosts}Host *\n HostName 127.0.0.1\n User u\n LocalForward {root}/c-%n-%j 127.0.0.1:1\n PermitLocalCommand yes\n LocalCommand /bin/ls {root} > LOG\n",
    ));
    let line = format!("{root}/l-%r:127.0.0.1:1");
    let (success, output) = setup.run(&["-L", &line, "one", "true"]).await;
    assert!(success, "{output}");
    let sockets = setup.logged();
    let sockets: Vec<_> = sockets
        .iter()
        .filter(|name| name.starts_with("c-") || name.starts_with("l-"))
        .collect();
    assert_eq!(sockets, ["c-one-jump", "l-u"], "{output}");
}

/// `config.yaml` and the command line win over ssh_config for a node of a cluster,
/// so tokens must not have the values of ssh_config.
#[tokio::test(flavor = "multi_thread")]
async fn tokens_of_a_cluster_node_have_the_values_of_its_login() {
    let target = server().await;
    let port = target.port;
    let setup = Setup::new();
    let key = new_key();
    setup.work.write_key(&format!("id-yaml-{port}"), &key);
    let root = setup.work.root.display();
    setup.config(&format!(
        "Host node\n HostName 127.0.0.1\n Port 1\n User configured\nMatch exec \"echo '%n %h %p %r' >> LOG\"\n IdentityFile {root}/id-%r-%p\nHost *\n IdentitiesOnly yes\n"
    ));
    let (option, wrong) = (port.to_string(), "    user: wrong\n    port: 2\n");
    let flags = ["-l", "yaml", "-p", &option];
    for (content, options) in [
        (
            format!(
                "defaults:\n  user: yaml\n  port: {port}\nclusters:\n  c:\n    nodes: [node]\n"
            ),
            &[][..],
        ),
        (
            format!("clusters:\n  c:\n    nodes: [node]\n    user: yaml\n    port: {port}\n"),
            &[],
        ),
        (
            format!("clusters:\n  c:\n    nodes: ['yaml@node:{port}']\n{wrong}"),
            &["-l", "x", "-p", "3"],
        ),
        (
            format!(
                "clusters:\n  c:\n    nodes: [{{host: node, user: yaml, port: {port}}}]\n{wrong}"
            ),
            &[],
        ),
        (
            format!("clusters:\n  c:\n    nodes: [node]\n{wrong}"),
            &flags,
        ),
    ] {
        fs::write(setup.work.root.join("bssh.yaml"), &content).unwrap();
        let start = ["--config", "bssh.yaml", "--cluster", "c"];
        let (success, output) = setup.run(&[&start[..], options, &["true"]].concat()).await;
        assert!(success, "{content}{options:?}: {output}");
        let expected = format!("node 127.0.0.1 {port} yaml");
        assert_eq!(setup.logged(), [expected], "{content}{options:?}: {output}");
        fs::remove_file(&setup.log).unwrap();
        assert_eq!(std::mem::take(&mut *target.users.lock().unwrap()), ["yaml"]);
        let keys = std::mem::take(&mut *target.keys.lock().unwrap());
        assert_eq!(keys, [key.public_key().clone()], "{content}{options:?}");
    }
}

/// As in OpenSSH, and before any connection.
#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_token_in_a_setting_stops_the_run_before_any_connection() {
    let target = server().await;
    let setup = Setup::new();
    let root = setup.work.root.display().to_string();
    let forward = format!("{root}/%z:127.0.0.1:1");
    for (option, args) in [
        (format!("IdentityFile {root}/%z"), &["target"][..]),
        (format!("CertificateFile {root}/%z"), &["target"]),
        ("User %r".to_string(), &["target"]),
        ("User ${BSSH_TEST_NOT_SET}".to_string(), &["target"]),
        (format!("ForwardAgent {root}/%z"), &["target"]),
        (format!("RemoteForward {root}/%z 127.0.0.1:1"), &["target"]),
        (String::new(), &["-L", &forward, "target"]),
        // The name could lead to a file that the line does not mean.
        (format!("IdentityFile {root}/%n/id"), &["a/../../target"]),
    ] {
        setup.config(&format!(
            "Host *\n HostName 127.0.0.1\n Port {}\n {option}\n",
            target.port
        ));
        let (success, output) = setup.run(&[args, &["true"]].concat()).await;
        assert!(!success, "{option} {args:?}: {output}");
        assert!(setup.has_no_known_host(), "{option} {args:?}: {output}");
        assert_eq!(events(&target.log), [""; 0], "{option} {args:?}: {output}");
    }
}
