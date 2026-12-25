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

//! The sessions of `bssh interactive` and those that get the password of sudo
//! have the options of ssh_config that `bssh host` has.

#![cfg(unix)]

use std::path::Path;

#[path = "common/client.rs"]
mod client;
#[path = "common/control_master.rs"]
mod control_master;
#[path = "common/openssh.rs"]
mod openssh;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;
#[allow(dead_code)]
#[path = "common/unused_port.rs"]
mod unused_port;

use control_master::{Setup, run, stderr, stdout};
use openssh::Agent;
use ssh_server::TestServer;
use terminal::{RUN_CLIENT, Reply};

/// What the remote shell has. The quotes keep the typed line apart from its output.
const SHOW: &str = "echo \"<\"$SENT,$SET,${SSH_AUTH_SOCK:+agent},$PWD\">\"\n";

const OPTIONS: [&str; 10] = [
    "-o",
    "SendEnv=SENT",
    "-o",
    "SetEnv=SET=set",
    "-o",
    "ForwardAgent=yes",
    "-o",
    "PermitLocalCommand=yes",
    "-o",
    "LocalCommand=echo local:%n",
];

fn agent_of(setup: &Setup) -> Agent {
    let directory = setup.work.root.join("agent");
    std::fs::create_dir(&directory).unwrap();
    Agent::start(&directory, &[] as &[&Path])
}

#[tokio::test(flavor = "multi_thread")]
async fn shells_that_read_lines_have_the_options_of_ssh_config() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let agent = agent_of(&setup);
    for hosts in ["here", "here,other"] {
        let mut client = setup.work.command(&OPTIONS);
        client
            .args(["-H", hosts, "interactive", "--work-dir", "/usr"])
            .env("SENT", "sent")
            .env("SSH_AUTH_SOCK", &agent.socket);
        let output = run(client, &format!("{SHOW}exit\n")).await;
        let shown = stdout(&output);
        let wanted = hosts.split(',').count();
        let count = shown.matches("<sent,set,agent,/usr>").count();
        assert_eq!(count, wanted, "{hosts}: {shown}{}", stderr(&output));
        for host in hosts.split(',') {
            let line = format!("local:{host}\n");
            assert!(shown.contains(&line), "{hosts}: {shown}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shell_at_a_terminal_has_the_options_of_ssh_config() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let agent = agent_of(&setup);
    let mut client = setup.work.command(&OPTIONS);
    client
        .args(["-o", "EscapeChar=%", "-H", "here", "interactive"])
        .args(["--work-dir", "/usr"])
        .env("SENT", "sent")
        .env("SSH_AUTH_SOCK", &agent.socket);
    let output = setup
        .work
        .run_program_in_shell(
            RUN_CLIENT,
            client,
            vec![
                ("Connected to", Reply::Type(SHOW)),
                ("<sent,set,agent,/usr>", Reply::Type("\n%.")),
            ],
        )
        .await;
    assert!(output.contains("<sent,set,agent,/usr>"), "{output}");
    assert!(output.contains("local:here"), "{output}");
    assert!(output.contains("status=255"), "{output}");
}

/// These are for other sessions, and would leave this one without a shell.
#[tokio::test(flavor = "multi_thread")]
async fn a_remote_command_is_not_for_interactive_shells() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let options = ["-o", "RemoteCommand=false", "-o", "SessionType=none"];
    let mut client = setup.work.command(&options);
    client.args(["-H", "here", "interactive"]);
    let output = run(client, "echo sh''ell\nexit 3\n").await;
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(stdout(&output).contains("\nshell\n"), "{output:?}");
}

/// The session used to wait for a shell without end, also after the input.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_shell_is_an_error() {
    let server = TestServer {
        refuses_shells: true,
        ..Default::default()
    };
    let (work, _) = client::two_hosts(server).await;
    for args in [
        &["a"][..],
        &["-H", "a", "interactive"],
        &["-H", "a,b", "interactive"],
    ] {
        let output = run(work.command(args), "true\n").await;
        assert_eq!(output.status.code(), Some(255), "{args:?}: {output:?}");
        let refusals = stderr(&output)
            .matches("shell request failed: the server refused it")
            .count();
        let hosts = args.iter().find(|host| host.starts_with('a')).unwrap();
        assert_eq!(refusals, hosts.split(',').count(), "{args:?}: {output:?}");
    }
}

/// Nobody sees how a script ends, whether its input ends before the shells or later.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_for_several_shells_ends_with_their_status() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let missing = format!("Port={}", unused_port::unused_port());
    for (hosts, options, script, expected) in [
        ("here,other", None, "true\n", 0),
        ("here,other", None, "sleep 0.5; (exit 4)\n", 4),
        ("here,other", None, "exit 4\n", 4),
        ("here,other", None, "(exit 4)\nexit\n", 4),
        (
            "here,other",
            None,
            "test $SERVER = here || kill -9 $$\n",
            255,
        ),
        // One host cannot be reached. The first value of an option counts.
        ("here,missing", Some(missing), "true\n", 255),
    ] {
        let config = setup.path("ssh_config");
        if let Some(port) = options {
            let hosts = std::fs::read_to_string(&config).unwrap();
            let port = port.replace('=', " ");
            let missing = format!("Host missing\n    HostName 127.0.0.1\n    {port}\n{hosts}");
            setup.work.write_private("ssh_config", &missing);
        }
        for _ in 0..3 {
            let client = setup.work.command(&["-H", hosts, "interactive"]);
            let output = run(client, script).await;
            assert_eq!(output.status.code(), Some(expected), "{script}: {output:?}");
        }
    }
}

/// As in OpenSSH. A missing desktop notification must stop no work.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_command_that_fails_gives_a_warning() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    for hosts in [&["here"][..], &["-H", "here,other"]] {
        for local in ["exit 3", "kill -9 $$", "/nowhere/program"] {
            let mut client = setup.work.command(&["-o", "PermitLocalCommand=yes"]);
            client.args(["-o", &format!("LocalCommand={local}")]);
            client.args(hosts).arg("echo r''an");
            let output = run(client, "").await;
            let count = hosts.last().unwrap().split(',').count();
            assert_eq!(output.status.code(), Some(0), "{local}: {output:?}");
            assert_eq!(
                stdout(&output).matches("ran\n").count(),
                count,
                "{output:?}"
            );
            let warnings = stderr(&output)
                .matches("Warning: LocalCommand failed")
                .count();
            assert_eq!(warnings, count, "{local}: {output:?}");
        }
    }
}

/// As in OpenSSH, and before the data of the target.
#[tokio::test(flavor = "multi_thread")]
async fn stdio_forwarding_runs_the_local_command() {
    let Some(mut setup) = Setup::without_master() else {
        return;
    };
    let target = format!("127.0.0.1:{}", setup.start_server("target"));
    for permit in ["yes", "no"] {
        let permitted = format!("PermitLocalCommand={permit}");
        let mut client = setup.work.command(&["-o", &permitted]);
        // This option cannot apply here, but ssh_config may have it for all hosts.
        client.args(["-o", "ForkAfterAuthentication=yes"]);
        client.args(["-o", "LocalCommand=echo local:%n", "-W", &target, "here"]);
        let output = run(client, "").await;
        let shown = stdout(&output);
        let expected = match permit {
            "yes" => "local:here\nSSH-2.0-",
            _ => "SSH-2.0-",
        };
        assert!(shown.starts_with(expected), "{output:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_with_the_password_of_sudo_gets_the_agent_if_asked() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let agent = agent_of(&setup);
    for (forward, wanted) in [("yes", "<agent>"), ("no", "<>")] {
        for hosts in [&["here"][..], &["-H", "here,other"]] {
            let option = format!("ForwardAgent={forward}");
            let mut client = setup.work.command(&["-o", &option, "--sudo-password"]);
            client
                .args(hosts)
                .arg("echo \"<\"${SSH_AUTH_SOCK:+agent}\">\"")
                .env("BSSH_SUDO_PASSWORD", "secret")
                .env("SSH_AUTH_SOCK", &agent.socket);
            let output = run(client, "").await;
            let shown = stdout(&output);
            assert!(output.status.success(), "{output:?}");
            let count = shown.lines().filter(|line| line.trim() == wanted).count();
            let hosts = hosts.last().unwrap().split(',').count();
            assert_eq!(count, hosts, "{forward}: {output:?}");
        }
    }
}
