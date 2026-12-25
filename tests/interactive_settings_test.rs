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

//! The settings of `bssh interactive`: options, the file, and the block of a
//! cluster in it, in this order.

#![cfg(unix)]

use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

#[allow(dead_code)]
#[path = "common/bssh_server.rs"]
mod bssh_server;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;

use bssh_server::{Server, USER, run};
use terminal::{RUN_CLIENT, Reply, Workspace};

/// The values of `--help`, which are not in effect if the file has others.
const BUILT_IN_PROMPT: &str = "[{node}:{user}@{host}:{pwd}]$ ";

/// `bssh interactive` with the cluster `web`, which is `count` names of the
/// server.
fn interactive(
    server: &Server,
    count: usize,
    of_file: Value,
    of_cluster: Value,
    options: &[&str],
) -> Command {
    interactive_with(&[], server, count, of_file, of_cluster, options)
}

/// The same, with options before the name of the subcommand.
fn interactive_with(
    general: &[&str],
    server: &Server,
    count: usize,
    of_file: Value,
    of_cluster: Value,
    options: &[&str],
) -> Command {
    let port = server.address.port();
    let nodes: Vec<_> = ["127.0.0.1", "localhost"][..count]
        .iter()
        .map(|host| format!("{USER}@{host}:{port}"))
        .collect();
    let config = json!({
        "interactive": of_file,
        "clusters": { "web": { "nodes": nodes, "interactive": of_cluster } },
    });
    server.files.write("bssh.yaml", &config.to_string());
    let known_hosts = format!("UserKnownHostsFile={}", server.files.text("known_hosts"));
    let mut bssh = Command::new(env!("CARGO_BIN_EXE_bssh"));
    server.files.isolate(&mut bssh);
    bssh.env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .args(["-F", "/dev/null", "-o", &known_hosts, "--config"])
        .arg(server.files.path("bssh.yaml"))
        .args(["-o", "StrictHostKeyChecking=no", "-i"])
        .arg(server.files.path("id"))
        .args(["--cluster", "web"])
        .args(general)
        .arg("interactive")
        .args(options);
    bssh
}

/// Run at a terminal, and return everything shown.
async fn at_terminal(client: Command, replies: Vec<(&'static str, Reply)>) -> String {
    let output = Workspace::new()
        .run_program_in_shell(RUN_CLIENT, client, replies)
        .await;
    assert!(output.contains("status=0\r\n"), "{output}");
    output
}

fn type_at(question: &'static str, reply: &'static str) -> (&'static str, Reply) {
    (question, Reply::Type(reply))
}

#[test]
fn the_default_mode_is_that_of_the_file_until_an_option_names_one() {
    let server = Server::start(json!({}));
    let single = json!({ "default_mode": "single_node" });
    let multiplex = json!({ "default_mode": "multiplex" });
    for (of_file, of_cluster, options, is_single) in [
        (json!({}), json!({}), &[][..], false),
        (single.clone(), json!({}), &[], true),
        (json!({}), single.clone(), &[], true),
        (single.clone(), json!({ "work_dir": "/" }), &[], true),
        (single.clone(), multiplex.clone(), &[], false),
        (single, json!({}), &["--multiplex"], false),
        (multiplex, json!({}), &["--single-node"], true),
    ] {
        let description = format!("{of_file} {of_cluster} {options:?}");
        let client = interactive(&server, 2, of_file, of_cluster, options);
        let (_, stdout, stderr) = run(client);
        let shown = format!("{description}: {stdout}{stderr}");
        assert_eq!(stdout.contains("Select node (1-2)"), is_single, "{shown}");
        assert_eq!(
            stdout.contains("multiplex mode started"),
            !is_single,
            "{shown}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_prompt_has_the_format_of_the_option_or_the_file() {
    let server = Server::start(json!({}));
    let home = server.files.path("home").canonicalize().unwrap();
    let home = home.display();
    let of_file = json!({ "prompt_format": "global {host}> ", "work_dir": "/" });
    for (of_cluster, options, expected) in [
        (json!({}), &[][..], "global 127.0.0.1,localhost> "),
        (
            json!({ "prompt_format": "of {user}> " }),
            &[],
            "of tester> ",
        ),
        (
            json!({}),
            &["--prompt-format", "{node} in {pwd}> "],
            "tester@127.0.0.1,tester@localhost in /> ",
        ),
        // Also if this is the built-in one.
        (
            json!({}),
            &["--prompt-format", BUILT_IN_PROMPT],
            "[tester@127.0.0.1,tester@localhost:tester@127.0.0.1,localhost:/]$ ",
        ),
    ] {
        let client = interactive(&server, 2, of_file.clone(), of_cluster, options);
        let end = if options.contains(&BUILT_IN_PROMPT) {
            "]$ "
        } else {
            "> "
        };
        let output = at_terminal(client, vec![type_at(end, "exit\n")]).await;
        assert!(output.contains(expected), "{expected:?}: {output}");
        assert!(!output.contains("bssh> "), "{output}");
    }

    // It follows a `cd`, and shows which hosts get the next line.
    let options = ["--prompt-format", "{host} {pwd}> "];
    let client = interactive(&server, 2, json!({}), json!({}), &options);
    let output = at_terminal(
        client,
        vec![
            type_at("> ", "!node2\n"),
            type_at("> ", "cd /usr\n"),
            type_at("localhost /usr> ", "!all\n"),
            type_at("localhost ", "exit\n"),
        ],
    )
    .await;
    for expected in [
        format!("127.0.0.1,localhost {home}> "),
        format!("localhost {home}> "),
        "localhost /usr> ".to_string(),
        format!("127.0.0.1,localhost {home},/usr> "),
    ] {
        assert!(output.contains(&expected), "{expected:?}: {output}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn one_host_shows_the_prompt_of_its_shell_or_the_format() {
    let server = Server::start(json!({}));
    let warning = "--prompt-format has no effect here";
    let options = ["--prompt-format", "{user} in {pwd}> "];

    let client = interactive(&server, 1, json!({}), json!({}), &options);
    let output = at_terminal(client, vec![type_at("Connected to", "exit 0\n")]).await;
    assert!(output.contains(warning), "{output}");

    // Without a remote terminal, bssh reads the lines.
    let client = interactive_with(&["-T"], &server, 1, json!({}), json!({}), &options);
    let replies = vec![
        type_at("> ", "cd /usr\n"),
        type_at("tester in /usr> ", "exit\n"),
    ];
    let output = at_terminal(client, replies).await;
    assert!(!output.contains(warning), "{output}");
}

/// The answer of the shell may come late, also long after the start.
#[tokio::test(flavor = "multi_thread")]
async fn the_prompt_waits_for_the_directory_and_ignores_errors() {
    let server = Server::start(json!({}));
    let mark = server.files.path("home").join("mark");
    let options = ["--prompt-format", "{user} in {pwd}> "];
    let client = interactive_with(&["-T"], &server, 1, json!({}), json!({}), &options);
    // Longer than bssh waits for a directory.
    let first_prompt = std::cell::OnceCell::new();
    let is_later = move || {
        let since = first_prompt.get_or_init(Instant::now);
        since.elapsed() > Duration::from_millis(2200)
    };
    let replies = vec![
        (
            "> ",
            Reply::When(Box::new(is_later), "cd /usr; sleep 0.5\n"),
        ),
        // This error follows the answer.
        type_at(
            "tester in /usr> ",
            "cd /; (sleep 0.3; echo /wrong >&2; : > ~/mark) &\n",
        ),
        (
            "tester in /> ",
            Reply::When(Box::new(move || mark.exists()), "true\n"),
        ),
        type_at("> ", "exit\n"),
    ];
    let output = at_terminal(client, replies).await;
    assert!(!output.contains("in /wrong"), "{output}");
}

/// The shell cannot tell its directory then, and the last known one is shown.
#[tokio::test(flavor = "multi_thread")]
async fn the_prompt_comes_while_a_program_prints_without_end() {
    let server = Server::start(json!({}));
    let options = ["--prompt-format", "<{pwd}> "];
    let client = interactive(&server, 2, json!({}), json!({}), &options);
    let start = Instant::now();
    let replies = vec![
        type_at("/home> ", "cd /; yes\n"),
        type_at("/home> ", "exit\n"),
    ];
    at_terminal(client, replies).await;
    let time = start.elapsed();
    assert!(time < Duration::from_secs(15), "{time:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_shell_of_one_host_starts_in_the_directory() {
    let server = Server::start(json!({}));
    let of_file = json!({ "work_dir": "/usr" });
    for (options, expected) in [
        (&[][..], "in /usr-2"),
        (&["--work-dir", "/"], "in /-2"),
        // As with several hosts, the shell says so and goes on.
        (&["--work-dir", "/not/there"], "/not/there"),
    ] {
        let client = interactive(&server, 1, of_file.clone(), json!({}), options);
        let replies = vec![type_at("Connected to", "echo in $PWD-$((1+1)); exit 0\n")];
        let output = at_terminal(client, replies).await;
        assert!(output.contains(expected), "{options:?}: {output}");
        assert!(output.contains("-2\r\n"), "{options:?}: {output}");
    }
}

/// The name of a directory, which another command or another word would follow
/// if a shell read it as it is.
const ODD_NAME: &str = "a b; touch made $(touch made) it's";

/// The option takes a directory, not a piece of a command. The shell replaces `~`
/// and variables.
#[tokio::test(flavor = "multi_thread")]
async fn no_character_of_the_directory_starts_a_command() {
    let server = Server::start(json!({}));
    let home = server.files.path("home");
    let odd = format!("home/{ODD_NAME}");
    std::fs::create_dir(home.join(ODD_NAME)).unwrap();
    std::fs::create_dir(home.join("-")).unwrap();
    for (directory, expected) in [
        (server.files.text(&odd), odd.as_str()),
        (format!("~/{ODD_NAME}"), &odd),
        (format!("${{HOME}}/{ODD_NAME}"), &odd),
        // Not the last directory.
        ("-".to_string(), "home/-"),
        // Like no directory.
        (String::new(), "home"),
    ] {
        let options = ["--work-dir", directory.as_str()];
        let client = interactive(&server, 1, json!({}), json!({}), &options);
        let replies = vec![type_at(
            "Connected to",
            "echo \"in $PWD-$((1+1))\"; exit 0\n",
        )];
        let output = at_terminal(client, replies).await;
        // The start differs on macOS, where /var is a link.
        let line = format!("/{expected}-2\r\n");
        assert!(output.contains(&line), "{directory:?}: {output}");

        server.files.write("lines", "echo \"in $PWD-$((1+1))\"\n");
        let of_file = json!({ "work_dir": directory });
        let mut client = interactive(&server, 2, of_file, json!({}), &[]);
        client.stdin(std::fs::File::open(server.files.path("lines")).unwrap());
        let (_, stdout, stderr) = run(client);
        let line = format!("/{expected}-2\n");
        let shown = format!("{directory:?}: {stdout}{stderr}");
        assert_eq!(stdout.matches(&line).count(), 2, "{shown}");
    }
    assert!(!home.join("made").exists());

    // A terminal would take these for keys.
    for directory in ["/usr\ntouch made", "/usr\x15touch made\r", "/usr\x1b[A"] {
        for count in [1, 2] {
            let of_file = json!({ "work_dir": directory });
            let client = interactive(&server, count, of_file, json!({}), &[]);
            let (code, stdout, stderr) = run(client);
            let shown = format!("{directory:?} {count}: {stdout}{stderr}");
            assert_ne!(code, Some(0), "{shown}");
            assert!(stderr.contains("control character"), "{shown}");
            assert!(!stdout.contains("onnected"), "{shown}");
        }
    }
    assert!(!home.join("made").exists());
}

#[test]
fn the_history_is_in_the_file_of_the_option() {
    let server = Server::start(json!({}));
    let home = server.files.path("home");
    server.files.write("lines", "true\n");
    let of_file = json!({ "history_file": "~/of_file" });
    for (options, expected) in [
        (&[][..], "of_file"),
        (&["--history-file", "~/.bssh_history"], ".bssh_history"),
        (&["--history-file", "~/of_option"], "of_option"),
    ] {
        let mut client = interactive(&server, 2, of_file.clone(), json!({}), options);
        client.stdin(std::fs::File::open(server.files.path("lines")).unwrap());
        let (code, stdout, stderr) = run(client);
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        for name in ["of_file", ".bssh_history", "of_option"] {
            let exists = home.join(name).exists();
            assert_eq!(exists, name == expected, "{options:?}: {name}");
            let _ = std::fs::remove_file(home.join(name));
        }
    }
}

#[test]
fn nodes_have_the_colors_of_the_file() {
    let server = Server::start(json!({}));
    server.files.write("lines", "pwd\n");
    let run = |mut client: Command| {
        client.stdin(std::fs::File::open(server.files.path("lines")).unwrap());
        run(client)
    };
    let of_file = json!({ "colors": { "127.0.0.1": "red", "localhost": "blurple" } });
    let client = interactive_with(
        &["--color=always"],
        &server,
        2,
        of_file.clone(),
        json!({}),
        &[],
    );
    let (_, stdout, stderr) = run(client);
    assert!(
        stdout.contains("[\x1b[31mtester@127.0.0.1\x1b[0m] /"),
        "{stdout}"
    );
    assert!(
        stdout.contains("[\x1b[36mtester@localhost\x1b[0m] /"),
        "{stdout}"
    );
    let warning = "Warning: interactive.colors.localhost: 'blurple' is no color; use black, red, green, yellow, blue, magenta, cyan, white, or one of them after 'bright_'\n";
    assert!(stderr.contains(warning), "{stderr}");
    // The other commands do not use them.
    let of_cluster = json!({ "colors": { "localhost": "bright_blue" } });
    let client = interactive_with(&["--color=always"], &server, 2, of_file, of_cluster, &[]);
    let (_, stdout, stderr) = run(client);
    assert!(
        stdout.contains("[\x1b[94mtester@localhost\x1b[0m] /"),
        "{stdout}"
    );
    assert!(!stderr.contains("Warning"), "{stderr}");
}

#[test]
fn the_command_for_all_nodes_works_with_every_prefix() {
    let server = Server::start(json!({}));
    for (of_file, command) in [
        (json!({}), "!broadcast"),
        (json!({ "broadcast_prefix": "!all " }), "!all"),
        (json!({ "broadcast_prefix": "!all " }), "!broadcast"),
        (json!({ "node_switch_prefix": "@" }), "!broadcast"),
        (json!({ "node_switch_prefix": "@" }), "@broadcast"),
        (
            json!({ "broadcast_prefix": "", "node_switch_prefix": "" }),
            "!broadcast",
        ),
    ] {
        let switch = if command.starts_with('@') || of_file["node_switch_prefix"] == "@" {
            "@node1"
        } else {
            "!node1"
        };
        // The space does not send the name of the node to the shells.
        let lines = format!(" {switch}\necho one-$((40+2))\n{command} echo to-$((40+2))\n");
        server.files.write("lines", &lines);
        let mut client = interactive(&server, 2, of_file.clone(), json!({}), &[]);
        client.stdin(std::fs::File::open(server.files.path("lines")).unwrap());
        let (_, stdout, stderr) = run(client);
        let shown = format!("{of_file} {command}: {stdout}{stderr}");
        assert_eq!(stdout.matches("] to-42").count(), 2, "{shown}");
        assert_eq!(stdout.matches("] one-42").count(), 1, "{shown}");
    }
}
