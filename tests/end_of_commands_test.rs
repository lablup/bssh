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

//! End-to-end tests of commands that bssh ends: with `--fail-fast` after another
//! host has failed, at the time limit, and with Ctrl+C in `interactive`. The real program runs against a real
//! `sshd`, which shows whether processes stay on the hosts.

#![cfg(unix)]

use std::fs;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::kill;
use nix::unistd::Pid;

#[path = "common/openssh.rs"]
mod openssh;
#[path = "common/terminal.rs"]
mod terminal;

use openssh::Sshd;
use terminal::{Reply, Workspace, echoes};

/// What a host does depends on its name, as all hosts are the same server.
const JOB: &str = r#"cd "$(dirname "$0")"
echo "out $WHO"
echo "err $WHO" >&2
echo $$ > "$WHO.pid"
case $WHO in
good*) ;;
bad*)
    # The others run, and the good one has ended.
    until [ -s slow.child ] || [ -e alone ]; do sleep 0.1; done
    until [ -s good.pid ] && ! kill -0 "$(cat good.pid)" 2>/dev/null || [ -e alone ]; do sleep 0.1; done
    sleep 1
    exit 3 ;;
slow*)
    sleep 300 &
    echo $! > slow.child
    wait ;;
stubborn*)
    trap '' TERM HUP
    sleep 300 &
    echo $! > slow.child
    wait; wait ;;
left*)
    # Ends, but its child keeps the channel open.
    sleep 300 &
    echo $! > left.child
    exit 0 ;;
esac
"#;

struct Site {
    work: Workspace,
    _server: Sshd,
    job: String,
}

impl Site {
    /// `None` where `sshd` is not installed.
    fn new() -> Option<Self> {
        let work = Workspace::new();
        let key = || {
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap()
        };
        let (host, user) = (key(), key());
        let host = work.write_key("host_key", &host);
        let public = user.public_key().to_openssh().unwrap();
        let authorized = work.write_private("authorized", &public);
        work.write_key("id", &user);
        let options = "AcceptEnv WHO\nMaxStartups 100";
        let server = Sshd::start(&work.root, &[&host], &authorized, options)?;
        fs::create_dir(work.root.join(".ssh")).unwrap();
        let mut config = String::from("Host down\n HostName 127.0.0.1\n Port 1\n");
        for name in ["good", "bad", "slow", "stubborn", "left"] {
            for name in [name.to_string(), format!("{name}2"), format!("{name}3")] {
                config.push_str(&format!("Host {name}\n SetEnv WHO={name}\n"));
            }
        }
        config.push_str(&format!(
            "Host *\n HostName 127.0.0.1\n Port {}\n User {}\n IdentityFile ~/id\n IdentitiesOnly yes\n",
            server.port,
            Sshd::user(),
        ));
        work.write_private(".ssh/config", &config);
        let job = work.write_private("job", JOB);
        Some(Self {
            job: format!("sh {}", job.display()),
            work,
            _server: server,
        })
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = self.work.program(env!("CARGO_BIN_EXE_bssh"));
        command.args(args).arg(&self.job);
        command
    }

    /// Returns the exit status and the output.
    async fn run(&self, args: &[&str]) -> (i32, String) {
        let command = self.command(args);
        let (_, output) = self.work.run_without_tty(command, Stdio::null()).await;
        let (_, status) = output.split_once("unix_wait_status(").unwrap();
        let (status, _) = status.split_once(')').unwrap();
        (status.parse::<i32>().unwrap() >> 8, output)
    }

    fn exists(&self, name: &str) -> bool {
        self.work.root.join(name).exists()
    }

    /// Whether the job of `name` has started, and forget it.
    async fn assert_ended(&self, name: &str) {
        let path = self.work.root.join(name);
        let pid = fs::read_to_string(&path).unwrap_or_else(|_| panic!("{name} did not run"));
        let pid = Pid::from_raw(pid.trim().parse().unwrap());
        let start = Instant::now();
        while kill(pid, None).is_ok() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "{name} still runs"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        fs::remove_file(path).unwrap();
    }

    fn reset(&self) {
        for entry in fs::read_dir(&self.work.root).unwrap() {
            let path = entry.unwrap().path();
            if path
                .extension()
                .is_some_and(|kind| kind == "pid" || kind == "child")
            {
                fs::remove_file(path).unwrap();
            }
        }
    }
}

const PDSH: &str = "--pdsh-compat";

/// The arguments before the command for each mode without a terminal.
fn modes(hosts: &str) -> [Vec<&str>; 4] {
    [
        vec!["-H", hosts],
        vec!["-H", hosts, "--stream"],
        vec!["-H", hosts, "--output-dir", "output"],
        vec![PDSH, "-w", hosts],
    ]
}

fn with_fail_fast(mut args: Vec<&str>) -> Vec<&str> {
    if args[0] == PDSH {
        args.insert(1, "-k");
    } else {
        args.insert(0, "--fail-fast");
    }
    args
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_failure_ends_the_commands_of_the_other_hosts() {
    let Some(site) = Site::new() else { return };
    for args in modes("good,slow,bad") {
        let args = with_fail_fast(args);
        site.reset();
        let start = Instant::now();
        let (status, output) = site.run(&args).await;
        assert_eq!(status, 3, "{args:?}: {output}");
        assert!(start.elapsed() < Duration::from_secs(40), "{args:?}");
        site.assert_ended("slow.pid").await;
        site.assert_ended("slow.child").await;
        assert!(
            output.contains("Cancelled because another host failed"),
            "{output}"
        );
        assert!(
            output.contains(" failed (exit code 3)"),
            "{args:?}: {output}"
        );
        if args[0] != PDSH {
            assert!(
                output.contains("1 successful • 1 failed • 1 cancelled"),
                "{args:?}: {output}"
            );
        }
    }
    let summary = fs::read_dir(site.work.root.join("output")).unwrap();
    let summary = summary.map(|entry| entry.unwrap().path());
    let summary = summary.filter(|path| path.to_str().unwrap().contains("summary"));
    let summary = fs::read_to_string(summary.last().unwrap()).unwrap();
    assert!(
        summary.contains("1 successful, 1 failed, 1 cancelled"),
        "{summary}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_that_ignores_the_request_to_end_is_killed() {
    let Some(site) = Site::new() else { return };
    let (status, output) = site.run(&["--fail-fast", "-H", "good,stubborn,bad"]).await;
    assert_eq!(status, 3, "{output}");
    site.assert_ended("stubborn.pid").await;
    site.assert_ended("slow.child").await;
}

/// Its status has arrived, and only a process that it left behind keeps the
/// channel open. That process goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_that_has_ended_stays_a_success() {
    let Some(site) = Site::new() else { return };
    for args in [
        &["--fail-fast", "-H", "good,left,slow,bad"][..],
        &["--fail-fast", "--stream", "-H", "good,left,slow,bad"],
    ] {
        site.reset();
        let (status, output) = site.run(args).await;
        assert_eq!(status, 3, "{output}");
        assert!(
            output.contains("2 successful • 1 failed • 1 cancelled"),
            "{output}"
        );
        assert!(output.contains("out left"), "{output}");
        let child = fs::read_to_string(site.work.root.join("left.child")).unwrap();
        let child = Pid::from_raw(child.trim().parse().unwrap());
        kill(child, nix::sys::signal::Signal::SIGKILL).expect("it was ended as well");
        site.assert_ended("slow.child").await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_host_starts_after_a_failure() {
    let Some(site) = Site::new() else { return };
    fs::write(site.work.root.join("alone"), "").unwrap();
    let hosts = ["bad", "bad2", "bad3"];
    for args in modes("bad,bad2,bad3") {
        let mut args = with_fail_fast(args);
        site.reset();
        let parallel = if args[0] == PDSH {
            "-f1"
        } else {
            "--parallel=1"
        };
        args.insert(1, parallel);
        let (status, output) = site.run(&args).await;
        assert_eq!(status, 3, "{args:?}: {output}");
        let count = |kind: &str| {
            let exists = |host: &&str| site.exists(&format!("{host}.{kind}"));
            hosts.iter().filter(|host| exists(host)).count()
        };
        assert_eq!(count("pid"), 1, "{args:?}: {output}");
    }
}

/// `down` is refused at once, so the others may not have started yet.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_connection_ends_the_other_hosts() {
    let Some(site) = Site::new() else { return };
    for args in modes("slow,down") {
        let args = with_fail_fast(args);
        site.reset();
        let (status, output) = site.run(&args).await;
        assert_eq!(status, 1, "{args:?}: {output}");
        assert!(
            output.contains("Cancelled because another host failed"),
            "{output}"
        );
        if site.exists("slow.child") {
            site.assert_ended("slow.child").await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_strategies_only_see_hosts_that_were_not_cancelled() {
    let Some(site) = Site::new() else { return };
    for (option, expected) in [
        ("--require-all-success", 1),
        ("--check-all-nodes", 3),
        ("--any-failure", 3),
    ] {
        site.reset();
        let args = ["--fail-fast", option, "-H", "good,slow,bad"];
        let (status, output) = site.run(&args).await;
        assert_eq!(status, expected, "{option}: {output}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_tui_shows_hosts_that_were_cancelled() {
    let Some(site) = Site::new() else { return };
    let command = site.command(&["--fail-fast", "-H", "good,slow,bad"]);
    let replies = vec![("1 cancelled", Reply::Type("q"))];
    let script = r#""${client[@]}""#;
    let output = site
        .work
        .run_program_in_shell(script, command, replies)
        .await;
    assert!(output.contains("status=3"), "{output}");
    assert!(output.contains("[fail-fast] Execution stopped"), "{output}");
    assert!(echoes(&output), "{output}");
    site.assert_ended("slow.child").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_time_limit_has_status_124_in_every_mode() {
    let Some(site) = Site::new() else { return };
    let mut ways: Vec<_> = modes("slow").to_vec();
    ways.push(vec!["slow"]);
    ways.push(vec!["-tt", "slow"]);
    ways.push(vec!["--any-failure", "-H", "good,slow"]);
    ways.push(vec!["-H", "slow,good"]);
    ways.push(vec![
        "-o",
        "ControlMaster=yes",
        "-o",
        "ControlPath=~/mux",
        "slow",
    ]);
    for mut args in ways {
        site.reset();
        let limit = if args[0] == PDSH {
            "-u2"
        } else {
            "--timeout=2"
        };
        let place = usize::from(args[0] == PDSH);
        args.insert(place, limit);
        let (status, output) = site.run(&args).await;
        assert_eq!(status, 124, "{args:?}: {output}");
        let expected = if args[0] == PDSH {
            "slow: command timeout"
        } else {
            "within 2 seconds"
        };
        assert!(output.contains(expected), "{args:?}: {output}");
        site.assert_ended("slow.pid").await;
        site.assert_ended("slow.child").await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_time_limit_counts_by_the_strategies() {
    let Some(site) = Site::new() else { return };
    for (args, expected) in [
        (&["-H", "good,slow"][..], 0),
        (&["--check-all-nodes", "-H", "good,slow"], 1),
        (&["--require-all-success", "-H", "slow,good"], 1),
        (&["--fail-fast", "-H", "good,slow"], 124),
    ] {
        site.reset();
        let args = [&["--timeout=3"], args].concat();
        let (status, output) = site.run(&args).await;
        assert_eq!(status, expected, "{args:?}: {output}");
        site.assert_ended("slow.child").await;
    }
}

/// The terminal has its usual mode afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn the_time_limit_of_a_command_on_the_terminal() {
    let Some(site) = Site::new() else { return };
    let command = site.command(&["--timeout=2", "-t", "slow"]);
    let script = r#""${client[@]}""#;
    let output = site
        .work
        .run_program_in_shell(script, command, Vec::new())
        .await;
    assert!(output.contains("status=124"), "{output}");
    assert!(echoes(&output), "{output}");
    site.assert_ended("slow.child").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_line_in_pdsh_mode_appears_before_the_command_ends() {
    let Some(site) = Site::new() else { return };
    let path = site.work.root.join("shown");
    let mut command = site.command(&[PDSH, "-w", "slow,good"]);
    command.stdin(Stdio::null());
    command.stdout(fs::File::create(&path).unwrap());
    let mut client = command.spawn().unwrap();
    let start = Instant::now();
    let mut lines: Vec<String> = Vec::new();
    while lines.len() < 2 && start.elapsed() < Duration::from_secs(30) {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let shown = fs::read_to_string(&path).unwrap();
        lines = shown.lines().map(str::to_string).collect();
    }
    let is_running = client.try_wait().unwrap().is_none();
    let _ = client.kill();
    client.wait().unwrap();
    for name in ["slow.child", "slow.pid"] {
        let pid = fs::read_to_string(site.work.root.join(name)).unwrap();
        let pid = Pid::from_raw(pid.trim().parse().unwrap());
        let _ = kill(pid, nix::sys::signal::Signal::SIGKILL);
    }
    lines.sort();
    assert_eq!(lines, ["good: out good", "slow: out slow"]);
    assert!(is_running);
}

/// A session with two hosts, and what is typed at which output.
async fn interactive(site: &Site, replies: Vec<(&'static str, Reply)>) -> String {
    let mut client = site.work.program(env!("CARGO_BIN_EXE_bssh"));
    client.args(["-H", "good,good2", "interactive"]);
    let output = site
        .work
        .run_program_in_shell(terminal::RUN_CLIENT, client, replies)
        .await;
    assert!(output.contains("status=0\r\n"), "{output}");
    assert!(echoes(&output), "{output}");
    assert!(output.contains("intr = ^C"), "{output}");
    output
}

/// Before and while the next line is read, and at an empty prompt.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_in_interactive_ends_the_commands_and_not_the_session() {
    let Some(site) = Site::new() else { return };
    let start = Instant::now();
    let output = interactive(
        &site,
        vec![
            (
                "bssh> ",
                Reply::Type("X=kept; echo st''arted; sleep 300 && echo n''ever\n"),
            ),
            ("] started", Reply::Type("")),
            ("] started", Reply::Type("\x03")),
            ("bssh> ", Reply::Type("echo o''ne $X\n")),
            ("] one kept", Reply::Type("")),
            ("] one kept", Reply::Type("")),
            (
                "bssh> ",
                Reply::Type("echo lo''op; while :; do sleep 0.2; done\n"),
            ),
            ("] loop", Reply::Type("")),
            ("] loop", Reply::Type("")),
            ("bssh> ", Reply::Type("garbage\x03")),
            ("bssh> ", Reply::Type("\x03")),
            ("bssh> ", Reply::Type("echo t''wo $X\n")),
            ("] two kept", Reply::Type("")),
            ("] two kept", Reply::Type("")),
            ("bssh> ", Reply::Type("exit\n")),
        ],
    )
    .await;
    assert!(start.elapsed() < Duration::from_secs(60), "{output}");
    assert!(!output.contains("] never"), "{output}");
    assert!(!output.contains("not found"), "{output}");
}

/// Only hosts that get the lines get the key.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_in_interactive_does_not_concern_inactive_hosts() {
    let Some(site) = Site::new() else { return };
    let done = site.work.root.join("done");
    let wait = format!("sleep 8 && echo done >> {}\n", done.display());
    let is_done = {
        let done = done.clone();
        move || done.exists()
    };
    let output = interactive(
        &site,
        vec![
            ("bssh> ", Reply::Type(wait.leak())),
            ("bssh> ", Reply::Type("!node1\n")),
            ("bssh> ", Reply::Type("\x03")),
            ("bssh> ", Reply::When(Box::new(is_done), "exit\n")),
        ],
    )
    .await;
    // The first host would write it at about the same time.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(fs::read_to_string(done).unwrap(), "done\n", "{output}");
}

/// Without a remote terminal, one host gets whole lines as well. The output never
/// pauses here, so there is no prompt.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_in_interactive_with_one_host_and_whole_lines() {
    let Some(site) = Site::new() else { return };
    let mut client = site.work.program(env!("CARGO_BIN_EXE_bssh"));
    client.args(["-T", "-H", "good", "interactive"]);
    // The line editor starts. The prompt itself is empty.
    const PROMPT: &str = "\x1b[?2004h";
    let replies = [
        ("quit.", "while echo o''ut; do sleep 0.02; done\n"),
        ("\nout", "\x03"),
        (PROMPT, "sleep 300 && echo n''ever\n"),
        (PROMPT, "\x03"),
        (PROMPT, "echo l''ast\n"),
        ("\nlast", ""),
        (PROMPT, "exit 3\n"),
    ];
    let replies = replies.map(|(question, reply)| (question, Reply::Type(reply)));
    let output = site
        .work
        .run_program_in_shell(terminal::RUN_CLIENT, client, replies.into())
        .await;
    assert!(output.contains("status=3\r\n"), "{output}");
    assert!(!output.contains("\nnever"), "{output}");
    assert!(output.contains("intr = ^C"), "{output}");
}

/// Another program means the session, not the remote commands.
#[tokio::test(flavor = "multi_thread")]
async fn sigint_from_outside_ends_an_interactive_session_at_a_terminal() {
    let Some(site) = Site::new() else { return };
    for (hosts, options) in [("good,good2", &[][..]), ("good", &["-T"])] {
        let mut client = site.work.program(env!("CARGO_BIN_EXE_bssh"));
        client.args(options).args(["-H", hosts, "interactive"]);
        let replies = vec![
            ("\x1b[?2004h", Reply::Type("echo st''arted; sleep 30\n")),
            ("started", Reply::Signal(nix::sys::signal::Signal::SIGINT)),
        ];
        let output = site
            .work
            .run_program_in_shell(terminal::RUN_CLIENT, client, replies)
            .await;
        assert!(output.contains("status=130\r\n"), "{output}");
        assert!(output.contains("intr = ^C"), "{output}");
        assert!(echoes(&output), "{output}");
    }
}
