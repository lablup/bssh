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
//! host has failed, at the time limit, and with Ctrl+C in `interactive`. The real
//! program runs against a real `sshd`, which shows whether processes stay on the
//! hosts.

#![cfg(unix)]

use std::fs;
use std::net::TcpListener;
use std::path::Path;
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
echo $PPID > "$WHO.server"
echo $$ > "$WHO.pid"
case $WHO in
good*) ;;
bad*)
    # The others run, and the client has closed the connection of the good one.
    until [ -s slow.child ] || [ -e alone ]; do sleep 0.1; done
    until [ -s good.pid ] && ! kill -0 "$(cat good.server)" 2>/dev/null || [ -e alone ]; do sleep 0.1; done
    if [ -e with-left ]; then
        # Nothing here shows when the client knows its status.
        until [ -s left.child ] && ! kill -0 "$(cat left.pid)" 2>/dev/null; do sleep 0.1; done
        sleep 2
    fi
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
    /// Connections to the host `silent` wait here for an answer.
    _silent: TcpListener,
    job: String,
}

impl Site {
    /// `None` where `sshd` is not installed.
    fn new() -> Option<Self> {
        Self::with_options(|_| String::new())
    }

    /// `options` for `sshd` can contain the directory of the test.
    fn with_options(options: impl Fn(&Path) -> String) -> Option<Self> {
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
        let options = format!("AcceptEnv WHO\nMaxStartups 100\n{}", options(&work.root));
        let server = Sshd::start(&work.root, &[&host], &authorized, &options)?;
        fs::create_dir(work.root.join(".ssh")).unwrap();
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut config = format!(
            "Host down\n HostName 127.0.0.1\n Port 1\nHost silent\n HostName 127.0.0.1\n Port {}\n",
            silent.local_addr().unwrap().port()
        );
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
            // So the parent of the job is the process of the connection.
            job: format!("exec sh {}", job.display()),
            work,
            _server: server,
            _silent: silent,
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

    /// Like [`Self::run`], with a short time limit after `option`. On a busy machine it
    /// may pass before the job of `slow` has started, which then gets more time.
    async fn run_with_limit(&self, option: &str, place: usize, args: &[&str]) -> (i32, String) {
        for seconds in [2, 6] {
            self.reset();
            let limit = format!("{option}{seconds}");
            let mut args = args.to_vec();
            args.insert(place, &limit);
            let result = self.run(&args).await;
            if self.exists("slow.child") {
                return result;
            }
        }
        panic!("the job did not start: {args:?}");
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
                .is_some_and(|kind| kind == "pid" || kind == "child" || kind == "server")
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
        if !args.contains(&"--output-dir") {
            for printed in ["out slow", "err slow"] {
                assert!(output.contains(printed), "{args:?}: {output}");
            }
        }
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
    fs::write(site.work.root.join("with-left"), "").unwrap();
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

/// Also if all hosts are done at the same moment, because nothing had started yet.
#[tokio::test(flavor = "multi_thread")]
async fn the_reason_for_the_end_is_always_shown() {
    let Some(site) = Site::new() else { return };
    for args in modes("silent,down") {
        let args = with_fail_fast(args);
        let start = Instant::now();
        let (status, output) = site.run(&args).await;
        assert!(start.elapsed() < Duration::from_secs(20), "{args:?}");
        assert_eq!(status, 1, "{args:?}: {output}");
        assert_eq!(
            output.matches("xecution stopped: ").count(),
            1,
            "{args:?}: {output}"
        );
    }
}

/// Files go to all hosts, and the user has to know that.
#[tokio::test(flavor = "multi_thread")]
async fn fail_fast_is_for_commands() {
    let Some(site) = Site::with_options(|_| "Subsystem sftp internal-sftp".into()) else {
        return;
    };
    let file = site.work.write_private("file", "content");
    let copy = site.work.root.join("copy");
    let mut client = site.work.program(env!("CARGO_BIN_EXE_bssh"));
    client.args([
        "--fail-fast",
        "--parallel",
        "1",
        "-H",
        "down,good",
        "upload",
    ]);
    client.arg(file).arg(&copy);
    let (_, output) = site.work.run_without_tty(client, Stdio::null()).await;
    assert!(copy.exists(), "{output}");
    let warning = "--fail-fast has no effect for the `upload` subcommand";
    assert!(output.contains(warning), "{output}");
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
    for args in ways {
        let (option, place, expected) = if args[0] == PDSH {
            ("-u", 1, "slow: command timeout")
        } else {
            ("--timeout=", 0, " within ")
        };
        let (status, output) = site.run_with_limit(option, place, &args).await;
        assert_eq!(status, 124, "{args:?}: {output}");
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
        let (status, output) = site.run_with_limit("--timeout=", 0, args).await;
        assert_eq!(status, expected, "{args:?}: {output}");
        site.assert_ended("slow.child").await;
    }
}

/// The terminal has its usual mode afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn the_time_limit_of_a_command_on_the_terminal() {
    let Some(site) = Site::new() else { return };
    // As in `run_with_limit`.
    for limit in ["--timeout=2", "--timeout=6"] {
        let command = site.command(&[limit, "-t", "slow"]);
        let script = r#""${client[@]}""#;
        let output = site
            .work
            .run_program_in_shell(script, command, Vec::new())
            .await;
        assert!(output.contains("status=124"), "{output}");
        assert!(echoes(&output), "{output}");
        if site.exists("slow.child") {
            break;
        }
    }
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
    let has_child = || !processes(&site.work.root.join("slow.child")).is_empty();
    while (lines.len() < 2 || !has_child()) && start.elapsed() < Duration::from_secs(30) {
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

/// The line editor waits for a line.
const PROMPT: &str = "\x1b[?2004h";
/// It has a line.
const ENTERED: &str = "\x1b[?2004l";
const HINT: &str = "Press Ctrl+C again within 1 second to end the remote shells";

/// Sessions that read whole lines: with several hosts, and with one.
const SESSIONS: [(usize, &[&str]); 2] = [(2, &["-H", "good,good2"]), (1, &["-T", "-H", "good"])];

/// Run such a session, and check that it leaves the terminal as it was.
async fn interactive(site: &Site, hosts: &[&str], replies: Vec<(&'static str, Reply)>) -> String {
    interactive_with(site, hosts, &[], replies).await
}

/// The same, with options of the subcommand.
async fn interactive_with(
    site: &Site,
    hosts: &[&str],
    options: &[&str],
    replies: Vec<(&'static str, Reply)>,
) -> String {
    let mut client = site.work.program(env!("CARGO_BIN_EXE_bssh"));
    client.args(hosts).arg("interactive").args(options);
    let output = site
        .work
        .run_program_in_shell(terminal::RUN_CLIENT, client, replies)
        .await;
    assert!(echoes(&output), "{output}");
    assert!(output.contains("intr = ^C"), "{output}");
    output
}

/// Forget what an earlier session has written.
fn remove(path: &Path) {
    if path.exists() {
        fs::remove_file(path).unwrap();
    }
}

/// The processes whose numbers are in the lines of `path`.
fn processes(path: &Path) -> Vec<Pid> {
    let lines = fs::read_to_string(path).unwrap_or_default();
    let pids = lines.lines().map(|pid| Pid::from_raw(pid.parse().unwrap()));
    pids.collect()
}

fn have_ended(processes: &[Pid]) -> bool {
    processes.iter().all(|pid| kill(*pid, None).is_err())
}

/// While a command runs, and while a line is typed.
#[tokio::test(flavor = "multi_thread")]
async fn one_ctrl_c_in_interactive_changes_nothing_on_the_hosts() {
    let Some(site) = Site::new() else { return };
    let [started, go] = ["started", "go"].map(|name| site.work.root.join(name));
    let line = format!(
        "X=kept; echo $$ >> {}; until [ -e {} ]; do sleep 0.1; done; echo wh''ole line\n",
        started.display(),
        go.display()
    );
    let line: &str = line.leak();
    for (count, hosts) in SESSIONS {
        remove(&started);
        remove(&go);
        let (started, go) = (started.clone(), go.clone());
        let have_started = move || processes(&started).len() == count;
        let replies = vec![
            (PROMPT, Reply::Type(line)),
            (ENTERED, Reply::When(Box::new(have_started), "\x03")),
            (
                HINT,
                Reply::Do(Box::new(move || fs::write(&go, "").unwrap())),
            ),
            // This only removes the line, however soon.
            (PROMPT, Reply::Type("garbage\x03")),
            (PROMPT, Reply::Type("\x03")),
            (HINT, Reply::Type("\n")),
            (PROMPT, Reply::Type("\x03")),
            (HINT, Reply::Type("echo st''ill $X; exit 0\n")),
        ];
        let output = interactive(&site, hosts, replies).await;
        assert!(output.contains("status=0\r\n"), "{output}");
        for shown in ["whole line\r\n", "still kept\r\n"] {
            assert_eq!(output.matches(shown).count(), count, "{output}");
        }
    }
}

/// What the shells still had to do does not run either. The output never pauses, so
/// one host has no prompt.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_ctrl_c_in_interactive_ends_the_remote_shells() {
    let Some(site) = Site::new() else { return };
    let started = site.work.root.join("started");
    let line = format!(
        "echo $$ >> {}; while echo o''ut; do sleep 0.02; done; echo n''ever\n",
        started.display()
    );
    let line: &str = line.leak();
    for (count, hosts) in SESSIONS {
        remove(&started);
        let path = started.clone();
        let have_started = move || processes(&path).len() == count;
        let replies = vec![
            (PROMPT, Reply::Type(line)),
            (ENTERED, Reply::When(Box::new(have_started), "")),
            ("", Reply::Until(Box::new(|| false), "\x03")),
        ];
        let output = interactive(&site, hosts, replies).await;
        assert!(output.contains(HINT), "{output}");
        assert!(output.contains("status=255\r\n"), "{output}");
        assert!(!output.contains("never\r\n"), "{output}");
        let processes = processes(&started);
        let start = Instant::now();
        while !have_ended(&processes) {
            assert!(start.elapsed() < Duration::from_secs(10), "{output}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Only hosts that get the lines get the key.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_in_interactive_does_not_concern_inactive_hosts() {
    let Some(site) = Site::new() else { return };
    let [first, go, done] = ["first", "go", "done"].map(|name| site.work.root.join(name));
    let on_first = format!("echo $$ > {}; sleep 300\n", first.display());
    let on_second = format!(
        "until [ -e {} ]; do sleep 0.1; done; echo done > {}\n",
        go.display(),
        done.display()
    );
    let has_started = {
        let first = first.clone();
        move || !processes(&first).is_empty()
    };
    let has_ended = move || have_ended(&processes(&first));
    let replies = vec![
        (PROMPT, Reply::Type("!node2\n")),
        (PROMPT, Reply::Type(on_second.leak())),
        (PROMPT, Reply::Type("!node1\n")),
        (PROMPT, Reply::Type(on_first.leak())),
        (PROMPT, Reply::When(Box::new(has_started), "")),
        ("", Reply::Until(Box::new(has_ended), "\x03")),
        (
            HINT,
            Reply::Do(Box::new(move || fs::write(&go, "").unwrap())),
        ),
        (
            PROMPT,
            Reply::When(Box::new(move || done.exists()), "exit\n"),
        ),
    ];
    let output = interactive(&site, SESSIONS[0].1, replies).await;
    // The second host is still connected.
    assert!(output.contains("status=0\r\n"), "{output}");
}

/// A site on which every login only gets what the client sends, as a program does
/// that is no shell. Each writes it to a file.
fn site_without_shell() -> Option<Site> {
    Site::with_options(|root| format!("ForceCommand cat >> {}/got.$$", root.display()))
}

/// Wait until `count` programs have received `expected` each, and forget it.
async fn assert_received(site: &Site, count: usize, expected: &str) {
    let files = || {
        let files = fs::read_dir(&site.work.root).unwrap();
        files
            .map(|file| file.unwrap().path())
            .filter(|path| path.file_stem().is_some_and(|name| name == "got"))
    };
    let received = || -> Vec<String> {
        files()
            .map(|path| fs::read_to_string(path).unwrap())
            .collect()
    };
    let start = Instant::now();
    while received() != vec![expected; count] {
        let received = received();
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{received:?} instead of {expected:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    files().for_each(|path| remove(&path));
}

/// The program at the other end may be no shell, and take each line as its input.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_in_interactive_types_nothing_into_the_remote_program() {
    let Some(site) = site_without_shell() else {
        return;
    };
    for (count, hosts) in SESSIONS {
        let replies = [(PROMPT, "\x03"), (PROMPT, "hello\n"), (PROMPT, "\x04")];
        let replies = replies.map(|(question, reply)| (question, Reply::Type(reply)));
        let options = ["--prompt-format", "{host}> "];
        interactive_with(&site, hosts, &options, replies.into()).await;
        assert_received(&site, count, "hello\n").await;
    }
}

/// bssh asks for the directory only for a prompt that shows it.
#[tokio::test(flavor = "multi_thread")]
async fn the_remote_program_gets_pwd_only_for_a_prompt_with_the_directory() {
    const FORMAT: &str = "--prompt-format";
    const DIRECTORY: [&str; 2] = ["--work-dir", "/tmp"];
    let [several, one] = SESSIONS;
    let Some(site) = site_without_shell() else {
        return;
    };
    for ((count, hosts), format, expected) in [
        // The prompt that one host has without a format shows it.
        (one, None, ["pwd\n", " && pwd\n", "cd /\npwd\n"]),
        (one, Some("{host}> "), ["", "\n", "cd /\n"]),
        (several, None, ["", "\n", "cd /\n"]),
        (several, Some("{host}> "), ["", "\n", "cd /\n"]),
        (
            several,
            Some("{pwd}> "),
            ["pwd\n", " && pwd\n", "cd /\npwd\n"],
        ),
    ] {
        let [first, after_cd, line] = expected;
        let format = format.map_or(vec![], |format| vec![FORMAT, format]);
        for (options, expected) in [
            (format.clone(), format!("{first}{line}")),
            (
                [&format[..], &DIRECTORY].concat(),
                format!("cd /tmp{after_cd}{line}"),
            ),
        ] {
            let replies = vec![
                (PROMPT, Reply::Type("cd /\n")),
                (PROMPT, Reply::Type("\x04")),
            ];
            interactive_with(&site, hosts, &options, replies).await;
            assert_received(&site, count, &expected).await;
        }
    }

    // Without a terminal, there is no prompt.
    let input = site.work.write_private("input", "cd /\nhello\n");
    for (count, hosts) in SESSIONS {
        for (options, first) in [
            (&[][..], ""),
            (&[FORMAT, "{pwd}> "], ""),
            (&DIRECTORY, "cd /tmp\n"),
        ] {
            let mut client = site.work.program(env!("CARGO_BIN_EXE_bssh"));
            client.args(hosts).arg("interactive").args(options);
            let input = Stdio::from(fs::File::open(&input).unwrap());
            site.work.run_without_tty(client, input).await;
            assert_received(&site, count, &format!("{first}cd /\nhello\n")).await;
        }
    }
}

/// The shell of the user may have a mode of its own while bssh is in the background.
#[tokio::test(flavor = "multi_thread")]
async fn an_interactive_session_can_start_in_the_background() {
    let Some(site) = Site::new() else { return };
    let script = r#"stty -echo; "${client[@]}" &
        until [ -n "$(jobs -s)" ]; do sleep 0.1; done; stty echo; fg"#;
    for (count, hosts) in SESSIONS {
        let mut client = site.work.program(env!("CARGO_BIN_EXE_bssh"));
        client.args(hosts).arg("interactive");
        let replies = vec![
            (PROMPT, Reply::Type("echo in fr''ont\n")),
            ("in front", Reply::Type("")),
            (PROMPT, Reply::Type("exit\n")),
        ];
        let output = site
            .work
            .run_program_in_shell(script, client, replies)
            .await;
        assert_eq!(output.matches("in front\r\n").count(), count, "{output}");
        assert!(output.contains("status=0\r\n"), "{output}");
        assert!(output.contains("intr = ^C"), "{output}");
        assert!(echoes(&output), "{output}");
    }
}

/// While the session is stopped, the shell gives the terminal its own mode.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_in_interactive_keeps_its_meaning_after_ctrl_z() {
    let Some(site) = Site::new() else { return };
    let [started, first, second] =
        ["started", "first", "second"].map(|name| site.work.root.join(name));
    let wait_for = |path: &Path| {
        format!(
            "until [ -e {} ]; do echo o''ut; sleep 0.02; done",
            path.display()
        )
    };
    // The output never pauses, so there is no prompt.
    let line = format!(
        "echo $$ >> {}; {}; echo fir''st; {}; echo sec''ond; while echo o''ut; do sleep 0.02; done\n",
        started.display(),
        wait_for(&first),
        wait_for(&second)
    );
    let script = r#""${client[@]}"; stty intr ^C; echo "st""opped."; fg"#;
    let has_started = {
        let started = started.clone();
        move || !processes(&started).is_empty()
    };
    let create = |path: &Path| {
        let path = path.to_path_buf();
        Reply::Do(Box::new(move || fs::write(&path, "").unwrap()))
    };
    let replies = vec![
        (PROMPT, Reply::Type(line.leak())),
        (ENTERED, Reply::When(Box::new(has_started), "\x1a")),
        ("stopped.", create(&first)),
        // Once the client shows the second one, it has gone on after the first one.
        ("first", create(&second)),
        ("second", Reply::Type("\x03")),
        (HINT, Reply::Until(Box::new(|| false), "\x03")),
    ];
    let mut client = site.work.program(env!("CARGO_BIN_EXE_bssh"));
    client.args(["-T", "-H", "good", "interactive"]);
    let output = site
        .work
        .run_program_in_shell(script, client, replies)
        .await;
    assert!(output.contains(HINT), "{output}");
    assert!(output.contains("status=255\r\n"), "{output}");
    assert!(output.contains("intr = ^C"), "{output}");
    assert!(echoes(&output), "{output}");
}

/// The terminal still sends the signal when the prompt of a new line appears, until the
/// line editor has set its mode. Two presses count as such, and none counts later.
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_in_interactive_counts_before_the_line_editor_is_ready() {
    use nix::sys::signal::Signal::SIGINFO;

    let Some(site) = Site::new() else { return };
    for (_, hosts) in SESSIONS {
        let replies = vec![
            (PROMPT, Reply::Signal(SIGINFO)),
            (HINT, Reply::Type("echo o''ne\n")),
            ("one", Reply::Type("exit\n")),
        ];
        let output = interactive(&site, hosts, replies).await;
        assert_eq!(output.matches(HINT).count(), 1, "{output}");
        assert!(output.contains("status=0\r\n"), "{output}");
        let replies = vec![
            (PROMPT, Reply::Signal(SIGINFO)),
            (HINT, Reply::Until(Box::new(|| false), "\x03")),
        ];
        let output = interactive(&site, hosts, replies).await;
        assert!(output.contains("status=255\r\n"), "{output}");
    }
}

/// Before the prompt with `{pwd}`, bssh waits a moment for the shells to tell it.
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_counts_while_the_directory_is_unknown() {
    let Some(site) = Site::with_options(|_| "ForceCommand cat > /dev/null".into()) else {
        return;
    };
    for (_, hosts) in SESSIONS {
        let mut client = site.work.program(env!("CARGO_BIN_EXE_bssh"));
        client.args(hosts);
        client.args(["interactive", "--prompt-format", "{pwd}> "]);
        let replies = vec![
            ("to quit.", Reply::Type("\x03")),
            (HINT, Reply::Type("")),
            (PROMPT, Reply::Type("\x04")),
        ];
        let output = site
            .work
            .run_program_in_shell(terminal::RUN_CLIENT, client, replies)
            .await;
        assert!(output.contains("status=0\r\n"), "{output}");
        assert!(echoes(&output), "{output}");
    }
}

/// The process ends with `exit` then. A shell would take over what it leaves behind.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_output_does_not_take_ctrl_c_from_the_shell() {
    let Some(site) = Site::new() else { return };
    let mut client = site.work.program(env!("CARGO_BIN_EXE_bssh"));
    client.args(["-T", "-H", "good", "interactive"]);
    // Without a pause there is no prompt.
    let line = "while echo o''ut; do sleep 0.02; done\n";
    let replies = vec![("quit.", Reply::Type(line))];
    // Not `head`, because that of some systems shows nothing before it ends.
    let script = r#"(trap : INT; "${client[@]}" |
        for _ in {1..40}; do IFS= read -r line && echo "$line"; done)"#;
    let output = site
        .work
        .run_program_in_shell(script, client, replies)
        .await;
    assert!(output.contains("out\r\n"), "{output}");
    assert!(output.contains("intr = ^C"), "{output}");
    assert!(echoes(&output), "{output}");
}

/// Their default action ends the process at once, at a prompt or not.
#[tokio::test(flavor = "multi_thread")]
async fn signals_that_end_an_interactive_session_restore_the_terminal() {
    use nix::sys::signal::Signal::{SIGHUP, SIGQUIT, SIGTERM};

    let Some(site) = Site::new() else { return };
    for (signal, status) in [(SIGHUP, 129), (SIGQUIT, 131)] {
        for line in [None, Some("while echo o''ut; do sleep 0.02; done\n")] {
            let mut replies = vec![(PROMPT, Reply::Signal(signal))];
            if let Some(line) = line {
                replies = vec![
                    (PROMPT, Reply::Type(line)),
                    (ENTERED, Reply::Signal(signal)),
                ];
            }
            let output = interactive(&site, &["-T", "-H", "good"], replies).await;
            let status = format!("status={status}\r\n");
            assert!(output.contains(&status), "{output}");
        }
    }

    // A forwarding with a socket acts on the same signals.
    let socket = site.work.root.join("forwarding");
    let forwarding = format!("{}:127.0.0.1:1", socket.display());
    for (signal, status) in [(SIGHUP, 129), (SIGQUIT, 131), (SIGTERM, 143)] {
        let replies = vec![(PROMPT, Reply::Signal(signal))];
        let output = interactive(&site, &["-L", &forwarding, "-T", "-H", "good"], replies).await;
        let status = format!("status={status}\r\n");
        assert!(output.contains(&status), "{output}");
        assert!(!socket.exists(), "{output}");
    }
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
