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

//! The input, the end and the start of commands of bssh-server, with the real
//! programs that use them.

#![cfg(unix)]

use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::Path;
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::task::AtomicWaker;
use nix::sys::signal::kill;
use nix::unistd::Pid;
use russh::client::Msg;
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

#[allow(dead_code)]
#[path = "common/bssh_server.rs"]
mod bssh_server;
#[path = "common/unused_port.rs"]
mod unused_port;
use bssh_server::{
    Client, Files, LIMIT, Running, Server, USER, connect, connect_over, has_openssh, run,
};

const LARGE: usize = 32 * 1024 * 1024;

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    match tokio::time::timeout(LIMIT, future).await {
        Ok(value) => value,
        Err(_) => panic!("{what} takes too long"),
    }
}

/// Whether `name` is there. A test ends without it.
fn has_program(name: &str) -> bool {
    let is_there = Path::new("/usr/bin").join(name).exists();
    if !is_there {
        eprintln!("skipped: there is no /usr/bin/{name}");
    }
    is_there
}

/// Bytes that no program takes for text, and that differ everywhere.
fn data(length: usize) -> Vec<u8> {
    (0..length as u64 / 8 + 1)
        .flat_map(|index| index.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes())
        .take(length)
        .collect()
}

/// Run `command` with `input`, which another thread writes meanwhile.
fn run_with_input(
    mut command: Command,
    input: impl Into<Vec<u8>>,
) -> (Option<i32>, Vec<u8>, String) {
    command.stdin(Stdio::piped());
    let mut running = Running::start(command);
    let mut stdin = running.process.stdin.take().unwrap();
    let input = input.into();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let output = running.finish();
    writer.join().unwrap();
    let errors = String::from_utf8_lossy(&output.stderr).into_owned();
    (output.status.code(), output.stdout, errors)
}

/// The script `transport`, which is `ssh` for programs that start one.
fn write_transport(server: &Server) -> String {
    let ssh = server.files.client("ssh", server.address.port());
    let words = ssh.get_args().map(|word| word.to_str().unwrap());
    let words = shell_words::join(words);
    let line = format!("exec /usr/bin/ssh {words} \"$@\"");
    server.files.script("transport", &line);
    server.files.text("transport")
}

fn local(files: &Files, program: &str, arguments: &[&str]) -> Command {
    let mut command = Command::new(Path::new("/usr/bin").join(program));
    files.isolate(&mut command);
    command
        .env("SSH_ASKPASS", "/usr/bin/false")
        .env("SSH_ASKPASS_REQUIRE", "force")
        .args(arguments);
    command
}

/// `bssh` with the key of the user.
fn bssh(files: &Files, arguments: &[&str]) -> Command {
    let mut bssh = Command::new(env!("CARGO_BIN_EXE_bssh"));
    files.isolate(&mut bssh);
    let known_hosts = format!("UserKnownHostsFile={}", files.text("known_hosts"));
    bssh.args(["-F", "/dev/null", "-o", &known_hosts])
        .args(["-o", "StrictHostKeyChecking=no", "-i", &files.text("id")])
        .args(arguments);
    bssh
}

fn succeed(command: Command) -> String {
    let shown = format!("{command:?}");
    let (status, output, errors) = run(command);
    assert_eq!(status, Some(0), "{shown}: {output}{errors}");
    output
}

#[test]
fn a_command_reads_the_input_of_its_client() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    let (status, output, errors) = run_with_input(server.ssh(&[], "cat"), "hello\n");
    assert_eq!((status, &*output), (Some(0), &b"hello\n"[..]), "{errors}");

    // More than a window in each direction at once.
    let input = data(LARGE);
    let (status, output, errors) = run_with_input(server.ssh(&[], "cat"), &*input);
    assert_eq!(status, Some(0), "{errors}");
    assert!(output == input, "{} bytes", output.len());

    let (status, output, _) = run_with_input(server.ssh(&[], "wc -c"), &*input);
    let count = String::from_utf8(output).unwrap();
    assert_eq!((status, count.trim()), (Some(0), &*LARGE.to_string()));

    let (status, ..) = run_with_input(server.ssh(&[], "cat > copy"), &*input);
    assert_eq!(status, Some(0));
    assert!(std::fs::read(server.files.path("home/copy")).unwrap() == input);

    // The end of the input arrives also if there is none.
    for options in [&["-n"][..], &[]] {
        assert_eq!(succeed(server.ssh(options, "wc -c")).trim(), "0");
    }
}

#[test]
fn rsync_copies_in_both_directions() {
    if !has_openssh() || !has_program("rsync") {
        return;
    }
    let server = Server::start(json!({}));
    let files = &server.files;
    let transport = write_transport(&server);
    std::fs::create_dir_all(files.path("from/inner")).unwrap();
    std::fs::write(files.path("from/a file"), data(3_000_000)).unwrap();
    std::fs::write(files.path("from/inner/other"), "content").unwrap();
    let remote = |path: &str| format!("{USER}@127.0.0.1:{path}");
    let copy = |from: &str, to: &str| {
        let arguments = ["-r", "-t", "-e", &transport, from, to];
        succeed(local(files, "rsync", &arguments));
    };
    copy("from/", &remote("there/"));
    copy(&remote("there/"), "back/");
    // Only the difference this time.
    std::fs::write(files.path("from/inner/other"), "changed content").unwrap();
    copy("from/", &remote("there/"));
    let read = |path: &str| std::fs::read(files.path(path)).unwrap();
    assert!(read("home/there/a file") == data(3_000_000));
    assert!(read("back/a file") == data(3_000_000));
    assert_eq!(read("back/inner/other"), b"content");
    assert_eq!(read("home/there/inner/other"), b"changed content");
}

#[test]
fn git_can_clone_fetch_and_push() {
    if !has_openssh() || !has_program("git") {
        return;
    }
    let server = Server::start(json!({}));
    let files = &server.files;
    let transport = write_transport(&server);
    let git = |arguments: &[&str]| {
        let mut command = local(files, "git", arguments);
        command
            .env("GIT_SSH_COMMAND", &transport)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1");
        for role in ["AUTHOR", "COMMITTER"] {
            command
                .env(format!("GIT_{role}_NAME"), "tester")
                .env(format!("GIT_{role}_EMAIL"), "tester@example.com");
        }
        succeed(command)
    };
    let remote = format!("{USER}@127.0.0.1:origin.git");
    git(&["init", "-q", "--bare", "home/origin.git"]);
    git(&["init", "-q", "first"]);
    std::fs::write(files.path("first/large"), data(2_000_000)).unwrap();
    git(&["-C", "first", "add", "large"]);
    git(&["-C", "first", "commit", "-q", "-m", "one"]);
    git(&["-C", "first", "push", "-q", &remote, "HEAD:refs/heads/main"]);
    git(&["clone", "-q", "-b", "main", &remote, "second"]);
    assert!(std::fs::read(files.path("second/large")).unwrap() == data(2_000_000));
    git(&["-C", "first", "commit", "-q", "--allow-empty", "-m", "two"]);
    git(&["-C", "first", "push", "-q", &remote, "HEAD:refs/heads/main"]);
    git(&["-C", "second", "fetch", "-q"]);
    let subject = git(&["-C", "second", "log", "-1", "--format=%s", "origin/main"]);
    assert_eq!(subject.trim(), "two");
}

#[test]
fn archives_go_through_a_command() {
    if !has_openssh() || !has_program("tar") {
        return;
    }
    let server = Server::start(json!({}));
    let files = &server.files;
    std::fs::create_dir_all(files.path("from/inner")).unwrap();
    std::fs::write(files.path("from/inner/file"), data(3_000_000)).unwrap();
    std::fs::create_dir(files.path("home/there")).unwrap();
    std::fs::create_dir(files.path("back")).unwrap();
    let archive = Running::start(local(files, "tar", &["-cf", "-", "-C", "from", "."])).finish();
    let extract = server.ssh(&[], "tar -xf - -C there");
    let (status, _, errors) = run_with_input(extract, archive.stdout);
    assert_eq!(status, Some(0), "{errors}");

    let archive = Running::start(server.ssh(&[], "tar -cf - -C there .")).finish();
    let extract = local(files, "tar", &["-xf", "-", "-C", "back"]);
    let (status, _, errors) = run_with_input(extract, archive.stdout);
    assert_eq!(status, Some(0), "{errors}");
    for copy in ["home/there/inner/file", "back/inner/file"] {
        assert!(std::fs::read(files.path(copy)).unwrap() == data(3_000_000));
    }
}

/// The rest of the input is dropped, and is no error of the client.
#[test]
fn a_command_may_leave_its_input() {
    if !has_openssh() {
        return;
    }
    let files = Files::new();
    // It takes no more input, and goes on for a while.
    files.script("home/closed", "exec <&-\nsleep 1\necho after\nexit 7");
    let server = Server::start_with(files, json!({}));
    for (command, status, output) in [
        ("true", 0, ""),
        ("exit 7", 7, ""),
        ("head -c 1", 0, "y"),
        ("./closed", 7, "after\n"),
    ] {
        // It ends with the client, which holds the only other end.
        let mut yes = Command::new("/usr/bin/yes")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut ssh = server.ssh(&[], command);
        ssh.stdin(yes.stdout.take().unwrap());
        let (real, shown, errors) = run(ssh);
        let _ = yes.kill();
        yes.wait().unwrap();
        assert_eq!(
            (real, &*shown),
            (Some(status), output),
            "{command}: {errors}"
        );
    }
}

/// How much memory a process uses, in bytes.
fn memory(pid: u32) -> usize {
    let mut ps = Command::new("/bin/ps");
    ps.args(["-o", "rss=", "-p", &pid.to_string()]);
    let output = ps.output().unwrap();
    let kilobytes: usize = String::from_utf8(output.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    kilobytes * 1024
}

async fn start(client: &Client, terminal: bool, command: &str) -> Channel<Msg> {
    let channel = client.channel_open_session().await.unwrap();
    if terminal {
        channel
            .request_pty(true, "xterm", 80, 24, 0, 0, &[])
            .await
            .unwrap();
    }
    channel.exec(true, command).await.unwrap();
    channel
}

/// The output on each stream, and how the program has ended.
async fn end_of(mut channel: Channel<Msg>) -> (Vec<u8>, String, Vec<ChannelMsg>) {
    let (mut output, mut errors, mut ends) = (Vec::new(), Vec::new(), Vec::new());
    while let Some(message) = within("the next message", channel.wait()).await {
        match message {
            ChannelMsg::Data { data } => {
                assert!(ends.is_empty(), "output after the end");
                output.extend_from_slice(&data);
            }
            ChannelMsg::ExtendedData { data, .. } => {
                assert!(ends.is_empty(), "errors after the end");
                errors.extend_from_slice(&data);
            }
            ChannelMsg::ExitStatus { .. } | ChannelMsg::ExitSignal { .. } => ends.push(message),
            _ => {}
        }
    }
    (output, String::from_utf8_lossy(&errors).into_owned(), ends)
}

fn wait_until(what: &str, is_done: impl Fn() -> bool) {
    let end = std::time::Instant::now() + LIMIT;
    while !is_done() {
        assert!(std::time::Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The client can only be one window ahead, and other channels go on.
#[tokio::test(flavor = "multi_thread")]
async fn input_waits_in_the_client_for_a_slow_command() {
    let files = Files::new();
    files.script("home/slow", "while ! test -e go; do sleep 0.1; done\nwc -c");
    let server = Server::start_with(files, json!({ "server": { "window_size": 1_000_000 } }));
    let client = connect(&server, USER).await;
    let echo = || async {
        let (output, ..) = end_of(start(&client, false, "echo in").await).await;
        assert_eq!(output, b"in\n");
    };
    echo().await;
    let before = memory(server.program.process.id());

    let (reader, writer) = start(&client, false, "./slow").await.split();
    let sent = tokio::spawn(async move {
        writer.data_bytes(data(LARGE)).await.unwrap();
        writer.eof().await.unwrap();
    });
    // Time for a server that would take everything.
    for _ in 0..10 {
        echo().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!sent.is_finished());
    let grown = memory(server.program.process.id()).saturating_sub(before);
    assert!(grown < LARGE / 2, "{grown} bytes more");

    server.files.write("home/go", "");
    within("the input", sent).await.unwrap();
    let mut reader = reader;
    let mut output = Vec::new();
    while let Some(message) = within("the count", reader.wait()).await {
        if let ChannelMsg::Data { data } = message {
            output.extend_from_slice(&data);
        }
    }
    let count = String::from_utf8(output).unwrap();
    assert_eq!(count.trim(), LARGE.to_string());
}

/// The program sees the end of its input when the client is gone.
#[test]
fn a_command_that_reads_ends_with_its_client() {
    if !has_openssh() {
        return;
    }
    let files = Files::new();
    files.script("home/reader", "echo $$ >pid\nexec cat");
    let server = Server::start_with(files, json!({}));
    let mut ssh = server.ssh(&[], "./reader");
    ssh.stdin(Stdio::piped());
    let mut client = Running::start(ssh);
    client
        .process
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"in\n")
        .unwrap();
    client.wait_for("the output", |client| client.stdout.text() == "in\n");
    let pid = std::fs::read_to_string(server.files.path("home/pid")).unwrap();
    let pid = Pid::from_raw(pid.trim().parse().unwrap());
    assert!(kill(pid, None).is_ok());
    // SIGKILL, so the client says nothing to the server.
    drop(client);
    wait_until("the program goes on", || kill(pid, None).is_err());
}

#[test]
fn a_command_that_waits_for_input_has_a_time_limit() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({ "shell": { "command_timeout": 1 } }));
    for options in [&[][..], &["-tt"]] {
        let mut ssh = server.ssh(options, "cat");
        ssh.stdin(Stdio::piped());
        let mut client = Running::start(ssh);
        let input = client.process.stdin.take();
        let output = client.finish();
        drop(input);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(124), "{errors}");
        assert!(errors.contains("timed out after 1 seconds"), "{errors}");
    }
}

/// The shell of the user reads the command, as with OpenSSH, whatever is in it.
#[test]
fn commands_may_have_all_that_a_shell_knows() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    let files = &server.files;
    let home = files.text("home");
    let scratch = files.text("home/scratch");
    for directory in ["home/scratch/below", "home/source", "home/prefix/bin"] {
        std::fs::create_dir_all(files.path(directory)).unwrap();
    }
    files.write("home/source/file", "content");
    files.script(
        "home/prefix/bin/prted",
        "echo \"$PATH\" | cut -d: -f1\necho \"$LD_LIBRARY_PATH\"\nfor word; do echo \"$word\"; done",
    );

    // What `ansible.builtin.command` runs before each module.
    let ansible = "/bin/sh -c '( umask 77 && mkdir -p \"` echo ~/.ansible/tmp `\"&& \
        mkdir \"` echo ~/.ansible/tmp/ansible-tmp-1.2-3 `\" && \
        echo ansible-tmp-1.2-3=\"` echo ~/.ansible/tmp/ansible-tmp-1.2-3 `\" ) && sleep 0'";
    let ansible_output = format!("ansible-tmp-1.2-3={home}/.ansible/tmp/ansible-tmp-1.2-3\n");
    // How the launcher of Open MPI starts its daemon on each host.
    let prefix = format!("{home}/prefix");
    let prted = format!(
        "PATH={prefix}/bin:$PATH ; export PATH ; \
         LD_LIBRARY_PATH={prefix}/lib:$LD_LIBRARY_PATH ; export LD_LIBRARY_PATH ; \
         DYLD_LIBRARY_PATH={prefix}/lib:$DYLD_LIBRARY_PATH ; export DYLD_LIBRARY_PATH ;   \
         {prefix}/bin/prted --prtemca ess \"env\" --prtemca ess_base_vpid 1 \
         --prtemca prte_hnp_uri \"prterun-a-1@0.0;tcp://10.0.0.1,10.0.0.2:41234:24,24\""
    );
    let prted_output = format!(
        "{prefix}/bin\n{prefix}/lib:\n--prtemca\ness\nenv\n--prtemca\ness_base_vpid\n1\n\
         --prtemca\nprte_hnp_uri\nprterun-a-1@0.0;tcp://10.0.0.1,10.0.0.2:41234:24,24\n"
    );
    let remove = format!("rm -rf {scratch} && test ! -e {scratch} && echo gone");
    let logged_in = format!("{home} {USER}\n");
    for (command, expected) in [
        ("cd source && tar cf - file | tar tf -", "file\n"),
        ("echo one; echo two & wait", "one\ntwo\n"),
        ("false || echo other", "other\n"),
        ("ls missing 2>&1 | wc -l | tr -d ' '", "1\n"),
        ("echo lost > /dev/null", ""),
        ("wc -c < source/file | tr -d ' '", "7\n"),
        ("echo $HOME ${USER}", &logged_in),
        ("echo $(echo in) `echo old` $((1 + 2))", "in old 3\n"),
        ("echo one\necho two\r\n", "one\ntwo\r\n"),
        ("cat << END\ntext of $USER\nEND\n", "text of tester\n"),
        (
            "echo 'a;b $HOME' \"c & 'd' | <e>\" \\$x",
            "a;b $HOME c & 'd' | <e> $x\n",
        ),
        (
            "sudo() { echo function \"$@\"; }; sudo su dd",
            "function su dd\n",
        ),
        (ansible, &ansible_output),
        (&prted, &prted_output),
        (&remove, "gone\n"),
    ] {
        let (status, output, errors) = run(server.ssh(&["-n"], command));
        assert_eq!(output, expected, "{command}: {errors}");
        assert_eq!(status, Some(0), "{command}: {errors}");
    }
    let (status, output, errors) = run(server.ssh(&["-tt"], "test -t 0 && echo $USER; exit 3"));
    assert_eq!((status, &*output), (Some(3), "tester\r\n"), "{errors}");
}

/// The bytes of the client and not only those that are text.
#[test]
fn a_command_need_not_be_text() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    let command = OsStr::from_bytes(b"printf '%s' 'caf\xe9 \xff\xfe' | od -An -tx1");
    for option in ["-T", "-tt"] {
        let mut ssh = server.ssh(&[option], "");
        ssh.arg(command).stdin(Stdio::null());
        let (status, output, errors) = run(ssh);
        assert_eq!(status, Some(0), "{option}: {errors}");
        let found: Vec<_> = output.split_whitespace().collect();
        let expected = ["63", "61", "66", "e9", "20", "ff", "fe"];
        assert_eq!(found, expected, "{option}: {errors}");
    }
    // The built-in `scp` still serves this one, and not that of the system.
    let mut ssh = server.ssh(&[], "");
    ssh.arg(OsStr::from_bytes(b"scp -f 'no-\xff'"));
    let (status, output, errors) = run_with_input(ssh, [0]);
    assert_eq!(status, Some(1), "{errors}");
    let output = String::from_utf8_lossy(&output);
    assert!(output.starts_with("\u{1}scp: no-\u{fffd}: "), "{output:?}");
    let log = server.log_with("Executing SCP command");
    assert!(log.contains("path=no-\u{fffd}"), "{log}");
}

/// A command whose first word is `scp` is a transfer, or fails.
#[test]
fn a_longer_command_with_scp_is_no_transfer() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    for command in [
        "scp -t . && echo other",
        "scp -f missing; echo other",
        "scp -f a\necho other",
    ] {
        let (status, output, errors) = run(server.ssh(&["-n"], command));
        assert_eq!(status, Some(1), "{command}: {output}{errors}");
        assert!(!output.contains("other"), "{command}: {output}");
        assert!(errors.contains("Only one path"), "{command}: {errors}");
    }
}

/// Signals with a name in the protocol, one with the name that OpenSSH gives
/// it, and one without a name.
#[tokio::test(flavor = "multi_thread")]
async fn a_signal_that_ends_a_program_is_reported_after_the_output() {
    let files = Files::new();
    // Without an image of its memory.
    files.script(
        "home/end",
        "ulimit -c 0\nhead -c 3000000 /dev/zero | tr '\\0' x\nkill -$1 $$\nsleep 300",
    );
    let server = Server::start_with(files, json!({}));
    let client = connect(&server, USER).await;
    // The image goes to a program on some systems, no matter what the limit is.
    let leaves_image = |signal: &str| {
        let mut shell = Command::new("/bin/sh");
        shell.args(["-c", &format!("ulimit -c 0; kill -{signal} $$; sleep 300")]);
        shell.status().unwrap().core_dumped()
    };
    for (signal, name) in [
        ("TERM", "TERM"),
        ("KILL", "KILL"),
        ("SEGV", "SEGV"),
        ("USR2", "USR2"),
        ("BUS", "SIG@openssh.com"),
    ] {
        let image = leaves_image(signal);
        for (is_shell, terminal) in [(false, false), (true, false), (true, true), (false, true)] {
            let what = format!("{signal} {is_shell} {terminal}");
            let command = format!("exec ./end {signal}");
            let channel = if is_shell {
                let channel = client.channel_open_session().await.unwrap();
                if terminal {
                    let pty = channel.request_pty(true, "xterm", 80, 24, 0, 0, &[]);
                    pty.await.unwrap();
                }
                channel.request_shell(true).await.unwrap();
                channel.data_bytes(format!("{command}\n")).await.unwrap();
                channel
            } else {
                start(&client, terminal, &command).await
            };
            let (output, errors, ends) = end_of(channel).await;
            let count = output.iter().filter(|byte| **byte == b'x').count();
            assert!(count >= 3_000_000, "{what}: {count} {errors}");
            let [
                ChannelMsg::ExitSignal {
                    signal_name,
                    core_dumped,
                    ..
                },
            ] = &ends[..]
            else {
                panic!("{what}: {ends:?} {errors}");
            };
            let shown = match signal_name {
                russh::Sig::Custom(name) => name.clone(),
                known => format!("{known:?}"),
            };
            assert_eq!((&*shown, *core_dumped), (name, image), "{what}");
        }
    }
    // Without a signal, there is a status.
    for (command, status) in [("true", 0), ("exit 7", 7), ("sh ./end-of-child", 143)] {
        server
            .files
            .script("home/end-of-child", "(ulimit -c 0; exec ./child)\nexit $?");
        server
            .files
            .script("home/child", "kill -TERM $$\nsleep 300");
        let (_, _, ends) = end_of(start(&client, false, command).await).await;
        let [ChannelMsg::ExitStatus { exit_status }] = ends[..] else {
            panic!("{command}: {ends:?}");
        };
        assert_eq!(exit_status, status, "{command}");
    }
}

#[test]
fn clients_tell_that_a_signal_has_ended_the_command() {
    if !has_openssh() {
        return;
    }
    let files = Files::new();
    files.script("home/end", "kill -TERM $$\nsleep 300");
    let server = Server::start_with(files, json!({}));
    let (status, ..) = run(server.ssh(&[], "exec ./end"));
    assert_eq!(status, Some(255));

    let port = server.address.port();
    let bssh = |hosts: &[&str]| run(bssh(&server.files, &[hosts, &["exec ./end"]].concat()));
    let host = format!("{USER}@127.0.0.1:{port}");
    let (status, _, errors) = bssh(&[&host]);
    assert_eq!(status, Some(255), "{errors}");
    assert!(errors.contains("ended by signal TERM"), "{errors}");
    let (status, output, errors) = bssh(&["-H", &format!("{host},{USER}@localhost:{port}")]);
    assert_ne!(status, Some(0), "{output}{errors}");
    let shown = output + &errors;
    assert!(shown.contains("ended by signal TERM"), "{shown}");
}

/// As with OpenSSH, a command gets the terminal that its client asks for, with
/// its size and its keys.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_can_have_a_terminal() {
    let files = Files::new();
    files.script(
        "home/show",
        "test -t 0 && test -t 1 && test -t 2 && echo $TERM && stty size\necho ready\nexec sleep 300",
    );
    let server = Server::start_with(files, json!({}));
    let client = connect(&server, USER).await;
    let mut channel = start(&client, true, "./show").await;
    let mut shown = String::new();
    // A shell ignores Ctrl+C while it waits for a program that then ends well.
    while !shown.contains("ready") {
        match within("the output", channel.wait()).await {
            Some(ChannelMsg::Data { data }) => shown += &String::from_utf8_lossy(&data),
            Some(_) => {}
            None => panic!("{shown}"),
        }
    }
    assert!(shown.starts_with("xterm\r\n24 80\r\n"), "{shown}");
    // Ctrl+C
    channel.data_bytes(&b"\x03"[..]).await.unwrap();
    let (_, _, ends) = end_of(channel).await;
    assert!(
        matches!(
            ends[..],
            [ChannelMsg::ExitSignal {
                signal_name: russh::Sig::INT,
                ..
            }]
        ),
        "{ends:?}"
    );

    // Its size changes with that of the client.
    server.files.script(
        "home/size",
        "trap 'stty size; exit 0' WINCH\necho ready\nwhile :; do sleep 0.1; done",
    );
    let mut channel = start(&client, true, "./size").await;
    let mut shown = String::new();
    while !shown.contains("ready") {
        if let Some(ChannelMsg::Data { data }) = within("the start", channel.wait()).await {
            shown += &String::from_utf8_lossy(&data);
        }
    }
    channel.window_change(100, 50, 0, 0).await.unwrap();
    let (output, ..) = end_of(channel).await;
    let output = String::from_utf8_lossy(&output);
    assert!(output.contains("50 100"), "{output}");
}

/// As with OpenSSH. The client is told, and `HOME` stays.
#[test]
fn users_without_a_home_start_in_the_root_directory() {
    if !has_openssh() {
        return;
    }
    let is_root = nix::unistd::geteuid().is_root();
    for (home, reason) in [
        ("nowhere", "No such file or directory"),
        ("id", "Not a directory"),
        ("closed", "Permission denied"),
    ] {
        if home == "closed" && is_root {
            continue;
        }
        let files = Files::new();
        let mut user = files.user();
        let path = files.text(home);
        if home == "closed" {
            std::fs::create_dir(&path).unwrap();
            files.set_mode(home, 0);
        }
        user["home"] = json!(path);
        let users = json!({ "auth": { "password": { "users": [user] } } });
        let server = Server::start_with(files, users);
        let message = format!("Could not chdir to home directory {path}: {reason}");
        let shown = |(status, output, errors): (Option<i32>, String, String)| {
            assert_eq!(status, Some(0), "{home}: {output}{errors}");
            (output, errors)
        };
        let (output, errors) = shown(run(server.ssh(&[], "pwd")));
        assert_eq!(output, "/\n");
        assert!(errors.trim_end().ends_with(&message), "{errors}");
        let (output, errors) = shown(server.shell(&["-T"], "pwd\necho $HOME\n"));
        assert_eq!(output, format!("/\n{path}\n"));
        assert!(errors.contains(&message), "{errors}");
        let (output, _) = shown(server.shell(&["-tt"], "pwd\nexit\n"));
        assert!(output.contains(&format!("{message}\r\n")), "{output}");
        // A prompt may be in front of it.
        assert!(output.contains("/\r\n"), "{output}");
        // Transfers with whole paths go on.
        server.files.write("file", "content");
        for (option, name) in [("-O", "copy-scp"), ("-q", "copy-sftp")] {
            let target = format!("{{host}}:{}", server.files.text(name));
            shown(run(server.copy("scp", &[option, "file", &target])));
            let copy = std::fs::read(server.files.path(name)).unwrap();
            assert_eq!(copy, b"content");
        }
        if home == "closed" {
            // It can be removed then.
            server.files.set_mode(home, 0o700);
        }
    }
}

/// A user of the system starts at home, also if that is not `/home/NAME`.
#[test]
fn the_home_is_that_of_the_system_account() {
    if !has_openssh() {
        return;
    }
    let files = Files::new();
    let account = nix::unistd::User::from_uid(nix::unistd::geteuid())
        .unwrap()
        .unwrap();
    let keys = format!("keys/{}", account.name);
    std::fs::create_dir(files.path(&keys)).unwrap();
    files.set_mode(&keys, 0o700);
    let key = std::fs::read_to_string(files.path("keys/tester/authorized_keys")).unwrap();
    files.write(&format!("{keys}/authorized_keys"), &key);
    let server = Server::start_with(files, json!({}));
    let mut ssh = server.files.client("ssh", server.address.port());
    ssh.arg(format!("{}@127.0.0.1", account.name));
    ssh.arg("/usr/bin/env");
    let output = succeed(ssh);
    let home = format!("HOME={}\n", account.dir.display());
    assert!(output.contains(&home), "{output}");
    let mut sftp = server.files.client("sftp", server.address.port());
    sftp.args(["-b", "-"])
        .arg(format!("{}@127.0.0.1", account.name));
    let (status, output, errors) = run_with_input(sftp, "pwd\n");
    assert_eq!(status, Some(0), "{errors}");
    let output = String::from_utf8(output).unwrap();
    let place = output.lines().last().unwrap().rsplit(' ').next().unwrap();
    let real = std::fs::canonicalize(&account.dir).unwrap();
    assert_eq!(std::fs::canonicalize(place).unwrap(), real, "{output}");
}

/// The program that a script names as its interpreter may be missing.
#[test]
fn a_client_learns_why_a_program_does_not_start() {
    if !has_openssh() {
        return;
    }
    let files = Files::new();
    files.write("shell", "#!/nowhere/interpreter\n");
    files.set_mode("shell", 0o700);
    let mut user = files.user();
    user["shell"] = json!(files.text("shell"));
    let users = json!({ "auth": { "password": { "users": [user] } } });
    let server = Server::start_with(files, users);
    for (what, (status, output, errors)) in [
        ("command", run(server.ssh(&[], "true"))),
        ("terminal command", run(server.ssh(&["-tt"], "true"))),
        ("pipes", server.shell(&["-T"], "")),
        ("terminal", server.shell(&["-tt"], "")),
    ] {
        assert_eq!((status, &*output), (Some(1), ""), "{what}: {errors}");
        let message = "cannot start the shell of this user: No such file or directory";
        assert!(errors.contains(message), "{what}: {errors}");
        assert!(!errors.contains("nowhere"), "{what}: {errors}");
    }
}

#[test]
fn clients_can_use_ecdh_with_the_nist_curves() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    for bits in [256, 384, 521] {
        let option = format!("KexAlgorithms=ecdh-sha2-nistp{bits}");
        succeed(server.ssh(&["-o", &option], "true"));
    }
    // Both still agree on the first algorithm that both know.
    let (status, _, errors) = run(server.ssh(&["-v"], "true"));
    assert_eq!(status, Some(0), "{errors}");
    let method = errors
        .lines()
        .find_map(|line| line.split_once("kex: algorithm: "))
        .map(|(_, method)| method.trim());
    // Which hybrid method comes first depends on the version of the client.
    assert!(
        method.is_some_and(|method| method.contains("25519")),
        "{errors}"
    );
}

/// The server forwards nothing, as its documentation says.
#[test]
fn forwarding_is_refused() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    let target = format!("127.0.0.1:{}", server.address.port());
    let (status, output, errors) = run(server.ssh(&["-W", &target], ""));
    assert_eq!((status, &*output), (Some(255), ""), "{errors}");
    assert!(errors.contains("administratively prohibited"), "{errors}");
    let forward = format!("0:{target}");
    let options = ["-o", "ExitOnForwardFailure=yes", "-R", &forward];
    let (status, _, errors) = run(server.ssh(&options, "true"));
    assert_eq!(status, Some(255), "{errors}");
    assert!(errors.contains("remote port forwarding failed"), "{errors}");
}

/// Everything in `directory`, by its path in it: the mode, the time and the
/// content of files.
fn listing(directory: &Path) -> Vec<(String, u32, i64, Option<Vec<u8>>)> {
    let mut found = Vec::new();
    let mut open = vec![directory.to_path_buf()];
    while let Some(path) = open.pop() {
        let metadata = std::fs::metadata(&path).unwrap();
        let name = path.strip_prefix(directory).unwrap();
        let content = metadata.is_file().then(|| std::fs::read(&path).unwrap());
        let name = name.display().to_string();
        found.push((name, metadata.mode() & 0o777, metadata.mtime(), content));
        if metadata.is_dir() {
            open.extend(
                std::fs::read_dir(&path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        }
    }
    found.sort();
    found
}

fn set_time(path: &Path, seconds: u64) {
    let time = std::time::UNIX_EPOCH + Duration::from_secs(seconds);
    let times = std::fs::FileTimes::new()
        .set_modified(time)
        .set_accessed(time);
    std::fs::File::open(path).unwrap().set_times(times).unwrap();
}

/// The two protocols of `scp`.
const PROTOCOLS: [&str; 2] = ["-O", "-q"];

#[test]
fn copies_keep_times_and_modes() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    let files = &server.files;
    std::fs::create_dir_all(files.path("from/inner")).unwrap();
    for (name, mode) in [
        ("from/a", 0o640),
        ("from/inner/b", 0o755),
        ("from/inner/c", 0o400),
    ] {
        files.write(name, name);
        files.set_mode(name, mode);
    }
    files.set_mode("from/inner", 0o750);
    files.set_mode("from", 0o711);
    let names = [
        "from/a",
        "from/inner/b",
        "from/inner/c",
        "from/inner",
        "from",
    ];
    for (index, name) in names.into_iter().enumerate() {
        set_time(&files.path(name), 978_307_200 + 86_400 * index as u64);
    }
    let expected = listing(&files.path("from"));
    for protocol in PROTOCOLS {
        let copy = |arguments: &[&str]| {
            succeed(server.copy("scp", &[&[protocol, "-p"], arguments].concat()));
        };
        // The first gives the copy a new name, the second puts it into it.
        copy(&["-r", "from", "{host}:up"]);
        assert_eq!(listing(&files.path("home/up")), expected, "{protocol}");
        copy(&["-r", "{host}:up", "down"]);
        assert_eq!(listing(&files.path("down")), expected, "{protocol}");
        std::fs::create_dir(files.path("home/into")).unwrap();
        copy(&["-r", "from", "{host}:into"]);
        assert_eq!(listing(&files.path("home/into/from")), expected);
        // Files that are there already get them as well.
        set_time(&files.path("home/up"), 1);
        files.set_mode("home/up/a", 0o600);
        copy(&["from/a", "{host}:up/a"]);
        assert_eq!(
            listing(&files.path("home/up/a")),
            listing(&files.path("from/a"))
        );
        copy(&["{host}:up/a", "single"]);
        assert_eq!(
            listing(&files.path("single")),
            listing(&files.path("from/a"))
        );
        for name in ["home/up", "home/into", "down"] {
            std::fs::remove_dir_all(files.path(name)).unwrap();
        }
    }
}

/// As with `scp` of OpenSSH, only `-p` sets the mode of files that are there.
/// New ones get that of the source, less the mask of the server.
#[test]
fn copies_without_p_leave_modes_to_the_server() {
    if !has_openssh() {
        return;
    }
    let server = Server::start_prepared(Files::new(), json!({}), |server| {
        // SAFETY: `umask` may be called after `fork`, and cannot fail.
        unsafe {
            server.pre_exec(|| {
                nix::libc::umask(0o027);
                Ok(())
            });
        }
    });
    let files = &server.files;
    for tree in ["from", "home/from"] {
        std::fs::create_dir_all(files.path(tree).join("kept")).unwrap();
    }
    std::fs::create_dir(files.path("from/new")).unwrap();
    let copies = [
        ("from/new/open", 0o666, 0o640),
        ("from/new/read-only", 0o444, 0o440),
        ("from/new", 0o555, 0o550),
        ("from/present", 0o755, 0o606),
        ("from/kept", 0o755, 0o707),
    ];
    for (name, ..) in copies
        .iter()
        .filter(|(name, ..)| !files.path(name).is_dir())
    {
        files.write(name, name);
    }
    files.write("home/from/present", "something longer than the new content");
    for (name, sent, kept) in copies {
        files.set_mode(name, sent);
        if !name.contains("new") {
            files.set_mode(&format!("home/{name}"), kept);
        }
    }
    succeed(server.copy("scp", &["-O", "-r", "from", "{host}:."]));
    for (name, _, expected) in copies {
        let copy = files.path("home").join(name);
        let mode = std::fs::metadata(&copy).unwrap().mode() & 0o7777;
        assert_eq!(mode, expected, "{name}: {mode:o}");
        if copy.is_file() {
            assert_eq!(std::fs::read(copy).unwrap(), name.as_bytes());
        }
    }
    for name in ["from/new", "home/from/new"] {
        files.set_mode(name, 0o700);
    }
}

/// The copy has the name that the client asks for, not that of the target.
#[test]
fn a_copy_of_a_link_has_the_name_of_the_link() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    let files = &server.files;
    std::fs::create_dir(files.path("home/release-7")).unwrap();
    files.write("home/release-7/file", "content");
    std::os::unix::fs::symlink("release-7", files.path("home/current")).unwrap();
    std::os::unix::fs::symlink("release-7/file", files.path("home/latest")).unwrap();
    std::fs::create_dir(files.path("down")).unwrap();
    for protocol in PROTOCOLS {
        let sources = ["{host}:current", "{host}:latest", "{host}:current/."];
        let count = if protocol == "-O" { 3 } else { 2 };
        succeed(server.copy(
            "scp",
            &[&[protocol, "-r"], &sources[..count], &["down"]].concat(),
        ));
        for name in ["current/file", "latest"] {
            let copy = std::fs::read(files.path("down").join(name));
            assert_eq!(copy.unwrap(), b"content", "{protocol}: {name}");
        }
        std::fs::remove_dir_all(files.path("down/current")).unwrap();
        std::fs::remove_file(files.path("down/latest")).unwrap();
    }
}

/// On Linux, a name is any bytes. Other systems may refuse such a name.
#[cfg(target_os = "linux")]
#[test]
fn copies_keep_names_that_are_not_utf_8() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    let files = &server.files;
    let names = [&b"caf\xe9"[..], b"caf\xe8"].map(OsStr::from_bytes);
    let directory = files.path("from").join(OsStr::from_bytes(b"\xb0\xa1"));
    std::fs::create_dir_all(&directory).unwrap();
    for name in names {
        std::fs::write(directory.join(name), name.as_bytes()).unwrap();
    }
    succeed(server.copy("scp", &["-O", "-r", "from", "{host}:up"]));
    succeed(server.copy("scp", &["-O", "-r", "{host}:up", "down"]));
    let mut one = server.copy("scp", &["-O"]);
    let source = [
        format!("{USER}@127.0.0.1:up/").as_bytes(),
        b"\xb0\xa1/caf\xe9",
    ]
    .concat();
    one.arg(OsStr::from_bytes(&source)).arg("one");
    succeed(one);
    assert_eq!(std::fs::read(files.path("one")).unwrap(), b"caf\xe9");
    for tree in ["home/up", "down"] {
        for name in names {
            let copy = files.path(tree).join(directory.file_name().unwrap());
            assert_eq!(std::fs::read(copy.join(name)).unwrap(), name.as_bytes());
        }
    }
}

/// The client reads which file it is and why, and nothing about the server.
#[test]
fn a_client_learns_why_a_file_is_not_copied() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    let files = &server.files;
    files.write("file", "content");
    files.write("home/plain", "content");
    let is_root = nix::unistd::geteuid().is_root();
    files.write("home/closed", "secret");
    files.set_mode("home/closed", 0);
    std::fs::create_dir(files.path("home/dir")).unwrap();
    for (arguments, message) in [
        (
            ["{host}:missing", "copy"],
            "missing: No such file or directory",
        ),
        (["{host}:closed", "copy"], "closed: Permission denied"),
        (["{host}:dir", "copy"], "dir: Is a directory"),
        (
            ["file", "{host}:nowhere/new"],
            "nowhere/new: No such file or directory",
        ),
        (["file", "{host}:nowhere/"], "nowhere/: "),
        (["file", "{host}:plain/new"], "plain/new: Not a directory"),
        (["file", "{host}:closed"], "closed: Permission denied"),
    ] {
        if is_root && message.contains("Permission") {
            continue;
        }
        let arguments = [&["-O"], &arguments[..]].concat();
        let (status, output, errors) = run(server.copy("scp", &arguments));
        assert_eq!((status, &*output), (Some(1), ""), "{arguments:?}: {errors}");
        assert!(errors.contains(&format!("scp: {message}")), "{errors}");
        let home = files.text("home");
        assert!(!errors.contains(&home), "{errors}");
        assert!(!errors.contains("lost connection"), "{errors}");
    }
    // Several files need a directory.
    let (status, _, errors) = run(server.copy("scp", &["-O", "file", "id", "{host}:plain"]));
    assert_eq!(status, Some(1));
    assert!(errors.contains("scp: plain: Not a directory"), "{errors}");
    assert_eq!(std::fs::read(files.path("home/plain")).unwrap(), b"content");
}

#[test]
fn a_copy_goes_on_after_entries_that_fail() {
    if !has_openssh() || nix::unistd::geteuid().is_root() {
        return;
    }
    let server = Server::start(json!({}));
    let files = &server.files;
    for tree in ["home/tree", "tree"] {
        std::fs::create_dir_all(files.path(tree).join("dir")).unwrap();
        for name in ["a", "b", "z", "dir/inner"] {
            files.write(&format!("{tree}/{name}"), name);
        }
    }
    files.set_mode("home/tree/b", 0);
    files.set_mode("home/tree/dir", 0);
    let (status, _, errors) = run(server.copy("scp", &["-O", "-r", "{host}:tree", "down"]));
    assert_eq!(status, Some(1), "{errors}");
    for name in ["b", "dir"] {
        let message = format!("scp: tree/{name}: Permission denied");
        assert!(errors.contains(&message), "{errors}");
    }
    for name in ["a", "z"] {
        assert_eq!(
            std::fs::read(files.path("down").join(name)).unwrap(),
            name.as_bytes()
        );
    }

    // The same in the other direction: neither can be written.
    let (status, _, errors) = run(server.copy("scp", &["-O", "-r", "tree", "{host}:."]));
    files.set_mode("home/tree/dir", 0o700);
    assert_eq!(status, Some(1), "{errors}");
    assert!(errors.contains("tree/b: Permission denied"), "{errors}");
    assert!(errors.contains("dir/inner: Permission denied"), "{errors}");
    assert!(server.log().contains("SCP"), "{}", server.log());
}

/// The rest of a file that has no room is dropped, and the next one goes on.
#[test]
fn a_full_disk_is_an_error_of_one_file() {
    if !has_openssh() {
        return;
    }
    let files = Files::new();
    std::fs::create_dir(files.path("from")).unwrap();
    std::fs::write(files.path("from/a-large"), data(20_000_000)).unwrap();
    files.write("from/small", "content");
    // A limit of the size of files fails at the same place as a full disk.
    let server = Server::start_prepared(files, json!({}), |server| {
        // SAFETY: both functions may be called after `fork`.
        unsafe {
            server.pre_exec(|| {
                let limit = nix::libc::rlimit {
                    rlim_cur: 4_000_000,
                    rlim_max: 4_000_000,
                };
                nix::libc::signal(nix::libc::SIGXFSZ, nix::libc::SIG_IGN);
                let result = nix::libc::setrlimit(nix::libc::RLIMIT_FSIZE, &limit);
                nix::errno::Errno::result(result)?;
                Ok(())
            });
        }
    });
    let files = &server.files;
    let (status, _, errors) = run(server.copy("scp", &["-O", "from/a-large", "{host}:large"]));
    assert_eq!(status, Some(1), "{errors}");
    assert!(errors.contains("scp: large: File too large"), "{errors}");
    let written = std::fs::metadata(files.path("home/large")).unwrap().len();
    assert!((1..20_000_000).contains(&written), "{written}");

    let (status, _, errors) = run(server.copy("scp", &["-O", "-r", "from", "{host}:."]));
    assert_eq!(status, Some(1), "{errors}");
    assert!(errors.contains("from/a-large: File too large"), "{errors}");
    assert_eq!(
        std::fs::read(files.path("home/from/small")).unwrap(),
        b"content"
    );
}

/// Talk the protocol without `scp`.
#[tokio::test(flavor = "multi_thread")]
async fn a_broken_upload_is_a_failure() {
    let server = Server::start(json!({}));
    let client = connect(&server, USER).await;
    for (sent, answer) in [
        // The client goes away in the middle of a file.
        (&b"C0600 10 file\n12345"[..], &b"\0\0"[..]),
        // No size is too large, except one that no file can have.
        (b"C0600 9223372036854775807 file\n12345", b"\0\0"),
        (
            b"C0600 9223372036854775808 file\n",
            b"\0\x02scp: Invalid size\n",
        ),
        (
            b"C0600 99999999999999999999 file\n",
            b"\0\x02scp: Invalid size\n",
        ),
        (b"C0600 -1 file\n", b"\0\x02scp: Invalid size\n"),
        (b"C0600 +1 file\n", b"\0\x02scp: Invalid size\n"),
        // The rest is not part of the file, and no answer to it.
        (b"C0600 1 file\n12345", b"\0\0"),
        (b"D0700 0 dir\n", b"\0\0"),
        (b"\x02out of memory\n", b"\0"),
        (b"C0600 1 ../file\n", b"\0\x02scp: Invalid filename\n"),
        (b"Hello\n", b"\0\x02scp: Unknown command\n"),
        (b"T1 0 x 0\n", b"\0\x02scp: Invalid times\n"),
    ] {
        let what = String::from_utf8_lossy(sent).into_owned();
        let channel = start(&client, false, "scp -r -p -t .").await;
        channel.data_bytes(sent.to_vec()).await.unwrap();
        channel.eof().await.unwrap();
        let (output, _, ends) = end_of(channel).await;
        assert_eq!(
            output,
            answer,
            "{what}: {}",
            String::from_utf8_lossy(&output)
        );
        let [ChannelMsg::ExitStatus { exit_status }] = ends[..] else {
            panic!("{what}: {ends:?}");
        };
        assert_eq!(exit_status, 1, "{what}");
    }
    // It is private from its start.
    let file = std::fs::metadata(server.files.path("home/file")).unwrap();
    assert_eq!(file.mode() & 0o777, 0o600);
}

/// Every attribute takes effect, or the client learns that it does not.
#[tokio::test(flavor = "multi_thread")]
async fn sftp_sets_all_attributes() {
    use russh_sftp::protocol::FileAttributes;
    let server = Server::start(json!({}));
    let client = connect(&server, USER).await;
    let channel = client.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    let sftp = russh_sftp::client::SftpSession::new(channel.into_stream());
    let sftp = within("sftp", sftp).await.unwrap();
    server.files.write("home/file", "0123456789");
    let path = server.files.path("home/file");
    let attributes = |change: &dyn Fn(&mut FileAttributes)| {
        let mut attributes = FileAttributes::empty();
        change(&mut attributes);
        attributes
    };
    let change = attributes(&|attributes| attributes.size = Some(4));
    sftp.set_metadata("file", change).await.unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"0123");
    let change = attributes(&|attributes| attributes.permissions = Some(0o640));
    sftp.set_metadata("file", change).await.unwrap();
    let change = attributes(&|attributes| {
        attributes.atime = Some(1_000_000_000);
        attributes.mtime = Some(1_100_000_000);
    });
    sftp.set_metadata("file", change).await.unwrap();
    let metadata = std::fs::metadata(&path).unwrap();
    let times = (metadata.atime(), metadata.mtime());
    assert_eq!(times, (1_000_000_000, 1_100_000_000));
    assert_eq!(metadata.mode() & 0o777, 0o640);

    // The present owner may be set, and only root can give files away.
    let mine = attributes(&|attributes| {
        attributes.uid = Some(metadata.uid());
        attributes.gid = Some(metadata.gid());
    });
    sftp.set_metadata("file", mine).await.unwrap();
    if !nix::unistd::geteuid().is_root() {
        let root = attributes(&|attributes| {
            attributes.uid = Some(0);
            attributes.gid = Some(0);
        });
        let error = sftp.set_metadata("file", root).await.unwrap_err();
        assert!(error.to_string().contains("ermission"), "{error}");
    }
}

/// The limit is no secret for somebody who has logged in, and nobody else
/// learns of it.
#[test]
fn a_user_learns_of_the_limit_for_sessions() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({ "security": { "max_sessions_per_user": 1 } }));
    let mut first = server.ssh(&["-T"], "cat");
    first.stdin(Stdio::piped());
    let mut first = Running::start(first);
    first
        .process
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"in\n")
        .unwrap();
    first.wait_for("the first session", |first| first.stdout.text() == "in\n");

    let limit = "Too many sessions for user tester (limit 1)";
    let (status, _, errors) = run(server.ssh(&[], "true"));
    assert_eq!(status, Some(255));
    assert!(errors.contains(limit), "{errors}");
    assert!(!errors.contains("Permission denied"), "{errors}");

    let port = server.address.port();
    let host = format!("{USER}@127.0.0.1:{port}");
    let (status, _, errors) = run(bssh(&server.files, &[&host, "true"]));
    assert_eq!(status, Some(255), "{errors}");
    assert!(errors.contains(limit), "{errors}");
    let hosts = format!("{host},{USER}@localhost:{port}");
    let (status, output, errors) = run(bssh(&server.files, &["-H", &hosts, "true"]));
    assert_ne!(status, Some(0), "{output}{errors}");
    assert!((output + &errors).contains(limit));

    // With a password as well, and nothing for a wrong one.
    for (password, expected) in [
        (bssh_server::PASSWORD, limit),
        ("wrong", "Permission denied"),
    ] {
        server.files.script("askpass", &format!("echo {password}"));
        // More failures would end with a ban.
        let once = ["-o", "NumberOfPasswordPrompts=1"];
        let method = ["-o", "PreferredAuthentications=password"];
        let mut ssh = server.ssh(&[once, method].concat(), "true");
        ssh.env("SSH_ASKPASS", server.files.path("askpass"));
        let (status, _, errors) = run(ssh);
        assert_eq!(status, Some(255));
        assert!(errors.contains(expected), "{errors}");
        assert_eq!(
            errors.contains("Too many sess"),
            expected == limit,
            "{errors}"
        );
    }

    let key = russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519);
    let key = key.unwrap().to_openssh(Default::default()).unwrap();
    server.files.write("other", &key);
    let mut ssh = server.files.client("ssh", server.address.port());
    let words: Vec<_> = ssh.get_args().map(ToOwned::to_owned).collect();
    let id = server.files.text("id");
    let other = server.files.text("other");
    let words = words.into_iter().map(|word| {
        if *word == *id {
            other.clone().into()
        } else {
            word
        }
    });
    let words: Vec<_> = words.collect();
    ssh = local(&server.files, "ssh", &[]);
    ssh.args(words)
        .args(["-o", "PreferredAuthentications=publickey"])
        .args([&format!("{USER}@127.0.0.1"), "true"]);
    let (status, _, errors) = run(ssh);
    assert_eq!(status, Some(255));
    assert!(errors.contains("Permission denied"), "{errors}");
    assert!(!errors.contains("Too many"), "{errors}");

    drop(first.process.stdin.take());
    assert_eq!(first.finish().status.code(), Some(0));
    // The server may notice the end a bit later than the client.
    wait_until("the limit stays", || {
        run(server.ssh(&[], "true")).0 == Some(0)
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_may_have_many_connections() {
    let server = Server::start(json!({}));
    let mut clients = Vec::new();
    for _ in 0..20 {
        clients.push(connect(&server, USER).await);
    }
    for client in &clients {
        let (output, ..) = end_of(start(client, false, "echo in").await).await;
        assert_eq!(output, b"in\n");
    }
}

/// The next output, or `None` at the end of the channel.
async fn output_of(reader: &mut ChannelReadHalf) -> Option<bytes::Bytes> {
    loop {
        if let ChannelMsg::Data { data } = within("the output", reader.wait()).await? {
            return Some(data);
        }
    }
}

/// A program that prints before it reads gets its output through, no matter how
/// many messages of the client wait behind the input that it leaves. For each part
/// of the output that the client takes there is one, as there is for each change of
/// the size of its terminal.
#[tokio::test(flavor = "multi_thread")]
async fn input_that_waits_does_not_stop_the_output() {
    // More than the server lets wait.
    const MESSAGES: u32 = 70_000;
    // More than a pipe or terminal holds.
    const EARLY: usize = 200_000;
    // More than the client takes before it answers.
    const PRINTED: usize = 10_000_000;
    let files = Files::new();
    let count = EARLY + 1;
    files.script(
        "home/late",
        &format!("$1\necho go\nhead -c {PRINTED} /dev/zero\nhead -c {count} | wc -c"),
    );
    let server = Server::start_with(files, json!({}));
    let client = connect(&server, USER).await;
    for (terminal, command) in [(false, "./late true"), (true, "./late 'stty raw -echo'")] {
        let (mut reader, writer) = start(&client, terminal, command).await.split();
        let mut output = output_of(&mut reader).await.unwrap().to_vec();
        within("the input", async {
            writer.data_bytes(vec![b'x'; EARLY]).await.unwrap();
            for index in 0..MESSAGES {
                let columns = 80 + index % 2;
                writer.window_change(columns, 24, 0, 0).await.unwrap();
            }
            writer.data_bytes(&b"x"[..]).await.unwrap();
            writer.eof().await.unwrap();
        })
        .await;
        while let Some(data) = output_of(&mut reader).await {
            output.extend_from_slice(&data);
        }
        let zeros = output.iter().filter(|byte| **byte == 0).count();
        output.retain(|byte| *byte != 0);
        let rest = String::from_utf8(output).unwrap();
        let words: Vec<_> = rest.split_whitespace().collect();
        assert_eq!(
            (zeros, &*words),
            (PRINTED, &["go", &*count.to_string()][..])
        );
    }
}

/// The connection of a client that can leave what the server sends.
struct Gated {
    stream: TcpStream,
    gate: Arc<Gate>,
}

#[derive(Default)]
struct Gate {
    is_closed: AtomicBool,
    reader: AtomicWaker,
    written: AtomicUsize,
}

impl Gate {
    fn close(&self) {
        self.is_closed.store(true, Ordering::SeqCst);
    }

    fn open(&self) {
        self.is_closed.store(false, Ordering::SeqCst);
        self.reader.wake();
    }
}

impl AsyncRead for Gated {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.gate.reader.register(context.waker());
        if self.gate.is_closed.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for Gated {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(context, data);
        if let Poll::Ready(Ok(count)) = &result {
            self.gate.written.fetch_add(*count, Ordering::SeqCst);
        }
        result
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// Wait until `count` is not 0 and stays the same for a moment.
async fn settled(count: impl Fn() -> usize) {
    let mut last = 0;
    within("the end of the changes", async {
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let next = count();
            if next > 0 && next == last {
                return;
            }
            last = next;
        }
    })
    .await;
}

/// More than the buffers of a connection hold, in four channels.
const PRINTED: usize = 4_000_000;

/// The script `print` for [`fill`].
fn printing_files() -> Files {
    let files = Files::new();
    let print = format!("echo ready\nread line\nhead -c {PRINTED} /dev/zero");
    files.script("home/print", &print);
    files
}

async fn connect_gated(server: &Server) -> (Client, Arc<Gate>) {
    let stream = TcpStream::connect(server.address).await.unwrap();
    let gate = Arc::new(Gate::default());
    let stream = Gated {
        stream,
        gate: Arc::clone(&gate),
    };
    (connect_over(stream, server, USER).await, gate)
}

type Halves = (ChannelReadHalf, ChannelWriteHalf<Msg>);

/// Start programs, close the gate, and let their output fill the connection.
async fn fill(client: &Client, gate: &Gate) -> Vec<Halves> {
    let mut printers = Vec::new();
    for _ in 0..4 {
        let mut printer = start(client, false, "./print").await.split();
        assert_eq!(output_of(&mut printer.0).await.unwrap(), "ready\n");
        printers.push(printer);
    }
    gate.close();
    for (_, writer) in &printers {
        writer.data_bytes(&b"\n"[..]).await.unwrap();
    }
    // Nothing tells when, and too early makes only the test weaker.
    tokio::time::sleep(Duration::from_secs(1)).await;
    printers
}

/// Clients such as the one of russh do not read while they write. The server
/// does not wait for such a client to read its output first.
#[tokio::test(flavor = "multi_thread")]
async fn both_sides_can_send_much_at_once() {
    // Less than the window of the server, and twice of it is more than the
    // buffers of a connection hold.
    const SENT: usize = 8_000_000;
    let server = Server::start_with(printing_files(), json!({}));
    let (client, gate) = connect_gated(&server).await;
    let mut counters = Vec::new();
    for _ in 0..2 {
        let mut counter = start(&client, false, "echo ready; wc -c").await.split();
        assert_eq!(output_of(&mut counter.0).await.unwrap(), "ready\n");
        counters.push(counter);
    }
    let printers = fill(&client, &gate).await;

    // The same with the input. The client is in the middle of a write then.
    let before = gate.written.load(Ordering::SeqCst);
    let mut readers = Vec::new();
    for (reader, writer) in counters {
        readers.push(reader);
        tokio::spawn(async move {
            writer.data_bytes(vec![b'x'; SENT]).await.unwrap();
            writer.eof().await.unwrap();
        });
    }
    settled(|| gate.written.load(Ordering::SeqCst) - before).await;
    gate.open();

    for mut reader in readers {
        let count = output_of(&mut reader).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&count).trim(), SENT.to_string());
    }
    for (mut reader, _) in printers {
        let mut count = 0;
        while let Some(data) = output_of(&mut reader).await {
            count += data.len();
        }
        assert_eq!(count, PRINTED);
    }
}

/// The server does not keep all that such a client sends, and ends its connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_takes_nothing_cannot_fill_the_memory() {
    // Far more than the server keeps with these windows, and the buffers hold.
    const MANY: usize = 60_000_000;
    let settings = json!({ "server": { "window_size": 65536, "keepalive_interval": 1 } });
    let server = Server::start_with(printing_files(), settings);
    let (client, gate) = connect_gated(&server).await;
    let _printers = fill(&client, &gate).await;
    let before = gate.written.load(Ordering::SeqCst);
    within("the end of the connection", async {
        // They take no part of a window.
        while client.send_keepalive(false).await.is_ok() {
            let sent = gate.written.load(Ordering::SeqCst) - before;
            assert!(sent < MANY, "the server takes everything");
        }
    })
    .await;
}

/// A program in the background that goes on printing to the terminal does not keep
/// the session of a shell that has ended.
#[test]
fn a_shell_ends_although_a_program_in_the_background_prints() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    for pause in [":", "sleep 0.05"] {
        // The program ends itself when the terminal is gone.
        let input = format!(
            "stty -echo\n(while echo x; do {pause}; done) &\necho the last output\nexit 3\n"
        );
        let (status, output, errors) = run_with_input(server.ssh(&["-tt"], ""), input);
        let output = String::from_utf8_lossy(&output);
        assert_eq!(status, Some(3), "{pause}: {errors}");
        assert!(output.contains("the last output"), "{pause}: {output}");
    }
}

/// Requests take no part of the window of a channel. The server ends a
/// connection that sends more of them than any client needs.
#[tokio::test(flavor = "multi_thread")]
async fn requests_cannot_fill_the_memory() {
    const COUNT: usize = 600;
    let value = "x".repeat(200_000);
    let server = Server::start(json!({}));
    let program = server.program.process.id();
    let is_well = async || {
        let client = connect(&server, USER).await;
        let mut reader = start(&client, false, "echo in").await.split().0;
        assert_eq!(output_of(&mut reader).await.unwrap(), "in\n");
    };
    is_well().await;
    let before = memory(program);
    for command in [None, Some("sleep 300")] {
        let client = connect(&server, USER).await;
        let channel = match command {
            Some(command) => start(&client, false, command).await,
            None => client.channel_open_session().await.unwrap(),
        };
        let mut most = 0;
        for _ in 0..COUNT {
            let sent = channel.set_env(false, "NAME", &*value);
            if within("a request", sent).await.is_err() {
                break;
            }
            most = most.max(memory(program));
        }
        within("the end of the connection", async {
            while !client.is_closed() {
                most = most.max(memory(program));
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        let grown = most.saturating_sub(before);
        assert!(grown < COUNT * value.len() / 3, "{grown} bytes more");
    }
    is_well().await;
}

/// The kind of each packet takes memory as well, so many tiny ones of changing
/// kinds would take much more than the window.
#[tokio::test(flavor = "multi_thread")]
async fn data_of_changing_kinds_cannot_fill_the_memory() {
    let server = Server::start(json!({}));
    let client = connect(&server, USER).await;
    let channel = start(&client, false, "sleep 300").await;
    within("the end of the connection", async {
        while !client.is_closed() {
            for _ in 0..100 {
                let _ = channel.data_bytes(&b"x"[..]).await;
                let _ = channel.extended_data_bytes(1, &b"x"[..]).await;
            }
        }
    })
    .await;
}

/// `SendEnv *` sends each variable in a request of its own, all before the
/// command.
#[test]
fn a_client_may_send_many_variables() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    let mut ssh = server.ssh(&["-o", "SendEnv=BSSH_TEST_*"], "echo hello");
    ssh.envs((0..300).map(|index| (format!("BSSH_TEST_{index}"), "value")));
    let (status, output, errors) = run(ssh);
    assert_eq!((status, &*output), (Some(0), "hello\n"), "{errors}");
}

/// A client that waits for an answer gets one. `ssh -X` would take the next one
/// for it.
#[tokio::test(flavor = "multi_thread")]
async fn requests_that_have_no_effect_are_refused() {
    let server = Server::start(json!({}));
    let client = connect(&server, USER).await;
    let mut channel = client.channel_open_session().await.unwrap();
    channel.set_env(true, "NAME", "value").await.unwrap();
    let cookie = "0".repeat(32);
    let protocol = "MIT-MAGIC-COOKIE-1";
    let request = channel.request_x11(true, false, protocol, cookie, 0);
    request.await.unwrap();
    for what in ["env", "x11"] {
        let answer = within(what, channel.wait()).await;
        assert!(matches!(answer, Some(ChannelMsg::Failure)), "{answer:?}");
    }
    channel.exec(true, "echo in").await.unwrap();
    let mut reader = channel.split().0;
    assert_eq!(output_of(&mut reader).await.unwrap(), "in\n");
}
