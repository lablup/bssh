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

//! How bssh-server starts and ends programs, with the real program.

#![cfg(unix)]

use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nix::libc;
use nix::sys::signal::{Signal, kill};
use nix::unistd::{Pid, getsid};
use russh::ChannelMsg;
use russh::client::Msg;
use serde_json::{Value, json};
use tokio::time::timeout;

#[allow(dead_code)]
#[path = "common/bssh_server.rs"]
mod bssh_server;
#[path = "common/unused_port.rs"]
mod unused_port;
use bssh_server::{
    Client, Files, LIMIT, PASSWORD, Running, Server, USER, connect, has_openssh, run,
};

/// Add a user with the key of the first one.
fn second_user(files: &Files, name: &str) -> Value {
    let keys = format!("keys/{name}");
    std::fs::create_dir(files.path(&keys)).unwrap();
    files.set_mode(&keys, 0o700);
    let key = std::fs::read_to_string(files.path("keys/tester/authorized_keys")).unwrap();
    files.write(&format!("{keys}/authorized_keys"), &key);
    let mut user = files.user();
    user["name"] = json!(name);
    user
}

fn pid(files: &Files, name: &str) -> Pid {
    let pid = std::fs::read_to_string(files.path(name)).unwrap();
    Pid::from_raw(pid.trim().parse().unwrap())
}

fn is_running(pid: Pid) -> bool {
    kill(pid, None).is_ok()
}

fn wait_until(what: &str, is_done: impl Fn() -> bool) {
    let end = Instant::now() + LIMIT;
    while !is_done() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// What a channel of the test does.
#[derive(Clone, Copy, Debug)]
enum Kind {
    Command,
    Pipes,
    Terminal,
    Sftp,
}

/// Start one program, and wait for its end.
async fn use_channel(channel: russh::Channel<Msg>, kind: Kind, index: usize) {
    let list = format!("./list {index}-{kind:?}");
    let mut channel = channel;
    match kind {
        Kind::Command => channel.exec(true, list).await.unwrap(),
        Kind::Pipes | Kind::Terminal => {
            if let Kind::Terminal = kind {
                let size = (80, 24, 0, 0);
                channel
                    .request_pty(true, "xterm", size.0, size.1, size.2, size.3, &[])
                    .await
                    .unwrap();
            }
            channel.request_shell(true).await.unwrap();
            let input = format!("{list}\nexit\n");
            channel.data(input.as_bytes()).await.unwrap();
        }
        // The transfer keeps its connection and its files open meanwhile.
        Kind::Sftp => {
            channel.request_subsystem(true, "sftp").await.unwrap();
            let sftp = russh_sftp::client::SftpSession::new(channel.into_stream());
            let sftp = sftp.await.unwrap();
            let data = vec![index as u8; 100_000];
            let name = format!("copy-{index}");
            tokio::io::AsyncWriteExt::write_all(&mut sftp.create(&name).await.unwrap(), &data)
                .await
                .unwrap();
            assert_eq!(sftp.read(&name).await.unwrap(), data);
            sftp.close().await.unwrap();
            return;
        }
    }
    while let Some(message) = channel.wait().await {
        if let ChannelMsg::ExitStatus { exit_status } = message {
            assert_eq!(exit_status, 0, "{index} {kind:?}");
        }
    }
}

/// What `ls /dev/fd/` shows with the standard streams only. It opens the others
/// itself, which would get other numbers.
const LISTED: &str = if cfg!(target_os = "macos") {
    "0\n1\n2\n3\n4\n"
} else {
    "0\n1\n2\n3\n"
};

/// Start `command` as from a parent that is not careful.
fn leave_a_descriptor(command: &mut Command) {
    // SAFETY: the calls are async-signal-safe, and allocate nothing.
    unsafe {
        command.pre_exec(|| match libc::dup2(libc::STDIN_FILENO, 50) {
            50 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        });
    }
}

/// Programs get their own three descriptors: none of the server, of other users
/// or of whoever has started the server, at whatever moment they start.
#[tokio::test(flavor = "multi_thread")]
async fn programs_only_get_their_own_three_descriptors() {
    const CONNECTIONS: usize = 4;
    const ROUNDS: usize = 13;
    const AT_ONCE: usize = 8;

    let files = Files::new();
    std::fs::create_dir(files.path("lists")).unwrap();
    files.script("home/list", "exec ls /dev/fd/ >../lists/$1");
    let users = [files.user(), second_user(&files, "other")];
    let change = json!({ "auth": { "password": { "users": users } } });
    let server = Server::start_prepared(files, change, leave_a_descriptor);
    let server = Arc::new(server);

    let mut tasks = tokio::task::JoinSet::new();
    for connection in 0..CONNECTIONS {
        let server = Arc::clone(&server);
        tasks.spawn(async move {
            let user = [USER, "other"][connection % 2];
            let client = connect(&server, user).await;
            for round in 0..ROUNDS {
                let mut uses = Vec::new();
                for place in 0..AT_ONCE {
                    let index = (connection * ROUNDS + round) * AT_ONCE + place;
                    let kind = match place {
                        0 => Kind::Sftp,
                        1 => Kind::Pipes,
                        2 | 3 => Kind::Command,
                        _ => Kind::Terminal,
                    };
                    let channel = client.channel_open_session().await.unwrap();
                    uses.push(use_channel(channel, kind, index));
                }
                futures::future::join_all(uses).await;
            }
        });
    }
    let all = async { while tasks.join_next().await.transpose().unwrap().is_some() {} };
    timeout(LIMIT, all)
        .await
        .unwrap_or_else(|_| panic!("the programs do not end: {}", server.log()));

    let mut lists: Vec<_> = std::fs::read_dir(server.files.path("lists"))
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            (name, std::fs::read_to_string(entry.path()).unwrap())
        })
        .collect();
    assert_eq!(lists.len(), CONNECTIONS * ROUNDS * (AT_ONCE - 1));
    lists.retain(|(_, list)| list != LISTED);
    let count = lists.len();
    lists.truncate(5);
    assert!(
        lists.is_empty(),
        "{count} with other descriptors: {lists:?}"
    );
}

/// The same holds for the programs that the client starts.
#[test]
fn programs_of_the_client_only_get_their_own_three_descriptors() {
    let server = Server::start(json!({}));
    let files = &server.files;
    files.script("list", "exec ls /dev/fd/ >\"$(dirname \"$0\")/list-$1\"");
    files.script("ask", &format!("./list ask\necho {PASSWORD}"));
    let list = files.text("list");
    let option = |name: &str, argument: &str| format!("{name}={list} {argument}");
    files.write(
        "ssh_config",
        &format!("Match exec \"{list} match\"\n    ConnectTimeout 60\n"),
    );
    let port = server.address.port().to_string();
    let known_hosts_file = format!("UserKnownHostsFile={}", files.text("known_hosts"));
    let bssh = |options: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bssh"));
        files.isolate(&mut command);
        command
            .env("SSH_ASKPASS", files.path("ask"))
            .env("SSH_ASKPASS_REQUIRE", "force")
            .args(["-F", "ssh_config", "-p", &port])
            .args(["-o", &known_hosts_file])
            .args(["-o", "StrictHostKeyChecking=no"])
            .args(options)
            .args([&format!("{USER}@127.0.0.1"), "true"]);
        leave_a_descriptor(&mut command);
        run(command)
    };

    let known_hosts = option("KnownHostsCommand", "known-hosts");
    let local = option("LocalCommand", "local");
    let (status, _, errors) = bssh(&[
        "--password",
        "-o",
        &known_hosts,
        "-o",
        "PermitLocalCommand=yes",
        "-o",
        &local,
    ]);
    assert_eq!(status, Some(0), "{errors}");
    let (status, ..) = bssh(&["-o", &option("ProxyCommand", "proxy")]);
    assert_ne!(status, Some(0));
    for name in ["match", "ask", "known-hosts", "local", "proxy"] {
        let list = std::fs::read_to_string(files.path(&format!("list-{name}")));
        assert_eq!(list.ok().as_deref(), Some(LISTED), "{name}: {errors}");
    }
}

/// Nothing is left of a terminal without its server, also if the server cannot
/// do anything about it.
#[test]
fn shells_on_terminals_end_with_a_killed_server() {
    if !has_openssh() {
        return;
    }
    const SHELLS: usize = 6;
    let mut server = Server::start(json!({}));
    let files = &server.files;
    files.script("home/wait", "echo $$ >../program-$1\nexec sleep 300");
    let mut clients = Vec::new();
    for index in 0..SHELLS {
        let input = format!("echo $$ >../shell-{index}\n./wait {index}\n");
        files.write("input", &input);
        let mut ssh = server.ssh(&["-tt"], "");
        ssh.stdin(std::fs::File::open(files.path("input")).unwrap());
        clients.push(Running::start(ssh));
        let program = files.path(&format!("program-{index}"));
        wait_until("no program", || {
            std::fs::read_to_string(&program).is_ok_and(|pid| pid.ends_with('\n'))
        });
    }
    server.program.process.kill().unwrap();
    server.program.process.wait().unwrap();
    for index in 0..SHELLS {
        for kind in ["shell", "program"] {
            let pid = pid(&server.files, &format!("{kind}-{index}"));
            wait_until(&format!("{kind} {index} goes on"), || !is_running(pid));
        }
    }
}

/// A program leads a session of its own, without the terminal of the server,
/// and signals that were ignored at the start of the server work in it.
#[test]
fn programs_get_nothing_from_the_start_of_the_server() {
    if !has_openssh() {
        return;
    }
    let files = Files::new();
    files.script("home/session", "echo $$ >../session\nexec sleep 300");
    let signals =
        "for s in HUP INT QUIT TERM USR1 USR2; do sh -c 'kill -'$s' $$; echo ignored '$s; done";
    files.script("home/signals", &format!("{signals}\ntrue"));
    // Some shells ignore SIGQUIT themselves, such as bash.
    let mut local = Command::new(files.path("home/signals"));
    files.isolate(&mut local);
    // SAFETY: the call is async-signal-safe, and allocates nothing.
    unsafe {
        local.pre_exec(|| {
            for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGUSR1] {
                libc::signal(signal, libc::SIG_DFL);
            }
            Ok(())
        });
    }
    let (_, expected, _) = run(local);
    assert!(["", "ignored QUIT\n"].contains(&&*expected), "{expected}");
    let server = Server::start_prepared(files, json!({}), |command| {
        // As `nohup` and `&` in a script do.
        // SAFETY: the calls are async-signal-safe, and allocate nothing.
        unsafe {
            command.pre_exec(|| {
                for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGUSR1] {
                    libc::signal(signal, libc::SIG_IGN);
                }
                // The server does not get this one, and programs should.
                let mut blocked = std::mem::zeroed();
                libc::sigemptyset(&mut blocked);
                libc::sigaddset(&mut blocked, libc::SIGUSR2);
                libc::sigprocmask(libc::SIG_BLOCK, &blocked, std::ptr::null_mut());
                Ok(())
            });
        }
    });
    let (status, output, errors) = run(server.ssh(&[], "./signals"));
    assert_eq!((status, output), (Some(0), expected), "{errors}");

    let _client = Running::start(server.ssh(&[], "exec ./session"));
    let path = server.files.path("session");
    wait_until("no program", || {
        std::fs::read_to_string(&path).is_ok_and(|pid| pid.ends_with('\n'))
    });
    let program = pid(&server.files, "session");
    assert_eq!(getsid(Some(program)), Ok(program));
}

/// Both ways to use a shell call it as OpenSSH does.
#[test]
fn a_shell_knows_that_it_is_a_login_shell() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    let (status, output, errors) = server.shell(&["-T"], "echo $0\n");
    assert_eq!((status, &*output), (Some(0), "-sh\n"), "{errors}");
    server.files.script("home/name", "ps -o args= -p $PPID");
    // The second command keeps the shell from becoming the first one.
    let (status, output, errors) = run(server.ssh(&[], "./name | cat"));
    assert_eq!(status, Some(0), "{errors}");
    assert!(output.starts_with("sh -c"), "{output}");
}

/// Work without a terminal is not lost because it is silent. Whatever waits for
/// somebody ends.
#[test]
fn silent_work_is_not_idle() {
    if !has_openssh() {
        return;
    }
    let change = json!({
        "server": { "keepalive_interval": 2 },
        "security": { "idle_timeout": 5 },
    });
    let server = Server::start(change);
    let files = &server.files;
    files.script("home/work", "sleep 14\necho done");
    files.write("script", "./work\n");
    files.write("batch", "!sleep 14\npwd\n");
    let input = |ssh: &mut Command, name| {
        ssh.stdin(std::fs::File::open(files.path(name)).unwrap());
    };

    let command = server.ssh(&[], "./work");
    let mut script = server.ssh(&["-T"], "");
    input(&mut script, "script");
    let mut transfer = server.copy("sftp", &["-q", "{host}"]);
    transfer.env("SHELL", "/bin/sh");
    input(&mut transfer, "batch");
    let silent = [
        ("a command", command, "done"),
        ("a script", script, "done"),
        ("sftp", transfer, "Remote working directory"),
    ]
    .map(|(name, command, text)| (name, Running::start(command), text));

    let mut waiting = Vec::new();
    for (name, options, command) in [
        ("a shell", &["-tt"][..], ""),
        ("a command on a terminal", &["-tt"], "./work"),
        ("no channel", &["-N"], ""),
    ] {
        let mut ssh = server.ssh(options, command);
        // The end of the input would end the shell.
        ssh.stdin(Stdio::piped());
        waiting.push((name, Running::start(ssh)));
    }
    // `finish` closes the input of the shell, so it comes after the end.
    for (name, mut client) in waiting {
        let end = Instant::now() + LIMIT;
        while client.process.try_wait().unwrap().is_none() {
            assert!(Instant::now() < end, "{name}: {}", client.shown());
            std::thread::sleep(Duration::from_millis(20));
        }
        let output = client.finish();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(255), "{name}: {errors}");
        assert!(
            errors.contains("Idle time limit reached"),
            "{name}: {errors}"
        );
    }
    for (name, client, text) in silent {
        let output = client.finish();
        let shown = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{name}: {output:?}");
        assert!(shown.contains(text), "{name}: {output:?}");
    }
}

/// The time starts when the last work ends, and a command that goes on without
/// its channel does not need the connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_is_idle_after_its_work() {
    let server = Server::start(json!({ "security": { "idle_timeout": 5 } }));
    server.files.script("home/work", "sleep 8");
    server
        .files
        .script("home/left", "echo $$ >../left\nexec sleep 300");
    let closed = async |client: &Client| {
        let start = Instant::now();
        while !client.is_closed() {
            assert!(start.elapsed() < LIMIT, "{}", server.log());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        start.elapsed()
    };

    let client = connect(&server, USER).await;
    let mut channel = client.channel_open_session().await.unwrap();
    channel.exec(true, "./work").await.unwrap();
    while channel.wait().await.is_some() {}
    assert!(!client.is_closed());
    // Less than the limit, because this test may see the end of the work late.
    assert!(closed(&client).await > Duration::from_secs(1));

    let client = connect(&server, USER).await;
    let channel = client.channel_open_session().await.unwrap();
    channel.exec(true, "./left").await.unwrap();
    let path = server.files.path("left");
    let is_started = || std::fs::read_to_string(&path).is_ok_and(|pid| pid.ends_with('\n'));
    let start = Instant::now();
    while !is_started() {
        assert!(start.elapsed() < LIMIT, "{}", server.log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    channel.close().await.unwrap();
    closed(&client).await;
    // It runs to its end, as with OpenSSH.
    let left = pid(&server.files, "left");
    assert!(is_running(left));
    kill(left, Signal::SIGKILL).unwrap();
}

/// The input of a client that has left is there for a program that takes it. The
/// server does not keep it for one that goes on without it.
#[tokio::test(flavor = "multi_thread")]
async fn the_input_of_a_client_that_has_left_does_not_stay() {
    const PART: usize = 10_000;
    const PARTS: usize = 500;
    let server = Server::start(json!({}));
    let files = &server.files;
    files.script("home/quick", "cat >../quick.new\nmv ../quick.new ../quick");
    files.script(
        "home/slow",
        &format!(
            "while dd bs={PART} count=1 >part 2>part.log; [ -s part ]; do \
             cat part >>../slow.new; sleep .05; done; mv ../slow.new ../slow"
        ),
    );
    for program in ["./quick", "./slow"] {
        let client = connect(&server, USER).await;
        let channel = client.channel_open_session().await.unwrap();
        channel.exec(false, program).await.unwrap();
        channel.data_bytes(vec![1; PART * PARTS]).await.unwrap();
        channel.eof().await.unwrap();
        channel.close().await.unwrap();
        // The answer to this comes after the server has received everything.
        client.channel_open_session().await.unwrap();
        let end = client.disconnect(russh::Disconnect::ByApplication, "", "");
        end.await.unwrap();
    }
    let result = async |name| {
        let path = files.path(name);
        let start = Instant::now();
        while !path.exists() {
            assert!(start.elapsed() < LIMIT, "no {name}: {}", server.log());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        std::fs::read(path).unwrap()
    };
    assert_eq!(result("quick").await.len(), PART * PARTS);
    let slow = result("slow").await.len();
    assert!((1..PART * PARTS).contains(&slow), "{slow}");
}

/// The memory of a client that has sent much goes back to the system.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[tokio::test(flavor = "multi_thread")]
async fn the_server_does_not_keep_the_memory_of_a_connection() {
    const WINDOW: usize = 8 << 20;
    let mut server = Server::start(json!({}));
    let pid = server.program.process.id();
    // In kilobytes.
    let memory = || -> usize {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let line = status.lines().find(|line| line.starts_with("VmRSS:"));
        let number = line.unwrap().split_whitespace().nth(1).unwrap();
        number.parse().unwrap()
    };
    let client = connect(&server, USER).await;
    for _ in 0..10 {
        let channel = client.channel_open_session().await.unwrap();
        channel.exec(false, "exec sleep 200").await.unwrap();
        // The program takes some, so the window has room for all.
        channel.data_bytes(vec![1; WINDOW]).await.unwrap();
        channel.close().await.unwrap();
    }
    let used = memory();
    let end = client.disconnect(russh::Disconnect::ByApplication, "", "");
    end.await.unwrap();
    let start = Instant::now();
    while memory() > 40_000 {
        assert!(start.elapsed() < LIMIT, "{used} kB, then {} kB", memory());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Its programs end with it.
    kill(Pid::from_raw(pid as i32), Signal::SIGTERM).unwrap();
    server.program.process.wait().unwrap();
}

/// The end of the server is the end of all programs, and a new server can take
/// over at once.
#[test]
fn the_server_ends_its_programs() {
    if !has_openssh() {
        return;
    }
    let files = Files::new();
    files.write("pid", "1");
    files.script(
        "home/work",
        "echo $$ >../$1\nsleep 300 &\necho $! >../$1-child\nwait",
    );
    files.script(
        "home/save",
        "trap 'echo saved >../saved; exit' HUP\necho $$ >../save\nwhile :; do sleep 1; done",
    );
    files.script("home/deaf", "trap '' HUP TERM\necho $$ >../deaf\nsleep 300");
    files.script("home/left", "trap '' PIPE\necho $$ >../left\nsleep 300");
    files.write("input", "./work shell\n");
    let mut server = Server::start_with(files, json!({}));
    let files = &server.files;
    let start = |name: &str, ssh| {
        let client = Running::start(ssh);
        let path = files.path(name);
        wait_until(&format!("no {name}"), || {
            std::fs::read_to_string(&path).is_ok_and(|pid| pid.ends_with('\n'))
        });
        client
    };
    let mut shell = server.ssh(&["-tt"], "");
    shell.stdin(std::fs::File::open(files.path("input")).unwrap());
    let clients = [
        start("command-child", server.ssh(&[], "./work command")),
        start("shell-child", shell),
        start("save", server.ssh(&[], "./save")),
        start("deaf", {
            // Its input fills the window and waits.
            let mut ssh = server.ssh(&[], "./deaf");
            ssh.stdin(std::fs::File::open("/dev/zero").unwrap());
            ssh
        }),
        start("master", {
            let mut ssh = server.ssh(&["-N", "-o", "PermitLocalCommand=yes"], "");
            ssh.args(["-o", "LocalCommand=echo in >master"]);
            ssh
        }),
    ];
    // The client of this one leaves before.
    drop(start("left", server.ssh(&[], "./left")));

    let server_pid = Pid::from_raw(i32::try_from(server.program.process.id()).unwrap());
    kill(server_pid, Signal::SIGHUP).unwrap();
    server.program.wait_for("the answer to SIGHUP", |program| {
        program.stderr.text().contains("Received SIGHUP")
    });
    let (status, _, errors) = run(server.ssh(&[], "true"));
    assert_eq!(status, Some(0), "{errors}");
    assert!(is_running(pid(files, "command")));

    let begin = Instant::now();
    kill(server_pid, Signal::SIGTERM).unwrap();
    server.program.wait_for("the end", |program| {
        program.stderr.text().contains("Server stopped")
    });
    // `docker stop` waits for 10 seconds. This is more for a busy machine.
    assert!(begin.elapsed() < Duration::from_secs(20));
    assert_eq!(server.program.process.wait().unwrap().code(), Some(0));
    for name in [
        "command",
        "command-child",
        "shell",
        "shell-child",
        "save",
        "deaf",
        "left",
    ] {
        assert!(!is_running(pid(files, name)), "{name}: {}", server.log());
    }
    assert!(files.path("saved").exists());
    for client in clients {
        let output = client.finish();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(255), "{errors}");
        assert!(errors.contains("The server is stopping"), "{errors}");
    }
}

/// `--pid-file` names the server that runs, and no other one.
#[test]
fn the_pid_file_belongs_to_the_server_that_runs() {
    let files = Files::new();
    files.write("pid", "1");
    files.configure(json!({}));
    let start = || {
        let port = unused_port::unused_port().to_string();
        let arguments = ["-v", "-c", "config", "-p", &port, "--pid-file", "pid"];
        Running::start(files.program(&arguments))
    };
    let mut server = start();
    let listens = |program: &Running| program.stderr.text().contains("SSH server listening");
    server.wait_for("the start", listens);
    let id = server.process.id().to_string();
    assert_eq!(std::fs::read_to_string(files.path("pid")).unwrap(), id);

    let second = start().finish();
    assert_eq!(second.status.code(), Some(1));
    let errors = String::from_utf8_lossy(&second.stderr);
    assert!(
        errors.contains(&format!("running with PID {id}")),
        "{errors}"
    );
    assert_eq!(std::fs::read_to_string(files.path("pid")).unwrap(), id);

    // After a crash, the file is there and nobody holds it.
    server.process.kill().unwrap();
    server.process.wait().unwrap();
    let mut server = start();
    server.wait_for("the start after a crash", listens);
    let own = Pid::from_raw(i32::try_from(server.process.id()).unwrap());
    kill(own, Signal::SIGINT).unwrap();
    assert_eq!(server.finish().status.code(), Some(0));
    assert!(!files.path("pid").exists());
}

/// As with OpenSSH, a user whose shell cannot be started has no login, and
/// everybody else can use the server.
#[test]
fn a_shell_that_does_not_exist_concerns_its_user_only() {
    if !has_openssh() {
        return;
    }
    let files = Files::new();
    let nowhere = files.text("nowhere");
    files.write("no-program", "");
    let mut users = vec![files.user()];
    for (name, shell) in [("missing", nowhere), ("other", files.text("no-program"))] {
        let mut user = second_user(&files, name);
        user["shell"] = json!(shell);
        users.push(user);
    }
    files.write("users", &json!({ "users": users }).to_string());
    let password = json!({ "users": null, "users_file": files.text("users") });
    let server = Server::start_with(files, json!({ "auth": { "password": password } }));
    for (name, problem) in [
        ("missing", "does not exist"),
        ("other", "not an executable"),
    ] {
        server.log_until(|log| {
            log.lines()
                .any(|line| line.contains(name) && line.contains(problem))
        });
        for program in ["ssh", "sftp"] {
            let mut client = server.files.client(program, server.address.port());
            // Wrong passwords would end in a ban.
            client.args(["-o", "PreferredAuthentications=publickey"]);
            client.arg(format!("{name}@127.0.0.1"));
            let (status, _, errors) = run(client);
            assert_eq!(status, Some(255), "{errors}");
            assert!(
                errors.contains("Permission denied"),
                "{errors}{}",
                server.log()
            );
        }
        server.log_with("Login not allowed");
    }
    let (status, _, errors) = run(server.ssh(&[], "true"));
    assert_eq!(status, Some(0), "{errors}");
}

/// The path is one word of a shell, as in the commands of other clients.
#[test]
fn the_path_of_a_transfer_may_have_quotes() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    let files = &server.files;
    files.write("home/a b", "content");
    files.write("home/a", "other");
    let target = files.text("copy");
    // The client compares the names with the text of the command without -T.
    let (status, _, errors) = run(server.copy("scp", &["-O", "-T", "{host}:'a b'", &target]));
    assert_eq!(status, Some(0), "{errors}");
    assert_eq!(std::fs::read(&target).unwrap(), b"content");
    let (status, _, errors) = run(server.copy("scp", &["-O", &target, "{host}:\"b c\""]));
    assert_eq!(status, Some(0), "{errors}");
    assert_eq!(std::fs::read(files.path("home/b c")).unwrap(), b"content");
    // The client knows no other reason than the one that it gets.
    for (path, reason) in [("nowhere", "No such file or directory"), ("/", "directory")] {
        let (status, _, errors) =
            run(server.copy("scp", &["-O", &format!("{{host}}:{path}"), &target]));
        assert_eq!(status, Some(1), "{errors}");
        assert!(errors.contains(reason), "{path}: {errors}");
    }
    // Only one of the two would arrive.
    let (status, _, errors) = run(server.copy("scp", &["-O", "-T", "{host}:a b", &target]));
    assert_eq!(status, Some(1), "{errors}");
    assert!(errors.contains("Only one path"), "{errors}");
    assert_eq!(std::fs::read(&target).unwrap(), b"content");
}

/// The tests take another port then, and do not talk to the other server.
#[test]
fn a_server_on_a_port_in_use_is_not_the_one_that_answers() {
    let first = Server::start(json!({}));
    let files = Files::new();
    files.configure(json!({}));
    let port = first.address.port();
    assert!(Server::start_on(port, &files, |_| {}).is_none());
}
