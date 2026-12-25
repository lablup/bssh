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

//! The audit log, with the program `bssh-server`, the OpenSSH clients, single
//! requests, and collectors.

#![cfg(unix)]

use std::io::BufRead as _;
use std::net::TcpStream;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use russh::client;
use russh_sftp::client::RawSftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use serde_json::{Value, json};

#[allow(dead_code)]
#[path = "common/bssh_server.rs"]
mod bssh_server;
// Not a file of its own in `tests`, because each of them is another large program.
#[path = "server_audit/collectors.rs"]
mod collectors;
#[path = "server_audit/logins.rs"]
mod logins;
#[path = "common/unused_port.rs"]
mod unused_port;
use bssh_server::{
    AnyKey, Client, Files, LIMIT, PASSWORD, Server, USER, connect, has_openssh, run,
};

/// A configuration with an audit log in the file `audit.log`, and `change`.
fn with_file(files: &Files, mut change: Value) -> Value {
    let exporter = json!({ "type": "file", "path": files.text("audit.log") });
    change["audit"] = json!({ "enabled": true, "exporters": [exporter] });
    change
}

fn start(change: Value) -> Server {
    let files = Files::new();
    let change = with_file(&files, change);
    Server::start_with(files, change)
}

/// All records of a file. Each line has to be one.
fn records(path: &Path) -> Vec<Value> {
    let content = std::fs::read_to_string(path).unwrap_or_default();
    // The last one may not be complete yet.
    let end = content.rfind('\n').map_or(0, |end| end + 1);
    let parse =
        |line: &str| serde_json::from_str(line).unwrap_or_else(|error| panic!("{error}: {line}"));
    content[..end].lines().map(parse).collect()
}

/// The records of a server, as soon as there is one that `is_last` accepts.
#[track_caller]
fn records_until(server: &Server, is_last: impl Fn(&Value) -> bool) -> Vec<Value> {
    let end = Instant::now() + LIMIT;
    loop {
        let records = records(&server.files.path("audit.log"));
        if records.iter().any(&is_last) {
            return records;
        }
        let log = server.log();
        assert!(Instant::now() < end, "it is missing: {records:#?}\n{log}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn is(record: &Value, kind: &str) -> bool {
    record["event_type"] == kind
}

/// Type, result and the name of the file of all records that have a path.
fn operations(records: &[Value]) -> Vec<String> {
    let name = |path: &Value| {
        let path = path.as_str()?;
        Some(path.rsplit('/').next().unwrap().to_string())
    };
    let describe = |record: &Value| {
        let text = |key: &str| record[key].as_str().unwrap();
        let mut line = format!(
            "{} {} {}",
            text("event_type"),
            text("result"),
            name(&record["path"])?
        );
        // The directory of the test can have links in its own path.
        let is_open = text("event_type").starts_with("file_open");
        if let Some(target) = name(&record["dest_path"]).filter(|_| !is_open) {
            line += &format!(" {target}");
        }
        if let Some(bytes) = record["bytes"].as_u64() {
            line += &format!(" {bytes}");
        }
        Some(line)
    };
    records.iter().filter_map(describe).collect()
}

fn terminate(server: Server) -> (Files, String) {
    let pid = Pid::from_raw(i32::try_from(server.program.process.id()).unwrap());
    let begin = Instant::now();
    kill(pid, Signal::SIGTERM).unwrap();
    let Server { files, program, .. } = server;
    let output = program.finish();
    // What `docker stop` allows
    let time = begin.elapsed();
    assert!(time < Duration::from_secs(10), "{time:?}");
    (files, String::from_utf8_lossy(&output.stderr).into_owned())
}

/// A connection without a login.
async fn unknown(server: &Server) -> Client {
    let config = Arc::new(client::Config::default());
    client::connect(config, server.address, AnyKey)
        .await
        .unwrap()
}

/// An SFTP session whose requests are sent one by one.
struct Sftp {
    session: RawSftpSession,
    client: Client,
}

impl Sftp {
    async fn start(server: &Server) -> Self {
        let client = connect(server, USER).await;
        let channel = client.channel_open_session().await.unwrap();
        channel.request_subsystem(true, "sftp").await.unwrap();
        let session = RawSftpSession::new(channel.into_stream());
        session.set_timeout(LIMIT.as_secs());
        session.init().await.unwrap();
        Self { session, client }
    }

    async fn file(&self, path: &str, flags: OpenFlags) -> Option<String> {
        let open = self.session.open(path, flags, FileAttributes::empty());
        let handle = open.await.ok()?.handle;
        Some(String::from_utf8(handle.as_ref().to_vec()).unwrap())
    }

    async fn end(self) {
        let reason = russh::Disconnect::ByApplication;
        self.client.disconnect(reason, "", "").await.unwrap();
    }
}

const NEW: OpenFlags = OpenFlags::WRITE
    .union(OpenFlags::CREATE)
    .union(OpenFlags::TRUNCATE);

#[tokio::test(flavor = "multi_thread")]
async fn logins_and_sessions() {
    const WRONG: &str = "wrong secret";
    const VALUE: &str = "value of a variable";
    let server = start(json!({}));

    let mut client = unknown(&server).await;
    let login = client.authenticate_password(USER, WRONG).await.unwrap();
    assert!(!login.success());
    let login = client.authenticate_password("nobody", WRONG).await.unwrap();
    assert!(!login.success());
    let login = client.authenticate_password(USER, PASSWORD).await.unwrap();
    assert!(login.success());
    let channel = client.channel_open_session().await.unwrap();
    let _ = channel.set_env(false, "SOME_NAME", VALUE).await;
    client
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await
        .unwrap();
    let records = records_until(&server, |record| is(record, "session_end"));
    let seen: Vec<_> = records
        .iter()
        .map(|record| ["event_type", "result", "user"].map(|key| record[key].as_str().unwrap()))
        .collect();
    assert_eq!(
        seen,
        [
            ["auth_failure", "failure", USER],
            ["auth_failure", "failure", "nobody"],
            ["auth_success", "success", USER],
            ["session_start", "success", USER],
            ["session_end", "success", USER],
        ]
    );
    for record in &records {
        assert_eq!(record["client_ip"], "127.0.0.1");
        assert_eq!(record["session_id"], records[0]["session_id"]);
        assert_eq!(record["protocol"], "ssh");
    }
    assert_eq!(records[0]["method"], "password");
    assert!(records[4]["duration_ms"].is_u64());

    // Another connection, with a key
    drop(connect(&server, USER).await);
    let session = &records[0]["session_id"];
    let records = records_until(&server, |record| {
        is(record, "session_end") && record["session_id"] != *session
    });
    let login = &records[5];
    assert_eq!(login["method"], "publickey");
    assert!(login["key"].as_str().unwrap().starts_with("SHA256:"));

    let path = server.files.path("audit.log");
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let content = std::fs::read_to_string(path).unwrap();
    for secret in [WRONG, PASSWORD, VALUE] {
        assert!(!content.contains(secret), "{content}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bans_and_refused_connections() {
    let server = start(json!({ "security": { "max_auth_attempts": 2, "ban_time": 300 } }));
    let mut client = unknown(&server).await;
    for _ in 0..3 {
        // The server ends the connection after the last one.
        let _ = client.authenticate_password(USER, "wrong").await;
    }
    let banned = |record: &Value| is(record, "ip_blocked") && record["result"] == "success";
    let records = records_until(&server, banned);
    assert_eq!(records.iter().filter(|it| banned(it)).count(), 1);
    for _ in 0..4 {
        let mut stream = TcpStream::connect(server.address).unwrap();
        std::io::copy(&mut stream, &mut std::io::sink()).unwrap();
    }
    // One event for the first, and one for the others.
    let (files, _) = terminate(server);
    let refused = |record: &&Value| is(record, "ip_blocked") && record["result"] == "denied";
    let records = self::records(&files.path("audit.log"));
    let refused: Vec<_> = records.iter().filter(refused).collect();
    let details: Vec<_> = refused.iter().map(|it| &it["details"]).collect();
    let first = "The address is banned";
    assert_eq!(details, [first, &format!("{first}, 3 more times")]);
    assert_eq!(refused[0]["client_ip"], "127.0.0.1");

    let server = start(json!({ "security": { "max_auth_attempts": 1, "ban_time": 1 } }));
    let mut client = unknown(&server).await;
    let _ = client.authenticate_password(USER, "wrong").await;
    let _ = client.authenticate_password(USER, "wrong").await;
    let records = records_until(&server, |record| is(record, "ip_unblocked"));
    let limited = |record: &&Value| is(record, "auth_rate_limited");
    assert!(records.iter().filter(limited).count() <= 1);
    assert_eq!(records.last().unwrap()["client_ip"], "127.0.0.1");
}

/// The end of the last command or shell.
#[track_caller]
fn ended(server: &Server, kind: &str, command: Option<&str>) -> Value {
    let is_it = |it: &Value| is(it, kind) && command.is_none_or(|command| it["command"] == command);
    let records = records_until(server, is_it);
    let mut found = records.iter().filter(|it| is_it(it));
    let record = found.next().unwrap().clone();
    assert!(found.next().is_none(), "{records:#?}");
    record
}

#[test]
fn commands_and_shells() {
    if !has_openssh() {
        return;
    }
    let server = start(json!({ "shell": { "command_timeout": 2 } }));
    server.files.script("home/status", "exit 3");
    server.files.script("home/killed", "kill -9 $$");
    server.files.script("home/slow", "exec sleep 100");
    for (command, result) in [
        ("true", "success"),
        ("./status", "failure"),
        ("./killed", "failure"),
        ("./slow", "error"),
    ] {
        let (_, _, errors) = run(server.ssh(&[], command));
        let start = ended(&server, "command_started", Some(command));
        assert_eq!(start["result"], "success");
        let end = ended(&server, "command_executed", Some(command));
        assert_eq!(end["result"], result, "{command}: {end} {errors}");
        assert_eq!(end["user"], USER);
        assert!(end["duration_ms"].is_u64());
        match command {
            "true" => assert_eq!(end["exit_status"], 0),
            "./status" => assert_eq!(end["exit_status"], 3),
            "./killed" => assert!(end["signal"] == 9 || end["exit_status"] == 137, "{end}"),
            _ => assert!(end["details"].as_str().unwrap().contains("command_timeout")),
        }
    }
    // At a terminal, and one that needs most of the limit.
    let long = format!("true {}", "a".repeat(8000));
    run(server.ssh(&["-tt"], &long));
    assert_eq!(
        ended(&server, "command_started", Some(&long))["result"],
        "success"
    );
    assert_eq!(
        ended(&server, "command_executed", Some(&long))["exit_status"],
        0
    );
    // The text of a command is one line, whatever it has.
    let forged = "true\n#{\"event_type\":\"auth_success\"}\u{202e}\\n";
    run(server.ssh(&[], forged));
    let shown = r#"true\n#{"event_type":"auth_success"}\u{202e}\\n"#;
    let record = ended(&server, "command_executed", Some(shown));
    assert_eq!(record["exit_status"], 0);

    assert_eq!(server.shell(&[], "exit 4\n").0, Some(4));
    assert_eq!(ended(&server, "shell_started", None)["user"], USER);
    assert_eq!(ended(&server, "shell_ended", None)["exit_status"], 4);
    let session = |record: &Value| record["session_id"].clone();
    let first = session(&ended(&server, "shell_ended", None));
    assert_eq!(server.shell(&["-tt"], "exit 5\n").0, Some(5));
    let records = records_until(&server, |it| is(it, "shell_ended") && session(it) != first);
    let last = records.iter().rfind(|it| is(it, "shell_ended")).unwrap();
    assert_eq!(last["exit_status"], 5);
    server.shell(&["-tt"], "kill -9 $$\n");
    let records = records_until(&server, |it| is(it, "shell_ended") && it["signal"] == 9);
    let last = records.iter().rfind(|it| is(it, "shell_ended")).unwrap();
    assert_eq!(last["result"], "failure");
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_that_are_not_served() {
    let server = start(json!({ "sftp": { "enabled": false }, "scp": { "enabled": false } }));
    let client = connect(&server, USER).await;
    let channel = client.channel_open_session().await.unwrap();
    channel.exec(true, &b"exit 3 # \xff\n"[..]).await.unwrap();
    let shown = r"exit 3 # \xff\n";
    let run = records_until(&server, |it| is(it, "command_executed"));
    let run = run.iter().rfind(|it| is(it, "command_executed")).unwrap();
    assert_eq!(
        (&run["command"], &run["exit_status"]),
        (&json!(shown), &json!(3))
    );
    for name in ["sftp", "netconf"] {
        let channel = client.channel_open_session().await.unwrap();
        channel.request_subsystem(true, name).await.unwrap();
    }
    let channel = client.channel_open_session().await.unwrap();
    channel.exec(true, "scp -t /tmp/file").await.unwrap();
    let records = records_until(&server, |it| it["command"] == "scp -t /tmp/file");
    let blocked: Vec<_> = records
        .iter()
        .filter(|it| is(it, "command_blocked") && it["result"] == "denied")
        .map(|it| [&it["command"], &it["protocol"]].map(|text| text.as_str().unwrap()))
        .collect();
    assert_eq!(
        blocked,
        [
            ["sftp", "sftp"],
            ["netconf", "ssh"],
            ["scp -t /tmp/file", "scp"],
        ]
    );
}

/// What the client asks for has an event also if nothing can be started for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_program_in_a_channel() {
    let server = start(json!({}));
    let client = connect(&server, USER).await;
    let channel = client.channel_open_session().await.unwrap();
    channel.exec(true, "sleep 100").await.unwrap();
    records_until(&server, |it| is(it, "command_started"));
    channel.exec(true, "second").await.unwrap();
    channel.request_shell(true).await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    let records = records_until(&server, |it| is(it, "command_blocked"));
    let seen: Vec<_> = records
        .iter()
        .skip(2)
        .map(|it| ["event_type", "result", "command"].map(|key| it[key].as_str().unwrap_or("-")))
        .collect();
    assert_eq!(
        seen,
        [
            ["command_started", "success", "sleep 100"],
            ["command_executed", "error", "second"],
            ["shell_ended", "error", "-"],
            ["command_blocked", "denied", "sftp"],
        ]
    );
    for record in &records[3..] {
        assert_eq!(record["details"], "The channel already has a program");
    }
}

/// A program that the server or the end of its channel has ended did not end by
/// itself.
#[tokio::test(flavor = "multi_thread")]
async fn programs_without_their_client() {
    let server = start(json!({}));
    let client = connect(&server, USER).await;
    let open = async |command: Option<&str>| {
        let channel = client.channel_open_session().await.unwrap();
        let pty = channel.request_pty(true, "xterm", 80, 24, 0, 0, &[]);
        pty.await.unwrap();
        match command {
            Some(command) => channel.exec(true, command).await.unwrap(),
            None => channel.request_shell(true).await.unwrap(),
        }
        channel
    };
    let started = |command: &'static str| {
        move |it: &Value| is(it, "command_started") && it["command"] == command
    };
    let left = open(Some("sleep 100")).await;
    records_until(&server, started("sleep 100"));
    left.close().await.unwrap();
    let end = ended(&server, "command_executed", Some("sleep 100"));
    assert_eq!(end["result"], "failure");
    assert_eq!(end["details"], "Its channel was closed before");
    let shell = open(None).await;
    records_until(&server, |it| is(it, "shell_started"));
    shell.close().await.unwrap();
    let end = ended(&server, "shell_ended", None);
    assert_eq!(end["details"], "Its channel was closed before");

    let _running = open(Some("sleep 101")).await;
    records_until(&server, started("sleep 101"));
    let (files, _) = terminate(server);
    let records = records(&files.path("audit.log"));
    let end = |it: &&Value| is(it, "command_executed") && it["command"] == "sleep 101";
    let end = records.iter().find(end).unwrap();
    assert_eq!(end["result"], "error", "{end}");
    assert!(end["signal"].is_null() && end["exit_status"].is_null());
}

/// Names of users, also long ones, are those of the client.
#[tokio::test(flavor = "multi_thread")]
async fn names_cannot_forge_records() {
    let server = start(json!({}));
    let mut client = unknown(&server).await;
    let name = "a\"}\n{\"event_type\":\"auth_success\",\"user\":\"root\"\r\u{1b}[2K";
    let _ = client.authenticate_password(name, "x").await;
    let mut client = unknown(&server).await;
    let _ = client.authenticate_password("n".repeat(5000), "x").await;
    let long = |it: &Value| it["user"].as_str().unwrap().starts_with("nnn");
    let records = records_until(&server, long);
    assert!(records.iter().all(|it| is(it, "auth_failure")));
    assert_eq!(
        records[0]["user"],
        r#"a"}\n{"event_type":"auth_success","user":"root"\r\x1b[2K"#
    );
    let user = records[1]["user"].as_str().unwrap();
    assert!(user.ends_with(r"n\[3976 more bytes]"), "{user}");
}

#[tokio::test(flavor = "multi_thread")]
async fn operations_of_sftp() {
    let server = start(json!({}));
    let files = &server.files;
    files.write("home/old", "1234567");
    let sftp = Sftp::start(&server).await;
    let session = &sftp.session;
    let path = |name: &str| files.text(&format!("home/{name}"));

    let new = sftp.file(&path("new"), NEW).await.unwrap();
    for (offset, data) in [(0, "abc"), (3, "de")] {
        session.write(&*new, offset, data.into()).await.unwrap();
    }
    let mode = FileAttributes {
        permissions: Some(0o600),
        ..FileAttributes::empty()
    };
    session.fsetstat(&*new, mode.clone()).await.unwrap();
    session.close(&*new).await.unwrap();
    let old = sftp.file(&path("old"), OpenFlags::READ).await.unwrap();
    session.read(&*old, 0, 100).await.unwrap();
    session.read(&*old, 7, 100).await.unwrap_err();
    session.close(&*old).await.unwrap();
    // Only a part, also if it is read again
    let old = sftp.file(&path("old"), OpenFlags::READ).await.unwrap();
    session.read(&*old, 0, 3).await.unwrap();
    session.close(&*old).await.unwrap();
    let old = sftp.file(&path("old"), OpenFlags::READ).await.unwrap();
    for _ in 0..3 {
        session.read(&*old, 0, 4).await.unwrap();
    }
    session.close(&*old).await.unwrap();
    assert!(sftp.file(&path("none"), OpenFlags::READ).await.is_none());
    assert!(sftp.file(&path("none/new"), NEW).await.is_none());

    let empty = FileAttributes::empty;
    session.mkdir(path("d"), empty()).await.unwrap();
    session.mkdir(path("d"), empty()).await.unwrap_err();
    session.opendir(path("d")).await.unwrap();
    session.opendir(path("none")).await.unwrap_err();
    session.rename(path("new"), path("d/moved")).await.unwrap();
    session.rename(path("new"), path("x")).await.unwrap_err();
    // Only the extension replaces a file.
    session
        .rename(path("old"), path("d/moved"))
        .await
        .unwrap_err();
    let link = path("replaced");
    session.symlink("x", &*link).await.unwrap();
    let (from, to) = (path("d/moved"), path("replaced"));
    let names: Vec<u8> = [&from, &to]
        .into_iter()
        .flat_map(|name| [&(name.len() as u32).to_be_bytes()[..], name.as_bytes()].concat())
        .collect();
    let replace = session.extended("posix-rename@openssh.com", names);
    replace.await.unwrap();
    session.rename(&*to, &*from).await.unwrap();
    session.symlink("old", path("link")).await.unwrap();
    session.symlink("old", path("link")).await.unwrap_err();
    session.setstat(path("old"), mode.clone()).await.unwrap();
    session.setstat(path("none"), mode).await.unwrap_err();
    session.rmdir(path("d")).await.unwrap_err();
    session.remove(path("d/moved")).await.unwrap();
    session.remove(path("none")).await.unwrap_err();
    session.rmdir(path("d")).await.unwrap();
    // This one is never closed.
    let open = sftp.file(&path("open"), NEW).await.unwrap();
    session.write(&*open, 0, "a".into()).await.unwrap();
    sftp.end().await;

    let is_last = |it: &Value| is(it, "file_close") && it["path"] == *path("open");
    let records = records_until(&server, is_last);
    let expected = [
        "file_open_write success new",
        "attributes_changed success new",
        "file_uploaded success new 5",
        "file_close success new",
        "file_open_read success old",
        "file_downloaded success old 7",
        "file_close success old",
        "file_open_read success old",
        "file_downloaded success old 3",
        "file_close success old",
        "file_open_read success old",
        "file_downloaded success old 12",
        "file_close success old",
        "file_open_read failure none",
        "file_open_write failure new",
        "directory_created success d",
        "directory_created failure d",
        "directory_listed success d",
        "directory_listed failure none",
        "file_renamed success new moved",
        "file_renamed failure new x",
        "file_renamed failure old moved",
        "link_created success replaced x",
        "file_renamed success moved replaced",
        "file_renamed success replaced moved",
        "link_created success link old",
        "link_created failure link old",
        "attributes_changed success old",
        "attributes_changed failure none",
        "directory_deleted failure d",
        "file_deleted success moved",
        "file_deleted failure none",
        "directory_deleted success d",
        "file_open_write success open",
        "file_uploaded failure open 1",
        "file_close success open",
    ];
    assert_eq!(operations(&records), expected);
    for bytes in [3, 12] {
        let part = records.iter().find(|it| it["bytes"] == bytes).unwrap();
        let details = part["details"].as_str().unwrap();
        assert!(details.contains("7 bytes"), "{details}");
    }
    let details = |from: &str| {
        let is_it = |it: &&Value| {
            is(it, "file_renamed") && it["result"] == "success" && it["path"] == *path(from)
        };
        &records.iter().find(is_it).unwrap()["details"]
    };
    assert_eq!(*details("d/moved"), "It replaced what had this name");
    assert!(details("new").is_null() && details("replaced").is_null());
    let of_files = records.iter().filter(|it| it["path"].is_string());
    for record in of_files {
        assert_eq!(record["protocol"], "sftp");
        assert_eq!(record["user"], USER);
    }
}

/// With the old protocol. Otherwise the client would use SFTP.
#[test]
fn operations_of_scp() {
    if !has_openssh() {
        return;
    }
    let server = start(json!({}));
    let files = &server.files;
    std::fs::create_dir(files.path("tree")).unwrap();
    std::fs::create_dir(files.path("home/copy")).unwrap();
    files.write("tree/a", "12345");
    files.write("tree/b", "1");
    files.write("home/file", "123");
    for (arguments, status) in [
        (["-r", "tree", "{host}:copy"], Some(0)),
        (["-r", "{host}:copy/tree", "back"], Some(0)),
        (["-q", "tree/a", "{host}:none/a"], Some(1)),
        (["-q", "{host}:none", "back"], Some(1)),
        (["-q", "{host}:file", "back"], Some(0)),
    ] {
        let arguments: Vec<_> = ["-O"].into_iter().chain(arguments).collect();
        let (found, _, errors) = run(server.copy("scp", &arguments));
        assert_eq!(found, status, "{arguments:?}: {errors}");
    }
    let ends = |it: &Value| is(it, "command_executed");
    let records = records_until(&server, |it| {
        is(it, "file_close") && it["path"] == *files.text("home/file")
    });
    let mut found = operations(&records);
    // The order in a directory is that of the file system.
    found[1..7].sort();
    found[8..14].sort();
    assert_eq!(
        found,
        [
            "directory_created success tree",
            "file_close success a",
            "file_close success b",
            "file_open_write success a",
            "file_open_write success b",
            "file_uploaded success a 5",
            "file_uploaded success b 1",
            "directory_listed success tree",
            "file_close success a",
            "file_close success b",
            "file_downloaded success a 5",
            "file_downloaded success b 1",
            "file_open_read success a",
            "file_open_read success b",
            "file_open_write failure a",
            "file_open_read failure none",
            "file_open_read success file",
            "file_downloaded success file 3",
            "file_close success file",
        ]
    );
    let records = records_until(&server, |it| ends(it) && it["exit_status"] == 1);
    let transfers = records.iter().filter(|it| ends(it));
    for record in transfers {
        assert_eq!(record["protocol"], "scp", "{record}");
    }
}

/// As with a full disk: the result is a failure with its first reason, and the
/// bytes are those that are in the file.
#[tokio::test(flavor = "multi_thread")]
async fn uploads_that_have_no_room() {
    const SIZE: u64 = 100_000;
    let files = Files::new();
    let change = with_file(&files, json!({}));
    let server = Server::start_prepared(files, change, |command| {
        // SAFETY: the pointer is valid.
        let set = |limit: &_| unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, limit) };
        limit(command, SIZE, set);
    });
    let path = |name: &str| server.files.text(&format!("home/{name}"));
    let sftp = Sftp::start(&server).await;
    let file = sftp.file(&path("sftp"), NEW).await.unwrap();
    let write = async |offset, length| {
        let data = vec![b'x'; length];
        sftp.session.write(&*file, offset, data).await
    };
    write(0, 60_000).await.unwrap();
    write(60_000, 60_000).await.unwrap_err();
    sftp.session.close(&*file).await.unwrap();

    // The client leaves without an answer, or takes it.
    for name in ["left", "all"] {
        let channel = sftp.client.channel_open_session().await.unwrap();
        channel.exec(true, format!("scp -t {name}")).await.unwrap();
        let header = format!("C0644 300000 {name}\n");
        channel.data(header.as_bytes()).await.unwrap();
        let sent = if name == "all" { 300_000 } else { 200_000 };
        channel.data(&vec![b'x'; sent][..]).await.unwrap();
        if name == "all" {
            channel.data(&[0][..]).await.unwrap();
        }
        channel.eof().await.unwrap();
        records_until(&server, |it| {
            is(it, "file_close") && it["path"] == *path(name)
        });
    }

    let records = records_until(&server, |_| true);
    let reason = std::io::Error::from_raw_os_error(libc::EFBIG).to_string();
    let reason = reason.split(" (").next().unwrap();
    for name in ["sftp", "left", "all"] {
        let is_it = |it: &&Value| is(it, "file_uploaded") && it["path"] == *path(name);
        let end = records.iter().find(is_it).unwrap();
        assert_eq!(end["result"], "failure", "{name}: {end}");
        let details = end["details"].as_str().unwrap();
        assert!(details.contains(reason), "{name}: {details}");
        assert_eq!(std::fs::metadata(path(name)).unwrap().len(), SIZE);
        assert_eq!(end["bytes"], SIZE, "{name}");
    }
}

/// With `-p`, a directory gets its mode and times after its content.
#[test]
fn a_tree_with_its_times() {
    if !has_openssh() {
        return;
    }
    let server = start(json!({}));
    std::fs::create_dir(server.files.path("tree")).unwrap();
    server.files.write("tree/a", "12345");
    let (status, _, errors) = run(server.copy("scp", &["-O", "-rp", "tree", "{host}:new"]));
    assert_eq!(status, Some(0), "{errors}");
    let records = records_until(&server, |it| is(it, "command_executed"));
    let expected = [
        "directory_created success new",
        "file_open_write success a",
        "file_uploaded success a 5",
        "file_close success a",
        "attributes_changed success new",
    ];
    assert_eq!(operations(&records), expected);
}

/// Links are followed, and what cannot be sent has an event too.
#[test]
fn a_tree_with_links_and_other_things() {
    if !has_openssh() {
        return;
    }
    let server = start(json!({}));
    let files = &server.files;
    files.write("outside", "12");
    let make = |command: &str, arguments: &[&str]| {
        let done = Command::new(command)
            .args(arguments)
            .current_dir(files.path("home"))
            .status();
        assert!(done.unwrap().success());
    };
    make("mkdir", &["tree"]);
    make("ln", &["-s", &files.text("outside"), "tree/link"]);
    make("ln", &["-s", "missing", "tree/dangling"]);
    make("ln", &["-s", ".", "tree/loop"]);
    make("mkfifo", &["tree/pipe"]);
    let (status, _, errors) = run(server.copy("scp", &["-O", "-r", "{host}:tree", "back"]));
    assert_eq!(status, Some(1), "{errors}");
    let records = records_until(&server, |it| is(it, "command_executed"));
    let mut found = operations(&records);
    found.sort();
    let expected = [
        "directory_listed success tree",
        "file_close success link",
        "file_downloaded success link 2",
        "file_open_read failure dangling",
        "file_open_read failure loop",
        "file_open_read failure pipe",
        "file_open_read success link",
    ];
    assert_eq!(found, expected, "{records:#?}");
}

/// The filter refuses, or allows and the operation has a result of its own.
#[tokio::test(flavor = "multi_thread")]
async fn decisions_of_the_filter() {
    let files = Files::new();
    files.write("home/a.key", "x");
    files.write("home/b.txt", "x");
    let rules = json!([
        { "name": "keys", "pattern": "*.key", "action": "deny" },
        { "name": "texts", "pattern": "*.txt", "action": "log" },
        { "name": "size", "min_size": 10, "action": "deny" },
    ]);
    let change = json!({ "filter": { "enabled": true, "rules": rules } });
    let change = with_file(&files, change);
    let server = Server::start_with(files, change);
    let sftp = Sftp::start(&server).await;
    let path = |name: &str| server.files.text(&format!("home/{name}"));
    assert!(sftp.file(&path("a.key"), OpenFlags::READ).await.is_none());
    sftp.session.remove(path("b.txt")).await.unwrap();
    // It is allowed, and fails.
    sftp.session.remove(path("b.txt")).await.unwrap_err();
    let new = sftp.file(&path("new"), NEW).await.unwrap();
    sftp.session.write(&*new, 0, "12345".into()).await.unwrap();
    let more = sftp.session.write(&*new, 5, "67890".into()).await;
    more.unwrap_err();
    sftp.session.close(&*new).await.unwrap();
    let records = records_until(&server, |it| is(it, "file_close"));
    assert_eq!(
        operations(&records),
        [
            "transfer_denied denied a.key",
            "transfer_allowed allowed b.txt",
            "file_deleted success b.txt",
            "transfer_allowed allowed b.txt",
            "file_deleted failure b.txt",
            "file_open_write success new",
            "transfer_denied denied new",
            "file_uploaded denied new 5",
            "file_close success new",
        ]
    );
    let denied = records.iter().find(|it| is(it, "transfer_denied"));
    let denied = denied.unwrap();
    assert_eq!(
        [&denied["rule"], &denied["operation"]],
        ["keys", "download"]
    );
}

/// The name of a link does not tell which file a client has read or changed.
#[tokio::test(flavor = "multi_thread")]
async fn files_behind_links() {
    let server = start(json!({}));
    server.files.write("secret", "1");
    let secret = server.files.path("secret").canonicalize().unwrap();
    let link = server.files.text("home/harmless");
    symlink(&secret, &link).unwrap();
    let sftp = Sftp::start(&server).await;
    for (path, flags) in [
        (&*link, OpenFlags::READ),
        (&link, OpenFlags::WRITE),
        // Without a link, there is nothing more to tell.
        (secret.to_str().unwrap(), OpenFlags::READ),
    ] {
        let file = sftp.file(path, flags).await.unwrap();
        sftp.session.close(&*file).await.unwrap();
    }
    sftp.end().await;
    let mut expected = vec![
        (link.clone(), Some(secret.clone())),
        (link.clone(), Some(secret.clone())),
        (secret.display().to_string(), None),
    ];
    if has_openssh() {
        let from = format!("{{host}}:{link}");
        let to = server.files.text("copy");
        for arguments in [["-O", &from, &to], ["-O", &to, &from]] {
            let copy = server.copy("scp", &arguments);
            let (status, _, error) = tokio::task::spawn_blocking(|| run(copy)).await.unwrap();
            assert_eq!(status, Some(0), "{error}");
            expected.push((link.clone(), Some(secret.clone())));
        }
    }
    let opened = |it: &Value| {
        let kind = it["event_type"].as_str().unwrap();
        let real = it["dest_path"].as_str().map(Into::into);
        let path = it["path"].as_str().unwrap_or_default().to_string();
        kind.starts_with("file_open").then_some((path, real))
    };
    let end = Instant::now() + LIMIT;
    let mut files = Vec::new();
    while files.len() < expected.len() && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let records = records(&server.files.path("audit.log"));
        files = records.iter().filter_map(opened).collect();
    }
    assert_eq!(files, expected);
}

#[tokio::test(flavor = "multi_thread")]
async fn attempts_to_leave_the_root() {
    let files = Files::new();
    std::fs::create_dir(files.path("root")).unwrap();
    symlink(files.path("home"), files.path("root/out")).unwrap();
    let change = json!({ "sftp": { "root": files.text("root") } });
    let change = with_file(&files, change);
    let server = Server::start_with(files, change);
    let sftp = Sftp::start(&server).await;
    assert!(sftp.file("/out/file", NEW).await.is_none());
    sftp.session.realpath("/out").await.unwrap_err();
    let link = sftp.session.symlink("../../x", "/link").await;
    link.unwrap_err();
    let is_link =
        |it: &Value| is(it, "suspicious_activity") && it["path"] == *server.files.text("root/link");
    let records = records_until(&server, is_link);
    let expected = [
        "suspicious_activity denied file",
        "file_open_write failure file",
        "suspicious_activity denied out",
        "suspicious_activity denied link",
    ];
    assert_eq!(operations(&records), expected);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_moved_file_and_two_servers() {
    let files = Files::new();
    let change = with_file(&files, json!({}));
    let first = Server::start_with(files, change.clone());
    // Another server with other files, and the same log
    let other = Files::new();
    let second = Server::start_with(other, change);
    let path = first.files.path("audit.log");
    let moved = first.files.path("audit.log.1");
    let work = async |server: &Server| {
        for _ in 0..10 {
            connect(server, USER).await;
        }
    };
    tokio::join!(work(&first), work(&second));
    std::fs::rename(&path, &moved).unwrap();
    tokio::join!(work(&first), work(&second));
    let (_, log) = terminate(second);
    assert!(!log.contains("audit events"), "{log}");
    let (files, _) = terminate(first);
    let (old, new) = (records(&moved), records(&path));
    let count = |kind: &str| old.iter().chain(&new).filter(|it| is(it, kind)).count();
    assert_eq!((count("session_start"), count("session_end")), (40, 40));
    assert!(!old.is_empty() && !new.is_empty());
    let mode = files.path("audit.log").metadata().unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o600);
}

/// Start `command` with a limit of the system, which `set` sets.
fn limit(command: &mut Command, value: libc::rlim_t, set: fn(&libc::rlimit) -> libc::c_int) {
    let limit = move || {
        let limit = libc::rlimit {
            rlim_cur: value,
            rlim_max: value,
        };
        // SAFETY: this is only a system call.
        unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
        match set(&limit) {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        }
    };
    // SAFETY: both are only system calls.
    unsafe { command.pre_exec(limit) };
}

/// Neither those that the server sees nor those that it cannot even accept.
#[test]
fn connections_that_the_system_has_no_room_for() {
    let files = Files::new();
    let change = with_file(&files, json!({}));
    let server = Server::start_prepared(files, change, |command| {
        // SAFETY: the pointer is valid.
        let set = |limit: &_| unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, limit) };
        limit(command, 64, set);
    });
    let mut open = Vec::new();
    let is_refused = |stream: &TcpStream| {
        let mut line = String::new();
        std::io::BufReader::new(stream)
            .read_line(&mut line)
            .unwrap();
        line == "The server has no resources left\r\n"
    };
    loop {
        let stream = TcpStream::connect(server.address).unwrap();
        if is_refused(&stream) {
            break;
        }
        open.push(stream);
        assert!(open.len() < 100);
    }
    let records = records_until(&server, |it| is(it, "ip_blocked"));
    let record = records.iter().find(|it| is(it, "ip_blocked")).unwrap();
    assert_eq!(record["details"], "The server has no resources left");
    assert_eq!(record["result"], "denied");
    assert_eq!(record["client_ip"], "127.0.0.1");
}

/// As with a full disk: the first part of a batch fits, the rest does not.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_cannot_be_written() {
    const SIZE: u64 = 5000;
    let files = Files::new();
    let change = with_file(&files, json!({}));
    let server = Server::start_prepared(files, change, |command| {
        // SAFETY: the pointer is valid.
        let set = |limit: &_| unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, limit) };
        limit(command, SIZE, set);
    });
    let path = server.files.path("audit.log");
    let mut count = 0;
    while !server
        .log()
        .contains("Cannot write audit events to the file")
    {
        connect(&server, USER).await;
        count += 1;
        assert!(count < 1000, "{}", server.log());
    }
    // Sessions go on, and nothing is written in part.
    for _ in 0..5 {
        connect(&server, USER).await;
        count += 1;
    }
    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.ends_with('\n'), "{content}");
    assert!(content.len() as u64 <= SIZE);
    // There is room again, also if it is not enough for all at once.
    let mut all = records(&path);
    let sessions = |all: &[Value]| all.iter().filter(|it| is(it, "session_end")).count();
    let end = Instant::now() + LIMIT;
    while sessions(&all) < count {
        let moved = server.files.path("audit.log.1");
        std::fs::rename(&path, &moved).unwrap();
        let wait = async {
            while !path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(LIMIT, wait).await.unwrap();
        // The server writes to the new one now.
        tokio::time::sleep(Duration::from_millis(200)).await;
        all.extend(records(&path));
        assert!(Instant::now() < end, "{}", server.log());
    }
    server.log_with("Audit events are written to the file");
    let ids: std::collections::HashSet<_> = all.iter().map(|it| it["id"].to_string()).collect();
    assert_eq!(ids.len(), all.len(), "each event is there once");
    // Login, start and end
    assert_eq!(all.len(), 3 * count);
    let log = server.log();
    assert_eq!(
        log.matches("Cannot write audit events").count(),
        log.matches("are written to the file").count(),
        "{log}"
    );
}

/// A session that runs has its end in the log.
#[tokio::test(flavor = "multi_thread")]
async fn the_end_of_the_server_writes_all_events() {
    let server = start(json!({}));
    let client = connect(&server, USER).await;
    let channel = client.channel_open_session().await.unwrap();
    channel.exec(true, "sleep 100").await.unwrap();
    records_until(&server, |it| is(it, "command_started"));
    let sftp = Sftp::start(&server).await;
    for number in 0..500 {
        let path = server.files.text(&format!("home/none-{number}"));
        sftp.session.rmdir(path).await.unwrap_err();
    }
    let (files, log) = terminate(server);
    assert!(!log.contains("are lost"), "{log}");
    let records = records(&files.path("audit.log"));
    let count = |kind: &str| records.iter().filter(|it| is(it, kind)).count();
    assert_eq!(count("directory_deleted"), 500);
    assert_eq!((count("session_start"), count("session_end")), (2, 2));
    let find = |kind: &str| records.iter().find(|it| is(it, kind)).unwrap();
    assert_eq!(find("session_end")["details"], "The server is stopping");
    assert_eq!(find("command_executed")["result"], "error");
}

/// The connection, the audit log and the program wait for an operation on a file
/// that does not return, and all of them have one limit.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn the_end_of_the_server_does_not_wait_for_a_file() {
    use std::os::fd::AsRawFd as _;

    let server = start(json!({}));
    server.files.write("home/leased", "x");
    let mut options = std::fs::File::options();
    let file = options.write(true).open(server.files.path("home/leased"));
    let file = file.unwrap();
    // SAFETY: these are only system calls, and the descriptor is open.
    unsafe {
        // Somebody wants the file. This process does not give it back.
        libc::signal(libc::SIGIO, libc::SIG_IGN);
        let result = libc::fcntl(file.as_raw_fd(), libc::F_SETLEASE, libc::F_WRLCK);
        assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    }
    let sftp = Sftp::start(&server).await;
    let path = server.files.text("home/leased");
    let open = tokio::spawn(async move {
        let _ = sftp.file(&path, OpenFlags::READ).await;
    });
    // The lease is asked back.
    let is_asked = async {
        // SAFETY: as above
        while unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLEASE) } == libc::F_WRLCK {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(LIMIT, is_asked).await.unwrap();
    assert!(!open.is_finished());
    let (files, _) = tokio::task::spawn_blocking(|| terminate(server))
        .await
        .unwrap();
    let records = records(&files.path("audit.log"));
    assert!(records.iter().any(|it| is(it, "session_end")));
}

/// What the start of a server says about a log that it cannot write.
#[test]
fn a_log_that_cannot_be_opened_is_an_error() {
    let files = Files::new();
    files.write("target", "content");
    symlink(files.path("target"), files.path("link")).unwrap();
    std::fs::create_dir(files.path("closed")).unwrap();
    files.set_mode("closed", 0o500);
    // SAFETY: this cannot fail.
    let is_root = unsafe { libc::geteuid() } == 0;
    for (path, problem) in [
        (files.text("link"), "is a symbolic link"),
        (files.text("home"), "is not a regular file"),
        (files.text("target/log"), "cannot be opened"),
        (files.text("closed/log"), "cannot be opened"),
        (String::new(), "is empty"),
    ] {
        if is_root && path.contains("closed") {
            continue;
        }
        let exporter = json!({ "type": "file", "path": path });
        files.configure(json!({ "audit": { "enabled": true, "exporters": [exporter] } }));
        let port = unused_port::unused_port().to_string();
        for arguments in [
            &["check-config", "-c", "config"][..],
            &["-c", "config", "-p", &port],
        ] {
            let (status, output, errors) = run(files.program(arguments));
            assert_eq!(status, Some(1), "{path}: {output}{errors}");
            let text = format!("{output}{errors}");
            assert!(
                text.contains("audit.exporters[0]") && text.contains(problem),
                "{text}"
            );
        }
    }
    assert_eq!(
        std::fs::read_to_string(files.path("target")).unwrap(),
        "content"
    );
    // A check creates nothing.
    files.configure(with_file(&files, json!({})));
    let (status, output, errors) = run(files.program(&["check-config", "-c", "config"]));
    assert_eq!(status, Some(0), "{output}{errors}");
    assert!(!files.path("audit.log").exists());
}

/// Others can read a file that was there with such a mode.
#[test]
fn a_file_that_others_can_read_has_a_warning() {
    let files = Files::new();
    files.write("audit.log", "");
    files.set_mode("audit.log", 0o644);
    let change = with_file(&files, json!({}));
    let server = Server::start_with(files, change);
    server.log_with("audit.exporters[0]: other users have access");
}
