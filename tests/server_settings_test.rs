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

//! The settings of bssh-server, with the program and the OpenSSH clients.

#![cfg(unix)]

use std::io::Read as _;
use std::net::TcpStream;
use std::os::unix::ffi::OsStrExt as _;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bssh::server::{BsshServer, ServerConfig};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use russh::{ChannelMsg, client};
use serde_json::{Value, json};

#[allow(dead_code)]
#[path = "common/bssh_server.rs"]
mod bssh_server;
#[path = "common/own_server.rs"]
mod own_server;
#[path = "common/unused_port.rs"]
mod unused_port;
use bssh_server::{AnyKey, Files, LIMIT, Running, Server, USER, connect, has_openssh, run};

/// The process whose ID a script wrote to a file.
fn pid(files: &Files, name: &str) -> Pid {
    let pid = std::fs::read_to_string(files.path(name)).unwrap();
    Pid::from_raw(pid.trim().parse().unwrap())
}

fn wait_until(what: &str, is_done: impl Fn() -> bool) {
    let end = Instant::now() + LIMIT;
    while !is_done() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_end(server: &Server, name: &str) {
    let pid = pid(&server.files, name);
    wait_until(&format!("{name} still runs: {}", server.log()), || {
        kill(pid, None).is_err()
    });
}

/// Only a connection without a login ends after `server.timeout`.
#[test]
fn a_login_has_the_time_of_the_configuration() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({ "server": { "timeout": 8 } }));
    let script = "echo in\nsleep 12\necho out";
    server.files.script("home/wait", script);
    let session = Running::start(server.ssh(&[], "./wait"));

    let start = Instant::now();
    let mut stream = TcpStream::connect(server.address).unwrap();
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    // The greeting, and then the end.
    stream.read_to_end(&mut Vec::new()).unwrap();
    assert!(start.elapsed() > Duration::from_secs(7));

    let output = session.finish();
    assert_eq!(output.stdout, b"in\nout\n", "{output:?}");
    assert_eq!(output.status.code(), Some(0));
}

/// Also one that takes no output, so that the server cannot ask it either.
#[test]
fn a_client_that_does_not_answer_is_disconnected() {
    if !has_openssh() {
        return;
    }
    for program in ["sleep 200", "yes in"] {
        let server = Server::start(json!({ "server": { "keepalive_interval": 2 } }));
        let script = format!("echo $$ >../pid\necho in\nexec {program}");
        server.files.script("home/run", &script);
        let mut client = Running::start(server.ssh(&[], "./run"));
        client.wait_for("the program", |client| client.stdout.text().contains("in"));
        let client_pid = Pid::from_raw(i32::try_from(client.process.id()).unwrap());
        kill(client_pid, Signal::SIGSTOP).unwrap();
        wait_until(&format!("{program}: no end"), || {
            server.log().contains("The client does not answer")
        });
        // A command goes on without its client, until it prints.
        if program == "sleep 200" {
            let _ = kill(pid(&server.files, "pid"), Signal::SIGKILL);
        }
        wait_for_end(&server, "pid");
    }
}

/// The time that a user takes to log in is no reason to ask whether the client
/// is still there. `ssh` ends when it gets such a question before the login.
#[test]
fn a_client_is_asked_only_after_the_login() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({ "server": { "keepalive_interval": 1 } }));
    let files = &server.files;
    let answer = format!("sleep 4\necho {}", bssh_server::PASSWORD);
    files.script("askpass", &answer);
    let mut ssh = server.ssh(&["-o", "PreferredAuthentications=password"], "echo in");
    ssh.env("SSH_ASKPASS", files.path("askpass"));
    let (status, output, errors) = run(ssh);
    assert_eq!((status, &*output), (Some(0), "in\n"), "{errors}");
}

/// Packets that keep the connection open, of the server and of the client, are
/// no activity. Output is.
#[test]
fn an_idle_session_ends() {
    if !has_openssh() {
        return;
    }
    let change = json!({
        "server": { "keepalive_interval": 2 },
        "security": { "idle_timeout": 8 },
    });
    let server = Server::start(change);
    let files = &server.files;
    files.script("home/idle", "echo $$ >../pid\necho in\nexec sleep 200");
    files.script(
        "home/busy",
        "for i in 1 2 3 4 5 6 7 8 9 10 11 12; do echo $i; sleep 1; done",
    );
    let busy = Running::start(server.ssh(&[], "./busy"));
    let start = Instant::now();
    let options = ["-tt", "-o", "ServerAliveInterval=1"];
    let (status, output, errors) = run(server.ssh(&options, "./idle"));
    let _ = kill(pid(files, "pid"), Signal::SIGKILL);
    assert_eq!((status, &*output), (Some(255), "in\r\n"), "{errors}");
    assert!(errors.contains("Idle time limit reached"), "{errors}");
    assert!(start.elapsed() > Duration::from_secs(8));

    let busy = busy.finish();
    assert_eq!(busy.status.code(), Some(0), "{busy:?}");
}

/// The limit ends commands, shells and transfers with their programs, also if
/// they are active or ignore the first signal.
#[test]
fn a_session_ends_after_its_time() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({ "security": { "session_timeout": 6 } }));
    let files = &server.files;
    files.script("home/quiet", "echo $$ >../quiet\nsleep 200\necho out");
    files.script(
        "home/deaf",
        "trap '' HUP\necho $$ >../deaf-$1\nsleep 200 &\necho $! >../child-$1\nwait\nsleep 200",
    );
    files.script("home/loud", "echo $$ >../loud-$1\nexec yes in");
    let large = std::fs::File::create(files.path("large")).unwrap();
    large.set_len(1 << 30).unwrap();
    let copy = |protocol| {
        let arguments = [protocol, "-l", "8000", &files.text("large"), "{host}:copy"];
        server.copy("scp", &arguments)
    };
    // A shell on a terminal, and one with pipes.
    let shell = |option, program, name| {
        let input = format!("echo $$ >../shell-{name}\n./{program} {name}\n");
        files.write(name, &input);
        let mut ssh = server.ssh(&[option], "");
        let input = std::fs::File::open(files.path(name)).unwrap();
        ssh.stdin(input).stdout(Stdio::null());
        ssh
    };

    let start = Instant::now();
    let clients = [
        ("quiet", server.ssh(&[], "./quiet")),
        ("deaf", server.ssh(&[], "./deaf command")),
        ("terminal", shell("-tt", "loud", "terminal")),
        ("pipes", shell("-T", "loud", "pipes")),
        ("deaf terminal", shell("-tt", "deaf", "tty")),
        ("scp", copy("-p")),
        ("scp -O", copy("-O")),
    ]
    .map(|(name, command)| (name, Running::start(command)));
    for (name, client) in clients {
        let output = client.finish();
        let errors = String::from_utf8_lossy(&output.stderr);
        let is_copy = name.starts_with("scp");
        let status = output.status.code();
        assert!(
            status == Some(255) || is_copy && status == Some(1),
            "{name}: {status:?} {errors}"
        );
        let text = "Session time limit reached";
        assert!(errors.contains(text), "{name}: {errors}");
    }
    assert!(start.elapsed() > Duration::from_secs(6));
    for name in [
        "quiet",
        "deaf-command",
        "child-command",
        "shell-tty",
        "deaf-tty",
        "child-tty",
        "shell-terminal",
        "loud-terminal",
        "shell-pipes",
        "loud-pipes",
    ] {
        wait_for_end(&server, name);
    }
}

/// A shell that tells that it was used.
fn write_shell(files: &Files, name: &str) -> String {
    let script = format!("export VIA={name}\nexec /bin/sh \"$@\"");
    files.script(name, &script);
    files.text(name)
}

/// Commands, and shells with and without a terminal, get the same shell and
/// environment, for each login method.
#[test]
fn programs_get_the_shell_and_environment_of_their_user() {
    if !has_openssh() {
        return;
    }
    for methods in [json!(["publickey"]), json!(["publickey", "password"])] {
        for has_own_shell in [true, false] {
            let files = Files::new();
            let own = write_shell(&files, "own-shell");
            let default = write_shell(&files, "default-shell");
            let mut user = files.user();
            user["env"] = json!({ "GREETING": "of the user", "HOME": "/nowhere" });
            user["shell"] = if has_own_shell {
                json!(own)
            } else {
                Value::Null
            };
            let change = json!({
                "auth": { "methods": methods, "password": { "users": [user] } },
                "shell": {
                    "default": default,
                    "env": { "GREETING": "of all", "PLACE": "here", "USER": "nobody" },
                },
            });
            let server = Server::start_with(files, change);
            let name = if has_own_shell {
                "own-shell"
            } else {
                "default-shell"
            };
            let expected = [
                format!("VIA={name}"),
                "GREETING=of the user".into(),
                "PLACE=here".into(),
                format!("USER={USER}"),
                format!("LOGNAME={USER}"),
                format!("HOME={}", server.files.text("home")),
                format!("SHELL={}", server.files.text(name)),
            ];
            for (what, (status, output, errors)) in [
                ("command", run(server.ssh(&[], "env"))),
                ("pipes", server.shell(&["-T"], "env\n")),
                ("terminal", server.shell(&["-tt"], "env\nexit\n")),
            ] {
                assert_eq!(status, Some(0), "{what}: {output}{errors}");
                let lines: Vec<_> = output.lines().map(str::trim_end).collect();
                for line in &expected {
                    // A terminal may show the prompt before the first line.
                    let is_shown = lines.iter().any(|shown| shown.ends_with(line));
                    assert!(is_shown, "{what}: no {line} in {output}");
                }
            }
        }
    }
}

const SCP_IS_OFF: &str = "scp is disabled on this server";

/// Without SFTP, everything else works, also on the same connection.
#[test]
fn sftp_can_be_disabled() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({ "sftp": { "enabled": false } }));
    server.files.write("home/file", "content");
    let socket = server.files.text("s");
    let shared = ["-S", &*socket];
    // It runs no command, and ends with this test.
    let _master = Running::start(server.ssh(&["-S", &socket, "-M", "-N"], ""));
    wait_until("no connection to share", || server.files.path("s").exists());

    let (status, _, errors) = run(server.ssh(&["-S", &socket, "-s"], "sftp"));
    assert_ne!(status, Some(0), "{errors}");
    let (status, output, errors) = run(server.ssh(&shared, "cat file"));
    assert_eq!((status, &*output), (Some(0), "content"), "{errors}");

    let target = server.files.text("copy");
    for (program, arguments) in [
        ("sftp", &["{host}:file", &*target][..]),
        ("scp", &["{host}:file", &target]),
    ] {
        let (status, _, errors) = run(server.copy(program, arguments));
        assert_ne!(status, Some(0), "{program}: {errors}");
        assert!(errors.contains("subsystem request failed"), "{errors}");
    }
    let (status, _, errors) = run(server.copy("scp", &["-O", "{host}:file", &target]));
    assert_eq!(status, Some(0), "{errors}");
}

/// The `scp` of the server's system is not started instead.
#[test]
fn scp_can_be_disabled() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({ "scp": { "enabled": false } }));
    let files = &server.files;
    files.write("home/file", "content");
    let [source, target] = ["config", "copy"].map(|name| files.text(name));
    for arguments in [
        ["-O", "{host}:file", &*target],
        ["-O", &source, "{host}:upload"],
    ] {
        let (status, _, errors) = run(server.copy("scp", &arguments));
        assert_eq!(status, Some(1), "{errors}");
        assert!(errors.contains(SCP_IS_OFF), "{errors}");
    }
    for command in ["scp", "scp\t-f file"] {
        let (status, output, errors) = run(server.ssh(&[], command));
        assert_eq!((status, &*output), (Some(1), ""), "{errors}");
        assert!(errors.contains(SCP_IS_OFF), "{errors}");
    }
    assert!(!files.path("copy").exists() && !files.path("home/upload").exists());
    let (status, _, errors) = run(server.copy("sftp", &["{host}:file", &target]));
    assert_eq!(status, Some(0), "{errors}");
    assert_eq!(std::fs::read(files.path("copy")).unwrap(), b"content");
}

/// Only what a client sends for a transfer is understood as `scp`.
#[test]
fn other_scp_commands_are_refused() {
    if !has_openssh() {
        return;
    }
    let server = Server::start(json!({}));
    server.files.write("home/file", "content");
    let (status, output, errors) = run(server.ssh(&[], "scp file copy"));
    assert_eq!((status, &*output), (Some(1), ""), "{errors}");
    assert!(errors.contains("Missing -t or -f flag"), "{errors}");
    assert!(!server.files.path("home/copy").exists());
}

/// The start, and `check-config` with the same options.
fn start_and_check(files: &Files, arguments: &[&str]) -> [(Option<i32>, String, String); 2] {
    ["run", "check-config"].map(|command| {
        let port = unused_port::unused_port().to_string();
        let common = [command, "-p", &port];
        run(files.program(&[&common, arguments].concat()))
    })
}

/// As with `RequiredRSASize` of `sshd`, for the keys of users and of the server.
#[test]
fn small_rsa_keys_are_refused() {
    if !has_openssh() {
        return;
    }
    let with_small_key = || {
        let files = Files::new();
        std::fs::rename(files.path("id"), files.path("other")).unwrap();
        let mut keygen = Command::new("/usr/bin/ssh-keygen");
        files.isolate(&mut keygen);
        keygen.args(["-q", "-t", "rsa", "-b", "1024", "-N", "", "-f", "id"]);
        let (status, _, errors) = run(keygen);
        assert_eq!(status, Some(0), "{errors}");
        let keys = ["keys/tester/authorized_keys", "id.pub"];
        let keys = keys.map(|name| std::fs::read_to_string(files.path(name)).unwrap());
        files.write("keys/tester/authorized_keys", &keys.join("\n"));
        files
    };
    let server = Server::start_with(with_small_key(), json!({}));
    let (status, _, errors) = run(server.ssh(&[], "true"));
    assert_eq!(status, Some(0), "{errors}");

    let limit = json!({ "security": { "required_rsa_size": 2048 } });
    let server = Server::start_with(with_small_key(), limit);
    // Without passwords, whose failures would end with a ban.
    let only_keys = ["-o", "PreferredAuthentications=publickey"];
    let (status, _, errors) = run(server.ssh(&only_keys, "true"));
    assert_eq!(status, Some(255), "{errors}");
    assert!(errors.contains("Permission denied"), "{errors}");
    let log = server.log();
    let reason = "an RSA key with 1024 bits, and at least 2048 are needed \
                  (security.required_rsa_size)";
    assert!(log.contains(reason), "{log}");
    // The next key of the client counts.
    let other = server.files.text("other");
    let (status, _, errors) = run(server.ssh(&["-i", &other], "true"));
    assert_eq!(status, Some(0), "{errors}");

    let files = with_small_key();
    let host_keys = ["host", "id"].map(|name| files.text(name));
    for (required, status) in [(1024, Some(0)), (2048, Some(1))] {
        files.configure(json!({
            "server": { "host_keys": host_keys },
            "security": { "required_rsa_size": required },
        }));
        let (real, output, errors) = run(files.program(&["check-config", "-c", "config"]));
        assert_eq!(real, status, "{output}{errors}");
    }
    for (status, _, errors) in start_and_check(&files, &["-c", "config"]) {
        assert_eq!(status, Some(1), "{errors}");
        let problem = format!("server.host_keys: {} is {reason}", host_keys[1]);
        assert!(errors.contains(&problem), "{errors}");
    }
}

/// What cannot take effect ends the start, and the message names the key.
#[test]
fn settings_without_an_effect_end_the_start() {
    let files = Files::new();
    let user = |change: Value| {
        let mut user = files.user();
        for (key, value) in change.as_object().unwrap() {
            user[key] = value.clone();
        }
        json!({ "auth": { "password": { "users": [user] } } })
    };
    files.write("no-users", "user: []\n");
    files.write(
        "bad-user",
        "users:\n  - {name: a, password_hash: x, shel: /bin/sh}\n",
    );
    files.write(
        "bad-env",
        "users:\n  - {name: a, password_hash: x, env: {BASH_ENV: x}}\n",
    );
    files.write("bad-key", "no key\n");
    let users_file = |name: &str| {
        json!({
            "auth": {
                "methods": ["publickey"],
                "password": { "users": null, "users_file": files.text(name) },
            },
        })
    };
    let nowhere = files.text("nowhere");
    let a_file = files.text("host");
    for (change, keys) in [
        (json!({ "serve": {} }), &["serve"][..]),
        (json!({ "server": { "time_out": 5 } }), &["time_out"]),
        (json!({ "security": { "idle": 5 } }), &["idle"]),
        (
            json!({ "audit": { "exporters": [{ "type": "file", "path": "/a", "size": 5 }] } }),
            &["size"],
        ),
        (
            json!({ "filter": { "rules": [{ "patern": "*", "action": "deny" }] } }),
            &["patern"],
        ),
        (user(json!({ "shel": "/bin/sh" })), &["shel"]),
        (
            user(json!({ "env": { "LD_PRELOAD": "x" } })),
            &["tester", "env", "LD_PRELOAD"],
        ),
        (
            user(json!({ "env": { "A=B": "x" } })),
            &["tester", "env", "A=B"],
        ),
        (users_file("nowhere"), &["users_file", "nowhere"]),
        (users_file("no-users"), &["users_file", "no-users"]),
        (users_file("bad-user"), &["users_file", "shel"]),
        (users_file("bad-env"), &["users_file", "BASH_ENV"]),
        (
            json!({ "shell": { "env": { "BASH_ENV": "x" } } }),
            &["shell.env", "BASH_ENV"],
        ),
        (
            json!({ "shell": { "default": nowhere } }),
            &["shell.default"],
        ),
        (
            json!({ "shell": { "default": a_file } }),
            &["shell.default", "executable"],
        ),
        (
            json!({ "server": { "host_keys": [files.text("bad-key")] } }),
            &["server.host_keys", "bad-key"],
        ),
        (
            json!({ "server": { "host_keys": [] } }),
            &["server.host_keys"],
        ),
        (
            json!({ "server": { "bind_address": "nowhere" } }),
            &["server.bind_address"],
        ),
        (
            json!({ "security": {
                "max_pending_logins": 0,
                "max_pending_logins_per_address": 0,
            } }),
            &[
                "security.max_pending_logins ",
                "security.max_pending_logins_per_address",
            ],
        ),
        (json!({ "auth": { "methods": [] } }), &["auth.methods"]),
        (
            json!({ "auth": { "publickey": { "authorized_keys_pattern": "/a/{user}" } } }),
            &["authorized_keys_dir", "authorized_keys_pattern"],
        ),
        (
            json!({ "security": { "whitelist_ips": ["localhost"] } }),
            &["security.whitelist_ips", "localhost"],
        ),
        (
            json!({ "security": { "allowed_ips": ["localhost"] } }),
            &["security.allowed_ips", "localhost"],
        ),
        (
            json!({ "security": { "blocked_ips": ["localhost"] } }),
            &["security.blocked_ips", "localhost"],
        ),
        (
            json!({ "security": { "max_auth_attempts": 0 } }),
            &["security.max_auth_attempts"],
        ),
        (json!({ "sftp": { "root": nowhere } }), &["sftp.root"]),
        (json!({ "scp": { "root": a_file } }), &["scp.root"]),
        (
            json!({ "filter": { "enabled": true, "rules": [
                { "name": "empty", "action": "deny" },
                { "pattern": "[", "action": "deny" },
                { "pattern": "*", "operations": ["read"], "action": "deny" },
                { "min_size": 2, "max_size": 1, "action": "deny" },
                { "composite": { "type": "or" }, "action": "deny" },
            ] } }),
            &[
                "filter.rules[0] (empty): a rule needs a condition",
                "filter.rules[1].pattern",
                "filter.rules[2].operations",
                "filter.rules[3]: min_size",
                "filter.rules[4].composite",
            ],
        ),
        (
            json!({ "audit": { "enabled": true } }),
            &["audit.enabled", "at least one entry in audit.exporters"],
        ),
        (
            json!({ "audit": { "enabled": true, "exporters": [
                { "type": "file", "path": files.text("audit.log") },
                { "type": "file", "path": files.text("audit.log") },
                { "type": "otel", "endpoint": "http://user:hidden@localhost:4317" },
                { "type": "otel", "endpoint": "http://localhost:4318/v1/logs" },
                { "type": "otel", "endpoint": "localhost:4317" },
                { "type": "logstash", "host": "a host", "port": 5044 },
                { "type": "logstash", "host": "localhost", "port": 0 },
                { "type": "file", "path": files.text("home/../audit.log") },
                { "type": "file", "path": "audit.log" },
            ] } }),
            &[
                "audit.exporters[1]: path",
                "is there twice",
                "audit.exporters[2]: endpoint must not have a user name",
                "audit.exporters[3]: endpoint must have only a host and a port",
                "audit.exporters[4]: endpoint must begin with http",
                "audit.exporters[5]",
                "audit.exporters[6]: port cannot be 0",
                "audit.exporters[7]: path",
                "audit.exporters[8]: path",
            ],
        ),
        // All of them at once.
        (
            json!({ "audit": { "enabled": true }, "sftp": { "root": nowhere } }),
            &["audit.enabled", "sftp.root"],
        ),
    ] {
        files.configure(change.clone());
        for (status, output, errors) in start_and_check(&files, &["-c", "config"]) {
            assert_eq!(status, Some(1), "{change}: {output}{errors}");
            for key in keys {
                assert!(errors.contains(key), "{change}: no {key} in {errors}");
            }
        }
    }
}

/// A mistake next to a password hash or a token does not show it: errors come
/// to logs, and are sent to others who help.
#[test]
fn errors_of_the_configuration_do_not_show_secrets() {
    const SECRET: &str = "s3cr3t";
    let files = Files::new();
    let user = "{name: tester, password_hash: s3cr3t}";
    files.write(
        "bad-users",
        "users:\n  - name: tester\n    shel: /bin/sh\n    password_hash: s3cr3t\n",
    );
    for (config, position) in [
        // The mistake is on another line than the secret.
        (
            format!("auth:\n  password:\n    users:\n      - {user}\n    user_file: x\n"),
            "line 5",
        ),
        (
            "shell:\n  env:\n    TOKEN: s3cr3t\n  comand_timeout: 5\n".into(),
            "line 4",
        ),
        (
            "shell:\n  env:\n    A: b\n    TOKEN: s3cr3t\n    A: c\n".into(),
            "line 5",
        ),
        ("shell:\n  env:\n    TOKEN: 's3cr3t\n".into(), "line "),
        // It is the secret itself.
        ("shell:\n  env: TOKEN=s3cr3t\n".into(), "line 2"),
        ("shell:\n  env:\n    TOKEN: !s3cr3t\n".into(), "line 3"),
        ("shell:\n  env:\n    TOKEN: *s3cr3t\n".into(), "line 3"),
        ("auth: {password: {users: [s3cr3t]}}\n".into(), "line 1"),
        (
            "auth: {methods: [password], password: {users_file: bad-users}}\n".into(),
            "line 3",
        ),
    ] {
        files.write("config", &config);
        for (status, output, errors) in start_and_check(&files, &["-c", "config", "-v"]) {
            assert_eq!(status, Some(1), "{config}: {output}{errors}");
            assert!(errors.contains(position), "{config}: {errors}");
            let shown = output + &errors;
            assert!(!shown.contains(SECRET), "{config}: {shown}");
        }
    }
}

/// Without an error, the server would start as if the variable were not there.
#[test]
fn a_variable_that_is_not_text_ends_the_start() {
    let files = Files::new();
    files.configure(json!({}));
    let port = unused_port::unused_port().to_string();
    for name in ["BSSH_BIND_ADDRESS", "BSSH_IDLE_TIMEOUT"] {
        for command in ["run", "check-config"] {
            let mut program = files.program(&[command, "-c", "config", "-p", &port]);
            program.env(name, std::ffi::OsStr::from_bytes(b"5\xff"));
            let (status, _, errors) = run(program);
            assert_eq!(status, Some(1), "{name}: {errors}");
            assert!(errors.contains(name), "{name}: {errors}");
        }
    }
}

/// Some write the highest number for a time without an end.
#[tokio::test]
async fn times_have_no_highest_value() {
    let server = Server::start(json!({
        "server": { "timeout": u64::MAX, "keepalive_interval": u64::MAX },
        "shell": { "command_timeout": u64::MAX },
        "security": {
            "idle_timeout": u64::MAX,
            "session_timeout": u64::MAX,
            "auth_window": u64::MAX,
            "ban_time": u64::MAX,
            "max_auth_attempts": 1,
        },
    }));
    let client = connect(&server, USER).await;
    let mut channel = client.channel_open_session().await.unwrap();
    channel.exec(true, "echo in").await.unwrap();
    let mut output = Vec::new();
    while let Some(message) = channel.wait().await {
        if let ChannelMsg::Data { data } = message {
            output.extend_from_slice(&data);
        }
    }
    assert_eq!(output, b"in\n", "{}", server.log());

    let config = Arc::new(client::Config::default());
    let mut guess = client::connect(Arc::clone(&config), server.address, AnyKey)
        .await
        .unwrap();
    let login = guess.authenticate_password(USER, "wrong").await;
    assert!(!login.is_ok_and(|login| login.success()));
    let connection = client::connect(config, server.address, AnyKey).await;
    assert!(connection.is_err(), "no ban: {}", server.log());
}

/// OpenSSH does not even use such a host key.
#[test]
fn secret_files_that_others_can_read_are_reported() {
    let files = Files::new();
    let user = format!("users: [{}]\n", files.user());
    files.write("users", &user);
    files.configure(json!({
        "auth": { "password": { "users": null, "users_file": files.text("users") } },
    }));
    let check = || run(files.program(&["check-config", "-c", "config"]));
    let (status, _, errors) = check();
    assert_eq!((status, &*errors), (Some(0), ""));
    for (name, setting) in [
        ("host", "server.host_keys"),
        ("users", "auth.password.users_file"),
    ] {
        files.set_mode(name, 0o640);
        let (status, _, errors) = check();
        files.set_mode(name, 0o600);
        assert_eq!(status, Some(0), "{errors}");
        assert!(
            errors.starts_with(&format!("Warning: {setting}: ")),
            "{errors}"
        );
        assert!(errors.contains(&files.text(name)), "{errors}");
    }
}

/// What is valid and has no effect is on standard error without `-v`.
#[test]
fn settings_that_are_not_used_are_reported() {
    let user_env = |files: &Files| {
        let mut user = files.user();
        user["env"] = json!({ "SHELL": "/bin/other" });
        user
    };
    let files = Files::new();
    std::fs::create_dir(files.path("shared")).unwrap();
    files.set_mode("shared", 0o777);
    let directory = files.text("home");
    let nowhere = files.text("nowhere");
    let [homeless, shellless] = ["home", "shell"].map(|key| {
        let mut user = files.user();
        user[key] = json!(nowhere);
        user
    });
    for (change, key) in [
        (
            json!({ "filter": { "rules": [{ "pattern": "*", "action": "deny" }] } }),
            "filter.rules",
        ),
        (
            json!({ "filter": { "default_action": "deny" } }),
            "filter.default_action",
        ),
        (
            json!({ "filter": { "enabled": true } }),
            "filter.enabled has no effect, because there are no rules",
        ),
        (
            json!({ "filter": { "enabled": true, "default_action": "log" } }),
            "the action log writes only to the log of the server",
        ),
        (
            json!({ "filter": { "enabled": true, "default_action": "deny" } }),
            "The server cannot look into programs that it starts",
        ),
        (
            json!({ "audit": { "exporters": [{ "type": "file", "path": "/a" }] } }),
            "audit.exporters",
        ),
        (
            json!({ "audit": { "enabled": true, "exporters": [
                { "type": "otel", "endpoint": "http://192.0.2.1:4317" },
            ] } }),
            "audit.exporters[0]: events are sent to 192.0.2.1 without encryption",
        ),
        (
            json!({ "audit": { "enabled": true, "exporters": [
                { "type": "file", "path": files.text("shared/audit.log") },
            ] } }),
            "audit.exporters[0]: other users can replace the file",
        ),
        (
            json!({ "auth": { "methods": ["publickey"] } }),
            "auth.password",
        ),
        (
            json!({ "auth": { "methods": ["password"] } }),
            "auth.publickey",
        ),
        (
            json!({ "sftp": { "enabled": false, "root": directory }, "scp": { "enabled": false } }),
            "sftp.root",
        ),
        (
            json!({ "scp": { "enabled": false, "root": directory } }),
            "scp.root",
        ),
        (json!({ "shell": { "env": { "HOME": "/a" } } }), "shell.env"),
        (
            json!({ "auth": { "password": { "users": [user_env(&files)] } } }),
            "SHELL",
        ),
        (
            json!({ "auth": { "password": { "users": [homeless] } } }),
            "home is not a directory, so programs start in /",
        ),
        (
            json!({ "auth": { "password": { "users": [shellless] } } }),
            "shell does not exist, so the user cannot log in",
        ),
        (
            json!({ "server": { "maximum_packet_size": 100 } }),
            "server.maximum_packet_size",
        ),
        (
            json!({ "server": { "window_size": 100 } }),
            "server.window_size",
        ),
        (
            json!({ "security": { "required_rsa_size": 512 } }),
            "security.required_rsa_size: 1024 is used instead of 512",
        ),
    ] {
        files.configure(change.clone());
        let (status, _, errors) = run(files.program(&["check-config", "-c", "config"]));
        assert_eq!(status, Some(0), "{change}: {errors}");
        assert!(errors.contains(key), "{change}: no {key} in {errors}");

        let port = unused_port::unused_port().to_string();
        let mut server = Running::start(files.program(&["-v", "-c", "config", "-p", &port]));
        server.wait_for(key, |server| {
            let log = server.stderr.text();
            log.contains(key) && log.contains("SSH server listening")
        });
    }

    files.configure(json!({ "sftp": { "root": directory }, "scp": { "enabled": false } }));
    let (status, _, errors) = run(files.program(&["check-config", "-c", "config"]));
    assert_eq!((status, &*errors), (Some(0), ""));
}

/// The check finds everything that keeps a server from its start.
#[test]
fn certificates_need_an_authority() {
    let files = Files::new();
    files.write("empty", "");
    std::fs::create_dir(files.path("none")).unwrap();
    for exporter in [
        json!({ "type": "otel", "endpoint": "https://127.0.0.1:4317" }),
        json!({ "type": "logstash", "host": "127.0.0.1", "port": 5044, "tls": true }),
    ] {
        files.configure(json!({ "audit": { "enabled": true, "exporters": [exporter] } }));
        let port = unused_port::unused_port().to_string();
        for arguments in [
            &["check-config", "-c", "config"][..],
            &["-c", "config", "-p", &port],
        ] {
            let mut program = files.program(arguments);
            program.env("SSL_CERT_FILE", files.path("empty"));
            program.env("SSL_CERT_DIR", files.path("none"));
            let (status, _, errors) = run(program);
            assert_eq!(status, Some(1), "{exporter}: {errors}");
            let expected = "audit.exporters[0]: The system has no root certificates";
            assert!(errors.contains(expected), "{exporter}: {errors}");
        }
    }
}

/// Where the events go
#[test]
fn the_audit_log_is_shown() {
    let files = Files::new();
    let path = files.text("audit.log");
    files.configure(json!({ "audit": { "enabled": true, "exporters": [
        { "type": "file", "path": path },
        { "type": "otel", "endpoint": "http://127.0.0.1:4317" },
        { "type": "logstash", "host": "127.0.0.1", "port": 5044 },
    ] } }));
    let (status, output, errors) = run(files.program(&["check-config", "-c", "config"]));
    assert_eq!(status, Some(0), "{errors}");
    let line = output.lines().find(|line| line.contains("Audit log"));
    let line = line.unwrap();
    let names = [
        &*format!("the file {path}"),
        "the collector http://127.0.0.1:4317",
        "Logstash at 127.0.0.1, port 5044",
    ];
    for name in names {
        assert!(line.contains(name), "{line}");
    }
    let port = unused_port::unused_port().to_string();
    let mut server = Running::start(files.program(&["-v", "-c", "config", "-p", &port]));
    server.wait_for("the exporters", |server| {
        let log = server.stderr.text();
        let is_there = |name| log.contains(&format!("Audit events go to {name}"));
        names.into_iter().all(is_there)
    });
}

/// The options and the environment are part of the configuration that is
/// checked, with a file that lacks them and without any file.
#[test]
fn options_and_environment_complete_the_configuration() {
    let files = Files::new();
    let key = files.text("host");
    files.configure(json!({ "server": { "host_keys": null } }));
    let (status, _, errors) = run(files.program(&["check-config", "-c", "config", "-k", &key]));
    assert_eq!(status, Some(0), "{errors}");

    let keys = files.text("keys");
    let variables = [
        ("BSSH_BIND_ADDRESS", "127.0.0.1"),
        ("BSSH_AUTHORIZED_KEYS_DIR", &keys),
        ("BSSH_KEEPALIVE_INTERVAL", "77"),
        ("BSSH_MAX_SESSIONS_PER_USER", "41"),
        ("BSSH_MAX_PENDING_LOGINS", "42"),
        ("BSSH_MAX_PENDING_LOGINS_PER_ADDRESS", "39"),
        ("BSSH_IDLE_TIMEOUT", "0"),
        ("BSSH_SESSION_TIMEOUT", "44"),
        ("BSSH_REQUIRED_RSA_SIZE", "2345"),
    ];
    let mut check = files.program(&["check-config", "-k", &key]);
    check.envs(variables);
    let (status, output, errors) = run(check);
    if std::path::Path::new("/etc/bssh/server.yaml").exists() {
        eprintln!("skipped: this system has a default configuration");
        return;
    }
    assert_eq!(status, Some(0), "{errors}");
    for text in [
        &*keys,
        "Keepalive interval: 77s",
        "Max sessions per user: 41",
        "Max pending logins: 42, 39 per address",
        "Command timeout: off",
        "Idle timeout: off",
        "Session timeout: 44s",
        "Required RSA size: 2345 bits",
    ] {
        assert!(output.contains(text), "no {text} in {output}");
    }

    let start = || {
        let port = unused_port::unused_port().to_string();
        let mut server = files.program(&["-v", "-p", &port, "-k", &key]);
        server.envs(variables);
        let mut server = Running::start(server);
        let is_taken = |server: &Running| unused_port::is_taken(&server.stderr.text());
        server.wait_for("the start", |server| {
            server.stderr.text().contains("SSH server listening") || is_taken(server)
        });
        (!is_taken(&server)).then_some((server, port))
    };
    // Another process can be faster to take the port.
    let (_server, port) = (0..10).find_map(|_| start()).expect("a server");
    if !has_openssh() {
        return;
    }
    let mut ssh = files.client("ssh", port.parse().unwrap());
    ssh.arg(format!("{USER}@127.0.0.1")).args(["-s", "none"]);
    let (_, _, errors) = run(ssh);
    assert!(errors.contains("subsystem request failed"), "{errors}");
}

/// The template is a configuration, and names all settings.
#[test]
fn the_template_is_valid() {
    let files = Files::new();
    let (status, template, errors) = run(files.program(&["gen-config"]));
    assert_eq!(status, Some(0), "{errors}");
    files.write("config", &template);
    let key = files.text("host");
    let (status, output, errors) =
        run(files.program(&["check-config", "-c", "config", "-k", &key]));
    assert_eq!((status, &*errors), (Some(0), ""), "{output}");
}

/// Whoever copies an example from the documentation gets a server that starts,
/// once there are the files that it names.
#[test]
fn the_examples_of_the_documentation_are_valid() {
    const SECTIONS: &[&str] = &[
        "server:",
        "auth:",
        "shell:",
        "sftp:",
        "scp:",
        "filter:",
        "audit:",
        "security:",
    ];
    /// What is at these places belongs to the machine that runs the test.
    const NO_FILE: &[&str] = &[
        "No such file",
        "Permission denied",
        "does not exist",
        "is not a directory",
    ];

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let documents = [
        "ARCHITECTURE.md",
        "docs/architecture/server-configuration.md",
        "docs/audit-logging.md",
        "docs/container-deployment.md",
        "docs/quick-start.md",
        "docs/security.md",
    ];
    let files = Files::new();
    let host_key = files.text("host");
    let mut count = 0;
    for document in documents {
        let text = std::fs::read_to_string(root.join(document)).unwrap();
        for example in text.split("```yaml\n").skip(1) {
            let example = example.split("```").next().unwrap();
            serde_saphyr::from_multiple::<Value>(example)
                .unwrap_or_else(|error| panic!("{document}: {error}"));
            let is_config = |line: &str| SECTIONS.iter().any(|name| line.starts_with(name));
            if !example.lines().any(is_config) {
                continue;
            }
            count += 1;
            files.write("example", example);
            // For those that show one section only.
            let mut arguments = vec!["check-config", "-c", "example"];
            if !example.contains("host_keys:") {
                arguments.extend(["-k", &host_key]);
            }
            let (_, _, errors) = run(files.program(&arguments));
            for line in errors.lines().filter(|line| !line.starts_with("Warning: ")) {
                let is_expected = line == "Error: Invalid configuration:"
                    || NO_FILE.iter().any(|text| line.contains(text));
                assert!(is_expected, "{document}: {errors}\n{example}");
            }
        }
    }
    assert!(count > 20, "only {count} examples");
}

/// Settings that the client can see, or that need no test of their own.
#[test]
fn the_other_settings_take_effect() {
    if !has_openssh() {
        return;
    }
    let files = Files::new();
    for name in ["sftp-root", "scp-root"] {
        std::fs::create_dir(files.path(name)).unwrap();
        files.write(&format!("{name}/file"), name);
    }
    let pattern = files.text("keys/{user}/authorized_keys");
    let change = json!({
        "server": {
            "compression": true,
            "maximum_packet_size": 40000,
            "window_size": 400_000,
            "max_connections": 2,
        },
        "auth": {
            "methods": ["publickey"],
            "publickey": { "authorized_keys_dir": null, "authorized_keys_pattern": pattern },
        },
        "shell": { "command_timeout": 1 },
        "sftp": { "root": files.text("sftp-root") },
        "scp": { "root": files.text("scp-root") },
        // The question for the methods, with which `ssh` begins, is no attempt.
        "security": { "max_sessions_per_user": 1, "max_auth_attempts": 1 },
    });
    let server = Server::start_with(files, change);

    let (status, output, errors) = run(server.ssh(&["-vv"], "sleep 100"));
    assert_eq!((status, &*output), (Some(124), ""), "{errors}");
    assert!(errors.contains("timed out after 1 seconds"), "{errors}");
    for text in [
        "zlib",
        "rwindow 400000 rmax 40000",
        "that can continue: publickey",
    ] {
        assert!(errors.contains(text), "no {text} in {errors}");
    }

    assert!(!errors.contains("publickey,"), "{errors}");

    let target = server.files.text("copy");
    for (option, content) in [("-q", "sftp-root"), ("-O", "scp-root")] {
        let (status, _, errors) = run(server.copy("scp", &[option, "{host}:/file", &target]));
        assert_eq!(status, Some(0), "{errors}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), content);
    }

    // The limit of commands does not hold for a shell.
    let mut first = server.ssh(&["-T"], "");
    first.stdin(Stdio::piped());
    let mut first = Running::start(first);
    let input = first.process.stdin.as_mut().unwrap();
    std::io::Write::write_all(input, b"echo in\n").unwrap();
    first.wait_for("the shell", |first| first.stdout.text().contains("in"));
    // Both sides show why there is no second connection.
    let (status, output, errors) = run(server.ssh(&[], "echo in"));
    assert_eq!((status, &*output), (Some(255), ""), "{errors}");
    assert!(
        errors.contains("Too many sessions for user tester (limit 1)"),
        "{errors}"
    );
    server.log_with("Per-user session limit reached");
    drop(first.process.stdin.take());
    assert_eq!(first.finish().status.code(), Some(0));
}

/// Settings that only a program that uses the library has.
#[tokio::test(flavor = "multi_thread")]
async fn the_builder_has_no_setting_without_an_effect() {
    let files = Files::new();
    let builder = || {
        ServerConfig::builder()
            .host_key(files.path("host"))
            .authorized_keys_dir(files.path("keys"))
    };
    for (config, key) in [
        (
            builder().allow_keyboard_interactive(true),
            "allow_keyboard_interactive",
        ),
        (
            builder().sftp_root(Some(files.path("nowhere"))),
            "sftp.root",
        ),
    ] {
        let server = BsshServer::new(config.build());
        let error = tokio::time::timeout(LIMIT, server.run_at("127.0.0.1:0"))
            .await
            .unwrap()
            .unwrap_err();
        assert!(format!("{error:#}").contains(key), "{error:#}");
    }

    if !has_openssh() {
        return;
    }
    let config = builder().banner("Only for tests\n").build();
    let (address, server) = own_server::start(config).await;
    let mut ssh = files.client("ssh", address.port());
    ssh.arg(format!("{USER}@127.0.0.1")).args(["-s", "none"]);
    let shown = tokio::task::spawn_blocking(move || run(ssh).2);
    let shown = shown.await.unwrap();
    assert!(shown.contains("Only for tests"), "{shown}");
    server.abort();
}

/// The server does not go to the background, and the help says so.
#[test]
fn the_help_describes_the_foreground_option() {
    let (_, help, _) = run(Files::new().program(&["--help"]));
    assert!(help.contains("always stays in the foreground"), "{help}");
}
