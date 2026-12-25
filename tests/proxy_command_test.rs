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

//! The program of `ProxyCommand`, as the user sees it.

#![cfg(unix)]

#[path = "common/client.rs"]
mod client;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use client::{Client, two_hosts};
use ssh_server::TestServer;
use terminal::{Reply, Workspace};

const VISIT: &str = "Visit https://login.example/ABC";

/// Two hosts behind a proxy that asks the user to log in, and waits for that.
async fn hosts_behind_a_login() -> Workspace {
    let (work, _) = two_hosts(TestServer::default()).await;
    let proxy = format!(
        "#!/bin/sh\necho '{VISIT}' >&2\nwhile [ ! -e logged_in ]; do sleep 0.1; done\nexec nc 127.0.0.1 \"$1\"\n"
    );
    std::fs::write(work.root.join("proxy"), proxy).unwrap();
    let config = std::fs::read_to_string(work.root.join("ssh_config")).unwrap();
    let config = format!("ProxyCommand sh ./proxy %p\n{config}");
    std::fs::write(work.root.join("ssh_config"), config).unwrap();
    work
}

/// These messages used to appear only if the proxy failed.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_can_ask_the_user_for_something() {
    for args in [
        &["a", "both"][..],
        &["-H", "a,b", "both"],
        &["-H", "a,b", "--stream", "both"],
        &["-H", "a,b", "--output-dir", "files", "both"],
        &["-H", "a,b", "ping"],
        &["-H", "a,b", "upload", "ssh_config", "/unused"],
        &["-J", "a", "b", "both"],
    ] {
        let work = hosts_behind_a_login().await;
        let mut client = Client::spawn(work.command(args), true);
        client.read_until(VISIT).await;
        std::fs::write(work.root.join("logged_in"), "").unwrap();
        let output = Client::read_to_end(client.stdout.take().unwrap());
        let code = client.exit_code().await;
        let output = String::from_utf8(output.await.unwrap()).unwrap();
        // The server has no files.
        if !args.contains(&"upload") {
            assert_eq!(code, Some(0), "{args:?}: {output}");
        }
    }
}

/// The TUI shows them in its log, and again when it is over.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_can_ask_the_user_of_the_tui() {
    let work = hosts_behind_a_login().await;
    let marker = work.root.join("logged_in");
    let log_in = move || std::fs::write(&marker, "").is_ok();
    let replies = vec![
        ("in progress", Reply::Type("l")),
        ("login.example", Reply::When(Box::new(log_in), "")),
        ("All tasks completed", Reply::Type("q")),
    ];
    let command = work.command(&["-H", "a,b", "both"]);
    let (succeeded, output) = work.run_command_on_tty(command, replies).await;
    assert!(succeeded, "{output}");
    let (_, after) = output.rsplit_once("\x1b[?1049l").unwrap();
    assert_eq!(after.matches(VISIT).count(), 2, "{output}");
}

/// The usual limit of open files is low, for old programs. bssh needs more for
/// many hosts, and the programs that it starts still get the usual one.
#[tokio::test(flavor = "multi_thread")]
async fn many_hosts_do_not_run_out_of_files() {
    const HOSTS: usize = 40;
    let server = TestServer::default();
    let port = server.start().await;
    let work = Workspace::new();
    work.write_key("id", &ssh_server::new_key());
    let hosts: Vec<_> = (0..HOSTS).map(|host| format!("n{host}")).collect();
    let ports: Vec<_> = hosts.iter().map(|host| (host.as_str(), port)).collect();
    work.config(&ports, "    IdentityFile ~/id\n    IdentitiesOnly yes");
    let config = std::fs::read_to_string(work.root.join("ssh_config")).unwrap();
    let proxy = "ProxyCommand sh -c 'ulimit -Sn >> limits; exec nc %h %p'\n";
    std::fs::write(work.root.join("ssh_config"), format!("{proxy}{config}")).unwrap();

    let hosts = hosts.join(",");
    let client = work.command(&["-H", &hosts, "--parallel", "40", "both"]);
    let mut shell = work.program("/bin/sh");
    shell.args(["-c", "ulimit -Sn 80; exec \"$@\"", "sh"]);
    shell.arg(client.get_program()).args(client.get_args());
    let (code, output, errors) = Client::spawn(shell, false).finish().await;
    let output = String::from_utf8_lossy(&output);
    assert_eq!(code, Some(0), "{errors}{output}");
    let limits = std::fs::read_to_string(work.root.join("limits")).unwrap();
    assert_eq!(limits, "80\n".repeat(HOSTS));
}

/// The error has the messages of a proxy that fails, so nothing repeats them.
#[tokio::test(flavor = "multi_thread")]
async fn the_reason_of_a_proxy_that_ends_appears_once() {
    let (work, _) = two_hosts(TestServer::default()).await;
    for status in [0, 3] {
        let proxy = format!("ProxyCommand=sh -c 'echo no access >&2; exit {status}'");
        let client = Client::start(&work, &["-o", &proxy, "a", "both"]);
        let (code, _, stderr) = client.finish().await;
        assert_eq!(code, Some(255), "{stderr}");
        // The error also names the command.
        let shown = stderr.matches("no access").count() - stderr.matches("echo no access").count();
        assert_eq!(shown, 1, "{stderr}");
    }
}
