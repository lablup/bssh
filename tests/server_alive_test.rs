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

//! Servers that stay connected and say nothing anymore, against the real binary.

#![cfg(unix)]

#[path = "common/client.rs"]
mod client;
#[path = "common/control_master.rs"]
mod control_master;
#[path = "common/door.rs"]
mod door;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
mod unused_port;

use std::sync::Arc;
use std::time::{Duration, Instant};

use client::{Client, two_hosts};
use control_master::Setup;
use door::{Door, Fate};
use ssh_server::TestServer;
use terminal::Workspace;

const OPTIONS: [&str; 6] = [
    "-o",
    "ServerAliveInterval=1",
    "-o",
    "ServerAliveCountMax=2",
    "-o",
    "ConnectTimeout=5",
];
const SILENCE: &str = "Timeout, server 127.0.0.1 not responding.";
/// Much more than the options allow, for busy machines.
const LIMIT: Duration = Duration::from_secs(25);

/// The port of the first host in the configuration of `work`.
fn first_port(work: &Workspace) -> u16 {
    let config = std::fs::read_to_string(work.root.join("ssh_config")).unwrap();
    let mut words = config.split_whitespace();
    words.find(|word| *word == "Port").unwrap();
    words.next().unwrap().parse().unwrap()
}

/// ServerAliveInterval used to count only after the login.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_server_does_not_stop_a_login() {
    const PARTS: usize = 8;
    let (work, _) = two_hosts(TestServer::default()).await;
    let server = first_port(&work);
    let door = Door::new(server, &[]).await;
    door.open();
    let port = format!("Port={}", door.port);
    let client = Client::start(&work, &["-o", &port, "a", "both"]);
    assert_eq!(client.finish().await.0, Some(0));
    let whole = door.traffic();

    // The host `after-N` is silent after N parts of that.
    let mut config = std::fs::read_to_string(work.root.join("ssh_config")).unwrap();
    for part in 1..PARTS {
        let door = Door::new(
            server,
            &vec![Fate::SilentAfterBytes(whole * part / PARTS); 9],
        )
        .await;
        door.open();
        config = format!(
            "Host after-{part}\n    HostName 127.0.0.1\n    Port {}\n{config}",
            door.port
        );
    }
    config += "Host after-*\n    IdentityFile ~/id\n    IdentitiesOnly yes\n";
    std::fs::write(work.root.join("ssh_config"), config).unwrap();

    let mut silences = 0;
    for part in 1..PARTS {
        let host = format!("after-{part}");
        let start = Instant::now();
        let mut clients = Vec::new();
        for (args, status) in [
            (&[&host, "both"][..], 255),
            (&["-H", &host, "both"], 1),
            (&["-H", &host, "--stream", "both"], 1),
            (&[&host, "ping"], 255),
            (&["-J", &host, "b", "both"], 255),
        ] {
            let client = Client::spawn(work.command(&[&OPTIONS, args].concat()), true);
            clients.push((client, status));
        }
        for (mut client, status) in clients {
            let output = Client::read_to_end(client.stdout.take().unwrap());
            let code = client.exit_code().await;
            let output = String::from_utf8(output.await.unwrap()).unwrap();
            assert_eq!(code, Some(status), "{part}: {output}");
            assert!(start.elapsed() < LIMIT, "{part}: {output}");
            assert!(!output.contains("rejected"), "{part}: {output}");
            silences += output.matches(SILENCE).count();
        }
    }
    // During the key exchange it is ConnectTimeout.
    assert!(silences > 0);
}

/// It used to count only while bssh had nothing to send.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_server_does_not_stop_a_client_that_sends() {
    let Some(setup) = Setup::without_master() else {
        return;
    };
    let input = setup.path("input");
    std::fs::write(&input, vec![b'x'; 20_000_000]).unwrap();
    let door = Door::new(
        first_port(&setup.work),
        &vec![Fate::SilentAfterBytes(1_000_000); 9],
    )
    .await;
    door.open();
    let port = format!("Port={}", door.port);
    let start = |options: &[&str], args: &[&str]| {
        // The first value of an option counts.
        let args = [options, &OPTIONS, &["-o", &port], args].concat();
        let program = setup.work.command(&args);
        let mut command = setup.work.program("/bin/sh");
        command.args(["-c", r#"exec "$@" < "$0""#, &input]);
        command.arg(program.get_program()).args(program.get_args());
        Client::spawn(command, false)
    };
    let direct = start(&[], &["here", "cat > /dev/null"]);
    let remote = setup.path("remote");
    let upload = start(&[], &["here", "upload", &input, &remote]);

    // A master ends when it is asked to, even if it may wait for ever.
    let socket = setup.socket();
    let shared = ["-o", "ServerAliveInterval=0", "-S", &socket];
    let mut master = start(&shared, &["-M", "-N", "here"]);
    client::wait_until(|| std::path::Path::new(&socket).exists()).await;
    let sender = start(&["-S", &socket], &["here", "cat > /dev/null"]);
    client::wait_until(|| door.connections() == 3 && door.is_quiet_for(Duration::from_secs(2)))
        .await;
    let answer = start(&["-S", &socket], &["-O", "exit", "here"]);
    assert_eq!(answer.finish().await.0, Some(0));
    assert!(master.exit_code().await.is_some());
    let (code, output, errors) = sender.finish().await;
    assert_eq!(code, Some(255), "{errors} {output:?}");

    let (code, _, errors) = direct.finish().await;
    assert_eq!(code, Some(255), "{errors}");
    assert!(errors.contains(SILENCE), "{errors}");
    let (code, _, errors) = upload.finish().await;
    assert_eq!(code, Some(1), "{errors}");
}

/// The user learns why a connection without a session is over.
#[tokio::test(flavor = "multi_thread")]
async fn the_end_of_an_idle_connection_has_a_reason() {
    let server = TestServer::default();
    let users = Arc::clone(&server.users);
    let (work, _) = two_hosts(server).await;
    let door = Door::new(first_port(&work), &[]).await;
    door.open();
    let port = format!("Port={}", door.port);
    let client = Client::start(&work, &[&OPTIONS[..], &["-o", &port, "-N", "a"]].concat());
    client::wait_until(|| !users.lock().unwrap().is_empty()).await;
    door.fall_silent();
    let (code, _, errors) = client.finish().await;
    assert_eq!(code, Some(255), "{errors}");
    assert!(errors.contains(SILENCE), "{errors}");
}
