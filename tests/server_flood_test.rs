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

//! Clients of bssh-server that send more than anybody reads.

#![cfg(unix)]

use std::time::Duration;

use russh::client::Msg;
use russh::{Channel, ChannelMsg, ChannelReadHalf};
use serde_json::json;

#[allow(dead_code)]
#[path = "common/bssh_server.rs"]
mod bssh_server;
#[path = "common/unused_port.rs"]
mod unused_port;
use bssh_server::{Client, Files, LIMIT, Server, USER, connect, has_openssh, memory, run};

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    match tokio::time::timeout(LIMIT, future).await {
        Ok(value) => value,
        Err(_) => panic!("{what} takes too long"),
    }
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
