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

//! End-to-end test of an IPv6 address with a zone in every place that takes a
//! host.

#![cfg(unix)]

use std::net::Ipv6Addr;

#[path = "common/client.rs"]
mod client;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use client::{Client, saved_files};
use ssh_server::{TestServer, new_key};
use terminal::Workspace;

/// The loopback address accepts the zone 1 on every system.
const HOST: &str = "::1%1";

#[tokio::test(flavor = "multi_thread")]
async fn a_zone_works_as_destination_in_a_list_and_in_yaml() {
    let server = TestServer::default();
    let Ok(port) = server.start_at(Ipv6Addr::LOCALHOST.into()).await else {
        eprintln!("skipped: there is no IPv6 loopback address");
        return;
    };
    let work = Workspace::new();
    work.write_key("id", &new_key());
    work.config(
        &[],
        "    IdentityFile ~/id\n    IdentitiesOnly yes\n    UserKnownHostsFile ~/known",
    );
    let address = format!("[{HOST}]:{port}");
    let nodes = format!(
        "clusters:\n  c:\n    nodes:\n      - host: \"{HOST}\"\n        port: {port}\n      - \"[{HOST}]:{port}\"\n"
    );
    std::fs::write(work.root.join("nodes.yaml"), nodes).unwrap();

    let line = format!("[{HOST}] out");
    let line = line.as_str();
    // The cluster has the same node twice, so the label has all that is known.
    let full = format!("[tester@{address} ({HOST})] out");
    let full = full.as_str();
    for (args, stdout) in [
        (&[address.as_str(), "both"][..], &["out"][..]),
        (&["-H", &address, "--stream", "both"], &[line]),
        (
            &[
                "--config",
                "nodes.yaml",
                "--cluster",
                "c",
                "--stream",
                "both",
            ],
            &[full, full],
        ),
    ] {
        let (code, output, errors) = Client::start(&work, args).finish().await;
        let output = String::from_utf8(output).unwrap();
        assert_eq!(code, Some(0), "{args:?}: {errors}");
        let shown = output.lines().filter(|line| line.ends_with("out"));
        assert_eq!(shown.collect::<Vec<_>>(), stdout, "{args:?}: {output}");
    }

    let args = ["-H", &address, "--output-dir", "out", "both"];
    let (code, _, errors) = Client::start(&work, &args).finish().await;
    assert_eq!(code, Some(0), "{errors}");
    let files = saved_files(&work.root.join("out"));
    let (_, content) = files.iter().find(|(kind, _)| kind == "stdout").unwrap();
    assert!(content.ends_with("out\n"), "{content}");

    // One entry, as OpenSSH would write and find it.
    let known = std::fs::read_to_string(work.root.join("known")).unwrap();
    assert_eq!(known.lines().count(), 1, "{known}");
    assert!(known.starts_with(&format!("{address} ssh-ed25519 ")));
}
