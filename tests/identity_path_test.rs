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

//! `~` in the path of a key, which the shell does not expand in quotes.

#![cfg(unix)]

use std::fs;
use std::process::Command;

use serde_json::json;

#[allow(dead_code)]
#[path = "common/bssh_server.rs"]
mod bssh_server;
#[path = "common/unused_port.rs"]
mod unused_port;

use bssh_server::{Server, USER, run};

#[test]
fn the_home_directory_in_the_path_of_a_key_is_found() {
    let server = Server::start(json!({}));
    let files = &server.files;
    let keys = files.path("home/keys");
    fs::create_dir_all(&keys).unwrap();
    // Nothing else leads to the key.
    fs::rename(files.path("id"), keys.join("id")).unwrap();
    let known_hosts = format!("UserKnownHostsFile={}", files.text("known_hosts"));
    let host = format!("{USER}@127.0.0.1:{}", server.address.port());

    for arguments in [
        &["-i", "~/keys/id"][..],
        &["-i~/keys/id"],
        &["--identity=~/keys/id"],
        &["-o", "IdentityFile=~/keys/id"],
        &["-i", "~/keys/missing", "-i", "~/keys/id"],
    ] {
        for hosts in [&["-H"][..], &[]] {
            let mut bssh = Command::new(env!("CARGO_BIN_EXE_bssh"));
            files.isolate(&mut bssh);
            bssh.args(["-F", "/dev/null", "-o", &known_hosts, "-o", "BatchMode=yes"])
                .args(["-o", "IdentitiesOnly=yes"])
                .args(arguments)
                .args(hosts)
                .args([&host, "echo reached"]);
            let (code, stdout, stderr) = run(bssh);
            let shown = format!("{arguments:?} {hosts:?}: {stdout}{stderr}");
            assert_eq!(code, Some(0), "{shown}");
            assert!(stdout.contains("reached"), "{shown}");
            assert_eq!(stderr.contains("missing"), arguments.len() == 4, "{shown}");
        }
    }
}
