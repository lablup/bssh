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

//! End-to-end tests of `--any-failure` and `-S` of pdsh: the real binary
//! against in-process SSH servers with different exit codes.

#![cfg(unix)]

#[path = "common/client.rs"]
mod client;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use client::Client;
use ssh_server::{TestServer, closed_port, new_key};
use terminal::Workspace;

/// The exit code of a run on one host per entry of `statuses`. A host without a
/// status cannot be reached.
async fn exit_code(statuses: &[Option<u32>], options: &[&str]) -> Option<i32> {
    exit_code_of("true", statuses, options).await
}

/// The same for another command or a subcommand.
async fn exit_code_of(
    command_line: &str,
    statuses: &[Option<u32>],
    options: &[&str],
) -> Option<i32> {
    let mut names = Vec::new();
    let mut hosts = Vec::new();
    for (index, status) in statuses.iter().enumerate() {
        let port = match *status {
            Some(status) => {
                let server = TestServer {
                    status,
                    ..Default::default()
                };
                server.start().await
            }
            None => closed_port(),
        };
        names.push(format!("h{index}"));
        hosts.push(port);
    }
    let hosts: Vec<_> = names.iter().map(String::as_str).zip(hosts).collect();
    let work = Workspace::new();
    work.write_key("id", &new_key());
    work.config(&hosts, "    IdentityFile ~/id\n    IdentitiesOnly yes");
    let names = names.join(",");
    let is_pdsh = options.contains(&"--pdsh-compat");
    let target = if is_pdsh { "-w" } else { "-H" };
    let mut command = if is_pdsh {
        // The parser of pdsh has no option for the configuration.
        std::fs::create_dir(work.root.join(".ssh")).unwrap();
        std::fs::rename(work.root.join("ssh_config"), work.root.join(".ssh/config")).unwrap();
        work.program(env!("CARGO_BIN_EXE_bssh"))
    } else {
        work.command(&[])
    };
    command.args(options).args([target, &names, command_line]);
    Client::spawn(command, false).finish().await.0
}

const FAILURES: &[Option<u32>] = &[Some(0), Some(3), Some(2)];

#[tokio::test(flavor = "multi_thread")]
async fn the_largest_exit_code_is_returned_in_every_mode() {
    let modes: [&[&str]; 3] = [&[], &["--stream"], &["--output-dir", "output"]];
    for mode in modes {
        let options = [mode, &["--any-failure"]].concat();
        assert_eq!(exit_code(FAILURES, &options).await, Some(3), "{mode:?}");
        let succeeded = exit_code(&[Some(0), Some(0)], &options).await;
        assert_eq!(succeeded, Some(0), "{mode:?}");
        let unreachable = exit_code(&[Some(0), None], &options).await;
        assert_eq!(unreachable, Some(1), "{mode:?}");
        // Of these, 3 and 0 would be left, and 0 counts as 1.
        for (others, expected) in [([Some(259), Some(5)], 5), ([Some(256), Some(2)], 2)] {
            assert_eq!(exit_code(&others, &options).await, Some(expected));
        }
        assert_eq!(exit_code(&[Some(0), Some(256)], &options).await, Some(1));
        // The first host decides without the option.
        assert_eq!(exit_code(FAILURES, mode).await, Some(0), "{mode:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_option_of_pdsh_does_the_same() {
    let options = ["--pdsh-compat", "-S"];
    assert_eq!(exit_code(FAILURES, &options).await, Some(3));
    assert_eq!(exit_code(&[Some(0), Some(0)], &options).await, Some(0));
    assert_eq!(exit_code(&[Some(0), None], &options).await, Some(1));
    assert_eq!(exit_code(FAILURES, &options[..1]).await, Some(0));
}

#[tokio::test(flavor = "multi_thread")]
async fn one_destination_keeps_its_exit_code() {
    for status in [Some(0), Some(7), Some(256), None] {
        for mode in [&[][..], &["--stream"]] {
            let expected = exit_code(&[status], mode).await;
            let options = [mode, &["--any-failure"]].concat();
            assert_eq!(exit_code(&[status], &options).await, expected, "{status:?}");
        }
    }
}

#[test]
fn only_one_exit_code_rule_can_be_given() {
    use bssh::cli::Cli;
    use clap::Parser as _;

    let rules = [
        "--any-failure",
        "--require-all-success",
        "--check-all-nodes",
    ];
    for first in rules {
        for second in rules {
            let args = ["bssh", "-H", "a,b", first, second, "true"];
            if first != second {
                let error = Cli::try_parse_from(args).unwrap_err();
                assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
            }
        }
    }
}

/// The system keeps only the lowest 8 bits of an exit code.
#[tokio::test(flavor = "multi_thread")]
async fn the_shells_of_interactive_do_not_turn_a_failure_into_a_success() {
    for statuses in [&[Some(256)][..], &[Some(256), Some(0)]] {
        let status = exit_code_of("interactive", statuses, &[]).await;
        assert_eq!(status, Some(1), "{statuses:?}");
    }
    let status = exit_code_of("interactive", &[Some(7), Some(0)], &[]).await;
    assert_eq!(status, Some(7));
}
