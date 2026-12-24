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

//! The settings of destinations and jump hosts from the same configuration.

use super::*;
use crate::jump::parse_jump_hosts;

/// The ports of a destination and of its jump hosts.
fn ports(config: &SshConfig, destination: &str, jump_hosts: &str) -> Vec<Option<u16>> {
    let hops = parse_jump_hosts(jump_hosts).unwrap();
    let mut ports = vec![config.find_host_config(destination).port];
    ports.extend(
        with_previous(&hops).map(|(hop, previous)| config.resolve_hop(hop, previous).0.port),
    );
    ports
}

fn config(content: &str, options: &[&str]) -> SshConfig {
    let mut config = SshConfig::parse(content).unwrap();
    let options: Vec<_> = options.iter().map(ToString::to_string).collect();
    config.apply_cli_options(&options).unwrap();
    config
}

#[test]
fn a_jump_host_is_compared_with_its_own_values() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let names = "Host hop\n HostName real.hop\nHost target\n HostName real.target\nHost *\n";
    for (line, expected) in [
        ("Match host real.hop", [None, Some(1)]),
        ("Match host real.target", [Some(1), None]),
        ("Match host hop,target", [None, None]),
        ("Match originalhost hop", [None, Some(1)]),
        ("Match originalhost target", [Some(1), None]),
        ("Match final host real.hop", [None, Some(1)]),
        ("Match final originalhost target", [Some(1), None]),
        ("Match user given", [Some(1), None]),
        ("Match user other", [None, Some(1)]),
        // `-P`, the command and the session mean the destination.
        ("Match tagged work", [Some(1), None]),
        ("Match tagged \"\"", [None, Some(1)]),
        ("Match command \"uname *\"", [Some(1), None]),
        ("Match command \"\"", [None, Some(1)]),
        ("Match sessiontype exec", [Some(1), None]),
        ("Match sessiontype none", [None, Some(1)]),
        ("Match version OpenSSH_10.3p1", [Some(1), Some(1)]),
        ("Match localnetwork 127.0.0.0/8", [Some(1), Some(1)]),
        ("Match !localnetwork 127.0.0.0/8", [None, None]),
    ] {
        let mut config = config(
            &format!("{names}{line}\n Port 1\n"),
            &["User=given", "Tag=work"],
        );
        config.set_session(SessionContext {
            command: "uname -a".into(),
            ..Default::default()
        });
        assert_eq!(ports(&config, "target", "other@hop"), expected, "{line}");
    }
}

#[test]
fn a_jump_host_without_a_user_starts_with_the_local_user() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let local = tokens::local_user();
    let config = config(&format!("Match user {local}\n Port 1\n"), &["User=given"]);
    assert_eq!(
        ports(&config, "target", "hop,other@hop"),
        [None, Some(1), None]
    );
}

/// OpenSSH compares `Host` with the name that the final pass uses.
#[test]
fn host_lines_of_the_final_pass_see_the_name_to_connect_to() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let content = "Host alias\n HostName Real.Example\nMatch final\n User u\nHost real.example\n Port 1\nHost alias\n ServerAliveInterval 7\n";
    let found = config(content, &[]).find_host_config("alias");
    assert_eq!(found.port, Some(1));
    assert_eq!(found.server_alive_interval, Some(7));
    assert_eq!(found.hostname.as_deref(), Some("real.example"));
    let content = "Host real.example\n Port 1\nHost alias\n HostName real.example\n";
    assert_eq!(config(content, &[]).find_host_config("alias").port, None);
}

#[cfg(unix)]
#[test]
fn commands_get_the_values_of_each_host_and_run_once() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let directory = tempfile::tempdir().unwrap();
    let log = directory.path().join("log");
    let content = format!(
        "Host hop\n Port 9\nMatch exec \"echo '%n %h %p %r j=%j' >> {}\"\n Compression yes\n",
        log.display()
    );
    let config = config(&content, &["User=me", "ProxyJump=a@hop:1555,b@[::1]:2"]);
    let clone = config.clone();
    for config in [&config, &clone, &config] {
        ports(config, "one", "a@hop:1555,b@[::1]:2");
        ports(config, "two", "a@hop:1555,b@[::1]:2");
    }
    let text = std::fs::read_to_string(&log).unwrap();
    let mut lines: Vec<_> = text.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "::1 ::1 2 b j=hop",
            "hop hop 1555 a j=",
            "one one 22 me j=::1",
            "two two 22 me j=::1",
        ]
    );
}

#[test]
fn only_the_first_jump_host_uses_its_own_proxy_command() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let config = config("Host hop\n ProxyCommand nc %h %p\n", &["ProxyJump=hop,hop"]);
    let hops = parse_jump_hosts("hop,hop").unwrap();
    let commands: Vec<_> = with_previous(&hops)
        .map(|(hop, previous)| config.resolve_hop(hop, previous).0.proxy_command)
        .collect();
    assert_eq!(commands, [Some("nc %h %p".to_string()), None]);
}

/// Nothing connects with settings that are not known.
#[cfg(unix)]
#[tokio::test]
async fn an_error_names_the_host_and_stops_a_connection() {
    let config = config(
        "Compression yes\nMatch originalhost hop exec \"kill -9 $$\"\n Port 1\n",
        &[],
    );
    assert_eq!(config.find_host_config("target").evaluation_error, None);
    let hops = parse_jump_hosts("hop").unwrap();
    let (unusable, _) = config.resolve_hop(&hops[0], None);
    let error = unusable.evaluation_error.unwrap();
    for part in ["the jump host 'hop'", "line 2", "kill -9 $$"] {
        assert!(error.contains(part), "{part}: {error}");
    }
    let destination = |host: &str| HostToEvaluate::Destination(host.into(), None, None);
    let hosts = vec![destination("a"), destination("b")];
    config.evaluate_hosts(hosts).await.unwrap();
    for hosts in [
        vec![destination("a"), HostToEvaluate::JumpHosts(hops)],
        vec![destination("hop"), destination("a")],
    ] {
        let error = config.evaluate_hosts(hosts).await.unwrap_err();
        assert!(format!("{error:#}").contains("'hop'"), "{error:#}");
    }

    let resolver =
        crate::ssh::tokio_client::SshConnectionConfigResolver::new().with_ssh_config(Some(config));
    let result = crate::ssh::tokio_client::Client::connect_with_ssh_config(
        ("127.0.0.1", 1),
        "user",
        crate::ssh::tokio_client::AuthMethod::with_password("x"),
        crate::ssh::tokio_client::ServerCheckMethod::NoCheck,
        &resolver.resolve_for_host("hop"),
    )
    .await;
    let error = result.map(drop).unwrap_err().to_string();
    assert!(error.contains("Cannot evaluate"), "{error}");
}

/// The user and host become part of a shell command.
#[cfg(unix)]
#[test]
fn unsafe_names_do_not_reach_a_command() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let config = config("Match exec \"test %r != %h\"\n Port 1\n", &[]);
    assert!(
        config
            .evaluate_destination("host", Some("user"), None)
            .is_ok()
    );
    for (host, user) in [
        ("a;b", "user"),
        ("host", "a$b"),
        ("host", "a b"),
        ("-x", "user"),
    ] {
        assert!(config.evaluate_destination(host, Some(user), None).is_err());
        let hop = JumpHost::new(host.into(), Some(user.into()), None);
        assert!(config.resolve_hop(&hop, None).0.evaluation_error.is_some());
    }
}
