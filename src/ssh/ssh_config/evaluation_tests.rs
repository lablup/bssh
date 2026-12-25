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
        Hop::list(&hops)
            .iter()
            .map(|hop| config.resolve_hop(hop).0.port),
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
fn a_jump_host_without_a_user_starts_with_the_default_user() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let local = tokens::default_user();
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
    let commands: Vec<_> = Hop::list(&hops)
        .iter()
        .map(|hop| config.resolve_hop(hop).0.proxy_command)
        .collect();
    assert_eq!(commands, [Some("nc %h %p".to_string()), None]);
}

/// `ProxyJump` and `ProxyCommand` have one place, which only `ProxyJump none`
/// leaves open, also from the command line and across blocks and files.
#[test]
fn the_first_proxy_directive_counts() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    for (lines, command, jump) in [
        (["ProxyCommand a", "ProxyJump b"], Some("a"), None),
        (["ProxyJump b", "ProxyCommand a"], None, Some("b")),
        (["ProxyCommand none", "ProxyJump b"], Some("none"), None),
        (
            ["ProxyJump none", "ProxyCommand a"],
            Some("a"),
            Some("none"),
        ),
        (
            ["ProxyJump NONE", "ProxyCommand a"],
            Some("a"),
            Some("NONE"),
        ),
        (["ProxyJump none", "ProxyJump b"], None, Some("none")),
    ] {
        let one_block = config(&format!("Host x\n {}\n {}\n", lines[0], lines[1]), &[]);
        let two_blocks = config(
            &format!("Host x\n {}\nHost *\n {}\n", lines[0], lines[1]),
            &[],
        );
        let options = config(
            &format!("Host x\n {}\n", lines[1]),
            &[&lines[0].replacen(' ', "=", 1)],
        );
        for config in [one_block, two_blocks, options] {
            let found = config.find_host_config("x");
            assert_eq!(found.proxy_command.as_deref(), command, "{lines:?}");
            assert_eq!(found.proxy_jump.as_deref(), jump, "{lines:?}");
        }
    }
    let content = "Host x\n ProxyJump none\nHost *\n ProxyJump b\n ProxyCommand a\n";
    let found = config(content, &[]).find_host_config("x");
    assert_eq!(found.proxy_command.as_deref(), Some("a"));
}

/// The way through `jump_hosts`, or the error.
fn route(config: &SshConfig, jump_hosts: &str) -> Result<String, String> {
    let route = config.route(&parse_jump_hosts(jump_hosts).unwrap());
    let route = route.map_err(|error| format!("{error:#}"))?;
    let names: Vec<_> = route.iter().map(|hop| hop.jump_host.to_string()).collect();
    Ok(names.join(","))
}

/// Compared by hand with the `ssh` processes that OpenSSH 10.6 starts.
#[test]
fn a_first_jump_host_is_reached_through_its_own_jump_hosts() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    for (content, jump_hosts, expected) in [
        ("", "inner", "inner"),
        ("Host inner\n ProxyJump outer", "inner", "outer,inner"),
        (
            "Host inner\n ProxyJump u@outer:7\nHost outer\n ProxyJump a,b\nHost b\n ProxyJump unused",
            "inner",
            "a,b,u@outer:7,inner",
        ),
        // For a later one, `-J` names the way.
        ("Host inner\n ProxyJump outer", "first,inner", "first,inner"),
        (
            "Host first\n ProxyJump outer",
            "first,inner",
            "outer,first,inner",
        ),
        // The first directive counts, whichever it is.
        (
            "Host inner\n ProxyCommand nc %h %p\n ProxyJump outer",
            "inner",
            "inner",
        ),
        (
            "Host inner\n ProxyJump outer\n ProxyCommand false",
            "inner",
            "outer,inner",
        ),
        (
            "Host inner\n ProxyCommand none\nHost *\n ProxyJump outer",
            "inner",
            "inner",
        ),
        (
            "Host inner\n ProxyJump none\nHost *\n ProxyJump outer",
            "inner",
            "inner",
        ),
        // The user and port of the specification select the blocks.
        (
            "Match user a originalhost inner\n ProxyJump outer",
            "a@inner",
            "outer,a@inner",
        ),
        (
            "Match user a originalhost inner\n ProxyJump outer",
            "b@inner",
            "b@inner",
        ),
        // It ends at a host that needs no other one.
        (
            "Match host inner user a\n ProxyJump b@inner",
            "a@inner",
            "b@inner,a@inner",
        ),
        (
            "Host inner\n ProxyJump first,inner",
            "inner",
            "first,inner,inner",
        ),
    ] {
        let found = route(&config(content, &["ProxyJump=unused"]), jump_hosts);
        assert_eq!(found.as_deref(), Ok(expected), "{content} {jump_hosts}");
    }
}

#[test]
fn a_loop_and_a_long_chain_of_jump_hosts_are_errors() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    for (content, parts) in [
        ("Host *\n ProxyJump outer", ["lead back", "'outer'"]),
        (
            "Host inner\n ProxyJump outer\nHost outer\n ProxyJump inner",
            ["lead back", "'inner'"],
        ),
        ("Host inner\n ProxyJump a:0", ["'inner'", "not valid"]),
        (
            "Host inner\n ProxyJump 1,2,3,4,5,6,7,8,9,10",
            ["'inner'", "11 jump hosts (maximum allowed: 10)"],
        ),
    ] {
        let error = route(&config(content, &[]), "inner").unwrap_err();
        for part in parts {
            assert!(error.contains(part), "{content}: {error}");
        }
    }
}

/// OpenSSH starts a jump host that is not the first one with `-J`, so `%j` has
/// a value from the start. For the first one, it has one after its `ProxyJump`.
#[cfg(unix)]
#[test]
fn jump_hosts_of_a_jump_host_have_their_own_tokens() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let directory = tempfile::tempdir().unwrap();
    let log = directory.path().join("log");
    let line = format!("Match exec \"echo '%n j=%j' >> {}\"\n", log.display());
    let content = format!("{line}Host inner\n ProxyJump a,b\n{line}");
    let config = config(&content, &[]);
    route(&config, "inner,last").unwrap();
    for hop in config
        .route(&parse_jump_hosts("inner,last").unwrap())
        .unwrap()
    {
        config.resolve_hop(&hop);
    }
    let text = std::fs::read_to_string(&log).unwrap();
    let mut lines: Vec<_> = text.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        ["a j=", "b j=a", "inner j=", "inner j=b", "last j=inner"]
    );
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
    let (unusable, _) = config.resolve_hop(&Hop::first(hops[0].clone()));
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
        let hop = Hop::first(JumpHost::new(host.into(), Some(user.into()), None));
        assert!(config.resolve_hop(&hop).0.evaluation_error.is_some());
    }
    // OpenSSH refuses them without a command, too.
    let config = SshConfig::new();
    for (host, user) in [("a;b", "user"), ("host", "a;b"), ("host", "-x")] {
        assert!(config.evaluate_destination(host, Some(user), None).is_err());
        let hop = Hop::first(JumpHost::new(host.into(), Some(user.into()), None));
        assert!(config.resolve_hop(&hop).0.evaluation_error.is_some());
    }
    let user = Some("DOMAIN\\a b$");
    assert!(config.evaluate_destination("host", user, None).is_ok());
}
