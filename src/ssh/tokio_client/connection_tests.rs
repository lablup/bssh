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

//! Tests for [`super::connection::SshConnectionConfig`]'s compression mapping
//! and address family constraint.
//!
//! Regression coverage for #219: the ssh_config `Compression` directive was
//! parsed and resolved but never consumed when building the russh client
//! config, so `Compression yes`/`no` had no effect on the actual connection.
//!
//! Regression coverage for #246: `-4`/`-6` and the ssh_config `AddressFamily`
//! keyword were parsed but never consumed on the connect path.

use std::path::PathBuf;
use std::time::Duration;

use super::address_family::AddressFamily;
use super::authentication::{AuthMethod, ServerCheckMethod};
use super::connection::{
    Client, SshConnectionConfig, SshConnectionConfigResolver, apply_ip_qos,
    configure_tcp_keepalive, connect_direct_socket, resolve_bind_address,
    resolve_interface_address,
};
use super::proxy_command::{ProxyCommandConfig, ProxyMode};
use crate::node::{ConfiguredJumpHost, Node};
use crate::ssh::ssh_config::{IpQosPolicy, IpQosValue, RekeyDataLimit, RekeyLimit, RekeyTimeLimit};
use crate::ssh::{SessionPurpose, SshConfig};

#[test]
fn test_default_compression_advertises_none_only() {
    // `Compression` unset (and the struct default) must match the current
    // effective behavior: only `none` is advertised.
    let config = SshConnectionConfig::default();
    assert!(!config.compression);

    let russh_config = config.to_russh_config();
    assert_eq!(
        russh_config.preferred.compression.as_ref(),
        [russh::compression::NONE],
        "Compression no/unset must advertise only `none`"
    );
}

#[test]
fn test_compression_no_advertises_none_only() {
    let config = SshConnectionConfig::new().with_compression(false);

    let russh_config = config.to_russh_config();
    assert_eq!(
        russh_config.preferred.compression.as_ref(),
        [russh::compression::NONE],
        "Compression no must advertise only `none`"
    );
}

#[test]
fn test_compression_yes_advertises_zlib_then_none() {
    let config = SshConnectionConfig::new().with_compression(true);
    assert!(config.compression);

    let russh_config = config.to_russh_config();
    assert_eq!(
        russh_config.preferred.compression.as_ref(),
        [russh::compression::ZLIB, russh::compression::NONE],
        "Compression yes must advertise zlib ahead of none"
    );
}

#[test]
fn test_compression_yes_never_advertises_delayed_zlib() {
    // Regression guard tied to #215: russh's delayed-zlib (`zlib@openssh.com`)
    // transport desyncs the flate2 stream a few packets after compression
    // activates post-auth. That bug lives in russh's codec, so it applies to
    // bssh acting as a client just as much as it did to bssh acting as a
    // server. `Compression yes` must never cause the client to advertise
    // `zlib@openssh.com`, even though eager `zlib` is offered.
    let config = SshConnectionConfig::new().with_compression(true);
    let russh_config = config.to_russh_config();

    assert!(
        !russh_config
            .preferred
            .compression
            .contains(&russh::compression::ZLIB_LEGACY),
        "Compression yes must never advertise zlib@openssh.com (see #215)"
    );
}

#[test]
fn test_with_compression_is_chainable_with_keepalive_settings() {
    let config = SshConnectionConfig::new()
        .with_keepalive_interval(Some(15))
        .with_keepalive_max(5)
        .with_compression(true);

    assert_eq!(config.keepalive_interval, Some(15));
    assert_eq!(config.keepalive_max, 5);
    assert!(config.compression);

    let russh_config = config.to_russh_config();
    assert_eq!(
        russh_config.preferred.compression.as_ref(),
        [russh::compression::ZLIB, russh::compression::NONE]
    );
}

#[test]
fn test_default_address_family_is_unconstrained() {
    let config = SshConnectionConfig::default();
    assert_eq!(config.address_family, AddressFamily::Any);
    assert!(!config.address_family.is_forced());
}

#[test]
fn test_with_address_family_is_chainable_and_leaves_other_settings_alone() {
    let config = SshConnectionConfig::new()
        .with_keepalive_interval(Some(15))
        .with_keepalive_max(5)
        .with_compression(true)
        .with_address_family(AddressFamily::V6);

    assert_eq!(config.address_family, AddressFamily::V6);
    assert_eq!(config.keepalive_interval, Some(15));
    assert_eq!(config.keepalive_max, 5);
    assert!(config.compression);
}

#[test]
fn test_connection_config_resolver_applies_ssh_config_per_host() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let ssh_config = SshConfig::parse(
        r#"
Host v4node
    AddressFamily inet
    Compression yes
    ServerAliveInterval 11
    ServerAliveCountMax 2

Host v6node
    AddressFamily inet6
    Compression no
    ServerAliveInterval 22
    ServerAliveCountMax 4
"#,
    )
    .expect("valid ssh_config");

    let resolver = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(ssh_config))
        .with_yaml_keepalive_interval(Some(30))
        .with_yaml_keepalive_max(Some(3));

    let v4 = resolver.resolve_for_host("v4node");
    assert_eq!(v4.address_family, AddressFamily::V4);
    assert!(v4.compression);
    assert_eq!(v4.keepalive_interval, Some(11));
    assert_eq!(v4.keepalive_max, 2);

    let v6 = resolver.resolve_for_host("v6node");
    assert_eq!(v6.address_family, AddressFamily::V6);
    assert!(!v6.compression);
    assert_eq!(v6.keepalive_interval, Some(22));
    assert_eq!(v6.keepalive_max, 4);

    let fallback = resolver.resolve_for_host("unconfigured");
    assert_eq!(fallback.address_family, AddressFamily::Any);
    assert!(!fallback.compression);
    assert_eq!(fallback.keepalive_interval, Some(30));
    assert_eq!(fallback.keepalive_max, 3);
}

#[test]
fn test_connection_config_resolver_preserves_cli_precedence() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let ssh_config = SshConfig::parse(
        r#"
Host target
    AddressFamily inet6
    ServerAliveInterval 11
    ServerAliveCountMax 2
"#,
    )
    .expect("valid ssh_config");

    let config = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(ssh_config))
        .with_cli_keepalive_interval(Some(7))
        .with_cli_keepalive_max(Some(9))
        .with_yaml_keepalive_interval(Some(30))
        .with_yaml_keepalive_max(Some(3))
        .with_cli_address_family(Some(AddressFamily::V4))
        .resolve_for_host("target");

    assert_eq!(config.address_family, AddressFamily::V4);
    assert_eq!(config.keepalive_interval, Some(7));
    assert_eq!(config.keepalive_max, 9);
}

#[test]
fn connect_timeout_precedence_is_cli_then_ssh_config_then_default_per_host() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let resolver = |text: &str| {
        SshConnectionConfigResolver::new()
            .with_ssh_config(Some(SshConfig::parse(text).expect("valid ssh_config")))
    };
    let secs = |seconds| Some(Duration::from_secs(seconds));

    let configured = resolver("Host a\n    ConnectTimeout 5\nHost *\n    ConnectTimeout 12\n");
    let a = configured.resolve_for_host("a");
    assert_eq!(a.connect_timeout, Some(5));
    assert_eq!(a.effective_connect_timeout(None), secs(5));
    assert_eq!(
        configured
            .resolve_for_host("b")
            .effective_connect_timeout(None),
        secs(12)
    );
    assert_eq!(a.effective_connect_timeout(Some(7)), secs(7));
    assert_eq!(
        a.clone()
            .with_connect_timeout_override(Some(7))
            .effective_connect_timeout(None),
        secs(7)
    );
    assert_eq!(
        a.with_connect_timeout_override(None)
            .effective_connect_timeout(None),
        secs(5),
        "an absent CLI flag keeps the ssh_config value"
    );

    assert_eq!(
        SshConnectionConfigResolver::new()
            .resolve_for_host("a")
            .effective_connect_timeout(None),
        secs(30)
    );
    assert_eq!(
        resolver("Host other\n    ConnectTimeout 5\n")
            .resolve_for_host("a")
            .effective_connect_timeout(None),
        secs(30)
    );

    let disabled = resolver("Host a\n    ConnectTimeout 0\nHost *\n    ConnectTimeout 12\n");
    assert_eq!(
        disabled
            .resolve_for_host("a")
            .effective_connect_timeout(None),
        None,
        "ConnectTimeout 0 is a set value that disables the bound"
    );

    let none = resolver("Host a\n    ConnectTimeout none\nHost *\n    ConnectTimeout 12\n");
    assert_eq!(
        none.resolve_for_host("a").effective_connect_timeout(None),
        secs(12),
        "ConnectTimeout none must not occupy the option"
    );

    let fixed = SshConnectionConfigResolver::fixed(
        SshConnectionConfig::new().with_connect_timeout(Some(4)),
    );
    assert_eq!(fixed.resolve_for_host("a").connect_timeout, Some(4));
}

/// Accepts TCP connections and never sends an SSH identification line.
async fn silent_listener() -> (tokio::net::TcpListener, std::net::SocketAddr) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind silent listener");
    let address = listener.local_addr().expect("listener address");
    (listener, address)
}

fn hold_connections(listener: tokio::net::TcpListener) -> tokio::task::JoinHandle<usize> {
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
        held.len()
    })
}

#[tokio::test]
async fn ssh_config_connect_timeout_bounds_a_silent_server_without_cli_flag() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let (listener, address) = silent_listener().await;
    let holder = hold_connections(listener);
    let config = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(
            SshConfig::parse("Host silent\n    ConnectTimeout 1\n").expect("valid ssh_config"),
        ))
        .resolve_for_host("silent");

    let started = std::time::Instant::now();
    let error = Client::connect_with_ssh_config(
        address,
        "user",
        AuthMethod::with_password("unused"),
        ServerCheckMethod::NoCheck,
        &config,
    )
    .await
    .expect_err("a server that never sends a banner must time out");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    match error {
        super::Error::ConnectionTimeout { seconds, stage, .. } => {
            assert_eq!(seconds, 1);
            assert_eq!(stage, "banner exchange");
        }
        other => panic!("expected ConnectionTimeout, got {other:?}"),
    }
    holder.abort();
}

/// A black-holed first address must not consume the budget of the next one:
/// each address gets a fresh `ConnectTimeout`, as in OpenSSH's
/// `ssh_connect_direct`. The second address is a silent listener, so reaching
/// it shows up as a banner-exchange timeout rather than a TCP connect failure.
#[tokio::test]
async fn each_address_gets_a_fresh_connect_budget() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let (listener, second) = silent_listener().await;
    let holder = hold_connections(listener);
    let black_hole: std::net::SocketAddr = "10.255.255.1:22".parse().expect("valid address");
    let addresses = [black_hole, second];
    let config = SshConnectionConfig::new().with_connect_timeout(Some(1));

    let started = std::time::Instant::now();
    let error = Client::connect_with_ssh_config(
        &addresses[..],
        "user",
        AuthMethod::with_password("unused"),
        ServerCheckMethod::NoCheck,
        &config,
    )
    .await
    .expect_err("the silent second address never completes the handshake");
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
    assert!(
        matches!(
            error,
            super::Error::ConnectionTimeout {
                seconds: 1,
                stage: "banner exchange",
                ..
            }
        ),
        "the second address must be reached: {error:?}"
    );
    holder.abort();
}

/// A black-holed address reports the TCP connect stage. Some sandboxes reject
/// non-routable destinations at once; that is a TCP connect error, never a
/// 30-second wait.
#[tokio::test]
async fn black_holed_address_reports_the_tcp_connect_stage() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let black_hole: std::net::SocketAddr = "10.255.255.1:22".parse().expect("valid address");
    let config = SshConnectionConfig::new().with_connect_timeout(Some(1));

    let started = std::time::Instant::now();
    let error = Client::connect_with_ssh_config(
        black_hole,
        "user",
        AuthMethod::with_password("unused"),
        ServerCheckMethod::NoCheck,
        &config,
    )
    .await
    .expect_err("a black-holed address cannot connect");
    assert!(started.elapsed() < Duration::from_secs(5));
    match error {
        super::Error::ConnectionTimeout { seconds, stage, .. } => {
            assert_eq!(seconds, 1);
            assert_eq!(stage, "tcp connect");
        }
        super::Error::TcpConnect { .. } => {}
        other => panic!("expected a TCP connect timeout or failure, got {other:?}"),
    }
}

#[test]
fn auth_banner_suppression_resolves_from_quiet_cli_or_log_level() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let ssh_config =
        SshConfig::parse("Host quiet-config\n    LogLevel QUIET\nHost normal\n    LogLevel INFO\n")
            .unwrap();
    let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(ssh_config.clone()));

    assert!(
        resolver
            .resolve_for_host("quiet-config")
            .suppress_auth_banner
    );
    assert!(!resolver.resolve_for_host("normal").suppress_auth_banner);

    let quiet_cli = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(ssh_config))
        .with_cli_quiet(true);
    assert!(quiet_cli.resolve_for_host("normal").suppress_auth_banner);
}

#[test]
fn debug_log_level_enables_kex_diagnostics_without_changing_info() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let ssh_config =
        SshConfig::parse("Host debug\n    LogLevel DEBUG3\nHost normal\n    LogLevel INFO\n")
            .unwrap();
    let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(ssh_config));

    assert!(resolver.resolve_for_host("debug").emit_kex_diagnostics);
    assert!(!resolver.resolve_for_host("normal").emit_kex_diagnostics);

    let quiet_cli = resolver.with_cli_quiet(true);
    let quiet_debug = quiet_cli.resolve_for_host("debug");
    assert!(quiet_debug.suppress_auth_banner);
    assert!(!quiet_debug.emit_kex_diagnostics);
}

#[test]
fn stdio_forward_defaults_clear_forwards_but_preserves_explicit_no() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let implicit =
        SshConfig::parse("Host target\n    LocalForward 127.0.0.1:2200 example.com:22\n").unwrap();
    let implicit = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(implicit))
        .with_stdio_forward(true)
        .resolve_for_host("target");
    assert!(implicit.forwarding_plan.clear_all);
    assert!(implicit.forwarding_plan.exit_on_failure);
    assert!(implicit.forwarding_plan.parse().unwrap().is_empty());

    let explicit = SshConfig::parse(
        "Host target\n    ClearAllForwardings no\n    ExitOnForwardFailure no\n    LocalForward 127.0.0.1:2200 example.com:22\n",
    )
    .unwrap();
    let explicit = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(explicit))
        .with_stdio_forward(true)
        .resolve_for_host("target");
    assert!(!explicit.forwarding_plan.clear_all);
    assert!(!explicit.forwarding_plan.exit_on_failure);
    assert_eq!(explicit.forwarding_plan.parse().unwrap().len(), 1);
}

/// The empty-after-filter path must fail with a specific error naming the host
/// and the requested family, not the generic "could not resolve to any
/// addresses". Passing a `SocketAddr` makes the candidate list exactly one
/// address of a known family, so this exercises the real connect path in
/// `connect_with_config_inner` without any network I/O: the filter empties the
/// list and the function returns before the first `TcpStream::connect`.
#[tokio::test]
async fn test_forced_ipv6_with_no_ipv6_candidate_fails_with_specific_error() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let addr: std::net::SocketAddr = "127.0.0.1:22".parse().expect("valid IPv4 socket address");
    let config = SshConnectionConfig::new().with_address_family(AddressFamily::V6);

    let err = Client::connect_with_ssh_config(
        addr,
        "user",
        AuthMethod::with_password("unused"),
        ServerCheckMethod::NoCheck,
        &config,
    )
    .await
    .expect_err("forcing IPv6 against an IPv4-only candidate must fail");

    assert!(
        matches!(
            err,
            super::Error::NoAddressForFamily {
                family: AddressFamily::V6,
                ..
            }
        ),
        "expected NoAddressForFamily, got: {err:?}"
    );
    assert_eq!(err.to_string(), "no IPv6 address found for 127.0.0.1");
}

#[tokio::test]
async fn test_forced_ipv4_with_no_ipv4_candidate_fails_with_specific_error() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let addr: std::net::SocketAddr = "[::1]:22".parse().expect("valid IPv6 socket address");
    let config = SshConnectionConfig::new().with_address_family(AddressFamily::V4);

    let err = Client::connect_with_ssh_config(
        addr,
        "user",
        AuthMethod::with_password("unused"),
        ServerCheckMethod::NoCheck,
        &config,
    )
    .await
    .expect_err("forcing IPv4 against an IPv6-only candidate must fail");

    assert!(
        matches!(
            err,
            super::Error::NoAddressForFamily {
                family: AddressFamily::V4,
                ..
            }
        ),
        "expected NoAddressForFamily, got: {err:?}"
    );
    assert_eq!(err.to_string(), "no IPv4 address found for ::1");
}

#[test]
fn test_proxy_resolution_keeps_first_ssh_config_directive() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let command_first = SshConfig::parse(
        r#"
Host target
    ProxyCommand nc %h %p
    ProxyJump ignored.example.com
"#,
    )
    .expect("valid ssh_config");
    let config = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(command_first))
        .resolve_for_host("target");
    assert!(matches!(config.proxy_mode, Some(ProxyMode::Command(_))));

    let jump_first = SshConfig::parse(
        r#"
Host target
    ProxyJump bastion.example.com
    ProxyCommand nc %h %p
"#,
    )
    .expect("valid ssh_config");
    let config = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(jump_first))
        .resolve_for_host("target");
    assert_eq!(
        config.proxy_mode,
        Some(ProxyMode::Jump("bastion.example.com".to_string()))
    );
}

#[test]
fn test_cli_proxy_jump_overrides_ssh_config_proxy_command() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let ssh_config = SshConfig::parse(
        r#"
Host target
    ProxyCommand nc %h %p
"#,
    )
    .expect("valid ssh_config");
    let config = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(ssh_config))
        .with_cli_proxy_jump(Some("cli-bastion.example.com".to_string()))
        .resolve_for_host("target");

    assert_eq!(
        config.proxy_mode,
        Some(ProxyMode::Jump("cli-bastion.example.com".to_string()))
    );
}

#[test]
fn test_proxy_tokens_use_effective_alias_original_and_resolved_hosts() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let ssh_config = SshConfig::parse(
        r#"
Host original-host
    HostKeyAlias config-key-alias
    ProxyCommand printf '%h|%k|%n'
"#,
    )
    .expect("valid ssh_config");
    let config = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(ssh_config))
        .with_cli_host_key_alias(Some("cli-key-alias".to_string()))
        .resolve_for_host("original-host");

    assert_eq!(config.host_key_alias.as_deref(), Some("cli-key-alias"));
    let Some(ProxyMode::Command(command)) = config.proxy_mode else {
        panic!("ProxyCommand must win for original-host");
    };
    assert_eq!(
        command
            .expand("resolved.internal", 2222, "alice")
            .expect("valid proxy tokens"),
        "printf 'resolved.internal|cli-key-alias|original-host'"
    );
}

fn node_with_jump_host() -> Node {
    Node::new("target".to_string(), 22, "user".to_string())
        .with_jump_host(Some(ConfiguredJumpHost::new("yaml-bastion.example.com")))
}

#[test]
fn test_proxy_none_disables_yaml_jump_fallback() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    for directive in [
        "ProxyCommand none",
        "ProxyJump none",
        "ProxyJump direct",
        "ProxyJump DIRECT",
    ] {
        let ssh_config =
            SshConfig::parse(&format!("Host target\n    {directive}\n")).expect("valid ssh_config");
        let config = SshConnectionConfigResolver::new()
            .with_ssh_config(Some(ssh_config))
            .resolve_for_node(&node_with_jump_host());
        assert_eq!(config.proxy_mode, Some(ProxyMode::Direct));
    }
}

#[test]
fn tokens_name_the_selected_jump_hosts() {
    let config = |mode| SshConnectionConfig::new().with_proxy_mode(mode);
    for (mode, expected) in [
        (
            Some(ProxyMode::Jump("bastion".to_string())),
            Some("bastion"),
        ),
        (Some(ProxyMode::Direct), Some("")),
        (None, None),
    ] {
        assert_eq!(config(mode).jump_hosts_for_tokens(), expected);
    }
}

/// The key belongs to the jump host of the configuration file and to no other.
#[test]
fn the_key_of_a_jump_host_is_not_used_for_others() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let node = Node::new("target".to_string(), 22, "user".to_string()).with_jump_host(Some(
        ConfiguredJumpHost {
            hosts: "bastion".to_string(),
            ssh_key: Some("~/key".to_string()),
        },
    ));
    let key = |config: SshConnectionConfig, requested| {
        let hops = config.jump_hosts(requested).unwrap();
        hops.into_iter().next().unwrap().ssh_key
    };
    let resolver = SshConnectionConfigResolver::new();
    let config = resolver.resolve_for_node(&node);
    assert_eq!(key(config.clone(), None).as_deref(), Some("~/key"));
    assert_eq!(
        key(config.clone(), Some("bastion")).as_deref(),
        Some("~/key")
    );
    assert_eq!(key(config, Some("other")), None);

    let ssh_config = SshConfig::parse("Host target\n ProxyJump bastion\n").unwrap();
    for resolver in [
        resolver.clone().with_ssh_config(Some(ssh_config)),
        resolver.with_cli_proxy_jump(Some("bastion".to_string())),
    ] {
        assert_eq!(key(resolver.resolve_for_node(&node), None), None);
    }
}

#[test]
fn test_yaml_jump_is_used_only_as_proxy_fallback() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let config = SshConnectionConfigResolver::new().resolve_for_node(&node_with_jump_host());

    assert_eq!(
        config.proxy_mode,
        Some(ProxyMode::Jump("yaml-bastion.example.com".to_string()))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn test_proxy_command_routes_ssh_transport_through_child() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind proxy target");
    let proxy_port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .expect("ProxyCommand did not connect")
            .expect("accept ProxyCommand connection");
        let mut banner = [0_u8; 256];
        let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut banner))
            .await
            .expect("SSH client did not send a banner")
            .expect("read SSH client banner");
        assert!(banner[..read].starts_with(b"SSH-2.0-"));
        stream
            .write_all(b"SSH-2.0-OpenSSH_9.9\r\n")
            .await
            .expect("write test server banner");
    });

    let command = format!(
        "sh -c 'test \"$1\" = unresolvable.invalid && test \"$2\" = 2222 && test \"$3\" = alice && test \"$4\" = target-alias && test \"$5\" = key-alias && exec nc 127.0.0.1 \"$6\"' sh %h %p %r %n %k {proxy_port}"
    );
    let proxy = ProxyCommandConfig::new(command, "target-alias")
        .with_host_key_alias(Some("key-alias".to_string()));
    let config = SshConnectionConfig::new().with_proxy_mode(Some(ProxyMode::Command(proxy)));
    let connect = Client::connect_with_ssh_config(
        "unresolvable.invalid:2222",
        "alice",
        AuthMethod::with_password("unused"),
        ServerCheckMethod::NoCheck,
        &config,
    );
    let error = tokio::time::timeout(Duration::from_secs(5), connect)
        .await
        .expect("proxy-backed SSH handshake timed out")
        .expect_err("the deliberately incomplete SSH server must fail");
    assert!(
        !matches!(error, super::Error::ProxyCommandFailed { .. }),
        "proxy child should have transported the SSH banner: {error:?}"
    );
    server.await.expect("proxy target task");
}

#[cfg(unix)]
#[tokio::test]
async fn test_proxy_command_failure_is_actionable_at_connection_boundary() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let proxy = ProxyCommandConfig::new(
        "sh -c 'printf connection\\ proxy\\ failed >&2; exit 23'",
        "target-alias",
    );
    let config = SshConnectionConfig::new().with_proxy_mode(Some(ProxyMode::Command(proxy)));
    let error = Client::connect_with_ssh_config(
        "unresolvable.invalid:2222",
        "alice",
        AuthMethod::with_password("unused"),
        ServerCheckMethod::NoCheck,
        &config,
    )
    .await
    .expect_err("failed ProxyCommand must fail the connection");

    match error {
        super::Error::ProxyCommandFailed {
            command,
            status,
            stderr,
        } => {
            assert!(command.contains("exit 23"));
            assert!(status.contains("23"));
            assert_eq!(stderr, "connection proxy failed");
        }
        other => panic!("expected actionable ProxyCommand error, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_proxy_use_fdpass_is_rejected_at_connection_boundary() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let proxy = ProxyCommandConfig::new("unused", "target-alias").with_fdpass(true);
    let config = SshConnectionConfig::new().with_proxy_mode(Some(ProxyMode::Command(proxy)));
    let error = Client::connect_with_ssh_config(
        "unresolvable.invalid:2222",
        "alice",
        AuthMethod::with_password("unused"),
        ServerCheckMethod::NoCheck,
        &config,
    )
    .await
    .expect_err("ProxyUseFdpass must be rejected explicitly");

    assert!(matches!(
        error,
        super::Error::ProxyUseFdpassUnsupported { .. }
    ));
}

/// With no family forced, an unreachable address must still produce the
/// ordinary connection error rather than the new family-specific one, proving
/// the default path is unchanged.

#[tokio::test]
async fn test_unforced_family_does_not_produce_the_family_error() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    // Port 0 is never connectable, so this fails fast at the TCP layer without
    // depending on anything being reachable.
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("valid IPv4 socket address");
    let config = SshConnectionConfig::default();

    let err = Client::connect_with_ssh_config(
        addr,
        "user",
        AuthMethod::with_password("unused"),
        ServerCheckMethod::NoCheck,
        &config,
    )
    .await
    .expect_err("connecting to port 0 must fail");

    assert!(
        !matches!(err, super::Error::NoAddressForFamily { .. }),
        "the unconstrained path must never report a family mismatch, got: {err:?}"
    );
}

#[derive(Clone)]
struct CountingAddress {
    calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    result: Option<std::net::SocketAddr>,
}

impl super::ToSocketAddrsWithHostname for CountingAddress {
    fn to_socket_addrs(&self) -> std::io::Result<Vec<std::net::SocketAddr>> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.result.map(|address| vec![address]).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "synthetic DNS failure")
        })
    }

    fn hostname(&self) -> String {
        "retry.example".to_string()
    }

    fn host_port(&self) -> std::io::Result<(String, u16)> {
        Ok((
            self.hostname(),
            self.result.map_or(22, |address| address.port()),
        ))
    }
}

#[tokio::test]
async fn connection_attempts_reresolves_dns_for_each_carrier_round() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let address = CountingAddress {
        calls: std::sync::Arc::clone(&calls),
        result: None,
    };
    let config = SshConnectionConfig::new()
        .with_connection_attempts(2)
        .with_tcp_keep_alive(false);

    let error = Client::connect_with_ssh_config(
        address,
        "user",
        AuthMethod::with_password("unused"),
        ServerCheckMethod::NoCheck,
        &config,
    )
    .await
    .expect_err("both synthetic DNS rounds must fail");

    match error {
        super::Error::ConnectionAttemptsExhausted { attempts, source } => {
            assert_eq!(attempts, 2);
            assert!(matches!(*source, super::Error::DnsResolution { .. }));
        }
        other => panic!("unexpected retry error: {other:?}"),
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn connection_attempts_preserves_the_last_typed_tcp_failure() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let address = CountingAddress {
        calls: std::sync::Arc::clone(&calls),
        result: Some("127.0.0.1:0".parse().unwrap()),
    };
    let config = SshConnectionConfig::new()
        .with_connection_attempts(2)
        .with_tcp_keep_alive(false);

    let error = Client::connect_with_ssh_config(
        address,
        "user",
        AuthMethod::with_password("unused"),
        ServerCheckMethod::NoCheck,
        &config,
    )
    .await
    .expect_err("both synthetic TCP rounds must fail");

    match error {
        super::Error::ConnectionAttemptsExhausted { attempts, source } => {
            assert_eq!(attempts, 2);
            assert!(matches!(*source, super::Error::TcpConnect { port: 0, .. }));
        }
        other => panic!("unexpected retry error: {other:?}"),
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn connection_attempts_never_retries_ssh_handshake_failure() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(stream);
    });
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let address = CountingAddress {
        calls: std::sync::Arc::clone(&calls),
        result: Some(socket_addr),
    };
    let config = SshConnectionConfig::new()
        .with_connection_attempts(3)
        .with_tcp_keep_alive(false);

    let error = Client::connect_with_ssh_config(
        address,
        "user",
        AuthMethod::with_password("unused"),
        ServerCheckMethod::NoCheck,
        &config,
    )
    .await
    .expect_err("a non-SSH carrier must fail during handshake");
    server.await.unwrap();

    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(
        matches!(error, super::Error::ClosedBeforeKeyExchange { .. }),
        "post-TCP handshake failure must preserve its typed stage: {error:?}"
    );
}

#[tokio::test]
async fn tcp_keep_alive_sets_and_verifies_the_os_socket_option() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket_addr = listener.local_addr().unwrap();
    let connecting = tokio::spawn(tokio::net::TcpStream::connect(socket_addr));
    let (_server, _) = listener.accept().await.unwrap();
    let client = connecting.await.unwrap().unwrap();
    let config = SshConnectionConfig::new()
        .with_keepalive_interval(None)
        .with_tcp_keep_alive(true);
    let keepalive = config
        .to_tcp_keepalive()
        .expect("TCPKeepAlive yes must be independent of SSH keepalives");

    configure_tcp_keepalive(&client, socket_addr, &keepalive).unwrap();
    assert!(socket2::SockRef::from(&client).keepalive().unwrap());
    assert!(
        SshConnectionConfig::new()
            .with_tcp_keep_alive(false)
            .to_tcp_keepalive()
            .is_none()
    );
    // The system takes no such numbers, which used to end every connection.
    let keepalive = SshConnectionConfig::new()
        .with_keepalive_interval(Some(u64::MAX))
        .with_keepalive_max(usize::MAX)
        .to_tcp_keepalive()
        .unwrap();
    configure_tcp_keepalive(&client, socket_addr, &keepalive).unwrap();
}

#[test]
fn configured_algorithms_reach_the_russh_transport_preferences() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let ssh_config = SshConfig::parse(
        "Host target\n    Ciphers aes128-ctr\n    MACs hmac-sha2-256\n    KexAlgorithms curve25519-sha256\n    HostKeyAlgorithms ssh-ed25519\n    PubkeyAcceptedAlgorithms rsa-sha2-*\n",
    )
    .unwrap();
    let connection_config = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(ssh_config))
        .resolve_for_host("target");
    let config = connection_config.to_russh_config();

    assert_eq!(config.preferred.cipher[0].as_ref(), "aes128-ctr");
    assert_eq!(config.preferred.mac[0].as_ref(), "hmac-sha2-256");
    assert_eq!(config.preferred.kex[0].as_ref(), "curve25519-sha256");
    assert_eq!(config.preferred.key[0].as_ref(), "ssh-ed25519");
    assert_eq!(
        connection_config.pubkey_accepted_algorithms.unwrap(),
        [
            "rsa-sha2-512-cert-v01@openssh.com",
            "rsa-sha2-512",
            "rsa-sha2-256-cert-v01@openssh.com",
            "rsa-sha2-256"
        ]
    );
}

/// `hostkey-agent` restricts the client to one `*-cert-v01@openssh.com`
/// name. The KEXINIT host-key list russh writes is `host_key_certificates`
/// followed by `key`, so an explicit certificate-only policy must leave the
/// plain list empty instead of falling back to the defaults.
#[test]
fn certificate_only_host_key_algorithms_are_never_widened() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    for name in [
        "sk-ssh-ed25519-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ssh-ed25519-cert-v01@openssh.com",
    ] {
        let ssh_config =
            SshConfig::parse(&format!("Host target\n    HostKeyAlgorithms {name}\n")).unwrap();
        let config = SshConnectionConfigResolver::new()
            .with_ssh_config(Some(ssh_config))
            .resolve_for_host("target")
            .to_russh_config();
        assert!(
            config.preferred.key.is_empty(),
            "{name}: plain host keys advertised: {:?}",
            config.preferred.key
        );
        let certificates = config
            .preferred
            .host_key_certificates
            .iter()
            .map(|algorithm| algorithm.to_certificate_type().to_string())
            .collect::<Vec<_>>();
        assert_eq!(certificates, [name]);
    }

    let defaults = SshConnectionConfigResolver::new()
        .resolve_for_host("target")
        .to_russh_config();
    assert!(
        defaults
            .preferred
            .key
            .contains(&russh::keys::ssh_key::Algorithm::SkEd25519)
    );
    assert!(
        defaults
            .preferred
            .host_key_certificates
            .contains(&russh::keys::ssh_key::Algorithm::SkEcdsaSha2NistP256)
    );
}

#[test]
fn connection_attempts_rejects_zero() {
    let error = SshConfig::parse("Host target\n    ConnectionAttempts 0\n").unwrap_err();
    assert!(format!("{error:#}").contains("at least 1"));
}

#[test]
fn resolved_authentication_directives_reach_runtime_policy() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let ssh_config = SshConfig::parse(
        "Host target\n    IdentityFile ~/.ssh/config-key\n    CertificateFile ~/.ssh/config-key-cert.pub\n    IdentitiesOnly yes\n    PreferredAuthentications password,publickey\n    PubkeyAuthentication no\n    PasswordAuthentication yes\n    ChallengeResponseAuthentication no\n    HostKeyAlias alias\n    NumberOfPasswordPrompts 2\n    BatchMode yes\n    PubkeyAcceptedAlgorithms ssh-ed25519\n",
    )
    .unwrap();
    let config = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(ssh_config))
        .resolve_for_host("target");
    let policy = config.auth_policy;

    assert_eq!(policy.identity_files.len(), 1);
    assert_eq!(policy.certificate_files.len(), 1);
    assert!(policy.identities_only);
    assert_eq!(policy.preferred_authentications, ["password", "publickey"]);
    assert!(!policy.pubkey_authentication);
    assert!(policy.password_authentication);
    assert!(!policy.kbd_interactive_authentication);
    assert_eq!(policy.host_key_alias.as_deref(), Some("alias"));
    assert_eq!(policy.number_of_password_prompts, 2);
    assert!(policy.batch_mode);
    assert_eq!(policy.pubkey_accepted_algorithms.unwrap(), ["ssh-ed25519"]);
}

#[test]
fn cli_identities_precede_ssh_config_identities() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let ssh_config = SshConfig::parse("Host target\n    IdentityFile /config-key\n").unwrap();
    let policy = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(ssh_config))
        .with_cli_identity_files(vec![
            PathBuf::from("/cli-first"),
            PathBuf::from("/cli-second"),
        ])
        .resolve_for_host("target")
        .auth_policy;

    assert_eq!(
        policy.cli_identity_files,
        [PathBuf::from("/cli-first"), PathBuf::from("/cli-second")]
    );
    assert_eq!(policy.identity_files, [PathBuf::from("/config-key")]);
}

#[test]
fn authentication_yes_no_defaults_and_overrides_are_preserved() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let defaults = SshConnectionConfigResolver::new()
        .resolve_for_host("target")
        .auth_policy;
    assert!(!defaults.identities_only);
    assert!(defaults.pubkey_authentication);
    assert!(defaults.password_authentication);
    assert!(defaults.kbd_interactive_authentication);
    assert!(!defaults.batch_mode);

    let ssh_config = SshConfig::parse(
        "Host target\n    IdentitiesOnly no\n    PubkeyAuthentication yes\n    PasswordAuthentication no\n    BatchMode no\n",
    )
    .unwrap();
    let policy = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(ssh_config))
        .resolve_for_host("target")
        .auth_policy;
    assert!(!policy.identities_only);
    assert!(policy.pubkey_authentication);
    assert!(!policy.password_authentication);
    assert!(!policy.batch_mode);
}

#[test]
fn source_binding_and_ipqos_reach_the_connection_config() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let ssh_config = SshConfig::parse(
        "Host target\n    BindAddress 127.0.0.1\n    BindInterface lo\n    IPQoS ef cs1\n",
    )
    .unwrap();
    let config = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(ssh_config))
        .resolve_for_host("target");

    assert_eq!(config.bind_address.as_deref(), Some("127.0.0.1"));
    assert_eq!(config.bind_interface.as_deref(), Some("lo"));
    assert_eq!(
        config.ip_qos,
        IpQosPolicy {
            interactive: IpQosValue::Class(0xb8),
            bulk: IpQosValue::Class(0x20),
        }
    );
    assert_eq!(config.session_purpose, SessionPurpose::Bulk);
    assert_eq!(config.selected_ip_qos(), IpQosValue::Class(0x20));
    assert_eq!(
        config
            .clone()
            .with_session_purpose(SessionPurpose::Interactive)
            .selected_ip_qos(),
        IpQosValue::Class(0xb8)
    );
}

#[test]
fn forward_agent_socket_path_reaches_the_connection_config() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let ssh_config =
        SshConfig::parse("Host target\n    ForwardAgent $FORWARD_AGENT_SOCK\n").unwrap();
    let config = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(ssh_config))
        .resolve_for_host("target");

    assert_eq!(
        config.forward_agent_socket_path.as_deref(),
        Some("$FORWARD_AGENT_SOCK")
    );
}

#[tokio::test]
async fn direct_socket_binds_the_requested_loopback_source() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = listener.local_addr().unwrap();
    let client = connect_direct_socket(
        destination,
        "localhost",
        destination.port(),
        Some("127.0.0.1"),
        Some("definitely-not-an-interface"),
        IpQosValue::Class(0x20),
    )
    .await
    .unwrap();
    let (_server, peer) = listener.accept().await.unwrap();

    assert_eq!(peer.ip(), "127.0.0.1".parse::<std::net::IpAddr>().unwrap());
    assert_eq!(client.local_addr().unwrap().ip(), peer.ip());
    assert_eq!(socket2::SockRef::from(&client).tos_v4().unwrap(), 0x20);
}

#[tokio::test]
async fn nonlocal_bind_address_fails_without_unbound_fallback() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = listener.local_addr().unwrap();
    let error = connect_direct_socket(
        destination,
        "localhost",
        destination.port(),
        Some("192.0.2.123"),
        None,
        IpQosValue::None,
    )
    .await
    .unwrap_err();

    assert!(matches!(error, super::Error::SourceBind { .. }));
}

#[test]
fn incompatible_bind_address_family_is_explicit() {
    let destination = "127.0.0.1:22".parse().unwrap();
    let error = resolve_bind_address("::1", destination).unwrap_err();
    assert!(matches!(error, super::Error::BindAddressFamily { .. }));
    assert!(error.to_string().contains("no IPv4 address"));
}

#[cfg(unix)]
#[test]
fn bind_interface_selects_a_same_family_loopback_address() {
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    let interface = "lo0";
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    let interface = "lo";

    let destination = "127.0.0.1:22".parse().unwrap();
    let source = resolve_interface_address(interface, destination).unwrap();
    assert!(source.is_ipv4());
    assert!(source.ip().is_loopback());

    let error = resolve_interface_address("bssh-no-such-if", destination).unwrap_err();
    assert!(matches!(error, super::Error::BindInterface { .. }));
}

#[test]
fn ipv4_qos_sets_the_exact_tos_byte() {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    let destination = "127.0.0.1:22".parse().unwrap();
    apply_ip_qos(&socket, destination, IpQosValue::Class(0xb8)).unwrap();
    assert_eq!(socket.tos_v4().unwrap(), 0xb8);
}

#[cfg(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "fuchsia",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "illumos",
))]
#[test]
fn ipv6_qos_sets_the_exact_traffic_class_byte() {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    let destination = "[::1]:22".parse().unwrap();
    apply_ip_qos(&socket, destination, IpQosValue::Class(0x48)).unwrap();
    assert_eq!(socket.tclass_v6().unwrap(), 0x48);
}

#[test]
fn rekey_limit_reaches_the_russh_transport() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let ssh_config = SshConfig::parse("Host target\n    RekeyLimit 4K 30s\n").unwrap();
    let connection_config = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(ssh_config))
        .resolve_for_host("target");

    assert_eq!(
        connection_config.rekey_limit,
        RekeyLimit {
            data: RekeyDataLimit::Bytes(4_096),
            time: RekeyTimeLimit::Seconds(30),
        }
    );
    let limits = connection_config.to_russh_config().limits;
    assert_eq!(limits.rekey_write_limit, 4_096);
    assert_eq!(limits.rekey_read_limit, 4_096);
    assert_eq!(limits.rekey_time_limit, Duration::from_secs(30));
}

#[test]
fn rekey_limit_default_none_preserves_russh_nonce_safety_ceiling() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let ssh_config = SshConfig::parse("Host target\n    RekeyLimit default none\n").unwrap();
    let connection_config = SshConnectionConfigResolver::new()
        .with_ssh_config(Some(ssh_config))
        .resolve_for_host("target");
    let limits = connection_config.to_russh_config().limits;

    assert_eq!(limits.rekey_write_limit, 1 << 30);
    assert_eq!(limits.rekey_read_limit, 1 << 30);
    assert_eq!(limits.rekey_time_limit, Duration::MAX);
}
