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

use sha1::{Digest as _, Sha1};

use super::*;

fn node() -> Node {
    Node::new("127.0.0.1".into(), 2222, "remote".into()).with_original_host("alias".into())
}

#[test]
fn environment_requests_are_sorted_removed_bounded_and_setenv_wins() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let mut config = SshHostConfig {
        send_env: vec![
            "TEST_*".into(),
            "-TEST_*".into(),
            "TEST_A".into(),
            "TEST_B".into(),
        ],
        ..Default::default()
    };
    config.set_env.insert("TEST_A".into(), "configured".into());
    config
        .set_env
        .insert("ZZZ".into(), "${EXPAND_TEST}:%n:%p".into());
    let local = [
        (OsString::from("TEST_B"), OsString::from("second")),
        (OsString::from("TEST_DROP"), OsString::from("removed")),
        (OsString::from("TEST_A"), OsString::from("local")),
        (OsString::from("EXPAND_TEST"), OsString::from("expanded")),
    ];

    let policy = SessionPolicy::resolve_with_environment(
        &config,
        &node(),
        Some("true"),
        CliTtyMode::Default,
        false,
        local,
    )
    .unwrap();
    assert_eq!(
        policy.environment,
        [
            ("TEST_A".into(), "configured".into()),
            ("TEST_B".into(), "second".into()),
            ("ZZZ".into(), "expanded:alias:2222".into())
        ]
    );

    config.set_env.insert(
        "TOO_BIG".into(),
        "x".repeat(MAX_ENVIRONMENT_VALUE_BYTES + 1),
    );
    assert!(
        SessionPolicy::resolve(&config, &node(), Some("true"), CliTtyMode::Default, false).is_err()
    );
}

#[test]
fn remote_command_conflicts_and_session_request_kinds_are_exact() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let mut config = SshHostConfig {
        remote_command: Some("echo %n %% %h".into()),
        ..Default::default()
    };
    assert!(
        SessionPolicy::resolve(&config, &node(), Some("true"), CliTtyMode::Default, false).is_err()
    );
    let policy =
        SessionPolicy::resolve(&config, &node(), None, CliTtyMode::Default, false).unwrap();
    assert_eq!(
        policy.request,
        SessionRequest::Exec("echo alias % 127.0.0.1".into())
    );

    config.session_type = Some("subsystem".into());
    config.remote_command = Some("sftp".into());
    let policy =
        SessionPolicy::resolve(&config, &node(), None, CliTtyMode::Default, false).unwrap();
    assert_eq!(policy.request, SessionRequest::Subsystem("sftp".into()));

    config.session_type = Some("none".into());
    config.remote_command = None;
    let policy =
        SessionPolicy::resolve(&config, &node(), None, CliTtyMode::Default, false).unwrap();
    assert_eq!(policy.request, SessionRequest::None);

    config.session_type = Some("default".into());
    config.remote_command = Some("NoNe".into());
    let policy = SessionPolicy::resolve(
        &config,
        &node(),
        Some("scp -f file"),
        CliTtyMode::Default,
        false,
    )
    .unwrap();
    assert_eq!(policy.request, SessionRequest::Exec("scp -f file".into()));
}

#[test]
fn request_tty_obeys_cli_precedence_and_config_modes() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let mut config = SshHostConfig {
        request_tty: Some("force".into()),
        ..Default::default()
    };
    assert!(
        !SessionPolicy::resolve(&config, &node(), None, CliTtyMode::Disable, true)
            .unwrap()
            .request_pty
    );
    config.request_tty = Some("no".into());
    assert!(
        SessionPolicy::resolve(&config, &node(), Some("true"), CliTtyMode::Force, false)
            .unwrap()
            .request_pty
    );
    config.request_tty = Some("yes".into());
    assert!(
        !SessionPolicy::resolve(&config, &node(), Some("true"), CliTtyMode::Default, false)
            .unwrap()
            .request_pty
    );
    config.request_tty = Some("auto".into());
    assert!(
        SessionPolicy::resolve(&config, &node(), None, CliTtyMode::Default, true)
            .unwrap()
            .request_pty
    );
}

#[test]
fn only_a_terminal_that_was_asked_for_is_required() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let policy = |request_tty: Option<&str>, tty| {
        let config = SshHostConfig {
            request_tty: request_tty.map(str::to_string),
            ..Default::default()
        };
        SessionPolicy::resolve(&config, &node(), None, tty, true).unwrap()
    };
    for (request_tty, tty, required) in [
        (None, CliTtyMode::Default, false),
        (Some("auto"), CliTtyMode::Default, false),
        (Some("yes"), CliTtyMode::Default, true),
        (Some("force"), CliTtyMode::Default, true),
        (None, CliTtyMode::Force, true),
    ] {
        let policy = policy(request_tty, tty);
        assert!(policy.request_pty);
        assert_eq!(policy.pty_required, required, "{request_tty:?} {tty:?}");
    }
    assert!(!policy(Some("force"), CliTtyMode::Disable).pty_required);
}

#[test]
fn stdin_null_disables_automatic_pty_but_not_forced_pty() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let config = SshHostConfig {
        stdin_null: Some(true),
        request_tty: Some("yes".into()),
        ..Default::default()
    };
    let policy = SessionPolicy::resolve(&config, &node(), None, CliTtyMode::Default, true).unwrap();
    assert!(policy.stdin_null);
    assert!(!policy.request_pty);

    let forced = SessionPolicy::resolve(&config, &node(), None, CliTtyMode::Force, true).unwrap();
    assert!(forced.stdin_null);
    assert!(forced.request_pty);
}

#[test]
fn forward_agent_is_an_explicit_session_policy_independent_of_authentication() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let enabled = SessionPolicy::resolve(
        &SshHostConfig {
            forward_agent: Some(true),
            ..Default::default()
        },
        &node(),
        Some("true"),
        CliTtyMode::Default,
        false,
    )
    .unwrap();
    assert!(enabled.forward_agent);

    let disabled = SessionPolicy::resolve(
        &SshHostConfig::default(),
        &node(),
        Some("true"),
        CliTtyMode::Default,
        false,
    )
    .unwrap();
    assert!(!disabled.forward_agent);
}

#[test]
fn session_purpose_tracks_the_resolved_pty_policy() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let interactive = SessionPolicy::resolve(
        &SshHostConfig {
            request_tty: Some("force".into()),
            ..Default::default()
        },
        &node(),
        Some("true"),
        CliTtyMode::Default,
        false,
    )
    .unwrap();
    assert_eq!(
        interactive.purpose(),
        crate::ssh::SessionPurpose::Interactive
    );

    let bulk = SessionPolicy::resolve(
        &SshHostConfig::default(),
        &node(),
        Some("true"),
        CliTtyMode::Default,
        false,
    )
    .unwrap();
    assert_eq!(bulk.purpose(), crate::ssh::SessionPurpose::Bulk);
}

#[cfg(unix)]
#[tokio::test]
async fn local_command_runs_once_if_permitted() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let denied = SshHostConfig {
        permit_local_command: Some(false),
        local_command: Some("exit 99".into()),
        ..Default::default()
    };
    let policy =
        SessionPolicy::resolve(&denied, &node(), Some("true"), CliTtyMode::Default, false).unwrap();
    assert_eq!(policy.local_command, None);
    policy.run_local_command().await;

    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("marker");
    let config = SshHostConfig {
        permit_local_command: Some(true),
        local_command: Some(format!("printf x >> {}", marker.display())),
        ..Default::default()
    };
    let policy =
        SessionPolicy::resolve(&config, &node(), Some("true"), CliTtyMode::Default, false).unwrap();
    policy.run_local_command().await;
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "x");
}

/// `-N` for a host whose block has a `RemoteCommand`, such as one for tmux.
#[test]
fn a_configured_command_does_not_count_without_a_session() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let config = SshHostConfig {
        remote_command: Some("tmux attach".into()),
        session_type: Some("none".into()),
        ..Default::default()
    };
    let resolve =
        |command| SessionPolicy::resolve(&config, &node(), command, CliTtyMode::Default, true);
    assert_eq!(resolve(None).unwrap().request, SessionRequest::None);
    assert!(resolve(Some("true")).is_err());
}

#[test]
fn environment_name_value_and_request_count_bounds_are_enforced() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    assert!(validate_environment("BAD=NAME", "value").is_err());
    assert!(validate_environment(&"N".repeat(MAX_ENVIRONMENT_NAME_BYTES + 1), "value").is_err());
    assert!(validate_environment("NAME", &"v".repeat(MAX_ENVIRONMENT_VALUE_BYTES + 1)).is_err());

    let mut config = SshHostConfig {
        send_env: vec!["BAD=PATTERN".into()],
        ..Default::default()
    };
    assert!(
        SessionPolicy::resolve_with_environment(
            &config,
            &node(),
            Some("true"),
            CliTtyMode::Default,
            false,
            [],
        )
        .is_err()
    );

    config.send_env = vec!["BOUND_*".into()];
    let local = (0..=MAX_ENVIRONMENT_REQUESTS).map(|index| {
        (
            OsString::from(format!("BOUND_{index}")),
            OsString::from("value"),
        )
    });
    assert!(
        SessionPolicy::resolve_with_environment(
            &config,
            &node(),
            Some("true"),
            CliTtyMode::Default,
            false,
            local,
        )
        .is_err()
    );
}

#[test]
fn directive_token_sets_jump_hash_and_setenv_dollar_expansion_are_exact() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let jump_spec = "first,jump@example.net:2200";
    let mut config = SshHostConfig {
        proxy_jump: Some("ignored-config-jump".into()),
        remote_command: Some("%C|%d|%h|%i|%j|%k|%L|%l|%n|%p|%r|%u|%%".into()),
        ..Default::default()
    };
    let policy = SessionPolicy::resolve_with_jump_spec(
        &config,
        &node(),
        None,
        CliTtyMode::Default,
        false,
        Some(jump_spec),
    )
    .unwrap();
    let SessionRequest::Exec(expanded) = policy.request else {
        panic!("RemoteCommand must select an exec request");
    };
    let fields = expanded.split('|').collect::<Vec<_>>();
    assert_eq!(fields.len(), 13);
    assert_eq!(fields[2], "127.0.0.1");
    assert_eq!(fields[4], "example.net");
    assert_eq!(fields[5], "alias");
    assert_eq!(fields[8], "alias");
    assert_eq!(fields[9], "2222");
    assert_eq!(fields[10], "remote");
    assert_eq!(fields[12], "%");

    let local_host = whoami::hostname().unwrap_or_else(|_| "localhost".to_string());
    let mut digest = Sha1::new();
    digest.update(local_host.as_bytes());
    digest.update(b"127.0.0.1");
    digest.update(b"2222");
    digest.update(b"remote");
    digest.update(b"example.net");
    let expected_hash = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(fields[0], expected_hash);

    for invalid in ["echo %H", "echo %T"] {
        config.remote_command = Some(invalid.into());
        assert!(
            SessionPolicy::resolve(&config, &node(), None, CliTtyMode::Default, false).is_err()
        );
    }

    config.remote_command = None;
    config.permit_local_command = Some(true);
    config.local_command = Some("echo %C %d %h %i %j %k %L %l %n %p %r %T %u %%".into());
    let policy = SessionPolicy::resolve_with_jump_spec(
        &config,
        &node(),
        Some("true"),
        CliTtyMode::Default,
        false,
        Some(jump_spec),
    )
    .unwrap();
    let local = policy.local_command.unwrap();
    assert!(local.contains(" example.net "));
    assert!(local.contains(" NONE "));
    assert!(local.ends_with(" %"));

    config.local_command = Some("echo %H".into());
    assert!(
        SessionPolicy::resolve(&config, &node(), Some("true"), CliTtyMode::Default, false).is_err()
    );

    config.local_command = None;
    config.permit_local_command = None;
    config
        .set_env
        .insert("EXPANDED".into(), "%C|%j|${SOURCE_VALUE}|%%".into());
    let policy = SessionPolicy::resolve_with_environment_and_jump_spec(
        &config,
        &node(),
        Some("true"),
        CliTtyMode::Default,
        false,
        Some(jump_spec),
        [(
            OsString::from("SOURCE_VALUE"),
            OsString::from("from-environment"),
        )],
    )
    .unwrap();
    assert_eq!(
        policy.environment,
        [(
            "EXPANDED".into(),
            format!("{expected_hash}|example.net|from-environment|%")
        )]
    );

    for invalid in ["%H", "%T"] {
        config
            .set_env
            .insert("EXPANDED".into(), invalid.to_string());
        assert!(
            SessionPolicy::resolve_with_environment_and_jump_spec(
                &config,
                &node(),
                Some("true"),
                CliTtyMode::Default,
                false,
                Some(jump_spec),
                [],
            )
            .is_err()
        );
    }
}

#[test]
fn expanded_shell_values_and_command_size_remain_bounded() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let mut config = SshHostConfig {
        remote_command: Some("echo %h".into()),
        ..Default::default()
    };
    let unsafe_node = Node::new("bad;host".into(), 22, "remote".into());
    assert!(
        SessionPolicy::resolve(&config, &unsafe_node, None, CliTtyMode::Default, false)
            .unwrap_err()
            .to_string()
            .contains("Unsafe effective host")
    );

    config.remote_command = Some("echo %x".into());
    assert!(SessionPolicy::resolve(&config, &node(), None, CliTtyMode::Default, false).is_err());
    config.remote_command = Some("x".repeat(MAX_EXPANDED_COMMAND_BYTES + 1));
    assert!(SessionPolicy::resolve(&config, &node(), None, CliTtyMode::Default, false).is_err());
}

#[cfg(unix)]
#[test]
fn local_command_rejects_spaced_remote_user_before_shell_execution() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("remote-user-injection");
    let hostile_node = Node::new(
        "127.0.0.1".into(),
        22,
        format!("touch {}", marker.display()),
    );
    let config = SshHostConfig {
        permit_local_command: Some(true),
        local_command: Some("%r".into()),
        ..Default::default()
    };

    let error = SessionPolicy::resolve(
        &config,
        &hostile_node,
        Some("true"),
        CliTtyMode::Default,
        false,
    )
    .expect_err("whitespace in a raw LocalCommand token must fail closed");
    assert!(error.to_string().contains("Unsafe remote user"));
    assert!(!marker.exists());
}

#[test]
fn escape_characters_are_those_of_openssh() {
    for (value, byte) in [
        ("~", Some(b'~')),
        ("^A", Some(1)),
        ("^a", Some(1)),
        ("^]", Some(0x1d)),
        ("^", Some(b'^')),
        ("none", None),
    ] {
        assert_eq!(value.parse::<EscapeChar>().unwrap().byte(), byte, "{value}");
    }
    for value in ["", "ab", "^1", "NONE", "\u{e9}"] {
        let error = value.parse::<EscapeChar>().unwrap_err().to_string();
        assert!(error.starts_with("Bad escape character"), "{error}");
    }
}
