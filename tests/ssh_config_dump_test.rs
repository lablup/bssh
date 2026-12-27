// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

use std::path::Path;
use std::process::{Command, Output};

use tempfile::tempdir;

mod fs {
    pub use std::fs::read_to_string;

    pub fn write(
        path: impl AsRef<std::path::Path>,
        contents: impl AsRef<[u8]>,
    ) -> std::io::Result<()> {
        std::fs::write(&path, contents)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
}

fn run(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bssh"))
        .env_remove("BSSH_PDSH_COMPAT")
        .env_remove("RUST_LOG")
        .args(arguments)
        .output()
        .expect("bssh should run")
}

fn path(path: &Path) -> &str {
    path.to_str().expect("temporary path should be UTF-8")
}

#[test]
fn dump_exits_without_proxy_agent_prompt_or_connection_side_effects() {
    let directory = tempdir().expect("temporary directory should be created");
    let config = directory.path().join("config");
    let marker = directory.path().join("proxy-ran");
    fs::write(
        &config,
        format!(
            "Host target\n  HostName does-not-resolve.invalid\n  ProxyCommand sh -c 'touch {}'\n  IdentityAgent /missing/agent.sock\n  BatchMode no\n",
            marker.display()
        ),
    )
    .expect("config should be written");

    let output = run(&["-G", "-F", path(&config), "target"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!marker.exists(), "ProxyCommand must not execute in -G mode");
    let stdout = String::from_utf8(output.stdout).expect("stdout should be UTF-8");
    assert!(stdout.contains("hostname does-not-resolve.invalid\n"));
    assert!(stdout.contains("identityagent /missing/agent.sock\n"));
}

#[cfg(target_os = "macos")]
#[test]
fn use_keychain_is_reported_as_runtime_supported() {
    let directory = tempdir().expect("temporary directory should be created");
    let config = directory.path().join("config");
    fs::write(&config, "Host target\n  UseKeychain yes\n").expect("config should be written");

    let output = run(&["-G", "-F", path(&config), "target"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "runtime-supported UseKeychain emitted a diagnostic: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("usekeychain yes\n"));
}

#[test]
fn match_and_include_restore_parent_scope_for_destination() {
    let directory = tempdir().expect("temporary directory should be created");
    let config = directory.path().join("config");
    let included = directory.path().join("target.conf");
    fs::write(&included, "User included\nHost other\n  Port 9\n")
        .expect("include should be written");
    fs::write(
        &config,
        format!(
            "Host target\n  Include {}/%h.conf\n  Port 2200\nMatch user=included originalhost=target # comment\n  IPQoS cs1\n",
            directory.path().display()
        ),
    )
    .expect("config should be written");

    let output = run(&["-GF", path(&config), "target"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("stdout should be UTF-8");
    assert!(stdout.contains("user included\n"));
    assert!(stdout.contains("port 2200\n"));
    assert!(stdout.contains("ipqos cs1 cs1\n"));
}

#[test]
fn explicit_log_receives_success_warnings_and_fatal_errors() {
    let directory = tempdir().expect("temporary directory should be created");
    let warning_config = directory.path().join("warning.conf");
    let warning_log = directory.path().join("warning.log");
    fs::write(&warning_config, "Host *\n  TunnelDevice 1:2\n")
        .expect("warning config should be written");
    let warning = run(&[
        "-G",
        "-E",
        path(&warning_log),
        "-F",
        path(&warning_config),
        "host",
    ]);
    assert!(warning.status.success());
    assert!(warning.stderr.is_empty());
    assert!(String::from_utf8_lossy(&warning.stdout).contains("tunneldevice 1:2\n"));
    assert!(
        fs::read_to_string(&warning_log)
            .expect("warning log should exist")
            .contains("Unsupported SSH config option 'tunneldevice'")
    );

    let root_config = directory.path().join("invalid.conf");
    let child_config = directory.path().join("invalid-child.conf");
    let error_log = directory.path().join("error.log");
    fs::write(
        &root_config,
        format!("Include {}\n", child_config.display()),
    )
    .expect("root config should be written");
    fs::write(&child_config, "Junk yes\n").expect("child config should be written");
    let invalid = run(&[
        "-G",
        "-E",
        path(&error_log),
        "-F",
        path(&root_config),
        "host",
    ]);
    assert!(!invalid.status.success());
    assert!(invalid.stderr.is_empty());
    assert!(
        fs::read_to_string(&error_log)
            .expect("error log should exist")
            .contains("Unknown SSH config option 'junk'")
    );
}

#[test]
fn user_precedence_matches_openssh_second_argv_pass() {
    let cases: &[(&[&str], &str)] = &[
        (
            &["-GF", "none", "-o", "user=foo", "-l", "bar", "baz@host"],
            "foo",
        ),
        (
            &["-GF", "none", "-lbar", "baz@host", "user=foo", "baz@host"],
            "bar",
        ),
        (
            &[
                "-GF", "none", "baz@host", "-o", "user=foo", "-l", "bar", "baz@host",
            ],
            "baz",
        ),
    ];
    for (arguments, expected) in cases {
        let output = run(arguments);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("stdout should be UTF-8");
        assert!(stdout.contains(&format!("user {expected}\n")));
    }
}

#[test]
fn stdio_forward_sets_clear_all_forwardings_unless_explicitly_overridden() {
    let implicit = run(&["-GF", "none", "-W", "localhost:9", "host"]);
    assert!(implicit.status.success());
    assert!(String::from_utf8_lossy(&implicit.stdout).contains("clearallforwardings yes\n"));
    assert!(String::from_utf8_lossy(&implicit.stdout).contains("exitonforwardfailure yes\n"));

    let explicit = run(&[
        "-GF",
        "none",
        "-W",
        "localhost:9",
        "-o",
        "ClearAllForwardings=no",
        "host",
    ]);
    assert!(explicit.status.success());
    assert!(String::from_utf8_lossy(&explicit.stdout).contains("clearallforwardings no\n"));

    let directory = tempdir().unwrap();
    let config = directory.path().join("config");
    fs::write(
        &config,
        "Host *\n    ClearAllForwardings no\n    ExitOnForwardFailure no\n",
    )
    .unwrap();
    let from_file = run(&["-GF", path(&config), "-W", "localhost:9", "host"]);
    assert!(from_file.status.success());
    let stdout = String::from_utf8_lossy(&from_file.stdout);
    assert!(stdout.contains("clearallforwardings no\n"));
    assert!(stdout.contains("exitonforwardfailure no\n"));
}

#[test]
fn direct_argv_values_keep_spaces_hashes_and_quotes() {
    let output = run(&[
        "-GF",
        "none",
        "-i",
        "/tmp/a b#c",
        "-S",
        "/tmp/control 'quoted' #socket",
        "-B",
        "a b#c",
        "host",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(r#"identityfile "/tmp/a b#c""#));
    assert!(stdout.contains(r#"controlpath "/tmp/control \'quoted\' #socket""#));
    assert!(stdout.contains(r#"bindinterface "a b#c""#));
}

#[test]
fn unbracketed_ipv6_destination_matches_ssh_config_dump_shape() {
    let output = run(&["-GF", "none", "deploy@::1"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("host ::1\n"));
    assert!(stdout.contains("hostname ::1\n"));
    assert!(stdout.contains("user deploy\n"));
}

#[test]
fn terminal_version_and_query_preempt_config_dump_without_destination() {
    let version = run(&["-VG", "-Z"]);
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stderr).starts_with("bssh_"));
    assert!(version.stdout.is_empty());

    let query = run(&["-GQ", "cipher", "-Z"]);
    assert!(query.status.success());
    assert!(!query.stdout.is_empty());
    assert!(query.stderr.is_empty());

    let invalid = run(&["-GQ", "definitely-invalid"]);
    assert_eq!(invalid.status.code(), Some(255));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("Unsupported query"));
}

#[test]
fn include_expands_environment_and_repeated_host_tokens() {
    let directory = tempdir().expect("temporary directory should be created");
    let included = directory.path().join("hosthost.conf");
    let config = directory.path().join("config");
    fs::write(&included, "Host host\n  Port 2202\n").expect("include should be written");
    fs::write(&config, "Include ${REAL_FILE}/%h%h.conf\n").expect("config should be written");

    let output = Command::new(env!("CARGO_BIN_EXE_bssh"))
        .env_remove("BSSH_PDSH_COMPAT")
        .env_remove("RUST_LOG")
        .env("REAL_FILE", directory.path())
        .args(["-GF", path(&config), "host"])
        .output()
        .expect("bssh should run");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("port 2202\n"));
}

#[test]
fn inactive_include_scopes_validate_but_do_not_apply_values() {
    let directory = tempdir().expect("temporary directory should be created");
    let config = directory.path().join("config");
    let included = directory.path().join("included.conf");
    fs::write(
        &included,
        "Host d\n  HostName ddd\nHost e\n  HostName eee\nMatch all\n  HostName xxxx\n",
    )
    .expect("include should be written");
    fs::write(
        &config,
        format!(
            "Host d\n  HostName dd\nHost e\n  HostName ee\n  Include {}\nHost n\n  Include {}\n",
            included.display(),
            included.display()
        ),
    )
    .expect("config should be written");

    for (host, expected) in [("d", "dd"), ("e", "ee"), ("x", "x")] {
        let output = run(&["-GF", path(&config), host]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(&format!("hostname {expected}\n")),
            "unexpected output for {host}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[test]
fn raw_dump_dispatch_treats_bssh_subcommand_names_as_destinations() {
    for destination in ["list", "upload", "download", "ping"] {
        let output = run(&["-GF", "none", destination]);
        assert!(
            output.status.success(),
            "{destination}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains(&format!("host {destination}\n")));
    }
}

#[test]
fn normal_mode_stdio_forward_connection_failure_is_ssh_level_and_stdout_clean() {
    let output = run(&["-W", "localhost:22", "host"]);
    assert_eq!(output.status.code(), Some(255));
    assert!(output.stdout.is_empty());
}

#[test]
fn raw_dump_errors_use_status_255_and_post_destination_log_sink() {
    for arguments in [
        vec!["-GF", "none", "-Z", "host"],
        vec!["-GF", "none", "host", "-Z", "value"],
    ] {
        let output = run(&arguments);
        assert_eq!(output.status.code(), Some(255));
    }

    let directory = tempdir().unwrap();
    let log = directory.path().join("argv-error.log");
    let output = run(&["-GF", "none", "host", "-Z", "-E", path(&log)]);
    assert_eq!(output.status.code(), Some(255));
    assert!(output.stderr.is_empty());
    assert!(
        fs::read_to_string(log)
            .unwrap()
            .contains("Unknown option '-Z'")
    );
}

#[test]
fn stdio_forward_validates_ipv6_ports_and_services_without_dns() {
    for target in ["[::1]:22", "[fe80::1%eth0]:22", "host:ssh", "host:22"] {
        let output = run(&["-GF", "none", "-W", target, "host"]);
        assert!(
            output.status.success(),
            "{target}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    for target in [
        "::1:22",
        "[fe80::1%a b]:22",
        "host:0",
        "host:definitely-not-a-service",
    ] {
        let output = run(&["-GF", "none", "-W", target, "host"]);
        assert_eq!(output.status.code(), Some(255), "{target}");
    }
}

#[test]
fn direct_algorithm_and_inverse_flags_have_openssh_priority() {
    for arguments in [
        [
            "-GF",
            "none",
            "-o",
            "Ciphers=aes256-ctr",
            "-c",
            "aes128-ctr",
            "host",
        ],
        [
            "-GF",
            "none",
            "-c",
            "aes128-ctr",
            "-o",
            "Ciphers=aes256-ctr",
            "host",
        ],
    ] {
        let output = run(&arguments);
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("ciphers aes128-ctr\n"));
    }
    for (flags, expected) in [("-GtT", "no"), ("-GTt", "yes")] {
        let output = run(&["-F", "none", flags, "host"]);
        assert!(output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(&format!("requesttty {expected}\n"))
        );
    }
}

/// All of them separate the keyword from its values, in every kind of line.
#[test]
fn tabs_and_spaces_around_an_equals_sign_change_nothing() {
    let directory = tempdir().expect("temporary directory should be created");
    let config = directory.path().join("config");
    let included = directory.path().join("included");
    for sep in [" ", "\t", "=", " = ", "\t=\t"] {
        fs::write(&included, format!("Port{sep}77\n")).unwrap();
        let include = format!(
            "  Include{sep}{}\nHost{sep}*\n  Port{sep}22",
            path(&included)
        );
        for (lines, port) in [
            (format!("Host{sep}node\n{include}"), 77),
            (format!("Host{sep}other\n{include}"), 22),
            (format!("Match{sep}host node\n{include}"), 77),
            (format!("Match{sep}host other\n{include}"), 22),
            (format!("Match{sep}all\n{include}"), 77),
            // In effect in the second pass only, when the port is known.
            (format!("Match{sep}final\n{include}"), 22),
            (
                format!("HostName{sep}a.b\nUser{sep}u\nMatch{sep}host a.b user u\n{include}"),
                77,
            ),
        ] {
            fs::write(&config, &lines).unwrap();
            let output = run(&["-G", "-F", path(&config), "node"]);
            let stdout = String::from_utf8(output.stdout).unwrap();
            let errors = String::from_utf8(output.stderr).unwrap();
            let expected = format!("\nport {port}\n");
            assert!(stdout.contains(&expected), "{lines:?}: {stdout}{errors}");
        }
    }
}

#[test]
fn include_requires_an_exact_keyword_and_a_path() {
    let directory = tempdir().unwrap();
    for (name, content) in [
        ("bare", "Include\n"),
        ("prefix-space", "Included yes\n"),
        ("prefix-equals", "Included=yes\n"),
    ] {
        let config = directory.path().join(name);
        fs::write(&config, content).unwrap();
        let output = run(&["-GF", path(&config), "host"]);
        assert_eq!(output.status.code(), Some(255), "{name}");
    }
}

#[test]
#[cfg(unix)]
fn match_exec_shows_only_the_error_output_of_its_command() {
    let directory = tempdir().unwrap();
    let config = directory.path().join("config");
    fs::write(
        &config,
        concat!(
            "Match exec=\"dd if=/dev/zero bs=1024 count=128 2>/dev/null; ",
            "echo message >&2; false || true\"\n",
            "    User shell-selected\n"
        ),
    )
    .unwrap();

    let output = run(&["-GF", path(&config), "host"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stderr), "message\n");
    assert!(!output.stdout.contains(&0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("user shell-selected\n"));
}

/// The tag, the command and the session type of the command line count.
#[test]
fn match_lines_see_the_session_of_the_command_line() {
    let directory = tempdir().expect("temporary directory should be created");
    let config = directory.path().join("config");
    fs::write(
        &config,
        "Match tagged work\n Port 1\nMatch command \"uname -a\" sessiontype exec\n Port 2\nMatch sessiontype none\n Port 3\nMatch sessiontype shell\n Port 4\nMatch all\n Tag late\nMatch tagged late\n User late\n",
    )
    .expect("config should be written");
    for (arguments, port, is_late) in [
        (&["-P", "work", "target"][..], 1, false),
        (&["-Pwork", "target"], 1, false),
        (&["--tag=work", "target"], 1, false),
        (&["target", "-P", "work", "uname", "-a"], 1, false),
        (&["-P", "", "target", "uname", "-a"], 2, false),
        (&["target", "uname", "-a"], 2, true),
        (&["target", "uname"], 22, true),
        (&["-W", "x:1", "target"], 3, true),
        (&["-N", "target"], 3, true),
        (&["target"], 4, true),
    ] {
        let output = run(&[&["-G", "-F", path(&config)], arguments].concat());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        assert!(
            stdout.contains(&format!("\nport {port}\n")),
            "{arguments:?}: {stdout}"
        );
        assert_eq!(stdout.contains("user late\n"), is_late, "{arguments:?}");
        // OpenSSH also shows the type that the options select.
        let has_no_session = ["-W", "-N"].contains(&arguments[0]);
        assert_eq!(
            stdout.contains("\nsessiontype none\n"),
            has_no_session,
            "{arguments:?}: {stdout}"
        );
    }
}

#[test]
fn setenv_and_path_keywords_expand_at_their_openssh_dump_stages() {
    let directory = tempdir().unwrap();
    let config = directory.path().join("config");
    let reparsed = directory.path().join("dumped-config");
    fs::write(
        &config,
        concat!(
            "Host target\n",
            "    HostName final.example\n",
            "    SetEnv HOST=%h ENV=${BSSH_TEST_SETENV} ",
            "LITERAL=$${BSSH_LITERAL}\n",
            "    IdentityFile ~/.ssh/%h-key\n",
            "    CertificateFile ~/.ssh/%h-cert.pub\n",
            "    UserKnownHostsFile ~/.ssh/%h-known-hosts\n"
        ),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_bssh"))
        .env_remove("BSSH_PDSH_COMPAT")
        .env_remove("RUST_LOG")
        .env("BSSH_TEST_SETENV", "expanded-value")
        .args(["-GF", path(&config), "target"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let home = std::env::var("HOME").unwrap();
    assert!(stdout.contains("setenv HOST=final.example\n"));
    assert!(stdout.contains("setenv ENV=expanded-value\n"));
    assert!(stdout.contains("setenv LITERAL=$${BSSH_LITERAL}\n"));
    assert!(stdout.contains("identityfile ~/.ssh/%h-key\n"));
    assert!(stdout.contains("certificatefile ~/.ssh/%h-cert.pub\n"));
    assert!(stdout.contains(&format!(
        "userknownhostsfile {home}/.ssh/final.example-known-hosts\n"
    )));

    fs::write(&reparsed, stdout.as_bytes()).unwrap();
    let second = Command::new(env!("CARGO_BIN_EXE_bssh"))
        .env_remove("BSSH_PDSH_COMPAT")
        .env_remove("RUST_LOG")
        .env("BSSH_TEST_SETENV", "expanded-value")
        .args(["-GF", path(&reparsed), "target"])
        .output()
        .unwrap();
    assert!(second.status.success());
    // As in OpenSSH, each variable has a line, and only the first line counts.
    let others = |dump: &str| {
        let lines = dump.lines().filter(|line| !line.starts_with("setenv"));
        lines.map(str::to_string).collect::<Vec<_>>()
    };
    let second = String::from_utf8(second.stdout).unwrap();
    assert_eq!(others(&second), others(&stdout));
}

#[test]
fn explicit_config_relative_includes_anchor_to_home_ssh() {
    let directory = tempdir().unwrap();
    let home = directory.path().join("home");
    let ssh = home.join(".ssh");
    let elsewhere = directory.path().join("elsewhere");
    std::fs::create_dir_all(&ssh).unwrap();
    std::fs::create_dir_all(&elsewhere).unwrap();
    fs::write(ssh.join("first.conf"), "Include nested.conf\n").unwrap();
    fs::write(ssh.join("nested.conf"), "User anchored\n").unwrap();
    fs::write(elsewhere.join("nested.conf"), "User wrong\n").unwrap();
    let config = elsewhere.join("config");
    fs::write(&config, "Include first.conf\n").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_bssh"))
        .env_remove("BSSH_PDSH_COMPAT")
        .env_remove("RUST_LOG")
        .env("HOME", &home)
        .args(["-GF", path(&config), "host"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("user anchored\n"));
}

#[test]
fn cli_hostname_and_user_drive_streaming_include_and_match_selection() {
    let directory = tempdir().unwrap();
    let home = directory.path().join("home");
    let ssh = home.join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    fs::write(ssh.join("effective.example.conf"), "ConnectionAttempts 4\n").unwrap();
    fs::write(ssh.join("user.conf"), "Port 2202\n").unwrap();
    let config = directory.path().join("config");
    fs::write(
        &config,
        "Include %h.conf\nMatch user cli-user\n    Include user.conf\n",
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_bssh"))
        .env_remove("BSSH_PDSH_COMPAT")
        .env_remove("RUST_LOG")
        .env("HOME", &home)
        .args([
            "-GF",
            path(&config),
            "-o",
            "HostName=effective.example",
            "-l",
            "cli-user",
            "alias",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("hostname effective.example\n"));
    assert!(stdout.contains("user cli-user\n"));
    assert!(stdout.contains("connectionattempts 4\n"));
    assert!(stdout.contains("port 2202\n"));
}

/// `files_of_common_systems_apply_to_all_hosts` covers the default files. These
/// keywords of the same systems are not in them.
#[test]
fn keywords_of_distributions_do_not_end_the_dump() {
    let directory = tempdir().unwrap();
    let config = directory.path().join("config");
    fs::write(
        &config,
        "Host *
    ProtocolKeepAlives 5
    SetupTimeOut 5
    UseBlacklistedKeys no
    AppleMultiPath no
    RSAMinSize 3072
",
    )
    .unwrap();
    let output = run(&["-GF", path(&config), "host"]);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{errors}");
    assert!(!errors.contains("Unknown"), "{errors}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in [
        "protocolkeepalives 5\n",
        "setuptimeout 5\n",
        // The current name.
        "requiredrsasize 3072\n",
    ] {
        assert!(stdout.contains(line), "{line}: {stdout}");
    }

    // Nobody knows this one.
    fs::write(&config, "Host *\n    GSSAPINonsense yes\n").unwrap();
    let output = run(&["-GF", path(&config), "host"]);
    assert_eq!(output.status.code(), Some(255));
}

/// As in OpenSSH, a value below 1024 is no error, and is shown as it was given.
#[test]
fn a_required_rsa_size_is_shown_as_given() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config");
    fs::write(&config, "Host *\n    Compression no\n").unwrap();
    let output = run(&["-GF", path(&config), "host"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("requiredrsasize 1024\n"), "{stdout}");

    for value in ["0", "512", "2048", "99999", "2147483647"] {
        fs::write(
            &config,
            format!("Host *\n    RequiredRSASize {value}\n    RequiredRSASize 4096\n"),
        )
        .unwrap();
        let option = format!("RequiredRSASize={value}");
        for args in [
            &["-GF", path(&config), "host"][..],
            &["-GF", "none", "-o", &option, "host"],
        ] {
            let output = run(args);
            let errors = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{args:?}: {errors}");
            assert_eq!(errors, "", "{args:?}");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let expected = format!("requiredrsasize {value}\n");
            assert!(stdout.contains(&expected), "{args:?}: {stdout}");
        }
    }

    for value in ["-1", "2147483648", "abc", "2048bits", ""] {
        fs::write(&config, format!("Host *\n    RequiredRSASize {value}\n")).unwrap();
        let output = run(&["-GF", path(&config), "host"]);
        assert_eq!(output.status.code(), Some(255), "{value:?}");
        let errors = String::from_utf8_lossy(&output.stderr).to_lowercase();
        for part in ["requiredrsasize", "line 2"] {
            assert!(errors.contains(part), "{value:?}: {errors}");
        }
    }
}

/// A script may pass a variable that is not set.
#[test]
fn an_empty_address_or_identity_on_the_command_line_is_ignored() {
    let output = run(&["-GF", "none", "-b", "", "-i", "", "host"]);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{errors}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("bindaddress"), "{stdout}");
    for option in ["-l", "-S", "-c"] {
        let output = run(&["-GF", "none", option, "", "host"]);
        assert_eq!(output.status.code(), Some(255), "{option}");
    }
}

/// ssh_config needs two values where these options have one.
#[test]
fn forwards_of_the_command_line_are_dumped_with_their_targets() {
    for (option, spec, expected) in [
        (
            "-L",
            "8080:localhost:80",
            "localforward 8080 localhost:80\n",
        ),
        (
            "-L",
            "[::1]:8080:[::1]:80",
            "localforward [::1]:8080 [::1]:80\n",
        ),
        ("-L", "/run/a:/run/b", "localforward /run/a /run/b\n"),
        (
            "-R",
            "8080:localhost:80",
            "remoteforward 8080 localhost:80\n",
        ),
        ("-R", "8080", "remoteforward 8080\n"),
    ] {
        let output = run(&["-GF", "none", option, spec, "host"]);
        let errors = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(expected), "{spec}: {stdout} {errors}");
    }
    let output = run(&["-GF", "none", "-L", "8080", "host"]);
    assert_eq!(output.status.code(), Some(255));
}

/// The values that `ssh -G` prints for the same file.
#[test]
fn tokens_are_replaced_once_and_only_in_socket_paths_of_forwards() {
    let directory = tempdir().unwrap();
    let config = directory.path().join("config");
    fs::write(
        &config,
        "Host *\n HostName A.%h\n User u%%%n\n Port 2022\n ForwardAgent /a/%r/%%n\n LocalForward /tmp/%r%%-%p [fe80::1%eth0]:80\n RemoteForward 80 /tmp/%h\n IdentityFile /k/%n\n",
    )
    .unwrap();
    let output = run(&["-GF", path(&config), "host"]);
    let errors = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    for expected in [
        "user u%host",
        "forwardagent /a/u%host/%n",
        "localforward /tmp/u%host%-2022 [fe80::1%eth0]:80",
        "remoteforward 80 /tmp/a.host",
        "identityfile /k/%n",
    ] {
        let has_line = stdout.lines().any(|line| line == expected);
        assert!(has_line, "{expected}: {stdout} {errors}");
    }
}

#[test]
fn stdio_forward_clear_removes_rendered_explicit_forwards() {
    let directory = tempdir().unwrap();
    let config = directory.path().join("config");
    fs::write(&config, "Host *\n    LocalForward 8080 localhost:80\n").unwrap();

    let output = run(&["-GF", path(&config), "-W", "localhost:22", "host"]);
    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("localforward "));
}

#[test]
fn connect_timeout_is_runtime_supported_in_dump() {
    let directory = tempdir().expect("temporary directory should be created");
    let config = directory.path().join("config");
    fs::write(&config, "Host target\n  ConnectTimeout 15\n").expect("config should be written");

    let output = run(&["-G", "-F", path(&config), "target"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Unsupported SSH config option 'connecttimeout'"),
        "{stderr}"
    );
    let stdout = String::from_utf8(output.stdout).expect("stdout should be UTF-8");
    assert!(stdout.contains("connecttimeout 15\n"), "{stdout}");

    // Unset (or `none`) prints the limit of bssh, and `0` stays `0`.
    fs::write(
        &config,
        "Host unset\n  ConnectTimeout none\nHost zero\n  ConnectTimeout 0\n",
    )
    .expect("config should be written");
    for (host, expected) in [
        ("unset", "connecttimeout 30\n"),
        ("zero", "connecttimeout 0\n"),
    ] {
        let output = run(&["-G", "-F", path(&config), host]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("stdout should be UTF-8");
        assert!(stdout.contains(expected), "{host}: {stdout}");
    }
}

#[test]
fn the_large_groups_of_openssh_are_shown_and_others_can_be_added() {
    let directory = tempdir().unwrap();
    let config = directory.path().join("config");
    fs::write(&config, "Host target\n").unwrap();
    let kex = |options: &[&str]| -> Vec<String> {
        let mut arguments = vec!["-G", "-F", path(&config)];
        arguments.extend(options);
        arguments.push("target");
        let output = run(&arguments);
        assert!(output.status.success(), "{output:?}");
        let output = String::from_utf8(output.stdout).unwrap();
        let line = output
            .lines()
            .find_map(|line| line.strip_prefix("kexalgorithms "));
        line.unwrap().split(',').map(str::to_string).collect()
    };

    let defaults = kex(&[]);
    let position = |name: &str| defaults.iter().position(|kex| kex == name);
    let group16 = position("diffie-hellman-group16-sha512").unwrap();
    let group18 = position("diffie-hellman-group18-sha512").unwrap();
    let group14 = position("diffie-hellman-group14-sha256").unwrap();
    assert!(group16 < group18 && group18 < group14, "{defaults:?}");
    assert_eq!(position("diffie-hellman-group15-sha512"), None);
    assert_eq!(position("diffie-hellman-group17-sha512"), None);

    let mut expected = defaults;
    expected.push("diffie-hellman-group15-sha512".to_string());
    let option = "KexAlgorithms=+diffie-hellman-group15-sha512";
    assert_eq!(kex(&["-o", option]), expected);
}

/// An error prints parts of the line, which must not control the terminal.
#[test]
fn errors_escape_the_control_characters_of_a_line() {
    let directory = tempdir().unwrap();
    let config = directory.path().join("config");
    let included = directory.path().join("included");
    for line in [
        "Bad\u{1b}[31mKeyword yes",
        "Port \u{1b}[31m22",
        "StrictHostKeyChecking \u{1b}[31myes",
        "LocalForward \u{1b}[31m",
        "Match \u{1b}[31mall",
        "Host \"\u{1b}[31m",
        "Include \"\u{1b}[31m",
        "Include ${\u{1b}[31m}",
    ] {
        for (main, rest) in [
            (line.to_string(), ""),
            (format!("Include {}", path(&included)), line),
        ] {
            fs::write(&config, main).unwrap();
            fs::write(&included, rest).unwrap();
            for arguments in [
                &["-GF", path(&config), "host"][..],
                &["-F", path(&config), "-H", "127.0.0.1:1", "true"],
            ] {
                let output = run(arguments);
                assert!(!output.status.success(), "{line:?}");
                let errors = String::from_utf8_lossy(&output.stderr);
                let is_control = |character: char| character.is_control() && character != '\n';
                assert!(!errors.contains(is_control), "{line:?}: {errors:?}");
                assert!(!output.stdout.contains(&0x1b), "{line:?}");
            }
        }
    }
}

/// What bssh does without a setting, also where OpenSSH does something else.
#[test]
fn the_values_in_effect_are_shown() {
    let shown = |arguments: &[&str]| -> String {
        let mut all = vec!["-G", "-F", "/dev/null"];
        all.extend(arguments);
        all.push("target");
        let output = run(&all);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    for (arguments, expected) in [
        (&[][..], "stricthostkeychecking accept-new"),
        (&[], "updatehostkeys no"),
        (&[], "connecttimeout 30"),
        (&[], "serveraliveinterval 30"),
        (&[], "serveralivecountmax 3"),
        (
            &[],
            "preferredauthentications publickey,keyboard-interactive,password",
        ),
        (&[], "obscurekeystroketiming no"),
        (&[], "warnweakcrypto no"),
        (&["-o", "UpdateHostKeys=yes"], "updatehostkeys yes"),
        (&["-o", "ServerAliveInterval=0"], "serveraliveinterval 0"),
        // The options of bssh win over `-o`, as for a connection.
        (
            &[
                "-o",
                "ServerAliveInterval=7",
                "--server-alive-interval",
                "9",
            ],
            "serveraliveinterval 9",
        ),
        (&["--server-alive-count-max=5"], "serveralivecountmax 5"),
        (&["--connect-timeout", "4"], "connecttimeout 4"),
        (
            &[
                "--strict-host-key-checking",
                "tofu",
                "-o",
                "StrictHostKeyChecking=no",
            ],
            "stricthostkeychecking accept-new",
        ),
    ] {
        let output = shown(arguments);
        assert!(
            output.lines().any(|line| line == expected),
            "{arguments:?}: {expected}: {output}"
        );
    }
}

/// The files and the order of a login without a setting, which are those of OpenSSH
/// and `id_dsa`.
#[test]
fn the_default_keys_are_shown_as_they_are_tried() {
    let output = run(&["-G", "-F", "/dev/null", "target"]);
    let shown = String::from_utf8(output.stdout).unwrap();
    let keys: Vec<_> = shown
        .lines()
        .filter_map(|line| line.strip_prefix("identityfile ~/.ssh/"))
        .collect();
    let expected = [
        "id_rsa",
        "id_ecdsa",
        "id_ecdsa_sk",
        "id_ed25519",
        "id_ed25519_sk",
        "id_mldsa44_ed25519",
        "id_dsa",
    ];
    assert_eq!(keys, expected);
}

/// The limit of the program, and one warning about it.
#[test]
fn a_rekey_limit_that_is_too_large_is_shown_as_it_works() {
    let limit = ["-F", "/dev/null", "-o", "RekeyLimit=4G 1h"];
    let output = run(&[&limit[..], &["-G", "target"]].concat());
    let shown = String::from_utf8(output.stdout).unwrap();
    assert!(shown.contains("\nrekeylimit 1073741824 3600\n"), "{shown}");
    // Nothing listens there.
    let output = run(&[&limit[..], &["-p", "1", "127.0.0.1", "true"]].concat());
    let warnings = String::from_utf8(output.stderr).unwrap();
    assert_eq!(warnings.matches("RekeyLimit").count(), 1, "{warnings}");
}

#[test]
fn long_names_mean_the_same_as_short_ones() {
    let shown = |option: &str| {
        let output = run(&["-F", "/dev/null", option, "-G", "target"]);
        assert!(output.status.success(), "{option}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    for (short, long) in [
        ("-M", "--control-master"),
        ("-n", "--stdin-null"),
        ("-q", "--quiet"),
        ("-s", "--subsystem"),
        ("-v", "--verbose"),
    ] {
        assert_eq!(shown(short), shown(long), "{long}");
    }
    assert!(shown("-q").contains("loglevel QUIET\n"));
}

/// A command line for a run needs no changes to see the settings of it.
#[test]
fn long_options_of_bssh_are_taken() {
    let shown = |options: &[&str]| {
        let output = run(&[&["-F", "/dev/null", "-G"], options, &["target"]].concat());
        assert!(output.status.success(), "{options:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{options:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let usual = shown(&[]);
    for (options, expected) in [
        (
            &["--strict-host-key-checking", "yes"][..],
            "stricthostkeychecking yes\n",
        ),
        (
            &["--strict-host-key-checking=yes", "--timeout", "5"],
            "stricthostkeychecking yes\n",
        ),
        (&["--connect-timeout", "7"], "connecttimeout 7\n"),
        (&["--server-alive-interval=9"], "serveraliveinterval 9\n"),
        (&["--server-alive-count-max=2"], "serveralivecountmax 2\n"),
    ] {
        assert!(shown(options).contains(expected), "{options:?}");
    }
    // These have no counterpart in ssh_config.
    for options in [
        &["--timeout", "5"][..],
        &["--timeout=0", "--parallel", "20", "--color=never"],
        &["--output-dir", "somewhere"],
        &["--use-agent", "--password", "--sudo-password", "--batch"],
        &["--stream", "--no-prefix", "--fail-fast", "--any-failure"],
        &["--check-all-nodes"],
        &["--require-all-success"],
    ] {
        assert_eq!(shown(options), usual, "{options:?}");
    }
    let output = run(&["-F", "/dev/null", "target", "--timeout", "5", "-G"]);
    assert_eq!(String::from_utf8(output.stdout).unwrap(), usual);

    for (options, expected) in [
        (&["-H", "a,b"][..], "Option '-H' cannot be combined with -G"),
        (&["--hosts=a"], "Option '--hosts' cannot be combined"),
        (&["--cluster", "a"], "Option '--cluster' cannot be combined"),
        (&["--filter", "a"], "Option '--filter' cannot be combined"),
        (&["--exclude", "a"], "Option '--exclude' cannot be combined"),
        (&["--config", "a"], "Option '--config' cannot be combined"),
        (
            &["--timeout", "soon"],
            "invalid value 'soon' for '--timeout",
        ),
        (&["--parallel=0"], "invalid value '0' for '--parallel"),
        (&["--color=red"], "[possible values: auto, always, never]"),
        (&["--batch=yes"], "unexpected value 'yes' for '--batch'"),
        (&["--quiet=yes"], "Option '--quiet' takes no value"),
        (&["--help=yes"], "Option '--help' takes no value"),
        (&["--version=yes"], "Option '--version' takes no value"),
        (
            &["--any-failure", "--check-all-nodes"],
            "cannot be used with",
        ),
        (&["--nonsense"], "Unknown option '--nonsense'"),
    ] {
        let output = run(&[&["-F", "/dev/null", "-G"], options, &["target"]].concat());
        assert_eq!(output.status.code(), Some(255), "{options:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{options:?}: {output:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains(expected), "{options:?}: {error}");
        assert!(!error.contains("Usage"), "{options:?}: {error}");
    }

    let version = run(&["-V"]);
    let output = run(&["-G", "--version", "target"]);
    assert_eq!(output, version);
    for help in ["-h", "--help"] {
        assert_eq!(run(&["-G", help]), run(&[help]));
        assert_eq!(run(&["-G", "--timeout=soon", help]), run(&[help]));
    }
}

/// `-G` of the command that runs on hosts belongs to that.
#[test]
fn a_command_keeps_its_own_g() {
    for hosts in [
        &["-H", "127.0.0.1:1"][..],
        &["-H127.0.0.1:1"],
        &["--hosts=127.0.0.1:1"],
        &["--timeout", "5", "-H", "127.0.0.1:1"],
        &["--timeout", "5", "127.0.0.1:1"],
    ] {
        let output = run(&[hosts, &["grep", "-G", "pattern"]].concat());
        let shown = [output.stdout, output.stderr].concat();
        let shown = String::from_utf8(shown).unwrap();
        // The login fails, and not the check of the options.
        assert!(!output.status.success(), "{hosts:?}: {shown}");
        assert!(!shown.contains("ption '-"), "{hosts:?}: {shown}");
    }
}

/// Files of Linux distributions and of users have these to be explicit.
#[test]
fn values_that_change_nothing_are_not_reported() {
    let directory = tempdir().unwrap();
    let config = directory.path().join("config");
    let of = |content: &str| {
        fs::write(&config, content).unwrap();
        let output = run(&["-G", "-F", path(&config), "target"]);
        assert!(output.status.success(), "{content}: {output:?}");
        String::from_utf8(output.stderr).unwrap()
    };
    let silent = "Host *\n Tunnel no\n GatewayPorts no\n VisualHostKey no\n CanonicalizeHostname no\n Protocol 2\n FingerprintHash sha256\nHost other\n FingerprintHash md5\n";
    assert_eq!(of(silent), "");
    for option in ["fingerprinthash md5", "useblacklistedkeys yes"] {
        let shown = of(&format!("Host target\n {option}\n"));
        let (keyword, _) = option.split_once(' ').unwrap();
        let warning = format!(
            "Unsupported SSH config option '{keyword}' at {}:2;",
            path(&config)
        );
        assert!(shown.starts_with(&warning), "{shown}");
        assert_eq!(shown.lines().count(), 1, "{shown}");
    }
}
