// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

use std::fs;
use std::process::Command;

use tempfile::tempdir;

/// A client that can ask nobody, whoever runs the tests.
fn bssh() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bssh"));
    for name in ["DISPLAY", "WAYLAND_DISPLAY", "SSH_ASKPASS_REQUIRE"] {
        command.env_remove(name);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        // SAFETY: setsid is async-signal-safe and touches no parent state.
        unsafe { command.pre_exec(|| Ok(nix::unistd::setsid().map(|_| ())?)) };
    }
    command
}

fn pre_auth_test_key(directory: &std::path::Path) -> std::path::PathBuf {
    let key = directory.join("test-key");
    fs::write(
        &key,
        "test key material; connection fails before key parsing",
    )
    .expect("test key should be written");
    key
}

fn contains_ansi(bytes: &[u8]) -> bool {
    bytes.contains(&0x1b)
}

#[test]
fn version_matches_openssh_stream_contract() {
    let output = bssh().arg("-V").output().expect("bssh should run");

    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        format!("bssh_{}\n", env!("CARGO_PKG_VERSION")).as_bytes()
    );
}

#[test]
fn algorithm_queries_match_the_selectable_transport_surface() {
    let ciphers = bssh().args(["-Q", "cipher"]).output().unwrap();
    let macs = bssh().args(["-Q", "mac"]).output().unwrap();
    let compression = bssh().args(["-Q", "compression"]).output().unwrap();
    assert!(ciphers.status.success() && macs.status.success() && compression.status.success());
    let ciphers = String::from_utf8(ciphers.stdout).unwrap();
    let macs = String::from_utf8(macs.stdout).unwrap();
    let compression = String::from_utf8(compression.stdout).unwrap();
    assert!(ciphers.lines().any(|value| value == "aes128-cbc"));
    assert!(
        macs.lines()
            .any(|value| value == "hmac-sha2-256-etm@openssh.com")
    );
    assert!(
        !ciphers
            .lines()
            .any(|value| matches!(value, "clear" | "none"))
    );
    assert!(!macs.lines().any(|value| value == "none"));
    assert_eq!(compression, "none\nzlib@openssh.com\n");
}

#[test]
fn unsupported_algorithm_policies_fail_before_connecting_with_supported_values() {
    for (flag, policy, kind) in [
        ("-c", "-definitely-not-a-cipher", "cipher"),
        ("-m", "-definitely-not-a-mac", "mac"),
        ("-c", "+", "cipher"),
        ("-m", "^", "mac"),
    ] {
        let output = bssh()
            .args([flag, policy, "unresolvable.invalid", "true"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
        assert_eq!(output.status.code(), Some(1), "{flag} {policy}: {stderr}");
        assert!(output.stdout.is_empty());
        assert!(stderr.contains(kind), "{flag} {policy}: {stderr}");
        assert!(
            stderr.contains("supported values"),
            "{flag} {policy}: {stderr}"
        );
    }
}

#[test]
fn explicit_and_environment_color_controls_apply_to_stdout() {
    let never = bssh()
        .args(["--color=never", "cache-stats"])
        .output()
        .expect("bssh --color=never should run");
    assert!(never.status.success());
    assert!(!contains_ansi(&never.stdout));

    let always = bssh()
        .args(["--color=always", "cache-stats"])
        .output()
        .expect("bssh --color=always should run");
    assert!(always.status.success());
    assert!(contains_ansi(&always.stdout));

    let no_color = bssh()
        .args(["cache-stats"])
        .env("NO_COLOR", "1")
        .output()
        .expect("bssh with NO_COLOR should run");
    assert!(no_color.status.success());
    assert!(!contains_ansi(&no_color.stdout));

    let dumb = bssh()
        .args(["cache-stats"])
        .env("TERM", "dumb")
        .output()
        .expect("bssh with TERM=dumb should run");
    assert!(dumb.status.success());
    assert!(!contains_ansi(&dumb.stdout));
}

#[test]
fn canonical_unimplemented_and_unknown_diagnostics_use_real_source_and_log_file() {
    let directory = tempdir().expect("temporary directory should be created");
    let config = directory.path().join("ssh_config");
    let included = directory.path().join("included.conf");
    let log = directory.path().join("bssh.log");
    fs::write(
        &included,
        "# Source: /spoofed/config:9000\nHostbasedKeyTypes ssh-ed25519\nHostbasedAcceptedAlgorithms ssh-ed25519\nVisualHostKey yes\nDefinitelyUnknownOption yes\nSecurityKeyProvider /usr/lib/ssh/ssh-sk-helper\nHostbasedAuthentication yes\n",
    )
    .expect("included ssh config should be written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&included, fs::Permissions::from_mode(0o600))
            .expect("included ssh config permissions should be safe");
    }
    fs::write(
        &config,
        format!("Host *\n    Include {}\n", included.display()),
    )
    .expect("main ssh config should be written");

    let output = bssh()
        .args([
            "-E",
            log.to_str().expect("UTF-8 log path"),
            "-F",
            config.to_str().expect("UTF-8 config path"),
            "-o",
            "ChallengeResponseAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "DefinitelyUnknownOption=no",
            "-o",
            "AnotherUnknownOption=yes",
            "--connect-timeout=1",
            "--strict-host-key-checking=no",
            "127.0.0.1:1",
            "true",
        ])
        .output()
        .expect("bssh should parse the ssh config");

    assert!(!output.status.success());
    assert!(
        output.stdout.is_empty(),
        "config diagnostics leaked to stdout"
    );
    assert!(output.stderr.is_empty(), "-E diagnostics leaked to stderr");

    let diagnostics = fs::read_to_string(log).expect("diagnostic log should exist");
    let included = included.to_string_lossy();
    let alias = format!(
        "Unsupported SSH config option 'hostbasedacceptedalgorithms' at {included}:2; bssh parses this value for inspection but does not implement its runtime behavior"
    );
    let unimplemented = format!(
        "Unsupported SSH config option 'visualhostkey' at {included}:4; bssh parses this value for inspection but does not implement its runtime behavior"
    );
    let unknown = format!("Unknown SSH config option 'definitelyunknownoption' at {included}:5");
    let distinct_unknown = "Unknown SSH config option 'anotherunknownoption' at -o option #4";

    assert_eq!(
        diagnostics.lines().filter(|line| line == &alias).count(),
        1,
        "canonical alias diagnostic must be emitted once: {diagnostics:?}"
    );
    assert_eq!(
        diagnostics
            .lines()
            .filter(|line| line == &unimplemented)
            .count(),
        1,
        "unimplemented diagnostic must be emitted once: {diagnostics:?}"
    );
    assert_eq!(
        diagnostics.lines().filter(|line| line == &unknown).count(),
        1,
        "unknown diagnostic must be emitted once: {diagnostics:?}"
    );
    assert_eq!(
        diagnostics
            .lines()
            .filter(|line| line == &distinct_unknown)
            .count(),
        1,
        "distinct unknown diagnostic must remain independent: {diagnostics:?}"
    );
    // Keyboard-interactive authentication has a runtime consumer.
    assert!(
        !diagnostics.contains("kbdinteractiveauthentication"),
        "keyboard-interactive options must not be reported: {diagnostics:?}"
    );
    // SecurityKeyProvider has a runtime consumer, so it must not be reported.
    assert!(
        !diagnostics.contains("securitykeyprovider"),
        "implemented SecurityKeyProvider must not be reported as unsupported: {diagnostics:?}"
    );
    assert!(!diagnostics.contains("/spoofed/config"));
}

#[cfg(unix)]
#[test]
fn config_diagnostics_escape_control_characters_in_paths_and_keywords() {
    let directory = tempdir().expect("temporary directory should be created");
    let config = directory.path().join("ssh_config\nFORGED PATH");
    let log = directory.path().join("bssh.log");
    fs::write(&config, "Host *\nBad\u{1b}[31mKeyword yes\n")
        .expect("maliciously named SSH config should be written");

    let output = bssh()
        .arg("-E")
        .arg(&log)
        .arg("-F")
        .arg(&config)
        .args([
            "--connect-timeout=1",
            "--strict-host-key-checking=no",
            "127.0.0.1:1",
            "true",
        ])
        .output()
        .expect("bssh should parse the maliciously named SSH config");

    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());

    let diagnostics = fs::read_to_string(log).expect("diagnostic log should exist");
    let escaped_path = config.to_string_lossy().replace('\n', "\\n");
    for expected in [
        format!("Invalid SSH config: {escaped_path}, line 2"),
        "Invalid keyword 'bad\\u{1b}[31mkeyword' at line 2".to_string(),
    ] {
        assert_eq!(
            diagnostics
                .lines()
                .filter(|line| line.ends_with(&expected))
                .count(),
            1,
            "untrusted diagnostic fields must remain on one escaped line: {diagnostics:?}"
        );
    }
    assert!(!diagnostics.contains('\u{1b}'));
    assert!(
        !diagnostics
            .lines()
            .any(|line| line.starts_with("FORGED PATH")),
        "config path forged a separate diagnostic line: {diagnostics:?}"
    );
}

#[cfg(unix)]
#[test]
fn config_load_errors_escape_control_characters_in_nonexistent_paths() {
    let directory = tempdir().expect("temporary directory should be created");
    let missing = directory.path().join("missing\nFORGED-ERROR\u{1b}[31m");
    let log = directory.path().join("bssh.log");

    let output = bssh()
        .arg("-E")
        .arg(&log)
        .arg("-F")
        .arg(&missing)
        .args(["127.0.0.1", "true"])
        .output()
        .expect("bssh should report the missing malicious SSH config path");

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());

    let diagnostics = fs::read_to_string(log).expect("diagnostic log should exist");
    let escaped_path = missing
        .to_string_lossy()
        .replace('\n', "\\n")
        .replace('\u{1b}', "\\u{1b}");
    assert!(
        diagnostics.contains(&format!("Failed to open SSH config file: {escaped_path}")),
        "escaped missing path is absent from diagnostic chain: {diagnostics:?}"
    );
    assert!(!diagnostics.contains('\u{1b}'));
    assert!(
        !diagnostics
            .lines()
            .any(|line| line.starts_with("FORGED-ERROR")),
        "missing config path forged a separate error line: {diagnostics:?}"
    );
}

#[test]
fn connection_refused_is_actionable_and_exits_255() {
    let directory = tempdir().expect("temporary directory should be created");
    let key = pre_auth_test_key(directory.path());
    let output = bssh()
        .args([
            "-i",
            key.to_str().expect("UTF-8 key path"),
            "--connect-timeout=1",
            "--strict-host-key-checking=no",
            "127.0.0.1:1",
            "true",
        ])
        .output()
        .expect("bssh should report a refused connection");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(255),
        "unexpected SSH failure status; stderr: {stderr:?}"
    );
    assert!(output.stdout.is_empty());
    assert!(
        stderr.contains("ssh: connect to host 127.0.0.1 port 1:"),
        "missing OpenSSH-compatible connection context: {stderr:?}"
    );
    assert!(
        stderr.to_ascii_lowercase().contains("refused"),
        "missing OS refusal cause: {stderr:?}"
    );
    assert!(
        !stderr.lines().any(|line| line.trim() == "I/O error"),
        "bare I/O error leaked: {stderr:?}"
    );
}

#[test]
fn connection_error_uses_log_file_exactly_once() {
    let directory = tempdir().expect("temporary directory should be created");
    let log = directory.path().join("bssh.log");
    let key = pre_auth_test_key(directory.path());
    let output = bssh()
        .args([
            "-E",
            log.to_str().expect("UTF-8 log path"),
            "-i",
            key.to_str().expect("UTF-8 key path"),
            "--connect-timeout=1",
            "--strict-host-key-checking=no",
            "127.0.0.1:1",
            "true",
        ])
        .output()
        .expect("bssh should report a refused connection to the log file");

    let diagnostics = fs::read_to_string(log).expect("diagnostic log should exist");
    assert_eq!(
        output.status.code(),
        Some(255),
        "unexpected SSH failure status; log: {diagnostics:?}"
    );
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    let matching_lines = diagnostics
        .lines()
        .filter(|line| line.contains("ssh: connect to host 127.0.0.1 port 1:"))
        .collect::<Vec<_>>();
    assert_eq!(
        matching_lines.len(),
        1,
        "diagnostic must be emitted once: {diagnostics:?}"
    );
    assert!(matching_lines[0].to_ascii_lowercase().contains("refused"));
    assert!(matching_lines[0].contains("os error"));
    assert!(!matching_lines[0].contains(" ERROR "));
}

#[test]
fn dns_failure_is_distinct_and_exits_255() {
    let directory = tempdir().expect("temporary directory should be created");
    let key = pre_auth_test_key(directory.path());
    let output = bssh()
        .args([
            "-i",
            key.to_str().expect("UTF-8 key path"),
            "--connect-timeout=2",
            "--strict-host-key-checking=no",
            "does-not-exist.invalid",
            "true",
        ])
        .output()
        .expect("bssh should report a DNS failure");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(255),
        "unexpected SSH failure status; stderr: {stderr:?}"
    );
    assert!(output.stdout.is_empty());
    assert!(
        stderr.contains("ssh: Could not resolve hostname does-not-exist.invalid:"),
        "missing DNS layer context: {stderr:?}"
    );
    assert!(!stderr.to_ascii_lowercase().contains("connect to host"));
    assert!(!stderr.lines().any(|line| line.trim() == "I/O error"));
}

#[test]
fn keyless_authentication_exhaustion_is_actionable_and_exits_255() {
    let directory = tempdir().expect("temporary directory should be created");
    // Keep this auth-diagnostic contract independent from machine-wide ssh_config.
    let config = directory.path().join("config");
    fs::write(&config, "Host *\\n").expect("minimal SSH config should be written");
    let output = bssh()
        .args([
            "-F",
            config.to_str().expect("UTF-8 config path"),
            "--connect-timeout=1",
            "--strict-host-key-checking=no",
            "127.0.0.1:1",
            "true",
        ])
        .env("HOME", directory.path())
        .env("BSSH_TEST_SYSTEM_KNOWN_HOSTS", "/nonexistent/known_hosts")
        .env_remove("SSH_AUTH_SOCK")
        .output()
        .expect("bssh should report authentication exhaustion");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(255),
        "unexpected authentication status; stderr: {stderr:?}"
    );
    assert!(output.stdout.is_empty());
    assert_eq!(
        stderr.matches("Cannot log in, because").count(),
        1,
        "authentication diagnostic must be emitted once: {stderr:?}"
    );
    assert!(stderr.starts_with("Cannot log in, because there is no key to offer"));
    // Nothing was denied, because nothing was tried.
    assert!(!stderr.contains("Permission denied"));
    assert!(stderr.contains("bssh: Files of keys: no key is named, and ~/.ssh has none of id_"));
    assert!(stderr.contains("bssh: SSH agent: not available (SSH_AUTH_SOCK is not set)"));
    assert!(stderr.contains("bssh: Password authentication: not available"));
    assert!(!stderr.contains(" WARN "));
}

#[test]
fn keyless_authentication_exhaustion_uses_log_file_exactly_once() {
    let directory = tempdir().expect("temporary directory should be created");
    // Keep this auth-diagnostic contract independent from machine-wide ssh_config.
    let config = directory.path().join("config");
    fs::write(&config, "Host *\\n").expect("minimal SSH config should be written");
    let log = directory.path().join("bssh.log");
    let output = bssh()
        .args([
            "-E",
            log.to_str().expect("UTF-8 log path"),
            "-F",
            config.to_str().expect("UTF-8 config path"),
            "--connect-timeout=1",
            "--strict-host-key-checking=no",
            "127.0.0.1:1",
            "true",
        ])
        .env("HOME", directory.path())
        .env("BSSH_TEST_SYSTEM_KNOWN_HOSTS", "/nonexistent/known_hosts")
        .env_remove("SSH_AUTH_SOCK")
        .output()
        .expect("bssh should route authentication exhaustion to the log");

    let diagnostics = fs::read_to_string(log).expect("diagnostic log should exist");
    assert_eq!(
        output.status.code(),
        Some(255),
        "unexpected authentication status; log: {diagnostics:?}"
    );
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    assert_eq!(
        diagnostics.matches("Cannot log in, because").count(),
        1,
        "authentication diagnostic must be logged once: {diagnostics:?}"
    );
    assert!(diagnostics.starts_with("Cannot log in, because there is no key to offer"));
    assert!(!diagnostics.contains(" WARN "));
}

#[test]
fn cli_usage_error_keeps_clap_exit_status() {
    let output = bssh()
        .arg("--definitely-invalid-option")
        .output()
        .expect("bssh should report an invalid CLI option");

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unexpected argument"));
}

#[test]
fn local_config_error_keeps_generic_exit_status() {
    let directory = tempdir().expect("temporary directory should be created");
    let config = directory.path().join("missing_config");
    let output = bssh()
        .args([
            "-F",
            config.to_str().expect("UTF-8 config path"),
            "127.0.0.1",
            "true",
        ])
        .output()
        .expect("bssh should report a missing local config file");

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Failed to load SSH config"));
}

/// Run bssh against closed local ports and return the `-E` log's unsupported
/// option warnings as `(keyword, location)`.
fn unsupported_warnings(config: &str, args: &[&str]) -> Vec<(String, String)> {
    let directory = tempdir().expect("temporary directory should be created");
    // bssh reports canonical paths, and macOS temporary paths are symlinks.
    let root = directory.path().canonicalize().expect("canonical path");
    let path = root.join("ssh_config");
    let log = directory.path().join("bssh.log");
    fs::write(&path, config).expect("ssh config should be written");
    let output = bssh()
        .env("HOME", directory.path())
        .env("BSSH_TEST_SYSTEM_KNOWN_HOSTS", "/nonexistent/known_hosts")
        .arg("-E")
        .arg(&log)
        .arg("-F")
        .arg(&path)
        .args(["-o", "ConnectTimeout=1", "-o", "BatchMode=yes"])
        .args(args)
        .output()
        .expect("bssh should run");
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("Unsupported SSH config option"),
        "-E must capture the warnings"
    );
    let source = format!("{}:", path.display());
    fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.strip_prefix("Unsupported SSH config option '"))
        .map(|line| {
            let (keyword, rest) = line.split_once("' at ").expect("warning location");
            let (location, _) = rest.split_once("; ").expect("warning explanation");
            (
                keyword.to_string(),
                location.replace(&source, "line ").to_string(),
            )
        })
        .collect()
}

fn warning(keyword: &str, location: &str) -> (String, String) {
    (keyword.to_string(), location.to_string())
}

const CONDITIONAL_CONFIG: &str = "Host other.example
    HostName 127.0.0.1
    Port 1
    ForwardX11 yes
Match host other.example
    VisualHostKey yes
Match originalhost other.example
    FingerprintHash md5
Host via.example
    ProxyJump other.example
Host off.example
    KbdInteractiveAuthentication no
Host legacy.example
    ChallengeResponseAuthentication no
Host both.example
    KbdInteractiveAuthentication yes
    ChallengeResponseAuthentication yes
    VisualHostKey yes
Host *
    HostName 127.0.0.1
    Port 1
    AddKeysToAgent yes
";

#[test]
fn options_of_blocks_that_do_not_apply_are_not_reported() {
    for host in ["x.example", "off.example", "legacy.example"] {
        assert_eq!(
            unsupported_warnings(CONDITIONAL_CONFIG, &[host, "true"]),
            [],
            "{host}"
        );
    }
}

#[test]
fn applying_options_are_reported_once_with_their_location() {
    let expected = |visual: bool| {
        let mut expected = vec![
            warning("fingerprinthash", "line 8"),
            warning("forwardx11", "line 4"),
        ];
        if visual {
            expected.push(warning("visualhostkey", "line 6"));
        }
        expected
    };
    // `Match host` compares the resolved HostName, so its block stays out here.
    let direct = unsupported_warnings(CONDITIONAL_CONFIG, &["other.example", "true"]);
    assert_eq!(direct, expected(false));

    let plain = CONDITIONAL_CONFIG.replacen("    HostName 127.0.0.1\n    Port 1\n", "\n\n", 1);
    let plain = plain.replace("Host *\n    HostName 127.0.0.1\n    Port 1\n", "Host *\n");
    let resolved = unsupported_warnings(&plain, &["-G", "other.example"]);
    assert_eq!(resolved, expected(true));

    // Several targets, one of which the block applies to.
    let several = unsupported_warnings(
        CONDITIONAL_CONFIG,
        &["-H", "x.example,other.example,off.example", "true"],
    );
    assert_eq!(several, expected(false));

    // The blocks of a jump host apply to the connection through it.
    let jump = unsupported_warnings(CONDITIONAL_CONFIG, &["via.example", "true"]);
    assert_eq!(jump, expected(false));
}

#[test]
fn pdsh_mode_reports_applying_options() {
    let directory = tempdir().expect("temporary directory should be created");
    let ssh = directory.path().join(".ssh");
    fs::create_dir(&ssh).expect("ssh directory should be created");
    fs::write(ssh.join("config"), CONDITIONAL_CONFIG).expect("ssh config should be written");
    for (host, expected) in [("x.example", 0), ("both.example", 1)] {
        let output = bssh()
            .env("HOME", directory.path())
            .env("BSSH_TEST_SYSTEM_KNOWN_HOSTS", "/nonexistent/known_hosts")
            .args(["--pdsh-compat", "-w", host, "true"])
            .output()
            .expect("bssh should run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let count = stderr
            .matches("Unsupported SSH config option 'visualhostkey'")
            .count();
        assert_eq!(count, expected, "{host}: {stderr}");
        assert!(!stderr.contains("interactiveauth"), "{host}: {stderr}");
    }
}

#[test]
fn enabled_and_command_line_options_are_reported() {
    assert_eq!(
        unsupported_warnings(CONDITIONAL_CONFIG, &["both.example", "true"]),
        [warning("visualhostkey", "line 18")]
    );
    // User and port flags must not shift the option number; the helper
    // itself passes the first two options. Several hosts use another loader.
    for target in [&["me@x.example"][..], &["-H", "x.example,off.example"]] {
        let flags = ["-p", "1", "-l", "me", "-o", "VisualHostKey=yes"];
        let args = [&flags[..], target, &["true"]].concat();
        assert_eq!(
            unsupported_warnings(CONDITIONAL_CONFIG, &args),
            [warning("visualhostkey", "-o option #3")],
            "{target:?}"
        );
    }
    assert_eq!(
        unsupported_warnings(CONDITIONAL_CONFIG, &["-q", "both.example", "true"]),
        []
    );
}

/// It stays for scripts, but says that there is nothing to see.
#[test]
fn the_command_for_the_empty_cache_is_not_advertised() {
    let run = |arguments: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_bssh"))
            .env_remove("BSSH_CACHE_ENABLED")
            .args(arguments)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    for help in ["-h", "--help"] {
        let shown = run(&[help]);
        assert!(shown.contains("network-ping"), "{shown}");
        assert!(!shown.contains("cache-stats"), "{shown}");
    }
    for arguments in [
        &["cache-stats"][..],
        &["cache-stats", "--detailed", "--clear"],
    ] {
        let shown = run(arguments);
        assert!(shown.contains("Current Entries: 0/100"), "{shown}");
        assert!(shown.contains("always shows an empty one"), "{shown}");
    }
}

#[test]
fn the_list_of_queries_is_complete() {
    let query = |name: &str| {
        let output = bssh().args(["-Q", name]).output().unwrap();
        assert!(output.status.success(), "{name}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let help = query("help");
    let listed = help
        .lines()
        .skip(1)
        .map(|line| line.split_whitespace().next());
    let mut listed: Vec<_> = listed.flatten().collect();
    for name in &listed {
        assert!(!query(name).trim().is_empty(), "{name}");
    }
    listed.sort_unstable();
    let expected = [
        "cipher",
        "cipher-auth",
        "compression",
        "kex",
        "key",
        "key-cert",
        "key-plain",
        "key-sig",
        "mac",
        "protocol-version",
    ];
    assert_eq!(listed, expected);
}
