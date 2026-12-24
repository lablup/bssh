//! Which hosts the lines of a configuration apply to, for every way to write a
//! `Host`, `Match` or `Include` line. Both ways to load a file are tested: for
//! one destination and for several hosts. `ssh -G` of OpenSSH 10.6 gives the
//! same results.

use super::{SshConfig, SshHostConfig};
use std::path::Path;

/// Lines that start a block for `other`, but not for `one`.
const BLOCKS: &[&str] = &[
    "Host other",
    "Host\tother",
    "Host \t other",
    "Host=other",
    "Host = other",
    "Host =other",
    "Host\t=\tother",
    "HOST other",
    "\t Host other",
    "Host other\r",
    "\"Host\" other",
    "Host \"other\"",
    "Host other # one",
    "Match originalhost other",
    "Match\toriginalhost other",
    "Match\toriginalhost\tother",
    "Match = originalhost other",
    "Match=originalhost other",
    "Match originalhost=other",
    "MATCH OriginalHost other",
    "\"Match\" originalhost other",
    "Match originalhost other\r",
    "Match originalhost other # one",
    "Match !originalhost one",
    "Match originalhost other all",
    "Match\texec true originalhost other",
];

const INCLUDES: &[&str] = &[
    "Include inc",
    "Include\tinc",
    "Include=inc",
    "Include = inc",
    "INCLUDE inc",
    "\"Include\" inc",
    "Include \"inc\"",
    "Include inc # no",
    "Include inc\r",
];

type Expected = (Option<&'static str>, Option<u16>);

/// Main file, included file, second included file, and the user and port of
/// `one` and `other`. `{B}` is a block for `other`, `{I}` includes `inc`.
const LAYOUTS: &[(&str, &str, &str, Expected, Expected)] = &[
    (
        "{B}\n User b\nHost *\n Port 9\n",
        "",
        "",
        (None, Some(9)),
        (Some("b"), Some(9)),
    ),
    // A block after an Include.
    (
        "{I}\n{B}\n User b\nHost *\n User z\n",
        "Port 7\n",
        "",
        (Some("z"), Some(7)),
        (Some("b"), Some(7)),
    ),
    // An Include in a block, with more lines after it.
    (
        "{B}\n {I}\n User b\nHost *\n User z\n",
        "Port 7\n",
        "",
        (Some("z"), None),
        (Some("b"), Some(7)),
    ),
    // The block of an included file ends with the file.
    (
        "{I}\nUser t\n",
        "{B}\n Port 7\n",
        "",
        (Some("t"), None),
        (Some("t"), Some(7)),
    ),
    (
        "{I}\nUser t\n",
        "Port 7\n{B}",
        "",
        (Some("t"), Some(7)),
        (Some("t"), Some(7)),
    ),
    // A block in an included file does not leave the block around the Include.
    (
        "{B}\n {I}\n User b\n",
        "Host one\n Port 7\nHost *\n Port 8\n",
        "",
        (None, None),
        (Some("b"), Some(8)),
    ),
    // Nested Includes.
    (
        "{B}\n {I}\n User b\nHost one\n Port 9\n",
        "Include inc2\nPort 7\n",
        "Host one\n User x\nHost *\n",
        (None, Some(9)),
        (Some("b"), Some(7)),
    ),
    (
        "{I}\nHost one\n User o\nHost *\n User z\n",
        "{B}\n Include inc2\n Port 7\n",
        "User x\n",
        (Some("o"), None),
        (Some("x"), Some(7)),
    ),
];

fn write(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// The settings of `host`, from both ways to load the file.
async fn load(path: &Path, host: &str) -> [anyhow::Result<SshHostConfig>; 2] {
    let one = SshConfig::load_from_file_for_host_with_options(path, host, &[], &[]).await;
    let several = SshConfig::load_from_file(path).await;
    [one, several].map(|config| config.map(|config| config.find_host_config(host)))
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn every_form_of_a_block_line_limits_the_lines_after_it() {
    let home = tempfile::tempdir().unwrap();
    let _environment = crate::test_helpers::EnvGuard::set("HOME", home.path());
    let directory = home.path().join(".ssh");
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("config");

    let forms = BLOCKS
        .iter()
        .map(|block| (*block, INCLUDES[0]))
        .chain(INCLUDES.iter().map(|include| (BLOCKS[0], *include)));
    for (block, include) in forms {
        for (main, inc, inc2, one, other) in LAYOUTS {
            let fill = |text: &str| text.replace("{B}", block).replace("{I}", include);
            write(&path, &fill(main));
            write(&directory.join("inc"), &fill(inc));
            write(&directory.join("inc2"), &fill(inc2));
            for (host, (user, port)) in [("one", one), ("other", other)] {
                for (config, way) in load(&path, host).await.into_iter().zip(["one", "several"]) {
                    let context = format!("{host}, loaded for {way}: {:?}", fill(main));
                    let config = config.unwrap_or_else(|error| panic!("{context}: {error:#}"));
                    assert_eq!(config.user.as_deref(), *user, "{context}");
                    assert_eq!(config.port, *port, "{context}");
                }
            }
        }
    }
}

/// Main file, included file, and the user and port of `one`. The lines of a
/// `Match` block change what its condition looks at.
const CHANGED_CONDITIONS: &[(&str, &str, Expected)] = &[
    (
        "Match host one\n HostName other\n Include inc\n Port 7\nMatch host other\n User b\n",
        "",
        (Some("b"), Some(7)),
    ),
    (
        "Match host one\n HostName other\n Include inc\n User a\n",
        "Host two\nHost one\n Port 7\n",
        (Some("a"), Some(7)),
    ),
    (
        "Match host one\n Include inc\n User a\n",
        "HostName other\nMatch host one\n Port 9\nHost *\n Port 7\n",
        (Some("a"), Some(7)),
    ),
    (
        "User first\nMatch user first\n Include inc\n Port 7\n",
        "Match final\n ServerAliveInterval 1\n",
        (Some("first"), Some(7)),
    ),
    (
        "Match !user late\n User late\n Include inc\n Port 7\n",
        "Host two\n",
        (Some("late"), Some(7)),
    ),
];

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn a_match_line_is_evaluated_once_where_it_stands() {
    let home = tempfile::tempdir().unwrap();
    let _environment = crate::test_helpers::EnvGuard::set("HOME", home.path());
    let directory = home.path().join(".ssh");
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("config");
    for (main, inc, (user, port)) in CHANGED_CONDITIONS {
        write(&path, main);
        write(&directory.join("inc"), inc);
        for (config, way) in load(&path, "one").await.into_iter().zip(["one", "several"]) {
            let context = format!("loaded for {way}: {main:?} with {inc:?}");
            let config = config.unwrap();
            assert_eq!(config.user.as_deref(), *user, "{context}");
            assert_eq!(config.port, *port, "{context}");
        }
    }
}

/// Otherwise, the lines after it would apply to the hosts of the block before.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn a_line_that_may_be_a_block_is_an_error() {
    let home = tempfile::tempdir().unwrap();
    let _environment = crate::test_helpers::EnvGuard::set("HOME", home.path());
    std::fs::create_dir(home.path().join(".ssh")).unwrap();
    let path = home.path().join(".ssh/config");

    for block in [
        "\u{feff}Host other",
        "Host:other",
        "Host: other",
        "\"Host other",
        "[Host other]",
        "Host",
        "Host =",
        "Match",
        "Match other",
        "Match originalhost other tagged one",
        "Match originalhost other version one",
        "Match originalhost",
    ] {
        write(&path, &format!("Host one\n User a\n{block}\n Port 7\n"));
        for (result, way) in load(&path, "one").await.into_iter().zip(["one", "several"]) {
            let Err(error) = result else {
                panic!("{block:?} is accepted, {way}");
            };
            let error = format!("{error:#}");
            assert!(error.contains("line 3"), "{block:?}, {way}: {error}");
        }
    }
}

/// `mkdir` only succeeds once. Every lookup of a host must see the same blocks,
/// also the ones that a file included in the block starts.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn match_exec_has_one_result_for_all_lookups_of_a_host() {
    let home = tempfile::tempdir().unwrap();
    let _environment = crate::test_helpers::EnvGuard::set("HOME", home.path());
    let directory = home.path().join(".ssh");
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("config");
    write(
        &path,
        "Match exec \"mkdir %d/made-%n\"\n Include inc\n User a\nMatch final\n Compression yes\n",
    );
    write(
        &directory.join("inc"),
        "Host one\n Port 7\nHost *\n ServerAliveInterval 5\n",
    );

    let config = SshConfig::load_from_file(&path).await.unwrap();
    let clone = config.clone();
    for (host, port) in [("one", Some(7)), ("other", None)] {
        for lookup in [&config, &clone, &config] {
            let resolved = lookup.find_host_config(host);
            assert_eq!(resolved.user.as_deref(), Some("a"), "{host}");
            assert_eq!(resolved.port, port, "{host}");
            assert_eq!(resolved.server_alive_interval, Some(5), "{host}");
            assert_eq!(resolved.compression, Some(true), "{host}");
        }
    }

    // Another run asks again.
    let config = SshConfig::load_from_file(&path).await.unwrap();
    assert_eq!(config.find_host_config("one").user, None);
}

/// An error prints parts of the line, which must not control the terminal.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn errors_escape_the_control_characters_of_a_line() {
    let home = tempfile::tempdir().unwrap();
    let _environment = crate::test_helpers::EnvGuard::set("HOME", home.path());
    let directory = home.path().join(".ssh");
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("config");
    for line in [
        "Bad\u{1b}[31mKeyword yes",
        "Port \u{1b}[31m22",
        "Port 22\r\u{1b}[2K",
        "StrictHostKeyChecking \u{1b}[31myes",
        "Ciphers \u{1b}[31maes",
        "Match \u{1b}[31mall",
        "Match user \"\u{1b}[31m",
        "Host \"\u{1b}[31m",
        "Include \"\u{1b}[31m",
        "Include ${\u{1b}[31m}",
    ] {
        for (main, inc) in [(line, ""), ("Host one\n Include inc", line)] {
            write(&path, &format!("{main}\n"));
            write(&directory.join("inc"), &format!("{inc}\n"));
            for (config, way) in load(&path, "one").await.into_iter().zip(["one", "several"]) {
                let Err(error) = config else {
                    panic!("loaded for {way}: {main:?} with {inc:?} is accepted");
                };
                let text = format!("{error:?}");
                assert!(
                    !text.contains(['\u{1b}', '\r']),
                    "loaded for {way}: {main:?} with {inc:?}: {text:?}"
                );
            }
        }
    }
}
