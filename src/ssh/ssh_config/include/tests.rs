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

use super::*;
use crate::ssh::ssh_config::SshConfig;
use tempfile::TempDir;

/// Files in a directory where relative Includes start.
struct Files {
    directory: TempDir,
}

impl Files {
    fn new(files: &[(&str, &str)]) -> Self {
        let directory = TempDir::new().unwrap();
        let files_in = Self { directory };
        for (name, content) in files {
            files_in.write(name, content);
        }
        files_in
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    fn write(&self, name: &str, content: &str) {
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn load(&self, content: &str) -> Result<SshConfig> {
        self.write("main/config", content);
        let anchor = IncludeSource::with_anchor(self.directory.path().to_path_buf(), true);
        SshConfig::from_sources(vec![(self.path("main/config"), content.into(), anchor)])
    }

    fn port(&self, content: &str, host: &str) -> Option<u16> {
        self.load(content).unwrap().find_host_config(host).port
    }

    fn error(&self, content: &str, host: &str) -> String {
        let result = self
            .load(content)
            .and_then(|config| config.evaluate_destination(host, None, None));
        format!("{:#}", result.unwrap_err())
    }
}

#[test]
fn files_apply_in_the_order_of_the_lines_and_names() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let files = Files::new(&[
        ("d/02.conf", "Host two\n"),
        ("d/01.conf", "Host one\n"),
        ("e/x.conf", "Host x\n"),
    ]);
    let config = files
        .load("Host start\nInclude d/*.conf missing.conf e/*.conf\nHost end\n")
        .unwrap();
    let hosts = config.hosts.iter().map(|host| host.host_patterns.concat());
    assert_eq!(
        hosts.collect::<Vec<_>>(),
        ["start", "one", "two", "x", "end"]
    );
}

/// Not from the directory of the file with the line.
#[test]
fn nested_relative_includes_keep_the_origin_anchor() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let files = Files::new(&[
        ("d/first", "Include nested\n"),
        ("d/nested", "Port 1\n"),
        ("main/nested", "Port 2\n"),
        ("nested", "Port 3\n"),
    ]);
    assert_eq!(files.port("Include d/first\n", "host"), Some(3));
}

#[test]
fn a_token_selects_the_files_of_each_host() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let files = Files::new(&[
        ("c/a", "Port 1\nInclude c/%h.more\n"),
        ("c/a.more", "User a\n"),
        ("c/b", "Port 2\nHost a\n User wrong\n"),
        ("c/real", "Port 3\n"),
        ("c/c-7", "Port 4\n"),
        ("c/nested", "Include c/%n\n"),
    ]);
    let config = files
        .load("Host c\n HostName real\nHost *\nInclude c/%h\nCompression yes\n")
        .unwrap();
    for (host, port, user) in [
        ("a", Some(1), Some("a")),
        ("b", Some(2), None),
        ("c", Some(3), None),
        ("other", None, None),
    ] {
        let found = config.find_host_config(host);
        assert_eq!((found.port, found.user.as_deref()), (port, user), "{host}");
        // The block of the Include goes on after it.
        assert_eq!(found.compression, Some(true), "{host}");
    }
    let config = files.load("Include c/%n-%p\n").unwrap();
    let ports = [Some(7), None].map(|port| config.find_destination_config("c", None, port).port);
    assert_eq!(ports, [Some(4), None]);
    assert_eq!(files.port("Include c/nested\n", "a"), Some(1));
}

#[test]
fn only_the_hosts_with_a_wrong_file_have_an_error() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let files = Files::new(&[("c/good", "Port 1\n"), ("c/bad", "\nPort x\n")]);
    let main = "Compression yes\nInclude c/%h\n";
    assert_eq!(files.port(main, "good"), Some(1));
    let error = files.error(main, "bad");
    for part in ["'bad'", "config, line 2", "c/bad, line 2"] {
        assert!(error.contains(part), "{part}: {error}");
    }
    // Also in a block that does not apply, as in OpenSSH.
    let error = files.error(&format!("Host other\n{main}"), "bad");
    assert!(error.contains("c/bad, line 2"), "{error}");
    // The path of all hosts is an error for all of them.
    assert!(files.load("Host other\nInclude c/bad\n").is_err());
}

#[test]
fn a_file_is_read_once_in_a_run() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let files = Files::new(&[("common", "Port 1\n"), ("c/a", "Include common\n")]);
    let config = files.load("Include c/%h\nMatch final\n User a\n").unwrap();
    assert_eq!(config.find_host_config("a").port, Some(1));
    files.write("common", "Port 2\n");
    files.write("c/a", "Port 3\n");
    let again = config.find_destination_config("a", None, Some(9));
    assert_eq!(again.port, Some(1));
    assert_eq!(config.for_new_run().find_host_config("a").port, Some(3));
}

#[test]
fn cycles_and_deep_chains_end_with_an_error() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let files = Files::new(&[
        ("a", "Include b\n"),
        ("b", "Include a\n"),
        ("c/x", "Include c/%n\n"),
        ("d/x", "Include e\n"),
        ("e", "Include d/%n\n"),
    ]);
    for main in ["Include a\n", "Include c/%n\n", "Include d/%n\n"] {
        let error = files.error(main, "x");
        assert!(error.contains("Maximum include depth (16)"), "{error}");
    }
    for token in ["", "%%", "%n"] {
        let name = |level| format!("level{level}{}", token.replace("%n", "x"));
        for level in 1..17 {
            files.write(
                &name(level).replace("%%", "%"),
                &format!("Include level{}{token}\n", level + 1),
            );
        }
        files.write(&name(17).replace("%%", "%"), "Port 1\n");
        assert_eq!(
            files.port(&format!("Include level2{token}\n"), "x"),
            Some(1)
        );
        let error = files.error(&format!("Include level1{token}\n"), "x");
        assert!(error.contains("Maximum include depth (16)"), "{error}");
    }
}

#[cfg(unix)]
#[test]
fn include_follows_safe_symlink_and_rejects_writable_target() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let files = Files::new(&[("target", "Port 1\n")]);
    symlink(files.path("target"), files.path("link")).unwrap();
    symlink(files.path("target"), files.path("host")).unwrap();
    let mains = ["Include link\n", "Include %n\n"];
    for main in mains {
        assert_eq!(files.port(main, "host"), Some(1));
    }
    let writable = std::fs::Permissions::from_mode(0o622);
    std::fs::set_permissions(files.path("target"), writable).unwrap();
    for main in mains {
        let error = files.error(main, "host");
        assert!(error.contains("Bad permissions"), "{error}");
    }
}
