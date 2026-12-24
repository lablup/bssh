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

//! End-to-end tests of lines with too many values: the real binary with the
//! options on the command line, in a given file, and in the default file.

#![cfg(unix)]

use std::path::Path;
use std::process::{Command, Stdio};

/// The exit code and standard error of bssh with `home` as its home directory.
fn run(home: &Path, args: &[&str]) -> (Option<i32>, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_bssh"))
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(home)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let errors = String::from_utf8(output.stderr).unwrap();
    (output.status.code(), errors)
}

const EXTRA: &str = "keyword hostkeyalias extra arguments at end of line at ";

#[test]
fn an_option_with_two_values_is_refused() {
    let home = tempfile::tempdir().unwrap();
    for target in [
        &["-H", "127.0.0.1,127.0.0.2"][..],
        &["127.0.0.1"],
        &["-G", "a"],
    ] {
        // The number counts the `-o` options, not the others.
        let options = ["-p", "1", "-o", "BatchMode=yes", "-o", "HostKeyAlias=a b"];
        let (code, errors) = run(home.path(), &[&options, target, &["true"]].concat());
        assert_ne!(code, Some(0), "{target:?}: {errors}");
        // With `-G`, entries for the other flags count as well.
        let number = if target[0] == "-G" { "" } else { "2" };
        assert!(
            errors.contains(&format!("{EXTRA}-o option #{number}")),
            "{target:?}: {errors}"
        );
    }
}

/// A default file with an error used to be ignored as a whole for several hosts.
#[test]
fn a_file_with_two_values_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let directory = home.path().join(".ssh");
    std::fs::create_dir(&directory).unwrap();
    let file = directory.join("config");
    std::fs::write(
        &file,
        "Host *\n    ConnectTimeout 1\n    HostKeyAlias a b\n",
    )
    .unwrap();
    let explicit = ["-F", file.to_str().unwrap()];
    for options in [&[][..], &explicit] {
        for target in [
            &["-H", "127.0.0.1,127.0.0.2"][..],
            &["127.0.0.1"],
            &["-G", "a"],
        ] {
            let args = [options, &["-p", "1"], target, &["true"]].concat();
            let (code, errors) = run(home.path(), &args);
            assert_ne!(code, Some(0), "{args:?}: {errors}");
            let place = errors.split_once(EXTRA).map(|(_, place)| place);
            assert!(
                place.is_some_and(|place| place.contains(".ssh/config:3: ")),
                "{args:?}: {errors}"
            );
        }
    }
}

#[test]
fn values_of_other_flags_may_contain_spaces() {
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_bssh"))
        .env_clear()
        .env("HOME", home.path())
        .args(["-S", "/tmp/a b", "-O", "check", "127.0.0.1"])
        .output()
        .unwrap();
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(errors.contains("/tmp/a b"), "{errors}");
    assert!(!errors.contains("ControlPath expects"), "{errors}");
}
