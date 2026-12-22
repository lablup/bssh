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

const TTY: &str = "/dev/tty";

fn settings(variables: &[(&str, &str)], defaults: &'static [&'static str]) -> Settings {
    let get = |name: &str| {
        let found = variables.iter().find(|(key, _)| *key == name);
        found.map(|(_, value)| OsString::from(value))
    };
    Settings::new(get, defaults)
}

fn open(has_tty: bool) -> impl FnOnce() -> io::Result<&'static str> {
    move || has_tty.then_some(TTY).ok_or(io::ErrorKind::NotFound.into())
}

/// The table of the documentation, with every way to set each variable.
#[test]
fn the_variables_and_the_terminal_decide_as_in_openssh() {
    const TERMINAL: Option<Answerer<&str>> = Some(Answerer::Terminal(TTY));
    const PROGRAM: Option<Answerer<&str>> = Some(Answerer::Program);
    let displays: [(&[(&str, &str)], bool); 6] = [
        (&[], false),
        (&[("DISPLAY", ""), ("WAYLAND_DISPLAY", "")], false),
        (&[("DISPLAY", ":0")], true),
        (&[("WAYLAND_DISPLAY", "wayland-0")], true),
        (&[("DISPLAY", ""), ("WAYLAND_DISPLAY", "wayland-0")], true),
        (&[("DISPLAY", ":0"), ("WAYLAND_DISPLAY", "")], true),
    ];
    // With a display and a terminal, a display only, a terminal only, neither.
    type Case<'a> = (&'a [Option<&'a str>], [Option<Answerer<&'a str>>; 4]);
    let requirements: [Case; 4] = [
        (
            &[None, Some(""), Some("yes"), Some("forced")],
            [TERMINAL, PROGRAM, TERMINAL, None],
        ),
        (
            &[Some("never"), Some("NEVER")],
            [TERMINAL, None, TERMINAL, None],
        ),
        (
            &[Some("prefer"), Some("Prefer")],
            [PROGRAM, PROGRAM, TERMINAL, None],
        ),
        (
            &[Some("force"), Some("FORCE")],
            [PROGRAM, PROGRAM, PROGRAM, PROGRAM],
        ),
    ];
    for (values, expected) in &requirements {
        for require in *values {
            for (display, has_display) in &displays {
                for has_tty in [true, false] {
                    let mut variables = display.to_vec();
                    variables.push(("SSH_ASKPASS", "/ask"));
                    variables.extend(require.map(|value| ("SSH_ASKPASS_REQUIRE", value)));
                    let index = 2 * usize::from(!has_display) + usize::from(!has_tty);
                    let settings = settings(&variables, &[]);
                    let chosen = settings.choose(open(has_tty)).ok();
                    assert_eq!(chosen, expected[index], "{variables:?} {has_tty}");
                    assert_eq!(
                        settings.availability(open(has_tty)).is_ok(),
                        chosen.is_some()
                    );
                }
            }
        }
    }
}

#[test]
fn the_program_is_named_or_the_first_one_installed() {
    let named = settings(&[("SSH_ASKPASS", "my-askpass")], &["/bin/sh"]);
    assert_eq!(named.program().unwrap(), "my-askpass");
    for variables in [&[][..], &[("SSH_ASKPASS", "")]] {
        // A directory is not a program.
        let installed = settings(variables, &["/nonexistent", "/bin", "/bin/sh", "/bin/ls"]);
        assert_eq!(installed.program().unwrap(), "/bin/sh");
        let error = settings(variables, &["/nonexistent"])
            .program()
            .unwrap_err();
        assert!(error.to_string().contains("set SSH_ASKPASS"), "{error}");
    }
}

/// A login that was not told to use the program must not gain methods that can
/// only fail.
#[test]
fn a_missing_program_counts_only_when_it_was_asked_for() {
    let display = ("DISPLAY", ":0");
    let unset = settings(&[display], &[]);
    let reason = unset.availability(open(false)).unwrap_err();
    assert!(reason.contains("set SSH_ASKPASS"), "{reason}");
    assert!(unset.availability(open(true)).is_ok());
    // Every reason ends up in the error of a failed login.
    for (require, hint) in [("", "DISPLAY"), ("never", "SSH_ASKPASS_REQUIRE=never")] {
        let nobody = settings(&[("SSH_ASKPASS_REQUIRE", require)], &["/bin/sh"]);
        let reason = nobody.availability(open(false)).unwrap_err();
        assert!(reason.contains("SSH_ASKPASS") && reason.contains(hint));
        let error = nobody.choose(open(false)).unwrap_err();
        assert_eq!(error.to_string(), reason);
    }
    for require in ["prefer", "force"] {
        let insisting = settings(&[display, ("SSH_ASKPASS_REQUIRE", require)], &[]);
        assert!(insisting.availability(open(true)).is_ok());
    }
}

#[test]
fn touch_notices_use_the_program_only_away_from_the_terminal_or_in_batch_mode() {
    let program = || TouchNotice::Program("/ask".into());
    for (require, display, elsewhere) in [
        ("", ":0", program()),
        ("", "", TouchNotice::Silent),
        ("prefer", ":0", program()),
        ("prefer", "", TouchNotice::Silent),
        ("force", "", program()),
        ("never", ":0", TouchNotice::Silent),
    ] {
        let settings = settings(
            &[
                ("SSH_ASKPASS", "/ask"),
                ("SSH_ASKPASS_REQUIRE", require),
                ("DISPLAY", display),
            ],
            &[],
        );
        assert_eq!(settings.touch_notice(false, true), TouchNotice::Stderr);
        for (batch, stderr_is_terminal) in [(false, false), (true, false), (true, true)] {
            assert_eq!(
                settings.touch_notice(batch, stderr_is_terminal),
                elsewhere,
                "{require:?} {display:?}"
            );
        }
    }
    let missing = settings(&[("DISPLAY", ":0")], &[]);
    assert_eq!(missing.touch_notice(true, true), TouchNotice::Silent);
}
