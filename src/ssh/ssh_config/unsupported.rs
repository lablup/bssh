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

//! Warnings for accepted options that have no runtime behavior.
//!
//! These are reported for the configuration resolved for one host, not while
//! parsing: at parse time it is unknown which `Host` and `Match` blocks apply,
//! and a multi-host configuration is parsed once for all of its hosts.

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex, PoisonError};

use super::SshHostConfig;

/// Canonical keywords already reported by this process.
static REPORTED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

/// Warn about every option in effect for one resolved host whose runtime
/// behavior bssh does not implement. Each keyword is reported once per process.
pub fn warn_unsupported_options(resolved: &SshHostConfig) {
    let warnings = {
        let mut reported = REPORTED.lock().unwrap_or_else(PoisonError::into_inner);
        new_warnings(resolved, &mut reported)
    };
    for warning in warnings {
        crate::warningln!("{warning}");
    }
}

fn new_warnings(resolved: &SshHostConfig, reported: &mut HashSet<String>) -> Vec<String> {
    resolved
        .unimplemented_option_sources
        .iter()
        // Checked before the once-only slot is taken, so a harmless value on
        // one host cannot hide the warning for another.
        .filter(|(keyword, _)| !matches_builtin_behavior(resolved, keyword))
        .filter(|(keyword, _)| reported.insert((*keyword).clone()))
        .map(|(keyword, location)| {
            format!(
                "Unsupported SSH config option '{keyword}' at {location}; bssh parses this value for inspection but does not implement its runtime behavior"
            )
        })
        .collect()
}

/// Whether the effective value asks for what bssh does anyway.
///
/// This reads the merged typed fields: a `GSSAPIDelegateCredentials no` is
/// never retained as unimplemented, so a later block's `yes` would otherwise
/// look like the effective value.
fn matches_builtin_behavior(resolved: &SshHostConfig, keyword: &str) -> bool {
    match keyword {
        "kbdinteractiveauthentication" => {
            resolved.keyboard_interactive_authentication == Some(false)
        }
        "gssapidelegatecredentials" => resolved.gssapi_delegate_credentials == Some(false),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::ssh_config::SshConfig;

    const REPRODUCTION: &str = "Host other.example
    ForwardX11 yes
    VisualHostKey yes
Match host other.example
    FingerprintHash sha256
";

    fn warnings(config: &SshConfig, host: &str, reported: &mut HashSet<String>) -> Vec<String> {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        new_warnings(&config.find_host_config(host), reported)
            .into_iter()
            .map(|line| {
                let (head, _) = line.split_once(';').unwrap();
                head.replace("Unsupported SSH config option ", "")
            })
            .collect()
    }

    #[test]
    fn only_options_applying_to_the_host_are_reported() {
        let config = SshConfig::parse(REPRODUCTION).unwrap();
        let mut reported = HashSet::new();
        assert!(warnings(&config, "x.example", &mut reported).is_empty());
        assert_eq!(
            warnings(&config, "other.example", &mut reported),
            [
                "'fingerprinthash' at line 5",
                "'forwardx11' at line 2",
                "'visualhostkey' at line 3"
            ]
        );
        assert!(
            warnings(&config, "other.example", &mut reported).is_empty(),
            "each keyword is reported once"
        );
    }

    #[test]
    fn location_is_the_line_supplying_the_effective_value() {
        let config = SshConfig::parse(
            "Host b\n    VisualHostKey yes\nHost a b\n    VisualHostKey no\nHost *\n    VisualHostKey yes\n    Cipher\n    Cipher 3des\n",
        )
        .unwrap();
        for (host, line) in [("a", 4), ("b", 2), ("c", 6)] {
            assert_eq!(
                warnings(&config, host, &mut HashSet::new()),
                [
                    // A valueless directive does not supply the value.
                    "'cipher' at line 8".to_string(),
                    format!("'visualhostkey' at line {line}")
                ],
                "{host}"
            );
        }
        let valueless = SshConfig::parse("Host *\n    Cipher\n").unwrap();
        assert_eq!(
            warnings(&valueless, "a", &mut HashSet::new()),
            ["'cipher' at line 2"]
        );
    }

    #[test]
    fn values_matching_builtin_behavior_are_silent_and_keep_the_slot_free() {
        for keyword in [
            "KbdInteractiveAuthentication",
            "ChallengeResponseAuthentication",
        ] {
            let config = SshConfig::parse(&format!(
                "Host off\n    {keyword} no\nHost *\n    {keyword} yes\n"
            ))
            .unwrap();
            let mut reported = HashSet::new();
            assert!(warnings(&config, "off", &mut reported).is_empty());
            assert_eq!(
                warnings(&config, "on", &mut reported),
                ["'kbdinteractiveauthentication' at line 4"]
            );
        }
    }

    #[test]
    fn earlier_gssapi_delegation_disable_wins_over_a_later_yes() {
        let config = SshConfig::parse(
            "Host off\n    GSSAPIDelegateCredentials no\nHost *\n    GSSAPIDelegateCredentials yes\n",
        )
        .unwrap();
        let mut reported = HashSet::new();
        assert!(warnings(&config, "off", &mut reported).is_empty());
        assert_eq!(
            warnings(&config, "on", &mut reported),
            ["'gssapidelegatecredentials' at line 4"]
        );
    }

    #[test]
    fn command_line_options_keep_the_users_numbering() {
        let mut config = SshConfig::parse("Host *\n    VisualHostKey no\n").unwrap();
        let typed = ["VisualHostKey=yes".to_string()];
        let overrides = ["User=me".to_string(), typed[0].clone()];
        config
            .apply_cli_options_with_sources(&overrides, &typed)
            .unwrap();
        assert_eq!(
            warnings(&config, "a", &mut HashSet::new()),
            ["'visualhostkey' at -o option #1"]
        );
    }
}
