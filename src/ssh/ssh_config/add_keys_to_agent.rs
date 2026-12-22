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
//! `AddKeysToAgent` values.

use std::fmt;
use std::num::NonZeroU32;

use super::diagnostic::escape_field;
use crate::utils::convtime::{ConvtimeError, parse_convtime};

/// Whether a key read from a file is added to the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AddKeysMode {
    /// Never add keys.
    #[default]
    No,
    /// Add keys without asking.
    Yes,
    /// Ask on the terminal before adding a key.
    Ask,
    /// Add keys so that the agent confirms each use.
    Confirm,
}

/// A parsed `AddKeysToAgent` value.
///
/// Only `Yes` and `Confirm` can carry a lifetime, as in OpenSSH, so the two
/// parts are read through accessors instead of being public fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AddKeysToAgent {
    mode: AddKeysMode,
    lifetime: Option<NonZeroU32>,
}

impl AddKeysToAgent {
    /// Parse the arguments of one `AddKeysToAgent` directive.
    ///
    /// Follows `oAddKeysToAgent` in OpenSSH's `readconf.c`: a mode keyword, a
    /// bare duration (which means `yes` with that lifetime), or `confirm`
    /// followed by a duration. A zero duration means no lifetime.
    pub(crate) fn parse(args: &[String]) -> Result<Self, String> {
        let (value, interval) = match args {
            [value] => (value, None),
            [value, interval] => (value, Some(interval)),
            [] => return Err("missing value".to_string()),
            [_, _, extra, ..] => {
                return Err(format!(
                    "unexpected extra argument '{}'",
                    escape_field(extra)
                ));
            }
        };
        let mode = match value.to_ascii_lowercase().as_str() {
            "no" | "false" => Some(AddKeysMode::No),
            "yes" | "true" => Some(AddKeysMode::Yes),
            "ask" => Some(AddKeysMode::Ask),
            "confirm" => Some(AddKeysMode::Confirm),
            _ => None,
        };
        match (mode, interval) {
            (Some(mode), None) => Ok(Self {
                mode,
                lifetime: None,
            }),
            (Some(AddKeysMode::Confirm), Some(interval)) => Ok(Self {
                mode: AddKeysMode::Confirm,
                lifetime: parse_lifetime(interval)?,
            }),
            (None, None) => Ok(Self {
                mode: AddKeysMode::Yes,
                lifetime: parse_lifetime(value)?,
            }),
            (_, Some(_)) => Err("only 'confirm' can be followed by a time interval".to_string()),
        }
    }

    #[must_use]
    pub const fn mode(self) -> AddKeysMode {
        self.mode
    }

    /// How long the agent keeps an added key; `None` is unlimited.
    #[must_use]
    pub const fn lifetime(self) -> Option<NonZeroU32> {
        self.lifetime
    }

    /// Whether keys may be added at all.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !matches!(self.mode, AddKeysMode::No)
    }
}

fn parse_lifetime(value: &str) -> Result<Option<NonZeroU32>, String> {
    parse_convtime(value)
        .map(NonZeroU32::new)
        .map_err(|error| {
            let value = escape_field(value);
            match error {
                ConvtimeError::Invalid => format!(
                    "invalid value '{value}'; expected yes, no, ask, confirm, or a time interval such as 1h"
                ),
                ConvtimeError::TooLarge => format!("time interval '{value}' is too large"),
            }
        })
}

/// The spelling `ssh -G` prints.
impl fmt::Display for AddKeysToAgent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.mode, self.lifetime) {
            (AddKeysMode::Confirm, Some(lifetime)) => write!(formatter, "confirm {lifetime}"),
            (_, Some(lifetime)) => write!(formatter, "{lifetime}"),
            (AddKeysMode::No, None) => formatter.write_str("false"),
            (AddKeysMode::Yes, None) => formatter.write_str("true"),
            (AddKeysMode::Ask, None) => formatter.write_str("ask"),
            (AddKeysMode::Confirm, None) => formatter.write_str("confirm"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::ssh_config::{SshConfig, render_resolved_config};

    fn setting(mode: AddKeysMode, seconds: u32) -> AddKeysToAgent {
        AddKeysToAgent {
            mode,
            lifetime: NonZeroU32::new(seconds),
        }
    }

    fn dumped(config: &SshConfig) -> String {
        render_resolved_config("target", &config.find_host_config("target"))
            .unwrap()
            .lines()
            .filter(|line| line.starts_with("addkeystoagent"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Every accepted form, with the `-G` line OpenSSH prints for it.
    #[test]
    fn accepted_values_parse_and_dump_like_openssh() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        for (value, expected, dump) in [
            ("no", setting(AddKeysMode::No, 0), "false"),
            ("false", setting(AddKeysMode::No, 0), "false"),
            ("yes", setting(AddKeysMode::Yes, 0), "true"),
            ("true", setting(AddKeysMode::Yes, 0), "true"),
            ("0", setting(AddKeysMode::Yes, 0), "true"),
            ("1h", setting(AddKeysMode::Yes, 3600), "3600"),
            ("ask", setting(AddKeysMode::Ask, 0), "ask"),
            ("confirm", setting(AddKeysMode::Confirm, 0), "confirm"),
            ("confirm 0", setting(AddKeysMode::Confirm, 0), "confirm"),
            (
                "confirm 1h",
                setting(AddKeysMode::Confirm, 3600),
                "confirm 3600",
            ),
            ("YES", setting(AddKeysMode::Yes, 0), "true"),
            (
                "Confirm 1H30m",
                setting(AddKeysMode::Confirm, 5400),
                "confirm 5400",
            ),
        ] {
            let config = SshConfig::parse(&format!("Host *\n    AddKeysToAgent {value}\n"))
                .unwrap_or_else(|error| panic!("{value}: {error:#}"));
            let resolved = config.find_host_config("target");
            assert_eq!(resolved.add_keys_to_agent, Some(expected), "{value}");
            assert_eq!(dumped(&config), format!("addkeystoagent {dump}"), "{value}");
        }

        let unset = SshConfig::parse("Host *\n    Port 22\n").unwrap();
        assert_eq!(unset.find_host_config("target").add_keys_to_agent, None);
        assert_eq!(dumped(&unset), "addkeystoagent false");
    }

    #[test]
    fn invalid_values_are_configuration_errors() {
        for value in [
            "",
            "yes 1h",
            "no 1h",
            "ask 1h",
            "1x",
            "maybe",
            "1h 2h",
            "confirm 1x",
            "confirm 1h x",
            "yes yes",
            "2147483648",
        ] {
            let error = SshConfig::parse(&format!("Host *\n    AddKeysToAgent {value}\n"))
                .expect_err(value);
            assert!(
                format!("{error:#}").contains("AddKeysToAgent"),
                "{value}: {error:#}"
            );
        }
    }

    #[test]
    fn rejected_values_are_escaped_in_the_error() {
        let bad = "1h\u{1b}[2J\nFORGED".to_string();
        for arguments in [
            vec![bad.clone()],
            vec!["confirm".to_string(), bad.clone()],
            vec!["confirm".to_string(), "1h".to_string(), bad],
        ] {
            let error = AddKeysToAgent::parse(&arguments).unwrap_err();
            assert!(!error.chars().any(char::is_control), "{error:?}");
        }
    }

    /// Mode and lifetime come from one directive: an earlier `no` blocks a
    /// later value, and a lifetime is never combined with another block's mode.
    #[test]
    fn first_obtained_value_wins_as_a_unit() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        for (first, later, dump) in [
            ("no", "yes", "false"),
            ("confirm", "1h", "confirm"),
            ("1h", "confirm", "3600"),
        ] {
            let config = SshConfig::parse(&format!(
                "Host target\n    AddKeysToAgent {first}\nHost *\n    AddKeysToAgent {later}\n"
            ))
            .unwrap();
            assert_eq!(dumped(&config), format!("addkeystoagent {dump}"));
        }
    }
}
