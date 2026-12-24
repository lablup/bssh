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

//! Numbers and switches in environment variables that tune bssh.
//!
//! A value that cannot be used is no error, because these variables only tune
//! bssh. The default is used instead, with one warning per run and variable. An
//! empty value counts as unset.

use std::collections::BTreeSet;
use std::fmt::Display;
use std::str::FromStr;
use std::sync::Mutex;

use crate::ssh::ssh_config::diagnostic::escape_field;

/// Read a number. `expected` completes "expected ..." in the warning.
pub(crate) fn number<T: FromStr + Display>(name: &'static str, default: T, expected: &str) -> T {
    let Some(value) = value_of(name) else {
        return default;
    };
    value.parse().unwrap_or_else(|_| {
        warn_once(name, &value, expected, &default);
        default
    })
}

/// Read a switch: `1`, `true`, `yes`, `on` or `0`, `false`, `no`, `off`, in any
/// letter case.
pub(crate) fn switch(name: &'static str, default: bool) -> bool {
    let Some(value) = value_of(name) else {
        return default;
    };
    parse_switch(&value).unwrap_or_else(|| {
        let expected = "1, true, yes, on, 0, false, no or off";
        warn_once(name, &value, expected, if default { "yes" } else { "no" });
        default
    })
}

/// Like [`switch`], for a time when it is not yet known where warnings go.
pub(crate) fn switch_without_warning(name: &str, default: bool) -> bool {
    value_of(name)
        .and_then(|value| parse_switch(&value))
        .unwrap_or(default)
}

/// The value of a variable for a person, with a note if it is not used.
pub fn describe(name: &str, default: &str) -> String {
    let Some(value) = value_of(name) else {
        return format!("{default} (default)");
    };
    let value = escape_field(&value);
    if WARNED.lock().is_ok_and(|warned| warned.contains(name)) {
        format!("{value} (ignored, using {default})")
    } else {
        value.into_owned()
    }
}

/// Warn about all variables now that a run with connections reads later, when a
/// warning could disturb the output of a command or the TUI.
pub fn warn_about_wrong_values() {
    let _ = crate::ssh::CacheConfig::from_env();
    let _ = crate::ssh::ssh_config::env_cache::EnvCacheConfig::from_env();
    let _ = crate::jump::parser::configured_max_jump_hosts();
}

/// The variables that a warning named.
static WARNED: Mutex<BTreeSet<&'static str>> = Mutex::new(BTreeSet::new());

/// The value if it is set and not empty. Bytes that are not UTF-8 are replaced,
/// so such a value is not taken for an unset one.
fn value_of(name: &str) -> Option<String> {
    let value = std::env::var_os(name)?.to_string_lossy().into_owned();
    (!value.is_empty()).then_some(value)
}

fn parse_switch(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn warn_once(name: &'static str, value: &str, expected: &str, default: impl Display) {
    if WARNED.lock().is_ok_and(|mut warned| warned.insert(name)) {
        let value = escape_field(value);
        crate::warningln!("Ignoring {name}='{value}': expected {expected}. Using {default}.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::EnvGuard;

    const NAME: &str = "BSSH_TEST_ENV_VARS";

    #[test]
    #[serial_test::serial]
    fn numbers_and_switches_fall_back_to_the_default() {
        for (value, as_number, as_switch) in [
            ("", 7, true),
            ("12", 12, true),
            ("0", 0, false),
            ("-1", 7, true),
            ("5m", 7, true),
            ("oFF", 7, false),
            ("On", 7, true),
        ] {
            let _guard = EnvGuard::set(NAME, value);
            assert_eq!(number::<u64>(NAME, 7, "a number"), as_number, "{value}");
            assert_eq!(switch(NAME, true), as_switch, "{value}");
            assert_eq!(switch_without_warning(NAME, true), as_switch, "{value}");
        }
        let _guard = EnvGuard::set(NAME, "\u{1b}[1m");
        assert_eq!(describe(NAME, "7"), r"\u{1b}[1m (ignored, using 7)");
        let _guard = EnvGuard::remove(NAME);
        assert_eq!(describe(NAME, "7"), "7 (default)");
    }
}
