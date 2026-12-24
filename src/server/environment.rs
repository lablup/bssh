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
//! The environment of the commands and shells that bssh-server starts.
//!
//! Both get the same one. Later sources replace the values of earlier ones:
//!
//! 1. A default `PATH`, and the `TERM` of a client with a terminal.
//! 2. `shell.env`, for all users.
//! 3. The `env` of the user.
//! 4. `HOME`, `USER`, `LOGNAME` and `SHELL`, which describe the user.
//!
//! Nothing comes from the environment of the server itself.

use std::collections::HashMap;

use tokio::process::Command;

use crate::shared::auth_types::UserInfo;

const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

/// Variables that make programs load or run other code. They cannot be set.
const DANGEROUS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "PERL5LIB",
    "PYTHONPATH",
    "RUBYLIB",
];

/// Variables that always describe the user.
const OF_USER: &[&str] = &["HOME", "USER", "LOGNAME", "SHELL"];

/// Why a configured variable cannot be set.
pub(super) fn problem(name: &str, value: &str) -> Option<&'static str> {
    if DANGEROUS.contains(&name) {
        Some("cannot be set, because it makes programs load or run other code")
    } else if name.is_empty() || name.contains(['=', '\0']) {
        Some("is not a valid name")
    } else if value.contains('\0') {
        Some("has a value with a null character")
    } else {
        None
    }
}

/// Whether a configured variable is replaced with a value of the user.
pub(super) fn is_of_user(name: &str) -> bool {
    OF_USER.contains(&name)
}

/// Give `command` the environment of `user`. `common` is for all users, `term`
/// is the type of the terminal if there is one.
pub(super) fn set(
    command: &mut Command,
    user: &UserInfo,
    common: &HashMap<String, String>,
    term: Option<&str>,
) {
    command.env_clear().env("PATH", DEFAULT_PATH);
    if let Some(term) = term {
        command.env("TERM", term);
    }
    for (name, value) in common.iter().chain(&user.env) {
        if let Some(problem) = problem(name, value) {
            tracing::warn!(user = %user.username, "The environment variable {name:?} {problem}");
            continue;
        }
        command.env(name, value);
    }
    command
        .env("HOME", &user.home_dir)
        .env("USER", &user.username)
        .env("LOGNAME", &user.username)
        .env("SHELL", &user.shell);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn variables(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        let pairs = pairs.iter();
        pairs
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn later_sources_replace_earlier_ones() {
        let mut user = UserInfo::new("alice")
            .with_home_dir("/srv/alice")
            .with_shell("/bin/own");
        user.env = variables(&[("B", "user"), ("C", "user"), ("HOME", "/"), ("ENV", "x")]);
        let common = variables(&[("A", "all"), ("B", "all"), ("TERM", "all"), ("USER", "all")]);
        let mut command = Command::new("true");
        set(&mut command, &user, &common, Some("vt100"));
        let mut found: Vec<_> = command
            .as_std()
            .get_envs()
            .filter_map(|(name, value)| Some((name.to_str()?, value?.to_str()?)))
            .collect();
        found.sort_unstable();
        let expected = [
            ("A", "all"),
            ("B", "user"),
            ("C", "user"),
            ("HOME", "/srv/alice"),
            ("LOGNAME", "alice"),
            ("PATH", DEFAULT_PATH),
            ("SHELL", "/bin/own"),
            ("TERM", "all"),
            ("USER", "alice"),
        ];
        assert_eq!(found, expected);
    }

    #[test]
    fn names_and_values_are_checked() {
        assert_eq!(problem("LANG", "C.UTF-8"), None);
        assert_eq!(problem("PATH", "/bin"), None);
        for (name, value) in [("", ""), ("A=B", ""), ("A\0", ""), ("A", "\0")] {
            assert!(problem(name, value).is_some(), "{name:?} {value:?}");
        }
        for name in DANGEROUS {
            assert!(problem(name, "").is_some(), "{name}");
        }
    }
}
