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

//! Configuration utility functions.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Expand tilde (~) in path to home directory.
pub fn expand_tilde(path: &Path) -> PathBuf {
    if let Some(path_str) = path.to_str()
        && path_str.starts_with("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(path_str.replacen("~", &home, 1));
    }
    path.to_path_buf()
}

/// Expand environment variables in a string.
/// Supports ${VAR} and $VAR syntax. An unset variable stays as it is written.
/// The values are used as they are, also if they look like variables.
pub fn expand_env_vars(input: &str) -> String {
    expand(input, &mut |_| {})
}

/// Like [`expand_env_vars`], but an unset variable is an error with its name.
pub(super) fn expand_set_env_vars(input: &str) -> Result<String, String> {
    let mut unset = None;
    let expanded = expand(input, &mut |name| {
        unset.get_or_insert_with(|| name.to_string());
    });
    unset.map_or(Ok(expanded), Err)
}

/// Expand variables, and call `on_unset` with the name of each unset one.
fn expand(input: &str, on_unset: &mut dyn FnMut(&str)) -> String {
    let mut expanded = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('$') {
        let (before, variable) = rest.split_at(start);
        expanded.push_str(before);
        let (name, length) = variable_at_start(variable);
        let (written, after) = variable.split_at(length);
        rest = after;
        if name.is_empty() {
            expanded.push_str(written);
            continue;
        }
        match std::env::var(name) {
            Ok(value) => expanded.push_str(&value),
            Err(_) => {
                tracing::debug!("Environment variable {} not found", name);
                on_unset(name);
                expanded.push_str(written);
            }
        }
    }
    expanded.push_str(rest);
    expanded
}

/// The name of the variable that `text` begins with, after its `$`, and how many
/// bytes `${name}` or `$name` has. Without a name, these bytes are plain text.
fn variable_at_start(text: &str) -> (&str, usize) {
    if let Some(braced) = text.strip_prefix("${") {
        let name = braced.split_once('}').map_or("", |(name, _)| name);
        return if !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_') {
            (name, name.len() + "${}".len())
        } else {
            ("", "${".len())
        };
    }
    let name = &text[1..];
    let end = name.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    let end = end.unwrap_or(name.len());
    (&name[..end], 1 + end)
}

/// The name of the local user, which is also the user name for a host or jump host
/// without one of its own. As in OpenSSH, it is that of the account, whatever the
/// environment says.
///
/// Containers may run with a user ID that has no account, for which OpenSSH ends.
/// Only then the environment counts.
pub fn get_current_username() -> String {
    // Every host asks for it, and a directory service may be slow.
    static ACCOUNT: OnceLock<Option<String>> = OnceLock::new();
    let account = ACCOUNT.get_or_init(|| whoami::username().ok());
    account.clone().unwrap_or_else(|| {
        ["USER", "USERNAME", "LOGNAME"]
            .iter()
            .filter_map(|name| std::env::var(name).ok())
            .find(|user| !user.is_empty())
            .unwrap_or_else(|| "user".to_string())
    })
}
