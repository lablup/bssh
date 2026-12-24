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
pub fn expand_env_vars(input: &str) -> String {
    expand(input, &mut |_| {})
}

/// Like [`expand_env_vars`], but an unset variable is an error with its name.
pub(super) fn expand_set_env_vars(input: &str) -> Result<String, String> {
    let mut unset = None;
    let expanded = expand(input, &mut |name| {
        // A value can look like it has a variable, too, but is just a value.
        let is_written = |text: String| input.contains(&text);
        if unset.is_none() && (is_written(format!("${{{name}}}")) || is_written(format!("${name}")))
        {
            unset = Some(name.to_string());
        }
    });
    unset.map_or(Ok(expanded), Err)
}

/// Expand variables, and call `on_unset` with the name of each unset one.
fn expand(input: &str, on_unset: &mut dyn FnMut(&str)) -> String {
    let mut result = input.to_string();
    let mut processed = 0;

    // Handle ${VAR} syntax
    while processed < result.len() {
        if let Some(start) = result[processed..].find("${") {
            let abs_start = processed + start;
            if let Some(end) = result[abs_start..].find('}') {
                let var_name = &result[abs_start + 2..abs_start + end];
                if !var_name.is_empty() && var_name.chars().all(|c| c.is_alphanumeric() || c == '_')
                {
                    let replacement = std::env::var(var_name).unwrap_or_else(|_| {
                        tracing::debug!("Environment variable {} not found", var_name);
                        on_unset(var_name);
                        format!("${{{var_name}}}")
                    });
                    result.replace_range(abs_start..abs_start + end + 1, &replacement);
                    processed = abs_start + replacement.len();
                } else {
                    processed = abs_start + end + 1;
                }
            } else {
                break;
            }
        } else {
            break;
        }
    }

    // Handle $VAR syntax (but be careful not to expand ${} again)
    let mut expanded = String::with_capacity(result.len());
    let mut rest = result.as_str();
    while let Some(start) = rest.find('$') {
        let (before, variable) = rest.split_at(start);
        expanded.push_str(before);
        let length = variable[1..]
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(variable.len() - 1);
        let (variable, after) = variable.split_at(length + 1);
        let name = &variable[1..];
        match std::env::var(name) {
            _ if name.is_empty() => expanded.push('$'),
            Ok(value) => expanded.push_str(&value),
            Err(_) => {
                tracing::debug!("Environment variable {} not found", name);
                on_unset(name);
                expanded.push_str(variable);
            }
        }
        rest = after;
    }
    expanded.push_str(rest);
    expanded
}

/// Get current username from environment or system.
pub fn get_current_username() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| {
            // Try to get current user from system
            whoami::username().unwrap_or_else(|_| "user".to_string())
        })
}
