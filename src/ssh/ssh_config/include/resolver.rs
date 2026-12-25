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

//! Pattern resolution for Include directive

use anyhow::{Context, Result};
use std::path::PathBuf;

use super::super::diagnostic::{escape_field, escape_path};
use super::super::path::expand_path_internal;
use super::super::value::{split_keyword, tokenize};
use super::validation::validate_glob_pattern;
use crate::ssh::ssh_config::include::IncludeSource;
use crate::utils::diagnostics::log_warning_once;

/// Parse an Include directive line
pub fn parse_include_line(line: &str) -> Result<Option<Vec<String>>> {
    let (keyword, value) = split_keyword(line);
    if keyword != "include" {
        return Ok(None);
    }
    let patterns = tokenize(value, 0)?;
    // OpenSSH accepts a line with only a comment after the keyword.
    if value.is_empty() || patterns.iter().any(String::is_empty) {
        anyhow::bail!("Include directive requires at least one path");
    }
    Ok(Some(patterns))
}

/// Resolve a single include pattern to a list of files
pub fn resolve_include_pattern(pattern: &str, context: &IncludeSource) -> Result<Vec<PathBuf>> {
    // Validate pattern for security before expansion
    validate_glob_pattern(pattern)?;

    if pattern.starts_with('~') && !context.allow_tilde {
        anyhow::bail!("Tilde expansion is not permitted in system SSH config Includes");
    }

    // Expand environment variables and tilde
    let expanded = expand_path_internal(pattern)?;

    // Make relative paths relative to the config directory
    let search_path = if expanded.is_relative() {
        context.anchor.join(&expanded)
    } else {
        expanded
    };

    // Convert to string for glob
    let pattern_str = search_path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("Invalid UTF-8 in path: {}", escape_path(&search_path)))?;

    // Additional validation after expansion
    validate_glob_pattern(pattern_str)?;

    // Limit glob results to prevent resource exhaustion
    const MAX_GLOB_RESULTS: usize = 10_000;
    let mut files = Vec::new();

    // Use glob with options to control behavior
    let glob_options = glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,   // Don't match / with *
        require_literal_leading_dot: true, // Don't match hidden files with *
    };

    for entry in glob::glob_with(pattern_str, glob_options)
        .with_context(|| format!("Invalid glob pattern: {}", escape_field(pattern_str)))?
    {
        if files.len() >= MAX_GLOB_RESULTS {
            anyhow::bail!(
                "Glob pattern '{}' matched too many files (>{MAX_GLOB_RESULTS}). Please use a more specific pattern.",
                escape_field(pattern)
            );
        }

        match entry {
            // OpenSSH reads it as an empty file.
            Ok(path) if path.is_dir() => {
                if path == search_path {
                    log_warning_once!(
                        "Include '{}' is a directory. Name its files, as in '{0}/*'",
                        escape_field(pattern)
                    );
                }
            }
            Ok(path) => files.push(path),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "Error processing glob pattern '{}'",
                        escape_field(pattern_str)
                    )
                });
            }
        }
    }

    // Sort files in lexical order (as per SSH spec)
    files.sort();

    // If no files matched and pattern doesn't contain wildcards, it might be an error
    if files.is_empty() && !pattern.contains('*') && !pattern.contains('?') {
        tracing::debug!(
            "Include pattern '{}' matched no files (this may be intentional)",
            escape_field(pattern)
        );
    }

    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    fn write_config(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) {
        let path = path.as_ref();
        fs::write(path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn test_parse_include_line() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // Test space syntax
        assert_eq!(
            parse_include_line("Include ~/.ssh/config.d/*").unwrap(),
            Some(vec!["~/.ssh/config.d/*".to_string()])
        );

        // Test equals syntax
        assert_eq!(
            parse_include_line("Include=~/.ssh/config.d/*").unwrap(),
            Some(vec!["~/.ssh/config.d/*".to_string()])
        );

        // Test multiple patterns
        assert_eq!(
            parse_include_line("Include /etc/ssh/config.d/* ~/.ssh/extra/*").unwrap(),
            Some(vec![
                "/etc/ssh/config.d/*".to_string(),
                "~/.ssh/extra/*".to_string()
            ])
        );

        // Test case insensitivity
        assert_eq!(
            parse_include_line("include ~/.ssh/config.d/*").unwrap(),
            Some(vec!["~/.ssh/config.d/*".to_string()])
        );

        // Test non-include lines
        assert_eq!(parse_include_line("Host example.com").unwrap(), None);
        assert_eq!(parse_include_line("Included yes").unwrap(), None);
        assert_eq!(parse_include_line("Included=yes").unwrap(), None);
        assert!(parse_include_line("Include").is_err());
        assert_eq!(
            parse_include_line("Include # comment").unwrap(),
            Some(vec![])
        );
        for line in ["Include = a", "INCLUDE\ta", "Include =a", "\"Include\" a"] {
            assert_eq!(
                parse_include_line(line).unwrap(),
                Some(vec!["a".to_string()]),
                "{line:?}"
            );
        }
    }

    #[test]
    fn test_resolve_include_pattern_glob() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        use crate::ssh::ssh_config::include::IncludeSource;

        let temp_dir = TempDir::new().unwrap();

        // Create test config files
        let config_dir = temp_dir.path().join("config.d");
        fs::create_dir(&config_dir).unwrap();

        write_config(config_dir.join("01-first.conf"), "Host first\n");
        write_config(config_dir.join("02-second.conf"), "Host second\n");
        write_config(config_dir.join("03-third.conf"), "Host third\n");

        // Create context
        let main_config = temp_dir.path().join("config");
        fs::write(&main_config, "").unwrap();
        let context = IncludeSource::new(&main_config);

        // Resolve glob pattern
        let pattern = format!("{}/*.conf", config_dir.display());
        let files = resolve_include_pattern(&pattern, &context).unwrap();

        // Should have 3 files in lexical order
        assert_eq!(files.len(), 3);
        assert!(
            files[0]
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .contains("01-first")
        );
        assert!(
            files[1]
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .contains("02-second")
        );
        assert!(
            files[2]
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .contains("03-third")
        );
    }

    #[test]
    fn system_source_rejects_tilde_include_while_user_source_accepts_it() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let anchor = tempfile::tempdir().unwrap();
        let system = IncludeSource::with_anchor(anchor.path().to_path_buf(), false);
        assert!(resolve_include_pattern("~/.ssh/config", &system).is_err());

        let user = IncludeSource::with_anchor(anchor.path().to_path_buf(), true);
        assert!(resolve_include_pattern("~/.ssh/definitely-missing", &user).is_ok());
    }

    #[test]
    fn test_include_with_tilde_expansion() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // Test that tilde expansion is handled
        let patterns = parse_include_line("Include ~/.ssh/config.d/*.conf")
            .unwrap()
            .unwrap();
        assert_eq!(patterns.len(), 1);
        assert!(patterns[0].starts_with("~/"));
    }
}
