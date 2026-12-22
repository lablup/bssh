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

use crate::ui::Colorize;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::path::Path;
use tokio::fs;

use crate::commands::error_format::format_connection_error;
use crate::executor::{self, CtrlC, Jobs};
use crate::ssh::ssh_config::diagnostic::escape_field;
use crate::ui::OutputFormatter;

use super::upload::FileTransferParams;

/// Characters that make a remote path a pattern, or belong to one.
const WILDCARDS: [char; 4] = ['*', '?', '[', ']'];

/// Longest path that Linux accepts, and more than any other system does.
const MAX_PATH_BYTES: usize = 4096;

/// A command that lists what `pattern` matches, one path per line and
/// directories with a slash at the end. It succeeds without a match too.
///
/// Only wildcards and the backslash, which takes the next character literally,
/// are special. The caller has refused all other syntax, quotes and line breaks
/// in particular, so the login shell passes the quoted text on unchanged. It
/// does not read the pattern itself, because shells differ: csh takes `2>` for
/// an argument, fish has no `[...]`, and both may replace `ls`.
fn list_command(pattern: &str) -> String {
    let mut word = String::with_capacity(pattern.len());
    let mut is_escaped = false;
    for character in pattern.chars() {
        if matches!(character, ' ' | '~') && !is_escaped {
            word.push('\\');
        }
        word.push(character);
        is_escaped = character == '\\' && !is_escaped;
    }
    if is_escaped {
        word.push('\\');
    }
    format!("sh -c 'ls -1dp -- {word} 2>/dev/null || true'")
}

/// One element of a pattern.
#[derive(PartialEq)]
enum Token {
    Character(char),
    AnyCharacter,
    AnyText,
}

/// The elements of one component of a pattern. What a bracket expression
/// matches depends on the locale of the host, so it stands for any character.
fn tokens(component: &str) -> Vec<Token> {
    let characters: Vec<char> = component.chars().collect();
    let mut tokens = Vec::with_capacity(characters.len());
    let mut position = 0;
    while let Some(&character) = characters.get(position) {
        position += 1;
        tokens.push(match character {
            '*' => Token::AnyText,
            '?' => Token::AnyCharacter,
            '[' => match end_of_bracket(&characters, position) {
                Some(end) => {
                    position = end;
                    Token::AnyCharacter
                }
                None => Token::Character('['),
            },
            '\\' => match characters.get(position) {
                Some(&escaped) => {
                    position += 1;
                    Token::Character(escaped)
                }
                None => break,
            },
            _ => Token::Character(character),
        });
    }
    tokens
}

/// The position after the bracket expression whose content starts at `start`.
fn end_of_bracket(characters: &[char], start: usize) -> Option<usize> {
    // The first character is content even if it is a closing bracket.
    let mut position = start;
    loop {
        match characters.get(position)? {
            ']' if position > start => return Some(position + 1),
            '\\' => position += 2,
            // A class such as `[:digit:]`.
            '[' if characters.get(position + 1) == Some(&':') => {
                let rest = &characters[position + 2..];
                let class = rest.windows(2).position(|pair| pair == [':', ']']);
                position += class.map_or(1, |length| length + 4);
            }
            _ => position += 1,
        }
    }
}

/// Whether a component of a listed path is one that `pattern` asks for.
fn component_matches(pattern: &str, name: &str) -> bool {
    let tokens = tokens(pattern);
    // Wildcards do not match hidden names. Some shells let `.*` match `..`.
    if name == ".." || name.starts_with('.') && tokens.first() != Some(&Token::Character('.')) {
        return false;
    }
    if name == "." {
        return tokens == [Token::Character('.')];
    }
    // Only the start of an absolute path has no name.
    if name.is_empty() {
        return tokens.is_empty();
    }
    let name: Vec<char> = name.chars().collect();
    let (mut token, mut position) = (0, 0);
    // Where to go on when the text of the last `*` has to be longer.
    let mut retry = None;
    while position < name.len() {
        match tokens.get(token) {
            Some(Token::AnyText) => {
                token += 1;
                retry = Some((token, position));
                continue;
            }
            Some(Token::AnyCharacter) => {}
            Some(Token::Character(character)) if *character == name[position] => {}
            _ => {
                let Some((after, start)) = retry else {
                    return false;
                };
                retry = Some((after, start + 1));
                (token, position) = (after, start + 1);
                continue;
            }
        }
        token += 1;
        position += 1;
    }
    tokens[token..].iter().all(|token| *token == Token::AnyText)
}

/// What a host lists for a pattern.
#[derive(Debug, Default, PartialEq)]
struct Listing {
    files: Vec<String>,
    directories: usize,
    /// Lines that are no usable answer.
    ignored: Vec<String>,
}

/// Read the output of [`list_command`] for `pattern`.
///
/// All hosts are asked for the listed files, so a line counts only if the
/// pattern matches it. Otherwise the first host, or somebody who may create
/// names with line breaks there, could choose any file of the other hosts.
/// Names with control characters are left out, as they could forge messages.
fn read_listing(pattern: &str, output: &[u8]) -> Listing {
    let components: Vec<&str> = pattern.split('/').collect();
    let mut listing = Listing::default();
    for line in String::from_utf8_lossy(output).split('\n') {
        let path = line.strip_suffix('/').unwrap_or(line);
        let is_match = path.len() <= MAX_PATH_BYTES
            && !path.chars().any(char::is_control)
            && path.split('/').count() == components.len()
            && path
                .split('/')
                .zip(&components)
                .all(|(name, component)| component_matches(component, name));
        if is_match && path.len() < line.len() {
            listing.directories += 1;
        } else if is_match {
            listing.files.push(path.to_string());
        } else if !line.is_empty() && !path.split('/').any(|name| matches!(name, "." | "..")) {
            listing.ignored.push(line.to_string());
        }
    }
    listing
}

/// Two files that would be saved under the same name.
fn same_name(files: &[String]) -> Option<(&str, &str)> {
    let mut seen = HashMap::new();
    files.iter().find_map(|file| {
        let name = Path::new(file).file_name()?.to_string_lossy();
        // The usual file systems of macOS do not tell the case of names apart.
        let name = if cfg!(target_os = "macos") {
            name.to_lowercase()
        } else {
            name.into_owned()
        };
        let earlier = seen.insert(name, file.as_str())?;
        Some((earlier, file.as_str()))
    })
}

pub async fn download_file(
    params: FileTransferParams<'_>,
    source: &str,
    destination: &Path,
) -> Result<()> {
    // Security: Validate the remote source path. Only here it may be a pattern.
    crate::security::validate_remote_path(&source.replace(WILDCARDS, "_"))
        .with_context(|| format!("Invalid source path: {source}"))?;
    let validated_source = source.to_string();

    // Security: Validate the local destination path
    let validated_destination = crate::security::validate_local_path(destination)
        .with_context(|| format!("Invalid destination path: {destination:?}"))?;

    // Create destination directory if it doesn't exist
    if !validated_destination.exists() {
        fs::create_dir_all(&validated_destination)
            .await
            .with_context(|| {
                format!(
                    "Failed to create destination directory: {}",
                    validated_destination.display()
                )
            })?;
    }

    let key_path_str = params.key_path.map(|p| p.to_string_lossy().to_string());
    let executor = params.executor(params.nodes.clone());
    // Covers all steps, so that a press between two of them is not lost.
    let mut ctrl_c = CtrlC::listen(params.batch)?;

    // Check if source contains glob pattern
    let has_glob = validated_source.contains('*')
        || validated_source.contains('?')
        || validated_source.contains('[');

    // Check if source is a directory (for recursive download)
    let is_directory = if params.recursive && !has_glob {
        // Use a test command to check if source is a directory
        let test_cmd = format!("test -d '{validated_source}' && echo 'dir' || echo 'file'");
        let test_results = executor
            .execute_until_interrupted(&test_cmd, &mut ctrl_c)
            .await?;
        test_results.iter().any(|r| {
            r.result
                .as_ref()
                .is_ok_and(|res| String::from_utf8_lossy(&res.output).trim() == "dir")
        })
    } else {
        false
    };

    if is_directory {
        // Recursive directory download using SFTP
        println!(
            "\n{} {} {} {} from {} nodes {}\n",
            "▶".cyan(),
            "Recursively downloading directory".cyan().bold(),
            validated_source.green(),
            "from".dimmed(),
            params.nodes.len().to_string().yellow(),
            "(SFTP)".dimmed()
        );

        let mut total_success = 0;
        let mut total_failed = 0;

        // Download the entire directory from each node
        for (completed, node) in params.nodes.iter().enumerate() {
            let node_dir = validated_destination.join(node.to_string());
            let ssh_connection_config = params
                .ssh_connection_config_resolver
                .resolve_for_host(node.config_host());

            println!(
                "\n{} {} {} {} {:?}",
                "▶".cyan(),
                "Downloading from".cyan(),
                node.to_string().bold(),
                "to".dimmed(),
                node_dir
            );

            // Use the download_dir_from_node function directly
            let download = executor::download_dir_from_node(
                node.clone(),
                &validated_source,
                &node_dir,
                key_path_str.as_deref(),
                params.strict_mode,
                params.use_agent,
                params.use_password,
                params.jump_hosts.as_deref(), // Pass jump hosts from params
                params.connect_timeout,
                params.ssh_config, // Pass ssh_config for ProxyJump resolution
                params.ssh_password.clone(),
                &ssh_connection_config,
                &params.ssh_connection_config_resolver,
            );
            let running = params.nodes.len() - completed;
            let jobs = Jobs::in_sequence("downloads", running, completed);
            let result = ctrl_c.wait_for(download, &jobs).await;

            match result {
                Ok(_) => {
                    println!(
                        "  {} {}",
                        "●".green(),
                        "Successfully downloaded directory".green()
                    );
                    total_success += 1;
                }
                Err(e) => {
                    println!(
                        "  {} {} {}",
                        "●".red(),
                        "Failed to download directory:".red(),
                        format_connection_error(&e).dimmed()
                    );
                    total_failed += 1;
                }
            }
        }

        println!(
            "{}",
            OutputFormatter::format_summary(
                total_success + total_failed,
                total_success,
                total_failed
            )
        );

        if total_failed > 0 {
            std::process::exit(1);
        }
    } else if has_glob {
        println!(
            "Resolving glob pattern '{}' for {} nodes...",
            source,
            params.nodes.len()
        );

        // The first node decides which files all of them are asked for
        let test_node = params
            .nodes
            .first()
            .ok_or_else(|| anyhow::anyhow!("No nodes available"))?;
        // Commands and SFTP both start in the home directory of the user.
        let pattern = validated_source
            .strip_prefix("~/")
            .unwrap_or(&validated_source);
        let glob_command = list_command(pattern);

        let mut glob_results = params
            .executor(vec![test_node.clone()])
            .execute_until_interrupted(&glob_command, &mut ctrl_c)
            .await?;
        let glob_result = glob_results
            .pop()
            .ok_or_else(|| anyhow::anyhow!("No result from {test_node}"))?
            .result?;

        let Listing {
            files: remote_files,
            directories,
            ignored,
        } = read_listing(pattern, &glob_result.output);

        if let Some(line) = ignored.first() {
            let start: String = line.chars().take(100).collect();
            println!(
                "{} {} line(s) from {test_node} that are not usable names of matching files, such as \"{}\"",
                "Ignoring".yellow(),
                ignored.len(),
                escape_field(&start)
            );
        }
        if directories > 0 {
            println!(
                "{} {directories} matching directories. Use -r with the path of a directory to download it.",
                "Skipping".yellow()
            );
        }
        if remote_files.is_empty() {
            anyhow::bail!("No files found matching pattern: {validated_source}");
        }
        if let Some((first, second)) = same_name(&remote_files) {
            anyhow::bail!(
                "{first} and {second} would be saved under the same name. Use a pattern that matches only one of them"
            );
        }

        println!(
            "\n{} {} {} file(s) matching pattern:",
            "▶".cyan(),
            "Found".bold(),
            remote_files.len().to_string().yellow()
        );
        for file in &remote_files {
            println!("  {} {}", "•".dimmed(), file.cyan());
        }
        println!(
            "{} {}\n",
            "Destination:".bold(),
            validated_destination.display()
        );

        // Download each file
        let results = executor
            .download_files_until_interrupted(
                remote_files.clone(),
                &validated_destination,
                &mut ctrl_c,
            )
            .await?;

        // Print results
        let mut total_success = 0;
        let mut total_failed = 0;

        for result in &results {
            result.print_summary();
            if result.is_success() {
                total_success += 1;
            } else {
                total_failed += 1;
            }
        }

        println!(
            "{}",
            OutputFormatter::format_summary(
                total_success + total_failed,
                total_success,
                total_failed
            )
        );

        if total_failed > 0 {
            std::process::exit(1);
        }
    } else {
        // Single file download
        println!(
            "\n{} {} {} from {} nodes to {} {}\n",
            "▶".cyan(),
            "Downloading".cyan().bold(),
            validated_source.green(),
            params.nodes.len().to_string().yellow(),
            validated_destination.display(),
            "(SFTP)".dimmed()
        );

        let results = executor
            .download_file_until_interrupted(&validated_source, &validated_destination, &mut ctrl_c)
            .await?;

        // Print results
        for result in &results {
            result.print_summary();
        }

        // Print summary
        let success_count = results.iter().filter(|r| r.is_success()).count();
        let failed_count = results.len() - success_count;

        println!(
            "{}",
            OutputFormatter::format_summary(
                success_count + failed_count,
                success_count,
                failed_count
            )
        );

        if failed_count > 0 {
            std::process::exit(1);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::CliTtyMode;
    use crate::ssh::known_hosts::StrictHostKeyChecking;
    use crate::ssh::tokio_client::SshConnectionConfigResolver;

    /// What the shell of a host finds for `pattern` in `directory`.
    fn list(login_shell: &str, directory: &Path, pattern: &str) -> Listing {
        let output = std::process::Command::new(login_shell)
            .args(["-c", &list_command(pattern)])
            .current_dir(directory)
            .env("HOME", directory)
            .output()
            .unwrap();
        assert!(output.status.success(), "{pattern}: {output:?}");
        read_listing(pattern, &output.stdout)
    }

    #[test]
    fn a_pattern_finds_files_with_any_name_and_no_directories() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for name in ["my logs", "my logs/old.log", "logs"] {
            std::fs::create_dir(root.join(name)).unwrap();
        }
        // The last two are what an unquoted space would find.
        for name in [
            "my logs/a.log",
            "my logs/b c.log",
            "my logs/*",
            "-l.txt",
            "my",
            "logs/x.log",
        ] {
            std::fs::write(root.join(name), "").unwrap();
        }
        let cases = [
            (
                "my logs/*.log",
                &["my logs/a.log", "my logs/b c.log"][..],
                1,
            ),
            ("my\\ logs/?.log", &["my logs/a.log"], 0),
            ("my logs/[a-b]*c.log", &["my logs/b c.log"], 0),
            ("my logs/\\*", &["my logs/*"], 0),
            ("-*.txt", &["-l.txt"], 0),
            ("my log*", &[], 1),
            ("missing*", &[], 0),
            ("missing*\\", &[], 0),
            // Taken literally, as these are not at the start of a path.
            ("~/my logs/a.*", &[], 0),
            // Some shells find the parent directory with these.
            (".*/my", &[], 0),
            ("logs/.[.]/my logs/*", &[], 0),
        ];
        let shells = ["sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish"];
        for shell in shells {
            let Some(shell) = ["/bin", "/usr/bin"]
                .map(|directory| format!("{directory}/{shell}"))
                .into_iter()
                .find(|shell| Path::new(shell).exists())
            else {
                continue;
            };
            for (pattern, files, directories) in &cases {
                let expected = Listing {
                    files: files.iter().map(|file| file.to_string()).collect(),
                    directories: *directories,
                    ignored: Vec::new(),
                };
                assert_eq!(list(&shell, root, pattern), expected, "{shell} {pattern}");
            }
        }
    }

    /// The other hosts are asked for these names too.
    #[test]
    fn names_that_the_pattern_does_not_match_are_ignored() {
        for (pattern, name) in [
            ("/logs/*.log", "/logs/.log"),
            ("/logs/*.log", "/logs/a.txt"),
            ("/logs/*.log", "/logs/sub/a.log"),
            ("/logs/*.log", "/etc/a.log"),
            ("/logs/*.log", "logs/a.log"),
            ("/logs/*.log", "Welcome!"),
            ("*", "/etc/passwd"),
            ("*", ".profile"),
            ("a?b", "ab"),
            ("[a]", "ab"),
            ("\\*", "a"),
            ("/logs/*", "/logs/a\x1b[2Jb"),
            ("/logs/*", "/logs/a\rb"),
        ] {
            let listing = read_listing(pattern, format!("{name}\n").as_bytes());
            assert_eq!(listing.ignored, [name], "{pattern}");
            assert!(listing.files.is_empty(), "{pattern} {name}");
        }
        let long = "a".repeat(MAX_PATH_BYTES + 1);
        assert_eq!(read_listing("*", long.as_bytes()).ignored, [long]);
        // A directory whose name ends with a line break.
        let listing = read_listing("/tmp/*/*/*", b"/tmp/a\n/etc/shadow\n");
        assert!(listing.files.is_empty(), "{listing:?}");
        // Not worth a message, because older shells find them for `.*`.
        for name in ["/logs/./", "/logs/../", "/logs/../etc/passwd"] {
            assert_eq!(
                read_listing("/logs/.*", name.as_bytes()),
                Listing::default()
            );
            assert_eq!(
                read_listing("/logs/.*/*/*", name.as_bytes()),
                Listing::default()
            );
        }
    }

    #[test]
    fn names_that_the_pattern_matches_are_kept() {
        for (pattern, name) in [
            ("/logs/*", "/logs/日本 語.log"),
            ("/logs/*a*b*", "/logs/xaabab"),
            ("/logs/**", "/logs/a"),
            ("./.*c", "./.bashrc"),
            ("[[:alpha:]]x", "bx"),
            ("[]a]x", "]x"),
            ("[[]x", "[x"),
            ("[\\]]x", "]x"),
            ("[a", "[a"),
            ("a\\?", "a?"),
            ("*", "a"),
        ] {
            let listing = read_listing(pattern, format!("{name}\n").as_bytes());
            assert_eq!(listing.files, [name], "{pattern}");
        }
    }

    #[test]
    fn files_that_would_overwrite_each_other_are_noticed() {
        let files = |paths: &[&str]| {
            paths
                .iter()
                .map(|path| path.to_string())
                .collect::<Vec<_>>()
        };
        let same = files(&["/a/app.log", "/a/other.log", "/b/app.log"]);
        assert_eq!(same_name(&same), Some(("/a/app.log", "/b/app.log")));
        assert_eq!(same_name(&files(&["/a/app.log", "/b/other.log"])), None);
        let differs_in_case = files(&["/a/README", "/a/readme"]);
        assert_eq!(
            same_name(&differs_in_case).is_some(),
            cfg!(target_os = "macos")
        );
    }

    /// The `sh` of a host reads the pattern unquoted, so only wildcards may be new.
    #[tokio::test]
    async fn a_source_may_hold_wildcards_but_no_other_shell_syntax() {
        let directory = tempfile::tempdir().unwrap();
        for (source, expected) in [
            ("/logs/*.log", "No nodes available"),
            ("/logs/[ab]?", "No nodes available"),
            ("/logs/*;id", "Invalid source path"),
            ("/logs/*$(id)", "Invalid source path"),
            ("/logs/*'", "Invalid source path"),
            ("/logs/*\nid", "Invalid source path"),
            ("/logs/../*", "Invalid source path"),
        ] {
            let params = FileTransferParams {
                nodes: Vec::new(),
                max_parallel: 1,
                key_path: None,
                strict_mode: StrictHostKeyChecking::Yes,
                use_agent: false,
                use_password: false,
                ssh_password: None,
                recursive: false,
                ssh_config: None,
                jump_hosts: None,
                ssh_connection_config_resolver: SshConnectionConfigResolver::default(),
                connect_timeout: None,
                batch: false,
            };
            // Listed names would be quoted and changed for a terminal.
            assert_eq!(params.executor(Vec::new()).tty_mode, CliTtyMode::Disable);
            let error = download_file(params, source, directory.path())
                .await
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{source}: {error}");
        }
    }
}
