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

//! The directory of `--work-dir`, which the remote shell reads as a line.

use anyhow::{Result, ensure};

use crate::ssh::ssh_config::diagnostic::escape_field;

/// The directory in `text`, if there is one.
///
/// # Errors
/// A terminal takes control characters for keys, so a name with one is refused.
pub(super) fn check(text: Option<String>) -> Result<Option<String>> {
    let directory = text.filter(|text| !text.is_empty());
    if let Some(name) = &directory {
        ensure!(
            !name.contains(char::is_control),
            "The working directory '{}' has a control character",
            escape_field(name)
        );
    }
    Ok(directory)
}

/// `cd` to `directory` for a shell like sh, csh or fish, at a terminal or not.
///
/// The shell replaces `~` and `~user` at the start, and variables as `$NAME` or
/// `${NAME}`. Everything else is a part of the name. All of these shells read a
/// backslash before a punctuation character in the same way, but not quotes.
pub(super) fn cd_command(directory: &str) -> String {
    let mut command = "cd ".to_string();
    let mut rest = directory;
    if let Some(user) = home_of(directory) {
        command += user;
        rest = &directory[user.len()..];
    } else if directory.starts_with(['-', '+']) {
        // This is no option, and not one of the last directories.
        command += "./";
    }
    while let Some(character) = rest.chars().next() {
        if let Some((name, after)) = variable(rest) {
            // In quotes, the value is one word.
            command += &format!("\"${name}\"");
            rest = after;
            continue;
        }
        if character.is_ascii_punctuation() && !"/._-+,:@%".contains(character) || character == ' '
        {
            command.push('\\');
        }
        command.push(character);
        rest = &rest[character.len_utf8()..];
    }
    command
}

/// The `~` or `~user` that `path` starts with.
fn home_of(path: &str) -> Option<&str> {
    let start = path.split('/').next()?;
    let user = start.strip_prefix('~')?;
    let is_name = user
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-'));
    is_name.then_some(start)
}

/// The name of the variable that `text` starts with, and what follows it.
fn variable(text: &str) -> Option<(&str, &str)> {
    let text = text.strip_prefix('$')?;
    let (inner, in_braces) = match text.strip_prefix('{') {
        Some(inner) => (inner, true),
        None => (text, false),
    };
    let end = inner
        .find(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .unwrap_or(inner.len());
    let (name, after) = inner.split_at(end);
    if name.is_empty() || name.starts_with(|first: char| first.is_ascii_digit()) {
        return None;
    }
    let after = match in_braces {
        true => after.strip_prefix('}')?,
        false => after,
    };
    Some((name, after))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usual_names_stay_readable() {
        for (directory, command) in [
            ("/var/www", "cd /var/www"),
            ("~", "cd ~"),
            ("~/src", "cd ~/src"),
            ("~alice/my files", r"cd ~alice/my\ files"),
            ("/scratch/$USER/x", r#"cd /scratch/"$USER"/x"#),
            ("/scratch/${USER}x", r#"cd /scratch/"$USER"x"#),
            ("데이터/v1.0_x-y", "cd 데이터/v1.0_x-y"),
            (r"C:\Users", r"cd C:\\Users"),
            ("-", "cd ./-"),
            ("+1", "cd ./+1"),
            ("~a;b/c", r"cd \~a\;b/c"),
            ("$(id)", r"cd \$\(id\)"),
            ("${a:-b}$1$", r"cd \$\{a:-b\}\$1\$"),
        ] {
            assert_eq!(cd_command(directory), command, "{directory}");
        }
    }

    #[test]
    fn a_directory_is_no_empty_text_and_no_key() {
        assert_eq!(check(None).unwrap(), None);
        assert_eq!(check(Some(String::new())).unwrap(), None);
        assert_eq!(check(Some("a b".into())).unwrap(), Some("a b".to_string()));
        for text in ["a\nb", "a\r", "\u{3}", "a\u{7f}", "a\u{85}"] {
            let error = check(Some(text.to_string())).unwrap_err().to_string();
            assert!(!error.contains(char::is_control), "{error:?}");
        }
    }

    /// Each shell of this machine changes to the directory of exactly this name.
    #[cfg(unix)]
    #[test]
    fn shells_read_every_name_as_it_is() {
        use std::os::unix::ffi::OsStringExt as _;
        use std::process::Command;

        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let punctuation: String = (' '..='~')
            .filter(|character| !character.is_ascii_alphanumeric() && *character != '/')
            .collect();
        let names = [
            punctuation.as_str(),
            "a; touch made",
            "$(touch made)",
            "`touch made`",
            "x\\' && touch made '",
            "!!",
            "-P",
            "+1",
            "=1",
            " ",
            "~x*",
            "#",
        ];
        for name in names {
            std::fs::create_dir(home.join(name)).unwrap();
        }
        let shells = ["sh", "bash", "dash", "ksh", "zsh", "csh", "tcsh", "fish"]
            .map(|name| ["/bin", "/usr/bin"].map(|place| format!("{place}/{name}")))
            .into_iter()
            .filter_map(|places| places.into_iter().find(|path| fs_exists(path)));
        for shell in shells {
            let of_home = ["~/", "$HOME/", "${HOME}/", ""];
            for (prefix, name) in of_home
                .into_iter()
                .flat_map(|prefix| names.map(|name| (prefix, name)))
            {
                let line = cd_command(&format!("{prefix}{name}"));
                let output = Command::new(&shell)
                    .args(["-c", &format!("{line} && /bin/pwd")])
                    .env_clear()
                    .env("HOME", &home)
                    .env("PATH", "/usr/bin:/bin")
                    .current_dir(&home)
                    .output()
                    .unwrap();
                let mut expected = home.join(name).into_os_string().into_vec();
                expected.push(b'\n');
                assert_eq!(
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&expected),
                    "{shell}: {line}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
        assert!(!home.join("made").exists());
    }

    #[cfg(unix)]
    fn fs_exists(path: &str) -> bool {
        std::path::Path::new(path).exists()
    }
}
