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

//! Patterns for remote files, which are resolved over SFTP.

use russh_sftp::client::error::Error;
use russh_sftp::protocol::StatusCode;

use crate::ssh::tokio_client::sftp_client::MAX_DIRECTORY_SIZE;
use crate::ssh::tokio_client::{RemoteKind, SftpClient};

/// Longest path that Linux accepts, and more than any other system does.
const MAX_PATH_BYTES: usize = 4096;

/// One element of a pattern.
#[derive(Debug, PartialEq)]
enum Token {
    Character(char),
    AnyCharacter,
    AnyText,
    /// A bracket expression.
    Set {
        is_negated: bool,
        members: Vec<Member>,
    },
}

#[derive(Debug, PartialEq)]
enum Member {
    /// From one code point to another, both included.
    Range(char, char),
    /// A name such as `digit`. It means ASCII, whatever the locale of the host.
    Class(String),
}

impl Member {
    fn has(&self, character: char) -> bool {
        match self {
            Self::Range(first, last) => (*first..=*last).contains(&character),
            Self::Class(name) => match name.as_str() {
                "alnum" => character.is_ascii_alphanumeric(),
                "alpha" => character.is_ascii_alphabetic(),
                "blank" => matches!(character, ' ' | '\t'),
                "cntrl" => character.is_ascii_control(),
                "digit" => character.is_ascii_digit(),
                "graph" => character.is_ascii_graphic(),
                "lower" => character.is_ascii_lowercase(),
                "print" => character == ' ' || character.is_ascii_graphic(),
                "punct" => character.is_ascii_punctuation(),
                "space" => character.is_ascii_whitespace() || character == '\x0b',
                "upper" => character.is_ascii_uppercase(),
                "xdigit" => character.is_ascii_hexdigit(),
                _ => false,
            },
        }
    }
}

impl Token {
    /// Whether this stands for `character`. [`Self::AnyText`] never does alone.
    fn has(&self, character: char) -> bool {
        match self {
            Self::Character(expected) => *expected == character,
            Self::AnyCharacter => true,
            Self::AnyText => false,
            Self::Set {
                is_negated,
                members,
            } => members.iter().any(|member| member.has(character)) != *is_negated,
        }
    }
}

/// The elements of one component of a pattern.
fn tokens(component: &str) -> Vec<Token> {
    let characters: Vec<char> = component.chars().collect();
    let mut tokens = Vec::with_capacity(characters.len());
    let mut position = 0;
    while let Some(&character) = characters.get(position) {
        position += 1;
        tokens.push(match character {
            '*' => Token::AnyText,
            '?' => Token::AnyCharacter,
            '[' => match set(&characters, position) {
                Some((set, end)) => {
                    position = end;
                    set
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

/// The bracket expression whose content starts at `position`, and the position
/// after it. Without a closing bracket there is none.
fn set(characters: &[char], mut position: usize) -> Option<(Token, usize)> {
    let is_negated = matches!(characters.get(position)?, '!' | '^');
    position += usize::from(is_negated);
    // The first character is content even if it is a closing bracket.
    let start = position;
    let mut members = Vec::new();
    loop {
        if characters.get(position)? == &']' && position > start {
            let set = Token::Set {
                is_negated,
                members,
            };
            return Some((set, position + 1));
        }
        if let Some((name, end)) = class(characters, position) {
            members.push(Member::Class(name));
            position = end;
            continue;
        }
        let (first, end) = member(characters, position)?;
        // A dash at the end stands for itself.
        let is_range =
            characters.get(end) == Some(&'-') && characters.get(end + 1).is_some_and(|c| *c != ']');
        let (last, end) = if is_range {
            member(characters, end + 1)?
        } else {
            (first, end)
        };
        members.push(Member::Range(first, last));
        position = end;
    }
}

/// A class such as `[:digit:]` at `position`, and the position after it.
fn class(characters: &[char], position: usize) -> Option<(String, usize)> {
    let rest = characters.get(position..)?.strip_prefix(&['[', ':'])?;
    let length = rest.windows(2).position(|pair| pair == [':', ']'])?;
    Some((rest[..length].iter().collect(), position + length + 4))
}

/// The character at `position`, which a backslash may precede.
fn member(characters: &[char], position: usize) -> Option<(char, usize)> {
    match characters.get(position)? {
        '\\' => Some((*characters.get(position + 1)?, position + 2)),
        character => Some((*character, position + 1)),
    }
}

/// Whether a component of a path is one that `pattern` asks for.
fn component_matches(pattern: &str, name: &str) -> bool {
    let tokens = tokens(pattern);
    // Wildcards do not match hidden names. Some shells let `.*` match `..`.
    if name == ".." || name.starts_with('.') && tokens.first() != Some(&Token::Character('.')) {
        return false;
    }
    if name == "." {
        return tokens == [Token::Character('.')];
    }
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
            Some(token) if token.has(name[position]) => {}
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

/// The name that `component` means if it has no wildcard.
fn literal(component: &str) -> Option<String> {
    tokens(component)
        .iter()
        .map(|token| match token {
            Token::Character(character) => Some(*character),
            _ => None,
        })
        .collect()
}

/// What a host has for a pattern.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Listing {
    pub(super) files: Vec<String>,
    pub(super) directories: usize,
    /// Paths that match and that cannot be used.
    pub(super) ignored: Vec<String>,
    /// Directories that could not be read, with the reason.
    pub(super) unreadable: Vec<String>,
}

/// Find the files that match `pattern` by reading the directories that its
/// components name.
///
/// All hosts are asked for these files, so a name counts only if the pattern
/// matches it. Names with control characters are left out, as they could forge
/// messages. All names together are not longer than one directory may be.
pub(super) async fn find(sftp: &SftpClient, pattern: &str) -> anyhow::Result<Listing> {
    let mut listing = Listing::default();
    let (start, rest) = match pattern.strip_prefix('/') {
        Some(rest) => ("/", rest),
        None => ("", pattern),
    };
    let components: Vec<_> = rest.split('/').collect();
    let mut paths = vec![start.to_string()];
    // After a wildcard, paths may stand for directories that lack the next name.
    let mut has_wildcard = false;
    let mut size = 0;
    for (index, component) in components.iter().enumerate() {
        let is_last = index + 1 == components.len();
        let mut found = Vec::new();
        for path in &paths {
            // A slash at the end of the pattern asks for directories only.
            if component.is_empty() {
                listing.directories += usize::from(is_last && is_directory(sftp, path).await?);
                continue;
            }
            if let Some(name) = literal(component) {
                // Never leave the directory, not even with a backslash.
                if name != ".." && !name.is_empty() {
                    found.push((join(path, &name), None));
                }
                continue;
            }
            let entries = match sftp
                .read_dir(if path.is_empty() { "." } else { path })
                .await
            {
                Ok(entries) => entries,
                Err(error) if has_wildcard && is_missing(&error) => continue,
                Err(error @ Error::Status(_)) => {
                    let shown = if path.is_empty() { "." } else { path };
                    listing.unreadable.push(format!("{shown}: {error}"));
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            for entry in entries {
                if component_matches(component, &entry.name) {
                    let kind = RemoteKind::of(&entry.attrs);
                    let path = join(path, &entry.name);
                    size += size_of::<(String, Option<RemoteKind>)>() + path.len();
                    if size > MAX_DIRECTORY_SIZE {
                        anyhow::bail!("too many names match the pattern");
                    }
                    found.push((path, Some(kind)));
                }
            }
        }
        // The order in a directory is not defined.
        found.sort_by(|first, second| first.0.cmp(&second.0));
        found.dedup_by(|first, second| first.0 == second.0);
        has_wildcard |= literal(component).is_none();
        paths.clear();
        for (path, kind) in found {
            if path.len() > MAX_PATH_BYTES || path.chars().any(char::is_control) {
                listing.ignored.push(path);
                continue;
            }
            if !is_last {
                let may_have_entries = match kind {
                    Some(RemoteKind::Unknown) => is_directory(sftp, &path).await?,
                    Some(kind) => kind == RemoteKind::Directory,
                    None => true,
                };
                if may_have_entries {
                    paths.push(path);
                }
                continue;
            }
            let kind = match kind {
                Some(RemoteKind::Unknown) | None => match sftp.kind(&path).await {
                    Ok(kind) => kind,
                    // A link to nothing. The transfer says why it fails.
                    Err(Error::Status(_)) if kind.is_some() => RemoteKind::File,
                    Err(error) if is_missing(&error) => continue,
                    Err(error @ Error::Status(_)) => {
                        listing.unreadable.push(format!("{path}: {error}"));
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                },
                Some(kind) => kind,
            };
            match kind {
                RemoteKind::Directory => listing.directories += 1,
                // Reading a pipe or a device may never end.
                RemoteKind::Other => listing.ignored.push(path),
                RemoteKind::File | RemoteKind::Unknown => listing.files.push(path),
            }
        }
    }
    Ok(listing)
}

fn is_missing(error: &Error) -> bool {
    matches!(error, Error::Status(status) if status.status_code == StatusCode::NoSuchFile)
}

async fn is_directory(sftp: &SftpClient, path: &str) -> anyhow::Result<bool> {
    match sftp.kind(path).await {
        Ok(kind) => Ok(kind == RemoteKind::Directory),
        Err(Error::Status(_)) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn join(directory: &str, name: &str) -> String {
    if directory.is_empty() || directory.ends_with('/') {
        format!("{directory}{name}")
    } else {
        format!("{directory}/{name}")
    }
}

#[cfg(test)]
#[path = "remote_pattern_tests.rs"]
mod tests;
