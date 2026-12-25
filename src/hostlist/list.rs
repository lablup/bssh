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

//! Lists of hosts as `-H`, `-w`, `--filter`, `--exclude` and `-x` take them.

use std::collections::HashSet;

use super::error::HostlistError;
use super::expander::{MAX_EXPANSION_SIZE, expand_host_spec, expansion_count};
use super::file::{HostFiles, in_line};
use super::select::HostSelector;
use super::{is_hostlist_expression, split_patterns};
use crate::node::{NodeSpec, parse_node_spec};
use crate::security::{validate_hostname, validate_username};
use crate::ssh::ssh_config::diagnostic::escape_field;

/// A part of a list between two commas, as the user wrote it.
#[derive(Debug)]
pub(super) struct Item {
    pub(super) text: String,
    pub(super) is_file: bool,
    pub(super) entries: Vec<Entry>,
}

/// What an item stands for: itself, a number of its range, or a line of its file.
#[derive(Debug)]
pub(super) struct Entry {
    pub(super) text: String,
    /// Which part of the lists this is. All numbers of a range have the same.
    pub(super) part: usize,
    /// The file and line, for messages.
    pub(super) place: Option<(String, usize)>,
}

impl Entry {
    /// `error` with the place of this entry, if it is in a file.
    pub(super) fn at_place(&self, error: HostlistError) -> HostlistError {
        match &self.place {
            Some((path, line)) => in_line(path, *line, error),
            None => error,
        }
    }
}

/// What a list is made of.
#[derive(Clone, Copy)]
enum Kind<'a> {
    /// `exclude_option` is the option that leaves out hosts.
    Hosts {
        exclude_option: &'a str,
    },
    Patterns,
}

/// Reads the lists of one command line, which may name the same file or standard
/// input more than once.
#[derive(Default)]
pub struct HostLists {
    files: HostFiles,
}

impl HostLists {
    /// The hosts in the `values` of `-H` or `-w`, without those whose text is
    /// there twice. `exclude_option` is the option that leaves out hosts.
    ///
    /// # Errors
    /// All of them are valid, or this fails. It also fails without any host.
    pub fn hosts(
        &mut self,
        values: &[String],
        exclude_option: &str,
    ) -> Result<Vec<String>, HostlistError> {
        let items = self.items(values, Kind::Hosts { exclude_option })?;
        let mut seen = HashSet::new();
        let mut hosts = Vec::new();
        for item in items {
            if item.is_file && item.entries.is_empty() {
                return Err(HostlistError::Invalid {
                    reason: format!("{} has no hosts", escape_field(&item.text[1..])),
                });
            }
            for entry in item.entries {
                parse_host(&entry.text).map_err(|error| entry.at_place(error))?;
                if seen.insert(entry.text.clone()) {
                    hosts.push(entry.text);
                }
            }
        }
        if hosts.is_empty() {
            return Err(HostlistError::Invalid {
                reason: "The list of hosts is empty".to_string(),
            });
        }
        Ok(hosts)
    }

    /// The patterns in the `values` of `option`, which is `--filter`, `--exclude`
    /// or `-x`. `is_exclusion` tells the first from the others.
    pub fn patterns(
        &mut self,
        values: &[String],
        option: &'static str,
        is_exclusion: bool,
    ) -> Result<HostSelector, HostlistError> {
        let items = self.items(values, Kind::Patterns)?;
        if items.is_empty() {
            // An unset variable of a script must not mean that no host is left out.
            return Err(HostlistError::Invalid {
                reason: format!("The value of {option} cannot be empty"),
            });
        }
        HostSelector::new(items, option, is_exclusion)
    }

    /// Split the values at the commas outside of brackets, read files and expand
    /// ranges.
    fn items(&mut self, values: &[String], kind: Kind<'_>) -> Result<Vec<Item>, HostlistError> {
        let mut size = Size::default();
        let mut items = Vec::new();
        for value in values {
            for text in split(value)? {
                let mut entries = Vec::new();
                let path = text.strip_prefix('^');
                if let Some(path) = path {
                    for line in self.files.lines(path)?.iter() {
                        let place = Some((path.to_string(), line.number));
                        let expanded = split(&line.text).and_then(|parts| {
                            parts.iter().try_for_each(|part| {
                                if part.starts_with('^') {
                                    return Err(HostlistError::Invalid {
                                        reason: format!(
                                            "'{part}' is not supported, a host file cannot name another one"
                                        ),
                                    });
                                }
                                check_start(part, kind)?;
                                expand(part, kind, &place, &mut size, &mut entries)
                            })
                        });
                        expanded.map_err(|error| in_line(path, line.number, error))?;
                    }
                } else {
                    check_start(&text, kind)?;
                    expand(&text, kind, &None, &mut size, &mut entries)?;
                }
                let is_file = path.is_some();
                items.push(Item {
                    text,
                    is_file,
                    entries,
                });
            }
        }
        Ok(items)
    }
}

/// The parts of a list without surrounding space and empty ones.
fn split(list: &str) -> Result<Vec<String>, HostlistError> {
    let parts = split_patterns(list)?;
    Ok(parts
        .iter()
        .map(|part| part.trim().to_string())
        .filter(|part| !part.is_empty())
        .collect())
}

/// Refuse the forms of pdsh that would otherwise be read as names.
fn check_start(text: &str, kind: Kind<'_>) -> Result<(), HostlistError> {
    let reason = match text.split_at_checked(1) {
        Some(("-", "")) => {
            "'-' is not a host. Use '^/dev/stdin' to read hosts from standard input".to_string()
        }
        Some(("-", host)) => {
            let hint = match kind {
                Kind::Hosts { exclude_option } => {
                    format!(
                        ". Use {exclude_option} to leave out '{}'",
                        escape_field(host)
                    )
                }
                Kind::Patterns => String::new(),
            };
            format!("'{}' is not a host{hint}", escape_field(text))
        }
        Some(("/", _)) => format!(
            "'{}' is not a host. Regular expressions are not supported",
            escape_field(text)
        ),
        _ => return Ok(()),
    };
    Err(HostlistError::Invalid { reason })
}

/// How much the lists of one option have so far.
#[derive(Default)]
struct Size {
    parts: usize,
    entries: usize,
}

/// Add what `text` stands for to `entries`. All lists together may have as many
/// entries as one range.
fn expand(
    text: &str,
    kind: Kind<'_>,
    place: &Option<(String, usize)>,
    size: &mut Size,
    entries: &mut Vec<Entry>,
) -> Result<(), HostlistError> {
    // In a pattern, another bracket belongs to an IPv6 address or a wildcard.
    let is_range = matches!(kind, Kind::Hosts { .. }) || is_hostlist_expression(text);
    let more = if is_range { expansion_count(text)? } else { 1 };
    size.entries = size.entries.saturating_add(more);
    if size.entries > MAX_EXPANSION_SIZE {
        return Err(HostlistError::Invalid {
            reason: format!("the list has more than {MAX_EXPANSION_SIZE} hosts"),
        });
    }
    let texts = if is_range {
        expand_host_spec(text)?
    } else {
        vec![text.to_string()]
    };
    let part = size.parts;
    size.parts += 1;
    entries.extend(texts.into_iter().map(|text| Entry {
        text,
        part,
        place: place.clone(),
    }));
    Ok(())
}

/// Parse `[user@]host[:port]` and check that each part can be used.
pub fn parse_host(text: &str) -> Result<NodeSpec<'_>, HostlistError> {
    let shown = escape_field(text);
    let failed = |what: &str, error: anyhow::Error| HostlistError::Invalid {
        reason: format!("Invalid {what} '{shown}': {error:#}"),
    };
    let spec = parse_node_spec(text).map_err(|error| failed("host", error))?;
    validate_hostname(spec.host).map_err(|error| failed("hostname", error))?;
    if let Some(user) = spec.user {
        validate_username(user).map_err(|error| failed("username in", error))?;
    }
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts(values: &[&str]) -> Result<Vec<String>, String> {
        let values: Vec<_> = values.iter().map(|value| value.to_string()).collect();
        HostLists::default()
            .hosts(&values, "-x")
            .map_err(|error| error.to_string())
    }

    #[test]
    fn hosts_are_split_expanded_and_named_once() {
        let expected = ["node1", "node3", "u@db:22", "[::1]"];
        let list = hosts(&["node[1,3],u@db:22", " node1 ,,[::1]"]).unwrap();
        assert_eq!(list, expected);
    }

    #[test]
    fn hosts_are_named_as_in_ssh_config() {
        let expected = ["web_1", "web_3", "u@db_x:22", "xn--bcher-kva.example"];
        let list = hosts(&["web_[1,3],u@db_x:22,xn--bcher-kva.example"]).unwrap();
        assert_eq!(list, expected);
    }

    #[test]
    fn what_is_no_host_is_an_error() {
        for (value, message) in [
            ("-", "^/dev/stdin"),
            ("a[1-3],-a2", "Use -x to leave out 'a2'"),
            ("/a.*/", "Regular expressions"),
            ("web*", "Invalid hostname 'web*'"),
            ("web 1", "Invalid hostname 'web 1'"),
            ("a$(id)", "Invalid hostname"),
            ("us er@a", "Invalid username in 'us er@a'"),
            ("a:99999", "Invalid port number"),
            ("::1", "must be enclosed in brackets"),
            ("u@::1", "must be enclosed in brackets"),
            ("a[1", "unclosed bracket"),
            ("a1]", "unmatched closing bracket"),
            ("rack[A-C]", "invalid number 'A'"),
            ("^", "path of a file"),
            ("", "empty"),
            (",", "empty"),
        ] {
            let error = hosts(&[value]).unwrap_err();
            assert!(error.contains(message), "{value}: {error}");
        }
    }

    #[test]
    fn the_limit_is_that_of_the_whole_list() {
        assert_eq!(hosts(&["n[1-60000]", "m[1-40000]"]).unwrap().len(), 100_000);
        for values in [
            &["n[1-60000]", "m[1-40001]"][..],
            &["n[1-100000],m"],
            &["n[1-100001]"],
            // The number of these does not fit into 64 bits.
            &["n[1-9223372036854775807,1-9223372036854775807,1-9223372036854775807]"],
            &["n[-9223372036854775808-9223372036854775807]"],
        ] {
            let error = hosts(values).unwrap_err();
            assert!(error.contains("more than 100000 hosts"), "{error}");
        }
    }
}
