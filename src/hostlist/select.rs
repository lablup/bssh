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

//! Decides which hosts `--filter`, `--exclude` and `-x` mean.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;

use glob::{MatchOptions, Pattern};

use super::error::HostlistError;
use super::list::{Entry, Item};
use crate::node::{Node, parse_node_spec};
use crate::ssh::ssh_config::diagnostic::escape_field;
use crate::utils::sanitize::is_ipv6_address;

/// How many hosts a message names.
const MAX_NAMED: usize = 20;

/// The patterns of an option.
///
/// A host is meant by the name that the user gave and by the address that
/// ssh_config or `config.yaml` gives it. A pattern may also have the user, the
/// port, or both.
#[derive(Debug)]
pub struct HostSelector {
    option: &'static str,
    is_exclusion: bool,
    /// The items of the option as the user wrote them.
    items: Vec<(String, ItemKind)>,
    /// Patterns without a wildcard, by [`comparable`] host.
    hosts: HashMap<String, Vec<Host>>,
    wildcards: Vec<Wildcard>,
    /// Ranges such as `web[12]`, read as a set of characters.
    character_sets: Vec<Wildcard>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum ItemKind {
    /// A name or a pattern on the command line.
    Given,
    File,
    EmptyFile,
}

#[derive(Debug)]
struct Host {
    item: usize,
    user: Option<String>,
    port: Option<u16>,
}

#[derive(Debug)]
struct Wildcard {
    item: usize,
    pattern: Pattern,
}

impl HostSelector {
    pub(super) fn new(
        items: Vec<Item>,
        option: &'static str,
        is_exclusion: bool,
    ) -> Result<Self, HostlistError> {
        let mut selector = Self {
            option,
            is_exclusion,
            items: Vec::with_capacity(items.len()),
            hosts: HashMap::new(),
            wildcards: Vec::new(),
            character_sets: Vec::new(),
        };
        for (index, item) in items.into_iter().enumerate() {
            for entry in &item.entries {
                selector
                    .add(index, entry)
                    .map_err(|error| entry.at_place(error))?;
            }
            if !item.is_file && has_digits_only(&item.text) {
                selector.character_sets.push(wildcard(index, &item.text)?);
            }
            let kind = match (item.is_file, item.entries.is_empty()) {
                (false, _) => ItemKind::Given,
                (true, false) => ItemKind::File,
                (true, true) => ItemKind::EmptyFile,
            };
            selector.items.push((item.text, kind));
        }
        Ok(selector)
    }

    fn add(&mut self, item: usize, entry: &Entry) -> Result<(), HostlistError> {
        let text = entry.text.as_str();
        check(text)?;
        let (user, host) = match text.split_once('@') {
            Some((user, host)) => (Some(user), host),
            None => (None, text),
        };
        // On the command line, an address without brackets can only be meant as
        // one. A file has the same rules in each option.
        let (host, port) = if entry.place.is_none() && is_ipv6_address(host) {
            (host, None)
        } else if text.contains(['*', '?', '[']) && !has_bracketed_ipv6(host) {
            self.wildcards.push(wildcard(item, text)?);
            return Ok(());
        } else {
            let spec = parse_node_spec(text).map_err(|error| HostlistError::Invalid {
                reason: format!("Invalid host '{}': {error:#}", escape_field(text)),
            })?;
            (spec.host, spec.port)
        };
        self.hosts.entry(comparable(host)).or_default().push(Host {
            item,
            user: user.map(str::to_lowercase),
            port,
        });
        Ok(())
    }

    /// Whether each of `nodes` is meant.
    ///
    /// # Errors
    /// An item of the command line that means none of them is probably a mistake,
    /// so that hosts would be used that the user did not want. A file may name more
    /// hosts than those of this run, so one of its entries has to mean a host.
    pub fn select(&self, nodes: &[Node]) -> Result<Vec<bool>, HostlistError> {
        let mut is_used = vec![false; self.items.len()];
        let mut selected = Vec::with_capacity(nodes.len());
        for node in nodes {
            let items = self.items_that_mean(node);
            self.check_character_sets(node, &items)?;
            for item in &items {
                is_used[*item] = true;
            }
            selected.push(!items.is_empty());
        }
        for ((text, kind), is_used) in self.items.iter().zip(is_used) {
            if !is_used && *kind != ItemKind::EmptyFile {
                let is_name = *kind == ItemKind::Given;
                let has_similar = is_name && nodes.iter().any(|node| has_part(node, text));
                let hint = if has_similar {
                    format!(". Use '*{text}*' to match a part of the name")
                } else {
                    String::new()
                };
                return Err(HostlistError::Invalid {
                    reason: format!(
                        "{} '{}' matches no host{hint}",
                        self.option,
                        escape_field(text)
                    ),
                });
            }
        }
        Ok(selected)
    }

    /// A message for each item that is only a part of the names of `remaining`
    /// hosts. Older versions left these out too.
    pub fn similar_hosts(&self, remaining: &[Node]) -> Vec<String> {
        let mut messages = Vec::new();
        for (text, kind) in &self.items {
            if *kind != ItemKind::Given {
                continue;
            }
            let names: Vec<_> = remaining
                .iter()
                .filter(|node| has_part(node, text))
                .map(|node| node.given_name())
                .collect();
            if names.is_empty() {
                continue;
            }
            let more = names.len().saturating_sub(MAX_NAMED);
            let mut list = names[..names.len() - more].join(", ");
            if more > 0 {
                list.push_str(&format!(" and {more} more"));
            }
            messages.push(format!(
                "{} '{text}' means only the host with this name. These hosts are not left out: {}. Use '*{text}*' to leave them out too",
                self.option,
                escape_field(&list)
            ));
        }
        messages
    }

    /// The items that mean `node`.
    fn items_that_mean(&self, node: &Node) -> HashSet<usize> {
        let mut items = HashSet::new();
        for name in [&node.original_host, &node.host] {
            let hosts = self.hosts.get(&comparable(name)).into_iter().flatten();
            items.extend(
                hosts
                    .filter(|host| {
                        host.port.is_none_or(|port| port == node.port)
                            && host
                                .user
                                .as_ref()
                                .is_none_or(|user| *user == node.username.to_lowercase())
                    })
                    .map(|host| host.item),
            );
        }
        if !self.wildcards.is_empty() {
            let names = Names::of(node);
            let matching = self
                .wildcards
                .iter()
                .filter(|wildcard| names.match_wildcard(wildcard, self.is_exclusion));
            items.extend(matching.map(|wildcard| wildcard.item));
        }
        items
    }

    /// `web[12]` is the host `web12` here and for pdsh, and `web1` and `web2` for
    /// a shell. If it matters, only the user knows.
    fn check_character_sets(
        &self,
        node: &Node,
        items: &HashSet<usize>,
    ) -> Result<(), HostlistError> {
        // Without the dashes, this is the option of pdsh, which knows only ranges.
        if self.character_sets.is_empty() || !self.option.starts_with("--") {
            return Ok(());
        }
        let names = Names::of(node);
        for set in &self.character_sets {
            if !items.contains(&set.item) && names.match_wildcard(set, self.is_exclusion) {
                return Err(HostlistError::Invalid {
                    reason: format!(
                        "{} '{}' is not clear. A bracket with digits is one number, but as a set of characters it would mean '{}'. Separate the numbers with commas, as in 'web[1,2]', or write the name without brackets",
                        self.option,
                        self.items[set.item].0,
                        escape_field(node.given_name())
                    ),
                });
            }
        }
        Ok(())
    }
}

/// The ways to name a node.
struct Names<'a> {
    hosts: Vec<Cow<'a, str>>,
    /// The hosts with the port, the user, or both.
    longer: Vec<String>,
    /// The hosts with the user and the port.
    full: Vec<String>,
}

impl<'a> Names<'a> {
    fn of(node: &'a Node) -> Self {
        let Node { username, port, .. } = node;
        let mut hosts = Vec::new();
        let mut longer = Vec::new();
        let mut full = Vec::new();
        for name in [&node.original_host, &node.host] {
            hosts.push(Cow::Borrowed(name.as_str()));
            longer.push(format!("{username}@{name}"));
            let name = if is_ipv6_address(name) {
                let bracketed = format!("[{name}]");
                hosts.push(Cow::Owned(bracketed.clone()));
                longer.push(format!("{username}@{bracketed}"));
                bracketed
            } else {
                name.clone()
            };
            longer.push(format!("{name}:{port}"));
            full.push(format!("{username}@{name}:{port}"));
        }
        Self {
            hosts,
            longer,
            full,
        }
    }

    /// Whether `wildcard` matches one of the names. The user and the port count
    /// if the pattern has them. Otherwise `web*2` would match `web1:22`.
    ///
    /// `*2` has always left out `user@web1:22`, and still does, because no host
    /// may be used that was left out so far. A filter would use this host.
    fn match_wildcard(&self, wildcard: &Wildcard, is_exclusion: bool) -> bool {
        let pattern = &wildcard.pattern;
        let is_longer = pattern.as_str().contains(['@', ':']);
        self.hosts.iter().any(|name| matches(pattern, name))
            || is_longer && self.longer.iter().any(|name| matches(pattern, name))
            || (is_longer || is_exclusion) && self.full.iter().any(|name| matches(pattern, name))
    }
}

/// Host names have no case. A negated set such as `[!a]` could match fewer names
/// if the case were ignored, so both ways count.
fn matches(pattern: &Pattern, name: &str) -> bool {
    let options = MatchOptions {
        case_sensitive: false,
        ..MatchOptions::new()
    };
    pattern.matches(name) || pattern.matches_with(name, options)
}

/// `host` in a form that is equal for all ways to write it.
fn comparable(host: &str) -> String {
    let (address, zone) = host.split_once('%').unwrap_or((host, ""));
    if let Ok(address) = address.parse::<Ipv6Addr>() {
        return format!("{address}%{zone}");
    }
    host.strip_suffix('.').unwrap_or(host).to_lowercase()
}

/// Whether `text` is a part of a name of `node`, but not the whole.
fn has_part(node: &Node, text: &str) -> bool {
    let text = text.to_lowercase();
    [&node.original_host, &node.host].iter().any(|name| {
        let name = name.to_lowercase();
        name != text && name.contains(&text)
    })
}

fn has_bracketed_ipv6(host: &str) -> bool {
    host.strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
        .is_some_and(|(address, _)| is_ipv6_address(address))
}

/// Whether a bracket in `text` has two or more digits and nothing else.
fn has_digits_only(text: &str) -> bool {
    text.split('[').skip(1).any(|rest| {
        rest.split_once(']').is_some_and(|(content, _)| {
            content.len() > 1 && content.bytes().all(|byte| byte.is_ascii_digit())
        })
    })
}

fn wildcard(item: usize, text: &str) -> Result<Wildcard, HostlistError> {
    let pattern = Pattern::new(text).map_err(|error| HostlistError::Invalid {
        reason: format!("Invalid pattern '{}': {error}", escape_field(text)),
    })?;
    Ok(Wildcard { item, pattern })
}

/// Refuse patterns that take long to match or cannot match a host.
fn check(text: &str) -> Result<(), HostlistError> {
    const MAX_LENGTH: usize = 256;
    const MAX_WILDCARDS: usize = 10;

    let shown = escape_field(text);
    let reason = if text.len() > MAX_LENGTH {
        format!("The pattern is too long (max {MAX_LENGTH} characters)")
    } else if text.matches(['*', '?']).count() > MAX_WILDCARDS {
        format!("The pattern '{shown}' has too many wildcards (max {MAX_WILDCARDS})")
    } else if text.contains("..") || text.contains("//") {
        format!("The pattern '{shown}' contains invalid sequences")
    } else if !text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || ".-_@:*?[]!%".contains(c))
    {
        format!("The pattern '{shown}' contains invalid characters")
    } else {
        return Ok(());
    };
    Err(HostlistError::Invalid { reason })
}

#[cfg(test)]
#[path = "select_tests.rs"]
mod tests;
