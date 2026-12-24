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
    parts: Vec<Part>,
    /// Patterns without a wildcard, by [`comparable`] host.
    hosts: HashMap<String, Vec<Host>>,
    wildcards: Vec<Wildcard>,
    /// Ranges such as `web[12]`, read as a set of characters, with their items.
    character_sets: Vec<(usize, Wildcard)>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum ItemKind {
    /// A name or a pattern on the command line.
    Given,
    File,
    EmptyFile,
}

/// An item of the command line, or an entry of a file.
#[derive(Debug, Clone, Copy)]
struct Part {
    item: usize,
    /// Whether it has a user or a port.
    has_login: bool,
}

#[derive(Debug)]
struct Host {
    part: usize,
    user: Option<String>,
    port: Option<u16>,
}

#[derive(Debug)]
struct Wildcard {
    part: usize,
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
            parts: Vec::new(),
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
                let part = selector.parts.len();
                let set = wildcard(part, &item.text)?;
                selector.character_sets.push((index, set));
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
        let Entry { text, part, .. } = entry;
        check(text)?;
        let (user, host) = match text.split_once('@') {
            Some((user, host)) => (Some(user), host),
            None => (None, text.as_str()),
        };
        // On the command line, an address without brackets can only be meant as
        // one. A file has the same rules in each option.
        let host = if entry.place.is_none() && is_ipv6_address(host) {
            Some((host, None))
        } else if text.contains(['*', '?', '[']) && !has_bracketed_ipv6(host) {
            self.wildcards.push(wildcard(*part, text)?);
            None
        } else {
            let spec = parse_node_spec(text).map_err(|error| HostlistError::Invalid {
                reason: format!("Invalid host '{}': {error:#}", escape_field(text)),
            })?;
            Some((spec.host, spec.port))
        };
        let has_login = match host {
            Some((_, port)) => user.is_some() || port.is_some(),
            None => names_login(text),
        };
        // The entries of a range are of the same kind.
        if self.parts.len() == *part {
            self.parts.push(Part { item, has_login });
        }
        if let Some((host, port)) = host {
            self.hosts.entry(comparable(host)).or_default().push(Host {
                part: *part,
                user: user.map(str::to_lowercase),
                port,
            });
        }
        Ok(())
    }

    /// Begin to compare the patterns with the hosts of a run.
    pub fn start(&self) -> Selection<'_> {
        Selection {
            selector: self,
            is_used: vec![false; self.parts.len()],
            is_done: vec![false; self.parts.len()],
        }
    }

    /// The parts that mean `node`, as far as it is known.
    fn parts_that_mean(&self, node: &Node) -> HashSet<usize> {
        let mut parts = HashSet::new();
        for name in [&node.original_host, &node.host] {
            let hosts = self.hosts.get(&comparable(name)).into_iter().flatten();
            let is_meant = |host: &&Host| {
                let has_port = host.port.is_none_or(|port| node.known_port() == Some(port));
                let has_user = |user: &String| {
                    let known = node.known_user();
                    known.is_some_and(|known| *user == known.to_lowercase())
                };
                has_port && host.user.as_ref().is_none_or(has_user)
            };
            parts.extend(hosts.filter(is_meant).map(|host| host.part));
        }
        if !self.wildcards.is_empty() {
            let names = Names::of(node);
            let matching = self
                .wildcards
                .iter()
                .filter(|wildcard| names.match_wildcard(wildcard, self.is_exclusion));
            parts.extend(matching.map(|wildcard| wildcard.part));
        }
        parts
    }

    /// A message for each item that is only a part of the names of `remaining`
    /// hosts. Older versions left these out too.
    pub fn similar_hosts(&self, remaining: &[&Node]) -> Vec<String> {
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
            messages.push(format!(
                "{} '{text}' means only the host with this name. These hosts are not left out: {}. Use '*{text}*' to leave them out too",
                self.option,
                list_of(&names)
            ));
        }
        messages
    }

    /// `web[12]` is the host `web12` here and for pdsh, and `web1` and `web2` for
    /// a shell. If it matters, only the user knows.
    fn check_character_sets(&self, nodes: &[Node]) -> Result<(), HostlistError> {
        // Without the dashes, this is the option of pdsh, which knows only ranges.
        if self.character_sets.is_empty() || !self.option.starts_with("--") {
            return Ok(());
        }
        for node in nodes {
            let names = Names::of(node);
            let parts = self.parts_that_mean(node);
            for (item, set) in &self.character_sets {
                let is_meant = parts.iter().any(|part| self.parts[*part].item == *item);
                if !is_meant && names.match_wildcard(set, self.is_exclusion) {
                    return Err(HostlistError::Invalid {
                        reason: format!(
                            "{} '{}' is not clear. A bracket with digits is one number, but as a set of characters it would mean '{}'. Separate the numbers with commas, as in 'web[1,2]', or write the name without brackets",
                            self.option,
                            self.items[*item].0,
                            escape_field(node.given_name())
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

/// The comparison of a [`HostSelector`] with the hosts of a run.
///
/// The names that the user gave come first, because the settings of a host that is
/// left out must not matter. [`Self::means`] compares a host again when ssh_config
/// has completed it.
#[derive(Debug)]
pub struct Selection<'a> {
    selector: &'a HostSelector,
    /// The parts that mean a host.
    is_used: Vec<bool>,
    /// The parts that are not compared any more.
    is_done: Vec<bool>,
}

impl Selection<'_> {
    /// Whether `node` is meant, as far as it is known.
    pub fn means(&mut self, node: &Node) -> bool {
        let mut is_meant = false;
        for part in self.selector.parts_that_mean(node) {
            if !self.is_done[part] {
                self.is_used[part] = true;
                is_meant = true;
            }
        }
        is_meant
    }

    /// After the comparison with all names as given: a pattern that means one of
    /// them does not mean an address, unless it has a user or a port.
    ///
    /// Returns whether a pattern is left that needs more than these names.
    pub fn finish_names(&mut self) -> bool {
        for (part, is_done) in self.is_done.iter_mut().enumerate() {
            *is_done = self.is_used[part] && !self.selector.parts[part].has_login;
        }
        self.is_done.iter().any(|is_done| !is_done)
    }

    /// Whether [`Self::check`] would fail, because an item means no host so far.
    pub fn has_unused_item(&self) -> bool {
        self.unused_item().is_some()
    }

    fn unused_item(&self) -> Option<usize> {
        let mut is_used = vec![false; self.selector.items.len()];
        for (part, _) in self.is_used.iter().enumerate().filter(|(_, used)| **used) {
            is_used[self.selector.parts[part].item] = true;
        }
        let items = self.selector.items.iter().zip(is_used);
        items
            .enumerate()
            .find(|(_, ((_, kind), is_used))| !is_used && *kind != ItemKind::EmptyFile)
            .map(|(index, _)| index)
    }

    /// Check the patterns after the last comparison with one of `nodes`.
    ///
    /// # Errors
    /// An item of the command line that means none of them is probably a mistake,
    /// so that hosts would be used that the user did not want. A file may name more
    /// hosts than those of this run, so one of its entries has to mean a host.
    pub fn check(&self, nodes: &[Node]) -> Result<(), HostlistError> {
        self.selector.check_character_sets(nodes)?;
        let Some(item) = self.unused_item() else {
            return Ok(());
        };
        let (text, kind) = &self.selector.items[item];
        let is_name = *kind == ItemKind::Given;
        let has_similar = is_name && nodes.iter().any(|node| has_part(node, text));
        let hint = if has_similar {
            format!(". Use '*{text}*' to match a part of the name")
        } else {
            String::new()
        };
        Err(HostlistError::Invalid {
            reason: format!(
                "{} '{}' matches no host{hint}",
                self.selector.option,
                escape_field(text)
            ),
        })
    }
}

/// The first of `names`, for a message.
fn list_of(names: &[&str]) -> String {
    let more = names.len().saturating_sub(MAX_NAMED);
    let mut list = escape_field(&names[..names.len() - more].join(", ")).into_owned();
    if more > 0 {
        list.push_str(&format!(" and {more} more"));
    }
    list
}

/// The ways to name a node, as far as it is known.
struct Names<'a> {
    hosts: Vec<Cow<'a, str>>,
    /// The hosts with the port, the user, or both.
    longer: Vec<String>,
    /// The hosts with the user and the port.
    full: Vec<String>,
}

impl<'a> Names<'a> {
    fn of(node: &'a Node) -> Self {
        let (user, port) = (node.known_user(), node.known_port());
        let mut hosts = Vec::new();
        let mut longer = Vec::new();
        let mut full = Vec::new();
        for name in [&node.original_host, &node.host] {
            hosts.push(Cow::Borrowed(name.as_str()));
            longer.extend(user.map(|user| format!("{user}@{name}")));
            let name = if is_ipv6_address(name) {
                let bracketed = format!("[{name}]");
                hosts.push(Cow::Owned(bracketed.clone()));
                longer.extend(user.map(|user| format!("{user}@{bracketed}")));
                bracketed
            } else {
                name.clone()
            };
            if let Some(port) = port {
                longer.push(format!("{name}:{port}"));
                full.extend(user.map(|user| format!("{user}@{name}:{port}")));
            }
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
        let is_longer = names_login(pattern.as_str());
        self.hosts.iter().any(|name| matches(pattern, name))
            || is_longer && self.longer.iter().any(|name| matches(pattern, name))
            || (is_longer || is_exclusion) && self.full.iter().any(|name| matches(pattern, name))
    }
}

/// Whether a pattern with a wildcard may have a user or a port.
fn names_login(pattern: &str) -> bool {
    pattern.contains(['@', ':'])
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

fn wildcard(part: usize, text: &str) -> Result<Wildcard, HostlistError> {
    let pattern = Pattern::new(text).map_err(|error| HostlistError::Invalid {
        reason: format!("Invalid pattern '{}': {error}", escape_field(text)),
    })?;
    Ok(Wildcard { part, pattern })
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
