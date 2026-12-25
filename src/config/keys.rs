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

//! The keys of a configuration file, with the lines they are on.
//!
//! The types of the configuration ignore unknown keys, so that files work with
//! several versions of bssh. This finds them, for a warning. Serde cannot do it,
//! because some of the types are flattened or untagged.

use std::collections::HashSet;
use std::fmt;

use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_saphyr::Spanned;

use crate::ssh::ssh_config::diagnostic::escape_field;

const TOP_LEVEL: &[&str] = &["defaults", "clusters", "interactive"];

const DEFAULTS: &[&str] = &[
    "user",
    "port",
    "ssh_key",
    "parallel",
    "timeout",
    "jump_host",
    "server_alive_interval",
    "server_alive_count_max",
];

/// A cluster has these and the keys of [`DEFAULTS`].
const CLUSTER_ONLY: &[&str] = &["nodes", "interactive"];

const NODE: &[&str] = &["host", "port", "user", "jump_host"];

const JUMP_HOST: &[&str] = &["host", "user", "port", "ssh_key"];

/// Such a jump host has all of its settings in ssh_config.
const JUMP_HOST_OF_SSH_CONFIG: &[&str] = &["ssh_config_host"];

const INTERACTIVE: &[&str] = &[
    "default_mode",
    "prompt_format",
    "history_file",
    "colors",
    "broadcast_prefix",
    "node_switch_prefix",
    "show_timestamps",
    "work_dir",
];

/// Keys of [`INTERACTIVE`] in files for older versions, which never used them.
const WITHOUT_EFFECT: &[&str] = &["keybindings"];

/// The structure of a YAML document, without its scalars.
pub(super) enum Structure {
    Map(Vec<(Key, Structure)>),
    List(Vec<Structure>),
    /// A key without a value.
    Null,
    Scalar,
}

pub(super) struct Key {
    name: String,
    /// Where the key is written, also if a merge (`<<`) brings it here.
    line: u64,
}

/// Unknown keys that a warning lists at most.
const MAX_LISTED: usize = 20;

impl Structure {
    /// Parse the first document of `text`. Files of bssh have only one, but other
    /// programs use more.
    pub(super) fn parse(text: &str) -> Result<Self, serde_saphyr::Error> {
        let documents: Vec<Self> = serde_saphyr::from_multiple(text)?;
        Ok(documents.into_iter().next().unwrap_or(Self::Null))
    }

    /// Why this is the file of another program, or `None` if it is one of bssh:
    /// a mapping with a top-level key of bssh, where each of these keys has
    /// another mapping or no value.
    pub(super) fn why_foreign(&self) -> Option<String> {
        let mut known = self
            .entries()
            .iter()
            .filter(|(key, _)| TOP_LEVEL.contains(&key.name.as_str()))
            .peekable();
        if known.peek().is_none() {
            return Some(format!("it has none of the keys {}", TOP_LEVEL.join(", ")));
        }
        known.find_map(|(key, value)| {
            let kind = match value {
                Self::Map(_) | Self::Null => return None,
                Self::List(_) => "a list",
                Self::Scalar => "a single value",
            };
            Some(format!("its '{}' is {kind}", key.name))
        })
    }

    pub(super) fn cluster_names(&self) -> Vec<String> {
        let clusters = self
            .entries()
            .iter()
            .filter(|(key, _)| key.name == "clusters");
        let names = clusters.flat_map(|(_, clusters)| clusters.entries());
        names.map(|(name, _)| name.name.clone()).collect()
    }

    /// Look for keys that bssh does not use.
    pub(super) fn unused_keys(&self) -> UnusedKeys {
        let mut found = Unknown::default();
        found.check_top_level(self);
        UnusedKeys {
            unknown: found.unknown.describe(),
            without_effect: found.without_effect.describe(),
        }
    }

    fn entries(&self) -> &[(Key, Structure)] {
        match self {
            Self::Map(entries) => entries,
            _ => &[],
        }
    }
}

/// Descriptions of keys with their paths and lines, where there are any.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct UnusedKeys {
    pub unknown: Option<String>,
    /// Keys that bssh knows, but does not use.
    pub without_effect: Option<String>,
}

#[derive(Default)]
struct Unknown {
    unknown: KeyList,
    /// The known keys that do nothing.
    without_effect: KeyList,
}

#[derive(Default)]
struct KeyList {
    /// The names and lines of all keys.
    found: HashSet<(String, u64)>,
    /// Descriptions of the first ones.
    listed: Vec<String>,
}

impl KeyList {
    /// Add `key`, and return the list if a description is needed.
    fn add(&mut self, key: &Key) -> Option<&mut Vec<String>> {
        // An anchor that several clusters use would repeat its keys.
        let is_new = self.found.insert((key.name.clone(), key.line));
        (is_new && self.listed.len() < MAX_LISTED).then_some(&mut self.listed)
    }

    fn describe(mut self) -> Option<String> {
        let count = self.found.len();
        if count > MAX_LISTED {
            self.listed.push(format!("and {} more", count - MAX_LISTED));
        }
        (count > 0).then(|| self.listed.join("; "))
    }
}

/// `key` in `path`, as a message shows it.
fn describe_key(path: &str, key: &Key) -> String {
    let separator = if path.is_empty() { "" } else { "." };
    let place = format!("{path}{separator}{}", key.name);
    format!("{} (line {})", escape_field(&place), key.line)
}

impl Unknown {
    fn check_top_level(&mut self, document: &Structure) {
        for (key, value) in document.entries() {
            match key.name.as_str() {
                "defaults" => self.check_defaults("defaults", value, &[]),
                "interactive" => self.check_interactive("interactive", value),
                "clusters" => {
                    for (name, cluster) in value.entries() {
                        let path = format!("clusters.{}", name.name);
                        self.check_defaults(&path, cluster, CLUSTER_ONLY);
                    }
                }
                // A place for YAML anchors.
                name if name.starts_with("x-") => {}
                _ => self.add("", key, TOP_LEVEL.iter()),
            }
        }
    }

    /// Check `defaults`, or a cluster if its keys are `more`.
    fn check_defaults(&mut self, path: &str, value: &Structure, more: &[&'static str]) {
        for (key, value) in value.entries() {
            let is_known = DEFAULTS.iter().chain(more).any(|known| *known == key.name);
            match key.name.as_str() {
                _ if !is_known => self.add(path, key, DEFAULTS.iter().chain(more)),
                "jump_host" => self.check_jump_host(path, value),
                "interactive" => self.check_interactive(&format!("{path}.interactive"), value),
                "nodes" => {
                    let Structure::List(nodes) = value else {
                        continue;
                    };
                    for (index, node) in nodes.iter().enumerate() {
                        let path = format!("{path}.nodes[{index}]");
                        self.check_plain(&path, node, NODE);
                        for (key, value) in node.entries() {
                            if key.name == "jump_host" {
                                self.check_jump_host(&path, value);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Check the `jump_host` in `path`.
    fn check_jump_host(&mut self, path: &str, value: &Structure) {
        let is_reference = |(key, _): &(Key, Structure)| key.name == JUMP_HOST_OF_SSH_CONFIG[0];
        let known = if value.entries().iter().any(is_reference) {
            JUMP_HOST_OF_SSH_CONFIG
        } else {
            JUMP_HOST
        };
        self.check_plain(&format!("{path}.jump_host"), value, known);
    }

    fn check_interactive(&mut self, path: &str, value: &Structure) {
        for (key, value) in value.entries() {
            if !WITHOUT_EFFECT.contains(&key.name.as_str()) {
                if !INTERACTIVE.contains(&key.name.as_str()) {
                    self.add(path, key, INTERACTIVE.iter());
                }
            } else if !matches!(value, Structure::Null) {
                if let Some(listed) = self.without_effect.add(key) {
                    listed.push(describe_key(path, key));
                }
            }
        }
    }

    /// Check the keys of one mapping, but nothing below them.
    fn check_plain(&mut self, path: &str, value: &Structure, known: &[&'static str]) {
        for (key, _) in value.entries() {
            if !known.contains(&key.name.as_str()) {
                self.add(path, key, known.iter());
            }
        }
    }

    fn add<'a>(&mut self, path: &str, key: &Key, known: impl Iterator<Item = &'a &'static str>) {
        let Some(listed) = self.unknown.add(key) else {
            return;
        };
        let mut text = describe_key(path, key);
        if let Some(similar) = most_similar(&key.name, known) {
            text.push_str(&format!(", did you mean '{similar}'?"));
        }
        listed.push(text);
    }
}

fn most_similar<'a>(
    name: &str,
    known: impl Iterator<Item = &'a &'static str>,
) -> Option<&'static str> {
    // Long names are no misspelled keys, and take long to compare.
    if name.len() > 64 {
        return None;
    }
    let most = (name.chars().count() / 3).max(1);
    known
        .map(|known| (strsim::osa_distance(name, known), *known))
        .filter(|(distance, _)| *distance <= most)
        .min()
        .map(|(_, known)| known)
}

impl<'de> Deserialize<'de> for Structure {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StructureVisitor)
    }
}

struct StructureVisitor;

/// Every scalar gives the same result.
macro_rules! scalars {
    ($($method:ident: $type:ty),* $(,)?) => {$(
        fn $method<E: de::Error>(self, _: $type) -> Result<Self::Value, E> {
            Ok(Structure::Scalar)
        }
    )*};
}

impl<'de> Visitor<'de> for StructureVisitor {
    type Value = Structure;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("any value")
    }

    scalars! {
        visit_bool: bool,
        visit_i64: i64,
        visit_i128: i128,
        visit_u64: u64,
        visit_u128: u128,
        visit_f64: f64,
        visit_str: &str,
        visit_bytes: &[u8],
    }

    fn visit_unit<E: de::Error>(self) -> Result<Structure, E> {
        Ok(Structure::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Structure, E> {
        Ok(Structure::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Structure, D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Structure, A::Error> {
        let mut list = Vec::new();
        while let Some(item) = items.next_element()? {
            list.push(item);
        }
        Ok(Structure::List(list))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Structure, A::Error> {
        let mut entries = Vec::new();
        while let Some(key) = map.next_key::<Spanned<KeyName>>()? {
            let line = key.defined.line();
            let name = key.value.0;
            entries.push((Key { name, line }, map.next_value()?));
        }
        Ok(Structure::Map(entries))
    }
}

/// The text of a key. YAML allows keys that are no text, also lists and maps.
struct KeyName(String);

impl<'de> Deserialize<'de> for KeyName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(KeyVisitor)
    }
}

struct KeyVisitor;

macro_rules! key_scalars {
    ($($method:ident: $type:ty),* $(,)?) => {$(
        fn $method<E: de::Error>(self, value: $type) -> Result<KeyName, E> {
            Ok(KeyName(value.to_string()))
        }
    )*};
}

impl<'de> Visitor<'de> for KeyVisitor {
    type Value = KeyName;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a key")
    }

    key_scalars! {
        visit_bool: bool,
        visit_i64: i64,
        visit_i128: i128,
        visit_u64: u64,
        visit_u128: u128,
        visit_f64: f64,
        visit_str: &str,
    }

    fn visit_unit<E: de::Error>(self) -> Result<KeyName, E> {
        Ok(KeyName("null".to_string()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<KeyName, A::Error> {
        while items.next_element::<IgnoredAny>()?.is_some() {}
        Ok(KeyName("[...]".to_string()))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<KeyName, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(KeyName("{...}".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        Cluster, ClusterDefaults, Config, Defaults, InteractiveConfig, JumpHostConfig, NodeConfig,
    };
    use std::collections::BTreeSet;

    /// The keys that the type of `value` has. No field may be left out when it
    /// is not set.
    fn keys_of(value: impl serde::Serialize) -> BTreeSet<String> {
        let value = serde_json::to_value(value).unwrap();
        value.as_object().unwrap().keys().cloned().collect()
    }

    fn set(lists: &[&[&str]]) -> BTreeSet<String> {
        lists.concat().iter().map(|key| key.to_string()).collect()
    }

    /// Fails when a type gets a field that its list does not have. New variants
    /// and new fields of variants do not compile here.
    #[test]
    fn the_lists_have_every_field() {
        assert_eq!(keys_of(Config::default()), set(&[TOP_LEVEL]));
        assert_eq!(keys_of(Defaults::default()), set(&[DEFAULTS]));
        assert_eq!(keys_of(InteractiveConfig::default()), set(&[INTERACTIVE]));
        let cluster = Cluster {
            nodes: Vec::new(),
            defaults: ClusterDefaults::default(),
            interactive: None,
        };
        assert_eq!(keys_of(cluster), set(&[DEFAULTS, CLUSTER_ONLY]));

        let node = NodeConfig::Detailed {
            host: String::new(),
            port: None,
            user: None,
            jump_host: None,
        };
        match node {
            NodeConfig::Simple(_) => unreachable!(),
            NodeConfig::Detailed { .. } => assert_eq!(keys_of(node), set(&[NODE])),
        }

        let reference = JumpHostConfig::SshConfigHostRef {
            ssh_config_host: String::new(),
        };
        let detailed = JumpHostConfig::Detailed {
            host: String::new(),
            user: None,
            port: None,
            ssh_key: None,
        };
        match &detailed {
            JumpHostConfig::Simple(_)
            | JumpHostConfig::SshConfigHostRef { .. }
            | JumpHostConfig::Detailed { .. } => {}
        }
        assert_eq!(keys_of(reference), set(&[JUMP_HOST_OF_SSH_CONFIG]));
        assert_eq!(keys_of(detailed), set(&[JUMP_HOST]));
    }

    fn describe(text: &str) -> Option<String> {
        Structure::parse(text).unwrap().unused_keys().unknown
    }

    #[test]
    fn keys_of_any_kind_are_described() {
        assert_eq!(
            describe("clusters:\n  1:\n    nodes: []\n    2: x\n    \"\\e[1m\": x\n").unwrap(),
            r"clusters.1.2 (line 4); clusters.1.\u{1b}[1m (line 5)"
        );
        assert_eq!(describe("? [a, b]\n: 1\n").unwrap(), "[...] (line 1)");
        assert_eq!(describe("{}"), None);
        assert_eq!(describe(""), None);
    }

    #[test]
    fn a_long_list_is_shortened() {
        let text: String = (0..25).map(|i| format!("unknown{i}: 1\n")).collect();
        let description = describe(&text).unwrap();
        assert!(description.ends_with("; unknown19 (line 20); and 5 more"));
        // Quick only if the keys are not compared with each other.
        let text: String = (0..50_000).map(|i| format!("unknown{i}: 1\n")).collect();
        let description = describe(&text).unwrap();
        assert!(description.ends_with("; unknown19 (line 20); and 49980 more"));
    }

    #[test]
    fn keys_of_an_anchor_are_described_once() {
        let text = "x-a: &a\n  prot: 1\nclusters:\n  one:\n    <<: *a\n    nodes: []\n  two:\n    <<: *a\n    nodes: []\n";
        assert_eq!(
            describe(text).unwrap(),
            "clusters.one.prot (line 2), did you mean 'port'?"
        );

        let text = "x-a: &a\n  keybindings: {}\nclusters:\n  one:\n    interactive:\n      <<: *a\n  two:\n    interactive:\n      <<: *a\n";
        assert_eq!(
            Structure::parse(text).unwrap().unused_keys(),
            UnusedKeys {
                unknown: None,
                without_effect: Some("clusters.one.interactive.keybindings (line 2)".to_string()),
            }
        );
    }
}
