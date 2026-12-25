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

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;

use anyhow::{Context, Result};

use crate::config::get_current_username;
use crate::hostlist::comparable;
use crate::ssh::SshConfig;
use crate::ssh::ssh_config::diagnostic::escape_field;
use crate::utils::sanitize::is_ipv6_address;

/// Parsed components of a `[user@]host[:port]` node specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeSpec<'a> {
    pub user: Option<&'a str>,
    pub host: &'a str,
    pub port: Option<u16>,
}

/// Parse a node specification while preserving IPv6 address boundaries.
///
/// IPv6 literals must use brackets because an unbracketed trailing numeric
/// segment is indistinguishable from a port. The returned host never includes
/// the brackets, so callers can pass `(host, port)` directly to a resolver.
pub fn parse_node_spec(node_str: &str) -> Result<NodeSpec<'_>> {
    let (user, host_part) = if let Some((user, host)) = node_str.split_once('@') {
        (Some(user), host)
    } else {
        (None, node_str)
    };

    if let Some(bracketed) = host_part.strip_prefix('[') {
        let closing = bracketed
            .find(']')
            .context("Bracketed IPv6 address is missing a closing ']'")?;
        let host = &bracketed[..closing];
        anyhow::ensure!(is_ipv6_address(host), "Invalid bracketed IPv6 address");

        let suffix = &bracketed[closing + 1..];
        let port = if suffix.is_empty() {
            None
        } else {
            let port_str = suffix
                .strip_prefix(':')
                .context("Unexpected text after bracketed IPv6 address")?;
            Some(parse_port(port_str)?)
        };

        return Ok(NodeSpec { user, host, port });
    }

    if is_ipv6_address(host_part) {
        anyhow::bail!("IPv6 address literals must be enclosed in brackets, for example '[::1]'");
    }

    let (host, port) = if let Some((host, port_str)) = host_part.rsplit_once(':') {
        (host, Some(parse_port(port_str)?))
    } else {
        (host_part, None)
    };

    Ok(NodeSpec { user, host, port })
}

fn parse_port(text: &str) -> Result<u16> {
    let port = text.parse::<u16>().context("Invalid port number")?;
    // No server listens there. `-p` refuses it too.
    anyhow::ensure!(port != 0, "Invalid port number: 0");
    Ok(port)
}

/// The jump host that the configuration file of bssh gives a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredJumpHost {
    /// One or more hosts as for `-J`. An empty text asks for a direct connection.
    pub hosts: String,
    /// The private key for the jump host, as written in the file.
    pub ssh_key: Option<String>,
}

impl ConfiguredJumpHost {
    pub fn new(hosts: impl Into<String>) -> Self {
        Self {
            hosts: hosts.into(),
            ssh_key: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub host: String,
    /// Host name as supplied before ssh_config `HostName` expansion.
    pub original_host: String,
    /// The node as the user wrote it, if this has more than the host name.
    given_name: Option<String>,
    /// What tells this node from the others of a run, if the address does not.
    label: Option<String>,
    /// Another node of the run has the same `original_host`.
    shares_name: bool,
    pub port: u16,
    pub username: String,
    /// Whether nothing named the user, so that ssh_config or the environment
    /// supplied it.
    has_default_user: bool,
    /// Whether nothing named the port, as for the user.
    has_default_port: bool,
    is_resolved: bool,
    jump_host: Option<ConfiguredJumpHost>,
}

impl Node {
    pub fn new(host: String, port: u16, username: String) -> Self {
        let original_host = host.clone();
        Self {
            host,
            original_host,
            given_name: None,
            label: None,
            shares_name: false,
            port,
            username,
            has_default_user: false,
            has_default_port: false,
            is_resolved: true,
            jump_host: None,
        }
    }

    /// The node `host` as the user or `config.yaml` names it. The local user and
    /// port 22 stand for what is not given, until [`Self::resolve`] asks ssh_config.
    pub fn given(host: &str, user: Option<&str>, port: Option<u16>) -> Self {
        let username = user.map_or_else(get_current_username, str::to_string);
        Self {
            is_resolved: false,
            ..Self::new(host.to_string(), port.unwrap_or(22), username)
        }
        .with_default_user(user.is_none())
        .with_default_port(port.is_none())
    }

    /// Take the address from ssh_config, and the user and the port if they are not
    /// given. This evaluates the host.
    pub fn resolve(self, ssh_config: &SshConfig) -> Result<Self> {
        let destination = ssh_config.resolve_destination(
            self.config_host(),
            self.config_user(),
            self.config_port(),
        )?;
        Ok(self.with_destination(destination))
    }

    pub(crate) fn with_destination(
        mut self,
        (address, user, port): (String, Option<String>, u16),
    ) -> Self {
        self.host = address;
        self.port = port;
        self.username = user.unwrap_or(self.username);
        self.is_resolved = true;
        self
    }

    /// Whether the address, the user and the port are those of the login. Before,
    /// only what is given is known.
    pub fn is_resolved(&self) -> bool {
        self.is_resolved
    }

    /// The user of the login, if it is known already.
    pub(crate) fn known_user(&self) -> Option<&str> {
        match self.is_resolved {
            true => Some(&self.username),
            false => self.config_user(),
        }
    }

    /// The port of the login, if it is known already.
    pub(crate) fn known_port(&self) -> Option<u16> {
        match self.is_resolved {
            true => Some(self.port),
            false => self.config_port(),
        }
    }

    /// Say whether ssh_config or the environment supplied the user name.
    #[must_use]
    pub fn with_default_user(mut self, is_default: bool) -> Self {
        self.has_default_user = is_default;
        self
    }

    /// Say whether ssh_config or the default supplied the port.
    #[must_use]
    pub fn with_default_port(mut self, is_default: bool) -> Self {
        self.has_default_port = is_default;
        self
    }

    #[must_use]
    pub fn with_original_host(mut self, original_host: String) -> Self {
        self.original_host = original_host;
        self
    }

    /// Keep the text that named this node.
    #[must_use]
    pub fn with_given_name(mut self, name: String) -> Self {
        self.given_name = Some(name);
        self
    }

    /// The node as the user wrote it.
    pub fn given_name(&self) -> &str {
        self.given_name.as_deref().unwrap_or(&self.original_host)
    }

    /// The host as given, without the user and the port, unless only these tell the
    /// node apart from another one.
    pub(crate) fn name_in_pdsh_mode(&self) -> &str {
        if self.shares_name {
            self.given_name()
        } else {
            &self.original_host
        }
    }

    /// What to call this node next to the others of its run: its address, unless
    /// [`Self::tell_apart`] has found another node with the same one.
    pub fn label(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.host)
    }

    /// [`Self::label`], but `user@address` if the address is enough.
    pub fn label_with_user(&self) -> String {
        let label = self.label.clone();
        label.unwrap_or_else(|| {
            let (user, host) = (escape_field(&self.username), escape_field(&self.host));
            format!("{user}@{host}")
        })
    }

    /// Give nodes with the same address a label with the port, and also with the
    /// user if the port is the same too. If this is still the same, for example
    /// with two aliases in ssh_config, the name as given follows.
    pub fn tell_apart(nodes: &mut [Self]) {
        let mut addresses = HashMap::new();
        let mut ports = HashMap::new();
        let mut logins = HashMap::new();
        let mut names = HashMap::new();
        for node in nodes.iter() {
            *names.entry(node.original_host.to_lowercase()).or_insert(0) += 1;
            let address = node.host.to_lowercase();
            let login = (address.clone(), node.port, node.username.clone());
            *logins.entry(login).or_insert(0) += 1;
            *ports.entry((address.clone(), node.port)).or_insert(0) += 1;
            *addresses.entry(address).or_insert(0) += 1;
        }
        for node in nodes {
            node.shares_name = names[&node.original_host.to_lowercase()] > 1;
            let address = node.host.to_lowercase();
            node.label = if addresses[&address] == 1 {
                match escape_field(&node.host) {
                    Cow::Borrowed(_) => None,
                    Cow::Owned(escaped) => Some(escaped),
                }
            } else if ports[&(address.clone(), node.port)] == 1 {
                Some(escape_field(&node.address()).into_owned())
            } else if logins[&(address, node.port, node.username.clone())] == 1 {
                Some(node.to_string())
            } else {
                Some(format!("{node} ({})", escape_field(node.given_name())))
            };
        }
    }

    /// Set the jump host of the configuration file. The command line and the
    /// proxy settings of ssh_config win over it.
    #[must_use]
    pub fn with_jump_host(mut self, jump_host: Option<ConfiguredJumpHost>) -> Self {
        self.jump_host = jump_host;
        self
    }

    pub fn jump_host(&self) -> Option<&ConfiguredJumpHost> {
        self.jump_host.as_ref()
    }

    /// Host name used to match ssh_config and expand ProxyCommand `%n`.
    pub fn config_host(&self) -> &str {
        &self.original_host
    }

    /// User that selects `Match user` blocks from the start, as `ssh -l` does.
    /// Without one, the `User` of ssh_config or the local user selects them.
    pub fn config_user(&self) -> Option<&str> {
        (!self.has_default_user).then_some(self.username.as_str())
    }

    /// Port for the `%p` of `Match exec` and `Include` from the start, as with
    /// `ssh -p`. Without one, it is the `Port` of ssh_config or 22.
    pub fn config_port(&self) -> Option<u16> {
        (!self.has_default_port).then_some(self.port)
    }

    /// The address and the port, in a form that is equal for all ways to write them.
    pub fn endpoint(&self) -> (String, u16) {
        (comparable(&self.host), self.port)
    }

    pub fn parse(node_str: &str, default_user: Option<&str>) -> Result<Self> {
        // Parse formats:
        // - host
        // - host:port
        // - user@host
        // - user@host:port

        let spec = parse_node_spec(node_str)?;

        let given_user = spec.user.or(default_user);
        let username = given_user.map(|s| s.to_string()).unwrap_or_else(|| {
            std::env::var("USER")
                .or_else(|_| std::env::var("USERNAME"))
                .or_else(|_| std::env::var("LOGNAME"))
                .unwrap_or_else(|_| whoami::username().unwrap_or_else(|_| "user".to_string()))
        });

        Ok(Node {
            host: spec.host.to_string(),
            original_host: spec.host.to_string(),
            given_name: None,
            label: None,
            shares_name: false,
            port: spec.port.unwrap_or(22),
            username,
            has_default_user: given_user.is_none(),
            // The connection does not take one from ssh_config.
            has_default_port: false,
            is_resolved: true,
            jump_host: None,
        })
    }

    pub fn address(&self) -> String {
        if is_ipv6_address(&self.host) {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// For messages. A name comes from a configuration file or an argument, and must not
/// control the terminal.
impl fmt::Display for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (user, host) = (escape_field(&self.username), escape_field(&self.host));
        if is_ipv6_address(&host) {
            write!(f, "{user}@[{host}]:{}", self.port)
        } else {
            write!(f, "{user}@{host}:{}", self.port)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_cannot_control_the_terminal() {
        let node = Node::new("h\u{1b}[31m".into(), 22, "u\u{7}".into());
        let escaped = r"u\u{7}@h\u{1b}[31m";
        assert_eq!(node.to_string(), format!("{escaped}:22"));
        assert_eq!(node.label_with_user(), escaped);
        for count in 1..4 {
            let mut nodes = vec![node.clone(); count];
            Node::tell_apart(&mut nodes);
            assert!(!nodes[0].label().contains(char::is_control), "{count}");
        }
    }

    #[test]
    fn test_parse_host_only() {
        let node = Node::parse("example.com", None).unwrap();
        assert_eq!(node.host, "example.com");
        assert_eq!(node.port, 22);
    }

    #[test]
    fn test_parse_host_with_port() {
        let node = Node::parse("example.com:2222", None).unwrap();
        assert_eq!(node.host, "example.com");
        assert_eq!(node.port, 2222);
    }

    #[test]
    fn a_default_port_is_not_a_port_for_the_configuration() {
        let node = Node::parse("example.com:2222", None).unwrap();
        assert_eq!(node.config_port(), Some(2222));
        let node = node.with_default_port(true);
        assert_eq!((node.port, node.config_port()), (2222, None));
    }

    #[test]
    fn test_parse_user_and_host() {
        let node = Node::parse("admin@example.com", None).unwrap();
        assert_eq!(node.username, "admin");
        assert_eq!(node.host, "example.com");
        assert_eq!(node.port, 22);
    }

    #[test]
    fn test_parse_full_format() {
        let node = Node::parse("admin@example.com:2222", None).unwrap();
        assert_eq!(node.username, "admin");
        assert_eq!(node.host, "example.com");
        assert_eq!(node.port, 2222);
    }

    #[test]
    fn test_parse_bracketed_ipv6_forms() {
        let node = Node::parse("[::1]", Some("default_user")).unwrap();
        assert_eq!(node.host, "::1");
        assert_eq!(node.port, 22);
        assert_eq!(node.username, "default_user");
        assert_eq!(node.address(), "[::1]:22");
        assert_eq!(node.to_string(), "default_user@[::1]:22");

        let node = Node::parse("admin@[2001:db8::1]:2222", None).unwrap();
        assert_eq!(node.host, "2001:db8::1");
        assert_eq!(node.port, 2222);
        assert_eq!(node.username, "admin");
    }

    #[test]
    fn test_parse_unbracketed_ipv6_explains_required_syntax() {
        for address in ["::1", "fe80::1%eth0"] {
            let error = Node::parse(address, None).unwrap_err();
            assert!(error.to_string().contains("must be enclosed in brackets"));
        }
    }

    #[test]
    fn nodes_with_the_same_address_are_told_apart() {
        let labels = |specs: &[&str]| {
            let nodes = specs.iter().map(|spec| Node::parse(spec, Some("u")));
            let mut nodes: Vec<_> = nodes.map(Result::unwrap).collect();
            Node::tell_apart(&mut nodes);
            let labels = nodes.iter().map(|node| node.label().to_string());
            labels.collect::<Vec<_>>()
        };
        assert_eq!(labels(&["a", "b:23", "[::1]"]), ["a", "b", "::1"]);
        assert_eq!(
            labels(&["a:1", "a:2", "v@A:2", "[::1]:1", "[::1]:2", "b"]),
            ["a:1", "u@a:2", "v@A:2", "[::1]:1", "[::1]:2", "b"]
        );
        let mut nodes = ["one", "two"].map(|name| {
            Node::new("a".to_string(), 22, "u".to_string()).with_original_host(name.to_string())
        });
        Node::tell_apart(&mut nodes);
        assert_eq!(nodes[0].label(), "u@a:22 (one)");
        assert_eq!(nodes[1].label(), "u@a:22 (two)");
    }

    #[test]
    fn port_zero_is_no_port() {
        for text in ["a:0", "u@a:00", "[::1]:0"] {
            let error = Node::parse(text, None).unwrap_err();
            assert!(error.to_string().contains("Invalid port number"), "{error}");
        }
    }

    #[test]
    fn an_ipv6_address_keeps_its_zone() {
        let node = Node::parse("admin@[fe80::1%eth0.5]:2222", None).unwrap();
        assert_eq!(node.host, "fe80::1%eth0.5");
        assert_eq!(node.address(), "[fe80::1%eth0.5]:2222");
        assert_eq!(node.to_string(), "admin@[fe80::1%eth0.5]:2222");
        for zone in ["", "a b", "$(id)", "a/b", "a%b"] {
            assert!(Node::parse(&format!("[fe80::1%{zone}]"), None).is_err());
        }
    }

    #[test]
    fn test_parse_with_default_user() {
        let node = Node::parse("example.com", Some("default_user")).unwrap();
        assert_eq!(node.username, "default_user");
    }

    #[test]
    fn test_parse_uses_current_user_when_no_default() {
        // When no user is specified, it should use current user from environment
        let node = Node::parse("example.com", None).unwrap();
        // Should not be "root" unless the current user is actually root
        let current_user = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .or_else(|_| std::env::var("LOGNAME"))
            .unwrap_or_else(|_| whoami::username().unwrap_or_else(|_| "user".to_string()));
        assert_eq!(node.username, current_user);
        // Specifically verify it doesn't default to root when we're not root
        if current_user != "root" {
            assert_ne!(node.username, "root");
        }
    }
}
