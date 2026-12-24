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

//! Node resolution and filtering functionality

use anyhow::{Context, Result};
use bssh::{
    cli::{Cli, Commands},
    config::{CommandLineLogin, Config},
    hostlist::{HostLists, HostSelector, parse_host},
    node::Node,
    ssh::SshConfig,
};

/// Parse `[user@]host[:port]`, where ssh_config supplies the address and what is
/// not given.
pub fn parse_node_with_ssh_config(node_str: &str, ssh_config: &SshConfig) -> Result<Node> {
    let spec = parse_host(node_str)?;
    let node = Node::resolve(spec.host, spec.user, spec.port, ssh_config);
    Ok(node.with_given_name(node_str.to_string()))
}

#[cfg(test)]
mod ipv6_tests {
    use super::*;
    use clap::Parser;

    async fn resolve(cli: &Cli) -> Result<(Vec<Node>, Option<String>)> {
        let given = GivenHosts::new(cli)?;
        resolve_nodes(cli, &Config::default(), &SshConfig::new(), &given).await
    }

    #[test]
    fn cli_node_parser_accepts_all_bracketed_ipv6_forms() {
        let ssh_config = SshConfig::new();

        for (spec, expected_user, expected_port) in [
            ("[::1]", None, 22),
            ("[::1]:2222", None, 2222),
            ("user@[::1]", Some("user"), 22),
            ("user@[::1]:2222", Some("user"), 2222),
        ] {
            let node = parse_node_with_ssh_config(spec, &ssh_config).unwrap();
            assert_eq!(node.host, "::1");
            assert_eq!(node.port, expected_port);
            if let Some(user) = expected_user {
                assert_eq!(node.username, user);
            }
        }
    }

    #[test]
    fn cli_node_parser_rejects_unbracketed_ipv6_with_guidance() {
        let error = parse_node_with_ssh_config("::1", &SshConfig::new()).unwrap_err();
        assert!(error.to_string().contains("must be enclosed in brackets"));
    }

    #[tokio::test]
    async fn hosts_option_resolves_bracketed_ipv6_through_the_real_flow() {
        for (host_spec, expected_user, expected_port) in [
            ("[::1]", None, 22),
            ("[::1]:2222", None, 2222),
            ("user@[::1]", Some("user"), 22),
            ("user@[::1]:2222", Some("user"), 2222),
        ] {
            let cli = Cli::parse_from(["bssh", "-H", host_spec, "true"]);
            let (nodes, _) = resolve(&cli).await.unwrap();

            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0].host, "::1");
            assert_eq!(nodes[0].port, expected_port);
            if let Some(user) = expected_user {
                assert_eq!(nodes[0].username, user);
            }
        }
    }

    #[tokio::test]
    async fn hosts_option_rejects_bare_ipv6_with_bracket_guidance() {
        let cli = Cli::parse_from(["bssh", "-H", "::1", "true"]);
        let error = resolve(&cli).await.unwrap_err();

        assert!(format!("{error:#}").contains("must be enclosed in brackets"));
    }

    #[tokio::test]
    async fn ssh_destination_resolves_bracketed_ipv6() {
        for (destination, expected_user, expected_port) in [
            ("[::1]", None, 22),
            ("[::1]:2222", None, 2222),
            ("user@[::1]", Some("user"), 22),
            ("user@[::1]:2222", Some("user"), 2222),
            ("ssh://user@[::1]:2222", Some("user"), 2222),
        ] {
            let cli = Cli::parse_from(["bssh", destination]);
            let (nodes, _) = resolve(&cli).await.unwrap();

            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0].host, "::1");
            assert_eq!(nodes[0].port, expected_port);
            if let Some(user) = expected_user {
                assert_eq!(nodes[0].username, user);
            }
        }
    }

    #[tokio::test]
    async fn ssh_destination_rejects_bare_ipv6_with_bracket_guidance() {
        let cli = Cli::parse_from(["bssh", "::1"]);
        let error = resolve(&cli).await.unwrap_err();

        assert!(format!("{error:#}").contains("must be enclosed in brackets"));
    }
}

/// Add the jump host of the configuration file to each node. A value that cannot
/// be used is an error, unless something else is used in its place.
fn with_configured_jump_hosts(
    cli: &Cli,
    config: &Config,
    ssh_config: &SshConfig,
    cluster_name: &Option<String>,
    nodes: Vec<Node>,
) -> Result<Vec<Node>> {
    if cli.jump_hosts.is_some() {
        return Ok(nodes);
    }
    let is_unused = |node: &Node| {
        let is_direct = matches!(cli.command, Some(Commands::NetworkPing { .. }));
        is_direct || {
            let options =
                ssh_config.find_host_config_with_user(node.config_host(), node.config_user());
            options.proxy_jump.is_some() || options.proxy_command.is_some()
        }
    };
    nodes
        .into_iter()
        .enumerate()
        .map(
            |(index, node)| match config.configured_jump_host(cluster_name.as_deref(), index) {
                Ok(jump_host) => Ok(node.with_jump_host(jump_host)),
                Err(_) if is_unused(&node) => Ok(node),
                Err(error) => Err(error),
            },
        )
        .collect()
}

/// The lists of hosts and patterns on the command line.
#[derive(Debug, Default)]
pub struct GivenHosts {
    hosts: Option<Vec<String>>,
    filter: Option<HostSelector>,
    exclude: Option<HostSelector>,
}

impl GivenHosts {
    /// Read the lists and their files. An error in one of them is found before
    /// anything else is done.
    pub fn new(cli: &Cli) -> Result<Self> {
        let exclude_option = if cli.pdsh_compat { "-x" } else { "--exclude" };
        let hosts_option = if cli.pdsh_compat { "-w" } else { "-H" };
        let mut lists = HostLists::default();
        let hosts = cli
            .hosts
            .as_ref()
            .map(|values| lists.hosts(values, exclude_option))
            .transpose()
            .with_context(|| format!("The hosts of {hosts_option} cannot be used"))?;
        let filter = cli
            .filter
            .as_ref()
            .map(|value| lists.patterns(std::slice::from_ref(value), "--filter", false))
            .transpose()
            .context("The patterns of --filter cannot be used")?;
        let exclude = cli
            .exclude
            .as_ref()
            .map(|values| lists.patterns(values, exclude_option, true))
            .transpose()
            .with_context(|| format!("The patterns of {exclude_option} cannot be used"))?;
        Ok(Self {
            hosts,
            filter,
            exclude,
        })
    }
}

/// The nodes of a run, and the name of their cluster.
///
/// Every run and the query mode of pdsh use this one list.
pub async fn resolve_nodes(
    cli: &Cli,
    config: &Config,
    ssh_config: &SshConfig,
    given: &GivenHosts,
) -> Result<(Vec<Node>, Option<String>)> {
    let mut nodes = Vec::new();
    let mut cluster_name = None;

    // Handle SSH compatibility mode (single host)
    if cli.is_ssh_mode() {
        let spec = cli
            .parse_destination_result()?
            .ok_or_else(|| anyhow::anyhow!("Invalid destination format"))?;
        let user = spec.user;
        let host = spec.host;
        let port = spec.port;

        // Resolve using SSH config with CLI taking precedence
        let effective_hostname = ssh_config.get_effective_hostname(host);
        let effective_user = if let Some(u) = user {
            u.to_string()
        } else if let Some(cli_user) = cli.get_effective_user() {
            cli_user
        } else if let Some(ssh_user) = ssh_config.get_effective_user(host, None) {
            ssh_user
        } else if let Ok(env_user) = std::env::var("USER") {
            env_user
        } else {
            "root".to_string()
        };
        let effective_port =
            ssh_config.get_effective_port(host, port.or_else(|| cli.get_effective_port()));

        let node = Node::new(effective_hostname, effective_port, effective_user)
            .with_original_host(host.to_string())
            // The user of the command line is part of `ssh_config` here.
            .with_default_user(true);
        nodes.push(node);
    } else if let Some(hosts) = &given.hosts {
        nodes = hosts
            .iter()
            .map(|host| parse_node_with_ssh_config(host, ssh_config))
            .collect::<Result<_>>()?;
    } else if let Some(name) = cli.cluster.as_deref().or_else(|| {
        // Without a cluster on the command line, that of Backend.AI is used
        config
            .clusters
            .contains_key("bai_auto")
            .then_some("bai_auto")
    }) {
        let login = CommandLineLogin::new(&cli.ssh_config_overrides()?)?;
        nodes = config.resolve_nodes(name, ssh_config, login)?;
        cluster_name = Some(name.to_string());
    }

    // Before nodes are left out, while their positions are those in the cluster
    let mut nodes = with_configured_jump_hosts(cli, config, ssh_config, &cluster_name, nodes)?;

    // Both compare with all hosts, so that a pattern of `--exclude` for a host that
    // the filter has left out is no mistake.
    let select = |selector: &Option<HostSelector>| {
        let selected = selector.as_ref().map(|selector| selector.select(&nodes));
        selected.transpose()
    };
    let is_kept = select(&given.filter)?;
    let is_excluded = select(&given.exclude)?;
    if is_kept.is_some() || is_excluded.is_some() {
        nodes = left_over(nodes, is_kept, is_excluded)?;
    }
    if let Some(exclude) = &given.exclude {
        for message in exclude.similar_hosts(&nodes) {
            bssh::warningln!("Warning: {message}");
        }
    }

    Ok((nodes, cluster_name))
}

/// The nodes that the filter keeps and that are not excluded.
fn left_over(
    nodes: Vec<Node>,
    is_kept: Option<Vec<bool>>,
    is_excluded: Option<Vec<bool>>,
) -> Result<Vec<Node>> {
    let is_kept = is_kept.unwrap_or_else(|| vec![true; nodes.len()]);
    let kept = is_kept.iter().filter(|is_kept| **is_kept).count();
    // Each pattern matches a host, unless the patterns come from a file.
    anyhow::ensure!(kept > 0, "No hosts matched the patterns of --filter");
    let is_excluded = is_excluded.unwrap_or_else(|| vec![false; nodes.len()]);
    let left: Vec<_> = nodes
        .into_iter()
        .zip(is_kept.into_iter().zip(is_excluded))
        .filter(|(_, (is_kept, is_excluded))| *is_kept && !is_excluded)
        .map(|(node, _)| node)
        .collect();
    anyhow::ensure!(!left.is_empty(), "All {kept} hosts were excluded");
    Ok(left)
}
