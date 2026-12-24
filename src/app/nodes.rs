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
    hostlist::{HostLists, HostSelector, Selection, parse_host},
    node::Node,
    ssh::{SshConfig, ssh_config::HostToEvaluate},
};

/// The node that `[user@]host[:port]` names, without ssh_config.
fn parse_given_node(text: &str) -> Result<Node> {
    let spec = parse_host(text)?;
    Ok(Node::given(spec.host, spec.user, spec.port).with_given_name(text.to_string()))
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
        for (spec, expected_user, expected_port) in [
            ("[::1]", None, 22),
            ("[::1]:2222", None, 2222),
            ("user@[::1]", Some("user"), 22),
            ("user@[::1]:2222", Some("user"), 2222),
        ] {
            let node = parse_given_node(spec).unwrap();
            assert_eq!(node.host, "::1");
            assert_eq!(node.port, expected_port);
            if let Some(user) = expected_user {
                assert_eq!(node.username, user);
            }
        }
    }

    #[test]
    fn cli_node_parser_rejects_unbracketed_ipv6_with_guidance() {
        let error = parse_given_node("::1").unwrap_err();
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

/// Add the jump host of the configuration file to each node, which has its position
/// in the cluster. A value that cannot be used is an error, unless something else
/// is used in its place.
fn with_configured_jump_hosts(
    cli: &Cli,
    config: &Config,
    ssh_config: &SshConfig,
    cluster_name: Option<&str>,
    nodes: Vec<(usize, Node)>,
) -> Result<Vec<Node>> {
    let is_unused = |node: &Node| {
        let is_direct = matches!(cli.command, Some(Commands::NetworkPing { .. }));
        is_direct || {
            let options = ssh_config.find_node_config(node);
            options.proxy_jump.is_some() || options.proxy_command.is_some()
        }
    };
    nodes
        .into_iter()
        .map(|(index, node)| {
            if cli.jump_hosts.is_some() {
                return Ok(node);
            }
            match config.configured_jump_host(cluster_name, index) {
                Ok(jump_host) => Ok(node.with_jump_host(jump_host)),
                Err(_) if is_unused(&node) => Ok(node),
                Err(error) => Err(error),
            }
        })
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
            // The user and port of the command line are part of `ssh_config` here.
            .with_default_user(true)
            .with_default_port(true);
        nodes.push(node);
    } else if let Some(hosts) = &given.hosts {
        nodes = hosts
            .iter()
            .map(|host| parse_given_node(host))
            .collect::<Result<_>>()?;
    } else if let Some(name) = cli.cluster.as_deref().or_else(|| {
        // Without a cluster on the command line, that of Backend.AI is used
        config
            .clusters
            .contains_key("bai_auto")
            .then_some("bai_auto")
    }) {
        let login = CommandLineLogin::new(&cli.ssh_config_overrides()?)?;
        nodes = config.resolve_nodes(name, login)?;
        cluster_name = Some(name.to_string());
    }

    let nodes = select_nodes(given, ssh_config, nodes).await?;
    let nodes =
        with_configured_jump_hosts(cli, config, ssh_config, cluster_name.as_deref(), nodes)?;
    Ok((nodes, cluster_name))
}

/// The nodes that the filter keeps and that are not excluded, resolved, with their
/// positions in `nodes`.
///
/// A host that is left out by its name as given is not evaluated: an error in its
/// settings must not stop the run, and its `Match exec` must not run. The others
/// are only evaluated if they are used, or if a pattern needs it.
async fn select_nodes(
    given: &GivenHosts,
    ssh_config: &SshConfig,
    mut nodes: Vec<Node>,
) -> Result<Vec<(usize, Node)>> {
    if nodes.is_empty() {
        // The caller says that there are no hosts.
        return Ok(Vec::new());
    }
    let mut filter = given.filter.as_ref().map(HostSelector::start);
    let mut exclude = given.exclude.as_ref().map(HostSelector::start);
    let is_meant = |selection: &mut Option<Selection>, node: &Node| {
        let selection = selection.as_mut();
        selection.is_some_and(|selection| selection.means(node))
    };
    let mut is_excluded = Vec::with_capacity(nodes.len());
    let mut is_kept = Vec::with_capacity(nodes.len());
    for node in &nodes {
        is_excluded.push(is_meant(&mut exclude, node));
        is_kept.push(filter.is_none() || is_meant(&mut filter, node));
    }
    let needs_all = filter.as_mut().is_some_and(Selection::finish_names);

    let mut is_wanted: Vec<_> = is_excluded
        .iter()
        .zip(&is_kept)
        .map(|(is_excluded, is_kept)| !is_excluded && (*is_kept || needs_all))
        .collect();
    loop {
        let resolved = resolve(&mut nodes, &is_wanted, ssh_config).await?;
        for index in resolved {
            let node = &nodes[index];
            is_excluded[index] |= is_meant(&mut exclude, node);
            is_kept[index] |= is_meant(&mut filter, node);
        }
        // Both options are compared with all hosts, so that a pattern of
        // `--exclude` for a host that the filter has left out is no mistake.
        let is_open = exclude.as_ref().is_some_and(Selection::has_unused_item);
        let is_left = |(is_excluded, is_wanted): (&bool, &bool)| !is_excluded && !is_wanted;
        if !is_open || !is_excluded.iter().zip(&is_wanted).any(is_left) {
            break;
        }
        is_wanted = is_excluded.iter().map(|is_excluded| !is_excluded).collect();
    }

    for selection in [&filter, &exclude].into_iter().flatten() {
        selection.check(&nodes)?;
    }
    let kept = is_kept.iter().filter(|is_kept| **is_kept).count();
    // Each pattern matches a host, unless the patterns come from a file.
    anyhow::ensure!(
        kept > 0 || filter.is_none(),
        "No hosts matched the patterns of --filter"
    );
    let left: Vec<_> = nodes
        .into_iter()
        .enumerate()
        .filter(|(index, _)| is_kept[*index] && !is_excluded[*index])
        .collect();
    anyhow::ensure!(
        !left.is_empty() || exclude.is_none(),
        "All {kept} hosts were excluded"
    );
    if let Some(exclude) = &given.exclude {
        let remaining: Vec<_> = left.iter().map(|(_, node)| node).collect();
        for message in exclude.similar_hosts(&remaining) {
            bssh::warningln!("Warning: {message}");
        }
    }
    Ok(left)
}

/// Resolve the `nodes` at the positions where `is_wanted` is set, unless they are
/// already. Returns the positions.
async fn resolve(
    nodes: &mut [Node],
    is_wanted: &[bool],
    ssh_config: &SshConfig,
) -> Result<Vec<usize>> {
    let positions: Vec<_> = (0..nodes.len())
        .filter(|index| is_wanted[*index] && !nodes[*index].is_resolved())
        .collect();
    // All at once, because each host may wait for its `Match exec`.
    let hosts = positions
        .iter()
        .map(|index| HostToEvaluate::destination(&nodes[*index]));
    ssh_config.evaluate_hosts(hosts.collect()).await?;
    for index in &positions {
        nodes[*index] = nodes[*index].clone().resolve(ssh_config)?;
    }
    Ok(positions)
}
