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

use std::collections::HashMap;

use anyhow::{Context, Result};
use bssh::{
    cli::{Cli, Commands},
    config::{BACKENDAI_CLUSTER, BACKENDAI_PORT, CommandLineLogin, Config},
    hostlist::{HostLists, HostSelector, Selection, parse_host},
    node::Node,
    ssh::{
        SshConfig,
        ssh_config::{HostToEvaluate, SshHostConfig},
    },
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
        } else {
            bssh::config::get_current_username()
        };
        let given_port = port.or_else(|| cli.get_effective_port());
        let has_port = given_port.is_some() || ssh_config.find_host_config(host).port.is_some();
        // The settings of the detected cluster come last.
        let is_backendai_port = !has_port && Config::is_backendai_node(host);
        let effective_port = if is_backendai_port {
            BACKENDAI_PORT
        } else {
            ssh_config.get_effective_port(host, given_port)
        };

        let node = Node::new(effective_hostname, effective_port, effective_user)
            .with_original_host(host.to_string())
            // The user and port of the command line are part of `ssh_config` here.
            .with_default_user(true)
            .with_default_port(!is_backendai_port);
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
            .contains_key(BACKENDAI_CLUSTER)
            .then_some(BACKENDAI_CLUSTER)
    }) {
        let login = CommandLineLogin::new(&cli.ssh_config_overrides()?)?;
        nodes = config.resolve_nodes(name, login)?;
        cluster_name = Some(name.to_string());
    }

    // A connection that the command line leads elsewhere does so for all nodes.
    let is_one_way =
        cli.jump_hosts.is_some() || matches!(cli.command, Some(Commands::NetworkPing { .. }));
    let way = |index: usize, settings: &SshHostConfig| {
        if is_one_way {
            return Way::default();
        }
        let is_set = |value: &String| !value.is_empty() && !value.eq_ignore_ascii_case("none");
        let way = Way {
            jump_host: None,
            proxy_jump: settings.proxy_jump.clone().filter(is_set),
            proxy_command: settings.proxy_command.clone().filter(is_set),
        };
        if settings.proxy_jump.is_some() || settings.proxy_command.is_some() {
            return way;
        }
        let jump_host = config.configured_jump_host(cluster_name.as_deref(), index);
        let jump_host = jump_host.ok().flatten().map(|jump_host| jump_host.hosts);
        Way {
            jump_host: jump_host.filter(is_set),
            ..way
        }
    };
    let nodes = select_nodes(given, ssh_config, nodes, way).await?;
    let nodes =
        with_configured_jump_hosts(cli, config, ssh_config, cluster_name.as_deref(), nodes)?;
    Ok((nodes, cluster_name))
}

/// How a connection gets to an address, which can be another host elsewhere.
#[derive(Debug, Default, PartialEq, Eq, Hash)]
struct Way {
    jump_host: Option<String>,
    proxy_jump: Option<String>,
    proxy_command: Option<String>,
}

impl Way {
    /// Whether the proxy only gets the address and the port. With another token,
    /// such as `%n`, it can lead to another host for each name.
    fn depends_on_address_only(&self) -> bool {
        let mut texts = [&self.proxy_jump, &self.proxy_command]
            .into_iter()
            .flatten();
        texts.all(|text| {
            let text = text.replace("%%", "").replace("%h", "").replace("%p", "");
            !text.contains('%')
        })
    }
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
    way: impl Fn(usize, &SshHostConfig) -> Way,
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

    let is_wanted: Vec<_> = is_excluded
        .iter()
        .zip(&is_kept)
        .map(|(is_excluded, is_kept)| !is_excluded && (*is_kept || needs_all))
        .collect();
    resolve(&mut nodes, &is_wanted, ssh_config).await?;
    for (index, node) in nodes
        .iter()
        .enumerate()
        .filter(|(index, _)| is_wanted[*index])
    {
        is_excluded[index] |= is_meant(&mut exclude, node);
        is_kept[index] |= is_meant(&mut filter, node);
    }

    // What `--exclude` means among the others, too: a pattern for a host that the
    // filter has left out is no mistake, and an excluded host can have another name.
    let mut excluded_hosts = Vec::new();
    // Excluded hosts whose other names may not be found.
    let mut unknown_hosts = Vec::new();
    if let Some(exclude) = &mut exclude {
        let unresolved = nodes.iter().filter(|node| !node.is_resolved()).cloned();
        let previews = ssh_config.preview_nodes(unresolved.collect()).await;
        let mut previews = previews.into_iter();
        for (index, node) in nodes.iter().enumerate() {
            let (node, settings, is_complete) = if !node.is_resolved() {
                match previews.next().flatten() {
                    Some(preview) => (preview.node, preview.settings, preview.is_complete),
                    None if is_excluded[index] => {
                        unknown_hosts.push(node.clone());
                        continue;
                    }
                    None => continue,
                }
            } else if is_excluded[index] {
                (node.clone(), ssh_config.find_node_config(node), true)
            } else {
                continue;
            };
            is_excluded[index] |= exclude.means(&node);
            if is_excluded[index] && !is_complete {
                unknown_hosts.push(node.clone());
            }
            if is_excluded[index] {
                let is_one_user = exclude.means_one_user(&node);
                excluded_hosts.push((node, is_one_user, way(index, &settings)));
            }
        }
    }
    for selection in [&filter, &exclude].into_iter().flatten() {
        selection.check(&nodes)?;
    }
    let excluded_by_pattern: Vec<_> = nodes
        .iter()
        .zip(&is_excluded)
        .filter(|(_, is_excluded)| **is_excluded)
        .map(|(node, _)| node)
        .collect();
    if let Some(exclude) = &given.exclude {
        for message in exclude.login_matches(&excluded_by_pattern) {
            bssh::warningln!("Warning: {message}");
        }
    }
    let kept = is_kept.iter().filter(|is_kept| **is_kept).count();
    // Each pattern matches a host, unless the patterns come from a file.
    anyhow::ensure!(
        kept > 0 || filter.is_none(),
        "No hosts matched the patterns of --filter"
    );
    let mut left: Vec<_> = nodes
        .into_iter()
        .enumerate()
        .filter(|(index, _)| is_kept[*index] && !is_excluded[*index])
        .collect();
    let other_names = take_other_names(ssh_config, &mut left, &excluded_hosts, way);
    if let Some(message) = given
        .exclude
        .as_ref()
        .and_then(|exclude| exclude.other_names(&other_names))
    {
        bssh::warningln!("Warning: {message}");
    }
    anyhow::ensure!(
        !left.is_empty() || exclude.is_none(),
        "All {kept} hosts were excluded"
    );
    if let Some(exclude) = &given.exclude {
        if let Some(message) = exclude.unknown_hosts(&unknown_hosts) {
            bssh::warningln!("Warning: {message}");
        }
        let remaining: Vec<_> = left.iter().map(|(_, node)| node).collect();
        for message in exclude.similar_hosts(&remaining) {
            bssh::warningln!("Warning: {message}");
        }
    }
    Ok(left)
}

/// Take out the `nodes` that are one of the `excluded` hosts under another name: the
/// same address and port, reached in the same way. The second value of an
/// excluded host tells whether only its user is meant.
fn take_other_names(
    ssh_config: &SshConfig,
    nodes: &mut Vec<(usize, Node)>,
    excluded: &[(Node, bool, Way)],
    way: impl Fn(usize, &SshHostConfig) -> Way,
) -> Vec<Node> {
    let mut hosts: HashMap<_, Vec<_>> = HashMap::new();
    for (node, is_one_user, way) in excluded {
        if way.depends_on_address_only() {
            let user = is_one_user.then_some(node.username.as_str());
            hosts.entry((node.endpoint(), way)).or_default().push(user);
        }
    }
    let mut other_names = Vec::new();
    if hosts.is_empty() {
        return other_names;
    }
    nodes.retain(|(index, node)| {
        let way = way(*index, &ssh_config.find_node_config(node));
        let users = hosts.get(&(node.endpoint(), &way));
        let is_other_name = users.is_some_and(|users| {
            let is_meant = |user: &Option<&str>| {
                user.is_none_or(|user| user.eq_ignore_ascii_case(&node.username))
            };
            users.iter().any(is_meant)
        });
        if is_other_name {
            other_names.push(node.clone());
        }
        !is_other_name
    });
    other_names
}

/// Resolve the `nodes` at the positions where `is_wanted` is set, unless they are
/// already.
async fn resolve(nodes: &mut [Node], is_wanted: &[bool], ssh_config: &SshConfig) -> Result<()> {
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
    Ok(())
}
