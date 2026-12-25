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

//! Node resolution and cluster management.

use anyhow::{Context as _, Result};

use crate::jump::parser::{bracket_ipv6, parse_jump_hosts};
use crate::node::{ConfiguredJumpHost, Node, parse_node_spec};
use crate::ssh::ssh_config::SshConfig;
use crate::ssh::ssh_config::diagnostic::{escape_error, escape_field, escape_path};
use crate::ssh::tokio_client::is_direct_proxy_jump;

use super::loader::CURRENT_DIRECTORY_FILE;
use super::types::{Cluster, Config, JumpHostConfig, NodeConfig, SkippedFile};
use super::utils::{expand_env_vars, expand_set_env_vars};

/// Whether the command line names a user or a port. These win over the defaults
/// of `config.yaml`, but not over the entry of a node.
#[derive(Debug, Clone, Copy, Default)]
pub struct CommandLineLogin {
    pub has_user: bool,
    pub has_port: bool,
}

impl CommandLineLogin {
    /// Look into `options`, which are those of `Cli::ssh_config_overrides`.
    pub fn new(options: &[String]) -> Result<Self> {
        let mut ssh_config = SshConfig::new();
        ssh_config.apply_cli_options(options)?;
        let options = ssh_config.find_host_config("");
        Ok(Self {
            has_user: options.user.is_some(),
            has_port: options.port.is_some(),
        })
    }
}

/// Expand the variables of a jump host and check that it can be used. The error
/// is the reason why not, without the values of variables.
fn check_jump_host(value: &JumpHostConfig) -> Result<ConfiguredJumpHost, String> {
    let mut has_variables = false;
    let mut expand = |text: &str| {
        let expanded = expand_set_env_vars(text)
            .map_err(|name| format!("environment variable {name} is not set"))?;
        has_variables |= expanded != text;
        Ok::<_, String>(expanded)
    };
    // A name in ssh_config has no variables. Every connection looks up its jump
    // hosts there.
    let alias = |name: &str| bracket_ipv6(name.trim()).into_owned();
    let (written, hosts, ssh_key) = match value {
        JumpHostConfig::SshConfigHostRef { ssh_config_host } => {
            (ssh_config_host, alias(ssh_config_host), None)
        }
        JumpHostConfig::Simple(text) if text.starts_with('@') => (text, alias(&text[1..]), None),
        JumpHostConfig::Simple(text) => {
            for hop in text.split(',').map(str::trim) {
                if !hop.is_empty() && expand(hop)?.trim().is_empty() {
                    let hop = escape_field(hop);
                    return Err(format!(
                        "'{hop}' is empty. Use 'none' for a direct connection"
                    ));
                }
            }
            let hosts = expand(text)?;
            if is_direct_proxy_jump(&hosts) {
                return Ok(ConfiguredJumpHost::new(""));
            }
            (text, hosts, None)
        }
        JumpHostConfig::Detailed {
            host,
            user,
            port,
            ssh_key,
        } => {
            let mut hosts = bracket_ipv6(expand(host)?.trim()).into_owned();
            if hosts.contains(',') && (user.is_some() || port.is_some()) {
                return Err("with 'user' or 'port', 'host' has to be one host".to_string());
            }
            if !hosts.is_empty() {
                if let Some(user) = user {
                    hosts = format!("{}@{hosts}", expand(user)?);
                }
                if let Some(port) = port {
                    hosts = format!("{hosts}:{port}");
                }
            }
            if let Some(ssh_key) = ssh_key {
                // The login expands it, together with `~`.
                expand(ssh_key)?;
            }
            (host, hosts, ssh_key.clone())
        }
    };

    let written = escape_field(written);
    if hosts.is_empty() {
        return Err("the name of the host is empty".to_string());
    }
    // A connection would take `none` for no jump host.
    if is_direct_proxy_jump(&hosts) {
        return Err(format!(
            "'{written}' is no host. Use 'jump_host: none' for a direct connection"
        ));
    }
    if let Err(error) = parse_jump_hosts(&hosts) {
        return Err(if has_variables {
            format!("'{written}' is no valid host after its variables are replaced")
        } else {
            let error = escape_error(error);
            format!("'{written}' is no valid host: {}", error.root_cause())
        });
    }
    Ok(ConfiguredJumpHost { hosts, ssh_key })
}

impl Config {
    /// Get a cluster by name.
    pub fn get_cluster(&self, name: &str) -> Option<&Cluster> {
        self.clusters.get(name)
    }

    /// The nodes of a cluster, as the configuration names them.
    ///
    /// [`Node::resolve`] completes them with ssh_config, which contains the options
    /// of the command line. The user and the port come from the first of these that
    /// has one: the entry of the node, the command line, the defaults of the
    /// cluster, the global defaults, ssh_config. Otherwise they are the local user
    /// and 22. If the command line has one, as `login` says, the defaults are left
    /// out here.
    pub fn resolve_nodes(&self, cluster_name: &str, login: CommandLineLogin) -> Result<Vec<Node>> {
        let cluster = self.get_cluster(cluster_name).ok_or_else(|| {
            let unused = self.unused.iter();
            let mut names: Vec<_> = self.clusters.keys().chain(unused).map(String::as_str).collect();
            names.sort_unstable();
            names.dedup();
            anyhow::anyhow!(
                "Cluster '{cluster_name}' not found in configuration{}.\n{}Available clusters: {}\nPlease check your configuration file or use 'bssh list' to see available clusters.",
                self.source(),
                self.hint_at_skipped_file(cluster_name),
                escape_field(&names.join(", "))
            )
        })?;

        let default_user = cluster
            .defaults
            .user
            .as_ref()
            .or(self.defaults.user.as_ref())
            .filter(|_| !login.has_user);
        let default_port = cluster
            .defaults
            .port
            .or(self.defaults.port)
            .filter(|_| !login.has_port);

        let mut nodes = Vec::new();

        for (index, node_config) in cluster.nodes.iter().enumerate() {
            let expand = |text: &String| {
                self.expand_in_cluster(cluster_name, &format!("node {}", index + 1), text)
            };
            // The reason does not repeat the text, which may come from a variable.
            let parse = |host| {
                parse_node_spec(host).with_context(|| {
                    format!(
                        "Cluster '{cluster_name}', node {}: the host is not usable{}",
                        index + 1,
                        self.source()
                    )
                })
            };
            let node = match node_config {
                NodeConfig::Simple(host) => {
                    let expanded_host = expand(host)?;
                    let spec = parse(&expanded_host)?;
                    let user = match spec.user {
                        Some(user) => Some(user.to_string()),
                        None => default_user.map(expand).transpose()?,
                    };

                    let port = spec.port.or(default_port);
                    Node::given(spec.host, user.as_deref(), port)
                }
                NodeConfig::Detailed {
                    host, port, user, ..
                } => {
                    let expanded_host = expand(host)?;
                    let user = user.as_ref().or(default_user).map(expand).transpose()?;

                    let normalized_host = if expanded_host.starts_with('[') {
                        parse(&expanded_host)?.host.to_string()
                    } else {
                        expanded_host
                    };

                    Node::given(&normalized_host, user.as_deref(), port.or(default_port))
                }
            };

            nodes.push(node);
        }

        Ok(nodes)
    }

    /// Expand the variables in `text`, which is at `place` in a cluster that is
    /// used. An unset one is an error.
    fn expand_in_cluster(&self, cluster_name: &str, place: &str, text: &str) -> Result<String> {
        expand_set_env_vars(text).map_err(|name| {
            anyhow::anyhow!(
                "Cluster '{cluster_name}', {place}: environment variable {name} is not set{}",
                self.source()
            )
        })
    }

    /// The jump host for node number `node_index` of a cluster or, without a
    /// cluster, for a host of the command line.
    ///
    /// The one of the node wins over the one of the cluster, which wins over
    /// `defaults`. A value that cannot be used is an error. This is no part of
    /// [`Self::resolve_nodes`], because the command line and ssh_config can give
    /// another jump host.
    pub fn configured_jump_host(
        &self,
        cluster_name: Option<&str>,
        node_index: usize,
    ) -> Result<Option<ConfiguredJumpHost>> {
        let Some((value, place)) = self.select_jump_host(cluster_name, Some(node_index)) else {
            return Ok(None);
        };
        check_jump_host(value)
            .map(Some)
            .map_err(|reason| anyhow::anyhow!("{place}, jump_host: {reason}{}", self.source()))
    }

    /// The jump host with the highest priority, and where it is: the one of the
    /// node, else the one of the cluster, else the one of `defaults`.
    fn select_jump_host(
        &self,
        cluster_name: Option<&str>,
        node_index: Option<usize>,
    ) -> Option<(&JumpHostConfig, String)> {
        if let Some(name) = cluster_name
            && let Some(cluster) = self.get_cluster(name)
        {
            if let Some(index) = node_index
                && let Some(NodeConfig::Detailed {
                    jump_host: Some(value),
                    ..
                }) = cluster.nodes.get(index)
            {
                return Some((value, format!("Cluster '{name}', node {}", index + 1)));
            }
            if let Some(value) = &cluster.defaults.jump_host {
                return Some((value, format!("Cluster '{name}'")));
            }
        }
        let value = self.defaults.jump_host.as_ref()?;
        Some((value, "'defaults'".to_string()))
    }

    /// A line about `./config.yaml` if it was skipped and may have the cluster.
    fn hint_at_skipped_file(&self, cluster_name: &str) -> String {
        let Some(SkippedFile { reason, clusters }) = &self.skipped else {
            return String::new();
        };
        let verb = match clusters {
            Some(names) if names.iter().any(|name| name == cluster_name) => "has",
            Some(_) => return String::new(),
            None => "may have",
        };
        format!(
            "{CURRENT_DIRECTORY_FILE} {verb} this cluster, but bssh skipped the file: {reason}. \
             Use --config {CURRENT_DIRECTORY_FILE} to use it anyway.\n"
        )
    }

    /// The file of this configuration, to be added to a message.
    fn source(&self) -> String {
        let file = self.path.as_deref().map(escape_path);
        file.map(|path| format!(" ({path})")).unwrap_or_default()
    }

    /// Get SSH key for a cluster.
    pub fn get_ssh_key(&self, cluster_name: Option<&str>) -> Option<String> {
        if let Some(cluster_name) = cluster_name
            && let Some(cluster) = self.get_cluster(cluster_name)
            && let Some(key) = &cluster.defaults.ssh_key
        {
            return Some(key.clone());
        }

        self.defaults.ssh_key.clone()
    }

    /// Get timeout for a cluster.
    pub fn get_timeout(&self, cluster_name: Option<&str>) -> Option<u64> {
        if let Some(cluster_name) = cluster_name
            && let Some(cluster) = self.get_cluster(cluster_name)
            && let Some(timeout) = cluster.defaults.timeout
        {
            return Some(timeout);
        }

        self.defaults.timeout
    }

    /// Get parallelism level for a cluster.
    pub fn get_parallel(&self, cluster_name: Option<&str>) -> Option<usize> {
        if let Some(cluster_name) = cluster_name
            && let Some(cluster) = self.get_cluster(cluster_name)
            && let Some(parallel) = cluster.defaults.parallel
        {
            return Some(parallel);
        }

        self.defaults.parallel
    }

    /// The parallelism level for a run. With 0, no host would ever have its turn.
    pub fn checked_parallel(&self, cluster_name: Option<&str>) -> Result<Option<usize>> {
        let parallel = self.get_parallel(cluster_name);
        if parallel == Some(0) {
            let of_cluster = cluster_name
                .filter(|name| {
                    self.get_cluster(name)
                        .is_some_and(|cluster| cluster.defaults.parallel.is_some())
                })
                .map(|name| format!("Cluster '{name}'"));
            let place = of_cluster.unwrap_or_else(|| "'defaults'".to_string());
            let file = self.source();
            anyhow::bail!("{place}, parallel: the value must be at least 1{file}");
        }
        Ok(parallel)
    }

    /// Get jump host for a specific node in a cluster.
    ///
    /// Resolution priority (highest to lowest):
    /// 1. Node-level `jump_host` (in `NodeConfig::Detailed`)
    /// 2. Cluster-level `jump_host` (in `ClusterDefaults`)
    /// 3. Global default `jump_host` (in `Defaults`)
    ///
    /// Empty string (`""`) explicitly disables jump host inheritance.
    ///
    /// Note: This method does not resolve SSH config references (`@alias`).
    /// Use `get_jump_host_with_key_and_ssh_config` for full resolution. Neither
    /// checks the value; the program uses [`Self::configured_jump_host`].
    pub fn get_jump_host(&self, cluster_name: &str, node_index: usize) -> Option<String> {
        self.get_jump_host_with_key(cluster_name, node_index)
            .map(|(conn_str, _)| conn_str)
    }

    /// Get jump host with SSH key for a specific node in a cluster.
    ///
    /// Resolution priority (highest to lowest):
    /// 1. Node-level `jump_host` (in `NodeConfig::Detailed`)
    /// 2. Cluster-level `jump_host` (in `ClusterDefaults`)
    /// 3. Global default `jump_host` (in `Defaults`)
    ///
    /// Empty string (`""`) explicitly disables jump host inheritance.
    /// Returns tuple of (connection_string, optional_ssh_key_path)
    ///
    /// Note: This method does not resolve SSH config references (`@alias`).
    /// Use `get_jump_host_with_key_and_ssh_config` for full resolution.
    pub fn get_jump_host_with_key(
        &self,
        cluster_name: &str,
        node_index: usize,
    ) -> Option<(String, Option<String>)> {
        self.get_jump_host_with_key_and_ssh_config(cluster_name, node_index, None)
    }

    /// Get jump host with SSH key for a specific node, with SSH config reference resolution.
    ///
    /// This is the full-featured version that can resolve SSH config Host alias references
    /// (`@alias` or `ssh_config_host` field) using the provided SSH config.
    ///
    /// Resolution priority (highest to lowest):
    /// 1. Node-level `jump_host` (in `NodeConfig::Detailed`)
    /// 2. Cluster-level `jump_host` (in `ClusterDefaults`)
    /// 3. Global default `jump_host` (in `Defaults`)
    ///
    /// Empty string (`""`) explicitly disables jump host inheritance.
    /// Returns tuple of (connection_string, optional_ssh_key_path)
    pub fn get_jump_host_with_key_and_ssh_config(
        &self,
        cluster_name: &str,
        node_index: usize,
        ssh_config: Option<&SshConfig>,
    ) -> Option<(String, Option<String>)> {
        self.select_jump_host(Some(cluster_name), Some(node_index))
            .and_then(|(value, _)| self.process_jump_host_config(value, ssh_config))
    }

    /// Process a JumpHostConfig and return (connection_string, optional_ssh_key_path)
    ///
    /// If `ssh_config` is provided, SSH config references (`@alias` or `ssh_config_host`)
    /// will be resolved using the SSH config. Otherwise, the reference string is returned as-is.
    fn process_jump_host_config(
        &self,
        config: &JumpHostConfig,
        ssh_config: Option<&SshConfig>,
    ) -> Option<(String, Option<String>)> {
        match config {
            JumpHostConfig::Simple(s) => {
                if s.is_empty() {
                    None // Explicitly disabled
                } else if let Some(alias) = s.strip_prefix('@') {
                    // SSH config reference with @ prefix
                    self.resolve_ssh_config_jump_host(alias, ssh_config)
                } else {
                    Some((expand_env_vars(s), None))
                }
            }
            JumpHostConfig::Detailed {
                host,
                user,
                port,
                ssh_key,
            } => {
                let mut conn_str = String::new();
                if let Some(u) = user {
                    conn_str.push_str(&expand_env_vars(u));
                    conn_str.push('@');
                }
                conn_str.push_str(&bracket_ipv6(&expand_env_vars(host)));
                if let Some(p) = port {
                    conn_str.push(':');
                    conn_str.push_str(&p.to_string());
                }
                let key = ssh_key.as_ref().map(|k| expand_env_vars(k));
                Some((conn_str, key))
            }
            JumpHostConfig::SshConfigHostRef { ssh_config_host } => {
                self.resolve_ssh_config_jump_host(ssh_config_host, ssh_config)
            }
        }
    }

    /// Resolve an SSH config Host alias to connection string and SSH key.
    ///
    /// If `ssh_config` is provided, looks up the alias and extracts:
    /// - HostName (or uses the alias as hostname)
    /// - User
    /// - Port
    /// - IdentityFile (first one, used as SSH key)
    ///
    /// If `ssh_config` is None, returns the alias as the hostname with no SSH key.
    fn resolve_ssh_config_jump_host(
        &self,
        alias: &str,
        ssh_config: Option<&SshConfig>,
    ) -> Option<(String, Option<String>)> {
        if let Some(ssh_cfg) = ssh_config {
            // Try to resolve from SSH config
            if let Some((conn_str, identity_file)) = ssh_cfg.resolve_jump_host_connection(alias) {
                return Some((conn_str, identity_file));
            }
        }

        // Fallback: use the alias as the hostname (SSH will resolve it)
        // This allows the connection to proceed even without explicit SSH config resolution
        tracing::debug!(
            "SSH config reference '{}' could not be resolved, using as hostname",
            alias
        );
        Some((bracket_ipv6(alias).into_owned(), None))
    }

    /// Get jump host for a cluster (cluster-level default).
    ///
    /// Resolution priority (highest to lowest):
    /// 1. Cluster-level `jump_host` (in `ClusterDefaults`)
    /// 2. Global default `jump_host` (in `Defaults`)
    ///
    /// Empty string (`""`) explicitly disables jump host inheritance.
    pub fn get_cluster_jump_host(&self, cluster_name: Option<&str>) -> Option<String> {
        self.get_cluster_jump_host_with_key(cluster_name)
            .map(|(conn_str, _)| conn_str)
    }

    /// Get jump host with SSH key for a cluster (cluster-level default).
    ///
    /// Resolution priority (highest to lowest):
    /// 1. Cluster-level `jump_host` (in `ClusterDefaults`)
    /// 2. Global default `jump_host` (in `Defaults`)
    ///
    /// Empty string (`""`) explicitly disables jump host inheritance.
    /// Returns tuple of (connection_string, optional_ssh_key_path)
    pub fn get_cluster_jump_host_with_key(
        &self,
        cluster_name: Option<&str>,
    ) -> Option<(String, Option<String>)> {
        self.get_cluster_jump_host_with_key_and_ssh_config(cluster_name, None)
    }

    /// Get jump host with SSH key for a cluster, with SSH config reference resolution.
    ///
    /// Resolution priority (highest to lowest):
    /// 1. Cluster-level `jump_host` (in `ClusterDefaults`)
    /// 2. Global default `jump_host` (in `Defaults`)
    ///
    /// Empty string (`""`) explicitly disables jump host inheritance.
    /// Returns tuple of (connection_string, optional_ssh_key_path)
    pub fn get_cluster_jump_host_with_key_and_ssh_config(
        &self,
        cluster_name: Option<&str>,
        ssh_config: Option<&SshConfig>,
    ) -> Option<(String, Option<String>)> {
        self.select_jump_host(cluster_name, None)
            .and_then(|(value, _)| self.process_jump_host_config(value, ssh_config))
    }

    /// Get SSH keepalive interval for a cluster.
    ///
    /// Resolution priority (highest to lowest):
    /// 1. Cluster-level `server_alive_interval`
    /// 2. Global default `server_alive_interval`
    ///
    /// Returns None if not specified (defaults will be applied at connection time).
    pub fn get_server_alive_interval(&self, cluster_name: Option<&str>) -> Option<u64> {
        if let Some(cluster_name) = cluster_name
            && let Some(cluster) = self.get_cluster(cluster_name)
            && let Some(interval) = cluster.defaults.server_alive_interval
        {
            return Some(interval);
        }
        self.defaults.server_alive_interval
    }

    /// Get SSH keepalive count max for a cluster.
    ///
    /// Resolution priority (highest to lowest):
    /// 1. Cluster-level `server_alive_count_max`
    /// 2. Global default `server_alive_count_max`
    ///
    /// Returns None if not specified (defaults will be applied at connection time).
    pub fn get_server_alive_count_max(&self, cluster_name: Option<&str>) -> Option<usize> {
        if let Some(cluster_name) = cluster_name
            && let Some(cluster) = self.get_cluster(cluster_name)
            && let Some(count) = cluster.defaults.server_alive_count_max
        {
            return Some(count);
        }
        self.defaults.server_alive_count_max
    }
}
