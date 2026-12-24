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

use anyhow::Result;

use crate::jump::parser::bracket_ipv6;
use crate::node::{Node, parse_node_spec};
use crate::ssh::ssh_config::SshConfig;
use crate::ssh::ssh_config::diagnostic::escape_path;

use super::types::{Cluster, Config, JumpHostConfig, NodeConfig};
use super::utils::{expand_env_vars, expand_set_env_vars, get_current_username};

/// A node with the `user` of the configuration, or else the local user.
fn new_node(host: String, port: u16, user: Option<String>) -> Node {
    let is_default = user.is_none();
    Node::new(host, port, user.unwrap_or_else(get_current_username)).with_default_user(is_default)
}

impl Config {
    /// Get a cluster by name.
    pub fn get_cluster(&self, name: &str) -> Option<&Cluster> {
        self.clusters.get(name)
    }

    /// Resolve nodes for a cluster.
    pub fn resolve_nodes(&self, cluster_name: &str) -> Result<Vec<Node>> {
        let cluster = self
            .get_cluster(cluster_name)
            .ok_or_else(|| anyhow::anyhow!("Cluster '{}' not found in configuration.\nAvailable clusters: {}\nPlease check your configuration file or use 'bssh list' to see available clusters.", cluster_name, self.clusters.keys().cloned().collect::<Vec<_>>().join(", ")))?;

        let default_user = cluster
            .defaults
            .user
            .as_ref()
            .or(self.defaults.user.as_ref());
        let default_port = cluster.defaults.port.or(self.defaults.port).unwrap_or(22);

        let mut nodes = Vec::new();

        for (index, node_config) in cluster.nodes.iter().enumerate() {
            let expand = |text: &String| {
                self.expand_in_cluster(cluster_name, &format!("node {}", index + 1), text)
            };
            let node = match node_config {
                NodeConfig::Simple(host) => {
                    let expanded_host = expand(host)?;
                    let spec = parse_node_spec(&expanded_host)?;
                    let user = match spec.user {
                        Some(user) => Some(user.to_string()),
                        None => default_user.map(expand).transpose()?,
                    };

                    new_node(
                        spec.host.to_string(),
                        spec.port.unwrap_or(default_port),
                        user,
                    )
                }
                NodeConfig::Detailed {
                    host, port, user, ..
                } => {
                    let expanded_host = expand(host)?;
                    let user = user.as_ref().or(default_user).map(expand).transpose()?;

                    let normalized_host = if expanded_host.starts_with('[') {
                        parse_node_spec(&expanded_host)?.host.to_string()
                    } else {
                        expanded_host
                    };

                    new_node(normalized_host, port.unwrap_or(default_port), user)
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
            let file = self.path.as_deref().map(escape_path);
            let file = file.map(|path| format!(" ({path})")).unwrap_or_default();
            anyhow::anyhow!(
                "Cluster '{cluster_name}', {place}: environment variable {name} is not set{file}"
            )
        })
    }

    /// Check that all variables in the jump hosts of a cluster are set.
    ///
    /// This is no part of [`Self::resolve_nodes`], because the command line can
    /// give another jump host.
    pub fn check_jump_host_variables(&self, cluster_name: &str) -> Result<()> {
        let Some(cluster) = self.get_cluster(cluster_name) else {
            return Ok(());
        };
        let of_nodes = cluster
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(index, node)| {
                let NodeConfig::Detailed { jump_host, .. } = node else {
                    return None;
                };
                Some((format!("node {}", index + 1), jump_host.as_ref()?))
            });
        let of_cluster = cluster.defaults.jump_host.as_ref();
        let of_cluster = of_cluster.or(self.defaults.jump_host.as_ref());
        let of_cluster = of_cluster.map(|jump_host| ("jump_host".to_string(), jump_host));

        for (place, jump_host) in of_nodes.chain(of_cluster) {
            let texts = match jump_host {
                // A reference to ssh_config has no variables.
                JumpHostConfig::Simple(text) if text.starts_with('@') => [None, None],
                JumpHostConfig::SshConfigHostRef { .. } => [None, None],
                JumpHostConfig::Simple(text) => [Some(text), None],
                JumpHostConfig::Detailed { host, user, .. } => [Some(host), user.as_ref()],
            };
            for text in texts.into_iter().flatten() {
                self.expand_in_cluster(cluster_name, &place, text)?;
            }
        }
        Ok(())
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
    /// Use `get_jump_host_with_key_and_ssh_config` for full resolution.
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
        if let Some(cluster) = self.get_cluster(cluster_name) {
            // Check node-level first
            if let Some(NodeConfig::Detailed {
                jump_host: Some(jh),
                ..
            }) = cluster.nodes.get(node_index)
            {
                return self.process_jump_host_config(jh, ssh_config);
            }
            // Check cluster-level
            if let Some(jh) = &cluster.defaults.jump_host {
                return self.process_jump_host_config(jh, ssh_config);
            }
        }
        // Fall back to global default
        self.defaults
            .jump_host
            .as_ref()
            .and_then(|jh| self.process_jump_host_config(jh, ssh_config))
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
        if let Some(cluster_name) = cluster_name
            && let Some(cluster) = self.get_cluster(cluster_name)
            && let Some(jh) = &cluster.defaults.jump_host
        {
            return self.process_jump_host_config(jh, ssh_config);
        }
        // Fall back to global default
        self.defaults
            .jump_host
            .as_ref()
            .and_then(|jh| self.process_jump_host_config(jh, ssh_config))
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
