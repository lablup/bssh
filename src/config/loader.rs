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

//! Configuration loading and priority management.

use anyhow::{Context, Result, anyhow};
use std::env;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use tokio::fs;

use super::keys::Structure;
use super::types::{Cluster, ClusterDefaults, Config, NodeConfig};
use super::utils::{expand_tilde, get_current_username};
use crate::ssh::ssh_config::diagnostic::{escape_error, escape_path};

/// The file that is searched first. Other programs use this name, too.
const CURRENT_DIRECTORY_FILE: &str = "./config.yaml";

/// What a run without a cluster takes from the configuration.
const SETTINGS_WITHOUT_CLUSTER: &str = "jump_host, ssh_key, timeout, parallel, \
    server_alive_interval and server_alive_count_max of 'defaults' and all of 'interactive'";

/// Why no configuration could be loaded.
enum LoadError {
    /// The file in the current directory, which may not be meant for bssh.
    InCurrentDirectory(anyhow::Error),
    Other(anyhow::Error),
}

impl Config {
    /// Load configuration from a file, which has to exist.
    pub async fn load(path: &Path) -> Result<Self> {
        let path = expand_tilde(path);
        let text = read(&path)
            .await?
            .ok_or_else(|| anyhow!("Configuration file not found: {}", escape_path(&path)))?;
        Self::parse(&path, &text, Structure::parse(&text).ok())
    }

    /// Parse the `text` of the file `path`, and warn about its unknown keys.
    fn parse(path: &Path, text: &str, structure: Option<Structure>) -> Result<Self> {
        // The line with the mistake is not shown, because a warning has one line.
        let mut config: Self = serde_saphyr::from_str(text).map_err(|error| {
            let reason = error.render_with_options(serde_saphyr::render_options! {
                formatter: &serde_saphyr::UserMessageFormatter,
                snippets: serde_saphyr::SnippetMode::Off,
            });
            escape_error(anyhow!(
                "Failed to parse configuration file {}: {reason}",
                path.display()
            ))
        })?;
        config.path = Some(path.to_path_buf());

        if let Some(unknown) = structure.and_then(|keys| keys.describe_unknown_keys()) {
            crate::warningln!("Unknown keys in {}: {unknown}", escape_path(path));
        }
        Ok(config)
    }

    /// Create a cluster configuration from Backend.AI environment variables.
    pub fn from_backendai_env() -> Option<Cluster> {
        let cluster_hosts = env::var("BACKENDAI_CLUSTER_HOSTS").ok()?;
        let _current_host = env::var("BACKENDAI_CLUSTER_HOST").ok()?;
        let cluster_role = env::var("BACKENDAI_CLUSTER_ROLE").ok();

        // Parse the hosts into nodes
        let mut nodes = Vec::new();
        for host in cluster_hosts.split(',') {
            let host = host.trim();
            if !host.is_empty() {
                let default_user = get_current_username();
                // Backend.AI multi-node clusters use port 2200 by default
                nodes.push(NodeConfig::Simple(format!("{default_user}@{host}:2200")));
            }
        }

        if nodes.is_empty() {
            return None;
        }

        // Check if we should filter nodes based on role
        let filtered_nodes = if let Some(role) = &cluster_role {
            if role == "main" {
                // If current node is main, execute on all nodes
                nodes
            } else {
                // If current node is sub, only execute on sub nodes
                // For now, we'll execute on all nodes except the main (first) node
                nodes.into_iter().skip(1).collect()
            }
        } else {
            nodes
        };

        Some(Cluster {
            nodes: filtered_nodes,
            defaults: ClusterDefaults {
                ssh_key: Some("/home/config/ssh/id_cluster".to_string()),
                ..ClusterDefaults::default()
            },
            interactive: None,
        })
    }

    /// Load the configuration.
    ///
    /// With `explicit`, the path of `--config`, only this file is used.
    /// Otherwise the first of these that exists:
    /// 1. Backend.AI environment variables
    /// 2. `./config.yaml`, unless it belongs to another program
    /// 3. `$XDG_CONFIG_HOME/bssh/config.yaml`, or `~/.config/bssh/config.yaml` if
    ///    the variable is not set
    ///
    /// Without any of them the configuration is empty. A file that cannot be read
    /// or parsed is an error, and no later one is used instead.
    pub async fn load_with_priority(explicit: Option<&Path>) -> Result<Self> {
        Self::load_first(explicit)
            .await
            .map_err(|error| match error {
                LoadError::InCurrentDirectory(error) => error.context(format!(
                    "Cannot use {CURRENT_DIRECTORY_FILE}, which was found in the current \
                     directory. Use --config to select another file."
                )),
                LoadError::Other(error) => error,
            })
    }

    /// Like [`Self::load_with_priority`], for a run that names its hosts and takes
    /// only general settings from the configuration.
    ///
    /// `./config.yaml` may belong to another program, so it does not stop such a
    /// run. If it cannot be read or parsed, a warning says so, and the
    /// configuration is empty.
    pub async fn load_for_named_hosts(explicit: Option<&Path>) -> Result<Self> {
        match Self::load_first(explicit).await {
            Ok(config) => Ok(config),
            Err(LoadError::InCurrentDirectory(error)) => {
                let reason = format!("{error:#}").replace('\n', " ");
                crate::warningln!(
                    "Ignoring {CURRENT_DIRECTORY_FILE} in the current directory: {reason}. This \
                     run uses no configuration file, so {SETTINGS_WITHOUT_CLUSTER} are not used. \
                     Use --config to select a file."
                );
                Ok(Self::default())
            }
            Err(LoadError::Other(error)) => Err(error),
        }
    }

    async fn load_first(explicit: Option<&Path>) -> Result<Self, LoadError> {
        if let Some(path) = explicit {
            tracing::debug!("Using the configuration file of --config: {path:?}");
            return Self::load(path).await.map_err(LoadError::Other);
        }

        if let Some(cluster) = Self::from_backendai_env() {
            tracing::debug!("Using Backend.AI cluster configuration from environment");
            let mut config = Self::default();
            config.clusters.insert("bai_auto".to_string(), cluster);
            return Ok(config);
        }

        if let Some(config) = Self::load_from_current_directory()
            .await
            .map_err(LoadError::InCurrentDirectory)?
        {
            return Ok(config);
        }

        if let Some(path) = user_config_path()
            && let Some(text) = read(&path).await.map_err(LoadError::Other)?
        {
            tracing::debug!("Using configuration file {path:?}");
            return Self::parse(&path, &text, Structure::parse(&text).ok())
                .map_err(LoadError::Other);
        }

        tracing::debug!("No config file found, using default empty configuration");
        Ok(Self::default())
    }

    /// Load `./config.yaml` if it exists and is one of bssh.
    async fn load_from_current_directory() -> Result<Option<Self>> {
        let path = Path::new(CURRENT_DIRECTORY_FILE);
        // Without access to the directory, as after `sudo -u somebody` in a home,
        // nobody knows whether there is such a file.
        if let Err(error) = fs::symlink_metadata(path).await
            && error.kind() == ErrorKind::PermissionDenied
        {
            tracing::info!("Skipping {CURRENT_DIRECTORY_FILE}: no access to the current directory");
            return Ok(None);
        }
        let Some(text) = read(path).await? else {
            return Ok(None);
        };
        let structure = Structure::parse(&text).ok();
        if let Some(reason) = structure.as_ref().and_then(Structure::why_foreign) {
            tracing::info!("Skipping {CURRENT_DIRECTORY_FILE}, which is no file of bssh: {reason}");
            return Ok(None);
        }
        tracing::debug!("Using configuration file {CURRENT_DIRECTORY_FILE}");
        Self::parse(path, &text, structure).map(Some)
    }
}

/// `$XDG_CONFIG_HOME/bssh/config.yaml` or `~/.config/bssh/config.yaml`.
///
/// The XDG specification says to ignore a relative path, and that an empty one
/// means the default.
fn user_config_path() -> Option<PathBuf> {
    let absolute = |name| {
        env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let directory =
        absolute("XDG_CONFIG_HOME").or_else(|| Some(absolute("HOME")?.join(".config")))?;
    Some(directory.join("bssh").join("config.yaml"))
}

/// Read a file, or return `None` if it does not exist.
async fn read(path: &Path) -> Result<Option<String>> {
    let error = match fs::read_to_string(path).await {
        Ok(text) => return Ok(Some(text)),
        Err(error) => error,
    };
    let failed = || format!("Failed to read configuration file {}", escape_path(path));
    if error.kind() == ErrorKind::NotFound {
        // A link to a missing file gives the same error, but somebody made it.
        return match fs::symlink_metadata(path).await {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(failed),
            Ok(_) => Err(anyhow!("it is a symbolic link to a missing file")).with_context(failed),
        };
    }
    // Service accounts can have `/dev/null` as their home, which has no files.
    #[cfg(unix)]
    if error.kind() == ErrorKind::NotADirectory
        && path
            .ancestors()
            .any(|parent| parent == Path::new("/dev/null"))
    {
        return Ok(None);
    }
    Err(error).with_context(failed)
}
