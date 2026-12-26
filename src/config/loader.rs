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

use anyhow::{Result, anyhow};
use std::env;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use tokio::fs;

use super::file::ConfigFile;
use super::keys::Structure;
use super::types::{Cluster, ClusterDefaults, Config, NodeConfig, SkippedFile};
use super::utils::{expand_tilde, get_current_username};
use crate::ssh::ssh_config::diagnostic::{escape_error, escape_field, escape_path};

/// The file that is searched first. Other programs use this name, too.
pub(super) const CURRENT_DIRECTORY_FILE: &str = "./config.yaml";

/// The cluster that the environment variables of Backend.AI describe.
pub const BACKENDAI_CLUSTER: &str = "bai_auto";

/// The port of the SSH servers in a session of Backend.AI.
pub const BACKENDAI_PORT: u16 = 2200;

/// The key that the containers of a session of Backend.AI share.
pub const BACKENDAI_KEY: &str = "/home/config/ssh/id_cluster";

/// What a run takes from the configuration. This decides whether
/// `./config.yaml` counts, a file that nobody has asked for: it came with the
/// directory, which can be the copy of a foreign repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigUse<'a> {
    /// A cluster that the user asks for by its name.
    Cluster(&'a str),
    /// The clusters that the user can ask for.
    AllClusters,
    /// General settings, for hosts that the user names.
    GeneralSettings,
}

/// What the current directory has for bssh.
enum InCurrentDirectory {
    Config(Box<Config>),
    /// A file that others may have made or changed.
    Skipped(SkippedFile),
    /// Clusters that nobody has asked for.
    Unused(Vec<String>),
    Nothing,
}

impl Config {
    /// Load configuration from a file, which has to exist.
    pub async fn load(path: &Path) -> Result<Self> {
        let path = expand_tilde(path);
        let text = ConfigFile::read(&path, true)
            .await
            .ok_or_else(|| anyhow!("Configuration file not found: {}", escape_path(&path)))?
            .text?;
        Self::parse(&path, &text)
    }

    /// Parse the `text` of the file `path`, and warn about its keys that do nothing.
    fn parse(path: &Path, text: &str) -> Result<Self> {
        let config = Self::parse_silently(path, text)?;
        if let Ok(structure) = Structure::parse(text) {
            Self::warn_about_unused_keys(path, &structure);
        }
        Ok(config)
    }

    fn warn_about_unused_keys(path: &Path, structure: &Structure) {
        let unused = structure.unused_keys();
        for (what, keys) in [
            ("Unknown keys", unused.unknown),
            ("Keys without effect", unused.without_effect),
        ] {
            if let Some(keys) = keys {
                crate::warningln!("{what} in {}: {keys}", escape_path(path));
            }
        }
    }

    fn parse_silently(path: &Path, text: &str) -> Result<Self> {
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
        Ok(config)
    }

    /// Create a cluster configuration from Backend.AI environment variables. It has
    /// all nodes of the session, whatever the role of this one is.
    pub fn from_backendai_env() -> Option<Cluster> {
        let default_user = get_current_username();
        let nodes: Vec<_> = Self::backendai_hosts()?
            .iter()
            .map(|host| NodeConfig::Simple(format!("{default_user}@{host}:{BACKENDAI_PORT}")))
            .collect();

        Some(Cluster {
            nodes,
            defaults: ClusterDefaults {
                ssh_key: Some(BACKENDAI_KEY.to_string()),
                ..ClusterDefaults::default()
            },
            interactive: None,
        })
    }

    /// The names of the nodes of the session of Backend.AI that bssh runs in.
    fn backendai_hosts() -> Option<Vec<String>> {
        let cluster_hosts = env::var("BACKENDAI_CLUSTER_HOSTS").ok()?;
        let _current_host = env::var("BACKENDAI_CLUSTER_HOST").ok()?;
        let hosts: Vec<_> = cluster_hosts
            .split(',')
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .map(str::to_string)
            .collect();
        (!hosts.is_empty()).then_some(hosts)
    }

    /// Whether `host` is exactly the name of a node of this session of Backend.AI.
    pub fn is_backendai_node(host: &str) -> bool {
        Self::backendai_hosts().is_some_and(|hosts| hosts.iter().any(|name| name == host))
    }

    /// Load the configuration for `purpose`.
    ///
    /// With `explicit`, the path of `--config`, only this file is used.
    /// Otherwise the first of these that exists and has what the run needs:
    /// 1. Backend.AI environment variables, unless another cluster is asked for
    /// 2. `./config.yaml`, only if it has the cluster that is asked for, and
    ///    nobody other than the user and root may have made or changed it
    /// 3. `$XDG_CONFIG_HOME/bssh/config.yaml`, or `~/.config/bssh/config.yaml` if
    ///    the variable is not set
    ///
    /// Without any of them the configuration is empty. A file that cannot be read
    /// or parsed is an error, and no later one is used instead. For
    /// [`ConfigUse::AllClusters`], the result has the clusters of all three.
    pub async fn load_with_priority(
        explicit: Option<&Path>,
        purpose: ConfigUse<'_>,
    ) -> Result<Self> {
        if let Some(path) = explicit {
            tracing::debug!("Using the configuration file of --config: {path:?}");
            return Self::load(path).await;
        }

        let mut of_backendai = Self::default();
        if let Some(cluster) = Self::from_backendai_env() {
            let clusters = &mut of_backendai.clusters;
            clusters.insert(BACKENDAI_CLUSTER.to_string(), cluster);
        }
        let is_backendai_enough = match purpose {
            ConfigUse::Cluster(name) => name == BACKENDAI_CLUSTER,
            ConfigUse::AllClusters => false,
            ConfigUse::GeneralSettings => true,
        };
        if is_backendai_enough && !of_backendai.clusters.is_empty() {
            tracing::debug!("Using Backend.AI cluster configuration from environment");
            return Ok(of_backendai);
        }

        let in_current_directory =
            Self::load_from_current_directory(purpose)
                .await
                .map_err(|error| {
                    error.context(format!(
                        "Cannot use {CURRENT_DIRECTORY_FILE}, which was found in the current \
                         directory. Use --config to select another file."
                    ))
                })?;
        let mut preferred = of_backendai.clusters;
        let mut skipped = None;
        let mut unused = Vec::new();
        match in_current_directory {
            InCurrentDirectory::Config(config) if let ConfigUse::Cluster(name) = purpose => {
                Self::warn_about_two_clusters(name).await;
                return Ok(*config);
            }
            InCurrentDirectory::Config(config) => {
                for (name, cluster) in config.clusters {
                    preferred.entry(name).or_insert(cluster);
                }
            }
            InCurrentDirectory::Skipped(file) => skipped = Some(file),
            InCurrentDirectory::Unused(clusters) => unused = clusters,
            InCurrentDirectory::Nothing => {}
        }
        let mut config = Self::load_from_user_directory().await?;
        config.clusters.extend(preferred);
        Ok(Self {
            skipped,
            unused,
            ..config
        })
    }

    /// Say that `./config.yaml` hides the cluster of the same name in the
    /// directory of the user, which could be the one that is meant.
    async fn warn_about_two_clusters(name: &str) {
        let Some(path) = user_config_path() else {
            return;
        };
        let here = fs::canonicalize(CURRENT_DIRECTORY_FILE).await.ok();
        if here.is_some() && here == fs::canonicalize(&path).await.ok() {
            return;
        }
        let file = ConfigFile::read(&path, false).await;
        let config = file.and_then(|file| Self::parse_silently(&path, &file.text.ok()?).ok());
        if config.is_some_and(|config| config.clusters.contains_key(name)) {
            crate::warningln!(
                "Using the cluster '{}' of {CURRENT_DIRECTORY_FILE} in the current directory, and \
                 not the one of {}. Use --config to select a file.",
                escape_field(name),
                escape_path(&path)
            );
        }
    }

    /// Load the file in the directory of the user, or return an empty
    /// configuration if there is none.
    async fn load_from_user_directory() -> Result<Self> {
        let Some(path) = user_config_path() else {
            return Ok(Self::default());
        };
        let Some(file) = ConfigFile::read(&path, true).await else {
            tracing::debug!("No config file found, using default empty configuration");
            return Ok(Self::default());
        };
        let text = file.text?;
        tracing::debug!("Using configuration file {path:?}");
        if let Some(reason) = file.doubt {
            crate::warningln!(
                "Other users may be able to change {}: {reason}. bssh uses it anyway.",
                escape_path(&path)
            );
        }
        Self::parse(&path, &text)
    }

    /// Load `./config.yaml` if it exists, has something for `purpose`, and
    /// belongs to the user or root. Nobody named this file, so it has no say in
    /// a run that does not ask for one of its clusters.
    async fn load_from_current_directory(purpose: ConfigUse<'_>) -> Result<InCurrentDirectory> {
        let path = Path::new(CURRENT_DIRECTORY_FILE);
        if purpose == ConfigUse::GeneralSettings {
            if tracing::enabled!(tracing::Level::INFO) && fs::symlink_metadata(path).await.is_ok() {
                tracing::info!(
                    "Not using {CURRENT_DIRECTORY_FILE}, because this run asks for no cluster"
                );
            }
            return Ok(InCurrentDirectory::Nothing);
        }
        // Without access to the directory, as after `sudo -u somebody` in a home,
        // nobody knows whether there is such a file.
        if let Err(error) = fs::symlink_metadata(path).await
            && error.kind() == ErrorKind::PermissionDenied
        {
            tracing::info!("Skipping {CURRENT_DIRECTORY_FILE}: no access to the current directory");
            return Ok(InCurrentDirectory::Nothing);
        }
        let Some(file) = ConfigFile::read(path, false).await else {
            return Ok(InCurrentDirectory::Nothing);
        };
        let structure = file
            .text
            .as_ref()
            .ok()
            .and_then(|text| Structure::parse(text).ok());
        if let Some(reason) = structure.as_ref().and_then(Structure::why_foreign) {
            tracing::info!("Skipping {CURRENT_DIRECTORY_FILE}, which is no file of bssh: {reason}");
            return Ok(InCurrentDirectory::Nothing);
        }
        let config = file.text.and_then(|text| Self::parse_silently(path, &text));
        // The names of a file that has mistakes elsewhere are known, too.
        let clusters = match &config {
            Ok(config) => Some(config.clusters.keys().cloned().collect()),
            Err(_) => structure.as_ref().map(Structure::cluster_names),
        };
        if let ConfigUse::Cluster(wanted) = purpose
            && let Some(clusters) = &clusters
            && !clusters.iter().any(|name| name == wanted)
        {
            tracing::info!("Skipping {CURRENT_DIRECTORY_FILE}, which does not have this cluster");
            return Ok(InCurrentDirectory::Unused(clusters.clone()));
        }
        if let Some(reason) = file.doubt {
            crate::warningln!(
                "Skipping {CURRENT_DIRECTORY_FILE} in the current directory: {reason}. Use \
                 --config {CURRENT_DIRECTORY_FILE} to use it anyway."
            );
            return Ok(InCurrentDirectory::Skipped(SkippedFile {
                reason,
                clusters,
            }));
        }
        let config = config?;
        tracing::debug!("Using configuration file {CURRENT_DIRECTORY_FILE}");
        if let Some(structure) = &structure {
            Self::warn_about_unused_keys(path, structure);
        }
        Ok(InCurrentDirectory::Config(Box::new(config)))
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
