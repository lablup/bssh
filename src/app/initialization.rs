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

//! Application initialization and configuration loading

use super::background::BackgroundWorker;
use anyhow::{Context, Result};
use bssh::{
    cli::{Cli, Commands, PdshCli},
    config::{BACKENDAI_CLUSTER, BACKENDAI_KEY, Config, ConfigUse},
    jump::parse_jump_hosts,
    node::Node,
    ssh::{
        SshConfig,
        auth::is_accessible_identity,
        ssh_config::{HostToEvaluate, SessionContext},
    },
    utils::{env_vars::warn_about_wrong_values, init_logging},
};
use std::path::PathBuf;

/// Application context after initialization
pub struct AppContext {
    pub config: Config,
    pub ssh_config: SshConfig,
    pub nodes: Vec<Node>,
    pub cluster_name: Option<String>,
    #[allow(dead_code)] // Will be used when jump hosts are fully integrated
    pub jump_hosts: Option<Vec<bssh::jump::JumpHost>>,
    pub max_parallel: usize,
}

/// Check if a string is a valid IPv4 address.
///
/// Validates that the string has exactly 4 octets separated by dots,
/// and each octet is a valid u8 (0-255).
///
/// # Examples
/// ```
/// use bssh::app::initialization::is_ipv4_address;
///
/// assert!(is_ipv4_address("127.0.0.1"));
/// assert!(is_ipv4_address("192.168.1.1"));
/// assert!(is_ipv4_address("0.0.0.0"));
/// assert!(is_ipv4_address("255.255.255.255"));
/// assert!(!is_ipv4_address("999.999.999.999"));
/// assert!(!is_ipv4_address("1.2.3"));
/// assert!(!is_ipv4_address("1.2.3.4.5"));
/// ```
pub fn is_ipv4_address(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();

    // Must have exactly 4 octets
    if parts.len() != 4 {
        return false;
    }

    // Each octet must be a valid u8 (0-255)
    parts.iter().all(|part| part.parse::<u8>().is_ok())
}

/// Check if a string looks like a host specification rather than a command.
///
/// This heuristic detects explicit host patterns to avoid misinterpreting them as commands
/// in Backend.AI auto-detection scenarios.
///
/// Detected patterns:
/// - Special hostnames (`localhost`, `localhost.localdomain`)
/// - IPv4 addresses (e.g., `127.0.0.1`, `192.168.1.1`)
/// - `user@host` format (contains `@`)
/// - `host:port` format (contains `:`)
/// - SSH URI format (starts with `ssh://`)
/// - FQDN format (at least one `.`)
/// - IPv6 format (starts with `[`)
///
/// A text with a space or a path is a command.
///
/// # Examples
/// ```
/// use bssh::app::initialization::looks_like_host_specification;
///
/// assert!(looks_like_host_specification("localhost"));
/// assert!(looks_like_host_specification("localhost.localdomain"));
/// assert!(looks_like_host_specification("127.0.0.1"));
/// assert!(looks_like_host_specification("192.168.1.1"));
/// assert!(looks_like_host_specification("user@localhost"));
/// assert!(looks_like_host_specification("localhost:22"));
/// assert!(looks_like_host_specification("server.example.com"));
/// assert!(looks_like_host_specification("ssh://host"));
/// assert!(looks_like_host_specification("[::1]:22"));
/// assert!(!looks_like_host_specification("whoami"));
/// assert!(!looks_like_host_specification("echo hello"));
/// assert!(!looks_like_host_specification("echo user@host"));
/// assert!(!looks_like_host_specification("/opt/run.sh"));
/// ```
pub fn looks_like_host_specification(s: &str) -> bool {
    // Special hostnames (checked early for performance)
    if s == "localhost" || s == "localhost.localdomain" {
        return true;
    }

    // IPv4 address detection
    if is_ipv4_address(s) {
        return true;
    }

    if s.contains(char::is_whitespace) {
        return false; // a command line
    }
    if s.starts_with("ssh://") {
        return true; // SSH URI format
    }
    if s.contains('/') {
        return false; // the path of a program
    }
    if let Some((user, host)) = s.rsplit_once('@') {
        return !user.is_empty() && !host.is_empty(); // user@host format
    }
    if s.starts_with('[') {
        // IPv6 format like [::1]:22, and not the command `[`
        return s.contains(']');
    }
    if s.contains(':') {
        return true; // host:port format
    }

    // FQDN format (e.g., server.example.com)
    s.contains('.') && !s.starts_with('.') && !s.ends_with('.')
}

/// Whether the first word of the command line is the only destination, and not the
/// command for all nodes of the detected cluster.
fn names_one_destination(cli: &Cli) -> bool {
    let Some(word) = cli.destination.as_deref() else {
        return false;
    };
    // Options that bssh only has for one destination, as the ones of scp, sftp and
    // tools that forward ports. After `-s`, ssh wants the destination and a name.
    let has_option_for_one = cli.stdio_forward.is_some()
        || cli.no_remote_command
        || (cli.subsystem && !cli.command_args.is_empty())
        || cli.control_command.is_some()
        || cli.control_master > 0
        || cli
            .control_path
            .as_ref()
            .is_some_and(|path| !path.as_os_str().eq_ignore_ascii_case("none"));
    has_option_for_one || Config::is_backendai_node(word) || looks_like_host_specification(word)
}

/// Initialize the application, load configs, and resolve nodes
pub async fn initialize_app(cli: &mut Cli, args: &[String]) -> Result<AppContext> {
    // Initialize logging
    init_logging(cli.verbose, cli.quiet);
    warn_about_wrong_values();
    cli.record_forwarding_order(args);
    cli.record_identity_order(args);
    if let Some(path) = &cli.log_file {
        tracing::debug!(path = %path.display(), "Appending bssh diagnostics to log file");
    }

    // Early Backend.AI environment detection
    // Auto-set cluster if Backend.AI environment is detected and no explicit cluster/hosts specified
    if Config::from_backendai_env().is_some()
        && cli.cluster.is_none()
        && cli.hosts.is_none()
        && !names_one_destination(cli)
    {
        cli.cluster = Some(BACKENDAI_CLUSTER.to_string());
        tracing::debug!(
            "Auto-detected Backend.AI environment, setting cluster to '{BACKENDAI_CLUSTER}'"
        );
    }

    // A wrong list ends the run before any `Match exec` command
    let given_hosts = super::nodes::GivenHosts::new(cli)?;

    // Check if user explicitly specified --parallel, or -f in pdsh mode
    let has_explicit_parallel = if cli.pdsh_compat {
        PdshCli::has_fanout(args)
    } else {
        args.iter()
            .any(|arg| arg == "--parallel" || arg.starts_with("--parallel="))
    };

    let purpose = match cli.cluster.as_deref() {
        Some(name) => ConfigUse::Cluster(name),
        None => ConfigUse::GeneralSettings,
    };
    let config = Config::load_with_priority(cli.config.as_deref(), purpose).await?;

    let ssh_destination = if cli.is_ssh_mode() {
        cli.parse_destination_result()?
            .map(|destination| destination.host.to_string())
    } else {
        None
    };
    let ssh_config_overrides = cli.ssh_config_overrides()?;

    let ssh_config_disabled = cli
        .ssh_config
        .as_deref()
        .is_some_and(|path| path.as_os_str() == "none");
    let mut session = session_context(cli);
    if let Some(worker) = BackgroundWorker::from_environment()? {
        session.exec_results = worker.exec_results()?;
    }
    let ssh_config = if let Some(hostname) = ssh_destination.as_deref() {
        SshConfig::load_for_destination(
            cli.ssh_config.as_deref(),
            hostname,
            &ssh_config_overrides,
            &cli.ssh_options,
            session,
        )
        .await?
    } else {
        let mut config = if ssh_config_disabled {
            SshConfig::new()
        } else if let Some(ref ssh_config_path) = cli.ssh_config {
            SshConfig::load_from_file_cached(ssh_config_path)
                .await
                .with_context(|| format!("Failed to load SSH config from {ssh_config_path:?}"))?
        } else {
            SshConfig::load_default_cached().await?
        };
        config
            .apply_cli_options_with_sources(&ssh_config_overrides, &cli.ssh_options)
            .context("Failed to apply command-line SSH options")?;
        config.set_session(session);
        config
    };

    // Determine nodes to execute on
    let (nodes, actual_cluster_name) =
        super::nodes::resolve_nodes(cli, &config, &ssh_config, &given_hosts).await?;

    if nodes.is_empty() {
        anyhow::bail!(
            "No hosts specified. Please use one of the following options:\n  \
             -H <hosts>           Specify comma-separated hosts (e.g., -H user@host1,user@host2)\n  \
             --cluster <cluster>  Use a cluster from your configuration file"
        );
    }

    // Parse jump hosts if specified
    let jump_hosts = if let Some(ref jump_spec) = cli.jump_hosts {
        Some(
            parse_jump_hosts(jump_spec)
                .with_context(|| format!("Invalid jump host specification: '{jump_spec}'"))?,
        )
    } else {
        None
    };

    // Display jump host information if present
    if let Some(ref jumps) = jump_hosts {
        if jumps.len() == 1 {
            tracing::info!("Using jump host: {}", jumps[0]);
        } else {
            tracing::info!(
                "Using jump host chain: {}",
                jumps
                    .iter()
                    .map(|j| j.to_string())
                    .collect::<Vec<_>>()
                    .join(" -> ")
            );
        }
    }

    // Determine max_parallel: CLI argument takes precedence over config
    // For SSH mode (single host), parallel is always 1
    let max_parallel = if cli.is_ssh_mode() {
        1
    } else if has_explicit_parallel {
        cli.parallel
    } else {
        config
            .checked_parallel(actual_cluster_name.as_deref().or(cli.cluster.as_deref()))?
            .unwrap_or(cli.parallel) // Fall back to CLI default (10)
    };

    let context = AppContext {
        config,
        ssh_config,
        nodes,
        cluster_name: actual_cluster_name,
        jump_hosts,
        max_parallel,
    };
    if matches!(cli.command, Some(Commands::NetworkPing { .. })) {
        // This one makes no login, so jump hosts do not matter to it.
        let destinations = context.nodes.iter().map(HostToEvaluate::destination);
        let ssh_config = &context.ssh_config;
        ssh_config.evaluate_hosts(destinations.collect()).await?;
    } else {
        super::dispatcher::evaluate_ssh_config(cli, &context).await?;
    }
    Ok(context)
}

/// What this run starts on the destinations, as `Match` lines see it. The
/// options that set `SessionType` are part of the ssh_config.
fn session_context(cli: &Cli) -> SessionContext {
    let (command, fixed_type) = match cli.command {
        _ if cli.stdio_forward.is_some() => (cli.get_command(), Some("none")),
        // As `sftp`, which starts `ssh -s host sftp`.
        Some(Commands::Upload { .. } | Commands::Download { .. }) => {
            ("sftp".to_string(), Some("subsystem"))
        }
        Some(Commands::Ping) => ("true".to_string(), None),
        Some(Commands::NetworkPing { .. }) => (String::new(), Some("none")),
        Some(_) => (String::new(), None),
        None => (cli.get_command(), None),
    };
    SessionContext {
        command,
        fixed_type,
        has_empty_tag: cli.tag.as_deref() == Some(""),
        ..Default::default()
    }
}

/// Determine SSH key path with integration of SSH config
pub fn determine_ssh_key_path(
    cli: &Cli,
    config: &Config,
    _ssh_config: &SshConfig,
    hostname: Option<&str>,
    cluster_name: Option<&str>,
) -> Option<PathBuf> {
    // CLI identity files take highest precedence. The remaining CLI keys and
    // all ssh_config IdentityFile entries stay in the ordered runtime policy.
    let mut identities = cli.identity.iter();
    if let Some(identity) = identities.find(|path| is_accessible_identity(path)) {
        return Some(identity.clone());
    }

    // Cluster configuration SSH key
    let is_backendai_node = || hostname.is_some_and(Config::is_backendai_node);
    let cluster_name = cluster_name.or_else(|| is_backendai_node().then_some(BACKENDAI_CLUSTER));
    config
        .get_ssh_key(cluster_name)
        // The user has not named this one, so it need not exist.
        .filter(|ssh_key| {
            cluster_name != Some(BACKENDAI_CLUSTER)
                || ssh_key != BACKENDAI_KEY
                || std::path::Path::new(BACKENDAI_KEY).exists()
        })
        .map(|ssh_key| bssh::config::expand_tilde(std::path::Path::new(&ssh_key)))
}

/// Determine whether to use macOS Keychain for SSH key passphrases
///
/// This checks the SSH config for the UseKeychain option for a specific hostname.
/// The option is only available on macOS.
///
/// # Arguments
/// * `ssh_config` - The loaded SSH configuration
/// * `hostname` - The target hostname to check (optional)
///
/// # Returns
/// `true` if UseKeychain is enabled in SSH config, `false` otherwise
#[cfg(target_os = "macos")]
pub fn determine_use_keychain(ssh_config: &SshConfig, hostname: Option<&str>) -> bool {
    if let Some(host) = hostname {
        let host_config = ssh_config.find_host_config(host);
        host_config.use_keychain.unwrap_or(false)
    } else {
        false
    }
}

/// Non-macOS version of determine_use_keychain (always returns false)
#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
pub fn determine_use_keychain(_ssh_config: &SshConfig, _hostname: Option<&str>) -> bool {
    false
}

/// Determine the effective jump hosts for a connection.
///
/// Priority order:
/// 1. CLI `-J` option (highest priority)
/// 2. SSH config `ProxyJump` directive for the hostname
/// 3. None (direct connection)
///
/// # Arguments
/// * `cli_jump_hosts` - Jump hosts specified via CLI `-J` option
/// * `ssh_config` - The loaded SSH configuration
/// * `hostname` - The target hostname to check for ProxyJump config
///
/// # Returns
/// The effective jump host specification, or None for direct connection
#[allow(dead_code)] // Used for documentation and potential future use
pub fn determine_effective_jump_hosts(
    cli_jump_hosts: Option<&str>,
    ssh_config: &SshConfig,
    hostname: &str,
) -> Option<String> {
    // CLI takes precedence
    if let Some(jump) = cli_jump_hosts {
        return Some(jump.to_string());
    }

    // Fall back to SSH config ProxyJump
    ssh_config.get_proxy_jump(hostname)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;

    #[tokio::test]
    async fn ssh_config_none_skips_loading_and_keeps_cli_overrides() {
        let args = [
            "bssh",
            "-F",
            "none",
            "-o",
            "User=override-user",
            "target.invalid",
        ]
        .map(str::to_string);
        let mut cli = Cli::try_parse_from(&args).unwrap();

        let context = initialize_app(&mut cli, &args).await.unwrap();

        let host_config = context.ssh_config.find_host_config("target.invalid");
        assert_eq!(host_config.user.as_deref(), Some("override-user"));
        assert_eq!(context.nodes.len(), 1);
        assert_eq!(context.nodes[0].username, "override-user");
    }

    /// OpenSSH has no `upload` or `ping`, so these are the closest sessions.
    #[test]
    fn every_mode_has_a_session_for_match_lines() {
        for (args, command, fixed_type) in [
            (&["h"][..], "", None),
            (&["h", "uname", "-a"], "uname -a", None),
            (&["-W", "x:22", "h"], "", Some("none")),
            (&["-H", "h", "ping"], "true", None),
            (&["-H", "h", "interactive"], "", None),
            (&["-H", "h", "network-ping"], "", Some("none")),
            (&["-H", "h", "upload", "a", "b"], "sftp", Some("subsystem")),
            (
                &["-H", "h", "download", "a", "b"],
                "sftp",
                Some("subsystem"),
            ),
        ] {
            let cli = Cli::parse_from(["bssh"].iter().chain(args));
            let session = session_context(&cli);
            assert_eq!(session.command, command, "{args:?}");
            assert_eq!(session.fixed_type, fixed_type, "{args:?}");
            assert!(!session.has_empty_tag);
        }
        let cli = Cli::parse_from(["bssh", "-P", "", "h"]);
        assert!(session_context(&cli).has_empty_tag);
    }

    #[test]
    fn test_determine_effective_jump_hosts_cli_takes_precedence() {
        let ssh_config_content = r#"
Host example.com
    ProxyJump bastion.example.com
"#;
        let ssh_config = SshConfig::parse(ssh_config_content).unwrap();

        // CLI jump host should take precedence over SSH config
        let result = determine_effective_jump_hosts(
            Some("cli-jump.example.com"),
            &ssh_config,
            "example.com",
        );
        assert_eq!(result, Some("cli-jump.example.com".to_string()));
    }

    #[test]
    fn test_determine_effective_jump_hosts_falls_back_to_ssh_config() {
        let ssh_config_content = r#"
Host example.com
    ProxyJump bastion.example.com
"#;
        let ssh_config = SshConfig::parse(ssh_config_content).unwrap();

        // Should use SSH config when CLI jump host is not specified
        let result = determine_effective_jump_hosts(None, &ssh_config, "example.com");
        assert_eq!(result, Some("bastion.example.com".to_string()));
    }

    #[test]
    fn test_determine_effective_jump_hosts_no_jump_host() {
        let ssh_config = SshConfig::new();

        // Should return None when no jump host is configured
        let result = determine_effective_jump_hosts(None, &ssh_config, "example.com");
        assert_eq!(result, None);
    }

    #[test]
    fn test_determine_effective_jump_hosts_wildcard_pattern() {
        let ssh_config_content = r#"
Host db.internal
    ProxyJump db-gateway.company.com

Host *.internal
    ProxyJump gateway.company.com
"#;
        let ssh_config = SshConfig::parse(ssh_config_content).unwrap();

        // OpenSSH uses the first value obtained, so put the exact host first.
        let result = determine_effective_jump_hosts(None, &ssh_config, "db.internal");
        assert_eq!(result, Some("db-gateway.company.com".to_string()));

        // Should match wildcard pattern
        let result = determine_effective_jump_hosts(None, &ssh_config, "web.internal");
        assert_eq!(result, Some("gateway.company.com".to_string()));
    }
}
