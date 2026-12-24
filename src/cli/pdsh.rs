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

//! pdsh compatibility layer for bssh
//!
//! This module provides pdsh-compatible CLI parsing and option mapping,
//! enabling bssh to act as a drop-in replacement for pdsh.
//!
//! # Usage
//!
//! pdsh compatibility mode is activated in three ways:
//! 1. Binary name detection: When bssh is invoked as "pdsh" (via symlink)
//! 2. Environment variable: `BSSH_PDSH_COMPAT=1`, or `true`, `yes` or `on`
//! 3. CLI flag: `bssh --pdsh-compat ...`
//!
//! # Option Mapping
//!
//! | pdsh option | bssh option | Notes |
//! |-------------|-------------|-------|
//! | `-w hosts` | `-H hosts` | Direct mapping |
//! | `-x hosts` | `--exclude hosts` | Direct mapping |
//! | `-f N` | `--parallel N` | Fanout to parallel |
//! | `-l user` | `-l user` | Same option |
//! | `-t N` | `--connect-timeout N` | Connection timeout |
//! | `-u N` | `--timeout N` | Command timeout |
//! | `-N` | `--no-prefix` | Direct mapping |
//! | `-b` | `--batch` | Direct mapping |
//! | `-k` | `--fail-fast` | Direct mapping |
//! | `-q` | (query mode) | Show hosts and exit |
//! | `-S` | `--any-failure` | Return largest exit code |

use clap::parser::ValueSource;
use clap::{ArgAction, CommandFactory, FromArgMatches as _, Parser};
use std::path::Path;

use crate::ssh::ssh_config::diagnostic::escape_field;
use crate::utils::env_vars;

/// pdsh-compatible CLI parser
///
/// This struct captures pdsh command-line arguments and can be converted
/// to the standard bssh `Cli` structure.
#[derive(Parser, Debug, Clone)]
#[command(
    name = "pdsh",
    bin_name = "pdsh",
    args_override_self = true,
    version,
    about = "Parallel distributed shell (bssh compatibility mode)",
    long_about = "bssh running in pdsh compatibility mode.\n\n\
        This allows bssh to accept pdsh-style command line arguments.\n\
        All pdsh options are mapped to their bssh equivalents.",
    after_help = "EXAMPLES:\n  \
        pdsh -w host1,host2 \"uptime\"        # Execute on hosts\n  \
        pdsh -w host[1-3] -f 10 \"df -h\"     # Fanout of 10\n  \
        pdsh -w nodes -x badnode \"cmd\"      # Exclude host\n  \
        pdsh -w hosts -N \"hostname\"         # No hostname prefix\n  \
        pdsh -w hosts -q                     # Query mode (show hosts)\n  \
        pdsh -w hosts -l admin \"cmd\"        # Specify user\n\n\
    Note: This is bssh running in pdsh compatibility mode.\n\
    For full bssh features, run 'bssh --help'."
)]
pub struct PdshCli {
    /// Target hosts (comma-separated or host[range] notation)
    ///
    /// Accepts comma-separated hostnames or pdsh-style ranges like host[1-5].
    #[arg(short = 'w', help = "Target hosts (comma-separated or range notation)")]
    pub hosts: Option<String>,

    /// Exclude hosts from target list (comma-separated)
    #[arg(short = 'x', help = "Exclude hosts from target list")]
    pub exclude: Option<String>,

    /// Fanout (number of parallel connections)
    ///
    /// Sets the maximum number of concurrent SSH connections.
    /// Default is 32 to match pdsh default.
    #[arg(
        short = 'f',
        default_value = "32",
        value_parser = parse_fanout,
        help = "Fanout (parallel connections)"
    )]
    pub fanout: usize,

    /// Remote username
    #[arg(short = 'l', help = "Remote username")]
    pub user: Option<String>,

    /// Connect timeout in seconds
    #[arg(short = 't', help = "Connect timeout (seconds)")]
    pub connect_timeout: Option<u64>,

    /// Command timeout in seconds
    #[arg(short = 'u', help = "Command timeout (seconds)")]
    pub command_timeout: Option<u64>,

    /// Disable hostname prefix in output
    #[arg(short = 'N', help = "Disable hostname prefix")]
    pub no_prefix: bool,

    /// Batch mode (single Ctrl+C terminates)
    #[arg(short = 'b', help = "Batch mode")]
    pub batch: bool,

    /// Fail fast (stop on first failure)
    ///
    /// When enabled, cancels remaining commands if any host fails.
    #[arg(short = 'k', help = "Fail fast (stop on first failure)")]
    pub fail_fast: bool,

    /// Query mode - show target hosts and exit
    ///
    /// Lists all hosts that would be targeted without executing any command.
    #[arg(short = 'q', help = "Query mode (show hosts and exit)")]
    pub query: bool,

    /// Return exit status of any failing node
    ///
    /// When enabled, returns the largest exit code from any node.
    #[arg(short = 'S', help = "Return largest exit code from any node")]
    pub any_failure: bool,

    /// Command to execute (trailing arguments)
    #[arg(trailing_var_arg = true)]
    pub command: Vec<String>,
}

/// Options of pdsh that bssh does not support, and what to do instead.
const UNSUPPORTED_OPTIONS: &[(&str, &str)] = &[
    ("-R", "bssh connects with SSH only."),
    ("-M", "bssh has no modules."),
    ("-L", "bssh has no modules."),
    (
        "-g",
        "Define a cluster in config.yaml, and run 'bssh --cluster CLUSTER COMMAND'.",
    ),
    (
        "-a",
        "Define a cluster with all hosts in config.yaml, and run 'bssh --cluster CLUSTER COMMAND'.",
    ),
    (
        "-A",
        "Define a cluster with all hosts in config.yaml, and run 'bssh --cluster CLUSTER COMMAND'.",
    ),
    ("-X", "Use -x with the hosts of the group."),
    ("-i", "Use the host names that you want to connect to."),
    ("-j", "Use -w with the hosts of the job."),
    ("-P", "Use -w with the hosts of the partition."),
    ("-v", "Use -x with the hosts that are down."),
    ("-d", "Run 'bssh -v -H HOSTS COMMAND' for more messages."),
    ("-F", "Define the clusters in config.yaml."),
    ("-C", "Use -w with the hosts that have the feature."),
    ("-K", "bssh shows the host names as they were given."),
    ("-Q", "Use -q to list the hosts."),
];

/// Without a connection at a time, nothing would ever run.
fn parse_fanout(value: &str) -> Result<usize, String> {
    match value.parse() {
        Ok(0) => Err("the fanout must be at least 1".to_string()),
        Ok(fanout) => Ok(fanout),
        Err(error) => Err(error.to_string()),
    }
}

/// The message for an option that pdsh mode does not know, or `None` if `error`
/// has another reason.
pub fn unknown_option_message(error: &clap::Error) -> Option<String> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};

    if error.kind() != ErrorKind::UnknownArgument {
        return None;
    }
    let Some(ContextValue::String(option)) = error.get(ContextKind::InvalidArg) else {
        return None;
    };
    if option == "-o" {
        return Some(
            "pdsh has no option -o. Set SSH options in ~/.ssh/config, or run \
             'bssh -H HOSTS -o OPTION COMMAND'."
                .to_string(),
        );
    }
    let unsupported = UNSUPPORTED_OPTIONS.iter().find(|(name, _)| name == option);
    Some(match unsupported {
        Some((_, alternative)) => {
            format!("Option {option} of pdsh is not supported by bssh. {alternative}")
        }
        None => format!(
            "Unknown option {}.\n{}",
            escape_field(option),
            PdshCli::command().render_usage()
        ),
    })
}

/// Environment variable name for pdsh compatibility mode
pub const PDSH_COMPAT_ENV_VAR: &str = "BSSH_PDSH_COMPAT";

/// Checks if pdsh compatibility mode should be enabled.
///
/// Returns `true` if any of the following conditions are met:
/// 1. The `BSSH_PDSH_COMPAT` environment variable is set to `1`, `true`, `yes` or `on`
/// 2. The binary name (argv[0]) is "pdsh" or starts with "pdsh."
///
/// # Examples
///
/// ```ignore
/// // When BSSH_PDSH_COMPAT=1 is set in the environment,
/// // is_pdsh_compat_mode() returns true.
/// // (Example is marked `ignore` because mutating environment variables in
/// // Rust 2024 requires `unsafe`; see `EnvGuard` in `src/test_helpers`.)
/// ```
pub fn is_pdsh_compat_mode() -> bool {
    // Check environment variable first
    if env_vars::switch_without_warning(PDSH_COMPAT_ENV_VAR, false) {
        return true;
    }

    // Check argv[0] for "pdsh" binary name
    if let Some(arg0) = std::env::args().next()
        && is_pdsh_binary_name(&arg0)
    {
        return true;
    }

    false
}

/// Warn if `BSSH_PDSH_COMPAT` has a value that [`is_pdsh_compat_mode`] ignores.
///
/// The mode is needed before the options that say where warnings go.
pub fn warn_about_pdsh_compat_variable() {
    let _ = env_vars::switch(PDSH_COMPAT_ENV_VAR, false);
}

/// Return whether an argv[0] path selects the dedicated pdsh parser.
pub(crate) fn is_pdsh_binary_name(arg0: &str) -> bool {
    let binary_name = Path::new(arg0)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    binary_name == "pdsh" || binary_name.starts_with("pdsh.")
}

/// Checks if pdsh compatibility mode should be enabled based on arguments.
///
/// This function checks for the `--pdsh-compat` flag in the provided arguments.
/// Unlike `is_pdsh_compat_mode()`, this checks explicit CLI flag rather than
/// environment or binary name.
///
/// # Arguments
///
/// * `args` - Command line arguments to check
///
/// # Returns
///
/// `true` if `--pdsh-compat` flag is present in the arguments
pub fn has_pdsh_compat_flag(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "--pdsh-compat")
}

/// Removes the `--pdsh-compat` flag from arguments.
///
/// When bssh is invoked with `--pdsh-compat`, we need to remove this flag
/// before parsing with the pdsh CLI parser (which doesn't know this flag).
///
/// # Arguments
///
/// * `args` - Original command line arguments
///
/// # Returns
///
/// Arguments with `--pdsh-compat` flag removed
pub fn remove_pdsh_compat_flag(args: &[String]) -> Vec<String> {
    args.iter()
        .filter(|arg| *arg != "--pdsh-compat")
        .cloned()
        .collect()
}

impl PdshCli {
    /// Parse pdsh-style arguments from command line.
    ///
    /// # Returns
    ///
    /// Parsed `PdshCli` instance
    pub fn parse_args() -> Self {
        PdshCli::parse()
    }

    /// Parse pdsh-style arguments from a specific argument list.
    ///
    /// # Arguments
    ///
    /// * `args` - Iterator over command-line arguments
    ///
    /// # Returns
    ///
    /// Parsed `PdshCli` instance
    pub fn parse_from_args<I, T>(args: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        PdshCli::parse_from(args)
    }

    /// Parse pdsh-style arguments as pdsh does: the hosts of every `-w` and `-x`
    /// count, and the last of other options.
    pub fn try_parse_args(args: &[String]) -> Result<Self, clap::Error> {
        let all_of = |matches: &clap::ArgMatches, name| {
            let values = matches.get_many::<String>(name)?;
            Some(values.map(String::as_str).collect::<Vec<_>>().join(","))
        };
        let matches = Self::matches(args)?;
        let mut cli = Self::from_arg_matches(&matches)?;
        cli.hosts = all_of(&matches, "hosts");
        cli.exclude = all_of(&matches, "exclude");
        Ok(cli)
    }

    /// Whether `-f` is on the command line.
    pub fn has_fanout(args: &[String]) -> bool {
        Self::matches(&remove_pdsh_compat_flag(args))
            .is_ok_and(|matches| matches.value_source("fanout") == Some(ValueSource::CommandLine))
    }

    fn matches(args: &[String]) -> Result<clap::ArgMatches, clap::Error> {
        Self::command()
            .mut_arg("hosts", |arg| arg.action(ArgAction::Append))
            .mut_arg("exclude", |arg| arg.action(ArgAction::Append))
            .try_get_matches_from(args)
    }

    /// Returns whether this is a query-only request (show hosts and exit).
    pub fn is_query_mode(&self) -> bool {
        self.query
    }

    /// Returns whether a command was specified.
    pub fn has_command(&self) -> bool {
        !self.command.is_empty()
    }

    /// Gets the command as a single string.
    pub fn get_command(&self) -> String {
        self.command.join(" ")
    }

    /// Converts pdsh CLI options to bssh CLI options.
    ///
    /// This method creates a bssh `Cli` instance with all options mapped
    /// from their pdsh equivalents.
    ///
    /// # Returns
    ///
    /// A `Cli` instance with options mapped from pdsh arguments
    pub fn to_bssh_cli(&self) -> super::Cli {
        super::Cli {
            forwarding_order: Vec::new(),
            // Map -w hosts to -H hosts
            hosts: self.hosts.as_ref().map(|h| {
                h.split(',')
                    .map(|s| s.trim().to_string())
                    .collect::<Vec<_>>()
            }),
            // Map -x exclude to --exclude
            exclude: self.exclude.as_ref().map(|x| {
                x.split(',')
                    .map(|s| s.trim().to_string())
                    .collect::<Vec<_>>()
            }),
            // Map -f fanout to --parallel
            parallel: self.fanout,
            // Map -l user to -l/--login
            user: self.user.clone(),
            // Map -t to --connect-timeout
            connect_timeout: self.connect_timeout,
            // Map -u to --timeout
            timeout: self.command_timeout,
            // Map -N to --no-prefix
            no_prefix: self.no_prefix,
            // Map -b to --batch
            batch: self.batch,
            // Map -k to --fail-fast
            fail_fast: self.fail_fast,
            // Map -S to --any-failure
            any_failure: self.any_failure,
            // Map command
            command_args: self.command.clone(),
            // Set pdsh_compat flag
            pdsh_compat: true,
            // Default values for remaining fields
            destination: None,
            command: None,
            filter: None,
            cluster: None,
            config: None,
            identity: Vec::new(),
            use_agent: false,
            password: false,
            sudo_password: false,
            jump_hosts: None,
            port: None,
            protocol_2: false,
            stream: false,
            color: crate::ui::ColorMode::Auto,
            version: false,
            output_dir: None,
            log_file: None,
            verbose: 0,
            strict_host_key_checking: None,
            require_all_success: false,
            check_all_nodes: false,
            ssh_options: Vec::new(),
            no_remote_command: false,
            fork_after_authentication: false,
            compression: false,
            forward_agent: false,
            disable_gssapi_credential_forwarding: false,
            bind_address: None,
            control_master: 0,
            control_command: None,
            control_path: None,
            tag: None,
            escape_char: None,
            cipher: None,
            macs: None,
            subsystem: false,
            stdin_null: false,
            stdio_forward: None,
            ssh_config: None,
            quiet: false,
            force_tty: false,
            no_tty: false,
            no_x11: false,
            ipv4: false,
            ipv6: false,
            query: None,
            local_forwards: Vec::new(),
            remote_forwards: Vec::new(),
            dynamic_forwards: Vec::new(),
            server_alive_interval: None,
            server_alive_count_max: None,
        }
    }
}

/// Result type for pdsh query mode
#[derive(Debug)]
pub struct QueryResult {
    /// List of hosts that would be targeted
    pub hosts: Vec<String>,
}

impl QueryResult {
    /// Display query results to stdout
    pub fn display(&self) {
        for host in &self.hosts {
            println!("{host}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pdsh_cli_basic_parsing() {
        let args = vec!["pdsh", "-w", "host1,host2", "uptime"];
        let cli = PdshCli::parse_from_args(args);

        assert_eq!(cli.hosts, Some("host1,host2".to_string()));
        assert_eq!(cli.command, vec!["uptime"]);
        assert_eq!(cli.fanout, 32); // default
        assert!(!cli.no_prefix);
        assert!(!cli.batch);
        assert!(!cli.fail_fast);
        assert!(!cli.query);
    }

    #[test]
    fn test_pdsh_cli_all_options() {
        let args = vec![
            "pdsh",
            "-w",
            "host1,host2",
            "-x",
            "badhost",
            "-f",
            "10",
            "-l",
            "admin",
            "-t",
            "30",
            "-u",
            "300",
            "-N",
            "-b",
            "-k",
            "df",
            "-h",
        ];
        let cli = PdshCli::parse_from_args(args);

        assert_eq!(cli.hosts, Some("host1,host2".to_string()));
        assert_eq!(cli.exclude, Some("badhost".to_string()));
        assert_eq!(cli.fanout, 10);
        assert_eq!(cli.user, Some("admin".to_string()));
        assert_eq!(cli.connect_timeout, Some(30));
        assert_eq!(cli.command_timeout, Some(300));
        assert!(cli.no_prefix);
        assert!(cli.batch);
        assert!(cli.fail_fast);
        assert_eq!(cli.command, vec!["df", "-h"]);
    }

    #[test]
    fn test_pdsh_cli_query_mode() {
        let args = vec!["pdsh", "-w", "hosts", "-q"];
        let cli = PdshCli::parse_from_args(args);

        assert!(cli.is_query_mode());
        assert!(cli.command.is_empty());
    }

    #[test]
    fn test_pdsh_cli_any_failure() {
        let args = vec!["pdsh", "-w", "hosts", "-S", "cmd"];
        let cli = PdshCli::parse_from_args(args);

        assert!(cli.any_failure);
    }

    #[test]
    fn test_has_command() {
        let args_with_cmd = vec!["pdsh", "-w", "hosts", "uptime"];
        let cli_with_cmd = PdshCli::parse_from_args(args_with_cmd);
        assert!(cli_with_cmd.has_command());

        let args_without_cmd = vec!["pdsh", "-w", "hosts", "-q"];
        let cli_without_cmd = PdshCli::parse_from_args(args_without_cmd);
        assert!(!cli_without_cmd.has_command());
    }

    #[test]
    fn test_get_command() {
        let args = vec!["pdsh", "-w", "hosts", "echo", "hello", "world"];
        let cli = PdshCli::parse_from_args(args);

        assert_eq!(cli.get_command(), "echo hello world");
    }

    #[test]
    fn test_remove_pdsh_compat_flag() {
        let args = vec![
            "bssh".to_string(),
            "--pdsh-compat".to_string(),
            "-w".to_string(),
            "hosts".to_string(),
            "cmd".to_string(),
        ];
        let filtered = remove_pdsh_compat_flag(&args);

        assert_eq!(
            filtered,
            vec![
                "bssh".to_string(),
                "-w".to_string(),
                "hosts".to_string(),
                "cmd".to_string()
            ]
        );
    }

    #[test]
    fn test_has_pdsh_compat_flag() {
        let args_with = vec![
            "bssh".to_string(),
            "--pdsh-compat".to_string(),
            "-w".to_string(),
            "hosts".to_string(),
        ];
        assert!(has_pdsh_compat_flag(&args_with));

        let args_without = vec!["bssh".to_string(), "-w".to_string(), "hosts".to_string()];
        assert!(!has_pdsh_compat_flag(&args_without));
    }

    #[test]
    fn test_to_bssh_cli_basic() {
        let args = vec!["pdsh", "-w", "host1,host2", "uptime"];
        let pdsh_cli = PdshCli::parse_from_args(args);
        let bssh_cli = pdsh_cli.to_bssh_cli();

        assert_eq!(
            bssh_cli.hosts,
            Some(vec!["host1".to_string(), "host2".to_string()])
        );
        assert_eq!(bssh_cli.command_args, vec!["uptime"]);
        assert_eq!(bssh_cli.parallel, 32); // default fanout
        assert!(bssh_cli.pdsh_compat);
    }

    #[test]
    fn test_to_bssh_cli_all_options() {
        let args = vec![
            "pdsh",
            "-w",
            "host1,host2",
            "-x",
            "badhost",
            "-f",
            "10",
            "-l",
            "admin",
            "-t",
            "60",
            "-u",
            "600",
            "-N",
            "-b",
            "-k",
            "-S",
            "df",
            "-h",
        ];
        let pdsh_cli = PdshCli::parse_from_args(args);
        let bssh_cli = pdsh_cli.to_bssh_cli();

        // Hosts mapping
        assert_eq!(
            bssh_cli.hosts,
            Some(vec!["host1".to_string(), "host2".to_string()])
        );
        // Exclude mapping
        assert_eq!(bssh_cli.exclude, Some(vec!["badhost".to_string()]));
        // Fanout to parallel
        assert_eq!(bssh_cli.parallel, 10);
        // User mapping
        assert_eq!(bssh_cli.user, Some("admin".to_string()));
        // Connect timeout
        assert_eq!(bssh_cli.connect_timeout, Some(60));
        // Command timeout
        assert_eq!(bssh_cli.timeout, Some(600));
        // No prefix flag
        assert!(bssh_cli.no_prefix);
        // Batch flag
        assert!(bssh_cli.batch);
        // Fail fast flag
        assert!(bssh_cli.fail_fast);
        // Any failure flag
        assert!(bssh_cli.any_failure);
        // The pdsh parser owns these short flags; no SSH-mode field leaks.
        assert!(!bssh_cli.no_remote_command);
        assert!(!bssh_cli.fork_after_authentication);
        assert!(!bssh_cli.compression);
        assert!(!bssh_cli.forward_agent);
        assert!(!bssh_cli.disable_gssapi_credential_forwarding);
        assert!(bssh_cli.control_path.is_none());
        assert!(bssh_cli.bind_address.is_none());
        // Command
        assert_eq!(bssh_cli.command_args, vec!["df", "-h"]);
    }

    #[test]
    fn test_to_bssh_cli_connect_timeout_zero_is_kept() {
        // -t 0 reaches the connect path as Some(0), which means no bssh-side
        // connect timeout (it used to fail immediately).
        let args = vec!["pdsh", "-w", "hosts", "-t", "0", "cmd"];
        let bssh_cli = PdshCli::parse_from_args(args).to_bssh_cli();
        assert_eq!(bssh_cli.connect_timeout, Some(0));
    }

    #[test]
    fn test_to_bssh_cli_defaults() {
        let args = vec!["pdsh", "-w", "hosts", "cmd"];
        let pdsh_cli = PdshCli::parse_from_args(args);
        let bssh_cli = pdsh_cli.to_bssh_cli();

        // No -t: ssh_config ConnectTimeout, else 30s, applies at connect time
        assert_eq!(bssh_cli.connect_timeout, None);
        // Default command timeout (None - will use config or 300s default)
        assert_eq!(bssh_cli.timeout, None);
        // Default parallel (32 from pdsh fanout)
        assert_eq!(bssh_cli.parallel, 32);
        // ssh_config decides about host keys
        assert_eq!(bssh_cli.strict_host_key_checking, None);
    }

    #[test]
    fn test_to_bssh_cli_host_splitting() {
        let args = vec!["pdsh", "-w", "host1, host2 , host3", "cmd"];
        let pdsh_cli = PdshCli::parse_from_args(args);
        let bssh_cli = pdsh_cli.to_bssh_cli();

        // Should trim whitespace
        assert_eq!(
            bssh_cli.hosts,
            Some(vec![
                "host1".to_string(),
                "host2".to_string(),
                "host3".to_string()
            ])
        );
    }

    // Note: is_pdsh_compat_mode() tests are in mode_detection_tests.rs
    // since they require environment manipulation that can interfere with other tests
}
