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

use crate::ssh::known_hosts::StrictHostKeyChecking;
use crate::ui::ColorMode;
use anyhow::{Context, Result};
use clap::builder::TypedValueParser;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

use super::ssh_args::StdioForwardTarget;

const MAX_PARALLELISM: usize = 4_096;

/// The path of an option, with `~` replaced. The shell does not do this if the
/// value is in quotes.
fn in_home(path: PathBuf) -> PathBuf {
    match path.to_str() {
        Some(text) => crate::ssh::ssh_config::expand_home(text),
        None => path,
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "bssh",
    disable_version_flag = true,
    before_help = "\n\nBroadcast SSH - Parallel command execution across cluster nodes",
    about = "Broadcast SSH - SSH-compatible parallel command execution tool",
    long_about = "bssh is a high-performance SSH client with parallel execution capabilities.\nIt provides measured OpenSSH compatibility in single-host mode and powerful cluster management features in multi-host mode.\n\nThe tool provides secure file transfer using SFTP and supports SSH keys, SSH agent, and password authentication.\nIt automatically detects Backend.AI multi-node session environments.\n\nOutput Modes:\n- TUI Mode (default): Interactive terminal UI with real-time monitoring (auto-enabled in terminals)\n- Stream Mode (--stream): Real-time output with [node] prefixes\n- File Mode (--output-dir): Save per-node output to timestamped files\n- Normal Mode: Traditional output after all nodes complete\n\nSSH Configuration Support:\n- Reads standard SSH config files (defaulting to ~/.ssh/config)\n- Supports Host patterns, HostName, User, Port, IdentityFile, StrictHostKeyChecking\n- ProxyJump, and many other SSH configuration directives\n- CLI arguments override SSH config values following SSH precedence rules",
    after_help = "EXAMPLES:\n  SSH Mode:\n    bssh user@host                         # Interactive shell\n    bssh admin@server.com \"uptime\"         # Execute command\n    bssh -p 2222 -i ~/.ssh/key user@host   # Custom port and key\n    bssh -F ~/.ssh/myconfig webserver      # Use custom SSH config\n\n  Port Forwarding:\n    bssh -L 8080:example.com:80 user@host  # Local forward: localhost:8080 -> example.com:80\n    bssh -R 8080:localhost:80 user@host    # Remote forward: remote:8080 -> localhost:80\n    bssh -D 1080 user@host                 # SOCKS5 proxy on localhost:1080\n    bssh -L 3306:db:3306 -R 80:web:80 user@host  # Multiple forwards\n    bssh -D *:1080/4 user@host             # SOCKS4 proxy on all interfaces\n\n  Multi-Server Mode:\n    bssh --cluster production \"systemctl status\"  # Execute on cluster (TUI mode auto-enabled)\n    bssh -H \"web1,web2,web3\" \"df -h\"      # Execute on multiple hosts\n    bssh -H \"web1,web2,web3\" --filter \"web1\" \"df -h\"  # Filter to web1 only\n    bssh --cluster production --filter \"web*\" \"uptime\"  # Filter cluster nodes\n    bssh --parallel 20 -H \"web[1-5]\" \"apt update\" # Increase parallelism\n\n  Hostlist Expression (pdsh-style range expansion):\n    bssh -H \"node[1-5]\" \"uptime\"           # Expands to node1, node2, node3, node4, node5\n    bssh -H \"node[01-03]\" \"df -h\"          # Zero-padded: node01, node02, node03\n    bssh -H \"node[1,3,5]\" \"ps aux\"         # Specific values: node1, node3, node5\n    bssh -H \"node[1-3,7,9-10]\" \"uptime\"    # Mixed: node1-3, node7, node9-10\n    bssh -H \"rack[1-2]-node[1-3]\" \"uptime\" # Cartesian product: 6 hosts\n    bssh -H \"web[1-3].example.com\" \"uptime\" # With domain suffix\n    bssh -H \"admin@db[01-03]:5432\" \"psql\"  # With user and port\n    bssh -H \"^/etc/hosts.cluster\" \"uptime\" # Read hosts from file\n\n  Host Exclusion (--exclude):\n    bssh -H \"node1,node2,node3\" --exclude \"node2\" \"uptime\"  # Exclude single host\n    bssh --cluster production --exclude \"web1,web2\" \"apt update\"  # Exclude multiple hosts\n    bssh --cluster production --exclude \"db*\" \"systemctl restart\" # Exclude with wildcard pattern\n    bssh -H \"node[1-10]\" --exclude \"node[3-5]\" \"uptime\"    # Exclude with hostlist expression\n\n  Fail-Fast Mode:\n    bssh --fail-fast -H \"web[1-3]\" \"deploy.sh\"      # Stop on first failure\n    bssh --fail-fast --cluster prod \"apt upgrade\" # Critical deployment - stop if any node fails\n    bssh --fail-fast --require-all-success --cluster prod cmd # Fail-fast + require all success\n\n  Output Modes:\n    bssh --cluster prod \"apt-get update\"          # TUI mode (default, interactive monitoring)\n    bssh --cluster prod --stream \"tail -f log\"    # Stream mode (real-time with [node] prefixes)\n    bssh --cluster prod --output-dir ./logs \"ps\" # File mode (save to timestamped files)\n    bssh --cluster prod \"uptime\" | tee log.txt    # Normal mode (auto-detected when piped)\n\n  Batch Mode (Ctrl+C Handling):\n    bssh --cluster prod \"long-running-command\"    # Default: first Ctrl+C shows status, second terminates\n    bssh --cluster prod --batch \"long-command\"         # Batch mode: single Ctrl+C terminates immediately\n    bssh -H nodes --batch --stream \"cmd\"   # Useful for CI/CD and non-interactive scripts\n\n  TUI Mode Controls (when in TUI):\n    1-9         Jump to node detail view\n    s           Enter split view (2-4 nodes)\n    d           Enter diff view (compare nodes)\n    f           Toggle auto-scroll\n    Up/Down     Scroll output\n    Left/Right  Switch nodes\n    Esc         Return to summary\n    ?           Show help\n    q           Quit\n\n  File Operations:\n    bssh --cluster staging upload file.txt /tmp/  # Upload to cluster\n    bssh -H host1,host2 download /etc/hosts ./backups/\n\n  Other Commands:\n    bssh list                              # List configured clusters\n    bssh --cluster production ping                # Test connectivity\n    bssh -H hosts interactive              # Interactive mode\n\n  SSH Config Example (~/.ssh/config):\n    Host web*\n        HostName web.example.com\n        User webuser\n        Port 2222\n        IdentityFile ~/.ssh/web_key\n        StrictHostKeyChecking yes\n\nDeveloped and maintained as part of the Backend.AI project.\nFor more information: https://github.com/lablup/bssh"
)]
pub struct Cli {
    /// SSH destination in format: [user@]hostname[:port] or ssh://[user@]hostname[:port]
    /// Used for SSH compatibility mode (single host connection)
    #[arg(value_name = "destination")]
    pub destination: Option<String>,

    #[command(subcommand)]
    pub command: Option<Commands>,

    #[arg(
        short = 'H',
        long,
        help = "Comma-separated list of hosts with hostlist expansion support\nFormat: [user@]hostname[:port] with optional range expressions\nIPv6 literals must be bracketed, for example '[::1]' or 'user@[::1]:2222'. A bracket group is IPv6 only when its contents parse as an IPv6 address; numeric groups remain ranges.\nRange expressions:\n  node[1-5]        -> node1, node2, node3, node4, node5\n  node[01-03]      -> node01, node02, node03 (zero-padded)\n  node[1,3,5]      -> node1, node3, node5\n  rack[1-2]-node[1-3] -> 6 hosts (cartesian product)\n  ^/path/to/file   -> read hosts from file, one or more per line, # starts a comment\n  ^/dev/stdin      -> read hosts from standard input\nExamples:\n  'web[1-3].example.com' for web1-web3\n  'admin@db[01-03]:5432' for db01-db03 with user and port\n  '[2001:db8::1]:2222' for an IPv6 literal with a port"
    )]
    pub hosts: Option<Vec<String>>,

    #[arg(
        long = "filter",
        help = "Filter hosts by pattern (supports wildcards and hostlist expressions)\nUse with -H or --cluster to execute on a subset of hosts\nExamples:\n  'web*'       -> matches web01, web02, etc. (glob)\n  'node[1-3]'  -> matches node1, node2, node3 (hostlist)\n  '^FILE'      -> matches the hosts of a file\nThe rules are those of --exclude"
    )]
    pub filter: Option<String>,

    #[arg(
        long = "exclude",
        help = "Exclude hosts from target list (comma-separated)\nSupports wildcards, hostlist expressions and files:\n  Wildcards: '*' (any chars), '?' (single char), '[abc]' (char set)\n  Hostlist: 'node[1-5]', 'node[1,3,5]', 'rack[1-2]-node[1-3]'\n  File: '^FILE' (the hosts of a file)\nCompared with the name of a host as given and with its address from ssh_config, each also with user@ and :port\nWithout a wildcard, a pattern means the whole name: 'node1' does not exclude node10, '*node1*' does\nA pattern that matches no host is an error"
    )]
    pub exclude: Option<Vec<String>>,

    #[arg(
        long = "cluster",
        help = "Cluster name from configuration file (multi-server mode)"
    )]
    pub cluster: Option<String>,

    #[arg(
        long,
        value_name = "FILE",
        help = "Configuration file to use, and no other. It has to exist.\nWithout this option, the first of these is used:\n  1. Backend.AI env vars (auto-detected)\n  2. Current directory (./config.yaml), only for its own clusters that --cluster names, and if nobody other than you and root owns it or can change it\n  3. User config ($XDG_CONFIG_HOME/bssh/config.yaml, or ~/.config/bssh/config.yaml if XDG_CONFIG_HOME is not set)\nA file that cannot be read or parsed is an error"
    )]
    pub config: Option<PathBuf>,

    #[arg(
        short = 'l',
        long = "login",
        help = "User to log in as on the remote host, not on jump hosts (SSH-compatible)"
    )]
    pub user: Option<String>,

    #[arg(
        short = 'i',
        long,
        action = clap::ArgAction::Append,
        value_parser = clap::builder::PathBufValueParser::new().map(in_home),
        help = "SSH private key file path (repeatable; prompts for passphrase if encrypted)\nAutomatically detects encrypted keys and prompts for passphrase\nFalls back to default keys (~/.ssh/id_ed25519, ~/.ssh/id_rsa, etc.) if not specified"
    )]
    pub identity: Vec<PathBuf>,

    #[arg(
        long = "use-agent",
        help = "Use SSH agent for authentication (Unix/Linux/macOS only)\nAuto-detected when SSH_AUTH_SOCK is set. Falls back to key file if agent auth fails"
    )]
    pub use_agent: bool,

    #[arg(
        long = "password",
        help = "Use password authentication (will prompt for password)"
    )]
    pub password: bool,

    #[arg(
        long = "sudo-password",
        help = "Prompt for sudo password to automatically respond to sudo prompts\nWhen enabled, bssh will:\n  1. Securely prompt for sudo password before execution\n  2. Detect sudo password prompts in command output\n  3. Automatically inject the password when prompted\n\nAlternatively, set BSSH_SUDO_PASSWORD environment variable (not recommended)\nSecurity: Password is cleared from memory after use"
    )]
    pub sudo_password: bool,

    #[arg(
        long = "batch",
        help = "Batch mode: single Ctrl+C immediately terminates all jobs\nDisables two-stage Ctrl+C handling (status display on first press)\nAlso applies to upload, download and ping\nUseful for non-interactive scripts and CI/CD pipelines\nNote: TUI mode has its own quit handling (q or Ctrl+C) and ignores this flag"
    )]
    pub batch: bool,

    #[arg(
        short = 'J',
        long = "jump-host",
        help = "Comma-separated list of jump hosts (ProxyJump)\n\
               Format: [user@]hostname[:port]\n\
               Examples:\n  \
                 bai@bastion:4300          (user 'bai' on port 4300)\n  \
                 bastion.example.com       (user and port from ssh_config)\n  \
                 user@hop1:22,admin@hop2   (multi-hop chain)\n\
               Without a user or port, ssh_config decides, else your local username and port 22.\n\
               -p, -l and -o Port/User/HostName set the destination only."
    )]
    pub jump_hosts: Option<String>,

    #[arg(
        long = "parallel",
        default_value = "10",
        value_parser = parse_parallelism,
        help = "Maximum parallel connections (1-4096, multi-server mode)"
    )]
    pub parallel: usize,

    #[arg(
        short = 'p',
        long = "port",
        value_name = "port",
        value_parser = clap::value_parser!(u16).range(1..=u16::MAX as i64),
        help = "Port to connect to on the remote host, not on jump hosts (SSH-compatible)"
    )]
    pub port: Option<u16>,

    #[arg(
        short = '2',
        help = "Force SSH protocol version 2 (accepted for OpenSSH compatibility)"
    )]
    pub protocol_2: bool,

    #[arg(
        long,
        help = "Stream output in real-time with [node] prefixes\nEach line of output is prefixed with the node hostname and displayed as it arrives.\nUseful for monitoring long-running commands across multiple nodes.\nAlso works if the output goes to a pipe."
    )]
    pub stream: bool,

    #[arg(
        long,
        value_enum,
        default_value_t = ColorMode::Auto,
        help = "Control ANSI styling: auto, always, or never"
    )]
    pub color: ColorMode,

    #[arg(short = 'V', long = "version", help = "Print version to stderr")]
    pub version: bool,

    #[arg(
        long = "no-prefix",
        help = "Disable hostname prefix in output lines (pdsh -N compatibility)\nUseful for programmatic parsing or cleaner display"
    )]
    pub no_prefix: bool,

    #[arg(
        long,
        help = "Output directory for per-node command results\nCreates timestamped files:\n  - hostname_TIMESTAMP.stdout (command output)\n  - hostname_TIMESTAMP.stderr (error output)\n  - hostname_TIMESTAMP.error (connection failures)\n  - summary_TIMESTAMP.txt (execution summary)"
    )]
    pub output_dir: Option<PathBuf>,

    #[arg(
        short = 'E',
        value_name = "log_file",
        overrides_with = "log_file",
        help = "Append bssh diagnostics and debug logs to the specified file (SSH-compatible)"
    )]
    pub log_file: Option<PathBuf>,

    #[arg(
        short = 'v',
        long,
        action = clap::ArgAction::Count,
        help = "Increase verbosity (-v, -vv, -vvv)"
    )]
    pub verbose: u8,

    #[arg(
        long,
        value_name = "MODE",
        value_parser = <StrictHostKeyChecking as std::str::FromStr>::from_str,
        help = "Host key checking mode for all hosts (yes/ask/accept-new/no). Without it, -o StrictHostKeyChecking, then ssh_config decide for each host [default: accept-new]\n  yes        - Refuse unknown hosts and changed keys (most secure). Also: true\n  ask        - Ask about unknown hosts, refuse them if nobody can be asked, and refuse changed keys\n  no         - Accept all host keys (insecure, testing only). A host with a changed key gets no password and no forwarding, and a jump host is refused unless ssh_config has ExitOnForwardFailure no for it. Also: off, false\n  accept-new - Accept new hosts, reject changed keys; falls back to process-only pinning when no known_hosts path is available. host certificates are accepted only when a matching @cert-authority line validates them. Also: tofu\nOther values are an error, and so is an SSH config file that cannot be read or parsed. Unlike OpenSSH, bssh does not skip an unreadable default file."
    )]
    pub strict_host_key_checking: Option<StrictHostKeyChecking>,

    #[arg(
        long,
        help = "Command timeout in seconds (0 for unlimited, default: 300, or none with -t at a local terminal or a shared connection)"
    )]
    pub timeout: Option<u64>,

    #[arg(
        long = "connect-timeout",
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(1..),
        help = "SSH connection timeout in seconds (default: ssh_config ConnectTimeout, else 30)"
    )]
    pub connect_timeout: Option<u64>,

    #[arg(
        long = "server-alive-interval",
        value_name = "SECONDS",
        help = "Keepalive interval in seconds (default: 30, 0 to disable)\nSends keepalive packets to prevent idle connection timeouts.\nMatches OpenSSH ServerAliveInterval option."
    )]
    pub server_alive_interval: Option<u64>,

    #[arg(
        long = "server-alive-count-max",
        value_name = "COUNT",
        help = "Max keepalive messages without response before disconnect (default: 3)\nConnection is considered dead after this many missed keepalives.\nMatches OpenSSH ServerAliveCountMax option."
    )]
    pub server_alive_count_max: Option<usize>,

    #[arg(
        long,
        help = "Require every node to succeed\nReturns 0 only when all nodes succeed; otherwise returns 1\nUseful for health checks and monitoring where all nodes must be operational"
    )]
    pub require_all_success: bool,

    #[arg(
        long,
        conflicts_with = "require_all_success",
        help = "Check all nodes but preserve main rank exit code\nReturns main rank's exit code if non-zero, or 1 if main succeeded but others failed\nHybrid approach for production deployments"
    )]
    pub check_all_nodes: bool,

    #[arg(
        long = "fail-fast",
        help = "Stop execution immediately on first failure (pdsh -k compatible)\nEnds running commands and starts no others when any node fails (connection error or non-zero exit)\nUseful for critical operations where partial execution is unacceptable"
    )]
    pub fail_fast: bool,

    #[arg(
        long = "any-failure",
        conflicts_with_all = ["require_all_success", "check_all_nodes"],
        help = "Return largest exit code from any node (pdsh -S compatible)\nA node that cannot be reached counts as 1\nUseful for build/test pipelines where any failure should be reported"
    )]
    pub any_failure: bool,

    #[arg(
        long = "pdsh-compat",
        help = "Enable pdsh compatibility mode\nAccepts pdsh-style command line arguments (-w, -x, -f, etc.)\nAuto-enabled when invoked as 'pdsh' via symlink or when BSSH_PDSH_COMPAT=1\nUseful when migrating from pdsh or in mixed environments\nSee docs/pdsh-migration.md for complete migration guide"
    )]
    pub pdsh_compat: bool,

    #[arg(
        trailing_var_arg = true,
        help = "Command to execute on remote hosts",
        allow_hyphen_values = true
    )]
    pub command_args: Vec<String>,

    // SSH-compatible options
    #[arg(short = 'o', long = "option", value_name = "option", action = clap::ArgAction::Append,
        help = "SSH options for the destination (e.g., -o StrictHostKeyChecking=no). The man page lists under -J which ones jump hosts use too")]
    pub ssh_options: Vec<String>,

    #[arg(
        short = 'N',
        overrides_with = "subsystem",
        help = "Do not execute a remote command"
    )]
    pub no_remote_command: bool,

    #[arg(
        short = 'f',
        help = "Go to the background after authentication; the command's output still appears"
    )]
    pub fork_after_authentication: bool,

    #[arg(short = 'C', help = "Enable SSH transport compression")]
    pub compression: bool,

    #[arg(short = 'A', help = "Enable SSH authentication agent forwarding")]
    pub forward_agent: bool,

    #[arg(short = 'k', help = "Disable forwarding of GSSAPI credentials")]
    pub disable_gssapi_credential_forwarding: bool,

    #[arg(
        short = 'b',
        value_name = "bind_address",
        overrides_with = "bind_address",
        help = "Use the specified local address as the connection source"
    )]
    pub bind_address: Option<String>,

    #[arg(
        short = 'M',
        long = "control-master",
        action = clap::ArgAction::Count,
        help = "Enable SSH connection sharing; repeat to require confirmation"
    )]
    pub control_master: u8,

    #[arg(
        short = 'O',
        long = "control-command",
        value_name = "command",
        value_parser = [
            "check", "forward", "cancel", "exit", "stop", "proxy", "conninfo", "channels"
        ],
        conflicts_with = "stdio_forward",
        help = "Send a control command to an existing connection master"
    )]
    pub control_command: Option<String>,

    #[arg(
        short = 'S',
        long = "control-path",
        value_name = "path",
        overrides_with = "control_path",
        help = "Path template for the connection-sharing control socket"
    )]
    pub control_path: Option<PathBuf>,

    #[arg(
        short = 'P',
        long = "tag",
        value_name = "tag",
        allow_hyphen_values = true,
        help = "Tag for the 'Match tagged' blocks of ssh_config, as 'Tag' sets it"
    )]
    pub tag: Option<String>,

    #[arg(
        short = 'e',
        long = "escape-char",
        value_name = "escape_char",
        allow_hyphen_values = true,
        overrides_with = "escape_char",
        help = "Escape character of sessions with a remote terminal: one character, ^ and a letter, or none [default: ~]"
    )]
    pub escape_char: Option<String>,

    #[arg(
        short = 'c',
        long = "cipher",
        value_name = "cipher_spec",
        allow_hyphen_values = true,
        overrides_with = "cipher",
        help = "Select SSH transport ciphers (OpenSSH-compatible -c)"
    )]
    pub cipher: Option<String>,

    #[arg(
        short = 'm',
        long = "macs",
        value_name = "mac_spec",
        allow_hyphen_values = true,
        overrides_with = "macs",
        help = "Select SSH MAC algorithms (OpenSSH-compatible -m)"
    )]
    pub macs: Option<String>,

    #[arg(
        short = 's',
        long = "subsystem",
        overrides_with = "no_remote_command",
        help = "Invoke the remote command as an SSH subsystem"
    )]
    pub subsystem: bool,

    #[arg(
        short = 'n',
        long = "stdin-null",
        help = "Redirect stdin from /dev/null"
    )]
    pub stdin_null: bool,

    #[arg(
        short = 'W',
        long = "stdio-forward",
        value_name = "host:port",
        overrides_with = "stdio_forward",
        help = "Forward standard input and output to host:port over SSH"
    )]
    pub stdio_forward: Option<StdioForwardTarget>,

    #[arg(
        short = 'F',
        long = "ssh-config",
        value_name = "configfile",
        help = "Specifies an alternative SSH configuration file\nSupports standard SSH config format with Host, HostName, User, Port, IdentityFile, etc.\nDefaults to ~/.ssh/config if not specified and file exists"
    )]
    pub ssh_config: Option<PathBuf>,

    #[arg(
        short = 'q',
        long = "quiet",
        conflicts_with = "verbose",
        help = "Quiet mode (suppress non-error messages)"
    )]
    pub quiet: bool,

    #[arg(
        short = 't',
        long = "tty",
        action = clap::ArgAction::Count,
        overrides_with = "no_tty",
        help = "Request a pseudo-terminal (-tt: also if standard input is no terminal)"
    )]
    pub tty_requests: u8,

    #[arg(
        short = 'T',
        long = "no-tty",
        overrides_with_all = ["tty_requests", "no_tty"],
        help = "Disable pseudo-terminal allocation"
    )]
    pub no_tty: bool,

    #[arg(short = 'x', long = "no-x11", help = "Disable X11 forwarding")]
    pub no_x11: bool,

    #[arg(
        short = '4',
        long = "ipv4",
        conflicts_with = "ipv6",
        help = "Force use of IPv4 addresses only\nOverrides the ssh_config AddressFamily keyword."
    )]
    pub ipv4: bool,

    #[arg(
        short = '6',
        long = "ipv6",
        conflicts_with = "ipv4",
        help = "Force use of IPv6 addresses only\nOverrides the ssh_config AddressFamily keyword.\nAlso makes -L/-D listen on ::1 instead of 127.0.0.1 when no bind address is given."
    )]
    pub ipv6: bool,

    #[arg(
        short = 'Q',
        long = "query",
        value_name = "query_option",
        help = "Query SSH configuration options"
    )]
    pub query: Option<String>,

    // Port forwarding options (SSH-compatible)
    #[arg(
        short = 'L',
        long = "local-forward",
        value_name = "local_forward_spec",
        action = clap::ArgAction::Append,
        help = "Local port forwarding [bind_address:]port:host:hostport\nBinds a local port to forward connections to a remote destination via SSH.\nA Unix-domain socket path may replace either side: local_socket:host:hostport,\nlocal_socket:remote_socket, or [bind_address:]port:remote_socket.\nMultiple -L options can be specified for multiple forwards.\nExample: -L 8080:example.com:80 (localhost:8080 → example.com:80)"
    )]
    pub local_forwards: Vec<String>,

    #[arg(
        short = 'R',
        long = "remote-forward",
        value_name = "remote_forward_spec",
        action = clap::ArgAction::Append,
        help = "Remote port forwarding [bind_address:]port:host:hostport\nRequests the SSH server to bind a port and forward connections to local destination.\nA Unix-domain socket path may replace either side: remote_socket:host:hostport,\nremote_socket:local_socket, or [bind_address:]port:local_socket.\nMultiple -R options can be specified for multiple forwards.\nExample: -R 8080:localhost:80 (remote:8080 → localhost:80)"
    )]
    pub remote_forwards: Vec<String>,

    #[arg(
        short = 'D',
        long = "dynamic-forward",
        value_name = "dynamic_forward_spec",
        action = clap::ArgAction::Append,
        help = "Dynamic port forwarding (SOCKS proxy) [bind_address:]port[/socks_version]\nCreates a local SOCKS proxy that dynamically forwards connections via SSH.\nSOCKS5 accepts IPv4 literals, domain names, and IPv6 literals; SOCKS4 destinations are IPv4-only and fail when IPv6 is forced.\nMultiple -D options can be specified for multiple SOCKS proxies.\nExample: -D 1080 (SOCKS5 proxy on localhost:1080), -D *:1080/4 (SOCKS4 on all interfaces)"
    )]
    pub dynamic_forwards: Vec<String>,
    /// Dedicated -L/-R/-D options in argv order (filled during initialization).
    #[arg(skip)]
    pub forwarding_order: Vec<crate::forwarding::ForwardingDirective>,
    /// For each `-i`, how many `-o IdentityFile` are before it (filled during initialization).
    #[arg(skip)]
    pub identity_positions: Vec<usize>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    #[command(
        about = "List available clusters",
        long_about = "Displays all clusters that --cluster can name, with their nodes.\nIncludes auto-detected Backend.AI clusters if present.\n\nConfiguration sources (the first one with a cluster counts):\n  - The file of --config, and then no other\n  - Backend.AI environment variables\n  - Current directory (./config.yaml), if it is yours and not of another program\n  - User config ($XDG_CONFIG_HOME/bssh/config.yaml or ~/.config/bssh/config.yaml)"
    )]
    List,

    #[command(
        about = "Test connectivity to hosts",
        long_about = "Verifies SSH connectivity and authentication to all target hosts.\nReports per-host connection status and the reason each failure occurred.\nUseful for validating cluster configuration and SSH key setup.\n\nExit codes:\n  0    every host connected and authenticated\n  1    at least one host reachable, at least one unreachable\n  255  no host reachable, or bssh failed before connecting"
    )]
    Ping,

    #[command(
        visible_alias = "nping",
        about = "Test direct network connectivity using ICMP echo requests",
        long_about = "Sends direct-origin ICMP echo requests to all target hosts in parallel.\nReports the selected address, packet loss, and min/avg/max/stddev latency statistics.\nDoes not open an SSH connection and does not use ProxyJump or ProxyCommand.\n\nExit codes:\n  0    every host answered at least once\n  1    at least one host answered and at least one did not\n  255  no host answered, or bssh failed before sending"
    )]
    NetworkPing {
        #[arg(
            long = "count",
            default_value = "4",
            value_parser = clap::value_parser!(u16).range(1..),
            help = "Number of ICMP echo requests per host (1-65535)"
        )]
        count: u16,

        #[arg(
            long = "timeout",
            default_value = "2",
            value_parser = parse_network_ping_timeout,
            help = "Reply timeout per request in seconds (greater than 0, at most 3600)"
        )]
        timeout: f64,

        #[arg(
            long = "interval",
            default_value = "0.2",
            value_parser = parse_network_ping_interval,
            help = "Interval between requests in seconds (0.2 to 3600)"
        )]
        interval: f64,
    },

    #[command(
        about = "Upload files to remote hosts",
        long_about = "Uploads local file(s) to all specified remote hosts in parallel using SFTP.\nSupports glob patterns for batch uploads (e.g., *.txt, logs/*.log).\nMissing directories of the destination are created.\nTwo files with the same target are an error.\nNew files have the access mode of their source, less the umask of the server.\nUses secure SFTP protocol with progress indicators for each transfer.\n\nRequirements: Remote SSH servers must have SFTP subsystem enabled.",
        after_help = "Examples:\n  bssh upload config.yaml /etc/app/      # Single file to directory\n  bssh upload app.tar.gz /tmp/app.tar.gz # Single file with rename\n  bssh upload \"*.log\" /var/logs/        # Multiple files with glob\n  bssh upload -r ./configs/ /etc/app/    # Recursive directory upload"
    )]
    Upload {
        #[arg(
            help = "Local file path or glob pattern (e.g., *.txt, logs/*.log)\nUse quotes around patterns to prevent shell expansion"
        )]
        source: PathBuf,

        #[arg(
            help = "Remote destination path\nUse trailing slash (/) for a directory. Several files always go into a directory\nPath will be created if it doesn't exist (requires appropriate permissions)"
        )]
        destination: String,

        #[arg(short = 'r', long, help = "Recursively upload directories")]
        recursive: bool,
    },

    #[command(
        about = "Download files from remote hosts",
        long_about = "Downloads remote file(s) from all specified hosts to local destination using SFTP.\nEach file is prefixed with the address of its host (e.g., host1_file.txt), and with the port and the user if several hosts have this address.\nNew files have the access mode of their source, less your umask.\nSupports glob patterns for batch downloads (e.g., /var/log/*.log).\nUses secure SFTP protocol with progress indicators and parallel transfers.\n\nNote: Creates destination directory if it doesn't exist.",
        after_help = "Examples:\n  bssh download /etc/passwd ./configs/      # Single file from all hosts\n  bssh download \"/var/log/*.log\" ./logs/   # Multiple logs with glob\n  bssh download -r /etc/nginx/ ./backups/   # Recursive directory download\n\nFiles saved as: hostname_filename (e.g., web1_passwd, web2_passwd)"
    )]
    Download {
        #[arg(
            help = "Remote file path or glob pattern (e.g., /var/log/*.log)\nPatterns are resolved on the first host and skip directories"
        )]
        source: String,

        #[arg(
            help = "Local destination directory\nFiles will be prefixed with hostname (e.g., host1_filename)"
        )]
        destination: PathBuf,

        #[arg(short = 'r', long, help = "Recursively download directories")]
        recursive: bool,
    },

    #[command(
        about = "Start interactive shell session",
        long_about = "Opens an interactive shell session with one or more remote hosts.\nSupports both single-node and multiplex modes for efficient cluster management.\nIn multiplex mode, commands are sent to all active nodes simultaneously.\n\nSpecial commands (default prefix '!'):\n  !all              - Activate all connected nodes\n  !broadcast <cmd>  - Execute on all nodes temporarily\n  !node<N>          - Switch to specific node (e.g., !node1)\n  !list             - List all nodes and connection status\n  !status           - Show currently active nodes\n  !help             - Show special commands help\n  exit              - Exit interactive mode\n\nSettings can be configured globally or per-cluster in config file.\nCLI arguments override configuration file settings.",
        after_help = "Examples:\n  bssh interactive                           # Auto-detect or use defaults\n  bssh --cluster prod interactive            # Use production cluster\n  bssh interactive --single-node             # Connect to one node only\n  bssh interactive --prompt-format '{user}>' # Custom prompt\n  bssh interactive --work-dir /var/www       # Set initial directory"
    )]
    Interactive {
        #[arg(
            long,
            help = "Connect to a single node instead of multiplexing to all nodes (overrides config)"
        )]
        single_node: bool,

        #[arg(
            long,
            help = "Multiplex input across all nodes (default behavior, overrides config)"
        )]
        multiplex: bool,

        #[arg(
            long,
            help = "Custom prompt format with variables: {node}, {user}, {host}, {pwd} (overrides config)\nWith one host at a terminal, the remote shell shows its own prompt"
        )]
        prompt_format: Option<String>,

        #[arg(
            long,
            help = "History file path for command history (overrides config) [default: ~/.bssh_history]"
        )]
        history_file: Option<PathBuf>,

        #[arg(
            long,
            help = "Initial working directory on remote hosts (overrides config)"
        )]
        work_dir: Option<String>,
    },

    #[command(
        // The cache belongs to one process, so there is nothing to see. The
        // command is kept for scripts that call it.
        hide = true,
        about = "Display SSH config cache statistics (always empty)",
        long_about = "Shows the statistics of the SSH configuration cache. Each run of bssh has a cache of its own, so this command always shows an empty one. It is kept for scripts that call it."
    )]
    CacheStats {
        #[arg(long, help = "Show detailed per-entry information")]
        detailed: bool,

        #[arg(long, help = "Clear the cache before showing statistics")]
        clear: bool,

        #[arg(long, help = "Perform cache maintenance (remove expired entries)")]
        maintain: bool,
    },
}

fn parse_network_ping_timeout(value: &str) -> Result<f64, String> {
    parse_network_ping_duration(value, 0.0, "timeout")
}

fn parse_parallelism(value: &str) -> Result<usize, String> {
    let parallel = value
        .parse::<usize>()
        .map_err(|_| "parallelism must be a positive integer".to_string())?;
    if parallel == 0 {
        return Err("parallelism must be greater than 0".to_string());
    }
    if parallel > MAX_PARALLELISM {
        return Err(format!("parallelism must not exceed {MAX_PARALLELISM}"));
    }
    Ok(parallel)
}

fn parse_network_ping_interval(value: &str) -> Result<f64, String> {
    parse_network_ping_duration(value, 0.2, "interval")
}

fn parse_network_ping_duration(value: &str, minimum: f64, name: &str) -> Result<f64, String> {
    const MAX_SECONDS: f64 = 3_600.0;

    let seconds = value
        .parse::<f64>()
        .map_err(|_| format!("{name} must be a number of seconds"))?;
    if !seconds.is_finite() || seconds <= minimum && minimum == 0.0 {
        return Err(format!("{name} must be finite and greater than 0"));
    }
    if seconds < minimum {
        return Err(format!("{name} must be at least {minimum} seconds"));
    }
    if seconds > MAX_SECONDS {
        return Err(format!("{name} must not exceed {MAX_SECONDS} seconds"));
    }
    Ok(seconds)
}

impl Cli {
    /// Return migration notices for reassigned OpenSSH short options.
    ///
    /// bssh 2.x used these letters for extensions. The 3.0-compatible parser
    /// gives the letters back to OpenSSH, so each notice names the long option
    /// that preserves the former bssh behavior. Only the option prefix of a
    /// single-destination invocation is inspected; remote-command arguments
    /// are never treated as bssh flags.
    pub fn short_flag_migration_warnings(&self, args: &[String]) -> Vec<&'static str> {
        if !self.is_ssh_mode() {
            return Vec::new();
        }
        let search_end = args.len().saturating_sub(self.command_args.len());
        let Some(destination_index) = self.destination.as_ref().and_then(|destination| {
            args[..search_end]
                .iter()
                .rposition(|argument| argument == destination)
        }) else {
            return Vec::new();
        };

        let mut warnings = Vec::new();
        let mut index = 1usize;
        while index < destination_index {
            let argument = &args[index];
            if argument == "--" {
                break;
            }
            if let Some(long) = argument.strip_prefix("--") {
                let (name, attached) = long
                    .split_once('=')
                    .map_or((long, false), |(name, _)| (name, true));
                if !attached && migration_long_takes_value(name) {
                    index += 1;
                }
                index += 1;
                continue;
            }
            let Some(shorts) = argument.strip_prefix('-').filter(|value| !value.is_empty()) else {
                index += 1;
                continue;
            };
            for (position, short) in shorts.char_indices() {
                if let Some(warning) = migration_warning(short)
                    && !warnings.contains(&warning)
                {
                    warnings.push(warning);
                }
                if migration_short_takes_value(short) {
                    if position + short.len_utf8() == shorts.len() {
                        index += 1;
                    }
                    break;
                }
            }
            index += 1;
        }
        warnings
    }

    pub fn get_command(&self) -> String {
        // In multi-server mode with destination, treat destination as first command arg
        if self.is_multi_server_mode()
            && let Some(dest) = &self.destination
        {
            let mut all_args = vec![dest.clone()];
            all_args.extend(self.command_args.clone());
            return all_args.join(" ");
        }
        if !self.command_args.is_empty() {
            self.command_args.join(" ")
        } else {
            String::new()
        }
    }

    /// Check if the first command arg is a known subcommand
    pub fn is_known_subcommand(arg: &str) -> bool {
        matches!(
            arg,
            "list"
                | "ping"
                | "network-ping"
                | "nping"
                | "upload"
                | "download"
                | "interactive"
                | "cache-stats"
        )
    }

    /// Determine if we should auto-execute a command
    pub fn should_auto_exec(&self) -> bool {
        // If in multi-server mode with destination or command_args, treat as exec
        if self.is_multi_server_mode() {
            // Check if destination is a known subcommand
            if let Some(dest) = &self.destination {
                if Self::is_known_subcommand(dest) {
                    return false; // It's a subcommand, not auto-exec
                }
                return true; // Has destination that's not a subcommand
            }
            // Check command_args
            if !self.command_args.is_empty() {
                if Self::is_known_subcommand(&self.command_args[0]) {
                    return false;
                }
                return true;
            }
        }
        false
    }

    /// Check if running in SSH compatibility mode (single host)
    pub fn is_ssh_mode(&self) -> bool {
        // Only SSH mode if destination is provided and no cluster/hosts
        // If hosts/cluster is present, destination should be treated as first command arg
        self.destination.is_some() && self.cluster.is_none() && self.hosts.is_none()
    }

    /// Check if running in multi-server mode
    pub fn is_multi_server_mode(&self) -> bool {
        self.cluster.is_some() || self.hosts.is_some()
    }

    /// Get the host filter pattern if specified
    pub fn get_host_filter(&self) -> Option<&str> {
        self.filter.as_deref()
    }

    /// Get the host exclusion patterns if specified
    pub fn get_exclude_patterns(&self) -> Option<&[String]> {
        self.exclude.as_deref()
    }

    /// Parse destination string into components (user, host, port)
    pub fn parse_destination(&self) -> Option<(Option<String>, String, Option<u16>)> {
        let spec = self.parse_destination_result().ok().flatten()?;
        Some((
            spec.user.map(str::to_string),
            spec.host.to_string(),
            spec.port,
        ))
    }

    /// Parse destination string into components while preserving parse errors.
    pub fn parse_destination_result(&self) -> Result<Option<crate::node::NodeSpec<'_>>> {
        // In multi-server mode the positional value is the first remote
        // command argument, not an SSH destination. Parsing it here would
        // subject valid shell syntax to hostname validation.
        if !self.is_ssh_mode() {
            return Ok(None);
        }

        let Some(destination) = self.destination.as_ref() else {
            return Ok(None);
        };
        let destination = if let Some(uri) = destination.strip_prefix("ssh://") {
            match uri.split_once('/') {
                Some((authority, "")) => authority,
                Some((_, path)) => anyhow::bail!("SSH URI paths are not supported: /{path}"),
                None => uri,
            }
        } else {
            destination
        };
        let spec = crate::node::parse_node_spec(destination)?;
        crate::ssh::ssh_config::validate_command_line_hostname(spec.host)?;

        Ok(Some(spec))
    }

    /// Get effective username (from -l option, destination, or environment)
    pub fn get_effective_user(&self) -> Option<String> {
        // Priority: -l option > destination > config
        if let Some(ref login) = self.user {
            return Some(login.clone());
        }

        if let Some((user, _, _)) = self.parse_destination() {
            return user;
        }

        None
    }

    /// Get effective port (from -p option, destination, SSH options, or default)
    pub fn get_effective_port(&self) -> Option<u16> {
        // Priority: -p option > destination > -o Port= > default
        if let Some(port) = self.port {
            return Some(port);
        }

        if let Some((_, _, Some(port))) = self.parse_destination() {
            return Some(port);
        }

        // Check SSH options for Port=
        for opt in &self.ssh_options {
            if let Some(port_str) = opt.strip_prefix("Port=")
                && let Ok(port) = port_str.parse::<u16>()
            {
                return Some(port);
            }
        }

        None
    }

    /// Parse SSH options into a map
    pub fn parse_ssh_options(&self) -> std::collections::HashMap<String, String> {
        let mut options = std::collections::HashMap::new();

        for opt in &self.ssh_options {
            if let Some(eq_idx) = opt.find('=') {
                let key = opt[..eq_idx].to_string();
                let value = opt[eq_idx + 1..].to_string();
                options.insert(key, value);
            }
        }

        options
    }

    /// Return the first `-o Key=Value` option matching `key`, case-insensitively.
    /// OpenSSH keeps the first obtained value for repeated configuration keys.
    ///
    /// This does not find `-o "Key Value"` and does not remove quotes. For the
    /// value that takes effect, parse [`Self::ssh_config_overrides`] with
    /// [`SshConfig::apply_cli_options`](crate::ssh::SshConfig::apply_cli_options).
    pub fn get_ssh_option(&self, key: &str) -> Option<String> {
        self.ssh_options.iter().find_map(|option| {
            let (candidate, value) = option.split_once('=')?;
            candidate
                .eq_ignore_ascii_case(key)
                .then(|| value.to_string())
        })
    }

    /// Build parser-ready command-line ssh_config overrides.
    ///
    /// Dedicated OpenSSH flags have explicit precedence over generic `-o`
    /// forms. Within repeated `-o` options, the parser keeps the first value.
    pub fn ssh_config_overrides(&self) -> Result<Vec<String>> {
        use super::ssh_args::config_option;

        let destination = self.parse_destination_result()?;
        let mut options = Vec::with_capacity(
            self.ssh_options.len()
                + usize::from(
                    self.user.is_some() || destination.is_some_and(|value| value.user.is_some()),
                )
                + usize::from(
                    self.port.is_some() || destination.is_some_and(|value| value.port.is_some()),
                )
                + usize::from(self.jump_hosts.is_some())
                + usize::from(self.cipher.is_some())
                + usize::from(self.macs.is_some())
                + usize::from(self.subsystem)
                + usize::from(self.no_remote_command)
                + usize::from(self.stdin_null || self.fork_after_authentication)
                + usize::from(self.fork_after_authentication)
                + usize::from(self.compression)
                + usize::from(self.forward_agent)
                + usize::from(self.disable_gssapi_credential_forwarding)
                + usize::from(self.bind_address.is_some())
                + usize::from(self.control_master > 0)
                + usize::from(self.control_path.is_some())
                + usize::from(self.tag.is_some())
                + usize::from(self.escape_char.is_some()),
        );
        let destination_user = destination.and_then(|value| value.user);
        if let Some(user) = self.user.as_deref().or(destination_user) {
            crate::ssh::ssh_config::validate_trusted_shell_remote_user(user)?;
            options.push(format!(
                "User={}",
                crate::ssh::ssh_config::encode_config_value(user)?
            ));
        }
        let destination_port = destination.and_then(|value| value.port);
        if let Some(port) = self.port.or(destination_port) {
            options.push(format!("Port={port}"));
        }
        if let Some(jump_hosts) = self.jump_hosts.as_deref() {
            let canonical = crate::jump::parser::canonicalize_jump_hosts(jump_hosts)
                .context("Invalid ProxyJump command-line value")?;
            options.push(format!(
                "ProxyJump={}",
                crate::ssh::ssh_config::encode_config_value(&canonical)?
            ));
        }
        if self.control_master > 0 {
            let mode = if self.control_master == 1 {
                "yes"
            } else {
                "ask"
            };
            options.push(format!("ControlMaster={mode}"));
        }
        if let Some(path) = &self.control_path {
            options.push(config_option("ControlPath", &path.to_string_lossy())?);
        }
        if let Some(tag) = self.tag.as_ref().filter(|text| !text.is_empty()) {
            options.push(config_option("Tag", tag)?);
        }
        if let Some(escape_char) = &self.escape_char {
            options.push(config_option("EscapeChar", escape_char)?);
        }
        if self.compression {
            options.push("Compression=yes".to_string());
        }
        if self.forward_agent {
            options.push("ForwardAgent=yes".to_string());
        }
        if self.disable_gssapi_credential_forwarding {
            options.push("GSSAPIDelegateCredentials=no".to_string());
        }
        // As in OpenSSH, an empty address is the same as none.
        if let Some(address) = self.bind_address.as_ref().filter(|text| !text.is_empty()) {
            options.push(config_option("BindAddress", address)?);
        }
        if self.fork_after_authentication {
            options.push("ForkAfterAuthentication=yes".to_string());
        }
        if let Some(cipher) = &self.cipher {
            options.push(config_option("Ciphers", cipher)?);
        }
        if let Some(macs) = &self.macs {
            options.push(config_option("MACs", macs)?);
        }
        if self.subsystem {
            options.push("SessionType=subsystem".to_string());
        }
        if self.no_remote_command {
            options.push("SessionType=none".to_string());
        }
        if self.stdin_null || self.fork_after_authentication {
            options.push("StdinNull=yes".to_string());
        }
        for option in &self.ssh_options {
            options.push(super::ssh_args::canonicalize_proxy_jump_option(option)?);
        }
        Ok(options)
    }

    fn forwarding_ssh_option(option: &str) -> Option<crate::forwarding::ForwardingDirective> {
        use crate::forwarding::ForwardingDirective;

        let (keyword, value) = crate::ssh::ssh_config::split_keyword(option);
        let directive = match keyword.as_str() {
            "localforward" => ForwardingDirective::Local,
            "remoteforward" => ForwardingDirective::Remote,
            "dynamicforward" => ForwardingDirective::Dynamic,
            _ => return None,
        };
        (!value.is_empty()).then(|| directive(value.to_string()))
    }

    /// Keep the order of `-i` and `-o IdentityFile`, in which their keys count.
    pub fn record_identity_order(&mut self, args: &[String]) {
        let is_identity_file = |option: &String| {
            let (keyword, value) = crate::ssh::ssh_config::split_keyword(option);
            keyword == "identityfile" && !value.eq_ignore_ascii_case("none")
        };
        self.identity_positions.clear();
        if self.identity.is_empty() || !self.ssh_options.iter().any(is_identity_file) {
            return;
        }
        let Ok(matches) = <Self as clap::CommandFactory>::command().try_get_matches_from(args)
        else {
            return;
        };
        let indices = |name| matches.indices_of(name).into_iter().flatten();
        let files: Vec<_> = indices("ssh_options")
            .zip(&self.ssh_options)
            .filter_map(|(index, option)| is_identity_file(option).then_some(index))
            .collect();
        self.identity_positions = indices("identity")
            .map(|index| files.iter().filter(|file| **file < index).count())
            .collect();
    }

    /// Preserve the order in which dedicated flags and generic `-o`
    /// forwarding options were obtained.
    pub fn record_forwarding_order(&mut self, args: &[String]) {
        use crate::forwarding::ForwardingDirective;

        self.forwarding_order.clear();
        let mut local = 0usize;
        let mut remote = 0usize;
        let mut dynamic = 0usize;
        let mut index = 1usize;
        while index < args.len() {
            let argument = &args[index];
            if argument == "--"
                || self
                    .destination
                    .as_ref()
                    .is_some_and(|destination| destination == argument)
            {
                break;
            }
            let generic_option = if argument == "-o" && index + 1 < args.len() {
                Some((args[index + 1].as_str(), true))
            } else {
                argument.strip_prefix("-o").map(|value| (value, false))
            };
            if let Some((option, consumed_next)) = generic_option
                && let Some(directive) = Self::forwarding_ssh_option(option)
            {
                self.forwarding_order.push(directive);
                index += usize::from(consumed_next) + 1;
                continue;
            }
            let (kind, value, consumed_next) = match argument.as_str() {
                "-L" | "--local-forward" if index + 1 < args.len() => {
                    ("local", args[index + 1].as_str(), true)
                }
                "-R" | "--remote-forward" if index + 1 < args.len() => {
                    ("remote", args[index + 1].as_str(), true)
                }
                "-D" | "--dynamic-forward" if index + 1 < args.len() => {
                    ("dynamic", args[index + 1].as_str(), true)
                }
                value if value.starts_with("--local-forward=") => ("local", &value[16..], false),
                value if value.starts_with("--remote-forward=") => ("remote", &value[17..], false),
                value if value.starts_with("--dynamic-forward=") => {
                    ("dynamic", &value[18..], false)
                }
                value if value.starts_with("-L") && value.len() > 2 => {
                    ("local", &value[2..], false)
                }
                value if value.starts_with("-R") && value.len() > 2 => {
                    ("remote", &value[2..], false)
                }
                value if value.starts_with("-D") && value.len() > 2 => {
                    ("dynamic", &value[2..], false)
                }
                _ => {
                    index += 1;
                    continue;
                }
            };
            let directive = match kind {
                "local"
                    if self
                        .local_forwards
                        .get(local)
                        .is_some_and(|item| item == value) =>
                {
                    local += 1;
                    Some(ForwardingDirective::Local(value.to_string()))
                }
                "remote"
                    if self
                        .remote_forwards
                        .get(remote)
                        .is_some_and(|item| item == value) =>
                {
                    remote += 1;
                    Some(ForwardingDirective::Remote(value.to_string()))
                }
                "dynamic"
                    if self
                        .dynamic_forwards
                        .get(dynamic)
                        .is_some_and(|item| item == value) =>
                {
                    dynamic += 1;
                    Some(ForwardingDirective::Dynamic(value.to_string()))
                }
                _ => None,
            };
            if let Some(directive) = directive {
                self.forwarding_order.push(directive);
            }
            index += usize::from(consumed_next) + 1;
        }
    }

    /// Parse port forwarding specifications into ForwardingType instances
    ///
    /// Returns a Result containing a vector of all parsed forwarding specifications
    /// or an error if any specification is invalid.
    ///
    /// `address_family` is the already-resolved preference (`-4`/`-6` over the
    /// ssh_config `AddressFamily` keyword). It selects the implicit listen
    /// address for `-L` and `-D` specifications that do not name a bind
    /// address; `-R` listens on the server and is unaffected.
    pub fn parse_port_forwards(
        &self,
        address_family: crate::ssh::tokio_client::AddressFamily,
    ) -> Result<Vec<crate::forwarding::ForwardingType>, anyhow::Error> {
        use crate::forwarding::spec::ForwardingSpec;

        let mut forwards = Vec::new();

        // Parse local forwards (-L options)
        for spec in &self.local_forwards {
            let forward = ForwardingSpec::parse_local(spec, address_family)
                .with_context(|| format!("Invalid local forwarding specification: {spec}"))?;
            forwards.push(forward);
        }

        // Parse remote forwards (-R options)
        for spec in &self.remote_forwards {
            let forward = ForwardingSpec::parse_remote(spec)
                .with_context(|| format!("Invalid remote forwarding specification: {spec}"))?;
            forwards.push(forward);
        }

        // Parse dynamic forwards (-D options)
        for spec in &self.dynamic_forwards {
            let forward = ForwardingSpec::parse_dynamic(spec, address_family)
                .with_context(|| format!("Invalid dynamic forwarding specification: {spec}"))?;
            forwards.push(forward);
        }

        Ok(forwards)
    }

    /// Check if any port forwarding options are specified
    pub fn has_port_forwards(&self) -> bool {
        !self.local_forwards.is_empty()
            || !self.remote_forwards.is_empty()
            || !self.dynamic_forwards.is_empty()
    }

    /// Get count of total port forwarding specifications
    pub fn port_forward_count(&self) -> usize {
        self.local_forwards.len() + self.remote_forwards.len() + self.dynamic_forwards.len()
    }
}

fn migration_warning(short: char) -> Option<&'static str> {
    match short {
        'N' => Some(
            "Warning: -N now means 'no remote command' for OpenSSH compatibility; bssh 2.x scripts that used it for output prefixes must use --no-prefix",
        ),
        'f' => Some(
            "Warning: -f now means 'background after authentication' for OpenSSH compatibility; bssh 2.x scripts that used it for host filtering must use --filter",
        ),
        'C' => Some(
            "Warning: -C now enables SSH compression for OpenSSH compatibility; bssh 2.x scripts that selected a cluster must use --cluster",
        ),
        'A' => Some(
            "Warning: -A now enables SSH agent forwarding for OpenSSH compatibility; bssh 2.x scripts that used an agent for authentication must use --use-agent",
        ),
        'S' => Some(
            "Warning: -S now specifies ControlPath for OpenSSH compatibility; bssh 2.x scripts that prompted for sudo credentials must use --sudo-password",
        ),
        'k' => Some(
            "Warning: -k now disables GSSAPI credential forwarding for OpenSSH compatibility; bssh 2.x scripts that stopped on the first failure must use --fail-fast",
        ),
        'b' => Some(
            "Warning: -b now specifies the source bind address for OpenSSH compatibility; bssh 2.x scripts that changed Ctrl+C handling must use --batch",
        ),
        _ => None,
    }
}

fn migration_short_takes_value(short: char) -> bool {
    matches!(
        short,
        'H' | 'i'
            | 'J'
            | 'p'
            | 'E'
            | 'Q'
            | 'L'
            | 'R'
            | 'D'
            | 'o'
            | 'O'
            | 'P'
            | 'S'
            | 'b'
            | 'c'
            | 'e'
            | 'm'
            | 'W'
            | 'F'
    )
}

fn migration_long_takes_value(name: &str) -> bool {
    matches!(
        name,
        "hosts"
            | "filter"
            | "exclude"
            | "cluster"
            | "config"
            | "login"
            | "identity"
            | "jump-host"
            | "parallel"
            | "port"
            | "color"
            | "output-dir"
            | "timeout"
            | "connect-timeout"
            | "server-alive-interval"
            | "server-alive-count-max"
            | "option"
            | "control-command"
            | "control-path"
            | "escape-char"
            | "tag"
            | "bind-address"
            | "cipher"
            | "macs"
            | "stdio-forward"
            | "ssh-config"
            | "query"
            | "local-forward"
            | "remote-forward"
            | "dynamic-forward"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn help_uses_current_user_facing_terms() {
        let help = Cli::command().render_long_help().to_string();

        for internal_reference in ["issue #", "PR #", "/issues/", "/pull/"] {
            assert!(
                !help.contains(internal_reference),
                "help contains internal tracking reference {internal_reference:?}"
            );
        }
        for historical_version in ["v1.0-v1.1", "v1.2+"] {
            assert!(
                !help.contains(historical_version),
                "help describes current behavior using historical version {historical_version:?}"
            );
        }
    }

    #[test]
    fn network_ping_and_nping_parse_the_same_validated_options() {
        for command in ["network-ping", "nping"] {
            let cli = Cli::try_parse_from([
                "bssh",
                "-H",
                "node1",
                command,
                "--count",
                "3",
                "--timeout",
                "1.5",
                "--interval",
                "0.25",
            ])
            .unwrap_or_else(|error| panic!("failed to parse {command}: {error}"));
            assert!(matches!(
                cli.command,
                Some(Commands::NetworkPing {
                    count: 3,
                    timeout: 1.5,
                    interval: 0.25,
                })
            ));
        }
    }

    #[test]
    fn network_ping_rejects_unbounded_or_zero_settings() {
        for args in [
            ["network-ping", "--count", "0"],
            ["network-ping", "--timeout", "0"],
            ["network-ping", "--timeout", "inf"],
            ["network-ping", "--interval", "0.19"],
            ["network-ping", "--interval", "NaN"],
        ] {
            let argv = ["bssh", "-H", "node1", args[0], args[1], args[2]];
            assert!(
                Cli::try_parse_from(argv).is_err(),
                "invalid network-ping arguments were accepted: {argv:?}"
            );
        }
        assert!(
            Cli::try_parse_from(["bssh", "--parallel", "0", "-H", "node1", "network-ping"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["bssh", "--parallel", "4097", "-H", "node1", "network-ping",])
                .is_err()
        );
    }

    #[test]
    fn network_ping_short_flags_do_not_reassign_openssh_c_or_w() {
        let ssh = Cli::try_parse_from(["bssh", "-c", "aes256-ctr", "target"]).unwrap();
        assert_eq!(ssh.cipher.as_deref(), Some("aes256-ctr"));
        assert!(Cli::try_parse_from(["bssh", "-H", "node1", "network-ping", "-c", "1"]).is_err());

        let ssh = Cli::try_parse_from(["bssh", "-W", "localhost:22", "target"]).unwrap();
        assert!(ssh.stdio_forward.is_some());
        assert!(Cli::try_parse_from(["bssh", "-H", "node1", "network-ping", "-W", "1"]).is_err());
    }

    #[test]
    fn network_ping_names_are_known_subcommands() {
        assert!(Cli::is_known_subcommand("network-ping"));
        assert!(Cli::is_known_subcommand("nping"));
    }

    #[test]
    fn identity_flag_is_repeatable_and_preserves_order() {
        let cli =
            Cli::try_parse_from(["bssh", "-i", "first-key", "-i", "second-key", "target"]).unwrap();

        assert_eq!(
            cli.identity,
            [PathBuf::from("first-key"), PathBuf::from("second-key")]
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_order_of_both_kinds_of_identity_options_is_kept() {
        for (line, expected) in [
            ("-i a host", &[][..]),
            ("-i a -oUser=u host", &[]),
            ("-i a -o IdentityFile=none host", &[]),
            ("-i a -o IdentityFile=x host", &[0]),
            ("-oIdentityFile=x -i a host", &[1]),
            ("-vo identityfile=x -ia -p 22 -o User=u -i b host", &[1, 1]),
            ("--identity=a -o IdentityFile=x -i b host -i c", &[0, 1, 1]),
            (
                "-o IdentityFile=none -i a -o IdentityFile=x -i b host",
                &[0, 1],
            ),
        ] {
            let args: Vec<String> = std::iter::once("bssh")
                .chain(line.split(' '))
                .map(str::to_string)
                .collect();
            let mut cli = Cli::try_parse_from(&args).unwrap();
            cli.record_identity_order(&args);
            assert_eq!(cli.identity_positions, expected, "{line}");
        }
        let args = ["bssh", "-o", "IdentityFile x", "-i", "a", "host"].map(str::to_string);
        let mut cli = Cli::try_parse_from(&args).unwrap();
        cli.record_identity_order(&args);
        assert_eq!(cli.identity_positions, [1]);
    }

    #[test]
    fn identity_flag_expands_the_home_directory() {
        let _home = crate::test_helpers::EnvGuard::lock_home();
        let user = nix::unistd::User::from_uid(nix::unistd::getuid());
        let user = user.unwrap().unwrap();
        let of_user = format!("~{}/key", user.name);
        let cli = Cli::try_parse_from([
            "bssh",
            "-i",
            "~/a",
            "-i",
            &of_user,
            "-i",
            "~nobody-has-this-name/b",
            "-i",
            "./~/c",
            "target",
        ]);
        assert_eq!(
            cli.unwrap().identity,
            [
                dirs::home_dir().unwrap().join("a"),
                user.dir.join("key"),
                PathBuf::from("~nobody-has-this-name/b"),
                PathBuf::from("./~/c"),
            ]
        );
    }

    #[test]
    fn port_flag_accepts_only_nonzero_u16_values() {
        for port in ["1", "22", "65535"] {
            let cli = Cli::try_parse_from(["bssh", "-p", port, "target"])
                .unwrap_or_else(|error| panic!("valid port {port} was rejected: {error}"));
            assert_eq!(cli.port, Some(port.parse().unwrap()));
        }

        for port in ["0", "65536", "131073", "2000blah", "blah2000"] {
            assert!(
                Cli::try_parse_from(["bssh", "-p", port, "target"]).is_err(),
                "invalid port {port} was accepted"
            );
        }
    }

    #[test]
    fn ssh_uri_allows_only_an_empty_path() {
        for destination in [
            "ssh://user@example.com:2222",
            "ssh://user@example.com:2222/",
        ] {
            let cli = Cli::try_parse_from(["bssh", destination]).unwrap();
            let parsed = cli.parse_destination_result().unwrap().unwrap();
            assert_eq!(parsed.user, Some("user"));
            assert_eq!(parsed.host, "example.com");
            assert_eq!(parsed.port, Some(2222));
        }

        let cli = Cli::try_parse_from(["bssh", "ssh://user@example.com:2222/command"]).unwrap();
        let error = cli
            .parse_destination_result()
            .expect_err("non-empty SSH URI path must be rejected");
        assert!(error.to_string().contains("paths are not supported"));
    }

    #[test]
    fn multi_server_commands_are_not_parsed_as_ssh_destinations() {
        for arguments in [
            vec!["bssh", "--cluster", "production", "hostname; uptime"],
            vec!["bssh", "-H", "node1", "echo user@host:2200 | cat"],
            vec![
                "bssh",
                "--cluster",
                "production",
                "ssh://user@host:2200/command",
            ],
        ] {
            let cli = Cli::try_parse_from(arguments).unwrap();
            assert!(!cli.is_ssh_mode());
            assert!(cli.parse_destination_result().unwrap().is_none());
            assert_eq!(cli.get_effective_user(), None);
            assert_eq!(cli.get_effective_port(), None);
        }

        let cli = Cli::try_parse_from([
            "bssh",
            "--cluster",
            "production",
            "-l",
            "operator",
            "-p",
            "2200",
            "hostname; uptime",
        ])
        .unwrap();
        assert_eq!(cli.get_effective_user().as_deref(), Some("operator"));
        assert_eq!(cli.get_effective_port(), Some(2200));
        assert_eq!(
            cli.ssh_config_overrides().unwrap(),
            ["User=operator", "Port=2200"]
        );
    }

    #[test]
    fn openssh_tty_flags_accept_repetition_and_last_flag_wins() {
        for (args, expected) in [
            (vec!["bssh", "-t", "target"], (1, false, false)),
            (vec!["bssh", "-tt", "target"], (2, false, false)),
            (vec!["bssh", "-t", "-t", "target"], (2, false, false)),
            (vec!["bssh", "-ttq", "target"], (2, false, true)),
            (vec!["bssh", "-T", "target"], (0, true, false)),
            (vec!["bssh", "-tT", "target"], (0, true, false)),
            (vec!["bssh", "-Tt", "target"], (1, false, false)),
            (vec!["bssh", "-tTt", "target"], (1, false, false)),
        ] {
            let cli = Cli::try_parse_from(&args)
                .unwrap_or_else(|error| panic!("failed to parse {args:?}: {error}"));

            assert_eq!(
                (cli.tty_requests, cli.no_tty, cli.quiet),
                expected,
                "unexpected tty mode for {args:?}"
            );
        }
    }

    #[test]
    fn ssh_option_lookup_is_case_insensitive_and_first_value_wins() {
        let cli = Cli::try_parse_from([
            "bssh",
            "-o",
            "hostkeyalias=first.example.com",
            "-o",
            "HostKeyAlias=final.example.com",
            "target",
        ])
        .unwrap();
        assert_eq!(
            cli.get_ssh_option("HostKeyAlias").as_deref(),
            Some("first.example.com")
        );
    }

    #[test]
    fn openssh_cipher_and_mac_flags_become_high_precedence_config_overrides() {
        let cli = Cli::try_parse_from([
            "bssh",
            "-c",
            "aes128-ctr",
            "-m",
            "hmac-sha2-256",
            "-o",
            "Ciphers=aes256-ctr",
            "target",
        ])
        .unwrap();

        assert_eq!(
            cli.ssh_config_overrides().unwrap(),
            [
                "Ciphers=aes128-ctr",
                "MACs=hmac-sha2-256",
                "Ciphers=aes256-ctr"
            ]
        );
    }

    #[test]
    fn the_escape_character_wins_over_other_settings() {
        for args in [
            &["bssh", "-o", "EscapeChar=%", "-e", "none", "target"][..],
            &["bssh", "-e", "%", "-o", "EscapeChar=^A", "-enone", "target"],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            let overrides = cli.ssh_config_overrides().unwrap();
            assert_eq!(overrides[0], "EscapeChar=none", "{args:?}");
        }
        let cli = Cli::try_parse_from(["bssh", "--escape-char", "-", "target"]).unwrap();
        assert_eq!(cli.ssh_config_overrides().unwrap(), ["EscapeChar=-"]);
    }

    #[test]
    fn destination_user_and_port_become_match_context_overrides() {
        let destination = Cli::try_parse_from(["bssh", "dest-user@example.com:2222"]).unwrap();
        assert_eq!(
            &destination.ssh_config_overrides().unwrap()[..2],
            ["User=dest-user", "Port=2222"]
        );

        let dedicated = Cli::try_parse_from([
            "bssh",
            "-l",
            "flag-user",
            "-p",
            "2200",
            "-o",
            "User=option-user",
            "-o",
            "Port=2300",
            "dest-user@example.com:2222",
        ])
        .unwrap();
        assert_eq!(
            &dedicated.ssh_config_overrides().unwrap()[..4],
            [
                "User=flag-user",
                "Port=2200",
                "User=option-user",
                "Port=2300",
            ]
        );
    }

    #[test]
    fn command_line_proxy_jump_is_canonicalized_before_config_loading() {
        let cli = Cli::try_parse_from([
            "bssh",
            "-J",
            "ssh://jump-user@proxy.example:2200",
            "-o",
            "ProxyJump=ignored.example",
            "target",
        ])
        .unwrap();
        let overrides = cli.ssh_config_overrides().unwrap();
        assert_eq!(
            &overrides[..2],
            [
                "ProxyJump=jump-user@proxy.example:2200",
                "ProxyJump=ignored.example"
            ]
        );

        for args in [
            vec!["bssh", "-J", "bad;proxy", "target"],
            vec!["bssh", "-o", "ProxyJump=bad;proxy", "target"],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert!(cli.ssh_config_overrides().is_err());
        }
    }

    #[test]
    fn unsafe_command_line_token_inputs_are_rejected() {
        for destination in ["bad;host", "user@bad$host", "bad,user"] {
            let cli = Cli::try_parse_from(["bssh", destination]).unwrap();
            assert!(cli.parse_destination_result().is_err(), "{destination}");
        }

        let cli = Cli::try_parse_from(["bssh", "bad;user@target"]).unwrap();
        assert!(cli.ssh_config_overrides().is_err());
        let cli = Cli::try_parse_from(["bssh", "-l", "bad;user", "target"]).unwrap();
        assert!(cli.ssh_config_overrides().is_err());

        for user in ["touch /tmp/pwn", "touch$IFS/tmp/pwn", "touch\\ /tmp/pwn"] {
            let cli = Cli::try_parse_from(["bssh", "-l", user, "target"]).unwrap();
            assert!(cli.ssh_config_overrides().is_err(), "{user:?}");
        }

        let overridden =
            Cli::try_parse_from(["bssh", "-l", "safe-user", "bad;ignored@target"]).unwrap();
        assert_eq!(
            overridden.ssh_config_overrides().unwrap()[0],
            "User=safe-user"
        );
    }

    #[test]
    fn multiplex_flags_preserve_openssh_priority_and_repetition() {
        let once = Cli::try_parse_from([
            "bssh",
            "-M",
            "--control-path",
            "/tmp/bssh-%C",
            "-o",
            "ControlMaster=no",
            "target",
        ])
        .unwrap();
        assert_eq!(once.control_master, 1);
        assert_eq!(
            once.ssh_config_overrides().unwrap(),
            [
                "ControlMaster=yes",
                "ControlPath=/tmp/bssh-%C",
                "ControlMaster=no"
            ]
        );

        let repeated =
            Cli::try_parse_from(["bssh", "-MM", "-Ocheck", "--control-path=/tmp/c", "target"])
                .unwrap();
        assert_eq!(repeated.control_master, 2);
        assert_eq!(repeated.control_command.as_deref(), Some("check"));
        assert_eq!(
            repeated.ssh_config_overrides().unwrap()[0],
            "ControlMaster=ask"
        );

        let proxy =
            Cli::try_parse_from(["bssh", "-Oproxy", "--control-path=/tmp/c", "target"]).unwrap();
        assert_eq!(proxy.control_command.as_deref(), Some("proxy"));

        for command in ["conninfo", "channels"] {
            let cli = Cli::try_parse_from([
                "bssh",
                &format!("-O{command}"),
                "--control-path=/tmp/c",
                "target",
            ])
            .unwrap();
            assert_eq!(cli.control_command.as_deref(), Some(command));
        }

        let repeated_more = Cli::try_parse_from(["bssh", "-MMM", "target"]).unwrap();
        assert_eq!(repeated_more.control_master, 3);
        assert_eq!(
            repeated_more.ssh_config_overrides().unwrap()[0],
            "ControlMaster=ask"
        );
    }

    #[test]
    fn openssh_short_flags_are_distinct_from_displaced_bssh_extensions() {
        let cli = Cli::try_parse_from([
            "bssh",
            "-2NfCAk",
            "-S",
            "/tmp/control-%C",
            "-b127.0.0.2",
            "target",
        ])
        .unwrap();

        assert!(cli.protocol_2);
        assert!(cli.no_remote_command);
        assert!(cli.fork_after_authentication);
        assert!(cli.compression);
        assert!(cli.forward_agent);
        assert!(cli.disable_gssapi_credential_forwarding);
        assert_eq!(
            cli.control_path.as_deref(),
            Some(std::path::Path::new("/tmp/control-%C"))
        );
        assert_eq!(cli.bind_address.as_deref(), Some("127.0.0.2"));
        assert!(cli.filter.is_none());
        assert!(cli.cluster.is_none());
        assert!(!cli.use_agent);
        assert!(!cli.sudo_password);
        assert!(!cli.batch);
        assert!(!cli.no_prefix);
        assert!(!cli.fail_fast);
        assert_eq!(
            cli.ssh_config_overrides().unwrap(),
            [
                "ControlPath=/tmp/control-%C",
                "Compression=yes",
                "ForwardAgent=yes",
                "GSSAPIDelegateCredentials=no",
                "BindAddress=127.0.0.2",
                "ForkAfterAuthentication=yes",
                "SessionType=none",
                "StdinNull=yes",
            ]
        );
    }

    #[test]
    fn displaced_bssh_features_remain_available_by_long_option() {
        let cli = Cli::try_parse_from([
            "bssh",
            "--filter",
            "web*",
            "--cluster",
            "production",
            "--use-agent",
            "--sudo-password",
            "--batch",
            "--no-prefix",
            "--fail-fast",
            "uptime",
        ])
        .unwrap();

        assert_eq!(cli.filter.as_deref(), Some("web*"));
        assert_eq!(cli.cluster.as_deref(), Some("production"));
        assert!(cli.use_agent);
        assert!(cli.sudo_password);
        assert!(cli.batch);
        assert!(cli.no_prefix);
        assert!(cli.fail_fast);
        assert!(!cli.no_remote_command);
        assert!(!cli.fork_after_authentication);
        assert!(!cli.compression);
        assert!(!cli.forward_agent);
        assert!(!cli.disable_gssapi_credential_forwarding);
        assert!(cli.control_path.is_none());
        assert!(cli.bind_address.is_none());
    }

    #[test]
    fn reassigned_short_flags_name_every_long_migration_replacement() {
        let args = [
            "bssh",
            "-NfCAk",
            "-S",
            "/tmp/control",
            "-b127.0.0.2",
            "target",
        ]
        .map(str::to_string);
        let cli = Cli::try_parse_from(&args).unwrap();
        let warnings = cli.short_flag_migration_warnings(&args);

        assert_eq!(warnings.len(), 7);
        for replacement in [
            "--no-prefix",
            "--filter",
            "--cluster",
            "--use-agent",
            "--sudo-password",
            "--fail-fast",
            "--batch",
        ] {
            assert!(
                warnings.iter().any(|warning| warning.contains(replacement)),
                "missing migration replacement {replacement}: {warnings:?}"
            );
        }
    }

    #[test]
    fn migration_scan_ignores_remote_command_short_options() {
        let args = ["bssh", "target", "printf", "-NfCAkSb"].map(str::to_string);
        let cli = Cli::try_parse_from(&args).unwrap();
        assert!(cli.short_flag_migration_warnings(&args).is_empty());
    }

    #[test]
    fn session_type_short_flags_use_the_last_explicit_choice() {
        let none = Cli::try_parse_from(["bssh", "-sN", "target", "sftp"]).unwrap();
        assert!(none.no_remote_command);
        assert!(!none.subsystem);
        assert!(
            none.ssh_config_overrides()
                .unwrap()
                .contains(&"SessionType=none".to_string())
        );

        let subsystem = Cli::try_parse_from(["bssh", "-Ns", "target", "sftp"]).unwrap();
        assert!(!subsystem.no_remote_command);
        assert!(subsystem.subsystem);
        assert!(
            subsystem
                .ssh_config_overrides()
                .unwrap()
                .contains(&"SessionType=subsystem".to_string())
        );
    }

    #[test]
    fn compatibility_flags_parse_repetition_modifiers_and_session_overrides() {
        let cli = Cli::try_parse_from([
            "bssh",
            "-c",
            "aes128-ctr",
            "-c",
            "-aes128-cbc",
            "-m",
            "hmac-sha1",
            "-m",
            "+hmac-sha2-256",
            "-sn",
            "-W[::1]:443",
            "target",
            "sftp",
        ])
        .unwrap();

        assert_eq!(cli.cipher.as_deref(), Some("-aes128-cbc"));
        assert_eq!(cli.macs.as_deref(), Some("+hmac-sha2-256"));
        assert!(cli.subsystem && cli.stdin_null);
        assert_eq!(cli.stdio_forward.as_ref().unwrap().host, "::1");
        assert_eq!(
            cli.ssh_config_overrides().unwrap(),
            [
                "Ciphers=-aes128-cbc",
                "MACs=+hmac-sha2-256",
                "SessionType=subsystem",
                "StdinNull=yes",
            ]
        );
    }

    #[test]
    fn second_option_pass_preserves_hyphen_leading_command_after_double_dash() {
        let argv = ["bssh", "host", "-s", "--", "-literal-command"]
            .map(str::to_string)
            .to_vec();
        let first = Cli::try_parse_from(&argv).unwrap();
        let normalized = crate::cli::normalize_ssh_option_pass(
            &argv,
            first.destination.as_deref().unwrap(),
            first.command_args.len(),
        );
        let parsed = Cli::try_parse_from(normalized).unwrap();
        assert!(parsed.subsystem);
        assert_eq!(parsed.destination.as_deref(), Some("host"));
        assert_eq!(parsed.command_args, ["-literal-command"]);
    }
    #[test]
    fn openssh_cipher_flag_rejects_unsupported_and_empty_policies() {
        for value in ["not-a-supported-cipher", ""] {
            let cli = Cli::try_parse_from(["bssh", "-c", value, "target"]).unwrap();
            let error = crate::ssh::SshConfig::new()
                .apply_cli_options(&cli.ssh_config_overrides().unwrap())
                .expect_err("invalid -c policy must fail closed");
            let message = format!("{error:#}").to_ascii_lowercase();
            assert!(
                message.contains("cipher")
                    && (message.contains("unsupported")
                        || message.contains("at least one valid cipher")
                        || message.contains("requires a value")),
                "unexpected -c error: {message}"
            );
        }
    }

    #[test]
    fn openssh_mac_flag_rejects_unsupported_and_empty_policies() {
        for value in ["not-a-supported-mac", ""] {
            let cli = Cli::try_parse_from(["bssh", "-m", value, "target"]).unwrap();
            let error = crate::ssh::SshConfig::new()
                .apply_cli_options(&cli.ssh_config_overrides().unwrap())
                .expect_err("invalid -m policy must fail closed");
            let message = format!("{error:#}").to_ascii_lowercase();
            assert!(
                message.contains("mac")
                    && (message.contains("unsupported")
                        || message.contains("at least one valid mac")
                        || message.contains("requires a value")),
                "unexpected -m error: {message}"
            );
        }
    }

    /// Every visible option is an entry of the man page with all of its names, and
    /// every entry is an option.
    #[test]
    fn the_man_page_has_all_options() {
        use crate::test_helpers::{man_entries, man_section};
        use clap::CommandFactory;
        use std::collections::BTreeSet;

        let names = |option: &clap::Arg| {
            let short = option.get_short().map(|name| format!("-{name}"));
            let long = option.get_long().map(|name| format!("--{name}"));
            [short, long].into_iter().flatten().collect::<Vec<_>>()
        };
        let mut command = Cli::command();
        command.build();
        let mut expected: BTreeSet<_> = command
            .get_arguments()
            .filter(|option| !option.is_positional() && !option.is_hide_set())
            .map(|option| names(option).join(" "))
            .collect();
        // This one has a parser of its own.
        expected.insert("-G".to_string());

        let options = man_section("OPTIONS");
        let mut found: BTreeSet<_> = man_entries(&options)
            .map(|line| {
                let words = line.split([' ', ',', '"']);
                let names: Vec<_> = words.filter(|word| word.starts_with('-')).collect();
                names.join(" ")
            })
            .collect();
        found.remove("");
        let missing: Vec<_> = expected.difference(&found).collect();
        let unknown: Vec<_> = found.difference(&expected).collect();
        assert!(
            missing.is_empty() && unknown.is_empty(),
            "missing: {missing:?}, unknown: {unknown:?}"
        );

        // The options of a subcommand are in its part of the text.
        let commands = man_section("COMMANDS");
        for subcommand in command.get_subcommands() {
            let name = subcommand.get_name();
            if name == "help" || subcommand.is_hide_set() {
                continue;
            }
            let start = commands
                .find(&format!("\n.TP\n.B {name}"))
                .unwrap_or_else(|| panic!("the man page has no command {name}"));
            let text = &commands[start + 5..];
            let text = &text[..text.find("\n.TP\n").unwrap_or(text.len())];
            for option in subcommand.get_arguments() {
                if option.is_positional() || option.get_id() == "help" || option.is_global_set() {
                    continue;
                }
                for option in names(option) {
                    assert!(text.contains(&option), "{name} {option}");
                }
            }
        }
    }
}
