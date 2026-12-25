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

//! bssh-server binary - SSH server for containers
//!
//! This binary provides a command-line interface for managing the bssh SSH server.

use anyhow::{Context, Result};
use bssh::server::BsshServer;
use bssh::server::audit::AuditConfig;
use bssh::server::config::{ServerFileConfig, generate_config_template, read_config};
use bssh::server::filter::FilterResult;
use bssh::ssh::tokio_client::MIN_RSA_BITS;
use bssh::utils::logging;
use clap::{ArgAction, Parser, Subcommand};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Broadcast SSH Server - A lightweight SSH server for containers
#[derive(Parser, Debug)]
#[command(name = "bssh-server")]
#[command(version)]
#[command(about = "Broadcast SSH Server - A lightweight SSH server for containers", long_about = None)]
struct Cli {
    /// Subcommand to execute
    #[command(subcommand)]
    command: Option<Commands>,

    /// Configuration file path
    #[arg(short, long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Bind address, or a host name
    #[arg(short = 'b', long, global = true, value_name = "ADDR")]
    bind_address: Option<String>,

    /// Port to listen on
    #[arg(short, long, global = true, value_name = "PORT")]
    port: Option<u16>,

    /// Host key file(s)
    #[arg(short = 'k', long = "host-key", global = true, value_name = "FILE")]
    host_keys: Vec<PathBuf>,

    /// Verbosity level (-v, -vv, -vvv)
    #[arg(short, long, action = ArgAction::Count, global = true)]
    verbose: u8,

    /// Has no effect: the server always stays in the foreground
    #[arg(short = 'D', long, global = true)]
    foreground: bool,

    /// PID file path
    #[arg(long, global = true, value_name = "FILE")]
    pid_file: Option<PathBuf>,
}

/// Available subcommands
#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the SSH server (default)
    Run,

    /// Generate a configuration file template
    GenConfig {
        /// Output path (stdout if not specified)
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
    },

    /// Hash a password for configuration
    HashPassword,

    /// Check configuration file for errors
    CheckConfig,

    /// Generate host keys
    GenHostKey {
        /// Key type (ed25519, rsa, mldsa44-ed25519, or mldsa87-p384)
        #[arg(short = 't', long, default_value = "ed25519", value_name = "TYPE")]
        key_type: String,

        /// Output file path
        #[arg(short, long, value_name = "FILE")]
        output: PathBuf,

        /// RSA key bits (only for rsa type)
        #[arg(long, default_value = "4096", value_name = "BITS")]
        bits: u32,

        /// Replace an existing host key without prompting
        #[arg(short = 'y', long = "yes", alias = "force")]
        yes: bool,
    },

    /// Show version and build information
    Version,
}

/// CLI arguments for configuration overrides
#[derive(Debug, Clone)]
pub struct CliArgs {
    pub bind_address: Option<String>,
    pub port: Option<u16>,
    pub host_keys: Vec<PathBuf>,
}

impl From<&Cli> for CliArgs {
    fn from(cli: &Cli) -> Self {
        Self {
            bind_address: cli.bind_address.clone(),
            port: cli.port,
            host_keys: cli.host_keys.clone(),
        }
    }
}

/// How long the end of the program waits for operations on files.
const FILE_GRACE: Duration = Duration::from_secs(3);

/// When the program has to be gone after a signal. `docker stop` kills it after 10
/// seconds.
const END_TIME: Duration = Duration::from_secs(9);

/// When a signal has told the server to end.
static SIGNAL_TIME: OnceLock<Instant> = OnceLock::new();

/// The time for operations on files, if the signal was `since` ago. The end of the
/// connections, which wait for their operations, has used some of it.
fn file_grace(since: Option<Duration>) -> Duration {
    since.map_or(FILE_GRACE, |since| {
        END_TIME.saturating_sub(since).min(FILE_GRACE)
    })
}

fn main() -> Result<()> {
    run_to_end(execute())
}

/// Run `work` to its end. An operation on a file that does not return, for
/// example because the server of a network file system is gone, does not keep the
/// program from ending.
fn run_to_end<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    let runtime = tokio::runtime::Runtime::new().context("Cannot start the runtime")?;
    let result = runtime.block_on(work);
    runtime.shutdown_timeout(file_grace(SIGNAL_TIME.get().map(Instant::elapsed)));
    result
}

async fn execute() -> Result<()> {
    let cli = Cli::parse();

    // Initialize logging based on verbosity
    logging::init_logging_console_only(cli.verbose);

    // Execute the appropriate command
    match cli.command {
        None | Some(Commands::Run) => run_server(&cli).await,
        Some(Commands::GenConfig { output }) => gen_config(output),
        Some(Commands::HashPassword) => hash_password().await,
        Some(Commands::CheckConfig) => check_config(&cli),
        Some(Commands::GenHostKey {
            key_type,
            output,
            bits,
            yes,
        }) => {
            // Only this subcommand stages key files; the server installs its
            // own shutdown handling in run_server.
            bssh::keygen::files::install_interrupt_cleanup()?;
            gen_host_key(&key_type, &output, bits, yes)
        }
        Some(Commands::Version) => show_version(),
    }
}

/// Run the SSH server
async fn run_server(cli: &Cli) -> Result<()> {
    tracing::info!("Starting bssh-server");
    bssh::server::raise_open_file_limit();
    bssh::server::protect_memory();
    bssh::server::keep_little_free_memory();

    let file_config = load_settings(cli)?;
    // The server logs the warnings itself.
    file_config.check().into_result()?;
    let config = file_config.into_server_config();

    tracing::info!(
        address = %config.listen_address,
        host_keys = %config.host_keys.len(),
        "Server configuration loaded"
    );

    // Before anything that a signal could leave behind
    let shutdown_signal = setup_signal_handlers()?;

    // Kept until the end, because it shows that this server runs
    let pid_file = cli.pid_file.as_deref().map(write_pid_file).transpose()?;

    let shutdown_signal = async {
        shutdown_signal.await;
        let _ = SIGNAL_TIME.set(Instant::now());
    };

    // Run server with graceful shutdown
    let server = BsshServer::new(config);
    let result = server.run_until(shutdown_signal).await;
    let result = result.context("Server error");

    if let Some(path) = &cli.pid_file {
        let _ = fs::remove_file(path);
    }
    drop(pid_file);

    tracing::info!("Server stopped");
    result
}

/// Generate a configuration file template
fn gen_config(output: Option<PathBuf>) -> Result<()> {
    let template = generate_config_template();

    if let Some(path) = output {
        #[cfg(unix)]
        {
            use std::fs::OpenOptions;
            use std::os::unix::fs::OpenOptionsExt;

            // Write config file with restrictive permissions (0600)
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)
                .context("Failed to create configuration file")?;

            file.write_all(template.as_bytes())
                .context("Failed to write configuration file")?;
        }

        #[cfg(not(unix))]
        {
            fs::write(&path, &template).context("Failed to write configuration file")?;
        }

        println!("Configuration template written to {}", path.display());
        #[cfg(unix)]
        println!("File permissions set to 0600 (owner read/write only)");
    } else {
        print!("{}", template);
    }

    Ok(())
}

/// Hash a password for configuration
async fn hash_password() -> Result<()> {
    use bssh::security::prompt_secret;
    use bssh::server::auth::hash_password as generate_hash;

    let ask = |prompt| {
        prompt_secret(prompt)
            .context("Cannot read the password from the terminal or the askpass program")
    };
    let password = ask("Enter password: ")?;

    if password.is_empty() {
        anyhow::bail!("Password cannot be empty");
    }

    // Warn about weak passwords (but still allow them)
    if password.len() < 8 {
        println!("\n Warning: Password is shorter than 8 characters.");
        println!("   This is considered weak and may be easily compromised.");
        println!("   Consider using a longer password for better security.\n");
    }

    let confirm = ask("Confirm password: ")?;

    if password != confirm {
        anyhow::bail!("Passwords do not match");
    }

    // Use Argon2id for password hashing (recommended algorithm)
    let hash = generate_hash(&password).context("Failed to hash password")?;

    println!("\nPassword hash (use in configuration):");
    println!("{}", hash);
    println!("\nExample configuration:");
    println!("auth:");
    println!("  methods:");
    println!("    - password");
    println!("  password:");
    println!("    users:");
    println!("      - name: username");
    println!("        password_hash: \"{}\"", hash);
    println!("\nNote: This hash uses Argon2id algorithm (recommended).");
    println!("      bcrypt hashes are also supported for compatibility.");

    Ok(())
}

/// The settings of the file, the environment and the options, unchecked.
fn load_settings(cli: &Cli) -> Result<ServerFileConfig> {
    let mut config = read_config(cli.config.as_deref())?;
    if let Some(name) = &cli.bind_address {
        config.server.bind_address = resolve_bind_address(name)?;
    }
    if let Some(port) = cli.port {
        config.server.port = port;
    }
    if !cli.host_keys.is_empty() {
        config.server.host_keys = cli.host_keys.clone();
    }
    Ok(config)
}

/// The option also takes a host name, whose first address is used.
fn resolve_bind_address(name: &str) -> Result<String> {
    use std::net::{IpAddr, ToSocketAddrs};

    let bare = name.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<IpAddr>().is_ok() {
        return Ok(name.to_string());
    }
    let mut addresses = (name, 0)
        .to_socket_addrs()
        .with_context(|| format!("Cannot resolve the bind address {name}"))?;
    let address = addresses
        .next()
        .with_context(|| format!("The bind address {name} has no address"))?;
    Ok(address.ip().to_string())
}

/// Check the configuration as the start does, and show it
fn check_config(cli: &Cli) -> Result<()> {
    let config = load_settings(cli)?;
    let report = config.check();
    for warning in &report.warnings {
        eprintln!("Warning: {warning}");
    }
    report.into_result()?;

    println!("✓ Configuration is valid\n");
    print!("{}", describe(&config));
    Ok(())
}

/// The values of all settings, without passwords and the values of variables.
fn describe(config: &ServerFileConfig) -> String {
    let limit = |seconds: u64| match seconds {
        0 => "off".to_string(),
        seconds => format!("{seconds}s"),
    };
    let count = |number: usize| match number {
        0 => "no limit".to_string(),
        number => number.to_string(),
    };
    let state = |is_on: bool| if is_on { "enabled" } else { "disabled" };
    let path = |path: &Option<PathBuf>| match path {
        Some(path) => path.display().to_string(),
        None => "none".to_string(),
    };
    let list = |entries: &[String]| match entries {
        [] => "none".to_string(),
        entries => entries.join(", "),
    };
    let (server, auth, security) = (&config.server, &config.auth, &config.security);
    let keys: Vec<_> = server
        .host_keys
        .iter()
        .map(|key| key.display().to_string())
        .collect();
    let methods: Vec<_> = auth
        .methods
        .iter()
        .map(|method| format!("{method:?}"))
        .collect();
    let authorized_keys = match (
        &auth.publickey.authorized_keys_dir,
        &auth.publickey.authorized_keys_pattern,
    ) {
        (Some(dir), _) => dir.join("{user}/authorized_keys").display().to_string(),
        (None, Some(pattern)) => pattern.clone(),
        (None, None) => "/home/{user}/.ssh/authorized_keys".to_string(),
    };
    let users: Vec<_> = auth
        .password
        .users
        .iter()
        .map(|user| user.name.clone())
        .collect();
    let mut variables: Vec<_> = config.shell.env.keys().cloned().collect();
    variables.sort_unstable();
    let scp_root = config.scp.root.clone().or_else(|| config.sftp.root.clone());
    let filter = match (config.filter.enabled, &config.filter.default_action) {
        (false, _) => state(false).to_string(),
        (true, action) => format!(
            "enabled, {} rules, otherwise {}",
            config.filter.rules.len(),
            FilterResult::from(&action.clone().unwrap_or_default())
        ),
    };
    let audit = AuditConfig::from(&config.audit);
    let exporters: Vec<_> = audit.exporters.iter().map(ToString::to_string).collect();
    let audit = match audit.enabled {
        false => state(false).to_string(),
        true => list(&exporters),
    };

    let sections = [
        (
            "Server",
            vec![
                ("Bind address", server.bind_address.clone()),
                ("Port", server.port.to_string()),
                ("Host keys", list(&keys)),
                ("Max connections", count(server.max_connections)),
                ("Time to log in", limit(server.timeout)),
                ("Keepalive interval", limit(server.keepalive_interval)),
                ("Compression", state(server.compression).to_string()),
                (
                    "Maximum packet size",
                    server.maximum_packet_size.to_string(),
                ),
                ("Window size", server.window_size.to_string()),
            ],
        ),
        (
            "Authentication",
            vec![
                ("Methods", list(&methods)),
                ("Authorized keys", authorized_keys),
                ("Users file", path(&auth.password.users_file)),
                ("Users", list(&users)),
            ],
        ),
        (
            "Shell",
            vec![
                ("Default shell", config.shell.default.display().to_string()),
                ("Command timeout", limit(config.shell.command_timeout)),
                ("Environment variables", list(&variables)),
            ],
        ),
        (
            "File transfer",
            vec![
                ("SFTP", state(config.sftp.enabled).to_string()),
                ("SFTP root", path(&config.sftp.root)),
                ("SCP", state(config.scp.enabled).to_string()),
                ("SCP root", path(&scp_root)),
                ("Filter", filter),
                ("Audit log", audit),
            ],
        ),
        (
            "Security",
            vec![
                ("Max auth attempts", security.max_auth_attempts.to_string()),
                ("Auth window", limit(security.auth_window)),
                ("Ban time", limit(security.ban_time)),
                ("Never banned", list(&security.whitelist_ips)),
                (
                    "Max sessions per user",
                    count(security.max_sessions_per_user),
                ),
                (
                    "Max pending logins",
                    format!(
                        "{}, {} per address",
                        security.max_pending_logins, security.max_pending_logins_per_address
                    ),
                ),
                (
                    "Required RSA size",
                    format!("{} bits", security.required_rsa_size.max(MIN_RSA_BITS)),
                ),
                ("Idle timeout", limit(security.idle_timeout)),
                ("Session timeout", limit(security.session_timeout)),
                ("Allowed IPs", list(&security.allowed_ips)),
                ("Blocked IPs", list(&security.blocked_ips)),
            ],
        ),
    ];
    let mut text = String::new();
    for (index, (section, settings)) in sections.into_iter().enumerate() {
        if index > 0 {
            text.push('\n');
        }
        text += &format!("{section}:\n");
        for (name, value) in settings {
            text += &format!("  {name}: {value}\n");
        }
    }
    text
}

/// Decide whether `gen-host-key` may replace the file at `output`.
///
/// A host key is the server's identity, so an existing one is replaced only
/// with `yes` or after an interactive confirmation. Without a terminal there
/// is nobody to ask, so the command fails instead of treating a closed stdin
/// as "no" and exiting 0 (a script would then believe a key was generated).
fn confirm_host_key_overwrite(
    output: &std::path::Path,
    yes: bool,
    interactive: bool,
    input: &mut dyn io::BufRead,
    prompt: &mut dyn Write,
) -> Result<bool> {
    // Refuses symlinks and non-regular files even with `yes`.
    bssh::keygen::files::check_path(output, true)?;
    if !output.exists() {
        return Ok(false);
    }
    if yes {
        return Ok(true);
    }
    if !interactive {
        anyhow::bail!(
            "Host key already exists: {}. Pass -y/--yes to replace it",
            output.display()
        );
    }
    write!(
        prompt,
        "Host key {} already exists. Replacing it changes the server identity and clients will report a host key mismatch. Overwrite? (y/n) ",
        output.display()
    )?;
    prompt.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    if matches!(answer.trim(), "y" | "Y") {
        Ok(true)
    } else {
        anyhow::bail!("Aborted; host key unchanged: {}", output.display())
    }
}

/// Generate SSH host keys
fn gen_host_key(key_type: &str, output: &std::path::Path, bits: u32, yes: bool) -> Result<()> {
    use russh::keys::PrivateKey;
    use ssh_key::LineEnding;
    use std::io::IsTerminal;

    // Decide before generating anything, so RSA keys are not generated for a
    // command that will refuse.
    let overwrite = confirm_host_key_overwrite(
        output,
        yes,
        io::stdin().is_terminal(),
        &mut io::stdin().lock(),
        &mut io::stderr(),
    )?;

    let key_type = key_type.to_lowercase();
    let key = match key_type.as_str() {
        "ed25519" => {
            tracing::info!("Generating Ed25519 host key");
            PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .context("Failed to generate Ed25519 key")?
        }
        "rsa" => {
            tracing::info!(bits, "Generating RSA host key");
            bssh::keygen::rsa::random_key(bits)?
        }
        other => {
            let Some(mldsa_type) = bssh::keygen::mldsa::MlDsaKeyType::from_name(other) else {
                anyhow::bail!(
                    "Unknown key type: {key_type}. Use 'ed25519', 'rsa', 'mldsa44-ed25519', or 'mldsa87-p384'"
                );
            };
            tracing::info!(
                key_type = mldsa_type.name(),
                "Generating ML-DSA composite host key"
            );
            PrivateKey::random(&mut rand::rng(), mldsa_type.algorithm())
                .with_context(|| format!("Failed to generate {} key", mldsa_type.name()))?
        }
    };

    // Stage in a new 0600 file and rename it over the output, so an existing
    // file's permissions never carry over and a symlink is never followed.
    let key_data = key.to_openssh(LineEnding::LF)?;
    bssh::keygen::files::write_private(output, key_data.as_bytes(), overwrite)
        .context("Failed to write host key")?;

    println!("✓ Host key generated: {}", output.display());
    println!("\nAdd this to your configuration file or use -k/--host-key argument:");
    println!("  --host-key {}", output.display());
    println!("\nOr in YAML config:");
    println!("server:");
    println!("  host_keys:");
    println!("    - {}", output.display());

    Ok(())
}

/// Show version and build information
fn show_version() -> Result<()> {
    println!("bssh-server {}", env!("CARGO_PKG_VERSION"));
    println!("Broadcast SSH Server");
    println!();
    println!("A lightweight SSH server for containers");
    println!();
    println!("Homepage: {}", env!("CARGO_PKG_REPOSITORY"));

    Ok(())
}

/// Setup signal handlers for graceful shutdown. The result is done when the
/// server has to end.
#[cfg(unix)]
fn setup_signal_handlers() -> Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};

    let handle = |kind| signal(kind).context("Cannot handle signals");
    let mut interrupt = handle(SignalKind::interrupt())?;
    let mut terminate = handle(SignalKind::terminate())?;
    let mut hangup = handle(SignalKind::hangup())?;
    Ok(async move {
        loop {
            tokio::select! {
                _ = interrupt.recv() => return tracing::info!("Received SIGINT"),
                _ = terminate.recv() => return tracing::info!("Received SIGTERM"),
                // Other servers read their configuration again. Ending this one
                // would cut off everybody's work for that.
                _ = hangup.recv() => tracing::warn!(
                    "Received SIGHUP. Nothing changes: the server reads its configuration \
                     only when it starts"
                ),
            }
        }
    })
}

#[cfg(not(unix))]
fn setup_signal_handlers() -> Result<impl Future<Output = ()>> {
    Ok(async {
        match tokio::signal::ctrl_c().await {
            Ok(()) => tracing::info!("Received Ctrl+C"),
            Err(_) => std::future::pending().await,
        }
    })
}

/// Write the current process ID to a PID file.
///
/// The server keeps the result as long as it runs, because the lock on it tells
/// other instances so. The ID in the file does not: after a crash it may belong
/// to another process, and in a container that starts again even to this one.
#[cfg(unix)]
fn write_pid_file(path: &Path) -> Result<nix::fcntl::Flock<fs::File>> {
    use nix::fcntl::{Flock, FlockArg};
    use std::io::Read as _;

    let mut options = fs::OpenOptions::new();
    let options = options.read(true).write(true).create(true).truncate(false);
    let file = options.open(path);
    let file = file.with_context(|| format!("Cannot open the PID file {}", path.display()))?;
    let mut file = match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
        Ok(file) => file,
        Err((mut file, nix::errno::Errno::EWOULDBLOCK)) => {
            let mut pid = String::new();
            let _ = file.read_to_string(&mut pid);
            anyhow::bail!(
                "Another instance is already running with PID {} (PID file {})",
                pid.trim(),
                path.display()
            );
        }
        Err((_, error)) => {
            return Err(error)
                .with_context(|| format!("Cannot lock the PID file {}", path.display()));
        }
    };
    let pid = std::process::id();
    file.set_len(0)
        .and_then(|()| file.write_all(pid.to_string().as_bytes()))
        .context("Failed to write PID file")?;
    tracing::debug!(path = %path.display(), pid, "PID file written");
    Ok(file)
}

/// Write the current process ID to a PID file.
#[cfg(not(unix))]
fn write_pid_file(path: &Path) -> Result<()> {
    fs::write(path, std::process::id().to_string()).context("Failed to write PID file")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_cli_parsing() {
        use clap::CommandFactory;

        // Verify CLI structure is valid
        Cli::command().debug_assert();

        let help = Cli::command().render_long_help().to_string();
        for internal_reference in ["issue #", "PR #", "/issues/", "/pull/"] {
            assert!(
                !help.contains(internal_reference),
                "help contains internal tracking reference {internal_reference:?}"
            );
        }
    }

    #[test]
    fn test_cli_args_conversion() {
        let cli = Cli {
            command: None,
            config: None,
            bind_address: Some("127.0.0.1".to_string()),
            port: Some(2222),
            host_keys: vec![PathBuf::from("/test/key")],
            verbose: 1,
            foreground: true,
            pid_file: None,
        };

        let args: CliArgs = (&cli).into();
        assert_eq!(args.bind_address, Some("127.0.0.1".to_string()));
        assert_eq!(args.port, Some(2222));
        assert_eq!(args.host_keys.len(), 1);
    }

    #[test]
    fn test_cli_args_conversion_empty() {
        let cli = Cli {
            command: None,
            config: None,
            bind_address: None,
            port: None,
            host_keys: vec![],
            verbose: 0,
            foreground: false,
            pid_file: None,
        };

        let args: CliArgs = (&cli).into();
        assert_eq!(args.bind_address, None);
        assert_eq!(args.port, None);
        assert!(args.host_keys.is_empty());
    }

    #[test]
    fn test_cli_args_conversion_multiple_host_keys() {
        let cli = Cli {
            command: None,
            config: None,
            bind_address: None,
            port: None,
            host_keys: vec![
                PathBuf::from("/test/key1"),
                PathBuf::from("/test/key2"),
                PathBuf::from("/test/key3"),
            ],
            verbose: 0,
            foreground: false,
            pid_file: None,
        };

        let args: CliArgs = (&cli).into();
        assert_eq!(args.host_keys.len(), 3);
    }

    #[test]
    fn test_cli_parsing_with_subcommand() {
        use clap::Parser;

        // Test run subcommand
        let args = Cli::try_parse_from(["bssh-server", "run"]).unwrap();
        assert!(matches!(args.command, Some(Commands::Run)));

        // Test gen-config subcommand
        let args = Cli::try_parse_from(["bssh-server", "gen-config"]).unwrap();
        assert!(matches!(
            args.command,
            Some(Commands::GenConfig { output: None })
        ));

        // Test gen-config with output
        let args =
            Cli::try_parse_from(["bssh-server", "gen-config", "-o", "/tmp/config.yaml"]).unwrap();
        if let Some(Commands::GenConfig { output }) = args.command {
            assert_eq!(output, Some(PathBuf::from("/tmp/config.yaml")));
        } else {
            panic!("Expected GenConfig command");
        }

        // Test hash-password subcommand
        let args = Cli::try_parse_from(["bssh-server", "hash-password"]).unwrap();
        assert!(matches!(args.command, Some(Commands::HashPassword)));

        // Test check-config subcommand
        let args = Cli::try_parse_from(["bssh-server", "check-config"]).unwrap();
        assert!(matches!(args.command, Some(Commands::CheckConfig)));

        // Test version subcommand
        let args = Cli::try_parse_from(["bssh-server", "version"]).unwrap();
        assert!(matches!(args.command, Some(Commands::Version)));
    }

    #[test]
    fn test_cli_parsing_gen_host_key() {
        use clap::Parser;

        // Test gen-host-key with required output
        let args =
            Cli::try_parse_from(["bssh-server", "gen-host-key", "-o", "/tmp/host_key"]).unwrap();
        if let Some(Commands::GenHostKey {
            key_type,
            output,
            bits,
            yes,
        }) = args.command
        {
            assert_eq!(key_type, "ed25519"); // default
            assert_eq!(output, PathBuf::from("/tmp/host_key"));
            assert_eq!(bits, 4096); // default
            assert!(!yes);
        } else {
            panic!("Expected GenHostKey command");
        }

        // Test gen-host-key with all options
        let args = Cli::try_parse_from([
            "bssh-server",
            "gen-host-key",
            "-t",
            "rsa",
            "-o",
            "/tmp/host_key",
            "--bits",
            "2048",
            "-y",
        ])
        .unwrap();
        if let Some(Commands::GenHostKey {
            key_type,
            output,
            bits,
            yes,
        }) = args.command
        {
            assert_eq!(key_type, "rsa");
            assert_eq!(output, PathBuf::from("/tmp/host_key"));
            assert_eq!(bits, 2048);
            assert!(yes);
        } else {
            panic!("Expected GenHostKey command");
        }
    }

    #[test]
    fn test_cli_global_options() {
        use clap::Parser;

        // Test global options
        let args = Cli::try_parse_from([
            "bssh-server",
            "-c",
            "/etc/bssh/config.yaml",
            "-b",
            "192.168.1.1",
            "-p",
            "2222",
            "-k",
            "/etc/bssh/key1",
            "-k",
            "/etc/bssh/key2",
            "-vvv",
            "-D",
            "--pid-file",
            "/var/run/bssh.pid",
            "run",
        ])
        .unwrap();

        assert_eq!(args.config, Some(PathBuf::from("/etc/bssh/config.yaml")));
        assert_eq!(args.bind_address, Some("192.168.1.1".to_string()));
        assert_eq!(args.port, Some(2222));
        assert_eq!(args.host_keys.len(), 2);
        assert_eq!(args.verbose, 3);
        assert!(args.foreground);
        assert_eq!(args.pid_file, Some(PathBuf::from("/var/run/bssh.pid")));
    }

    #[test]
    fn test_gen_config_to_stdout() {
        // gen_config with None output should print to stdout (captured by the function)
        let result = gen_config(None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_gen_config_to_file() {
        let temp_dir = tempdir().unwrap();
        let config_path = temp_dir.path().join("server.yaml");

        let result = gen_config(Some(config_path.clone()));
        assert!(result.is_ok());

        // Verify file was created
        assert!(config_path.exists());

        // Verify file has content
        let content = fs::read_to_string(&config_path).unwrap();
        assert!(!content.is_empty());
        assert!(content.contains("server:"));
        assert!(content.contains("bind_address"));
    }

    #[test]
    #[cfg(unix)]
    fn test_gen_config_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = tempdir().unwrap();
        let config_path = temp_dir.path().join("server.yaml");

        let result = gen_config(Some(config_path.clone()));
        assert!(result.is_ok());

        // Verify file permissions are 0600
        let metadata = fs::metadata(&config_path).unwrap();
        let permissions = metadata.permissions();
        assert_eq!(permissions.mode() & 0o777, 0o600);
    }

    #[test]
    fn test_show_version() {
        let result = show_version();
        assert!(result.is_ok());
    }

    #[test]
    fn test_gen_host_key_ed25519() {
        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("host_key_ed25519");

        let result = gen_host_key("ed25519", &key_path, 4096, false);
        assert!(result.is_ok());

        // Verify file was created
        assert!(key_path.exists());

        // Verify file has OpenSSH key format
        let content = fs::read_to_string(&key_path).unwrap();
        assert!(content.contains("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(content.contains("-----END OPENSSH PRIVATE KEY-----"));
    }

    #[test]
    fn test_cli_gen_host_key_force_alias() {
        use clap::Parser;

        for flag in ["-y", "--yes", "--force"] {
            let args =
                Cli::try_parse_from(["bssh-server", "gen-host-key", "-o", "/tmp/k", flag]).unwrap();
            assert!(matches!(
                args.command,
                Some(Commands::GenHostKey { yes: true, .. })
            ));
        }
    }

    fn decide(
        path: &std::path::Path,
        yes: bool,
        interactive: bool,
        answer: &str,
    ) -> (Result<bool>, String) {
        let mut input = std::io::Cursor::new(answer.as_bytes().to_vec());
        let mut prompt = Vec::new();
        let result = confirm_host_key_overwrite(path, yes, interactive, &mut input, &mut prompt);
        (result, String::from_utf8(prompt).unwrap())
    }

    #[test]
    fn test_gen_host_key_decision() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("missing");
        let existing = dir.path().join("existing");
        fs::write(&existing, "old").unwrap();

        // Missing file: no prompt, no overwrite.
        let (result, prompt) = decide(&missing, false, false, "");
        assert!(!result.unwrap());
        assert!(prompt.is_empty());

        // Existing file with -y: replaced without prompting.
        let (result, prompt) = decide(&existing, true, false, "");
        assert!(result.unwrap());
        assert!(prompt.is_empty());

        // Existing file, no terminal: refused without prompting.
        let (result, prompt) = decide(&existing, false, false, "y\n");
        let message = result.unwrap_err().to_string();
        assert!(message.contains("-y/--yes"), "{message}");
        assert!(message.contains(existing.to_str().unwrap()), "{message}");
        assert!(prompt.is_empty());

        // Terminal: y and Y replace, anything else (and EOF) aborts.
        for answer in ["y\n", "Y\n"] {
            let (result, prompt) = decide(&existing, false, true, answer);
            assert!(result.unwrap());
            assert!(prompt.contains("Overwrite? (y/n)"), "{prompt}");
        }
        for answer in ["n\n", "yes\n", "\n", ""] {
            let (result, _) = decide(&existing, false, true, answer);
            let message = result.unwrap_err().to_string();
            assert!(message.contains("Aborted; host key unchanged"), "{message}");
        }
        assert_eq!(fs::read_to_string(&existing).unwrap(), "old");
    }

    #[test]
    #[cfg(unix)]
    fn test_gen_host_key_refuses_symlink_even_with_yes() {
        let dir = tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path().join("target"), &link).unwrap();
        let (result, _) = decide(&link, true, true, "y\n");
        assert!(result.is_err());
    }

    #[test]
    fn test_gen_host_key_rsa() {
        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("host_key_rsa");

        let result = gen_host_key("rsa", &key_path, 2048, false);
        assert!(result.is_ok());

        // Verify file was created
        assert!(key_path.exists());

        // Verify file has OpenSSH key format
        let content = fs::read_to_string(&key_path).unwrap();
        assert!(content.contains("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(content.contains("-----END OPENSSH PRIVATE KEY-----"));
    }

    #[test]
    fn test_gen_host_key_invalid_type() {
        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("host_key_invalid");

        let result = gen_host_key("dsa", &key_path, 4096, false);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Unknown key type"));
    }

    #[test]
    fn test_gen_host_key_rsa_small_bits() {
        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("host_key_rsa_small");

        let result = gen_host_key("rsa", &key_path, 1024, false);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("RSA key size must be at least 2048")
        );
    }

    #[test]
    #[cfg(unix)]
    fn test_gen_host_key_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = tempdir().unwrap();
        let key_path = temp_dir.path().join("host_key_ed25519");

        let result = gen_host_key("ed25519", &key_path, 4096, false);
        assert!(result.is_ok());

        // Verify file permissions are 0600
        let metadata = fs::metadata(&key_path).unwrap();
        let permissions = metadata.permissions();
        assert_eq!(permissions.mode() & 0o777, 0o600);
    }

    #[test]
    fn test_gen_host_key_case_insensitive() {
        let temp_dir = tempdir().unwrap();

        // Test uppercase
        let key_path = temp_dir.path().join("host_key_ED25519");
        let result = gen_host_key("ED25519", &key_path, 4096, false);
        assert!(result.is_ok());

        // Test mixed case
        let key_path = temp_dir.path().join("host_key_mixed_case");
        let result = gen_host_key("Ed25519", &key_path, 4096, false);
        assert!(result.is_ok());

        // Test RSA uppercase
        let key_path = temp_dir.path().join("host_key_rsa_upper");
        let result = gen_host_key("RSA", &key_path, 2048, false);
        assert!(result.is_ok());
    }

    /// What is in the file does not matter, only whether an instance holds it.
    #[test]
    #[cfg(unix)]
    fn a_pid_file_has_one_owner() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("test.pid");
        let own = std::process::id().to_string();
        // Process 1 runs, but is no instance.
        for before in [
            None,
            Some("999999999"),
            Some("1"),
            Some(&*own),
            Some("no-pid"),
        ] {
            if let Some(before) = before {
                fs::write(&path, before).unwrap();
            }
            let file = write_pid_file(&path).unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), own);
            let error = write_pid_file(&path).unwrap_err().to_string();
            assert!(
                error.contains(&format!("running with PID {own}")),
                "{error}"
            );
            drop(file);
        }
    }

    #[test]
    fn test_default_command_is_run() {
        use clap::Parser;

        // No subcommand should default to run behavior
        let args = Cli::try_parse_from(["bssh-server"]).unwrap();
        assert!(args.command.is_none());
        // In main(), None is treated the same as Some(Commands::Run)
    }

    #[test]
    fn the_end_of_the_program_has_one_limit() {
        for (since, expected) in [(0, 3000), (6000, 3000), (8500, 500), (12_000, 0)] {
            let grace = file_grace(Some(Duration::from_millis(since)));
            assert_eq!(grace, Duration::from_millis(expected), "{since}");
        }
        assert_eq!(file_grace(None), FILE_GRACE);
    }

    #[test]
    fn an_operation_that_does_not_return_does_not_keep_the_program() {
        use std::sync::mpsc;
        let (release, wait) = mpsc::channel::<()>();
        let (end, has_ended) = mpsc::channel();
        std::thread::spawn(move || {
            let (start, has_started) = tokio::sync::oneshot::channel();
            let result = run_to_end(async {
                tokio::task::spawn_blocking(move || {
                    start.send(()).unwrap();
                    wait.recv()
                });
                has_started.await?;
                Ok(1)
            });
            end.send(result).unwrap();
        });
        let result = has_ended.recv_timeout(Duration::from_secs(60));
        assert_eq!(result.expect("the program does not end").unwrap(), 1);
        drop(release);
    }
}
