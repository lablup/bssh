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

use std::io::IsTerminal;
use std::process::ExitCode;

use anyhow::Result;
use bssh::cli::{
    Cli, Commands, PdshCli, has_pdsh_compat_flag, is_pdsh_compat_mode, remove_pdsh_compat_flag,
    unknown_option_message, warn_about_pdsh_compat_variable,
};
use bssh::commands::ping::PING_SSH_LEVEL_FAILURE;
use bssh::hostlist;
use bssh::utils::diagnostics::printable;
use bssh::utils::interruption;
use bssh::utils::logging::init_logging_console_only;
use clap::Parser;
use glob::Pattern;

mod app;

#[cfg(unix)]
use app::background;
#[cfg(unix)]
use app::dispatcher::requires_background_supervision;
use app::{
    background::BackgroundWorker,
    cache::handle_cache_stats,
    config_dump::handle_config_dump,
    dispatcher::{dispatch_command_with_background, warn_unsupported_ssh_options},
    initialization::{AppContext, initialize_app},
    query::{handle_query, is_supported_query},
    utils::show_usage,
};

/// Main entry point for bssh
///
/// Supports three modes of operation:
/// 1. Standard bssh CLI mode
/// 2. pdsh compatibility mode (via symlink, env var, or --pdsh-compat flag)
/// 3. SSH compatibility mode (single host)
#[tokio::main]
async fn main() -> ExitCode {
    bssh::utils::descriptors::keep_from_children();
    bssh::utils::diagnostics::allow_leaving_workers();
    let result = run().await;
    // The end of the runtime waits for a last message without a limit.
    #[cfg(unix)]
    bssh::utils::diagnostics::restore_ctrl_c();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            report(&error);
            u8::try_from(interruption::exit_code(1)).map_or(ExitCode::FAILURE, ExitCode::from)
        }
    }
}

/// Show an error as anyhow's `Termination` impl does. Parts of it may come from a
/// server.
fn report(error: &anyhow::Error) {
    bssh::diagnosticln!("Error: {}", printable(&format!("{error:?}")));
}

async fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();

    // Check for pdsh compatibility mode
    // Priority: env var / binary name > --pdsh-compat flag
    let pdsh_mode = is_pdsh_compat_mode() || has_pdsh_compat_flag(&args);

    if pdsh_mode {
        return run_pdsh_mode(&args).await;
    }

    // Raw dispatch is required before Clap so SSH destinations named like
    // bssh subcommands remain destinations. It also guarantees SSH-style
    // error status and diagnostic routing for all `-G` parse failures.
    if bssh::cli::SshDumpInvocation::requests_config_dump(&args) {
        if let Some(path) = bssh::cli::SshDumpInvocation::diagnostic_file(&args)
            && let Err(error) = bssh::utils::diagnostics::set_log_file(&path)
        {
            report(&error);
            std::process::exit(255);
        }
        let invocation = match bssh::cli::SshDumpInvocation::from_argv(&args) {
            Ok(invocation) => invocation,
            Err(error) => {
                report(&error);
                std::process::exit(255);
            }
        };
        if invocation.version {
            eprintln!("bssh_{}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        if let Some(query) = invocation.query.as_deref() {
            if !is_supported_query(query) {
                bssh::diagnosticln!("Unsupported query \"{query}\"");
                std::process::exit(255);
            }
            handle_query(query);
            return Ok(());
        }
        warn_about_pdsh_compat_variable();
        if let Err(error) = handle_config_dump(&invocation).await {
            report(&error);
            std::process::exit(255);
        }
        return Ok(());
    }

    // Standard bssh mode
    run_bssh_mode(&args).await
}

/// Run the dispatcher and translate its result into the process exit status.
///
/// This is the single place where a command-level exit code becomes a process
/// exit code. `dispatch_command` returns the code instead of exiting itself, so
/// the mapping stays in one place instead of being scattered across command
/// implementations.
async fn dispatch_and_exit(
    cli: &Cli,
    ctx: &AppContext,
    background_worker: Option<&BackgroundWorker>,
) -> Result<()> {
    match dispatch_command_with_background(cli, ctx, background_worker).await {
        // Returning would wait for the thread that reads standard input, until a
        // key is pressed.
        Ok(exit_code) => std::process::exit(interruption::exit_code(exit_code)),
        Err(e) => Err(map_hard_failure(&cli.command, cli.is_ssh_mode(), e)),
    }
}

/// Apply the connectivity-check exit code contract to a hard failure.
///
/// `ping` and `network-ping` report 255 whenever bssh itself failed rather than
/// a remote host: a configuration file that could not be loaded, a host list
/// that resolved to nothing, or any error raised before the connectivity check
/// could produce a per-host tally. It keeps a setup failure distinct from the
/// exit code 1 that means "some hosts answered and some did not".
///
/// Typed SSH client failures use OpenSSH's exit status 255. Local validation,
/// configuration, and other subcommand failures retain the generic exit status 1.
fn is_ssh_client_failure(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<bssh::ssh::tokio_client::Error>()
            .is_some_and(bssh::ssh::tokio_client::Error::is_ssh_client_failure)
    })
}

fn map_hard_failure(
    command: &Option<Commands>,
    ssh_mode: bool,
    error: anyhow::Error,
) -> anyhow::Error {
    if matches!(command, Some(Commands::Ping | Commands::NetworkPing { .. })) {
        report(&error);
        std::process::exit(interruption::exit_code(PING_SSH_LEVEL_FAILURE));
    }

    let is_session = ssh_mode || matches!(command, Some(Commands::Interactive { .. }));
    if is_session && is_ssh_client_failure(&error) {
        bssh::diagnosticln!("{}", printable(&format!("{error:#}")));
        std::process::exit(interruption::exit_code(255));
    }

    error
}

/// Run in pdsh compatibility mode
///
/// Parses pdsh-style arguments and converts them to bssh CLI options.
async fn run_pdsh_mode(args: &[String]) -> Result<()> {
    // Remove --pdsh-compat flag if present (pdsh parser doesn't know it)
    let filtered_args = if has_pdsh_compat_flag(args) {
        remove_pdsh_compat_flag(args)
    } else {
        args.to_vec()
    };

    // Parse pdsh-style arguments
    warn_about_pdsh_compat_variable();
    let pdsh_cli = PdshCli::try_parse_args(&filtered_args).unwrap_or_else(|error| {
        if let Some(message) = unknown_option_message(&error) {
            bssh::diagnosticln!("Error: {message}");
        } else {
            let _ = error.print();
        }
        // pdsh ends with 1 for every wrong command line. Help is no error.
        std::process::exit(i32::from(error.use_stderr()));
    });

    // Handle query mode (-q): show hosts and exit
    if pdsh_cli.is_query_mode() {
        return handle_pdsh_query_mode(&pdsh_cli).await;
    }

    // Convert to bssh CLI
    let mut cli = pdsh_cli.to_bssh_cli();
    bssh::ui::configure_color(cli.color);

    // Check if we have hosts
    if cli.hosts.is_none() {
        bssh::diagnosticln!("Error: No hosts specified. Use -w to specify target hosts.");
        bssh::diagnosticln!("Usage: pdsh -w hosts command");
        std::process::exit(1);
    }

    // Check if we have a command (unless in query mode)
    if cli.command_args.is_empty() {
        bssh::diagnosticln!("Error: No command specified.");
        bssh::diagnosticln!("Usage: pdsh -w hosts command");
        std::process::exit(1);
    }

    // Initialize and run
    let ctx = initialize_app(&mut cli, args).await?;
    warn_unsupported_ssh_options(&cli, &ctx);
    dispatch_and_exit(&cli, &ctx, None).await
}

/// Handle pdsh query mode (-q)
///
/// Shows the list of hosts that would be targeted and exits.
/// Supports hostlist expression expansion (e.g., node[1-5], rack[1-2]-node[1-3])
/// Uses the same glob pattern matching as the standard --exclude option
/// for consistency.
async fn handle_pdsh_query_mode(pdsh_cli: &PdshCli) -> Result<()> {
    if let Some(ref hosts_str) = pdsh_cli.hosts {
        // Expand hostlist expressions (e.g., node[1-5], rack[1-2]-node[1-3])
        let hosts: Vec<String> = hostlist::expand_host_specs(hosts_str)
            .map_err(|e| anyhow::anyhow!("Failed to expand host expression: {e}"))?;

        // Process exclusion patterns (supports both glob patterns and hostlist expressions)
        let (expanded_exclusions, glob_exclusions): (Vec<String>, Vec<Pattern>) = if let Some(
            ref exclude_str,
        ) =
            pdsh_cli.exclude
        {
            let mut expanded = Vec::new();
            let mut globs = Vec::new();

            let parts: Vec<_> = exclude_str.split(',').map(str::to_string).collect();
            for pattern in &hostlist::rejoin_brackets(&parts) {
                let pattern = pattern.trim();
                // Security: Validate pattern length
                const MAX_PATTERN_LENGTH: usize = 256;
                if pattern.len() > MAX_PATTERN_LENGTH {
                    anyhow::bail!(
                        "Exclusion pattern too long (max {MAX_PATTERN_LENGTH} characters)"
                    );
                }

                // Security: Skip empty patterns
                if pattern.is_empty() {
                    continue;
                }

                // Check if it's a hostlist expression (contains numeric range brackets)
                if hostlist::is_hostlist_expression(pattern) {
                    // Expand hostlist expression
                    let expanded_hosts = hostlist::expand_host_specs(pattern)
                        .map_err(|e| anyhow::anyhow!("Failed to expand exclusion pattern: {e}"))?;
                    expanded.extend(expanded_hosts);
                } else {
                    // Security: Prevent excessive wildcards for glob patterns
                    let wildcard_count = pattern.chars().filter(|c| *c == '*' || *c == '?').count();
                    const MAX_WILDCARDS: usize = 10;
                    if wildcard_count > MAX_WILDCARDS {
                        anyhow::bail!(
                            "Exclusion pattern contains too many wildcards (max {MAX_WILDCARDS})"
                        );
                    }

                    // Compile the glob pattern
                    match Pattern::new(pattern) {
                        Ok(p) => globs.push(p),
                        Err(_) => {
                            anyhow::bail!("Invalid exclusion pattern: {pattern}");
                        }
                    }
                }
            }
            (expanded, globs)
        } else {
            (Vec::new(), Vec::new())
        };

        // Create a set for O(1) lookup of expanded exclusions
        let exclusion_set: std::collections::HashSet<&str> =
            expanded_exclusions.iter().map(|s| s.as_str()).collect();

        // Filter and display hosts
        for host in &hosts {
            // Check if host is in the expanded exclusion set
            let is_excluded_by_hostlist = exclusion_set.contains(host.as_str());

            // Check if host matches any glob exclusion pattern
            let is_excluded_by_glob = glob_exclusions.iter().any(|pattern| {
                // For patterns without wildcards, also do exact/contains matching
                // (consistent with exclude_nodes in app/nodes.rs)
                let pattern_str = pattern.as_str();
                if !pattern_str.contains('*')
                    && !pattern_str.contains('?')
                    && !pattern_str.contains('[')
                {
                    host == pattern_str || host.contains(pattern_str)
                } else {
                    pattern.matches(host)
                }
            });

            if !is_excluded_by_hostlist && !is_excluded_by_glob {
                println!("{host}");
            }
        }
    } else {
        bssh::diagnosticln!("Error: No hosts specified for query mode.");
        bssh::diagnosticln!("Usage: pdsh -w hosts -q");
        std::process::exit(1);
    }

    Ok(())
}

/// Run in standard bssh mode
async fn run_bssh_mode(args: &[String]) -> Result<()> {
    // Check if no arguments were provided
    if args.len() == 1 {
        // Show concise usage when no arguments provided (like SSH)
        show_usage();
        std::process::exit(0);
    }

    let mut cli = Cli::parse_from(args);
    let effective_args = if cli.is_ssh_mode() {
        bssh::cli::normalize_ssh_option_pass(
            args,
            cli.destination.as_deref().unwrap_or_default(),
            cli.command_args.len(),
        )
    } else {
        args.to_vec()
    };
    if effective_args != args {
        cli = Cli::parse_from(&effective_args);
    }
    bssh::utils::diagnostics::set_quiet_warnings(cli.quiet);
    let background_worker = BackgroundWorker::from_environment()?;
    // Migration notices are human-facing. Keep redirected stderr and `-E`
    // logs byte-transparent for OpenSSH-compatible scripts and protocols.
    if background_worker.is_none() && cli.log_file.is_none() && std::io::stderr().is_terminal() {
        for warning in cli.short_flag_migration_warnings(&effective_args) {
            bssh::warningln!("{warning}");
        }
    }
    bssh::ui::configure_color(cli.color);

    if cli.version {
        eprintln!("bssh_{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    if let Some(path) = &cli.log_file {
        bssh::utils::diagnostics::set_log_file(path)?;
    }

    if background_worker.is_none() {
        warn_about_pdsh_compat_variable();
    }

    // Handle SSH query option (-Q)
    if let Some(ref query) = cli.query {
        handle_query(query);
        return Ok(());
    }

    // Handle list command first (doesn't need initialization)
    if matches!(cli.command, Some(Commands::List))
        || (cli.is_multi_server_mode() && cli.destination.as_deref() == Some("list"))
    {
        if cli.verbose > 0 {
            init_logging_console_only(cli.verbose);
        }
        let config = bssh::config::Config::load_with_priority(cli.config.as_deref()).await?;
        bssh::commands::list::list_clusters(&config);
        return Ok(());
    }

    // Handle cache-stats command (doesn't need full initialization)
    if let Some(Commands::CacheStats {
        detailed,
        clear,
        maintain,
    }) = &cli.command
    {
        handle_cache_stats(*detailed, *clear, *maintain).await;
        return Ok(());
    }

    #[cfg(not(unix))]
    if cli.is_ssh_mode() && cli.fork_after_authentication {
        anyhow::bail!("-f background-after-authentication currently requires Unix");
    }

    // Initialize the application and load all configurations. A failure here is
    // a pre-connection failure, which `ping` reports as 255.
    // The parent of a background worker has already printed all warnings.
    bssh::utils::diagnostics::set_quiet_warnings(cli.quiet || background_worker.is_some());
    let init_result = initialize_app(&mut cli, &effective_args).await;
    bssh::utils::diagnostics::set_quiet_warnings(cli.quiet);
    let ctx = match init_result {
        Ok(ctx) => ctx,
        Err(e) => return Err(map_hard_failure(&cli.command, cli.is_ssh_mode(), e)),
    };

    if background_worker.is_none() {
        warn_unsupported_ssh_options(&cli, &ctx);
    }

    // Re-execute only invocations that may actually detach. This decision is
    // made after effective ssh_config resolution so config-only
    // ForkAfterAuthentication and ControlPersist remain supported, while
    // ordinary commands and subsystem transports retain their original
    // single-process stdio and latency characteristics.
    #[cfg(unix)]
    if background_worker.is_none() && requires_background_supervision(&cli, &ctx)? {
        let exit_code = background::supervise(&effective_args, &ctx.ssh_config.exec_results())
            .await
            .map_err(|error| map_hard_failure(&cli.command, true, error))?;
        std::process::exit(exit_code);
    }

    // Dispatch to the appropriate command handler
    dispatch_and_exit(&cli, &ctx, background_worker.as_ref()).await
}

#[cfg(all(test, unix))]
mod tests {
    use bssh::utils::diagnostics::restore_ctrl_c;
    use nix::sys::signal::{SigHandler, Signal, signal};

    #[tokio::test]
    async fn ctrl_c_has_its_default_action_at_the_end() {
        // SAFETY: neither action runs code of this process.
        let set = |action| unsafe { signal(Signal::SIGINT, action) }.unwrap();

        let interrupt = tokio::signal::unix::SignalKind::interrupt();
        let _listener = tokio::signal::unix::signal(interrupt).unwrap();
        restore_ctrl_c();
        assert!(matches!(set(SigHandler::SigIgn), SigHandler::SigDfl));

        restore_ctrl_c();
        assert!(matches!(set(SigHandler::SigDfl), SigHandler::SigIgn));
    }
}
