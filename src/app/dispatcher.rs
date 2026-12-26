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

//! Command dispatcher for routing CLI commands to their implementations

use anyhow::{Context, Result};
use bssh::utils::diagnostics::write_answer;
use bssh::{
    cli::{Cli, Commands},
    commands::{
        download::download_file,
        exec::{ExecuteCommandParams, execute_command, keep_failure},
        interactive::InteractiveCommand,
        list::list_clusters,
        network_ping::network_ping_nodes,
        ping::ping_nodes_with_batch_mode,
        upload::{FileTransferParams, upload_file},
    },
    config::InteractiveMode,
    diagnosticln as eprintln,
    node::Node,
    pty::PtyConfig,
    security::{Password, get_password, get_sudo_password},
    ssh::{
        CliTtyMode, LEFT_SESSION_STATUS, SessionPolicy, SessionRequest, SshClient,
        TIMED_OUT_STATUS, TimeLimit, TimedOut,
        client::ConnectionConfig,
        control::{
            AttachOutcome, ControlCommand, ControlPathContext, ControlPathState, ControlPolicy,
            ControlResponseKind, PreparedSession, Refusal, SessionOpenRequest,
            attach_session_within, connect_control_socket, expand_control_path,
            prepare_attached_session, probe_control_socket, remove_stale_control_socket,
            send_control_command,
            start_control_master_with_bootstrap_session_and_forwarding_policy,
        },
        tokens::last_jump_host,
        tokio_client::{AddressFamily, SshConnectionConfigResolver},
    },
};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::background::{BackgroundEvent, BackgroundWorker, KeptOutput};
#[cfg(target_os = "macos")]
use super::initialization::determine_use_keychain;
use super::initialization::{AppContext, determine_ssh_key_path};
use super::utils::format_duration;

/// Exit code for a subcommand that completed without a per-host failure to
/// report.
const EXIT_SUCCESS: i32 = 0;

/// What OpenSSH ends with after an error of its own, and if the user left the
/// session or lost the connection.
const SSH_CLIENT_FAILURE: i32 = 255;

/// Build an SSH connection config resolver with keepalive, compression, and
/// address family settings.
/// Precedence: CLI > SSH config > YAML config > defaults.
/// `Compression` has no CLI or YAML override; it is read from ssh_config only.
/// `AddressFamily` has no YAML override; `-4`/`-6` beat the ssh_config keyword,
/// which beats the `any` default.
fn build_ssh_connection_config_resolver(
    cli: &Cli,
    ctx: &AppContext,
    cluster_name: Option<&str>,
) -> SshConnectionConfigResolver {
    SshConnectionConfigResolver::new()
        .with_ssh_config(Some(ctx.ssh_config.clone()))
        .with_cli_identity_files(cli.identity.clone())
        .with_cli_identity_positions(cli.identity_positions.clone())
        .with_cli_keepalive_interval(cli.server_alive_interval)
        .with_cli_keepalive_max(cli.server_alive_count_max)
        .with_yaml_keepalive_interval(ctx.config.get_server_alive_interval(cluster_name))
        .with_yaml_keepalive_max(ctx.config.get_server_alive_count_max(cluster_name))
        .with_cli_address_family(AddressFamily::from_flags(cli.ipv4, cli.ipv6))
        .with_cli_quiet(cli.quiet)
        .with_cli_compression(cli.compression)
        .with_cli_strict_host_key_checking(cli.strict_host_key_checking)
        .with_cli_proxy_jump(cli.jump_hosts.clone())
        .with_cli_forwarding_order(cli.forwarding_order.clone())
        .with_cli_forwardings(
            cli.local_forwards.clone(),
            cli.remote_forwards.clone(),
            cli.dynamic_forwards.clone(),
        )
        .with_stdio_forward(cli.stdio_forward.is_some())
}

/// Evaluate the ssh_config of all targets and their jump hosts. An error ends the
/// run before the first connection.
pub(super) async fn evaluate_ssh_config(cli: &Cli, ctx: &AppContext) -> Result<()> {
    build_ssh_connection_config_resolver(
        cli,
        ctx,
        ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
    )
    .evaluate_hosts(&ctx.nodes)
    .await
}

/// Warn once about ssh_config options that apply to a target or one of its
/// jump hosts but have no runtime behavior.
///
/// This runs before any connection so the warnings never interleave with remote
/// output or the TUI. The caller skips it in a re-executed background worker,
/// whose parent has already reported.
pub fn warn_unsupported_ssh_options(cli: &Cli, ctx: &AppContext) {
    build_ssh_connection_config_resolver(
        cli,
        ctx,
        ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
    )
    .warn_unsupported_options(ctx.nodes.iter());
}

#[derive(Debug, Clone)]
struct ResolvedControlInvocation {
    policy: ControlPolicy,
    path: PathBuf,
    fork_after_authentication: bool,
    session_policy: SessionPolicy,
    session_request: SessionOpenRequest,
    time_limit: Option<TimeLimit>,
    forwarding_directives: Vec<bssh::forwarding::ForwardingDirective>,
    permit_remote_open: Vec<String>,
    address_family: AddressFamily,
    jump_spec: Option<String>,
    quiet_notifications: bool,
    /// The option that takes effect only on a connection of its own, if any.
    own_connection_for: Option<&'static str>,
}

/// What came of looking for a running control master.
enum ExistingMaster {
    /// It did everything, and this is the exit code.
    Finished(i32),
    /// None answers at the control path.
    Missing,
    /// There is one, but this run has to connect for itself.
    Unsuitable,
    /// It cannot take one more session. LocalCommand has run.
    Refused,
}

/// Which option rules out the shared connection of a control master, because
/// the control protocol has no counterpart for it.
///
/// All but the first do nothing without a command, also on a connection of their
/// own.
fn option_that_needs_own_connection(cli: &Cli, request: &SessionRequest) -> Option<&'static str> {
    if cli.stdio_forward.is_some() {
        return Some("-W");
    }
    if matches!(request, SessionRequest::Shell | SessionRequest::None) {
        return None;
    }
    if cli.sudo_password {
        Some("--sudo-password")
    } else if cli.output_dir.is_some() {
        Some("--output-dir")
    } else {
        None
    }
}

/// How long a session that can use a control master may take. A shell has no
/// limit, and neither has what goes on in the background.
///
/// The limit without any setting is only for connections of their own.
fn session_time_limit(
    cli: &Cli,
    ctx: &AppContext,
    node: &Node,
    request: &SessionRequest,
    is_in_background: bool,
) -> Option<TimeLimit> {
    if is_in_background || matches!(request, SessionRequest::Shell | SessionRequest::None) {
        return None;
    }
    let cluster = ctx.cluster_name.as_deref().or(cli.cluster.as_deref());
    let seconds = cli.timeout.or_else(|| ctx.config.get_timeout(cluster));
    TimeLimit::new(seconds, &node.host, node.port)
}

/// Nothing in the foreground is left that could end the command.
fn warn_about_timeout_in_background(cli: &Cli) {
    if cli.timeout.is_some_and(|seconds| seconds > 0) {
        eprintln!("Warning: --timeout has no effect with -f and will be ignored");
    }
}

#[derive(Debug, Clone)]
struct ResolvedDirectSession {
    policy: SessionPolicy,
    fork_after_authentication: bool,
    time_limit: Option<TimeLimit>,
    jump_spec: Option<String>,
}

fn resolve_direct_session(
    cli: &Cli,
    ctx: &AppContext,
    command: &str,
) -> Result<ResolvedDirectSession> {
    let node = ctx
        .nodes
        .first()
        .context("SSH session requires a destination node")?;
    let effective = ctx.ssh_config.find_node_config(node);
    let resolver = build_ssh_connection_config_resolver(
        cli,
        ctx,
        ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
    );
    let resolved_connection = resolver.resolve_for_node(node);
    let jump_spec = resolved_connection
        .jump_hosts_for_tokens()
        .map(str::to_string);
    let mut policy = SessionPolicy::resolve_with_jump_spec(
        &effective,
        node,
        (!command.is_empty()).then_some(command),
        cli_tty_mode(cli),
        std::io::stdin().is_terminal(),
        jump_spec.as_deref(),
    )?;
    let fork_after_authentication = forks_after_authentication(cli, &effective);
    if fork_after_authentication {
        anyhow::ensure!(
            !matches!(policy.request, SessionRequest::Shell),
            "Cannot fork into background without a command to execute"
        );
        // ForkAfterAuthentication has the same remote-input semantics as -n,
        // including when it came from ssh_config rather than the CLI.
        policy.stdin_null = true;
        policy.request_pty = false;
    }
    let time_limit = session_time_limit(cli, ctx, node, &policy.request, fork_after_authentication);
    Ok(ResolvedDirectSession {
        policy,
        fork_after_authentication,
        time_limit,
        jump_spec,
    })
}

fn resolve_control_invocation(
    cli: &Cli,
    ctx: &AppContext,
    command: &str,
) -> Result<Option<ResolvedControlInvocation>> {
    if !cli.is_ssh_mode() || ctx.nodes.len() != 1 {
        anyhow::ensure!(
            cli.control_command.is_none(),
            "-O requires exactly one SSH destination"
        );
        return Ok(None);
    }
    anyhow::ensure!(
        cli.stdio_forward.is_none() || (cli.control_master == 0 && cli.control_command.is_none()),
        "-W cannot be combined with connection multiplexing"
    );
    let node = ctx
        .nodes
        .first()
        .context("Connection multiplexing requires an SSH destination")?;
    let effective = ctx.ssh_config.find_node_config(node);
    let policy = ControlPolicy::from_raw(
        effective.control_master.as_deref(),
        effective.control_path.as_deref(),
        effective.control_persist.as_deref(),
    )?;
    let Some(template) = policy.path.as_deref() else {
        anyhow::ensure!(
            cli.control_command.is_none(),
            "-O requires ControlPath (use --control-path or -o ControlPath=...)"
        );
        return Ok(None);
    };
    let resolver = build_ssh_connection_config_resolver(
        cli,
        ctx,
        ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
    );
    let resolved_connection = resolver.resolve_for_node(node);
    let jump_spec = resolved_connection
        .jump_hosts_for_tokens()
        .map(str::to_string);
    let local_host = whoami::hostname().unwrap_or_else(|_| "localhost".to_string());
    let home = dirs::home_dir().unwrap_or_default();
    let mut path_context = ControlPathContext::new(
        local_host,
        home,
        node.host.clone(),
        node.port,
        node.username.clone(),
    )
    .with_original_remote_host(
        resolved_connection
            .original_host
            .as_deref()
            .unwrap_or_else(|| node.config_host()),
    )
    .with_host_key_alias(
        resolved_connection
            .host_key_alias
            .as_deref()
            .unwrap_or_else(|| node.config_host()),
    );
    if let Some(jump_hosts) = jump_spec.as_deref() {
        path_context = path_context.with_jump_host(last_jump_host(jump_hosts)?);
    }
    let path = expand_control_path(template, &path_context)?;
    let mut session_policy = SessionPolicy::resolve_with_jump_spec(
        &effective,
        node,
        (!command.is_empty()).then_some(command),
        cli_tty_mode(cli),
        std::io::stdin().is_terminal(),
        jump_spec.as_deref(),
    )?;
    let fork_after_authentication = forks_after_authentication(cli, &effective);
    if fork_after_authentication {
        anyhow::ensure!(
            !matches!(session_policy.request, SessionRequest::Shell),
            "Cannot fork into background without a command to execute"
        );
        session_policy.stdin_null = true;
        session_policy.request_pty = false;
    }
    let mut remote_policy = session_policy.clone();
    remote_policy.local_command = None;
    let terminal = remote_policy
        .request_pty
        .then(|| std::env::var("TERM").unwrap_or_else(|_| "xterm".to_string()));
    let session_request = SessionOpenRequest::new(remote_policy, terminal)?;
    let own_connection_for = option_that_needs_own_connection(cli, &session_policy.request);
    let time_limit = session_time_limit(
        cli,
        ctx,
        node,
        &session_policy.request,
        fork_after_authentication,
    );
    Ok(Some(ResolvedControlInvocation {
        time_limit,
        policy,
        path,
        fork_after_authentication,
        session_policy,
        session_request,
        forwarding_directives: resolved_connection.forwarding_plan.directives.clone(),
        permit_remote_open: resolved_connection
            .forwarding_plan
            .permit_remote_open
            .clone(),
        address_family: resolved_connection.address_family,
        jump_spec,
        quiet_notifications: cli.quiet
            || effective
                .log_level
                .as_deref()
                .is_some_and(|level| level.eq_ignore_ascii_case("quiet")),
        own_connection_for,
    }))
}

async fn try_existing_control_master(
    cli: &Cli,
    control: &ResolvedControlInvocation,
    background_worker: Option<&BackgroundWorker>,
) -> Result<ExistingMaster> {
    let control_command = cli
        .control_command
        .as_deref()
        .map(str::parse::<ControlCommand>)
        .transpose()?;
    // OpenSSH's `-O proxy` exposes a raw SSH connection through its mux
    // socket. bssh's private control protocol provides the equivalent user
    // behavior by opening the requested session on the existing transport.
    let proxy_session = matches!(control_command, Some(ControlCommand::Proxy));
    if let Some(command) = control_command.filter(|command| *command != ControlCommand::Proxy) {
        let forwards = if matches!(command, ControlCommand::Forward | ControlCommand::Cancel) {
            control.forwarding_directives.clone()
        } else {
            Vec::new()
        };
        let response =
            send_control_command(&control.path, command, forwards, control.address_family).await?;
        match response {
            ControlResponseKind::Alive { pid } => {
                write_answer(&format!("Master running (pid={pid})\r\n"));
            }
            ControlResponseKind::Info { message } => {
                bssh::out!("{message}");
            }
            ControlResponseKind::Ok { allocated_ports } => {
                // A script reads it, as with OpenSSH.
                for (port, _) in allocated_ports {
                    bssh::outln!("{port}");
                }
                if !control.quiet_notifications {
                    match command {
                        ControlCommand::Exit => write_answer("Exit request sent.\r\n"),
                        ControlCommand::Stop => write_answer("Stop listening request sent.\r\n"),
                        _ => {}
                    }
                }
            }
            response => anyhow::bail!("unexpected control command response: {response:?}"),
        }
        return Ok(ExistingMaster::Finished(EXIT_SUCCESS));
    }
    match control.own_connection_for {
        Some(option) if proxy_session => anyhow::bail!("{option} cannot be used with -O proxy"),
        Some(_) => return Ok(ExistingMaster::Unsuitable),
        None => {}
    }
    if !proxy_session && !control.policy.master.tries_existing() {
        return Ok(ExistingMaster::Missing);
    }
    if let Some(outcome) = prepare_existing_master(cli, control, proxy_session).await? {
        return Ok(outcome);
    }
    let refused = |refusal: Refusal| {
        anyhow::ensure!(!proxy_session, "{refusal} ('{}')", control.path.display());
        if !control.quiet_notifications {
            write_answer(&format!("{refusal}. Opening another connection.\r\n"));
        }
        Ok(ExistingMaster::Refused)
    };
    if control.fork_after_authentication {
        let prepared = prepare_attached_session(
            &control.path,
            control.session_request.clone(),
            &control.session_policy,
        )
        .await?;
        let attached = match prepared {
            PreparedSession::NoMaster => return Ok(ExistingMaster::Missing),
            PreparedSession::Refused(refusal) => return refused(refusal),
            PreparedSession::Opened(attached) => attached,
        };
        warn_about_timeout_in_background(cli);
        let kept = KeptOutput::for_fork(&control.session_policy, cli.verbose > 0);
        background_worker
            .context("-f requires the supervised SSH worker")?
            .detach(&BackgroundEvent::Detached { exit_code: 0 }, kept)
            .await?;
        let status = attached.finish().await;
        kept.end_of_command()?;
        return status.map(|status| ExistingMaster::Finished(i32::try_from(status).unwrap_or(255)));
    }
    match attach_session_within(
        &control.path,
        control.session_request.clone(),
        &control.session_policy,
        control.time_limit.as_ref(),
    )
    .await?
    {
        AttachOutcome::NoMaster if proxy_session => anyhow::bail!(
            "-O proxy requires a running control master at '{}'",
            control.path.display()
        ),
        AttachOutcome::NoMaster => Ok(ExistingMaster::Missing),
        AttachOutcome::Refused(refusal) => refused(refusal),
        AttachOutcome::ExitStatus(status) => Ok(ExistingMaster::Finished(
            i32::try_from(status).unwrap_or(255),
        )),
    }
}

/// Do what has to happen before a session starts on a running master.
///
/// Returns `None` if the session can start there, or if nothing had to be done.
async fn prepare_existing_master(
    cli: &Cli,
    control: &ResolvedControlInvocation,
    proxy_session: bool,
) -> Result<Option<ExistingMaster>> {
    let no_session = matches!(control.session_policy.request, SessionRequest::None);
    anyhow::ensure!(
        !(proxy_session && no_session),
        "-N cannot be used with -O proxy"
    );
    // With -f or ControlPersist, -N ends in the background, where the master
    // already is. Otherwise it holds the connection until it is interrupted.
    let holds_connection =
        no_session && !control.fork_after_authentication && !control.policy.persist.is_enabled();
    let forwards = &control.forwarding_directives;
    if !holds_connection && forwards.is_empty() && !cli.password {
        return Ok(None);
    }

    let ask = |command, forwards| {
        send_control_command(&control.path, command, forwards, control.address_family)
    };
    if let Err(error) = ask(ControlCommand::Check, Vec::new()).await {
        tracing::debug!("No control master to prepare: {error:#}");
        // Without a session, a master that appears now would be missed.
        return Ok((!proxy_session).then_some(ExistingMaster::Missing));
    }
    if holds_connection {
        return Ok(Some(ExistingMaster::Unsuitable));
    }
    if !forwards.is_empty() {
        match ask(ControlCommand::Forward, forwards.clone()).await {
            Ok(ControlResponseKind::Ok { allocated_ports }) => {
                for (port, target) in allocated_ports {
                    write_answer(&format!(
                        "Allocated port {port} for remote forward to {target}\r\n"
                    ));
                }
            }
            Ok(_) => {}
            Err(error) => {
                let error = error.context("The control master did not set up the forwardings");
                if proxy_session {
                    return Err(error);
                }
                eprintln!("Warning: {error:#}; using a connection of its own");
                return Ok(Some(ExistingMaster::Unsuitable));
            }
        }
    }
    if cli.password && !control.quiet_notifications {
        eprintln!(
            "Warning: --password is not used, because the connection of the control master is already logged in"
        );
    }
    Ok(None)
}

/// Returns the exit status, or `None` if the user left the session. The error is
/// [`TimedOut`] if it took longer than `limit`.
async fn execute_initial_control_session(
    client: &bssh::ssh::tokio_client::Client,
    policy: &SessionPolicy,
    limit: Option<&TimeLimit>,
) -> Result<Option<u32>> {
    policy.run_local_command().await;
    if matches!(policy.request, SessionRequest::None) {
        return Ok(Some(0));
    }
    if policy.uses_local_terminal() {
        let session = client.run_session_on_terminal(policy, None);
        return Ok(TimeLimit::apply(limit, session).await??);
    }
    let (sender, mut receiver) = tokio::sync::mpsc::channel(128);
    // Returns why standard output takes no more.
    let mut output = tokio::spawn(async move {
        use tokio::io::{AsyncWrite, AsyncWriteExt as _};

        async fn write(
            target: &mut (impl AsyncWrite + Unpin),
            bytes: &[u8],
        ) -> std::io::Result<()> {
            target.write_all(bytes).await?;
            target.flush().await
        }
        let mut stdout = tokio::io::stdout();
        let mut stderr = tokio::io::stderr();
        let mut stderr_open = true;
        while let Some(event) = receiver.recv().await {
            match event {
                bssh::ssh::tokio_client::CommandOutput::StdOut(bytes) => {
                    if let Err(error) = write(&mut stdout, &bytes).await {
                        return Some(error);
                    }
                }
                bssh::ssh::tokio_client::CommandOutput::StdErr(bytes) if stderr_open => {
                    stderr_open = write(&mut stderr, &bytes).await.is_ok();
                }
                _ => {}
            }
        }
        None
    });
    // As in OpenSSH, a closed output ends the session. Others may go on.
    let ended = |error: std::io::Error| match error.kind() {
        std::io::ErrorKind::BrokenPipe => Ok(Some(LEFT_SESSION_STATUS)),
        _ => Err(bssh::ssh::tokio_client::Error::OutputWrite(error).into()),
    };
    let session = async {
        if policy.stdin_null {
            client.execute_session_streaming(policy, sender).await
        } else {
            client
                .execute_session_streaming_with_stdin(policy, sender)
                .await
        }
    };
    let session = TimeLimit::apply(limit, session);
    tokio::pin!(session);
    let result = tokio::select! {
        biased;
        result = &mut session => {
            if let Some(error) = output.await.context("Control-master output task failed")? {
                return ended(error);
            }
            result
        }
        error = &mut output => {
            if let Some(error) = error.context("Control-master output task failed")? {
                return ended(error);
            }
            session.await
        }
    };
    Ok(Some(result??))
}

fn is_output_failure(error: &anyhow::Error) -> bool {
    use bssh::ssh::tokio_client::Error::OutputWrite;

    matches!(error.downcast_ref(), Some(OutputWrite(_)))
}

/// Whether this run can become the master at `path`. Removes what a master left
/// there that is gone.
async fn can_become_master(path: &Path) -> Result<bool> {
    let probe = || async {
        probe_control_socket(path).await.with_context(|| {
            format!(
                "Could not inspect existing ControlPath '{}'",
                path.display()
            )
        })
    };
    let state = probe().await?;
    let ControlPathState::Stale { device, inode } = state else {
        return Ok(state == ControlPathState::Free);
    };
    if remove_stale_control_socket(path, device, inode)? {
        return Ok(true);
    }
    // Another run may have been faster.
    Ok(probe().await? == ControlPathState::Free)
}

fn report_existing_master(control: &ResolvedControlInvocation) {
    if !control.quiet_notifications {
        eprintln!(
            "ControlSocket {} already exists, disabling multiplexing",
            control.path.display()
        );
    }
}

/// Whether something answers at the control path. Another process may change
/// that at any time.
#[cfg(unix)]
fn has_running_master(control: &ResolvedControlInvocation) -> bool {
    std::os::unix::net::UnixStream::connect(&control.path).is_ok()
}

#[cfg(not(unix))]
fn has_running_master(_control: &ResolvedControlInvocation) -> bool {
    false
}

async fn handle_control_master(
    cli: &Cli,
    ctx: &AppContext,
    control: &ResolvedControlInvocation,
    ssh_password: Option<Arc<Password>>,
    background_worker: Option<&BackgroundWorker>,
) -> Result<i32> {
    anyhow::ensure!(
        control.policy.master.creates_master(),
        "internal error: non-master control policy reached master startup"
    );
    let node = ctx
        .nodes
        .first()
        .context("Connection multiplexing requires an SSH destination")?;
    let effective_cluster_name = ctx.cluster_name.as_deref().or(cli.cluster.as_deref());
    let resolver = build_ssh_connection_config_resolver(cli, ctx, effective_cluster_name);
    let resolved_connection = resolver.resolve_for_node(node);
    let key_path = determine_ssh_key_path(
        cli,
        &ctx.config,
        &ctx.ssh_config,
        Some(node.config_host()),
        effective_cluster_name,
    );
    #[cfg(target_os = "macos")]
    let use_keychain = determine_use_keychain(&ctx.ssh_config, Some(node.config_host()));
    let connection = ConnectionConfig {
        key_path: key_path.as_deref(),
        strict_mode: None,
        use_agent: cli.use_agent,
        use_password: cli.password,
        #[cfg(target_os = "macos")]
        use_keychain,
        timeout_seconds: cli.timeout,
        connect_timeout_seconds: cli.connect_timeout,
        jump_hosts_spec: control.jump_spec.as_deref(),
        ssh_connection_config: Some(&resolved_connection),
        ssh_connection_config_resolver: Some(&resolver),
        session_policy: Some(&control.session_policy),
        ssh_password,
    };
    let mut ssh_client = SshClient::new(node.host.clone(), node.port, node.username.clone());
    let client = ssh_client.connect_authenticated(&connection).await?;
    if !control.session_policy.forward_agent {
        client.deny_agent_forwarding();
    }
    let bootstrap_session = !control.fork_after_authentication
        && control.policy.persist.is_enabled()
        && background_worker.is_some();
    let master = match start_control_master_with_bootstrap_session_and_forwarding_policy(
        &control.path,
        client.clone(),
        control.policy.master.attach_permission(
            resolved_connection.auth_policy.batch_mode,
            node.config_host(),
        ),
        bootstrap_session,
        control.permit_remote_open.clone(),
    ) {
        Ok(master) => master,
        // Another one may have become the master during the login.
        Err(_) if connect_control_socket(&control.path).await.is_ok() => {
            report_existing_master(control);
            let session = ResolvedDirectSession {
                policy: control.session_policy.clone(),
                fork_after_authentication: control.fork_after_authentication,
                time_limit: control.time_limit.clone(),
                jump_spec: None,
            };
            return run_on_own_connection(cli, client, &session, background_worker).await;
        }
        Err(error) => {
            let _ = client.disconnect().await;
            return Err(error);
        }
    };
    let initial_request_was_none = matches!(control.session_policy.request, SessionRequest::None);
    let kept = control
        .fork_after_authentication
        .then(|| KeptOutput::for_fork(&control.session_policy, cli.verbose > 0));
    if let Some(kept) = kept {
        if !initial_request_was_none {
            warn_about_timeout_in_background(cli);
        }
        control.session_policy.run_local_command().await;
        background_worker
            .context("-f requires the supervised SSH worker")?
            .detach(&BackgroundEvent::Detached { exit_code: 0 }, kept)
            .await?;
    } else if control.policy.persist.is_enabled()
        && let Some(background_worker) = background_worker
    {
        let event = BackgroundEvent::PersistentMaster {
            control_path: control.path.clone(),
            session_request: Box::new(control.session_request.clone()),
            invoking_policy: control.session_policy.clone(),
            time_limit: control.time_limit.clone(),
        };
        background_worker
            .detach(&event, KeptOutput::NOTHING)
            .await?;
        master
            .finish_after_initial(control.policy.persist, true)
            .await?;
        return Ok(EXIT_SUCCESS);
    }
    let mut execution_policy = control.session_policy.clone();
    if control.fork_after_authentication {
        execution_policy.local_command = None;
    }
    let limit = control.time_limit.as_ref();
    let result = execute_initial_control_session(&client, &execution_policy, limit).await;
    if let Some(kept) = kept {
        kept.end_of_command()?;
    }
    let status = match result {
        Ok(Some(status)) => status,
        Ok(None) => {
            // As in OpenSSH, this ends the connection and all that share it.
            master.shutdown_immediately().await?;
            return Ok(SSH_CLIENT_FAILURE);
        }
        // Others that share the connection go on, as after any other end.
        Err(error) if TimedOut::is_cause_of(&error) || is_output_failure(&error) => {
            eprintln!("Error: {error:#}");
            master
                .finish_after_initial(control.policy.persist, false)
                .await?;
            let status = match TimedOut::is_cause_of(&error) {
                true => TIMED_OUT_STATUS.into(),
                false => 1,
            };
            return Ok(status);
        }
        Err(error) => {
            if let Err(shutdown_error) = master.shutdown_immediately().await {
                tracing::warn!(
                    "Initial control-master session failed and teardown also failed: {shutdown_error:#}"
                );
            }
            return Err(error);
        }
    };
    master
        .finish_after_initial(control.policy.persist, initial_request_was_none)
        .await?;
    Ok(i32::try_from(status).unwrap_or(255))
}

async fn handle_direct_single_session(
    cli: &Cli,
    ctx: &AppContext,
    resolved_session: &ResolvedDirectSession,
    ssh_password: Option<Arc<Password>>,
    background_worker: Option<&BackgroundWorker>,
) -> Result<i32> {
    if resolved_session.fork_after_authentication
        && !matches!(resolved_session.policy.request, SessionRequest::None)
    {
        anyhow::ensure!(
            !cli.sudo_password,
            "--sudo-password cannot be used with -f, which leaves nothing in the foreground to answer sudo"
        );
        warn_about_timeout_in_background(cli);
        if cli.output_dir.is_some() {
            eprintln!("Warning: --output-dir has no effect with -f and will be ignored");
        }
    }
    let node = ctx
        .nodes
        .first()
        .context("SSH session requires a destination node")?;
    let effective_cluster_name = ctx.cluster_name.as_deref().or(cli.cluster.as_deref());
    let resolver = build_ssh_connection_config_resolver(cli, ctx, effective_cluster_name);
    let resolved_connection = resolver.resolve_for_node(node);
    let key_path = determine_ssh_key_path(
        cli,
        &ctx.config,
        &ctx.ssh_config,
        Some(node.config_host()),
        effective_cluster_name,
    );
    #[cfg(target_os = "macos")]
    let use_keychain = determine_use_keychain(&ctx.ssh_config, Some(node.config_host()));
    let connection = ConnectionConfig {
        key_path: key_path.as_deref(),
        strict_mode: None,
        use_agent: cli.use_agent,
        use_password: cli.password,
        #[cfg(target_os = "macos")]
        use_keychain,
        timeout_seconds: cli.timeout,
        connect_timeout_seconds: cli.connect_timeout,
        jump_hosts_spec: resolved_session.jump_spec.as_deref(),
        ssh_connection_config: Some(&resolved_connection),
        ssh_connection_config_resolver: Some(&resolver),
        session_policy: Some(&resolved_session.policy),
        ssh_password,
    };
    let mut ssh_client = SshClient::new(node.host.clone(), node.port, node.username.clone());
    let client = ssh_client.connect_authenticated(&connection).await?;
    run_on_own_connection(cli, client, resolved_session, background_worker).await
}

/// Run a session on a connection that nothing else uses, and close it.
async fn run_on_own_connection(
    cli: &Cli,
    client: bssh::ssh::tokio_client::Client,
    resolved_session: &ResolvedDirectSession,
    background_worker: Option<&BackgroundWorker>,
) -> Result<i32> {
    let operation = async {
        resolved_session.policy.run_local_command().await;
        let kept = resolved_session
            .fork_after_authentication
            .then(|| KeptOutput::for_fork(&resolved_session.policy, cli.verbose > 0));
        if let Some(kept) = kept {
            background_worker
                .context("-f requires the supervised SSH worker")?
                .detach(&BackgroundEvent::Detached { exit_code: 0 }, kept)
                .await?;
        }
        if matches!(resolved_session.policy.request, SessionRequest::None) {
            return wait_for_no_session_transport(&client).await;
        }
        let mut remote_policy = resolved_session.policy.clone();
        remote_policy.local_command = None;
        let limit = resolved_session.time_limit.as_ref();
        let status = execute_initial_control_session(&client, &remote_policy, limit).await;
        if let Some(kept) = kept {
            kept.end_of_command()?;
        }
        if let Ok(Some(_)) = status {
            client.wait_for_forwarded_connections().await;
        }
        status.map(|status| status.unwrap_or(LEFT_SESSION_STATUS))
    }
    .await;
    // The session is over, also if the server has closed the connection first.
    if let Err(error) = client.disconnect().await {
        tracing::debug!("Could not disconnect SSH transport: {error}");
    }
    operation.map(|status| i32::try_from(status).unwrap_or(255))
}

async fn wait_for_no_session_transport(client: &bssh::ssh::tokio_client::Client) -> Result<u32> {
    // One listener for the whole wait, because a new one misses earlier signals.
    let mut ctrl_c = std::pin::pin!(tokio::signal::ctrl_c());
    loop {
        tokio::select! {
            signal = &mut ctrl_c => {
                signal.context("Could not listen for Ctrl-C while keeping the SSH transport open")?;
                return Ok(bssh::utils::interruption::INTERRUPTED as u32);
            }
            () = tokio::time::sleep(Duration::from_secs(1)) => {
                if client.is_closed() {
                    return Err(client.reason_of_end().await.into());
                }
            }
        }
    }
}

/// Decide whether `-S` (sudo-password) is meaningful for the given dispatch path.
///
/// Only command execution can consume `SudoPassword`, because it monitors
/// command output for sudo prompts and injects the password into the remote
/// process. Interactive shells handle their own terminal input, while ping,
/// SFTP, list, and cache-stat paths never inspect remote sudo prompts.
fn sudo_password_is_applicable(command: &Option<Commands>, command_text: &str) -> bool {
    match command {
        Some(Commands::Ping)
        | Some(Commands::NetworkPing { .. })
        | Some(Commands::Upload { .. })
        | Some(Commands::Download { .. })
        | Some(Commands::List)
        | Some(Commands::Interactive { .. })
        | Some(Commands::CacheStats { .. }) => false,
        // `None` is the exec/SSH-compatibility path. A non-empty command can
        // use sudo injection; an empty command is an interactive SSH shell and
        // has no sudo-injection hook.
        None => !command_text.is_empty(),
    }
}

/// Decide whether `--password` should be collected for this dispatcher path.
///
/// Most paths create SSH connections and can use an SSH password. List and
/// cache-stat paths do not connect to a remote host, so prompting would be a
/// surprising no-op if `dispatch_command()` is called directly in tests or
/// library-like contexts (the binary entry point handles those paths earlier).
fn ssh_password_is_applicable(command: &Option<Commands>) -> bool {
    !matches!(
        command,
        Some(Commands::List)
            | Some(Commands::NetworkPing { .. })
            | Some(Commands::CacheStats { .. })
    )
}

fn all_targets_use_batch_mode(resolver: &SshConnectionConfigResolver, nodes: &[Node]) -> bool {
    !nodes.is_empty()
        && nodes
            .iter()
            .all(|node| resolver.resolve_for_node(node).auth_policy.batch_mode)
}

/// Whether a destination or one of its jump hosts may use a password.
fn any_login_may_use_password(
    resolver: &SshConnectionConfigResolver,
    destinations: &[Node],
) -> Result<bool> {
    let mut may_use_password = destinations.is_empty();
    for destination in destinations {
        let config = resolver.resolve_for_node(destination);
        may_use_password |= !config.auth_policy.batch_mode;
        may_use_password |= resolver
            .resolve_jump_hosts_for_node(destination)?
            .iter()
            .any(|config| !config.auth_policy.batch_mode);
    }
    Ok(may_use_password)
}

fn collect_ssh_password_with<F>(collect: bool, prompt: F) -> Result<Option<Arc<Password>>>
where
    F: FnOnce() -> Result<Password>,
{
    if collect {
        prompt().map(|password| Some(Arc::new(password)))
    } else {
        Ok(None)
    }
}

/// Human-readable name of the currently-dispatched subcommand for diagnostics.
fn subcommand_name(command: &Option<Commands>) -> &'static str {
    match command {
        Some(Commands::List) => "list",
        Some(Commands::Ping) => "ping",
        Some(Commands::NetworkPing { .. }) => "network-ping",
        Some(Commands::Upload { .. }) => "upload",
        Some(Commands::Download { .. }) => "download",
        Some(Commands::Interactive { .. }) => "interactive",
        Some(Commands::CacheStats { .. }) => "cache-stats",
        None => "exec",
    }
}

/// Dispatch commands without a background supervisor.
///
/// Returns the exit code the process should report. Most subcommands either
/// succeed (0) or return `Err`, but `ping` completes normally while still
/// having per-host failures to report, so the count has to survive the return.
#[allow(dead_code)]
pub async fn dispatch_command(cli: &Cli, ctx: &AppContext) -> Result<i32> {
    dispatch_command_with_background(cli, ctx, None).await
}

/// Whether this initialized single-destination invocation may detach itself.
///
/// This check deliberately runs after ssh_config and CLI overrides have been
/// resolved. Ordinary SSH sessions stay in the original process; only `-f` or
/// a master that must outlive its initial ControlPersist passenger pays the
/// self-reexec supervision cost.
pub fn requires_background_supervision(cli: &Cli, ctx: &AppContext) -> Result<bool> {
    if !cli.is_ssh_mode() || cli.control_command.is_some() {
        return Ok(false);
    }
    let command = cli.get_command();
    if let Some(control) = resolve_control_invocation(cli, ctx, &command)?
        && control.own_connection_for.is_none()
    {
        return Ok(control.fork_after_authentication
            || (control.policy.master.creates_master()
                && control.policy.persist.is_enabled()
                // This run will not be the master then.
                && !has_running_master(&control)));
    }
    resolve_direct_session(cli, ctx, &command).map(|session| session.fork_after_authentication)
}

/// Dispatch commands with the optional supervisor channel used by `-f` and
/// ControlPersist.
pub async fn dispatch_command_with_background(
    cli: &Cli,
    ctx: &AppContext,
    background_worker: Option<&BackgroundWorker>,
) -> Result<i32> {
    // Get command to execute
    let command = cli.get_command();

    // Check if command is required
    // Auto-exec happens when in multi-server mode with command_args
    let is_auto_exec = cli.should_auto_exec();
    let needs_command = (cli.command.is_none() || is_auto_exec) && !cli.is_ssh_mode();

    if command.is_empty() && needs_command && cli.tty_requests == 0 {
        let has_command = |node: &Node| ctx.ssh_config.find_node_config(node).has_remote_command();
        let missing = ctx.nodes.iter().find(|node| !has_command(node));
        match missing {
            Some(node) if ctx.nodes.iter().any(has_command) => anyhow::bail!(
                "No command specified, and ssh_config has no RemoteCommand for {}",
                node.original_host
            ),
            None if !ctx.nodes.is_empty() => {}
            _ => anyhow::bail!(
                "No command specified. Please provide a command to execute.\n\
                Example: bssh -H host1,host2 'ls -la'"
            ),
        }
    }
    tell_about_missing_terminal(cli, ctx);

    if cli.fail_fast && cli.command.is_some() && !is_auto_exec {
        eprintln!(
            "Warning: --fail-fast has no effect for the `{}` subcommand and will be ignored",
            subcommand_name(&cli.command)
        );
    }

    // Warn if -S is passed to dispatch paths where it has no effect. We choose
    // a warning (not a hard reject) to match typical CLI UX: existing scripts
    // that happen to pass -S to `ping` or `upload` keep working, but the user
    // gets visible feedback that the flag is being ignored.
    if cli.sudo_password && !sudo_password_is_applicable(&cli.command, &command) {
        eprintln!(
            "Warning: --sudo-password (-S) has no effect for the `{}` subcommand and will be ignored",
            subcommand_name(&cli.command)
        );
    }

    if cli.password && !ssh_password_is_applicable(&cli.command) {
        eprintln!(
            "Warning: --password has no effect for the `{}` subcommand and will be ignored",
            subcommand_name(&cli.command)
        );
    }

    if cli.fork_after_authentication && cli.stdio_forward.is_some() {
        eprintln!("Warning: -f has no effect with -W and will be ignored");
    }
    let names_master = cli.control_master > 0
        || cli.control_command.is_some()
        || cli
            .control_path
            .as_ref()
            .is_some_and(|path| !path.as_os_str().eq_ignore_ascii_case("none"));
    if names_master && !cli.is_ssh_mode() {
        eprintln!(
            "Warning: -M, -S and -O have no effect with -H, --cluster and subcommands, because these make their own connections"
        );
    }

    // A passenger must attach before any key selection, password prompt, or
    // network authentication. This is the invariant that guarantees repeated
    // invocations reuse the master's one authenticated transport.
    let mut control = resolve_control_invocation(cli, ctx, &command)?;
    let mut was_refused_by_master = false;
    if let Some(resolved) = control.as_ref() {
        match try_existing_control_master(cli, resolved, background_worker).await? {
            ExistingMaster::Finished(exit_code) => return Ok(exit_code),
            ExistingMaster::Missing => {}
            ExistingMaster::Unsuitable => {
                // `auto` leaves becoming a master to the next run.
                let master = resolved.policy.master;
                if let Some(option) = resolved.own_connection_for
                    && master.creates_master()
                    && !master.tries_existing()
                {
                    eprintln!(
                        "Warning: ControlMaster has no effect with {option}, and the connection is not shared"
                    );
                }
                control = None;
            }
            // As with OpenSSH, this invocation goes on without sharing. The
            // master keeps its socket.
            ExistingMaster::Refused => {
                control = None;
                was_refused_by_master = true;
            }
        }
    }
    if let Some(resolved) = control.as_ref()
        && resolved.policy.master.creates_master()
    {
        if !can_become_master(&resolved.path).await? {
            report_existing_master(resolved);
            control = None;
        } else if resolved.policy.persist.is_enabled() && background_worker.is_none() {
            // The master from which `requires_background_supervision` expected
            // to be used is gone, and only a worker can stay behind.
            tracing::debug!("The control master has just ended; the connection is not shared");
            control = None;
        }
    }
    let mut direct_session = if cli.is_ssh_mode()
        && cli.stdio_forward.is_none()
        && control
            .as_ref()
            .is_none_or(|control| !control.policy.master.creates_master())
    {
        Some(resolve_direct_session(cli, ctx, &command)?)
    } else {
        None
    };
    // This has run before the master was asked.
    if was_refused_by_master && let Some(session) = &mut direct_session {
        session.policy.local_command = None;
    }
    #[cfg(not(unix))]
    if control
        .as_ref()
        .is_some_and(|control| control.fork_after_authentication)
        || direct_session
            .as_ref()
            .is_some_and(|session| session.fork_after_authentication)
    {
        anyhow::bail!("ForkAfterAuthentication currently requires Unix");
    }

    // Calculate hostname for SSH config integration before deciding whether an
    // up-front password prompt is permitted by every actual target policy.
    let hostname_for_ssh_config = if cli.is_ssh_mode() {
        cli.parse_destination().map(|(_, host, _)| host)
    } else {
        None
    };
    let password_policy_resolver = build_ssh_connection_config_resolver(
        cli,
        ctx,
        ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
    );
    let collect_password = if cli.password && ssh_password_is_applicable(&cli.command) {
        any_login_may_use_password(&password_policy_resolver, &ctx.nodes)?
    } else {
        false
    };
    let ssh_password = collect_ssh_password_with(collect_password, || {
        get_password(true)
            .map_err(|error| anyhow::anyhow!("Failed to collect SSH password: {error}"))
    })?;

    if let Some(direct_session) = direct_session.as_ref()
        && (was_refused_by_master
            || direct_session.fork_after_authentication
            || matches!(direct_session.policy.request, SessionRequest::None))
    {
        return handle_direct_single_session(
            cli,
            ctx,
            direct_session,
            ssh_password,
            background_worker,
        )
        .await;
    }

    match &cli.command {
        Some(Commands::List) => {
            list_clusters(&ctx.config);
            Ok(EXIT_SUCCESS)
        }
        Some(Commands::Ping) => {
            let key_path = determine_ssh_key_path(
                cli,
                &ctx.config,
                &ctx.ssh_config,
                hostname_for_ssh_config.as_deref(),
                ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
            );

            #[cfg(target_os = "macos")]
            let use_keychain =
                determine_use_keychain(&ctx.ssh_config, hostname_for_ssh_config.as_deref());

            // Preserve provenance: the resolver owns ssh_config and YAML
            // fallback, while this field carries only an explicit CLI choice.
            let cli_jump_hosts = cli.jump_hosts.clone();

            let ssh_connection_config_resolver = build_ssh_connection_config_resolver(
                cli,
                ctx,
                ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
            );

            // Connectivity subcommands return an outcome so the dispatcher can
            // preserve their 0/1/255 aggregate contract.
            let outcome = ping_nodes_with_batch_mode(
                ctx.nodes.clone(),
                ctx.max_parallel,
                key_path.as_deref(),
                cli.use_agent,
                cli.password,
                #[cfg(target_os = "macos")]
                use_keychain,
                cli.timeout,
                cli.connect_timeout,
                cli_jump_hosts,
                ssh_password.clone(),
                ssh_connection_config_resolver,
                cli.batch,
                is_quiet(cli, ctx),
            )
            .await?;

            Ok(outcome.exit_code())
        }
        Some(Commands::NetworkPing {
            count,
            timeout,
            interval,
        }) => {
            let outcome = network_ping_nodes(
                ctx.nodes.clone(),
                *count,
                Duration::from_secs_f64(*timeout),
                Duration::from_secs_f64(*interval),
                ctx.max_parallel,
                build_ssh_connection_config_resolver(
                    cli,
                    ctx,
                    ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
                ),
                is_quiet(cli, ctx),
            )
            .await?;
            Ok(outcome.exit_code())
        }
        Some(Commands::Upload {
            source,
            destination,
            recursive,
        }) => {
            let key_path = determine_ssh_key_path(
                cli,
                &ctx.config,
                &ctx.ssh_config,
                hostname_for_ssh_config.as_deref(),
                ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
            );

            let cli_jump_hosts = cli.jump_hosts.clone();

            let params = FileTransferParams {
                nodes: ctx.nodes.clone(),
                max_parallel: ctx.max_parallel,
                key_path: key_path.as_deref(),
                use_agent: cli.use_agent,
                use_password: cli.password,
                ssh_password: ssh_password.clone(),
                recursive: *recursive,
                ssh_config: Some(&ctx.ssh_config),
                jump_hosts: cli_jump_hosts,
                ssh_connection_config_resolver: build_ssh_connection_config_resolver(
                    cli,
                    ctx,
                    ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
                ),
                connect_timeout: cli.connect_timeout,
                batch: cli.batch,
                quiet: is_quiet(cli, ctx),
            };
            upload_file(params, source, destination).await?;
            Ok(EXIT_SUCCESS)
        }
        Some(Commands::Download {
            source,
            destination,
            recursive,
        }) => {
            let key_path = determine_ssh_key_path(
                cli,
                &ctx.config,
                &ctx.ssh_config,
                hostname_for_ssh_config.as_deref(),
                ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
            );

            let cli_jump_hosts = cli.jump_hosts.clone();

            let params = FileTransferParams {
                nodes: ctx.nodes.clone(),
                max_parallel: ctx.max_parallel,
                key_path: key_path.as_deref(),
                use_agent: cli.use_agent,
                use_password: cli.password,
                ssh_password: ssh_password.clone(),
                recursive: *recursive,
                ssh_config: Some(&ctx.ssh_config),
                jump_hosts: cli_jump_hosts,
                ssh_connection_config_resolver: build_ssh_connection_config_resolver(
                    cli,
                    ctx,
                    ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
                ),
                connect_timeout: cli.connect_timeout,
                batch: cli.batch,
                quiet: is_quiet(cli, ctx),
            };
            download_file(params, source, destination).await?;
            Ok(EXIT_SUCCESS)
        }
        Some(Commands::Interactive {
            single_node,
            multiplex,
            prompt_format,
            history_file,
            work_dir,
        }) => {
            handle_interactive_command(
                cli,
                ctx,
                *single_node,
                *multiplex,
                prompt_format.as_deref(),
                history_file.as_deref(),
                work_dir.as_deref(),
                ssh_password.clone(),
            )
            .await
        }
        Some(Commands::CacheStats { .. }) => {
            // This is handled in main.rs before node resolution
            unreachable!("CacheStats should be handled before dispatch")
        }
        None => {
            if let Some(control) = control.as_ref()
                && control.policy.master.creates_master()
            {
                return handle_control_master(cli, ctx, control, ssh_password, background_worker)
                    .await;
            }
            // Execute command (auto-exec or interactive shell). This path owns
            // its own exit code strategy (`ExitCodeStrategy`, selected by
            // `--require-all-success` / `--check-all-nodes`) and exits the
            // process itself when the strategy yields a nonzero code.
            handle_exec_command(cli, ctx, &command, ssh_password.clone()).await?;
            Ok(EXIT_SUCCESS)
        }
    }
}

/// Handle interactive command execution
#[allow(clippy::too_many_arguments)]
async fn handle_interactive_command(
    cli: &Cli,
    ctx: &AppContext,
    single_node: bool,
    multiplex: bool,
    prompt_format: Option<&str>,
    history_file: Option<&Path>,
    work_dir: Option<&str>,
    ssh_password: Option<Arc<Password>>,
) -> Result<i32> {
    // Get interactive config from configuration file (with cluster-specific overrides)
    let cluster_name = ctx.cluster_name.as_deref().or(cli.cluster.as_deref());
    let interactive_config = ctx.config.get_interactive_config(cluster_name);

    // Merge CLI arguments with config settings (CLI takes precedence)
    let merged_mode = if single_node {
        (true, false)
    } else if multiplex {
        (false, true)
    } else {
        match interactive_config.default_mode {
            Some(InteractiveMode::SingleNode) => (true, false),
            Some(InteractiveMode::Multiplex) | None => (false, true),
        }
    };

    // Without one, the built-in prompt is used.
    let merged_prompt = prompt_format
        .or(interactive_config.prompt_format.as_deref())
        .unwrap_or_default()
        .to_string();

    let merged_history = history_file
        .or(interactive_config.history_file.as_deref().map(Path::new))
        .unwrap_or(Path::new("~/.bssh_history"))
        .to_path_buf();

    let merged_work_dir = work_dir
        .map(|s| s.to_string())
        .or(interactive_config.work_dir.clone());

    // Determine SSH key path
    let hostname = if cli.is_ssh_mode() {
        cli.parse_destination().map(|(_, host, _)| host)
    } else {
        None
    };
    let key_path = determine_ssh_key_path(
        cli,
        &ctx.config,
        &ctx.ssh_config,
        hostname.as_deref(),
        ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
    );

    let forces_pty = match cli_tty_mode(cli) {
        CliTtyMode::Force => true,
        CliTtyMode::Request => std::io::stdin().is_terminal(),
        CliTtyMode::Default | CliTtyMode::Disable => false,
    };

    // Create PTY configuration
    let pty_config = PtyConfig {
        force_pty: forces_pty,
        disable_pty: cli.no_tty,
        term_type: terminal_name(),
        ..Default::default()
    };

    let use_pty = if forces_pty {
        Some(true)
    } else if cli.no_tty {
        Some(false)
    } else {
        None
    };

    #[cfg(target_os = "macos")]
    let use_keychain = determine_use_keychain(&ctx.ssh_config, hostname.as_deref());

    // The resolver retains ssh_config and YAML provenance. Thread only the
    // explicit CLI override through the interactive command.
    let cli_jump_hosts = cli.jump_hosts.clone();

    // Build SSH connection config with keepalive settings for interactive mode
    let effective_cluster_name = ctx.cluster_name.as_deref().or(cli.cluster.as_deref());
    let ssh_connection_config_resolver =
        build_ssh_connection_config_resolver(cli, ctx, effective_cluster_name);
    let first_node = ctx.nodes.first().context("No destination")?;
    let ssh_connection_config = ssh_connection_config_resolver.resolve_for_node(first_node);

    let interactive_cmd = InteractiveCommand {
        single_node: merged_mode.0,
        multiplex: merged_mode.1,
        prompt_format: merged_prompt,
        history_file: merged_history,
        work_dir: merged_work_dir,
        nodes: ctx.nodes.clone(),
        config: ctx.config.clone(),
        interactive_config,
        cluster_name: cluster_name.map(String::from),
        key_path,
        use_agent: cli.use_agent,
        use_password: cli.password,
        ssh_password,
        #[cfg(target_os = "macos")]
        use_keychain,
        jump_hosts: cli_jump_hosts,
        pty_config,
        use_pty,
        session_policy: None,
        ssh_connection_config,
        ssh_connection_config_resolver: Some(ssh_connection_config_resolver),
        connect_timeout: cli.connect_timeout,
    };

    if interactive_cmd.has_remote_prompt()? {
        for (option, given) in [
            ("--prompt-format", prompt_format.is_some()),
            ("--history-file", history_file.is_some()),
        ] {
            if given {
                bssh::warningln!(
                    "Warning: {option} has no effect here, because the shell of the only host shows its own prompt and keeps its own history"
                );
            }
        }
    }

    let result = interactive_cmd.execute().await?;
    bssh::outln!("\nInteractive session ended.");
    bssh::outln!("Duration: {}", format_duration(result.duration));
    bssh::outln!("Commands executed: {}", result.commands_executed);
    bssh::outln!("Nodes connected: {}", result.nodes_connected);
    Ok(keep_failure(shell_exit_code(result.exit_status)))
}

/// The exit code for a remote shell. One without a status has lost its connection,
/// or a signal has ended it.
fn shell_exit_code(status: Option<u32>) -> i32 {
    if status.is_none() {
        eprintln!("The remote shell ended without an exit status");
    }
    status
        .and_then(|status| i32::try_from(status).ok())
        .unwrap_or(SSH_CLIENT_FAILURE)
}

/// The type of the user's terminal, for the remote one.
fn terminal_name() -> String {
    std::env::var("TERM").unwrap_or_else(|_| PtyConfig::default().term_type)
}

/// `-W` serves the program that started it, so it stays in the foreground.
fn forks_after_authentication(cli: &Cli, effective: &bssh::ssh::ssh_config::SshHostConfig) -> bool {
    cli.stdio_forward.is_none() && effective.fork_after_authentication.unwrap_or(false)
}

fn cli_tty_mode(cli: &Cli) -> CliTtyMode {
    match cli.tty_requests {
        _ if cli.no_tty => CliTtyMode::Disable,
        0 => CliTtyMode::Default,
        1 => CliTtyMode::Request,
        _ => CliTtyMode::Force,
    }
}

/// Whether nothing but errors and the output of the hosts is wanted.
fn is_quiet(cli: &Cli, ctx: &AppContext) -> bool {
    cli.quiet
        || (!ctx.nodes.is_empty()
            && ctx
                .nodes
                .iter()
                .all(|node| ctx.ssh_config.find_node_config(node).is_quiet()))
}

/// Say once that the terminal that the user asked for needs one here, as `ssh` does.
fn tell_about_missing_terminal(cli: &Cli, ctx: &AppContext) {
    let runs_session = matches!(cli.command, None | Some(Commands::Interactive { .. }))
        && !cli.no_remote_command
        && cli.stdio_forward.is_none()
        // sudo gets one all the same.
        && !cli.sudo_password;
    if !runs_session || cli.quiet {
        return;
    }
    let tty_mode = cli_tty_mode(cli);
    let is_terminal = std::io::stdin().is_terminal();
    let lacks_terminal = ctx.nodes.iter().any(|node| {
        let config = ctx.ssh_config.find_node_config(node);
        let is_asked = match tty_mode {
            CliTtyMode::Request => true,
            CliTtyMode::Default => config
                .request_tty
                .as_deref()
                .is_some_and(|value| value.eq_ignore_ascii_case("yes")),
            CliTtyMode::Force | CliTtyMode::Disable => false,
        };
        let has_input = is_terminal && !config.stdin_null.unwrap_or(false);
        is_asked && !has_input && !config.hides_info()
    });
    if lacks_terminal {
        eprintln!("Pseudo-terminal will not be allocated because stdin is not a terminal.");
    }
}

fn resolve_ssh_mode_interactive_policy(
    config: &bssh::ssh::ssh_config::SshHostConfig,
    node: &Node,
    tty_mode: CliTtyMode,
    stdin_is_terminal: bool,
    jump_spec: Option<&str>,
) -> Result<Option<SessionPolicy>> {
    let policy = SessionPolicy::resolve_with_jump_spec(
        config,
        node,
        None,
        tty_mode,
        stdin_is_terminal,
        jump_spec,
    )?;
    Ok((matches!(policy.request, SessionRequest::Shell) && !policy.stdin_null).then_some(policy))
}

/// Handle exec command or SSH mode interactive session
async fn handle_exec_command(
    cli: &Cli,
    ctx: &AppContext,
    command: &str,
    ssh_password: Option<Arc<Password>>,
) -> Result<()> {
    if let Some(target) = &cli.stdio_forward {
        anyhow::ensure!(
            cli.is_ssh_mode() && ctx.nodes.len() == 1,
            "-W requires exactly one SSH destination"
        );
        let node = ctx
            .nodes
            .first()
            .context("-W requires an SSH destination node")?;
        let effective_cluster_name = ctx.cluster_name.as_deref().or(cli.cluster.as_deref());
        let resolver = build_ssh_connection_config_resolver(cli, ctx, effective_cluster_name);
        let resolved = resolver.resolve_for_node(node);
        let policy = resolver.policy_without_session_options(node, &resolved)?;
        let key_path = determine_ssh_key_path(
            cli,
            &ctx.config,
            &ctx.ssh_config,
            Some(node.config_host()),
            effective_cluster_name,
        );
        #[cfg(target_os = "macos")]
        let use_keychain = determine_use_keychain(&ctx.ssh_config, Some(node.config_host()));
        let config = ConnectionConfig {
            key_path: key_path.as_deref(),
            strict_mode: None,
            use_agent: cli.use_agent,
            use_password: cli.password,
            #[cfg(target_os = "macos")]
            use_keychain,
            timeout_seconds: None,
            connect_timeout_seconds: cli.connect_timeout,
            jump_hosts_spec: cli.jump_hosts.as_deref(),
            ssh_connection_config: Some(&resolved),
            ssh_connection_config_resolver: Some(&resolver),
            session_policy: Some(&policy),
            ssh_password,
        };
        let mut client = SshClient::new(node.host.clone(), node.port, node.username.clone());
        return client
            .connect_and_forward_stdio((target.host.clone(), target.port), &config)
            .await;
    }

    // Resolve policy even for a plain ssh-compatible shell. Remote/subsystem/
    // none requests stay on the command executor; shell requests retain the
    // existing interactive stdin, PTY resize, and byte-stream implementation.
    let interactive_policy = if cli.is_ssh_mode() && command.is_empty() {
        let node = ctx
            .nodes
            .first()
            .context("SSH interactive mode requires a destination node")?;
        let effective = ctx.ssh_config.find_node_config(node);
        let effective_cluster_name = ctx.cluster_name.as_deref().or(cli.cluster.as_deref());
        let connection_config =
            build_ssh_connection_config_resolver(cli, ctx, effective_cluster_name)
                .resolve_for_node(node);
        let jump_spec = connection_config.jump_hosts_for_tokens();
        resolve_ssh_mode_interactive_policy(
            &effective,
            node,
            cli_tty_mode(cli),
            std::io::stdin().is_terminal(),
            jump_spec,
        )?
    } else {
        None
    };

    if let Some(session_policy) = interactive_policy {
        // SSH mode interactive session (like ssh user@host)
        tracing::info!("Starting SSH interactive session to {}", ctx.nodes[0].host);

        let hostname = cli.parse_destination().map(|(_, host, _)| host);
        let key_path = determine_ssh_key_path(
            cli,
            &ctx.config,
            &ctx.ssh_config,
            hostname.as_deref(),
            ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
        );

        let pty_config = PtyConfig {
            force_pty: session_policy.pty_required,
            disable_pty: !session_policy.request_pty,
            term_type: terminal_name(),
            ..Default::default()
        };
        let use_pty = Some(session_policy.request_pty);

        #[cfg(target_os = "macos")]
        let use_keychain = determine_use_keychain(&ctx.ssh_config, hostname.as_deref());

        let cli_jump_hosts = cli.jump_hosts.clone();

        // Build SSH connection config with keepalive settings for SSH mode interactive session
        let effective_cluster_name = ctx.cluster_name.as_deref().or(cli.cluster.as_deref());
        let ssh_connection_config_resolver =
            build_ssh_connection_config_resolver(cli, ctx, effective_cluster_name);
        let ssh_connection_config = ssh_connection_config_resolver.resolve_for_node(&ctx.nodes[0]);

        let interactive_cmd = InteractiveCommand {
            single_node: true,
            multiplex: false,
            prompt_format: String::new(),
            history_file: PathBuf::from("~/.bssh_history"),
            work_dir: None,
            nodes: ctx.nodes.clone(),
            config: ctx.config.clone(),
            interactive_config: ctx.config.get_interactive_config(None),
            cluster_name: None,
            key_path,
            use_agent: cli.use_agent,
            use_password: cli.password,
            ssh_password,
            #[cfg(target_os = "macos")]
            use_keychain,
            jump_hosts: cli_jump_hosts,
            pty_config,
            use_pty,
            session_policy: Some(session_policy),
            ssh_connection_config,
            ssh_connection_config_resolver: Some(ssh_connection_config_resolver),
            connect_timeout: cli.connect_timeout,
        };

        let result = interactive_cmd.execute().await?;

        if cli.verbose > 0 {
            eprintln!("Session ended.");
            eprintln!("Duration: {}", format_duration(result.duration));
            eprintln!("Commands executed: {}", result.commands_executed);
        }

        // Also ensures proper termination.
        std::process::exit(shell_exit_code(result.exit_status));
    } else {
        // Regular command execution
        let timeout = if let Some(t) = cli.timeout {
            // User explicitly specified --timeout, use it directly (including 0 for unlimited)
            Some(t)
        } else {
            // User did not specify --timeout, fall back to config
            ctx.config
                .get_timeout(ctx.cluster_name.as_deref().or(cli.cluster.as_deref()))
        };

        let hostname = if cli.is_ssh_mode() {
            cli.parse_destination().map(|(_, host, _)| host)
        } else {
            None
        };
        let key_path = determine_ssh_key_path(
            cli,
            &ctx.config,
            &ctx.ssh_config,
            hostname.as_deref(),
            ctx.cluster_name.as_deref().or(cli.cluster.as_deref()),
        );

        // Determine if we should use macOS Keychain for passphrases
        #[cfg(target_os = "macos")]
        let use_keychain = determine_use_keychain(&ctx.ssh_config, hostname.as_deref());

        // The jump hosts of ssh_config and of the configuration file are part of
        // the settings of each node. Only the command line has one for all.
        let effective_cluster_name = ctx.cluster_name.as_deref().or(cli.cluster.as_deref());
        let cli_jump_hosts = cli.jump_hosts.clone();
        if let Some(ref jump_hosts) = cli_jump_hosts {
            tracing::info!("Using CLI jump host override: {jump_hosts}");
        }

        // Build SSH connection config resolver for exec mode. Each executor
        // task resolves it against that task's node host.
        let ssh_connection_config_resolver =
            build_ssh_connection_config_resolver(cli, ctx, effective_cluster_name);

        // Get sudo password if flag is set
        let sudo_password = if cli.sudo_password {
            anyhow::ensure!(
                std::env::var("BSSH_SUDO_PASSWORD").is_ok()
                    || !all_targets_use_batch_mode(&ssh_connection_config_resolver, &ctx.nodes),
                "BatchMode does not allow to ask for the sudo password; set BSSH_SUDO_PASSWORD"
            );
            Some(Arc::new(get_sudo_password(true)?))
        } else {
            None
        };

        let params = ExecuteCommandParams {
            nodes: ctx.nodes.clone(),
            command,
            max_parallel: ctx.max_parallel,
            key_path: key_path.as_deref(),
            use_agent: cli.use_agent,
            use_password: cli.password,
            ssh_password,
            #[cfg(target_os = "macos")]
            use_keychain,
            output_dir: cli.output_dir.as_deref(),
            stream: cli.stream,
            no_prefix: cli.no_prefix,
            quiet: is_quiet(cli, ctx),
            pdsh: cli.pdsh_compat,
            byte_transparent: cli.is_ssh_mode(),
            timeout,
            connect_timeout: cli.connect_timeout,
            jump_hosts: cli_jump_hosts.as_deref(),
            require_all_success: cli.require_all_success,
            check_all_nodes: cli.check_all_nodes,
            any_failure: cli.any_failure,
            sudo_password,
            batch: cli.batch,
            fail_fast: cli.fail_fast,
            ssh_config: Some(&ctx.ssh_config),
            tty_mode: cli_tty_mode(cli),
            ssh_connection_config_resolver,
        };
        execute_command(params).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(host: &str) -> Node {
        Node::new(host.to_string(), 22, "user".to_string()).with_default_user(true)
    }

    fn interactive_command() -> Option<Commands> {
        Some(Commands::Interactive {
            single_node: false,
            multiplex: true,
            prompt_format: None,
            history_file: None,
            work_dir: None,
        })
    }

    #[test]
    fn plain_ssh_shell_always_consumes_the_resolved_session_policy() {
        let node =
            Node::new("127.0.0.1".into(), 2222, "remote".into()).with_original_host("alias".into());

        let plain = resolve_ssh_mode_interactive_policy(
            &bssh::ssh::ssh_config::SshHostConfig::default(),
            &node,
            CliTtyMode::Default,
            true,
            None,
        )
        .unwrap()
        .expect("plain ssh must use the interactive policy path");
        assert_eq!(plain.request, SessionRequest::Shell);
        assert!(plain.request_pty);
        assert!(plain.environment.is_empty());
        assert!(plain.local_command.is_none());

        let mut configured = bssh::ssh::ssh_config::SshHostConfig::default();
        configured.permit_local_command = Some(true);
        configured.local_command = Some("true".into());
        configured.request_tty = Some("force".into());
        configured.session_type = Some("default".into());
        configured.set_env.insert("JUMP".into(), "%j".into());
        let resolved = resolve_ssh_mode_interactive_policy(
            &configured,
            &node,
            CliTtyMode::Default,
            false,
            Some("bastion.example"),
        )
        .unwrap()
        .expect("configured default session must retain the interactive path");
        assert_eq!(resolved.request, SessionRequest::Shell);
        assert!(resolved.request_pty);
        assert_eq!(
            resolved.environment,
            [(String::from("JUMP"), String::from("bastion.example"))]
        );
        assert_eq!(resolved.local_command.as_deref(), Some("true"));

        configured.remote_command = None;
        configured.stdin_null = Some(true);
        assert!(
            resolve_ssh_mode_interactive_policy(
                &configured,
                &node,
                CliTtyMode::Default,
                true,
                None,
            )
            .unwrap()
            .is_none(),
            "StdinNull shells must use the EOF-capable raw executor"
        );
        configured.stdin_null = None;

        configured.remote_command = Some("true".into());
        assert!(
            resolve_ssh_mode_interactive_policy(
                &configured,
                &node,
                CliTtyMode::Default,
                true,
                None,
            )
            .unwrap()
            .is_none(),
            "non-shell policies must stay on the command executor"
        );
    }

    #[test]
    fn sudo_password_applies_only_to_exec_commands() {
        assert!(sudo_password_is_applicable(&None, "uptime"));

        assert!(!sudo_password_is_applicable(&None, ""));
        assert!(!sudo_password_is_applicable(&Some(Commands::Ping), "true"));
        assert!(!sudo_password_is_applicable(
            &Some(Commands::NetworkPing {
                count: 1,
                timeout: 1.0,
                interval: 0.2,
            }),
            "",
        ));
        assert!(!sudo_password_is_applicable(&interactive_command(), ""));
        assert!(!sudo_password_is_applicable(
            &Some(Commands::CacheStats {
                detailed: false,
                clear: false,
                maintain: false,
            }),
            "",
        ));
    }

    #[test]
    fn ssh_password_is_not_collected_for_local_only_subcommands() {
        assert!(ssh_password_is_applicable(&None));
        assert!(ssh_password_is_applicable(&Some(Commands::Ping)));
        assert!(ssh_password_is_applicable(&interactive_command()));

        assert!(!ssh_password_is_applicable(&Some(Commands::List)));
        assert!(!ssh_password_is_applicable(&Some(Commands::NetworkPing {
            count: 1,
            timeout: 1.0,
            interval: 0.2,
        })));
        assert!(!ssh_password_is_applicable(&Some(Commands::CacheStats {
            detailed: false,
            clear: false,
            maintain: false,
        })));
    }

    #[test]
    fn batch_mode_target_set_controls_password_collection_exactly_once() {
        let all_batch =
            bssh::ssh::SshConfig::parse("Host one two jump\n    BatchMode yes\n").unwrap();
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(all_batch));
        assert!(all_targets_use_batch_mode(
            &resolver,
            &["one", "two", "jump"].map(node)
        ));
        let calls = std::cell::Cell::new(0);
        let password = collect_ssh_password_with(false, || {
            calls.set(calls.get() + 1);
            Password::new("secret".to_string())
        })
        .unwrap();
        assert!(password.is_none());
        assert_eq!(calls.get(), 0);

        let mixed = bssh::ssh::SshConfig::parse(
            "Host batch\n    BatchMode yes\nHost interactive\n    BatchMode no\n",
        )
        .unwrap();
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(mixed));
        assert!(!all_targets_use_batch_mode(
            &resolver,
            &["batch", "interactive"].map(node)
        ));
        let password = collect_ssh_password_with(true, || {
            calls.set(calls.get() + 1);
            Password::new("secret".to_string())
        })
        .unwrap();
        assert!(password.is_some());
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn effective_proxy_jump_hops_participate_in_batch_mode_prompt_policy() {
        let target = ["target"].map(node);
        let mixed = bssh::ssh::SshConfig::parse(
            "Host target\n    BatchMode yes\n    ProxyJump jump\nHost jump\n    BatchMode no\n",
        )
        .unwrap();
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(mixed));
        assert!(any_login_may_use_password(&resolver, &target).unwrap());

        let all_batch = bssh::ssh::SshConfig::parse(
            "Host target\n    BatchMode yes\n    ProxyJump jump\nHost jump\n    BatchMode yes\n",
        )
        .unwrap();
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(all_batch));
        assert!(!any_login_may_use_password(&resolver, &target).unwrap());

        let proxy_command = bssh::ssh::SshConfig::parse(
            "Host target\n    BatchMode yes\n    ProxyCommand ssh jump nc %h %p\nHost jump\n    BatchMode no\n",
        )
        .unwrap();
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(proxy_command));
        assert!(!any_login_may_use_password(&resolver, &target).unwrap());
    }

    /// `mkdir` succeeds only once for each name, so a second lookup of a host
    /// would not select the block.
    #[test]
    #[cfg(unix)]
    fn the_password_decision_resolves_each_host_once() {
        let directory = tempfile::tempdir().unwrap();
        let config = bssh::ssh::SshConfig::parse(&format!(
            "Host one two\n    ProxyJump jump\nMatch exec \"mkdir {}/%n\"\n    BatchMode yes\n",
            directory.path().display()
        ))
        .unwrap();
        let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(config));
        let targets = ["one", "two"].map(node);
        assert!(!any_login_may_use_password(&resolver, &targets).unwrap());
        for host in ["one", "two", "jump"] {
            assert!(directory.path().join(host).is_dir(), "{host}");
        }
    }

    /// The jump host logs in as its own user, so that one selects `Match` blocks.
    #[test]
    fn batch_mode_of_a_jump_host_does_not_depend_on_the_command_line_user() {
        for (user, may_use_password) in [("cliuser", true), ("hopuser", false)] {
            let mut config = bssh::ssh::SshConfig::parse(&format!(
                "Host jump\n    User hopuser\nHost target\n    ProxyJump jump\n    BatchMode yes\nMatch user {user}\n    BatchMode yes\n"
            ))
            .unwrap();
            config.apply_cli_options(&["User=cliuser".into()]).unwrap();
            let resolver = SshConnectionConfigResolver::new().with_ssh_config(Some(config));
            assert_eq!(
                any_login_may_use_password(&resolver, &["target"].map(node)).unwrap(),
                may_use_password,
                "{user}"
            );
        }
    }

    #[test]
    fn batch_mode_of_a_jump_host_follows_the_user_of_its_specification() {
        let config = bssh::ssh::SshConfig::parse(
            "Host jump\n    User hopuser\nHost target\n    BatchMode yes\nMatch user spec\n    BatchMode yes\n",
        )
        .unwrap();
        for (jump, may_use_password) in [("spec@jump", false), ("jump", true)] {
            let resolver = SshConnectionConfigResolver::new()
                .with_ssh_config(Some(config.clone()))
                .with_cli_proxy_jump(Some(jump.into()));
            assert_eq!(
                any_login_may_use_password(&resolver, &["target"].map(node)).unwrap(),
                may_use_password,
                "{jump}"
            );
        }
    }
}
