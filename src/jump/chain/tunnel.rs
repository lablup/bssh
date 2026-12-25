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

use super::auth::authenticate_connection;
use crate::jump::parser::JumpHost;
use crate::jump::rate_limiter::ConnectionRateLimiter;
use crate::security::Password;
use crate::ssh::known_hosts::StrictHostKeyChecking;
use crate::ssh::tokio_client::connect_timeout::{HandshakeLimit, bounded_handshake, bounded_step};
use crate::ssh::tokio_client::connection::{
    KnownHostRuntimePolicy, apply_known_hosts_command_order, unknown_address,
};
use crate::ssh::tokio_client::host_key_question::{QuestionSlot, with_answers};
use crate::ssh::tokio_client::{
    AddressFamily, AuthMethod, Client, ClientHandler, Error, SshConnectionConfig,
};
use anyhow::{Context, Result};
use russh::Channel;
use russh::client::Msg;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::OnceCell;
use tracing::debug;

/// Open a channel to a host behind `previous`, which looks up its name.
///
/// The name is never looked up here, not even for messages or for the check of
/// the host key: the resolver of this machine may not know it, may give the
/// address of another host, or tell others that it was asked. So nothing knows the
/// address, as with `ProxyCommand`. A forced address family only excludes an
/// address that is given as such, because the request has no field for it.
async fn open_channel_behind(
    previous: &Client,
    host: &str,
    port: u16,
    address_family: AddressFamily,
) -> Result<Channel<Msg>, Error> {
    if address_family.is_forced() {
        match host.parse().map(|address| SocketAddr::new(address, port)) {
            Ok(address) if !address_family.matches(&address) => {
                return Err(Error::NoAddressForFamily {
                    host: host.to_string(),
                    family: address_family,
                });
            }
            Ok(_) => {}
            Err(_) => debug!(
                "The host before {host} looks up its address, which may not be an {address_family} one"
            ),
        }
    }
    previous.open_direct_tcpip_channel((host, port), None).await
}

/// Connect to a jump host through a previous SSH connection
#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_through_tunnel(
    previous_client: &Client,
    jump_host: &JumpHost,
    key_path: Option<&Path>,
    use_agent: bool,
    use_password: bool,
    pre_collected_password: Option<Arc<Password>>,
    rate_limiter: &ConnectionRateLimiter,
    ssh_connection_config: &SshConnectionConfig,
) -> Result<Client> {
    debug!(
        "Opening tunnel to jump host: {} ({}:{})",
        jump_host,
        jump_host.host,
        jump_host.effective_port()
    );

    // Apply rate limiting for intermediate jump hosts
    rate_limiter
        .try_acquire(&jump_host.host.clone())
        .await
        .with_context(|| format!("Rate limited for jump host {}", jump_host.host))?;

    // Prepared once, because that may ask the user.
    let auth_method = OnceCell::new();
    with_answers(|question| {
        open_jump_host(
            previous_client,
            jump_host,
            async || {
                let method = auth_method.get_or_try_init(|| {
                    super::auth::determine_auth_method(
                        jump_host,
                        key_path,
                        use_agent,
                        use_password,
                        pre_collected_password.clone(),
                        ssh_connection_config,
                    )
                });
                method.await.cloned()
            },
            ssh_connection_config,
            question,
        )
    })
    .await
}

/// Make one connection to a jump host. `auth_method` is only asked for once the
/// host can be reached.
async fn open_jump_host(
    previous_client: &Client,
    jump_host: &JumpHost,
    auth_method: impl AsyncFnOnce() -> Result<AuthMethod>,
    ssh_connection_config: &SshConnectionConfig,
    question: QuestionSlot,
) -> Result<Client> {
    // Create a direct-tcpip channel through the previous connection
    // This hop's own ConnectTimeout bounds its carrier (the direct-tcpip
    // channel open) and, with what is left, its banner and key exchange; see
    // `tokio_client::connect_timeout`. Authentication is not bounded.
    let connect_timeout = ssh_connection_config.effective_connect_timeout(None);
    let carrier_started = Instant::now();
    let channel = bounded_step(
        connect_timeout,
        &jump_host.host,
        jump_host.effective_port(),
        "jump-host channel open",
        open_channel_behind(
            previous_client,
            &jump_host.host,
            jump_host.effective_port(),
            ssh_connection_config.address_family,
        ),
    )
    .await?
    .with_context(|| {
        format!(
            "Failed to open direct-tcpip channel to jump host {}:{}",
            jump_host.host,
            jump_host.effective_port()
        )
    })?;
    // Only the channel open counts against the handshake budget; the
    // credential and host-key preparation below may wait on the user.
    let carrier_elapsed = carrier_started.elapsed();

    // Convert the channel to a stream
    let stream = channel.into_stream();

    // Create SSH client over the tunnel stream
    let auth_method = auth_method().await?;

    let original_host = ssh_connection_config
        .original_host
        .as_deref()
        .unwrap_or(&jump_host.host);
    let policy = KnownHostRuntimePolicy::from_config(
        ssh_connection_config,
        &jump_host.effective_user(),
        &jump_host.host,
        original_host,
        jump_host.effective_port(),
    );
    // SECURITY: Always verify host keys for jump hosts to prevent MITM attacks
    let check_method = crate::ssh::known_hosts::get_check_method_for_target(
        ssh_connection_config.strict_host_key_checking,
        ssh_connection_config,
        &jump_host.host,
        jump_host.effective_port(),
        &jump_host.effective_user(),
    );
    let mut config = ssh_connection_config.to_russh_config();
    if ssh_connection_config.order_host_key_algorithms {
        apply_known_hosts_command_order(
            &mut config,
            &policy,
            ssh_connection_config.host_key_alias.as_deref(),
            &check_method,
        )
        .await?;
    }
    let config = Arc::new(config);

    let socket_addr = unknown_address(jump_host.effective_port());
    let handler =
        ClientHandler::new_with_policy(jump_host.host.clone(), socket_addr, check_method, policy)
            .with_question_slot(question)
            .with_suppress_auth_banner(ssh_connection_config.suppress_auth_banner)
            .with_kex_diagnostics(ssh_connection_config.emit_kex_diagnostics);
    let fatal_transport = handler.fatal_transport_state();
    let hostkey_rotation = handler.hostkey_rotation_tasks();
    let remote_forward_registry = handler.remote_forward_registry();
    let agent_forwarding = handler.agent_forwarding_state();
    let connection_info = handler.connection_info_state();

    // Connect through the stream
    let handle = bounded_handshake(
        config,
        stream,
        handler,
        HandshakeLimit::after_carrier(connect_timeout, carrier_elapsed),
        &jump_host.host,
        jump_host.effective_port(),
    )
    .await?
    .with_context(|| {
        format!(
            "Failed to establish SSH connection over tunnel to {}:{}",
            jump_host.host,
            jump_host.effective_port()
        )
    })?;

    // Authenticate
    let mut handle = handle;
    let host_desc = format!(
        "jump host '{}:{}'",
        jump_host.host,
        jump_host.effective_port()
    );
    authenticate_connection(
        &mut handle,
        &jump_host.effective_user(),
        auth_method,
        &host_desc,
        fatal_transport.connection_end(),
        connection_info.has_changed_key(),
        ssh_connection_config.required_rsa_size,
    )
    .await
    .or_else(|error| {
        fatal_transport
            .take_error()
            .map(anyhow::Error::new)
            .map_or(Err(error), Err)
    })
    .with_context(|| {
        format!(
            "Failed to authenticate to {} as user '{}'",
            host_desc,
            jump_host.effective_user()
        )
    })?;

    // Create our Client wrapper
    let client = Client::from_authenticated_handle_with_policy_state(
        Arc::new(handle),
        jump_host.effective_user(),
        socket_addr,
        fatal_transport,
        hostkey_rotation,
        remote_forward_registry,
        agent_forwarding,
        connection_info,
    )
    .await;

    Ok(client)
}

/// Connect to the final destination through the last jump host
#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_to_destination(
    jump_client: &Client,
    destination_host: &str,
    destination_port: u16,
    destination_user: &str,
    dest_auth_method: AuthMethod,
    strict_mode: StrictHostKeyChecking,
    rate_limiter: &ConnectionRateLimiter,
    ssh_connection_config: &SshConnectionConfig,
) -> Result<Client> {
    debug!(
        "Opening tunnel to destination: {}:{} as user {}",
        destination_host, destination_port, destination_user
    );

    // Apply rate limiting for final destination
    rate_limiter
        .try_acquire(&destination_host.to_string())
        .await
        .with_context(|| format!("Rate limited for destination {destination_host}"))?;

    with_answers(|question| {
        open_destination(
            jump_client,
            destination_host,
            destination_port,
            destination_user,
            dest_auth_method.clone(),
            strict_mode,
            ssh_connection_config,
            question,
        )
    })
    .await
}

/// Make one connection to the destination.
#[allow(clippy::too_many_arguments)]
async fn open_destination(
    jump_client: &Client,
    destination_host: &str,
    destination_port: u16,
    destination_user: &str,
    dest_auth_method: AuthMethod,
    strict_mode: StrictHostKeyChecking,
    ssh_connection_config: &SshConnectionConfig,
    question: QuestionSlot,
) -> Result<Client> {
    // Create a direct-tcpip channel to the final destination
    // The destination's own ConnectTimeout bounds the channel open and the
    // banner and key exchange; authentication is not bounded.
    let connect_timeout = ssh_connection_config.effective_connect_timeout(None);
    let carrier_started = Instant::now();
    let channel = bounded_step(
        connect_timeout,
        destination_host,
        destination_port,
        "destination channel open",
        open_channel_behind(
            jump_client,
            destination_host,
            destination_port,
            ssh_connection_config.address_family,
        ),
    )
    .await?
    .with_context(|| {
        format!(
            "Failed to open direct-tcpip channel to destination {destination_host}:{destination_port}"
        )
    })?;
    let carrier_elapsed = carrier_started.elapsed();

    // Convert the channel to a stream
    let stream = channel.into_stream();

    let policy = KnownHostRuntimePolicy::from_config(
        ssh_connection_config,
        destination_user,
        destination_host,
        ssh_connection_config
            .original_host
            .as_deref()
            .unwrap_or(destination_host),
        destination_port,
    );
    let check_method = crate::ssh::known_hosts::get_check_method_for_target(
        strict_mode,
        ssh_connection_config,
        destination_host,
        destination_port,
        destination_user,
    );
    let mut config = ssh_connection_config.to_russh_config();
    if ssh_connection_config.order_host_key_algorithms {
        apply_known_hosts_command_order(
            &mut config,
            &policy,
            ssh_connection_config.host_key_alias.as_deref(),
            &check_method,
        )
        .await?;
    }
    let config = Arc::new(config);

    let socket_addr = unknown_address(destination_port);
    let handler = ClientHandler::new_with_policy(
        destination_host.to_string(),
        socket_addr,
        check_method,
        policy,
    )
    .with_question_slot(question)
    .with_suppress_auth_banner(ssh_connection_config.suppress_auth_banner)
    .with_kex_diagnostics(ssh_connection_config.emit_kex_diagnostics);
    let fatal_transport = handler.fatal_transport_state();
    let hostkey_rotation = handler.hostkey_rotation_tasks();
    let remote_forward_registry = handler.remote_forward_registry();
    let agent_forwarding = handler.agent_forwarding_state();
    let connection_info = handler.connection_info_state();

    // Connect through the stream
    let handle = bounded_handshake(
        config,
        stream,
        handler,
        HandshakeLimit::after_carrier(connect_timeout, carrier_elapsed),
        destination_host,
        destination_port,
    )
    .await?
    .with_context(|| {
        format!(
            "Failed to establish SSH connection to destination {destination_host}:{destination_port}"
        )
    })?;

    // Authenticate to the final destination
    let mut handle = handle;
    let dest_desc = format!("destination '{}:{}'", destination_host, destination_port);
    authenticate_connection(
        &mut handle,
        destination_user,
        dest_auth_method,
        &dest_desc,
        fatal_transport.connection_end(),
        connection_info.has_changed_key(),
        ssh_connection_config.required_rsa_size,
    )
    .await
    .or_else(|error| {
        fatal_transport
            .take_error()
            .map(anyhow::Error::new)
            .map_or(Err(error), Err)
    })
    .with_context(|| {
        format!(
            "Failed to authenticate to {} as user '{}'",
            dest_desc, destination_user
        )
    })?;

    // Create our Client wrapper
    let client = Client::from_authenticated_handle_with_policy_state(
        Arc::new(handle),
        destination_user.to_string(),
        socket_addr,
        fatal_transport,
        hostkey_rotation,
        remote_forward_registry,
        agent_forwarding,
        connection_info,
    )
    .await;
    client
        .initialize_forwarding(&ssh_connection_config.forwarding_plan)
        .await?;

    Ok(client)
}
