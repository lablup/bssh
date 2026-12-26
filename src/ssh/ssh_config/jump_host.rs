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

//! The settings of a jump host, and what the command line means for them.
//!
//! The options of the command line describe the destination. OpenSSH starts a
//! jump host as another `ssh` without any `-o` option, so a jump host gets its
//! settings from ssh_config. This is the rule here too, also for options that
//! are added later. [`options_for_jump_host`] lists the exceptions.

use std::collections::HashSet;

use anyhow::{Context, Result};

use super::SshConfig;
use super::diagnostic::escape_field;
use super::evaluation::Target;
use super::types::SshHostConfig;
use crate::jump::parser::get_max_jump_hosts;
use crate::jump::{JumpHost, parse_jump_hosts};
use crate::ssh::known_hosts::StrictHostKeyChecking;
use crate::ssh::tokio_client::{MIN_RSA_BITS, is_direct_proxy_jump};

/// A jump host with the one before it in the same specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hop {
    pub(crate) jump_host: JumpHost,
    pub(crate) previous: Option<JumpHost>,
}

impl Hop {
    /// The first jump host of a specification.
    pub(crate) fn first(jump_host: JumpHost) -> Self {
        Self {
            jump_host,
            previous: None,
        }
    }

    /// The jump hosts of one specification.
    pub(crate) fn list(jump_hosts: &[JumpHost]) -> Vec<Self> {
        let previous = std::iter::once(None).chain(jump_hosts.iter().cloned().map(Some));
        let hops = jump_hosts.iter().cloned().zip(previous);
        hops.map(|(jump_host, previous)| Self {
            jump_host,
            previous,
        })
        .collect()
    }
}

/// The whole way through `jump_hosts`, which must not be empty.
///
/// OpenSSH starts the first jump host as an `ssh` without `-J`. That one follows
/// the `ProxyJump` of its own settings, so those jump hosts come before it, and
/// the same is true for the first one of them.
pub(super) fn route(config: &SshConfig, jump_hosts: &[JumpHost]) -> Result<Vec<Hop>> {
    let mut route = Hop::list(jump_hosts);
    let mut followed = HashSet::new();
    while let Some(first) = route.first() {
        let settings = config.evaluate_jump_host(first)?;
        let specification = settings.proxy_jump.as_deref();
        let Some(specification) = specification.filter(|value| !is_direct_proxy_jump(value)) else {
            break;
        };
        let name = first.jump_host.to_string();
        let name = escape_field(&name);
        // The settings of a jump host do not change in a run.
        anyhow::ensure!(
            followed.insert(first.jump_host.clone()),
            "The ProxyJump settings in ssh_config lead back to the jump host '{name}'. If it is reached directly, set 'ProxyJump none' for it before the other settings"
        );
        let before = parse_jump_hosts(specification).with_context(|| {
            format!("The ProxyJump of the jump host '{name}' in ssh_config is not valid")
        })?;
        route.splice(0..0, Hop::list(&before));
        let maximum = get_max_jump_hosts();
        anyhow::ensure!(
            route.len() <= maximum,
            "The ProxyJump of the jump host '{name}' in ssh_config makes a chain of {} jump hosts (maximum allowed: {maximum}). Use fewer of them or set the environment variable BSSH_MAX_JUMP_HOSTS",
            route.len()
        );
    }
    Ok(route)
}

/// The options of the command line that apply to a jump host.
///
/// `options` is the block that holds them, and `RevokedHostKeys` is added in
/// [`find_config`], as is a larger `RequiredRSASize`. A new option needs a line
/// here only if a jump host has to get it. The reasons for the exceptions:
///
/// - Without `BatchMode yes`, a script would wait for an answer.
/// - Without `StrictHostKeyChecking yes` or `ask`, a jump host would be checked less.
///   Other values could make the check weaker than ssh_config says.
/// - Existing logins through a bastion depend on the identities.
/// - The transport options concern the connection and cannot weaken the check of
///   the host key.
fn options_for_jump_host(options: &SshHostConfig) -> SshHostConfig {
    let options = options.clone();
    SshHostConfig {
        // The block itself.
        from_command_line: options.from_command_line,
        block_type: options.block_type,
        host_patterns: options.host_patterns,
        // Only the strict values.
        batch_mode: options.batch_mode.filter(|is_on| *is_on),
        strict_host_key_checking: options.strict_host_key_checking.filter(|value| {
            StrictHostKeyChecking::from_config_value(value) == Ok(StrictHostKeyChecking::Yes)
        }),
        // Identities.
        identity_files: options.identity_files,
        identity_file_args: options.identity_file_args,
        certificate_files: options.certificate_files,
        certificate_file_args: options.certificate_file_args,
        identities_only: options.identities_only,
        security_key_provider: options.security_key_provider,
        // Transport.
        ciphers: options.ciphers,
        resolved_ciphers: options.resolved_ciphers,
        macs: options.macs,
        resolved_macs: options.resolved_macs,
        kex_algorithms: options.kex_algorithms,
        resolved_kex_algorithms: options.resolved_kex_algorithms,
        compression: options.compression,
        connect_timeout: options.connect_timeout,
        connection_attempts: options.connection_attempts,
        server_alive_interval: options.server_alive_interval,
        server_alive_count_max: options.server_alive_count_max,
        address_family: options.address_family,
        bind_address: options.bind_address,
        rekey_limit: options.rekey_limit,
        log_level: options.log_level,
        ..Default::default()
    }
}

/// Find the configuration of `target`, which is a jump host.
///
/// All settings of a jump host come from here.
pub(super) fn find_config(config: &SshConfig, target: &Target) -> Result<SshHostConfig> {
    let options: Vec<_> = config.command_line().map(options_for_jump_host).collect();
    let mut found = config.evaluate_with(target, &options)?;
    found.passed_on_identity_files = options.iter().map(|block| block.identity_files.len()).sum();
    let given = command_line(config, |block| {
        Some(&block.revoked_host_keys).filter(|files| !files.is_empty())
    });
    if let Some(given) = given {
        revoke_also(&mut found.revoked_host_keys, given);
    }
    // Only a larger value is stricter than what the files say.
    let given = command_line(config, |block| block.required_rsa_size);
    if given > found.required_rsa_size.or(Some(MIN_RSA_BITS)) {
        found.required_rsa_size = given;
    }
    // `ask` is stricter than all other values but `yes`.
    let mode = |value: Option<&str>| {
        value.and_then(|value| StrictHostKeyChecking::from_config_value(value).ok())
    };
    let given = command_line(config, |block| block.strict_host_key_checking.as_deref());
    if mode(given) == Some(StrictHostKeyChecking::Ask)
        && mode(found.strict_host_key_checking.as_deref()) != Some(StrictHostKeyChecking::Yes)
    {
        found.strict_host_key_checking = given.map(str::to_owned);
    }
    Ok(found)
}

/// Add the files of `RevokedHostKeys` on the command line, `given`, to the ones
/// of a jump host. Neither place can take a key off the list of the other one.
fn revoke_also(own: &mut Vec<String>, given: &[String]) {
    let is_list = |files: &[String]| {
        !files
            .iter()
            .any(|file| file.eq_ignore_ascii_case("none") || file == "/dev/null")
    };
    if !is_list(given) {
        return;
    }
    let own_files = if is_list(own) {
        std::mem::take(own)
    } else {
        Vec::new()
    };
    *own = given.to_vec();
    own.extend(own_files.into_iter().filter(|file| !given.contains(file)));
}

/// The first value of an option on the command line.
fn command_line<'a, T>(
    config: &'a SshConfig,
    value: impl Fn(&'a SshHostConfig) -> Option<T>,
) -> Option<T> {
    config.command_line().find_map(value)
}

/// Settings for the host key of the destination that a jump host does not use.
///
/// A key that is new to the files of the jump host must not contradict the files
/// named here, and messages explain why its key was refused or accepted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DestinationHostKeyOptions {
    /// The jump host as the user names it.
    pub(crate) jump_host: String,
    /// `-o UserKnownHostsFile`
    pub(crate) user_known_hosts_file: Vec<String>,
    /// `-o GlobalKnownHostsFile`
    pub(crate) global_known_hosts_file: Vec<String>,
    /// `-o KnownHostsCommand` names a command.
    pub(crate) known_hosts_command: bool,
    /// `-o StrictHostKeyChecking` has a value other than `yes` and `ask`.
    pub(crate) weaker_mode: bool,
    /// Nothing sets `StrictHostKeyChecking` for the jump host.
    pub(crate) jump_host_has_default_mode: bool,
    /// ssh_config gives the destination `StrictHostKeyChecking yes`. The chain,
    /// which knows the destination, sets this.
    pub(crate) destination_is_strict: bool,
}

/// What [`find_config`] leaves out for `hostname`.
pub(super) fn destination_host_key_options(
    config: &SshConfig,
    hostname: &str,
) -> DestinationHostKeyOptions {
    DestinationHostKeyOptions {
        jump_host: hostname.to_owned(),
        user_known_hosts_file: command_line(config, |block| block.user_known_hosts_file.clone())
            .unwrap_or_default(),
        global_known_hosts_file: command_line(config, |block| {
            block.global_known_hosts_file.clone()
        })
        .unwrap_or_default(),
        known_hosts_command: command_line(config, |block| block.known_hosts_command.as_ref())
            .is_some_and(|command| !command.eq_ignore_ascii_case("none")),
        weaker_mode: command_line(config, |block| block.strict_host_key_checking.as_deref())
            .is_some_and(|value| {
                !StrictHostKeyChecking::from_config_value(value)
                    .is_ok_and(StrictHostKeyChecking::is_strict)
            }),
        ..Default::default()
    }
}

#[cfg(test)]
#[path = "jump_host_tests.rs"]
mod tests;
