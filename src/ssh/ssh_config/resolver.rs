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

//! How the settings of matching blocks are combined.

use super::types::SshHostConfig;
use std::path::PathBuf;

pub(super) fn effective_hostname(config: &SshHostConfig, original_hostname: &str) -> String {
    config.hostname.as_deref().map_or_else(
        || original_hostname.to_string(),
        |value| expand_hostname_value(value, original_hostname),
    )
}

pub(super) fn expand_hostname_value(value: &str, original_hostname: &str) -> String {
    let mut output = String::with_capacity(value.len() + original_hostname.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            output.push(ch);
            continue;
        }
        match chars.next() {
            Some('h') => output.push_str(original_hostname),
            Some('%') => output.push('%'),
            Some(other) => {
                output.push('%');
                output.push(other);
            }
            None => output.push('%'),
        }
    }
    output
}

pub(super) fn canonicalization_requested(config: &SshHostConfig) -> bool {
    config
        .unimplemented_options
        .get("canonicalizehostname")
        .and_then(|values| values.first())
        .is_some_and(|value| {
            matches!(
                value.to_ascii_lowercase().as_str(),
                "yes" | "true" | "always"
            )
        })
}

/// Merge a matching block using OpenSSH's first-obtained-value rule.
///
/// The final pass reads the same lines again. It does not add what a list has
/// already.
pub(super) fn merge_host_config(
    base: &mut SshHostConfig,
    overlay: &SshHostConfig,
    final_pass: bool,
) {
    // The location must stay the one that supplies the retained value, so a
    // valued directive also replaces the location of an earlier valueless one.
    for (keyword, location) in &overlay.unimplemented_option_sources {
        let supplies_value = overlay.unimplemented_options.contains_key(keyword)
            && !base.unimplemented_options.contains_key(keyword);
        if supplies_value || !base.unimplemented_option_sources.contains_key(keyword) {
            base.unimplemented_option_sources
                .insert(keyword.clone(), location.clone());
        }
    }
    for (keyword, value) in &overlay.unimplemented_options {
        base.unimplemented_options
            .entry(keyword.clone())
            .or_insert_with(|| value.clone());
    }
    for (keyword, value) in &overlay.unknown_options {
        base.unknown_options
            .entry(keyword.clone())
            .or_insert_with(|| value.clone());
    }
    // Blocks are visited in source order, so scalar values only fill empty slots.
    if base.host_patterns.is_empty() && !overlay.host_patterns.is_empty() {
        base.host_patterns = overlay.host_patterns.clone();
    }
    if base.hostname.is_none() && overlay.hostname.is_some() {
        base.hostname = overlay.hostname.clone();
    }
    if base.user.is_none() && overlay.user.is_some() {
        base.user = overlay.user.clone();
    }
    if base.port.is_none() && overlay.port.is_some() {
        base.port = overlay.port;
    }
    if base.tag.is_none() && overlay.tag.is_some() {
        base.tag = overlay.tag.clone();
    }
    if !overlay.identity_files.is_empty() {
        extend_paths_for_pass(
            &mut base.identity_files,
            &mut base.identity_file_args,
            &overlay.identity_files,
            &overlay.identity_file_args,
            final_pass,
        );
    }
    // OpenSSH keeps the first obtained proxy directive. ProxyCommand and
    // ProxyJump compete for the same slot, so either one suppresses all later
    // occurrences of both directives. Only `ProxyJump none` leaves the slot open
    // for a later ProxyCommand.
    if base.proxy_jump.is_none() && base.proxy_command.is_none() {
        base.proxy_jump = overlay.proxy_jump.clone();
    }
    let is_none = |jump: &str| jump.eq_ignore_ascii_case("none");
    if base.proxy_command.is_none() && base.proxy_jump.as_deref().is_none_or(is_none) {
        base.proxy_command = overlay.proxy_command.clone();
    }
    if base.proxy_use_fdpass.is_none() && overlay.proxy_use_fdpass.is_some() {
        base.proxy_use_fdpass = overlay.proxy_use_fdpass;
    }
    if base.strict_host_key_checking.is_none() && overlay.strict_host_key_checking.is_some() {
        base.strict_host_key_checking = overlay.strict_host_key_checking.clone();
    }
    if base.user_known_hosts_file.is_none() && overlay.user_known_hosts_file.is_some() {
        base.user_known_hosts_file = overlay.user_known_hosts_file.clone();
    }
    if base.global_known_hosts_file.is_none() && overlay.global_known_hosts_file.is_some() {
        base.global_known_hosts_file = overlay.global_known_hosts_file.clone();
    }
    if base.forward_agent.is_none() && overlay.forward_agent.is_some() {
        base.forward_agent = overlay.forward_agent;
        base.forward_agent_socket_path = overlay.forward_agent_socket_path.clone();
    }
    if base.forward_x11.is_none() && overlay.forward_x11.is_some() {
        base.forward_x11 = overlay.forward_x11;
    }
    if base.server_alive_interval.is_none() && overlay.server_alive_interval.is_some() {
        base.server_alive_interval = overlay.server_alive_interval;
    }
    if base.server_alive_count_max.is_none() && overlay.server_alive_count_max.is_some() {
        base.server_alive_count_max = overlay.server_alive_count_max;
    }
    if base.connect_timeout.is_none() && overlay.connect_timeout.is_some() {
        base.connect_timeout = overlay.connect_timeout;
    }
    if base.connection_attempts.is_none() && overlay.connection_attempts.is_some() {
        base.connection_attempts = overlay.connection_attempts;
    }
    if base.batch_mode.is_none() && overlay.batch_mode.is_some() {
        base.batch_mode = overlay.batch_mode;
    }
    if base.compression.is_none() && overlay.compression.is_some() {
        base.compression = overlay.compression;
    }
    if base.tcp_keep_alive.is_none() && overlay.tcp_keep_alive.is_some() {
        base.tcp_keep_alive = overlay.tcp_keep_alive;
    }
    if base.preferred_authentications.is_empty() && !overlay.preferred_authentications.is_empty() {
        base.preferred_authentications = overlay.preferred_authentications.clone();
    }
    if base.pubkey_authentication.is_none() && overlay.pubkey_authentication.is_some() {
        base.pubkey_authentication = overlay.pubkey_authentication;
    }
    if base.password_authentication.is_none() && overlay.password_authentication.is_some() {
        base.password_authentication = overlay.password_authentication;
    }
    if base.keyboard_interactive_authentication.is_none()
        && overlay.keyboard_interactive_authentication.is_some()
    {
        base.keyboard_interactive_authentication = overlay.keyboard_interactive_authentication;
    }
    if base.gssapi_authentication.is_none() && overlay.gssapi_authentication.is_some() {
        base.gssapi_authentication = overlay.gssapi_authentication;
    }
    if base.gssapi_delegate_credentials.is_none() && overlay.gssapi_delegate_credentials.is_some() {
        base.gssapi_delegate_credentials = overlay.gssapi_delegate_credentials;
    }
    if base.host_key_algorithms.is_empty() && !overlay.host_key_algorithms.is_empty() {
        base.host_key_algorithms = overlay.host_key_algorithms.clone();
        base.resolved_host_key_algorithms = overlay.resolved_host_key_algorithms.clone();
        base.resolved_host_key_certificates = overlay.resolved_host_key_certificates.clone();
    }
    if base.kex_algorithms.is_empty() && !overlay.kex_algorithms.is_empty() {
        base.kex_algorithms = overlay.kex_algorithms.clone();
        base.resolved_kex_algorithms = overlay.resolved_kex_algorithms.clone();
    }
    if base.ciphers.is_empty() && !overlay.ciphers.is_empty() {
        base.ciphers = overlay.ciphers.clone();
        base.resolved_ciphers = overlay.resolved_ciphers.clone();
    }
    if base.macs.is_empty() && !overlay.macs.is_empty() {
        base.macs = overlay.macs.clone();
        base.resolved_macs = overlay.resolved_macs.clone();
    }
    if !overlay.send_env.is_empty() {
        extend_for_pass(&mut base.send_env, &overlay.send_env, final_pass);
    }
    // As for any option with one value, only the first line counts.
    if base.set_env.is_empty() {
        base.set_env.clone_from(&overlay.set_env);
    }
    if base.refused_by.is_none() {
        base.refused_by.clone_from(&overlay.refused_by);
    }
    if !overlay.local_forward.is_empty() {
        extend_forwardings_for_pass(
            &mut base.local_forward,
            &mut base.local_forward_args,
            &overlay.local_forward,
            &overlay.local_forward_args,
            final_pass,
        );
    }
    if !overlay.remote_forward.is_empty() {
        extend_forwardings_for_pass(
            &mut base.remote_forward,
            &mut base.remote_forward_args,
            &overlay.remote_forward,
            &overlay.remote_forward_args,
            final_pass,
        );
    }
    if !overlay.dynamic_forward.is_empty() {
        extend_forwardings_for_pass(
            &mut base.dynamic_forward,
            &mut base.dynamic_forward_args,
            &overlay.dynamic_forward,
            &overlay.dynamic_forward_args,
            final_pass,
        );
    }
    if !overlay.forwarding_directives.is_empty() {
        extend_for_pass(
            &mut base.forwarding_directives,
            &overlay.forwarding_directives,
            final_pass,
        );
    }
    if base.request_tty.is_none() && overlay.request_tty.is_some() {
        base.request_tty = overlay.request_tty.clone();
    }
    if base.escape_char.is_none() && overlay.escape_char.is_some() {
        base.escape_char = overlay.escape_char.clone();
    }
    if base.log_level.is_none() && overlay.log_level.is_some() {
        base.log_level = overlay.log_level.clone();
    }
    if base.syslog_facility.is_none() && overlay.syslog_facility.is_some() {
        base.syslog_facility = overlay.syslog_facility.clone();
    }
    if base.protocol.is_empty() && !overlay.protocol.is_empty() {
        base.protocol = overlay.protocol.clone();
    }
    if base.address_family.is_none() && overlay.address_family.is_some() {
        base.address_family = overlay.address_family.clone();
    }
    if base.bind_address.is_none() && overlay.bind_address.is_some() {
        base.bind_address = overlay.bind_address.clone();
    }
    if base.clear_all_forwardings.is_none() && overlay.clear_all_forwardings.is_some() {
        base.clear_all_forwardings = overlay.clear_all_forwardings;
    }
    if base.control_master.is_none() && overlay.control_master.is_some() {
        base.control_master = overlay.control_master.clone();
    }
    if base.control_path.is_none() && overlay.control_path.is_some() {
        base.control_path = overlay.control_path.clone();
    }
    if base.control_persist.is_none() && overlay.control_persist.is_some() {
        base.control_persist = overlay.control_persist.clone();
    }
    // Certificate authentication and advanced port forwarding options
    if !overlay.certificate_files.is_empty() {
        // For certificate files, we append them like identity files with deduplication and limit
        const MAX_CERTIFICATE_FILES: usize = 100; // Reasonable limit to prevent memory exhaustion

        let arguments_are_aligned = base.certificate_file_args.len()
            == base.certificate_files.len()
            && overlay.certificate_file_args.len() == overlay.certificate_files.len();
        if !arguments_are_aligned {
            base.certificate_file_args.clear();
        }
        for (index, cert_file) in overlay.certificate_files.iter().enumerate() {
            // Skip if already present (deduplication)
            if !base.certificate_files.contains(cert_file) {
                if base.certificate_files.len() >= MAX_CERTIFICATE_FILES {
                    tracing::warn!(
                        "Maximum number of certificate files ({}) reached, ignoring additional entries",
                        MAX_CERTIFICATE_FILES
                    );
                    break;
                }
                base.certificate_files.push(cert_file.clone());
                if arguments_are_aligned {
                    base.certificate_file_args
                        .push(overlay.certificate_file_args[index].clone());
                }
            }
        }
    }
    if base.ca_signature_algorithms.is_empty() && !overlay.ca_signature_algorithms.is_empty() {
        base.ca_signature_algorithms = overlay.ca_signature_algorithms.clone();
    }
    if base.revoked_host_keys.is_empty() && !overlay.revoked_host_keys.is_empty() {
        base.revoked_host_keys = overlay.revoked_host_keys.clone();
    }
    if base.gateway_ports.is_none() && overlay.gateway_ports.is_some() {
        base.gateway_ports = overlay.gateway_ports.clone();
    }
    if base.exit_on_forward_failure.is_none() && overlay.exit_on_forward_failure.is_some() {
        base.exit_on_forward_failure = overlay.exit_on_forward_failure;
    }
    if base.permit_remote_open.is_empty() && !overlay.permit_remote_open.is_empty() {
        // PermitRemoteOpen is one first-obtained list. Multiple destinations
        // belong to that list; later matching blocks must not widen it.
        base.permit_remote_open = overlay.permit_remote_open.clone();
    }
    if base.hostbased_authentication.is_none() && overlay.hostbased_authentication.is_some() {
        base.hostbased_authentication = overlay.hostbased_authentication;
    }
    if base.hostbased_accepted_algorithms.is_empty()
        && !overlay.hostbased_accepted_algorithms.is_empty()
    {
        base.hostbased_accepted_algorithms = overlay.hostbased_accepted_algorithms.clone();
    }
    // Command execution and automation options
    if base.permit_local_command.is_none() && overlay.permit_local_command.is_some() {
        base.permit_local_command = overlay.permit_local_command;
    }
    if base.local_command.is_none() && overlay.local_command.is_some() {
        base.local_command = overlay.local_command.clone();
    }
    if base.remote_command.is_none() && overlay.remote_command.is_some() {
        base.remote_command = overlay.remote_command.clone();
    }
    if base.known_hosts_command.is_none() && overlay.known_hosts_command.is_some() {
        base.known_hosts_command = overlay.known_hosts_command.clone();
    }
    if base.fork_after_authentication.is_none() && overlay.fork_after_authentication.is_some() {
        base.fork_after_authentication = overlay.fork_after_authentication;
    }
    if base.session_type.is_none() && overlay.session_type.is_some() {
        base.session_type = overlay.session_type.clone();
    }
    if base.stdin_null.is_none() && overlay.stdin_null.is_some() {
        base.stdin_null = overlay.stdin_null;
    }
    // Host key verification, authentication, and network options
    // Host key verification & security
    if base.no_host_authentication_for_localhost.is_none()
        && overlay.no_host_authentication_for_localhost.is_some()
    {
        base.no_host_authentication_for_localhost = overlay.no_host_authentication_for_localhost;
    }
    if base.hash_known_hosts.is_none() && overlay.hash_known_hosts.is_some() {
        base.hash_known_hosts = overlay.hash_known_hosts;
    }
    if base.check_host_ip.is_none() && overlay.check_host_ip.is_some() {
        base.check_host_ip = overlay.check_host_ip;
    }
    if base.visual_host_key.is_none() && overlay.visual_host_key.is_some() {
        base.visual_host_key = overlay.visual_host_key;
    }
    if base.ignore_unknown.is_none() && overlay.ignore_unknown.is_some() {
        base.ignore_unknown = overlay.ignore_unknown.clone();
    }
    if base.host_key_alias.is_none() && overlay.host_key_alias.is_some() {
        base.host_key_alias = overlay.host_key_alias.clone();
    }
    if base.verify_host_key_dns.is_none() && overlay.verify_host_key_dns.is_some() {
        base.verify_host_key_dns = overlay.verify_host_key_dns.clone();
    }
    if base.update_host_keys.is_none() && overlay.update_host_keys.is_some() {
        base.update_host_keys = overlay.update_host_keys.clone();
    }
    // Authentication
    if base.number_of_password_prompts.is_none() && overlay.number_of_password_prompts.is_some() {
        base.number_of_password_prompts = overlay.number_of_password_prompts;
    }
    if base.enable_ssh_keysign.is_none() && overlay.enable_ssh_keysign.is_some() {
        base.enable_ssh_keysign = overlay.enable_ssh_keysign;
    }
    // Network & connection
    if base.bind_interface.is_none() && overlay.bind_interface.is_some() {
        base.bind_interface = overlay.bind_interface.clone();
    }
    if base.ipqos.is_none() && overlay.ipqos.is_some() {
        base.ipqos = overlay.ipqos;
    }
    if base.rekey_limit.is_none() && overlay.rekey_limit.is_some() {
        base.rekey_limit = overlay.rekey_limit;
    }
    // X11 forwarding
    if base.forward_x11_timeout.is_none() && overlay.forward_x11_timeout.is_some() {
        base.forward_x11_timeout = overlay.forward_x11_timeout.clone();
    }
    if base.forward_x11_trusted.is_none() && overlay.forward_x11_trusted.is_some() {
        base.forward_x11_trusted = overlay.forward_x11_trusted;
    }
    // Authentication and security management options
    // Authentication & agent management
    if base.identities_only.is_none() && overlay.identities_only.is_some() {
        base.identities_only = overlay.identities_only;
    }
    if base.add_keys_to_agent.is_none() && overlay.add_keys_to_agent.is_some() {
        base.add_keys_to_agent = overlay.add_keys_to_agent;
    }
    if base.identity_agent.is_none() && overlay.identity_agent.is_some() {
        base.identity_agent = overlay.identity_agent.clone();
    }
    if base.security_key_provider.is_none() && overlay.security_key_provider.is_some() {
        base.security_key_provider = overlay.security_key_provider.clone();
    }
    #[cfg(target_os = "macos")]
    if base.use_keychain.is_none() && overlay.use_keychain.is_some() {
        base.use_keychain = overlay.use_keychain;
    }
    // Security & algorithm management
    if base.pubkey_accepted_algorithms.is_empty() && !overlay.pubkey_accepted_algorithms.is_empty()
    {
        base.pubkey_accepted_algorithms = overlay.pubkey_accepted_algorithms.clone();
        base.resolved_pubkey_accepted_algorithms =
            overlay.resolved_pubkey_accepted_algorithms.clone();
    }
    if base.required_rsa_size.is_none() && overlay.required_rsa_size.is_some() {
        base.required_rsa_size = overlay.required_rsa_size;
    }
    if base.fingerprint_hash.is_none() && overlay.fingerprint_hash.is_some() {
        base.fingerprint_hash = overlay.fingerprint_hash.clone();
    }
}

fn extend_for_pass<T: Clone + PartialEq>(base: &mut Vec<T>, values: &[T], final_pass: bool) {
    if final_pass {
        let new_values = values
            .iter()
            .filter(|value| !base.contains(value))
            .cloned()
            .collect::<Vec<_>>();
        base.extend(new_values);
    } else {
        base.extend(values.iter().cloned());
    }
}

fn extend_paths_for_pass(
    base_paths: &mut Vec<PathBuf>,
    base_arguments: &mut Vec<String>,
    paths: &[PathBuf],
    arguments: &[String],
    final_pass: bool,
) {
    if base_arguments.len() != base_paths.len() || arguments.len() != paths.len() {
        extend_for_pass(base_paths, paths, final_pass);
        base_arguments.clear();
        return;
    }
    if !final_pass {
        base_paths.extend_from_slice(paths);
        base_arguments.extend_from_slice(arguments);
        return;
    }
    for (path, argument) in paths.iter().zip(arguments) {
        if !base_paths.contains(path) {
            base_paths.push(path.clone());
            base_arguments.push(argument.clone());
        }
    }
}

fn extend_forwardings_for_pass(
    base_values: &mut Vec<String>,
    base_arguments: &mut Vec<Vec<String>>,
    values: &[String],
    arguments: &[Vec<String>],
    final_pass: bool,
) {
    if arguments.len() != values.len() || base_arguments.len() != base_values.len() {
        extend_for_pass(base_values, values, final_pass);
        base_arguments.clear();
        return;
    }
    if !final_pass {
        base_values.extend_from_slice(values);
        base_arguments.extend_from_slice(arguments);
        return;
    }
    for (value, arguments) in values.iter().zip(arguments) {
        if !base_values.contains(value) {
            base_values.push(value.clone());
            base_arguments.push(arguments.clone());
        }
    }
}
