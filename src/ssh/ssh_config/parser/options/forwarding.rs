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

//! SSH port forwarding options parsing
//!
//! Handles forwarding-related configuration options including agent
//! forwarding, X11 forwarding, and various port forwarding settings.

use crate::ssh::ssh_config::parser::helpers::parse_yes_no;
use crate::ssh::ssh_config::types::SshHostConfig;
use anyhow::Result;

/// Parse forwarding-related SSH configuration options
pub(super) fn parse_forwarding_option(
    host: &mut SshHostConfig,
    keyword: &str,
    args: &[String],
    line_number: usize,
) -> Result<()> {
    match keyword {
        "forwardagent" => {
            if args.is_empty() {
                anyhow::bail!("ForwardAgent requires a value at line {line_number}");
            }
            if matches!(args[0].to_ascii_lowercase().as_str(), "yes" | "no") {
                host.forward_agent = Some(parse_yes_no(&args[0], line_number)?);
            } else {
                let path = &args[0];
                if path.contains('\0') {
                    anyhow::bail!("ForwardAgent socket path contains NUL at line {line_number}");
                }
                if let Some(name) = forward_agent_environment_name(path)
                    && (name.is_empty()
                        || !name.bytes().enumerate().all(|(index, byte)| {
                            byte == b'_'
                                || byte.is_ascii_alphabetic()
                                || (index > 0 && byte.is_ascii_digit())
                        }))
                {
                    anyhow::bail!(
                        "Invalid ForwardAgent environment variable name '{path}' at line {line_number}"
                    );
                }
                host.forward_agent = Some(true);
                host.forward_agent_socket_path = Some(path.clone());
            }
        }
        "forwardx11" => {
            if args.is_empty() {
                anyhow::bail!("ForwardX11 requires a value at line {line_number}");
            }
            host.forward_x11 = Some(parse_yes_no(&args[0], line_number)?);
        }
        "localforward" => {
            if args.is_empty() {
                anyhow::bail!("LocalForward requires a value at line {line_number}");
            }
            if args.len() == 1 {
                anyhow::bail!(
                    "LocalForward requires two values at line {line_number}, for example 'LocalForward 8080 localhost:80'. The form with colons only is for -L"
                );
            }
            let value = args.join(" ");
            host.local_forward.push(value.clone());
            host.local_forward_args.push(args.to_vec());
            host.forwarding_directives
                .push(crate::forwarding::ForwardingDirective::Local(value));
        }
        "remoteforward" => {
            if args.is_empty() {
                anyhow::bail!("RemoteForward requires a value at line {line_number}");
            }
            if args.len() == 1 && !crate::forwarding::spec::is_listener(&args[0]) {
                anyhow::bail!(
                    "RemoteForward requires the target as a second value at line {line_number}, for example 'RemoteForward 8080 localhost:80'. The form with colons only is for -R"
                );
            }
            let value = args.join(" ");
            host.remote_forward.push(value.clone());
            host.remote_forward_args.push(args.to_vec());
            host.forwarding_directives
                .push(crate::forwarding::ForwardingDirective::Remote(value));
        }
        "dynamicforward" => {
            if args.is_empty() {
                anyhow::bail!("DynamicForward requires a value at line {line_number}");
            }
            let value = args.join(" ");
            host.dynamic_forward.push(value.clone());
            host.dynamic_forward_args.push(args.to_vec());
            host.forwarding_directives
                .push(crate::forwarding::ForwardingDirective::Dynamic(value));
        }
        "gatewayports" => {
            if args.is_empty() {
                anyhow::bail!("GatewayPorts requires a value at line {line_number}");
            }
            // Validate GatewayPorts value (yes, no, or clientspecified)
            let value = args[0].to_lowercase();
            match value.as_str() {
                "yes" | "no" | "clientspecified" => {
                    host.gateway_ports = Some(value);
                }
                _ => {
                    anyhow::bail!(
                        "Invalid GatewayPorts value '{}' at line {} (expected yes, no, or clientspecified)",
                        args[0],
                        line_number
                    );
                }
            }
        }
        "exitonforwardfailure" => {
            if args.is_empty() {
                anyhow::bail!("ExitOnForwardFailure requires a value at line {line_number}");
            }
            host.exit_on_forward_failure = Some(parse_yes_no(&args[0], line_number)?);
        }
        "permitremoteopen" => {
            if args.is_empty() {
                anyhow::bail!("PermitRemoteOpen requires at least one value at line {line_number}");
            }
            // Like other scalar ssh_config options, PermitRemoteOpen keeps the
            // first obtained value. One occurrence may contain multiple
            // whitespace-separated destinations, but later occurrences must
            // not broaden an earlier restriction.
            if host.permit_remote_open.is_empty() {
                const MAX_PERMIT_REMOTE_OPEN: usize = 1000;
                let has_sentinel = args.iter().any(|value| {
                    value.eq_ignore_ascii_case("any") || value.eq_ignore_ascii_case("none")
                });
                if has_sentinel && args.len() != 1 {
                    anyhow::bail!(
                        "PermitRemoteOpen special values 'any' and 'none' must be specified alone at line {line_number}"
                    );
                }
                if args.len() > MAX_PERMIT_REMOTE_OPEN {
                    tracing::warn!(
                        "PermitRemoteOpen at line {} contains {} destinations, truncated to first {}",
                        line_number,
                        args.len(),
                        MAX_PERMIT_REMOTE_OPEN
                    );
                }
                host.permit_remote_open
                    .extend(args.iter().take(MAX_PERMIT_REMOTE_OPEN).cloned());
            }
        }
        "clearallforwardings" => {
            if args.is_empty() {
                anyhow::bail!("ClearAllForwardings requires a value at line {line_number}");
            }
            host.clear_all_forwardings = Some(parse_yes_no(&args[0], line_number)?);
        }
        "forwardx11timeout" => {
            if args.is_empty() {
                anyhow::bail!("ForwardX11Timeout requires a value at line {line_number}");
            }
            // ForwardX11Timeout accepts:
            // - "0" for unlimited
            // - Number with optional time suffix (s/m/h/d/w)
            // - Maximum reasonable timeout (e.g., 1 year)

            let timeout = &args[0];

            // Check for empty value
            if timeout.is_empty() {
                anyhow::bail!("ForwardX11Timeout cannot be empty at line {line_number}");
            }

            // Limit length to prevent memory issues
            if timeout.len() > 20 {
                anyhow::bail!(
                    "ForwardX11Timeout value at line {line_number} is too long (max 20 characters)"
                );
            }

            // Special case: "0" means unlimited
            if timeout == "0" {
                host.forward_x11_timeout = Some(timeout.clone());
            } else {
                // Validate time format: number with optional suffix
                let valid_time = if let Some(stripped) = timeout.strip_suffix(&['s', 'S'][..]) {
                    stripped.parse::<u64>().is_ok()
                } else if let Some(stripped) = timeout.strip_suffix(&['m', 'M'][..]) {
                    stripped.parse::<u64>().is_ok()
                } else if let Some(stripped) = timeout.strip_suffix(&['h', 'H'][..]) {
                    stripped.parse::<u64>().is_ok()
                } else if let Some(stripped) = timeout.strip_suffix(&['d', 'D'][..]) {
                    stripped.parse::<u64>().is_ok()
                } else if let Some(stripped) = timeout.strip_suffix(&['w', 'W'][..]) {
                    stripped.parse::<u64>().is_ok()
                } else {
                    // Plain number (seconds)
                    timeout.parse::<u64>().is_ok()
                };

                if !valid_time {
                    anyhow::bail!(
                        "ForwardX11Timeout '{timeout}' at line {line_number} is invalid. \
                         Use '0' for unlimited or a number with optional suffix (s/m/h/d/w)"
                    );
                }

                // Prevent shell metacharacters that could be used in attacks
                if timeout.contains(
                    &[
                        '$', '`', ';', '|', '&', '>', '<', '\\', '"', '\'', '\n', '\r',
                    ][..],
                ) {
                    anyhow::bail!(
                        "ForwardX11Timeout at line {line_number} contains dangerous characters"
                    );
                }

                host.forward_x11_timeout = Some(timeout.clone());
            }
        }
        "forwardx11trusted" => {
            if args.is_empty() {
                anyhow::bail!("ForwardX11Trusted requires a value at line {line_number}");
            }
            host.forward_x11_trusted = Some(parse_yes_no(&args[0], line_number)?);
        }
        _ => unreachable!("Unexpected keyword in parse_forwarding_option: {}", keyword),
    }

    Ok(())
}

fn forward_agent_environment_name(path: &str) -> Option<&str> {
    let name = path.strip_prefix('$')?;
    Some(
        name.strip_prefix('{')
            .and_then(|name| name.strip_suffix('}'))
            .unwrap_or(name),
    )
}
