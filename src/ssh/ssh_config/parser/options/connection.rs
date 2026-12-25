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

//! SSH connection options parsing
//!
//! Handles connection-related configuration options including keepalive
//! settings, timeouts, compression, and network settings.

use crate::ssh::ssh_config::parser::helpers::parse_yes_no;
use crate::ssh::ssh_config::types::SshHostConfig;
use crate::ssh::ssh_config::{IpQosPolicy, RekeyLimit};
use crate::utils::convtime::{ConvtimeError, parse_convtime};
use anyhow::{Context, Result};

/// Parse a time such as `90` or `1m30s`.
///
/// OpenSSH parses `none` to the unset value, so it does not occupy the option
/// under first-match and a later block may still set it.
fn parse_time(option: &str, value: &str, line_number: usize) -> Result<Option<u32>> {
    if value.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    parse_convtime(value).map(Some).map_err(|error| {
        let reason = match error {
            ConvtimeError::Invalid => "expected a time such as 90, 30s or 1m30s",
            ConvtimeError::TooLarge => "too large",
        };
        anyhow::anyhow!("Invalid {option} value '{value}' at line {line_number}: {reason}")
    })
}

/// Parse connection-related SSH configuration options
pub(super) fn parse_connection_option(
    host: &mut SshHostConfig,
    keyword: &str,
    args: &[String],
    line_number: usize,
) -> Result<()> {
    match keyword {
        "serveraliveinterval" => {
            if args.is_empty() {
                anyhow::bail!("ServerAliveInterval requires a value at line {line_number}");
            }
            if let Some(interval) = parse_time("ServerAliveInterval", &args[0], line_number)? {
                host.server_alive_interval = Some(interval);
            }
        }
        "serveralivecountmax" => {
            if args.is_empty() {
                anyhow::bail!("ServerAliveCountMax requires a value at line {line_number}");
            }
            let count: u32 = args[0].parse().with_context(|| {
                format!(
                    "Invalid ServerAliveCountMax value '{}' at line {}",
                    args[0], line_number
                )
            })?;
            host.server_alive_count_max = Some(count);
        }
        "connecttimeout" => {
            if args.is_empty() {
                anyhow::bail!("ConnectTimeout requires a value at line {line_number}");
            }
            if let Some(timeout) = parse_time("ConnectTimeout", &args[0], line_number)? {
                host.connect_timeout = Some(timeout);
            }
        }
        "connectionattempts" => {
            if args.is_empty() {
                anyhow::bail!("ConnectionAttempts requires a value at line {line_number}");
            }
            let attempts: u32 = args[0].parse().with_context(|| {
                format!(
                    "Invalid ConnectionAttempts value '{}' at line {}",
                    args[0], line_number
                )
            })?;
            if attempts == 0 {
                anyhow::bail!("ConnectionAttempts must be at least 1 at line {line_number}");
            }
            host.connection_attempts = Some(attempts);
        }
        "batchmode" => {
            if args.is_empty() {
                anyhow::bail!("BatchMode requires a value at line {line_number}");
            }
            host.batch_mode = Some(parse_yes_no(&args[0], line_number)?);
        }
        "compression" => {
            if args.is_empty() {
                anyhow::bail!("Compression requires a value at line {line_number}");
            }
            host.compression = Some(parse_yes_no(&args[0], line_number)?);
        }
        "tcpkeepalive" => {
            if args.is_empty() {
                anyhow::bail!("TCPKeepAlive requires a value at line {line_number}");
            }
            host.tcp_keep_alive = Some(parse_yes_no(&args[0], line_number)?);
        }
        "addressfamily" => {
            if args.is_empty() {
                anyhow::bail!("AddressFamily requires a value at line {line_number}");
            }
            host.address_family = Some(args[0].clone());
        }
        "bindaddress" => {
            if args.first().is_none_or(String::is_empty) {
                anyhow::bail!("BindAddress requires a value at line {line_number}");
            }
            host.bind_address = Some(args[0].clone());
        }
        "bindinterface" => {
            if args.is_empty() {
                anyhow::bail!("BindInterface requires a value at line {line_number}");
            }
            let interface = &args[0];
            if interface.is_empty() {
                anyhow::bail!("BindInterface cannot be empty at line {line_number}");
            }
            host.bind_interface = Some(interface.clone());
        }
        "ipqos" => {
            if args.is_empty() {
                anyhow::bail!("IPQoS requires a value at line {line_number}");
            }
            if args.iter().any(|value| value.len() > 20) {
                anyhow::bail!("IPQoS value at line {line_number} is too long");
            }
            host.ipqos = Some(IpQosPolicy::parse(args).map_err(|error| {
                anyhow::anyhow!("Invalid IPQoS value at line {line_number}: {error}")
            })?);
        }
        "rekeylimit" => {
            if args.is_empty() {
                anyhow::bail!("RekeyLimit requires a value at line {line_number}");
            }
            if args.iter().any(|value| value.len() > 20) || args.join(" ").len() > 50 {
                anyhow::bail!(
                    "RekeyLimit value at line {line_number} is too long (max 50 characters total)"
                );
            }
            let policy = RekeyLimit::parse(args)
                .with_context(|| format!("Invalid RekeyLimit value at line {line_number}"))?;
            if policy.data_is_capped() {
                // Without the line, because `-o` is parsed several times.
                crate::utils::diagnostics::log_warning_once!(
                    "RekeyLimit {} exceeds the maximum of 1 GiB, which is used instead",
                    args[0]
                );
            }
            host.rekey_limit = Some(policy);
        }
        _ => unreachable!("Unexpected keyword in parse_connection_option: {}", keyword),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_connect_timeout(value: &str) -> Result<Option<u32>> {
        let mut host = SshHostConfig::default();
        parse_connection_option(&mut host, "connecttimeout", &[value.to_string()], 3)?;
        Ok(host.connect_timeout)
    }

    #[test]
    fn connect_timeout_accepts_seconds_zero_and_none() {
        assert_eq!(parse_connect_timeout("15").unwrap(), Some(15));
        assert_eq!(parse_connect_timeout("0").unwrap(), Some(0));
        assert_eq!(parse_connect_timeout("none").unwrap(), None);
        assert_eq!(parse_connect_timeout("NONE").unwrap(), None);
    }

    #[test]
    fn times_may_have_units_as_in_openssh() {
        assert_eq!(parse_connect_timeout("30s").unwrap(), Some(30));
        assert_eq!(parse_connect_timeout("1m30s").unwrap(), Some(90));
        let config = crate::ssh::SshConfig::parse(
            "Host a\n  ServerAliveInterval none\nHost *\n  ServerAliveInterval 2m\n",
        )
        .expect("valid ssh_config");
        assert_eq!(
            config.find_host_config("a").server_alive_interval,
            Some(120)
        );
    }

    #[test]
    fn connect_timeout_rejects_values_that_are_no_time() {
        for value in ["never", "-1", "1x", "1 m", "99999999999", ""] {
            let error = parse_connect_timeout(value).expect_err(value);
            assert!(
                error.to_string().contains("Invalid ConnectTimeout value"),
                "{value}: {error}"
            );
        }
    }

    #[test]
    fn connect_timeout_none_does_not_occupy_the_option_under_first_match() {
        let config = crate::ssh::SshConfig::parse(
            "Host a\n  ConnectTimeout none\nHost b\n  ConnectTimeout 0\nHost *\n  ConnectTimeout 12\n",
        )
        .expect("valid ssh_config");
        assert_eq!(config.find_host_config("a").connect_timeout, Some(12));
        assert_eq!(config.find_host_config("b").connect_timeout, Some(0));
    }
}
