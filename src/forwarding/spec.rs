//! Port forwarding specification parsing
//!
//! This module handles parsing of SSH port forwarding specifications in OpenSSH format:
//!
//! - Local forwarding (-L): `[bind_address:]port:host:hostport`
//! - Remote forwarding (-R): `[bind_address:]port:host:hostport`
//! - Dynamic forwarding (-D): `[bind_address:]port`
//!
//! # Examples
//!
//! ```rust
//! use bssh::forwarding::spec::ForwardingSpec;
//! use bssh::ssh::tokio_client::AddressFamily;
//!
//! // Local forwarding: localhost:8080 -> remote:80 via SSH
//! let spec = ForwardingSpec::parse_local("8080:example.com:80", AddressFamily::Any).unwrap();
//!
//! // Remote forwarding: remote:8080 -> localhost:80
//! let spec = ForwardingSpec::parse_remote("8080:localhost:80").unwrap();
//!
//! // Dynamic SOCKS proxy on [::1]:1080
//! let spec = ForwardingSpec::parse_dynamic("1080", AddressFamily::V6).unwrap();
//! ```

use super::{
    ForwardingType, SocksVersion, StreamEndpoint, StreamListener, parse_bind_spec_with_family,
};
use crate::ssh::tokio_client::AddressFamily;
use anyhow::{Context, Result};
use std::net::{IpAddr, Ipv4Addr};

/// Split the value of `-L` or `-R` into where to listen and the target, by the
/// field rules of `parse_forward` in OpenSSH. There is no target if the value
/// only says where to listen, or if it is wrong.
pub(crate) fn split_target(spec: &str) -> Option<(&str, &str)> {
    let separators = field_separators(spec);
    let separator = match separators.as_slice() {
        [only] if is_path(&spec[only + 1..]) => only,
        [first, second] if !is_path(&spec[..*first]) && is_path(&spec[second + 1..]) => second,
        [first, _] => first,
        [_, second, _] => second,
        _ => return None,
    };
    Some((&spec[..*separator], &spec[separator + 1..]))
}

/// Whether `spec` only says where to listen: `[bind_address:]port` or a path.
pub(crate) fn is_listener(spec: &str) -> bool {
    match field_separators(spec).len() {
        0 => true,
        1 => !is_path(spec),
        _ => false,
    }
}

/// The colons outside of brackets.
fn field_separators(spec: &str) -> Vec<usize> {
    let mut is_bracketed = false;
    let mut separators = Vec::new();
    for (index, ch) in spec.char_indices() {
        match ch {
            '[' => is_bracketed = true,
            ']' => is_bracketed = false,
            ':' if !is_bracketed => separators.push(index),
            _ => {}
        }
    }
    separators
}

/// OpenSSH treats any field containing `/` as a Unix-domain socket path.
fn is_path(field: &str) -> bool {
    field.contains('/')
}

/// Replace the tokens in the socket paths of a `-L` or `-R` specification. As in
/// OpenSSH, other fields have none, so `[fe80::1%eth0]` stays as it is.
pub(crate) fn expand_socket_paths(
    spec: &str,
    expand: impl Fn(&str) -> Result<String>,
) -> Result<String> {
    if !(spec.contains('%') && spec.contains('/')) {
        return Ok(spec.to_string());
    }
    let mut separators = field_separators(spec);
    separators.extend(
        spec.match_indices(char::is_whitespace)
            .map(|(index, _)| index),
    );
    separators.sort_unstable();
    separators.push(spec.len());
    let mut output = String::with_capacity(spec.len());
    let mut start = 0;
    for end in separators {
        let field = &spec[start..end];
        if is_path(field) {
            let has_brackets = field.starts_with('[');
            let path = expand(field)
                .with_context(|| format!("Invalid forwarding specification '{spec}'"))?;
            if !has_brackets && path.contains(':') {
                output.push_str(&format!("[{path}]"));
            } else {
                output.push_str(&path);
            }
        } else {
            output.push_str(field);
        }
        let separator = spec[end..].chars().next();
        output.extend(separator);
        start = end + separator.map_or(0, char::len_utf8);
    }
    Ok(output)
}

/// Port forwarding specification parser
pub struct ForwardingSpec;

impl ForwardingSpec {
    /// Accept both command-line colon syntax and ssh_config's two-argument
    /// `listen connect` syntax.
    fn normalize_stream_spec(spec: &str) -> Result<String> {
        let fields: Vec<&str> = spec.split_whitespace().collect();
        match fields.as_slice() {
            [single] => Ok((*single).to_string()),
            [listen, connect] => Ok(format!("{listen}:{connect}")),
            _ => Err(anyhow::anyhow!(
                "Invalid forwarding specification: '{spec}'. Expected one colon-form value or two ssh_config arguments"
            )),
        }
    }

    /// Split colon syntax without treating colons inside bracketed IPv6
    /// literals as separators.
    fn split_stream_fields(spec: &str) -> Result<Vec<String>> {
        let mut fields = Vec::new();
        let mut field = String::new();
        let mut bracketed = false;
        for character in spec.chars() {
            match character {
                '[' if !bracketed && field.is_empty() => bracketed = true,
                ']' if bracketed => bracketed = false,
                ':' if !bracketed => fields.push(std::mem::take(&mut field)),
                _ => field.push(character),
            }
        }
        if bracketed {
            return Err(anyhow::anyhow!(
                "Invalid forwarding specification '{spec}': unterminated IPv6 literal"
            ));
        }
        fields.push(field);
        Ok(fields)
    }

    fn reject_empty_fields(
        spec: &str,
        fields: &[String],
        allow_empty_remote_bind: bool,
    ) -> Result<()> {
        if fields
            .iter()
            .enumerate()
            .any(|(index, field)| field.is_empty() && !(allow_empty_remote_bind && index == 0))
        {
            anyhow::bail!("Invalid forwarding specification '{spec}': empty field");
        }
        Ok(())
    }

    fn bind_spec(host: &str, port: &str) -> String {
        if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        }
    }

    /// Resolve a `-L`/`-R` specification that names a Unix-domain socket on
    /// at least one side, following OpenSSH's `parse_forward` field rules:
    ///
    /// - `listen_path:connect_path`
    /// - `[bind_address:]port:connect_path`
    /// - `listen_path:host:hostport`
    ///
    /// Returns `Ok(None)` when no field is a path, so the TCP-only grammar
    /// applies instead.
    fn parse_stream_fields(
        spec: &str,
        parts: &[String],
        remote: bool,
        address_family: AddressFamily,
    ) -> Result<Option<(StreamListener, StreamEndpoint)>> {
        if !parts.iter().any(|part| is_path(part)) {
            return Ok(None);
        }
        let is_path_at = |index: usize| is_path(&parts[index]);
        let unix_listener = |index: usize| StreamListener::Unix {
            path: parts[index].clone(),
        };
        let unix_endpoint = |index: usize| StreamEndpoint::Unix {
            path: parts[index].clone(),
        };
        let tcp_listener = |host: Option<usize>, port: usize| -> Result<StreamListener> {
            let (bind_addr, bind_port) = match (host, remote) {
                (Some(host), true) => Self::remote_bind(&parts[host], &parts[port])?,
                (Some(host), false) => {
                    let bind_spec = Self::bind_spec(&parts[host], &parts[port]);
                    let bound = parse_bind_spec_with_family(&bind_spec, address_family)?;
                    (bound.ip(), bound.port())
                }
                (None, _) => (
                    if remote {
                        IpAddr::V4(Ipv4Addr::LOCALHOST)
                    } else {
                        address_family.loopback()
                    },
                    parts[port]
                        .parse::<u16>()
                        .with_context(|| format!("Invalid listen port: {}", parts[port]))?,
                ),
            };
            Ok(StreamListener::Tcp {
                bind_addr,
                bind_port,
            })
        };
        let tcp_endpoint = |host: usize, port: usize| -> Result<StreamEndpoint> {
            Ok(StreamEndpoint::Tcp {
                host: parts[host].clone(),
                port: parts[port]
                    .parse::<u16>()
                    .with_context(|| format!("Invalid connect port: {}", parts[port]))?,
            })
        };
        let resolved = match parts.len() {
            2 if is_path_at(0) && is_path_at(1) => (unix_listener(0), unix_endpoint(1)),
            2 if is_path_at(1) => (tcp_listener(None, 0)?, unix_endpoint(1)),
            3 if is_path_at(0) && !is_path_at(1) && !is_path_at(2) => {
                (unix_listener(0), tcp_endpoint(1, 2)?)
            }
            3 if is_path_at(2) && !is_path_at(0) && !is_path_at(1) => {
                (tcp_listener(Some(0), 1)?, unix_endpoint(2))
            }
            _ => anyhow::bail!(
                "Invalid forwarding specification '{spec}': expected listen_path:connect_path, [bind_address:]port:connect_path, or listen_path:host:hostport"
            ),
        };
        Ok(Some(resolved))
    }

    fn remote_bind(host: &str, port: &str) -> Result<(IpAddr, u16)> {
        let port = port
            .parse::<u16>()
            .with_context(|| format!("Invalid remote port: {port}"))?;
        let address = match host {
            "" | "*" => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            "localhost" => IpAddr::V4(Ipv4Addr::LOCALHOST),
            host => {
                let bind_spec = Self::bind_spec(host, &port.to_string());
                parse_bind_spec_with_family(&bind_spec, AddressFamily::Any)?.ip()
            }
        };
        Ok((address, port))
    }

    /// Parse local port forwarding specification (-L)
    ///
    /// Format: `[bind_address:]port:host:hostport`
    ///
    /// Examples:
    /// - `8080:example.com:80` -> localhost:8080 forwards to example.com:80
    /// - `192.168.1.1:8080:example.com:80` -> 192.168.1.1:8080 forwards to example.com:80
    /// - `*:8080:example.com:80` -> all interfaces:8080 forwards to example.com:80
    ///
    /// `address_family` selects the implicit bind address when the spec does
    /// not name one: `-6` listens on `::1` instead of `127.0.0.1`. A spec that
    /// names a bind address explicitly overrides the flag.
    pub fn parse_local(spec: &str, address_family: AddressFamily) -> Result<ForwardingType> {
        let spec = Self::normalize_stream_spec(spec)?;
        let parts = Self::split_stream_fields(&spec)?;
        Self::reject_empty_fields(&spec, &parts, false)?;
        if let Some((listen, connect)) =
            Self::parse_stream_fields(&spec, &parts, false, address_family)?
        {
            return Ok(ForwardingType::LocalStream { listen, connect });
        }

        match parts.len() {
            3 => {
                // Format: port:host:hostport
                let bind_port = parts[0]
                    .parse::<u16>()
                    .with_context(|| format!("Invalid local port: {}", parts[0]))?;
                let remote_host = parts[1].clone();
                let remote_port = parts[2]
                    .parse::<u16>()
                    .with_context(|| format!("Invalid remote port: {}", parts[2]))?;

                Ok(ForwardingType::Local {
                    bind_addr: address_family.loopback(),
                    bind_port,
                    remote_host,
                    remote_port,
                })
            }
            4 => {
                // Format: bind_address:port:host:hostport
                let bind_spec = Self::bind_spec(&parts[0], &parts[1]);
                let bind_addr = parse_bind_spec_with_family(&bind_spec, address_family)?;
                let remote_host = parts[2].clone();
                let remote_port = parts[3]
                    .parse::<u16>()
                    .with_context(|| format!("Invalid remote port: {}", parts[3]))?;

                Ok(ForwardingType::Local {
                    bind_addr: bind_addr.ip(),
                    bind_port: bind_addr.port(),
                    remote_host,
                    remote_port,
                })
            }
            _ => Err(anyhow::anyhow!(
                "Invalid local forwarding specification: '{spec}'. Expected format: [bind_address:]port:host:hostport"
            )),
        }
    }

    /// Parse remote port forwarding specification (-R)
    ///
    /// Format: `[bind_address:]port:host:hostport`
    ///
    /// Examples:
    /// - `8080:localhost:80` -> remote:8080 forwards to localhost:80
    /// - `*:8080:localhost:80` -> remote all interfaces:8080 forwards to localhost:80
    ///
    /// Unlike `-L` and `-D`, the bind address here names a listener on the
    /// *remote* side, which the server creates and which the local `-4`/`-6`
    /// flags therefore do not govern. The implicit default remains IPv4
    /// loopback for compatibility with OpenSSH listener behavior.
    pub fn parse_remote(spec: &str) -> Result<ForwardingType> {
        let spec = Self::normalize_stream_spec(spec)?;
        let parts = Self::split_stream_fields(&spec)?;
        let allow_empty_remote_bind = matches!(parts.len(), 2 | 4);
        Self::reject_empty_fields(&spec, &parts, allow_empty_remote_bind)?;
        if let Some((listen, connect)) =
            Self::parse_stream_fields(&spec, &parts, true, AddressFamily::Any)?
        {
            return Ok(ForwardingType::RemoteStream { listen, connect });
        }

        match parts.len() {
            1 => {
                let bind_port = parts[0]
                    .parse::<u16>()
                    .with_context(|| format!("Invalid remote dynamic port: {}", parts[0]))?;
                Ok(ForwardingType::RemoteDynamic {
                    bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    bind_port,
                    permitted_destinations: Vec::new(),
                })
            }
            2 => {
                let (bind_addr, bind_port) = Self::remote_bind(&parts[0], &parts[1])?;
                Ok(ForwardingType::RemoteDynamic {
                    bind_addr,
                    bind_port,
                    permitted_destinations: Vec::new(),
                })
            }
            3 => {
                // Format: port:host:hostport
                let bind_port = parts[0]
                    .parse::<u16>()
                    .with_context(|| format!("Invalid remote port: {}", parts[0]))?;
                let local_host = parts[1].clone();
                let local_port = parts[2]
                    .parse::<u16>()
                    .with_context(|| format!("Invalid local port: {}", parts[2]))?;

                Ok(ForwardingType::Remote {
                    bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    bind_port,
                    local_host,
                    local_port,
                })
            }
            4 => {
                // Format: bind_address:port:host:hostport
                let (bind_addr, bind_port) = Self::remote_bind(&parts[0], &parts[1])?;
                let local_host = parts[2].clone();
                let local_port = parts[3]
                    .parse::<u16>()
                    .with_context(|| format!("Invalid local port: {}", parts[3]))?;

                Ok(ForwardingType::Remote {
                    bind_addr,
                    bind_port,
                    local_host,
                    local_port,
                })
            }
            _ => Err(anyhow::anyhow!(
                "Invalid remote forwarding specification: '{spec}'. Expected format: [bind_address:]port:host:hostport"
            )),
        }
    }

    /// Parse dynamic port forwarding specification (-D)
    ///
    /// Format: `[bind_address:]port[/socks_version]`
    ///
    /// Examples:
    /// - `1080` -> SOCKS4/SOCKS5 proxy on localhost:1080
    /// - `*:1080` -> SOCKS4/SOCKS5 proxy on all interfaces:1080
    /// - `1080/4` -> SOCKS4 proxy on localhost:1080
    /// - `192.168.1.1:1080/5` -> SOCKS5 proxy on 192.168.1.1:1080
    ///
    /// `address_family` selects the implicit bind address the same way it does
    /// for [`parse_local`].
    pub fn parse_dynamic(spec: &str, address_family: AddressFamily) -> Result<ForwardingType> {
        // Check for SOCKS version specification
        let (bind_spec, socks_version) =
            if let Some((spec_part, version_part)) = spec.split_once('/') {
                let version = SocksVersion::parse(version_part)
                    .with_context(|| format!("Invalid SOCKS version: {version_part}"))?;
                (spec_part, version)
            } else {
                (spec, SocksVersion::Auto)
            };

        let bind_addr = parse_bind_spec_with_family(bind_spec, address_family)
            .with_context(|| format!("Invalid dynamic forwarding specification: {spec}"))?;

        Ok(ForwardingType::Dynamic {
            bind_addr: bind_addr.ip(),
            bind_port: bind_addr.port(),
            socks_version,
        })
    }

    /// Parse forwarding specification based on type
    pub fn parse(
        forward_type: &str,
        spec: &str,
        address_family: AddressFamily,
    ) -> Result<ForwardingType> {
        match forward_type.to_lowercase().as_str() {
            "local" | "l" | "-l" => Self::parse_local(spec, address_family),
            // `address_family` is deliberately not forwarded here; see
            // `parse_remote`.
            "remote" | "r" | "-r" => Self::parse_remote(spec),
            "dynamic" | "d" | "-d" => Self::parse_dynamic(spec, address_family),
            _ => Err(anyhow::anyhow!(
                "Unknown forwarding type: '{forward_type}'. Expected: local, remote, or dynamic"
            )),
        }
    }

    /// Validate that a forwarding specification is well-formed
    pub fn validate(forwarding: &ForwardingType) -> Result<()> {
        match forwarding {
            ForwardingType::Local {
                bind_port,
                remote_port,
                remote_host,
                ..
            } => {
                if *bind_port == 0 {
                    return Err(anyhow::anyhow!("Local bind port cannot be 0"));
                }
                if *remote_port == 0 {
                    return Err(anyhow::anyhow!("Remote port cannot be 0"));
                }
                if remote_host.is_empty() {
                    return Err(anyhow::anyhow!("Remote host cannot be empty"));
                }
            }
            ForwardingType::Remote {
                local_port,
                local_host,
                ..
            } => {
                if *local_port == 0 {
                    return Err(anyhow::anyhow!("Local port cannot be 0"));
                }
                if local_host.is_empty() {
                    return Err(anyhow::anyhow!("Local host cannot be empty"));
                }
            }
            ForwardingType::RemoteDynamic { .. } => {}
            ForwardingType::Dynamic { bind_port, .. } => {
                if *bind_port == 0 {
                    return Err(anyhow::anyhow!("Dynamic bind port cannot be 0"));
                }
            }
            ForwardingType::LocalStream { listen, connect } => {
                Self::validate_stream_listener(listen, false)?;
                Self::validate_stream_endpoint(connect)?;
            }
            ForwardingType::RemoteStream { listen, connect } => {
                Self::validate_stream_listener(listen, true)?;
                Self::validate_stream_endpoint(connect)?;
            }
        }
        Ok(())
    }

    /// Reject a Unix-domain socket path that cannot be bound or connected:
    /// empty, carrying a NUL byte, or longer than `sockaddr_un` allows.
    pub fn validate_socket_path(path: &str) -> Result<()> {
        if path.is_empty() {
            anyhow::bail!("Unix-domain socket path cannot be empty");
        }
        if path.contains('\0') {
            anyhow::bail!("Unix-domain socket path cannot contain NUL bytes");
        }
        if path.len() >= super::streamlocal::MAX_SOCKET_PATH_LEN {
            anyhow::bail!(
                "Unix-domain socket path is too long ({} bytes; the limit is {})",
                path.len(),
                super::streamlocal::MAX_SOCKET_PATH_LEN - 1
            );
        }
        Ok(())
    }

    fn validate_stream_listener(listen: &StreamListener, remote: bool) -> Result<()> {
        match listen {
            StreamListener::Tcp { bind_port, .. } => {
                if *bind_port == 0 && !remote {
                    anyhow::bail!("Local bind port cannot be 0");
                }
                Ok(())
            }
            StreamListener::Unix { path } => Self::validate_socket_path(path),
        }
    }

    fn validate_stream_endpoint(connect: &StreamEndpoint) -> Result<()> {
        match connect {
            StreamEndpoint::Tcp { host, port } => {
                if *port == 0 {
                    anyhow::bail!("Connect port cannot be 0");
                }
                if host.is_empty() {
                    anyhow::bail!("Connect host cannot be empty");
                }
                Ok(())
            }
            StreamEndpoint::Unix { path } => Self::validate_socket_path(path),
        }
    }

    /// Check if a bind port requires elevated privileges (< 1024)
    pub fn requires_root(forwarding: &ForwardingType) -> bool {
        let bind_port = match forwarding {
            ForwardingType::Local { bind_port, .. } => *bind_port,
            ForwardingType::Remote { bind_port, .. } => *bind_port,
            ForwardingType::RemoteDynamic { bind_port, .. } => *bind_port,
            ForwardingType::Dynamic { bind_port, .. } => *bind_port,
            ForwardingType::LocalStream {
                listen: StreamListener::Tcp { bind_port, .. },
                ..
            }
            | ForwardingType::RemoteStream {
                listen: StreamListener::Tcp { bind_port, .. },
                ..
            } => *bind_port,
            ForwardingType::LocalStream {
                listen: StreamListener::Unix { .. },
                ..
            }
            | ForwardingType::RemoteStream {
                listen: StreamListener::Unix { .. },
                ..
            } => return false,
        };

        bind_port < 1024
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_socket_paths_have_tokens() {
        let expand = |value: &str| match value.contains("%z") {
            true => anyhow::bail!("unknown"),
            false => Ok(value.replace("%n", "node").replace("%h", "::1")),
        };
        for (spec, expected) in [
            ("/x/%n:host%n:80", "/x/node:host%n:80"),
            ("/x/%n /y/%n", "/x/node /y/node"),
            ("[fe80::1%n]:1:/x/%n", "[fe80::1%n]:1:/x/node"),
            (
                "[fe80::1%n]:1\u{2003}[::1]:/x/%n",
                "[fe80::1%n]:1\u{2003}[::1]:/x/node",
            ),
            ("8080:[fe80::1%zone]:80", "8080:[fe80::1%zone]:80"),
            ("/x/%h:/y/%n", "[/x/::1]:/y/node"),
        ] {
            assert_eq!(expand_socket_paths(spec, expand).unwrap(), expected);
        }
        let spec = expand_socket_paths("/x/%h:/y/%n", expand).unwrap();
        let ForwardingType::LocalStream { listen, .. } =
            ForwardingSpec::parse_local(&spec, AddressFamily::Any).unwrap()
        else {
            panic!("{spec} has no socket path");
        };
        assert!(matches!(listen, StreamListener::Unix { path } if path == "/x/::1"));
        assert!(expand_socket_paths("/x/%z:host:80", expand).is_err());
    }

    #[test]
    fn a_value_is_split_before_the_target_as_in_openssh() {
        for (spec, listener, target) in [
            ("8080:localhost:80", "8080", "localhost:80"),
            ("8080:[::1]:80", "8080", "[::1]:80"),
            ("127.0.0.1:8080:h:80", "127.0.0.1:8080", "h:80"),
            (
                "[::1]:8080:[fe80::1%lo0]:80",
                "[::1]:8080",
                "[fe80::1%lo0]:80",
            ),
            (":8080:h:80", ":8080", "h:80"),
            ("8080:/run/s", "8080", "/run/s"),
            ("*:8080:/run/s", "*:8080", "/run/s"),
            ("/run/a:/run/b", "/run/a", "/run/b"),
            ("/run/a:h:80", "/run/a", "h:80"),
        ] {
            assert_eq!(split_target(spec), Some((listener, target)), "{spec}");
            assert!(!is_listener(spec), "{spec}");
        }
        for spec in ["8080", "127.0.0.1:8080", "[::1]:8080", ":8080", "/run/a"] {
            assert_eq!(split_target(spec), None, "{spec}");
            assert!(is_listener(spec), "{spec}");
        }
        for spec in ["/run/a:80", "1:2:3:4:5"] {
            assert_eq!(split_target(spec), None, "{spec}");
            assert!(!is_listener(spec), "{spec}");
        }
    }
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn local_bind_addr(spec: &str, family: AddressFamily) -> IpAddr {
        match ForwardingSpec::parse_local(spec, family).unwrap() {
            ForwardingType::Local { bind_addr, .. } => bind_addr,
            other => panic!("expected Local forwarding type, got {other:?}"),
        }
    }

    fn dynamic_bind_addr(spec: &str, family: AddressFamily) -> IpAddr {
        match ForwardingSpec::parse_dynamic(spec, family).unwrap() {
            ForwardingType::Dynamic { bind_addr, .. } => bind_addr,
            other => panic!("expected Dynamic forwarding type, got {other:?}"),
        }
    }

    #[test]
    fn ipv6_flag_moves_the_implicit_listener_to_ipv6_loopback() {
        assert_eq!(
            local_bind_addr("8080:example.com:80", AddressFamily::V6),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
        assert_eq!(
            dynamic_bind_addr("1080", AddressFamily::V6),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
        assert_eq!(
            local_bind_addr("*:8080:example.com:80", AddressFamily::V6),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        );
    }

    #[test]
    fn ipv4_flag_and_no_flag_keep_the_ipv4_listener_default() {
        for family in [AddressFamily::V4, AddressFamily::Any] {
            assert_eq!(
                local_bind_addr("8080:example.com:80", family),
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            );
            assert_eq!(
                dynamic_bind_addr("1080", family),
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            );
        }
    }

    #[test]
    fn explicit_bind_address_overrides_the_address_family_flag() {
        assert_eq!(
            local_bind_addr("192.168.1.1:8080:example.com:80", AddressFamily::V6),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(
            dynamic_bind_addr("[::1]:1080", AddressFamily::V4),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
    }

    #[test]
    fn remote_forwarding_listener_is_not_governed_by_the_local_flag() {
        // The `-R` listener lives on the server, so `-6` must not silently
        // rewrite what bssh asks the server to bind.
        match ForwardingSpec::parse_remote("8080:localhost:80").unwrap() {
            ForwardingType::Remote { bind_addr, .. } => {
                assert_eq!(bind_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
            }
            other => panic!("expected Remote forwarding type, got {other:?}"),
        }
    }

    #[test]
    fn bare_remote_forward_is_a_dynamic_socks_listener() {
        assert_eq!(
            ForwardingSpec::parse_remote("4243").unwrap(),
            ForwardingType::RemoteDynamic {
                bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                bind_port: 4243,
                permitted_destinations: Vec::new(),
            }
        );
        assert_eq!(
            ForwardingSpec::parse_remote("[::1]:4243").unwrap(),
            ForwardingType::RemoteDynamic {
                bind_addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
                bind_port: 4243,
                permitted_destinations: Vec::new(),
            }
        );
        assert_eq!(
            ForwardingSpec::parse_remote("localhost:4243").unwrap(),
            ForwardingType::RemoteDynamic {
                bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                bind_port: 4243,
                permitted_destinations: Vec::new(),
            }
        );
        assert_eq!(
            ForwardingSpec::parse_remote(":4243").unwrap(),
            ForwardingType::RemoteDynamic {
                bind_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                bind_port: 4243,
                permitted_destinations: Vec::new(),
            }
        );
    }

    #[test]
    fn test_parse_local_forwarding() {
        // Test simple format: port:host:hostport
        let spec = ForwardingSpec::parse_local("8080:example.com:80", AddressFamily::Any).unwrap();
        match spec {
            ForwardingType::Local {
                bind_addr,
                bind_port,
                remote_host,
                remote_port,
            } => {
                assert_eq!(bind_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
                assert_eq!(bind_port, 8080);
                assert_eq!(remote_host, "example.com");
                assert_eq!(remote_port, 80);
            }
            _ => panic!("Expected Local forwarding type"),
        }

        // Test with bind address: bind_address:port:host:hostport
        let spec =
            ForwardingSpec::parse_local("192.168.1.1:8080:example.com:80", AddressFamily::Any)
                .unwrap();
        match spec {
            ForwardingType::Local {
                bind_addr,
                bind_port,
                remote_host,
                remote_port,
            } => {
                assert_eq!(bind_addr, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
                assert_eq!(bind_port, 8080);
                assert_eq!(remote_host, "example.com");
                assert_eq!(remote_port, 80);
            }
            _ => panic!("Expected Local forwarding type"),
        }

        // Test wildcard binding
        let spec =
            ForwardingSpec::parse_local("*:8080:example.com:80", AddressFamily::Any).unwrap();
        match spec {
            ForwardingType::Local {
                bind_addr,
                bind_port,
                ..
            } => {
                assert_eq!(bind_addr, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                assert_eq!(bind_port, 8080);
            }
            _ => panic!("Expected Local forwarding type"),
        }
    }

    #[test]
    fn test_parse_remote_forwarding() {
        let spec = ForwardingSpec::parse_remote("8080:localhost:80").unwrap();
        match spec {
            ForwardingType::Remote {
                bind_addr,
                bind_port,
                local_host,
                local_port,
            } => {
                assert_eq!(bind_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
                assert_eq!(bind_port, 8080);
                assert_eq!(local_host, "localhost");
                assert_eq!(local_port, 80);
            }
            _ => panic!("Expected Remote forwarding type"),
        }
    }

    #[test]
    fn test_parse_dynamic_forwarding() {
        // Test OpenSSH-compatible protocol autodetection
        let spec = ForwardingSpec::parse_dynamic("1080", AddressFamily::Any).unwrap();
        match spec {
            ForwardingType::Dynamic {
                bind_addr,
                bind_port,
                socks_version,
            } => {
                assert_eq!(bind_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
                assert_eq!(bind_port, 1080);
                assert_eq!(socks_version, SocksVersion::Auto);
            }
            _ => panic!("Expected Dynamic forwarding type"),
        }

        // Test explicit SOCKS4
        let spec = ForwardingSpec::parse_dynamic("1080/4", AddressFamily::Any).unwrap();
        match spec {
            ForwardingType::Dynamic { socks_version, .. } => {
                assert_eq!(socks_version, SocksVersion::V4);
            }
            _ => panic!("Expected Dynamic forwarding type"),
        }

        // Test with bind address
        let spec = ForwardingSpec::parse_dynamic("*:1080/5", AddressFamily::Any).unwrap();
        match spec {
            ForwardingType::Dynamic {
                bind_addr,
                bind_port,
                socks_version,
            } => {
                assert_eq!(bind_addr, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                assert_eq!(bind_port, 1080);
                assert_eq!(socks_version, SocksVersion::V5);
            }
            _ => panic!("Expected Dynamic forwarding type"),
        }
    }

    #[test]
    fn test_parse_generic() {
        let spec =
            ForwardingSpec::parse("local", "8080:example.com:80", AddressFamily::Any).unwrap();
        match spec {
            ForwardingType::Local { .. } => {}
            _ => panic!("Expected Local forwarding type"),
        }

        let spec = ForwardingSpec::parse("-R", "8080:localhost:80", AddressFamily::Any).unwrap();
        match spec {
            ForwardingType::Remote { .. } => {}
            _ => panic!("Expected Remote forwarding type"),
        }

        let spec = ForwardingSpec::parse("dynamic", "1080", AddressFamily::Any).unwrap();
        match spec {
            ForwardingType::Dynamic { .. } => {}
            _ => panic!("Expected Dynamic forwarding type"),
        }
    }

    #[test]
    fn test_validation() {
        let valid_local = ForwardingType::Local {
            bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            bind_port: 8080,
            remote_host: "example.com".to_string(),
            remote_port: 80,
        };
        assert!(ForwardingSpec::validate(&valid_local).is_ok());

        let invalid_local = ForwardingType::Local {
            bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            bind_port: 0, // Invalid port
            remote_host: "example.com".to_string(),
            remote_port: 80,
        };
        assert!(ForwardingSpec::validate(&invalid_local).is_err());

        let empty_host = ForwardingType::Local {
            bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            bind_port: 8080,
            remote_host: String::new(), // Empty host
            remote_port: 80,
        };
        assert!(ForwardingSpec::validate(&empty_host).is_err());
    }

    #[test]
    fn test_requires_root() {
        let privileged = ForwardingType::Local {
            bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            bind_port: 80, // Privileged port
            remote_host: "example.com".to_string(),
            remote_port: 8080,
        };
        assert!(ForwardingSpec::requires_root(&privileged));

        let unprivileged = ForwardingType::Local {
            bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            bind_port: 8080, // Unprivileged port
            remote_host: "example.com".to_string(),
            remote_port: 80,
        };
        assert!(!ForwardingSpec::requires_root(&unprivileged));
    }

    #[test]
    fn unix_domain_forwarding_specs_follow_openssh_field_rules() {
        // listen_path:host:hostport
        assert_eq!(
            ForwardingSpec::parse_local("/tmp/unix-1.fwd:localhost:4242", AddressFamily::Any)
                .unwrap(),
            ForwardingType::LocalStream {
                listen: StreamListener::Unix {
                    path: "/tmp/unix-1.fwd".into()
                },
                connect: StreamEndpoint::Tcp {
                    host: "localhost".into(),
                    port: 4242
                },
            }
        );
        // listen_path:connect_path
        assert_eq!(
            ForwardingSpec::parse_local("/tmp/unix-2.fwd:/tmp/unix-1.fwd", AddressFamily::Any)
                .unwrap(),
            ForwardingType::LocalStream {
                listen: StreamListener::Unix {
                    path: "/tmp/unix-2.fwd".into()
                },
                connect: StreamEndpoint::Unix {
                    path: "/tmp/unix-1.fwd".into()
                },
            }
        );
        // port:connect_path honors the address family for the implicit bind.
        assert_eq!(
            ForwardingSpec::parse_local("8080:/var/run/docker.sock", AddressFamily::V6).unwrap(),
            ForwardingType::LocalStream {
                listen: StreamListener::Tcp {
                    bind_addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
                    bind_port: 8080
                },
                connect: StreamEndpoint::Unix {
                    path: "/var/run/docker.sock".into()
                },
            }
        );
        // bind_address:port:connect_path
        assert_eq!(
            ForwardingSpec::parse_local("127.0.0.2:8080:/var/run/x.sock", AddressFamily::Any)
                .unwrap(),
            ForwardingType::LocalStream {
                listen: StreamListener::Tcp {
                    bind_addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                    bind_port: 8080
                },
                connect: StreamEndpoint::Unix {
                    path: "/var/run/x.sock".into()
                },
            }
        );
        // Remote forms: the listener lives on the server.
        assert_eq!(
            ForwardingSpec::parse_remote("/tmp/unix-3.fwd:/tmp/unix-2.fwd").unwrap(),
            ForwardingType::RemoteStream {
                listen: StreamListener::Unix {
                    path: "/tmp/unix-3.fwd".into()
                },
                connect: StreamEndpoint::Unix {
                    path: "/tmp/unix-2.fwd".into()
                },
            }
        );
        assert_eq!(
            ForwardingSpec::parse_remote("/tmp/unix-1.fwd:localhost:4242").unwrap(),
            ForwardingType::RemoteStream {
                listen: StreamListener::Unix {
                    path: "/tmp/unix-1.fwd".into()
                },
                connect: StreamEndpoint::Tcp {
                    host: "localhost".into(),
                    port: 4242
                },
            }
        );
        assert_eq!(
            ForwardingSpec::parse_remote("*:9000:/tmp/local.sock").unwrap(),
            ForwardingType::RemoteStream {
                listen: StreamListener::Tcp {
                    bind_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    bind_port: 9000
                },
                connect: StreamEndpoint::Unix {
                    path: "/tmp/local.sock".into()
                },
            }
        );
        // ssh_config two-argument form.
        assert!(matches!(
            ForwardingSpec::parse_local("/tmp/a.sock /tmp/b.sock", AddressFamily::Any).unwrap(),
            ForwardingType::LocalStream { .. }
        ));
        // A path in the middle of three fields is not a valid shape.
        assert!(ForwardingSpec::parse_local("8080:/tmp/x.sock:80", AddressFamily::Any).is_err());
        // Paths are validated like OpenSSH's sockaddr_un limit.
        let long = format!("/tmp/{}", "x".repeat(200));
        assert!(
            ForwardingSpec::validate(&ForwardingType::LocalStream {
                listen: StreamListener::Unix { path: long },
                connect: StreamEndpoint::Tcp {
                    host: "localhost".into(),
                    port: 22
                },
            })
            .is_err()
        );
        assert!(!ForwardingSpec::requires_root(
            &ForwardingType::LocalStream {
                listen: StreamListener::Unix {
                    path: "/tmp/a.sock".into()
                },
                connect: StreamEndpoint::Tcp {
                    host: "localhost".into(),
                    port: 22
                },
            }
        ));
    }

    #[test]
    fn test_invalid_specifications() {
        // Invalid local forwarding formats
        assert!(ForwardingSpec::parse_local("invalid", AddressFamily::Any).is_err());
        assert!(ForwardingSpec::parse_local("8080:example.com", AddressFamily::Any).is_err()); // Missing port
        assert!(
            ForwardingSpec::parse_local("8080:example.com:80:extra", AddressFamily::Any).is_err()
        ); // Too many parts
        assert!(ForwardingSpec::parse_local("invalid:example.com:80", AddressFamily::Any).is_err()); // Invalid port

        // Invalid remote forwarding formats
        assert!(ForwardingSpec::parse_remote("invalid").is_err());

        // Invalid dynamic forwarding formats
        assert!(ForwardingSpec::parse_dynamic("invalid:port", AddressFamily::Any).is_err());
        assert!(ForwardingSpec::parse_dynamic("1080/invalid", AddressFamily::Any).is_err()); // Invalid SOCKS version
    }
}
