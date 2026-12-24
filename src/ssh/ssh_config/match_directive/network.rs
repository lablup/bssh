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

//! `Match localnetwork`: the addresses of this machine and lists of networks.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use anyhow::{Context, Result};

/// A network in CIDR notation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    address: IpAddr,
    prefix_length: u8,
}

impl Network {
    fn contains(&self, address: &IpAddr) -> bool {
        match (&self.address, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                shares_prefix(&network.octets(), &address.octets(), self.prefix_length)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                shares_prefix(&network.octets(), &address.octets(), self.prefix_length)
            }
            _ => false,
        }
    }
}

/// The bits of octet `index` that belong to a prefix of `length`.
fn prefix_mask(length: u8, index: usize) -> u8 {
    let bits = usize::from(length).saturating_sub(index * 8).min(8);
    !(0xff_u16 >> bits) as u8
}

fn shares_prefix(one: &[u8], other: &[u8], length: u8) -> bool {
    one.iter()
        .zip(other)
        .enumerate()
        .all(|(index, (a, b))| (a ^ b) & prefix_mask(length, index) == 0)
}

/// Parse a list as `addr_match_cidr_list` of OpenSSH does. It has no negation,
/// and one wrong entry makes the whole list an error.
pub(super) fn parse_list(list: &str) -> Result<Vec<Network>> {
    list.split(',')
        .map(|entry| parse_network(entry).with_context(|| format!("Invalid network '{entry}'")))
        .collect()
}

fn parse_network(entry: &str) -> Result<Network> {
    // INET6_ADDRSTRLEN and a prefix length.
    const MAX_LENGTH: usize = 46 + 3;
    anyhow::ensure!(!entry.is_empty(), "the entry is empty");
    anyhow::ensure!(entry.len() <= MAX_LENGTH, "the entry is too long");
    anyhow::ensure!(
        entry
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || b".:/".contains(&byte)),
        "it must be an address and an optional prefix length, without '!' or wildcards"
    );
    let (address, length) = entry
        .split_once('/')
        .map_or((entry, None), |(address, length)| (address, Some(length)));
    let address = parse_address(address).context("the address is not valid")?;
    let (octets, maximum) = match address {
        IpAddr::V4(address) => (address.octets().to_vec(), 32),
        IpAddr::V6(address) => (address.octets().to_vec(), 128),
    };
    let prefix_length = match length {
        None => maximum,
        Some(length) => length
            .parse()
            .ok()
            .filter(|length| *length <= maximum)
            .context("the prefix length is not valid")?,
    };
    anyhow::ensure!(
        octets
            .iter()
            .enumerate()
            .all(|(index, octet)| octet & !prefix_mask(prefix_length, index) == 0),
        "the address has bits after the prefix length"
    );
    Ok(Network {
        address,
        prefix_length,
    })
}

/// Also the short forms of IPv4 addresses that `getaddrinfo` accepts, such as
/// `127.1`.
fn parse_address(text: &str) -> Option<IpAddr> {
    if let Ok(address) = text.parse() {
        return Some(address);
    }
    let parts = text
        .split('.')
        .map(|part| {
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                None
            } else if part.len() > 1 && part.starts_with('0') {
                u32::from_str_radix(part, 8).ok()
            } else {
                part.parse().ok()
            }
        })
        .collect::<Option<Vec<u32>>>()?;
    let (last, first) = parts.split_last()?;
    if first.len() > 3 || first.iter().any(|part| *part > 255) {
        return None;
    }
    let remaining_bits = 32 - 8 * first.len();
    if u64::from(*last) >= 1_u64 << remaining_bits {
        return None;
    }
    let value = first
        .iter()
        .enumerate()
        .fold(*last, |value, (index, part)| {
            value | part << (24 - 8 * index)
        });
    Some(Ipv4Addr::from(value).into())
}

/// Whether an interface of this machine that is up has an address in one of
/// `networks`.
pub(super) fn has_local_address(networks: &[Network]) -> bool {
    static ADDRESSES: LazyLock<Vec<IpAddr>> = LazyLock::new(local_addresses);
    ADDRESSES
        .iter()
        .any(|address| networks.iter().any(|network| network.contains(address)))
}

#[cfg(unix)]
fn local_addresses() -> Vec<IpAddr> {
    let mut first: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills in a list that freeifaddrs releases below.
    if unsafe { libc::getifaddrs(&mut first) } != 0 {
        let error = std::io::Error::last_os_error();
        crate::warningln!(
            "Warning: cannot read the local addresses for Match localnetwork: {error}"
        );
        return Vec::new();
    }
    let mut addresses = Vec::new();
    let mut current = first;
    while !current.is_null() {
        // SAFETY: the list is valid until freeifaddrs. The family says which
        // type an address has.
        unsafe {
            let interface = &*current;
            current = interface.ifa_next;
            let address = interface.ifa_addr;
            if address.is_null() || interface.ifa_flags & libc::IFF_UP as libc::c_uint == 0 {
                continue;
            }
            match i32::from((*address).sa_family) {
                libc::AF_INET => {
                    let address = std::ptr::read_unaligned(address.cast::<libc::sockaddr_in>());
                    addresses.push(Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)).into());
                }
                libc::AF_INET6 => {
                    let address = std::ptr::read_unaligned(address.cast::<libc::sockaddr_in6>());
                    // As in OpenSSH, an address with a scope is in no network,
                    // because the networks have none.
                    if address.sin6_scope_id == 0 {
                        addresses.push(IpAddr::from(address.sin6_addr.s6_addr));
                    }
                }
                _ => {}
            }
        }
    }
    // SAFETY: `first` is from getifaddrs, and nothing refers to the list.
    unsafe { libc::freeifaddrs(first) };
    addresses
}

#[cfg(not(unix))]
fn local_addresses() -> Vec<IpAddr> {
    crate::warningln!("Warning: Match localnetwork is not supported on this platform");
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_parsed_as_in_openssh() {
        for list in [
            "10.0.0.0/8",
            "10.0.0.1",
            "0.0.0.0/0",
            "127.1",
            "010.0.0.0/8",
            "::1",
            "fe80::/10",
            "10.0.0.0/8,2001:db8::/32",
        ] {
            assert!(parse_list(list).is_ok(), "{list}");
        }
        for list in [
            "",
            "10.0.0.0/8,",
            "!10.0.0.0/8",
            "10.*",
            "10/8",
            "10.0.0.1/8",
            "10.0.0.0/33",
            "10.0.0.0/",
            "::1/129",
            "fe80::1%lo0",
            "abc",
            "256.0.0.1",
            "1.2.3.4.5",
        ] {
            assert!(parse_list(list).is_err(), "{list}");
        }
        assert_eq!(
            parse_list("127.1").unwrap(),
            parse_list("127.0.0.1").unwrap()
        );
    }

    #[test]
    fn networks_contain_the_addresses_with_their_prefix() {
        for (list, address, expected) in [
            ("10.0.0.0/8", "10.9.8.7", true),
            ("10.0.0.0/8", "11.0.0.1", false),
            ("10.128.0.0/9", "10.127.0.1", false),
            ("10.0.0.1", "10.0.0.1", true),
            ("10.0.0.1", "10.0.0.2", false),
            ("0.0.0.0/0", "192.0.2.1", true),
            ("0.0.0.0/0", "::1", false),
            ("2001:db8::/33", "2001:db8:7fff::1", true),
            ("2001:db8::/33", "2001:db8:8000::1", false),
        ] {
            let address = address.parse().unwrap();
            let found = parse_list(list).unwrap()[0].contains(&address);
            assert_eq!(found, expected, "{list} {address}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_loopback_address_is_local() {
        assert!(has_local_address(&parse_list("127.0.0.0/8").unwrap()));
        assert!(!has_local_address(&parse_list("192.0.2.0/24").unwrap()));
    }
}
