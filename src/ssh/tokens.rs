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

//! The values of `%h`, `%j` and `%C`, which are the same for every keyword.

use std::net::IpAddr;

use anyhow::Result;
use sha1::{Digest as _, Sha1};

use super::tokio_client::is_direct_proxy_jump;
use crate::jump::parse_jump_hosts;

/// `%j` for the value of `ProxyJump` or `-J`.
///
/// As in OpenSSH, this is only the name of the last jump host, without its user
/// and port and without the jump hosts before it. It is empty if there is none.
pub fn last_jump_host(specification: &str) -> Result<String> {
    if is_direct_proxy_jump(specification) {
        return Ok(String::new());
    }
    let last = parse_jump_hosts(specification)?.pop();
    Ok(last.map(|hop| hop.host).unwrap_or_default())
}

/// `%h`: the name of a host as OpenSSH writes it, in lower case, and an address
/// in its usual form.
pub(crate) fn canonical_host(host: &str) -> String {
    host.parse::<IpAddr>()
        .map_or_else(|_| host.to_ascii_lowercase(), |address| address.to_string())
}

/// `%C`: the hash of `%l%h%p%r%j`.
///
/// Connections with the same value can share a control socket. OpenSSH does not
/// count the jump hosts before the last one, and neither does bssh, so that both
/// programs find the same socket.
pub(crate) fn connection_hash(
    local_host: &str,
    remote_host: &str,
    remote_port: &str,
    remote_user: &str,
    jump_host: &str,
) -> String {
    let mut digest = Sha1::new();
    for value in [local_host, remote_host, remote_port, remote_user, jump_host] {
        digest.update(value);
    }
    let digest = digest.finalize();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_jump_host_has_no_user_and_no_port() {
        for (specification, expected) in [
            ("", ""),
            ("none", ""),
            ("NONE", ""),
            ("direct", ""),
            ("a", "a"),
            ("a,b", "b"),
            ("u@a:1,v@B.example:2", "B.example"),
            ("ssh://u@a:22", "a"),
            ("a,ssh://b", "b"),
            ("a,u@[2001:db8::1]:22", "2001:db8::1"),
        ] {
            assert_eq!(last_jump_host(specification).unwrap(), expected);
        }
        for specification in ["a,b:port", "a:0", ",", "u@"] {
            assert!(last_jump_host(specification).is_err(), "{specification}");
        }
    }

    #[test]
    fn a_host_is_written_as_in_openssh() {
        for (host, expected) in [
            ("Web1.Example", "web1.example"),
            ("192.0.2.1", "192.0.2.1"),
            ("2001:DB8:0::1", "2001:db8::1"),
        ] {
            assert_eq!(canonical_host(host), expected);
        }
    }

    /// The value is from `printf 'local::12222userjump' | shasum`.
    #[test]
    fn the_hash_is_the_one_of_openssh() {
        assert_eq!(
            connection_hash("local", "::1", "2222", "user", "jump"),
            "f590b6b1167f9206326e5c8deccd392b0f5f703b"
        );
    }
}
