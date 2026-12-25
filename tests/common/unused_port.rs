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

//! Ports for servers and forwardings that need a number in advance.

use std::net::{Ipv4Addr, TcpListener};
use std::sync::atomic::{AtomicU32, Ordering};

/// A port that nothing uses.
///
/// Another process can still take it before the caller does, so only the program
/// that is to use it can tell that it has it: a connection can be to the other one.
/// Whoever starts a server tries again if [`is_taken`].
///
/// It is not from the range that the system takes ports from by itself, for a
/// connection or for port 0. Otherwise another test could get it before the
/// caller uses it.
pub fn unused_port() -> u16 {
    const FIRST: u32 = 20_000;
    const COUNT: u32 = 12_000;
    static NEXT: AtomicU32 = AtomicU32::new(0);
    for _ in 0..COUNT {
        // Different processes start at different places.
        let start = std::process::id().wrapping_mul(31);
        let next = start.wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed));
        let port = u16::try_from(FIRST + next % COUNT).unwrap();
        if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
    panic!("there is no unused port");
}

/// Whether a server says that something else has its port.
#[allow(dead_code)]
pub fn is_taken(log: &str) -> bool {
    // The second text is that of musl.
    log.contains("Address already in use") || log.contains("Address in use")
}
