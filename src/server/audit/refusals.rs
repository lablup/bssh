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

//! Connections that are refused before they have a session.
//!
//! An address can try thousands of times in a second, which would push all other
//! events out of the queues. So the first connection of an address makes an
//! event, and the others until [`INTERVAL`] later one with their number.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::{AuditEvent, AuditManager, EventResult, EventType};

/// The time that one event is for.
const INTERVAL: Duration = Duration::from_secs(60);

/// The most addresses with events of their own in this time.
const MAX_ADDRESSES: usize = 1000;

struct Refused {
    since: Instant,
    /// Without the first one.
    more: u64,
    reason: &'static str,
}

#[derive(Default)]
struct State {
    addresses: HashMap<IpAddr, Refused>,
    /// Of addresses that `addresses` has no room for.
    others: u64,
}

/// Writes events about addresses.
#[derive(Default)]
pub(in crate::server) struct Refusals {
    manager: Option<Arc<AuditManager>>,
    state: Mutex<State>,
}

fn event(kind: EventType, address: Option<IpAddr>, details: &str) -> AuditEvent {
    let event = AuditEvent::new(kind, "", "")
        .with_protocol("ssh")
        .with_details(details);
    match address {
        Some(address) => event.with_client_ip(address),
        None => event,
    }
}

impl Refusals {
    pub fn new(manager: Option<Arc<AuditManager>>) -> Self {
        Self {
            manager,
            state: Mutex::default(),
        }
    }

    /// A connection of `address` was refused.
    pub fn refused(&self, address: IpAddr, reason: &'static str) {
        let Some(manager) = &self.manager else { return };
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(refused) = state.addresses.get_mut(&address) {
            refused.more += 1;
        } else if state.addresses.len() >= MAX_ADDRESSES {
            state.others += 1;
        } else {
            let refused = Refused {
                since: Instant::now(),
                more: 0,
                reason,
            };
            state.addresses.insert(address, refused);
            drop(state);
            let event = event(EventType::IpBlocked, Some(address), reason);
            manager.log(event.with_result(EventResult::Denied));
        }
    }

    /// Bans of these addresses are over.
    pub fn unbanned(&self, addresses: Vec<IpAddr>) {
        let Some(manager) = &self.manager else { return };
        for address in addresses {
            let details = "The ban is over";
            manager.log(event(EventType::IpUnblocked, Some(address), details));
        }
    }

    /// Write the numbers whose time is over, or all of them.
    pub fn report(&self, all: bool) {
        let Some(manager) = &self.manager else { return };
        let mut events = Vec::new();
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.addresses.retain(|address, refused| {
                if !all && refused.since.elapsed() < INTERVAL {
                    return true;
                }
                if refused.more > 0 {
                    let details = format!("{}, {} more times", refused.reason, refused.more);
                    events.push(event(EventType::IpBlocked, Some(*address), &details));
                }
                false
            });
            if state.others > 0 {
                let details = format!("{} connections of other addresses", state.others);
                events.push(event(EventType::IpBlocked, None, &details));
                state.others = 0;
            }
        }
        for event in events {
            manager.log(event.with_result(EventResult::Denied));
        }
    }
}
