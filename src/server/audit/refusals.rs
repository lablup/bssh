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
//! event, and the others in each [`INTERVAL`] one with their number.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use super::{AuditEvent, AuditManager, EventResult, EventType};

/// The time that one event is for.
const INTERVAL: Duration = Duration::from_secs(60);

/// The most addresses with events of their own in this time.
const MAX_ADDRESSES: usize = 1000;

struct Refused {
    /// The last event.
    since: Instant,
    /// How many there were since then.
    more: u64,
}

#[derive(Default)]
struct State {
    addresses: HashMap<(IpAddr, &'static str), Refused>,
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
        if let Some(refused) = state.addresses.get_mut(&(address, reason)) {
            refused.more += 1;
        } else if state.addresses.len() >= MAX_ADDRESSES {
            state.others += 1;
        } else {
            let refused = Refused {
                since: Instant::now(),
                more: 0,
            };
            state.addresses.insert((address, reason), refused);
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
            state.addresses.retain(|(address, reason), refused| {
                if !all && refused.since.elapsed() < INTERVAL {
                    return true;
                }
                if refused.more == 0 {
                    return false;
                }
                let details = match refused.more {
                    1 => format!("{reason}, 1 more time"),
                    more => format!("{reason}, {more} more times"),
                };
                events.push(event(EventType::IpBlocked, Some(*address), &details));
                *refused = Refused {
                    since: Instant::now(),
                    more: 0,
                };
                true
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

#[cfg(test)]
mod tests {
    use super::super::{AuditConfig, AuditExporterConfig};
    use super::*;

    const BANNED: &str = "The address is banned";
    const TOO_MANY: &str = "Too many connections without a login";

    /// The details of all events that `work` makes.
    async fn details<F: Future<Output = ()>>(work: impl FnOnce(Arc<Refusals>) -> F) -> Vec<String> {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.log");
        let config = AuditConfig::new()
            .with_enabled(true)
            .with_exporters(vec![AuditExporterConfig::File { path: path.clone() }]);
        let manager = Arc::new(AuditManager::new(&config).unwrap());
        work(Arc::new(Refusals::new(Some(Arc::clone(&manager))))).await;
        manager.shutdown(Duration::from_secs(600)).await;
        let content = std::fs::read_to_string(path).unwrap();
        let details = |line| serde_json::from_str::<AuditEvent>(line).unwrap().details;
        content.lines().map(|line| details(line).unwrap()).collect()
    }

    /// Also of one that never stops.
    #[tokio::test(start_paused = true)]
    async fn an_address_has_one_event_in_each_interval() {
        let found = details(async |refusals: Arc<Refusals>| {
            let address = "192.0.2.1".parse().unwrap();
            for _ in 0..3 {
                for _ in 0..4 {
                    refusals.refused(address, BANNED);
                }
                refusals.report(false);
                tokio::time::advance(INTERVAL).await;
                refusals.report(false);
            }
            // It has stopped, and comes back.
            tokio::time::advance(INTERVAL).await;
            refusals.report(false);
            refusals.refused(address, BANNED);
            refusals.report(true);
        });
        let more = |count: u32| format!("{BANNED}, {count} more times");
        assert_eq!(
            found.await,
            [BANNED, &more(3), &more(4), &more(4), BANNED].map(str::to_string)
        );
    }

    #[tokio::test]
    async fn each_reason_has_its_number() {
        let found = details(async |refusals: Arc<Refusals>| {
            let address = "192.0.2.1".parse().unwrap();
            for reason in [TOO_MANY, BANNED, TOO_MANY, BANNED, BANNED] {
                refusals.refused(address, reason);
            }
            refusals.report(true);
        });
        let mut found = found.await;
        found[2..].sort();
        let expected = [
            TOO_MANY,
            BANNED,
            "The address is banned, 2 more times",
            "Too many connections without a login, 1 more time",
        ];
        assert_eq!(found, expected);
    }
}
