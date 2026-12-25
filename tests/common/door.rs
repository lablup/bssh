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

//! A TCP forwarder in front of a test server that ends connections as a server
//! with a login time limit does.

// Each test binary uses its own part of this module.
#![allow(dead_code)]

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// How long [`Fate::HangUpWhenQuiet`] waits. Longer than any pause of a login on
/// a busy machine.
const QUIET: Duration = Duration::from_secs(3);

/// What happens to one connection.
#[derive(Clone)]
pub enum Fate {
    Forward,
    /// Forwarded to another port.
    ForwardTo(u16),
    /// Closed once neither side has sent anything for a while, which is when
    /// the client waits for its user.
    HangUpWhenQuiet,
    /// Closed right after the server has logged this event and has answered.
    HangUpAfter(Arc<Mutex<Vec<String>>>, &'static str),
    /// Closed after this many bytes in both directions together.
    HangUpAfterBytes(usize),
    /// Forwards no more after this many bytes, and stays open.
    SilentAfterBytes(usize),
    /// Forwards this many bytes in a second, in both directions together.
    Slow(usize),
    /// Closed at once.
    Refuse,
    /// Never answered.
    Ignore,
}

#[derive(Clone)]
pub struct Door {
    pub port: u16,
    /// The port behind the door.
    pub target: u16,
    is_open: Arc<watch::Sender<bool>>,
    is_silent: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
    traffic: Arc<AtomicUsize>,
    last_traffic: Arc<Mutex<Instant>>,
}

impl Door {
    /// A door to the server at `target` that stays shut until [`Self::open`].
    /// Connections after the last one in `fates` are forwarded.
    pub async fn new(target: u16, fates: &[Fate]) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let door = Self {
            port: listener.local_addr().unwrap().port(),
            target,
            is_open: Arc::new(watch::Sender::new(false)),
            is_silent: Arc::default(),
            connections: Arc::default(),
            closed: Arc::default(),
            traffic: Arc::default(),
            last_traffic: Arc::new(Mutex::new(Instant::now())),
        };
        let (this, fates) = (door.clone(), fates.to_vec());
        tokio::spawn(async move {
            loop {
                let (client, _) = listener.accept().await.unwrap();
                let number = this.connections.fetch_add(1, Ordering::SeqCst);
                let fate = fates.get(number).cloned().unwrap_or(Fate::Forward);
                let this = this.clone();
                tokio::spawn(async move {
                    let _ = this.is_open.subscribe().wait_for(|open| *open).await;
                    this.touch();
                    this.serve(client, target, fate).await;
                    this.closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        door
    }

    /// Let connections in, also those that wait already.
    pub fn open(&self) {
        self.is_open.send_if_modified(|open| {
            if !*open {
                // The time before does not count as quiet.
                self.touch();
            }
            !std::mem::replace(open, true)
        });
    }

    /// Forward nothing anymore, and keep the connections.
    pub fn fall_silent(&self) {
        self.is_silent.store(true, Ordering::SeqCst);
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// How many connections have ended.
    pub fn closed(&self) -> usize {
        self.closed.load(Ordering::SeqCst)
    }

    /// How many bytes all connections have brought, in both directions together.
    pub fn traffic(&self) -> usize {
        self.traffic.load(Ordering::SeqCst)
    }

    /// Whether nothing has been sent for `time`, in either direction, since the
    /// first connection.
    pub fn is_quiet_for(&self, time: Duration) -> bool {
        self.connections() > 0
            && *self.is_open.borrow()
            && self.last_traffic.lock().unwrap().elapsed() >= time
    }

    fn touch(&self) {
        *self.last_traffic.lock().unwrap() = Instant::now();
    }

    async fn serve(&self, client: TcpStream, target: u16, fate: Fate) {
        let target = match fate {
            Fate::Refuse => return,
            Fate::Ignore => std::future::pending().await,
            Fate::ForwardTo(port) => port,
            _ => target,
        };
        let server = TcpStream::connect((Ipv4Addr::LOCALHOST, target))
            .await
            .unwrap();
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) = server.into_split();
        let start = Instant::now();
        let forwarded = AtomicUsize::new(0);
        // Whether `count` more bytes may pass.
        let passes = async |count| {
            let total = forwarded.fetch_add(count, Ordering::SeqCst) + count;
            self.traffic.fetch_add(count, Ordering::SeqCst);
            if self.is_silent.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            match fate {
                Fate::HangUpAfterBytes(limit) => total <= limit,
                Fate::SilentAfterBytes(limit) if total > limit => std::future::pending().await,
                Fate::Slow(rate) => {
                    let due = start + Duration::from_secs_f64(total as f64 / rate as f64);
                    tokio::time::sleep_until(due.into()).await;
                    true
                }
                _ => true,
            }
        };
        let up = async {
            let mut buffer = [0; 4096];
            while let Ok(count @ 1..) = from_client.read(&mut buffer).await {
                self.touch();
                if !passes(count).await {
                    break;
                }
                if to_server.write_all(&buffer[..count]).await.is_err() {
                    break;
                }
            }
        };
        let down = async {
            let mut buffer = [0; 4096];
            while let Ok(count @ 1..) = from_server.read(&mut buffer).await {
                self.touch();
                if !passes(count).await {
                    break;
                }
                if to_client.write_all(&buffer[..count]).await.is_err() {
                    break;
                }
                if let Fate::HangUpAfter(log, event) = &fate
                    && log.lock().unwrap().iter().any(|logged| logged == event)
                {
                    // The client already waits for its turn then.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    break;
                }
            }
        };
        let quiet = async {
            loop {
                let elapsed = self.last_traffic.lock().unwrap().elapsed();
                if matches!(fate, Fate::HangUpWhenQuiet) && elapsed >= QUIET {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::select! {
            () = up => {}
            () = down => {}
            () = quiet => {}
        }
    }
}
