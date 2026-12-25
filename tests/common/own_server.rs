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

//! A server of the library in the process of the test.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use bssh::server::{BsshServer, ServerConfig};
use russh::client;
use russh::keys::{PrivateKey, PublicKey, PublicKeyOrCertificate};
use tokio::task::JoinHandle;

use super::unused_port::{is_taken, unused_port};

const LIMIT: Duration = Duration::from_secs(60);

/// Takes the key of a server, and leaves.
struct AskForKey(Arc<Mutex<Option<PublicKey>>>);

impl client::Handler for AskForKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if let PublicKeyOrCertificate::PublicKey { key, .. } = key {
            *self.0.lock().unwrap() = Some(key.clone());
        }
        Ok(false)
    }
}

/// The key of whatever has this address.
async fn key_at(address: SocketAddr) -> Option<PublicKey> {
    let key = Arc::default();
    let config = Arc::new(client::Config::default());
    let _ = client::connect(config, address, AskForKey(Arc::clone(&key))).await;
    key.lock().unwrap().take()
}

/// Start a server on this machine that has one host key.
pub async fn start(config: ServerConfig) -> (SocketAddr, JoinHandle<Result<()>>) {
    for _ in 0..5 {
        if let Some(server) = start_on(unused_port(), config.clone()).await {
            return server;
        }
    }
    panic!("the server found no free port");
}

/// `None` if another process has taken the port. Its server would answer as well,
/// so only the key tells that this one has started.
pub async fn start_on(
    port: u16,
    config: ServerConfig,
) -> Option<(SocketAddr, JoinHandle<Result<()>>)> {
    let own = PrivateKey::read_openssh_file(&config.host_keys[0]).unwrap();
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let server = tokio::spawn(async move { BsshServer::new(config).run_at(address).await });
    let start = Instant::now();
    loop {
        if server.is_finished() {
            let error = format!("{:#}", server.await.unwrap().unwrap_err());
            assert!(is_taken(&error), "{error}");
            return None;
        }
        let key = tokio::time::timeout(LIMIT, key_at(address)).await;
        if key.is_ok_and(|key| key.is_some_and(|key| key.key_data() == own.public_key().key_data()))
        {
            return Some((address, server));
        }
        assert!(start.elapsed() < LIMIT, "the server does not start");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
