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

//! `ConnectTimeout` bounds the TCP connect and the SSH banner and key
//! exchange, never authentication, as in OpenSSH.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bssh::security::Password;
use bssh::ssh::SshClient;
use bssh::ssh::client::ConnectionConfig;
use bssh::ssh::known_hosts::StrictHostKeyChecking;
use bssh::ssh::tokio_client::{AuthMethod, Client, ServerCheckMethod, SshConnectionConfig};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Server};
use tokio::net::TcpListener;

#[path = "common/known_hosts.rs"]
mod known_hosts;

use known_hosts::without_known_hosts;

const AUTH_DELAY: Duration = Duration::from_secs(3);

#[derive(Clone)]
struct SlowAuthServer;

impl server::Server for SlowAuthServer {
    type Handler = Self;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        self.clone()
    }
}

impl server::Handler for SlowAuthServer {
    type Error = anyhow::Error;

    async fn auth_password(
        &mut self,
        _user: &str,
        _password: &str,
    ) -> Result<server::Auth, Self::Error> {
        tokio::time::sleep(AUTH_DELAY).await;
        Ok(server::Auth::Accept)
    }
}

async fn start_slow_auth_server() -> (SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind SSH test server");
    let address = listener.local_addr().expect("SSH server address");
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .expect("generate SSH test host key");
    let mut config = server::Config::default();
    config.keys = vec![key];
    config.auth_rejection_time = Duration::ZERO;
    config.auth_rejection_time_initial = Some(Duration::ZERO);
    let config = Arc::new(config);
    let server = tokio::spawn(async move { SlowAuthServer.run_on_socket(config, &listener).await });
    (address, server)
}

#[tokio::test]
async fn authentication_is_not_bounded_by_connect_timeout() {
    let (address, server) = start_slow_auth_server().await;

    let started = Instant::now();
    let result = Client::connect_with_ssh_config(
        address,
        "test",
        AuthMethod::with_password("test"),
        ServerCheckMethod::NoCheck,
        &without_known_hosts(SshConnectionConfig::new().with_connect_timeout(Some(1))),
    )
    .await;
    let elapsed = started.elapsed();
    server.abort();

    let client = result.expect("a slow authentication must not hit ConnectTimeout");
    assert!(
        elapsed >= AUTH_DELAY,
        "authentication should have waited for the server: {elapsed:?}"
    );
    drop(client);
}

/// The `--connect-timeout` path used by exec, ssh, and file transfer: before
/// this change it wrapped the whole connect-and-authenticate call, so a
/// one-second flag aborted a three-second authentication.
#[tokio::test]
async fn cli_connect_timeout_does_not_bound_authentication() {
    let (address, server) = start_slow_auth_server().await;
    let password = Arc::new(Password::new("test".to_string()).expect("password"));
    let connection = without_known_hosts(SshConnectionConfig::default());
    let config = ConnectionConfig {
        key_path: None,
        strict_mode: Some(StrictHostKeyChecking::No),
        use_agent: false,
        use_password: true,
        #[cfg(target_os = "macos")]
        use_keychain: false,
        timeout_seconds: None,
        connect_timeout_seconds: Some(1),
        jump_hosts_spec: None,
        ssh_connection_config: Some(&connection),
        ssh_connection_config_resolver: None,
        session_policy: None,
        ssh_password: Some(password),
    };
    let mut client = SshClient::new(address.ip().to_string(), address.port(), "test".to_string());

    let started = Instant::now();
    let result = client.connect_authenticated(&config).await;
    let elapsed = started.elapsed();
    server.abort();

    let connected = result.expect("--connect-timeout 1 must not abort a slow authentication");
    assert!(
        elapsed >= AUTH_DELAY,
        "authentication should have waited for the server: {elapsed:?}"
    );
    drop(connected);
}

/// Each address gets a fresh `ConnectTimeout`, as OpenSSH's
/// `ssh_connect_direct` does: a black-holed first address costs at most one
/// budget and the connection then succeeds through the second address.
#[tokio::test]
async fn black_holed_first_address_falls_through_to_the_working_one() {
    let (address, server) = start_slow_auth_server().await;
    let black_hole: SocketAddr = "10.255.255.1:22".parse().expect("valid address");
    let addresses = [black_hole, address];

    let started = Instant::now();
    let result = Client::connect_with_ssh_config(
        &addresses[..],
        "test",
        AuthMethod::with_password("test"),
        ServerCheckMethod::NoCheck,
        &without_known_hosts(SshConnectionConfig::new().with_connect_timeout(Some(1))),
    )
    .await;
    let elapsed = started.elapsed();
    server.abort();

    let client = result.expect("the second address must be used after the first times out");
    assert_eq!(client.get_connection_address(), &address);
    // At most one second for the black hole, then the handshake and the
    // three-second authentication; never the 30-second default.
    assert!(
        elapsed < AUTH_DELAY + Duration::from_secs(3),
        "took {elapsed:?}"
    );
}
