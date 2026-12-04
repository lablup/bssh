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

//! A key from `keygen::generate_ecdsa` authenticates against a real bssh
//! server: russh verifies the ECDSA P-384 signature before the server's
//! `authorized_keys` lookup accepts the key.

use std::path::Path;
use std::time::Duration;

use bssh::keygen;
use bssh::server::BsshServer;
use bssh::server::config::ServerConfig;
use bssh::ssh::tokio_client::{AuthMethod, Client, ServerCheckMethod, SshConnectionConfig};

const HOST_KEY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_keys/ssh_host_ed25519_key"
);

fn write_authorized_keys(dir: &Path, public_key: &str) {
    let user_dir = dir.join("alice");
    std::fs::create_dir(&user_dir).unwrap();
    let path = user_dir.join("authorized_keys");
    std::fs::write(&path, format!("{public_key}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&user_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// Start a publickey-only server and return its port.
async fn start_server(authorized_keys_dir: &Path) -> u16 {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = ServerConfig::builder()
        .host_key(HOST_KEY)
        .allow_publickey_auth(true)
        .allow_password_auth(false)
        .authorized_keys_dir(authorized_keys_dir)
        .build();
    tokio::spawn(async move {
        let server = BsshServer::new(config);
        if let Err(error) = server.run_at(("127.0.0.1", port)).await {
            eprintln!("server exited: {error:#}");
        }
    });
    // Bounded wait for the listener.
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return port;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server did not start listening on port {port}");
}

/// Connect with `known_hosts` redirected into `known_hosts_dir`, so the run
/// never touches the developer's real `~/.ssh/known_hosts`.
async fn connect(
    port: u16,
    key: &Path,
    known_hosts_dir: &Path,
) -> Result<Client, bssh::ssh::tokio_client::Error> {
    let known_hosts = known_hosts_dir.join("known_hosts").display().to_string();
    let config = SshConnectionConfig::new()
        .with_known_hosts_files(Some(vec![known_hosts]), Some(vec!["/dev/null".to_string()]));
    tokio::time::timeout(
        Duration::from_secs(30),
        Client::connect_with_ssh_config(
            ("127.0.0.1", port),
            "alice",
            AuthMethod::with_key_file(key, None),
            ServerCheckMethod::NoCheck,
            &config,
        ),
    )
    .await
    .expect("connection attempt timed out")
}

#[tokio::test]
async fn generated_p384_key_authenticates_and_unlisted_key_is_rejected() {
    let keys = tempfile::tempdir().unwrap();
    let listed = keys.path().join("id_ecdsa");
    let generated = keygen::generate_ecdsa(&listed, 384, Some("alice@test")).unwrap();
    assert!(
        generated
            .public_key_openssh
            .starts_with("ecdsa-sha2-nistp384 ")
    );
    let unlisted = keys.path().join("id_ecdsa_other");
    keygen::generate_ecdsa(&unlisted, 384, None).unwrap();

    let authorized = tempfile::tempdir().unwrap();
    let public_key = std::fs::read_to_string(keys.path().join("id_ecdsa.pub")).unwrap();
    write_authorized_keys(authorized.path(), public_key.trim_end());
    let port = start_server(authorized.path()).await;
    let known_hosts = tempfile::tempdir().unwrap();

    let client = connect(port, &listed, known_hosts.path())
        .await
        .expect("listed ECDSA P-384 key must authenticate");
    drop(client);

    match connect(port, &unlisted, known_hosts.path()).await {
        Err(bssh::ssh::tokio_client::Error::KeyAuthFailed) => {}
        Err(error) => panic!("unlisted key failed for the wrong reason: {error:?}"),
        Ok(_) => panic!("an ECDSA P-384 key missing from authorized_keys must be rejected"),
    }
}
