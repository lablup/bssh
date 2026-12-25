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

mod common;

use bssh::config::{Config, ConfigUse};
use common::EnvGuard;
use serial_test::serial;

#[tokio::test]
#[serial]
async fn test_backendai_env_auto_detection() {
    // Guards restore prior values on drop.
    let _hosts = EnvGuard::set("BACKENDAI_CLUSTER_HOSTS", "node1.ai,node2.ai,node3.ai");
    let _host = EnvGuard::set("BACKENDAI_CLUSTER_HOST", "node1.ai");
    let _role = EnvGuard::set("BACKENDAI_CLUSTER_ROLE", "main");

    // Load config with priority (should detect Backend.AI env)
    let config = Config::load_with_priority(None, ConfigUse::GeneralSettings)
        .await
        .expect("Config should load with Backend.AI env");

    // Check that bai_auto cluster was created
    assert!(config.clusters.contains_key("bai_auto"));

    // Get the bai_auto cluster
    let cluster = config.clusters.get("bai_auto").unwrap();

    // Verify SSH key is set to Backend.AI cluster key
    assert_eq!(
        cluster.defaults.ssh_key,
        Some("/home/config/ssh/id_cluster".to_string()),
        "Backend.AI cluster should use /home/config/ssh/id_cluster as SSH key"
    );

    // Verify nodes were parsed correctly
    assert_eq!(cluster.nodes.len(), 3);

    // Resolve nodes for the bai_auto cluster
    let nodes = config
        .resolve_nodes("bai_auto", Default::default())
        .expect("Should resolve bai_auto nodes");
    assert_eq!(nodes.len(), 3);

    // Check node details
    assert_eq!(nodes[0].host, "node1.ai");
    assert_eq!(nodes[0].port, 2200); // Backend.AI default port
    assert_eq!(nodes[1].host, "node2.ai");
    assert_eq!(nodes[2].host, "node3.ai");

    // Verify get_ssh_key returns the correct key for Backend.AI cluster
    assert_eq!(
        config.get_ssh_key(Some("bai_auto")),
        Some("/home/config/ssh/id_cluster".to_string()),
        "get_ssh_key should return Backend.AI cluster key path"
    );
}

#[tokio::test]
#[serial]
async fn test_backendai_env_with_single_host() {
    // Guards restore prior values on drop.
    let _hosts = EnvGuard::set("BACKENDAI_CLUSTER_HOSTS", "single-node.ai");
    let _host = EnvGuard::set("BACKENDAI_CLUSTER_HOST", "single-node.ai");
    // Explicitly remove ROLE to avoid contamination from previous tests
    let _role = EnvGuard::remove("BACKENDAI_CLUSTER_ROLE");

    // Load config
    let config = Config::load_with_priority(None, ConfigUse::GeneralSettings)
        .await
        .expect("Config should load");

    // Verify bai_auto cluster exists
    assert!(config.clusters.contains_key("bai_auto"));

    let nodes = config
        .resolve_nodes("bai_auto", Default::default())
        .expect("Should resolve nodes");
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].host, "single-node.ai");
    assert_eq!(nodes[0].port, 2200);
}

#[tokio::test]
#[serial]
async fn test_no_backendai_env() {
    // Clear all Backend.AI env vars; guards restore prior values on drop.
    let _hosts = EnvGuard::remove("BACKENDAI_CLUSTER_HOSTS");
    let _host = EnvGuard::remove("BACKENDAI_CLUSTER_HOST");
    let _role = EnvGuard::remove("BACKENDAI_CLUSTER_ROLE");
    // The files of the user who runs this do not matter.
    let home = tempfile::tempdir().unwrap();
    let _home = EnvGuard::set("HOME", home.path());
    let _xdg = EnvGuard::remove("XDG_CONFIG_HOME");

    // Load config without Backend.AI env
    let config = Config::load_with_priority(None, ConfigUse::GeneralSettings)
        .await
        .expect("Config should load");

    // Verify no backendai cluster was created
    assert!(!config.clusters.contains_key("backendai"));
}

/// Every container of a session reaches all of them, whatever its role is.
#[test]
fn the_program_lists_all_nodes_for_each_role() {
    let home = tempfile::tempdir().unwrap();
    let user = bssh::config::get_current_username();
    for (host, role) in [
        ("main1", Some("main")),
        ("sub1", Some("sub")),
        ("sub2", None),
    ] {
        let mut bssh = std::process::Command::new(env!("CARGO_BIN_EXE_bssh"));
        bssh.current_dir(home.path())
            .env_clear()
            .env("HOME", home.path())
            .env("USER", &user)
            .env("BACKENDAI_CLUSTER_HOSTS", "main1,sub1,sub2")
            .env("BACKENDAI_CLUSTER_HOST", host)
            .arg("list");
        if let Some(role) = role {
            bssh.env("BACKENDAI_CLUSTER_ROLE", role);
        }
        let output = bssh.output().unwrap();
        let shown = String::from_utf8(output.stdout).unwrap();
        assert!(shown.contains("bai_auto (3 nodes)"), "{role:?}: {shown}");
        for node in ["main1", "sub1", "sub2"] {
            assert!(shown.contains(&format!("{user}@{node}:2200")), "{shown}");
        }
    }
}
