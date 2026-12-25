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

//! Configuration tests.

use std::path::{Path, PathBuf};

use super::types::{Config, InteractiveConfig, InteractiveMode, NodeConfig};
use super::utils::{expand_env_vars, expand_set_env_vars, expand_tilde};
use crate::node::Node;
use crate::ssh::ssh_config::SshConfig;
use crate::test_helpers::EnvGuard;
use serial_test::serial;

#[test]
#[serial]
fn test_expand_env_vars() {
    let _test_var = EnvGuard::set("TEST_VAR", "test_value");
    let _test_user = EnvGuard::set("TEST_USER", "testuser");

    // Test ${VAR} syntax
    assert_eq!(expand_env_vars("Hello ${TEST_VAR}!"), "Hello test_value!");
    assert_eq!(expand_env_vars("${TEST_USER}@host"), "testuser@host");

    // Test $VAR syntax
    assert_eq!(expand_env_vars("Hello $TEST_VAR!"), "Hello test_value!");
    assert_eq!(expand_env_vars("$TEST_USER@host"), "testuser@host");

    // Test mixed
    assert_eq!(
        expand_env_vars("${TEST_USER}:$TEST_VAR"),
        "testuser:test_value"
    );

    // Test non-existent variable (should leave as-is)
    assert_eq!(expand_env_vars("${NONEXISTENT}"), "${NONEXISTENT}");
    assert_eq!(expand_env_vars("$NONEXISTENT"), "$NONEXISTENT");

    // Test no variables
    assert_eq!(expand_env_vars("no variables here"), "no variables here");

    // Characters outside ASCII, and dollar signs without a name
    assert_eq!(expand_env_vars("josé$TEST_VARé한"), "josétest_valueé한");
    assert_eq!(expand_env_vars("$é$$TEST_USER$"), "$é$testuser$");
    assert_eq!(expand_env_vars("${é"), "${é");

    // Braces without a name in them
    assert_eq!(expand_env_vars("${a-$TEST_USER}${}"), "${a-testuser}${}");
}

/// A value is no text of the file, so its dollar signs name no variables.
#[test]
#[serial]
fn values_are_not_expanded_again() {
    let _other = EnvGuard::set("TEST_USER", "testuser");
    for value in ["a$TEST_USER", "a${TEST_USER}", "$", "${"] {
        let _value = EnvGuard::set("TEST_VAR", value);
        for text in ["$TEST_VAR", "${TEST_VAR}"] {
            assert_eq!(expand_env_vars(text), value);
        }
        assert_eq!(
            expand_env_vars("${TEST_VAR}TEST_USER}"),
            format!("{value}TEST_USER}}")
        );
    }
}

#[test]
#[serial_test::serial]
fn unset_variables_are_reported_only_as_written() {
    let _value = EnvGuard::set("TEST_WITH_DOLLAR", "a$NONEXISTENT");
    let _unset = EnvGuard::remove("NONEXISTENT");
    for (text, expected) in [
        ("plain$", Ok("plain$")),
        ("$TEST_WITH_DOLLAR", Ok("a$NONEXISTENT")),
        ("${TEST_WITH_DOLLAR}", Ok("a$NONEXISTENT")),
        ("x$NONEXISTENT.y", Err("NONEXISTENT")),
        ("${NONEXISTENT}", Err("NONEXISTENT")),
    ] {
        let expected = expected.map(str::to_string).map_err(str::to_string);
        assert_eq!(expand_set_env_vars(text), expected, "{text}");
    }
}

#[test]
#[serial]
fn test_expand_tilde() {
    let _home = EnvGuard::set("HOME", "/home/user");

    let path = Path::new("~/.ssh/config");
    let expanded = expand_tilde(path);

    assert_eq!(expanded, PathBuf::from("/home/user/.ssh/config"));
}

#[test]
fn test_config_parsing() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let yaml = r#"
defaults:
  user: admin
  port: 22
  ssh_key: ~/.ssh/id_rsa

interactive:
  default_mode: multiplex
  prompt_format: "[{node}] $ "
  history_file: ~/.bssh_history
  show_timestamps: true
  colors:
    node1: red
    node2: blue

clusters:
  production:
    nodes:
      - web1.example.com
      - web2.example.com:2222
      - user@web3.example.com
    ssh_key: ~/.ssh/prod_key
    interactive:
      default_mode: single_node
      prompt_format: "prod> "

  staging:
    nodes:
      - host: staging1.example.com
        port: 2200
        user: deploy
      - staging2.example.com
    user: staging_user
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();
    assert_eq!(config.defaults.user, Some("admin".to_string()));
    assert_eq!(config.clusters.len(), 2);

    // Test global interactive config
    assert_eq!(
        config.interactive.default_mode,
        Some(InteractiveMode::Multiplex)
    );
    assert_eq!(
        config.interactive.prompt_format.as_deref(),
        Some("[{node}] $ ")
    );
    assert_eq!(
        config.interactive.history_file,
        Some("~/.bssh_history".to_string())
    );
    assert_eq!(config.interactive.show_timestamps, Some(true));
    assert_eq!(
        config.interactive.colors.get("node1"),
        Some(&"red".to_string())
    );

    let prod_cluster = config.get_cluster("production").unwrap();
    assert_eq!(prod_cluster.nodes.len(), 3);
    assert_eq!(
        prod_cluster.defaults.ssh_key,
        Some("~/.ssh/prod_key".to_string())
    );

    // Test cluster-specific interactive config
    let prod_interactive = prod_cluster.interactive.as_ref().unwrap();
    assert_eq!(
        prod_interactive.default_mode,
        Some(InteractiveMode::SingleNode)
    );
    assert_eq!(prod_interactive.prompt_format.as_deref(), Some("prod> "));
}

#[test]
fn test_interactive_config_fallback() {
    let yaml = r#"
interactive:
  default_mode: multiplex
  prompt_format: "global> "
  show_timestamps: true

clusters:
  with_override:
    nodes:
      - host1
    interactive:
      default_mode: multiplex
      prompt_format: "override> "

  without_override:
    nodes:
      - host2
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();

    // Test cluster with override - merged config
    let with_override = config.get_interactive_config(Some("with_override"));
    assert_eq!(with_override.prompt_format.as_deref(), Some("override> "));
    assert_eq!(with_override.default_mode, Some(InteractiveMode::Multiplex));
    // What the cluster does not set comes from the block of the file.
    assert_eq!(with_override.show_timestamps, Some(true));

    // Test cluster without override (falls back to global)
    let without_override = config.get_interactive_config(Some("without_override"));
    assert_eq!(without_override.prompt_format.as_deref(), Some("global> "));
    assert_eq!(
        without_override.default_mode,
        Some(InteractiveMode::Multiplex)
    );
    assert_eq!(without_override.show_timestamps, Some(true));

    // Test global config when no cluster specified
    let global = config.get_interactive_config(None);
    assert_eq!(global.prompt_format.as_deref(), Some("global> "));
    assert_eq!(global.default_mode, Some(InteractiveMode::Multiplex));
}

/// Whichever key a cluster sets, it keeps the others of the file.
#[test]
fn a_cluster_changes_only_the_interactive_settings_that_it_has() {
    let of_file = [
        ("default_mode", "single_node"),
        ("prompt_format", "global"),
        ("history_file", "global"),
        ("broadcast_prefix", "global"),
        ("node_switch_prefix", "global"),
        ("show_timestamps", "true"),
        ("work_dir", "global"),
    ];
    let block = |indent: &str, keys: &[(&str, &str)]| -> String {
        keys.iter()
            .map(|(key, value)| format!("{indent}{key}: {value}\n"))
            .collect()
    };
    let as_json = |value: InteractiveConfig| serde_json::to_value(value).unwrap();
    for (key, _) in of_file {
        let value = match key {
            "default_mode" => "multiplex",
            "show_timestamps" => "false",
            _ => "cluster",
        };
        let yaml = format!(
            "interactive:\n{}clusters:\n  web:\n    nodes: [a]\n    interactive:\n{}",
            block("  ", &of_file),
            block("      ", &[(key, value)]),
        );
        let config: Config = serde_saphyr::from_str(&yaml).unwrap();
        let mut expected = as_json(config.interactive.clone());
        assert_eq!(as_json(config.get_interactive_config(None)), expected);
        expected[key] = match value {
            "false" => false.into(),
            value => value.into(),
        };
        let merged = as_json(config.get_interactive_config(Some("web")));
        assert_eq!(merged, expected, "{key}");
    }
}

#[test]
#[serial]
fn test_backendai_env_parsing() {
    // Set up Backend.AI environment variables; guards restore prior values on drop.
    let _hosts = EnvGuard::set("BACKENDAI_CLUSTER_HOSTS", "sub1,main1");
    let _host = EnvGuard::set("BACKENDAI_CLUSTER_HOST", "main1");
    let _role = EnvGuard::set("BACKENDAI_CLUSTER_ROLE", "main");
    // The account of the session counts, as for all hosts.
    let _user = EnvGuard::set("USER", "testuser");
    let user = whoami::username().unwrap();

    let cluster = Config::from_backendai_env().unwrap();

    assert_eq!(cluster.nodes.len(), 2);

    // Check first node (should include port 2200)
    match &cluster.nodes[0] {
        NodeConfig::Simple(host) => {
            assert_eq!(host, &format!("{user}@sub1:2200"));
        }
        _ => panic!("Expected Simple node config"),
    }

    // The role of this node does not change the list.
    // The new guard shadows the outer `_role` binding; when it drops at the end
    // of this test it'll restore to "main" (the value saved by `_role`), and
    // then the outer `_role` drops and restores to the pre-test value.
    let _role_sub = EnvGuard::set("BACKENDAI_CLUSTER_ROLE", "sub");
    let cluster = Config::from_backendai_env().unwrap();
    assert_eq!(cluster.nodes.len(), 2);

    match &cluster.nodes[1] {
        NodeConfig::Simple(host) => {
            assert_eq!(host, &format!("{user}@main1:2200"));
        }
        _ => panic!("Expected Simple node config"),
    }
}

#[test]
fn test_cluster_nodes_accept_bracketed_ipv6_literals() {
    let yaml = r#"
defaults:
  user: default-user
  port: 2200
clusters:
  ipv6:
    nodes:
      - "[::1]"
      - "admin@[2001:db8::1]:2222"
      - host: "[2001:db8::2]"
        port: 2223
        user: detailed-user
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();
    let nodes = config.resolve_nodes("ipv6", Default::default()).unwrap();

    assert_eq!(
        nodes[0],
        Node::given("::1", Some("default-user"), Some(2200))
    );
    assert_eq!(
        nodes[1],
        Node::given("2001:db8::1", Some("admin"), Some(2222))
    );
    assert_eq!(
        nodes[2],
        Node::given("2001:db8::2", Some("detailed-user"), Some(2223))
    );
}

#[test]
fn test_jump_host_global_default() {
    let yaml = r#"
defaults:
  user: admin
  jump_host: bastion.example.com

clusters:
  production:
    nodes:
      - host: prod1.internal
      - host: prod2.internal
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();

    // Both nodes should inherit global jump_host
    assert_eq!(
        config.get_jump_host("production", 0),
        Some("bastion.example.com".to_string())
    );
    assert_eq!(
        config.get_jump_host("production", 1),
        Some("bastion.example.com".to_string())
    );

    // get_cluster_jump_host should also return global default
    assert_eq!(
        config.get_cluster_jump_host(Some("production")),
        Some("bastion.example.com".to_string())
    );
}

#[test]
fn test_jump_host_cluster_override() {
    let yaml = r#"
defaults:
  jump_host: global-bastion.example.com

clusters:
  production:
    nodes:
      - host: prod1.internal
      - host: prod2.internal
    jump_host: prod-bastion.example.com

  staging:
    nodes:
      - host: staging1.internal
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();

    // production cluster nodes should use cluster jump_host
    assert_eq!(
        config.get_jump_host("production", 0),
        Some("prod-bastion.example.com".to_string())
    );
    assert_eq!(
        config.get_jump_host("production", 1),
        Some("prod-bastion.example.com".to_string())
    );

    // staging cluster should fall back to global default
    assert_eq!(
        config.get_jump_host("staging", 0),
        Some("global-bastion.example.com".to_string())
    );

    // get_cluster_jump_host should return cluster-level jump_host
    assert_eq!(
        config.get_cluster_jump_host(Some("production")),
        Some("prod-bastion.example.com".to_string())
    );
    assert_eq!(
        config.get_cluster_jump_host(Some("staging")),
        Some("global-bastion.example.com".to_string())
    );
}

#[test]
fn test_jump_host_node_override() {
    let yaml = r#"
defaults:
  jump_host: global-bastion.example.com

clusters:
  production:
    nodes:
      - host: prod1.internal
        jump_host: prod1-bastion.example.com
      - host: prod2.internal
      - host: prod3.internal
        jump_host: prod3-bastion:2222
    jump_host: prod-bastion.example.com
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();

    // prod1 should use node-level jump_host
    assert_eq!(
        config.get_jump_host("production", 0),
        Some("prod1-bastion.example.com".to_string())
    );

    // prod2 should use cluster-level jump_host (no node override)
    assert_eq!(
        config.get_jump_host("production", 1),
        Some("prod-bastion.example.com".to_string())
    );

    // prod3 should use node-level jump_host with custom port
    assert_eq!(
        config.get_jump_host("production", 2),
        Some("prod3-bastion:2222".to_string())
    );
}

#[test]
fn test_jump_host_explicit_disable() {
    let yaml = r#"
defaults:
  jump_host: global-bastion.example.com

clusters:
  production:
    nodes:
      - host: prod1.internal
      - host: prod2.internal
        jump_host: ""
    jump_host: prod-bastion.example.com

  direct_access:
    nodes:
      - host: direct1.example.com
    jump_host: ""
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();

    // prod1 should use cluster jump_host
    assert_eq!(
        config.get_jump_host("production", 0),
        Some("prod-bastion.example.com".to_string())
    );

    // prod2 should have no jump_host (explicitly disabled with empty string)
    assert_eq!(config.get_jump_host("production", 1), None);

    // direct_access cluster disables jump_host at cluster level
    assert_eq!(config.get_jump_host("direct_access", 0), None);

    // get_cluster_jump_host should return None for explicitly disabled
    assert_eq!(config.get_cluster_jump_host(Some("direct_access")), None);
}

#[test]
fn test_jump_host_no_config() {
    let yaml = r#"
defaults:
  user: admin

clusters:
  production:
    nodes:
      - host: prod1.internal
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();

    // No jump_host configured anywhere
    assert_eq!(config.get_jump_host("production", 0), None);
    assert_eq!(config.get_cluster_jump_host(Some("production")), None);
    assert_eq!(config.get_cluster_jump_host(None), None);
}

#[test]
fn test_jump_host_nonexistent_cluster() {
    let yaml = r#"
defaults:
  jump_host: global-bastion.example.com

clusters:
  production:
    nodes:
      - host: prod1.internal
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();

    // Nonexistent cluster should return global default from get_cluster_jump_host
    assert_eq!(
        config.get_cluster_jump_host(Some("nonexistent")),
        Some("global-bastion.example.com".to_string())
    );

    // get_jump_host for nonexistent cluster returns global default
    assert_eq!(
        config.get_jump_host("nonexistent", 0),
        Some("global-bastion.example.com".to_string())
    );
}

#[test]
fn test_jump_host_simple_node_config() {
    let yaml = r#"
defaults:
  jump_host: global-bastion.example.com

clusters:
  production:
    nodes:
      - simple-node.internal
    jump_host: prod-bastion.example.com
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();

    // Simple node (string) should inherit cluster jump_host
    // Simple nodes cannot have node-level jump_host override
    assert_eq!(
        config.get_jump_host("production", 0),
        Some("prod-bastion.example.com".to_string())
    );
}

#[test]
#[serial]
fn test_jump_host_env_var_expansion() {
    // Set up test environment variables; guards restore prior values on drop.
    let _host = EnvGuard::set("TEST_BASTION_HOST", "bastion.example.com");
    let _port = EnvGuard::set("TEST_BASTION_PORT", "2222");

    let yaml = r#"
defaults:
  jump_host: ${TEST_BASTION_HOST}

clusters:
  production:
    nodes:
      - host: prod1.internal
        jump_host: $TEST_BASTION_HOST:$TEST_BASTION_PORT
      - host: prod2.internal
    jump_host: ${TEST_BASTION_HOST}:${TEST_BASTION_PORT}
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();

    // Node-level with $VAR syntax
    assert_eq!(
        config.get_jump_host("production", 0),
        Some("bastion.example.com:2222".to_string())
    );

    // Cluster-level with ${VAR} syntax
    assert_eq!(
        config.get_jump_host("production", 1),
        Some("bastion.example.com:2222".to_string())
    );

    // Global default with ${VAR} syntax
    assert_eq!(
        config.get_cluster_jump_host(Some("staging")),
        Some("bastion.example.com".to_string())
    );
}

#[test]
fn test_jump_host_out_of_bounds_node_index() {
    let yaml = r#"
defaults:
  jump_host: global-bastion.example.com

clusters:
  production:
    nodes:
      - host: prod1.internal
    jump_host: prod-bastion.example.com
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();

    // Node at index 0 exists - should use cluster jump_host
    assert_eq!(
        config.get_jump_host("production", 0),
        Some("prod-bastion.example.com".to_string())
    );

    // Node at index 1 does not exist - should fall back to cluster level
    assert_eq!(
        config.get_jump_host("production", 1),
        Some("prod-bastion.example.com".to_string())
    );

    // Node at index 100 does not exist - should fall back to cluster level
    assert_eq!(
        config.get_jump_host("production", 100),
        Some("prod-bastion.example.com".to_string())
    );
}

#[test]
fn test_jump_host_mixed_simple_detailed_nodes() {
    let yaml = r#"
defaults:
  jump_host: global-bastion.example.com

clusters:
  production:
    nodes:
      - simple-node1.internal
      - host: detailed-node1.internal
        jump_host: special-bastion.example.com
      - simple-node2.internal
      - host: detailed-node2.internal
    jump_host: prod-bastion.example.com
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();

    // Simple node at index 0 - inherits cluster jump_host
    assert_eq!(
        config.get_jump_host("production", 0),
        Some("prod-bastion.example.com".to_string())
    );

    // Detailed node at index 1 - uses node-level jump_host
    assert_eq!(
        config.get_jump_host("production", 1),
        Some("special-bastion.example.com".to_string())
    );

    // Simple node at index 2 - inherits cluster jump_host
    assert_eq!(
        config.get_jump_host("production", 2),
        Some("prod-bastion.example.com".to_string())
    );

    // Detailed node at index 3 without jump_host - inherits cluster jump_host
    assert_eq!(
        config.get_jump_host("production", 3),
        Some("prod-bastion.example.com".to_string())
    );
}

#[test]
fn test_jump_host_with_port_format() {
    let yaml = r#"
defaults:
  jump_host: bastion.example.com:2222

clusters:
  production:
    nodes:
      - host: prod1.internal
        jump_host: prod-bastion:3333
      - host: prod2.internal
    jump_host: cluster-bastion:4444
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();

    // Node with port in jump_host
    assert_eq!(
        config.get_jump_host("production", 0),
        Some("prod-bastion:3333".to_string())
    );

    // Cluster with port in jump_host
    assert_eq!(
        config.get_jump_host("production", 1),
        Some("cluster-bastion:4444".to_string())
    );

    // Global default with port
    assert_eq!(
        config.get_cluster_jump_host(Some("staging")),
        Some("bastion.example.com:2222".to_string())
    );
}

#[test]
fn test_jump_host_multi_hop_format() {
    let yaml = r#"
defaults:
  jump_host: hop1.example.com,hop2.example.com

clusters:
  production:
    nodes:
      - host: prod1.internal
        jump_host: jumpA,jumpB,jumpC
      - host: prod2.internal
    jump_host: bastion1,bastion2
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();

    // Node with multi-hop jump_host
    assert_eq!(
        config.get_jump_host("production", 0),
        Some("jumpA,jumpB,jumpC".to_string())
    );

    // Cluster with multi-hop jump_host
    assert_eq!(
        config.get_jump_host("production", 1),
        Some("bastion1,bastion2".to_string())
    );

    // Global default with multi-hop
    assert_eq!(
        config.get_cluster_jump_host(None),
        Some("hop1.example.com,hop2.example.com".to_string())
    );
}

#[test]
fn test_quoted_numbers_and_booleans_load() {
    // serde-saphyr 3 reads quoted scalars as strings; config files written for
    // earlier releases still quote numbers and booleans.
    let yaml = r#"
defaults:
  port: "2222"
  parallel: "8"
  timeout: '60'
  server_alive_interval: "15"
  server_alive_count_max: "4"
  jump_host:
    host: bastion.example.com
    port: "2200"

interactive:
  show_timestamps: "true"

clusters:
  prod:
    nodes:
      - host: web1.example.com
        port: "2201"
      - web2.example.com
    port: "2022"
    timeout: "90"
"#;

    let config: Config = serde_saphyr::from_str(yaml).unwrap();
    assert_eq!(config.defaults.port, Some(2222));
    assert_eq!(config.defaults.parallel, Some(8));
    assert_eq!(config.defaults.timeout, Some(60));
    assert_eq!(config.defaults.server_alive_interval, Some(15));
    assert_eq!(config.defaults.server_alive_count_max, Some(4));
    assert!(matches!(
        config.defaults.jump_host,
        Some(super::types::JumpHostConfig::Detailed {
            port: Some(2200),
            ..
        })
    ));
    assert_eq!(config.interactive.show_timestamps, Some(true));

    let prod = config.get_cluster("prod").unwrap();
    assert_eq!(prod.defaults.port, Some(2022));
    assert_eq!(prod.defaults.timeout, Some(90));
    assert!(matches!(
        &prod.nodes[0],
        NodeConfig::Detailed {
            port: Some(2201),
            ..
        }
    ));
}

#[test]
fn test_invalid_quoted_port_is_rejected() {
    let yaml = "defaults:\n  port: \"70000\"\n";
    assert!(serde_saphyr::from_str::<Config>(yaml).is_err());
}

/// Every form of a jump host must reach the parser as the host that was given.
#[test]
#[serial]
fn test_jump_host_keeps_the_whole_address() {
    let _variable = EnvGuard::set("BSSH_TEST_JUMP_V6", "fd00::22");
    let ssh_config = SshConfig::parse("Host v6\n    HostName fd00::22\n").unwrap();
    for (given, expected) in [
        ("fd00::22", "fd00::22"),
        ("fd00::0", "fd00::0"),
        ("::1", "::1"),
        ("::ffff:192.0.2.1", "::ffff:192.0.2.1"),
        ("[fd00::22]", "fd00::22"),
        ("fe80::22%1", "fe80::22%1"),
        ("fe80::22%eth0.5", "fe80::22%eth0.5"),
        ("[fe80::22%eth0]", "fe80::22%eth0"),
        ("192.0.2.1", "192.0.2.1"),
        ("bastion.example.com", "bastion.example.com"),
        // The variable is replaced before the address is recognized.
        ("${BSSH_TEST_JUMP_V6}", "fd00::22"),
    ] {
        for user in [None, Some("admin")] {
            for port in [None, Some(2222)] {
                let mut yaml = format!(
                    "clusters:\n  c:\n    nodes: [node]\n    jump_host:\n      host: \"{given}\"\n"
                );
                if let Some(user) = user {
                    yaml += &format!("      user: {user}\n");
                }
                if let Some(port) = port {
                    yaml += &format!("      port: {port}\n");
                }
                let config: Config = serde_saphyr::from_str(&yaml).unwrap();
                let joined = config.get_jump_host("c", 0).unwrap();
                let hosts = crate::jump::parse_jump_hosts(&joined)
                    .unwrap_or_else(|error| panic!("{given} as {joined}: {error:#}"));
                let [host] = &hosts[..] else {
                    panic!("{given} as {joined}: {hosts:?}")
                };
                assert_eq!(
                    (host.host.as_str(), host.user.as_deref(), host.port),
                    (expected, user, port),
                    "{given} as {joined}"
                );
            }
        }
    }

    // A reference to ssh_config, with an entry there and without one.
    for (reference, known) in [("v6", true), ("fd00::22", false), ("fd00::22", true)] {
        for entry in [
            format!("\"@{reference}\""),
            format!("{{ ssh_config_host: \"{reference}\" }}"),
        ] {
            let yaml = format!("clusters:\n  c:\n    nodes: [node]\n    jump_host: {entry}\n");
            let config: Config = serde_saphyr::from_str(&yaml).unwrap();
            let ssh_config = known.then_some(&ssh_config);
            let (joined, _) = config
                .get_jump_host_with_key_and_ssh_config("c", 0, ssh_config)
                .unwrap();
            assert_eq!(joined, "[fd00::22]", "{entry}, {known}");
        }
    }
}
