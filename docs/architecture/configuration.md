# Configuration Management Architecture

[← Back to Main Architecture](../../ARCHITECTURE.md)

## Table of Contents
- [Module Structure](#module-structure)
- [Design Decisions](#design-decisions)
- [Configuration Loading Priority](#configuration-loading-priority)
- [XDG Support](#xdg-support)
- [Key Features](#key-features)
- [Data Model](#data-model)

## Module Structure

The configuration system is organized into focused modules:

- `config/types.rs` - Configuration structs and enums (166 lines)
- `config/loader.rs` - Loading and priority logic (236 lines)
- `config/resolver.rs` - Node resolution (124 lines)
- `config/interactive.rs` - Interactive config management (135 lines)
- `config/utils.rs` - Utility functions (125 lines)
- `config/tests.rs` - Test suite (239 lines)
- `config/mod.rs` - Public API exports (30 lines)

## Design Decisions

- YAML format for human readability
- Hierarchical configuration with cluster → nodes structure
- Default values with override capability
- Full XDG Base Directory specification compliance

## Configuration Loading Priority

The first of these is used:

1. The file of `--config`, and then no other. It has to exist.
2. Backend.AI environment variables (auto-detection)
3. Current directory (`./config.yaml`), unless the file belongs to another program
4. `$XDG_CONFIG_HOME/bssh/config.yaml`, or `~/.config/bssh/config.yaml` if `XDG_CONFIG_HOME` is not set, empty or a relative path

A file that cannot be read or parsed is an error that names it, and no later file is used instead. No file at all and an empty file are valid.

`config.yaml` is a common name, so other rules apply to `./config.yaml`:

- A file belongs to another program if it has none of the keys `defaults`, `clusters` and `interactive`, if one of them has a list or a single value such as `true`, or if the file has several documents. It is skipped, which `-v` shows with the reason.
- If the user has no access to the current directory, as after `sudo -u somebody` in a home directory, the file does not count.
- If the file cannot be read or parsed, it is an error for `list` and `--cluster`. A run that names its hosts, such as `bssh host` or `bssh -H hosts`, prints a warning and uses no configuration file at all, so the settings of `defaults` and `interactive` do not apply.

A key without a value, such as `defaults:` with only comments below it, counts as missing. `parallel: 0` is an error if the value is used.

Unknown keys give one warning with their lines, and are ignored. Top-level keys that begin with `x-` give none, so they are a place for YAML anchors.

## XDG Support

The configuration system follows the XDG Base Directory specification:

- Respects `$XDG_CONFIG_HOME` environment variable
- Uses `~/.config` on every platform if the variable is not set
- Expands a leading `~/` in the path of `--config`

## Key Features

- **Lazy loading of configuration** - Configuration is loaded only when needed
- **Validation at parse time** - Invalid configurations are caught early
- **Support for both file-based and CLI-specified nodes** - Flexible node specification
- **Environment variable expansion**:
 - Supports `${VAR}` and `$VAR` syntax
 - Expands in hostnames and usernames
 - Expands in `jump_host`
 - An undefined variable is an error if its cluster is used

### Environment Variable Expansion Examples

```yaml
clusters:
  production:
    nodes:
      - host: ${PROD_HOST}
        user: ${PROD_USER}
      - host: server.$DOMAIN
```

## Data Model

The configuration system uses the following core data structures:

```rust
pub struct Config {
    pub defaults: Defaults,
    pub clusters: HashMap<String, Cluster>,
    pub interactive: InteractiveConfig,
    pub path: Option<PathBuf>,  // The file this was loaded from, for messages
}

pub struct Defaults {
    pub user: Option<String>,
    pub port: Option<u16>,
    pub ssh_key: Option<PathBuf>,
    pub parallel: Option<usize>,
    pub timeout: Option<u64>,
    pub jump_host: Option<JumpHostConfig>,  // Global default jump host
    pub server_alive_interval: Option<u64>,  // SSH keepalive interval
    pub server_alive_count_max: Option<usize>,  // Max keepalive attempts
}

pub struct Cluster {
    pub nodes: Vec<NodeConfig>,
    pub defaults: ClusterDefaults,
    pub interactive: Option<InteractiveConfig>,
}

pub struct ClusterDefaults {
    pub user: Option<String>,
    pub port: Option<u16>,
    pub ssh_key: Option<PathBuf>,
    pub parallel: Option<usize>,
    pub timeout: Option<u64>,
    pub jump_host: Option<JumpHostConfig>,  // Cluster-level jump host
    pub server_alive_interval: Option<u64>,  // SSH keepalive interval
    pub server_alive_count_max: Option<usize>,  // Max keepalive attempts
}

// Node can be simple string or detailed config
pub enum NodeConfig {
    Simple(String),  // "host" or "user@host:port"
    Detailed {
        host: String,
        port: Option<u16>,
        user: Option<String>,
        jump_host: Option<JumpHostConfig>,  // Node-level jump host
    },
}
```

### Jump Host Resolution

Jump hosts are resolved with the following priority (highest to lowest):
1. **CLI `-J` option** - Always takes precedence, also `-J none`
2. **SSH config `ProxyJump` or `ProxyCommand`** - From `~/.ssh/config` or `-o`, also `ProxyJump none`
3. **Node-level config** - Per-node `jump_host` field
4. **Cluster-level config** - Cluster `defaults.jump_host`
5. **Global defaults** - Top-level `defaults.jump_host`

An empty string (`""`) or `none` explicitly disables jump host inheritance. `Config::configured_jump_host` selects and checks the value of the file when the nodes of a run are resolved, and `Node::jump_host` carries it to every mode. A value that cannot be used is an error before the first connection, unless `-J` or ssh_config replaces it.

### Configuration File Example

```yaml
defaults:
  user: admin
  port: 22
  ssh_key: ~/.ssh/id_rsa
  timeout: 300
  jump_host: global-bastion.example.com  # Default for all clusters
  server_alive_interval: 60  # SSH keepalive interval in seconds
  server_alive_count_max: 3  # Max keepalive attempts before disconnect

clusters:
  production:
    nodes:
      - host: node1.example.com
        port: 22
        user: admin
      - host: node2.example.com
        port: 22
        user: admin
        jump_host: node2-bastion.example.com  # Node-specific override
    ssh_key: ~/.ssh/id_rsa
    jump_host: prod-bastion.example.com  # Cluster-level jump host

  staging:
    nodes:
      - host: staging1.example.com
      - host: staging2.example.com
    user: deploy

  direct_access:
    nodes:
      - host: external.example.com
    jump_host: ""  # Explicitly disable jump host for this cluster
```

---

**Related Documentation:**
- [CLI Interface](./cli-interface.md)
- [Executor Architecture](./executor.md)
- [SSH Client](./ssh-client.md)
- [Main Architecture](../../ARCHITECTURE.md)
