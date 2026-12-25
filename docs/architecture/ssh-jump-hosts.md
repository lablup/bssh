# SSH Jump Host Support

[← Back to Main Architecture](../../ARCHITECTURE.md)

## SSH Jump Host Support

### Status: Fully Implemented

**Jump Host Parser Module Structure :**
- `parser/tests.rs` - Test suite (343 lines)
- `parser/host_parser.rs` - Host and port parsing (141 lines)
- `parser/main_parser.rs` - Main parsing logic (79 lines)
- `parser/host.rs` - JumpHost data structure (63 lines)
- `parser/config.rs` - Jump host limits configuration (61 lines)
- `parser/mod.rs` - Module exports (29 lines)

**Jump Chain Module Structure :**
- `chain/types.rs` - Type definitions (133 lines)
- `chain/chain_connection.rs` - Chain connection logic (69 lines)
- `chain/auth.rs` - Authentication handling (260 lines)
- `chain/tunnel.rs` - Tunnel management (256 lines)
- `chain/cleanup.rs` - Resource cleanup (75 lines)
- Main `chain.rs` - Chain orchestration (436 lines)

**Overview:**
SSH jump host support enables connections through intermediate bastion hosts using OpenSSH-compatible `-J` syntax. The feature is fully implemented with comprehensive parsing, connection chain management, and full integration across all bssh operations including command execution, file transfers, and interactive mode.

### Architecture

```
┌──────────────────────────────────────┐
│ CLI (-J option) │
└────────────┬─────────────────────────┘
 │
 ▼
┌──────────────────────────────────────┐
│ Jump Host Parser │
│ (jump/parser.rs) │
│ Parses: user@host:port,host2:port2 │
└────────────┬─────────────────────────┘
 │
 ▼
┌──────────────────────────────────────┐
│ Jump Host Chain │
│ (jump/chain.rs) │
│ Manages multi-hop connections │
└────────────┬─────────────────────────┘
 │
 ▼
┌──────────────────────────────────────┐
│ Connection Manager │
│ (jump/connection.rs) │
│ Establishes SSH tunnels │
└────────┬─────────────────────────────┘
 │
 ├────────────────────┬──────────────────┬─────────────────┐
 ▼ ▼ ▼ ▼
┌─────────────────┐ ┌─────────────────┐ ┌──────────────┐ ┌──────────────┐
│Command Execution│ │ File Transfers │ │ Interactive │ │ Executor │
│ (commands/exec) │ │ (upload/download│ │ Mode │ │ (executor.rs)│
└─────────────────┘ └─────────────────┘ └──────────────┘ └──────────────┘
```

### Implementation Details

**Parser Features:**
- OpenSSH ProxyJump format parsing
- Multiple jump hosts support (comma-separated)
- IPv6 address handling with bracket notation, also with a zone. In `-J` and in a `jump_host` string the brackets are required, because the last group could be a port. The `host` field in YAML and `HostName` get them from `bracket_ipv6`
- User and port specifications
- Comprehensive validation and error handling

**CLI Integration:**
```bash
# Single jump host with command execution
bssh -J jump@bastion.example.com -H target@internal "uptime"

# Multiple jump hosts
bssh -J "jump1@host1,jump2@host2" -H target "command"

# IPv6 support
bssh -J "user@[::1]:2222" -H target "command"

# File transfer through jump hosts
bssh -J bastion.example.com -H internal upload app.tar.gz /opt/
bssh -J "jump1,jump2" --cluster production download /etc/config ./backups/

# Interactive mode through jump hosts
bssh -J bastion.example.com user@internal-server
bssh -J "jump1,jump2" --cluster production interactive
```

### Completed Features

#### 1. File Transfer Support
**Implementation:** `src/ssh/client.rs` (4 new methods)

Added jump host support for all file transfer operations:
- `upload_file_with_jump_hosts` - Upload single file through jump host chain
- `download_file_with_jump_hosts` - Download single file through jump host chain
- `upload_dir_with_jump_hosts` - Upload directory recursively through jump hosts
- `download_dir_with_jump_hosts` - Download directory through jump hosts

**Method Signature:**
```rust
#[allow(clippy::too_many_arguments)]
pub async fn upload_file_with_jump_hosts(&mut self,
 local_path: &Path,
 remote_path: &str,
 key_path: Option<&Path>,
 strict_mode: Option<StrictHostKeyChecking>,
 use_agent: bool,
 use_password: bool,
 jump_hosts_spec: Option<&str>) -> Result<>
```

**Implementation Pattern:**
1. Parse jump host specification using `jump::parser::parse_jump_hosts`
2. Establish connection via `connect_via_jump_hosts` with full authentication
3. Perform SFTP operations through the tunnel
4. Handle all authentication methods (SSH keys, agent, password)

**Integration:** `src/executor.rs`, `src/commands/upload.rs`, `src/commands/download.rs`

#### 2. Interactive Mode Support
**Implementation:** `src/commands/interactive.rs`

Added `jump_hosts` field to `InteractiveCommand` structure:
```rust
pub struct InteractiveCommand {
 // ... existing fields
 pub jump_hosts: Option<String>, // New field for jump host specification
 // ... other fields
}
```

**Dynamic Timeout Calculation:**
To handle the additional latency of multi-hop connections, interactive mode implements dynamic timeout scaling:

```rust
let base_timeout = Duration::from_secs(30); // Base connection timeout
let per_hop_timeout = Duration::from_secs(15); // Additional time per hop
let hop_count = jump_hosts.len;
let total_timeout = base_timeout + (per_hop_timeout * hop_count as u32);
```

**Rationale:**
- Base timeout (30s): Standard SSH connection time for direct connections
- Per-hop timeout (15s): Additional time for each intermediate SSH handshake
- Prevents premature timeouts on multi-hop chains
- Scales linearly with complexity

**Example Timeouts:**
- Direct connection: 30s
- 1 jump host: 45s (30s + 15s)
- 2 jump hosts: 60s (30s + 30s)
- 3 jump hosts: 75s (30s + 45s)

**Integration Points:**
- `src/main.rs`: Pass `jump_hosts` to `InteractiveCommand` initialization (2 locations)
- `examples/interactive_demo.rs`: Updated example with `jump_hosts: None`
- `tests/interactive_test.rs`: Updated test cases
- `tests/interactive_integration_test.rs`: Updated all test InteractiveCommand instances

#### 3. Executor Integration
**Implementation:** `src/executor.rs`

Updated parallel executor to propagate jump_hosts to all node operations:
```rust
#[allow(clippy::too_many_arguments)]
async fn upload_to_node(node: Node,
 local_path: &Path,
 remote_path: &str,
 key_path: Option<&str>,
 strict_mode: Option<StrictHostKeyChecking>,
 use_agent: bool,
 use_password: bool,
 jump_hosts: Option<&str>, // Added parameter) -> Result<>
```

**Key Changes:**
- All `*_to_node` functions now accept `jump_hosts` parameter
- Spawned tasks pass jump_hosts to the new `*_with_jump_hosts` methods
- Maintains backward compatibility with `Option<&str>` type

### Design Decisions

#### 1. Method Duplication vs Generic Implementation
**Decision:** Create separate `*_with_jump_hosts` methods rather than modifying existing methods

**Rationale:**
- Maintains backward compatibility for code not using jump hosts
- Clear separation of concerns in function signatures
- Easier to optimize each path independently
- Explicit in API design (clear when jump hosts are used)

**Trade-off:** Code duplication (~400 lines) vs API clarity and compatibility

#### 2. Dynamic Timeout Calculation
**Decision:** Scale timeout linearly with jump host count

**Rationale:**
- Each hop requires separate SSH handshake and authentication
- Network latency accumulates across hops
- Prevents spurious timeout failures on complex jump chains
- Conservative estimates ensure reliable connections

**Alternative Considered:** Fixed timeout - rejected due to unreliability with many hops

#### 3. Clippy Allowances
**Decision:** Use `#[allow(clippy::too_many_arguments)]` on jump host methods

**Rationale:**
- Jump host operations require many parameters for authentication and configuration
- Bundling into struct would reduce clarity and make API harder to use
- All parameters are necessary for flexible authentication support
- Aligns with Rust standard library patterns (e.g., `std::fs::OpenOptions`)

**Parameters:**
1. `local_path`/`remote_path` - Transfer locations
2. `key_path` - SSH key authentication
3. `strict_mode` - Host key verification, `None` for the mode in `SshConnectionConfig`
4. `use_agent` - SSH agent authentication
5. `use_password` - Password authentication
6. `jump_hosts_spec` - Jump host chain specification

### Performance Characteristics

**Connection Overhead:**
- Base connection: ~200-500ms
- Per jump host: +200-500ms
- 3-hop chain: ~600-1500ms total

**Throughput:**
- File transfers maintain ~90% throughput through single jump host
- Throughput degrades ~10-15% per additional hop
- SFTP buffering mitigates latency impact

**Memory Usage:**
- Each hop requires separate SSH session: ~5-10MB
- SFTP buffers: ~64KB per transfer
- Total overhead for 3-hop chain: ~20-30MB

### Environment Variables

**Jump Host Configuration:**
- **`BSSH_MAX_JUMP_HOSTS`**: Maximum number of jump hosts allowed in a connection chain
 - **Default**: 10
 - **Absolute Maximum**: 30 (security cap to prevent DoS attacks)
 - **Behavior**: Invalid or zero values fall back to default with a warning
 - **Security Rationale**: Prevents resource exhaustion and excessive connection chains
 - **Example**: `BSSH_MAX_JUMP_HOSTS=20 bssh -J host1,host2,...,host20 target`

**Implementation:** `get_max_jump_hosts` in `src/jump/parser/config.rs`

**Validation:**
- Enforced at parse time in `jump::parser::parse_jump_hosts`
- Used by both parser and chain modules for consistent limits
- Provides clear error messages when limit exceeded

### Security Considerations

**Authentication Chain:**
- Each hop requires independent authentication
- Supports all authentication methods per hop (keys, agent, password)
- No credential forwarding between hops (security by default)

**Host Key Verification:**
- Each hop is verified with its own mode: the flag `--strict-host-key-checking`, then `-o StrictHostKeyChecking=yes`, then its blocks in ssh_config, then `accept-new`. `-o StrictHostKeyChecking=ask` replaces every value in ssh_config but `yes`. Other values of `-o` and the mode that ssh_config gives the destination do not apply
- Each hop uses its own known_hosts files. `JumpHostKeyCheck` in `src/ssh/tokio_client/jump_host_key.rs` then compares an accepted key with the files of `-o UserKnownHostsFile` and `-o GlobalKnownHostsFile`. The check runs before the key is stored and before authentication, and again if the hop presents another key in a later key exchange. It uses the same lookup as all other checks (`known_hosts_file::look_up`), and results in `Error::JumpHostKeyRefused` with a `JumpHostKeyRefusal`:
  - A revoked key and a revoked authority of a host certificate count in every mode, also if the hop's own files trust the key. So does a file that cannot be read, but with `StrictHostKeyChecking no` for the hop it is skipped, as in the hop's own files
  - Another key, a key of another type, a key that cannot be read and an invalid certificate of a trusted authority count only for a key that is new to the hop. A key that a certificate authority, DNS or a `KnownHostsCommand` of the hop vouches for is not new. With `StrictHostKeyChecking no` for the hop, the key is accepted for this connection, and `HostKeyTrust::forget` keeps it out of the hop's file, because later runs with `accept-new` would trust it. If the file has another key for the hop, the hop gets no password, as with a changed key
  - With `CheckHostIP yes` for the first hop, its address is looked up as well. If the hop's own files have no key for it, `apply_known_hosts_command_order` prefers the key types of the given files, so a hop with keys of several types sends the one that can be compared
- A hop whose key has changed is refused also with `StrictHostKeyChecking no`, unless ssh_config has `ExitOnForwardFailure no` for it (see [SSH Client](./ssh-client.md))
- With `StrictHostKeyChecking ask`, `connect_through_tunnel` asks about each hop in turn. The hops before it stay connected, and the credentials for the hop are prepared once
- A warning appears if a new key is stored while `StrictHostKeyChecking yes` or `ask` is set for the destination in ssh_config and the hop has no mode of its own (OpenSSH would ask there). Each message is printed once in a run, because many destinations can share a hop
- Known_hosts checked for each intermediate host
- The name of a host behind a hop is only looked up by that hop. `open_channel_behind` in `src/jump/chain/tunnel.rs` sends it as given, and the key is compared and stored under the name. Its address is unknown (`unknown_address`), as with `ProxyCommand`, so `CheckHostIP` and known_hosts lines for an address do not apply
- Prevents MITM attacks at any hop in the chain

**Connection Isolation:**
- Each bssh invocation establishes new tunnel
- No connection reuse across invocations
- Clean separation between different users/sessions

**Resource Exhaustion Prevention:**
- Configurable maximum jump hosts (default: 10, absolute max: 30)
- Timeout scaling prevents hanging on excessive chains
- Authentication mutex prevents credential prompt race conditions
- Integer overflow protection using saturating arithmetic

### Error Handling

**Connection Failures:**
- Clear error messages identify which hop failed
- Reports specific failure reason (auth, timeout, host key, etc.)
- Fails fast to prevent hanging operations

**Partial Failures:**
- File transfer failures report per-node results
- Interactive mode connection failures are non-fatal
- Executor continues with successfully connected nodes

### Testing Coverage

**Files Modified:** 8 files
**Lines Added:** +623
**Lines Removed:** -26
**Net Change:** +597 lines

**Test Files Updated:**
- `tests/interactive_test.rs`: Added `jump_hosts: None` to test cases
- `tests/interactive_integration_test.rs`: Updated all 9 test instances
- `examples/interactive_demo.rs`: Updated example to include jump_hosts

**Test Results:**
- All 132 tests passing
- No compilation warnings (after clippy allows)
- Successfully handles multi-hop scenarios

### SSH Config ProxyJump Integration

**Implementation:** `src/executor/connection_manager.rs`, `src/app/initialization.rs`

The jump host resolution now integrates with SSH configuration files, automatically using `ProxyJump` directives when no CLI `-J` option is specified:

**Priority Order:**
1. **CLI `-J` option** (highest priority) - Explicitly specified jump hosts
2. **SSH config `ProxyJump` directive** - Per-host configuration from `~/.ssh/config`
3. **None** - Direct connection (no jump host)

**Implementation Details:**
```rust
// In connection_manager.rs execute_on_node_with_jump_hosts()
let ssh_config_jump_hosts = config
    .ssh_config
    .and_then(|ssh_config| ssh_config.get_proxy_jump(&node.host));

let effective_jump_hosts = if config.jump_hosts.is_some() {
    config.jump_hosts  // CLI takes precedence
} else {
    ssh_config_jump_hosts.as_deref()  // Fall back to SSH config
};
```

**Example SSH Config:**
```
Host *.internal
    ProxyJump bastion.example.com

Host db.internal
    ProxyJump db-gateway.example.com
```

**Usage:**
```bash
# Automatically uses bastion.example.com from SSH config
bssh -H web.internal "uptime"

# CLI option overrides SSH config
bssh -J custom-jump.example.com -H web.internal "uptime"

# Most specific SSH config pattern wins
bssh -H db.internal "uptime"  # Uses db-gateway.example.com
```

**Benefits:**
- Seamless integration with existing SSH workflows
- Centralized jump host configuration
- Per-host or wildcard pattern support
- No need to specify `-J` for frequently accessed internal hosts

**Tests:**
- Added unit tests in `src/app/initialization.rs::tests`
- Tests verify CLI precedence over SSH config
- Tests verify wildcard pattern matching
- Tests verify fallback behavior

### Address, User and Port of Jump Hosts

**Implementation:** `JumpHostChain::resolve_hop` in `src/jump/chain.rs`, `SshConfig::resolve_hop` in `src/ssh/ssh_config/mod.rs`

As in OpenSSH, the port, user and `HostName` on the command line mean the destination only. This covers `-p`, `-l`, `user@host`, `host:port`, `ssh://user@host:port`, `-o Port=`, `-o User=` and `-o HostName=`. For each hop, separately for user and port, the order is:

1. The jump specification (`user@hop:port`) from `-J`, `ProxyJump` or `jump_host`
2. The ssh_config blocks that match the hop, including `Host *`
3. The local user and port 22 (`JumpHost::effective_user` and `effective_port`)

`HostName` comes from ssh_config with `%h` expanded, else it is the name in the specification.

The command-line values are part of one `Host *` block in front of the ssh_config blocks (`SshHostConfig::from_command_line`). `find_config` in `jump_host.rs` evaluates a hop with a reduced copy of that block (see [Options for Jump Hosts](#options-for-jump-hosts)). `hostname`, `user`, `port`, `tag` and `host_key_alias` are not in it, so the values of the destination select no block for a hop.

**Evaluation:** Each hop has its own evaluation of `Match`, `Include` and the tokens, with the name, user and port of the jump specification, as in the `ssh -l spec -p 1555 -W ... bastion` that OpenSSH starts. The session type is `none`, and the command and the tag from the command line are empty. `resolve_hop` gets the hop before, because OpenSSH starts a later hop with `-J`: its own `ProxyJump` and `ProxyCommand` do not count, and `%j` is the host before it, in `Match exec`, `Include`, `UserKnownHostsFile`, `RevokedHostKeys` and `KnownHostsCommand`. The first hop uses its own `ProxyJump` or `ProxyCommand`, whichever is first in ssh_config.

**Route:** OpenSSH starts the first hop without `-J`, so that `ssh` follows the `ProxyJump` of its own settings. `route` in `jump_host.rs` puts those jump hosts in front of the given ones, with a `Hop` for each jump host and the one before it in the same specification, and repeats this for the new first hop. A first hop that comes up again with a `ProxyJump` is a loop, because its settings do not change in a run. OpenSSH finds a loop only if the jump host has no `HostName`, and otherwise starts processes without end. A route with more hops than `BSSH_MAX_JUMP_HOSTS` is an error, too. Both end bssh before the first connection. A chain is never shortened, because that would be another way. `JumpHostChain`, the warnings, the evaluation before the first connection and the decision whether `--password` asks all use the route.

A hop is evaluated once in a run. The connection, the warnings about unsupported options, the decision whether `--password` asks and a second connection after a long wait all use this result, so `Match exec` cannot give them different blocks. The hops of all nodes are evaluated before the first connection, and an error names the hop.

If a host is both a jump host and the destination, the command line applies to it only as the destination, except for the options below.

### Options for Jump Hosts

**Implementation:** `options_for_jump_host` and `find_config` in `src/ssh/ssh_config/jump_host.rs`

OpenSSH starts a jump host as another `ssh` without the `-o` options, so they mean the destination. bssh has the same rule with a list of exceptions. `options_for_jump_host` copies only the listed fields into the block for a hop, and an option that is added later does not reach hops unless it is added there. This is the one place that decides it, for all modes.

| Options that reach a hop | Rule |
|--------------------------|------|
| `BatchMode`, `StrictHostKeyChecking` | only `yes`, and `StrictHostKeyChecking=ask` unless the hop has `yes`, so the command line can make a hop stricter but not weaker |
| `RequiredRSASize` | the larger value of the two, so the command line can make a hop stricter but not weaker |
| `RevokedHostKeys` | the files of both places apply, and `none` on the command line has no effect on a hop |
| `IdentityFile`, `CertificateFile`, `IdentitiesOnly`, `SecurityKeyProvider` | as for the destination, but a key of the command line does not replace the default keys of the hop (`passed_on_identity_files`) |
| `Ciphers`, `MACs`, `KexAlgorithms`, `Compression`, `ConnectTimeout`, `ConnectionAttempts`, `ServerAliveInterval`, `ServerAliveCountMax`, `AddressFamily`, `BindAddress`, `RekeyLimit`, `LogLevel` | as for the destination |

The test `every_keyword_has_a_decision` compares its lists with the table of accepted keywords. It fails if a keyword is added without a decision.

**Credentials:** `PasswordAuthentication`, `KbdInteractiveAuthentication`, `PubkeyAuthentication`, `PubkeyAcceptedAlgorithms` and `PreferredAuthentications` on the command line do not reach a hop, so they do not keep the password of `--password`, the agent keys or the default keys from it. `IdentitiesOnly` reaches a hop with both values. `IdentityAgent` does not reach a hop, as in OpenSSH.

To set another option for a hop, use a `Host` or `Match` block that matches it, such as `Host bastion` with `UserKnownHostsFile` or `HostKeyAlgorithms`.

### Host Key Alias of Jump Hosts

**Implementation:** `SshConnectionConfigResolver::resolve_hop` in `src/ssh/tokio_client/connection.rs`, `find_config` in `src/ssh/ssh_config/jump_host.rs`

As in OpenSSH, `-o HostKeyAlias` means the destination. A jump host uses only the `HostKeyAlias` that ssh_config gives it, in its own `Host` block or in one that also matches it, such as `Host *`. `JumpHostChain::resolve_hop` therefore resolves jump hosts separately from the destination. `SshConnectionConfigResolver::resolve_hop` ignores the alias in the block made from the `-o` options and the one set with `with_cli_host_key_alias`.

The result is one value for host key lookup and recording, `CheckHostIP`, `UpdateHostKeys`, `%k`, `%H`, `RevokedHostKeys`, and the name in login questions. A chain with a fixed configuration or without a resolver has only the configuration of the destination, so its jump hosts have no alias.

### Known Limitations

**Connection Pooling:**
- Jump host connections not pooled (same as direct connections)
- Each operation establishes fresh tunnel
- **Rationale:** russh session limitations prevent connection reuse

### YAML Configuration File Support

**Implementation:** `src/config/types.rs`, `src/config/resolver.rs`

Jump hosts can now be configured in the YAML configuration file at three levels:

**Configuration Levels (priority order):**
1. **Node-level** (highest) - Per-node `jump_host` field
2. **Cluster-level** - Cluster `defaults.jump_host` or inline `jump_host`
3. **Global defaults** - Top-level `defaults.jump_host`

**Example Configuration:**
```yaml
defaults:
  jump_host: global-bastion.example.com

clusters:
  production:
    nodes:
      - host: web1.internal
        jump_host: special-bastion.example.com  # Node-level override
      - host: web2.internal                      # Uses cluster jump_host
      - host: direct.example.com
        jump_host: ""                            # Disabled (direct connection)
    jump_host: prod-bastion.example.com          # Cluster-level

  direct_cluster:
    nodes:
      - external.example.com
    jump_host: ""  # Cluster disables inherited global jump_host
```

**Special Values:**
- Empty string (`""`) or `none` - Explicitly disables jump host inheritance. A key without a value inherits
- Environment variables - Supports `${VAR}` and `$VAR` syntax, but not in a name of ssh_config

**Resolution:**

`with_configured_jump_hosts` in `src/app/nodes.rs` calls `Config::configured_jump_host(cluster_name, node_index)` for each node of a run and puts the result, a `ConfiguredJumpHost` with the hosts and the key, into the `Node`. `SshConnectionConfigResolver::resolve_for_node` uses it if nothing with a higher priority selects a proxy, so all modes behave the same.

A value that cannot be used (an unset variable, a variable with an empty value, an invalid host or port, a missing name) is an error that names the file, the cluster and the node. There is never a direct connection instead. The error is left out if `-J` or ssh_config replaces the value, and for `network-ping`, which uses no jump hosts.

**Priority with CLI and SSH Config:**
1. CLI `-J` option (highest), also `-J none`
2. SSH config `ProxyJump` or `ProxyCommand`, also from `-o`, and `ProxyJump none`
3. YAML config (node → cluster → global)

### Per-Jump-Host SSH Key Configuration

**Implementation:** `src/config/types.rs`, `src/jump/chain/auth.rs`, `src/jump/parser/host.rs`

Jump hosts can now specify their own SSH private keys, separate from the destination node keys.

**Configuration Format:**

Supports both legacy string format and new structured format:

```yaml
clusters:
  internal:
    nodes:
      - host: internal1.private
      - host: internal2.private
    user: admin
    ssh_key: ~/.ssh/destination_key  # For destination nodes

    # Legacy string format (uses cluster ssh_key for jump host):
    # jump_host: jumpuser@bastion.example.com

    # OR new structured format with dedicated jump host key:
    jump_host:
      host: bastion.example.com
      user: jumpuser
      port: 22  # optional
      ssh_key: ~/.ssh/jump_host_key  # Jump host's own key
```

**Per-Node Jump Host Override:**

```yaml
clusters:
  hybrid:
    nodes:
      - host: behind-firewall.internal
        jump_host:
          host: gateway.example.com
          user: gw_user
          ssh_key: ~/.ssh/gateway_key  # Specific key for this gateway
      - host: direct-access.example.com
        jump_host: ""  # Direct connection
    jump_host: default-bastion.example.com
```

**SSH Key Priority Order:**

When authenticating to jump hosts, the following priority is used:

1. **Jump host's own `ssh_key`** (from structured config)
2. **Cluster/defaults `ssh_key`** (fallback)
3. **SSH agent** (if use_agent=true and agent has keys)
4. **Default key files** (~/.ssh/id_*), unless the jump host has an `ssh_key` or an `IdentityFile` in ssh_config. A key of the cluster, the defaults or the command line does not replace them

**Implementation Details:**

- `JumpHost` struct now has `ssh_key: Option<String>` field
- `JumpHostConfig` enum supports `Simple(String)`, `Detailed { host, user, port, ssh_key }` and `SshConfigHostRef { ssh_config_host }`
- `SshConnectionConfig::proxy_jump_key` holds the `ssh_key` of a `jump_host`. It is used for this jump host only, not for one that `-J` or ssh_config selects
- `user`, `port` and `ssh_key` beside `ssh_config_host` are unknown keys, because ssh_config gives these values
- `#[serde(untagged)]` enables seamless deserialization of both formats
- Environment variable expansion works in `ssh_key` paths (e.g., `$HOME/.ssh/key`)
- Path expansion supports `~` tilde notation

**Example Use Case:**

```yaml
clusters:
  secure:
    nodes:
      - host: db.internal
    user: dbadmin
    ssh_key: ~/.ssh/db_admin_key  # For database access
    jump_host:
      host: bastion.example.com
      user: bastion_user
      ssh_key: ~/.ssh/bastion_key  # Separate key for bastion
```

**Backward Compatibility:**

- All existing configurations continue to work without changes
- String format `jump_host: "user@host:port"` still supported
- When no `ssh_key` is specified in jump_host config, falls back to cluster `ssh_key`
- Multi-hop chains work with mixed formats

**Tests:**

- `tests/config_jump_host_test.rs` runs the real program in every mode with every level and form
- Unit tests in `tests/jump_host_config_test.rs`
- Auth priority tests in `src/jump/chain/auth.rs::tests`
- Validates both simple and structured format deserialization
- Verifies environment variable expansion
- Confirms backward compatibility

### Future Enhancements

1. **Jump Host Connection Pooling:**
   - Reuse jump host connections across multiple target nodes
   - Significant performance improvement for cluster operations
   - Requires russh session lifecycle improvements

2. **Smart Timeout Calculation:**
   - Measure actual round-trip times per hop
   - Adjust timeouts dynamically based on observed latency
   - Provide faster failures for genuinely unreachable hosts

3. **Parallel Jump Host Establishment:**
   - When connecting to multiple targets through same jump hosts
   - Establish jump chain once, multiplex to targets
   - Reduces connection overhead for cluster operations

---

**Related Documentation:**
- [Main Architecture](../../ARCHITECTURE.md)
- [CLI Interface](./cli-interface.md)
- [SSH Client](./ssh-client.md)
- [Executor Architecture](./executor.md)
