# SSH Configuration Parser

[← Back to Main Architecture](../../ARCHITECTURE.md)

### 6. SSH Configuration File Support (`ssh/ssh_config/*`)

**Status:** Fully Implemented, Enhanced with Include/Match

**Features:**
- Complete SSH config file parsing with `-F` option
- Auto-loads from `~/.ssh/config` by default
- Supports 40+ SSH directives (Host, HostName, User, Port, IdentityFile, ProxyJump, etc.)
- **Include directive** with glob pattern support (OpenSSH 7.3+)
- **Match directive** with conditional configuration, with all criteria of OpenSSH 10.3
- Wildcard pattern matching (`*`, `?`) and negation (`!`)
- Environment variable expansion in paths
- First-match-wins resolution (SSH-compatible)
- CLI arguments override config values

#### Include Directive Implementation

**Module:** `ssh/ssh_config/include/`

The Include directive allows loading configuration from external files, enabling modular SSH config management.

**Key Features:**
- **Glob Pattern Support:** `Include ~/.ssh/config.d/*`
- **Multiple Patterns:** `Include /etc/ssh/*.conf ~/.ssh/private/*`
- **Lexical Ordering:** Files matched by globs are processed in sorted order
- **Recursive Includes:** Included files can themselves contain Include directives
- **Relative Paths:** They start at `~/.ssh` for `~/.ssh/config` and for `-F` files, and at `/etc/ssh` for the system-wide file, also in nested files (`IncludeContext::anchor`), as in `readconf.c` of OpenSSH. With several hosts, the directory of the `-F` file was used before. `warn_about_former_match` reports a path that only matches there
- **Scopes:** A block goes on after an Include, because the evaluation enters the included file and comes back to the same block. The files of an Include in a block that does not apply do not apply either
- **Keywords:** `value::split_keyword` is the only place that separates a keyword from its value, for blanks, tabs, `=` and quotes. Do not compare the start of a line with a keyword elsewhere. `scope_tests.rs` checks each form of a block line in both ways of loading a file
- **Tokens:** A path without tokens that depend on the host is resolved while the files are parsed. The others (`IncludePerHost`) are resolved in the evaluation of each host
- **Tilde Expansion:** `~` expands to user home directory
- **Environment Variables:** Supports `${VAR}` expansion in paths

**Security Protections:**
- Maximum include depth: 16 levels, as in OpenSSH
- Maximum included files: 10,000, also for one pattern
- Maximum size of a file: 16 MiB, as for the configuration file of bssh
- Included files: read once per path and run, within 5 seconds, and a FIFO is refused
- Maximum line length: 1 MiB
- Cycle detection: Prevents circular Include references
- Permission warnings: Alerts on world-writable config files
- Path validation: Prevents directory traversal attacks

**Processing Order (SSH Spec Compliant):**
Include directives are processed at the location where they appear, not at the end:
```
# Main config
Host *.example.com
 User defaultuser

Include ~/.ssh/config.d/* # ← Files inserted HERE

Host specific.example.com
 Port 2222
```

#### Match Directive Implementation

**Module:** `ssh/ssh_config/match_directive/`

The Match directive provides conditional configuration based on connection criteria, more powerful than Host patterns.

**Supported Conditions:**
- `host <patterns>` - The `HostName` obtained so far, else the name on the command line. Ignores case
- `originalhost <patterns>` - The name on the command line. Ignores case
- `user <patterns>`, `localuser <patterns>` - Remote and local user
- `tagged <patterns>` - The value of `Tag` or `-P`
- `command <patterns>` - The command for the destination. `upload` and `download` have `sftp`, `ping` has `true`, and a jump host has none
- `sessiontype <patterns>` - `shell`, `exec`, `subsystem` or `none`. `upload` and `download` are `subsystem`, `ping` is `exec`, and `network-ping`, `-W` and jump hosts are `none`
- `version <patterns>` - Compared with `OpenSSH_10.3p1`, the version whose rules bssh follows
- `localnetwork <networks>` - Addresses of the active interfaces, as CIDR lists
- `exec <command>` - The exit status of the command
- `final`, `canonical` - The final pass. `final` also requests it
- `all` - Everything. As in OpenSSH, it is the last criterion with at most one before it

Every criterion except `all` can be negated with `!`, and `!all` never applies. An unknown criterion is an error.

**Condition Logic:**
- Multiple conditions use AND semantics (all must match)
- Example: `Match host *.prod.com user admin` requires BOTH conditions

**Match vs Host Precedence:**
Both Host and Match blocks are evaluated in order of appearance. First match wins per option.

**Examples:**
```ssh
# Match production hosts for admin user
Match host *.prod.example.com user admin
 ForwardAgent yes
 IdentityFile ~/.ssh/prod_admin_key

# Match developer's local machine
Match localuser developer
 RequestTTY yes
 ForwardX11 yes

# Match VPN-connected machines
Match exec "test -f /tmp/vpn-connected"
 ProxyJump vpn-gateway.example.com

# Global defaults
Match all
 ServerAliveInterval 60
 ServerAliveCountMax 3
```

**exec Condition Security:**
The command comes from a trusted file, so the shell of the user (`$SHELL`, else `/bin/sh`) runs it, with one host as with several:
- **Checks:** Commands of more than 8,192 bytes and commands with control characters other than a tab are refused. Names and users that come from the command line and replace a token must not contain shell metacharacters
- **Timeout:** 30 seconds. OpenSSH has none. All processes of the command are ended
- **Terminal:** The command stays in the process group of bssh, as in OpenSSH, so Ctrl+C ends it and it can ask a question on the terminal.
- **Output:** As in OpenSSH, standard input and output are `/dev/null` and error messages are shown. They cannot come between the output of the hosts, because all hosts are evaluated before the first connection. With `-E`, the command gets the log file as its standard error
- **Descriptors:** bssh closes the other descriptors of its caller for all programs that it starts (`utils/descriptors.rs`), as OpenSSH does. bssh itself can still read them, so `-F <(command)` works. With `-f` or `ControlPersist` it is an error, because the second process cannot read a pipe again
- **Errors:** A command that is refused, does not start, is killed or does not end in time is an error for its host, not a block that does not apply
- **Tokens:** The same as in OpenSSH, including `%C`, `%j` and `%k`. `ssh/tokens.rs` has the values of `%h`, `%j` and `%C` for all keywords: `%h` is in lower case, `%j` is the name of the last jump host only, and `%C` contains it. At the end of an evaluation, `expand_settings` replaces the tokens of `User`, `IdentityFile`, `CertificateFile`, `ForwardAgent` and of the socket paths in forwardings, so an unknown token is an error before the first connection. The other keywords have their tokens replaced where they are used
- **Once per run:** `RunResults` keeps the result for each command after its tokens are replaced. All hosts and lookups of a run share it. `-f` and `ControlPersist` start another process, which gets the results in a new file with mode 0600 in the directory of its socket (mode 0700). It follows no link, checks the owner and the mode, and deletes the file after it has read it

**Evaluation (`evaluation.rs`):**
- `evaluate` applies the blocks of the command line, then the user's file, then the system-wide file to one `Target`, a destination or a jump host. The first value counts. If a `final` criterion or `CanonicalizeHostname` requests it, a second pass follows. There, `Host` lines compare with the final host name
- `SshConfig` keeps one result per `Target` and `for_new_run` drops them. `evaluate_hosts` evaluates many hosts at once if commands have to be waited for
- An error is part of the result (`evaluation_error`). `SshConnectionConfigResolver::evaluate_hosts` checks all destinations and jump hosts before the first connection
- `openssh_comparison_tests.rs` compares the evaluation with `ssh -G` of the system for generated files. It runs on request: `cargo test --lib openssh_comparison -- --ignored`

#### Parser Architecture

**Parsing** happens once per file and run:
- Parse Host and Match lines and the options in each block, and keep Include lines at their place (`Item`)
- Support both `Option Value` and `Option=Value` syntax
- Validate options and enforce security rules
- Detect cycles and enforce the limits
- The table in `parser/options/support.rs` says how many values each keyword takes and whether one may be empty, as `readconf.c` does. It also has the keywords that distributions add to OpenSSH. Any other unknown keyword ends `-G`

**Evaluation** happens once per host, see above.

**Module Structure:**
```
ssh/ssh_config/
├── mod.rs # Public API and coordination
├── parser/ # Files to blocks and Include lines
├── types.rs # SshHostConfig, ConfigBlock enums
├── include/ # Paths, tokens and files of Include
├── match_directive/ # Match criteria, exec, localnetwork
├── evaluation.rs # The settings of one host
├── once_map.rs # Results that are computed once
├── tokens.rs # Percent tokens
├── jump_host.rs # The settings of a jump host
├── resolver.rs # Merges blocks
├── pattern.rs # Wildcard pattern matching
├── path.rs # Path expansion utilities
└── security/ # Security validation modules
 ├── checks.rs
 ├── path_validation.rs
 └── string_validation.rs
```

**Test Coverage:**
- Include: glob patterns, cycle detection, depth limits, ordering
- Match: all condition types, AND logic, precedence
- Integration: Include + Match combinations, nested includes
- Security: exec validation, path traversal prevention
- Comparison with `ssh -G`: destinations and jump hosts

#### Supported SSH Configuration Options

bssh supports 40+ SSH configuration directives organized into categories:

**Connection Options:**
- `HostName` - Remote hostname or IP address
- `Port` - SSH port (default: 22)
- `User` - Remote username
- `ConnectTimeout` - Connection timeout in seconds for the TCP connect and the SSH banner and key exchange (not authentication); `0` disables it and `none` leaves it unset. `--connect-timeout` overrides it
- `ServerAliveInterval` - Keepalive interval
- `ServerAliveCountMax` - Keepalive retry count
- `SecurityKeyProvider` - Library implementing OpenSSH's `sk-api.h` for `sk-*` identities, `internal` (the built-in USB HID provider and the default), `none`, or a `$VAR` reference. Stored verbatim in `security_key_provider`; `-G` prints the raw value and expansion happens in `src/ssh/tokio_client/security_key_signer.rs` when an `sk-*` identity is used.
- `Compression` - Advertise transport compression to the server (yes/no, default: no). `yes` offers eager `zlib` ahead of `none`; `no`/unset offers only `none`. `zlib@openssh.com` is never advertised because russh's delayed-zlib codec desyncs the flate2 stream a few packets after activation; wiring is in `SshConnectionConfig::to_russh_config` (`src/ssh/tokio_client/connection.rs`).

**Authentication Options:**
- `IdentityFile` - SSH private key file (multiple allowed)
- `CertificateFile` - SSH certificate file for PKI auth (max 100). `publickey_methods` skips one that cannot be used
- `HostbasedAuthentication` - Enable host-based auth (yes/no)
- `HostbasedAcceptedAlgorithms` - Host-based auth algorithms (max 256)
- `PubkeyAuthentication` - Enable public key auth
- `PasswordAuthentication` - Enable password auth
- `KbdInteractiveAuthentication` / `ChallengeResponseAuthentication` - Enable keyboard-interactive auth
- `PreferredAuthentications` - Authentication method priority

**Security Options:**
- `StrictHostKeyChecking` - Host key verification (yes/true, ask, accept-new, no/off/false; other values are an error)
- `UserKnownHostsFile` - Known hosts file path
- `HashKnownHosts` - Hash hostnames in known_hosts
- `CASignatureAlgorithms` - CA signature algorithms (max 256)
- `HostKeyAlgorithms` - Accepted host key types
- `PubkeyAcceptedAlgorithms` - Accepted public key types

**Port Forwarding Options:**
- `LocalForward` - Local port forwarding (-L)
- `RemoteForward` - Remote port forwarding (-R)
- `DynamicForward` - SOCKS proxy (-D)
- `GatewayPorts` - Remote forwarding access control (yes/no/clientspecified)
- `ExitOnForwardFailure` - Terminate on forwarding failure (yes/no)
- `PermitRemoteOpen` - Allowed remote forward destinations (max 1000)

**Destination Options:**
- `RefuseConnection` - The evaluation of the host ends with this text as an error (`refused_by`)

**Jump Host Options:**
- `ProxyJump` - Jump host specification (-J)
- `ProxyCommand` - Custom proxy command

**PTY and Session Options:**
- `RequestTTY` - PTY allocation (yes/no/force/auto)
- `ForwardAgent` - Agent forwarding
- `ForwardX11` - X11 forwarding
- `SendEnv` - Environment variables to send
- `SetEnv` - Environment variables to set (the first line that applies)

**Option Value Formats:**
All options support both OpenSSH-compatible syntaxes:
- `Option Value` - Traditional space-separated format
- `Option=Value` - Alternative equals-sign format

**Security Limits:**
- CertificateFile: Maximum 100 entries per configuration
- Algorithm lists: Maximum 256 names. More are an error, because a shortened list with `-` would remove fewer algorithms
- PermitRemoteOpen: Maximum 1000 destination entries
- Path validation prevents usage of sensitive system files
- Automatic deduplication for multi-valued options

**Configuration Merging Rules:**
- **Scalar options** (Port, User, HostName): First match wins (SSH-compatible)
- **Vector options** (IdentityFile, CertificateFile, PermitRemoteOpen): Accumulate across matches with deduplication
- **Algorithm lists** (CASignatureAlgorithms, HostbasedAcceptedAlgorithms): First match wins
- CLI arguments always take precedence over config file options

**Example Configuration:**
```ssh
# ~/.ssh/config

# Global defaults
Host *
 ServerAliveInterval 60
 ServerAliveCountMax 3
 HostbasedAuthentication no

# Production servers with certificate authentication
Host *.prod.example.com
 User admin
 CertificateFile ~/.ssh/prod-user-cert.pub
 CertificateFile ~/.ssh/prod-host-cert.pub
 CASignatureAlgorithms ssh-ed25519,rsa-sha2-512
 HostbasedAuthentication yes
 HostbasedAcceptedAlgorithms ssh-ed25519,rsa-sha2-512

# Secure hosts with strict port forwarding
Match host *.secure.prod.example.com
 GatewayPorts clientspecified
 ExitOnForwardFailure yes
 PermitRemoteOpen localhost:8080
 PermitRemoteOpen db.internal:5432
```

### 7. SSH Configuration Caching (`ssh/config_cache/*`)

**Status:** Implemented, Refactored

**Module Structure :**
- `config_cache/manager.rs` - Core cache manager (491 lines)
- `config_cache/maintenance.rs` - Cache maintenance operations (136 lines)
- `config_cache/stats.rs` - Statistics tracking (138 lines)
- `config_cache/entry.rs` - Cache entry management (111 lines)
- `config_cache/config.rs` - Cache configuration (74 lines)
- `config_cache/global.rs` - Global instance management (29 lines)
- `config_cache/mod.rs` - Module exports (27 lines)

**Design Motivation:**
SSH configuration files are frequently accessed and parsed during bssh operations, especially for multi-node commands. Caching eliminates redundant file I/O and parsing overhead, providing significant performance improvements for repeated operations.

**Implementation Details:**
- **LRU Cache:** Uses `lru` crate with configurable size (default: 100 entries)
- **TTL Support:** Time-to-live expiration (default: 5 minutes)
- **File Modification Detection:** Automatic cache invalidation via file mtime comparison
- **Thread Safety:** `Arc<RwLock<LruCache>>` for concurrent access
- **Global Instance:** Lazy-initialized singleton via `once_cell`

- **Default Files:** `load_default_cached` does not use cache entries. It reads `~/.ssh/config` and then `/etc/ssh/ssh_config`, or `/usr/etc/ssh/ssh_config` if that does not exist, on each call and checks the owner and permissions of the user's file, which an entry says nothing about. Only a missing file is skipped

**Cache Entry Structure:**
```rust
struct CacheEntry {
 config: SshConfig, // Parsed SSH configuration
 cached_at: Instant, // Creation timestamp
 file_mtime: SystemTime, // File modification time
 access_count: u64, // Number of accesses
 last_accessed: Instant, // Last access timestamp
}
```

**Cache Invalidation Strategy:**
1. **TTL Expiration:** Remove entries older than configured TTL
2. **File Modification:** Detect changes via mtime comparison
3. **LRU Eviction:** Remove least recently used entries when full
4. **Manual Maintenance:** Periodic cleanup of expired entries

**API Design:**
```rust
// Cached versions (recommended)
SshConfig::load_from_file_cached(path)?;
SshConfig::load_default_cached?;

// Original versions (still supported)
SshConfig::load_from_file(path)?;
SshConfig::load_default?;

// Direct cache access
GLOBAL_CACHE.stats;
GLOBAL_CACHE.clear;
GLOBAL_CACHE.maintain;
```

**Configuration (Environment Variables):**
- `BSSH_CACHE_ENABLED=yes/no` - Enable/disable caching (default: yes)
- `BSSH_CACHE_SIZE=100` - Maximum entries (default: 100)
- `BSSH_CACHE_TTL=300` - TTL in seconds (default: 300)

Switches take `1`, `true`, `yes`, `on`, `0`, `false`, `no` and `off` in any letter case. Any other value, and a number that cannot be read, gives one warning, and the default is used.

**Performance Impact:**
- **Cache Hits:** 10-100x faster than file access
- **Reduced I/O:** Eliminates repeated file reads
- **Lower CPU:** Avoids re-parsing SSH config syntax
- **Memory Overhead:** ~1KB per cached config entry

**CLI Integration:**
New `cache-stats` command provides comprehensive monitoring:
```bash
bssh cache-stats # Basic statistics
bssh cache-stats --detailed # Per-entry information
bssh cache-stats --clear # Clear cache
bssh cache-stats --maintain # Remove expired entries
```

**Security Considerations:**
- Path canonicalization prevents traversal attacks
- No sensitive data cached (only configuration)
- Atomic cache operations prevent corruption
- Safe defaults for security-critical environments

**Test Coverage:**
- 10 comprehensive test cases covering all scenarios
- Cache hit/miss behavior validation
- File modification detection testing
- TTL expiration and LRU eviction testing
- Thread safety and concurrent access testing


---

**Related Documentation:**
- [Main Architecture](../../ARCHITECTURE.md)
- [CLI Interface](./cli-interface.md)
- [SSH Client](./ssh-client.md)
- [Executor Architecture](./executor.md)
