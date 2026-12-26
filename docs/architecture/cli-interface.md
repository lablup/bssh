# CLI Interface Architecture

[← Back to Main Architecture](../../ARCHITECTURE.md)

## Table of Contents
- [Main Entry Point Module Structure](#main-entry-point-module-structure)
- [Design Decisions](#design-decisions)
- [Backend.AI Auto-detection](#backendai-auto-detection)
- [pdsh Compatibility Mode](#pdsh-compatibility-mode)
- [Hostlist Expression Support](#hostlist-expression-support)

## Main Entry Point Module Structure

The CLI system is organized into focused modules:

- `main.rs` - Clean entry point (69 lines)
- `app/dispatcher.rs` - Command routing and dispatch (368 lines)
- `app/initialization.rs` - App initialization and config loading (206 lines)
- `app/nodes.rs` - Node resolution, filtering, and exclusion (587 lines)
- `app/cache.rs` - Cache statistics and management (142 lines)
- `app/query.rs` - SSH query options handler (58 lines)
- `app/utils.rs` - Utility functions (62 lines)
- `app/mod.rs` - Module exports (25 lines)

## Design Decisions

- Uses clap v4 with derive macros for type-safe argument parsing
- Subcommand pattern for different operations (exec, list, ping, upload, download)
- Environment variable support via `env` attribute
- Separated command logic from main.rs for better modularity
- Further split into app modules for initialization, dispatching, and utilities

### Backend.AI Auto-detection

In a session of Backend.AI (`BACKENDAI_CLUSTER_HOSTS` and `BACKENDAI_CLUSTER_HOST`), `initialize_app` sets `cli.cluster` to `bai_auto` if the command line has neither `--cluster` nor `-H`, and the first word is no destination. This happens before `is_ssh_mode` is asked.

`names_one_destination` decides about the first word. It is the only destination if one of these is true:

1. `Config::is_backendai_node`: it is exactly the name of a node of the session
2. An option is given that bssh only has for one destination: `-W`, `-N`, `-O`, `-M`, `-S PATH`, or `-s` with more than one word
3. `looks_like_host_specification`: it has the form of a host

Everything else is a command for all nodes, without a guess. `-l`, `-p`, `-t` and `-o` are possible with a cluster and decide nothing.

### Host Forms

`looks_like_host_specification` accepts:

- `localhost` and `localhost.localdomain`
- IPv4 addresses with four numbers from 0 to 255, and `[IPv6]` with an optional port
- `ssh://...`
- `user@host` and `host:port`
- names with a dot that do not start or end with one

A text with a space or a tab is always a command, and so is one with `/`, except for `ssh://`.

### One Node of the Session

The tools that start a remote program, such as `mpirun`, `rsync -e`, `scp -S` and `GIT_SSH_COMMAND`, pass the name of the host as the first word. `resolve_nodes` treats a node of the session as any other destination, and completes what the command line and ssh_config leave open with the settings of the cluster: port 2200, and the key `/home/config/ssh/id_cluster` if it exists.

```bash
bssh sub1 hostname        # one node
bssh "hostname"           # all nodes
bssh user@server uptime   # another host
bssh -H myserver uptime   # another host with a simple name
```

### Implementation

```rust
// main.rs - Minimal entry point (69 lines)
async fn main -> Result<> {
 let cli = Cli::parse;
 app::dispatcher::dispatch(cli).await
}
```

### Trade-offs

- Derive macros increase compile time but provide better type safety
- Subcommand pattern adds complexity but improves UX
- Modular structure increases file count but improves testability

## pdsh Compatibility Mode

bssh supports pdsh compatibility mode, allowing it to act as a drop-in replacement for pdsh. This enables migration from pdsh without modifying existing scripts.

### Module Structure

- `cli/mod.rs` - CLI module exports and pdsh re-exports
- `cli/bssh.rs` - Standard bssh CLI parser
- `cli/pdsh.rs` - pdsh-compatible CLI parser and conversion logic
- `cli/mode_detection_tests.rs` - Tests for mode detection

### Activation Methods

1. **Binary name detection**: When bssh is invoked as "pdsh" (via symlink)
 ```bash
 ln -s /usr/bin/bssh /usr/local/bin/pdsh
 pdsh -w hosts "uptime" # Uses pdsh compat mode
 ```

2. **Environment variable**: `BSSH_PDSH_COMPAT=1`, or `true`, `yes` or `on`
 ```bash
 BSSH_PDSH_COMPAT=1 bssh -w hosts "uptime"
 ```

3. **CLI flag**: `--pdsh-compat`
 ```bash
 bssh --pdsh-compat -w hosts "uptime"
 ```

### Option Mapping

| pdsh option | bssh option | Description |
|-------------|-------------|-------------|
| `-w hosts` | `-H hosts` | Target hosts (comma-separated) |
| `-x hosts` | `--exclude hosts` | Exclude hosts from target list |
| `-f N` | `--parallel N` | Fanout (parallel connections) |
| `-l user` | `-l user` | Remote username |
| `-t N` | `--connect-timeout N` | Connection timeout (seconds); default is ssh_config ConnectTimeout, else 30 |
| `-u N` | `--timeout N` | Command timeout (seconds) |
| `-N` | `--no-prefix` | Disable hostname prefix in output |
| `-b` | `--batch` | Batch mode (single Ctrl+C terminates) |
| `-k` | `--fail-fast` | Stop on first failure |
| `-q` | (query mode) | Show hosts and exit |
| `-S` | `--any-failure` | Return largest exit code from any node |

### Implementation Details

```rust
// Mode detection in main.rs
let pdsh_mode = is_pdsh_compat_mode || has_pdsh_compat_flag(&args);

if pdsh_mode {
 return run_pdsh_mode(&args).await;
}

// pdsh CLI parsing and conversion
let pdsh_cli = PdshCli::parse_from(filtered_args.iter);
let mut cli = pdsh_cli.to_bssh_cli;
```

### Design Decisions

1. **Separate parser**: pdsh CLI uses its own clap parser to avoid conflicts with bssh options
2. **Conversion method**: `to_bssh_cli` converts pdsh options to bssh `Cli` struct
3. **Query mode**: pdsh `-q` shows target hosts without executing commands
4. **Default fanout**: pdsh default is 32, bssh default is 10 - pdsh mode uses 32

### Key Points

- Mode detection happens before any argument parsing
- pdsh and bssh modes are mutually exclusive
- Unknown pdsh options produce helpful error messages
- Normal bssh operation is completely unaffected by pdsh compat code

## Hostlist Expression Support

The hostlist module (`hostlist/*`) provides pdsh-compatible hostlist expression support.

### Module Structure

- `hostlist/list.rs` - `HostLists`, which reads the lists of all options
- `hostlist/file.rs` - Host files
- `hostlist/select.rs` - `HostSelector`, which decides which hosts a pattern means
- `hostlist/parser.rs` - Range expression parser
- `hostlist/expander.rs` - Range expansion and cartesian product
- `hostlist/mod.rs` - Splitting at commas, and the test for ranges
- `hostlist/error.rs` - Error types with thiserror

### Design Decisions

- pdsh-compatible hostlist expression syntax
- Zero-cost abstraction for non-range patterns (pass-through)
- Efficient cartesian product expansion for multiple ranges
- Distinguishes hostlist expressions from glob patterns

### Hostlist Expression Syntax

```
hostlist = host_term (',' host_term)*
host_term = prefix range_expr suffix
range_expr = '[' range_list ']'
range_list = range_item (',' range_item)*
range_item = NUMBER | NUMBER '-' NUMBER
prefix = STRING (any characters before '[')
suffix = STRING (any characters after ']', may include nested ranges)
```

### Supported Features

- Simple range: `node[1-5]` -> `node1, node2, node3, node4, node5`
- Zero-padded: `node[01-05]` -> `node01, node02, node03, node04, node05`
- Comma-separated: `node[1,3,5]` -> `node1, node3, node5`
- Mixed: `node[1-3,7,9-10]` -> 7 hosts
- Cartesian product: `rack[1-2]-node[1-3]` -> 6 hosts
- With domain: `web[1-3].example.com` -> 3 hosts
- With user/port: `admin@db[01-03]:5432` -> 3 hosts with user and port
- File input: `^/path/to/file` -> read hosts from file

### Host Files

An item `^PATH` in `-H`, `--filter`, `--exclude`, and `-w` and `-x` of the pdsh mode, stands for the entries of a file, at its place in the list. Quote it, because some shells change `^`.

- **Path:** relative to the current directory. A leading `~/` is your home directory. The path cannot contain a comma. `^/dev/stdin` reads standard input.
- **Lines:** each line has one entry or several with commas, in every form that the option takes. Empty lines, space at both ends, and everything after `#` are ignored.
- **Errors:** a file that cannot be read and a line that cannot be parsed end bssh with status 1 before any connection. The message names the file and the line. `#include FILE` of pdsh is such an error, and so is `^` inside a file. A file without entries is an error for `-H` and `-w` only.
- **Limits:** 1 MiB and 100,000 lines for a file, and 100,000 hosts for a list.

`HostFiles` reads at most the limit and one byte, so named pipes work and are bounded. It keeps what it has read, because standard input can be named in two options of one command line.

### Selection of Hosts

`GivenHosts::new` in `app/nodes.rs` reads all lists before the configuration is loaded. `resolve_nodes` makes the list of nodes once, and every mode and the query mode use it. The filter and the exclusion are both compared with all nodes, so an exclusion of a host that the filter has already left out is no mistake.

`select_nodes` compares the names as given first, and then evaluates the hosts that are left, all at once. For the others it only needs their addresses, to know whether each pattern of `--exclude` means a host and which other names an excluded host has. `SshConfig::preview_nodes` finds them without running a `Match exec` command and without an error.

A pattern of `--filter`, `--exclude` or `-x` is compared with the name of each host as you wrote it, or as `config.yaml` has it, and with its address after ssh_config. One match is enough. A pattern may also have the user, the port, or both, as in `admin@web1:22`.

- `--filter` looks at the address only if the pattern matches no name as you wrote it, or has a user or a port. `--exclude` and `-x` always look at both. ssh_config is not evaluated for a host that is left out by its name, so an error or a `Match exec` command for it does not matter.
- A pattern without a wildcard means the whole name, in upper or lower case. `node1` does not mean `node10`, but `'*node1*'` does. If hosts remain that have the pattern of `--exclude` or `-x` as a part of their names, a warning lists them.
- A host that is excluded by one name is left out under its other names too: if another host of the list has the same address and port, and the same jump host and proxy, a warning lists it. A pattern with a user, as in `user@web1`, means only the logins of this user. bssh compares addresses in all their forms, such as `127.1` and `127.0.0.1`, but does not ask DNS. A name and its address are the same host only if ssh_config or `config.yaml` says so.
- An exclusion with a wildcard is also compared with `user@name:port` as a whole, so `'*2'` leaves out all hosts with port 22. A warning lists them. `'*@*2:*'` compares each part separately. A filter compares the user and the port only if the pattern has `@` or `:`, and tells upper and lower case of the user apart.
- A pattern that matches no host is an error with status 1 before any connection. An entry of a file may match none, but one entry of the file has to match.
- Brackets with numbers are ranges: `web[1,2]` means `web1` and `web2`, and `web[12]` means `web12`. If `--filter` or `--exclude` has the latter and there is a `web1` or `web2`, bssh asks for a clear form with an error. Other brackets, as in `web[a-c]`, are sets of characters.

### Integration Points

- `-H` option in native bssh mode (all patterns automatically expanded)
- `-w` option in pdsh compatibility mode
- `--filter` option (supports both glob and hostlist patterns)
- `--exclude` option and `-x` (supports both glob and hostlist patterns)
- pdsh query mode (`-q`), which prints the nodes of a run

### Pattern Detection Heuristics

```rust
// Distinguishes hostlist expressions from glob patterns
// Hostlist: [1-5], [01-05], [1,2,3], [1-3,5-7] (numeric content)
// Glob: [abc], [a-z], [!xyz] (alphabetic content)

fn is_hostlist_expression(pattern: &str) -> bool {
 // Check if brackets contain numeric ranges
 // Numeric: 1-5, 01-05, 1,2,3
 // Non-numeric (glob): abc, a-z, !xyz
}
```

### Safety Limits

- Maximum expansion size: 100,000 hosts (prevents DoS)
- Validates range direction (start <= end)
- Error on empty brackets, unclosed brackets, nested brackets
- IPv6 literal bracket disambiguation

### Data Flow

```
Input: "admin@web[1-3].example.com:22"
 ↓
 Parse user prefix: "admin@"
 ↓
 Parse hostname with range: "web[1-3].example.com"
 ↓
 Expand range: ["web1.example.com", "web2.example.com", "web3.example.com"]
 ↓
 Parse port suffix: ":22"
 ↓
Output: ["admin@web1.example.com:22", "admin@web2.example.com:22", "admin@web3.example.com:22"]
```

---

**Related Documentation:**
- [Configuration Management](./configuration.md)
- [Executor Architecture](./executor.md)
- [Main Architecture](../../ARCHITECTURE.md)
