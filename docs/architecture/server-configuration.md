# Server Configuration Architecture

[Back to Main Architecture](../../ARCHITECTURE.md)

## Table of Contents
- [Overview](#overview)
- [Configuration Systems](#configuration-systems)
- [File-Based Configuration](#file-based-configuration)
- [Environment Variable Overrides](#environment-variable-overrides)
- [Configuration Validation](#configuration-validation)
- [Data Model](#data-model)
- [Usage Examples](#usage-examples)

## Overview

The bssh-server configuration system provides a comprehensive way to configure the SSH server through YAML files, environment variables, and CLI arguments. The system supports a hierarchical configuration model where more specific settings override more general ones.

### Configuration Precedence

Settings are applied in the following order (highest to lowest priority):

1. **CLI arguments** - Command-line options
2. **Environment variables** - BSSH_* prefixed variables
3. **Configuration file** - YAML file settings
4. **Default values** - Built-in defaults

## Configuration Systems

### Builder-Based Configuration (Programmatic)

The original `ServerConfig` and `ServerConfigBuilder` provide a programmatic way to configure the server:

```rust
use bssh::server::config::{ServerConfig, ServerConfigBuilder};

let config = ServerConfig::builder()
    .host_key("/etc/ssh/ssh_host_ed25519_key")
    .listen_address("0.0.0.0:2222")
    .max_connections(100)  // Without this, there is no limit
    .build();
```

### File-Based Configuration (YAML)

The new `ServerFileConfig` supports YAML file configuration with environment variable overrides:

```rust
use bssh::server::config::load_config;

// Load from default locations or environment
let file_config = load_config(None)?;

// Convert to ServerConfig for use with BsshServer
let server_config = file_config.into_server_config();
```

`load_config` also checks the values. To change some of them first, use `read_config`, and then `ServerFileConfig::check`.

## File-Based Configuration

### Default Search Paths

When no config path is specified, the system searches in order:

1. `./bssh-server.yaml` (current directory)
2. `/etc/bssh/server.yaml` (system-wide)
3. `$XDG_CONFIG_HOME/bssh/server.yaml` or `~/.config/bssh/server.yaml` (user-specific)

### Configuration File Permissions

On Unix systems, the loader checks file permissions and warns if the configuration file is readable by group or others, as configuration files may contain sensitive information.

### Complete Configuration Schema

```yaml
# Server network and connection settings
server:
  # IP address to bind to
  bind_address: "0.0.0.0"     # Default: "0.0.0.0"

  # Port to listen on
  port: 2222                   # Default: 2222

  # Paths to SSH host private key files
  host_keys:
    - /etc/bssh/ssh_host_ed25519_key
    - /etc/bssh/ssh_host_rsa_key

  # Maximum concurrent connections with a login (0 for no limit)
  max_connections: 100         # Default: 0 (no limit)

  # Seconds from the connection to the login (0 for no limit)
  timeout: 120                 # Default: 120 (2 minutes)

  # After the login, a client that is silent for this many seconds is asked for
  # an answer (0 to disable)
  keepalive_interval: 60       # Default: 60 (1 minute)

  # Offer transport compression
  compression: false           # Default: false

  # SSH channel sizes in bytes
  maximum_packet_size: 65535   # Default: 65535 (from 4096 to 65535)
  window_size: 8388608         # Default: 8388608 (at least one packet)

# Authentication configuration
auth:
  # Enabled authentication methods
  methods:
    - publickey               # Default: [publickey]
    - password

  # Public key authentication settings
  publickey:
    # Directory containing per-user authorized_keys
    # Structure: {dir}/{username}/authorized_keys
    authorized_keys_dir: /etc/bssh/authorized_keys

    # OR: Pattern for authorized_keys file path, not both
    # {user} placeholder replaced with username
    # Default without both: "/home/{user}/.ssh/authorized_keys"
    # authorized_keys_pattern: "/home/{user}/.ssh/authorized_keys"

  # The users. Their shell, home and env also hold for logins with a key, also
  # if password is not in methods. Users need no entry here to use a key
  password:
    # Path to YAML file with user definitions. The server does not start if it
    # cannot read this file. Later changes count for new connections. If the
    # file has an error then, the log says so and the previous users stay
    users_file: /etc/bssh/users.yaml

    # Inline user definitions
    users:
      - name: testuser
        password_hash: "$argon2id$v=19$m=19456,t=2,p=1$..."  # bssh-server hash-password
        shell: /bin/bash       # Default: shell.default. It must exist
        home: /home/testuser   # Default: /home/<name>, /Users/<name> on macOS
        env:                   # Replaces variables of shell.env
          LANG: en_US.UTF-8

# Shell execution configuration
shell:
  # Shell of users without one of their own, for commands and shells
  default: /bin/sh             # Default: /bin/sh

  # Seconds that a command may take. Set it if several people share the server
  command_timeout: 86400       # Default: 0 (no limit)

  # Environment variables for the commands and shells of all users
  env:
    LANG: en_US.UTF-8
    PATH: /usr/local/bin:/usr/bin:/bin

# SFTP subsystem configuration
sftp:
  enabled: true                # Default: true
  # Optional chroot directory.
  # When unset (default), no chroot: absolute client paths are honored
  # verbatim and relative paths resolve from the user's home directory.
  # When set, clients are confined to this directory; the client's / is the
  # chroot root, so absolute and relative paths alike are re-anchored under it
  # (a host-looking /etc/passwd is confined to <root>/etc/passwd) and .. is
  # clamped to the chroot.
  root: /data/sftp

# SCP protocol configuration
scp:
  enabled: true                # Default: true
  # Optional chroot directory. Same semantics as sftp.root. When unset,
  # falls back to sftp.root, so configure scp.root only when SCP and SFTP
  # need separate chroots.
  root: /data/scp

# File transfer filtering
filter:
  enabled: false               # Default: false
  default_action: allow        # Default action when no rules match: allow, deny, log

  rules:
    # Match by glob pattern
    - name: "block-exe"
      pattern: "*.exe"
      action: deny

    # Match by path prefix (directory tree)
    - name: "log-tmp"
      path_prefix: "/tmp"
      action: log

    # Match by multiple file extensions
    - name: "block-executables"
      extensions: ["exe", "bat", "sh", "ps1"]
      action: deny

    # Match by directory component (anywhere in path)
    - name: "block-git"
      directory: ".git"
      action: deny

    # Composite rule with AND logic
    - name: "protect-env-outside-home"
      composite:
        type: and
        matchers:
          - pattern: "*.env"
          - not:
              path_prefix: "/home"
      action: deny

    # Composite rule with OR logic
    - name: "block-secrets"
      composite:
        type: or
        matchers:
          - pattern: "*.key"
          - pattern: "*.pem"
          - extensions: ["crt", "p12", "pfx"]
      action: deny

    # Composite rule with NOT logic (whitelist pattern)
    - name: "whitelist-data"
      composite:
        type: not
        matcher:
          path_prefix: "/data"
      action: deny

    # Rule with operation restriction
    - name: "readonly-logs"
      pattern: "*.log"
      action: deny
      operations: ["upload", "delete"]

    # Rule with user restriction
    - name: "admin-only-config"
      path_prefix: "/etc"
      action: deny
      users: ["guest", "readonly"]

# Audit logging configuration. Commands can contain passwords, so protect the log.
# See docs/audit-logging.md for the events, and for what happens if they cannot be
# written.
audit:
  enabled: false               # Default: false. true needs at least one exporter
  exporters:
    # Lines of JSON. Created with mode 0600. No symbolic link.
    - type: file
      path: /var/log/bssh/audit.log
    # OTLP over gRPC. https checks the certificate.
    - type: otel
      endpoint: https://otel-collector.example.com:4317
    # Lines of JSON over TCP
    - type: logstash
      host: logstash.example.com
      port: 5044
      tls: true                # Default: false. Checks the certificate

# Security and access control
security:
  # Max auth attempts before banning IP
  max_auth_attempts: 5         # Default: 5

  # Time window for counting auth attempts (seconds)
  # Failed attempts outside this window are not counted
  auth_window: 300             # Default: 300 (5 minutes)

  # Ban duration after exceeding max attempts (seconds)
  ban_time: 300                # Default: 300 (5 minutes)

  # Addresses and networks that are never banned (whitelist)
  whitelist_ips:
    - "127.0.0.1"
    - "::1"
    - "10.0.0.0/8"

  # Max concurrent connections with a login per user (0 for no limit)
  max_sessions_per_user: 10    # Default: 0 (no limit)

  # Max connections without a login, and those of one address
  max_pending_logins: 100               # Default: 100
  max_pending_logins_per_address: 50    # Default: 50

  # The fewest bits of an RSA key of a user or of the server
  required_rsa_size: 2048               # Default: 1024, which is also the least

  # Seconds without a request, input or output (0 to disable). Commands without
  # a terminal, SFTP and SCP may be silent for longer.
  idle_timeout: 3600           # Default: 0 (disabled)

  # Seconds from the login after which a connection ends with its programs,
  # regardless of activity (0 to disable)
  session_timeout: 0           # Default: 0 (disabled)

  # IP allowlist (CIDR notation, empty = allow all)
  # When configured, only connections from these ranges are allowed
  allowed_ips:
    - "192.168.1.0/24"
    - "10.0.0.0/8"

  # IP blocklist (CIDR notation)
  # Connections from these ranges are always denied
  # Blocked IPs take priority over allowed IPs
  blocked_ips:
    - "203.0.113.0/24"
```

### IP Access Control

The server supports IP-based connection filtering through `allowed_ips` and `blocked_ips` configuration options:

**Modes of Operation:**

1. **Default Mode** (no `allowed_ips` configured): All IPs are allowed unless explicitly blocked
2. **Whitelist Mode** (`allowed_ips` configured): Only IPs matching allowed ranges can connect

**Priority Rules:**
- Blocked IPs always take priority over allowed IPs
- If an IP matches both `allowed_ips` and `blocked_ips`, the connection is denied
- Connections from addresses that are not allowed are closed right after they are accepted, before the key exchange and authentication
- Rules for IPv4 also apply to IPv4 clients of an IPv6 listener such as `[::]`

**CIDR Notation Examples:**
- `10.0.0.0/8` - All 10.x.x.x addresses (Class A private network)
- `192.168.1.0/24` - All 192.168.1.x addresses
- `192.168.100.50/32` - Single IP address (192.168.100.50)
- `2001:db8::/32` - IPv6 prefix

**Runtime Updates:**
The IP access control supports dynamic updates at runtime through the `SharedIpAccessControl` API, allowing administrators to block or unblock IPs without restarting the server.

**Security Behavior:**
- The same applies to banned addresses. A ban also ends the login attempts of connections that were open before it
- All access control decisions are logged for auditing

### Limits before the Login

A client that has not logged in yet is limited, as with `LoginGraceTime` and `MaxStartups` of OpenSSH:

- It has `server.timeout` seconds to log in, 120 by default. Then the server closes the connection.
- At most `security.max_pending_logins` connections without a login exist at a time, 100 by default, and at most `security.max_pending_logins_per_address` of them from one address, 50 by default. More are closed at once with the line `Too many connections without a login`, and the log says so once per period.

Each IPv6 address counts for itself, as with the default of `PerSourceNetBlockSize` of OpenSSH. The same holds for bans. To keep a whole network out, use `blocked_ips`.

Many clients behind one address, for example a jump host, share the limit for one address. If they reach it, raise it, or let fewer of them connect at a time, with bssh by a lower `--parallel`.

These connections do not count for `max_connections`.

Failed logins from one address are limited to 100 at once and then 10 per second, whatever `max_auth_attempts` and `whitelist_ips` say. Logins that succeed do not count.

### Limits of the Number of Connections

After the login, there is no limit by default, neither of all connections nor of those of one user, and nobody is disconnected for being idle. OpenSSH does the same. If several people share a server, set `server.max_connections`, `security.max_sessions_per_user`, `security.idle_timeout` and `shell.command_timeout`, so that nobody can take all its processes and memory, not even by mistake. [Session Limits](../security.md#session-limits) has an example.

One connection can have at most 10 sessions at a time, that is shells, commands and subsystems, as with the default of `MaxSessions` of OpenSSH. This is fixed. A further one is refused, and the connection and its other sessions go on. This matters only for clients that share a connection (`ControlMaster`). `ssh` and `bssh` then open another connection by themselves.

| Limit | What the user sees | The log says |
|-------|--------------------|--------------|
| `server.max_connections` | `The server has too many connections` | `Session limit reached` |
| `security.max_sessions_per_user` | `Too many sessions for user NAME (limit N)`, after a login with valid credentials | `Per-user session limit reached` |
| 10 sessions of a connection | the session is refused | `Refusing more sessions`, once per connection |
| `security.max_pending_logins`, `security.max_pending_logins_per_address` | `Too many connections without a login` instead of the version. `ssh` shows it with `-v` | `Refusing connections, because too many have no login yet` |
| `security.max_auth_attempts` | a failed login, and then closed connections until the end of the ban | `Banning IP` |
| files or processes of the system | `The server has no resources left` instead of the version | `Refusing connections, because the system has no resources` |

The log has these messages also without `-v`. See [Many Connections of One User](../container-deployment.md#many-connections-of-one-user) for an example with higher limits.

### Limits of the System

Each connection needs an open file, and each program a process and a few more files. When it starts, `bssh-server` raises its own limit of open files (`ulimit -n`) to the highest value that the system allows, the hard limit. Shells and commands get the limit back that the server was started with, because some old programs cannot deal with a high one.

If fewer than 10 more files can be opened, or no more process or thread can be started (`ulimit -u`, or the limit of a container), the server refuses new connections with a line that says so. The log has the reason, at most once per minute. A program that does not start fails with a message to its client. Everything that runs goes on, and new clients are served as soon as there is room again. A login that fails for this reason does not count for a ban.

On Linux, `bssh-server` keeps its memory from other programs of its account, as `sftp-server` of OpenSSH does. So it leaves no core dump, and only root can attach a debugger to it.

### Limits after the Login

| Setting | The connection ends | What the user sees |
|---------|---------------------|--------------------|
| `server.keepalive_interval` | when the client leaves three requests for an answer in a row unanswered, each one interval after the other | nothing, the client is gone |
| `security.idle_timeout` | after this time without activity | `Idle time limit reached` |
| `security.session_timeout` | this long after the login, with or without activity | `Session time limit reached` |

Activity is a request, input, or output that the client takes. Packets that only keep the connection open are none, neither those of the server nor those of the client (`ServerAliveInterval`).

A connection is not idle while it works for the client, even if that is silent for longer than `idle_timeout`. The time starts when the last work ends.

| The client has | Without input and output |
|----------------|--------------------------|
| a command without a terminal, as with `ssh host command` | works |
| a script for the shell without a terminal, as with `ssh host < script` or `ssh -T host` | works |
| an SFTP session or an SCP transfer | works |
| a shell on a terminal | idle |
| a command on a terminal, as with `ssh -t host command` | idle |
| no channel, as with `ssh -N host` or a shared connection that nobody uses | idle |

An open SFTP session counts as work also between two files, because programs prepare the next one meanwhile. That includes an `sftp` prompt that somebody has left open. `session_timeout` is the hard limit: it ends everything, and is off by default. Set it if no connection may stay for longer than some time. A client that is gone is found by `keepalive_interval`, whatever its connection does.

A command has no time limit by default, as with OpenSSH. `shell.command_timeout` sets one, whether the command prints or not. After `command_timeout: 86400`, for example, the client gets the message `Command timed out after 86400 seconds` and status 124. It does not hold for shells, SFTP and SCP. Set it on a server that several people share, so that forgotten commands do not stay forever.

A client that does not take output for `keepalive_interval` seconds is asked as well, and is disconnected if it stays that way. The server asks nothing before the login, so that a user has all of `server.timeout` to type a password.

When `session_timeout` ends a connection, its programs end too. They get SIGHUP, and SIGKILL if they still run 5 seconds later. This includes every program of their process group and the one in the foreground of a terminal. A program that has started a session of its own goes on. In the other cases programs go on or end as when the client leaves: a shell on a terminal gets SIGHUP, and a command ends when it reads or prints.

### Signals and the PID File

| Signal | Effect |
|--------|--------|
| SIGTERM, SIGINT | The server accepts no more connections, tells each client `The server is stopping`, and ends all programs that it has started as `session_timeout` does, also those whose clients have left. It ends itself with status 0 when all have ended, after less than 10 seconds, which is the time that `docker stop` waits. A request of SFTP or SCP that waits for a disk or for another program does not hold it up. |
| SIGHUP | Nothing but a warning in the log. The server reads its configuration only when it starts, so a change needs a restart, which ends all connections. The only exception is `users_file`, which it reads again when it has changed. |
| SIGKILL | The server ends at once. Shells and programs on terminals get SIGHUP from the system. A command without a terminal ends when it reads or prints. |

With `--pid-file`, the server writes its process ID to this file, locks it as long as it runs, and removes it at the end. A second server with the same file does not start. A file that was left by a crash does not matter, whatever process has its ID now.

### Shell and Environment

A command runs as `<shell> -c <command>`, which is not a login shell. The shell gets the text of the client unchanged. Without a command, the shell runs as a login shell: as with OpenSSH, its name (`argv[0]`) starts with `-`, as in `-bash`, and it has no options, so every kind of shell works. Both have the same shell and environment:

- The shell is `shell` of the user, or else `shell.default`. A user whose shell is `nologin` can neither run commands nor get a shell. SFTP and SCP do not start it.
- As with OpenSSH, a user whose shell does not exist or is not an executable file cannot log in, not even for SFTP. The client sees a failed login, and the log has the reason. All other users can log in. The start and `check-config` warn about such users.
- Programs start in the home of the user: the `home` of the configuration, or else that of the system, such as `/root` for `root`, or else `/home/NAME` (`/Users/NAME` on macOS). SFTP and SCP start there as well. If nobody can enter it, commands and shells start in `/` and print `Could not chdir to home directory NAME: REASON` to standard error, as with OpenSSH. `HOME` stays the same.
- If the shell cannot be started, the client gets the message `The server cannot start the shell of this user` with the reason of the system, and status 1.
- A command reads the input of the client, so `rsync`, `git` and `tar` work through it. If it reads slowly, the client waits. Its input ends when the client sends no more or leaves. `shell.command_timeout` also holds while there is input.
- A command gets a terminal if the client asks for one, as with `ssh -t host top`. A transfer with SCP never gets one.
- If a signal ends a program, the client gets the name of the signal instead of a status (`exit-signal`), as with OpenSSH: `ssh` and `bssh` end with 255. A shell that stays between, as in `sh -c 'program; exit $?'`, reports 128 plus the number as an ordinary status. The time limit, if there is one, gives 124.
- The environment has a default `PATH`, and `TERM` with a terminal. Then come the variables of `shell.env`, then those of the `env` of the user. `HOME`, `USER`, `LOGNAME` and `SHELL` always describe the user. Nothing comes from the environment of the server, or from the client (`SendEnv`). `SSH_CLIENT`, `SSH_CONNECTION` and `SSH_TTY` are not set, unlike with OpenSSH.
- Each program leads a session of its own, without the terminal that the server was started from. It gets its own three descriptors only (standard input, output and error), and signals have their default action, also if the server was started with `nohup`.
- A session on a terminal ends with its shell. If programs in the background go on printing to the terminal, their output is still sent for at most 5 seconds. The time that the client needs to take it does not count, and 1 MiB is the most. OpenSSH ends as soon as there is nothing more to read. The programs themselves go on, without the terminal.
- Requests of a client to send a signal to its program (`signal`) are ignored, unlike with OpenSSH. `ssh` and `bssh` do not send them. With a terminal, keys such as Ctrl+C work as usual. When the client leaves, its shell ends, and a command that goes on reading or printing ends as well.
- `LD_PRELOAD`, `LD_LIBRARY_PATH`, `BASH_ENV`, `ENV`, `PROMPT_COMMAND`, `PERL5LIB`, `PYTHONPATH` and `RUBYLIB` cannot be set. The server does not start with them.

As with OpenSSH, commands are not filtered or checked. Each one runs, whatever its text is, with the rights of the account that runs the server: with `;`, `&&`, `$HOME`, `$(...)` and several lines, and also if it is not UTF-8. To keep users from running commands, give them a shell such as `nologin`. What a command may do is up to the permissions of the operating system.

A user that is not in the configuration and logs in with a key has the home of the system and `shell.default`.

## Environment Variable Overrides

The following environment variables can override configuration file settings:

| Variable | Description | Example |
|----------|-------------|---------|
| `BSSH_PORT` | Server port | `2222` |
| `BSSH_BIND_ADDRESS` | Bind address | `0.0.0.0` |
| `BSSH_HOST_KEY` | Comma-separated host key paths | `/etc/ssh/key1,/etc/ssh/key2` |
| `BSSH_MAX_CONNECTIONS` | Maximum connections with a login, 0 for no limit | `100` |
| `BSSH_KEEPALIVE_INTERVAL` | Keepalive interval in seconds | `60` |
| `BSSH_COMPRESSION` | Offer transport compression | `false` |
| `BSSH_MAX_PACKET_SIZE` | Maximum packet size of channels in bytes | `65535` |
| `BSSH_WINDOW_SIZE` | Window size of channels in bytes | `8388608` |
| `BSSH_AUTH_METHODS` | Comma-separated auth methods | `publickey,password` |
| `BSSH_AUTHORIZED_KEYS_DIR` | Directory for authorized_keys | `/etc/bssh/keys` |
| `BSSH_AUTHORIZED_KEYS_PATTERN` | Pattern for authorized_keys paths | `/home/{user}/.ssh/authorized_keys` |
| `BSSH_SHELL` | Default shell path | `/bin/bash` |
| `BSSH_COMMAND_TIMEOUT` | Longest time for a command in seconds, 0 for no limit | `86400` |
| `BSSH_MAX_SESSIONS_PER_USER` | Maximum connections with a login of one user, 0 for no limit | `10` |
| `BSSH_MAX_PENDING_LOGINS` | Maximum connections without a login | `100` |
| `BSSH_MAX_PENDING_LOGINS_PER_ADDRESS` | The same for one address | `50` |
| `BSSH_REQUIRED_RSA_SIZE` | Fewest bits of an RSA key of a user or of the server | `2048` |
| `BSSH_IDLE_TIMEOUT` | Idle timeout in seconds, 0 for no limit | `3600` |
| `BSSH_SESSION_TIMEOUT` | Session timeout in seconds, 0 for no limit | `0` |

## Configuration Validation

The server checks its configuration before it starts, including the environment variables and the options. It does not start if a setting is wrong or cannot take effect, and lists all these errors at once. A configuration file in a default location is no exception. The default settings are used only if there is no file.

Settings that are valid and have no effect are warnings in the log. `bssh-server check-config` runs the same check with the same options and prints both.

### Errors

- A setting in the configuration file or in `users_file` that does not exist, for example because of a typing error
- With `filter.enabled: true`, a rule without a condition, with a pattern, path, extension, directory, size or composite that is wrong or could never match, or with an unknown operation
- With `audit.enabled: true`: no exporter, a file that cannot be opened or is a symbolic link, the same file twice, an `endpoint` that is not `http://HOST:PORT` or `https://HOST:PORT`, a `host` or `port` that cannot be right, and an `https` endpoint or `tls: true` on a system without root certificates
- An environment variable of the server, such as `BSSH_PORT`, with a value that is wrong or not UTF-8

An error in the YAML has the line, the column and the key, but not the text of the file, which may have a password hash or a token there.

Required settings:
- At least one host key must be configured
- At least one authentication method must be enabled
- Host key files must be private keys that the server can read, and RSA keys among them must have at least `security.required_rsa_size` bits

Connections:
- `bind_address` must be a valid IP address (IPv4 or IPv6)
- `port` cannot be 0
- `max_auth_attempts`, `max_pending_logins` and `max_pending_logins_per_address` must be greater than 0
- The entries of `allowed_ips`, `blocked_ips` and `whitelist_ips` must be addresses or networks in CIDR notation

Users and files:
- Only one of `authorized_keys_dir` and `authorized_keys_pattern` may be set
- `authorized_keys_pattern` must not contain `..` (path traversal prevention)
- `authorized_keys_pattern` must use absolute paths
- `users_file` must be readable and valid
- `shell.default` must be an executable file
- `shell.env` and the `env` of each user must have valid names that may be set
- `sftp.root` and `scp.root` must be existing directories

### Warnings

- With `filter.enabled: true`: what the filter cannot cover, a filter without rules, and the action `log` without an audit log, which writes only to the log of the server
- An audit log that other users have access to, own, or can replace, and events that are sent to another host without encryption
- Settings of something that is disabled: `filter` rules, `audit` exporters, `auth.publickey` or passwords without their method, the roots of SFTP and SCP
- `HOME`, `USER`, `LOGNAME` or `SHELL` in an environment
- Channel sizes that are out of range, and a `required_rsa_size` below 1024, with the value that is used instead
- A host key or `users_file` that other users can read or write. OpenSSH refuses such a host key
- Users whose password hash has an unknown format, whose shell is not an executable file, or whose home is not a directory. Only these users are affected, and in the last case, their programs start in `/`

## Data Model

### Core Types

```rust
/// Main server configuration loaded from YAML files
pub struct ServerFileConfig {
    pub server: ServerSettings,
    pub auth: AuthConfig,
    pub shell: ShellConfig,
    pub sftp: SftpConfig,
    pub scp: ScpConfig,
    pub filter: FilterConfig,
    pub audit: AuditConfig,
    pub security: SecurityConfig,
}

/// Authentication methods
pub enum AuthMethod {
    PublicKey,
    Password,
}

/// Filter actions
pub enum FilterAction {
    Allow,
    Deny,
    Log,
}

/// Audit exporter types
pub enum AuditExporterConfig {
    File { path: PathBuf },
    Otel { endpoint: String },
    Logstash { host: String, port: u16, tls: bool },
}
```

### Conversion to ServerConfig

The `ServerFileConfig` can be converted to the builder-based `ServerConfig` for use with `BsshServer`:

```rust
impl ServerFileConfig {
    pub fn into_server_config(self) -> ServerConfig {
        // Converts file-based config to runtime config
    }
}
```

## Usage Examples

### Basic Server Setup

```rust
use bssh::server::{BsshServer, config::load_config};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load configuration from default locations
    let file_config = load_config(None)?;

    // Convert to runtime config
    let server_config = file_config.into_server_config();

    // Create and run server
    let server = BsshServer::new(server_config);
    server.run().await?;

    Ok(())
}
```

### Custom Configuration Path

```rust
use bssh::server::config::load_config;
use std::path::Path;

let config = load_config(Some(Path::new("/custom/path/server.yaml")))?;
```

### Generate Configuration Template

```rust
use bssh::server::config::generate_config_template;

let template = generate_config_template();
std::fs::write("bssh-server.yaml", template)?;
```

### Environment-Based Configuration

```bash
# Set environment variables
export BSSH_PORT=2222
export BSSH_BIND_ADDRESS=0.0.0.0
export BSSH_HOST_KEY=/etc/bssh/ssh_host_ed25519_key
export BSSH_AUTH_METHODS=publickey,password

# Run server - will use environment variables
bssh-server
```

## Server CLI Commands

The `bssh-server` binary provides several management commands:

### Generate Configuration Template

```bash
# Output to stdout
bssh-server gen-config

# Write to file with secure permissions (0600)
bssh-server gen-config -o /etc/bssh/server.yaml
```

### Generate Host Keys

```bash
# Generate Ed25519 key (recommended, fast, secure)
bssh-server gen-host-key -t ed25519 -o /etc/bssh/ssh_host_ed25519_key

# Generate RSA key with custom size
bssh-server gen-host-key -t rsa -o /etc/bssh/ssh_host_rsa_key --bits 4096
```

Generated keys have secure permissions (0600) and are in OpenSSH format.

### Hash Passwords

```bash
# Interactive password hashing with Argon2id (recommended)
bssh-server hash-password
```

This prompts for a password, confirms it, and outputs an Argon2id hash suitable for use in the configuration file. Argon2id is the OWASP-recommended password hashing algorithm with memory-hard properties that resist GPU and ASIC attacks.

The generated hash includes:
- Algorithm: Argon2id (variant resistant to both side-channel and GPU attacks)
- Memory cost: 19 MiB
- Time cost: 2 iterations
- Parallelism: 1

Note: bcrypt hashes are also supported for backward compatibility with existing configurations. SHA-crypt hashes (`$5$`, `$6$`, such as the output of `openssl passwd -6`) and values copied from `/etc/shadow` are not supported. The server warns about each such user, and that user cannot log in with a password.

### Validate Configuration

```bash
# Check default config locations
bssh-server check-config

# Check specific config file
bssh-server check-config -c /etc/bssh/server.yaml
```

Checks the configuration as the start does, including the options (`-b`, `-p`, `-k`) and environment variables, see [Configuration Validation](#configuration-validation). Errors and warnings go to standard error, and errors end it with status 1. A valid configuration is displayed.

### Start Server

```bash
# Start with config file
bssh-server -c /etc/bssh/server.yaml

# Start with CLI overrides
bssh-server -c /etc/bssh/server.yaml -p 2222 -b 0.0.0.0

# Run with verbose logging
bssh-server -c /etc/bssh/server.yaml -vvv
```

The server always stays in the foreground, so a service manager or a container starts it. The option `-D`/`--foreground` has no effect.

## Shell Session Architecture

The bssh-server supports interactive shell sessions through a PTY (pseudo-terminal) subsystem. This enables users to connect and run interactive programs like vim, top, or bash.

### PTY Management

The PTY module (`src/server/pty.rs`) handles pseudo-terminal operations:

**Key Components:**
- **PtyMaster**: Manages the master side of a PTY pair
  - Opens PTY pair using `openpty()` from the nix crate
  - Provides async I/O via tokio's `AsyncFd`
  - Handles window resize events with `TIOCSWINSZ` ioctl
  - Configurable terminal type and dimensions

**Configuration:**
```rust
use bssh::server::pty::{PtyConfig, PtyMaster};

// Create PTY with custom configuration
let config = PtyConfig::new(
    "xterm-256color".to_string(),  // Terminal type
    80,   // Columns
    24,   // Rows
    0,    // Pixel width (optional)
    0,    // Pixel height (optional)
);

let pty = PtyMaster::open(config)?;
```

### Shell Session Handler

The shell module (`src/server/shell.rs`) manages interactive SSH shell sessions:

**Features:**
- Spawns the shell of the user as a login shell
- Sets the environment of the configuration, see [Shell and Environment](#shell-and-environment)
- Creates new session and sets controlling terminal (setsid, TIOCSCTTY)
- Bidirectional I/O forwarding between SSH channel and PTY
- Window resize event forwarding
- Graceful shutdown with process cleanup

**Session Lifecycle:**
1. SSH client sends `pty-request` with terminal configuration
2. SSH client sends `shell` request
3. Server creates PTY pair and spawns shell process, which owns the PTY until it ends
4. Tasks pass on input and output:
   - PTY master -> SSH channel (stdout/stderr)
   - SSH channel -> PTY master (stdin)
5. Window resize events update PTY dimensions
6. On disconnect, shell process receives SIGHUP

Every program (shell, command, SCP, SFTP) runs in its own task and reads its channel there. The channel window follows what the program reads, so a program that does not read holds up only its own channel. Output of shells, commands and SCP goes through `ChannelOutput` in `src/server/program_io.rs`, which waits for the window of the client, so a client that does not read holds up only that channel as well. `russh::server::Handle::data` does not wait: the session keeps what exceeds the window and sends nothing for any channel until that client reads.

A shell without a `pty-request` (`ssh -T host`, `ssh host < script`) gets pipes instead of a PTY. Its output is unchanged, standard error is separate, and it ends with its input. When the client leaves, its pipes close. It gets no SIGHUP, so a program that neither reads nor prints runs to its end, like that of an exec request.

The input of a program stays in the queue of its channel until the program reads it, limited by `server.window_size` (`ClientInput` in `src/server/input.rs`). Requests and the window adjustments of the client take places in the same queue. If none is left, russh reads nothing more from the connection, also not the adjustment that lets the output of the program go on. So the server empties the queue from time to time also while the program does not read, and keeps up to 8 MiB of input for it. A channel can thus hold two windows of input. When the client has left, a program has five seconds to take the rest, and gets the end of its input then. The strings of all requests in one channel, such as variables (`SendEnv`), may have 1 MiB together. More of them end the connection.

russh reads nothing from a connection while it writes to it. If the client does the same, as other programs with russh do, and both send much at once, each would wait for the other forever. So the server reads into memory for as long as a write waits (`ReadAhead` in `src/shared/read_ahead.rs`, which bssh uses as well). The most for one connection is `server.window_size` for each of its 10 sessions, 80 MiB by default, and 256 KiB before the login. Only a client that sends that much and takes no output gets there. The memory is free again once the server has gone on. In all, a client with a login can make the server keep three windows for each of its programs, 240 MiB by default. A smaller `server.window_size` lowers this.

glibc keeps free memory for each thread, instead of giving it back to the system. So bssh-server allows it 1 MiB there (`keep_little_free_memory`), and gives back the rest some seconds after a connection has ended (`give_back_memory` in `src/server/connections.rs`).

**Platform Support:**
- Unix/Linux: Full support using POSIX PTY APIs
- Windows: Not yet supported (would require ConPTY)

### SSH Handler Integration

The `SshHandler` orchestrates shell sessions through several handler methods:

```
SSH Client Request Flow:
┌───────────────┐     ┌─────────────────┐     ┌──────────────────┐
│  pty_request  │ --> │ Store PtyConfig │ --> │ channel_success  │
└───────────────┘     └─────────────────┘     └──────────────────┘
        │
        v
┌───────────────┐     ┌─────────────────┐     ┌──────────────────┐
│ shell_request │ --> │ Create Session  │ --> │ Start I/O Tasks  │
└───────────────┘     └─────────────────┘     └──────────────────┘
        │
        v
┌───────────────┐     ┌─────────────────┐     ┌──────────────────┐
│ channel data  │ --> │ I/O task to PTY │ --> │  User Typing     │
└───────────────┘     └─────────────────┘     └──────────────────┘
        │
        v
┌───────────────────┐     ┌─────────────────┐     ┌──────────────┐
│ window_change_req │ --> │ Resize PTY      │ --> │ TIOCSWINSZ   │
└───────────────────┘     └─────────────────┘     └──────────────┘
```

### What the Server Does Not Do

bssh-server does not forward TCP connections or Unix sockets, so `-L`, `-R`, `-D`, `-W` and `-J` through it do not work. The clients say:

| Option | Message |
|--------|---------|
| `ssh -W`, and each connection through `-L` or `-D` | `administratively prohibited` (the listener itself opens) |
| `ssh -R` | `remote port forwarding failed for listen port` |
| `bssh -J` with this server as the jump host | `Failed to open direct-tcpip channel` |

## SCP Protocol Handler

The bssh-server supports file transfers via the SCP (Secure Copy Protocol) command. Unlike SFTP which uses a dedicated subsystem, SCP operates through SSH exec requests.

### Protocol Overview

SCP is not a standalone protocol but a command-line tool that communicates over SSH. When a client runs `scp file user@host:path`:
1. The SSH client establishes a connection to the server
2. The server receives an exec request for `scp -t path` (upload) or `scp -f path` (download)
3. The server spawns the SCP handler to manage the file transfer

### Operation Modes

**Sink Mode (`-t` flag)**: Server receives files from client (upload)
```bash
# Client uploads file.txt to server's /tmp directory
scp file.txt user@server:/tmp/
```

**Source Mode (`-f` flag)**: Server sends files to client (download)
```bash
# Client downloads file.txt from server
scp user@server:/home/user/file.txt ./
```

### SCP Command Flags

| Flag | Description |
|------|-------------|
| `-t` | Sink mode (target/upload) |
| `-f` | Source mode (from/download) |
| `-r` | Recursive transfer for directories |
| `-p` | Keep times and permissions. Directories get them after their content |
| `-d` | Target is expected to be a directory |
| `-v` | Verbose mode |

### Names and Permissions

- Without `-p`, a file that is replaced keeps its permissions, and a new one gets those of the source less the umask of the server, as with OpenSSH. With `-p`, both get those of the source. A new file never has more permissions than that while it is received
- A download has the name that the client asks for, also if that is a link: `scp -O host:current .` makes a file `current`, not one with the name of the target
- Names may be any bytes. A line break in a name arrives as `\^J`, as with OpenSSH. A command that is not UTF-8 is refused, so a file with such a name can only be copied with its directory. SFTP does not support these names

### Errors

A file or directory that cannot be read or written does not end a transfer. The client gets `scp: PATH: REASON`, with the path as it gave it and the reason of the system, such as `No space left on device`, and the transfer goes on with the next entry. An incomplete file stays. The status is then 1. An error of the protocol ends the transfer.

SFTP requests that set attributes apply the size, the permissions, the times and the owner, or fail with the reason.

As with OpenSSH, the SFTP request `rename` fails if something has the new name, and the extension `posix-rename@openssh.com` replaces it. OpenSSH's `sftp` uses the extension for `rename`, and the request for `rename -l`.

### Security Features

The SCP handler implements multiple security measures:

**Path Traversal Prevention:**
- All paths are normalized before processing
- `..` components are resolved without escaping the root directory
- Absolute paths are stripped and joined with the user's root directory

**Symlink Escape Prevention:**
- With a root directory, symlinks are followed before a file is opened, also in names that the client sends in recursive transfers and in links to files that do not exist yet
- If the result is outside the root directory, access is denied
- The root directory itself can be neither removed nor renamed. Its path can be a symlink
- A recursive download copies what a symlink in a directory leads to, by the name of the link, as OpenSSH does. The root directory and the rules of the filter hold for the real path. A link that leads out of the root directory, to nothing, or back to a directory that contains it is reported to the client and left out, and the status is then 1

**Input Validation:**
- The name of a file or directory cannot be empty, `.` or `..`, or contain a `/`
- `scp -r` skips files and directories whose path is longer than the system allows, reports them, and ends with status 1
- The size and the mode in a header have only digits. A size that no file can have (more than 63 bits) ends the transfer. There is no other limit for the size of a file. If the client sends fewer bytes than it announced, the transfer fails
- Permission mode bits are masked to strip setuid/setgid/sticky bits (only 0o777 allowed)
- Protocol line length is limited to prevent DoS via buffer exhaustion

### Configuration

SCP is enabled by default. If it is disabled, a command that starts with `scp` fails with status 1 and the message `scp is disabled on this server`. Current versions of the OpenSSH `scp` use SFTP, which `sftp.enabled` controls: a disabled SFTP subsystem is refused.

The server never starts the `scp` program of the system for such a command. If SCP is enabled, only the commands that a client sends for a transfer (`scp -t` and `scp -f`) are served, and others such as `scp a b` fail with a message.

A command is an SCP command if its first word is `scp`, also in quotes. Its words are split and unquoted as in a shell, so that `scp -t 'my file'` has one path, and `~/` is the home of the user. Nothing else is expanded: `scp -f *.txt` asks for a file with this name. There must be one path. A client that sends several, such as `scp -O host:"a b" .` for two files, gets an error.

Everything else is an ordinary command that the shell of the user runs, such as `/usr/bin/scp a b`, `env scp a b`, `command scp a b` or `sh -c 'scp a b'`. **`scp.enabled`, `sftp.enabled`, `scp.root` and `sftp.root` are therefore no boundary for users who may run commands.** They can start the `scp` of the system, or copy with `cat`. To confine users to transfers, give them a shell such as `/usr/sbin/nologin`, and set `sftp.root`.

To disable it:

**YAML Configuration:**
```yaml
scp:
  enabled: false
```

**Builder API:**
```rust
let config = ServerConfig::builder()
    .scp_enabled(false)
    .build();
```

### Handler Architecture

```
SCP Request Flow:
┌───────────────┐     ┌──────────────────┐     ┌────────────────┐
│  exec_request │ --> │ Parse SCP cmd    │ --> │ Create Handler │
│  "scp -t /tmp"│     │ mode, path, flags│     │ with root_dir  │
└───────────────┘     └──────────────────┘     └────────────────┘
        │
        v
┌───────────────┐     ┌──────────────────┐     ┌────────────────┐
│  Spawn task   │ --> │ SCP I/O loop     │ --> │ File transfer  │
│  (async)      │     │ protocol messages│     │ operations     │
└───────────────┘     └──────────────────┘     └────────────────┘
        │
        v
┌───────────────┐     ┌──────────────────┐     ┌────────────────┐
│  Send status  │ --> │ EOF & close      │ --> │ Channel done   │
│  exit code    │     │ channel          │     │                │
└───────────────┘     └──────────────────┘     └────────────────┘
```

### Usage Examples

```bash
# Upload a single file
scp local_file.txt user@bssh-server:/home/user/

# Download a file
scp user@bssh-server:/home/user/file.txt ./

# Recursive directory upload
scp -r ./project/ user@bssh-server:/home/user/projects/

# Preserve timestamps
scp -p important.doc user@bssh-server:/backup/

# Recursive with timestamps
scp -rp ./data/ user@bssh-server:/storage/backup/
```

---

## File Transfer Filtering

The filter covers the built-in SFTP subsystem and the built-in SCP. The server cannot look into programs that it starts: `scp` called by its path or inside a longer command, `sftp-server` started as a command, `rsync`, `cat`, and everything in a shell. Those have the rights of the account that runs the server. For rules that must hold for commands and shells too, use the file permissions of the operating system.

The filter allows, refuses or logs each operation of a client on a file. It is off by default. A client gets "Permission denied" for an operation that is refused, and can go on with the next one. The log of the server names the rule.

### Filter Architecture

```
Filter Request Flow:
┌─────────────────┐     ┌──────────────────┐     ┌────────────────┐
│  File Operation │ --> │ Resolve Path     │ --> │ Match Rules    │
│  (SFTP/SCP)     │     │ (links and root) │     │ (in order)     │
└─────────────────┘     └──────────────────┘     └────────────────┘
        │
        v
┌─────────────────┐     ┌──────────────────┐     ┌────────────────┐
│  First Match    │ --> │ Apply Action     │ --> │ Allow/Deny/Log │
│  Wins           │     │ (or default)     │     │                │
└─────────────────┘     └──────────────────┘     └────────────────┘
```

### Matcher Types

The filter system supports multiple matcher types that can be combined for flexible rule definitions:

| Matcher | Config Key | Description | Example |
|---------|------------|-------------|---------|
| **Glob** | `pattern` | Shell-style glob patterns | `*.exe`, `secret*` |
| **Prefix** | `path_prefix` | Directory tree matching | `/etc`, `/home/user` |
| **Extension** | `extensions` | Multiple file extensions | `["exe", "bat", "sh"]` |
| **Directory** | `directory` | Component anywhere in path | `.git`, `.ssh` |
| **Size** | `min_size`, `max_size` | Bytes of a regular file, both inclusive | `10485760` |
| **Composite** | `composite` | AND/OR/NOT logic | See below |

All conditions of one rule must match, also `operations` and `users`. The same holds for the conditions of one matcher in a composite. A rule needs at least one condition besides these two. Use `pattern: "*"` for all files.

### Glob Pattern Matching

Glob patterns support standard wildcards:
- `*` - matches any sequence of characters
- `?` - matches any single character
- `[abc]` - matches any character in the set
- `[!abc]` - matches any character not in the set

A pattern without a `/` is compared with the name of the file, and one with a `/` with the whole path. `*` and `?` also match a `/`. Alternatives such as `*.{key,pem}` are an error. Use `extensions` or a composite for them. A set that begins with `^` and a range that ends before it begins, such as `[z-a]`, are errors too.

```yaml
rules:
  - pattern: "*.key"        # All .key files
  - pattern: "secret?.txt"  # secret1.txt, secretA.txt, etc.
  - pattern: "[0-9]*.log"   # Log files starting with a digit
```

### Extension Matching

Multi-extension matching is case-insensitive by default:

```yaml
rules:
  - name: "block-executables"
    extensions: ["exe", "bat", "sh", "ps1", "cmd"]
    action: deny

  - name: "block-archives"
    extensions: ["zip", "tar", "gz", "rar", "7z"]
    action: deny
```

### Composite Rules

Composite rules allow combining multiple matchers with logical operators:

**AND Logic** - All matchers must match:
```yaml
- name: "env-outside-home"
  composite:
    type: and
    matchers:
      - pattern: "*.env"
      - not:
          path_prefix: "/home"
  action: deny
```

**OR Logic** - Any matcher must match:
```yaml
- name: "sensitive-files"
  composite:
    type: or
    matchers:
      - pattern: "*.key"
      - pattern: "*.pem"
      - pattern: "*.p12"
  action: deny
```

**NOT Logic** - Invert the match (whitelist pattern):
```yaml
- name: "whitelist-data-only"
  composite:
    type: not
    matcher:
      path_prefix: "/data"
  action: deny  # Deny everything NOT in /data
```

### Operation and User Restrictions

Rules can be limited to specific operations or users:

```yaml
rules:
  # Prevent deletion of log files
  - name: "protect-logs"
    pattern: "*.log"
    action: deny
    operations: ["delete"]

  # Block uploads of executables for guest users
  - name: "guest-no-executables"
    extensions: ["exe", "sh", "bat"]
    action: deny
    operations: ["upload"]
    users: ["guest", "anonymous"]
```

**Available Operations:**

| Operation | Requests |
|-----------|----------|
| `upload` | Open a file for writing, appending, creating or truncating; change its size; the new name of a rename; each file of an SCP upload |
| `download` | Open a file for reading; each file of an SCP download |
| `delete` | Remove a file or directory; the old name of a rename, and what a rename replaces |
| `rename` | Rename, with both names. A directory is renamed only if everything in it may be |
| `createdir` | Create a directory, also in an SCP upload |
| `listdir` | List a directory, also in an SCP download. The names in it are not hidden, and neither is whether each is a file, a directory or a link. The list has size, owner, permissions and times only of entries that `stat` allows |
| `stat` | Read attributes. OpenSSH's `sftp` and `scp` need this before many transfers |
| `setstat` | Change permissions, times or the size; the times of `scp -p` |
| `symlink` | Create a symbolic link, with the link and its target |
| `readlink` | Read the target of a symbolic link |

The SFTP request for the real path of a name is not filtered. With a filter, its answer has no attributes.

For the order of the arguments of `symlink`, the server does as OpenSSH: the target comes first. WinSCP and programs that use libssh send the link first to servers that do not call themselves OpenSSH. In WinSCP, set the bug "Reverses order of link command arguments" of the site to On.

### Security Features

**Paths:**
Rules are compared with paths on the host. With `sftp.root: /srv/data`, the file `/a.txt` of a client is `/srv/data/a.txt`. `..` and symbolic links are resolved before. If a path has links, the rules are applied to the path as given, to each step, and to the real path, and the strictest result holds: `deny`, then `log`, then `allow`. A path whose links make all of these together longer than 32 KiB is refused. So an `allow` rule with `default_action: deny` must match both the given and the real path. The links in `path_prefix` are resolved when the server starts.

The file that was checked is the one that is used: no link is followed after the check. If a path cannot be checked, the operation is refused. The rename of a directory is the exception: what another program puts into it between the check and the rename is moved too.

Named pipes and devices are opened without waiting for another program, so a request for a pipe that nobody else uses fails or finds no data.

With a filter, `/dev/fd` and the directory of the server itself in `/proc`, such as `/proc/self`, are refused, because files have other names there.

A path cannot be longer than the system allows, also after links. A directory is not renamed if there are longer paths in it.

On macOS, names that the file system takes as the same, in upper or lower case and with composed or decomposed characters, are the same for the rules, both for `deny` and for `allow`. This also holds on a volume that tells upper and lower case apart. The names in `users` are compared in the same way. On other systems they are different names.

**First Match Wins:**
Rules are evaluated in order. The first matching rule determines the action. If no rules match, the default action (configurable, defaults to `allow`) is used.

### Sizes

`min_size` and `max_size` match only regular files. Names of directories and links never match such a rule.

```yaml
rules:
  - name: "no-large-uploads"
    min_size: 104857601       # More than 100 MiB
    operations: ["upload"]
    action: deny
```

- **Download:** the size of the file when it is opened
- **SCP upload:** the size that the client announces, before the file is created
- **SFTP upload:** the size that the file would have after each write. What was accepted before a refused write stays. An upload begins with an empty file, so a `deny` rule with only `max_size` refuses every SFTP upload

### Transfers with SCP

A refused file is not created, and a refused directory is skipped with everything in it. The transfer goes on with the next entry, and `scp` ends with status 1. With `scp -p`, a file or directory whose times may not be set is refused as a whole.

### Complete Filter Configuration Example

```yaml
filter:
  enabled: true
  default_action: allow

  rules:
    # Block dangerous executables
    - name: "block-executables"
      extensions: ["exe", "bat", "sh", "ps1", "cmd", "com"]
      action: deny

    # Block private keys and certificates
    - name: "block-secrets"
      composite:
        type: or
        matchers:
          - pattern: "*.key"
          - pattern: "*.pem"
          - pattern: "*.p12"
          - pattern: "id_rsa*"
          - pattern: "id_ed25519*"
      action: deny

    # Block hidden directories
    - name: "block-hidden"
      directory: ".git"
      action: deny

    - name: "block-ssh-config"
      directory: ".ssh"
      action: deny

    # Log access to configuration files
    - name: "log-config-access"
      path_prefix: "/etc"
      action: log

    # Restrict guests to read-only access in /data
    - name: "guest-read-only"
      path_prefix: "/data"
      operations: ["upload", "delete", "rename", "createdir", "setstat", "symlink"]
      users: ["guest"]
      action: deny
```

---

## Session Management

The server implements comprehensive session management with per-user limits, idle timeout detection, and session tracking.

### Session Configuration

Session management is configured through the `SessionConfig` structure:

```rust
use bssh::server::session::SessionConfig;
use std::time::Duration;

let config = SessionConfig::new()
    .with_max_sessions_per_user(10)      // Max sessions per authenticated user
    .with_max_total_sessions(1000)       // Max total concurrent sessions
    .with_idle_timeout(Duration::from_secs(3600))    // 1 hour idle timeout
    .with_session_timeout(Duration::from_secs(86400)); // 24 hour max duration
```

### Session Limits

**Per-User Session Limits:**
- Each authenticated user has a configurable maximum number of concurrent sessions
- When a user exceeds their limit, authentication is rejected with an error
- Default: 0, no limit

**Total Session Limits:**
- The server enforces a global maximum number of concurrent sessions
- Logins are rejected when the limit is reached. Connections without a login do not count
- Default: 0, no limit. bssh-server uses `max_connections`

### Session Timeouts

**Idle Timeout:**
- Sessions with no activity for the configured duration, and no work without a terminal, are counted as idle
- The connections end themselves, see [Limits after the Login](#limits-after-the-login)
- Default: 0, no session counts as idle

**Session Timeout:**
- Optional maximum session duration regardless of activity
- Connections end themselves after this duration
- Default: disabled (0)

### Session Activity Tracking

Each session tracks:
- **Session ID**: Unique identifier for the session
- **User**: Authenticated username (if authenticated)
- **Peer Address**: Remote client IP and port
- **Started At**: Timestamp of session creation
- **Last Activity**: Timestamp of last activity (updated via `touch()`)
- **Authentication State**: Whether the session is authenticated
- **Auth Attempts**: Number of authentication attempts

### Session Statistics

The `SessionManager` provides session statistics:

```rust
let stats = manager.get_stats();
println!("Total sessions: {}", stats.total_sessions);
println!("Authenticated: {}", stats.authenticated_sessions);
println!("Unique users: {}", stats.unique_users);
println!("Idle sessions: {}", stats.idle_sessions);
```

### Admin Operations

The session manager supports administrative operations. `kill_session` and `kill_user_sessions` only forget sessions, so that they do not count for the limits anymore. They do not close the connections:

```rust
// List all sessions
let sessions = manager.list_sessions();

// List sessions for a specific user
let user_sessions = manager.list_user_sessions("username");

// Forget a session
manager.kill_session(session_id);

// Forget all sessions of a user
let count = manager.kill_user_sessions("username");
```

### Configuration Validation

The `SessionConfig::validate()` method checks for potentially problematic settings and returns warnings:

- Warning if `max_sessions_per_user` > `max_total_sessions`, unless that is 0 (per-user limit will never be reached)
- Warning if `session_timeout` < `idle_timeout` (sessions may be terminated before idle check)

---

**Related Documentation:**
- [Server CLI Binary](../../ARCHITECTURE.md#server-cli-binary)
- [SSH Server Module](../../ARCHITECTURE.md#ssh-server-module)
- [Server Authentication](../../ARCHITECTURE.md#server-authentication-module)
- [Client Configuration Management](./configuration.md)
- [Main Architecture](../../ARCHITECTURE.md)
