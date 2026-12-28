# bssh - Broadcast SSH

[![Crates.io version](https://img.shields.io/crates/v/bssh.svg?style=flat-square)](https://crates.io/crates/bssh)
[![Crates.io downloads](https://img.shields.io/crates/d/bssh.svg?style=flat-square&label=Downloads%20(crates.io))](https://crates.io/crates/bssh)
![GitHub Downloads](https://img.shields.io/github/downloads/lablup/bssh/total?style=flat-square&label=Downloads%20(GitHub))
![CI](https://github.com/lablup/bssh/workflows/CI/badge.svg)
[![dependency status](https://deps.rs/repo/github/lablup/bssh/status.svg)](https://deps.rs/repo/github/lablup/bssh)

A high-performance SSH client with **SSH-compatible syntax** for both single-host and parallel cluster operations, built with Rust and `russh`.

*Developed and maintained as part of the Backend.AI project.*

## Recent Updates

- **v3.4.0 (2026/12/28):** Added keyboard-interactive authentication, SSH_ASKPASS, AddKeysToAgent, IdentityAgent, RequiredRSASize, encrypted PKCS#8 keys, and bssh-server audit logging and transfer filters; aligned multi-host config, known_hosts, and ControlMaster behavior with OpenSSH; cut large-output memory and bidirectional stalls; updated russh to 0.67.1 and raised MSRV to Rust 1.99.
- **v3.3.1 (2026/12/21):** Made ssh_config `ConnectTimeout` take effect per host and jump hop with OpenSSH's scope (authentication no longer bounded), made `bssh-server gen-host-key` confirm before replacing a host key (`-y` to skip), cut a copy from each SFTP upload write, and moved to ssh-key 0.7.1 for the p521 advisory.
- **v3.3.0 (2026/12/09):** Added post-quantum sntrup761 and ML-KEM key exchange with OpenSSH 10's default order, ML-DSA composite host and user keys, and the `IgnoreUnknown` ssh_config option; dropped DSA keys and fixed the serde_json advisories.
- **v3.2.0 (2026/12/04):** Made ECDSA P-384 the default `bssh-keygen` key type with new ECDSA generation, hardened key file writes against permission carry-over, symlinks and interrupted runs, and made RSA `-b`/`--bits` take effect.
- **v3.1.3 (2026/11/23):** Replaced the deprecated `serde_yaml` and unmaintained `chrono` with `serde-saphyr` and `jiff`, upgraded to russh 0.65.2 to clear the rsa timing advisory, and moved macOS release builds to macos-26.
- **v3.1.2 (2026/11/10):** Fixed the server password verifier so unusable or malformed stored hashes take the same dummy-hash path as unknown users, and added a load-time warning for users whose hash format cannot log in (SHA-crypt, `/etc/shadow` values).
- **v3.1.1 (2026/11/05):** Fixed cluster and `--hosts` commands containing spaces or shell syntax being parsed as SSH destinations, upgraded to russh 0.65.1 with its security fixes and staged host-key verification, and sent `session-bind@openssh.com` on agent connections.
- **v3.1.0 (2026/10/23):** Added FIDO security-key authentication and enrollment, direct ICMP network ping, host-certificate verification and Unix-socket forwarding; fixed upload backpressure, enabled macOS Keychain support, and hardened SSH command expansion.

- **v3.0.1 (2026/09/01):** Replaced developer-only tracking and historical-version references in active help, runtime warnings, manpages, current release notes, and public documentation with behavior-focused guidance. Added rendered-help regression checks for all three binaries. Runtime behavior was unchanged.
- **v3.0.0 (2026/09/01):** Made single-destination sessions byte-transparent, applied SSH configuration at runtime, added OpenSSH configuration, session, forwarding, and multiplexing options, and restored seven colliding short flags to their OpenSSH meanings. The pinned OpenSSH suite passes 60 tests on macOS and 61 on Ubuntu.
- **v2.4.3 (2026/08/24):** Fix bssh-to-bssh SFTP downloads above 255 KiB, upgrade to russh 0.63.1 with two security fixes and host-certificate refusal, sync bssh-russh-sftp 2.4.0, and repair release automation for API-key notarization and Homebrew updates.
- **v2.4.2 (2026/08/14):** Republish the macOS binaries with a Developer ID signature and Apple notarization. The v2.4.1 and earlier macOS builds are killed on launch and deleted by macOS because their signing certificate was revoked. No source changes.
- **v2.4.1 (2026/08/03):** Close the four host key and forwarding known issues from v2.4.0: `accept-new` no longer disables verification without a home directory or an unusable known_hosts file, first-use recording is serialized across processes, `@cert-authority` lines can be rejected, forwarding targets keep their hostnames for the server to resolve, SOCKS4 honors `-4`/`-6`, and SOCKS5 accepts IPv6 destination literals.
- **v2.4.0 (2026/08/03):** Implement real TOFU verification for the default `accept-new` host key mode, make `bssh ping` report a 0/1/255 exit code, wire up the `-4`/`-6` flags and ssh_config `AddressFamily` across connect, forwarding, and jump chains, resolve ssh_config settings per target host, and accept bracketed IPv6 host literals.
- **v2.3.1 (2026/07/29):** Restore keyboard protocols leaked by disconnected PTY applications, preserve an outer TUI's keyboard state, raise the MSRV and Debian/Launchpad toolchain to Rust 1.96, and make Homebrew formula updates safer.
- **v2.3.0 (2026/07/18):** Roughly double bssh-server SFTP write throughput, fix the paramiko prefetch deadlock (with TCP_NODELAY), make `sftp.root`/`scp.root` chroot usable, make server SSH compression configurable, and drop the vendored `bssh-russh` fork for upstream russh 0.62.1.
- **v2.2.3 (2026/05/25):** Sync both internal russh forks to upstream stable and patch RUSTSEC-2026-0009 (a `time` stack-exhaustion DoS), raising the minimum supported Rust to 1.88.
- **v2.2.2 (2026/05/25):** Keep idle SSH sessions alive by lowering the default `--server-alive-interval` to 30s and leaving the client inactivity timeout disabled.
- **v2.2.1 (2026/05/19):** Dependency upgrade pass and russh fork sync picking up both halves of CVE-2026-46673, plus a bssh-russh dev-deps fix so its inline tests compile.
- **v2.2.0 (2026/05/18):** Collect `--password` once and share it across parallel tasks, add `BSSH_PASSWORD`, resolve all cargo-audit findings, and drop five redundant dependencies.
- **v2.1.4 (2026/05/10):** Stream SFTP transfers in 255 KiB chunks (~160x lower memory, ~11x faster 1 GiB upload) and pipeline up to 64 concurrent requests.
- **v2.1.3 (2026/04/30):** Fix SCP/SFTP path doubling and chroot config, vendor `russh-sftp` with a serde_bytes perf fix (+29% upload), and forward-port unreleased upstream russh fixes.

_See [CHANGELOG.md](./CHANGELOG.md) for the complete version history._

## Features

- **Measured SSH Compatibility**: Single-host behavior is continuously checked against a pinned OpenSSH regress suite; see the [measured score and documented skips](docs/openssh-regress.md)
- **Port Forwarding**: Full support for local (-L), remote (-R), and dynamic (-D) SSH port forwarding
- **Jump Host Support**: Connect through bastion hosts using OpenSSH ProxyJump syntax (`-J`)
- **Parallel Execution**: Execute commands across multiple nodes simultaneously
- **Hostlist Expressions**: pdsh-style range expansion (`node[1-5]`, `rack[1-2]-node[1-3]`) for compact host specification
- **Fail-Fast Mode**: Stop immediately on first failure with `--fail-fast` (`-k` remains available only in pdsh compatibility mode)
- **Interactive Terminal UI (TUI)**: Real-time monitoring with 4 view modes (Summary/Detail/Split/Diff) for multi-node operations
- **Cluster Management**: Define and manage node clusters via configuration files
- **Progress Tracking**: Real-time progress indicators with smart detection (percentages, fractions, apt/dpkg)
- **Flexible Authentication**: Support for SSH keys, SSH agent, password and keyboard-interactive (one-time code, PAM) authentication, and encrypted key passphrases
- **Host Key Verification**: Secure host key checking with known_hosts support
- **Cross-Platform**: Works on Linux and macOS (see [Platform Support](#platform-support) for Windows status)
- **Output Management**: Multiple output modes (TUI, stream, file, normal) with auto-detection
- **Interactive Mode**: Interactive shell sessions with single-node or multiplexed multi-node support
- **SSH Config Caching**: High-performance caching of SSH configurations with TTL and file modification detection
- **Configurable Timeouts**: Set both connection timeout (`--connect-timeout`) and command execution timeout (`--timeout`) with support for unlimited execution
- **SSH Keepalive**: Configurable keepalive settings (`--server-alive-interval`, `--server-alive-count-max`) to prevent idle connection timeouts

## Platform Support

- **Linux and macOS**: Fully supported, including SSH agent authentication (`--use-agent`), PTY-based interactive sessions, and every CLI feature documented here.
- **Windows (native)**: Not currently supported as a client. The `bssh` crate does not build for a Windows target today because of unconditional Unix-only dependencies (`nix`, `signal-hook`, `libc`) and un-gated PTY/agent code; there is no Windows CI job or release artifact. Use **WSL2** to run `bssh` on Windows.

## Installation

### Install via Homebrew (macOS/Linux)

The easiest way to install `bssh` on macOS and Linux is through Homebrew:

```bash
brew tap lablup/tap
brew install bssh
```

###  Install via Ubuntu PPA

For Ubuntu users, `bssh` is available through the official PPA:

```bash
# Add the PPA repository
sudo add-apt-repository ppa:lablup/backend-ai
sudo apt update

# Install bssh
sudo apt install bssh
```

### Install via Debian Package

For Debian and other Debian-based distributions, download the `.deb` package from the [releases page](https://github.com/lablup/bssh/releases):

```bash
# Download the latest .deb package (replace VERSION with the actual version)
wget https://github.com/lablup/bssh/releases/download/vVERSION/bssh_VERSION_OS_ARCH.deb
# Example: bssh_0.4.0_ubuntu24.04.noble_amd64.deb

# Install the package
sudo dpkg -i bssh_VERSION_OS_ARCH.deb

# If there are dependency issues, fix them with:
sudo apt-get install -f
```

### Download Pre-built Binary

Download the latest release from the [GitHub releases page](https://github.com/lablup/bssh/releases):

1. Go to https://github.com/lablup/bssh/releases
2. Download the appropriate binary for your platform
3. Extract the archive and place the binary in your `$PATH`

### Install from Cargo

```bash
cargo build --release
sudo cp target/release/bssh /usr/local/bin/
```

## Quick Start

### SSH-Compatible Mode (Single Host)

The 3.0 command-line contract gives these seven letters their OpenSSH meanings. Existing bssh scripts must use the corresponding long option for the displaced bssh feature; see the [3.0 short-flag migration guide](docs/openssh-short-flags-migration.md).

| Short flag | OpenSSH-compatible meaning | Long option for the former bssh meaning |
|------------|----------------------------|------------------------------------------|
| `-N` | Do not execute a remote command | `--no-prefix` |
| `-f` | Go to the background after authentication. The output of the command still appears | `--filter` |
| `-C` | Enable SSH compression | `--cluster` |
| `-A` | Enable authentication-agent forwarding | `--use-agent` |
| `-S path` | Select the multiplexing `ControlPath` | `--sudo-password` |
| `-k` | Disable GSSAPI credential delegation | `--fail-fast` |
| `-b address` | Bind the client to a source address | `--batch` |

```bash
# Connect to a host (just like SSH!)
bssh user@hostname

# Execute a command
bssh user@hostname "uptime"

# With specific port and key
bssh -p 2222 -i ~/.ssh/key.pem admin@server.com

# Using SSH options
bssh -o StrictHostKeyChecking=no user@host

# Query SSH capabilities
bssh -Q cipher
```

**Sessions with a remote terminal:**

With `ssh`-like usage, a shell and a command with `-t` or `RequestTTY` behave as in OpenSSH, also over a control master and with `--sudo-password`: the local terminal is in raw mode, so every key goes to the remote terminal, which has the size and `TERM` of the local one. bssh ends with the exit status of the remote shell or command, or with 255 if there is none, for example because the connection is lost. `--timeout` and the timeout of the configuration file limit a command, but not a shell. Without them, a command on the local terminal has no time limit.

If the server refuses to provide a terminal, a shell goes on without one, and the local terminal shows what is typed. With `-t` or `RequestTTY yes`, this ends the session with 255. If standard input is no terminal, `-t` requests none and says so, and `-tt` or `RequestTTY force` requests one all the same. With `bssh -t host command &`, the session waits until `fg`, as with `ssh`.

The escape character, `~` by default, starts these commands at the beginning of a line (after pressing Enter):

| Escape | Description |
|--------|-------------|
| `~.`   | Leave the session, also if the server does not answer anymore. The exit status is 255. In the first session of a control master, this ends the master too |
| `~^Z`  | Suspend bssh (`fg` continues). Ctrl+Z itself goes to the remote side |
| `~?`   | List these commands |
| `~~`   | Send one `~` |

Choose another character with `-e` or `EscapeChar`, for example `-e ^A`, or turn it off with `-e none`. It only counts on the local terminal: input from a pipe or a file is passed on unchanged, also with `-tt`, while `ssh` obeys `~.` there. The other escape commands of OpenSSH are not supported.

With several hosts or `--output-dir`, remote terminals get no input, and what is typed meanwhile is neither shown nor passed on.

### Port Forwarding
```bash
# Local port forwarding (-L)
# Forward local port 8080 to example.com:80 via SSH
bssh -N -L 8080:example.com:80 user@host

# Remote port forwarding (-R)  
# Forward remote port 8080 to localhost:80
bssh -N -R 8080:localhost:80 user@host

# Dynamic port forwarding / SOCKS proxy (-D)
# Create SOCKS5 proxy on local port 1080
bssh -N -D 1080 user@host

# Multiple port forwards
bssh -N -L 3306:db:3306 -R 80:web:80 -D 1080 user@host

# Bind to specific address
bssh -N -L 127.0.0.1:8080:web:80 user@host        # Local only
bssh -N -L *:8080:web:80 user@host                # All interfaces

# SOCKS4 proxy (specify version)
bssh -N -D 1080/4 user@host                       # SOCKS4
bssh -N -D *:1080/5 user@host                     # SOCKS5 on all interfaces

# Unix-domain socket forwarding (any field containing a slash is a socket path)
bssh -N -L /tmp/db.sock:db:3306 user@host              # local socket → remote TCP, removed at the end
bssh -N -R /var/run/app.sock:/var/run/local.sock user@host   # remote socket → local socket

# Port forwarding with command execution
bssh -L 5432:postgres:5432 user@host "psql -h localhost"

# Port forwarding without opening a remote shell
bssh -N -L 8080:internal:80 user@gateway

# In the background, for the first connection and as long as one is open
bssh -f -L 8080:internal:80 user@gateway "sleep 10"
```

As with OpenSSH, bssh stays after the end of the command or shell for as long as a forwarded connection is open. Ctrl+C ends it. The same is true for `-O stop` and the end of `ControlPersist`, and `-O cancel` only stops new connections. A command with `-H` or `-C`, also for one host, and every run with several hosts end their forwarded connections with the session. A forwarding serves up to 4096 connections at the same time.

### Connection Sharing (ControlMaster)

```bash
# Start a master in the background, use its connection, and end it
bssh -M -S ~/.ssh/cm-%C -fN user@host
bssh -S ~/.ssh/cm-%C user@host uptime
bssh -S ~/.ssh/cm-%C -O exit user@host
```

As in OpenSSH, only the control path tells one master from another. With a path without tokens, a different host, `-l`, `-p` or `-J` still leads to the host and user of the running master, so use `%C` in the path.

What options do when a master is already running:

| Options | Effect |
|---------|--------|
| `-M`, `ControlMaster=yes` | Makes its own connection and does not share it, with the message `ControlSocket PATH already exists, disabling multiplexing` |
| Command, `-s`, `-n`, `-t`, `-T`, `-f`, `RemoteCommand`, `SessionType`, `SendEnv`, `SetEnv` | As without a master |
| `-A`, `ForwardAgent` | Forwards the agent of the master, if the master was started with it. Otherwise, bssh prints a warning and the session has no agent |
| `-L`, `-R`, `-D` | Added to the master, until it ends or `-O cancel` removes them. If that fails, bssh prints a warning and makes its own connection. A master with `ControlMaster ask` asks first |
| `-W` | Makes its own connection and never becomes a master |
| `--sudo-password`, `--output-dir` with a command | Makes its own connection and does not become a master. An error with `-O proxy` |
| `--timeout`, or a timeout in the configuration file | Limits the command. The master and its other sessions go on. Without either, a command over a shared connection has no limit, neither in the first session of the master |
| `-N` | Makes its own connection and holds it. With `-f` or `ControlPersist`, it only adds the forwardings to the master and ends |
| `--password` | Not used, with a warning, because the master is logged in |
| Options for the connection and the login, such as `-i` and `-c` | Not used |

A signal ends a master and removes its socket. One that arrives during the login of `-f` or with `ControlPersist` ends the login. A master with `ControlMaster ask` also asks before `-O stop` and `-O exit`.

Without `ControlPersist`, a master removes its socket at the end of its own command or shell. It stays until the sessions and forwarded connections that others have opened are over, but takes no new ones and no `-O` commands, unlike the master of OpenSSH. A signal ends it then.

A session on a master ends with its client, however that ends: the remote program gets what it would get from a closed `ssh`, `-O channels` no longer lists it, and `ControlPersist` counts from then. The end of the standard input alone does not end a session. If a session ends without an exit status, for example because the master has lost its connection, the client ends with 255 and the command does not start again. If the master ends before the command has started, bssh makes its own connection. If nobody reads the output anymore, as with `bssh host command | head -1`, the session ends with 255.

Only `bssh host` and `bssh host command` share a connection. With `-H`, `--cluster` or a subcommand such as `upload`, and in pdsh mode, bssh makes its own connections, whatever `ControlMaster` and `ControlPath` say, and `-M`, `-S` and `-O` give a warning.

If something else than the socket of a master is at the control path, such as a file, it stays there and bssh makes its own connection.

Older and newer versions of bssh work together. With an older client or master, the remote terminal keeps the size 80x24.

### Jump Host Support (ProxyJump)
```bash
# Connect through a single jump host (bastion)
bssh -J jump@bastion.example.com user@internal-server

# Multiple jump hosts (connection chain)
bssh -J "jump1@proxy1,jump2@proxy2" user@final-destination

# Jump host with custom port
bssh -J admin@bastion:2222 user@internal-host

# IPv6 jump host. The brackets are needed: without them, the last group could be a port.
# An address may have a zone, as in [fe80::1%eth0]
bssh -J "[2001:db8::1]:22" user@destination

# Combine with cluster operations
bssh -J bastion.example.com --cluster production "uptime"

# File transfer through jump host
bssh -J bastion.example.com -H internal-server upload app.tar.gz /opt/
bssh -J admin@bastion:2222 --cluster production download /etc/config ./backups/

# Interactive mode through jump hosts
bssh -J bastion.example.com user@internal-server
bssh -J "jump1,jump2" --cluster production interactive

# Multi-hop with file transfer
bssh -J "bastion1,bastion2,bastion3" -H target upload -r ./app/ /opt/app/

# -p and -l are for the target; the jump host has its own user and port
bssh -p 2200 -l admin -J jump@bastion:2222 target
```

As in OpenSSH, `-p`, `-l`, `user@host:port` and most `-o` options mean the destination and do not change a jump host. The user and the port of a jump host each come from the first of these that has a value:

1. The jump specification: `user@bastion:2222`
2. ssh_config for that host: `Host bastion`, or another block that matches it, such as `Host *`
3. The local user name, which is that of the account and not `USER` in the environment, and port 22

The `HostName` of a jump host comes from ssh_config, else it is the name in the specification.

`Match` blocks and `Include` paths are evaluated for each jump host with its own name, user and port, as in the separate `ssh` that OpenSSH starts, so `-J spec@bastion` selects `Match user spec` and `-l spec` does not. A command of `Match exec` therefore runs for jump hosts too. `Match command` sees no command there, and the session type is `none`. The first jump host uses its own `ProxyJump` or `ProxyCommand`, whichever ssh_config gives it first. The later ones ignore theirs, because they are reached through the one before. With `ProxyJump inner` for `target` and `ProxyJump outer` for `inner`, the connection to `target` therefore goes through `outer` and `inner`. This also applies to `-J` and to a `jump_host` of the configuration file. A loop, or more jump hosts than `BSSH_MAX_JUMP_HOSTS` allows, is an error before any connection. If a `Host *` block sets `ProxyJump`, add a block with `ProxyJump none` before it for the jump host itself.

#### Options for jump hosts

OpenSSH gives no `-o` option to a jump host. bssh gives it only these, which differ from OpenSSH:

| Options | For jump hosts |
|---------|----------------|
| `BatchMode` | only `yes` |
| `StrictHostKeyChecking` | only `yes`, and `ask` unless ssh_config has `yes` for the jump host. The flag `--strict-host-key-checking` applies to all hosts with every value |
| `RequiredRSASize` | only if it is larger than the value that ssh_config gives the jump host, or than 1024 without one |
| `RevokedHostKeys` | in addition to the files that ssh_config gives the jump host. `none` is for the destination only |
| `-i`, `IdentityFile`, `CertificateFile`, `IdentitiesOnly`, `SecurityKeyProvider` | yes. The [default keys](#ssh-key-authentication) are only left out if a key is named for the jump host itself |
| `Ciphers` (`-c`), `MACs` (`-m`), `KexAlgorithms`, `Compression` (`-C`), `ConnectTimeout`, `ConnectionAttempts`, `ServerAliveInterval`, `ServerAliveCountMax`, `AddressFamily`, `BindAddress` (`-b`), `RekeyLimit`, `LogLevel` | yes |

All others are for the destination only, for example `UserKnownHostsFile`, `KnownHostsCommand`, `HostKeyAlgorithms`, `PasswordAuthentication` and `AddKeysToAgent`. To set one for a jump host, use ssh_config:

```
Host bastion
    UserKnownHostsFile ~/.ssh/known_hosts_bastion
    StrictHostKeyChecking yes
```

Although the files of `-o UserKnownHostsFile` and `-o GlobalKnownHostsFile` are for the destination, a jump host is refused if one of them speaks against its key. The message names the file and the line:

| In the file | Key that the files of the jump host have | New key | New key with `StrictHostKeyChecking no` for the jump host |
|---|---|---|---|
| `@revoked` line for the key, or for the authority of its certificate | refused | refused | refused |
| only other keys for the jump host, also of another type | accepted | refused | accepted, but not stored, and the jump host gets [no password](#a-changed-key-with-stricthostkeychecking-no) |
| only a key that cannot be read | accepted | refused | accepted, but not stored |
| the authority of its certificate, but the certificate is not valid | accepted | refused | accepted, but not stored |
| the file cannot be read, or is not a regular file | refused | refused | the file does not count, also if the key is known |
| nothing about the jump host, or the file does not exist | accepted | as `StrictHostKeyChecking` of the jump host says | accepted |

If the jump host has keys of several types and its own files have none, bssh asks for a type that the file has.

**Credentials:** `-o PasswordAuthentication=no` does not keep the password of `--password` from a jump host, and `-o PubkeyAuthentication=no` does not keep your keys from it, also not those in the agent. The same is true for `-o PreferredAuthentications` and `-o PubkeyAcceptedAlgorithms`. `-o IdentityAgent=none` does not keep the keys of the agent from it either, as with OpenSSH. Set these options in ssh_config to restrict what a jump host gets. `-o IdentitiesOnly=yes` limits the keys for all hosts, and `no` lifts the limit for all of them, also if ssh_config sets it for the jump host.

### Multi-Server Mode (Cluster Operations)
```bash
# Execute commands on multiple hosts (automatic command execution)
bssh -H "user1@host1.com,user2@host2.com:2222" "uptime"

# Using cluster from config
bssh --cluster production "df -h"

# Hostlist expressions (pdsh-style range expansion)
bssh -H "node[1-5]" "uptime"                       # node1, node2, node3, node4, node5
bssh -H "node[01-05]" "df -h"                      # Zero-padded: node01, node02, ...
bssh -H "node[1,3,5]" "ps aux"                     # Specific values: node1, node3, node5
bssh -H "rack[1-2]-node[1-3]" "uptime"             # Cartesian product: 6 hosts
bssh -H "web[1-3].example.com" "nginx -v"          # With domain suffix
bssh -H "admin@db[01-03]:5432" "psql --version"    # With user and port
bssh -H "^/etc/hosts.cluster" "uptime"             # Read hosts from file
bssh -H "web1,^more-hosts" "uptime"                # Files and names in one list

# Filter specific hosts with pattern matching
bssh -H "web1,web2,db1,db2" --filter "web*" "systemctl status nginx"
bssh --cluster production --filter "db*" "pg_dump --version"
bssh -H "node[1-10]" --filter "node[1-5]" "uptime" # Filter with hostlist expression

# Exclude specific hosts from execution
bssh -H "node1,node2,node3" --exclude "node2" "uptime"
bssh --cluster production --exclude "db*" "systemctl restart nginx"
bssh -H "node[1-10]" --exclude "node[3-5]" "uptime" # Exclude with hostlist expression

bssh -H "node[1-10]" --exclude "^down-hosts" "uptime" # Exclude the hosts of a file

# With custom SSH key
bssh --cluster staging -i ~/.ssh/custom_key "systemctl status nginx"

# Use SSH agent for authentication
bssh --use-agent --cluster production "systemctl status nginx"

# Use password authentication (will prompt for password)
bssh --password -H "user@host.com" "uptime"

# Use sudo password for privileged commands (prompts securely)
# The answer goes to a line such as "[sudo] password for me: " or "Password:" that waits for input
bssh --sudo-password --cluster production "sudo apt update && sudo apt upgrade -y"

# Combine sudo password with SSH agent authentication
bssh --use-agent --sudo-password --cluster production "sudo systemctl restart nginx"

# Use encrypted SSH key (will prompt for passphrase)
bssh -i ~/.ssh/encrypted_key --cluster production "df -h"

# Limit parallel connections
bssh --cluster production --parallel 5 "apt update"

# Set command timeout (10 seconds)
bssh --cluster production --timeout 10 "quick-check"

# No timeout (unlimited execution time)
bssh --cluster staging --timeout 0 "long-running-backup"

# Set connection timeout (default: 30 seconds)
bssh --cluster production --connect-timeout 10 "uptime"

# Different timeouts for connection and command
bssh --cluster production --connect-timeout 5 --timeout 600 "long-running-job"

# Configure SSH keepalive (prevent idle connection timeouts)
bssh --cluster production --server-alive-interval 30 "long-running-job"

# Disable keepalive (set interval to 0)
bssh --cluster production --server-alive-interval 0 "quick-job"

# Keepalive with custom max retries (default: 3)
bssh --cluster production --server-alive-interval 30 --server-alive-count-max 5 "long-running-job"

# Fail-fast mode: stop immediately on any failure
bssh --fail-fast -H "web1,web2,web3" "deploy.sh"
bssh --fail-fast --cluster production "critical-script.sh"

# Combine fail-fast with require-all-success for critical operations
bssh --fail-fast --require-all-success --cluster production "service-restart.sh"
```

A server that does not answer anymore is given up after three intervals of 30 seconds, as `--server-alive-interval` and `--server-alive-count-max` say. This also counts during the login and while bssh sends data to it, but not while bssh asks you something. With the default values, a server has 10 minutes for each answer during the login, because it may itself wait for a person, such as for a confirmation on a telephone. For all answers of one login together it has 30 minutes, whatever the options say, so a server that keeps sending something cannot hold a run for ever.

After the first host that cannot be reached or whose command fails, `--fail-fast` starts no other host and ends the running commands, in every output mode. The remote commands get SIGTERM and, if they do not end within a second, SIGKILL. Their hosts are shown as cancelled, with what they had printed. The exit status is that of the host that failed. The signals, also those of `--timeout`, need OpenSSH 7.9 or later on the server and have no effect on a forced command, which goes on there. `--fail-fast` is for commands: `upload`, `download`, `ping` and `interactive` ignore it with a warning.

#### Lists of hosts

Items of a list are separated by commas, and an option can be repeated. A host that is in the list twice, written in the same way, is used once. `-`, `/regex/` and `-host` of pdsh are errors.

An item `^PATH` in `-H`, `--filter`, `--exclude`, and `-w` and `-x` of the pdsh mode, stands for the entries of a file, at its place in the list. Quote it, because some shells change `^`.

- **Path:** relative to the current directory. A leading `~/` is your home directory. The path cannot contain a comma. `^/dev/stdin` reads standard input.
- **Lines:** each line has one entry or several with commas, in every form that the option takes. Empty lines, space at both ends, and everything after `#` are ignored.
- **Errors:** a file that cannot be read and a line that cannot be parsed end bssh with status 1 before any connection. The message names the file and the line. `#include FILE` of pdsh is such an error, and so is `^` inside a file. A file without entries is an error for `-H` and `-w` only.
- **Limits:** 1 MiB and 100,000 lines for a file, and 100,000 hosts for a list.

A pattern of `--filter`, `--exclude` or `-x` is compared with the name of each host as you wrote it, or as `config.yaml` has it, and with its address after ssh_config. One match is enough. A pattern may also have the user, the port, or both, as in `admin@web1:22`.

- `--filter` looks at the address only if the pattern matches no name as you wrote it, or has a user or a port. `--exclude` and `-x` always look at both. ssh_config is not evaluated for a host that is left out by its name, so an error or a `Match exec` command for it does not matter.
- A pattern without a wildcard means the whole name, in upper or lower case. `node1` does not mean `node10`, but `'*node1*'` does. If hosts remain that have the pattern of `--exclude` or `-x` as a part of their names, a warning lists them.
- A host that is excluded by one name is left out under its other names too: if another host of the list has the same address and port, and the same jump host and proxy, a warning lists it. A pattern with a user, as in `user@web1`, means only the logins of this user. bssh compares addresses in all their forms, such as `127.1` and `127.0.0.1`, but does not ask DNS. A name and its address are the same host only if ssh_config or `config.yaml` says so. A `Match exec` command does not run for an excluded host, so if its settings depend on one, or have an error, a warning says that other names of it may be used.
- An exclusion with a wildcard is also compared with `user@name:port` as a whole, so `'*2'` leaves out all hosts with port 22. A warning lists them. `'*@*2:*'` compares each part separately. A filter compares the user and the port only if the pattern has `@` or `:`, and tells upper and lower case of the user apart.
- A pattern that matches no host is an error with status 1 before any connection. An entry of a file may match none, but one entry of the file has to match.
- Brackets with numbers are ranges: `web[1,2]` means `web1` and `web2`, and `web[12]` means `web12`. If `--filter` or `--exclude` has the latter and there is a `web1` or `web2`, bssh asks for a clear form with an error. Other brackets, as in `web[a-c]`, are sets of characters.

### Output Modes

bssh automatically selects the best output mode based on your environment:

#### TUI Mode (Default in Terminals)
Interactive Terminal UI with real-time monitoring - automatically enabled when running in an interactive terminal.

```bash
# TUI mode automatically activates for multi-node commands
bssh --cluster production "apt-get update"

# Features:
# - Summary view: All nodes at a glance with progress bars
# - Detail view: Full output from specific node with scrolling
# - Split view: Monitor 2-4 nodes simultaneously in panes
# - Diff view: Compare output from two nodes side-by-side
# - Auto-scroll: Automatic following of new output
# - Progress detection: Percentage, fraction, apt/dpkg indicators
# - Real-time updates: Output streams in real-time
# - Memory protection: 10MB buffer per node with graceful overflow
```

**TUI View Modes:**

| View Mode | Description | Access Key |
|-----------|-------------|------------|
| **Summary** | All nodes overview with status, progress bars, and recent output | Default view |
| **Detail** | Full output from a single node with scrollback | `1-9` (node number) |
| **Split** | Side-by-side display of 2-4 nodes (last 20 lines each) | `s` |
| **Diff** | Compare two nodes line-by-line | `d` |

**Keyboard Shortcuts:**

| Key | Context | Action |
|-----|---------|--------|
| **Global Keys** (work in any view) |||
| `q` | Any view | Quit TUI |
| `Ctrl+C` | Any view | Quit TUI |
| `?` | Any view | Toggle help overlay |
| `Esc` | Any view | Return to summary view (or close help) |
| `l` | Any view | Toggle log panel visibility |
| **Summary View** |||
| `1-9` | Summary | Jump to detail view for node N |
| `s` | Summary | Enter split view (first 2-4 nodes) |
| `d` | Summary | Enter diff view (first 2 nodes) |
| **Detail View** |||
| `↑` | Detail | Scroll up 1 line |
| `↓` | Detail | Scroll down 1 line |
| `←` | Detail | Switch to previous node |
| `→` | Detail | Switch to next node |
| `PgUp` | Detail | Scroll up 10 lines |
| `PgDn` | Detail | Scroll down 10 lines |
| `Home` | Detail | Jump to top of output |
| `End` | Detail | Jump to bottom (re-enables follow mode) |
| `f` | Detail | Toggle auto-scroll (follow mode) |
| `1-9` | Detail | Jump to specific node N |
| **Split View** |||
| `1-4` | Split | Focus on specific node (switch to detail view) |
| **Diff View** |||
| `↑/↓` | Diff | Scroll both columns by 1 line |
| `PgUp/PgDn` | Diff | Scroll both columns by 10 lines |
| `Home/End` | Diff | Jump to the top, or to the end of the longer output |
| **Log Panel** (when visible) |||
| `j` | Log panel | Scroll log up |
| `k` | Log panel | Scroll log down |
| `+` | Log panel | Increase log panel height |
| `-` | Log panel | Decrease log panel height |
| `t` | Log panel | Toggle timestamps |

**Log Panel:**

The TUI includes an in-app log panel that captures error and warning messages without breaking the alternate screen. This prevents log messages from corrupting the TUI display during execution. Messages for the user, such as `Permanently added`, the banner of a server or the reason why a host key is refused, are printed when the TUI leaves the screen. So are the last log messages, as many as the panel keeps. All other runs write log messages to standard error at once.

- Toggle visibility with `l` key
- Color-coded by level: ERROR (red), WARN (yellow), INFO (white), DEBUG (gray)
- Configurable buffer size via `BSSH_TUI_LOG_MAX_ENTRIES` environment variable (default: 1000, max: 10000)
- Panel height adjustable from 3-10 lines

**TUI Activation:**
- **Automatic**: Command on the hosts of `-H` or `--cluster` in an interactive terminal, also if it is only one
- **Disabled when**:
  - A single destination as in `bssh host command`
  - Output piped or redirected (`| tee`, `>`)
  - CI environment (`CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `JENKINS_URL` or `TRAVIS` is set)
  - Explicit flags (`--stream`, `--output-dir`)
- **Minimum terminal size**: 40x10 characters

#### Stream Mode (Real-time with Node Prefixes)
```bash
# Enable stream mode explicitly
bssh --cluster production --stream "tail -f /var/log/syslog"

# Output:
# [node1] Oct 30 10:15:23 systemd[1]: Started nginx.service
# [node2] Oct 30 10:15:24 kernel: [UFW BLOCK] IN=eth0 OUT=
# [node1] Oct 30 10:15:25 nginx: Configuration test successful

# Stream mode without hostname prefix (pdsh -N compatibility)
bssh --cluster production --stream --no-prefix "uname -a"
# Output (no [node] prefixes):
# Linux node1 5.15.0-generic
# Linux node2 5.15.0-generic
```

A line that arrives in parts is printed once it is complete. A part without a line break, such as a question or a progress display, is printed after a pause of 200 ms, at the latest after one second, and what follows starts a new line.

#### File Mode (Save to Per-Node Files)
```bash
# Save each node's output to timestamped files
bssh --cluster production --output-dir ./logs "ps aux"

# Creates:
# ./logs/node1_20251030_101523.stdout
# ./logs/node2_20251030_101523.stdout
# ./logs/node1_20251030_101523.stderr (if there are errors)
# ./logs/summary_20251030_101523.txt
```

#### Normal Mode (Traditional Output)
```bash
# Automatically used when output is piped or redirected
bssh --cluster production "uptime" | tee results.txt
bssh --cluster production "df -h" > disk-usage.log

# Manually disable TUI in terminals
CI=true bssh --cluster production "command"
```

### Batch Mode (Ctrl+C Handling)

bssh provides two modes for handling Ctrl+C during parallel execution:

**Default (Two-Stage)**:
- First Ctrl+C: Shows status (running/completed counts)
- Second Ctrl+C (within 1 second): Terminates all jobs
- With one host, the first Ctrl+C ends a command without a message, as with `ssh`
- Ctrl+C at a question, such as one for a password: ends the question. If no other host is left, it also ends the run, without a second press

**Batch Mode (`--batch`)**:
- Single Ctrl+C: Immediately terminates all jobs
- Useful for non-interactive scripts and CI/CD pipelines

Both modes apply to commands, `upload`, `download` and `ping`, and the exit code is 130 when Ctrl+C terminates them, also while nobody reads the output. A transfer is handled as a whole, so the second Ctrl+C also counts when bssh has moved on to the next file. A host counts as completed when it is done with all files. The TUI has its own keys.

```bash
# Default behavior (two-stage Ctrl+C)
bssh --cluster production "long-running-command"
# Ctrl+C once: shows status
# Ctrl+C again (within 1s): terminates

# Batch mode (immediate termination)
bssh --cluster production --batch "long-running-command"
# Ctrl+C once: immediately terminates all jobs

# Useful for automation
bssh -H nodes --batch --stream "deployment-script.sh"
bssh -H nodes --batch upload release.tar.gz /srv/
```

### pdsh Compatibility Mode

bssh supports pdsh compatibility mode, enabling it to act as a drop-in replacement for pdsh. This allows seamless migration from pdsh without modifying existing scripts.

**📖 Complete Documentation**:
- **[Migration Guide](docs/pdsh-migration.md)** - Step-by-step migration from pdsh to bssh
- **[Options Reference](docs/pdsh-options.md)** - Complete option mapping table
- **[Examples](docs/pdsh-examples.md)** - Real-world usage patterns

#### Activation Methods

**1. Binary symlink** (recommended for full compatibility):
```bash
# Create symlink (done automatically by Homebrew)
sudo ln -sf "$(which bssh)" /usr/local/bin/pdsh

# Now pdsh commands use bssh
pdsh -w host1,host2 "uptime"
```

**2. Environment variable**:
```bash
BSSH_PDSH_COMPAT=1 bssh -w host1,host2 "uptime"
```

**3. CLI flag**:
```bash
bssh --pdsh-compat -w host1,host2 "uptime"
```

**4. Shell alias**:
```bash
# Add to ~/.bashrc or ~/.zshrc
alias pdsh='bssh --pdsh-compat'
```

#### pdsh Option Mapping

| pdsh option | bssh equivalent | Description |
|-------------|-----------------|-------------|
| `-w hosts` | `-H hosts` | Target hosts (comma-separated, ranges, `^file`) |
| `-x hosts` | `--exclude hosts` | Exclude hosts from target list, by their names or their addresses in ssh_config (ranges, wildcards, `^file`) |
| `-f N` | `--parallel N` | Fanout (parallel connections, default: 32) |
| `-l user` | `-l user` | Remote username |
| `-t N` | `--connect-timeout N` | Connection timeout in seconds |
| `-u N` | `--timeout N` | Command timeout in seconds |
| `-N` | `--no-prefix` | Disable hostname prefix in output |
| `-b` | `--batch` | Batch mode (single Ctrl+C terminates) |
| `-k` | `--fail-fast` | Stop on first failure |
| `-q` | (query mode) | Show target hosts and exit |
| `-S` | `--any-failure` | Return largest exit code from any node |

#### pdsh Mode Examples

```bash
# Basic command execution
pdsh -w node1,node2,node3 "uptime"

# With fanout limit
pdsh -w nodes -f 10 "df -h"

# Exclude specific hosts
pdsh -w node[1-5] -x node3 "hostname"

# Query mode: show target hosts without executing
pdsh -w host1,host2,host3 -x host2 -q
# Output:
# host1
# host3

# Combine multiple options
pdsh -w servers -f 20 -l admin -t 30 -N "systemctl status nginx"

# Fail fast mode
pdsh -w nodes -k "critical-operation.sh"

# Collect equal output of several hosts
pdsh -w nodes "uname -r" | dshbak -c
```

The output is that of pdsh: each line as it arrives with the name of its host, as in `node1: line`, or without it with `-N`. There is no TUI, header or summary, and messages about hosts go to standard error, as in `pdsh@localhost: node1: ssh exited with exit code 1`.

#### Query Mode with Glob Patterns

Query mode (`-q`) prints the hosts that a run with the same options uses, as you wrote them. It connects to none of them. Exclusions can have wildcards:

```bash
# Exclude hosts matching a pattern
pdsh -w web1,web2,db1,db2 -x "db*" -q
# Output:
# web1
# web2

# Use wildcards in exclusion
pdsh -w node1,node2,backup1,backup2 -x "*backup*" -q
# Output:
# node1
# node2
```

### Built-in Commands
```bash
# Test connectivity to hosts
bssh --cluster production ping
bssh -H "host1,host2" ping

# Test direct ICMP reachability (alias: nping)
bssh --cluster production network-ping
bssh -6 -H "host1,host2" network-ping --count 10 --timeout 1 --interval 0.5

# List configured clusters
bssh list

# Interactive mode (single or multiplexed)
bssh --cluster production interactive
bssh -H "host1,host2" interactive

# File transfer operations
bssh --cluster production upload local.txt /tmp/
bssh -H "host1,host2" download /etc/hosts ./backups/

# Download all matching files. The first host resolves the pattern, and directories are skipped
bssh -H "host1,host2" download "/var/log/*.log" ./logs/

# Copy directories
bssh -H "host1,host2" download -r /etc/nginx ./backups/
bssh -H "host1,host2" upload -r ./configs /etc/app/
```

#### File transfers

Transfers use SFTP for everything, so they need no shell on the host.

- **Names of downloads:** a file is saved as `<address>_<file>`. If several hosts of the run have the same address, the name is `<address>_<port>_<file>`, and if they also have the same port, it is `<user>@<address>_<port>_<file>`. If names are still equal, or differ only in case, a number follows the part before the file, as in `<user>@<address>_<port>_2_<file>`. A file from an earlier run is replaced.
- **Directories:** `download -r` saves a directory in `<user>@<address>:<port>`, and copies a file as without `-r`. Without `-r`, a directory is an error. Two remote names that are one name on the local file system end the download from this host with an error.
- **Links and special files:** in a directory, `-r` leaves out symbolic links, pipes, sockets and devices, and a warning has their number. A link that you name yourself is followed. A remote pipe or device is an error.
- **Access modes:** as with `scp` without `-p`, a new file or directory has the mode of its source, less what the umask takes away, and never the setuid, setgid and sticky bits. For a download, this is your umask, and for an upload that of the server. You can always write to a new file that you download. A file or directory that exists keeps its mode. New directories without write permission get their mode after the last file, also if a file failed.
- **Local links:** a link in the place where a download saves a file or a directory is an error, and nothing is written to what it leads to. The destination that you name, and the directories above it, can be links.
- **One login:** each host gets one connection for the search, the directories and all files, so it asks for a password or a code only once. The files of a host follow one after the other, and the hosts do not wait for each other. The results are shown in the order of the files, so a slow host holds up the output, but not the other hosts.
- **Errors:** an error of one file does not end the others of `upload` and of a `download` with a pattern. With `download -r`, the first error in a directory ends its download from this host, and the message has the path. The file that was in transfer can stay incomplete, so look at the exit status before you use the files.
- **Lost connections:** bssh connects to the host again once, with a warning, and goes on with the file that was interrupted, which it transfers from its start. This is a new login, which can ask again. It goes to the same address as the first one, also if the name has others. If it fails, if the server has another host key, or if the connection is lost again, the rest of the files from this host are errors. An upload is an error as well, and not repeated, if the connection fell silent before the server had opened the file, because the request that empties the file could still arrive.
- **Slow connections and servers:** they have as much time as they need, and there is no limit for the whole transfer. After 10 seconds without data, bssh asks the server whether it is there. If it does not answer within 30 seconds, the connection is lost. If it does, but does nothing for the file for 5 minutes, or sends or takes less than 32 KB of it in this time, this file is an error, and after three such files in a row, so is the rest of the files from this host. At the end of a large upload, there is more time to write it to the disk.
- **Files that change:** a transfer is an error if the file becomes shorter while it is read.
- **Uploads:** missing directories of the destination are created, and `-r` also copies empty directories. The destination is a directory if it ends with `/`, takes several files, or if `-r` copies a directory. If one cannot be created, nothing is uploaded to this host. Two files with the same target are an error before the first upload.
- **Summary:** with several files, it counts hosts and files, and each copy of a file as one transfer.

#### Direct ICMP network ping

`network-ping` (alias `nping`) measures direct ICMP reachability without logging in over SSH. It sends four requests per host by default, waits up to two seconds per reply, spaces requests by at least 0.2 seconds, uses the global `--parallel` limit, and reports the selected IP plus received/sent, loss, and min/avg/max/population-stddev statistics. `--count` and `--timeout` are intentionally long-only because OpenSSH-compatible root `-c` and `-W` remain the cipher and stdio-forward options; `--interval` is long-only.

Host aliases are expanded through ssh_config `HostName`, and the first resolver-order address allowed by `-4`, `-6`, or `AddressFamily` is probed and shown. ICMP originates on the local machine: `ProxyJump`, `ProxyCommand`, SSH authentication, TUI/stream output, and output directories are not used. The command never silently falls back to TCP or HTTP, so success proves only that the selected address replied to ICMP; failure can also mean that ICMP is filtered.

The command prefers unprivileged ICMP datagram sockets. Linux installations may need an appropriate `net.ipv4.ping_group_range` for the process group or `CAP_NET_RAW` if datagram sockets are restricted; macOS normally permits ping sockets without elevation. Socket permission failures are reported explicitly. Exit status is 0 when every host answers at least once, 1 for mixed reachability, and 255 when none answers or setup fails; command-line parse errors retain clap's exit status 2.

#### 직접 ICMP 네트워크 핑

`network-ping`(`nping`)은 SSH 로그인 없이 로컬 머신에서 대상 주소로 ICMP echo를 직접 전송합니다. 기본값은 호스트당 4회, 응답별 제한 시간 2초, 전송 간격 0.2초이며 전역 `--parallel` 제한을 사용합니다. 선택된 IP, 수신/송신 수, 손실률, min/avg/max/모집단 표준편차를 출력합니다. OpenSSH 호환 루트 `-c`와 `-W`는 각각 cipher와 stdio-forward 의미를 유지하므로 요청 횟수와 제한 시간은 긴 옵션 `--count`, `--timeout`만 제공합니다.

ssh_config의 `HostName` 별칭을 적용하고 `-4`, `-6`, `AddressFamily`에 맞는 DNS 결과 중 resolver 순서상 첫 주소를 사용합니다. `ProxyJump`와 `ProxyCommand`는 ICMP를 중계하지 않으며 TCP/HTTP로 자동 대체하지 않습니다. 따라서 성공은 선택한 주소의 제한적인 ICMP 응답만 의미하고, 실패는 방화벽의 ICMP 차단 때문일 수도 있습니다. 권한 없이 사용할 수 있는 ICMP 데이터그램 소켓을 우선 사용하며, Linux에서 제한된 경우 프로세스 그룹에 맞는 `net.ipv4.ping_group_range` 또는 `CAP_NET_RAW`가 필요할 수 있습니다. macOS에서는 일반적으로 별도의 권한 없이 ping 소켓을 사용할 수 있고, 소켓 권한 오류는 명시적으로 보고합니다. 종료 코드는 전체 응답 0, 일부 응답 1, 전부 미응답 또는 준비 실패 255이며 인자 파싱 오류는 2입니다.

## Exit Code Strategies

By default, bssh returns the main rank's exit code, matching MPI-oriented
tools such as `mpirun`, `srun`, and `mpiexec`. Choose an explicit strategy
when a workflow must account for every node. In a multi-node session of
Backend.AI, the main rank is the main container, and otherwise the first node.

| Strategy | Behavior | Use case |
|----------|----------|----------|
| Default | Return the main rank's actual exit code | MPI workloads and CI/CD |
| `--require-all-success` | Return 0 only when every node succeeds; otherwise return 1 | Health checks |
| `--check-all-nodes` | Return the main rank's code, or 1 if the main rank succeeds but another node fails | Cluster validation |
| `--any-failure` | Return the largest exit code of all nodes, like `pdsh -S`. Cannot be combined with the two options above | Finding the worst failure |

### Examples
```bash
# Preserve the main rank's actual exit status.
bssh -H "node[1-8]" "mpirun ./simulation"

# Fail the health check if any node fails.
bssh --require-all-success -H "node[1-8]" "health-check"
```

The strategies give the same result in every output mode. A command that `--timeout` ended has the status 124. Another host without an exit status, such as one that could not be reached or still ran when the TUI was left, counts as failed with 1. With `--fail-fast`, the host that failed first counts in place of the main rank, and cancelled hosts do not count.

These exit codes do not depend on the strategy:

| Exit code | Meaning |
|-----------|---------|
| 1 | Output could not be written, for example to a full disk, also for `bssh host`. Also for a remote exit status that is a multiple of 256, which would otherwise look like success, except for `bssh host command` |
| 129 | The terminal was closed while the TUI ran, or bssh got SIGHUP |
| 130 | Ctrl+C terminated the run, also with `-N` |
| 141 | Standard output was closed, as by `\| head` or with the terminal. The hosts are disconnected. With `--output-dir`, also for a single host, all files are written first, and `upload` and `download` finish their transfers |
| 255 | `bssh host command`, as in OpenSSH: the connection failed, also with `--output-dir`, the server refused the command, or standard output was closed. `bssh host`: the connection failed, the shell ended without an exit status, or the terminal was closed |

A closed pipe is noticed when the next output is written, and so is a closed terminal without the TUI or a session. If SIGHUP is ignored, a run that prints nothing goes on until its hosts are done.

See [examples/mpi_exit_code.sh](examples/mpi_exit_code.sh) and [examples/health_check.sh](examples/health_check.sh) for detailed examples.

## Authentication

bssh supports multiple authentication methods:

### SSH Key Authentication
- **Default keys**: Automatically tries `~/.ssh/id_rsa`, `~/.ssh/id_ecdsa`, `~/.ssh/id_ecdsa_sk`, `~/.ssh/id_ed25519`, `~/.ssh/id_ed25519_sk`, `~/.ssh/id_mldsa44_ed25519`, `~/.ssh/id_dsa` in this order (the `*_sk` FIDO keys sign with an attached authenticator through the built-in `SecurityKeyProvider internal`, or an sk-api library if configured; on Linux the user needs access to the `/dev/hidraw*` device, usually through the FIDO udev rules of the `libfido2` packages; CTAP 2.1 biometric UV tokens are supported, and Windows needs an sk-api library)
- **Permissions of keys**: The file of a private key of yours that other users can read or change is not used, as in OpenSSH. `chmod 600 FILE` corrects it. If the agent has the key, it is used from there.
- **Default keys and named keys**: As with OpenSSH, the default keys are only used if no key is named with `-i`, `IdentityFile` or `ssh_key` in `config.yaml`. `IdentityFile none` alone uses no file at all. A `-i` whose file does not exist gives a warning and does not count, but an `IdentityFile` or `ssh_key` whose file does not exist does. To use a default key together with another one, name both. A login that fails says which files were tried. `CertificateFile` names no key
- **Order of the keys**: As with OpenSSH, bssh offers the certificates of `CertificateFile`, the named keys or default keys that the agent holds in the order of the agent, the other keys of the agent, and then the files that the agent does not hold in the order in which they are named, first `-i` and `-o IdentityFile`, then ssh_config. A certificate `FILE-cert.pub` comes after its key, and only counts if no `CertificateFile` is given. A server ends the login with "Too many authentication failures" after a number of keys (`MaxAuthTries`, 6 by default in OpenSSH). If your agent holds many keys, `IdentitiesOnly yes` leaves out those that are not named. `-vv` shows what is offered
- **`IdentitiesOnly yes`** without an `IdentityFile` or `-i` uses the default keys, but no other key of an agent.
- **Key generation**: `bssh-keygen` with no options writes an ECDSA P-384 key to `~/.ssh/id_ecdsa`, following OpenSSH's default. Use `-t ecdsa -b 256` or `-b 521` for the other NIST curves, `-t ed25519` for `~/.ssh/id_ed25519`, or `-t rsa` (4096 bits by default) for legacy systems.
- **Key exchange**: bssh offers hybrid post-quantum methods first, then Curve25519, the Diffie-Hellman group exchange and the Diffie-Hellman groups 16, 18 and 14, in OpenSSH's order. `bssh -Q kex` lists all methods that `KexAlgorithms` can add, as in `-o KexAlgorithms=+diffie-hellman-group15-sha512`. bssh-server also offers `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384` and `ecdh-sha2-nistp521`, but not the groups 15 to 18.
- **Post-quantum keys**: `bssh-keygen -t mldsa44-ed25519` writes an ML-DSA-44/Ed25519 composite key (`ssh-mldsa44-ed25519`, draft-ietf-sshm-composite-sigs) to `~/.ssh/id_mldsa44_ed25519`; it interoperates with OpenSSH 10.6 and later, which also offer it as a host key. `-t mldsa87-p384` (ML-DSA-87/ECDSA P-384) is available for peers that implement it, such as bssh-server; OpenSSH does not yet. Key exchange is post-quantum hybrid by default (`mlkem768x25519-sha256`, then `sntrup761x25519-sha512`), as in OpenSSH 10.
- **Security-key enrollment**: `bssh-keygen -t ed25519-sk` or `-t ecdsa-sk` creates OpenSSH keys using the built-in USB HID provider. Add `-O resident -O application=ssh:work -O user=alice` for a resident credential, `-O verify-required` for PIN verification on use, or `-O no-touch-required` where supported. Download resident keys with `bssh-keygen -K` into the current directory; this prompts for the authenticator PIN. Select an external OpenSSH sk-api library with `-w /path/to/provider.so`, or an environment-configured provider with `-w '$SSH_SK_PROVIDER'`. The key file contains an opaque credential handle; the authenticator is still required for signing. Enrollment supports `-O device=PATH` and `-O challenge=FILE` (1 byte–1 MiB). Resident filenames use portable escaping and numeric suffixes to keep duplicate application/user credentials distinct. Attestation-file output is not supported. Built-in resident enrollment requires a PIN and CTAP2 credential management (`credMgmt` or `credentialMgmtPreview`) to check for an existing application/user credential. Resident and `verify-required` enrollment also require `credProtect`; unsupported authenticators fail explicitly.
- **Custom key**: Use `-i` flag to specify a key file
- **Encrypted keys**: bssh asks for the passphrase after the server has accepted the public key, so not for a key that the host does not take, and at most once per run for each key file across hosts and jump hosts. After a wrong passphrase it asks again, up to `NumberOfPasswordPrompts` times in all (3 by default), and an empty answer goes on with the next key. A key in a PEM file needs `KEY.pub` for that, otherwise bssh asks first. PKCS#8 files (`BEGIN ENCRYPTED PRIVATE KEY`) can be encrypted with AES-CBC or 3DES, with a key from PBKDF2 (up to 10,000,000 iterations) or scrypt (up to 32 MiB). In the older PEM formats (`BEGIN RSA PRIVATE KEY`) only RSA keys with AES-128-CBC can be read. A key with another encryption is named and not used. `ssh-keygen -p -f FILE` converts it to the OpenSSH format

### SSH Agent
- **Auto-detection**: Automatically uses SSH agent if `SSH_AUTH_SOCK` is set
- **Another agent**: `IdentityAgent` in ssh_config or `-o IdentityAgent=...` selects the agent of a host: the path of a socket with `~`, `~user`, `${VAR}` and the tokens of ssh_config, a variable that has the path as in `$VAR`, `SSH_AUTH_SOCK`, or `none`. It holds for the login, `AddKeysToAgent`, `ForwardAgent yes` and `SSH_AUTH_SOCK` in `KnownHostsCommand` and `LocalCommand`. A jump host uses the one that ssh_config gives it. If the agent cannot be reached, there is none, and no other one takes its place. `-v` says so. A login waits 5 seconds for an agent that does not answer, and later logins of the run 1 second each, until it answers again. One that has listed its keys before in the run has 30 seconds, because it may be asking its user
- **Encrypted keys**: The agent is asked first for the named keys and the default keys. bssh does not ask for the passphrase of a key that the agent holds. For a key in a PEM file, it needs `KEY.pub` to know that
- **Explicit**: Use `--use-agent` to force SSH agent authentication

### Password Authentication
- Use `--password` to enable password authentication
- The password is prompted **once up-front**, before any parallel connection tasks start, and is shared securely across all nodes — the prompt appears exactly once regardless of how many hosts are targeted
- Password is prompted securely without echo on the terminal, or by an [askpass program](#askpass-programs). As in OpenSSH, the question has no time limit
- Without `--password`, a login that needs a password asks `user@host's password: ` after the other methods, as in OpenSSH. The host is the `HostKeyAlias` if one is set, and the address with the port if several hosts of the run have the same address. `-o HostKeyAlias` means the destination only: the question of a jump host shows the alias of its own `Host` block, or its real name. Parallel hosts ask one at a time
- For automation, set `BSSH_PASSWORD` in the environment (not recommended; see security notes in the Sudo Password section)

### Keyboard-Interactive Authentication
- Used for servers that ask their own questions, such as a one-time code or a PAM prompt, also after a public key when the server requires several methods
- Each question is shown on the terminal, or by an [askpass program](#askpass-programs), after `(user@host)` and has to be answered within 30 seconds. Parallel hosts ask one at a time
- A password given with `--password` is never sent as an answer to these questions
- Turn it off with `KbdInteractiveAuthentication no`. It is also skipped in `BatchMode` and when there is neither a terminal nor an askpass program

### Waiting for Other Hosts' Questions
Parallel hosts ask one at a time, so with many hosts one of them can wait longer than its server allows for a login (`LoginGraceTime`, 120 seconds by default in OpenSSH).
- If the server hangs up while a host waits for its turn, no password or passphrase is asked for the ended connection. bssh connects this host again once, with a new host key check and through the same jump hosts or `ProxyCommand`, and then asks at once. If it takes more than 10 seconds to get that far, the other hosts go on asking, and this one waits for its turn again. With `-v`, the log tells when bssh connects again
- The second connection is a whole new login. Keys and a password given with `--password` are sent again, and a `ProxyCommand` that asks something itself asks again. A password that the server has refused is not sent again, because that could lock the account, and an agent that declined a key is not asked for it again
- There is no second connection if this host or one of its jump hosts has asked something already, if a security key was to be touched, if an agent or the macOS Keychain took a second or longer (it may have asked), or if the server hung up within a second after its last answer, because that is a refusal
- For keyboard-interactive questions, security key PINs and touches, and `AddKeysToAgent ask`, bssh notices the end of the connection only after the answer, because russh 0.67.1 does not read the connection until then. The question is still shown, the login fails, and the error names the wait as a possible cause
- A question that is already visible stays until it is answered or its 30 seconds are over
- If logins fail because of the wait, use a lower `--parallel`, so that fewer hosts wait

### Too Many Connections at a Time
Servers limit how many connections may exist without a login, all together (`MaxStartups` in OpenSSH, which refuses some from 10 on by default) or from one address (50 with bssh-server by default). A server that refuses a connection for this reason closes it before the key exchange, and the error says so. This can happen with many hosts behind one address, and with `-J`, because each host has its own connection to the jump host. Use a lower `--parallel` then.

### Askpass Programs
bssh can ask with a program instead of the terminal, for example when it is started from a desktop or a script. This works as in OpenSSH and covers every question: passwords, server prompts, key passphrases, security key PINs, `AddKeysToAgent ask` and `ControlMaster ask`. The program also shows the notice that a security key waits for a touch.

```bash
SSH_ASKPASS=/usr/bin/ssh-askpass SSH_ASKPASS_REQUIRE=force bssh host uptime < /dev/null
```

| `SSH_ASKPASS_REQUIRE` | With a terminal | Without a terminal |
|---|---|---|
| not set | terminal | program if `DISPLAY` or `WAYLAND_DISPLAY` is set |
| `never` | terminal | nobody is asked |
| `prefer` | program if `DISPLAY` or `WAYLAND_DISPLAY` is set, else terminal | program if one of them is set |
| `force` | program | program |

- Redirected standard input does not matter: a terminal is used if there is one
- If nobody can be asked, a login goes on with the methods that need no question. If it fails, the error names the skipped methods and the reason. A login that succeeds prints nothing about it
- The program gets the question as its only argument and prints the answer. `SSH_ASKPASS_PROMPT` is `confirm` for yes or no questions and `none` for notices
- `BatchMode` asks no question. `--sudo-password` then needs `BSSH_SUDO_PASSWORD`. Only the touch notice is still shown

Differences from OpenSSH:

- A login question, and every confirmation, has a limit of 30 seconds, after which the program is ended. OpenSSH waits without a limit. The up-front questions (`--password`, `--sudo-password`, `bssh-keygen` PINs, `bssh-server hash-password`) have none either
- The program runs in its own session with standard input from `/dev/null`, so it cannot use the terminal. Its process group is ended with SIGTERM, and with SIGKILL one second later, on the time limit, a cancelled login, Ctrl+C, SIGTERM, SIGHUP and exit. When it succeeds, bssh waits until its first line is complete or its output is closed, and then ends the processes it has left behind
- A program that fails gives no answer: the question is cancelled and that login fails, even if other keys or methods are left. OpenSSH continues with an empty answer. A key whose passphrase or PIN nobody can be asked for is only skipped
- An answer longer than 1024 bytes, or one with a NUL byte or invalid UTF-8, is refused instead of cut. More than 64 KiB of output is refused too. Only the first line counts
- Without `SSH_ASKPASS`, the first `ssh-askpass` found in a short list of usual places is used. OpenSSH has one path, set when it is built
- A question of more than 40 lines or 4096 bytes is cut after that and ends with the number of bytes left out, so that a server cannot push the host name out of the window
- `BSSH_PASSWORD` and `BSSH_SUDO_PASSWORD` are removed from the environment of the program, and so is an inherited `SSH_ASKPASS_PROMPT` for plain questions
- The touch notice also respects `never`, ignores an empty `DISPLAY`, and accepts `force` in any case. It makes way while a question is asked and comes back afterwards, no question and no signature waits for it, and it ends after 120 seconds at the latest
- The `ControlMaster ask` question names the host as it was given to bssh. With a terminal, the `AddKeysToAgent ask` and `ControlMaster ask` questions are asked there with `[y/N]`, and only `y` or `yes` means yes

### Examples
```bash
# Use default SSH key (auto-detect)
bssh -H "user@host" "uptime"

# Use specific SSH key (prompts for passphrase if encrypted)
bssh -i ~/.ssh/custom_key --cluster production "df -h"

# Use SSH agent
bssh --use-agent --cluster production "systemctl status"

# Use password authentication
bssh --password -H "user@host" "ls -la"

# Authentication through jump hosts
bssh --use-agent -J bastion.example.com user@internal-server "uptime"
bssh -i ~/.ssh/prod_key -J "jump1,jump2" --cluster production "df -h"
```

### Sudo Password Support

bssh supports automatic sudo password injection for commands that require elevated privileges. When enabled, bssh will:
1. Securely prompt for the sudo password on the terminal, or with an [askpass program](#askpass-programs), before command execution, without a time limit
2. Request a remote terminal for the command, because sudo asks only there. `-T` or `RequestTTY no` turns that off, for `sudo -S`
3. Send the password when sudo asks for it, at most ten times for each host. Input of bssh is not passed on, except for a single host on the local terminal
4. Clear the password from memory after use

```bash
# Basic sudo command (will prompt for sudo password)
bssh --sudo-password --cluster production "sudo apt update"

# Combine with SSH agent authentication
bssh --use-agent --sudo-password --cluster production "sudo systemctl restart nginx"

# Multiple sudo commands in a single session
bssh --sudo-password --cluster production "sudo apt update && sudo apt upgrade -y"

# Sudo with specific SSH key
bssh -i ~/.ssh/admin_key --sudo-password --cluster production "sudo reboot"
```

**Which questions get the password:**

Other programs ask for passwords as well, and some of them send the answer to another host. bssh only sees the text of a question, so it answers these:

- A question with `[sudo]` or `[sudo: ...]`, which is what sudo of most Linux distributions and sudo-rs ask, in any language
- `Password:` alone, as sudo asks on macOS and FreeBSD, but only as often as the command itself contains the word `sudo`, and not on a host whose sudo has asked with `[sudo]`

Every other question about a password, such as `user@host's password:` of a nested ssh, `Password for 'https://...'` of git or `Enter password:` of a database client, gets no answer. bssh then prints one message for the host, and the command waits until its time limit.

A program could still imitate the text of sudo. To make this certain, let the server accept the variable from which sudo takes its question. bssh always offers it to OpenSSH servers, with a random mark, and then only answers questions with this mark:

```
# /etc/ssh/sshd_config on the server
AcceptEnv SUDO_PROMPT
```

If sudo is not recognized:

- A script that calls sudo where it asks `Password:`: start it with `sudo -v && ./script.sh`, or accept `SUDO_PROMPT`
- `sudo -p TEXT` with another text: use a text with `[sudo]` in it. This option wins over `SUDO_PROMPT`, so bssh does not answer such a question at all on a server that accepts the variable
- `passprompt` in sudoers with a text of its own, on a server that does not accept `SUDO_PROMPT`: put `[sudo]` into that text
- A PAM module with a question of its own, for example of Kerberos: set `Defaults passprompt_override` in sudoers

**Environment Variable Alternative:**

For automation scenarios, you can use the `BSSH_SUDO_PASSWORD` environment variable:

```bash
# NOT RECOMMENDED for security reasons
export BSSH_SUDO_PASSWORD="your-password"
bssh --sudo-password --cluster production "sudo apt update"
```

**Security Warnings:**
- Environment variables may be visible in process listings
- Avoid storing passwords in shell history
- The `--sudo-password` option with secure prompt is the recommended approach
- Password is automatically cleared from memory after use using `zeroize`

## Environment Variables

bssh supports configuration via environment variables:

Switches take `1`, `true`, `yes`, `on`, `0`, `false`, `no` and `off` in any letter case. If a number or switch of `BSSH_MAX_JUMP_HOSTS`, `BSSH_MAX_TEMP_OUTPUT_MB`, `BSSH_TUI_LOG_MAX_ENTRIES`, `BSSH_PDSH_COMPAT`, `BSSH_CACHE_*` or `BSSH_ENV_CACHE_*` cannot be read, bssh prints one warning and uses the default.

### Jump Host Configuration

- **`BSSH_MAX_JUMP_HOSTS`**: Maximum number of jump hosts allowed in a chain
  - Default: 10
  - Absolute maximum: 30 (security cap)
  - Invalid or zero values fall back to default
  - Example: `BSSH_MAX_JUMP_HOSTS=20 bssh -J host1,host2,...,host20 target`

### Backend.AI Integration Variables

- **`BACKENDAI_CLUSTER_HOSTS`**: Comma-separated list of all cluster nodes
- **`BACKENDAI_CLUSTER_HOST`**: Current node hostname
- **`BACKENDAI_CLUSTER_ROLE`**: Node role (main/sub)

### SSH Authentication Variables

- **`SSH_AUTH_SOCK`**: SSH agent socket path (Unix-like systems), unless `IdentityAgent` names another one
- **`SSH_ASKPASS`**, **`SSH_ASKPASS_REQUIRE`**: Program that answers questions, and when it is used. See [Askpass Programs](#askpass-programs)

### Output and Log Variables

- **`NO_COLOR`**: If it is set and not empty, the output has no colors, except with `--color always`. `TERM=dumb` does the same
- **`RUST_LOG`**: Filter for the log, for example `RUST_LOG=bssh=debug,russh=trace`. It replaces the level of `-v`
- **`CI`**, **`GITHUB_ACTIONS`**, **`GITLAB_CI`**, **`JENKINS_URL`**, **`TRAVIS`**: If one of them is set, the TUI does not open

### Large Outputs

Without `--stream` and `--output-dir`, bssh shows the output of a host when all hosts are done. Of each host, up to 256 KB of standard output and of standard error wait in memory. More goes to a temporary file in `TMPDIR`, or `/tmp` without it. The file has no name and nobody else can open it, and the system removes it however bssh ends. Small outputs need no file. The TUI shows the last 10 MB of each output and needs no file either. With more than 25 hosts, all outputs share 512 MB, so it keeps less of each, but at least 256 KB.

The file may have 10 GB for all hosts together. None of several hosts stores more than it leaves free for the others, neither of the 10 GB nor on the disk, so one that prints without end takes at most half.

If the file cannot be written or has no more room, the command ends on the hosts that print more. They fail with an error, after what they have printed until then, and bssh ends with 1, whatever the exit codes of the other hosts are. Use `--stream` or `--output-dir` for such outputs. The files of `--output-dir` have no limit, so a command that prints without end fills the disk.

- **`TMPDIR`**: Directory for the temporary file. On many Linux systems, `/tmp` is in memory, so that `TMPDIR=/var/tmp` is the better place for large outputs
- **`BSSH_MAX_TEMP_OUTPUT_MB`**: The most that the temporary file may have for all hosts together, in MB. Default: 10240

### Cache Variables

A run of bssh keeps the ssh_config files and environment variables that it has read, for a short time and only for itself.

- **`BSSH_CACHE_ENABLED`**, **`BSSH_CACHE_SIZE`**, **`BSSH_CACHE_TTL`**: For ssh_config files. Defaults: yes, 100 files, 300 seconds
- **`BSSH_ENV_CACHE_ENABLED`**, **`BSSH_ENV_CACHE_SIZE`**, **`BSSH_ENV_CACHE_TTL`**: For environment variables in paths of ssh_config. Defaults: yes, 50 variables, 30 seconds

### SSH Password Variable

- **`BSSH_PASSWORD`**: SSH password for automated password authentication
  - Used when `--password` is set and `BSSH_PASSWORD` is non-empty; skips the interactive prompt
  - **WARNING**: Not recommended for security reasons
  - Environment variables may be visible in process listings and shell history
  - Use the interactive `--password` prompt instead for security-sensitive operations
  - Example: `BSSH_PASSWORD=secret bssh --password -H "user@host" "uptime"`

### Sudo Password Variable

- **`BSSH_SUDO_PASSWORD`**: Sudo password for automated sudo authentication
  - **WARNING**: Not recommended for security reasons
  - Environment variables may be visible in process listings
  - Use the `--sudo-password` option with secure prompt instead
  - Example: `BSSH_SUDO_PASSWORD=password bssh --sudo-password --cluster prod "sudo apt update"`

## Configuration

### Configuration Priority Order

bssh uses the first of these sources:

1. **CLI specified path** (via `--config` flag). The file has to exist, and no other is used
2. **Backend.AI Environment Variables** (automatic detection), unless `--cluster` names another cluster
3. **Current directory** (`./config.yaml`), only for a cluster of this file that `--cluster` names
4. **XDG config directory** (`$XDG_CONFIG_HOME/bssh/config.yaml`, or `~/.config/bssh/config.yaml` if the variable is not set)

A file that cannot be read or parsed is an error that names it, and no later file is used instead. A file can have at most 16 MiB. No file at all and an empty file are valid.

Nobody asks for `./config.yaml`: it comes with the directory, which can be the copy of a foreign repository, and other programs use this name, too. So these rules apply to it:

- It counts only if `--cluster` names one of its clusters. The run then uses the whole file, with its `defaults` and `interactive`, and no other. All other runs, such as `bssh host`, `bssh -H hosts`, or `--cluster` with a cluster of your own file, take nothing from it. `--config ./config.yaml` uses it for every run.
- If your own file has a cluster of the same name, a warning says which one is used.
- `bssh list` shows the clusters of both files.
- A file belongs to another program if it has none of the keys `defaults`, `clusters` and `interactive`, if one of them has a list or a single value such as `true`, or if the file has several documents. It is skipped, which `-v` shows with the reason.
- If the user has no access to the current directory, as after `sudo -u somebody` in a home directory, the file does not count.
- If the file cannot be read or parsed, it is an error for `list`, and for `--cluster` unless it is clear that the file does not have this cluster.
- The file has to belong to the user or to root, and must not be writable for everybody. For a symbolic link, the owner of the link and the owner and mode of its target count. Any other file with the cluster is skipped with a warning that names the reason, and the next source is used. If the cluster is only in the skipped file, the error says so. `--config ./config.yaml` uses the file regardless. This is needed with `sudo` in the directory of a user, and where files have other owners or modes, as in some containers and on network or Windows drives.

The file in the home or XDG directory is always used. If another user owns it, or everybody can write to it, a warning says so. A file that its group can write to is fine in both places.

A key without a value, such as `defaults:` with only comments below it, counts as missing. `parallel: 0` is an error if the value is used.

Unknown keys give one warning with their lines, and are ignored. Top-level keys that begin with `x-` give none, so they are a place for YAML anchors.

The first of these that has a value sets the port of a node of `--cluster`, and in the same way the user:

1. The entry of the node, as in `user@web3.example.com:2222`
2. The command line: `-p`, `-l`, `-o Port` and `-o User`
3. `port` and `user` of the cluster
4. `port` and `user` of `defaults`
5. ssh_config, for the name that the entry has
6. Port 22 and the local user

`HostName` of ssh_config also applies to the name of the entry. Blocks such as `Host *` count too, so write the port and the user in `config.yaml` if a node must not take them from there. The nodes of Backend.AI keep their user and port.

### Backend.AI Multi-node Session Support

When running inside a Backend.AI multi-node session, bssh automatically detects cluster configuration from environment variables. No manual configuration or cluster specification needed!

Backend.AI environment variables used:
- `BACKENDAI_CLUSTER_HOSTS`: Comma-separated list of all node hostnames
- `BACKENDAI_CLUSTER_HOST`: Current node's hostname  
- `BACKENDAI_CLUSTER_ROLE`: Current node's role (main or sub)

Note: Backend.AI multi-node clusters use SSH port 2200 by default, which is automatically configured. A connection to one node takes the port of the command line or of ssh_config first.

**Automatic Detection:**
When these environment variables are set, bssh automatically creates the cluster `bai_auto` and uses it by default when no `--cluster` or `-H` options are specified. It has all nodes, whether the current one is the main node or not.

Example:
```bash
# Inside Backend.AI multi-node session, just run:
bssh "uptime"  # Automatically executes on all cluster nodes

# Or specify a command explicitly:
bssh "nvidia-smi" # Check GPU status on all nodes

# Interactive mode also works automatically:
bssh interactive  # Opens interactive session with all Backend.AI nodes

# The name of a node connects to this node only, as ssh does:
bssh sub1 hostname

# You can still override with explicit options if needed:
bssh --cluster other-cluster "command"  # Use a different cluster
bssh -H specific-host "command"   # Use specific host
```

**One node or all nodes:** The first word is the only destination if

- it is exactly the name of a node in `BACKENDAI_CLUSTER_HOSTS`,
- it has the form of a host: `user@host`, `host:port`, `ssh://host`, `localhost`, an IP address or a name with a dot, or
- an option is given that only makes sense for one destination: `-W`, `-N`, `-O`, `-M`, `-S PATH`, or `-s` with a destination and a subsystem.

Everything else is a command for all nodes. Put it in quotes if its first word is the name of a node: `bssh "sub1 --option"`. Use `-H` for another host, such as a `Host` entry of ssh_config.

bssh can therefore be the program that other tools start for a connection. `mpirun` looks for it on every node, so install it on all of them:

```bash
mpirun --mca plm_rsh_agent bssh --host main1,sub1 ./program
rsync -a -e bssh data/ sub1:data/
scp -S bssh file sub1:
GIT_SSH_COMMAND=bssh git clone sub1:project.git
```

### Manual Configuration File

Create a configuration file at any of these locations:
- `~/.config/bssh/config.yaml` (user config directory, or `$XDG_CONFIG_HOME/bssh/config.yaml`), for all runs
- `./config.yaml` (current directory), only for its own clusters, as in `bssh --cluster production "uptime"`. The file has to be yours or that of root, and not writable for everybody

Or select a file elsewhere with `--config`.

```yaml
defaults:
  user: admin
  port: 22
  ssh_key: ~/.ssh/id_rsa
  parallel: 10
  timeout: 300  # Command timeout in seconds (0 for unlimited)
  jump_host: bastion.example.com  # Global default jump host (optional)
  server_alive_interval: 30  # SSH keepalive interval in seconds (0 to disable)
  server_alive_count_max: 3  # Max keepalive messages without response

# Global interactive mode settings (optional)
interactive:
  default_mode: multiplex        # single_node or multiplex
  prompt_format: "{host} $ "     # Variables: {node}, {user}, {host}, {pwd}
  history_file: ~/.bssh_history
  show_timestamps: false         # Show timestamps in output
  work_dir: /home/admin          # Initial working directory
  broadcast_prefix: "!all "      # Also sends a line to all nodes, like "!broadcast "
  node_switch_prefix: "!"        # Prefix for special commands
  colors:                        # Colors of the names of nodes in output
    web1.example.com: red        # black, red, green, yellow, blue, magenta, cyan or white,
    web2.example.com: bright_blue  # also with bright_ before it

clusters:
  production:
    nodes:
      - web1.example.com
      - web2.example.com
      - user@web3.example.com:2222
    ssh_key: ~/.ssh/prod_key
    timeout: 600  # Override default timeout for this cluster
    jump_host: prod-bastion.example.com  # Cluster-specific jump host
    # Cluster-specific interactive settings (overrides global)
    interactive:
      default_mode: single_node
      prompt_format: "prod> "
      work_dir: /var/www

  staging:
    nodes:
      - host: staging1.example.com
        port: 2200
        user: deploy
        jump_host: staging-bastion:2222  # Node-specific jump host
      - staging2.example.com
    user: staging_user
    jump_host: ""  # Explicitly disable jump host for this cluster
```

### Jump Host Configuration in config.yaml

The configuration file can give jump hosts at three levels. They apply to commands, interactive mode, `ping`, `upload` and `download`.

**Priority Order** (highest to lowest):
1. **CLI `-J` option**, also `-J none` for direct connections
2. **`ProxyJump` or `ProxyCommand`** that ssh_config or `-o` gives the node, also `ProxyJump none`
3. **Node-level** - Per-node `jump_host` in detailed node config
4. **Cluster-level** - `jump_host` in cluster defaults
5. **Global default** - `jump_host` in top-level defaults, also for hosts given with `-H` or as `bssh host`

**Forms:**

| Value | Meaning |
|-------|---------|
| `bastion`, `user@bastion:2222`, `"user@[2001:db8::22]:22"` | One jump host |
| `first,second` | A chain of jump hosts |
| `"@alias"` or `{ssh_config_host: alias}` | A `Host` of ssh_config with its address, user, port and key |
| `{host: bastion, user: me, port: 2222, ssh_key: ~/.ssh/bastion_key}` | One jump host. Only `host` is required. The key is used for this jump host only |
| `""` or `none` | Direct connection |

**Example:**
```yaml
defaults:
  jump_host: ${BASTION_HOST}  # Environment variables supported

clusters:
  production:
    nodes:
      - host: prod1.internal
      - host: prod2.internal
        jump_host: ""  # Explicitly disable for this node
    jump_host: prod-bastion.example.com

  direct-access:
    nodes:
      - host: direct.example.com
    jump_host: ""  # Empty string disables inheritance
```

**Notes:**
- An empty string (`""`) or `none` disables jump host inheritance at any level. A `jump_host:` without a value inherits
- Environment variables (`${VAR}` or `$VAR`) are expanded in jump_host values, but not in a name of ssh_config
- An environment variable that is not set is an error if the cluster is used, also in `nodes` and `user`
- A `jump_host` that cannot be used, for example because its variable is empty or its port is invalid, is an error that names the node or cluster. bssh connects to no host then. It does not count if `-J` or ssh_config replaces it
- Node-level jump_host requires detailed node syntax (not simple hostname strings)

**Important: Username Handling**

The `user` field in config applies only to **destination nodes**, not to jump hosts. The same is true for `-l` and `-p` on the command line:

```yaml
clusters:
  internal:
    nodes:
      - 192.168.0.100
    user: admin              # Used for destination (192.168.0.100)
    jump_host: bai@bastion   # User 'bai' for bastion (jump host)
```

- **With username in jump_host:** `bai@bastion:4300` → uses "bai" for bastion
- **Without username:** `bastion:4300` → uses the `User` that ssh_config gives `bastion`, else your current local username (like OpenSSH)

If jump host authentication fails due to username mismatch, specify the username explicitly in the `jump_host` field.

## SSH Configuration Support

bssh reads OpenSSH-style configuration through `-F` or the default locations (`~/.ssh/config`, `/etc/ssh/ssh_config`), including certificate authentication and forwarding directives. Runtime support is tracked per keyword; accepted but unimplemented directives emit a warning when they are in effect for a target host or one of its jump hosts, unless the value asks for what bssh does anyway. `GSSAPIAuthentication`, which most Linux distributions enable for all hosts, is only mentioned with `-v`. See the [compatibility status ledger](docs/openssh-compatibility-status.md) for remaining semantic and protocol gaps.

If `/etc/ssh/ssh_config` does not exist, bssh reads `/usr/etc/ssh/ssh_config`, the file of openSUSE. Its relative `Include` paths start at `/etc/ssh` too.

As in OpenSSH, relative `Include` paths start at `~/.ssh` in `~/.ssh/config` and in a file given with `-F`, wherever that file is, and at `/etc/ssh` in `/etc/ssh/ssh_config`. This also applies to the files they include. With several hosts, bssh used to look beside the `-F` file. It prints a warning if a path only matches there.

Each destination and each jump host has its own evaluation of the files, with one host as with several, and the rules of OpenSSH 10.3 apply:

- An `Include` path with a token that depends on the host, such as `conf.d/%h`, loads the file of each host for that host only. A path with an environment variable that is not set, such as `${SITE}/conf`, is an error if the line applies to a host of the run. OpenSSH prints a message and goes on without the file, which could leave out a stricter setting on many hosts at once.
- `Match` knows `all`, `canonical`, `final`, `host`, `originalhost`, `user`, `localuser`, `tagged`, `command`, `sessiontype`, `version`, `localnetwork` and `exec`. `Tag` in ssh_config or `-P` (`--tag`) sets the tag of the destination.
- `Match exec` runs its command in your shell (`$SHELL`), at most once per run for each different command after its tokens are replaced. Pipes and other shell syntax work. bssh refuses commands of more than 8,192 bytes and commands with control characters other than a tab, and it ends a command after 30 seconds. As in OpenSSH, its error messages are shown, or are in the file of `-E`, and its other output is not. A question on the terminal works, but with several hosts, up to 16 different commands run at the same time. With `-f` or `ControlPersist`, the process in the background uses the results that are already there.
- `%j` is the name of the last jump host, without its user and port and without the jump hosts before it, and `%C` contains this name. This is the same in all options, such as `ControlPath`, `UserKnownHostsFile` and `LocalCommand`. As in OpenSSH, `-J a,inner` and `-J user@inner:2222` have the same `ControlPath` with `%C`, so a run can use the connection that the other one opened. **If `inner` is a different machine behind another jump host**, give it another name in ssh_config or use another `ControlPath`.
- `User`, `IdentityFile`, `CertificateFile`, `ForwardAgent` and the socket paths in `LocalForward`, `RemoteForward`, `-L` and `-R` can contain tokens, for example `IdentityFile ~/.ssh/%n`. Each host has its own values. `User` cannot contain `%r` or `%C`. As in OpenSSH, an unknown token is an error before any connection. `${NAME}` in `IdentityFile` and `CertificateFile` is the environment variable `NAME`. If it is not set, this is an error for the hosts that use the line.
- As in OpenSSH, only the first `SetEnv` line that applies counts. It can have several variables, as in `SetEnv A=1 B=2`. A variable that `SendEnv` selects but that has more than 32 KiB is not sent, with a warning.
- `RefuseConnection "text"` ends bssh with this text before any connection if it applies to a host or jump host of the run.
- A directory that a pattern in `Include` matches is skipped, for example with `Include conf.d/*`.
- `Match version` compares with `OpenSSH_10.3p1`. For `Match sessiontype` and `Match command`, `upload` and `download` are a `subsystem` with the command `sftp`, `ping` is an `exec` of `true`, and `interactive` is a `shell`. `network-ping` and `-W` have the type `none`.
- A line that cannot be evaluated ends bssh before the first connection, with the name of the host. Examples are an included file with an error, or a `Match exec` command that is refused, killed or too slow. Any other exit status than 0 means that the block does not apply. A file of more than 16 MiB is an error, too.
- Hosts that `--filter` or `--exclude` leaves out by the name that you gave, or that `config.yaml` has, are not evaluated, so their errors and commands do not matter. See [Lists of hosts](#lists-of-hosts).

Lists such as `Ciphers` and `MACs` may name algorithms that only OpenSSH implements, for example `umac-128-etm@openssh.com`. bssh never offers these, and lists them with `-v`. A list without any algorithm that bssh supports is an error, and so is an unknown name.

### Certificate Authentication Options

These options enable enterprise-grade PKI authentication using SSH certificates:

| Option | Description | Example |
|--------|-------------|---------|
| **CertificateFile** | SSH certificate file for PKI authentication (max 100 files). One that is missing or damaged gives a warning, and the login goes on with the keys | `CertificateFile ~/.ssh/id_rsa-cert.pub` |
| **CASignatureAlgorithms** | CA signature algorithms for certificate validation (max 256) | `CASignatureAlgorithms ssh-ed25519,rsa-sha2-512` |

### Port Forwarding Control Options

These options provide fine-grained control over SSH port forwarding:

| Option | Description | Example |
|--------|-------------|---------|
| **ExitOnForwardFailure** | Terminate connection if port forwarding fails (yes/no) | `ExitOnForwardFailure yes` |
| **PermitRemoteOpen** | Destinations that the users of a remote dynamic forward (`-R` without a target) can reach, all in one line (max 1000). As in OpenSSH, only the first line counts | `PermitRemoteOpen localhost:8080 db.internal:5432` |

### Proxy Options

These options control SSH proxy connection behavior:

| Option | Description | Example |
|--------|-------------|---------|
| **ProxyCommand** | Run a shell command whose stdin/stdout carry the SSH transport; supports `%%`, `%h`, `%k`, `%n`, `%p`, and `%r` | `ProxyCommand nc %h %p` |
| **ProxyUseFdpass** | Request descriptor passing from ProxyCommand (recognized but not supported by bssh) | `ProxyUseFdpass no` |

**ProxyCommand** uses the user's shell so OpenSSH-style quoting, redirection, and pipelines work. `ProxyCommand none` explicitly selects a direct connection. `ProxyCommand` and `ProxyJump` follow OpenSSH's first-obtained ssh_config rule, while command-line `-J` takes precedence over both. As in OpenSSH, `ProxyJump none` and `-J none` only turn off jump hosts, so a `ProxyCommand` that comes later is used. What the command writes to standard error appears while it runs. If it fails, the error names its status and these messages.

Endpoint data for `%h`, `%n`, `%r`, and `%k` is checked before starting any ProxyCommand, including data from CLI arguments, YAML inventory, environment expansion, and library callers. Only values actually substituted into the command are checked; unused fields and escaped literal tokens such as `%%h` are unrestricted. Substituted values must be nonempty and contain only ASCII letters, digits, `.`, `_`, `:`, `@`, or `-`, with no leading `-`. Whitespace, shell substitutions, wildcards, quotes, and non-ASCII characters are rejected even when the template quotes the token. Use ASCII/punycode names and unbracketed IPv6 literals; scoped IPv6 (`%zone`) and raw bracketed literals are unsupported at this boundary. Normal aliases and authored quoting, redirection, and pipelines continue to work. ProxyCommand templates (including nested shells or `eval`) remain trusted executable code; endpoint data must never be used as code deliberately by a template.

`%h`, `%n`, `%r`, `%k`의 값은 CLI, YAML, 환경 변수 및 라이브러리 입력 경로 모두에서 ProxyCommand 실행 전에 검증됩니다. 실제로 치환되는 값만 검증하며 사용하지 않는 필드와 `%%h` 같은 리터럴 토큰은 제한하지 않습니다. 비어 있지 않은 ASCII 영문자·숫자와 `.`, `_`, `:`, `@`, `-`만 허용하며 첫 문자는 `-`일 수 없습니다. 공백, 셸 치환, 와일드카드 및 비ASCII 문자는 따옴표 안에서도 거부됩니다. IPv6는 대괄호와 영역 식별자 없이 사용하고 국제화 호스트명은 punycode를 사용하세요. 별칭과 명령에 직접 작성한 인용·리다이렉션·파이프라인은 계속 지원됩니다. 명령 템플릿 자체는 신뢰할 수 있는 코드여야 합니다.

*Note: `ProxyUseFdpass yes` is rejected with an actionable error before the command starts. Use a streaming ProxyCommand without `-F`, or set `ProxyUseFdpass no`.*

### Command Execution and Automation Options

These options enable powerful automation workflows and command execution features:

| Option | Description | Example |
|--------|-------------|---------|
| **PermitLocalCommand** | Allow local command execution after connection (yes/no, default: no) | `PermitLocalCommand yes` |
| **LocalCommand** | Execute local command after successful connection. If it fails, bssh prints a warning and goes on (supports tokens such as %h, %H, %n, %p, %r, %u) | `LocalCommand rsync -av ~/project/ %h:~/project/` |
| **RemoteCommand** | Execute command on remote host instead of shell. With `-H` or `--cluster` and no command, each host runs its own one, and all hosts need one | `RemoteCommand tmux attach -t dev \|\| tmux new -s dev` |
| **KnownHostsCommand** | Command to fetch host keys dynamically (supports tokens) | `KnownHostsCommand /usr/local/bin/fetch-host-key %H` |
| **ForkAfterAuthentication** | Fork to background after authentication (yes/no) | `ForkAfterAuthentication yes` |
| **SessionType** | Session type: none/subsystem/default | `SessionType none` |
| **StdinNull** | Redirect stdin from /dev/null (yes/no) | `StdinNull yes` |

**Token Substitution:**
LocalCommand and KnownHostsCommand support the following tokens:
- `%h` - Remote hostname, after `HostName` of ssh_config
- `%n` - Hostname as given on the command line
- `%p` - Remote port
- `%r` - Remote username
- `%u` - Local username
- `%C`, `%d`, `%i`, `%j`, `%k`, `%L`, `%l` - As in OpenSSH
- `%%` - Literal percent sign

`%T` exists only in LocalCommand, and `%H`, the name that is looked up in known_hosts, only in KnownHostsCommand.

### Host Key Verification & Security Options

These options provide enhanced security and host key management features:

| Option | Description | Example |
|--------|-------------|---------|
| **StrictHostKeyChecking** | How to check host keys, for each host (yes/ask/accept-new/no, default: accept-new). See [How host keys are checked](#how-host-keys-are-checked) | `StrictHostKeyChecking yes` |
| **HashKnownHosts** | Hash hostnames in known_hosts file for security (yes/no, default: no) | `HashKnownHosts yes` |
| **CheckHostIP** | Check host IP address in known_hosts (yes/no, default: no) | `CheckHostIP no` |
| **HostKeyAlias** | Alias for host key lookup in known_hosts. `-o HostKeyAlias` applies to the destination only; a jump host uses the alias of its own `Host` block | `HostKeyAlias lb.example.com` |
| **VerifyHostKeyDNS** | Verify host keys using DNS SSHFP records (yes/no/ask, default: no) | `VerifyHostKeyDNS ask` |
| **UpdateHostKeys** | Accept updated host keys from server (yes/no, default: no). bssh cannot ask, so `ask` rejects them with a warning | `UpdateHostKeys yes` |

#### How host keys are checked

| Mode | Unknown host | Changed key |
|------|--------------|-------------|
| `yes`, `true` | refused | refused |
| `ask` | bssh asks. After a yes, the key is stored in known_hosts and accepted | refused |
| `accept-new` | key is stored in known_hosts, then accepted | refused |
| `no`, `off`, `false` | key is stored in known_hosts if possible, and accepted | accepted with [limits](#a-changed-key-with-stricthostkeychecking-no), but not stored |

A key with a matching `@revoked` line is refused in every mode.

The flag also takes `tofu` for `accept-new`. The first of these that is set decides:

1. `--strict-host-key-checking MODE`, for all hosts
2. `-o StrictHostKeyChecking=MODE`, for all destinations, and for jump hosts only with `yes`, or with `ask` unless ssh_config has `yes` for them
3. `StrictHostKeyChecking` in the first `Host` or `Match` block of ssh_config that applies to the host and sets it
4. `accept-new`

This is the same for one host and for several, with `-H`, `--cluster`, in pdsh mode and for file transfers, so hosts in one run can have different modes. With `yes`, add the keys of all hosts to known_hosts before the run. **`no` turns off the protection against a man in the middle**, also with several hosts.

Each jump host has its own mode from this list, also with one destination. The mode that ssh_config gives the destination does not apply to its jump hosts, so with `StrictHostKeyChecking yes` or `ask` only in the block of the destination, a new key of a jump host is stored and accepted. bssh prints a warning when this happens. Use `Host *`, a block for the jump host or `--strict-host-key-checking=yes` to refuse it. `-o UserKnownHostsFile` and `-o GlobalKnownHostsFile` are for the destination only too, so set them in a `Host` block of the jump host if its key is in another file.

Any other value is an error, and so are a line that bssh cannot parse and a file that it cannot read. bssh then ends before it connects to a host, and names the file and the line. This also applies to `~/.ssh/config`, `/etc/ssh/ssh_config` and the files they include. OpenSSH silently skips a default file that it cannot open, but bssh does not, because the file may contain `StrictHostKeyChecking yes`. A file that does not exist is not an error.

If the key of a new host cannot be stored, the result depends on the mode. This is so if the known_hosts file, its directory or the lock file `known_hosts.lock` next to it cannot be written, for example in a read-only home directory or on a full disk, or if another program does not unlock the lock file:

- With `ask` and `accept-new`, **the host is refused**, because its key would be new again each time, and any key would be accepted. Set `UserKnownHostsFile` to a file that can be written, or add the key to a known_hosts file beforehand. bssh waits up to 25 seconds for the lock file, or 5/6 of `ConnectTimeout` if that is less.
- With `no`, bssh prints one warning for the whole run and goes on, as OpenSSH does. It waits up to 3 seconds for the lock file.

`UserKnownHostsFile /dev/null` or `none` stores no key on purpose. bssh adds new lines at the end of the file, so it stays the same file for links to it, and keeps its owner and access rights.

#### The question of `ask`

```
The authenticity of host '[node1.example.com]:2222' (192.0.2.1) can't be established.
ED25519 key fingerprint is: SHA256:...
Are you sure you want to continue connecting (yes/no/[fingerprint])?
```

- Answer `yes`, or paste the fingerprint from a trusted source, and bssh compares it. `no`, an empty answer and no answer within 120 seconds refuse the host.
- bssh ends the connection before it asks and connects again after a yes, so the server and `ConnectTimeout` do not limit the time for the answer. The answer is for one key: if the server has another one then, the host is refused.
- With several hosts, bssh asks about one after the other. An answer counts for the whole run, so a jump host that many hosts share is asked about once. Jump hosts in a chain are asked about one by one.
- bssh asks on the terminal, or with the program of `SSH_ASKPASS`, as for a password. **If nobody can be asked, a new host is refused**: without a terminal and `SSH_ASKPASS`, and with `BatchMode yes`. For scripts, add the keys to known_hosts beforehand or use `accept-new`.
- A key that is new in the middle of a connection, when both sides exchange keys again, ends the connection.

#### A changed key with `StrictHostKeyChecking no`

If known_hosts has another key for the host, bssh prints a warning and goes on, but as in OpenSSH, someone in between must not get anything of value. If the keys of many hosts have changed, the first one gets the long warning, nine more one line each, and `-v` shows the others.

- Password and keyboard-interactive authentication are off. Only keys and the agent can log in.
- `--sudo-password` does not send the password, and the command fails.
- `-A` and `ForwardAgent` do not forward the agent, and `-L`, `-R` and `-D` forward nothing. With `ExitOnForwardFailure yes`, the host is refused.
- **A jump host is refused**, because it is only good for forwarding. To go on, set `ExitOnForwardFailure no` in a block of ssh_config that matches the jump host. The value for the destination does not count. If only a file of `-o UserKnownHostsFile` or `-o GlobalKnownHostsFile` has another key, the jump host is used, but gets no password.

Better remove the old line from known_hosts, if the change is right.

#### Small RSA keys

`RequiredRSASize` is the smallest RSA key in bits that bssh accepts from a host and offers for a login, as in OpenSSH. The default is 1024. A lower value has no effect. Many Linux distributions set 2048 for all hosts, in `/etc/ssh/ssh_config.d` or their crypto policy. Other key types have no limit.

- **Host keys:** A smaller key is refused in every mode, also with `StrictHostKeyChecking no` and if known_hosts has it. The same applies to the key in a host certificate. The best remedy is a new host key on the server. If the server has another key already, but known_hosts has only the small one, bssh still asks for an RSA key, as OpenSSH does. Remove the old line then, and check the new key as for a new host. `UpdateHostKeys` does not add a small key, and removes one that is stored, like any key that the host does not have anymore.
- **User keys:** A smaller key is not offered, whether it comes from a file, a certificate or the agent. For a file, bssh prints one message for the whole run, and goes on with the other keys and methods. Keys of the agent are named only if the login fails, or with `-vv`.
- **Certificate authorities:** Their keys need 1024 bits, whatever the setting is.
- **Other sizes:** bssh can only check host keys from 1024 to 8192 bits. A host key outside this range ends the connection with `Wrong server signature`, and the message names the range. OpenSSH takes up to 16384 bits.

```
Bad server host key of '[10.0.0.5]:2222': Invalid key length (RSA, 1024 bits, RequiredRSASize is 2048)
load pubkey "/home/user/.ssh/id_rsa": Invalid key length (RSA, 1024 bits, RequiredRSASize is 2048)
```

To reach an old host that cannot get a new key, lower the limit for this host only, in `~/.ssh/config`, which is read before the files of the system:

```ssh-config
Host old-switch
    RequiredRSASize 1024
```

Each host and jump host has its own value. `-o RequiredRSASize=...` means the destination, and a jump host uses it only if it is stricter.

#### How known_hosts files are read

bssh reads known_hosts files with the rules of OpenSSH, for destinations, jump hosts, `CheckHostIP`, `UpdateHostKeys` and the output of `KnownHostsCommand`:

- **Files:** `~/.ssh/known_hosts` and `~/.ssh/known_hosts2`, then `/etc/ssh/ssh_known_hosts` and `/etc/ssh/ssh_known_hosts2`. `UserKnownHostsFile` replaces the first two, and `GlobalKnownHostsFile` the last two. All files count as one list. New keys go to the first user file.
- **Paths:** `~`, percent tokens such as `%h` and environment variables such as `${NAME}` have their values. A path in `UserKnownHostsFile`, `GlobalKnownHostsFile` or `RevokedHostKeys` with a variable that is not set is an error before the first connection, if the option applies to a host or jump host of the run. So are a token that does not exist and `~name`, the home directory of another user.
- **Lines:** an optional marker (`@cert-authority` or `@revoked`), a list of names, the type of the key, the key and an optional comment, separated by any number of spaces and tabs. Blanks may come before the first field, and lines may end with CRLF. Letter case does not matter in names.
- **Names:** a list separated by commas. `*` matches any text and `?` one character. A name with `!` in front excludes hosts. Names may be hashed, as with `HashKnownHosts yes`.
- **Ports:** a host with another port than 22 is `[host]:port`, also for patterns: `[*.example.com]:2222` matches `[a.example.com]:2222`, but `*.example.com` does not. If no line has this name, a line for `host` without the port counts if it has the key.

| Lines for the host | Result |
|---|---|
| a `@revoked` line has the key | refused |
| a line has the key | accepted, nothing is stored |
| only other keys, also of another type | changed key |
| only keys that cannot be read: invalid, of another type than the line says, or of a type that bssh does not support | as a changed key. The message names the file and the line |
| none | unknown host |

A line with a key that cannot be read gives a warning if the host has another line with a readable key. A `@revoked` line may have a host certificate instead of a key, and then counts for the key in it. In every other line, a certificate is a key that cannot be read.

If a file exists but cannot be read, is not a regular file, or is larger than 256 MiB, it can have another key for the host. So the host is refused with `yes`, `ask` and `accept-new`. With `StrictHostKeyChecking no`, bssh goes on without the file, as OpenSSH does, and prints one warning for the whole run with the path and the reason. A host that only this file has is a new one then, so it can get a password. The other files count as always: a host with another key there gets the [limits](#a-changed-key-with-stricthostkeychecking-no), and a `@revoked` key is refused. bssh does not write to such a file. The two default files in `/etc/ssh` are ignored in every mode, and `-v` shows it. A file of `RevokedHostKeys` that cannot be read refuses every host in every mode.

These differences from OpenSSH are intended:

- A `@revoked` line for `host` counts for all its ports, and names with `!` do not limit it.
- A tab may follow a marker, also if there are spaces later in the line.
- A hashed name may be one of several names, and a pattern may be longer than 1023 characters.
- A host that only has keys that cannot be read is not an unknown host.
- `CheckHostIP` also applies to loopback addresses, but does nothing with `HostKeyAlias`. As in OpenSSH, it also does nothing for a host behind a jump host or `ProxyCommand`, because only that one knows the address. The key counts for the name.
- If no line has `[host]:port`, bssh asks the server first for the types of the keys that `host` without the port has.
- A host certificate of an authority that no line trusts is worth as much as its key: it is refused if `[host]:port` has only other keys, also if `host` without the port has this one. A certificate that is not valid is refused if its authority is trusted, except with `StrictHostKeyChecking no`.

bssh asks a server for its host certificate first. If the host has no `@cert-authority` line, but a key of another type, bssh only asks for certificates of the known types, so that the known key can be compared.

### Additional Authentication Options

These options provide fine-grained control over authentication behavior:

| Option | Description | Example |
|--------|-------------|---------|
| **NumberOfPasswordPrompts** | Attempts for password and for keyboard-interactive authentication, and for the passphrase of each key, counted separately (1-10, default: 3) | `NumberOfPasswordPrompts 1` |
| **KbdInteractiveAuthentication** | Answer the server's own prompts, such as one-time codes, on the terminal (yes/no, default: yes; `ChallengeResponseAuthentication` is an alias) | `KbdInteractiveAuthentication no` |

### Network & Connection Options

These options control network-level connection behavior:

| Option | Description | Example |
|--------|-------------|---------|
| **BindInterface** | Bind connection to specific network interface | `BindInterface tun0` |
| **IPQoS** | Set IP QoS/DSCP values for sessions with a terminal and for everything else (default: `ef cs0`). The older `lowdelay`, `throughput` and `reliability` change nothing, as in OpenSSH | `IPQoS af21 cs1` |
| **RekeyLimit** | Control SSH session key renegotiation (data time) | `RekeyLimit 1G 1h` |

### Options Without Effect

bssh knows these keywords of OpenSSH, of its older versions and of the packages of distributions, but does not implement them. `bssh -G` prints them as given. If the value asks for something that bssh does not do, a warning says so.

- **X11**: `ForwardX11`, `ForwardX11Timeout`, `ForwardX11Trusted`, `XAuthLocation`
- **Host-based and GSSAPI authentication**: `HostbasedAuthentication`, `HostbasedAcceptedAlgorithms` (also `HostbasedKeyTypes`), `EnableSSHKeysign`, `GSSAPIAuthentication`, `GSSAPIDelegateCredentials`, `GSSAPIKeyExchange`, `GSSAPIKexAlgorithms`, `GSSAPIClientIdentity`, `GSSAPIServerIdentity`, `GSSAPIRenewalForcesRekey`, `GSSAPITrustDns`
- **Host keys and names**: `NoHostAuthenticationForLocalhost`, `VisualHostKey`, `FingerprintHash` (fingerprints are SHA256), `WarnWeakCrypto`, `GlobalKnownHostsFile2`, `UserKnownHostsFile2`, `UseBlacklistedKeys`, `CanonicalizeHostname`, `CanonicalDomains`, `CanonicalizeFallbackLocal`, `CanonicalizeMaxDots`, `CanonicalizePermittedCNAMEs`
- **Forwarding and tunnels**: `GatewayPorts` (name the address in the forwarding instead, as in `-L 0.0.0.0:8080:web:80`), `StreamLocalBindMask`, `StreamLocalBindUnlink`, `Tunnel`, `TunnelDevice`
- **Session and log**: `ChannelTimeout`, `EnableEscapeCommandline`, `ObscureKeystrokeTiming`, `LogVerbose`, `SyslogFacility`, `AppleMultiPath`
- **Obsolete**: `Cipher`, `FallBackToRsh`, `Protocol` (always 2), `ProtocolKeepAlives`, `RhostsAuthentication`, `SetupTimeOut`, `UsePrivilegedPort`, `UseRoaming`, `UseRsh`

### Authentication and Security Management Options

These options provide essential authentication management, security enforcement, and user convenience features:

| Option | Description | Example |
|--------|-------------|---------|
| **IdentitiesOnly** | Only use identity files specified in config, ignore SSH agent (yes/no) | `IdentitiesOnly yes` |
| **IdentityAgent** | The agent to use: the path of its socket, `$VAR`, `SSH_AUTH_SOCK` or `none`. See [SSH Agent](#ssh-agent) | `IdentityAgent ~/.agents/work.sock` |
| **AddKeysToAgent** | Add a key read from a file to the SSH agent once the server accepts it (yes/no/ask/confirm, a lifetime such as `1h`, or `confirm 1h`; default: no) | `AddKeysToAgent yes` |
| **UseKeychain** | **[macOS only]** Use macOS Keychain for SSH key passphrases (yes/no) | `UseKeychain yes` |
| **IgnoreUnknown** | Silently skip later unknown options matching a pattern list | `IgnoreUnknown UseKeychain` |
| **PubkeyAcceptedAlgorithms** | Restrict allowed public key algorithms (max 256) | `PubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512` |
| **RequiredRSASize** | Smallest RSA key in bits for host keys and user keys (default: 1024, which is also the least that applies). See [Small RSA keys](#small-rsa-keys) | `RequiredRSASize 2048` |

**Key Benefits:**
- **IdentitiesOnly**: Solves multi-account authentication conflicts
- **AddKeysToAgent**: Eliminates manual ssh-add commands. A key the agent already holds is used from the agent, so bssh asks for the passphrase of an encrypted key once, also with many hosts at the same time. If the agent refuses to sign, for example because you declined a `confirm` question, or does not answer within 30 seconds, bssh does not use the key file instead. The key goes to the agent of `IdentityAgent`; `sk-*` keys are not added, and added keys have an empty comment
- **UseKeychain**: Seamlessly integrates with macOS Keychain for passphrase management (Apple-specific OpenSSH extension)
- **PubkeyAcceptedAlgorithms**: Enforces security policies

**Platform Notes:**
- **UseKeychain** is an Apple-specific patch to OpenSSH and only available on macOS
- Fully integrated with macOS Keychain via Security Framework for secure passphrase storage and retrieval
- Passphrases are stored only after they successfully decrypt the private key and are retrieved from Keychain on subsequent connections
- bssh stores passphrases in its own `bssh-ssh-key-passphrase` Keychain service. Apple's `/usr/bin/ssh` uses an entitlement-protected access group, so entries created by `ssh-add --apple-use-keychain` cannot be read directly by third-party binaries and the first bssh connection may still prompt once.
- For cross-platform configurations, use `IgnoreUnknown UseKeychain` to prevent errors on non-macOS systems

### SSH Config Examples

#### Certificate-based Authentication

```ssh-config
# ~/.ssh/config

# Production servers with certificate authentication
Host *.prod.example.com
    User admin
    CertificateFile ~/.ssh/prod-user-cert.pub
    CertificateFile ~/.ssh/prod-host-cert.pub
    CASignatureAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
```

#### Strict Port Forwarding Control

```ssh-config
# Secure hosts with restricted port forwarding
Host *.secure.prod.example.com
    ExitOnForwardFailure yes
    PermitRemoteOpen localhost:8080 db.internal:5432 cache.internal:6379
```

#### Proxy Connection Optimization

```ssh-config
# HTTP CONNECT proxy
Host internal-server
    ProxyCommand nc -X connect -x proxy.example.com:1080 %h %p

# SOCKS proxy with netcat
Host *.internal.example.com
    ProxyCommand nc -x socks.example.com:1080 %h %p
```

#### Command Execution and Automation

```ssh-config
# Development server with automatic file synchronization
Host dev-server
    User developer
    PermitLocalCommand yes
    LocalCommand rsync -av ~/project/ %h:~/project/

# Auto-attach to tmux session on connection
Host project-server
    RemoteCommand tmux attach -t project || tmux new -s project
    RequestTTY yes

# Cloud instances with dynamic host key fetching
Host *.cloud.example.com
    KnownHostsCommand /usr/local/bin/fetch-cloud-key %H
    StrictHostKeyChecking accept-new

# Background SSH tunnel for port forwarding
Host tunnel
    ForkAfterAuthentication yes
    SessionType none
    LocalForward 8080 internal-server:80
    StdinNull yes
```

#### Host Key Verification, Authentication, and Network Options

```ssh-config
# Local development environment
Host localhost 127.0.0.1 ::1
    NumberOfPasswordPrompts 1

# Security-hardened configuration with host key protection
Host *.secure.example.com
    HashKnownHosts yes
    VerifyHostKeyDNS ask
    UpdateHostKeys yes
    CheckHostIP no

# Load-balanced service with shared host key
Host lb-node-*
    HostKeyAlias lb.example.com

# Multi-homed host with specific interface binding
Host vpn-only
    BindInterface tun0
    IPQoS af21 cs1

# High-security session with frequent rekeying
Host sensitive-data
    RekeyLimit 500M 30m
```

#### Authentication and Security Best Practices

```ssh-config
# Multi-account setup - prevent agent key conflicts
Host work
    HostName work.example.com
    IdentityFile ~/.ssh/work_rsa
    IdentitiesOnly yes

Host personal
    HostName github.com
    User git
    IdentityFile ~/.ssh/personal_ed25519
    IdentitiesOnly yes

# Auto-add keys to SSH agent for convenience
Host *
    AddKeysToAgent yes

# macOS-specific: Use Keychain for SSH key passphrases
# For cross-platform configs, add IgnoreUnknown to prevent errors on non-macOS systems
Host *
    IgnoreUnknown UseKeychain
    UseKeychain yes

# Security-hardened production servers
Host *.prod.example.com
    # Only allow modern, secure algorithms
    PubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
    # Enforce strong RSA keys
    RequiredRSASize 2048

# Legacy system compatibility
Host legacy.example.com
    # Allow older RSA keys
    RequiredRSASize 1024
```

#### Complete Example with Include and Match

```ssh-config
# Base security settings
Host *
    ExitOnForwardFailure no
    PermitLocalCommand no

# Production certificate configuration
Host *.prod.example.com
    CertificateFile ~/.ssh/prod-cert.pub
    CASignatureAlgorithms ssh-ed25519,rsa-sha2-512

# Match directive for secure hosts
Match host *.secure.prod.example.com
    ExitOnForwardFailure yes
    PermitRemoteOpen localhost:8080

# Development hosts with automation
Match host *.dev.example.com
    PermitLocalCommand yes
    LocalCommand notify-send "Connected to %h"

# Specific host overrides
Host web.secure.prod.example.com
    User webadmin
    Port 443
    CertificateFile ~/.ssh/web-specific-cert.pub
```

### Using SSH Config with bssh

A line or a `-o` option with more values than OpenSSH allows is an error that names the keyword and the place, for example `HostName a b`. A value with spaces needs quotes, and the entries of a list such as `Ciphers` are separated by commas without spaces. An empty value such as `User ""` is an error too, except for keywords where OpenSSH allows it. `LocalForward` and `RemoteForward` take the listener and the target as two words, as in `LocalForward 8080 internal-server:80`. Only `RemoteForward` may leave out the target, which makes it a dynamic forward.

`bssh -G host` prints the values in effect for a host. What is not set has the value that bssh uses, for example `connecttimeout 30`. The settings of `config.yaml` are not included. `-G` can be added to the command line of a run on one host: options such as `--connect-timeout` show in the output, and those without a counterpart in ssh_config, such as `--timeout`, change nothing there. `-H`, `--cluster`, `--filter`, `--exclude` and `--config` cannot be combined with it.

```bash
# Use default SSH config (~/.ssh/config)
bssh user@host.prod.example.com

# Use custom SSH config file
bssh -F ~/custom-ssh-config user@host.prod.example.com

# SSH config works with cluster operations
bssh --cluster production "uptime"

# Each cluster node uses the Host and Match blocks that apply to it
bssh -F ~/.ssh/prod-config --cluster production upload app.tar.gz /opt/
```

## Command-Line Options

```
Options:
  -H, --hosts <HOSTS>                     Comma-separated list of hosts (user@host:port format, ranges, ^file)
  -C                                      Enable SSH compression (zlib@openssh.com, after the login)
  -f                                      Go to background after authentication; the output still appears
  --cluster <CLUSTER>                     Cluster name from configuration file
  --filter <PATTERN>                      Use only these hosts, by name or address (comma-separated, wildcards like 'web*', ranges, ^file)
  --exclude <HOSTS>                       Exclude hosts from target list by name or address (comma-separated, wildcards, ranges, ^file)
  --config <FILE>                         Configuration file to use, and no other
  -l, --login <USER>                      User to log in as on the remote hosts, not on jump hosts
  -i, --identity <IDENTITY>               SSH private key file path, also with ~ (prompts for passphrase if encrypted)
  -p, --port <PORT>                       Port of the remote hosts, not of jump hosts
  -o, --option <OPTION>                   Option in the format of ssh_config, such as -o Compression=yes
  -F, --ssh-config <FILE>                 ssh_config file to use instead of the default ones
  -P, --tag <TAG>                         Tag for Match tagged in ssh_config
  -c, --cipher <CIPHERS>                  Ciphers, separated by commas
  -m, --macs <MACS>                       MAC algorithms, separated by commas
  -A                                      Enable authentication-agent forwarding
  --use-agent                             Use SSH agent for authentication (Unix/Linux/macOS only)
  --password                              Use password authentication (will prompt for password)
  -S, --control-path <CONTROL_PATH>       Multiplexing control socket path
  -M, --control-master                    Become the master of a shared connection (twice: confirm each use)
  -O, --control-command <COMMAND>         Command for the master: check, forward, cancel, exit, stop, proxy, conninfo, channels
  -e, --escape-char <CHAR>                Escape character of sessions with a remote terminal, or none [default: ~]
  --sudo-password                         Prompt for sudo password to auto-respond to sudo prompts
  -N                                      Do not execute a remote command
  -n, --stdin-null                        Read standard input from /dev/null
  -s, --subsystem                         The command is the name of a subsystem
  -t, --tty                               Request a remote terminal
  -T, --no-tty                            Do not request a remote terminal
  -x, --no-x11                            Disable X11 forwarding (bssh never forwards X11)
  -2                                      Use version 2 of the protocol (always so)
  -k                                      Disable GSSAPI credential delegation
  -b <BIND_ADDRESS>                       Bind to a local source address
  -4, --ipv4                              Use IPv4 addresses only
  -6, --ipv6                              Use IPv6 addresses only
  -J, --jump-host <JUMP_HOSTS>            Jump hosts: [user@]host[:port],... (else ssh_config, else local user and port 22)
  -L, --local-forward <SPEC>              Local port forwarding [bind_address:]port:host:hostport
  -R, --remote-forward <SPEC>             Remote port forwarding [bind_address:]port:host:hostport
  -D, --dynamic-forward <SPEC>            Dynamic port forwarding (SOCKS) [bind_address:]port[/version]
  -W, --stdio-forward <HOST:PORT>         Connect standard input and output to a port that the server can reach
  --strict-host-key-checking <MODE>       Host key checking mode for all hosts (yes/ask/accept-new/no) [default: -o, then ssh_config, then accept-new]
  --parallel <PARALLEL>                   Maximum parallel connections [default: 10]
  --timeout <TIMEOUT>                     Command timeout in seconds (0 for unlimited) [default: 300, none with -t at a local terminal or a shared connection]
  --connect-timeout <SECONDS>             SSH connection timeout in seconds (default: ssh_config ConnectTimeout, else 30)
  --server-alive-interval <SECONDS>       SSH keepalive interval in seconds (0 to disable) [default: 30]
  --server-alive-count-max <COUNT>        Max keepalive messages without response [default: 3]
  --output-dir <OUTPUT_DIR>               Output directory for command results
  --stream                                Print output as it arrives, each line with its host, also in a pipe
  --no-prefix                             Disable hostname prefix in output
  --color <WHEN>                          Color the output: auto, always or never [default: auto]
  --fail-fast                             Stop on the first failed node
  --any-failure                           Return the largest exit code of all nodes
  --require-all-success                   Return 0 only if all nodes succeeded, else 1
  --check-all-nodes                       Return the exit code of the main rank, or 1 if only other nodes failed
  --batch                                 Terminate all jobs on the first Ctrl+C
  --pdsh-compat                           Take the options of pdsh
  -G                                      Print the ssh_config values in effect for a host and exit
  -Q, --query <QUERY>                     List supported algorithms (-Q help shows the queries)
  -E <FILE>                               Append messages and the log to a file
  -q, --quiet                             Print only errors and the output of the hosts
  -v, --verbose                           Increase verbosity (-v, -vv, -vvv)
  -h, --help                              Print help
  -V, --version                           Print version
```

## Examples

### Backend.AI Multi-node Session
```bash
# Inside Backend.AI session - automatic cluster detection
bssh "hostname"  # Shows hostnames of all nodes
bssh "nvidia-smi --query-gpu=name,memory.total --format=csv"  # GPU info
bssh "python train.py --distributed"  # Run distributed training
```

### Run system updates
```bash
bssh --cluster production "sudo apt update && sudo apt upgrade -y"
```

### Check disk usage
```bash
bssh -H "server1,server2,server3" "df -h | grep -E '^/dev/'"
```

### Restart services
```bash
bssh --cluster webservers "sudo systemctl restart nginx"
```

### Collect logs
```bash
bssh --cluster production --output-dir ./logs "tail -n 100 /var/log/syslog"
```

### Long-running commands with timeout
```bash
# Set 30 minute timeout for backup operations
bssh --cluster production --timeout 1800 "backup-database.sh"

# No timeout for data migration (may take hours)
bssh --cluster production --timeout 0 "migrate-data.sh"

# Quick health check with 5 second timeout
bssh --cluster monitoring --timeout 5 "health-check.sh"
```

### Interactive Mode

Start an interactive shell session on cluster nodes:

```bash
# Interactive session on all nodes (multiplex mode - default)
bssh --cluster production interactive

# Interactive session on a single node
bssh --cluster production interactive --single-node

# Custom prompt format
bssh -H server1,server2 interactive --prompt-format "{user}@{host}> "

# Set initial working directory
bssh --cluster staging interactive --work-dir /var/www

# Interactive mode with keepalive for long-running sessions (e.g., tmux)
bssh --cluster production --server-alive-interval 30 --server-alive-count-max 5 interactive
```

The shells use the ssh_config options of each host, such as `SendEnv`, `SetEnv`, `ForwardAgent` and `LocalCommand`, as `bssh host` does. `RemoteCommand`, `SessionType`, `RequestTTY` and `StdinNull` do not apply to them.

#### Interactive Mode Configuration

Interactive mode can be configured in your `config.yaml` file with both global and per-cluster settings. CLI arguments always override configuration file settings.

**Global Configuration** (applies to all clusters unless overridden):
```yaml
interactive:
  default_mode: multiplex        # or single_node
  prompt_format: "{host} $ "
  history_file: ~/.bssh_history
  show_timestamps: true          # Add timestamps to output
  work_dir: /home/user
  broadcast_prefix: "!all "      # Second name for "!broadcast "
  node_switch_prefix: "!"        # Custom prefix for special commands
```

**Per-Cluster Configuration** (overrides global settings):
```yaml
clusters:
  production:
    nodes:
      - prod1.example.com
    interactive:
      default_mode: single_node  # Different mode for this cluster
      prompt_format: "PROD> "
      work_dir: /var/app
```

**Configuration Priority**:
1. CLI arguments (highest priority)
2. Cluster-specific configuration
3. Global configuration
4. Built-in defaults

A cluster only overrides the settings that its `interactive` block has.

The prompt format is for the lines that bssh reads. `{node}` is the user and the host, and `{pwd}` is the directory of the remote shell, also after `cd`. With several hosts, a variable shows the different values of the active ones, at most three of them, and the prompt replaces the indicators of the nodes. Control characters and invisible characters in the values are escaped. The format can have colors, such as `"\e[32m{host}\e[0m> "` in `config.yaml`, and line breaks, and its other control characters are escaped. With one host at a terminal, the remote shell shows its own prompt.

Only the remote shell knows its directory. For a prompt with `{pwd}`, bssh therefore sends `pwd` to each shell at the start and after each line that starts with `cd`. Without `{pwd}` in the prompt, and with redirected input, it sends only your lines. The built-in prompt has `{pwd}` for one host and not for several. If a menu or another program that is no shell reads the lines of one host, as with a forced command, give a format without it, such as `bssh -T -H host interactive --prompt-format "{host}> "`.

For `work_dir` and `--work-dir`, bssh sends a `cd` to each shell as its first line. The shell replaces `~` at the start and variables such as `$USER`, and every other character is a part of the name, also spaces and quotes. A name with control characters is an error. A program that runs instead of a shell, or a login script that reads input, gets the line as if it was typed.

With one host, `bssh interactive` is a session like that of `bssh host`: every key goes to the remote shell, and the session ends with it. With several hosts, also at a terminal, bssh reads whole lines and sends each one to all active hosts. `exit` or Ctrl+D ends the session, and so does the end of all remote shells.

The exit code of a session with several hosts is 0 if the user leaves, that of the shell of the main rank if all shells have ended, and 255 if no host can be connected or all connections are lost. With one host, it is that of the remote shell, or 255 if a signal ended it. SIGINT from another program ends the session with 130.

In a session that reads whole lines, Ctrl+C removes the line that you type. The remote shells have no terminal there, so most of them cannot be interrupted without ending: `a; b` would otherwise go on with `b`. Without a line to remove, bssh therefore asks for a second press within one second. That ends the remote shells of all active hosts together with what they run, also if they only wait for input, and the session goes on with the other hosts. bssh sends the servers a `signal` request for this and types nothing into the shells. It needs OpenSSH 7.9 or later on the server, and has no effect on a forced command.

To keep the shells, type `trap : INT` first, if they are POSIX shells such as bash, dash or zsh. The second press then ends only the command that runs, and the shell goes on with the rest of its line.

With redirected input, for example `bssh --cluster production interactive < commands.txt`, the output appears as it arrives. After the end of the input, bssh waits until the remote shells have ended, however long their last commands take, as `ssh` does. The exit code is then that of the shell of the main rank, or 255 instead of 0 if another host could not be connected or its shell ended without a status. `--require-all-success`, `--check-all-nodes` and `--any-failure` apply only to commands.

In multiplex mode, commands are sent to active nodes with visual indicators:

```
[● ● ●] bssh> uptime
[node1]  10:23:45 up 5 days, 2:14, 1 user, load average: 0.15, 0.12, 0.09
[node2]  10:23:45 up 3 days, 4:22, 2 users, load average: 0.23, 0.19, 0.17
[node3]  10:23:45 up 7 days, 1:45, 1 user, load average: 0.08, 0.11, 0.10
[● ● ●] bssh> exit
```

#### Interactive Mode Special Commands

Interactive mode supports special commands for node management. By default, these commands start with `!` but the prefix can be customized in the configuration file.

| Command | Description |
|---------|-------------|
| `!all` | Activate all connected nodes |
| `!broadcast <cmd>` | Execute command on all nodes temporarily (without changing active nodes) |
| `!node<N>` or `!n<N>` | Switch to node N (e.g., `!node1`, `!n2`) |
| `!list` or `!nodes` | List all nodes with their connection status |
| `!status` | Show currently active nodes |
| `!help` or `!?` | Show help for special commands |
| `exit` | Exit interactive mode |

**Note**: The `!` prefix can be changed in the configuration, and `!broadcast` can get a second name:
```yaml
interactive:
  node_switch_prefix: "@"        # @node1, @list and @broadcast instead of !node1, !list and !broadcast
  broadcast_prefix: "@all "      # "@all uptime" is the same as "@broadcast uptime"
```

#### Node Indicators in Prompt

The prompt shows node status with visual indicators:
- `●` Active node (commands will be executed)
- `·` Inactive node (connected but not receiving commands)
- `○` Disconnected node

If some nodes are inactive, the active ones show their number.

Examples:
- `[● ● ●] bssh>` - All 3 nodes active
- `[1 · ·] (1/3) bssh>` - Node 1 active, nodes 2 and 3 inactive

For large clusters (>10 nodes), the prompt uses a compact format:
- `[All 50/50] bssh>` - All 50 nodes active
- `[None 0/50] bssh>` - No nodes active
- `[Nodes 1,2,3... +47] (50/50) bssh>` - Specific nodes active

#### Example Interactive Session

```bash
$ bssh --cluster production interactive

Connected to 3 nodes
[● ● ●] bssh> !status
Active nodes: node1.example.com, node2.example.com, node3.example.com

[● ● ●] bssh> !node1
Switched to node 1

[1 · ·] (1/3) bssh> hostname
[node1] node1.example.com

[1 · ·] (1/3) bssh> !broadcast date
Broadcasting command to all connected nodes...
[node1] Thu Aug 22 10:30:00 UTC 2025
[node2] Thu Aug 22 10:30:00 UTC 2025
[node3] Thu Aug 22 10:30:00 UTC 2025

[1 · ·] (1/3) bssh> !all
All nodes activated

[● ● ●] bssh> df -h /
[node1] Filesystem      Size  Used Avail Use% Mounted on
[node1] /dev/sda1        20G  5.5G   14G  30% /
[node2] Filesystem      Size  Used Avail Use% Mounted on
[node2] /dev/sda1        20G  7.2G   12G  38% /
[node3] Filesystem      Size  Used Avail Use% Mounted on
[node3] /dev/sda1        20G  4.1G   15G  22% /

[● ● ●] bssh> exit
Goodbye!
```

## Output File Management

When using the `--output-dir` option, bssh saves command outputs to structured files:

### File Structure
```
output-dir/
├── hostname1_20250821_143022.stdout   # Standard output
├── hostname1_20250821_143022.stderr   # Standard error (if any)
├── hostname2_20250821_143022.stdout   # Per-node outputs
├── hostname2_20250821_143022.error    # Connection/execution errors
├── hostname3_20250821_143022.empty    # Marker for no output
└── summary_20250821_143022.txt        # Overall execution summary
```

### File Types
The time in the names is local time. If several hosts have the same address, their file names also contain the port, as in `hostname1_2222_20250821_143022.stdout`, and if the port is the same too, the user, as in `admin@hostname1_2222_20250821_143022.stdout`. Existing files are never replaced: if a name is taken, for example by another run that started within the same second, a number follows the time, as in `hostname1_20250821_143022_2.stdout`. New files have the permissions that your umask allows.

The files have the whole output, and they grow while the hosts run. If the limit for open files (`ulimit -n`) is too low for the files of all running hosts, bssh closes those that have waited longest and opens them again when there is more to write. The time is that of the start. The summary is complete when all hosts are done.

- **`.stdout`**: Contains standard output, whatever the exit status of the command. If the connection breaks or the timeout ends the command, it contains what arrived until then
- **`.stderr`**: Contains standard error output (created only if stderr is not empty)
- **`.error`**: Contains the reason why a host has no exit status, such as a failed connection
- **`.empty`**: Marker file when command produces no output
- **`summary_*.txt`**: Overall execution summary with success/failure counts. It also says for which hosts not all output could be saved

### File Headers
Each output file includes metadata headers:
```
# Command: df -h
# Host: server1.example.com
# User: admin
# Exit Status: 0
# Timestamp: 20250821_143022

[actual command output follows]
```

Until the host has ended, and for a host without an exit status, `# Incomplete: end missing` stands in the place of that line. It stays if bssh is killed or the disk is full, so a file with an exit status is always complete. In `.error` files, the line is missing. The time may be followed by blanks, because the two lines differ in length and the header keeps its size.

### Example Usage
```bash
# Save outputs to timestamped directory
bssh --cluster production --output-dir ./results/$(date +%Y%m%d) "ps aux | head -10"

# Collect system information
bssh --cluster all-servers --output-dir ./system-info "uname -a; df -h; free -m"

# Debug failed services
bssh --cluster webservers --output-dir ./debug "systemctl status nginx"
```

## Development

Read [ARCHITECTURE](ARCHITECTURE.md) documentation for more information.

### Building
```bash
cargo build
```

Release builds use a tuned profile (`lto = "fat"`, `codegen-units = 1`) so the SSH framing, cipher, and SFTP hot paths inline across crates. For maximum throughput on known hardware, additionally pin the target CPU:

```bash
# Portable AVX2-class server build (Haswell/Zen and newer)
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release

# Optimized only for the build machine itself
RUSTFLAGS="-C target-cpu=native" cargo build --release
```

### Testing
```bash
cargo test
```

### Running locally
```bash
cargo run -- -H localhost "echo hello"
```

## SSH Implementation

This project's SSH functionality is built using:

- **[russh](https://github.com/Eugeny/russh)**: A pure Rust implementation of the SSH protocol, providing a modern and safe foundation for SSH communications without relying on C libraries. This is the core SSH library used directly as a dependency.
  
- **Implementation patterns from [async-ssh2-tokio](https://github.com/Miyoshi-Ryota/async-ssh2-tokio)**: While not used as a direct dependency, portions of the implementation code and architectural patterns from async-ssh2-tokio have been adapted and integrated into this project to provide high-level async/await APIs that work seamlessly with the Tokio runtime.

This combination enables bssh to achieve high performance parallel SSH operations while maintaining memory safety and avoiding common security vulnerabilities associated with traditional C-based SSH implementations.

## License

This project is licensed under the Apache License 2.0.  
See the [LICENSE](./LICENSE) file for details.

## Changelog

See [CHANGELOG.md](./CHANGELOG.md) for the complete version history. Recent highlights are in the [Recent Updates](#recent-updates) section near the top of this file.
