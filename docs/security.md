# Security Guide

[Back to Documentation Index](./README.md)

This guide covers security best practices for deploying and configuring bssh-server.

## Table of Contents

- [Overview](#overview)
- [Authentication Security](#authentication-security)
- [Network Security](#network-security)
- [Session Security](#session-security)
- [File Transfer Security](#file-transfer-security)
- [Host Key Management](#host-key-management)
- [Audit and Compliance](#audit-and-compliance)
- [Hardening Checklist](#hardening-checklist)

## Overview

bssh-server is designed with security as a primary concern. It implements multiple layers of protection:

- **Authentication**: Public key and password authentication with rate limiting
- **Network**: IP allowlists/blocklists with CIDR support
- **Sessions**: Per-user session limits, idle timeouts, and maximum duration
- **File Transfers**: Path traversal prevention and file filtering
- **Audit**: Comprehensive logging with multiple export options

## Authentication Security

### Public Key Authentication (Recommended)

Public key authentication is more secure than passwords because:
- No secrets are transmitted over the network
- Keys are computationally infeasible to brute-force
- Keys can be protected with passphrases locally

**Configuration:**

```yaml
auth:
  methods:
    - publickey
  publickey:
    # Per-user directory structure
    authorized_keys_dir: /etc/bssh/authorized_keys
    # Structure: /etc/bssh/authorized_keys/{username}/authorized_keys

    # OR pattern-based (for existing systems), instead of authorized_keys_dir
    # authorized_keys_pattern: "/home/{user}/.ssh/authorized_keys"
```

**Best Practices:**
- Use elliptic curve keys: `bssh-keygen` generates ECDSA P-384 by default, and `bssh-keygen -t ed25519` generates Ed25519
- Protect private keys with passphrases
- Restrict authorized_keys file permissions to 0600. The file has to be a regular file of at most 4 MiB
- Regularly rotate keys (annually or when personnel changes)

### Security-key user authentication

bssh-server currently cannot inspect the user-presence (UP/touch) or user-verification (UV/PIN or biometric) flags of security-key signatures through russh. It therefore rejects `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` user keys by default. A matching `authorized_keys` entry is accepted only if it explicitly contains `no-touch-required` and does not contain `verify-required`. Adding both options still rejects the key. Rejections are logged at info level.

Use an ordinary key or an SSH server that enforces UP/UV when touch or verification is required. Only use `no-touch-required` when deliberately authorizing authentication without either requirement; it is a relaxation of policy, not a way to enforce touch. Ordinary public keys are unaffected. Signature-flag enforcement is tracked in [#340](https://github.com/lablup/bssh/issues/340); security-key user certificates are outside this support.

For duplicate user-key entries, the first matching `authorized_keys` line determines the security-key policy. A later `no-touch-required` entry cannot override an earlier matching line that requires touch or verification; unrelated keys are skipped.

### Password Authentication

If password authentication is required, use strong passwords with Argon2id hashing:

```yaml
auth:
  methods:
    - password
  password:
    users:
      - name: username
        password_hash: "$argon2id$v=19$m=19456,t=2,p=1$..."
```

**Generating Password Hashes:**

```bash
bssh-server hash-password
# Uses Argon2id with:
# - 19 MiB memory cost (resistant to GPU attacks)
# - 2 iterations
# - 1 degree of parallelism
```

**Best Practices:**
- Require minimum 12-character passwords
- Use unique passwords per user
- Consider disabling password auth in favor of keys
- Never store plaintext passwords

### Rate Limiting and Banning

Protect against brute-force attacks:

```yaml
security:
  # Ban IP after 5 failed attempts
  max_auth_attempts: 5

  # Time window for counting failures (5 minutes)
  auth_window: 300

  # Ban duration (5 minutes)
  ban_time: 300

  # Addresses and networks that are never banned
  whitelist_ips:
    - "127.0.0.1"
    - "::1"
    - "10.0.0.0/8"  # Internal network
```

A login clears the failed attempts of its own user from this address. Those for other users still count. A ban closes new connections of the address before the key exchange, and refuses further attempts on its open ones. Without a login, a connection ends after `server.timeout` seconds (120 by default), and at most 100 such connections exist at a time, 50 of them from one address (`max_pending_logins` and `max_pending_logins_per_address`).

The server checks passwords on at most half of its processors at a time, so sessions go on while many clients try to log in. The log has at most the first 255 bytes of a user name.

The server does not start if `users_file` is missing or invalid. YAML errors in the configuration and in this file name the position and the key, and do not show the text of the file.

## Network Security

### IP Access Control

Restrict access to trusted networks:

```yaml
security:
  # Allow only these IP ranges (whitelist mode)
  allowed_ips:
    - "192.168.1.0/24"      # Office network
    - "10.0.0.0/8"          # Internal network
    - "2001:db8::/32"       # IPv6 range

  # Always block these IPs (takes priority)
  blocked_ips:
    - "192.168.1.100/32"    # Compromised host
    - "203.0.113.0/24"      # Known bad actors
```

**Priority Rules:**
1. Blocked IPs are always denied (highest priority)
2. If allowed_ips is configured, only those IPs are permitted
3. If allowed_ips is empty, all IPs (except blocked) are permitted

Connections from addresses that are not allowed are closed before the key exchange and authentication. IPv4 rules also apply to IPv4 clients of an IPv6 listener.

**Best Practices:**
- Use CIDR notation for precise control
- Block entire ranges known for abuse
- Use allowlists in high-security environments
- Monitor blocked connection attempts

### Network Binding

Bind to specific interfaces when possible:

```yaml
server:
  # Bind to specific internal interface
  bind_address: "10.0.0.1"

  # Or all interfaces (for containers)
  # bind_address: "0.0.0.0"
```

### Port Selection

```yaml
server:
  # Use non-standard port to reduce automated scans
  port: 2222

  # Or standard port 22 (requires root or capabilities)
  # port: 22
```

## Session Security

### Session Limits

After the login, bssh-server has no limits by default, as OpenSSH. Set them on a server that several people share, so that one user, a mistake in a script, or a stolen account cannot take all processes and memory, and forgotten shells do not stay open forever:

```yaml
security:
  # Maximum connections with a login per user (default: no limit)
  max_sessions_per_user: 10

  # Maximum connections without a login, and those of one address
  max_pending_logins: 100
  max_pending_logins_per_address: 50

  # Time without a request, input or output (1 hour, default: no limit).
  # Commands without a terminal, SFTP and SCP may be silent for longer.
  idle_timeout: 3600

  # Maximum session duration (24 hours, default: no limit)
  session_timeout: 86400

server:
  # Maximum total connections with a login (default: no limit)
  max_connections: 100

  # Time to log in (2 minutes)
  timeout: 120

  # Silent clients are asked for an answer (1 minute)
  keepalive_interval: 60

shell:
  # Longest time for a command (1 day, default: no limit)
  command_timeout: 86400
```

`idle_timeout` ends forgotten shells and unused connections, but not silent work: a command without a terminal, or an open SFTP session, keeps its connection for as long as it takes. `command_timeout` limits each command, and only `session_timeout` limits every connection. It also ends the programs of the connection. See [Limits after the Login](./architecture/server-configuration.md#limits-after-the-login).

### Shell Security

```yaml
shell:
  # Use restricted shell if available
  default: /bin/rbash

  # Minimal environment
  env:
    PATH: /usr/bin:/bin
    LANG: C.UTF-8
```

**Per-User Shell Restrictions:**

```yaml
auth:
  password:
    users:
      - name: sftp-only
        password_hash: "..."
        shell: /usr/sbin/nologin  # Neither commands nor a shell
```

The shell of a user holds for commands and shells, also after a login with a key. Everything that this shell understands runs: the server does not filter or check commands, as OpenSSH does not. What users may do is up to this shell and to the permissions of the account that runs the server. SFTP and SCP do not start the shell, but a user whose shell does not exist or is not an executable file cannot log in at all, as with OpenSSH. Check where `nologin` is on your system, for example `/usr/sbin/nologin` or `/sbin/nologin`. The variables of `shell.env` and of the `env` of a user hold for both as well.

## File Transfer Security

### SFTP/SCP Control

```yaml
# Disable if not needed
sftp:
  enabled: false

scp:
  enabled: false
```

Clients get a failure for a disabled transfer method.

These settings and the roots below are no boundary for users who may run commands. Only a command whose first word is `scp` counts as SCP. `/usr/bin/scp`, `env scp`, `sh -c 'scp ...'` or `cat` are ordinary commands. Give users a shell such as `nologin` if they should only transfer files.

```yaml
# Or enable with chroot. SCP falls back to sftp.root when scp.root is unset,
# so a single setting governs both subsystems. The directory must exist.
sftp:
  enabled: true
  root: /data/sftp  # Confine SFTP and SCP to this directory.

# Use scp.root only when SCP and SFTP need separate chroots:
scp:
  enabled: true
  root: /data/scp
```

**Chroot semantics.** When `root` is set, the client's `/` is the chroot root
(OpenSSH `ChrootDirectory` re-rooting semantics). SFTP and SCP behave the same
way:

- Both absolute and relative client paths are re-anchored under `root`, so
  `/subdir` resolves to `<root>/subdir` and plain `/` maps to the chroot
  directory (interactive clients' `cd /`, `pwd` keep working).
- A host-looking path such as `/etc/passwd` is confined to `<root>/etc/passwd`,
  never the host file.
- `..` traversal is clamped at the chroot boundary and can never escape.
- Symlinks are followed before a file is opened, also when they lead to a place
  that does not exist yet, and the result must be inside `root`. SFTP requests
  that remove, rename or show a symlink itself do not follow it. An absolute
  SFTP symlink target is itself re-anchored under `root`.
- The server opens each directory of a path from the one before, and follows
  links itself. A file or link that another program replaces in the meantime
  makes the request fail, and does not lead out of `root`. The server does not
  use `chroot(2)`, so users who may run commands are not confined.

When `root` is unset (the default), the handler runs
without chroot. Absolute paths are honored verbatim and relative paths
resolve from the user's home directory, matching OpenSSH `sftp-server`.
This is the recommended default for Backend.AI session containers and any
deployment whose clients submit absolute filesystem paths (such as the
WebUI's "Download SSH key / SCP example" snippet, or `bssh upload
/abs/remote.bin`).

### File Transfer Filtering

The filter covers the built-in SFTP subsystem and the built-in SCP. The server cannot look into programs that it starts: `scp` called by its path or inside a longer command, `sftp-server` started as a command, `rsync`, `cat`, and everything in a shell. Those have the rights of the account that runs the server. For rules that must hold for commands and shells too, use the file permissions of the operating system. The start writes this as a warning when the filter is on.

Block dangerous file types:

```yaml
filter:
  enabled: true
  rules:
    # Block uploads of scripts and programs. A rename counts as an upload too.
    - name: no-programs
      extensions: ["exe", "sh", "py"]
      operations: ["upload"]
      action: deny

    # Block everything in sensitive directories
    - path_prefix: "/etc"
      action: deny
    - path_prefix: "/usr"
      action: deny

    # Log all transfers to temp
    - path_prefix: "/tmp"
      action: log
```

**Filter Actions:**
- `deny`: Refuse the operation. The client gets "Permission denied", and the log of the server names the rule
- `allow`: Allow, whatever later rules say
- `log`: Allow, and write a line to the log of the server at the level info (`-v`)

The first rule whose conditions all match decides. To allow only some files, set `default_action: deny` and write `allow` rules. All conditions, operations and limits are in the [configuration guide](./architecture/server-configuration.md#file-transfer-filtering).

**What to know before you rely on a rule:**
- A hard link or a bind mount is another name for the same file, and a directory with snapshots such as `.snapshot` has other names for older versions. Rules hold for names. Users who may run commands can create hard links.
- A rule only for `download` does not keep a user from renaming a file and then loading it by another name. Leave out `operations`, or add `rename`.
- `listdir` shows all names in a directory. Refuse `listdir` for the directory if the names are secret. A rule for `stat` only hides size, owner, permissions and times.
- A directory is renamed only if everything in it may be. What another program puts into it during the check is not checked.
- `pattern: "*.key"` is compared with the name of the file itself. Use `directory` or `path_prefix` for what is in a directory.
- On Linux, names that differ in case are different files. If the file system ignores the case, as a directory of a Mac or of Windows in a container may do, write rules for each spelling. If the keys in `authorized_keys_dir` are on such a file system, this also holds for the names in `users`. On macOS the filter knows all spellings of a name.

### Path Traversal Prevention

bssh-server automatically prevents path traversal attacks:
- All paths are normalized before processing
- `..` components cannot escape the root directory
- Symlinks are resolved and validated, and a file is opened without following one
- Absolute paths are stripped and joined with the user's root

## Host Key Management

### Key Generation

```bash
# Generate Ed25519 key (recommended)
bssh-server gen-host-key -t ed25519 -o /etc/bssh/ssh_host_ed25519_key

# Generate RSA key (for compatibility)
bssh-server gen-host-key -t rsa -o /etc/bssh/ssh_host_rsa_key --bits 4096
```

### Size of RSA Keys

`security.required_rsa_size` is the fewest bits of an RSA key, as `RequiredRSASize` of `sshd`. The default is 1024, and a lower value has no effect. Set 2048 if no old client needs less:

```yaml
security:
  required_rsa_size: 2048
```

- A user cannot log in with a smaller key. The client gets `Permission denied`, and the log has the reason: `Refusing an RSA key with 1024 bits, and at least 2048 are needed (security.required_rsa_size)`. The next key of the user is tried as usual.
- The server does not start with a smaller host key, and `bssh-server check-config` names it. `sshd` leaves out such a key and starts if it has another one.
- RSA keys of users with more than 8192 bits are refused as well, because the server cannot verify their signatures. OpenSSH accepts up to 16384.

### Key Permissions

```bash
# Ensure secure permissions
chmod 600 /etc/bssh/ssh_host_*_key
chown root:root /etc/bssh/ssh_host_*_key
```

### Key Rotation

Rotate host keys periodically (annually) or when:
- Key may have been compromised
- Significant personnel changes occur
- Migrating to new infrastructure

**Rotation Process:**
1. Generate new host key
2. Update configuration to include both old and new keys
3. Notify users of host key change
4. After transition period, remove old key

## Audit and Compliance

### Enable Audit Logging

```yaml
audit:
  enabled: true
  exporters:
    # Local file (JSON Lines format)
    - type: file
      path: /var/log/bssh/audit.log

    # Send to SIEM via OpenTelemetry
    - type: otel
      endpoint: https://otel-collector.example.com:4317

    # Send to Logstash
    - type: logstash
      host: logstash.example.com
      port: 5044
      tls: true
```

The server does not start if it cannot open the file. If a disk is full or a collector is away later, sessions go on, and the events wait in a queue. When that is full, further events are lost and counted, and the log of the server and an event `events_lost` have the number. See [Audit Logging](./audit-logging.md#when-events-cannot-be-written). A user with a login can cause this with very many requests. Use a file on a file system of its own in addition to a collector, and set an alert for lost events, as [What the Audit Log Cannot Do](./audit-logging.md#what-the-audit-log-cannot-do) describes.

### Audit Events

The following events are logged:
- **Authentication**: Success, failure, rate limiting, with the method, the address and the fingerprint of the key
- **Sessions**: Start, end, duration
- **Commands and shells**: Start, end, exit status, refusals
- **File operations** of SFTP and SCP: Open, transfer, delete, rename and others, with their result and the number of bytes
- **Security**: Refusals of the filter, bans and refused addresses, attempts to leave the root

**Commands are recorded as the client gave them and can contain passwords.** Passwords of logins, keys and values of environment variables are never recorded. Names, paths and commands are escaped, so that no client can forge a record.

### Log Protection

```bash
# The server creates the file with mode 0600. For one that was there before:
chmod 600 /var/log/bssh/audit.log
chown root:root /var/log/bssh/audit.log

# Configure log rotation
cat > /etc/logrotate.d/bssh << EOF
/var/log/bssh/*.log {
    daily
    rotate 90
    compress
    delaycompress
    missingok
    notifempty
    nocreate
}
EOF
```

The programs of users have the account of the server. If that is an ordinary user, everybody with a shell, with commands or with SFTP outside a root can change or delete the file. Send the events to a collector on another host if they must be safe from the users. Use `https` or `tls: true` for it, because the events are not encrypted otherwise.

## Hardening Checklist

### Minimal Configuration

- [ ] Use public key authentication only
- [ ] Disable password authentication
- [ ] Disable unused subsystems (SFTP/SCP)
- [ ] Set appropriate timeouts
- [ ] Configure session limits

### Network Hardening

- [ ] Configure IP allowlists for production
- [ ] Use non-standard port if appropriate
- [ ] Bind to specific interface if possible
- [ ] Deploy behind firewall/load balancer

### Key Management

- [ ] Use Ed25519 keys
- [ ] Set correct file permissions (0600)
- [ ] Rotate keys periodically
- [ ] Store keys securely (HSM for high security)

### Monitoring and Audit

- [ ] Enable audit logging
- [ ] Configure log shipping to SIEM
- [ ] Set up alerts for security events and for lost audit events
- [ ] Regularly review access logs

### File Security

- [ ] Enable file transfer filtering
- [ ] Block dangerous file types
- [ ] Restrict upload directories
- [ ] Use SFTP chroot when possible

### Container Security

- [ ] Use minimal base image
- [ ] Run as non-root if possible
- [ ] Set resource limits
- [ ] Use read-only filesystem
- [ ] Generate unique host keys per instance

## Security Configuration Example

Complete security-focused configuration. Check it with `bssh-server check-config` after you have adapted it:

```yaml
# /etc/bssh/server.yaml - High Security Configuration

server:
  bind_address: "10.0.0.1"
  port: 2222
  host_keys:
    - /etc/bssh/ssh_host_ed25519_key
  max_connections: 50
  timeout: 120
  keepalive_interval: 30

auth:
  methods:
    - publickey
  publickey:
    authorized_keys_dir: /etc/bssh/authorized_keys

shell:
  default: /bin/rbash
  command_timeout: 1800
  env:
    PATH: /usr/bin:/bin

sftp:
  enabled: true
  root: /data/sftp

scp:
  enabled: false

security:
  max_auth_attempts: 3
  auth_window: 300
  ban_time: 900
  whitelist_ips:
    - "127.0.0.1"
  max_sessions_per_user: 5
  idle_timeout: 1800
  session_timeout: 28800
  allowed_ips:
    - "10.0.0.0/8"
    - "192.168.0.0/16"
  blocked_ips:
    - "0.0.0.0/8"
```

## See Also

- [Server Configuration](./architecture/server-configuration.md)
- [Audit Logging](./audit-logging.md)
- [Quick Start Guide](./quick-start.md)
