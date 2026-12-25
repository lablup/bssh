# Audit Logging Guide

[Back to Documentation Index](./README.md)

This guide covers setting up and using audit logging in bssh-server for security monitoring,
compliance, and troubleshooting.

The filter covers the built-in SFTP subsystem and the built-in SCP. The server cannot look into programs that it starts: `scp` called by its path or inside a longer command, `sftp-server` started as a command, `rsync`, `cat`, and everything in a shell. Those have the rights of the account that runs the server. For rules that must hold for commands and shells too, use the file permissions of the operating system. The audit log has the same limits for events about files.

## Table of Contents

- [Overview](#overview)
- [Configuration](#configuration)
- [Audit Events](#audit-events)
- [Exporters](#exporters)
- [Log Analysis](#log-analysis)
- [Integration Examples](#integration-examples)
- [Best Practices](#best-practices)

## Overview

bssh-server provides comprehensive audit logging that captures security-relevant events including:

- Authentication attempts (success and failure)
- Session lifecycle (start, end, duration)
- Commands and shells, with their exit status
- File operations of SFTP and SCP, with their result and the number of bytes
- Security events (refusals of the filter, bans, attempts to leave the root)

Audit logs can be exported to multiple destinations simultaneously for flexibility in log management.

## Configuration

### Basic Configuration

Enable audit logging with file output:

```yaml
audit:
  enabled: true
  exporters:
    - type: file
      path: /var/log/bssh/audit.log
```

| Setting | Meaning | Default |
|---------|---------|---------|
| `audit.enabled` | Write an audit log. It needs at least one exporter | `false` |
| `audit.exporters` | The destinations. Each one gets all events | none |
| `type: file`, `path` | A file on this host. Missing directories are created | required |
| `type: otel`, `endpoint` | `http://HOST:PORT` or `https://HOST:PORT` of an OpenTelemetry collector, for OTLP over gRPC. The path `/v1/logs` and port 4318 belong to OTLP over HTTP, which bssh-server does not have | required |
| `type: logstash`, `host`, `port` | A TCP input of Logstash | required |
| `type: logstash`, `tls` | Encrypt the connection | `false` |

The server does not start if a setting is wrong or if the file cannot be opened. `bssh-server check-config` finds the same problems and does not create the file. It also shows where the events go, and so does the log of the server at the start with `-v`.

### Multiple Exporters

Send logs to multiple destinations:

```yaml
audit:
  enabled: true
  exporters:
    # Local file for backup/compliance
    - type: file
      path: /var/log/bssh/audit.log

    # OpenTelemetry for observability platform
    - type: otel
      endpoint: http://otel-collector:4317

    # Logstash for ELK stack
    - type: logstash
      host: logstash.example.com
      port: 5044
```

## Audit Events

### Event Types

| Event | Meaning | Fields besides the common ones |
|-------|---------|--------------------------------|
| `auth_success` | A login | `method`, `key` |
| `auth_failure` | A login was refused. `denied` means for another reason than the credentials: a limit of connections, a method that is disabled, a certificate, or no login in time. See [Refused Logins](#refused-logins) | `method`, `key`, `details` |
| `auth_rate_limited` | A login was refused without a check, because of a ban or too many attempts | `method`, `key`, `details` |
| `session_start` | The connection has a login | |
| `session_end` | The end of this connection, and why | `duration_ms`, `details` |
| `command_started` | A command, or an SCP transfer, was started | `command` |
| `command_executed` | It has ended. `failure` is an exit status other than 0, and `error` means that the server ended it or could not start it. The latter has no `command_started`. `details` says if the client had left before the end | `command`, `exit_status`, `signal`, `duration_ms`, `details` |
| `command_blocked` | SFTP, SCP or another subsystem was refused, because it is disabled or does not exist | `command`, `details` |
| `shell_started`, `shell_ended` | The same for a shell. What is typed in it is not recorded | as for commands |
| `file_open_read`, `file_open_write` | A file was opened, or could not be. If the path has symbolic links, `dest_path` is the file that was opened | `path`, `dest_path`, `details` |
| `file_uploaded`, `file_downloaded` | The end of a transfer, with its result and the bytes that were written or read. See [Bytes and Results of Transfers](#bytes-and-results-of-transfers) | `path`, `bytes`, `details` |
| `file_close` | The file was closed, after a transfer of any result | `path` |
| `file_deleted`, `directory_created`, `directory_deleted`, `directory_listed` | One operation | `path`, `details` |
| `file_renamed` | A file or directory was moved. This may replace another one (`posix-rename@openssh.com`), which `details` says, or fails for that reason (`rename`) | `path`, `dest_path`, `details` |
| `link_created` | A symbolic link was created. `dest_path` is its target | `path`, `dest_path`, `details` |
| `attributes_changed` | The size, permissions, times or owner were changed, or one of them could not be | `path`, `details` |
| `transfer_denied` | The filter refused an operation | `path`, `dest_path`, `operation`, `rule` |
| `transfer_allowed` | A rule with the action `log` allowed an operation. The result is `allowed`, and another event has the outcome | as above |
| `ip_blocked` | With the result `success`: an address was banned. With `denied`: connections of an address were refused | `client_ip`, `details` |
| `ip_unblocked` | A ban is over, noticed after at most one minute | `client_ip` |
| `suspicious_activity` | A path leads out of the root through a symbolic link | `path`, `details` |
| `events_lost` | Events could not be written. `details` has their number | `details` |

An operation has one event with its result. A transfer has three: when the file is opened, when the transfer ends, and when the file is closed. If the filter refuses an operation, `transfer_denied` is its only event. If it refuses more data for an open file, `file_uploaded` has the result `denied` as well.

A connection that ends before a file is closed is a failed transfer. A file that was opened for reading and writing has `file_open_write`, `file_uploaded`, and `file_downloaded` if something was read.

These are not recorded: questions about attributes (`stat`), links and paths, each part of a transfer, the question of a client for login methods, connections that the client ends without an attempt to log in, the start of SFTP itself, channels that are refused because a connection has too many of them, requests to forward ports, an agent or X11 (the server refuses all of them), terminals and window sizes, variables that a client asks to set, and what a user does in a shell or a program does. Attempts to log in that the SSH protocol library refuses before the server sees them have no event either: certificates that are expired, damaged or meant for hosts, methods that the server does not know, and requests to change a password. None of them can become a login. The names `file_read` and `file_write` are reserved.

The end of a program can come after the `session_end` of its connection, because the server ends the programs of a client that has left.

### Refused Logins

- A public key without a valid signature is an `auth_failure` too. Clients offer their keys first and sign with one that the server accepts, so a connection has at most one event for all keys that it only offered, with the last of them in `user` and `key` and their number in `details`.
- A connection that has no login after `server.timeout` has an event with the result `denied` and an empty `user`.
- When the server has too many connections, each connection has one event.
- Connections that are refused before they can log in have the event `ip_blocked`. This also happens if the system has no file descriptors or processes left for them.

### Bytes and Results of Transfers

- `bytes` counts what was written to or read from the file, also after an error in the middle. Parts that a client transfers twice count twice, so the number can be larger than the file.
- A download is a success with a note in `details` if the client did not read the whole file.
- An upload to a file that exists replaces its content, as `scp` and `sftp` do. This has no event of its own.
- An upload is a failure if the file system reports an error for a write or when the file is closed. The server does not ask the system to write its data to the disk, so a power failure can still lose what a client has sent.

An address that is refused again and again makes one event for its first connection, and then one per minute with the number of further ones. Each reason has its own events.

### Event Structure

Each event has these fields, which are `null` or empty if there is nothing for them:

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "timestamp": "2026-01-24T12:00:00.123456Z",
  "event_type": "file_uploaded",
  "session_id": "0b6f3f0e-9f0c-4c55-8a0b-3b8a6a3b8f11",
  "user": "johndoe",
  "client_ip": "192.168.1.100",
  "path": "/home/johndoe/report.pdf",
  "dest_path": null,
  "bytes": 1048576,
  "result": "success",
  "details": null,
  "protocol": "sftp"
}
```

- `session_id` is the same for all events of one connection, and no other connection has it.
- `result` is `success`, `failure`, `denied`, `allowed` or `error`.
- `protocol` is `ssh`, `sftp` or `scp`.
- `user` is what the client gave. In events of a failed login, no such user has to exist.
- `path` is the path on the host as the client asked for it, with symbolic links as they are. A user can give a link any name, so look at `dest_path` of `file_open_read` and `file_open_write` for the file that was really read or written. It is `null` if it is the same as `path`. Events of the filter have the path after links were followed.
- `key` is the SHA256 fingerprint of a public key, and `rule` is the name of a rule of the filter.
- The fields `method`, `key`, `command`, `exit_status`, `signal`, `operation`, `rule` and `duration_ms` are left out if there is nothing for them.

The `timestamp` field is an RFC 3339 UTC string with a `Z` suffix. It carries 0, 3, 6, or 9 fractional-second digits, whichever is the shortest exact representation (for example `2026-01-24T12:00:00Z`, `2026-01-24T12:00:00.123Z`, or `2026-01-24T12:00:00.123456789Z`), so parsers should accept any of these widths.

### Names and Commands of Clients

Clients choose names, paths and commands, so these are escaped before they are written as JSON: a backslash is `\\`, a line break `\n`, another control character or a byte that is not UTF-8 `\x1b`, and an invisible character, a space other than the usual one, or a character that changes the direction of text `\u{202e}`. This includes the joiners in some emoji and in names of some languages. No text can look like the end of a record, two different texts are never written in the same way, and `jq -r` prints each on one line. Letters of different alphabets that look alike are not changed. SFTP paths that are not UTF-8 have the replacement character U+FFFD in place of such bytes, because the server handles them that way.

A name is cut after 1024 bytes, a path after 4096 and a command after 8192, all counted with their escapes. The missing part is then `\[N more bytes]`, which no client can write itself. In a name, this is the end. A path and a command keep their first and their last half, because the end tells which file it is and can be what matters in a command. The middle is still unknown, so treat a command that was cut as unusual. `grep -F ' more bytes]' audit.log` finds the records with such a mark, and those where a client wrote the same words.

**Commands are recorded as the client gave them, and can contain passwords and tokens.** Protect the log as you would protect these. A user who types a password where a user name belongs leaves it in the log too. The log never has other passwords of a login, private keys, or the values of environment variables.

## Exporters

### File Exporter

Writes events to a file in JSON Lines format (one JSON object per line).

```yaml
audit:
  exporters:
    - type: file
      path: /var/log/bssh/audit.log
```

**Output Format:**
```json
{"id":"...","timestamp":"2026-01-24T12:00:00Z","event_type":"session_start",...}
{"id":"...","timestamp":"2026-01-24T12:00:01Z","event_type":"command_executed",...}
```

The file is created with mode 0600, and its directory with 0700. A file that exists keeps its mode, and the start warns if other users have access. It also warns if the file belongs to another user, or if others can write to its directory or move one above it, because they could put another file in its place. The path must not be a symbolic link or anything else than a regular file.

Several servers can write to the same file on a local disk. Each record is written as a whole. If a server was killed while it wrote, or the disk was full, the next record begins on a new line. The servers lock the file while they write. If another program keeps a lock on it for longer than a second, they write without one.

The server asks the system to write the records to the disk (`fsync`) only at its end, so a power failure can lose the last seconds.

**File Rotation:**

The server has no rotation of its own. When the file is moved or removed, the server creates a new one for the next event, and needs no signal. Use logrotate:

```bash
# /etc/logrotate.d/bssh
/var/log/bssh/*.log {
    daily
    rotate 90
    compress
    delaycompress
    missingok
    notifempty
    # The server creates the new file. delaycompress lets it finish the old one.
    nocreate
}
```

With `copytruncate`, events that are written between the copy and the end of the old content are lost. The server does not notice that.

### OpenTelemetry Exporter

Sends events to an OpenTelemetry Collector via OTLP/gRPC, as log records. `event.type`, `result` and the other names have the same spelling as in a file. The attributes are `event.id`, `event.type`, `session.id`, `user.name`, `result`, `client.ip`, `file.path`, `file.dest_path`, `file.bytes`, `protocol`, `details`, `method`, `key`, `command`, `exit_status`, `signal`, `operation`, `rule` and `duration_ms`.

With `https`, the certificate of the collector must be valid for the host of `endpoint` and signed by an authority that the system trusts. For an authority of your own, add it to the system, or start the server with `SSL_CERT_FILE` set to a file with its certificate. With `http` to another host, everybody on the way can read and change the events, and the start warns about it. The server sends only log records, no metrics and no traces. It has no certificate or token of its own for a collector, so let only the hosts of your servers connect to the collector.

```yaml
audit:
  exporters:
    - type: otel
      endpoint: http://otel-collector:4317
```

**OpenTelemetry Collector Configuration:**

```yaml
# otel-collector-config.yaml
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317

processors:
  batch:
    timeout: 1s
    send_batch_size: 100

exporters:
  # Export to Elasticsearch
  elasticsearch:
    endpoints: ["https://elasticsearch:9200"]
    logs_index: bssh-audit

  # Export to file
  file:
    path: /var/log/otel/bssh-audit.json

service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [elasticsearch, file]
```

### Logstash Exporter

Sends events directly to Logstash over TCP, as lines of JSON. `tls: true` encrypts the connection and checks the certificate as for OpenTelemetry. Without it, everybody on the way can read and change the events, and the start warns about it unless the host is this one. As for OpenTelemetry, the server does not prove to Logstash who it is.

```yaml
audit:
  exporters:
    - type: logstash
      host: logstash.example.com
      port: 5044
      tls: true
```

**Logstash Configuration:**

```ruby
# logstash.conf
input {
  tcp {
    port => 5044
    codec => json_lines
    # For "tls: true"
    ssl_enabled => true
    ssl_certificate => "/etc/logstash/server.crt"
    ssl_key => "/etc/logstash/server.key"
    ssl_client_authentication => "none"
  }
}

filter {
  # Parse timestamp
  date {
    match => ["timestamp", "ISO8601"]
  }

  # Add geo-IP for client addresses
  if [client_ip] {
    geoip {
      source => "client_ip"
    }
  }

  # Tag security events
  if [event_type] in ["auth_failure", "ip_blocked", "suspicious_activity"] {
    mutate {
      add_tag => ["security_event"]
    }
  }
}

output {
  elasticsearch {
    hosts => ["elasticsearch:9200"]
    index => "bssh-audit-%{+YYYY.MM.dd}"
  }
}
```

### When Events Cannot Be Written

Sessions never wait for the audit log. Each exporter has a queue of its own with room for 10,000 events or 16 MiB, so one that is slow or away does not hold up the others.

- **At the start**, a file that cannot be opened is an error, and the server does not run. A collector that does not answer is a warning, because it may start later than the server.
- **Later**, when a disk is full or a collector is away, the server goes on. It says so once in its own log, keeps the events in the queue, and tries again after a quarter of a second, then after longer times up to 30 seconds. When it works again, the server says that too.
- **When the queue is full**, new events are lost and counted. The log of the server says once that this begins. After that, an event `events_lost` has the number, and so has the log of the server.
- **At the end** of the server with SIGTERM, it writes what is waiting for up to 5 seconds, and for a shorter time if its sessions needed long for their end, so that it is gone within 10 seconds, which is what `docker stop` allows. The log of the server has the number of events that were not written. After a crash or SIGKILL, events that were waiting are lost without a number.

If the server must not run without an audit log, watch its own log for `audit events` and stop it.

A collector can get an event twice, with the same `id`, if the connection breaks before it answers. Logstash sends no answers, so events that were on the way when a connection breaks can be lost without being counted. If Logstash closes the connection, the log of the server says at most once per minute that this can have happened. A load balancer without a running Logstash behind it does that all the time. OpenTelemetry has answers, and a file has none of these problems.

### What the Audit Log Cannot Do

The programs of users run with the account of the server. If the server runs as an ordinary user, everybody with a shell, with commands or with SFTP outside a root can also read, change and delete the file, and the filter does not hold for commands. Send the events to a collector on another host if the log must be safe from the users.

A user with a login can cause many events. One connection can make more than 10,000 per second with small SFTP requests, and with long names several hundred megabytes per second. A local file usually keeps up with that. A collector may not, and then the queue fills and the events after that are lost, with those of all other users. They are counted, so a user cannot do this unnoticed, but nothing tells what the lost events were. Therefore:

- Use a file on this host in addition to a collector. Each has its own queue, so the file still has what the collector did not get.
- Set an alert for `events_lost`, and for `Audit events are lost` and `Cannot write audit events` in the log of the server. Treat them as an incident unless you know the reason. The events shortly before show who was active.
- Put the file on a file system of its own and watch its free space. The log then cannot fill the disk of other programs, and users who fill their own disk cannot stop the log.
- Let logrotate look at the size too: `maxsize 1G` in its configuration, and a timer that runs it every hour instead of every day.
- Limit the connections of a user with `security.max_sessions_per_user`.
- For what happens inside of shells and programs, use the audit system of the operating system, such as `auditd`.

A client without a login cannot do this. Each refused attempt costs it some seconds, the number of connections without a login is limited, and an address that is refused again and again has one event per minute.

## Log Analysis

### Common Queries

**Failed Authentication Attempts:**
```bash
# From JSON Lines file
grep '"event_type":"auth_failure"' /var/log/bssh/audit.log | \
  jq -r '[.timestamp, .user, .client_ip] | @tsv'
```

**Sessions by User:**
```bash
grep '"event_type":"session_start"' /var/log/bssh/audit.log | \
  jq -r '.user' | sort | uniq -c | sort -rn
```

**File Transfers:**
```bash
grep -E '"event_type":"(file_uploaded|file_downloaded)"' /var/log/bssh/audit.log | \
  jq -r '[.timestamp, .event_type, .user, .path, .bytes] | @tsv'
```

**Blocked IPs:**
```bash
grep '"event_type":"ip_blocked"' /var/log/bssh/audit.log | \
  jq -r '[.timestamp, .client_ip, .details] | @tsv'
```

### Elasticsearch Queries

**Authentication Failures in Last Hour:**
```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"event_type": "auth_failure"}},
        {"range": {"timestamp": {"gte": "now-1h"}}}
      ]
    }
  },
  "aggs": {
    "by_ip": {
      "terms": {"field": "client_ip"}
    }
  }
}
```

**Top Users by Session Count:**
```json
{
  "query": {
    "term": {"event_type": "session_start"}
  },
  "aggs": {
    "by_user": {
      "terms": {"field": "user", "size": 10}
    }
  }
}
```

## Integration Examples

### Alerts from Metrics

The server has no metrics of its own. The `count` connector of the OpenTelemetry Collector (in the contrib distribution) makes them from the events:

```yaml
# otel-collector-config.yaml
connectors:
  count:
    logs:
      bssh_auth_failures:
        description: Refused logins
        conditions:
          - 'attributes["event.type"] == "auth_failure"'
      bssh_ip_blocked:
        description: Banned and refused addresses
        conditions:
          - 'attributes["event.type"] == "ip_blocked"'

exporters:
  prometheus:
    endpoint: 0.0.0.0:8889

service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [count]
    metrics:
      receivers: [count]
      exporters: [prometheus]
```

An alert rule for them, with the names that the exporter for Prometheus gives to counters:

```yaml
groups:
  - name: bssh-security
    rules:
      - alert: HighAuthFailureRate
        expr: sum(increase(bssh_auth_failures_total[5m])) > 10
        labels:
          severity: warning
        annotations:
          summary: Many refused logins
```

### SIEM Integration

**Splunk:**

Configure HTTP Event Collector (HEC) via OpenTelemetry Collector:

```yaml
exporters:
  splunk_hec:
    token: "<your-hec-token>"
    endpoint: "https://splunk:8088/services/collector"
    source: "bssh-server"
    sourcetype: "bssh:audit"
```

**Datadog:**

```yaml
exporters:
  datadog:
    api:
      key: "<your-api-key>"
    logs:
      enabled: true
```

### Security Automation

**Automatic IP Blocking with fail2ban:**

The server bans addresses itself (`security.max_auth_attempts`). With fail2ban, other services of the host can use the same bans. Only the result `failure` is about wrong credentials. `denied` also happens to users who are allowed to log in.

```ini
# /etc/fail2ban/filter.d/bssh.conf
[Definition]
failregex = "event_type":"auth_failure","session_id":"[^"]*","user":"(?:[^"\\]|\\.)*","client_ip":"<HOST>",.*"result":"failure"
ignoreregex =

# /etc/fail2ban/jail.d/bssh.conf
[bssh]
enabled = true
filter = bssh
logpath = /var/log/bssh/audit.log
maxretry = 5
bantime = 3600
findtime = 600
```

## Best Practices

### 1. Enable Audit Logging in Production

Always enable audit logging for production deployments:

```yaml
audit:
  enabled: true
  exporters:
    - type: file
      path: /var/log/bssh/audit.log
```

### 2. Use Multiple Exporters

Send logs to multiple destinations for redundancy:

```yaml
audit:
  enabled: true
  exporters:
    - type: file
      path: /var/log/bssh/audit.log
    - type: otel
      endpoint: http://otel-collector:4317
```

### 3. Protect Audit Logs

Secure audit log files:

```bash
chmod 600 /var/log/bssh/audit.log
chown root:root /var/log/bssh/audit.log
```

### 4. Retain Logs Appropriately

Configure retention based on compliance requirements:
- SOC 2: Minimum 1 year
- HIPAA: Minimum 6 years
- PCI DSS: Minimum 1 year
- GDPR: As long as necessary, minimize data

### 5. Monitor Security Events

Set up alerts for:
- Lost events (`events_lost`), see [What the Audit Log Cannot Do](#what-the-audit-log-cannot-do)
- High authentication failure rates
- IP blocks
- Unusual session patterns
- Suspicious file access

### 6. Regular Log Review

Schedule regular review of audit logs:
- Daily: Security events (auth_failure, ip_blocked)
- Weekly: Session patterns, user activity
- Monthly: Overall trends, compliance reports

### 7. Avoid Logging Sensitive Data

Commands are recorded as the client gave them, and may contain passwords. Consider:
- Telling users to give secrets on standard input or in files, not in commands
- Removing the field `command` in the collector
- Encrypting audit logs at rest
- Restricting access to audit logs

## Troubleshooting

### Logs Not Being Written

1. Check the configuration:
   ```bash
   bssh-server check-config -c /etc/bssh/server.yaml
   ```
   The log of the server says when events cannot be written:
   ```bash
   journalctl -u bssh-server | grep -i "audit events"
   ```

2. Verify file permissions:
   ```bash
   ls -la /var/log/bssh/
   ```

3. Check disk space:
   ```bash
   df -h /var/log
   ```

### OpenTelemetry Connection Failed

1. Verify endpoint is reachable:
   ```bash
   nc -zv otel-collector 4317
   ```

2. Check collector logs:
   ```bash
   docker logs otel-collector
   ```

### High Log Volume

1. Adjust log rotation settings
2. Leave out events such as `file_open_read` and `file_close` in the collector. The server itself records all of them

## See Also

- [Server Configuration](./architecture/server-configuration.md)
- [Security Guide](./security.md)
- [Container Deployment](./container-deployment.md)
