# pdsh Options Mapping Reference

Complete reference for mapping pdsh command-line options to bssh equivalents.

## Table of Contents

- [Quick Reference Table](#quick-reference-table)
- [Host Selection Options](#host-selection-options)
- [Execution Control Options](#execution-control-options)
- [Timeout Options](#timeout-options)
- [Output Control Options](#output-control-options)
- [Authentication Options](#authentication-options)
- [Query and Information Options](#query-and-information-options)
- [Exit Code Options](#exit-code-options)
- [Options Not Supported](#options-not-supported)
- [bssh-Specific Extensions](#bssh-specific-extensions)

## Quick Reference Table

| pdsh Option | bssh Equivalent | Compatibility Mode | Notes |
|-------------|-----------------|-------------------|-------|
| `-w <hosts>` | `-H <hosts>` | `-w <hosts>` | Target host specification |
| `-x <hosts>` | `--exclude <hosts>` | `-x <hosts>` | Exclude hosts from target list |
| `-f <N>` | `--parallel <N>` | `-f <N>` | Fanout / parallel connections |
| `-l <user>` | `-l <user>` | `-l <user>` | Remote username |
| `-t <N>` | `--connect-timeout <N>` | `-t <N>` | Connection timeout (seconds) |
| `-u <N>` | `--timeout <N>` | `-u <N>` | Command timeout (seconds) |
| `-N` | `--no-prefix` | `-N` | Disable hostname prefix |
| `-b` | `--batch` | `-b` | Batch mode (immediate Ctrl+C) |
| `-k` | `--fail-fast` | `-k` | Stop on first failure |
| `-q` | (query mode) | `-q` | Show hosts and exit |
| `-S` | `--any-failure` | `-S` | Return largest exit code |

**Note**: "Compatibility Mode" shows the option syntax when running `bssh --pdsh-compat` or when invoked as `pdsh` via symlink.

## Host Selection Options

### `-w <hosts>` (--hosts)

**pdsh**: Specifies target hosts

**bssh Native**: `-H <hosts>` or `--hosts <hosts>`

**pdsh Compat**: `-w <hosts>`

**Syntax**:
```bash
# Simple comma-separated list
pdsh -w host1,host2,host3 "command"

# Hostlist range expressions
pdsh -w host[1-5] "command"             # host1, host2, host3, host4, host5
pdsh -w node[01-10] "command"           # Zero-padded: node01..node10
pdsh -w rack[1-2]-node[1-3] "command"   # Cartesian product: 6 hosts

# User@host syntax
pdsh -w user1@host1,user2@host2 "command"

# With port specification
pdsh -w host1:2222,host2:2222 "command"

# Several options add up
pdsh -w host1 -w host2 "command"
```

These forms of pdsh are not supported in `-w`, and are errors: `-` (use `^/dev/stdin`), `-host` (exclude a host, use `-x`), `/regex/`, and `ssh:host` or `ssh:user@host`.

**Host files**:
```bash
pdsh -w ^/etc/hosts.list "command"
pdsh -w web1,^more-hosts "command"
```

An item `^PATH` in `-H`, `--filter`, `--exclude`, and `-w` and `-x` of the pdsh mode, stands for the entries of a file, at its place in the list. Quote it, because some shells change `^`.

- **Path:** relative to the current directory. A leading `~/` is your home directory. The path cannot contain a comma. `^/dev/stdin` reads standard input.
- **Lines:** each line has one entry or several with commas, in every form that the option takes. Empty lines, space at both ends, and everything after `#` are ignored.
- **Errors:** a file that cannot be read and a line that cannot be parsed end bssh with status 1 before any connection. The message names the file and the line. `#include FILE` of pdsh is such an error, and so is `^` inside a file. A file without entries is an error for `-H` and `-w` only.
- **Limits:** 1 MiB and 100,000 lines for a file, and 100,000 hosts for a list.

**Examples**:
```bash
# Single host
pdsh -w webserver "uptime"

# Multiple hosts
pdsh -w web1,web2,db1,db2 "df -h"

# Range expansion
pdsh -w compute[01-20] "nvidia-smi"

# Complex expression
pdsh -w cluster[1-3]-node[01-08] "hostname"
# Expands to: cluster1-node01, cluster1-node02, ..., cluster3-node08
```

### `-x <hosts>` (--exclude)

**pdsh**: Exclude hosts from the target list

**bssh Native**: `--exclude <hosts>`

**pdsh Compat**: `-x <hosts>`

**Syntax**:
```bash
# Exclude specific hosts
pdsh -w host[1-10] -x host5,host7 "command"

# Exclude with wildcards (glob patterns)
pdsh -w host[1-10] -x "host[3-5]" "command"
pdsh -w web1,web2,db1,db2 -x "db*" "command"

# Exclude with range expressions
pdsh -w node[1-100] -x "node[50-75]" "command"

# Exclude the hosts of a file
pdsh -w node[1-100] -x "^/etc/hosts.down" "command"
```

A pattern of `--filter`, `--exclude` or `-x` is compared with the name of each host as you wrote it, or as `config.yaml` has it, and with its address after ssh_config. One match is enough. A pattern may also have the user, the port, or both, as in `admin@web1:22`.

- `--filter` looks at the address only if the pattern matches no name as you wrote it, or has a user or a port. `--exclude` and `-x` always look at both. ssh_config is not evaluated for a host that is left out by its name, so an error or a `Match exec` command for it does not matter.
- A pattern without a wildcard means the whole name, in upper or lower case. `node1` does not mean `node10`, but `'*node1*'` does. If hosts remain that have the pattern of `--exclude` or `-x` as a part of their names, a warning lists them.
- A host that is excluded by one name is left out under its other names too: if another host of the list has the same address and port, and the same jump host and proxy, a warning lists it. A pattern with a user, as in `user@web1`, means only the logins of this user. bssh compares addresses in all their forms, such as `127.1` and `127.0.0.1`, but does not ask DNS. A name and its address are the same host only if ssh_config or `config.yaml` says so. A `Match exec` command does not run for an excluded host, so if its settings depend on one, or have an error, a warning says that other names of it may be used.
- An exclusion with a wildcard is also compared with `user@name:port` as a whole, so `'*2'` leaves out all hosts with port 22. A warning lists them. `'*@*2:*'` compares each part separately. A filter compares the user and the port only if the pattern has `@` or `:`, and tells upper and lower case of the user apart.
- A pattern that matches no host is an error with status 1 before any connection. An entry of a file may match none, but one entry of the file has to match.
- Brackets with numbers are ranges: `web[1,2]` means `web1` and `web2`, and `web[12]` means `web12`. If `--filter` or `--exclude` has the latter and there is a `web1` or `web2`, bssh asks for a clear form with an error. Other brackets, as in `web[a-c]`, are sets of characters.

**Examples**:
```bash
# Exclude maintenance hosts
pdsh -w prod[1-20] -x prod15,prod16 "systemctl status nginx"

# Exclude all database servers
pdsh -w web1,web2,web3,db1,db2,db3 -x "db*" "uptime"

# Exclude a range
pdsh -w compute[001-100] -x "compute[080-100]" "check-gpu.sh"
```

### `-g <group>` (--group) [Not Supported]

**pdsh**: Select host group from GENDERS file

**bssh Alternative**: Use cluster configuration in `~/.config/bssh/config.yaml`

**Migration**:
```bash
# pdsh with GENDERS
pdsh -g webservers "command"

# bssh equivalent
bssh --cluster webservers "command"
```

**Config file** (`~/.config/bssh/config.yaml`):
```yaml
clusters:
  webservers:
    nodes:
      - web1.example.com
      - web2.example.com
      - web3.example.com
```

## Execution Control Options

### `-f <N>` (--fanout)

**pdsh**: Set fanout (maximum parallel connections)

**bssh Native**: `--parallel <N>`

**pdsh Compat**: `-f <N>`

**Default**:
- pdsh: 32
- bssh native: 10
- bssh pdsh mode: `parallel` in the `defaults` of `config.yaml`, else 32

The value must be at least 1.

**Syntax**:
```bash
# Limit to 10 concurrent connections
pdsh -w host[1-100] -f 10 "command"

# Sequential execution (one at a time)
pdsh -w hosts -f 1 "command"
```

**Examples**:
```bash
# Conservative fanout for heavy operations
pdsh -w nodes -f 5 "apt upgrade -y"

# High fanout for quick checks
pdsh -w servers -f 50 "uptime"

# Sequential for ordered operations
pdsh -w backup[1-3] -f 1 "rsync-backup.sh"
```

**Performance Notes**:
- Higher fanout = faster completion, but more load on local system
- Lower fanout = slower completion, but gentler resource usage
- Optimal fanout depends on: network bandwidth, target load, command type

### `-b` (--batch)

**pdsh**: Batch mode - single Ctrl+C terminates all jobs

**bssh Native**: `--batch`

**pdsh Compat**: `-b`

**Behavior**:
- **Without `-b`**: First Ctrl+C shows status, second Ctrl+C terminates (default)
- **With `-b`**: Single Ctrl+C immediately terminates all jobs

**Syntax**:
```bash
# Batch mode for scripts
pdsh -w hosts -b "long-running-command"
```

**Examples**:
```bash
# In CI/CD pipelines
pdsh -w servers -b "deploy-script.sh"

# For automation where immediate termination is needed
bssh -H nodes --batch --timeout 600 "backup-operation"
```

### `-k` (--fail-fast)

**pdsh**: Stop execution on first failure

**bssh Native**: `--fail-fast`

**pdsh Compat**: `-k`

**Behavior**:
- After the first host that fails (no connection, or an exit status other than 0), no other host starts, and running commands are ended. The exit status is that of the host that failed
- Useful for critical operations that require all hosts to succeed

**Syntax**:
```bash
# Stop if any host fails
pdsh -w hosts -k "critical-deployment.sh"
```

**Examples**:
```bash
# Critical security update
pdsh -w production -k "apply-security-patch.sh"

# Database schema migration (must succeed on all)
pdsh -w db-cluster -k "migrate-schema.sql"

# Combined with --require-all-success (not in pdsh mode)
bssh -H hosts --fail-fast --require-all-success "health-check.sh"
```

## Timeout Options

### `-t <seconds>` (--connect-timeout)

**pdsh**: SSH connection timeout

**bssh Native**: `--connect-timeout <seconds>`

**pdsh Compat**: `-t <seconds>`

**Default**: the ssh_config `ConnectTimeout` of the host, else 30 seconds. The value bounds the TCP connect and the SSH handshake, not authentication.

`-t 0` means no connect timeout from bssh (the operating system's TCP connect timeout still applies). Earlier versions failed immediately with `-t 0`.

**Syntax**:
```bash
# Short timeout for fast failure detection
pdsh -w hosts -t 5 "command"

# Longer timeout for slow networks
pdsh -w remote-hosts -t 60 "command"
```

**Examples**:
```bash
# Quick connectivity test
pdsh -w datacenter[1-100] -t 3 "echo ok"

# Reliable connection over WAN
pdsh -w cloud-instances -t 90 "deploy.sh"
```

### `-u <seconds>` (--command-timeout)

**pdsh**: Command execution timeout

**bssh Native**: `--timeout <seconds>`

**pdsh Compat**: `-u <seconds>`

**Default**: 300 seconds (5 minutes)

A command that takes longer is ended, with the message `pdsh@localhost: host: command timeout`. Its exit status is 124.

**Syntax**:
```bash
# Short timeout for quick commands
pdsh -w hosts -u 10 "uptime"

# Long timeout for slow operations
pdsh -w hosts -u 3600 "backup-database.sh"

# No timeout (unlimited execution)
pdsh -w hosts -u 0 "indefinite-process"
```

**Examples**:
```bash
# Quick health check with short timeout
pdsh -w webservers -u 5 "curl -s http://localhost/health"

# Long-running backup operation
pdsh -w databases -u 7200 "pg_dump | gzip > backup.sql.gz"

# Continuous monitoring (no timeout)
pdsh -w monitors -u 0 "tail -f /var/log/app.log"
```

**Combined Timeout Example**:
```bash
# 10s to connect, 600s to run command
pdsh -w hosts -t 10 -u 600 "deploy-application.sh"
```

## Output Control Options

### `-N` (--no-prefix)

**pdsh**: Disable hostname prefix in output

**bssh Native**: `--no-prefix`

**pdsh Compat**: `-N`

**Behavior**:
- **Without `-N`**: `hostname: output line` in pdsh mode, as pdsh prints it, and `[hostname] output line` with `bssh --stream`
- **With `-N`**: `output line` (no prefix)
- In pdsh mode, each line appears as it arrives, also on a terminal, and there is no header or summary. The name is that of `-w`, without the user and the port, unless two hosts have the same name. The bytes of a line stay as they are, and each line ends with a line feed, also a last one that had none
- Messages about hosts go to standard error, as in `pdsh@localhost: web1: ssh exited with exit code 1`
- No effect with `--output-dir`, whose files have no prefixes

**Syntax**:
```bash
# No hostname prefix
pdsh -w hosts -N "hostname"
```

**Examples**:
```bash
# Default behavior (with prefix)
pdsh -w web[1-2] "echo hello"
# Output:
# web1: hello
# web2: hello

# Show hosts with the same output together
pdsh -w web[1-2] "uname -r" | dshbak -c

# With -N flag (no prefix)
pdsh -w web[1-2] -N "echo hello"
# Output:
# hello
# hello

# Useful for parsing output
pdsh -w db-servers -N "SELECT COUNT(*) FROM users;" | awk '{sum+=$1} END {print sum}'
```

### `--stream` [bssh Extension]

**pdsh**: N/A (use dshbak for output processing)

**bssh Native**: `--stream`

**pdsh Compat**: Not exposed by the pdsh-compatible parser; use native bssh mode

**Behavior**:
- Forces stream mode (real-time output with prefixes)
- Disables TUI mode
- Useful when piping output

**Syntax**:
```bash
# Stream mode with prefixes
bssh -H hosts --stream "tail -f /var/log/syslog"

# Stream mode without prefixes
bssh -H hosts --stream --no-prefix "command"
```

**Examples**:
```bash
# Monitor logs in real-time
bssh -H webservers --stream "tail -f /var/log/nginx/access.log"

# Pipe to grep
bssh -H servers --stream "systemctl status nginx" | grep "active (running)"
```

### `--output-dir <dir>` [bssh Extension]

**pdsh**: N/A

**bssh Native**: `--output-dir <directory>`

**pdsh Compat**: Not exposed by the pdsh-compatible parser; use native bssh mode

**Behavior**:
- Saves each host's output to separate files
- Creates timestamped filenames (local time), with headers and a summary, and never replaces existing files

**Syntax**:
```bash
bssh -H hosts --output-dir ./results "command"
```

**Examples**:
```bash
# Save diagnostic outputs
bssh -H servers --output-dir ./diagnostics-$(date +%Y%m%d) "system-info.sh"

# Per-host logs
bssh -H cluster --output-dir ./logs "journalctl -n 100"
```

**Output Structure**:
```
results/
├── host1_20250117_143022.stdout
├── host1_20250117_143022.stderr
├── host2_20250117_143022.stdout
└── summary_20250117_143022.txt
```

## Authentication Options

### `-l <user>` (--login)

**pdsh**: Specify remote username

**bssh Native**: `-l <user>` or `--login <user>`

**pdsh Compat**: `-l <user>`

**Syntax**:
```bash
# Specify username
pdsh -w hosts -l admin "command"

# Alternative: user@host syntax
pdsh -w admin@host1,admin@host2 "command"
```

The user applies to the hosts given with `-w`, not to jump hosts from `ProxyJump` or `jump_host`.

**Examples**:
```bash
# Admin operations
pdsh -w production -l root "systemctl restart nginx"

# User-specific commands
pdsh -w devservers -l deploy "cd /app && git pull"
```

### `-i <identity_file>` [bssh Extension]

**pdsh**: N/A (uses SSH config)

**bssh Native**: `-i <path>` or `--identity <path>`

**pdsh Compat**: Not exposed by the pdsh-compatible parser; use native bssh mode

**Syntax**:
```bash
# Use specific SSH key
bssh -H hosts -i ~/.ssh/production_key "command"
```

**Examples**:
```bash
# Production key
bssh -H prod-servers -i ~/.ssh/prod_rsa "deploy.sh"

# Encrypted key (will prompt for passphrase)
bssh -H servers -i ~/.ssh/encrypted_key "command"
```

### `--use-agent` [bssh Native Extension]

**pdsh**: N/A (auto-detects agent)

**bssh Native**: `--use-agent`

**pdsh Compat**: Not exposed by the pdsh-compatible parser; use native bssh mode

**Syntax**:
```bash
# Use SSH agent in native bssh mode
bssh --use-agent -H hosts "command"
```

**Examples**:
```bash
# Force agent authentication
bssh --use-agent -H secure-hosts "sensitive-operation.sh"

# Combined with sudo
bssh --use-agent --sudo-password -H servers "sudo apt update"
```

### `--password` [bssh Native Extension]

**pdsh**: N/A

**bssh Native**: `--password`

**pdsh Compat**: Not exposed by the pdsh-compatible parser; use native bssh mode

**Behavior**: Prompts for SSH password (not recommended for scripts)

**Syntax**:
```bash
# Password authentication
bssh --password -H hosts "command"
# Prompts: "Enter SSH password (used for all hosts):"
```

### `--sudo-password` [bssh Native Extension]

**pdsh**: N/A

**bssh Native**: `--sudo-password`

**pdsh Compat**: `-S` means `--any-failure`; the sudo helper is not exposed by the pdsh-compatible parser

**Behavior**: Prompts for sudo password and auto-injects it

**Syntax**:
```bash
# Sudo password injection
bssh --sudo-password -H hosts "sudo apt update"
# Prompts: "Enter sudo password:"
```

**Examples**:
```bash
# System updates with sudo
bssh --sudo-password -H servers "sudo systemctl restart nginx"

# Combined with SSH agent
bssh --use-agent --sudo-password -H hosts "sudo reboot"
```

## Query and Information Options

### `-q` (--query)

**pdsh**: Show target hosts and exit (do not execute command)

**bssh Native**: (query mode)

**pdsh Compat**: `-q`

**Behavior**:
- Lists all hosts that would be targeted
- Applies exclusions and filters
- Does not execute any commands

**Syntax**:
```bash
# Query mode
pdsh -w host[1-10] -q

# Query with exclusions
pdsh -w host[1-10] -x host[3-5] -q
```

**Examples**:
```bash
# Verify hostlist expansion
pdsh -w compute[01-20] -q
# Output:
# compute01
# compute02
# ...
# compute20

# Check exclusion pattern
pdsh -w web1,web2,db1,db2,cache1 -x "db*,cache*" -q
# Output:
# web1
# web2

# Verify final host list before execution
pdsh -w production[1-50] -x "production[10-15]" -q
```

**Use Cases**:
- Verify hostlist expressions expand correctly
- Check that exclusion patterns work as expected
- Audit target hosts before running destructive commands
- Debug host selection issues

### `-V` (--version)

**pdsh**: Show version information

**bssh Native**: `-V` or `--version`

**pdsh Compat**: `-V`

**Syntax**:
```bash
pdsh --version
```

**Example Output** (when running as pdsh):
```
pdsh X.Y.Z
```

X.Y.Z is the version of bssh.

### `-h` (--help)

**pdsh**: Show help message

**bssh Native**: `-h` or `--help`

**pdsh Compat**: `-h`

**Syntax**:
```bash
pdsh --help
```

## Exit Code Options

### `-S` (--any-failure)

**pdsh**: Return exit status of any failing remote command

**bssh Native**: `--any-failure`

**pdsh Compat**: `-S`

**Behavior**:
- Returns the **largest** exit code from any host
- If all succeed (exit 0), returns 0
- If any fail, returns the highest failure code
- A host that cannot be reached counts as 1
- Cannot be combined with `--require-all-success` or `--check-all-nodes`

**Syntax**:
```bash
pdsh -w hosts -S "command"
```

**Examples**:
```bash
# Capture worst failure
pdsh -w servers -S "health-check.sh"
# Exit codes: host1=0, host2=1, host3=2
# pdsh returns: 2

# Use in scripts
if pdsh -w cluster -S "verify.sh"; then
    echo "All hosts OK"
else
    echo "At least one host failed (exit code: $?)"
fi
```

### `--require-all-success` [bssh Extension]

**pdsh**: N/A (pdsh default behavior is similar)

**bssh Native**: `--require-all-success`

**pdsh Compat**: not available, use `-S`

**Behavior**:
- Returns 0 only if **all** hosts succeed
- Returns 1 if **any** host fails
- Similar to traditional pdsh behavior

**Syntax**:
```bash
bssh -H hosts --require-all-success "command"
```

**Examples**:
```bash
# Health check requiring all to pass
bssh -H production --require-all-success "health-check.sh"

# Combined with fail-fast
bssh -H hosts --fail-fast --require-all-success "critical-operation.sh"
```

### `--check-all-nodes` [bssh Extension]

**pdsh**: N/A

**bssh Native**: `--check-all-nodes`

**pdsh Compat**: not available

**Behavior**:
- Returns main rank's exit code if main rank fails
- Returns 1 if main rank succeeds but others fail
- Useful for MPI-like workloads

**Syntax**:
```bash
bssh -H hosts --check-all-nodes "mpirun ./simulation"
```

## Options Not Supported

The following pdsh options are **not supported** in bssh. Before the command, each of them ends bssh with status 1 and a message that names the alternative, and nothing runs. The same applies to options that pdsh does not have either. Everything from the first word of the command on, or after `--`, belongs to the command.

### RCMD Module Options

| Option | Description | Alternative |
|--------|-------------|-------------|
| `-R <module>` | Select RCMD module | bssh uses SSH only |
| `-M <module>,<module>,...` | Load specific modules | N/A |
| `-L` | List modules | N/A |

**Reason**: bssh uses SSH exclusively for better security and wider compatibility.

### GENDERS Options

| Option | Description | Alternative |
|--------|-------------|-------------|
| `-g <group>` | Target host group | Use native bssh `--cluster <cluster>` with YAML config |
| `-a`, `-A` | Target all hosts | Define "all" cluster in config, and use native bssh `--cluster all` |
| `-X <group>` | Exclude host group | Use `-x` with a hostlist |
| `-F <file>` | Read another genders file | Define the clusters in `config.yaml` |
| `-i` | Use alternate host names | Use the host names that you want to connect to |

**Migration**: Convert GENDERS files to bssh YAML configuration.

### SSH Options

pdsh has no option `-o`. It passes options to `ssh` with the environment variables `PDSH_SSH_ARGS` and `PDSH_SSH_ARGS_APPEND`, which bssh does not read. Set SSH options in `~/.ssh/config`, or run `bssh -H <hosts> -o <option> <command>`.

### Other Options

| Option | Description | Alternative |
|--------|-------------|-------------|
| `-j <jobs>`, `-P <partitions>`, `-C <features>` | Target the hosts of a job, partition or feature | Use `-w` with these hosts |
| `-v` | Skip hosts that are down | Use `-x` with these hosts |
| `-d` | Enable debug output | Use native bssh with `-v`, `-vv`, or `-vvv` |
| `-K` | Keep the domain of host names in the output | Not needed, bssh shows the names as they were given |
| `-Q` | List the hosts | Use `-q`, which lists only the hosts and not the option settings |

As in pdsh, options can be combined (`-Nw host`), a value can follow without a space (`-whost`), the last of several options counts, except for `-w` and `-x`, which add up, and a wrong command line ends with status 1.

## bssh-Specific Extensions

These options are available in native bssh mode, not through the pdsh-compatible parser:

### Advanced Features

| Option | Description | Example |
|--------|-------------|---------|
| `-J <hosts>` | Jump host (bastion) | `bssh -J bastion -H internal-hosts "cmd"` |
| `-L <spec>` | Local port forwarding | `bssh -L 8080:web:80 -H hosts "cmd"` |
| `-R <spec>` | Remote port forwarding | `bssh -R 80:localhost:8080 -H hosts "cmd"` |
| `-D <spec>` | Dynamic forwarding (SOCKS) | `bssh -D 1080 -H hosts "cmd"` |
| `-F <file>` | SSH config file | `bssh -F ~/.ssh/custom_config -H hosts "cmd"` |
| `--cluster <cluster>` | Use cluster from config in native bssh mode | `bssh --cluster production "cmd"` |
| `--filter <pattern>` | Filter hosts in native bssh mode | `bssh -H web1,web2,db1 --filter "web*" "cmd"` |

### Verbosity Levels

| Option | Description |
|--------|-------------|
| `-v` | Verbose (INFO level) |
| `-vv` | More verbose (DEBUG level) |
| `-vvv` | Maximum verbosity (TRACE level) |

**Example**:
```bash
# Debug connection issues
bssh -vv -H problematic-host "command"
```

### Modern Output Modes

| Option | Description |
|--------|-------------|
| `--stream` | Stream mode with real-time output |
| `--output-dir <dir>` | Save per-host output to files |
| `--no-prefix` | Disable hostname prefix (`-N` has this meaning only in pdsh mode) |

### Exit Code Strategies

| Option | Description |
|--------|-------------|
| `--require-all-success` | Return 0 only if all hosts succeed |
| `--check-all-nodes` | Return main rank code, or 1 if others fail |
| `--any-failure` | Return largest exit code (`-S` has this meaning only in pdsh mode) |

## Summary

### Full Option Compatibility Matrix

| Category | pdsh Options | bssh Support | Notes |
|----------|--------------|--------------|-------|
| **Host Selection** | `-w`, `-x`, `-g`, `-a`, `-X` | ✅ Partial | `-w`, `-x` supported; use config for groups |
| **Execution** | `-f`, `-b`, `-k` | ✅ Full | Direct mapping |
| **Timeouts** | `-t`, `-u` | ✅ Full | Direct mapping |
| **Output** | `-N` | ✅ Full | Direct mapping; native bssh additionally provides `--stream` and `--output-dir` |
| **Authentication** | `-l` | ✅ Full | Native bssh additionally provides `-i`, `--use-agent`, `--password`, and `--sudo-password` |
| **Query** | `-q` | ✅ Full | Direct mapping |
| **Exit Codes** | `-S` | ✅ Full | Plus additional strategies |
| **RCMD Modules** | `-R`, `-M`, `-L` | ❌ None | SSH-only by design |
| **Debug** | `-d` | ❌ None | Use native bssh with `-v`, `-vv`, `-vvv` |

### Recommended Reading

- [pdsh Migration Guide](pdsh-migration.md) - Complete migration instructions
- [pdsh Examples](pdsh-examples.md) - Real-world usage examples
- [bssh README](../README.md) - Full feature documentation

---

**Note**: This document is maintained as part of the bssh project. For the latest version, see https://github.com/lablup/bssh/blob/main/docs/pdsh-options.md
