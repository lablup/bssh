# Changelog

All notable changes to bssh will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Building bssh from source needs Rust 1.100 or newer, which `smallvec` 2 requires. The Debian and Launchpad PPA packages are built with Rust 1.100 (`1.100.1`).

### Dependencies

- Updated `smallvec` to 2.0.0 and `ipnetwork` to 0.22.0, and the other Rust packages to their latest compatible versions.

## [3.4.0] - 2026-12-28

### New Features

- `SSH_ASKPASS` and `SSH_ASKPASS_REQUIRE` are supported for every question: `--password`, `--sudo-password`, login passwords, keyboard-interactive prompts, key passphrases, security key PINs, `AddKeysToAgent ask`, `ControlMaster ask`, `bssh-keygen` and `bssh-server hash-password`. The program also shows the security key touch notice when standard error is not a terminal or `BatchMode` is on. It is ended on the time limit, Ctrl+C, SIGTERM, SIGHUP and exit. The README and man page list the differences from OpenSSH (#389).
- Keyboard-interactive authentication, which servers use for one-time codes and PAM, works in direct, jump-host, interactive, and file-transfer connections. bssh shows the server's prompts on the terminal, prefixed with `(user@host)`, in at most `NumberOfPasswordPrompts` attempts. `KbdInteractiveAuthentication` and `ChallengeResponseAuthentication` now take effect, and `PreferredAuthentications` sets its place. It is skipped in `BatchMode`, without a terminal, and when the server does not offer it. A password given with `--password` is tried before these prompts and is never sent as an answer to one (#385).
- Servers that require several methods, such as a public key followed by a code or a password, are supported. After a method succeeds partially, bssh continues with the methods the server still requires (#385).
- `AddKeysToAgent` in ssh_config (and `-o AddKeysToAgent=...`) now takes effect for direct, jump-host, interactive, and file-transfer connections. It accepts `yes`, `no`, `ask`, `confirm`, a lifetime such as `1h`, and `confirm 1h`. A key read from a file is added to the agent after the server accepts it, once per run even across parallel hosts, so for a shared key the first host that tries to add it decides the lifetime and confirmation; problems with adding it never fail the connection. `bssh -G` prints the value as OpenSSH does, and an invalid value is now a configuration error. It has no effect for a host whose `IdentityAgent` is `none` or a socket other than `SSH_AUTH_SOCK` (#384).
- With `AddKeysToAgent` enabled, a configured key that the agent already holds is signed by the agent without reading its file, so an encrypted key no longer asks for its passphrase on every run. The file is used only when the agent is unreachable, does not list the key, or closes the connection before it answers (#384).
- Host files work in `-H`, `--filter`, `--exclude`, and in `-w` and `-x` of the pdsh mode, as the documentation already said: `^PATH` stands for the entries of the file, also next to other items. An error names the file and the line, and stops the run before any connection (#417).
- Settings of bssh-server take effect: `server.timeout` is the time to log in, `server.keepalive_interval` asks silent clients for an answer, `security.session_timeout` ends a connection with its programs, `sftp.enabled` and `scp.enabled` turn the transfer methods off, and `shell.env` and the `shell`, `home` and `env` of a user hold for commands and shells alike, also after a login with a key (#410).
- The limits of bssh-server for connections without a login can be set with `security.max_pending_logins` and `security.max_pending_logins_per_address`. The defaults stay the same. The environment variables `BSSH_MAX_PENDING_LOGINS`, `BSSH_MAX_PENDING_LOGINS_PER_ADDRESS`, `BSSH_MAX_SESSIONS_PER_USER`, `BSSH_IDLE_TIMEOUT` and `BSSH_SESSION_TIMEOUT` set the options with these names, and the container guide has an example for many connections of one user (#410).
- **The file transfer filter of bssh-server takes effect.** With `filter.enabled: true`, the rules hold for each operation of the built-in SFTP and SCP. All conditions of a rule must match, including `min_size` and `max_size`, and the operations `stat`, `setstat`, `symlink` and `readlink` are documented. Rules are compared with the real path on the host, after links and `root`. Commands and shells are not filtered, and the start says so (#410).
- **The audit log of bssh-server takes effect.** With `audit.enabled: true`, logins, sessions, commands, shells, file operations of SFTP and SCP with their result and byte count, refusals of the filter, and bans are written to a file, an OpenTelemetry collector or Logstash. The new setting `tls` encrypts the connection to Logstash. Names and commands of clients are escaped, and commands can contain passwords. Sessions do not wait for the log: events that cannot be written wait in a queue, and those that are lost are counted (#410).
- bssh-server raises its limit of open files to the hard limit of the system, and gives programs the limit that it was started with (#410).
- A client that bssh-server refuses because of `max_connections` or `max_sessions_per_user` gets the reason instead of a failed login (#410).
- `bssh-server check-config` runs the check of the start, with the same options and environment variables. It reports everything that keeps the server from starting, settings that have no effect, and host keys, a `users_file` and an audit log that other users have access to. `bssh-server gen-config` describes every setting (#410).
- **Commands on bssh-server read the input of the client**, so `rsync`, `git clone`, `git push`, `tar` in a pipe and `ssh host 'cat > file'` work. They used to get no input. A client waits for a command that reads slowly (#411).
- A command on bssh-server gets a terminal if the client asks for one, as with `ssh -t host top` (#411).
- bssh-server offers the key exchange methods `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384` and `ecdh-sha2-nistp521`, as OpenSSH does (#411).

### Changed

- **The files of `--output-dir` have the whole output.** They kept only the last 10 MB of standard output and of standard error. They now grow while the hosts run, and the time in their names is that of the start. Until a host has ended, and if it has no exit status, the header has the line `# Incomplete: end missing` instead of the exit status (#431).
- `upload`, `download`, `ping` and `network-ping` print only what failed with `-q` or `LogLevel QUIET` (#431).
- Library: `execute_with_streaming` returns results without the output with `OutputMode::File`, as it did with `OutputMode::Stream`, because it is in the files. Read it there, or use `execute`, which still returns all of it, and `save_outputs_to_files`. `FileTransferParams` has the new public field `quiet`, which code that builds the struct has to set, and `network_ping_nodes` and `ping_nodes_with_batch_mode` have a new last parameter `quiet` (#431).
- **The default keys, such as `~/.ssh/id_ed25519`, are only used if no key is named**, as with `ssh`. With `-i`, `IdentityFile` in ssh_config or `ssh_key` in `config.yaml`, bssh also offered the default keys. A login that only worked because of that fails now, and says which files were tried and which default keys were not. Add the default key with another `-i` or `IdentityFile`, or remove the setting for a key that the host does not take. A `-i` whose file does not exist gives a warning and does not count. Jump hosts keep their default keys unless a key is named for the jump host itself (#432).
- **`IdentityAgent` takes effect**, as with `ssh`: `none`, `SSH_AUTH_SOCK`, `$VAR`, `${VAR}` and a path with `~`, `~user` and tokens, for each host and jump host. bssh used to say that it does not support this setting. It also decides about `AddKeysToAgent`, `ForwardAgent yes` and `SSH_AUTH_SOCK` in `KnownHostsCommand` and `LocalCommand`. An agent that cannot be reached counts as no agent, and without one, `ForwardAgent PATH` forwards nothing either. Check old `IdentityAgent` lines in ssh_config (#432).
- **Keys are offered in the order of `ssh`**: the certificates of `CertificateFile`, the named keys or default keys that the agent holds, the other keys of the agent, and then the other files as they are named. The files came before the other keys of the agent. A server that allows few attempts (`MaxAuthTries`) can now refuse a login if the agent holds many keys. The error says so, and `IdentitiesOnly yes` leaves out those that are not named. The order of the default keys is `id_rsa`, `id_ecdsa`, `id_ecdsa_sk`, `id_ed25519`, `id_ed25519_sk`, `id_mldsa44_ed25519`, `id_dsa`; `id_ed25519` came first. `-i` and `-o IdentityFile` count in their order on the command line, and `FILE-cert.pub` only without `CertificateFile` (#432).
- **bssh asks for the passphrase of a key after the server has accepted the key**, as `ssh` does, and not for a key that the host does not take. After a wrong passphrase it asks again, up to `NumberOfPasswordPrompts` times (#432).
- **In a session of Backend.AI, `bssh sub1 hostname` runs `hostname` on the node `sub1`.** It ran the command `sub1 hostname` on all nodes. The first word is a destination if it is exactly the name of a node, or if an option such as `-W`, `-N` or `-s` is only for one destination, so `mpirun`, `rsync`, `scp -S` and `git` can use bssh there. A text with a space, or with `/`, is always a command, also if it has `@`, `:` or a dot in it. Put a command in quotes if its first word is the name of a node (#432).
- A login without any key and without another method says what is missing, instead of `Permission denied (publickey)`. The exit code is still 255 (#432).
- **`-t` without a local terminal requests no remote one**, as with `ssh`, and says so. `-tt` requests one all the same (#427).
- **pdsh mode prints as pdsh**: `host: line` as the lines arrive, or only the line with `-N`, without header, summary and TUI. Messages about hosts go to standard error in the form of pdsh, so `dshbak` can read the output (#427).
- Ctrl+C ends a command on one host at the first press, as with `ssh` (#427).
- `-H` or `--cluster` without a command runs the `RemoteCommand` of each host, if all of them have one (#427).
- **bssh-server does not start with settings that are wrong or cannot take effect.** The error lists all of them. New errors are: unknown settings in the configuration file or in `users_file`; a `users_file` that is missing or invalid also without password authentication; `authorized_keys_dir` together with `authorized_keys_pattern`; a `sftp.root` or `scp.root` that is not a directory; a `shell.default` that is not an executable file; variables such as `LD_PRELOAD` in `shell.env` or the `env` of a user; invalid entries of `whitelist_ips`; 0 for `max_auth_attempts`; and `-p 0` (#410).
- **bssh-server does not start with `audit.enabled: true` if the audit log cannot be written**: without an exporter, with a file that cannot be opened or is a symbolic link, with an encrypted collector on a system without root certificates, or with an `endpoint` that has a path, which OTLP over gRPC does not use. The setting had no effect before (#410).
- Library: `AuditEvent` takes texts as `&str` and has its paths as escaped text, `AuditManager::log` does not wait, `AuditExporter` has one method for a batch, and `FileExporter` has no rotation of its own, which no setting could turn on. It creates a new file when the old one was moved (#410).
- **bssh-server does not start with filter rules that are wrong or could never match**, if the filter is enabled: rules without a condition, unknown operations, patterns with `{}`, `[^` or an empty range, relative paths, and extensions with a dot, among others (#410).
- With `sftp.root` or `scp.root`, bssh-server follows the links of a path itself and then uses the file that it checked, also if another program changes the directory at the same time (#410).
- Library: `FilterRule` has the new field `size`, `FilterPolicy::from_config` returns an error for each wrong rule, and `SftpHandler` and `ScpHandler` have `with_filter` (#410).
- **bssh-server has no limits after the login by default, as OpenSSH.** `server.max_connections` was 100, `security.max_sessions_per_user` 10 and `security.idle_timeout` 3600 seconds without a setting. Now 0 is the default and means no limit. Set them on a server that several people share. The defaults of the library's `ServerConfig` and `SessionConfig` are the same, and `SessionConfig` has no `MIN_SESSIONS_PER_USER` and `MIN_TOTAL_SESSIONS` anymore (#410).
- One connection to bssh-server can have at most 10 shells, commands and subsystems at a time, as with the default of `MaxSessions` of OpenSSH. A further one is refused, and the others go on (#410).
- When the system has no files or processes left, bssh-server refuses new connections with a message, and logs that at most once per minute instead of ten times per second. A login that fails for this reason counts for no ban. The limit of 10 logins per second from one address holds only for failed ones (#410).
- **`server.timeout` is the time to log in**, with a default of 120 seconds. With `security.idle_timeout`, an idle connection ends after this many seconds without a request, input or output. Packets that only keep the connection open, such as those of `ServerAliveInterval`, do not count. A command or shell without a terminal, an SFTP session and an SCP transfer keep their connection while they run, also if they are silent. A silent shell or command on a terminal does not. `security.session_timeout` is the limit for all of them (#410).
- bssh-server asks clients that are silent for `server.keepalive_interval` seconds, 60 by default, for an answer, and disconnects them after three requests without one. `keepalive_interval: 0` turns this off (#410).
- **Commands on bssh-server run with the shell of the user, as shells do**, and users without a shell of their own get `shell.default` for both. A user with `nologin` cannot run commands. `HOME`, `USER`, `LOGNAME` and `SHELL` always describe the user, also if `shell.env` has them (#410).
- As with OpenSSH, a user of bssh-server whose shell does not exist or is not an executable file cannot log in, not even for SFTP. The start and `check-config` warn about such users, and all others can log in (#410).
- Login shells of bssh-server get a name that starts with `-`, as with OpenSSH, instead of the option `-l`, which not every shell has (#410).
- **SIGTERM and SIGINT end the programs of bssh-server.** Clients are told that the server is stopping, and programs get SIGHUP, and SIGKILL 5 seconds later. The server ends after less than 10 seconds, also if a disk does not answer a request. SIGHUP used to end the server at once, and now has no effect but a warning in the log, because the server reads its configuration only when it starts. Remove `ExecReload` from a systemd unit that was made after the old documentation (#410).
- bssh-server locks its PID file while it runs. A file that was left by a crash no longer keeps it from starting if another process has the ID, for example in a container that starts again (#410).
- An `scp` command for bssh-server that is not a transfer of a client, such as `ssh host scp a b`, fails with a message. Use the path of the program, as in `/usr/bin/scp a b`. The path of a transfer may have quotes, as other clients send them, and there must be only one: the server used to transfer the first one of several, and to report success (#410).
- The help of `bssh-server` says that `-D`/`--foreground` has no effect, because the server always stays in the foreground (#410).
- Library: `BsshServer::run_until` ends the server and its programs in an orderly way. `ServerConfig` has the new fields `keepalive_interval_secs`, `sftp_enabled`, `required_rsa_size`, `filter` and `audit`, `auth_timeout` returns an `Option`, `banner` takes effect, and `BsshServer::run` refuses `allow_keyboard_interactive`. `ServerConfig::check` and `ServerFileConfig::check` return errors and warnings, and `read_config` loads a file without the check. `SessionInfo::activity` replaces `last_activity`, and `SessionManager` has no `get_idle_sessions` and `cleanup_idle_sessions` anymore, because connections end themselves (#410).
- **`RequiredRSASize` in ssh_config and `-o RequiredRSASize` now apply.** bssh only printed that it does not support the option, and used RSA keys of every size. A smaller host key is now refused, also if known_hosts has it and with `StrictHostKeyChecking no`, and a smaller user key is not offered. RHEL, Fedora and other distributions set 2048 for all hosts, so hosts and users with 1024-bit RSA keys cannot connect from there anymore. The remedy is a new key. If a host has a larger key already, but known_hosts has only the small one, remove the old line. For an old host that cannot get a new key, set `RequiredRSASize 1024` in its `Host` block in `~/.ssh/config`. Without a setting, the limit is 1024 bits, as in OpenSSH (#407).
- `RequiredRSASize` accepts every number up to 2147483647, as OpenSSH does. Values below 1024 or above 16384 were errors, and those below 2048 gave a warning. A value below 1024 has no effect (#407).
- `-o RequiredRSASize` applies to a jump host if it is larger than the value that ssh_config gives the jump host. It never lowers it (#407).
- The error `Wrong server signature` says that an RSA host key with less than 1024 or more than 8192 bits can be the reason, because bssh cannot check these (#407).
- If a server announces an RSA key with more than 8192 bits, which bssh cannot check, the warning of `UpdateHostKeys` says so. It said that a signature was wrong. As before, known_hosts stays as it is (#407).
- The client no longer offers the key exchange methods `diffie-hellman-group15-sha512` and `diffie-hellman-group17-sha512`, which OpenSSH does not have either. Add them with `KexAlgorithms` if a server needs them, as in `-o KexAlgorithms=+diffie-hellman-group15-sha512`. `diffie-hellman-group16-sha512` and `diffie-hellman-group18-sha512` stay in the default list, now in the order of OpenSSH (#400).
- **bssh-server no longer offers `diffie-hellman-group15-sha512` to `diffie-hellman-group18-sha512`**, because a client can make the server compute with these large groups before it logs in. A client that is configured to use only these cannot connect anymore. It needs a Curve25519, NIST curve or post-quantum method, the group exchange, or group 14 (#400).
- **bssh-server closes a connection that has no login after 120 seconds**, and refuses new ones while 100 connections, or 50 from one address, have no login yet. 120 seconds and 100 connections are also the default limits of OpenSSH. A refused client gets a line of text as the reason. `max_connections` counts only connections with a login now, so clients that do not log in take no places (#400).
- **bssh-server does not start if `users_file` cannot be read or is invalid while password authentication is enabled**, or if a configuration file in a default location has an error. The message names the file (#400).
- After a failed login attempt, bssh-server still names the method, so that a client can try another key or ask for the password again, up to `max_auth_attempts`. With both methods enabled, clients such as `ssh` gave up after the first refused key or password (#400).
- **A bssh-server shell without a request for a terminal, as with `ssh -T host` or `ssh host < script`, runs with pipes, as with OpenSSH.** It used to run on a terminal, which repeated the input, showed prompts, ended lines with CRLF, mixed both output streams and changed binary data. It is still a login shell, but not an interactive one: it shows no prompt, and does not read files such as `.bashrc` on its own. Request a terminal with `ssh -tt` if a script needs one (#400).
- bssh refuses session, X11, direct-tcpip and direct-streamlocal channels that a server opens. They used to be accepted and kept without a use. Remote and agent forwarding are not affected (#400).
- **bssh-server runs every command as the client sent it, as OpenSSH does.** It refused commands with `;`, `&&`, `||`, `<`, variables, `$(...)` or several lines with status 126, so tools such as Ansible and the launcher of Open MPI did not work. A command need not be UTF-8. Commands are not filtered: what they may do is up to the permissions of the system (#411).
- **Commands on bssh-server have no time limit by default, as with OpenSSH.** They ended after 3600 seconds. `shell.command_timeout` sets a limit, which a server that several people share should have. A file that `gen-config` made before has `command_timeout: 3600`, and keeps this limit until you change it to 0. `ExecConfig` of the library has no limit by default either (#411).
- Library: `ExecConfig` has no blocked commands by default, and `CommandExecutor` checks a command only against the lists that are set. With `allowed_commands`, a command with any shell syntax is refused. Set `blocked_commands` to keep the old default list. `CommandExecutor::execute` takes the command as an `OsStr`, and `ScpCommand::parse` also takes bytes (#411).
- **A program on bssh-server that a signal ends is reported as such, as with OpenSSH.** `ssh` and `bssh` end with 255. The status used to be 1 (#411).
- **bssh-server refuses RSA keys with fewer than 1024 bits**, for logins and as host keys. The new setting `security.required_rsa_size` and the variable `BSSH_REQUIRED_RSA_SIZE` raise the limit, as `RequiredRSASize` of `sshd` does (#411).
- Users of bssh-server start in the home directory of the system, such as `/root` for `root`, if the configuration has none. It used to be `/home/NAME` (`/Users/NAME` on macOS) for every login with a key (#411).
- Without a home directory that can be entered, commands and shells on bssh-server start in `/` and say so on standard error. They used to fail (#411).
- **The SFTP request `rename` of bssh-server does not replace a file anymore, as with OpenSSH.** The extension `posix-rename@openssh.com` does, and OpenSSH's `sftp` uses it for `rename`. A client without the extension has to remove the old file first. With a filter, replacing something also needs the operation `delete` for it (#411).
- **`bssh interactive` with one host is a session like that of `bssh host`**, also without `--single-node`. With several hosts, it reads whole lines also at a terminal (#411).
- Ctrl+C at the question of the last host that is not done ends the run with 130, without a second press. `bssh host command` used to end with 255 (#411).
- **A pattern of `--exclude` or `-x` without a wildcard means the whole name of a host, as in pdsh.** `-x node1` also left out `node10`. A warning lists hosts that have the pattern as a part of their names and are used now. `'*node1*'` gives the old result. The same applies to `--filter` (#417).
- **A pattern of `--filter`, `--exclude` or `-x` that matches no host is an error with status 1** before any connection. `--exclude` with a typing error ran the command on the host that should be left out. Of the entries of a file, one has to match. `--exclude 'web[12]'` is an error if it is not clear whether `web12` or `web1` and `web2` are meant (#417).
- **`./config.yaml` counts only for the clusters in it.** `bssh --cluster NAME` uses the file, with its `defaults` and `interactive`, if it has the cluster. All other runs, such as `bssh host`, `bssh -H hosts` and `--cluster` with a cluster of the file in the home directory, take nothing from it anymore, so its `jump_host`, `ssh_key` and `timeout` do not apply to hosts that have nothing to do with it. Add `--config ./config.yaml` to use the file for such a run, or move its settings to `~/.config/bssh/config.yaml`. It used to hide the file in the home directory, whose clusters now work in every directory. A warning says so if both files have the cluster, and `bssh list` shows the clusters of both (#429).
- **The nodes of `--cluster` use `-p`, `-l`, `-o Port` and `-o User`, and `HostName`, `Port` and `User` of ssh_config.** They had no effect. `Host *` counts too, but `config.yaml` wins. The README has the order (#417).
- Files in `--output-dir` have the user in their names if hosts have the same address and port. It was a number (#417).
- `upload` refuses two files with the same target, and `upload -r` and `download -r` use SFTP only, so they need no shell on the host. `download` of a directory without `-r` is an error that names the option (#417).
- **`upload` and `download` keep the access mode of a file or directory, as `scp` does without `-p`.** A new one has the mode of its source, less what the umask takes away, from its start. It had the default mode, so for example a program was not executable. One that exists keeps its mode (#417).
- `download` does not write through a local link in the place of a file or directory that it saves. This is an error now that names the link. The destination itself can be a link (#417).
- bssh-server creates the files and directories of SFTP clients with the mode that the client asks for, less what its umask takes away, as OpenSSH does (#417).
- A file that `scp -O` sends to bssh-server has its mode from the start, and not only after its content (#410).
- On Linux, bssh-server keeps its memory from other programs of its account, as `sftp-server` of OpenSSH does. It leaves no core dump anymore (#410).
- SFTP clients get the first part of the list of a large directory from bssh-server sooner, because the server reads it in parts. It used to read all of it before the first answer, and kept it in memory (#410).
- Library: `Config::resolve_nodes` takes a `CommandLineLogin`, and its nodes have no settings of ssh_config until `Node::resolve`. `hostlist::HostLists` and `HostSelector` replace `expand_host_specs`, `expand_hostlist_patterns`, `parse_hostfile` and `rejoin_brackets`. `QueryResult` is gone. `tokio_client::Error` has the variants `RemoteDirectory`, `RemoteIsDirectory`, `NotRegularFile`, `LocalLink`, `AtPath` and `SameLocalName`. `SftpClient` has `open_with_mode`, `upload_with_mode`, `stat` and `set_mode`. `download_dir` returns the number of entries that it left out, and `resolve_source_files` returns `SourceFiles` (#417).
- **`upload` and `download` use one connection to each host for everything.** The hosts work on their files independently, and the results are still shown in the order of the files. `download -r` copies from all hosts at the same time instead of one after the other. For Ctrl+C, a host counts as completed when it is done with all files (#425).
- If `upload` or `download` loses the connection to a host, bssh connects again once to the same address, with a warning, and repeats the file that was interrupted. If that fails, or if the server has another host key, the rest of the files of this host are errors, without a login for each (#425).
- `upload` and `download` have no time limit for a file as long as the server sends or takes at least 32 KB of it in 5 minutes. It was 5 minutes for a file, 10 minutes for a directory of `download -r`, and 10 seconds for each SFTP request, so large files could fail on connections with less than 2 MB/s and with busy disks (#425).
- `bssh -G` prints the values that bssh uses where the default of OpenSSH differs, such as `connecttimeout 30` and `stricthostkeychecking accept-new`, and the default keys in the order in which they are tried. It accepts more long options, such as `--connect-timeout` and `--quiet` (#428).
- The older method `zlib` is no longer offered with `Compression yes`, because it also compresses the login (#428).
- `cache-stats` is no longer in the help, because the cache of each run is its own. It still works (#428).
- Library: the fields of `InteractiveConfig` are optional, without `keybindings`, and `PtyConfig` has the new field `first_input` (#428).
- Raised the minimum supported Rust version and the Debian/Launchpad build toolchain from 1.97 to 1.99 (#435).

### Improvements

- **Large outputs need less memory.** Without `--stream`, up to 256 KB of standard output and of standard error of each host stay in memory until they are shown, and more goes to a temporary file without a name in `TMPDIR`. 100 MB from one host took about 320 MB of memory and now take about 45 MB. The file may have 10 GB for all hosts, or what is free on its disk if that is less, and a single one of several hosts takes at most half. If it cannot be written or has no more room, the hosts that print more fail with an error that names `--stream` and `--output-dir`, and bssh ends with 1. `BSSH_MAX_TEMP_OUTPUT_MB` changes the limit (#431).
- With `--stream` and many hosts, output that waits for a slow reader needs about a third of the memory or less. With more hosts than `--parallel`, the next ones start only when the output of the others is read. With more than 32 hosts at a time, a single one sends more slowly if the connection has a long delay (#431).
- If a server refuses one more session on a shared connection (`ControlMaster`), for example because of its `MaxSessions`, bssh says so and opens a connection of its own, as `ssh` does. It used to fail with `control socket I/O failed: early eof`, or to hang until its input ended. `LocalCommand` runs only once (#410).
- Library: `AttachOutcome` has the variant `Refused` for this, and `prepare_attached_session` returns a `PreparedSession` (#410).
- If a server hangs up while a host waits for its turn to ask, for example because of its `LoginGraceTime`, bssh no longer asks for a password or passphrase that it cannot use. It connects this host again once, with its jump hosts or `ProxyCommand` and a new host key check, and asks at once. After 10 seconds without a question, the other hosts go on asking. A password that the server has refused is not sent a second time. There is no second connection after a question for this host, or if the server refused the login by hanging up. If the second connection fails too, the error names the length of the wait and suggests a lower `--parallel`. For keyboard-interactive questions, security key PINs and touches, and `AddKeysToAgent ask`, russh reports the end of the connection only after the answer, so the question is still shown and the error names the wait as a possible cause (#390).
- Library: `Error` has the variants `DisconnectedWhileWaiting`, `DisconnectedAfterWait` and `SecondConnectionFailed`. `AuthMethod::Agent` and `AuthMethod::PublicKeyFile` wait at most 30 seconds for a signature, like the other agent methods (#390).
- If a server closes a connection before it sends its version, for example because of its `MaxStartups`, the error says so, repeats what the server sent instead, and names a lower `--parallel` as a remedy. It used to be "SSH protocol or version negotiation failed" (#400).
- Library: `Error` has the variant `ClosedBeforeKeyExchange` for this. It was `ProtocolNegotiation` (#400).
- russh is updated to 0.67.1, which fixes several security advisories, and all other dependencies to their current versions (#400).
- `--stream` and `bssh host command` take output as soon as it arrives instead of every 50 ms. Output in many small pieces is printed about twice as fast, and hosts whose output waits for a slow reader need about a quarter of the memory (#392).
- The question for a login password names the host, as in OpenSSH: `user@host's password:`, with the `HostKeyAlias` if one is set. It used to name only the user, so with several hosts nobody could tell which one asked. `-o HostKeyAlias` means the destination, so a jump host asks in the name of its own alias or its real name. The password question of interactive mode after a refused key also uses the alias now (#389).
- Questions are asked on the terminal even if standard input is redirected, as in OpenSSH. `bssh host command < file` used to skip passwords, prompts and passphrases. Scripts that must not ask should use `BatchMode yes` (#389).
- In `BatchMode`, `ControlMaster ask` refuses to share the connection without asking, and `--sudo-password` fails unless `BSSH_SUDO_PASSWORD` is set (#389).
- Library: `AuthMethod::with_password_prompt` and `AuthMethod::PasswordPrompt` take the host that the question names. A login question without an answer is `Error::AuthenticationPromptFailed` instead of `Error::IoError`, and an encrypted key whose passphrase nobody can be asked for is `Error::KeyPassphraseUnavailable` (#389).
- Library: `AuthMethod::Skipped` stands in a plan for the methods nobody can be asked for. If the login fails, the error is `Error::MethodsSkipped`, and `Error::login_failure` returns the error it adds to. A security key whose PIN nobody can be asked for is `Error::SecurityKeyPinUnavailable` (#389).
- Library: `ssh::control::AttachPermission` says whether a control master shares its connection. Functions that took a `bool` for this accept both (#389).
- Library: `bssh::security::prompt_secret` asks for a secret on the terminal, `FileTransferParams` has a new public field `batch`, which code that builds the struct has to set, and `ping_nodes_with_batch_mode` is `ping_nodes` with a batch mode (#388).
- "Unsupported SSH config option" warnings are limited to options in effect for a target or one of its jump hosts. Options in other `Host` and `Match` blocks no longer warn (#384).
- `GSSAPIAuthentication yes`, which most Linux distributions set for all hosts, is reported only with `-v`. Options that only change a feature that is off, such as `ForwardX11Trusted` without `ForwardX11`, and `no` for a feature that bssh does not have, are not reported (#401).
- The README and man page state that `FingerprintHash` is parsed but not applied yet (#384, #432).
- Library: `Error` has the variants `HostKeyTooSmall`, `RsaKeyTooSmall` and `KeyEncryptionUnsupported`, and `SshConnectionConfig` has the public field `required_rsa_size`, which code that lists all fields has to set (#407).

### Bug Fixes

- `bssh -G` takes the long options of bssh, such as `--timeout` and `--parallel`, so the command line of a run needs no changes to see its settings. `--strict-host-key-checking`, `--connect-timeout`, `--server-alive-interval` and `--server-alive-count-max` show in the output, and options without a counterpart in ssh_config do not. `-H`, `--cluster`, `--filter`, `--exclude` and `--config` are an error that says why. `-h` and `--help` print the help (#433).
- `bssh -Hhost1,host2 grep -G pattern` and `bssh --cluster=NAME grep -G pattern` run the command. The `-G` was taken as the option of bssh (#433).
- If an SSH agent does not answer, only the first logins of a run wait 5 seconds for it. Later ones wait 1 second, until it answers again. An agent that has listed its keys before in the run still has 30 seconds, for example for a `confirm` question (#433).
- The limits for attempts per host and per address keep up to 65,536 of them. When there are more, the one that is nearest to its full number of attempts gives up its place (#433).
- The passphrase of an encrypted key file is asked for once per run, also without an agent or `AddKeysToAgent`, and reused for the other hosts and jump hosts of the run (#433).
- Forwarded connections of a process share one 16 MiB limit for data that waits outside the channel queues, in addition to the 256 KiB limit per channel (#433).
- The TUI goes on showing new output after a host has printed 10 MB. The view stood still until a key was pressed (#431).
- bssh ends when the terminal that it needs is closed, also if SIGHUP is ignored or does not arrive: the TUI with 129, even while a question is open, and a session on one host with 255. If a terminal closes to which bssh prints the output of commands, the run ends at the next output, as with a pipe that nobody reads. The TUI could go on with all of a processor or wait for the hosts, and a session without an end (#431).
- With more than 25 hosts, the TUI keeps less than 10 MB of each output: all outputs share 512 MB, and each has at least 256 KB (#431).
- The TUI is drawn again when the size of the terminal changes, not only with the next output (#431).
- The TUI does not stand still after Alt+[ and Alt+O until another key is pressed, and it takes keys also if standard input is not the terminal, on macOS too. Keys that arrive together no longer wait for each other, and Ctrl+C ends the TUI at once, also after pasted text (#431).
- If an output would exceed the limit of the shell for the size of files (`ulimit -f`), bssh reports this as an error and ends with 1, instead of being ended by a signal of the system (#431).
- bssh does not ask for the passphrase of a key that the agent holds, also without `AddKeysToAgent`. The public key comes from the file or from `KEY.pub` (#432).
- An RSA key takes one of the attempts that a server allows. bssh offered it with SHA-512 and SHA-256 (#432).
- With `AddKeysToAgent`, bssh asks for the passphrase once for many hosts. It asked for each host that had started before the first answer (#432).
- A login waits up to 30 seconds for an agent that shows a question for another host. It gave up after 5 seconds (#432).
- The keys of an agent can be used if the comment of one of them is not UTF-8, or if bssh cannot read one of them. No key of the agent was used then. As in OpenSSH, bssh takes lists of up to 2048 keys (#432).
- A login that fails says if the agent does not list its keys or has refused to sign (#432).
- A file of more than 1 MiB that is named as a key is not read, and bssh says so (#432).
- `~user` is expanded in `UserKnownHostsFile`, `ControlPath` and `IdentityAgent`. A user that does not exist is an error (#432).
- `ForwardAgent` with a path or variable works the same with and without a jump host or `ProxyCommand` (#432).
- With `--sudo-password`, bssh also offers `SUDO_PROMPT` to bssh-server. It only did so with OpenSSH (#432).
- `bssh-keygen` ends without a panic if nobody reads its output (#432).
- `bssh interactive` uses `SendEnv`, `SetEnv`, `ForwardAgent`, `LocalCommand` and `EscapeChar` of each host, as `bssh host` does, with one host and with several. It ignored them without a message. `-A` and `-o` have an effect there too (#429).
- `ForwardAgent` and `-A` also apply to a command with `--sudo-password` (#429).
- An argument that is not valid UTF-8 gives an error and the exit status 255. bssh crashed (#429).
- `LocalCommand` also runs with `-W`, as in OpenSSH (#429).
- **Without a user name in the command or the configuration, bssh logs in with the name of the account, as OpenSSH does.** `USER` in the environment has no effect anymore, so after `su` without `-` the new user counts. The destination took the name from `USER`, and `bssh host` took `root` without that variable, while jump hosts, `%u` and `-G` used the account. An empty `USER` made every mode fail. Only if the user ID has no account, as in some containers, `USER`, `USERNAME` or `LOGNAME` is used (#429).
- `bssh -H host interactive` with input that is no terminal reports a shell that the server refuses, with the exit status 255. It waited without end, or ended with 0 (#429).
- A `LocalCommand` that fails gives a warning, and the session goes on, as in OpenSSH. The remote command did not run (#429).
- `-N` works for a host with a `RemoteCommand` in ssh_config (#429).
- The exit code of a command counts also if the server closes the connection directly after it. bssh reported the failed goodbye instead, with 255 or 1, in every mode (#429).
- Output that cannot be written, for example to a full disk, is an error also with a control master, whose clients ended with 0. For `bssh host`, the code is 1 as everywhere else, not 255 (#429).
- `bssh -N` ends with 130 after Ctrl+C, not with 0 (#429).
- The TUI ends when its terminal closes. It went on with all of a processor, and SIGTERM had no effect. If it cannot end in three seconds after a signal, for example because nobody reads its terminal, the signal ends it at once (#429).
- SIGHUP and SIGQUIT leave a usable terminal after `bssh interactive` with several hosts (#427). SIGINT and SIGTERM end it also if nobody reads its output, after three seconds at most (#429).
- `bssh interactive` and lost connections do not move the cursor to the top of the screen anymore. bssh leaves the alternate screen only if a remote program has switched to it (#429).
- Without `--stream`, `--output-dir` or the TUI, bssh shows all output of the hosts: standard error of a command that succeeded, which needed `-v`, and what a host printed before its connection broke, its time was over or `--fail-fast` ended its command, which was lost. Long lines are wrapped only at a terminal, not in a file or a pipe (#429).
- Library: `OutputFormatter::format_node_output` and `ExecutionResult::print_output` have no `verbose` anymore, nor has `ExecuteCommandParams`. An error after which output had arrived has it as the context `ArrivedOutput` (#429).
- With `--stream` at a terminal, the output of other hosts waits while a question is open. It appeared in the middle of the answer (#429).
- Characters that are invisible or change the direction of the text are escaped in all messages with text of servers, files and arguments, as they were in the questions of servers (#429).
- `bssh -V` and `-O` do not panic if nobody reads standard error (#429).
- If a server closes the connection during the login, the error names that and shows the text that the server gave as the reason, also for jump hosts. It was `Could not reach the event loop` if that happened while bssh asked for a passphrase (#429).
- What a `ProxyCommand` writes to standard error appears while it runs, as with OpenSSH, for example the address where to log in. bssh showed it only if the command failed (#429).
- The log panel of the TUI shows messages for the user that bssh prints when the TUI ends, such as the request to touch a security key (#429).
- Ctrl+C, `~.` and everything else that is typed reach a shell whose program prints without a pause. bssh read the input only when the output stopped (#429).
- `bssh interactive` with several hosts shows its prompt while a program prints without a pause, so `exit` and Ctrl+D work (#429).
- A `LocalCommand` that takes longer than three seconds keeps the shared connection of a control master. The session failed or got a connection of its own (#429).
- A line of a megabyte in the output of a host takes no minute anymore to be wrapped for the terminal (#429).
- A server that stops answering during the login, or while bssh sends data to it, is given up after the time of `ServerAliveInterval` and `ServerAliveCountMax`. Without them, it has 10 minutes for each answer during the login, because it may itself wait for a person, and 30 minutes for all answers of a login together, whatever the options say. bssh waited for ever, also with other hosts that had finished. The error names this reason, and `-N` ends with 255 then, as OpenSSH does (#429).
- A connection that ends during the check of a key is reported as such, and not as a key that the server has refused (#429).
- A control master and a session whose server takes no more data end within a few seconds when they are asked to (#429).
- bssh raises the limit of open files for itself, so that `--parallel` can be high. The programs that it starts get the limit that it was started with (#429).
- Large values of `ServerAliveInterval` and `ServerAliveCountMax` do not make every connection fail anymore, also from the configuration file and the options (#429).
- Banners and messages of a `ProxyCommand` that come without end do not use up the memory while the TUI runs. It prints the last 256 KB of them when it ends. They also wait while a question of another host is open (#429).
- A server that opens a channel of a type that bssh does not know gets one refusal. It got two, and ended the connection (#429).
- Forwarded connections (`-L`, `-R`, `-D`) stay open after the end of the command or shell, after `-O stop`, `-O cancel` and the time of `ControlPersist`, as with OpenSSH. bssh cut them, so that `bssh -f -L ... host "sleep 10"` was of no use (#429).
- A forwarding serves up to 4096 connections at the same time. The limit was 100 (#429).
- `-O forward -R 0:...` prints the port that the server has chosen, and so does a session on a control master with such a `-R` (#429).
- A private key file that other users can read or change is not used, as with OpenSSH, and the message names the command that corrects it. bssh used it with a warning, or without one for the default keys. If the agent has the key, it is used from there (#429).
- `${NAME}` in `IdentityFile` and `CertificateFile` can be any environment variable. bssh knew only some, and used the text as the name of the file for the others. A variable that is not set is an error for the hosts that use the line (#429).
- `IdentityFile /dev/null` and keys below directories such as `dev` and `bin` do not end every run any more, and neither do a missing or damaged `CertificateFile`, a directory that a pattern of `Include` matches, `WarnWeakCrypto no-pq-kex` and a variable of `SendEnv` that is too long (#429).
- `RefuseConnection` in ssh_config is supported (#429).
- Only the first `SetEnv` line that applies counts, as with OpenSSH. bssh added up all lines (#429).
- `IdentitiesOnly yes` without an `IdentityFile` uses the default keys. bssh offered no key (#429).
- Something else than a socket at the path of `ControlPath` does not end the run any more, and `-M`, `-S` and `-O` give a warning where they have no effect (#429).
- Questions name the port if several hosts of the run have the same address, so that no password goes to the wrong one (#429).
- If a server closes the connection instead of answering a password, bssh says that it may have expired (#429).
- `upload` and `download` accept local paths with `..` or `//`, and remote paths with letters of any language (#429).
- `bssh -H a,b interactive` with redirected input ends with the exit code of the shell on the main host, or with 255 if a host could not be connected or its shell had no status. It was often 0, depending on what ended first (#429).
- `UseKeychain` holds for its host in every mode. It had an effect only for `bssh host`, and none with `-H` or `--cluster`, for transfers, and for jump hosts (#429).
- bssh does not look up the name of a host behind a jump host anymore. Names that only the jump host knows work, and the host key is checked and stored under the name (#427).
- `--fail-fast` and `-k` work in every output mode, also with `--stream`, `--output-dir` and the TUI. After the first failure no other host starts, running commands are ended and shown as cancelled, and the exit code is that of the host that failed. `upload`, `download`, `ping` and `interactive` say that they ignore it (#427).
- A command that `--timeout` or `-u` ends has the exit code 124, as documented, and does not go on at the server (#427).
- Ctrl+C in `interactive` with several hosts, pressed twice within a second, ends the remote shells of all active hosts together with what they run, and the session goes on with the others. It had no effect on the hosts before (#427).
- `bssh interactive` sends `pwd` to the remote shells only for a prompt with `{pwd}`. A session that reads lines began with it on every host, so a menu, a password question or another program of a forced command got it as input (#427).
- `bssh interactive &` can be brought to the front in a session that reads lines. It ended with an error on macOS (#427).
- A remote shell whose exit status is a multiple of 256 ends `bssh interactive` with 1, not 0 (#427).
- Escape characters such as `~.` have no effect in input from a pipe or a file, as documented (#427).
- `-q` and `LogLevel QUIET`, `FATAL` or `ERROR` hide the message about a new host key. `-q` and `QUIET` also hide the header and the summary of a run (#427).
- The local socket of `-L` is removed also after SIGTERM and SIGHUP (#427).
- `--stream` and pdsh mode print bytes that are no UTF-8 as they are, for example of a log in another encoding. They were replaced (#427).
- `ln -s` in OpenSSH's `sftp` works with bssh-server. Clients made for OpenSSH send the target first, which bssh-server took as the name of the link. A client that sends the link first, as the draft of the protocol has it, gets the opposite now, as with the server of OpenSSH. WinSCP and programs that use libssh do so, and WinSCP has a setting for it, which the configuration guide names (#410).
- bssh-server applies sizes and times that SFTP clients set, and the times of `scp -p`. It reported success without a change. Requests for an open file use that file, also if it was renamed in the meantime. If one attribute cannot be set, the others are still set, as with OpenSSH (#410).
- `scp -O` downloads a symbolic link from bssh-server by its own name. The client refused it with `filename does not match request` (#410).
- Opening a named pipe on bssh-server through SFTP or SCP fails or finds no data if no other program uses the pipe, instead of waiting for one (#410).
- `-W` makes its own connection when a control master exists, and does not become a master with `ControlMaster auto`. It used to open an ordinary session.
- `-L`, `-R` and `-D` also take effect when a control master exists: they are added to it, as in OpenSSH. If the master cannot add them, bssh prints a warning and makes its own connection. They used to be ignored.
- Commands with `--sudo-password` or `--output-dir` make their own connection when a control master exists, and do not become a master. These options used to be ignored. With `-O proxy`, they are an error.
- `--timeout` and the timeout of the configuration file also limit a command over a shared connection, and in the first session of a control master. They used to be ignored. Other sessions go on.
- `-N` holds a connection of its own when a control master exists, instead of ending at once. With `-f` or `ControlPersist`, it still ends at once, after it has added its forwardings to the master.
- `--password` gives a warning when a control master makes it unnecessary.
- `--sudo-password` with `-f` is an error, and `--timeout` and `--output-dir` with `-f` give a warning. They had no effect.
- A master with `ControlMaster ask` or `autoask` asks before it adds a forwarding, as OpenSSH does.
- The local terminal is in raw mode for every remote terminal, as in OpenSSH: for a command with `-t` or `RequestTTY`, with `--sudo-password`, and for every session of a control master. The remote terminal has the size and `TERM` of the local one and follows its changes, keys go to the remote program instead of being shown locally, and Ctrl+C reaches it. This used to be so only for a shell without a master. A command with `-t` got no input at all.
- `~.` works in all these sessions, also if the server does not answer anymore. `~^Z`, `~?` and `~~` are new, and `EscapeChar` and `-e` (`--escape-char`) take effect.
- The mode of the terminal is restored however a session ends, also after SIGTERM and SIGHUP, and while bssh is stopped.
- With several hosts and `-t`, what is typed is no longer shown.
- `bssh host` ends with the exit status of the remote shell, or with 255 if the connection is lost. It used to be 0.
- A long paste into a shell arrives at once. The end of it could wait for the next key.
- A session on a control master ends with its client, also if that is killed. It used to go on, took one of the sessions that the server allows for a connection, and `ControlPersist` did not count until the program ended.
- `-M` goes on without sharing the connection if a control master exists, with the message of OpenSSH. It used to be an error.
- A session over a shared connection that ends without an exit status, for example because the connection is lost, ends with 255 and the reason, as without sharing. It used to end with 1 and `control socket I/O failed: early eof`. If the control master ends before the command has started, bssh makes its own connection, as OpenSSH does.
- If the server refuses a command, a subsystem, or a terminal with `-t`, bssh ends with 255 and says so. It used to wait without end, or to go on without a word. A shell goes on without a remote terminal, and the local terminal is usable.
- `bssh -t host command &` waits in the background until `fg`. It used to fail with `Failed to enable raw mode`.
- `bssh host` ends with 255 if it cannot connect, like `bssh host command`. It used to be 1.
- `--sudo-password` answers a question of sudo when it waits for input, also if the question arrives in parts. "Permission denied" in the output of a command does not end the command anymore.
- `--sudo-password` answers questions with `[sudo]`, also those of sudo-rs and in other languages, and `Password:` as often as the command contains the word `sudo`. Every other question about a password gets no answer, with a message, because it may come from another program. With `AcceptEnv SUDO_PROMPT` in the `sshd_config` of the server, bssh knows the questions of sudo with certainty. See "Sudo Password Support" in the README.
- `--sudo-password` requests a remote terminal, unless `-T` or `RequestTTY` says otherwise. sudo asks only on a terminal, so without `-t` it failed with "a terminal is required to read the password".
- A command with `--sudo-password` that has much output does not hang anymore until its time limit when the output is shown at its end.
- A control master removes its socket when a signal ends it, and goes on when it has no free descriptor for another client. It used to end with all its sessions.
- A signal that ends `bssh -f`, or bssh with `ControlPersist`, during the login also ends the login. It used to go on in the background.
- A session on a control master gets the agent with `-A` or `ForwardAgent` only if the master was started with it too, as with OpenSSH. Otherwise, bssh prints a warning.
- A master with `ControlMaster ask` or `autoask` asks before `-O stop` and `-O exit`, as OpenSSH does. If it cannot ask, the message says so, and a session gets its own connection.
- `bssh host command | head -1` ends when nobody reads the output anymore, also with a control master. It used to go on until the end of the command.
- Two clients that find the socket of a master that is gone cannot remove the socket of each other anymore.
- Library: `SessionPolicy` and `PtyConfig` have the new public field `escape_char`, `SessionPolicy` also `pty_required`, and `InteractiveResult` has `exit_status`. `PtyManager::run_single_session` returns the exit status, and `create_multiplex_sessions` and `run_multiplex_sessions`, which showed no session, are gone. `Error` has the variants `RequestRefused` and `SharedSessionFailed`, and `ssh::control::attach_session_within` takes a `TimeLimit`. `AttachOutcome::Refused` and `PreparedSession::Refused` have a `Refusal`. `ssh::control::probe_control_socket` returns a `ControlPathState`, whose device and inode `remove_stale_control_socket` now takes. `Client::deny_agent_forwarding` is for a master without agent forwarding, and `utils::HeldSignals` holds signals back so that another program can end first.
- `scp -O` with bssh-server names each file that it cannot read or write, with the reason, goes on with the others, and ends with 1. It used to stop, with the path on the server or without a message, for example when the disk was full (#411).
- SFTP requests to bssh-server for the owner of a file are applied, or fail. They were answered with success and had no effect. `scp -p` and `scp -O -p` keep the times of directories too (#411).
- With `sftp.root`, clients of bssh-server can neither remove nor rename the root directory itself, whose path can be a symbolic link (#411).
- `scp -O` to bssh-server without `-p` keeps the permissions of a file that it replaces, and gives new files those of the source less the umask, as OpenSSH does. A new file has these permissions from its start (#411).
- `scp -O -r` from bssh-server copies what a symbolic link in a directory leads to, as OpenSSH does. It used to leave links out without a message. A link that leads back to a directory that contains it, to nothing or out of `scp.root` is reported, and the status is then 1 (#411).
- `scp -O` with bssh-server keeps names that are not UTF-8 or have spaces at the start or the end as they are, in both directions (#411).
- `scp -O -r directory host:name` to bssh-server creates `name` if it does not exist. It used to fail. If `name` is a file, that is an error (#411).
- `scp -O` to bssh-server takes files of more than 10 GB, as OpenSSH does (#411).
- `scp -r` of OpenSSH 9 can copy a directory from bssh-server by the name of a link to it (#411).
- The session of a shell on bssh-server ends after at most 5 seconds if a program in the background goes on printing to the terminal. On Linux, it stayed open as long as the program printed (#411).
- bssh-server ends after SIGTERM also if an operation on a file does not return, for example on a network file system whose server is gone (#411).
- bssh-server answers requests for X11 forwarding and for variables of the client, which it does not support, so that no client waits for the answer (#411).
- A program on bssh-server that prints much before it reads its input could stop its connection. A connection that sends more than 1 MiB of requests in one channel ends (#411).
- bssh names the signal that ended a command, and shows why a server closes the connection, for example `Too many sessions for user NAME (limit N)` (#411).
- `bssh interactive` at a terminal without `--single-node` reacts to the keys, and ends with the remote shells. It used to hang after it had connected (#411).
- `bssh interactive` with one host at a terminal ends with the status of the remote shell, as `bssh host` does, or with 255 if a signal ended the shell or the connection was lost. It was 0 (#411).
- `bssh interactive` with several hosts, or with redirected input, ends with a status that describes the session: that of the shell or of the main rank, or 255 without a connection. It was 0, or 1 without a connection. The session also ends when the last connection is lost (#411).
- `bssh interactive` with redirected input shows the output as it arrives, not only after the next line, and waits after the end of the input until the remote shells have ended. The output of the last commands used to get lost with several hosts, and with one host if it took longer than a moment. Much input and output at once no longer stops the session, and lines and characters that arrive in parts stay whole (#411).
- SIGINT ends `bssh interactive` with 130 and SIGTERM with 143, also while it waits for a line. They used to have no effect, for example in `bssh interactive | tee log`. Ctrl+C at a question for a password or a host key, and while a host does not answer, ends it as well (#411).
- Ctrl+C at a question could end with status 1 instead of 130 on a slow machine (#411).
- bssh-server checks passwords outside of the threads that serve sessions, and on at most half of the processors at a time, so sessions go on while many clients log in (#410).
- After a login to bssh-server, the failed attempts for other users from the same address still count for a ban. Library: `AuthRateLimiter::record_failure` and `record_success` take the name of the user (#410).
- bssh-server writes the first 500 characters of a command to its log, on one line and with control characters in an escaped form. It used to write the whole command, several times (#411).
- Log messages of bssh-server about clients without a login have a limited length, and those about failed connections have the address. A login with a user name of more than 255 bytes fails (#410).
- Error messages for the configuration of bssh-server and for `users_file` have the position and the key without the text of the file. An environment variable such as `BSSH_PORT` whose value is not UTF-8 is an error instead of having no effect (#410).
- bssh-server only reads an `authorized_keys` file that is a regular file of at most 4 MiB (#410).
- bssh-server removes its PID file also when it ends with an error, and listens on IPv6 addresses of `server.bind_address` such as `::` (#410).
- Programs that bssh-server starts only get their own three descriptors, lead a session of their own, and have the default action for all signals, also if the server was started with `nohup` or with blocked signals. The programs that bssh starts, such as a `ProxyCommand`, get no other descriptors either (#410).
- If bssh-server cannot start the shell of a user, the client gets a message with the reason. It used to end with status 1 only (#410).
- `scp -O` from bssh-server says that a file does not exist or cannot be read. It used to fail without a message (#410).
- `scp -O -r` from bssh-server goes on after a file or directory whose path is longer than the system allows. It reports `File name too long` and ends with status 1. The transfer used to end there (#410).
- `scp -O` to bssh-server ends if the client stops within a line, instead of waiting for more. A file or directory without a name is refused (#410).
- bssh-server no longer logs an error for each client that leaves before it says its version, as port checks do (#410).
- `security.max_auth_attempts` of bssh-server allows as many attempts for one connection as it says. The first request of each client, which only asks for the methods, counted as one, so nobody could log in with a value of 1 (#410).
- Security: when a server presents another host key in a later key exchange of the same connection, bssh checks it like the key of a new connection, as OpenSSH does: known_hosts, `KnownHostsCommand`, `RevokedHostKeys`, SSHFP, certificate authorities and `StrictHostKeyChecking`, and for a jump host also the files of `-o UserKnownHostsFile` and `-o GlobalKnownHostsFile`. A refused key ends the connection. It used to be accepted without a check. An unchanged key is not looked up again (#336, #400).
- Security: a client can no longer start a new key exchange with bssh-server before it has logged in (#400).
- Connections to bssh-server from addresses that are not allowed or are banned are closed before the key exchange and authentication. A ban also applies to further attempts on open connections. IPv4 rules also match IPv4 clients of an IPv6 listener, and `whitelist_ips` accepts networks such as `10.0.0.0/8` (#400).
- With `sftp.root` or `scp.root`, bssh-server follows symbolic links before it opens a file, also in names that a client sends in a recursive copy and in links to files that do not exist yet, and refuses results outside of the root directory. SFTP requests for a link itself, such as `ls -l`, `rename` and `rm`, work with every link inside, and `readlink` returns a target inside the root as an absolute path (#400).
- `KexAlgorithms` never selects the name `none`, also not with a pattern (#400).
- Control characters in the banner of a server, in its host certificate and in error messages are shown in an escaped form. The same applies to all values in the log of bssh and bssh-server, whose events stay recognizable when a value has line breaks. A banner that arrives while the TUI runs is printed when the TUI leaves the screen (#400).
- bssh-server goes on when it cannot accept a connection, for example because it has no file descriptor left. It used to exit. The reason is in the log (#400).
- An interactive shell on bssh-server no longer freezes after about 100 keys (#400).
- `scp -O` uploads to bssh-server end. Small files arrived completely, but `scp` waited without end, and larger ones stopped after about 800 kB (#400).
- `scp -O` to bssh-server goes on with the other files after one that the client could not read, and ends with status 1. It waited without end. Names with a line break arrive as one name, written as OpenSSH does, and a download ends with an error if the file becomes shorter meanwhile (#400).
- bssh-server frees input that a command does not read when the command starts. It was kept until the end of the connection, up to 8 MB for each command (#400).
- `scp` and `sftp` to bssh-server return status 0 after a successful transfer. The server sent no exit status for the SFTP subsystem, so `scp` returned 1 although the file was complete (#400).
- An SFTP upload to bssh-server fails if the end of a file cannot be written, for example on a full disk. The server replied before it had written the data, so `scp` and `sftp` reported success for a file that lacked its end, or that was complete only a moment later (#400).
- bssh-server sends the output of a command while it runs. It used to send nothing before the end, and a command with much output never ended (#400).
- A running or waiting program on bssh-server no longer blocks the other channels of its connection, also when the client does not read its output. A command that writes to a channel that was closed is ended by it, and a shell without a terminal ends with its input (#400).
- A shell that has ended on bssh-server closes its terminal at once. It used to stay open until the end of the connection, so a long connection with many shells, as with `ControlMaster`, could run out of terminals (#400).
- When a command on bssh-server exceeds its time limit, its last output arrives before the message about the limit (#400).
- `-L`, `-R` and `-D` pass both directions at the same time. A transfer stopped after about 2 MB if the peer sent back what it read, and the end of one direction is now passed on without ending the other. Data that a program sent before it closed its connection arrives, even if the answer can no longer be delivered (#400).
- bssh goes on reading from a connection while it waits to write. Large transfers in both directions could stop for good with a server that does not read while it writes, such as one built with russh (#400).
- bssh-server goes on reading from a connection while it waits to write, as bssh does. A connection could stop for good when both sides sent much at once and the client does not read while it writes, such as older versions of bssh and other programs that use russh (#430).
- `-L`, `-R`, `-D` and `-W` no longer stop when a program sends some megabytes before it reads the answers. All other forwarded connections stopped with it (#430).
- `-R` closes a connection whose target cannot be reached, as `ssh` does. The program at the other end waited (#430).
- A command on bssh-server that goes on after its client has left has five seconds to take the rest of its input, and then gets the end of it. On Linux, the server gives the memory of connections that have ended back to the system (#430).
- The socket file of `-L SOCKET:...` is removed also if Ctrl+C or another signal ends bssh before the session starts, for example while `LocalCommand` runs, or in the TUI. The next run could not use the path. Another file or socket that is at the path by then stays. A signal at the moment in which a control master makes its socket leaves no file behind either (#430).
- With `-v`, bssh says when the agent has no keys, as `ssh` does (#430).
- `bssh host command`, with input from a pipe or a file, no longer stops when the command prints a lot before it has read everything, also through jump hosts (#400).
- Interactive sessions no longer lose input that arrives faster than the server takes it, such as a large paste, and pass on the end of redirected input (#400).
- `--sudo-password` no longer ends with a panic when a command prints more than 64 KB of text that is not ASCII (#400).
- With `-tt` and output to a file or a pipe, the terminal reset sequences are not added to the output anymore (#400).
- **`StrictHostKeyChecking` in ssh_config and `-o StrictHostKeyChecking` now apply with several hosts**, that is with `-H`, `--cluster` and in pdsh mode, for commands, `--stream`, `--output-dir`, the TUI, `interactive`, `upload`, `download` and `ping`. They were ignored there, so `yes` did not refuse unknown hosts, and bssh stored and accepted their keys. Each host now gets its own mode: `--strict-host-key-checking`, then `-o`, then the `Host` and `Match` blocks for the host, then `accept-new` (#401).
- **With `yes`, runs with several hosts now refuse hosts that are not in known_hosts.** Add their keys before the update, from a trusted source. Keys that earlier runs stored were accepted without a check, so compare them too (#401).
- **With `no` or `off`, runs with several hosts now accept every host key**, also a changed one, where `accept-new` applied before. Remove the setting, or use `accept-new`, if you do not want this. For jump hosts, only their own setting in ssh_config and `--strict-host-key-checking=no` have this effect (#401, #398).
- **A broken SSH configuration now stops runs with several hosts before the first connection.** If `~/.ssh/config`, `/etc/ssh/ssh_config` or an included file had an invalid line or could not be read, all of its settings were silently ignored. The error names the file and the line. A missing file is no error. The owner and the permissions of `~/.ssh/config` are checked as for a single host (#401).
- With several hosts, `/etc/ssh/ssh_config` is also read if `~/.ssh/config` exists, after it, so its settings such as `StrictHostKeyChecking` and `HashKnownHosts` take effect. `Match user` blocks count for `-H user@host` and for the users of a cluster. Relative `Include` paths of a `~/.ssh/config` that is a symbolic link start at `~/.ssh` (#401).
- **With several hosts, relative `Include` paths of a file given with `-F` start at `~/.ssh`**, as for a single host and in OpenSSH, also in the files it includes. They started at the directory of the file, so files in `~/.ssh` were not found and their settings, such as `StrictHostKeyChecking yes`, were ignored without a message. **If your included files are beside the file**, use absolute paths or move them to `~/.ssh`. bssh prints a warning if a path matches nothing in `~/.ssh` but matches in the old place. There is no warning if both places have a match, so check for files with the same names (#401).
- **With several hosts, an `Include` path with a token such as `%h` or `%r` loads the file of each host, for that host only.** Such lines used to be ignored without a message. Tokens that do not depend on the host, such as `%d` and `%%`, work too (#401, #402).
- **`Match` blocks and `Include` paths are evaluated for each jump host, as in the separate `ssh` that OpenSSH starts for it.** With a single destination, a jump host used the results of the destination, so `Match user spec` applied to `bastion` in `bssh -l spec -J bastion target` and not in `bssh -J spec@bastion target`. All tokens and criteria now have the name, user and port of the jump specification, so `Match exec` gets `1555` for `%p` with `-J bastion:1555`. **Check `Match` blocks that jump hosts rely on**, for example one that sets `StrictHostKeyChecking` or `IdentityFile`: a block that matches only the destination no longer applies to its jump hosts (#402).
- **`Match exec` commands now also run for jump hosts.** Each different command, after its tokens are replaced, runs at most once in a run, also with several hosts, chains of jump hosts, a second connection, and `-f` or `ControlPersist` (#402).
- `Match exec` commands can ask a question on the terminal, Ctrl+C ends them together with bssh, and their error messages are shown or are in the file of `-E`, as in OpenSSH (#402).
- **`%j` and `%C` contain only the name of the last jump host, as in OpenSSH.** bssh used the whole value of `ProxyJump`, for example `a,user@inner:2222` and not `inner`. This applies to `ControlPath`, `LocalCommand`, `RemoteCommand`, `SetEnv`, `KnownHostsCommand` and `UserKnownHostsFile`. `%h` is now in lower case there. **The paths of control sockets with these tokens change for connections through jump hosts**: end running masters with `-O exit` before the update. The path is now the one of `ssh`, whose sockets bssh cannot use, so set another `ControlPath` for bssh if you use both programs. Routes that differ only in the jump hosts before the last one, or in its user or port, have the same path (#402).
- For a jump host, `%j` and `%C` contain the name of the one before it. They were like those of a direct connection in `KnownHostsCommand` and `UserKnownHostsFile` (#402).
- `UserKnownHostsFile`, `GlobalKnownHostsFile` and `RevokedHostKeys` can contain `%j`. A path with it was ignored, and with `RevokedHostKeys` every host was refused (#402).
- `%n` and `%k` in `KnownHostsCommand` are the name that you gave, as in OpenSSH. They were the address from `HostName` (#402).
- Programs that bssh starts, such as `Match exec` and `ProxyCommand`, get only standard input, output and error of its open files, as with OpenSSH. **With `-f` or `ControlPersist`, `-F <(command)` is now an error**, because the process in the background cannot read the pipe again. Use a file there (#402).
- `User`, `IdentityFile`, `CertificateFile`, `ForwardAgent` and the socket paths in `LocalForward`, `RemoteForward`, `-L` and `-R` can contain tokens, as in OpenSSH, with the values of each host. bssh used them as they were, so `IdentityFile ~/.ssh/%n` found no key, and `User %u` logged in as `%u`. **An unknown token in them is now an error** (#402).
- `-G` works with a forwarding to an IPv6 address with a zone, such as `[fe80::1%eth0]:80` (#402).
- A chain of jump hosts that is too long is always an error. The library used only the first ones (#402).
- A configuration file of more than 16 MiB is an error (#402).
- Host names and users with shell characters are refused in every mode, also from the configuration file, as in OpenSSH (#402).
- `network-ping` with `--cluster` stops at an error in ssh_config. It used to go on without the settings of the host (#402).
- **With several hosts, `Match exec` uses your shell, as with one host.** Commands with pipes, variables or `~` did not run there, and some program names were blocked, so the settings of the block were lost (#401, #402).
- **A `Match exec` command that does not end is an error after 30 seconds.** It was stopped after 5 seconds and counted as not matching, so its settings were lost without a message. A command that is killed, is refused or cannot start is an error too, as in OpenSSH. The variables `SSH_MATCH_*` are no longer set. Use tokens such as `%h` instead (#402).
- **A line that cannot be evaluated for a destination or a jump host ends bssh before the first connection**, and the message names the host. This includes an error in a file that only one host includes (#402).
- `Match tagged`, `version`, `localnetwork`, `sessiontype` and `command` work as in OpenSSH, and so do `Tag` in ssh_config and `-P` (`--tag`). The man page says which values bssh uses, for example for `upload` and `ping` (#402).
- `Match` lines follow OpenSSH 10.3 in the details: `Match host a all`, `Match !all` and `Match final !all` are accepted, only `host` and `originalhost` ignore case, and in the final pass, also in included files, `Host` lines are compared with the final `HostName` (#402).
- **The first jump host is reached through its own `ProxyJump` or `ProxyCommand` from ssh_config, whichever is first, and later ones ignore theirs, as in OpenSSH.** With `ProxyJump inner` for `target` and `ProxyJump outer` for `inner`, bssh used to connect to `inner` directly without a message. This applies to `-J`, `ProxyJump` and `jump_host` in all modes. A loop and a route with too many jump hosts are errors before any connection: **if a `Host *` block sets `ProxyJump`, set `ProxyJump none` before it for the jump host itself.** The command of a `ProxyCommand` is no longer ended when the tunnel is open, which broke the connection (#402).
- A `ProxyCommand` that comes after `ProxyJump none` in ssh_config is used, as in OpenSSH, also with `-J none`. bssh used to connect directly (#402).
- Hosts that `--filter` or `--exclude` removes by the name given with `-H` are not evaluated, so an error in their settings does not stop the run, and their `Match exec` commands do not run (#402).
- An `Include` path with an environment variable that is not set is an error only if the line applies to a host of the run (#402).
- **Lines after an `Include` in a `Host` or `Match` block now apply only to the hosts of that block, however its first line is written.** If a tab followed `Host` or `Match`, the lines after the `Include` applied to the hosts of the block before it, or to all hosts if there was none. For example, `StrictHostKeyChecking no` after an `Include` in such a block applied to hosts that the block does not name. Quotes around the keyword also work now, as in OpenSSH (#401).
- With several hosts, a `Match` line is evaluated once, where it stands, as in OpenSSH. After an `Include` in its block it was evaluated again, so if the block had set `HostName` or `User` before, the lines after the `Include` could be left out (#401).
- A line that is no valid option because of its first word, such as `Host:` or a word with an invisible character before `Host`, is now an error that names the file and the line. bssh printed a warning and applied the lines after it to the hosts of the block before. Text outside of comments that is not UTF-8 is an error with the line, and comments may have any encoding. Errors show the control characters of a line in escaped form (#401).
- A list of more than 256 algorithms is an error. bssh used only the first 50 names of a list, so a list with `-` could leave algorithms in that it names (#401).
- On systems without `/etc/ssh/ssh_config`, bssh reads `/usr/etc/ssh/ssh_config`, where openSUSE has its default settings (#401).
- Large configurations with many hosts are much faster. With 1,000 `Host` blocks and 1,000 hosts, reading and evaluating them took about 20 seconds, and takes less than one now. The limits for the length of a line, the number of names in a `Host` line and the number of included files are higher (#401).
- Valid ssh_config files of Linux distributions no longer stop bssh: `Match final all` and `Match canonical all`, comments with a single quote or an odd number of double quotes, and algorithm lists with names that only OpenSSH implements, such as `umac-128-etm@openssh.com`. bssh skips these names, lists them with `-v`, and an error remains if no supported algorithm is left. The GSSAPI options of the crypto policies of Red Hat, Fedora and SUSE are known, and `ssh-mldsa44-ed25519` is allowed in `CASignatureAlgorithms`. `ConnectTimeout` and `ServerAliveInterval` take times such as `30s` and `1m`, `ServerAliveInterval` takes `none`, and `PubkeyAuthentication` takes `unbound` and `host-bound` (#401).
- The number in `Invalid -o option #N` counts only the `-o` options that you typed, also with `-G`. It also counted options that bssh makes from flags such as `-p`. An error in such a flag is now an `Invalid command-line option`, without a number (#401).
- `StrictHostKeyChecking` accepts `true`, `off` and `false` as OpenSSH does. `true` in ssh_config or `-o` and `off` used to mean `accept-new`. An unknown value, such as a misspelled `yes`, is an error with one host too, in ssh_config, `-o` and `--strict-host-key-checking`. It used to mean `accept-new` (#401).
- `--strict-host-key-checking=accept-new` wins over `yes` and `no` in ssh_config and `-o`. It had no effect there, because it could not be told from the default (#401).
- Library: `SshConnectionConfig` has a field `strict_host_key_checking`, and `SshConnectionConfigResolver` has `resolve_for_node` and `with_cli_strict_host_key_checking`. `InteractiveCommand`, `ExecuteCommandParams`, `FileTransferParams` and the ping functions no longer take a mode. `ParallelExecutor::new` uses the mode of each node. `StrictHostKeyChecking::from_str` returns an error for unknown words, `Cli::strict_host_key_checking` is an `Option`, and `warn_unsupported_options` takes nodes. `SshConfig::load_from_file`, `load_from_file_cached` and `parse_from_file_with_content` look for relative `Include` paths in `~/.ssh`. `SshConfig::hosts` is an `Arc<Vec<Arc<SshHostConfig>>>`, which clones share (#401, #402).
- The port, user and `HostName` on the command line apply to the destination only, as in OpenSSH. They also replaced the ones of every jump host, so `bssh -p 2222 -J bastion target` contacted `bastion` on port 2222 even if `Host bastion` sets another `Port`. This applies to `-p`, `-l`, `user@host`, `host:port`, `ssh://user@host:port`, `-o Port=`, `-o User=` and `-o HostName=`, with jump hosts from `-J`, `ProxyJump` and `jump_host`. A jump host now uses the user and port of the jump specification, then what ssh_config gives it, then the local user and port 22. Its `HostName` comes from ssh_config (#397).
- **If you relied on `-p` or `-l` reaching the bastion**, put the value into the jump specification, as in `-J user@bastion:2222`, or into `Host bastion` in ssh_config. The same applies to `user@host`, `host:port` and the `-o` forms (#397).
- `Match user` and `Match host` blocks are selected for a jump host by its own user and host name, not by those that the command line gives the destination. The user of the jump specification counts, so `-J spec@bastion` selects `Match user spec`, as in OpenSSH. It used to select the block of the `User` in `Host bastion`, or of the local user, with its `Port` and other settings (#397, #402).
- A connection to a jump host takes its address, user, port and settings from one lookup in ssh_config, so they cannot be from different blocks. The decision whether `--password` asks uses the same lookup (#397).
- Library: `SshConfig::resolve_jump_host` and `resolve_jump_host_connection` ignore `HostName`, `User` and `Port` from `apply_cli_options`, and return `None` for an unknown alias also after a call of it. They expand `%h` in `HostName`, and an IPv6 address in the connection string is in brackets, because the end of an address without them could be read as a port (#397).
- Library: `SshConfig::load_for_destination`, `evaluate_hosts`, `find_node_config` and `set_session` replace the functions that load or look up settings for one kind of run. `SshConfig::exec_results` returns the results of the `Match exec` commands, which `SessionContext` can give to another process. `SshConnectionConfigResolver` has `evaluate_hosts` and `resolve_jump_hosts_for_node`, and `effective_hostname` takes a `Node`. `Node::with_default_port` marks a port that nobody gave, and errors of the evaluation are `Error::ConfigEvaluation` (#402).
- **Most `-o` options now apply to the destination only, as in OpenSSH.** They also changed every jump host, so `-o StrictHostKeyChecking=no` for a new target switched off the check of the bastion. A jump host now takes its settings from ssh_config, and from the command line only the options that the man page lists under `-J`: `BatchMode=yes`, `StrictHostKeyChecking=yes`, `RevokedHostKeys`, the options for identities, and those for the transport, such as `Ciphers` and `ConnectTimeout`. This is the same for one host and for several, and in all modes. `-G` and the settings of the destination do not change (#398).
- **If you relied on another option reaching the bastion**, set it in a block of ssh_config that matches the bastion, for example `Host bastion` with `UserKnownHostsFile ~/.ssh/known_hosts_bastion`. A value there now takes effect also if the command line has another one (#398).
- **Each jump host is checked with its own `StrictHostKeyChecking`.** The first of these applies: `--strict-host-key-checking` with any value, `-o StrictHostKeyChecking=yes`, the setting of the jump host in ssh_config, `accept-new`. `-o StrictHostKeyChecking=ask` replaces every setting in ssh_config but `yes`. So a changed key of a jump host is refused also with `-o StrictHostKeyChecking=no`, and `yes` in the block of the jump host is no longer weakened. **Two cases are less strict than before:** `yes` only in the block of the destination no longer applies to its jump hosts, and `no` in a block that matches the jump host, such as `Host *`, now applies to it with several hosts too. Set `StrictHostKeyChecking yes` for the jump host if you need it. In the first case OpenSSH asks about a new key of the jump host. bssh stores the key and prints a warning, unless ssh_config sets a mode for the jump host (#398).
- **Jump hosts no longer use the files of `-o UserKnownHostsFile` and `-o GlobalKnownHostsFile` or the command of `-o KnownHostsCommand`.** A jump host whose key is only there is unknown: `accept-new` stores the key in the file of the jump host, by default `~/.ssh/known_hosts`, also with `-o UserKnownHostsFile=/dev/null`, and `yes` refuses the connection. `@cert-authority` lines in these files no longer vouch for a jump host, and a key that the command knows is unknown to it. Repeat the lines in the file of the jump host before the update, or set the option for it in ssh_config. bssh names the option and the file when it refuses a jump host whose key is there (#398).
- **A key of a jump host is still refused if a file of `-o UserKnownHostsFile` or `-o GlobalKnownHostsFile` speaks against it.** The message names the option, the file and the line, and says how to correct it. A file without a line for the jump host, a missing file and `/dev/null` change nothing (#398).
  - A key that such a file marks as `@revoked` is refused in every mode, also if the files of the jump host trust it. The same applies to a host certificate whose authority is revoked.
  - A key that the files of the jump host do not have is refused if such a file has only other keys for the jump host, also of another type, or a key that cannot be read, or if it trusts the authority of a host certificate that is not valid. With `CheckHostIP yes` for the jump host, this applies to its address too. If the jump host has keys of several types, bssh asks for a type that the file has. With `StrictHostKeyChecking no` for the jump host, the key is accepted, but not stored.
  - If such a file cannot be read or is not a regular file, the jump host is refused, because the file may revoke its key. With `StrictHostKeyChecking no` for the jump host, the file does not count, and bssh prints a warning.
- `-o HostKeyAlgorithms`, `CASignatureAlgorithms` and `PubkeyAcceptedAlgorithms` no longer limit the algorithms for jump hosts, and `-o HashKnownHosts`, `CheckHostIP`, `VerifyHostKeyDNS` and `UpdateHostKeys` no longer apply to their keys. A restriction that must hold for a jump host has to be in ssh_config. A jump host that is trusted only through `-o VerifyHostKeyDNS=yes` is unknown now (#398).
- `-o PubkeyAuthentication`, `PasswordAuthentication`, `KbdInteractiveAuthentication`, `PreferredAuthentications` and `NumberOfPasswordPrompts` no longer apply to jump hosts. **They no longer keep a credential from a jump host:** with `-o PasswordAuthentication=no`, it can now get the password of `--password`, and with `-o PubkeyAuthentication=no`, it is offered your keys, also those in the agent and the default keys. `PreferredAuthentications` without the method, or `PubkeyAcceptedAlgorithms` without the type of the key, has the same effect. Set the option in ssh_config for the jump host to prevent this. `-o IdentitiesOnly=yes` still limits the keys for all hosts. A jump host may also ask a question that the option used to suppress. `-o BatchMode=yes` still prevents questions of all hosts, and `-o BatchMode=no` no longer lifts `BatchMode yes` of a jump host (#398).
- `-o AddKeysToAgent` adds only the key for the destination to the agent, and `-o IdentityAgent=none` no longer stops `AddKeysToAgent yes` in ssh_config for a jump host (#398).
- The key lists of `-o RevokedHostKeys` and of a jump host in ssh_config both apply to the jump host. The option replaced the list in ssh_config, and `none` switched it off (#398).
- `-o TCPKeepAlive`, `IPQoS` and `BindInterface` no longer apply to the connection to a jump host. `BindAddress` and `-b` still do. With `-o ProxyJump`, a `ProxyCommand` that ssh_config gives the jump host is now used (#398).
- The message about a changed host key names the right line if known_hosts has comment lines before it. They were not counted (#398).
- Messages for the user, such as `Permanently added`, warnings and the reason why a host key is refused, no longer damage the picture of the TUI and are no longer lost with it. bssh prints them when the TUI leaves the screen (#398).
- A known_hosts file that is a named pipe or a device is an error at once. bssh waited for a writer or read without an end (#398).
- Library: a `strict_mode` given to `JumpHostChain::connect` or `SshClient` applies to every host of the chain, and `None` means the mode of each host. `SshConnectionConfigResolver::with_jump_hosts_always_checked` is gone. `SshConnectionConfig` has a field `destination_host_key_options` for the check of a new key above, and `Error::JumpHostKeyRefused` is its result, with the reason as a `JumpHostKeyRefusal` (#398).
- `-o HostKeyAlias` applies to the destination only, as in OpenSSH. It was also used for the host keys of all jump hosts, so with `accept-new` the key of the first jump host was stored under the alias, and the next host with another key was refused as changed. A jump host now uses the `HostKeyAlias` that ssh_config gives it, or none. What is stored for the alias no longer applies to jump hosts: keys, `@revoked` and `@cert-authority` lines, and files named with `%k`. A jump host whose key is stored only under the alias is unknown: `accept-new` stores the key under the name of the jump host, and `yes` refuses the connection until the key is added. Repeat `@revoked` lines that are meant for a jump host under its own name, because `accept-new` accepts a key that is revoked only for the alias (#395).
- After the update, look for keys of jump hosts that are still stored under an alias given with `-o HostKeyAlias`. They make the destination look like a host with a changed key, or, if its own key is stored too, are accepted for it without a message. `ssh-keygen -l -f FILE -F 'NAME'` prints the line number and the fingerprint of each key of a name. Run it for the alias and for the jump host, which is stored under its own alias or its host name, as `[HOST]:PORT` for a port other than 22. With `yes`, first add the key of the jump host there, from a trusted source. Also get the fingerprints of the destination from a trusted source: the two hosts can share a key, and once no key is left for the alias, `accept-new` stores any key. Then delete the lines of the alias that have a fingerprint of the jump host, unless the destination has the same one. Start with the last line, because the numbers change. If the message shows a fingerprint that is not one of the destination, or a line has one of neither host, treat it like any other changed key. Keep lines marked `REVOKED` or `CA`, and in a line with several names delete only the alias. The `ssh-keygen -R` command in the message deletes all keys of the alias (#395).
- `-o HostKeyAlias` gives the same alias in every spelling, the one that `-G` prints. Quotes in `-o 'HostKeyAlias="name"'` used to become part of the alias, and `-o "HostKeyAlias first" -o HostKeyAlias=second` used the second one (#395).
- Library: a `JumpHostChain` without a resolver, or with `SshConnectionConfigResolver::fixed`, no longer uses the `HostKeyAlias` of the given configuration for its jump hosts, and `%n` and `%k` name the jump host there. `SshConnectionConfigResolver::with_cli_host_key_alias` has no effect on jump hosts anymore. An alias for a jump host has to come from the parsed text of the resolver's `SshConfig`, not from its `apply_cli_options`. On a resolver made with `fixed`, `with_cli_host_key_alias` now also sets the name in login questions and `%k` in `ProxyCommand` for the destination (#395).
- Ctrl+C ends `--stream` and `bssh host command` also while nobody reads their output, for example while a pager waits, with `2>&1`, and when messages go to a pipe that is full, also one given with `-E` (#392).
- When the reader of standard output is gone, as after `| head`, bssh disconnects from the hosts and exits without a message: with 255 for `bssh host command`, as OpenSSH does, and with 141 in all other modes, also for `bssh --output-dir DIR host command`. The remote commands used to run to their end, most modes then ended with a panic, and `--output-dir` left files out. It now writes all of them first (#392).
- When writing to standard output fails for another reason, such as a full disk, bssh says so once, lets the hosts finish, and exits with 1 (#392).
- `--stream` prints a line that arrives in parts as one line, also when a character is split. A part without a line break, such as a question, is printed after a pause of 200 ms, at the latest after one second or at 1 MiB (#392).
- `--output-dir` and the TUI return the exit status of the remote command as the other modes do. They reported every status other than 0 as 1 (#392).
- `--output-dir` writes one set of files per run, named by local time and with the metadata headers. It also wrote each output without headers under a name with the time in UTC. A command that failed gets `.stdout`, `.stderr` or `.empty` files with its exit status, and `.error` is only for hosts without one, in addition to what they printed until then. With `--stream` in addition, the files used to lack headers and summary (#392).
- Hosts with the same name and different ports no longer replace each other's files in `--output-dir`. Their file names contain the port. The same applies to names that differ only in case (#392).
- `--output-dir` never replaces a file or writes through a symbolic link that somebody else put into the directory. Runs that end within the same second each have their own files, with a number after the time. A very long host name is cut in the file names (#392).
- A file in `--output-dir` that cannot be written no longer keeps the others from being written, and the directory is checked before the command runs (#392).
- Hosts that still run when the TUI is left count as failed, not as successful (#392).
- When the TUI cannot run or fails, bssh says so and continues as with `--stream`. It used to wait without end for a host that prints a lot, without showing anything (#392).
- The TUI no longer ends with a panic when it shortens a status line within a character that is not ASCII, and normal mode no longer loops without end on a terminal narrower than six columns. A host whose name or error is not ASCII no longer fails because its progress line is shortened (#392).
- `--no-prefix` has no effect on `--output-dir` anymore. It only changed the lines that named the files without headers, which are gone, and the lines that name the files now never had a prefix (#392).
- `--fail-fast` names the right host when an internal error ends its task, and a host that is listed twice has two results. One of them was reported as cancelled (#392).
- With `--stream` and `--output-dir`, the reason why a host failed is shown also when standard output is a terminal, in the plain form `Command failed for HOST: ...` instead of a log line. Normal mode and the `.error` files now give the complete reason. Control characters in it, which may come from the server, are escaped in all modes and files (#392).
- An exit status that is a multiple of 256, which some Windows programs return, no longer turns into exit code 0. bssh exits with 1 then, except for `bssh host command`, which does what OpenSSH does (#392).
- The warning that `--output-dir` or the TUI dropped old output appears once per host and stream, not for every 2.5 MB (#392).
- Library: `execute_with_streaming` and `save_outputs_to_files` fail with the new `StdoutClosed` when standard output is closed. In File mode, `execute_with_streaming` also writes the headers and the summary. When it is dropped or fails, the tasks of its hosts are aborted. `ExecutionResult::print_output` ignores write errors instead of panicking. The new `utils::diagnostics::allow_leaving_workers` keeps a multi-threaded runtime responsive while standard error is blocked (#392).
- **A line in ssh_config or a `-o` option with more values than OpenSSH allows is now an error.** bssh used the first value and ignored the rest, so `HostKeyAlias a b` or `StrictHostKeyChecking yes no` had an effect that nobody could see. The message names the keyword and the place. Put a value with spaces in quotes, and separate the entries of a list such as `Ciphers` by commas without spaces. Options that take several values, trailing comments and unknown keywords are not affected (#403).
- Spaces around the `=` in ssh_config work for every keyword. `Port = 22` was an error, `Match = host a` too, and `User = a` or `HostName = a` was used as `=` when a later `Match` or `Include` line was checked (#403).
- `-S` with a path that contains spaces works, and the same applies to `-b`, `-c` and `-m`, whose values are now taken literally (#403).
- `--any-failure`, and `-S` in pdsh mode, return the largest exit code of all hosts, as documented. They had no effect. A host that cannot be reached counts as 1, and of a number above 255 only the lowest 8 bits count, as the system keeps no more. They cannot be combined with `--require-all-success` or `--check-all-nodes` (#403).
- Ctrl+C works also while more than about 500 hosts wait to write messages that nobody reads, as with `-vvv` and a large `--parallel`. After a single press, up to 16 MiB of messages wait for a reader. If there are more, the log says how many are missing (#403).
- The diff view of the TUI scrolls: Up, Down, PgUp, PgDn, Home and End move both columns together, and the shorter output stops at its end (#403).
- The detail view shows the end of outputs with more than 65,535 lines and of outputs with long lines, and Up reacts at once after End or after pressing Down at the end. Both views break long lines at the edge of the column, as a terminal does, instead of between words (#403).
- An IPv6 address without brackets as the `host` of a `jump_host` in the YAML configuration is used as a whole. Without a `port`, a last group of digits was taken as the port, so `fd00::22` became `fd00:` on port 22. In `-J` and in the string form of `jump_host`, IPv6 addresses need brackets (#403).
- IPv6 addresses of jump hosts may have a zone, such as `[fe80::1%eth0]`. They were refused as invalid (#403).
- **`bssh -f host command` prints the output of the command**, to the terminal, file or pipe it was started with, as OpenSSH does. The output was discarded. A program that reads the output to its end, such as `$(bssh -f host command)`, now waits for the command. Redirect the output to `/dev/null` if nobody needs it. With `-v` the messages of bssh appear too, unless `-E` names a file for them (#403).
- More keywords that only the OpenSSH packages of distributions know no longer end `bssh -G` and are not reported as unknown: `RSAMinSize` of RHEL, `ProtocolKeepAlives`, `SetupTimeOut` and `UseBlacklistedKeys` of Debian and Ubuntu, and `AppleMultiPath` of macOS. They have no effect (#403).
- **An empty value in ssh_config or `-o`, such as `User ""`, is now an error where OpenSSH reports one**, and so is a `LocalForward` without a target, such as `LocalForward 8080:localhost:80` in one word. bssh accepted both. Write `LocalForward 8080 localhost:80`. `RemoteForward 8080:localhost:80` in one word is an error as well, while `-L` and `-R` take one word as before. An empty `-i` or `-b` is ignored, as in OpenSSH (#403).
- An empty pattern or path, as in `Host ""` or `Include ""`, is an error, as in OpenSSH (#403).
- `bssh -G` prints the forwards of `-L` and `-R` with the listener and the target as two values, as OpenSSH does (#403).
- IPv6 addresses with a zone, such as `[fe80::1%eth0]`, work as the destination, in `-H`, in the YAML configuration and in `-W`. They were refused as invalid. They still cannot be used for `%h` in `ProxyCommand` (#403).
- The TUI stays usable with large outputs that have very long lines or many characters without a width. The split view could need more than a second for each update. It now also shows the end of the last line if this line is long, and breaks lines as the other views do. A row with emoji is no longer cut at its end (#403).
- SIGTERM, SIGHUP and SIGINT restore the terminal when they end the TUI. The shell was left in raw mode on the alternate screen (#403).
- Library: `ExitCodeStrategy::LargestExitCode` and `utils::diagnostics::restore_ctrl_c` are new, and `ExecuteCommandParams` has a new public field `any_failure`, which code that builds the struct has to set. The render functions of the detail and the diff view return the row that they show at the top, and `TuiApp` has the new field `diff_scroll` (#403).
- **Encrypted keys in the PKCS#8 format (`BEGIN ENCRYPTED PRIVATE KEY`) work.** They failed with `unexpected ASN.1 DER tag`, and bssh did not ask for the passphrase. It now reads what `openssl` and `ssh-keygen -m PKCS8` write: RSA, ECDSA and Ed25519 keys with AES-CBC or 3DES and PBKDF2 or scrypt. A key with another encryption, also in the older PEM formats, is named together with the command that converts it, and the next key is tried. The time and memory that a file can ask for have a limit (#407).
- ECDSA keys that `ssh-keygen -m PKCS8` of macOS wrote can be read, also without encryption. They describe their curve instead of naming it (#407).
- A key file that cannot be read, or whose passphrase was wrong, is named when the login goes on with the next key or method, as in `Load key "/home/user/.ssh/id_rsa": Could not read key`. It was passed over without a message (#407).
- Library: `AuthMethod::with_key`, `with_key_file`, `with_public_key_file` and `with_agent` sign with an RSA key and SHA-2, as the other methods and `bssh` do, if the server does not say which algorithms it takes. They used `ssh-rsa`, which OpenSSH servers refuse (#407).
- An encrypted key no longer ends the login when there is neither a terminal nor an askpass program to ask for its passphrase. It is skipped, and the next key or method is tried, as in OpenSSH. The same applies to a security key that needs a PIN (#389).
- A login that fails after passwords or keyboard-interactive prompts were skipped, because nobody could be asked, says so and names `SSH_ASKPASS`, without `-v` (#389).
- A terminal that is closed during a question cancels it. On macOS, an empty answer used to be sent (#389).
- A client in the background that no shell can bring to the foreground, for example after a logout, no longer waits 30 seconds for each question of a login (#389).
- Ctrl+C is no longer lost while hosts are processed. With `--stream` and `--output-dir` most presses had no effect, and recursive directory downloads ignored them until the end. Transfers handle it as one operation, including the moments between two files (#388).
- A first Ctrl+C no longer makes bssh panic when another host has already finished, and the status line counts finished hosts, including failed ones, as completed (#388).
- `--batch` takes effect for `upload`, `download` and `ping`: the first Ctrl+C ends them with exit code 130 (#388).
- The PIN prompts of `bssh-keygen` and the prompts of `bssh-server hash-password` no longer leave the shell without echo when the program is terminated or hung up. They can be suspended with Ctrl+Z, ask again after `fg`, and fail with a clear error without a terminal (#388).
- `download` accepts wildcards (`*`, `?`, `[...]`) in the remote path again, as documented. They were refused as invalid characters. The pattern is resolved with the same connection settings as the transfer, such as jump hosts and `--connect-timeout`. The first host decides which files match, spaces in the pattern are taken literally, a leading `~/` is the home directory, matching directories are skipped, and files that would be saved under the same name are refused before anything is downloaded (#388).
- Ctrl+C and all other work no longer wait without end while a host prints faster than bssh stores it. With `--output-dir` this began once a host had printed 10 MB (#388).
- With `--output-dir` and in the TUI, a host that could not be reached or logged in to is reported as failed. It counted as successful, so the exit code could be 0. A transfer that ends because of an internal error is reported as failed too (#388).
- `upload -r` with a relative path, or one that leads through a symlink, keeps the structure below the given directory. The files used to be put under the absolute local path in the destination (#388).
- Security: a recursive `download` refuses names from the server that lead out of the destination directory. A hostile server could write any file the user may write (#388).
- Security: `upload -r` quotes directory names in the `mkdir` command it runs on the hosts. A local directory with a quote in its name, for example from an archive, could run commands there. Names with a line break are refused (#388).
- Security: names that the first host lists for a `download` pattern are used only if the pattern matches them, so that this host cannot choose other files of the other hosts. Messages about failed transfers and connections show control characters from the server escaped (#388).
- `--stream` and commands on a single host no longer lose output when more than 10 MB arrives between two looks at it, for example while a slow reader blocks standard output (#388).
- Commands that `upload` and `download` run on the hosts do not request a terminal, even with `RequestTTY force` in ssh_config. With one, `ls` puts names with spaces in quotes, and those files were not found (#388).
- Library: `execute_with_streaming` returns at once for an empty host list instead of never, and one `NodeStream::poll` takes at most 1000 chunks or about 5 MB, so call it until `is_complete`. `SftpClient::read_dir` fails for names that are not a single path component (#388).
- The `--password` and `--sudo-password` questions no longer leave the shell without echo when bssh is terminated or hung up at them. As in OpenSSH they have no time limit, restore the terminal on signals, ask again after Ctrl+Z and `fg`, and fail instead of waiting when a background process cannot get the terminal. The sudo question is now written to the terminal, with the answer typed on the same line, and an answer longer than 1024 bytes is refused (#385).
- The password question that interactive mode shows after a rejected key takes its turn with other prompts and, like them, has 30 seconds to be answered (#385).
- A library user's scripted keyboard-interactive login that lacks a response now ends the login instead of hanging the next method (#385).
- The TUI leaves the screen while a connection asks for a password, passphrase, PIN, or code. It read keys from the same terminal, so part of an answer could be taken as TUI commands (#385).
- A password, passphrase, or security key PIN prompt that times out or is cancelled no longer leaves a reader behind that takes the next answer (#385).
- A login prompt restores the terminal mode when the process is terminated, hung up, suspended with Ctrl+Z, or exits because of another host, so the shell is not left without echo. This also works while the output is stopped with Ctrl+S (#385).
- Progress bars no longer draw over login prompts or the `AddKeysToAgent ask` question, for example during `upload` and `download` (#385).
- Once the server has listed the methods it takes, bssh skips all others. It no longer sends a `--password` password, asks for a password, or asks for a key's passphrase in vain (#385).
- A password is not asked for after the server has closed the connection while other hosts were prompting (#385).
- When a typed password or code is too long, the rest of the line is discarded instead of being passed on to the shell (#385).
- The default time limit for interactive sessions through jump hosts does not run while a login prompt waits for its answer (#385).
- Interactive mode does not ask for a password once more when the server closes the connection after the user already answered a password or keyboard-interactive prompt (#385).
- `ControlMaster ask` works on macOS. It denied every request because `poll` does not support `/dev/tty` there (#384).
- `-o option #N` in option warnings counts the options as typed also with several hosts or `-F none` when flags such as `-p` or `-l` are given; `bssh -G` still counts those flags too (#384).
- When the agent refuses to sign with a key, for example because a `confirm` question was declined, or does not answer in time, bssh no longer signs with the file of the same key. Authentication continues with the next identity or method, as in OpenSSH (#384).
- An agent has 30 seconds instead of 5 to sign, so a `confirm` question or a touch can be answered (#384).
- **A `config.yaml` that cannot be read or parsed is an error with the path, line and column.** It was ignored, or another file was used, so the message was `Cluster 'web' not found` or `No clusters configured`. A missing file given with `--config=FILE`, or with `--config FILE` for `list`, is an error too, and `--config` with the default path wins over `./config.yaml`. An empty or relative `XDG_CONFIG_HOME` means `~/.config` (#413).
- **The `jump_host` of a node in `config.yaml` is used.** It was documented but ignored, so the node was reached through the jump host of its cluster or directly. It now comes before the one of the cluster and of `defaults` in every mode, and after `-J` and the `ProxyJump` or `ProxyCommand` of ssh_config. **Check the values in your nodes before the update** (#413).
- **The `ssh_key` of a `jump_host` is used**, at every level and only for this jump host. It was ignored, so the login used the key of the cluster (#413).
- **A `jump_host` that cannot be used is an error before the first connection.** A variable with an empty value, `"@"` without a name or an invalid value of a node led to a direct connection without a message. `-J` and ssh_config still replace such a value. `none` means a direct connection, like `""` (#413).
- **A `./config.yaml` without `defaults`, `clusters` and `interactive` belongs to another program and is skipped**, which `-v` shows with the reason. So does a file with a list or a single value for one of these keys, or with several documents. It used to hide the configuration in the home directory (#413).
- **`./config.yaml` is only used if it belongs to you or to root and is not writable for everybody**, because bssh uses it without being asked. A symbolic link also has to belong to you or root. Any other file is skipped with a warning, and the error for a cluster that is only in it says so. Use `--config ./config.yaml` for such a file, for example with `sudo` in the directory of a user, or on a drive where files have other owners. The file in the home or XDG directory is still used, with a warning in the same cases (#413).
- **`--exclude`, `--filter` and `-x` in pdsh mode know the names of ssh_config.** They only compared the address of a host, so `bssh -H web1,web2 --exclude web1` still ran the command on `web1` if ssh_config has a `HostName` for it (#413).
- Lists in brackets work with `-H`, `-w`, `--exclude` and `-x`, as in `node[1,3]`. They were an error (#413).
- A configuration file can have at most 16 MiB, and one with very many unknown keys no longer takes minutes. A named pipe as `./config.yaml` is an error instead of a wait without end (#413).
- `--cluster` finds the clusters of the configuration file in a session of Backend.AI, as the README says. Only `bai_auto` was known there (#429).
- Unknown keys in `config.yaml`, such as `prot` for `port`, give one warning with their lines. Top-level keys that begin with `x-` do not (#413).
- An environment variable in a host, user or `jump_host` of `config.yaml` that is not set is an error if the cluster is used. Its text was used as the name. A dollar sign in the value of a variable is no variable again, and a host that cannot be used is an error with the cluster and the number of the node. User and host names with characters outside ASCII reach the server unchanged (#413).
- `BSSH_*` variables for caches, jump hosts, the TUI log and pdsh mode take `yes`, `no`, `on` and `off` as well, so `BSSH_CACHE_ENABLED=off` turns the cache off and `BSSH_PDSH_COMPAT=yes` turns pdsh mode on. A value that cannot be read gives one warning (#413).
- `defaults:`, `clusters:` and other sections of `config.yaml` without a value, for example with only comments below them, count as missing. They were a parse error (#413).
- `parallel: 0` in `config.yaml` and `-f 0` in pdsh mode are errors. bssh waited forever. In pdsh mode, `-f` wins over `parallel` in `config.yaml` (#413).
- **In pdsh mode, an unknown option before the command, such as `-o` or `-R`, ends bssh with status 1 and a message.** It was run as a command on the hosts, or gave `No hosts specified`. Put `--` before a command that begins with `-` (#413).
- In pdsh mode, `-w` and `-x` can be given several times and add up, other options can be repeated, and every wrong command line ends with status 1 instead of 2, as in pdsh (#413).
- **`-v` shows the log on a terminal.** When standard output was a terminal, the log went to the panel of the TUI even if the run had none, such as `bssh host`, `--stream`, `ping` or `upload`, and was lost. It now goes to standard error, and what is logged while the TUI runs is printed when it ends. This includes warnings without `-v`, which `-q` turns off. Notes about `$(...)`, `${...}` and pipes in a command are no warnings anymore, and warnings that every host would repeat appear once. While a question is open on the terminal, the log waits for the answer or the end of bssh (#413).
- With `ControlPersist`, `bssh host command` on a terminal ends after the command. It waited for a key (#413).
- The files in `docs/shell-config` set variables that bssh never read, such as `BSSH_CONFIG` and `BSSH_PARALLEL`. The documentation names the options and settings to use instead, and `bssh-select` and `bssh-info` for fish work with the output of `bssh list` (#413).
- Library: `Cli::config` is an `Option`, `Config::load_with_priority` takes an `Option<&Path>`, `Config::load` returns an error for a missing file, and `Config` has the new fields `path` and `skipped`, a `SkippedFile`. `Config::save`, the method that saved interactive preferences and `InteractiveConfigUpdate` are removed, because no command used them and saving lost all comments. `init_logging` has a parameter `quiet`, and `init_logging_tui_only`, `disable_fmt_logging` and `enable_fmt_logging` are removed (#413).
- Library: `Config::configured_jump_host` selects and checks the jump host of a node, and `Node::with_jump_host` and `Node::jump_host` carry it as a `ConfiguredJumpHost`. `SshConnectionConfig` has a new field `proxy_jump_key`. `SshConnectionConfigResolver::with_yaml_proxy_jump` is removed, because it could not tell nodes apart (#413).
- **Downloads from hosts with the same address no longer overwrite each other.** With two ports or users of one address, all of them wrote to one file, and each was reported as a success. The port and the user are part of the names now, and a number if this is not enough. Two remote names that are one name on the local file system are an error (#417).
- `download -r` and patterns work with bssh-server, which refused the commands that they ran. An error of the server is shown instead of "No files found" (#417).
- `upload` creates missing directories of the destination, as its help says, and shows the reason if it cannot. The summary of a transfer counts hosts and files separately (#417).
- A warning has the number of links and special files that `upload -r` and `download -r` leave out. An error in a directory names the file. Downloading a pipe or a device is an error, instead of an empty file or a timeout (#417).
- `upload -r` also copies empty directories. They were left out without a message (#417).
- A transfer of a directory whose list has no end stops with an error. It did not end (#417).
- Files without a size, such as those in `/proc`, are downloaded completely. The local file was empty, and the download was reported as a success (#417).
- **`--exclude` and `-x` leave out a host under all its names.** With `-w a1,a2 -x a1`, the command ran on `a2` also if ssh_config gives both names the same address and port. A warning lists such hosts. Other forms of an address, such as `127.1`, and names with a dot at the end are recognized (#417).
- Control characters in the names of hosts, users and clusters are shown in an escaped form (#417).
- A warning lists hosts that a wildcard such as `'*2'` leaves out only because of their port or user. `--filter Alice@host` does not mean `alice@host` any more (#417).
- `-q` of the pdsh mode prints exactly the hosts that a run uses. It resolved them on its own, and could leave out hosts that the run did not (#417).
- A host that is named twice in the same way is used once. `-`, `-host` and `/regex/` in a list are errors instead of names, and so is port 0 (#417).
- `--stream`, `interactive` and the TUI show the port of hosts with the same address, and if needed the user and the name as given (#417).
- `ping`, `network-ping`, `list`, `cache-stats`, `upload`, `download` and `interactive` end with status 141 instead of a panic if standard output is closed, as by `| head`. Transfers are finished first. `-G` had status 255 (#417).
- Wrong examples in the documentation are corrected, and a test runs all examples with lists of hosts (#417).
- **known_hosts files are read with the rules of OpenSSH everywhere**: for destinations, jump hosts, files given with `-o`, `CheckHostIP`, `UpdateHostKeys` and the output of `KnownHostsCommand`. Names may contain `*`, `?` and `!`, letter case does not matter, any number of spaces and tabs separates fields, blanks may come before the first field, and a comment may have any encoding. A key is found if any matching line has it, and it is a changed key if the matching lines have only other keys, also of another type. The README lists the rules and the intended differences from OpenSSH (#412).
- **All four default files are read**: `~/.ssh/known_hosts`, `~/.ssh/known_hosts2`, `/etc/ssh/ssh_known_hosts` and `/etc/ssh/ssh_known_hosts2`, as `bssh -G` shows. `UserKnownHostsFile` and `GlobalKnownHostsFile` each replace only their own two files. New keys go to the first user file. If a key of these files is refused that you expect to be right, correct the line that the message names (#412).
- **If the only lines for a host have keys that cannot be read, the host is refused**, and the message names the file and the line. This is so for an invalid key, a key of another type than the line says, and a type that bssh does not support. Correct or remove the line. Beside a line with a readable key it only gives a warning (#412).
- **`StrictHostKeyChecking ask` asks about an unknown host**, with the fingerprint of its key, on the terminal or with `SSH_ASKPASS`. The answer is `yes`, `no` or the right fingerprint. bssh asks about several hosts and about the jump hosts of a chain one after the other, and an answer counts for the whole run. It is for one key: a server that has another key when bssh connects again is refused. **If nobody can be asked, that is without a terminal and `SSH_ASKPASS` or with `BatchMode yes`, an unknown host is refused.** This also applies to `ask` in ssh_config. For scripts, use `accept-new` or add the keys to known_hosts beforehand. The default is still `accept-new` (#412).
- **With `StrictHostKeyChecking no`, a host whose key has changed gets a warning and limits, as in OpenSSH:** no password and keyboard-interactive authentication, no sudo password, and no forwarding of the agent and of ports. With `ExitOnForwardFailure yes` it is refused. Use a key to log in, or remove the old line from known_hosts if the change is right. If the keys of many hosts have changed, only the first one gets the long warning (#412).
- **A jump host whose key has changed is refused with `StrictHostKeyChecking no` too, as with `ssh -J`.** To go on, set `ExitOnForwardFailure no` in a block of ssh_config that matches the jump host (#412).
- **A new host whose key cannot be stored is refused with `StrictHostKeyChecking ask` and `accept-new` in every case**, also if only the known_hosts file is read-only or the disk is full, where bssh printed a warning and went on. The message says what to do: set `UserKnownHostsFile` to a file that can be written, or add the key beforehand. With `StrictHostKeyChecking no`, bssh prints one warning for the whole run and goes on, also if the lock file cannot be made, which refused the host (#412).
- **With `StrictHostKeyChecking no`, a known_hosts file that cannot be read no longer refuses the host.** This is a file without read permission, a path that is not a regular file, a link to nothing, and a file with more than 256 MiB. As OpenSSH does, bssh goes on without the file. It prints one warning for the whole run with the path and the reason, and does not write to the file. The other files count as always, also with a changed or a `@revoked` key. `yes`, `ask` and `accept-new` still refuse the host (#412).
- **A path in `UserKnownHostsFile`, `GlobalKnownHostsFile` or `RevokedHostKeys` with an environment variable that is not set is an error before the first connection**, if the option applies to a host or jump host of the run. bssh wrote a warning to the log and went on without the file, or refused the host after it had connected to it. The same is true for a token that does not exist, such as `%Z`, and for `~name`, which was a directory with this name. Set the variable, or correct the path (#412).
- A `RevokedHostKeys` file that is not a regular file refuses every host key. A named pipe without a writer stopped the run, and a pipe was an empty list when it was read again (#412).
- The wait for the lock file `known_hosts.lock` has a limit: 25 seconds, or 5/6 of `ConnectTimeout` if that is less, and 3 seconds with `StrictHostKeyChecking no`. It had none, so a program that hung with the lock stopped all runs of bssh (#412).
- bssh adds new keys at the end of known_hosts, as OpenSSH does, instead of replacing the file. The file keeps its owner, access rights and hard links, a read-only file is no longer replaced, and lines that `ssh` adds at the same moment are not lost. If another program has changed the file since the check, the check starts again (#412).
- `UpdateHostKeys` needs a host key that was known before or that the user confirmed, as in OpenSSH. It also took further keys on the first connection with `accept-new` (#412).
- A relative path in `UserKnownHostsFile` without a directory works without a warning (#412).
- If no line has the name `[host]:port`, a line for `host` without the port counts if it has the key. Nothing is stored then (#412).
- A key is stored only if no line matches the host, also with `StrictHostKeyChecking no`. `UpdateHostKeys` keeps lines whose key stays valid as they are, with their comments, also with `HashKnownHosts yes` (#412).
- A server is asked for a host key of a type that known_hosts has for it, also if the line has a pattern or tabs, if another key of the host is revoked, or if the server has a host certificate of another type and no `@cert-authority` line names the host (#412).
- A `@revoked` line and a line in a `RevokedHostKeys` file may have a host certificate, which counts for its key. A line in a `RevokedHostKeys` file without a readable key refuses every host key, and the message names the line (#412).
- With `StrictHostKeyChecking no`, the key of a host certificate is used and stored like a plain key, unless a trusted authority vouches for it. `HostKeyAlgorithms` applies to it too (#412).
- With `CheckHostIP yes`, the address of a host that only the output of `KnownHostsCommand` has is not stored (#412).
- known_hosts keeps its group when `UpdateHostKeys` changes it, and its owner if bssh runs as root (#412).
- A refused host key is reported once, with the reason. The same text came as a log line, as a message and as a general error (#412).
- An unknown host with strict checking is reported as `No ED25519 host key is known for [host]:port and you have requested strict checking.` Messages about changed and revoked keys name the file and the line, and a problem in a file is no longer reported as a problem of `KnownHostsCommand` (#412).
- Runs with many hosts and large known_hosts files need less CPU time, because each file is read and parsed once (#412).
- Library: `Error::HostKeyChanged` and `Error::HostKeyRevoked` have a `KnownHostsPlace` with file and line instead of `line`. `Error::HostKeyRefused`, `Error::HostKeyUnknown`, `Error::HostKeyUnusable`, `Error::HostKeyNotConfirmed`, `Error::SecretsWithheld` and `Error::SudoPasswordWithheld` are new, and so are `StrictHostKeyChecking::Ask` and `ServerCheckMethod::AskKnownHostsFiles`. `get_check_method` returns the variants of `ServerCheckMethod` for several files (#412).
- `upload` and `download` with `-r`, a pattern or several files no longer log in for each file, which took most of the time and could ask for a one-time code each time (#425).
- Ctrl+C ends `upload` and `download` while nobody reads the output (#425).
- An upload needs at most 4 MB of memory for the file of each host instead of 16 MB (#425).
- After the last press of Ctrl+C, bssh waits up to two seconds for its message to be shown. It was often lost while the output of hosts filled the terminal or a pipe (#425).
- A question for a password that waits for another question to end is given up when its connection ends (#425).
- `upload` reports an error if a file became shorter while it was read, and `download` if the local file system reports one when the file is closed, as network file systems do if there is no space left (#425).
- `upload` and `download` report at once that a server refuses SFTP. OpenSSH servers without the subsystem led to a timeout after 10 seconds (#425).
- **`-C` and `Compression yes` compress connections to OpenSSH servers**, with `zlib@openssh.com` after the login. They used to have no effect there. With `-C`, a server without it gives a warning (#428).
- `default_mode`, `prompt_format`, `colors` and `work_dir` in the `interactive` block of `config.yaml` take effect in every session, and so do `--prompt-format` and `--work-dir`. A cluster only overrides the settings that its own block has. Keys without effect, such as `keybindings`, give a warning (#428).
- Every character of `--work-dir` and `work_dir` is a part of the name, also spaces, quotes and semicolons. Only `~` at the start and variables such as `$USER` are replaced on the host. A name with control characters is an error (#428).
- Prompts of interactive sessions show invisible and reordering characters in the names of hosts, users and directories escaped. `prompt_format` can have colors and line breaks, but no other control characters (#428).
- `!broadcast` works also if `broadcast_prefix` or `node_switch_prefix` is set. An empty prefix counts as not set (#428).
- In a Backend.AI session, commands run on all nodes from each container, and the exit code is that of the main container. From a sub container, bssh used to leave out the first node (#428).
- `-H` accepts host names with `_`, such as aliases of ssh_config, and with `--`, such as international names (#428).
- `-i` finds a file whose path starts with `~` in quotes, and `~user` works there and in `IdentityFile` (#428).
- Options of ssh_config with values that ask for the present behavior, such as `Tunnel no` or `Protocol 2`, give no warning. `UseBlacklistedKeys yes` gives one (#428).
- `-Q help` lists all queries (#428).

### CI/CD Improvements

- Reduced CI runner disk usage with `CARGO_PROFILE_DEV_DEBUG=line-tables-only` and `Cargo.lock`-scoped target caching (#424).
- Updated the Launchpad PPA packaging workflow and CI MSRV job to Rust 1.99 (`1.99.1`) (#435).

### Dependencies

- Updated `russh` from 0.66.2 to 0.67.1 (2026-12 security fixes and rekey host-key checks) (#406).
- Updated `tokio` 1.54.1 to 1.55.1, `serde-saphyr` 3.0.0 to 3.2.0, `async-trait` 0.1.92 to 0.1.95, `signal-hook` 0.4.6 to 0.4.7, `jiff` 1.1.0 to 1.1.1, `serde` 1.0.229 to 1.0.230, `thiserror` 2.0.21 to 2.0.24, `tracing` 0.1.44 to 0.1.45, `tracing-subscriber` 0.3.23 to 0.3.24, `uuid` 1.29.3 to 1.30.0, `smallvec` 1.16.6 to 1.16.7, and compatible transitive crates (#406, #434).
- Replaced `opentelemetry`, `opentelemetry_sdk`, and `opentelemetry-otlp` with `opentelemetry-proto` 0.33 and `tonic` 0.14 (#426).
- Added `pkcs8` 0.11 (#421), `strsim` 0.11.1, `signal-hook-registry` 1.4 (Linux/Android), and `unicode-normalization` 0.1.25 (macOS, #422); removed `rpassword` and `async-compression`.

### Known Issues

- Multihop destination-constrained agent authentication remains blocked because russh cannot send `publickey-hostbound-v00@openssh.com` (#327).
- `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` is not supported or advertised because neither ssh-key 0.7.1 nor russh 0.67.1 verifies WebAuthn signatures (#345).
- `sk-*` UP and UV flags are not enforced until russh exposes the signature (#340).
- `nix` 0.31.4 remains in the dependency tree through `russh-cryptovec` 0.66.2 and `rustyline` 19.0.0.
- The Windows key-file publishing path (`MoveFileExW`) is compile-checked only; no Windows CI runner executes it.

## [3.3.1] - 2026-12-21

### New Features

- The ssh_config `ConnectTimeout` option (including `-o ConnectTimeout=N`) now takes effect per host and per jump hop, and `bssh -G` no longer warns about it and prints `connecttimeout none` when it is unset, as OpenSSH does (it printed `0`). `--connect-timeout` overrides it, and the default stays 30 seconds. `ConnectTimeout 0` disables the bound and `ConnectTimeout none` is accepted as unset (#378).
- `bssh-server gen-host-key` asks for confirmation before it replaces an existing host key, and takes `-y`/`--yes` (alias `--force`) to replace it without asking. A symlink or non-regular file at `-o` is refused even with `-y`, and no key is generated for a command that will refuse. The `-y` shown in `docs/container-deployment.md` is now accepted (#373).

### Improvements

- SFTP uploads frame each WRITE straight from the reader's buffer through russh-sftp's `write_nowait` instead of copying every chunk into a new allocation. Upload memory is now a fixed `max_inflight * chunk_size` plus one reader buffer; throughput matched the previous release within run-to-run noise in local measurements (#381).
- Connect timeout errors name the phase that ran out: `tcp connect`, `banner exchange`, or `key exchange` (#378).

### Bug Fixes

- pdsh `-t 0` now means no connect timeout. It used to make every connection fail immediately (#378).

### Security

- Updated ssh-key to 0.7.1, which requires p521 0.14.1 and ecdsa 0.17.1. The lockfile previously resolved p521 0.14.0 with ecdsa 0.17.0, the combination covered by RUSTSEC-2026-0662 (deterministic P-521 signing of a prehash of 66 bytes or more reuses the RFC 6979 nonce). Per the advisory, ordinary P-521/SHA-512 signing uses a 64-byte digest and is not affected (#383).

### CI/CD Improvements

None

### Technical Details

- The connect timeout covers each TCP address with a fresh budget, then bounds the SSH banner and key exchange with the remaining time through a stream wrapper that aborts I/O when the budget runs out, so a timed-out handshake releases its socket (#378).

### Dependencies

- russh 0.66.1 to 0.66.2, and ssh-key 0.7.0-rc.13 to the stable 0.7.0 (#379).
- ssh-key 0.7.0 to 0.7.1, p521 0.14.0 to 0.14.1, and ecdsa 0.17.0 to 0.17.1 (#383).

### Breaking Changes

- **`bssh-server gen-host-key` no longer replaces an existing host key silently** (#373). Without a terminal it fails with a non-zero exit unless `-y` is given, so scripts that regenerate a key at the same path must now pass `-y`.
- **Authentication is no longer bounded by the connect timeout** (#378). As in OpenSSH, `--connect-timeout` and `ConnectTimeout` bound only the TCP connect (each address gets the full value) and the SSH banner and key exchange, so a stalled authentication waits for the server to give up.
- **Library API:** `JumpHostChain::with_connect_timeout` now takes `Option<u64>` (seconds, `None` defers to ssh_config and the 30 second default) instead of `Duration` (#378).

### Known Issues

- Host keys presented during rekey were still not re-verified, pending upstream russh support (#336).
- Multihop destination-constrained agent authentication remained blocked because russh cannot send `publickey-hostbound-v00@openssh.com` (#327).
- `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` was not supported or advertised, because neither ssh-key 0.7.1 nor russh 0.66.2 verifies WebAuthn signatures (#345).
- nix 0.31.4 remained in the tree through russh-cryptovec 0.66.2 and rustyline 19.0.0.
- The Windows key-file publishing path (`MoveFileExW`) was compile-checked only; no Windows CI runner executes it.

## [3.3.0] - 2026-12-09

### New Features

- Added the post-quantum key exchange methods `sntrup761x25519-sha512` (also as `sntrup761x25519-sha512@openssh.com`), `mlkem768nistp256-sha256`, and `mlkem1024nistp384-sha384`. The client and server default order now starts with `mlkem768x25519-sha256` and `sntrup761x25519-sha512`, as in OpenSSH 10, and a config line such as `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512`, which bssh rejected before, now loads (#375).
- Added the ML-DSA composite keys `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` (draft-ietf-sshm-composite-sigs) for host and user authentication, including their `-cert` certificates. `bssh-keygen -t` and `bssh-server gen-host-key -t` generate them, bssh-server reads them from `authorized_keys`, and `~/.ssh/id_mldsa44_ed25519` is a default identity. `ssh-mldsa44-ed25519` is last in the default `HostKeyAlgorithms` and `PubkeyAcceptedAlgorithms`, as in OpenSSH 10.6 (#375).
- Added the `IgnoreUnknown` ssh_config option. Unknown keywords after it that match its pattern list are dropped without a warning, so `bssh -G` accepts configs that carry `IgnoreUnknown UseKeychain`, and `-G` prints `ignoreunknown`. Unlike OpenSSH, each `IgnoreUnknown` line applies to the later lines of its source regardless of the enclosing `Host` or `Match` block (#376).

### Improvements

- `bssh -Q kex` lists the key exchange methods russh implements instead of a fixed list, and the two cipher directions are reported separately (#375).
- Quoted numbers and booleans in YAML config files (`port: "2222"`, `enabled: "true"`) keep loading after the move to serde-saphyr 3, which reads quoted scalars as strings. Invalid values report the expected range (#377).

### Bug Fixes

- Fixed bssh-server's SFTP loop leaving the body of an over-limit packet unread, which desynchronized the session and logged one warning per 4 bytes (the fix for upstream russh-sftp issue #104). Any read error now ends the session after already queued requests are answered (#374).

### Security

- Updated serde_json to 1.0.157, which fixes RUSTSEC-2026-0649, RUSTSEC-2026-0650, and RUSTSEC-2026-0659 (#377).
- Replaced the yanked pin-project-lite 0.2.18 with 0.2.19 (#374).
- bssh-server logs SFTP handles with Debug formatting, which escapes client-controlled bytes (#374).

### CI/CD Improvements

- The OpenSSH regress client wrapper restricts `-Q` answers, including the log wrapper's `-E<log> -Q ...` form, to names the pinned OpenSSH 10.3 reference also reports, so the suite no longer tries to build ML-DSA keys with the reference `ssh-keygen` (#375).

### Technical Details

- russh-sftp 4 makes handles the opaque byte type `SftpHandle`; the client keeps non-UTF-8 handles from third-party servers byte-exact (#374).
- Numeric and boolean fields of the client and server YAML config types use the new `utils::yaml_scalar` deserializers, which accept plain or quoted values and reject out-of-range numbers, signs on unsigned types, padding, and non-core boolean spellings (#377).

### Dependencies

- russh 0.65.4 to 0.66.1 with the `kex-sntrup` feature, and ssh-key 0.7.0-rc.12 to 0.7.0-rc.13 to match russh's pin (#375).
- russh-sftp 3.0.1 to 4.0.0 and windows-sys 0.61 to 0.101 (#374).
- serde-saphyr 2.2.0 to 3.0.0 (granit-parser 3.0.1) and serde_json 1.0.154 to 1.0.157 (#377).
- Removed the unused owo-colors dependency (#377).

### Breaking Changes

- **DSA (`ssh-dss`) keys are no longer accepted** (#375). russh 0.66 moved DSA behind an opt-in feature, and OpenSSH 10 removed it as well. Replace DSA keys with Ed25519, ECDSA, or RSA keys.

### Known Issues

- Host keys presented during rekey were still not re-verified, pending upstream russh support (#336).
- Multihop destination-constrained agent authentication remained blocked because russh cannot send `publickey-hostbound-v00@openssh.com` (#327).
- `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` was not supported or advertised, because neither ssh-key 0.7.0 nor russh 0.66.1 verifies WebAuthn signatures (#345).
- `bssh-server gen-host-key` still replaced an existing host key without confirmation (#373).
- nix 0.31.4 remained in the tree through russh-cryptovec 0.66.0 and rustyline 19.0.0.
- The Windows key-file publishing path (`MoveFileExW`) was compile-checked only; no Windows CI runner executes it.

## [3.2.0] - 2026-12-04

### New Features

- Added software ECDSA key generation to `bssh-keygen` with `-t ecdsa`. `-b` selects the NIST P-256, P-384 (default), or P-521 curve; any other size fails before a prompt or file write. `-b` now defaults per key type (ECDSA 384, RSA 4096) and is still ignored for Ed25519 (#369).

### Improvements

None

### Bug Fixes

- `-b`/`--bits` for RSA now takes effect in `bssh-keygen` and `--bits` in `bssh-server gen-host-key`. Both previously always wrote a 4096-bit key; `bssh-keygen -t rsa -b 2048` reported `rsa-2048` for a 4096-bit key. `gen-host-key` now accepts 2048 to 16384 bits, as `bssh-keygen` does. The default stays 4096 (#371).

### Security

- `bssh-keygen` and `bssh-server gen-host-key` no longer write a new private key into an existing file's inode. Keys are staged in a new 0600 file and renamed into place, so overwriting a world-readable key file (with `-y` or after confirming) no longer leaves the new private key world-readable (#371).
- `bssh-keygen` refuses a symlink or other non-regular file at the private or public key path, even with `-y`, instead of writing through a dangling link. The overwrite prompt names both files, both halves are staged before either is published so a failed public key write no longer leaves an orphaned private key (when replacing an existing pair the public half is published first, so a failure cannot leave a new private key beside an old public key), and missing parent directories of `-f` are created 0700 (#371).
- An interrupted `bssh-keygen` or `bssh-server gen-host-key` no longer leaves the staged private key behind. Staged files are tracked and removed on SIGINT, SIGTERM, SIGHUP, and SIGQUIT before the process exits with the signal's status. On Linux they are created with `O_TMPFILE` where supported: a new key stays unnamed until published, and when replacing an existing key the inode is briefly named `.bssh-keygen-<hex>` before the rename (covered by the signal cleanup, not by SIGKILL). A named staged file can also be left by SIGKILL on other platforms, and by Ctrl+C on Windows. The destination directory is synced after a key is published on Unix (#371).
- `bssh-keygen` no longer replaces a file that appears at the key path after it found none there: existing files are replaced only with `-y` or a confirmed prompt, and otherwise the new key is published without replacing anything. The overwrite-aware `keygen::generate_with_overwrite` is added for this; the existing `generate_*` functions still replace existing regular files (#371).
- Publishing without replacing no longer requires hard links, so new keys and security-key enrollments work on filesystems such as FAT and exFAT. It uses `renameat2(RENAME_NOREPLACE)` on Linux, `renamex_np(RENAME_EXCL)` on macOS, and `MoveFileExW` without replace on Windows, then a hard link, and only where neither is supported a final existence check plus rename, which has a short documented race (#371).

### CI/CD Improvements

- Fixed the 3.1.3 Launchpad PPA signing failure: `dpkg-buildpackage` now uses the gpg signing backend explicitly, since the ubuntu-26.04 runner image selected a backend the passphrase wrapper does not support (#366).
- The Homebrew formula updater writes a `version` stanza only when Homebrew misreads the version from the release url, which `brew audit` in the tap requires (#367).
- Fixed the 3.1.3 Launchpad PPA build failure: the workflow strips files that dpkg-source leaves out of the source tarball (`*.o`, `*.a`, and similar) from vendored crates and rewrites their `.cargo-checksum.json`, which fixed the offline build failure on ring's pregenerated objects (#368).

### Technical Details

- Key file publication for software keys, security keys, and host keys now lives in a shared `keygen::files` module with staging, no-replace publishing, and signal cleanup submodules; the duplicated private key writers were removed (#369, #371).
- ECDSA keys are generated through `ssh-key`'s `PrivateKey::random` with no new crates, and RSA keys through `RsaKeypair::random` so the requested size is used (#369, #371).

### Dependencies

None

### Breaking Changes

- **`bssh-keygen` now generates ECDSA P-384 by default** (#369). Running `bssh-keygen` without `-t` writes an `ecdsa-sha2-nistp384` key to `~/.ssh/id_ecdsa` instead of an Ed25519 key to `~/.ssh/id_ed25519`, following OpenSSH's change of its default key type. Scripts that relied on the old default must pass `-t ed25519`. `bssh-server gen-host-key` keeps its Ed25519 default.

### Known Issues

- Host keys presented during rekey were still not re-verified, pending upstream russh support (#336).
- Multihop destination-constrained agent authentication remained blocked because russh cannot send `publickey-hostbound-v00@openssh.com` (#327).
- `cargo deny` still reported RUSTSEC-2026-0543 (chrono) through `russh-sftp` 3.0.1, which needs an upstream change.
- nix 0.31.4 remained in the tree through russh-cryptovec 0.62.0 and rustyline 19.0.0 (#365).
- The Windows key-file publishing path (`MoveFileExW`) was compile-checked only; no Windows CI runner executes it. Ctrl+C on Windows does not remove a staged key file.
- `bssh-server gen-host-key` still replaced an existing host key without confirmation, and the `-y` shown for it in `docs/container-deployment.md` was not accepted (#373).

## [3.1.3] - 2026-11-23

### New Features

None

### Improvements

- Replaced the deprecated `serde_yaml` with `serde-saphyr` 2.1.1, a YAML parser written in safe Rust, which removed `unsafe-libyaml` (RUSTSEC-2024-0449) from the dependency tree (#358).
- Replaced the unmaintained `chrono` with `jiff` for audit log timestamps, TUI and interactive clock display, and output file names. Audit JSON timestamps are byte-identical to before (RFC 3339 UTC with a `Z` suffix and 0, 3, 6 or 9 fractional digits), and records written by earlier versions still deserialize (#363, #364).

### Bug Fixes

None

### CI/CD Improvements

- Moved the aarch64-apple-darwin release build from the retired macos-14 runner to macos-26, which had left the v3.1.2 macOS leg, publish and Homebrew jobs unscheduled. The binaries still target macOS 11.0 (#359).
- Normalized the App Store Connect notarization key to canonical PKCS#8 PEM before submitting it, since the macOS 26 `notarytool` rejected the stored secret with `invalidPEMDocument`. Failures now report the key's shape without printing key material (#360).

### Technical Details

- Added a serde helper in `src/server/audit/timestamp.rs` that writes audit timestamps with chrono's shortest exact fractional width, and documented the format in `docs/audit-logging.md` (#364).
- The OpenTelemetry exporter converts timestamps with `SystemTime::try_from` and falls back to the current time (#364).

### Dependencies

- Bumped russh to 0.65.2 and pinned ssh-key to `=0.7.0-rc.12`, which resolves rsa 0.10.0 and pkcs1 0.8.0 stable and cleared RUSTSEC-2023-0071; the suppression was removed from `.cargo/audit.toml` (#361, #362).
- Replaced `serde_yaml` 0.9 with `serde-saphyr` 2.1.1 (#358).
- Replaced `chrono` 0.4 with `jiff` 1.0.1 (#364).
- Bumped nix to 0.32 with no code changes, and refreshed the lockfile within existing requirements, including russh 0.65.3, clap 4.6.9, serde-saphyr 2.2.0, prost 0.14.6 and jiff 1.0.2 (#365).

### Breaking Changes

- YAML configuration files that use merge keys (`<<`) now have them applied; `serde_yaml` ignored them. Some inputs `serde_yaml` rejected now load, including YAML 1.1 booleans such as `yes`, quoted numbers and underscored integers. Other configurations parse to the same values (#358).

### Known Issues

- Host keys presented during rekey were still not re-verified, pending upstream russh support (#336).
- Multihop destination-constrained agent authentication remained blocked because russh cannot send `publickey-hostbound-v00@openssh.com` (#327).
- `cargo deny` still reported RUSTSEC-2026-0543 (chrono) through `russh-sftp` 3.0.1, which needs an upstream change.
- nix 0.31.4 remained in the tree through russh-cryptovec 0.62.0 and rustyline 19.0.0 (#365).

## [3.1.2] - 2026-11-10

### New Features

None

### Improvements

- Warned at server configuration load time, once per user and without logging the hash, when a user's `password_hash` uses a format the verifier rejects, such as SHA-crypt (`$5$`, `$6$`) or `/etc/shadow` placeholders (`*`, `!`, empty). Loading continues and those users still cannot log in (#354, #355).
- Documented that server password hashes must be Argon2id (`bssh-server hash-password`) or bcrypt (`$2a$`, `$2b$`, `$2x$`, `$2y$`) in the `UserDefinition::password_hash` rustdoc and `docs/architecture/server-configuration.md` (#355, #357).

### Bug Fixes

- Fixed password authentication returning faster for users with an unusable stored hash (unsupported format, malformed Argon2 or malformed bcrypt) than for users with a real hash; these attempts now run the same dummy hash as unknown users. Login outcomes are unchanged (#356, #357).
- Fixed Argon2 PHC strings without a salt or hash output (for example `$argon2id$v=19$m=19456,t=2,p=1`) being reported as a wrong password without hashing; they are now treated as malformed, warned at load time and take the dummy-hash path (#357).
- Fixed the load-time warning flagging `$2x$` bcrypt hashes, which log in successfully (#357).

### CI/CD Improvements

None

### Technical Details

- Added a private `is_supported_hash_format` check in `src/server/auth/password.rs`, called by `reload_users` after inline overrides are applied (#355).
- Added regression tests for the Alpine OpenSSH bypass attack shape over `*`, `!`, empty and `$6$` hashes with password lengths from 0 to 1024, and a test-only call counter on `PasswordVerifier` that asserts exactly one dummy hash per unusable-hash or unknown-user attempt without wall-clock assertions (#355, #357).

### Dependencies

None

### Breaking Changes

None

### Known Issues

- Host keys presented during rekey were still not re-verified, pending upstream russh support (#336).
- Multihop destination-constrained agent authentication remained blocked because russh cannot send `publickey-hostbound-v00@openssh.com` (#327).
- `cargo deny` still reported RUSTSEC-2023-0071 (rsa) and RUSTSEC-2024-0449 (unsafe-libyaml via serde_yaml).

## [3.1.1] - 2026-11-05

### New Features

None

### Improvements

- Sent `session-bind@openssh.com` on direct-authentication agent connections and, with forwarding enabled, on relayed forwarded-agent connections, so the direct phases of OpenSSH's `agent-restrict` test pass (#350).
- Moved on to the next identity when an agent or local signer fails instead of aborting authentication, matching OpenSSH (#350).
- Reworked initial host-key verification into two stages: trust and revocation are checked before key exchange completes without writing anything, then the negotiated key type is checked and trust is committed before authentication starts (#353).
- Ran `KnownHostsCommand` once per connection and recorded known hosts through atomic updates that keep existing permissions and configured symlinks (#353).

### Bug Fixes

- Fixed cluster and `--hosts` commands containing spaces or shell syntax being parsed as SSH destinations and rejected by hostname validation (#351, #352).
- Fixed external security-key provider errors losing the file and symbol detail after the libloading 0.9 upgrade (#349).
- Fixed localhost integration tests that passed the SSH probe but failed transfers on a stale `known_hosts` entry, and stopped them from writing host keys into the user's `known_hosts` (#349).

### CI/CD Improvements

None

### Technical Details

- Moved server public-key policy to `SshHandler::authenticate_publickey` because russh 0.65 `Handler::auth_publickey` takes a `VerifiedPublicKey` (#350).
- Adapted password hashing to argon2 0.6 `phc::PasswordHash` and replaced deprecated `AsyncFd::new` with `AsyncFd::register` in the server PTY and process stdin (#349).
- Deferred TOFU file writes, process pins and key-rotation permission to the commit stage and rechecked concurrent changes under the existing locks; mismatched algorithms, curves and certificate types stay fail-closed (#353).

### Dependencies

- Upgraded `russh` from 0.64.1 to 0.65.1, which includes the security fixes released in 0.65.0 and 0.65.1 (#350, #353).
- Upgraded dirs 7, rustyline 19, lru 0.19, base64 0.23, libloading 0.9, argon2 0.6 and opentelemetry 0.33, and refreshed the remaining compatible dependencies (#349, #350, #353).
- Kept `ssh-key` 0.7.0-rc.11, `rsa` 0.10.0-rc.18, `pkcs1` 0.8.0-rc.4 and `generic-array` 0.14.7 where russh and crypto-common pin them (#350, #353).

### Breaking Changes

None

### Known Issues

- Host keys presented during rekey were still not re-verified, pending upstream russh support (#336).
- Multihop destination-constrained agent authentication remained blocked because russh cannot send `publickey-hostbound-v00@openssh.com` (#327).
- `cargo deny` still reported RUSTSEC-2023-0071 (rsa) and RUSTSEC-2024-0449 (unsafe-libyaml via serde_yaml).

## [3.1.0] - 2026-10-23

### New Features

- Added FIDO security-key authentication through OpenSSH sk-api libraries and a built-in USB HID provider on Linux and macOS, including CTAP 2.1 sensor verification (#333, #334, #346).
- Added `bssh-keygen` enrollment for `ed25519-sk` and `ecdsa-sk` and resident credential download with `-K` (#347).
- Added `network-ping` / `nping` for direct IPv4/IPv6 ICMP checks with per-host packet loss, latency statistics and aggregate exit status (#324).
- Added validated host certificates with CA trust, principal, validity, signature-algorithm and revocation checks, including `KnownHostsCommand` CA sources (#329, #332).
- Added Unix-domain socket forwarding and remote dynamic SOCKS forwarding with `PermitRemoteOpen` restrictions (#325, #329).

### Improvements

- Enabled macOS `UseKeychain` passphrase lookup and storage while preserving batch-mode and authentication timeout policy (#316).
- Improved ProxyJump resolution, SSH percent-token expansion, control commands, background detachment and cancellation-safe SCP input (#325).
- Removed unnecessary client connection delays that added about 0.6 seconds per connection (#329).

### Bug Fixes

- Fixed SFTP upload disconnects when requests arrived faster than storage by applying backpressure and bounding queued requests (#321).
- Restricted substituted `ProxyCommand` endpoint values to prevent shell injection through host, user and alias data (#342).
- Hardened `Match exec` and `LocalCommand` token handling and bounded SOCKS negotiation (#325).
- Fixed host-certificate trust gaps, multi-file revocation handling and Unix-socket publication races (#332).
- Enforced the negotiated host-key algorithm when accepting a server key or certificate (#333).
- Rejected server security-key authorization policies whose touch or user-verification requirements cannot be enforced (#343).

### CI/CD Improvements

- Updated the declared MSRV and Debian/Launchpad build toolchain to Rust 1.97 (#341).
- Serialized HOME-sensitive tests and added a repeatable race-test runner (#344).

### Technical Details

- Moved pipelined SFTP client transfers and server read-ahead into bssh using upstream public APIs (#320).
- Raised measured OpenSSH regression results to 69/70 on Ubuntu and 66/67 on macOS in the security-key support validation; destination-constrained agent authentication remained incomplete (#333).

### Dependencies

- Replaced the internal SSH and SFTP forks with upstream `russh` 0.64.1 and `russh-sftp` 3.0.1 (#317, #318, #320).
- Added HID transport, provider loading and cryptographic dependencies for FIDO signing and enrollment (#333, #334, #347).

### Breaking Changes

- Raised the minimum supported Rust version from 1.96 to 1.97 (#341).
- Rejected substituted `ProxyCommand` values containing whitespace, shell syntax, non-ASCII characters, scoped IPv6 or a leading hyphen; ordinary aliases and normalized IPv6 remained supported (#342).
- Replaced the warn-and-TOFU handling of `@cert-authority` with certificate validation and removed `BSSH_CERT_AUTHORITY_POLICY` (#329).
- Required the first matching server `authorized_keys` entry for a security key to specify `no-touch-required` without `verify-required` until signature flags can be enforced (#343).

### Known Issues

- Destination-constrained agent authentication remained blocked on upstream session-binding support (#327).
- WebAuthn security-key host signatures remained unsupported (#345).
- Physical-authenticator validation remained pending on Linux and macOS (#334, #348).
- Built-in resident enrollment required a PIN and credential management; `write-attestation` remained unsupported and serialized key handles were limited to 255 bytes (#347).
- Native OpenSSH mux-v4 interoperability and some control-channel operations remained incomplete (#325, #329).

## [3.0.1] - 2026-09-01

Made user-facing guidance self-contained without changing command behavior.

### Changed
- **Replaced developer-only references with behavior-focused guidance.** Active CLI help, runtime warnings, manpages, README, current release notes, and public Rust documentation now describe current behavior and operator actions without requiring project history.

### Tests
- **Guarded rendered help for all three binaries.** Regression checks reject internal issue and pull request references in the help produced by `bssh`, `bssh-server`, and `bssh-keygen`.

## [3.0.0] - 2026-09-01

Moved single-destination mode onto an OpenSSH-compatible command-line and runtime contract measured against the pinned OpenSSH `V_10_3_P1` regression suite.

### Added
- **Write diagnostics to a dedicated log with `-E`**. Attached and separate path forms append tracing, warnings, and terminal errors to a private file while remote command stderr remains on file descriptor 2.
- **Dump the effective SSH configuration with `-G`**. Resolution includes CLI precedence, ordered `Host`, `Match`, and `Include` processing, token expansion, forwarding settings, and bounded `Match exec` evaluation.
- **Apply OpenSSH session and transport options**. Runtime support now covers algorithm lists, retries, TCP keepalive, environment requests, local and remote commands, TTY and subsystem policy, null stdin, and `-W` stdio forwarding.
- **Reuse authenticated connections through bssh control sockets**. `-M`, `-O check|forward|cancel|exit|stop|proxy`, `ControlPath`, and `ControlPersist` support passenger sessions, forwarding changes, background masters, and bounded same-user control handlers.
- **Forward the local authentication agent and display server authentication banners**. Agent forwarding is session-scoped and follows OpenSSH's `-A` meaning.

### Security
- **Honor every configured user and global known-hosts store**. Verification, `accept-new` recording, path expansion, revoked keys, malformed files, and multi-file matching now use the resolved `UserKnownHostsFile` and `GlobalKnownHostsFile` policy.
- **Use `HostKeyAlias` as the trust identity without changing the network target**. Direct, interactive, forwarding, and jump-host paths share the aliased lookup and recording behavior.
- **Enforce host-key policy and verified key rotation**. `CheckHostIP`, `HashKnownHosts`, `KnownHostsCommand`, DNSSEC-aware SSHFP checks, `VerifyHostKeyDNS`, and proof-backed `UpdateHostKeys` are active at runtime.
- **Enforce authentication policy and user certificates**. Identity selection, accepted algorithms, authentication order, batch mode, password prompt limits, and certificate-to-key pairing now affect live authentication.
- **Escape control characters at SSH configuration diagnostic boundaries**. Paths, patterns, keywords, cache errors, include errors, validation errors, and tracing output cannot inject terminal or log lines.

### Fixed
- **Preserve exact stdout and stderr bytes for one SSH destination**. Single-host execution no longer adds prefixes, banners, summaries, ANSI styling, UTF-8 conversion, synthesized newlines, or forwarding status messages.
- **Execute `ProxyCommand` instead of silently connecting directly**. Managed child transports implement OpenSSH proxy precedence, bounded stderr capture, token expansion, exit diagnostics, and deterministic cleanup.
- **Replace opaque SSH I/O errors with stage-specific diagnostics**. DNS, TCP, negotiation, host-key, authentication, channel, command, and timeout failures retain their causes and use SSH-compatible exit status 255.
- **Apply configured forwarding directives to live connections**. Local, remote, and dynamic forwards honor ordering, clear semantics, failure policy, allocated remote ports, connection limits, and deterministic teardown.
- **Honor source binding and IPQoS for each target and jump hop**. `BindAddress`, `BindInterface`, address-family matching, and traffic class are applied before TCP establishment without losing the original host alias policy.
- **Enforce byte and time based `RekeyLimit` policies**. Client and server transports count directional payload bytes, rekey after authentication, and reset their limits after each completed key installation.
- **Stop silently accepting unused SSH configuration keywords**. The registry classifies all 91 accepted spellings as 51 runtime-supported and 40 explicitly unimplemented entries that emit one source-aware warning.

### CI/CD
- **Gate compatibility with the pinned OpenSSH regression suite**. Linux and macOS CI validate an audited client-test inventory, compare candidate failures with the reference client, bound timeouts and logs, and enforce committed pass floors.
- **Raise the measured compatibility score to the epic gate**. The final harness records 60 passes out of 66 eligible tests on macOS and 61 out of 69 on Ubuntu.

### Dependencies
- **Add an internal bssh-russh 0.63.1 workspace member**. The fork adds bounded host-key proof support, post-authentication automatic rekey, compatible key-exchange diagnostics, and default exclusion of legacy SSH-RSA/SHA-1 host signatures.
- **Add DNSSEC-capable SSHFP resolution and cryptographic proof dependencies**. The root package now directly uses hickory-resolver, SHA-1, SHA-2, HMAC, signature, and Base64 support required by host-key verification and rotation.

### Breaking Changes
- **Restore OpenSSH meanings for seven colliding short flags**. Native bssh 2.x scripts must replace the former bssh meanings as follows: `-N` with `--no-prefix`, `-f` with `--filter`, `-C` with `--cluster`, `-A` with `--use-agent`, `-S` with `--sudo-password`, `-k` with `--fail-fast`, and `-b` with `--batch`. The letters now mean no remote command, background after authentication, compression, agent forwarding, control path, disabled GSSAPI credential delegation, and source bind address respectively. pdsh meanings remain available in pdsh compatibility mode.
- **Treat `-A` as agent forwarding rather than local agent authentication**. Update 2.x scripts to `--use-agent` before running them with 3.0 because an unchanged `-A` expands the remote host's access to the local agent.
- **Change one-destination execution to the SSH-compatible raw output path**. Use `-H host` to retain bssh's multi-host banner, prefixes, progress UI, forwarding status, and summary for a single host.
- **Write `-V` version output to stderr instead of stdout**. This matches OpenSSH and can require redirection changes in scripts.

### Known Issues
- **Some OpenSSH interoperability paths remain incomplete**. Restricted-agent forwarding, agent-backed host certificates, some dynamic-forwarding forms, multiplexing interoperability, percent-token expansion, and ProxyJump edge cases are not yet fully compatible.
- **Ubuntu validation also has gaps around rekeying and legacy remote-to-remote `scp -3`**. The reference client fails the corresponding macOS fixtures as well.
- **Forty recognized SSH configuration spellings remain unimplemented**. They emit a source-aware warning instead of being silently discarded.
- **Control sockets use a private bssh protocol rather than OpenSSH mux v4**. `-O conninfo` and remaining OpenSSH control operations are not supported.

## [2.4.3] - 2026-08-24

Fixes bssh-to-bssh SFTP downloads above 255 KiB and updates the SSH stack and release automation.

### Security
- **Upgrade to russh 0.63.1 and refuse unverified host certificates** (#270). The upgrade includes fixes for callbacks on never-opened channel IDs (GHSA-47hw-gvq5-r2gm) and a cipher/MAC negotiation panic (GHSA-p8qx-h547-fjw9). Verifying modes reject unexpected certificates because bssh does not validate host-certificate CA signatures; explicit no-check mode remains unchanged.

### Fixed
- **Complete bssh-to-bssh SFTP downloads above 255 KiB** (#273). The server advertises its enforced limits through `limits@openssh.com`, and pipelined reads recover from legal short replies. Peer limits are clamped to packet and protocol ceilings, and empty data before a known EOF is rejected as an integrity error.

### Changed
- **Sync bssh-russh-sftp with upstream 2.4.0** (#272). The sync adds explicit file closing and `expand-path@openssh.com` support, corrects `FileAttributes::default()`, preserves both local performance patches, and detects untracked fork drift before future syncs.

### CI/CD
- **Skip Rust CI when every changed path is documentation, licensing text, a composite action, or a listed release workflow** (#267). Build-relevant and unrecognized paths continue to run CI and MSRV jobs.
- **Run the Homebrew formula update after successful release builds** (#268). Pre-release promotion, direct official releases, and opted-in manual dispatches now share the same ordered update path.
- **Authenticate macOS notarization with an App Store Connect API key** (#269). The organization-managed key replaces Apple ID and app-specific password credentials.
- **Promote releases created through manual dispatch** (#269). A dispatched rebuild now changes a pre-release to the latest official release after asset upload and fails if release state cannot be read.

### Dependencies
- **Upgrade mockall to 0.15.0 and serial_test to 4.0.1** (#274). Runtime dependencies and application code are unchanged.

## [2.4.2] - 2026-08-14

Republishes the macOS binaries with a working code signature. No source changed between 2.4.1 and 2.4.2, so the Linux binaries behave identically and only macOS users need this release.

### Fixed
- **Sign the macOS binaries with a Developer ID Application certificate and notarize them** (#264). Every macOS release through 2.4.1 was signed with an `Apple Distribution` certificate, an App Store submission identity whose leaf carries the App Store extension (1.2.840.113635.100.6.1.7) but not the Developer ID extension (1.2.840.113635.100.6.1.13) that Gatekeeper requires outside the App Store, and none was ever submitted to notarytool. `codesign --sign "Distribution"` matches identity names by substring, so it picked that certificate out of the keychain. Downloads were refused with a security warning for eight months; when the certificate was revoked on 2026-08-12, the failure escalated from a warning to `CSSMERR_TP_CERT_REVOKED`, and macOS began killing installed binaries on launch and deleting them as malware, which broke every Homebrew installation. All three released binaries (`bssh`, `bssh-server`, `bssh-keygen`) are now signed with a Developer ID Application certificate under the hardened runtime and notarized. A bare Mach-O cannot be stapled, so the ticket stays on Apple's servers and Gatekeeper resolves it online.

### CI/CD
- **Fail the release when the signing certificate is the wrong type** (#264). Nothing in the release workflow inspected the resulting signature, which is why the wrong certificate shipped unnoticed for eight months. Signing now runs through two composite actions under `.github/actions/`: the setup action rejects a p12 that holds no Developer ID Application certificate before anything is signed, and the signing action asserts the `Developer ID Application` authority, the hardened runtime flag, and the pinned code signature identifier after signing, then gates on notarization reaching `status: Accepted`. rcodesign replaces Apple's `codesign` so the identity comes from the supplied certificate rather than from a substring match against the keychain.

## [2.4.1] - 2026-08-03

Closes the four items listed as known issues in the 2.4.0 release notes.

### Security
- **Stop `accept-new` from disabling verification entirely when no known_hosts path can be determined** (#242). `get_check_method` returned `ServerCheckMethod::NoCheck` after printing a warning whenever `get_default_known_hosts_path()` yielded `None`, so the CLI default mode accepted any server key unconditionally in containers and service environments where `HOME` is unset and no passwd entry supplies a home directory. A new `AcceptNewInMemory` mode applies there instead: the first key seen for a normalized `host:port` is pinned for the lifetime of the process, and a different key offered later in the same run is rejected with the same `HostKeyChanged` error the file-backed path uses. Nothing persists past the process, since there is no trust state to record against, so this remains weaker than file-backed TOFU; it is no longer an unconditional accept-all. Strict (`yes`) mode was already fail-closed here and is unchanged.
- **Fail closed when the known_hosts path exists but cannot serve as trust state** (#242). `russh::keys::known_hosts::known_host_keys_path` returns `Ok(vec![])` whenever `File::open` fails for any reason, so a known_hosts file that was unreadable, a dangling symlink, or a directory in its place was indistinguishable from one that did not exist: in accept-new mode every host looked like a genuine first use, its key was accepted, and the recording attempt then failed silently and repeated on the next connection, while in strict mode every host looked unknown. Both modes now probe the path before consulting it and reject the connection when it names a non-regular file, a file that cannot be opened, or a symlink that cannot be resolved, naming which of the three it was. A genuinely absent file still behaves as an empty one, so first use on a fresh account is unaffected.
- **Serialize the accept-new check-then-record window across bssh processes, not just within one** (#242). The lock added in 2.4.0 was a process-wide mutex, so two bssh processes connecting to the same new host at the same time could both read known_hosts before either wrote, and both append an entry. A sibling advisory lock file (`known_hosts.lock` next to the known_hosts file, created 0600 under a 0700 parent) now wraps the critical section in every file-backed accept-new path, and the path probe, marker scan, and host lookup all run again under the lock so a decision reached before the lock was held is never acted on.
- **Allow `@cert-authority` known_hosts lines to be rejected rather than only warned about** (#242). A matching `@cert-authority` line prints a warning and falls through to ordinary TOFU, because bssh has no CA signature validation and failing closed would break every working CA setup with no workaround. That default is unchanged, but setting `BSSH_CERT_AUTHORITY_POLICY=reject` now turns a match into a hard rejection, so a deployment that knows its hosts are certificate-signed can refuse instead of silently pinning a bare key for a host it expected a CA to vouch for.

### Fixed
- **Send forwarding target hostnames to the server instead of resolving them on the client** (#257). bssh resolved `-L` targets, SOCKS5 `-D` domain requests, later jump-chain hops, and the destination behind a jump chain through the *local* resolver and put a numeric address in the `direct-tcpip` channel request, where OpenSSH sends the name as written and lets the server resolve it. Any target whose name resolves only from the server's network position therefore failed before a single byte of SSH traffic was sent, which is one of the primary reasons to use a bastion at all, and a name that resolved differently on both sides silently connected to the client's answer. With no forced address family, all four paths now send the hostname unresolved and the remote sshd performs the lookup and the connect. Forcing `-4` or `-6` (or ssh_config `AddressFamily inet|inet6`) still resolves locally, filters to the requested family, and sends the matching numeric address, since that is the only way the family request can affect a connection the server makes; the 2.4.0 note that this filtering is best-effort applies to the forced path only. This also removes the reason the filtering was described as advisory in the unforced default.
- **Honor the address family preference in SOCKS4 dynamic forwarding** (#255). `handle_socks4_connection` called the family-agnostic `open_direct_tcpip_channel`, which hardcodes `AddressFamily::Any`, so `-4`, `-6`, and the ssh_config `AddressFamily` keyword were ignored on that path alone while every other path in 2.4.0 honored them. A single invocation was inconsistent with itself: `bssh -6 -D 1080 user@host` hard-failed every other path when IPv6 was unavailable and still handed back a SOCKS4 proxy that tunneled IPv4 with no signal that the flag had not applied. The resolved family is now threaded from the dynamic connection handler into the SOCKS4 handler, and a SOCKS4 request under forced IPv6 is refused with the protocol's own 0x5B rejection reply before an SSH channel is opened, rather than being tunneled. `AddressFamily::Any` and forced IPv4 are unchanged, since a SOCKS4 destination is a literal IPv4 address by protocol definition.
- **Parse SOCKS5 IPv6 destination literals instead of refusing them** (#256). The SOCKS5 request parser implemented address types 0x01 (IPv4 literal) and 0x03 (domain name); the 0x04 (IPv6 literal) arm read none of the request body and replied 0x08 "address type not supported", making it identical to the catch-all arm except for its error message. Any SOCKS5 client sending an IPv6 destination was refused, which directly contradicted the IPv6 work in 2.4.0 and made `bssh -6 -D 1080` self-contradictory: the user forced IPv6 and the proxy then rejected every IPv6 destination. The 0x04 arm now consumes its 16 address bytes and 2 port bytes and forwards the destination as a bracketed `[ipv6]:port` target. The success reply keeps the OpenSSH-style `0.0.0.0:0` BND.ADDR placeholder, which RFC 1928 permits and which clients already accept from the existing paths.
- **Record one recordable hostname for a socket address slice instead of a comma-joined list** (#243). `ToSocketAddrsWithHostname for &[SocketAddr]` built its hostname by joining every address with commas, so a multi-address target produced a string like `192.0.2.1,192.0.2.2`. A comma is the known_hosts host-list separator, so such a name would have pinned one key across a fabricated list of hosts had it reached a recording path, and it is now rejected outright by the hostname validation added in 2.4.0, turning a diagnostic into a connection failure. The implementation now reports the first address, matching what the connection actually used.
- **Stop a freshly created known_hosts file from starting with a blank line** (#243). `learn_known_hosts_path` prepends a newline when the file it opens is not empty, and it cannot distinguish "not empty" from the zero-length file bssh had just created with restrictive permissions, so a first-ever recording left a leading blank line. The line is now removed after the write, only when bssh created the file itself. A file that already existed is untouched, and the blank line was cosmetic rather than a parse problem.

### Performance
- **Skip the known_hosts write locks when the offered key already matches a recorded entry** (#243). Accept-new took the process-wide mutex on every connection, including the common case of an already-recorded host whose key has not changed, so parallel connections to a known cluster serialized on a lock none of them needed, and the cross-process file lock added above would have made every one of them touch the filesystem as well. The marker scan and host lookup now run first without either lock and return immediately on a definite match. Both locks are taken only for a host that still looks unknown, and the path probe, marker scan, and lookup all run again under them, so the fast path cannot race a concurrent first-time recording.

### Tests
- **Fix the nondeterministic `test_expand_path_with_tilde` failure under the full library suite** (#243). Seven tests repoint the process-global `HOME` through `EnvGuard`, and cargo runs tests in parallel threads, so `HOME` could change between `expand_path`'s internal `dirs::home_dir()` call and the assertion's own call, failing an assertion on identical code that passed in isolation. `EnvGuard` now takes a dedicated `HOME` mutex whenever it sets or removes that variable, and `EnvGuard::lock_home()` gives read-only tests the same lock for the length of a `HOME`-sensitive assertion. This was a test-harness defect; no library behavior changed.

### Changed
- **Lib API, additive only: no source break from 2.4.0.** `ServerCheckMethod` gained `AcceptNewKnownHostsFile(String)` and `AcceptNewInMemory` in both the `bssh::ssh::tokio_client` enum and its `bssh::shared::auth_types` mirror, with `From` conversions in both directions; both enums are `#[non_exhaustive]`, so an exhaustive downstream match already needed a wildcard arm. `ToSocketAddrsWithHostname` gained a `host_port` method with a default body, so external implementors compile unchanged.

### Dependencies
- **Refresh the locked dependency graph.** No `Cargo.toml` requirement changed and no crate entered or left the graph; seven resolved versions moved in `Cargo.lock`, including `darling` 0.23.0 to 0.24.0, `aho-corasick` 1.1.4 to 1.1.5, `data-encoding` 2.11.0 to 2.11.1, `instability` 0.3.12 to 0.3.13, and `line-clipping` 0.3.7 to 0.3.8.

## [2.4.0] - 2026-08-03

### Security
- **Implement real TOFU verification for the default `accept-new` host key mode, which previously performed no verification at all** (#239). `--strict-host-key-checking accept-new` (the documented, recommended default) mapped to `NoCheck`: any server key was accepted unconditionally, nothing was ever written to `~/.ssh/known_hosts`, and changed keys were never rejected, contrary to the help text's "Accept new hosts, reject changed keys". accept-new now checks the offered key against known_hosts, records unknown hosts (creating `~/.ssh` and `known_hosts` with their final restrictive permissions, printing the OpenSSH-style "Permanently added" notice, and serializing parallel first-time connects behind a process-wide lock so the same new host is recorded exactly once), and rejects changed keys with the OpenSSH-style warning banner including the offered key's SHA256 fingerprint, the offending file and line, and a remediation hint naming the actual `[host]:port`-qualified entry, without overwriting the recorded entry. Strict (`yes`) mode no longer downgrades to `NoCheck` when the known_hosts file is missing or its path cannot be determined; a missing file now behaves as an empty one, so unknown hosts are rejected. Changed keys are reported through a dedicated `HostKeyChanged` error carrying the host, port, and conflicting line in every known_hosts-based mode instead of collapsing into the generic "Server check failed", and `no` mode is unchanged. The fix applies to every connection path since they all flow through the same handler: direct, jump-chain (first hop, intermediate hops, and the destination through the tunnel), SFTP transfers, port forwarding, and interactive mode. Entries use the `[host]:port` form for non-standard ports and round-trip through subsequent checks.
- **Accept a host key that matches any of a host's recorded known_hosts entries, instead of rejecting as soon as one same-algorithm entry differs** (#239). `russh::keys::check_known_hosts_path` collects its per-line results and short-circuits on the first non-matching same-algorithm entry, so a host with two or more keys of one algorithm, a stale key kept beside a rotated one, or a cluster-style `node1,node2,node3 <shared key>` line beside a per-node `node2 <node2's own key>` line, was rejected with the full "REMOTE HOST IDENTIFICATION HAS CHANGED" banner even while offering a key that a later line in the same file held, a false man-in-the-middle alarm whose own remediation (`ssh-keygen -R`) would have deleted the legitimate pin and turned the next connection into an unguarded first use. accept-new and strict (`yes`)/`DefaultKnownHostsFile` mode now share one lookup that applies OpenSSH's rule instead: any recorded key equal to the offered key verifies, and only a host whose recorded keys none of them match counts as changed; that also still catches the alternate-algorithm bypass closed earlier in this branch, where a key offered under an algorithm the host had not used yet was recorded and accepted alongside the existing entry, since SSH negotiation lets the server steer which algorithm gets offered and russh cannot reorder its per-host proposal to prefer already-known types the way OpenSSH does. The changed-key banner now prefers the entry with the same algorithm as the offered key when naming the offending line, and `DefaultKnownHostsFile` resolves its own path once instead of letting russh and the banner text resolve it independently.
- **Reject a hostname that cannot round-trip through a known_hosts entry, instead of recording it verbatim** (#239). `learn_known_hosts_path` appends `{host} <key>` (or `[{host}]:{port} <key>`) with no escaping, and russh's parser splits each line on `' '`, reads `,` as the host-list separator, skips a line starting with `#`, and reads a leading `|1|` as a hashed host field, none of which any hostname source reaching the connect handler actually validated against (`-H/--hosts` validation was discarded in favor of the unvalidated `~/.ssh/config` `HostName`, `BACKENDAI_CLUSTER_HOSTS` was only trimmed, and the port-forwarding path skipped hostname validation entirely). A hostname containing a newline could pin an attacker's key against a second host the user never named, a space made the key field unparsable so the host became permanently unconnectable, a leading `#` made the line invisible to every later lookup so it re-recorded on every connection, and a comma silently shared one key across a whole host list. accept-new and strict mode now both reject an empty, over-255-byte, whitespace/control-character, or `#`/`,`/`|`/`*`/`?`/`!`/`\`-containing hostname before anything is looked up or written, failing closed since a hostname that cannot be recorded cannot be verified on any later connection either; ordinary names, IPv4/IPv6 literals, zone identifiers, and the bracketed `[::1]` form are unaffected.
- **Honor known_hosts `@revoked`/`@cert-authority` marker lines, match hostnames case-insensitively, and close the window between creating `~/.ssh`/`known_hosts` and restricting their permissions** (#239). russh's known_hosts parser reads a marker line's own `@revoked`/`@cert-authority` token as the literal host field, so it never matched the real host and both accept-new and strict mode silently ignored these lines, meaning a key an operator had explicitly revoked was recorded and accepted like any ordinary first use. A dedicated scan now runs before the ordinary lookup in every known_hosts-based mode: a `@revoked` line whose host matches (the exact, comma-list, or `*`/`?` glob form, erring toward matching when in doubt since failing to honor a revocation is worse than an unnecessary rejection) and whose key equals the offered key is a hard rejection with a new `HostKeyRevoked` error, while a matching `@revoked` line naming a *different* key does not block the offered one; a `@cert-authority` match only prints a loud warning, since bssh has no CA signature validation to fall back to and failing closed there would break every working CA setup with no workaround, and falls through to ordinary TOFU. Hostname matching is also normalized to lowercase once at the point of verification, for both the lookup and the recorded entry, matching OpenSSH's case-insensitive known_hosts comparison (russh's own matcher is a plain byte compare), so `NODE1.example.com` and `node1.example.com` now hit the same pin instead of the differently-cased spelling looking unknown and re-recording. Finally, `~/.ssh` and `known_hosts` are created with mode 0700/0600 directly (`DirBuilder`/`OpenOptions` with an explicit mode) before `learn_known_hosts_path` runs, rather than letting it create them with the process umask and tightening the mode only afterward, closing the brief window in which an unusually permissive umask could leave either one group- or world-writable.

### Changed
- **Breaking, lib API: `bssh::commands::ping::ping_nodes` now returns `Result<PingOutcome>` instead of `Result<()>`** (#245). The per-host tally has to survive the return for the caller to compute an exit code from it. `PingOutcome` carries `total`, `succeeded`, and `failed`, and `PingOutcome::exit_code()` applies the 0/1/255 contract. Callers that ignored the old `Ok(())` keep compiling; callers that matched on it exhaustively update the pattern.
- **Breaking, lib API: address family selection and per-target ssh_config resolution changed the signatures of several public library functions** (#246, #249). Every call site needed the new values anyway, so the maintainer chose a source break over back-compat wrapper overloads; consumers of the `bssh` library crate update call sites when picking up this version.
  - `ForwardingSpec::parse_local`, `parse_dynamic`, and `parse` now take an `AddressFamily` argument.
  - The four public `SshClient::*_with_jump_hosts` helpers (`upload_file_with_jump_hosts`, `download_file_with_jump_hosts`, `upload_dir_with_jump_hosts`, `download_dir_with_jump_hosts`) now take a `&SshConnectionConfig` and an `Option<&SshConnectionConfigResolver>` in place of their former trailing argument. #246 first added a bare `AddressFamily` parameter here; #249 replaced it with the full resolved config before either shape shipped, so a consumer upgrading from 2.3.1 sees only this final form.
  - `ForwardingConfig` gained a public `address_family` field.
  - `bssh::ssh::tokio_client::Error` gained a `NoAddressForFamily` variant.
  - `bssh::ssh::tokio_client` exports a new `SshConnectionConfigResolver`, which combines command line overrides, YAML defaults, and ssh_config `Host` blocks for a given target.

### Fixed
- **Make `bssh ping` report an exit code, instead of always exiting 0 while its help text promised otherwise** (#245). `ping_nodes` counted successes and failures only to print them, returned `Ok(())` unconditionally, and nothing downstream translated the counts, so `bssh -H unreachable-host ping; echo $?` printed 0 and every script that branched on `bssh ping` succeeding passed unconditionally. Ping now follows a 0/1/255 contract: 0 when every targeted host connected and authenticated, 1 when at least one host was reachable and at least one failed, and 255 when no host succeeded or when bssh failed before it could attempt any connection (configuration file that could not be loaded, host list that resolved to nothing). The 0/1 boundary is `ExitCodeStrategy::RequireAllSuccess`, since a health check is green only when every node is green; `MainRank` does not apply because ping runs no user command whose status could be forwarded. The 255 value follows OpenSSH, which reserves it for "ssh itself encountered an error", and it keeps a partially degraded cluster distinct from one that could not be reached at all. This is a user-visible behavior change in both directions: the all-unreachable case previously exited 0 and now exits 255, which is also not the 1 the old help text implied. Command-line usage errors are still rejected by the argument parser with its own exit code 2, unchanged and identical across subcommands. The `ping` help text also claimed it "Reports connection status, authentication success, and response times" while printing no timing at all; the claim is removed rather than implemented, and per-host timing remains a separate proposal.
- **Wire up the `-4` / `-6` address family flags and the ssh_config `AddressFamily` keyword, which were parsed and then discarded** (#246). Both were advertised in `--help` and the man page and had no effect: `bssh -6` against a dual-stack host could still connect over IPv4, and `AddressFamily any|inet|inet6` round-tripped through the config layer without ever being read. A single `AddressFamily` preference is now resolved once per dispatch path with OpenSSH precedence (command line flag over config keyword over the `any` default), carried on `SshConnectionConfig`, and applied when the connect path filters resolved addresses. It covers direct connections for `exec`, interactive sessions, `ping`, and SFTP `upload`/`download`, plus the first hop of a `-J` chain, which shares that path. Forcing a family that has no resolved address is a hard failure with no fallback to the other family, matching OpenSSH, reported as `no IPv6 address found for <host>` (or the IPv4 equivalent) instead of the generic `could not resolve to any addresses`. An unrecognized `AddressFamily` value warns and is treated as `any` rather than failing a configuration file OpenSSH would accept. With neither the flag nor the keyword set, every resolved address is still tried in resolver order, unchanged.
- **Apply the address family preference to port forwarding, changing the default `-L`/`-D` listen address under `-6`** (#246). This is a user-visible default change: with `-6`, a `-L` or `-D` specification that does not name a bind address now listens on `::1` instead of `127.0.0.1`, and the `*:port` wildcard form listens on `::` instead of `0.0.0.0`. A specification that names a bind address explicitly is unaffected, as are `-4` and the no-flag default, which both keep the IPv4 loopback. Scripts that pass `-6` and assume an IPv4 loopback listener should name the bind address explicitly (for example `-L 127.0.0.1:8080:example.com:80`). Forwarding *targets* are also filtered by the forced family for `-L` and SOCKS5 `-D` requests, but the remote server performs the actual connect, so that filtering is a best-effort hint; SOCKS4 requests carry a literal IPv4 destination by protocol definition and are passed through unfiltered. The `-R` listener lives on the server and is not governed by the local flag. Jump hops past the first one also resolve their target locally through the same `direct-tcpip` mechanism; #247 left those unfiltered as a scope limitation, closed within this release by #248 below.
- **Apply the address family preference to jump hops past the first one, which could silently tunnel over the wrong family** (#248). The rationale recorded in #247 for leaving later hops out of scope, that the remote server resolves those addresses so bssh cannot influence the family, was wrong. `src/jump/chain/tunnel.rs` opens each later hop and the chained destination with `open_direct_tcpip_channel`, which resolves the target locally and sends a literal IP string in the `direct-tcpip` request, so bssh does pick the family and simply was not applying the user's constraint: a `-6` invocation could tunnel to an IPv4 address for every hop after the first. Both call sites now use the family-aware `open_direct_tcpip_channel_with_family` with the resolved `SshConnectionConfig` address family, the same mechanism #247 already used for `-L` forwarding targets. `ARCHITECTURE.md` and the man page no longer document later hops as unfiltered.
- **Resolve ssh_config connection settings against the actual target host instead of once per dispatch** (#249). `build_ssh_connection_config` looked settings up with a hostname that was `Some(..)` only in `is_ssh_mode()`, so every other path queried the literal `"*"` and missed per-host blocks: `bssh -H v6node uptime` ignored a `Host v6node` / `AddressFamily inet6` stanza, and the same miss applied to `ping`, `upload`, and `download`. This was not introduced by #247; `Compression` and the `ServerAliveInterval` / `ServerAliveCountMax` pair already had it, and `AddressFamily` joined an existing defect. A new `SshConnectionConfigResolver` now combines command line overrides, YAML defaults, and ssh_config `Host` blocks, and runs at the `ParallelExecutor` per-node seam so all four settings resolve per target. It is threaded through `SshClient` and `JumpHostChain`, so a jump hop resolves against its own `Host bastion` block rather than inheriting the destination's settings, closing the second facet of the same bug. SFTP transfer paths carry the full resolved `SshConnectionConfig` instead of only the address family.
- **Accept bracketed IPv6 address literals in host specifications, which were unusable in every form** (#251). `-H '[::1]'`, `[::1]:22`, `user@[::1]`, and `user@[::1]:22` all died in the hostlist expander before any connection was attempted (`unmatched closing bracket in '[::1]'`), because the expander uses `[` and `]` as its range expression delimiters (`node[1-3]`) and a bracketed literal collided with that syntax; unbracketed `::1` reached the connect path and then failed resolution, since a bare `::1` cannot be parsed as `host:port`. A bracket group is now disambiguated by parsing its full contents as an IPv6 address, so `[::1]` is a literal and `node[1-3]` remains a range. Bracketed hosts are normalized before resolver calls, with brackets stripped from the returned host so `(host, port)` passes straight to a resolver, and a bare literal is rejected with specific guidance (`IPv6 address literals must be enclosed in brackets, for example '[::1]'`) rather than a resolution failure, since an unbracketed trailing numeric segment is indistinguishable from a port. The same rules apply to `-H`, SSH-style destinations, and both simple and detailed cluster node entries. Hostnames that resolve to IPv6 were never affected and are unchanged. The accepted forms and the disambiguation rule are documented in the CLI help and the man page.
- **Show the full error context chain when an interactive connection fails** (#238). Interactive mode printed only anyhow's outermost context, so a jump-host failure surfaced as `Failed to establish jump host connection to <host>` with no indication of which hop failed or why, leaving first-jump authentication failures, destination TCP refusals, and destination authentication failures indistinguishable. Both interactive execution paths (PTY and traditional) and the directory-download failure message now render the whole chain through a shared `format_connection_error` helper that uses anyhow's alternate `Display` form, matching the format the parallel exec path already used. Tracing verbosity and exec-mode output are unchanged.
- **Fix three pre-existing error-message defects that the #238 chain rendering would otherwise have made user-visible**. `src/jump/chain.rs`'s intermediate jump-hop context interpolated the jump host twice, printing `Failed to connect to jump host bastion (hop 2): bastion` instead of `Failed to connect to jump host bastion (hop 2)`. The direct-connect error in `src/ssh/client/connection.rs` and the file-transfer connect error in `src/ssh/client/file_transfer.rs` both built their anyhow chain backwards as `anyhow!(friendly_message).context(e)`, which makes `.context()`'s argument the *outer* layer, so the raw SSH error rendered first and the friendly message rendered underneath it as a near-duplicate cause; both now build `anyhow::Error::new(e).context(friendly_message)` so the friendly message renders first and `e` renders as the cause. `src/commands/ping.rs`'s error-chain print now reuses the shared `format_connection_error` helper instead of its own inline `format!("{e:#}")` for consistency; its per-line indentation is unchanged.
- **Stop repeating the same wording twice in a rendered connection-error chain**. Because anyhow's `{:#}` form joins layers with `": "`, a context message that restates its own cause prints the same text twice on one line. The direct-connect path returned a context layer for every error variant, so `PasswordWrong` rendered as `Password authentication failed.: Password authentication failed` and `SshError` interpolated the underlying russh error that the variant's own `Display` already carried; it now returns a context layer only for variants whose `Display` does not already say everything, and those messages add remediation guidance without echoing the cause. `KeyInvalid`'s context in both the direct-connect and file-transfer paths no longer re-interpolates the inner key error. Context messages also no longer end with a period, which previously rendered as the sequence `.: ` mid-line. Fixed the `occured` misspelling and the `Ssh` capitalization in the `SshError` and `SftpError` messages, which are now shown to the user directly rather than behind a wrapping context layer. The jump-chain handler-address resolver (`resolve_handler_address`) no longer restates `host:port` on top of the `.with_context()` every call site already adds, closing the same class of duplication for `-J` chains.

### Documentation
- **Remove release history and migration guidance from the man page.** The man page is reference documentation for how bssh behaves now, so two NOTES subsections that were pure changelog content are gone: "Breaking Changes (v0.5.3+)", recording the `-c` to `-C` cluster flag rename and the `-p` to `--parallel` split, which was missing from this file and is moved to the 0.5.3 entry rather than dropped; and "Breaking Changes (v1.2.0)", recording the old and new exit code behavior, which the 1.2.0 entry already covers in full. "Main Rank Detection" was nested under the second block despite describing current behavior, and is promoted to its own subsection.

### Dependencies
- **Refresh the locked dependency graph.** No `Cargo.toml` requirement changed; only resolved versions in `Cargo.lock` moved, including russh 0.62.1 to 0.62.5, tokio 1.52.3 to 1.53.1, clap 4.6.1 to 4.6.5, serde 1.0.228 to 1.0.229, and ratatui 0.30.0 to 0.30.2. The transitive set shifted with them: `ratatui-termina`, `termina`, `palette`, `sponge-cursor`, and `approx` enter, while `scc`, `sdd`, `prettyplease`, and the `wit-bindgen` / `wasm-encoder` / `wasmparser` toolchain crates drop out.

## [2.3.1] - 2026-07-29

### Added
- **Preserve Kitty keyboard state owned by an outer TUI across interactive PTY sessions** (#236). bssh now queries both terminal screens before reading input, isolates the remote shell from the captured state, forwards unrelated or concurrently typed bytes, and restores the original screen and keyboard modes during every cleanup path.

### Fixed
- **Restore ordinary keyboard input after interactive PTY disconnects** (#234). Cleanup now drains leaked Kitty keyboard stacks on both terminal screens, clears active flags, and disables xterm `modifyOtherKeys`, preventing key presses from appearing as CSI-u fragments such as `;1:3u` or `:1C`.
- **Prevent Homebrew tap updates from corrupting formulae or publishing invalid checksums** (#233). The workflow matches artifact stanzas instead of relying on line positions, rejects failed or malformed downloads, and validates formula syntax, style, version, URLs, and checksums before committing.

### Changed
- **Raise the workspace MSRV and Debian/Launchpad build toolchain from Rust 1.93 to 1.96** (#231, #232). Jammy, Noble, and Resolute now use the `rustc-release` dependency PPA, and `vendor_rust` is pinned to 1.96.0 to match the published toolchain.

### Documentation
- **Remove stale vendored-russh attribution and bound README release history** (#230). NOTICE now lists only source redistributed in-tree, and README points to this changelog instead of maintaining a duplicate full version list.
- **Fix the file-transfer filter example so it compiles as a doctest.** The example now imports `TransferFilter` before calling its `check` method.

## [2.3.0] - 2026-07-18

### Performance
- **Roughly double bssh-server single-connection SFTP write throughput by fixing channel fragmentation and the serial write path** (#187). Three independent bottlenecks identified in the issue's code audit are addressed. First, `build_russh_config` now advertises a 65535-byte `maximum_packet_size` (the russh cap; library default 32768) and an 8 MiB `window_size` (library default 2 MiB), both configurable via `server.maximum_packet_size` / `server.window_size` (env: `BSSH_MAX_PACKET_SIZE` / `BSSH_WINDOW_SIZE`), so a 256 KiB SFTP write is no longer chopped into 8 CHANNEL_DATA packets that each pay the full cipher/copy/scheduling cost. Second, the SFTP server loop in `bssh-russh-sftp` is restructured from a strict read-process-write-flush cycle into a reader task with a bounded read-ahead queue plus an in-order processor: responses are flushed once per burst instead of once per request, and consecutive queued `SSH_FXP_WRITE` requests to the same handle at sequential offsets are coalesced into a single handler call (bounded by `max_write_coalesce_len`, default 256 KiB) while every merged request id still receives its own status reply, preserving SFTP response ordering and error semantics. The bssh write/read handlers additionally track each open file's cursor and elide the per-chunk `seek` for sequential transfers (append handles are exempt since O_APPEND ignores the cursor). Third, the workspace gains a tuned `[profile.release]` (`lto = "fat"`, `codegen-units = 1`) and documented `RUSTFLAGS` target-CPU guidance for self-builds. Local before/after benchmark (loopback, OpenSSH sftp client, 1 GiB random file, 3-run averages, 20-core Linux box): upload 71 MiB/s to 437 MiB/s (6.2x), download 73 MiB/s to 282 MiB/s (3.9x); an ablation with the code changes but library-default channel sizing lands at 333 / 291 MiB/s, attributing most of the gain to the pipelined write path and the rest of the upload gain to the larger packets. Numbers on the reporter's NIC-limited Xeon will differ; the methodology is documented in the PR. Remaining plan items (per-packet copies inside russh, AES-CTR internals) live in upstream russh since #212 removed the fork and are out of scope here.

### Added
- **Make server-side SSH compression configurable instead of hard-disabled** (#220). The #215 workaround forced the server to advertise only `none` compression for every deployment, with no way for operators to opt back in. A new `server.compression` option (YAML `server.compression: true`, env `BSSH_COMPRESSION`, builder `ServerConfigBuilder::compression`) now controls whether `build_russh_config` advertises russh's default compression list (`none`, `zlib`, `zlib@openssh.com`) or only `none`. The default stays off, so behavior is unchanged unless explicitly enabled, and enabling it logs a warning: russh's delayed-zlib (`zlib@openssh.com`) transport still desyncs a few packets after compression activates post-auth (reproduced on russh 0.61.1 and 0.62.1), dropping clients that negotiate it mid-session. Both settings are covered by unit tests, and the option plus the desync caveat are documented in the man page and config docs.

### Fixed
- **Fix an SFTP session deadlock under paramiko's unbounded READ prefetch, and stop stalling sequential SFTP round trips on Nagle's algorithm** (#227). paramiko's `SFTPClient.get()` prefetches by firing READ requests for the whole file with no outstanding-request cap (2048 requests for a 64 MiB file), and any download to such a client froze at exactly the client's initial 2 MiB channel window, with the unread WINDOW_ADJUST messages sitting in the server socket's receive queue. The cycle: the SFTP processor blocks writing a response once the channel window is exhausted; the count-bounded (16) read-ahead queue fills; the reader task stops draining the channel stream; the russh channel rx buffer (100 messages) fills; and the russh session event loop blocks delivering channel data, so it stops reading the socket and never processes the WINDOW_ADJUST that would refill the window. OpenSSH's `sftp` caps outstanding requests at 64 and sshj uses bounded read-ahead, which is why only paramiko (the stack under Ansible and many Python tools) tripped it; the bug predates the #224 pipelining, whose serial predecessor coupled intake to response progress the same way. The SFTP intake queue is now unbounded in request count and bounded in bytes (`max_buffered_request_bytes`, default 8 MiB; a READ request is ~50 bytes, so legitimate pipelining stays far under it): the reader never stops draining while under budget, and a client that floods past it has its session terminated instead of deadlocked. Separately, `build_russh_config` now sets `nodelay: true` on accepted sockets (russh defaults to Nagle on; OpenSSH always sets TCP_NODELAY), removing a ~30 ms delayed-ACK stall per strictly sequential round trip. With both fixes the previously hanging paramiko `get()` completes with byte-for-byte integrity (64 MiB in 0.4 s, 2 GiB verified), and paramiko sequential reads (`prefetch=False`) reach parity with OpenSSH sshd on the same host (15.3 s vs 13.9 s for 64 MiB; the residual per-request latency is client-side, since paramiko itself never sets TCP_NODELAY). Client-initiated disconnects (`Connection reset by peer` and friends) are also no longer logged at ERROR, and regression tests cover the deadlock shape (verified to fail against the previous code), budget-overflow termination, and the disconnect classification.
- **Make `sftp.root`/`scp.root` chroot usable by re-anchoring client paths under the chroot root** (#214). With a chroot configured, directory listing worked but every path resolution failed: `cd subdir`, `get file`, and even `get` of a file sitting directly at the chroot root were rejected as `path outside root` or `not found`, so only bare `/` and `readdir` functioned. Under chroot the client's coordinate space is rooted at `/` (this is what `realpath` reports and what the client sends back), but `resolve_chroot` treated a client absolute path such as `/subdir` as a *host* path and rejected anything not starting with the host root, so `/subdir` (meaning `<root>/subdir`) never matched. A prior change had introduced this to avoid "path doubling", but real clients never send the host path; they send chroot-relative absolute paths, so the guard broke the normal case. The SFTP and SCP resolvers now both interpret absolute and relative client paths relative to `root` (OpenSSH `ChrootDirectory` re-rooting), ignoring a leading `/`, dropping `.`, and clamping `..` so traversal still cannot escape. Containment is verified: `..` stays pinned at the root and a client `/etc/passwd` maps to `<root>/etc/passwd` inside the jail, never the host file. SCP previously kept the old "reject absolute outside root" behavior, so it is unified here to match `sftp.root`. Verified end-to-end with the OpenSSH `sftp` client (`cd`/`get`/root-level files/Unicode names all work; escape attempts stay confined) and covered by updated unit and integration tests.
- **Advertise only `none` SSH compression so clients that negotiate `zlib@openssh.com` no longer drop mid-session** (#215). Cyberduck, OpenSSH `sftp -C`, and any client that prefers delayed zlib completed the SFTP handshake (`INIT` / `REALPATH` / `STAT` all succeeded) and then the connection died, with the server logging `SshEncoding: length invalid` on the next inbound packet. The root cause is russh's delayed-zlib (`zlib@openssh.com`) transport: the flate2 stream desyncs a few packets after compression activates post-auth, so russh decodes the following packet's length prefix out of corrupted plaintext. It reproduces on both russh 0.61.1 and 0.62.1, which rules out the channel-close path and pins it to compression rather than the SFTP layer (OpenSSH's default `sftp`, FileZilla, and paramiko all negotiate `none` and were unaffected). `build_russh_config` now sets `russh::Preferred { compression: Cow::Borrowed(&[compression::NONE]), ..DEFAULT }`, so the server advertises only `none` and every client falls back to the uncompressed transport, matching the Dropbear / OpenSSH `sftp-server` defaults used in Backend.AI kernel containers, where compression was never in play. Verified with `sftp -C` (now negotiates `compression: none` and lists/downloads cleanly) and a live Cyberduck 9.5 session. The underlying russh delayed-zlib desync is left to be fixed upstream.
- **Wire the ssh_config `Compression` directive into the russh client instead of silently ignoring it** (#219). `Compression yes`/`no` was parsed and resolved (`SshHostConfig::compression`) but `to_russh_config` never read it, so it had no effect on the actual connection regardless of the setting. `SshConnectionConfig` gains a `compression` field and `with_compression` builder, and `to_russh_config` now sets `russh::Preferred.compression` from it: `false` (the default, matching `Compression no`/unset) advertises only `none`; `true` (`Compression yes`) advertises eager `zlib` ahead of `none`. `zlib@openssh.com` is deliberately never advertised even when compression is enabled, because the delayed-zlib desync fixed server-side in #215 lives in russh's codec and would equally corrupt a bssh client session. `build_ssh_connection_config` in the dispatcher now resolves `Compression` from ssh_config via the new `SshConfig::get_compression` and feeds it through, so the setting reaches every connection path that shares `SshConnectionConfig` (direct connections, jump-host chains, interactive sessions).

### Security
- **Confine absolute SFTP symlink targets to the chroot** (#214). Once `resolve_chroot` stopped rejecting out-of-root absolute paths, the SFTP `symlink` handler's containment guard became a no-op, so a chrooted client could create a link whose on-disk target was an absolute *host* path (for example `symlink /link /etc/passwd`). Because bssh uses a virtual chroot with no `chroot(2)`, that link resolved to the real host filesystem. Absolute symlink targets are now re-anchored under the chroot before the link is written, so a created link can never point outside the jail; relative targets keep OpenSSH-compatible verbatim storage.

### Changed
- **Raise the workspace minimum supported Rust version from 1.88 to 1.93.** The declared 1.88 floor was already inaccurate: `rustyline` 18 uses `File::lock` (the `file_lock` feature, stabilized in Rust 1.89), so the workspace has not built on 1.88 since `rustyline` was adopted (`cargo +1.88.0 check` fails with E0658; 1.89 and 1.93.0 build clean). CI only built on stable and never caught the drift. `rust-version` is now 1.93, aligned with the Launchpad PPA build toolchain (rustc-1.93 on jammy/noble, in the Ubuntu 26.04 archive on resolute), and a new CI job reads `rust-version` from `Cargo.toml` and runs `cargo check --workspace --locked` on that toolchain so the declared MSRV can no longer silently drift. The Debian packaging `Build-Depends` and the Launchpad PPA vendored toolchain move to rustc-1.93 to match.
- **Unify the auxiliary binaries on the "Broadcast SSH" name** (#210). `bssh-server` and `bssh-keygen` still surfaced "Backend.AI SSH" in their `--help`/version output while the main `bssh` CLI already said "Broadcast SSH"; both are switched to "Broadcast SSH" so all three tools are consistent. `ARCHITECTURE.md` keeps "Broadcast SSH / Backend.AI SSH" to preserve the Backend.AI lineage in the design doc, and the `LICENSE` copyright span is extended to 2024-2026 to match active maintenance.

### Dependencies
- **Drop the vendored `bssh-russh` fork and build against upstream russh 0.62.1** (#212). Both reasons the fork existed are now upstream: the high-frequency PTY output fix (`Handle::data` from spawned tasks, upstream #731 in russh 0.62.0) and the SHA-1 MAC exclusion from `Preferred::DEFAULT` (upstream #690 in russh 0.60.2). The dependency switches from the `path` fork to the crates.io `russh` 0.62.1 and the 66-file vendored crate is removed. `ssh-key` is bumped `=0.7.0-rc.10` to `=0.7.0-rc.11` to match russh 0.62.x, and `channel_open_session` is adapted to the new 0.62 handler signature (a `ChannelOpenHandle` reply plus `Result<()>` instead of `Result<bool>`, accepting the channel via `reply.accept()`). The `.cargo/audit.toml` note for RUSTSEC-2023-0071 is reworded now that no vendored russh fork remains. Verified with a green build, clippy, fmt, and full suite (1233 lib tests, PTY stress 10/10, streaming 28/28).

### Documentation
- **Add an Apache-2.0 `NOTICE` file** (#210) as recommended by Apache License 2.0 section 4(d). It records bssh's own copyright and attributes the vendored upstream forks whose source is redistributed in-tree: russh (originally Thrussh by Pierre-Étienne Meunier, maintained by Eugeny Pankov) and russh-sftp (by AspectUnk), both Apache-2.0. Neither upstream ships a `NOTICE` file, so there is nothing to propagate; the attribution covers the vendored copies and the bssh-specific patches.
- **Document that native Windows client execution is not supported** (#221). A new README "Platform Support" section states that Linux and macOS are fully supported, native Windows client execution is not currently supported, and WSL2 is the recommended path today, linking to #213 for the blocker list; `docs/architecture/ssh-client.md` cross-references it from the existing "SSH agent not supported on Windows" note. No code changes; the native Windows port remains a separately scoped follow-up.

### Tooling
- **Add `tools/bench/`, a self-contained SFTP benchmark, flamegraph, and interop harness** (#228). `bench.sh` measures `bssh-server` SFTP throughput relative to OpenSSH on the same host (with optional before/after comparison via `BSSH_BASELINE_BIN` and single-core pinning to emulate the CPU-bound container scenario from #187); `profile.sh` captures a `perf` plus inferno flamegraph of the upload path behind a `perf_event_paranoid` guard; `interop/` validates round trips and negotiation against sshj and paramiko. Servers bind to loopback only, nothing touches the user's real SSH config, and every transfer is verified byte-for-byte. This harness produced the #187 throughput measurements and surfaced the paramiko read-path deadlock later fixed in #227. No shipped code is touched.

## [2.2.3] - 2026-05-25

### Security
- **Patch RUSTSEC-2026-0009, a stack-exhaustion denial of service in `time`** (#208). `cargo audit` flagged `time` 0.3.45 (medium, 6.8), pulled transitively via `ratatui` 0.30 to `ratatui-widgets` to `time`. Bumped `time` to 0.3.47 (with `num-conv` 0.1.0 to 0.2.2 and `time-core` 0.1.7 to 0.1.8), a lockfile-only change since `ratatui`'s requirement already permits it; `cargo audit` now reports 0 vulnerabilities. Because `time` 0.3.47 requires Rust 1.88, the workspace minimum supported Rust version (`rust-version`) is raised from 1.85 to 1.88; this keeps the MSRV-aware resolver from reverting `time` to the vulnerable 0.3.45 on a future `cargo update`.

### Dependencies
- **Sync both internal russh forks to their latest upstream releases and unify `ssh-key`** (#207). `bssh-russh` advances from a russh 0.60.3 base to **0.61.1**, adopting the new RustCrypto generation upstream migrated to: `sha2` / `sha1` 0.10 to 0.11, `hmac` 0.12 to 0.13, `aes` 0.8 to 0.9, `cbc` 0.1 to 0.2, `ctr` 0.9 to 0.10, `digest` 0.10 to 0.11, `pbkdf2` 0.12 to 0.13, `ssh-key` to 0.7.0-rc.10, and `ssh-encoding` to 0.3.0-rc.9. These cannot be bumped standalone because russh's source targets the old `cipher` 0.4 / `digest` 0.10 API; upstream moved the whole cohort together in 0.61. The high-frequency PTY `Handle::data()` drain fix is re-ported onto the new `server/session.rs` (confirmed still absent upstream in 0.61.1, so the fork remains necessary), three patches now merged upstream are removed (`channel-write-ordering`, `agent-frame-length-cap`, `sha1-mac-exclude`) leaving only `handle-data-fix.patch`, and a PTY regression test is added at `crates/bssh-russh/tests/pty_handle_data.rs`. `bssh-russh-sftp` does a full source sync from upstream 2.1.2 to **2.3.0** with the two pipelined File I/O helpers (`write_all_pipelined` / `read_to_writer_pipelined`) re-applied on top; the bssh SFTP server is adapted to the 2.3.0 `server::Handler::Error` change (now `Into<StatusReply>`, which also surfaces the human-readable error message in `SSH_FXP_STATUS`). In the main crate, `ssh-key` is unified to `=0.7.0-rc.10` so the workspace resolves a single `ssh-key` version instead of 0.6 and 0.7-rc side by side, `argon2` gains its `std` feature (restoring `rand_core`'s `OsRng` after the generation shift), and transitive deps are refreshed via `cargo update`. Both fork crates are published to crates.io at `bssh-russh` 0.61.1 and `bssh-russh-sftp` 2.3.0.

### Changed
- **Fork maintenance tooling and docs refreshed** (#207). Both forks' `create-patch.sh` are now self-contained: they clone the relevant upstream into a temp directory instead of relying on a gitignored `references/` checkout, write the correct current patch names, and fall back to the default branch where upstream publishes no git tags. `sync-upstream.sh` applies every `patches/*.patch` with reverse-apply upstream detection, and both fork READMEs are rewritten for the new versions.

### CI/CD
- Bump `action-gh-release` to v3 for the Node 24 runtime, and adjust the download shield badge.

## [2.2.2] - 2026-05-25

### Fixed
- **Keep idle SSH sessions alive** (#206). Lower the default keepalive interval (`--server-alive-interval`) from 60s to 30s so bssh sends keepalive traffic before common one-minute idle reapers (load balancers, NAT gateways, sshd `ClientAliveInterval`) close otherwise-healthy sessions. Normalize `--server-alive-interval 0` to fully disabled keepalive instead of constructing a zero-duration russh timer, treating `Some(0)` the same as `None` in both the russh client config and the TCP `SO_KEEPALIVE` path. Leave the client-side `inactivity_timeout` disabled unconditionally so a healthy interactive session that legitimately produces no inbound data for a long time (tmux, an idle shell, a long-running REPL) is never torn down locally by bssh; russh's keepalive counter remains the sole liveness detector when keepalive is enabled. Dead-peer detection now resolves in about 120s (three unanswered 30s probes plus the next timer tick that observes them) rather than the previous 180s.

## [2.2.1] - 2026-05-19

### Security
- **Forward-port the SSH-agent half of CVE-2026-46673 (compression ZIP-bomb DoS) into the bssh-russh fork** (#203). Upstream russh v0.60.3 includes the fix as commit `a2d48a7`, but our fork was based on v0.60.1 and did not. Adds `MAX_AGENT_FRAME_LEN = 256 * 1024` and a new `read_frame()` helper in `src/keys/agent/{client,server}.rs` that rejects peer-supplied frame lengths above the cap with `Error::AgentProtocolError` before resizing the receive buffer, blocking the OOM-via-oversized-length-prefix vector. Recorded as `crates/bssh-russh/patches/agent-frame-length-cap.patch` so the next `sync-upstream.sh` run will auto-skip via the reverse-apply dry-run check. The matching `russh-cryptovec` 0.59.0 to 0.60.3 bump in the same PR brings in the cryptovec hardening half of the same CVE (checked-capacity allocation paths, mlock null-pointer guard).
- `cargo audit` against the latest 1090-advisory RustSec database reports **0 vulnerabilities and 0 unmaintained/yanked warnings** after the bumps.

### Dependencies
- **Bump workspace dependencies and sync both russh forks to upstream stable** (#203). Main bssh: `lru` 0.17 to 0.18 (lifetime fix in `get_or_insert_mut_ref`), `signal-hook` 0.3 to 0.4 (only the unused `low_level::pipe` API changed), `opentelemetry` / `opentelemetry_sdk` / `opentelemetry-otlp` 0.31 to 0.32 (`ExportConfig` / `HasExportConfig` removal does not touch our LogExporter / SdkLoggerProvider / Resource / LogRecord call sites), `nix` 0.31.2 to 0.31.3, plus transitive `pin-project`, `tower-http`, `zerofrom` patches. The `bssh-russh` fork advances 0.60.1 to 0.60.3, picking up `aws-lc-rs` 1.16.3 to 1.17.0 and the upstream v0.60.2 unreleased fixes our PR #193 had already forward-ported (#690 SHA-1 MAC exclusion, #693 channel write ordering). The `bssh-russh-sftp` fork does a full source sync from upstream 2.1.1 to 2.1.2: upstream absorbed the original `serde_bytes` perf annotations on `protocol::{Write,Data}.data` plus the matching `serialize_bytes` implementation, so the patch is moved to `patches/historical/` for provenance; the fork's remaining value-add is the two pipelined File I/O helpers (`write_all_pipelined` / `read_to_writer_pipelined`), now re-ported on top of upstream 2.1.2's new `Features` API with chunk sizing derived from `features.limits.{write,read}_len` or `features.max_packet_len.saturating_sub({WRITE,READ}_OVERHEAD_LENGTH)` instead of the removed `MAX_*_LENGTH` constants. `crates/bssh-russh-sftp/Cargo.toml` swaps `flurry` for `dashmap` 6.1.0 and adds `serde_bytes` as a direct dep to match upstream.

### Fixed
- **Add the missing `[dev-dependencies]` block to the bssh-russh fork so its inline test target actually compiles** (#204). The fork's `src/client/test.rs`, `src/keys/mod.rs`, and `src/tests.rs` were imported verbatim from upstream russh during the initial sync (commit `508aa3f0`, "Sync bssh-russh fork with upstream russh 0.60.0"), but the matching `[dev-dependencies]` were never copied across, so `cargo test -p bssh-russh` has failed with E0433 on `env_logger` / `tempfile` and cascading E0282 type-inference errors from day one. PR #203 first surfaced this via `cargo clippy -p bssh-russh --all-targets`. Adds a minimal block covering exactly what the imported tests reference: `env_logger = "0.11"`, `tempfile = "3"`, and `tokio = { version = "1.52.1", features = ["process", "macros"] }` as an additive merge with the main tokio dep (the `process` feature is needed by the spawn-ssh-agent helpers, `macros` by `#[tokio::test]`). 75 tests now run, covering the agent client/server round-trip, PKCS#8 / OpenSSH key decoding, channel lifecycle, GEX, compression, future certificate auth, and server kex junk handling. The agent tests directly exercise the new frame-length cap from PR #203 (the CVE-2026-46673 mitigation) by spawning a real `ssh-agent` over a Unix-domain socket. Workspace aggregate climbs from 1796 to 1871 passed / 0 failed / 10 ignored.
- **Drop a redundant `.into_iter()` in the synced SFTP session loop to satisfy rustc 1.95's stricter `clippy::useless_conversion` lint** (#205). `Iterator::chain` already accepts any `IntoIterator`, so `.chain(files.into_iter())` at `crates/bssh-russh-sftp/src/client/session.rs:194` was redundant. The lint became more aggressive in rustc 1.95.0, breaking CI after the PR #203 sync (the line was imported verbatim from upstream russh-sftp 2.1.2). PR #203 was developed on rustc 1.93.1 where this case did not lint-fire. One-line fix: `.chain(files)` instead of `.chain(files.into_iter())`, functionally identical. Worth filing upstream against `AspectUnk/russh-sftp` so future syncs do not have to re-port this.

## [2.2.0] - 2026-05-18

### Added
- `BSSH_PASSWORD` environment variable for non-interactive password authentication (#201). Documented in the man page and the README environment-variables section. Discouraged for production deployments; recommended for automated test pipelines and CI scenarios where SSH agent or key-based auth is not feasible.

### Fixed
- **`--password` prompt is now collected once up-front and shared across all parallel connection tasks** (#201, closes #200). Previously each per-node SSH task prompted for the password independently via `rpassword::prompt_password()` inside `password_auth()`, racing each other for stdin and interleaving with the indicatif progress UI rendering. The dispatcher now collects the password before any executor or `MultiProgress` is initialized and threads an `Arc<Password>` (backed by `secrecy::SecretString`, auto-zeroized on drop) to every per-node auth task, matching the existing `-S` (`SudoPassword`) pattern. The pre-collected password is also threaded through the jump-host chain (`jump::chain::auth::determine_auth_method`), the SFTP `*_with_jump_hosts` helpers, the download glob-resolution path (`SshClient::connect_and_execute_with_host_check`), and the legacy `execute_command_with_forwarding` path. The in-task `rpassword::prompt_password()` call remains only as the fallback for the OpenSSH-style "all key methods failed" opportunistic prompt path, which has no dispatcher-side collection.
- **`-S` was silently dropped by `ping`, `upload`, and `download`** (#201, closes #200). The dispatcher only read `cli.sudo_password` in the `exec` and interactive branches, so users could pass `-S` to `ping`/`upload`/`download`/`list`/`cache-stats` without any error or feedback. These subcommands now emit a stderr warning explaining that `-S` has no effect, while `exec` and the SSH-mode interactive path continue to honor `-S` as before.
- **`-S` ignored-warning routes to stderr instead of stdout** (#201, follow-up). The previous `tracing::warn!` landed on stdout under the default tracing subscriber, breaking `bssh ... ping | grep ...` pipelines. Switched to `eprintln!` to match the existing pattern used for the `BSSH_PASSWORD` env warning.

### Changed
- Tightened sudo-password collection so it only applies to exec paths that can inject sudo responses, and avoid unused SSH password collection for local-only dispatcher paths.

### Dependencies
- **Drop five stale or redundant direct dependencies** (#199). After auditing the full direct dependency set: `arrayvec` (declared but unused anywhere in the source tree), `ctrlc` (replaced with `tokio::signal::ctrl_c` inside a `tokio::spawn`, guarded by `Handle::try_current` to preserve best-effort semantics outside a runtime), `directories::ProjectDirs`/`BaseDirs` (replaced with `dirs::config_dir`/`dirs::home_dir`, unifying on `dirs` which was already used in 16 other sites and produces equivalent platform paths), `signal-hook` 0.4.4 (downgraded to 0.3 so the project shares the same instance `crossterm` already pulls in via `signal-hook-mio`; usage signatures are identical across both major lines), plus the macOS `objc2`/`block2`/`dispatch2` chain pulled in by `ctrlc`. Three more crates (`lazy_static`, `once_cell`, `fastrand`) remain transitively but are no longer directly referenced after migrating to `std::sync::LazyLock`/`OnceLock` and `rand::random_range`. `Cargo.lock` loses 76 lines including the entire `signal-hook` 0.4.4 subtree.
- **Replace the unmaintained `atty` crate with `std::io::IsTerminal`** (stdlib since Rust 1.70) across PTY, logging, ssh::auth, and the interactive connection (#198). Drops RUSTSEC-2024-0375 (unmaintained) and RUSTSEC-2021-0145 (unsound unaligned read) advisories at once.
- Pick up 33 transitive patch bumps from `cargo update` within current semver constraints (#198): tokio 1.52.1 to 1.52.3, rustls 0.23.39 to 0.23.40, h2 0.4.13 to 0.4.14, digest 0.11.2 to 0.11.3, rpassword 7.4.0 to 7.5.2, and others.

### Documentation
- Document `BSSH_PASSWORD` env var and the new single-prompt password-collection behavior in the README and `bssh.1` man page, including the updated `--password` flag description.

### Security
- Add `.cargo/audit.toml` ignoring RUSTSEC-2023-0071 (RSA Marvin Attack) with an explanatory comment (#198). Both `rsa` 0.9.10 (via `ssh-key` 0.6.x) and `rsa` 0.10.0-rc.17 (via the vendored `bssh-russh` fork) are affected, and no fixed upstream `rsa` release exists. Bumping to 0.10.0-rc.18 conflicts with the `bssh-russh` `pkcs5 = "=0.8.0-rc.13"` pin, so the project accepts the advisory at the audit layer and documents Ed25519/ECDSA as the recommended mitigation for users handling untrusted hosts.

## [2.1.4] - 2026-05-10

### Performance
- **Stream SFTP uploads/downloads instead of buffering whole files in memory** (#195). Previously `upload_file`/`upload_dir_recursive` loaded the entire local file into a `Vec<u8>` via `tokio::fs::read` before calling `write_all`, and `download_file`/`download_dir_recursive` called `read_to_end` into a pooled buffer plus a `clone()` to a separate `Vec` before writing locally. Multi-GB transfers therefore had peak RSS that scaled with file size and large files OOM'd the client. Each path now uses a small `stream_copy()` helper looping on 255 KiB reads/writes through the existing `AsyncRead`/`AsyncWrite` impls on `tokio::fs::File` and `russh_sftp::client::fs::File`. Buffer size matches the SFTP `MAX_WRITE_LENGTH` so each chunk maps to a single SFTP packet without further fragmentation. Verified locally on macOS arm64 against `bssh-server` v2.1.3 over loopback with a 1 GiB file: upload peak RSS drops from ~3.23 GB to ~20 MB and wall time from 38.6 s to 3.5 s; download peak RSS drops from ~2.17 GB to ~16 MB and wall time from 3.93 s to 3.41 s.
- **Pipeline up to 64 concurrent SFTP requests for upload and download** (#196). Bounded pipelined SFTP upload/download helpers replace the previous strictly-sequential request/response loop. Review follow-ups also: cap server-advertised read/write lengths against local maxima to avoid oversized allocations from untrusted SFTP metadata, bound the download reorder queue across both in-flight and pending out-of-order responses, use `fstat` size information where available to avoid reads past EOF and validate unexpected short reads, and preserve remote download handle shutdown after syncing with main. Added SFTP crate tests for chunk-size capping and in-memory pipelined upload/download behavior.
- **Raise bssh-server SFTP `MAX_READ_SIZE` to the 255 KiB SFTP standard** (#197). The server previously hard-capped every SFTP `READ` reply at 64 KiB regardless of what the client requested, while `bssh-russh-sftp` and OpenSSH's `sftp-server` both use the SFTP standard `MAX_READ_LENGTH = 261120` (255 KiB) for request sizing. A client asking for a 256 KiB chunk only ever got 64 KiB back, forcing four extra requests per byte stream. Bumped to 261120 so server replies match the chunk size used by the rest of the stack. Combined with client-side pipelining (#196), this directly cuts the per-MiB request count on downloads from 16 to 4. Memory exposure stays bounded: handles are still capped at `MAX_HANDLES = 1000` per session and each in-flight read still uses a single per-request buffer of this size.

## [2.1.3] - 2026-04-30

### Added
- Internal fork of `russh-sftp` as `crates/bssh-russh-sftp` with a `serde_bytes` performance fix for `SSH_FXP_WRITE` and `SSH_FXP_DATA` packets. The upstream serde derive routes `Vec<u8>` through `deserialize_seq` (byte-by-byte), accounting for ~42% of server CPU during 1 GiB SFTP uploads in `perf` profiling. Annotating the `data` fields with `#[serde(with = "serde_bytes")]` and implementing wire-compatible `serialize_bytes` on the SFTP `Serializer` routes through the existing bulk `deserialize_byte_buf`/`try_get_bytes` path. Measured impact on a CPU-bound host (Xeon Silver 4214): 1 GiB SFTP upload throughput improves from 74.8 MiB/s to 96.4 MiB/s (+29%), closing the gap to OpenSSH `sftp-server` from ~26% to ~5%. (#188)
- `scp.root` configuration field. SCP transfers now honor a chroot setting separate from SFTP. When unset, SCP falls back to `sftp.root`, so a single top-level chroot setting governs both subsystems unless an admin explicitly wants them split. (#186)

### Changed
- Switched the top-level `russh-sftp` dependency from crates.io `russh-sftp = "2.1.1"` to `russh-sftp = { package = "bssh-russh-sftp", version = "2.1.1", path = "crates/bssh-russh-sftp" }`. All existing `use russh_sftp::...` imports continue to work unchanged. (#188)
- **Default file-transfer behavior is no longer chrooted to the user's home directory.** With `sftp.root`/`scp.root` unset (the default), absolute client paths are honored verbatim and relative paths resolve from the user's home directory, matching OpenSSH `sftp-server`/`scp` defaults. Deployments that intentionally want chroot-at-home-dir must now set `sftp.root: <home dir>` (or equivalent) explicitly. (#186)
- Forward-ported unreleased upstream `russh` fixes (#193): exclude SHA-1 MACs from `Preferred::DEFAULT`/`COMPRESSED` (upstream russh #690) and fix channel write ordering when `pending_data` is non-empty (upstream russh #693). Refactored `sync-upstream.sh` to iterate `patches/` and reverse-apply `--dry-run` first so already-merged patches are auto-skipped.
- Bumped dependencies: `tokio` 1.52.1, `clap` 4.6.1, `tracing` 0.1.44, `lru` 0.17, `uuid` 1.23.1, `tokio-util` 0.7.18, `aws-lc-rs` 1.16.3, `ecdsa` rc.17, `elliptic-curve` rc.31, `p256`/`p384`/`p521` rc.9. Pinned `pkcs5="=0.8.0-rc.13"` because `pkcs8` 0.11.0-rc.11 still calls the rc.13-era `Parameters::recommended` API. (#193)

### Fixed
- **bssh-server SCP/SFTP path doubling on absolute client paths** (#186). `ScpHandler::resolve_path` and `SftpHandler::resolve_path_static` previously re-rooted every absolute client path under the user's home directory, so `scp local user@host:/home/work/file.bin` wrote to `/home/work/home/work/file.bin` and `bssh upload local /abs/remote.bin` failed with `No such file`. The resolver now treats absolute client paths verbatim when no chroot is configured and rejects out-of-chroot absolute paths with `permission_denied` when one is. Path-traversal and symlink-escape protections continue to apply.
- **SCP single-file destinations no longer have the source filename appended** (#186). `ScpHandler::receive_file` now consults `target_is_directory` (parsed from `-d`/`-r`) and the filesystem state of the resolved target. `scp local.bin user@host:/tmp/dest.bin` now writes to `/tmp/dest.bin` instead of `/tmp/dest.bin/local.bin`. Directory destinations (`/tmp/dir/`, existing directory, or `-d`/`-r` flag) keep the previous filename-appending behavior.
- **Configured `sftp.root` is no longer dead code** (#186). The handler-construction sites in `SshHandler` previously hard-coded `user_info.home_dir` as the chroot root and ignored `config.sftp.root` entirely. Setting `sftp.root` in the YAML configuration now actually changes the SFTP chroot. The same plumbing now exists for `scp.root`.
- **Chroot bypass via intermediate-directory symlink**. The chroot resolver previously checked only lexical containment for paths whose final component did not exist (typical for new-file creates and `mkdir`). A symlink inside the chroot pointing to a directory outside the chroot would let a client target `chroot/escape/newfile` and have `open(...)`/`create_dir(...)` follow the symlink, writing outside the chroot. Both `ScpHandler::resolve_path` and `SftpHandler::resolve_path_static` now canonicalize the closest existing ancestor of the target path and verify it stays inside the canonicalized chroot, blocking the parent-symlink escape. Found during PR #194 review.

### Documentation
- Standardize man page trailers across `bssh.1`, `bssh-keygen.1`, and `bssh-server.8` into a consistent BUGS / AUTHORS / COPYRIGHT / SEE ALSO order matching common Unix manual conventions. Author attribution, contact email, Apache-2.0 license notice, and project homepage link are now uniform across all three pages. (#192)
- Document `sftp.root` and `scp.root` in `bssh-server.8` configuration sections, and add intermediate-directory-symlink chroot protection to SECURITY CONSIDERATIONS.

### CI/CD
- Bump GitHub Actions to Node.js 24-compatible versions to address Node.js 20 deprecation warnings: `actions/checkout` v4 -> v6, `actions/cache` v4 -> v5, `actions/upload-artifact` v4 -> v7, `apple-actions/import-codesign-certs` v3 -> v7. (#191)

## [2.1.2] - 2026-04-27

### Fixed
- **PTY session mouse tracking leak**: after a PTY session disconnects (normal exit, Ctrl+C, network drop, or panic), the local terminal no longer prints raw SGR mouse escape sequences when the mouse is moved. All cleanup paths (`TerminalStateGuard::Drop`, `force_terminal_cleanup`, and the panic hook via `TerminalGuard`) now emit the full set of mouse-tracking-off sequences (modes 1000, 1002, 1003, 1006, 1015) plus cursor-show and alternate-screen-exit on teardown. (#189, #190)
- **Panic-hook safety in terminal cleanup**: `force_terminal_cleanup()` now uses `try_lock()` instead of `lock()` so the panic hook path (`TerminalGuard::restore_terminal` → `force_terminal_cleanup`) cannot deadlock if the panicking thread already holds `TERMINAL_MUTEX`, and a previously poisoned mutex no longer triggers a secondary panic. The lock only serializes concurrent teardown; the underlying stdout writes and `disable_raw_mode` are individually safe. (#190)

### Changed
- Centralized terminal teardown logic: `TerminalGuard::restore_terminal()` in `interactive_signal.rs` now delegates to `force_terminal_cleanup()` instead of carrying its own incomplete cleanup, closing the gap on the panic-hook path.

### Tests
- Added unit tests for `force_terminal_cleanup()` covering idempotency, poisoned-mutex resilience, and held-mutex resilience (using local `Mutex` instances rather than the global `TERMINAL_MUTEX` to keep the global state undisturbed).

### CI/CD
- Trigger the Homebrew formula update workflow only after the official release: `release.yml` now calls `update_homebrew_formula.yml` via `workflow_call` from the `publish-release` job (which converts pre-release to official), instead of `workflow_run` firing on every Release workflow completion (including pre-release builds).
- Prevent the release workflow from being triggered twice: removed the `published` event type from the trigger list since `publish-release` already handles the pre-release → official conversion. `workflow_dispatch` continues to cover manual runs.

## [2.1.1] - 2026-04-17

### Fixed
- **bssh-server panic on client connection**: `new_client_with_addr` called `block_on()` inside the tokio async runtime to check the auth rate limiter ban list, causing an immediate "Cannot start a runtime from within a runtime" panic on every incoming connection. Added non-blocking `AuthRateLimiter::try_is_banned()` using `RwLock::try_read()`. (#185)
- **bssh-server auth rejection after successful verification**: All `SshHandler` constructors created a local `SessionInfo` that was never registered with `SessionManager`. After public key or password verification succeeded, `authenticate_session()` returned `SessionNotFound`, rejecting the client. Fixed by deferring session creation to the authentication flow via `SessionManager::create_session()`. (#185)

### Changed
- Improved Launchpad PPA packaging for Rust 2024 edition: updated `debian/rules` variants, added `debian/sanitize-vendor.py` for vendored crate checksum sanitization, fixed hidden path handling
- Added `.pyc` files to `.gitignore`

## [2.1.0] - 2026-04-14

### Added
- `EnvGuard` RAII wrapper (`src/test_helpers/env_guard.rs`) for safe environment variable handling in tests, with Drop-based restore semantics and soundness contract documentation (#179, #181)
- Test Environment-Variable Mutation Pattern section in ARCHITECTURE.md documenting the `EnvGuard` soundness contract and `#[serial]` usage

### Changed
- Migrated bssh and the bundled `bssh-russh` crate to the Rust 2024 edition
- Applied 2024 edition clippy improvements: collapsed 38 nested `if let` statements into guard-clause form (`if let Some(x) = y && condition`) across `bssh-russh` client/server/keys/kex modules
- Replaced 177 ad-hoc `unsafe { env::set_var/remove_var }` call sites across 17 test-bearing files with `EnvGuard::set` / `EnvGuard::remove` plus `#[serial]` from the `serial_test` crate
- Removed hand-rolled `ENV_MUTEX` / `once_cell::sync::Lazy<Mutex<()>>` pattern in integration tests in favor of `#[serial]`
- Pinned `bytes` dependency to v1.11.1

### Fixed
- Fixed pattern matching for Rust 2024 edition: removed explicit `ref` / `ref mut` bindings in `if let` patterns in `src/server/handler.rs` and `src/server/shell.rs`

## [2.0.1] - 2026-04-13

### Added
- bssh-keygen now included in Debian package build pipeline for all architectures

### Changed
- Bumped bssh-russh from 0.60.0 to 0.60.1 with security updates

### Fixed
- Fixed GitHub Actions debian_build.yml distro configuration (questing -> resolute)
- Fixed debian_build.yml matrix validation issue causing workflow failures

### Security
- Updated rsa to 0.10.0-rc.17 (fixes RUSTSEC-2023-0071 RSA Marvin Attack)
- Updated RC dependencies to latest versions: elliptic-curve 0.14.0-rc.30, p256/p384/p521 0.14.0-rc.8, ml-kem 0.3.0-rc.2, spki 0.8.0 (stable)

## [2.0.0] - 2026-04-13

### Added
- **bssh-server SSH Server** - A lightweight SSH server designed for container environments
  - Full SSH, SFTP, and SCP protocol support
  - PTY/shell session support with terminal handling
  - Password and public key authentication
  - YAML-based comprehensive configuration system
  - Command execution handler with security controls

- **Audit Logging Infrastructure**
  - File-based audit exporter (JSON Lines format)
  - OpenTelemetry audit exporter for observability platforms
  - Logstash audit exporter for ELK stack integration
  - Configurable audit event types and logging levels

- **Security Features**
  - IP-based access control (allow/deny lists)
  - Authentication rate limiting (fail2ban-like protection)
  - Session management and connection limits
  - Path traversal prevention in SFTP handler

- **File Transfer Filtering**
  - Path-based filter rules for upload/download control
  - Pattern-based filtering with glob support
  - Configurable filter actions (allow/deny)

- **bssh-keygen Tool**
  - SSH key pair generation utility
  - Support for RSA, Ed25519, and ECDSA key types
  - Configurable key sizes and comments

- **Server Configuration**
  - Per-jump-host SSH private key configuration
  - SSH config Host alias reference in jump_host configuration
  - SSH keepalive settings in interactive mode

- **Separate Packaging**
  - bssh and bssh-server now distributed as separate packages
  - Independent Debian packages for client and server
  - Separate Homebrew formulas for each component

### Changed
- **Documentation**: Added comprehensive server configuration manual and manpages
- **CI/CD**: Updated release workflow for dual-package distribution; Teams release notification added
- **Dependencies**: Synced bssh-russh fork with upstream `warp-tech/russh` v0.60.0, which brings the RustCrypto chain migration — rand 0.9 → **0.10 stable**, signature 3.0.0-rc.10, ed25519-dalek 3.0.0-pre.6, elliptic-curve 0.14.0-rc.28, p256/p384/p521 0.14.0-rc.7, ecdsa 0.17.0-rc.16, curve25519-dalek 5.0.0-pre.6, der 0.8, sec1 0.8, pkcs8 0.11.0-rc.11, pkcs5 0.8.0-rc.13, spki 0.8.0-rc.4, ml-kem 0.3.0-rc.1, ssh-key 0.6.18, tokio 1.51.1, socket2 0.6.3, signal-hook 0.4.4, fastrand 2.4.1
- **Cluster flag help**: Help examples and man pages now correctly show `-C` (uppercase) for the cluster flag; running the previous `-c` examples failed with clap's "unexpected argument" error

### Fixed
- **SSH idle disconnects**: Interactive sessions could disconnect inconsistently after idle time — sometimes within minutes, sometimes ~10 minutes
  - `russh::Config::inactivity_timeout` (10-minute client-side ceiling) is now explicitly set to `None` when keepalive is enabled so the keepalive mechanism alone decides peer liveness
  - TCP-level `SO_KEEPALIVE` (via `socket2::TcpKeepalive`) is now applied to every SSH socket so the kernel can detect broken paths even when SSH keepalive replies are dropped by middleboxes
  - The exec-mode code path previously dropped the user-configured `SshConnectionConfig` at the `ConnectionConfig` boundary; it now flows through `connect_direct` / `connect_via_jump_hosts` / the jump chain, so `server_alive_interval` actually takes effect in non-interactive runs
- **bssh-server**: Use consistent source package name in Debian `control` file so dual-package builds resolve correctly
- **bssh-server**: Use type inference for `ioctl` to support both glibc and musl builds

### Technical Details
- Shared module structure for client/server code reuse
- russh-based SSH server handler implementation
- Modular audit exporter architecture with trait-based design
- `SshConnectionConfig::to_russh_config()` now overrides `inactivity_timeout` based on keepalive state; `to_tcp_keepalive()` derives a kernel TCP keepalive config from the same settings
- `Client::connect_with_config` rewritten around `russh::client::connect_stream`, building the `TcpStream` manually so SO_KEEPALIVE can be applied before the SSH handshake
- Dropped the `ssh_key::rand_core::OsRng` workaround in key-generation sites; now pass `&mut rand::rng()` (rand 0.10's thread RNG implements the new `rand_core 0.10` `CryptoRng` trait directly)

## [1.7.0] - 2026-01-09

### Added
- **SSH Keepalive Support** (Issue #122)
  - `--server-alive-interval` option: Configure keepalive interval in seconds (default: 60, 0 to disable)
  - `--server-alive-count-max` option: Maximum keepalive messages without response before disconnect (default: 3)
  - Configuration support in config.yaml via `server_alive_interval` and `server_alive_count_max` fields
  - Helps maintain long-running sessions through firewalls and NATs that drop idle connections
  - Full integration with exec, interactive, and file transfer modes

### Changed
- **Documentation**: Added GitHub downloads badge to README

### Dependencies
- Updated russh from 0.55.0 to 0.56.0
- Updated ratatui from 0.29.0 to 0.30.0
- Updated signal-hook from 0.3.18 to 0.4.1
- Updated whoami from 1.6.1 to 2.0.1
- Updated unicode-width from 0.2.0 to 0.2.2

### Technical Details
- Implemented SSH keepalive packet sending at configurable intervals
- Automatic connection termination after max retries without response
- Keepalive settings work with jump host connections
- Adapted to whoami 2.0 API changes (username() now returns Result)

## [1.6.0] - 2025-12-19

### Added
- **Jump Host Configuration Support in YAML** (Issue #115, PR #120)
  - Global defaults level: `defaults.jump_host` for all clusters
  - Cluster level: `clusters.<name>.jump_host` for cluster-specific settings
  - Node level: Per-node `jump_host` in detailed node configuration
  - Environment variable expansion supported (`${VAR}` or `$VAR` syntax)
  - Empty string (`""`) explicitly disables jump host inheritance
  - CLI `-J` option always takes precedence over configuration

### Changed
- **SSH Config ProxyJump Directive** (Issue #117, PR #119)
  - ProxyJump directive from SSH config now properly applied when `-J` option not specified
  - Priority order: CLI `-J` > config.yaml jump_host > SSH config ProxyJump
- **Documentation Improvements**
  - Added comprehensive jump_host configuration documentation to README.md
  - Updated docs/architecture/ssh-jump-hosts.md with detailed architecture
  - Updated example-config.yaml with all jump_host configuration patterns
- **CI/CD**
  - Updated GitHub workflows

### Fixed
- **Jump Host Authentication** (Issue #116, PR #118)
  - Properly handle empty SSH agent when authenticating through jump hosts
  - Fall back to key-based authentication when agent has no identities
- **Config Fallback** (PR #120)
  - Environment variables now properly expanded in jump_host values via expand_env_vars
  - Configuration jump_host properly used in exec and interactive modes

### Technical Details
- Added `ConfigResolver::resolve_jump_host()` method for centralized jump host resolution
- Jump host priority: CLI > Node > Cluster > Global defaults
- Comprehensive test coverage: 424 lines of tests for jump_host configuration
- Integration tests for all priority levels and edge cases

## [1.5.1] - 2025-12-18

### Fixed
- **SSH Disconnect Error Handling** (Issue #113, PR #114)
  - Handle SshError(Disconnect) during authentication for password fallback
  - Fixed handling of SSH disconnect errors during authentication phase
  - Enables proper password fallback when SSH connection is disconnected during auth

## [1.5.0] - 2025-12-18

### Added
- **pdsh Compatibility Mode** (Issues #100-103, #105, #107, #110)
  - Full pdsh-style command line compatibility when invoked as `pdsh` or with `--pdsh-compat`
  - `-w hosts` option mapped to `-H hosts` for target host specification
  - `-x hosts` option mapped to `--exclude hosts` for host exclusion
  - `-f N` option mapped to `--parallel N` for fanout control
  - `-l user` option for remote username
  - `-t N` option mapped to `--connect-timeout N` for connection timeout
  - `-u N` option mapped to `--timeout N` for command timeout
  - `-N` option mapped to `--no-prefix` for disabling hostname prefix in output
  - `-b` option mapped to `--batch` for single Ctrl+C termination
  - `-k` option mapped to `--fail-fast` for stop on first failure
  - `-q` query mode to show target hosts and exit
  - `-S` option mapped to `--any-failure` for returning largest exit code

- **Hostlist Expressions** (Issue #107)
  - pdsh-style range expansion: `node[1-5]` → node1, node2, node3, node4, node5
  - Zero-padded ranges: `node[01-05]` → node01, node02, node03, node04, node05
  - Comma-separated values: `node[1,3,5]` → node1, node3, node5
  - Cartesian product: `rack[1-2]-node[1-3]` → 6 hosts
  - Domain suffix support: `web[1-3].example.com`
  - User and port preservation: `admin@db[01-03]:5432`
  - File input with `^/path/to/hostfile`

- **In-TUI Log Panel** (Issue #106)
  - Toggle visibility with `l` key
  - Color-coded by level: ERROR (red), WARN (yellow), INFO (white), DEBUG (gray)
  - Configurable buffer size via `BSSH_TUI_LOG_MAX_ENTRIES` (default: 1000, max: 10000)
  - Panel height adjustable from 3-10 lines with `+`/`-` keys
  - Scroll with `j`/`k` keys, toggle timestamps with `t`

- **--fail-fast Option** (Issue #103)
  - `-k` / `--fail-fast` flag to stop immediately on first failure
  - Compatible with pdsh `-k` option
  - Cancels pending commands when any node fails
  - Can be combined with `--require-all-success` for strict error handling

- **--batch Option** (Issue #102)
  - `-b` / `--batch` flag for single Ctrl+C termination
  - Compatible with pdsh `-b` option
  - Useful for non-interactive scripts and CI/CD pipelines

- **--exclude Option** (Issue #100)
  - `--exclude` / `-x` for host exclusion
  - Supports wildcards, glob patterns, and hostlist expressions
  - Applied after `--filter` option

- **--no-prefix Option** (Issue #101)
  - `-N` / `--no-prefix` for disabling hostname prefix in output
  - Compatible with pdsh `-N` option
  - Works with both stream mode and file mode

- **--connect-timeout Option** (PR #103)
  - Separate connection timeout from command execution timeout
  - Default: 30 seconds, minimum: 1 second
  - Useful for fast failure detection on unreachable hosts

### Changed
- **CI Workflow Simplification**
  - Merged multiple jobs into single pipeline for efficiency

### Fixed
- **--timeout 0 Handling** (Issue #112)
  - Fixed --timeout 0 to correctly treat as unlimited execution time
  - Previously the 0 value was being ignored, causing unexpected timeout behavior
  - Added explicit CLI test to prevent regression

- **Environment Variable Test Race Conditions**
  - Added `#[serial]` attribute to env var tests to prevent race conditions
  - Tests now run sequentially when accessing shared environment state

- **Connect Timeout Propagation**
  - Fixed connect_timeout not being propagated through all SSH connection paths

### Documentation
- **Architecture Restructure** (Issue #109)
  - Restructured ARCHITECTURE.md into modular documentation
  - Removed residual dates and fixed incomplete sentences

- **pdsh Compatibility Documentation** (Issue #110)
  - Added comprehensive pdsh migration guide (docs/pdsh-migration.md)
  - Added pdsh options reference (docs/pdsh-options.md)
  - Added pdsh usage examples (docs/pdsh-examples.md)
  - Added installation scripts for pdsh symlink setup

## [1.4.2] - 2025-12-16

### Fixed
- **PTY Session Terminal Handling** (PR #90)
  - Fixed terminal escape sequence responses displayed on first prompt when starting tmux
  - Improved terminal compatibility with multiplexers
- **PTY Session Paste** (PR #89)
  - Fixed paste not working in PTY sessions
  - Improved clipboard/paste functionality in interactive terminal sessions

### Changed
- **Dependencies**
  - Bumped dependencies to latest versions for security and compatibility

## [1.4.1] - 2025-12-16

### Added
- **Comprehensive Test Suite** (Issue #82, PR #86)
  - tests/tui_snapshot_tests.rs: 20 tests for TUI rendering using ratatui's TestBackend
  - tests/tui_event_tests.rs: 36 tests for keyboard navigation, scroll behavior, and view transitions
  - tests/streaming_integration_tests.rs: 28 tests for NodeStream, MultiNodeStreamManager, and streaming execution
  - benches/large_output_benchmark.rs: Performance benchmarks for large output handling
  - Total: 84 new tests added

### Fixed
- **SSH Agent Password Fallback** (Issue #84, PR #85)
  - Extended password fallback to handle all SSH agent authentication failures
  - Now correctly triggers for: AgentAuthenticationFailed, AgentNoIdentities, AgentConnectionFailed, AgentRequestIdentitiesFailed
  - Added `is_auth_error_for_password_fallback()` helper function for testability
  - Added unit tests and integration tests for all error types

### Documentation
- **TUI Module Documentation** (Issue #81, PR #83)
  - Added comprehensive TUI architecture section to ARCHITECTURE.md
  - Enhanced README.md with keyboard shortcuts reference table
  - Added view modes description table
  - Added TUI activation conditions and requirements
  - Added missing "1-9: Jump to node N" shortcut in detail view help text

### Dependencies
- Added insta 1.34 (snapshot testing)
- Added criterion 0.5 (benchmarking)
- Added mockall 0.12 (mocking for integration tests)

### Technical Details
- Refactored test code quality: removed unused functions, replaced panic! with matches! macro
- Added Unicode test cases (Korean, Chinese, Emoji)
- Improved assertion messages for better debugging

## [1.4.0] - 2025-12-15

### Added
- **Sudo Password Support** (Issue #74, PR #78)
  - `-S/--sudo-password` flag for automated sudo authentication
  - Securely prompts for sudo password before command execution
  - Automatically detects and responds to sudo password prompts
  - Works with both streaming and non-streaming execution modes
  - `BSSH_SUDO_PASSWORD` environment variable support (with security warnings)
  - Uses `secrecy` crate for secure memory handling
  - Password cleared from memory immediately after use
- **Developer Tooling**
  - Added githooks for development workflow
  - Setup script for githooks configuration

### Fixed
- **Password Fallback** (PR #80)
  - Improved SSH debugging for better compatibility
  - Enhanced password authentication fallback logic
- Fixed clippy warnings for useless_vec and same_item_push

## [1.3.0] - 2025-12-10

### Added
- **Interactive TUI (Terminal User Interface)** (Phase 3 of #68)
  - Summary view: All nodes at a glance with progress bars
  - Detail view (1-9): Full output from specific node with scrolling
  - Split view (s): Monitor 2-4 nodes simultaneously
  - Diff view (d): Compare output from two nodes side-by-side
  - Auto-scroll (f): Toggle automatic scrolling
  - Navigation: Arrow keys, PgUp/PgDn, Home/End
  - Help (?): Show keyboard shortcuts
  - Press `q` to quit
- **Multi-node Stream Management** (Phase 2 of #68)
  - Real-time output modes for multi-node operations
  - Stream mode with [node] prefixes for real-time monitoring
  - Enhanced streaming infrastructure for real-time updates

### Fixed
- **PTY Escape Sequence Filtering** (PR #77)
  - Filter terminal escape sequence responses in PTY sessions
  - Fixed issue with terminal response codes appearing in output

### Technical Details
- Implemented ratatui-based TUI rendering
- Added multi-node output aggregation and display
- Performance optimizations for real-time output streaming

## [1.2.2] - 2025-10-29

### Fixed
- **Backend.AI Auto-detection** (PR #66)
  - Improved host heuristics for Backend.AI environments
  - Added localhost and localhost.localdomain detection
  - Added IPv4 address validation (127.0.0.1, 192.168.x.x, etc.)
  - Enhanced detection for user@host, host:port, FQDN, IPv6 patterns
  - Users can now use `bssh localhost "command"` naturally in Backend.AI

### Technical Details
- Extracted testable `looks_like_host_specification()` function
- Added `is_ipv4_address()` helper with strict validation
- Performance optimized with early returns
- 16 comprehensive tests added for host detection logic

## [1.2.1] - 2025-10-28

### Fixed
- **Password Authentication Fallback in Interactive Mode** (PR #65)
  - Re-implemented password authentication fallback logic for interactive mode
  - Fixed issue where password prompt was not appearing after key-based authentication failed
  - Ensured proper authentication flow in interactive sessions
- **Test Race Condition** (commit d2e8ce9)
  - Added `#[serial]` attribute to tests calling `RankDetector` to prevent environment variable race conditions
  - Tests now run sequentially when accessing shared environment state
  - Prevents intermittent test failures due to concurrent environment variable access

## [1.2.0] - 2025-10-27

### BREAKING CHANGES
- **Exit code behavior changed** (Issue #62)
  - **Old behavior (v1.0-v1.1)**: Returns 0 only if all nodes succeeded, 1 if any failed
  - **New behavior (v1.2.0+)**: Returns main rank's actual exit code (matches MPI standard: mpirun, srun, mpiexec)
  - **Impact**: Users relying on "all nodes must succeed" semantics must add `--require-all-success` flag
  - **Benefit**: Preserves actual exit codes (139=SIGSEGV, 137=OOM, 124=timeout) for better diagnostics
  - **MPI users**: No changes needed - behavior improved and matches standard tools
  - **Health checks**: Add `--require-all-success` flag to preserve old behavior

### Added
- **Exit Code Strategy** (Issue #62)
  - Main rank exit code returned by default (matches MPI standard: mpirun, srun, mpiexec)
  - Preserves actual exit codes: 139 (SIGSEGV), 137 (OOM), 124 (timeout), etc.
  - `--require-all-success` flag for v1.0-v1.1 behavior (returns 0 only if all nodes succeed)
  - `--check-all-nodes` flag for hybrid mode (main rank code + all-node check)
  - Automatic main rank detection via `BACKENDAI_CLUSTER_ROLE` environment variable
  - Example scripts: `examples/mpi_exit_code.sh`, `examples/health_check.sh`

### Changed
- Exit code behavior now aligns with HPC and distributed computing best practices
- Enables sophisticated error handling in shell scripts and CI/CD pipelines

## [1.1.0] - 2025-10-24

### Added
- **macOS Keychain Integration** (Issue #59, PR #61)
  - Automatic passphrase storage in macOS Keychain after successful SSH key authentication
  - Automatic passphrase retrieval before prompting user
  - Secure memory handling with `Zeroizing` for all sensitive data
  - Integration with SSH config `UseKeychain` option per host
  - New module `src/ssh/keychain_macos.rs` with complete Keychain API wrapper
- **ProxyUseFdpass SSH Option** (Issue #58, PR #60)
  - Added `ProxyUseFdpass` SSH configuration option support
  - Optimizes ProxyCommand usage by passing connected file descriptors back to ssh
  - Reduces overhead from lingering processes and extra read/write operations
- **Password Authentication Fallback**
  - Automatic password retry when publickey authentication fails
  - Matches OpenSSH standard behavior for seamless user experience
  - Interactive terminal detection with TTY checks
  - Works for both exec and interactive modes

### Security
- **SSH Key File Ownership Validation** (PR #61)
  - Prevents storing passphrases for SSH keys owned by other users
  - Added macOS user ID checks using libc
  - World-readable SSH key permission warnings
- **User Consent for Password Fallback** (PR #61)
  - Explicit user consent prompt before attempting password authentication
  - 30-second timeout for consent prompt
  - Prevents unexpected password prompts that could lead to credential exposure
- **Rate Limiting** (PR #61)
  - 100ms delay before initial connection attempts
  - 1 second delay before password fallback
  - Prevents brute-force attacks and fail2ban triggers

### Improved
- **Code Quality** (PR #61)
  - Eliminated 251 lines of code duplication in connection logic
  - Created `establish_connection()` helper function
  - Centralized authentication logic in auth module
  - 60% reduction in connection.rs complexity
- **Cross-Platform Support**
  - All macOS-specific code properly isolated with `#[cfg(target_os = "macos")]`
  - Conditional imports to prevent unused code warnings on non-macOS platforms
  - Stub functions for API consistency across platforms

### Fixed
- Fixed clippy warnings on non-macOS platforms (unused_mut, unused_imports, dead_code)
  - Variable shadowing for macOS-specific code paths
  - Conditional imports for platform-specific functions
- Fixed interactive mode missing `use_keychain` field causing authentication failures
- Fixed password prompt not appearing when connecting to new servers in interactive mode

### Dependencies
- Added `security-framework = "2.12.1"` for macOS Keychain API integration
- Added `libc` for macOS user ID checks (conditional on macOS)

## [1.0.0] - 2025-10-24

### Added
- **SSH Configuration: Certificate Authentication Options**
  - `CertificateFile` - Specify SSH certificate files for PKI authentication (maximum 100 certificates)
  - `CASignatureAlgorithms` - Define CA signature algorithms for certificate validation (maximum 50 algorithms)
  - `HostbasedAuthentication` - Enable/disable host-based authentication
  - `HostbasedAcceptedAlgorithms` - Specify accepted algorithms for host-based authentication (maximum 50 algorithms)

- **SSH Configuration: Advanced Port Forwarding Control**
  - `GatewayPorts` - Control remote port forwarding access (yes/no/clientspecified)
  - `ExitOnForwardFailure` - Terminate connection when port forwarding fails
  - `PermitRemoteOpen` - Specify allowed destinations for remote TCP port forwarding (maximum 1000 entries)

- **SSH Configuration: Command Execution and Automation Options**
  - `PermitLocalCommand` - Allow execution of local commands after successful SSH connection (yes/no, default: no)
  - `LocalCommand` - Execute local command after connection with token substitution support (%h, %H, %n, %p, %r, %u, %%)
  - `RemoteCommand` - Execute command on remote host instead of starting interactive shell
  - `KnownHostsCommand` - Execute command to obtain host keys dynamically (supports token substitution)
  - `ForkAfterAuthentication` - Fork SSH process to background after successful authentication (yes/no)
  - `SessionType` - Specify session type: none (port forwarding only), subsystem (e.g., SFTP), or default (shell)
  - `StdinNull` - Redirect stdin from /dev/null for background operations and scripting (yes/no)

- **SSH Configuration: Host Key Verification & Security Options**
  - `NoHostAuthenticationForLocalhost` - Skip host key verification for localhost connections (convenient for local development, default: no)
  - `HashKnownHosts` - Hash hostnames in known_hosts file to prevent hostname disclosure if compromised (default: no)
  - `CheckHostIP` - Check host IP address in known_hosts for DNS spoofing detection (deprecated in OpenSSH 8.5+, retained for legacy compatibility)
  - `VisualHostKey` - Display ASCII art of host key fingerprint for visual verification (default: no)
  - `HostKeyAlias` - Specify alias for host key lookup in known_hosts (useful for load-balanced services with shared keys)
  - `VerifyHostKeyDNS` - Verify host keys using DNS SSHFP records (yes/no/ask, default: no)
  - `UpdateHostKeys` - Accept updated host keys from server automatically (yes/no/ask, default: no)

- **SSH Configuration: Additional Authentication Options**
  - `NumberOfPasswordPrompts` - Control password authentication retry attempts (valid range: 1-10, default: 3)
  - `EnableSSHKeysign` - Enable ssh-keysign for host-based authentication (yes/no, default: no)

- **SSH Configuration: Network & Connection Options**
  - `BindInterface` - Bind SSH connection to specific network interface (alternative to BindAddress for multi-homed hosts)
  - `IPQoS` - Set IP type-of-service/DSCP values for interactive and bulk traffic (e.g., "lowdelay throughput")
  - `RekeyLimit` - Control SSH session key renegotiation frequency (format: "data [time]", e.g., "1G 1h")

- **SSH Configuration: X11 Forwarding Options**
  - `ForwardX11Timeout` - Set timeout for untrusted X11 forwarding connections (time interval, default: 0 = no timeout)
  - `ForwardX11Trusted` - Enable trusted X11 forwarding with full display access (yes/no, default: no)

- **Security Enhancements**
  - Path validation to prevent usage of sensitive system files (e.g., /etc/passwd, /etc/shadow)
  - Memory exhaustion prevention with entry limits for certificates and forwarding rules
  - Algorithm list validation with maximum entry limits
  - Deduplication for certificate files and remote forwarding destinations
  - Command injection prevention for LocalCommand and KnownHostsCommand
  - Token validation to prevent invalid substitution patterns
  - Dangerous character detection in command strings (semicolons, backticks, pipes, etc.)

### Changed
- **SSH Config Parser**: Refactored into modular structure for better maintainability
  - Split oversized parser.rs (1706 lines) into category-based modules (~200-350 lines each)
  - Organized option parsing by categories: authentication, security, forwarding, connection, etc.
  - Improved code organization and maintainability

### Technical Details
- Enhanced SSH configuration merging logic with proper priority handling
- Support for both "Option Value" and "Option=Value" syntax
- Scalar options override in later blocks, vector options accumulate with deduplication
- **SSH Configuration Coverage**: ~71 options (~69% of OpenSSH's 103 options)
  - Basic options + Include + Match directives (structural)
  - Certificate authentication and port forwarding (7 options)
  - Command execution and automation (7 options)
  - Host key verification, authentication, network, and X11 options (15 options)
- Comprehensive test coverage: 278 tests including parser, resolver, integration, and security tests
- Validation: NumberOfPasswordPrompts range checking (1-10), CheckHostIP deprecation warnings

## [0.9.1] - 2025-10-14

### Added
None

### Changed
- **PTY Terminal Modes**: Complete implementation of PTY terminal modes for better interactive session support
- **Shift Key Input Support**: Full Shift key input handling in PTY mode for proper terminal behavior

### Fixed
- Terminal mode implementation for PTY sessions
- Shift key input handling in interactive mode

### Technical Details
- Enhanced terminal mode settings for PTY allocation
- Implemented proper terminal flag handling for interactive sessions
- Improved keyboard input processing for special keys

## [0.9.0] - 2025-10-14

### Added
- **Configurable Jump Host Limit**: Maximum number of jump hosts can now be configured via environment variable
  - `BSSH_MAX_JUMP_HOSTS` environment variable for dynamic limit configuration
  - Default: 10 jump hosts, Absolute maximum: 30 (security cap)
  - Invalid/zero values fall back to default with warning logs
  - Example: `BSSH_MAX_JUMP_HOSTS=20 bssh -J host1,...,host20 target`
  - Prevents resource exhaustion attacks while allowing flexible configurations

- **Jump Host File Transfer Support**: Added complete file transfer operations through SSH jump hosts
  - `upload_file_with_jump_hosts()` - Upload single files through jump host chains
  - `download_file_with_jump_hosts()` - Download single files through jump hosts
  - `upload_dir_with_jump_hosts()` - Upload directories recursively through jump hosts
  - `download_dir_with_jump_hosts()` - Download directories through jump hosts
  - All file transfer operations now fully support multi-hop SSH connections

- **Jump Host Interactive Mode Support**: Interactive shell sessions now work through jump hosts
  - Added `jump_hosts` field to `InteractiveCommand` structure
  - Dynamic timeout calculation based on hop count (30s base + 15s per hop)
  - Prevents premature timeouts on multi-hop connections
  - Full authentication support (SSH keys, agent, password) for each hop

- **Parallel Executor Integration**: Jump host support across all parallel operations
  - Updated `executor.rs` to propagate jump_hosts to all node operations
  - Maintains backward compatibility with `Option<&str>` type
  - All `*_to_node()` functions now accept `jump_hosts` parameter

### Changed
- **Interactive Mode**: Now includes jump host support with automatic timeout adjustment
  - Connection timeout scales with hop count for reliability
  - Example timeouts: Direct (30s), 1 hop (45s), 2 hops (60s), 3 hops (75s)

- **Test Coverage**: Updated all test files to include jump_hosts parameter
  - `tests/interactive_test.rs`: Added `jump_hosts: None` to test cases
  - `tests/interactive_integration_test.rs`: Updated all 9 test instances
  - `examples/interactive_demo.rs`: Updated example with jump_hosts field

- **Dependencies**: Updated various dependencies for security patches and stability

### Fixed
- Interactive mode timeout issues when connecting through jump hosts
- File transfer operations not working with jump host chains

### Security
- Added `serial_test` dependency for thread-safe environment variable testing
- Comprehensive test coverage for environment variable functionality (6 new tests)

### Technical Details
- **Files Modified**: 8 files
- **Lines Added**: +623
- **Lines Removed**: -26
- **Net Change**: +597 lines
- **Test Results**: All 132 tests passing

## [0.8.0] - 2025-09-12

### Added
- Comprehensive SSH port forwarding support
  - Local port forwarding (`-L`) for tunneling to remote services
  - Remote port forwarding (`-R`) for exposing local services
  - Dynamic port forwarding (`-D`) for SOCKS4/5 proxy functionality
- Improved error messages with better context and recovery suggestions

### Changed
- Removed dangerous `unwrap()` calls throughout codebase
- Enhanced error handling with detailed failure reasons

## [0.7.0] - 2025-08-30

### Added
- SSH jump host infrastructure (`-J` option)
  - OpenSSH ProxyJump format parsing
  - Multiple jump hosts support (comma-separated)
  - IPv6 address handling with bracket notation
  - Jump host chain management and connection establishment

### Changed
- Improved Ubuntu PPA support with better packaging
- Fixed deprecated GitHub Actions workflows

## [0.6.1] - 2025-08-28

### Changed
- Rebranded from "Backend.AI SSH" to "Broadcast SSH"
  - Emphasizes core broadcast/parallel functionality
  - Better reflects the tool's primary purpose

## [0.6.0] - 2025-08-28

### Added
- SSH configuration file support (`-F` option)
  - Auto-loads from `~/.ssh/config` by default
  - Supports 40+ SSH directives
  - Wildcard pattern matching and negation
  - Environment variable expansion in paths
- PTY allocation for interactive sessions (`-t`/`-T` options)
- SSH configuration caching for improved performance
  - LRU cache with configurable size and TTL
  - File modification detection
  - 10-100x faster repeated operations

### Changed
- Enhanced security with improved host key verification
- Performance improvements across core operations
- SSH-compatible command-line interface (drop-in replacement)

## [0.5.4] - 2025-08-27

### Fixed
- Parallel configuration value handling issues
- Interactive mode authentication alignment with exec mode

## [0.5.3] - 2025-08-27

### Changed
- Backend.AI cluster auto-detection now uses cluster SSH key configuration

### Breaking Changes
- **Cluster option**: changed from lowercase `-c` to uppercase `-C`, to avoid conflicting with SSH's `-c` (cipher) option. Scripts using `-c` for cluster selection must be updated.
- **Parallel option**: `-p` now specifies the port, for SSH compatibility. Use `--parallel` for parallel connection count.

## [0.5.2] - 2025-08-27

### Fixed
- Configuration file loading priority issues
- Backend.AI environment variable handling improvements

### Changed
- Now uses cluster SSH key configuration when available

## [0.5.1] - 2025-08-25

### Added
- Configurable command timeout support
  - Set timeout via `--timeout` flag or configuration file
  - Support for unlimited execution time (`timeout=0`)
  - Default timeout: 300 seconds (5 minutes)

## [0.5.0] - 2025-08-22

### Added
- Interactive mode with PTY support
  - Single-node mode for focused interaction
  - Multiplex mode for parallel command execution
  - Node switching commands (`!node1`, `!node2`, etc.)
  - Broadcast command (`!broadcast <cmd>`)
  - Visual status indicators (● active, ○ inactive)
  - Command history with rustyline
  - Configurable prompts and settings

### Changed
- Improved Backend.AI cluster auto-detection
- Enhanced interactive shell capabilities

## [0.4.0] - 2025-08-22

### Added
- Password authentication support (`-P` flag)
- SSH key passphrase support with secure prompting
- Modern UI with semantic colors and Unicode symbols
- Debian package distribution (`.deb`)

### Changed
- XDG Base Directory specification compliance
- Improved configuration management
- Enhanced visual feedback and progress indicators

## [0.3.0] - 2025-08-22

### Added
- Native SFTP directory operations
- Recursive file transfer support
  - Upload directories with `-r` flag
  - Download entire directory trees
  - Glob pattern support for batch operations

## [0.2.0] - 2025-08-21

### Added
- Backend.AI multi-node session support
  - Automatic cluster detection from environment variables
  - Default SSH port 2200 for Backend.AI clusters
- SSH authentication enhancements
  - SSH agent authentication with auto-detection
  - Host key verification with known_hosts support
  - Multiple authentication method fallback
- Environment variable expansion in configuration files
- Connection and command timeout configuration
- SFTP file transfer (upload/download)
  - SCP-compatible file copy functionality
  - Progress tracking for file operations

### Changed
- Improved error messages and diagnostics
- Enhanced security with host key verification

## [0.1.0] - 2025-08-21

### Added
- Initial release of bssh
- Parallel SSH command execution across multiple nodes
- Cluster configuration management via YAML files
- Node specification via CLI (`-H` flag)
- SSH key-based authentication
- Real-time progress tracking with progress bars
- Per-node output collection and aggregation
- Configurable parallel execution limits
- Connectivity testing (`ping` command)
- Cluster listing (`list` command)

### Features
- Built with Rust for performance and safety
- Async/await pattern for maximum concurrency
- Tokio runtime for efficient I/O operations
- russh library for native SSH implementation
- Cross-platform support (Linux and macOS)

[3.4.0]: https://github.com/lablup/bssh/compare/v3.3.1...v3.4.0
[3.3.1]: https://github.com/lablup/bssh/compare/v3.3.0...v3.3.1
[3.3.0]: https://github.com/lablup/bssh/compare/v3.2.0...v3.3.0
[3.2.0]: https://github.com/lablup/bssh/compare/v3.1.3...v3.2.0
[3.1.3]: https://github.com/lablup/bssh/compare/v3.1.2...v3.1.3
[3.1.2]: https://github.com/lablup/bssh/compare/v3.1.1...v3.1.2
[3.1.1]: https://github.com/lablup/bssh/compare/v3.1.0...v3.1.1
[3.1.0]: https://github.com/lablup/bssh/compare/v3.0.1...v3.1.0
[3.0.1]: https://github.com/lablup/bssh/compare/v3.0.0...v3.0.1
[3.0.0]: https://github.com/lablup/bssh/compare/v2.4.3...v3.0.0
[2.4.3]: https://github.com/lablup/bssh/compare/v2.4.2...v2.4.3
[2.4.2]: https://github.com/lablup/bssh/compare/v2.4.1...v2.4.2
[2.4.1]: https://github.com/lablup/bssh/compare/v2.4.0...v2.4.1
[2.4.0]: https://github.com/lablup/bssh/compare/v2.3.1...v2.4.0
[2.3.1]: https://github.com/lablup/bssh/compare/v2.3.0...v2.3.1
[2.3.0]: https://github.com/lablup/bssh/compare/v2.2.3...v2.3.0
[2.2.3]: https://github.com/lablup/bssh/compare/v2.2.2...v2.2.3
[2.2.2]: https://github.com/lablup/bssh/compare/v2.2.1...v2.2.2
[2.2.1]: https://github.com/lablup/bssh/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/lablup/bssh/compare/v2.1.4...v2.2.0
[2.1.4]: https://github.com/lablup/bssh/compare/v2.1.3...v2.1.4
[2.1.3]: https://github.com/lablup/bssh/compare/v2.1.2...v2.1.3
[2.1.2]: https://github.com/lablup/bssh/compare/v2.1.1...v2.1.2
[2.1.1]: https://github.com/lablup/bssh/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/lablup/bssh/compare/v2.0.1...v2.1.0
[2.0.1]: https://github.com/lablup/bssh/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/lablup/bssh/compare/v1.7.0...v2.0.0
[1.7.0]: https://github.com/lablup/bssh/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/lablup/bssh/compare/v1.5.1...v1.6.0
[1.5.1]: https://github.com/lablup/bssh/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/lablup/bssh/compare/v1.4.2...v1.5.0
[1.4.2]: https://github.com/lablup/bssh/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/lablup/bssh/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/lablup/bssh/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/lablup/bssh/compare/v1.2.2...v1.3.0
[1.2.2]: https://github.com/lablup/bssh/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/lablup/bssh/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/lablup/bssh/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/lablup/bssh/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/lablup/bssh/compare/v0.9.1...v1.0.0
[0.9.1]: https://github.com/lablup/bssh/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/lablup/bssh/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/lablup/bssh/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/lablup/bssh/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/lablup/bssh/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/lablup/bssh/compare/v0.5.4...v0.6.0
[0.5.4]: https://github.com/lablup/bssh/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/lablup/bssh/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/lablup/bssh/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/lablup/bssh/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/lablup/bssh/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/lablup/bssh/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/lablup/bssh/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/lablup/bssh/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/lablup/bssh/releases/tag/v0.1.0
