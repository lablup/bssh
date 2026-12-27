# SSH Client Architecture

[← Back to Main Architecture](../../ARCHITECTURE.md)

### 4. SSH Client (`ssh/client/*`, `ssh/tokio_client/*`)

**SSH Client Module Structure :**
- `client/core.rs` - Client struct and core functionality (44 lines)
- `client/connection.rs` - Connection establishment and management (308 lines)
- `client/command.rs` - Command execution logic (155 lines)
- `client/file_transfer.rs` - SFTP operations (691 lines)
- `client/config.rs` - Configuration types (27 lines)
- `client/result.rs` - Result types and implementations (86 lines)

**Tokio Client Module Structure :**
- `tokio_client/connection.rs` - Connection management (293 lines)
- `tokio_client/authentication.rs` - Authentication methods (378 lines)
- `tokio_client/authentication.rs` and `tokio_client/connection.rs` - agent session binding: every agent connection is bound with `session-bind@openssh.com` before use, with the forwarding flag clear for direct authentication and set for relayed forwarded-agent connections; an agent's refusal is not fatal, and a timeout abandons that connection
- `tokio_client/security_key_signer.rs` - russh `Signer` for FIDO `sk-*` identities: resolves `SecurityKeyProvider`, checks the provider before decrypting an `sk-*` key file, calls the provider on a blocking thread (serialized process-wide), shows the touch notice on standard error or with the askpass program, prompts once for a PIN, and returns signing failures to russh, which abandons the request so authentication continues with the next identity
- `tokio_client/agent_keys.rs` - `AddKeysToAgent`: `LocalSigner` runs the add when russh asks for the signature, which is only after the server accepted the key. A process-wide set of attempted public keys makes parallel connections add a shared key once; its lock covers only the insertion. The connection used for the add is session-bound, because an unbound one may replace a destination-constrained copy. Before an identity file is read, the agent is asked for its copy; when the agent is unreachable, the file is used and the add is skipped. When the agent refuses to sign or does not answer in time, `authentication.rs` records the key pair as declined for that connection, and no later certificate, agent or key file entry uses it. An agent that listed a key earlier in the process, in any listing, and stops answering is taken to be busy with a question, not missing. A silent agent is waited for once per connection. The add request is encoded here instead of by russh, so that the buffer holding the private key is wiped
- `tokio_client/auth_session.rs` - `AttemptOutcome` (success, partial success with the remaining methods, or rejection) is what every authentication path returns, so partial success cannot be mistaken for either of the others. `AuthSession` holds what outlives a restart of the plan: keys the agent declined, keys already accepted, the methods the server listed last, and the prompt counters. `authentication.rs` skips plan entries whose method that list leaves out. The restart there ends because each one uses up a plan entry or a key
- `tokio_client/keyboard_interactive.rs` - keyboard-interactive authentication with prompts. It sends `none` only when no list of methods is known yet, escapes and limits the server's text, and bounds the rounds and prompts. An error inside a round ends the login, because russh sends nothing else while an information request is open
- `tokio_client/login_prompt.rs` - the terminal turn shared by all authentication prompts and the TUI, and the `LoginPrompter` trait that tests replace. The turn is taken for one round of questions and is not held while waiting for the server; it belongs to the reading thread, or is shared with it, until that thread has restored the terminal; the thread stops when the connection is cancelled. The password fallback of interactive mode uses the same prompt. While a prompt is shown, `utils/progress.rs` hides the progress bars. `utils/ask.rs` decides between the terminal and the `SSH_ASKPASS` program for every question of the process. `utils/tty.rs` does the reading on the terminal with a deadline. A touch notice takes no turn: it makes way for questions and comes back afterwards. If nobody can be asked, `auth.rs` puts the methods left out into the plan as `AuthMethod::Skipped`. They are never tried, but a login that fails names them and the reason (`Error::MethodsSkipped`). `utils/askpass.rs` runs the program, and `utils/askpass/process.rs` ends it and its process group on the deadline, cancellation, signals and `exit`. `utils/tty/mode.rs` restores the terminal mode, also on `exit` and on signals: it holds SIGHUP, SIGINT, SIGQUIT, SIGTERM and SIGTSTP back until the mode is restored, puts the previous actions back, and raises them again
- `tokio_client/login_wait.rs` - what a login waited for its turn, and the second connection after a server has hung up meanwhile. `connect_again_once` wraps everything that connects one destination (`Client::connect_with_ssh_config`, `JumpHostChain::connect`, the interactive jump chain with its total time limit); nested calls join the outer one. The state is a task-local `Login`, because the questions of signers have no other way to it. `take_turn` is the only way for a login to get the turn: it checks the connection before and after the wait, and keeps the turn for the second connection, but for 10 seconds at most (`KEPT_TURN`), because a server that never answers would otherwise stop all other hosts. `Refusals` holds the passwords and prepared answers that a server refused and the keys that the agent declined, for each server of the chain, so that the second connection does not try them again. The connecting futures are on the heap, because the calls are nested. `ConnectionEnd`, recorded by the handler, tells when the connection ended and whether that was silent, with a disconnect message, or because of a corrupted stream. `EndOnDrop` records it when russh drops the handler without a call, as it does if a jump host has ended the connection around this one. `count_wait` counts the wait for the touch of another host. Whatever asks the user calls `note_question`, which rules a second connection out
- `ssh/security_key/` - provider interface (`SecurityKeyProvider` trait, `$VAR` resolution, `internal`/`none` handling), the `sk-api.h` `dlopen` binding (`external.rs`), the `sk-*` signature blob encoder (`signature.rs`), and the built-in provider (`internal/`: `ctaphid.rs` framing and channels over a `HidDevice` trait, `cbor.rs`, `ctap2.rs`, `u2f.rs`, `pin_protocol.rs` for PIN protocols 1 and 2, `device.rs` for one authenticator's `getAssertion`, `select.rs` for `sk_probe`-style device selection, `hidapi_backend.rs` as the only OS-facing file, and `mock.rs` as the scripted test authenticator). The built-in provider exists on Linux and macOS only; elsewhere `internal` fails with a "not available on this platform" error
- `tokio_client/host_key_type.rs` - refuses a server host key or certificate whose type differs from the negotiated host-key algorithm (OpenSSH `kex_verify_host_key`), including `sk-*` types and ECDSA curves
- `tokio_client/channel_manager.rs` - Channel operations (230 lines)
- `tokio_client/file_transfer.rs` - SFTP file operations: one file or a directory in one session, with the access modes of the source
- `tokio_client/sftp_client.rs` - requests and pipelined transfers on `RawSftpSession`. A list of a directory and the parts of a file that arrive too early have limits, so that a server cannot fill the memory
- `tokio_client/local_files.rs` - the local side of downloads. Files and directories are opened without following links, each one below the open directory above it, get their mode when they are created, and are compared by device and inode to notice two remote names that are one here. `LocalTree` takes away at the end the access that the owner of a directory needed only to fill it, also after an error or a time limit

**Library Choice: russh and russh-sftp**
- Native Rust SSH implementation with full async support
- SFTP support via russh-sftp for file operations
- Custom tokio_client wrapper providing high-level API
- Better control over SSH protocol implementation

**Implementation Details:**
- Custom tokio_client wrapper for simplified API
- Support for SSH agent, key-based, and password authentication
- Configurable timeouts and retry logic
- Full SFTP support for file transfers
- SFTP uploads/downloads use bounded pipelined streaming with up to 64 concurrent SFTP READ/WRITE requests, capped at the default russh-sftp packet size to avoid whole-file buffering and oversized server-advertised limits; the pipelining is bssh's own (`src/ssh/tokio_client/sftp_client.rs`, on russh-sftp's public `RawSftpSession`), and uploads request `fsync@openssh.com` before closing when the server offers it
- SSH keepalive support via `SshConnectionConfig`:
  - `keepalive_interval`: Interval between keepalive packets (default: 30s, 0 to disable)
  - `keepalive_max`: Maximum unanswered keepalive packets before disconnect (default: 3)
  - Equivalent to OpenSSH `ServerAliveInterval` and `ServerAliveCountMax`
  - russh sends these packets only after the login, and not while it waits for a write. `ServerAlive` in `tokio_client/server_alive.rs`, around the stream of each connection, covers the rest: it fails a write that does not go on, and a read after something was sent that the server does not react to, after the same time. With the default values, the limit of such a read is 10 minutes, because a server may wait for a person during the login, and OpenSSH sets no limit without `ServerAliveInterval`. It starts after the key exchange, for which `ConnectTimeout` counts, and does not count while the user is asked something
  - Both end with `Error::ServerSilent`
  - Every message of the server starts these times again. `tokio_client/login_limit.rs` ends a login whose server keeps sending something, or asks again and again: it adds up how long bssh waits for the answers of one login, and gives up after 30 minutes with `Error::LoginTooLong`. Each request of a login goes through `answer`, and each signature through `signature`, so the time that the user needs for a question, a key or the agent does not count
- `raise_limit` in `utils/descriptors.rs` lets bssh open as many files as the system allows. The programs that it starts get the limit that it was started with
- `ReadAhead` also reads from the server while a write waits, up to 64 MiB, because russh does not. Otherwise two sides that both send much at once could wait for each other forever
- russh keeps what arrives in a channel in a queue. The window limits the data in it, but not the messages between them, such as those about input that the server has taken, and a full queue stops the whole connection. So `ChannelOutput` (`src/ssh/tokio_client/channel_output.rs`) empties the queue also while the output waits for a local program. It keeps up to 256 KiB per channel (and forwarded connections of a process share one 16 MiB `KeptLimit` across all of them), and drops what only russh needs. The queue has 65536 places (`CHANNEL_MESSAGES`). russh joins data that follow each other, and notes each change between standard output and standard error. A server that sends single bytes for both in turns can make bssh keep about 45 MB for a channel, instead of a little more than the window of 2 MiB
- The texts that come with signals (`exit-signal`) take no part of the window. A channel may have 1 MiB of them, then the connection ends

**Security Implementation:**
- Host key verification with four modes:
 - `StrictHostKeyChecking::Yes` - Unknown hosts and changed keys are refused. A missing file is an empty one
 - `StrictHostKeyChecking::No` - Every key that is not revoked is accepted. A new key is stored, a changed one is not, and limits what the connection is used for (see below)
 - `StrictHostKeyChecking::Ask` - The user decides about the key of an unknown host, and a changed key is refused. If nobody can be asked, an unknown host is refused
 - `StrictHostKeyChecking::AcceptNew` - TOFU mode: the key of an unknown host is stored and accepted, and a changed key is refused. If no path for known_hosts can be determined, bssh keeps the first key of each host and port in memory for the run instead of disabling verification
- The mode is part of `SshConnectionConfig` (`strict_host_key_checking`). `SshConnectionConfigResolver` sets it from the same evaluation of ssh_config as the other settings of a host: `--strict-host-key-checking`, then `-o StrictHostKeyChecking`, then the `Host` and `Match` blocks for the host and user, then `accept-new`
- `src/ssh/tokio_client/host_key_question.rs` asks the question of `ask`. The handler of a connection cannot wait for an answer, because the limits of the server and of `ConnectTimeout` run meanwhile, and only one host can ask at a time. So it puts the new key into a `QuestionSlot` and ends the connection with `HostKeyNotConfirmed`. `with_answers`, around each connection to a destination or a jump host, waits for its turn to ask, asks, and connects again after a yes. The hops before it stay connected. The answers are kept for the run by host, port and list of files, together with the key of the question. Another key for the same host is refused without a question, so there is one question at most for each host of a chain. Before the key is stored, `HostKeyTrust::commit` checks it again. After the login, a new key ends the connection without a question
- With `no`, `Verdict::Changed` sets a flag in the `ConnectionInfoState` that the handler and the `Client` share. While it is set, `authenticate` leaves out the methods that send a password or an answer, `execute_with_sudo_policy` fails, and the client neither forwards the agent nor starts a port forwarding, as `check_host_key` of OpenSSH does for `HOST_CHANGED`. If the host has `ExitOnForwardFailure yes`, the key is refused instead. This is the default for a hop, because `ssh -J` connects one with `-W`, and `SshConnectionConfigResolver` takes another value only from ssh_config. If only a file of the destination has another key for a hop, the flag is set, but the hop is not refused
- Every mode with several hosts resolves each node with `resolve_for_node`, by the name and user it was given, not by its `HostKeyAlias`. The resolver keeps the result, so that all steps of a run, such as the files of a transfer, use the same mode. A `strict_mode` argument of `SshClient`, `JumpHostChain` or `ParallelExecutor` overrides it
- A jump host is checked with its own mode, from the same lookup as its other settings. The flag applies to it with every value, `-o StrictHostKeyChecking` only with `yes`, or with `ask` if the hop has no `yes` in ssh_config, and the mode of the destination in ssh_config does not (see [Options for Jump Hosts](./ssh-jump-hosts.md#options-for-jump-hosts))
- An unknown value and a default file that cannot be read or parsed are errors that end the run before a connection. OpenSSH silently skips a default file that it cannot open. bssh does not, because settings such as `StrictHostKeyChecking yes` would be lost
- All known_hosts files are read by `src/ssh/tokio_client/known_hosts_file.rs`, with the rules of OpenSSH. `look_up` finds the lines for a host in a list of files and in the output of `KnownHostsCommand`, and `KnownHostsLookup::check` compares them with a key: revoked, found, changed, unusable (only keys that cannot be read) or new. The check of a key, the order of key types in the negotiation, `CheckHostIP`, certificate authorities, jump hosts and `UpdateHostKeys` all use it, and `field_matches` is the only function that compares names. `prefer_known_host_algorithms` puts the types of the known keys first. russh sends the names of certificates before all others, so certificates of other types are left out if the host has a known key and no authority. The module documentation lists the lines that OpenSSH reads differently
- `KnownHostsFile` keeps one parsed copy of each file for the run. Each lookup opens the file, compares its device, inode, size and times, and reads it again only after a change. A file with more than 256 MiB is an error, so that a sparse file cannot use up the memory. `append_lines` and `replace_content` update the copy together with the file. A map finds exact names, so only patterns and hashed names are tried one by one, and the results are kept
- The default files are the two of the user and the two of the system (`src/ssh/known_hosts.rs`, also for `-G`). Debug builds take the path of the system files from `BSSH_TEST_SYSTEM_KNOWN_HOSTS`, so that tests do not depend on the machine
- `expand_known_hosts_path` gives a configured path its values. `SshConnectionConfigResolver::evaluate_hosts` calls it for all destinations and jump hosts, so that a variable that is not set or an unknown token ends the run before the first connection. For users of the library, `KnownHostRuntimePolicy::from_config` makes the same check, and every host key is refused
- New keys go to the first user file. Its directory (0700) and the file (0600) are created with their final permissions. A path that is not a readable regular file is an error, but `StrictHostKeyChecking no` goes on without it: `CheckMode::unreadable` gives `look_up` the value `Unreadable::IsSkipped`, `warn_about_skipped_files` tells the user once in a run, and the file and its lock are not touched. The files of `RevokedHostKeys` are read under the same conditions and refuse the key in every mode. A process-wide mutex and a sibling advisory lock file serialize writers, and `HostKeyTrust::commit` checks the key again under them, so parallel connections to the same new host store one line across cooperating bssh processes. `ssh` does not take the lock. So the file is compared once more right before the writing, and if it has changed since the check, the check and the writing start again, up to ten times. `append_lines` adds the lines with one write at the end of the file, as OpenSSH does, so lines that `ssh` adds at the same moment stay, and so do the inode, the owner and the access rights. A part of a line that a full disk leaves is removed again. A reader that finds an incomplete last line in a file that has just changed looks again for up to 10 ms. Only `UpdateHostKeys`, which also removes lines, replaces the file
- `lock_known_hosts_file` tries the lock again and again, so that the wait has a limit (25 seconds, 5/6 of `ConnectTimeout`, or 3 seconds if the connection does not depend on the lock). The limit counts from the moment when the host needs the lock, so the hosts of a run wait together. After a wait without success, the next hosts wait a twenty-fifth of that
- If a key cannot be stored, `HostKeyUpdate::must_be_stored` decides. With `ask` and `accept-new`, a new host is refused with `Error::HostKeyRefused`. With `no`, for the new address of a known host (`CheckHostIP`) and for `UpdateHostKeys`, `warn_not_stored` prints one warning for each file and run
- A refusal of a host key is an error with the whole reason, and it is not logged, because the log also goes to the terminal. `HostKeyRefused` is for all reasons that have no error of their own
- `check_server_key` preflights host trust (including certificate authorities and revocation) without recording TOFU keys or publishing verified connection state. `kex_done` then compares the retained key type against the negotiated algorithm before committing those changes or exposing the connected handle to authentication. File/process pins are rechecked under their locks at commit, while `KnownHostsCommand` runs only during preflight. The raw KEX shared secret is unused. In a later key exchange, russh calls `check_server_key_rekey`. The key that was accepted last passes, and another one goes through the same preflight and commit as the first key, with the same lookup in known_hosts, for destinations and for hops. If it is refused, the connection ends
- `src/ssh/private_key.rs` reads all private keys of a login. It decrypts PKCS#8 keys itself with the `pkcs8` crate, because russh does not notice that such a key is encrypted. The parameters come from the file, so `encryption` checks them before anybody is asked: up to 10,000,000 iterations of PBKDF2 (RFC 8018), up to 32 MiB of memory (as OpenSSL) and `N * r * p` up to 2^23 for scrypt, and no values for which the crates would panic. An encryption that bssh does not know is `KeyEncryptionUnsupported`, and the login goes on with the next key. `ssh-keygen` of macOS describes the curve of an ECDSA key instead of naming it, so `decode_info` puts the name in before russh reads the key. The work is done on a blocking thread
- `src/ssh/tokio_client/rsa_size.rs` has the one check of `RequiredRSASize`. `preflight_server_key` starts with it, so it comes before every setting that could know or trust a key, in the first and in later exchanges, for destinations and hops. A small key is a `HostKeyTooSmall` error. The keys that a server announces for `UpdateHostKeys` are filtered with it. For user keys, `ensure_usable` in `authentication.rs` calls it before a key is offered, and before its passphrase is asked for if the public half is known. `RsaKeyTooSmall` goes on with the next key or method. The size is the length of the modulus, because `RsaPublicKey::key_size` counts whole bytes. russh verifies the signature of the key exchange before it calls `check_server_key`, and takes only RSA keys from 1024 to 8192 bits, so a host key outside this range is `russh::Error::WrongServerSig`, and `explained` in `error.rs` adds this reason to the text
- A changed key is a `HostKeyChanged` error and a revoked key a `HostKeyRevoked` error, both with host, port and the place of the line (`KnownHostsPlace`: file and line). An unknown host with strict checking is `HostKeyUnknown`, and a host that only has keys that cannot be read is `HostKeyUnusable`
- Host certificates are validated in `src/ssh/tokio_client/host_certificate.rs` and applied from `check_server_key` in `connection.rs`. A certificate is accepted only when a `@cert-authority` line names the host (or `HostKeyAlias`, with `!pattern` negation and hashed host fields honored; on a non-default port a bare-host line also matches), the certificate is a host certificate with a principal matching the host (case-sensitive glob), the CA signature verifies before the principals are read, the validity window holds, there are no critical options, the CA signature algorithm is allowed by `CASignatureAlgorithms`, and neither key is revoked by `@revoked` lines or `RevokedHostKeys`. With a matching CA, any other failure refuses the connection instead of downgrading to TOFU, except with `StrictHostKeyChecking no`, which continues with the certified key as a plain one. Without a matching CA the certified key is checked as a plain host key if `HostKeyAlgorithms` permits its plain type, so a certificate-only list never falls back to known_hosts. Pinned-key check methods ignore CA lines. `KnownHostsCommand` can supply the CAs: its output is read like a known_hosts file, and for a certificate the command is run with the certificate as `%K` and its type as `%t`. `RevokedHostKeys` takes a list of files, and a key or certificate listed in any of them is refused. A `RevokedHostKeys` path that cannot be expanded, a KRL, or a line without a readable key refuses every host key (fail closed)
- The hostname is lowercased once before both the lookup and the recorded entry, matching OpenSSH's case-insensitive known_hosts comparison, and rejected outright if it cannot round-trip through a known_hosts line (contains whitespace, a control character, or a known_hosts/glob metacharacter), since an unrecordable hostname can never be verified on a later connection either
- SSH agent authentication with auto-detection

### 4.0.1 Command Output Streaming Infrastructure

**Status:** Implemented as part of Phase 1

**Design Motivation:**
Real-time command output streaming enables future UI features such as live progress bars, per-node output display, and streaming aggregation. The infrastructure provides the foundation for responsive UIs while maintaining full backward compatibility with existing synchronous APIs.

**Architecture:**

The streaming infrastructure consists of three key components:

1. **CommandOutput Enum** (`tokio_client/channel_manager.rs`)
 ```rust
 pub enum CommandOutput {
 StdOut(CryptoVec),
 StdErr(CryptoVec),
 }
 ```
 - Represents streaming output events
 - Separates stdout and stderr streams
 - Uses russh's `CryptoVec` for zero-copy efficiency

2. **CommandOutputBuffer** (`tokio_client/channel_manager.rs`)
 ```rust
 pub(crate) struct CommandOutputBuffer {
 sender: Sender<CommandOutput>,
 receiver_task: JoinHandle<(Vec<u8>, Vec<u8>)>,
 }
 ```
 - Internal buffer for collecting streaming output
 - Background task aggregates stdout and stderr
 - Channel capacity: 100 events (tunable)
 - Used by synchronous `execute` for backward compatibility

3. **Streaming API Methods**
 - `Client::execute_streaming(command, sender)` - Low-level streaming API
 - `SshClient::connect_and_execute_with_output_streaming` - High-level streaming API
 - Both respect timeout settings and handle errors consistently

**Implementation Pattern:**

```rust
// Streaming execution (new in Phase 1)
let (sender, receiver_task) = build_output_buffer;
let exit_status = client.execute_streaming("command", sender).await?;
let (stdout, stderr) = receiver_task.await?;

// Backward-compatible execution (refactored to use streaming)
let result = client.execute("command").await?;
// Internally uses execute_streaming + CommandOutputBuffer
```

**Backward Compatibility:**

The existing `execute` method was refactored to use `execute_streaming` internally:
- Same function signature
- Same return type (`CommandExecutedResult`)
- Same error handling behavior
- Same timeout behavior
- Zero breaking changes to existing code

**Performance Characteristics:**
- Channel-based architecture with bounded buffer (100 events)
- Zero-copy transfer of SSH channel data via `CryptoVec`
- Background task for output aggregation (non-blocking)
- Memory overhead: ~16KB per streaming command (8KB stdout + 1KB stderr + buffer)
- Latency: Real-time streaming with minimal buffering delay

**Error Handling:**
- New `JoinError` variant in `tokio_client::Error`
- Handles task join failures gracefully
- Timeout handling preserved from original implementation
- Channel send errors handled silently (receiver may be dropped)

**Testing:**
- Integration tests cover streaming with stdout/stderr separation
- Backward compatibility test ensures no behavioral changes
- Tests use localhost SSH for reproducible validation
- All existing tests pass with zero modifications

**Future Phases :**
- ~~Phase 2: Executor integration for parallel streaming~~ ✓ Completed (2025-10-29)
- Phase 3: UI components (progress bars, live updates)
- Phase 4: Advanced features (filtering, aggregation)

### 4.0.2 Multi-Node Stream Management and Output Modes (Phase 2)

**Status:** Implemented as part of Phase 2

**Design Motivation:**
Building on Phase 1's streaming infrastructure, Phase 2 adds independent stream management for multiple nodes and flexible output modes. This enables real-time monitoring of parallel command execution across clusters while maintaining full backward compatibility.

**Architecture:**

The Phase 2 implementation consists of four key components:

1. **NodeStream** (`executor/stream_manager.rs`)
 ```rust
 pub struct NodeStream {
 pub node: Node,
 receiver: mpsc::Receiver<CommandOutput>,
 stdout_buffer: Vec<u8>,
 stderr_buffer: Vec<u8>,
 status: ExecutionStatus,
 exit_code: Option<u32>,
 closed: bool,
 }
 ```
 - Independent output stream for each node
 - Non-blocking polling of command output
 - Separate buffers for stdout and stderr
 - Tracks execution status and exit codes
 - Can consume buffers incrementally for streaming

2. **MultiNodeStreamManager** (`executor/stream_manager.rs`)
 ```rust
 pub struct MultiNodeStreamManager {
 streams: Vec<NodeStream>,
 }
 ```
 - Coordinates multiple node streams
 - Non-blocking poll of all streams
 - Tracks completion status
 - Provides access to all stream states

3. **OutputMode** (`executor/output_mode.rs`)
 ```rust
 #[derive(Debug, Clone, PartialEq, Eq, Default)]
 pub enum OutputMode {
 #[default]
 Normal, // Traditional batch mode
 Stream, // Real-time with [node] prefixes
 File(PathBuf), // Save to per-node files
 }
 ```
 - Three distinct output modes
 - TTY detection for automatic mode selection
 - Priority: `--output-dir` > `--stream` > default

4. **CLI Integration** (`cli.rs`)
 - `--stream` flag: Enable real-time streaming output
 - `--output-dir <DIR>`: Save per-node output to files
 - Auto-detection of non-TTY environments (pipes, CI)

**Implementation Details:**

**Streaming Execution Flow:**
```rust
// In ParallelExecutor::execute_with_streaming
1. Create MultiNodeStreamManager
2. Spawn task per node with streaming sender
3. Poll all streams in loop:
 - Extract new output from each stream
 - Process based on output mode:
 * Stream: Print with [node] prefix
 * File: Buffer until completion
 * Normal: Use traditional execute
4. Wait for all tasks to complete
5. Collect and return ExecutionResults
```

**Stream Mode Output:**
```
[host1] Starting process...
[host2] Starting process...
[host1] Processing data...
[host2] Processing data...
[host1] Complete
[host2] Complete
```

Lines are assembled per host and stream before they are printed, and one thread writes them. See [Output](./executor.md#output).

**File Mode Output:**
```
Output directory: ./results/
 host1_20251029_143022.stdout
 host1_20251029_143022.stderr
 host2_20251029_143022.stdout
 host2_20251029_143022.stderr
 summary_20251029_143022.txt
```

The time is local time. Each file starts with a header that contains the exit status. Hosts without an exit status have an `.error` file, in addition to the output that arrived, whose files say that the end is missing.

**Backward Compatibility:**

Phase 2 maintains full backward compatibility:
- Without `--stream` or `--output-dir`, uses traditional `execute` method
- Existing CLI behavior unchanged
- All 396 existing tests pass without modification
- Exit code strategy and error handling preserved

**Performance Characteristics:**
- **Stream Mode:**
 - Takes output as it arrives, and looks for ended hosts every 50ms
 - Bounded memory: a slow reader slows the hosts down
 - A few milliseconds from node to display

- **File Mode:**
 - Buffers entire output in memory
 - Async file writes (non-blocking)
 - Timestamped filenames, with a number if another run has the same time

**TTY Detection:**
- Auto-detects piped output (`stdout.is_terminal`)
- Checks CI environment variables (CI, GITHUB_ACTIONS, etc.)
- Respects NO_COLOR convention
- Falls back gracefully when colors unavailable

**Error Handling:**
- Per-node failure tracking with ExecutionStatus
- Failed nodes still report in stream/file modes
- Exit code calculation respects user-specified strategy
- Graceful handling of channel closures

**Testing:**
- 10 unit tests for stream management
- 3 unit tests for output mode selection
- TTY detection tests
- All existing integration tests pass
- Total test coverage: 396 tests passing

**Code Organization:**
```
src/executor/
├── stream_manager.rs # NodeStream, MultiNodeStreamManager (252 lines)
├── output_handlers.rs # Stream, file and TUI mode
├── output_writer.rs # Thread that writes to stdout and stderr
├── line_buffer.rs # Lines that arrive in parts
├── output_mode.rs # OutputMode enum, TTY detection (171 lines)
├── parallel.rs # Updated with streaming methods (+264 lines)
└── mod.rs # Exports for new types
```

**Usage Examples:**

**Stream Mode:**
```bash
# Real-time streaming output
bssh --cluster production --stream "tail -f /var/log/app.log"

# With filtering
bssh -H "web*" --stream "systemctl status nginx"
```

**File Mode:**
```bash
# Save outputs to directory
bssh --cluster cluster --output-dir ./results "ps aux"

# Each node gets separate files with timestamps
ls ./results/
# web1_20251029_143022.stdout
# web2_20251029_143022.stdout
```

**Future Enhancements:**
- ~~Phase 3: UI components (progress bars, spinners)~~ ✅ Implemented (see Phase 3 below)
- Phase 4: Advanced filtering and aggregation
- Potential: Colored output per node
- Potential: Interactive stream control (pause/resume)

### 4.0.3 Interactive Terminal UI (Phase 3)

**Status:** Implemented as part of Phase 3

**Design Motivation:**
Phase 3 builds on the streaming infrastructure from Phase 1 and multi-node management from Phase 2 to provide a rich interactive Terminal User Interface (TUI) for monitoring parallel SSH command execution. The TUI automatically activates in interactive terminals and provides multiple view modes optimized for different monitoring needs.

**Architecture:**

The Phase 3 implementation introduces a complete TUI system built with ratatui and crossterm:

#### Module Structure

```
src/ui/tui/
├── mod.rs # TUI entry point, event loop, terminal management
├── app.rs # TuiApp state management
├── event.rs # Keyboard event handling
├── progress.rs # Progress parsing utilities
├── terminal_guard.rs # RAII terminal cleanup guards
└── views/
 ├── mod.rs
 ├── summary.rs # Summary view (all nodes)
 ├── detail.rs # Detail view (single node with scrolling)
 ├── split.rs # Split view (2-4 nodes simultaneously)
 └── diff.rs # Diff view (compare two nodes)
```

#### Core Components

1. **TuiApp State** (`app.rs`)
 ```rust
 pub struct TuiApp {
 pub view_mode: ViewMode,
 pub scroll_positions: HashMap<usize, usize>, // Per-node scroll
 pub follow_mode: bool, // Auto-scroll
 pub should_quit: bool,
 pub show_help: bool,
 needs_redraw: bool, // Conditional rendering
 last_data_sizes: Vec<usize>, // Change detection
 }

 pub enum ViewMode {
 Summary, // All nodes status
 Detail(usize), // Single node full output
 Split(Vec<usize>), // 2-4 nodes side-by-side
 Diff(usize, usize), // Compare two nodes
 }
 ```
 - Manages current view mode and transitions
 - Tracks per-node scroll positions (preserved across view switches)
 - Auto-scroll (follow mode) with manual override detection
 - Conditional rendering to reduce CPU usage (80-90% reduction)

2. **View Modes:**

 **Summary View:**
 - Displays all nodes with status icons (⊙ pending, ⟳ running, ✓ completed, ✗ failed)
 - Real-time progress bars extracted from command output
 - Quick navigation keys (1-9, s, d, q, ?)
 - Compact representation for up to hundreds of nodes

 **Detail View:**
 - Full output from a single node
 - Scrolling support: ↑/↓, PgUp/PgDn, Home/End
 - Auto-scroll mode (f key) with manual override
 - Separate stderr display in red color
 - Node switching with ←/→ or number keys
 - Scroll position preserved when switching nodes

 **Split View:**
 - Monitor 2-4 nodes simultaneously in grid layout
 - Automatic layout adjustment (1x2 or 2x2)
 - Color-coded borders by node status
 - Last N lines displayed per pane
 - Focus switching between panes

 **Diff View:**
 - Side-by-side comparison of two nodes
 - Highlights output differences
 - Useful for debugging inconsistencies across nodes

3. **Progress Parsing** (`progress.rs`)
 ```rust
 lazy_static! {
 static ref PERCENT_PATTERN: Regex = Regex::new(r"(\d+)%").unwrap;
 static ref FRACTION_PATTERN: Regex = Regex::new(r"(\d+)/(\d+)").unwrap;
 }

 pub fn parse_progress(text: &str) -> Option<f32>
 ```
 - Detects percentage patterns: "78%", "Progress: 78%"
 - Detects fraction patterns: "45/100", "23 of 100"
 - Special handling for apt/dpkg output
 - Input length limits to prevent regex DoS (max 1000 chars)
 - Returns progress as 0.0-100.0 float

4. **Terminal Safety** (`terminal_guard.rs`)
 ```rust
 pub struct RawModeGuard { enabled: bool }
 pub struct AlternateScreenGuard { /* ... */ }
 ```
 - RAII-style guards ensure terminal cleanup on panic
 - Automatic restoration of terminal state on exit
 - Prevents terminal corruption from crashes
 - Guaranteed cleanup via Drop trait implementation

5. **Event Loop** (`mod.rs`)
 ```rust
 pub async fn run(
 manager: &mut MultiNodeStreamManager,
 cluster_name: &str,
 command: &str) -> Result<Vec<ExecutionResult>>
 ```
 - 50ms polling interval for responsive UI
 - Non-blocking SSH execution continues independently
 - Conditional rendering (only when data changes)
 - Keyboard event handling with crossterm
 - Proper cleanup on exit or Ctrl+C

#### Implementation Details

**Event Loop Flow:**
```rust
loop {
 // 1. Poll all node streams (non-blocking)
 manager.poll_all.await;

 // 2. Detect changes
 if data_changed || user_input {
 app.needs_redraw = true;
 }

 // 3. Render UI (conditional)
 if app.needs_redraw {
 terminal.draw(|f| {
 match app.view_mode {
 ViewMode::Summary => render_summary(f, manager),
 ViewMode::Detail(idx) => render_detail(f, &manager.streams[idx]),
 ViewMode::Split(indices) => render_split(f, manager, &indices),
 ViewMode::Diff(a, b) => render_diff(f, &streams[a], &streams[b]),
 }
 })?;
 app.needs_redraw = false;
 }

 // 4. Handle keyboard input (50ms poll)
 if event::poll(Duration::from_millis(50))? {
 if let Event::Key(key) = event::read? {
 app.handle_key_event(key, num_nodes);
 }
 }

 // 5. Check exit conditions
 if app.should_quit || all_completed(manager) {
 break;
 }
}
```

**Auto-Detection Logic:**
```rust
let output_mode = OutputMode::from_cli_and_env(
 cli.stream,
 cli.output_dir.clone,
 is_tty);

// Priority: --output-dir > --stream > TUI (if TTY) > Normal
match output_mode {
 OutputMode::Tui => ui::tui::run(manager, cluster, cmd).await?,
 OutputMode::Stream => handle_stream_mode(manager, cmd).await?,
 OutputMode::File(dir) => handle_file_mode(manager, cmd, dir).await?,
 OutputMode::Normal => execute_normal(nodes, cmd).await?,
}
```

**Security Features:**

1. **Terminal Corruption Prevention:**
 - RAII guards guarantee terminal restoration
 - Panic detection with extra recovery attempts
 - Force terminal reset sequence on panic

2. **Scroll Boundary Validation:**
 - Comprehensive bounds checking prevents crashes
 - Safe handling of empty output
 - Terminal resize resilience

3. **Memory Protection:**
 - HashMap size limits (100 entries max for scroll_positions)
 - Automatic eviction of oldest entries
 - Uses Phase 2's RollingBuffer (10MB per node)

4. **Regex DoS Protection:**
 - Input length limits (1000 chars max)
 - Simple, non-backtracking regex patterns
 - No user-controlled regex patterns

**Performance Characteristics:**

- **CPU Usage:** <10% during idle (reduced by 80-90% via conditional rendering)
- **Memory:** ~16KB per node + UI overhead (~1MB)
- **Latency:** <100ms from output to display
- **Rendering:** Only when data changes or user input
- **Terminal Size:** Minimum 40x10, validated at startup

**Keyboard Controls:**

| Key | Action |
|-----|--------|
| `1-9` | Jump to node detail view |
| `s` | Enter split view mode |
| `d` | Enter diff view mode |
| `f` | Toggle auto-scroll (follow mode) |
| `?` | Show help overlay |
| `Esc` | Return to previous view |
| `q` | Quit |
| `↑/↓` | Scroll up/down in detail view |
| `←/→` | Switch between nodes |
| `PgUp/PgDn` | Page scroll |
| `Home/End` | Jump to top/bottom |

**Integration with Executor:**

```rust
// In ParallelExecutor::handle_tui_mode
1. Create MultiNodeStreamManager
2. Spawn streaming task per node
3. Launch TUI with manager
4. TUI polls streams in event loop
5. Return ExecutionResults after TUI exits
```

**Backward Compatibility:**

- TUI only activates in interactive terminals (TTY detected)
- Automatically disabled in pipes, redirects, CI environments
- Existing flags (`--stream`, `--output-dir`) disable TUI
- All previous modes work identically

**Testing:**

- 20 unit tests added (app state, event handling, progress parsing)
- Terminal cleanup tested with panic scenarios
- Scroll boundary validation tests
- Memory limit enforcement tests
- All 417 tests passing (397 existing + 20 new)

**Dependencies Added:**

```toml
ratatui = "0.29" # Terminal UI framework
regex = "1" # Progress parsing
lazy_static = "1.5" # Regex compilation optimization
```

**Future Enhancements:**
- Output filtering/search within TUI
- Mouse support for clickable UI
- Session recording and replay
- Color themes and customization

### 4.1 Authentication Module (`ssh/auth.rs`)

**Status:** Implemented as part of code deduplication refactoring

**Design Motivation:**
Authentication logic was previously duplicated across multiple modules (`ssh/client.rs` and `commands/interactive.rs`) with ~90% code duplication. This created maintenance burden and potential for bugs when fixing authentication issues in one location but not the other.

**Refactoring Goals:**
- Eliminate ~15% code duplication across codebase
- Provide single source of truth for authentication
- Maintain consistent authentication behavior across all commands
- Improve testability with centralized tests
- Reduce maintenance cost for authentication logic

**Implementation:**
The `AuthContext` struct encapsulates all authentication parameters and provides a single `determine_method` function that implements the standard authentication priority:

```rust
pub struct AuthContext {
 pub key_path: Option<PathBuf>,
 pub use_agent: bool,
 pub use_password: bool,
 pub username: String,
 pub host: String,
}

impl AuthContext {
 pub fn determine_method(&self) -> Result<AuthMethod> {
 // In the order of PreferredAuthentications, by default:
 // 1. Public keys (certificates, agent, key files or, if none is named, the default ones)
 // 2. Keyboard-interactive prompts, after the password if --password is given
 // 3. Password
 }
}
```

**Builder Pattern Integration:**
The context uses a fluent builder pattern for ergonomic configuration:

```rust
let auth_ctx = AuthContext::new(username, host)
 .with_key_path(key_path.map(|p| p.to_path_buf))
 .with_agent(use_agent)
 .with_password(use_password);

let auth_method = auth_ctx.determine_method?;
```

**Keys and agent:**
- As in `load_public_identity_files` of OpenSSH, the default keys are only used if no key is named. A `-i` without its file is dropped with a warning, and does not count as named. An `IdentityFile` or `ssh_key` counts also without its file. For a jump host (`AuthContext::for_jump_host`), only its own keys count, because the ones of the destination are offered to it in addition
- `AuthMethod::KeyFiles` is a note in the plan that is never tried. A failed login takes from it which files were tried and which default keys were left out (`Error::DefaultKeysUnused`), or why there was nothing to offer (`Error::NothingToOffer`). The second one replaces "Permission denied" if the server had nothing to check
- `ssh_config/identity_agent.rs` has the forms of `IdentityAgent`. OpenSSH sets `SSH_AUTH_SOCK` in its own process, which bssh cannot do, because each host may have another agent. `IdentityAgent` is therefore part of `SshAuthenticationPolicy`, of the policy of the connection handler, which forwards the agent, and of `SessionPolicy` for `LocalCommand`. An agent that cannot be reached is not asked again in the same login
- `determine_method` makes a plan that does not know the agent. `order_keys` brings its keys into the order of OpenSSH before the first attempt: those that the agent holds in its order, all other ones of the agent, and the other files. The agent is asked for its list once per login. A key that it holds is signed there, over a connection that is opened when the server wants the signature, and the file is not read. A key or certificate that the server has refused is not offered again from its file
- `Offer` is what a login offers, a key or a certificate, from the agent or a file. `authenticate_key_file` asks for the passphrase of a file only if the server wants the key: `Offer::is_wanted` offers it with a signer that does not sign, then the user is asked, and then it is offered again. russh does not read from the connection while a signer runs, so a question there would hide that the server has hung up (`login_wait.rs`). Passphrases entered during a run are remembered in memory (`KEY_PASSPHRASES`, zeroized) by canonical key path so each encrypted key file is asked for at most once per run across hosts and jump hosts
- `bounded_agent_operation` gives an agent 5 seconds for the connection, the binding to the session and the list of keys together, and 30 seconds if it has listed keys before in this run (`KeysOfAgents`), because `ssh-agent` serves nobody while it shows a question. An agent that let the 5 seconds pass gets 1 second in later logins (`SILENT`), until any answer. A signature has 30 seconds, also with the connection for it
- `list_identities` reads the list of the agent itself, because `AgentClient::request_identities` gives up all keys for one entry that it cannot read, such as a comment that is not UTF-8. It leaves such a key out, and has the limits of OpenSSH

**Security Features:**
- Uses `zeroize` crate to clear passwords and passphrases from memory
- Secrets are typed without echo on `/dev/tty` (`utils/tty.rs`), which restores the terminal mode also on signals, or come from the `SSH_ASKPASS` program (`utils/askpass.rs`). Login prompts have a 30 second limit; the `--password` and sudo prompts, asked before any connection, have none, as in OpenSSH
- No credential caching or storage
- Platform-specific handling (SSH agent not supported on Windows; native Windows client execution is not currently supported, as described in the README's [Platform Support](../../README.md#platform-support) section)

**Code Reduction:**
- Eliminated ~130 lines of duplicated authentication logic
- Reduced from 2 implementations to 1 canonical implementation
- Client modules reduced from ~140 lines to ~10 lines for authentication

**Testing:**
Comprehensive test coverage including:
- Key file authentication
- SSH agent authentication (Unix only)
- Password authentication (manual test only)
- Default keys, which are only used if no key is named
- Error conditions and edge cases

**Usage in Codebase:**
1. **`ssh/client.rs`**: Uses `AuthContext` for all SSH operations
 ```rust
 fn determine_auth_method(&self, ...) -> Result<AuthMethod> {
 let auth_ctx = super::auth::AuthContext::new(...)
 .with_key_path(...)
 .with_agent(...)
 .with_password(...);
 auth_ctx.determine_method
 }
 ```

2. **`commands/interactive.rs`**: Uses `AuthContext` for interactive sessions
 ```rust
 fn determine_auth_method(&self, node: &Node) -> Result<AuthMethod> {
 let auth_ctx = crate::ssh::AuthContext::new(...)
 .with_key_path(...)
 .with_agent(...)
 .with_password(...);
 auth_ctx.determine_method
 }
 ```

**Benefits Realized:**
- Single source of truth for authentication logic
- Easier to add new authentication methods
- Consistent behavior across all bssh commands

### 4.2 Sudo Password Support (`security/sudo.rs`)

**Status:** Implemented

**Overview:**
The sudo password module provides secure handling of sudo authentication for commands that require elevated privileges. When enabled with `--sudo-password`, bssh automatically detects sudo password prompts in command output and injects the password without user intervention.

**Architecture Components:**

1. **SudoPassword Struct (`security/sudo.rs`)**
 - Wraps password string with automatic memory clearing via `zeroize` crate
 - Uses `Arc` for safe sharing across async tasks
 - Debug output redacts password content

 ```rust
 #[derive(Clone, ZeroizeOnDrop)]
 pub struct SudoPassword {
 inner: Arc<SudoPasswordInner>,
 }
 ```

2. **Which questions are those of sudo (`tokio_client/sudo_answers.rs`)**
 - A question is the last line of a stream, without an end, that looks like one, and after which nothing arrives for 100 ms. Each question gets one answer
 - bssh offers a value for `SUDO_PROMPT` with a random mark, `[sudo MARK] password for %p: `, in an `env` request. If the server takes it (`AcceptEnv SUDO_PROMPT`), only a question with the mark gets the password. The mark is removed from the output that the user sees
 - The request goes to servers that call themselves OpenSSH, with a reply, and to those with the version line of bssh-server (`SSH-2.0-russh_` and `SSH-2.0-bssh`), without one: other servers with russh and older versions of bssh-server do not reply to it at all, and the next reply would then be taken for this one. There, the first question with the mark, or any other output with it, shows that the server took the variable. Other servers get no request. It is not sent if the user sets the variable with `SetEnv` or `SendEnv`
 - Otherwise, the text decides. `[sudo]` or `[sudo: ` is that of sudo and sudo-rs in any language. `Password:` alone is the default of sudo without a changed build, but also the text of `su` or `docker login`: it gets an answer as often as the command contains the word `sudo`, and none after a question in brackets
 - A question that matches `SUDO_PROMPT_PATTERNS` in another way gets no answer, but one message to the user for each host
 - The next line with text after an answer tells whether sudo refused it (`SUDO_FAILURE_PATTERNS`)
 - If the echo of the remote terminal is still on, the password is removed from the output that follows the answer
 - A shell prefix such as `export SUDO_PROMPT=...;` would work with any server, but it would change the command that forced commands, logs and `ps` show, and csh and older versions of fish do not know it

3. **Password Injection Flow**
 ```
 Command Execution
 |
 +--> PTY Channel Opened (required for sudo interaction)
 | |
 | Output Monitoring
 | |
 | [Sudo waits for an answer?] -- No --> Continue
 | |Yes
 | Send Password + Newline
 | |
 +--- Continue Monitoring
 ```

**Implementation Details:**

```rust
// Questions about a password, of sudo or of any other program
pub const SUDO_PROMPT_PATTERNS: &[&str] = &[
 "[sudo] password for ",
 "password for ",
 "password:",
 "'s password:",
 "sudo password",
 "enter password",
 "[sudo]",
];

// Failure detection patterns
pub const SUDO_FAILURE_PATTERNS: &[&str] = &[
 "sorry, try again",
 "incorrect password",
 "authentication failure",
 "permission denied",
];
```

**SSH Channel Integration (`tokio_client/exchange.rs`):**
- Executes command with PTY allocation (required for sudo to send prompts), unless `-T` or `RequestTTY no` decide otherwise (`SessionPolicy::for_sudo`)
- Monitors both stdout and stderr for sudo prompts
- Sends the password in turn with the other input of the session
- Password sent once per question, and at most ten times per execution. A refused password ends the command

```rust
pub async fn execute_with_sudo(
 &self,
 command: &str,
 sender: Sender<CommandOutput>,
 sudo_password: &SudoPassword) -> Result<u32, Error>
```

**Security Considerations:**
- Password stored using `zeroize` crate for automatic memory clearing
- Password never logged or printed in any output
- PTY required for proper sudo interaction (prevents stdin echo issues)
- Environment variable option (`BSSH_SUDO_PASSWORD`) with security warnings

**Execution Path Integration:**
1. CLI flag `--sudo-password` triggers password prompt
2. Password wrapped in `Arc<SudoPassword>` for sharing across nodes
3. `ExecutionConfig` carries optional `sudo_password` field
4. Both streaming and non-streaming execution paths support sudo
5. Per-node execution uses `execute_with_sudo` when password present

**Usage Patterns:**
```bash
# Basic usage - prompts for password before execution
bssh --sudo-password --cluster production "sudo apt update"

# Combined with SSH agent authentication
bssh --use-agent --sudo-password --cluster production "sudo systemctl restart nginx"

# Environment variable (not recommended)
export BSSH_SUDO_PASSWORD="password"
bssh --sudo-password --cluster production "sudo apt update"
```

**Limitations:**
- Single password for all nodes (cannot handle different passwords per node)
- Assumes all nodes use the same sudo configuration
- Password cached for session duration (cleared on command completion)

**Future Enhancements:**
- Support for additional authentication methods (hardware tokens, certificates)
- Credential caching with secure storage integration
- Multi-factor authentication support
- Per-host authentication preferences

### 5. Connection Pooling (`ssh/pool.rs`)

**Current Status:** Placeholder implementation

**Design Decision:**
After thorough analysis, connection pooling was determined to be **not beneficial** for bssh's current usage pattern. The implementation exists as a placeholder for future features.

**Analysis Results:**
- **Current Usage Pattern:** Each CLI invocation executes exactly one operation per host then terminates
- **No Reuse Scenarios:** There are no cases where connections would be reused within a single bssh execution
- **Library Limitation:** russh sessions are not reusable across operations
- **Performance Impact:** Zero benefit for current one-shot command execution model

**When Pooling Would Be Beneficial:**
- Interactive mode with persistent shell sessions
- Watch mode for periodic command execution
- Server mode providing an HTTP API
- Batch command execution from files
- Command pipelining on the same hosts

**Implementation:**
```rust
pub struct ConnectionPool {
 _connections: Arc<RwLock<Vec<ConnectionKey>>>, // Placeholder
 ttl: Duration,
 enabled: bool,
 max_connections: usize,
}
```

**Current Behavior:**
- Always creates new connections regardless of `enabled` flag
- Provides API surface for future pooling implementation
- No performance overhead when disabled (default)

**Recommendation:**
Focus on more impactful optimizations like:
- Connection timeout tuning
- Buffered I/O optimizations
- Early termination on critical failures
- Parallel DNS resolution

### 6. SSH Configuration File Support (`ssh/ssh_config/*`)

---

**Related Documentation:**
- [Main Architecture](../../ARCHITECTURE.md)
- [Executor Architecture](./executor.md)
- [Interactive Mode](./interactive-mode.md)
- [TUI](./tui.md)
