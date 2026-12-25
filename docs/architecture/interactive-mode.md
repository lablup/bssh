# Interactive Mode and PTY Implementation

[← Back to Main Architecture](../../ARCHITECTURE.md)

## Interactive Mode Architecture

### Status: Fully Implemented, Refactored

**Module Structure :**
- `interactive/types.rs` - Type definitions and enums (142 lines)
- `interactive/connection.rs` - Connection establishment (363 lines)
- `interactive/lines.rs` - Lines of the user, and the output that waits while a line is typed
- `interactive/single_node.rs` - Single node interactive mode
- `interactive/multiplex.rs` - Multi-node multiplexing
- `interactive/commands.rs` - Command processing (152 lines)
- `interactive/execution.rs` - Command execution (158 lines)
- `interactive/utils.rs` - Helper functions (135 lines)

Interactive mode provides persistent shell sessions with single-node or multiplexed multi-node support, enabling real-time interaction with cluster nodes.

### Implemented Features

1. **PTY Support:**
 - Full pseudo-terminal allocation with crossterm
 - Terminal size detection and dynamic resizing (SIGWINCH)
 - ANSI escape sequence support for colored output
 - Raw mode terminal handling

2. **Session Management:**
 - Persistent SSH connections with keep-alive
 - Graceful reconnection on connection drops
 - Session state tracking (working directory, environment)
 - Command history with rustyline

3. **Multi-Node Features:**
 - Single-node mode (`--single-node`)
 - Multiplex mode (default) for parallel execution
 - Node switching commands (`!node1`, `!node2`, etc.)
 - Broadcast command (`!broadcast <cmd>`)
 - Visual status indicators (● active, · inactive, ○ disconnected)
 - Smart prompt scaling for many nodes

4. **Configuration Management:**
 - Global and per-cluster interactive settings
 - Customizable prompts and prefixes
 - Color schemes and timestamps
 - CLI arguments override config values, and a cluster only the global settings that it has itself

### Options of ssh_config

`bssh host` passes its resolved `SessionPolicy`. For `bssh interactive`, `connect_to_node` and `connect_to_node_pty` ask `SshConnectionConfigResolver::policy_without_session_options` for the one of each node, without the options that would start something other than a shell. `LocalCommand` runs after the login, agent forwarding is requested before the shell, and the environment is sent before the shell starts. The initial directory is a `cd` that the shell gets before the first key of the user.

### Sessions That Read Lines

Several hosts, and one host without a local terminal or with `-T`, get whole lines. `rustyline` blocks until it has one, so `LineReader` runs it in a thread of its own, and the session reads the output of the remote shells, SIGINT and the end of the shells meanwhile.

- While a user types at the terminal, output waits in `Screen` until the line is complete, up to 1 MiB. Then the remote shells wait. Without a terminal, output is printed at once.
- A line is sent while the output is read, because a shell whose output nobody reads may take no input.
- If the session ends while the user types, the terminal gets its mode back, and the thread ends with the process.
- The remote program may be no shell, so it gets nothing that the user does not need. bssh sends `pwd` only if `InteractiveCommand::shows_directory` finds `{pwd}` in a prompt at a terminal, and `Directory` reads the answer. `--work-dir` needs only the `cd`.
- In the background, the terminal has the mode of the shell. `LineReader::start` stops the process until it is in front, and only then reads the mode that the terminal gets back at the end.

## PTY Implementation Design

### Architecture Overview

The PTY implementation provides true terminal emulation for interactive SSH sessions. It's designed with careful attention to performance, memory usage, and user experience through systematic configuration of timeouts, buffer sizes, and concurrency controls.

### Core Components

1. **PTY Session (`pty/session/*`, Refactored, Enhanced)**
 - **Module Structure:**
 - `session/session_manager.rs` - Requests of a shell session
 - `session/local_terminal.rs` - The local terminal of every session with a remote one: input, signals, window size, output
 - `session/local_escape.rs` - Escape commands of the user, such as `~.`
 - `session/input.rs` - Input event handling (193 lines)
 - `session/constants.rs` - Terminal key sequences and buffers (105 lines)
 - `session/terminal_modes.rs` - Terminal mode configuration (91 lines)
 - `session/escape_filter.rs` - Terminal escape sequence filtering (~350 lines)
 - `session/mod.rs` - Module exports (23 lines)
 - Manages bidirectional terminal communication
 - Handles terminal resize events
 - Processes key sequences and ANSI escape codes
 - **Filters terminal query responses** (XTGETTCAP, DA1/DA2/DA3, OSC responses)
 - **Sets TERM environment variable** for proper terminal capability detection
 - Provides graceful shutdown with proper cleanup

2. **PTY Manager (`pty/mod.rs`)**
 - Orchestrates multiple PTY sessions
 - Supports both single-node and multiplex modes
 - Manages session lifecycle and resource cleanup

3. **Terminal State Management (`pty/terminal.rs`)**
 - RAII guards for terminal state preservation
 - Raw mode management with global synchronization
 - Mouse support and alternate screen handling

### Buffer Pool Design (`utils/buffer_pool.rs`)

The buffer pool uses a three-tier system optimized for different I/O patterns:

**Buffer Tier Design Rationale:**
- **Small (1KB)**: Terminal key sequences, command responses
 - Optimal for individual keypresses and short responses
 - Minimizes memory waste for frequent small allocations
- **Medium (8KB)**: SSH command I/O, multi-line output
 - Balances memory usage with syscall efficiency
 - Matches common SSH channel packet sizes
- **Large (64KB)**: SFTP transfers, bulk operations
 - Reduces syscall overhead for high-throughput operations
 - Standard size for network I/O buffers

**Pool Management:**
- Maximum 16 buffers per tier prevents unbounded memory growth
- Total pooled memory: 16KB (small) + 128KB (medium) + 1MB (large) = ~1.14MB
- Automatic return to pool on buffer drop (RAII pattern)

### Timeout and Performance Constants

All timeouts and buffer sizes have been carefully chosen based on empirical testing and user experience requirements:

**Connection Timeouts:**
- **SSH Connection**: 30 seconds - Industry standard, handles slow networks and SSH negotiation
- **Command Execution**: 300 seconds (5 minutes) - Accommodates long-running operations
- **File Operations**: 300s (single files), 600s (directories) - Based on typical transfer sizes

**Interactive Response Times:**
- **Input Polling**: 10ms - Appears instantaneous to users (<20ms perception threshold)
- **Output Processing**: 10ms - Maintains real-time feel for terminal output
- **PTY Timeout**: 10ms - Rapid response for interactive terminals
- **Input Poll (blocking)**: 500ms - Longer timeout in blocking thread reduces CPU usage

**Channel and Buffer Sizing:**
- **PTY Message Channel**: 256 messages - Handles burst I/O without delays (~16KB memory)
- **Session Switch Channel**: 32 messages - Sufficient for user switching actions
- **Resize Signal Channel**: 16 messages - Handles rapid window resizing events

**Cleanup and Shutdown:**
- **Task Cleanup**: 100ms - Allows graceful task termination
- **PTY Shutdown**: 5 seconds - Time for multiple sessions to cleanup
- **SSH Exit Delay**: 100ms - Ensures remote shell processes exit command

### Terminal Escape Sequence Filtering

**Problem:** When running terminal applications like Neovim via SSH, raw terminal capability query responses (XTGETTCAP, DA1/DA2/DA3, OSC responses) were appearing as visible text instead of being properly processed.

**Solution:** The `escape_filter` module implements a state machine to identify and filter terminal query responses:

**Filtered Sequences:**
- **XTGETTCAP responses** (`\x1bP+r...`): Terminal capability query responses from the remote shell
- **DA1/DA2/DA3 responses** (`\x1b[?...c`): Device Attributes responses
- **OSC responses** (`\x1b]...`): Operating System Command responses (colors, clipboard)
- **DCS responses** (`\x1bP...`): Device Control String responses

**Filter Design:**
- State machine tracks incomplete sequences across buffer boundaries
- Conservative filtering: only removes known terminal response sequences
- Preserves all valid escape sequences for colors, cursor movement, etc.
- Buffer overflow protection (4KB limit) prevents memory exhaustion from malformed sequences

**TERM Environment Variable:**
- Set before PTY allocation using russh's `set_env` API
- Also sets `COLORTERM=truecolor` for better color support
- Gracefully handles server rejection (AcceptEnv not configured)

### Memory Management Strategy

**Stack-Allocated Optimizations:**
- `SmallVec<[u8; 8]>` for key sequences - Most terminal key sequences are 1-5 bytes
- `SmallVec<[u8; 64]>` for output messages - Typical terminal lines fit in 64 bytes
- Pre-allocated constant arrays for common key sequences (Ctrl+C, arrows, function keys)

**Bounded Channels:**
- All channels use bounded capacity to prevent memory exhaustion
- Graceful degradation when channels reach capacity (drop oldest data)
- Non-blocking sends with error handling prevent deadlocks

### Concurrency Design

**Event Multiplexing:**
- Extensive use of `tokio::select!` for efficient event handling
- Separate tasks for input reading, output processing, and resize handling
- Cancellation tokens for coordinated shutdown across all tasks

**Thread Pool Usage:**
- Input reading runs in blocking thread pool (crossterm limitation)
- All other operations use async runtime for maximum concurrency
- Semaphore-based concurrency limiting in parallel execution

### Error Handling and Recovery

**Graceful Degradation:**
- Connection failures don't crash entire session
- Output channel saturation drops data rather than blocking
- Terminal state always restored on exit (RAII guards)

**Resource Cleanup:**
- Multiple cleanup mechanisms ensure terminal restoration
- `Drop` implementations provide failsafe cleanup
- Force cleanup functions for emergency recovery
- If standard output is a terminal, PTY teardown disables bracketed paste, mouse tracking, Kitty keyboard progressive enhancements, and xterm `modifyOtherKeys` on both the current and main screens before returning control to the local shell

### Manual Enhanced-Keyboard Teardown Test

Run this check in Ghostty and at least one other Kitty-keyboard-compatible terminal such as Kitty or WezTerm:

1. Start an interactive session with `bssh user@host`.
2. At the remote shell, run `printf '\033[>15u'; exit` to leave all supported Kitty keyboard enhancements enabled while the PTY exits.
3. At the restored local prompt, verify that Space, Enter, arrow keys, and modified keys behave normally and do not print CSI-u fragments such as `;1:3u`, `:1C`, or `:3C`.
4. Repeat with a Kitty-keyboard-aware full-screen application on the remote host and terminate the SSH transport before the application exits cleanly.

Before starting the PTY input task, bssh uses a DA-delimited query transaction of at most 100 ms per screen to capture the Kitty enhancement flags independently for the main and alternate screens, together with the global xterm `modifyOtherKeys` value and the screen initially selected according to DEC private mode 1049. It uses DEC mode 47 to inspect the hidden buffer without the clear/initialize behavior of mode 1049, sets both screens to the legacy keyboard baseline without popping the outer application's Kitty stacks, and returns to the original screen before remote input starts. Only strict replies before the first primary DA in each transaction are consumed; post-DA bytes and user input, malformed replies, or unrelated escape sequences are retained in byte order and forwarded to the remote session. A failed hidden-screen write or flush makes a best-effort mode-47 return before capture falls back.

Teardown resets leaked stacks on both buffers and restores both captured Kitty values plus `modifyOtherKeys`. It also tracks fragmented remote `1049h`/`1049l` transitions, but commits a transition only after the bytes survive response filtering and `write_all` succeeds. Its streaming parser skips 7-bit OSC, DCS, APC, PM, and SOS payloads through fragmented terminators—BEL is accepted only for OSC compatibility, while every string type accepts `ESC \` ST—and accepts only validated private CSI parameters, preventing embedded escape-looking data from changing cleanup state. Raw 8-bit C1 controls are not interpreted because their byte values can also occur as UTF-8 continuation bytes. If bssh began on main and the connection dies in a remote-owned 1049 alternate screen, cleanup uses `1049l` to restore the remote-saved cursor before restoring both screens' keyboard state. The reverse correction is intentionally non-destructive: if bssh began inside an outer alternate screen and the remote reset 1049, cleanup selects the original buffer with mode 47 instead of forcing `1049h`. Generic terminal protocols expose only one cursor-save slot, and `1049h` clears the alternate buffer, so the 1049 mode bit, saved cursor, and existing outer contents cannot all be reconstructed exactly in that case. Keyboard state and screen contents take priority over claiming an impossible exact mode-bit restoration.

If a DA transaction or the screen-state query is unsupported, malformed, or times out, cleanup falls back to the ordinary-shell baseline rather than claiming partial preservation. The cleanup snapshot is published with poison recovery and reused by normal, forced, and repeated cleanup paths. A single-owner RAII token covers raw and deferred-raw guards alike so they cannot race the process-global snapshot, while a deferred guard that never enters raw mode performs no terminal cleanup when dropped.

To validate outer-TUI preservation in Ghostty and Kitty or WezTerm:

1. Start a Kitty-keyboard-aware TUI that can launch a child command while remaining in its alternate screen, and record its active enhancement flags with `printf '\033[?u'`.
2. Launch `bssh` from that TUI, enable different remote flags with `printf '\033[=31u'`, and exit normally.
3. Verify the outer TUI receives the same keyboard encoding it used before launching bssh and that its alternate-screen contents were not cleared by an unnecessary `1049l`/`1049h` round trip.
4. Repeat after abrupt transport loss and local `~.`. From an ordinary main-screen shell, disconnect after remote `printf '\033[?1049h'` and verify bssh safely returns with `1049l`; from an outer alternate-screen TUI, use remote `printf '\033[?1049l'` and verify cleanup returns with mode 47 without clearing the outer buffer.

### One terminal layer for all sessions

A shell, a command with `-t`, the first session of a control master and a session on a running one all use `LocalTerminal`, and `ssh/tokio_client/exchange.rs` relays between it and the channel. A shell also saves and filters the terminal protocols described above, while a command only changes the mode, as OpenSSH does.

`utils/tty/session.rs` owns the mode of the terminal. One thread waits for keys and signals with `select`, which unlike `poll` also works for `/dev/tty` on macOS. SIGHUP, SIGINT, SIGQUIT and SIGTERM put the mode back and then have their default action, SIGTSTP and `~^Z` put it back while the process is stopped, and an `atexit` handler covers `exit` and panics. If the input ends because the terminal is gone (`tty::is_gone`), the session fails with an error, as not every remote program ends with its input. A prompt pauses the thread, so an answer never goes to the remote side. A session that starts in the background stops itself until it is in front, because the mode is that of the shell before.

`exchange` also takes the answers of the server to the requests of the session, in their order. A refused command, shell or subsystem ends the session. So does a refused terminal that the user asked for (`SessionPolicy::pty_required`). Otherwise the local terminal gets its mode back, also in a client of a control master, which the master tells with `ControlMessage::TerminalRefused`.

A signal that ends a control master also removes its socket (`RemovalAtExit` in `ssh/control/socket.rs`), whether a session, a prompt or nothing holds the signal back. The handler compares the device and the inode first, so the socket of another master stays. While a socket is made and nothing removes it yet, `SignalsHeldBack` lets signals wait. The sockets of `-L` work the same (`utils/socket_file.rs`). There, SIGINT does this only until a session listens to it (`clean_up_until_heard`), because the session ends in its own way. A prompt or the TUI holds the signals itself (`SignalWatch`). If a socket is made meanwhile, `put_back` in `utils/socket_file.rs` restores no default action, but the handler that removes the socket.

With `-f` or `ControlPersist`, `app/background.rs` starts a worker for the login. The worker ends if the connection to the process that started it closes before the worker reports that it goes on alone, so a signal, also SIGKILL, ends the whole login as in OpenSSH, where it is one process.

`SilentTerminal` only turns the echo off. It is used where remote terminals exist but nothing reads the input, as with several hosts.

### Performance Characteristics

**Target Performance:**
- **Latency**: <10ms for key press to remote echo
- **Throughput**: Handle 1000+ lines/second output streams
- **Memory**: <50MB for 100 concurrent PTY sessions
- **CPU**: <5% on modern systems for typical workloads

**Optimization Techniques:**
- Constant arrays for frequent key sequences avoid allocations
- Buffer pooling reduces GC pressure
- Bounded channels prevent unbounded memory growth
- Event-driven architecture minimizes polling overhead

### Security Considerations

**Input Sanitization:**
- All key sequences validated before transmission
- Terminal escape sequences handled safely
- No arbitrary code execution from terminal sequences

**Resource Limits:**
- Channel capacities prevent memory exhaustion attacks
- Timeout values prevent resource starvation
- Proper cleanup prevents resource leaks

This design provides a production-ready PTY implementation that balances performance, reliability, and user experience while maintaining strict resource controls and graceful error handling.

### Implementation Details

```rust
struct NodeSession {
 node: Node,
 client: Client,
 channel: Channel<Msg>,
 directory: Directory,
 is_connected: bool,
}
```

### Modes of Operation

1. **Single-Node Mode (`--single-node`):**
 - Interactive shell on one selected node
 - Full terminal emulation
 - Command history with rustyline

2. **Multiplex Mode (default):**
 - With one host, the same as a single node, also at a terminal
 - With several hosts, always the line editor, because the keys can go to one remote shell only
 - Ends with `exit`, Ctrl+D, or when no remote shell is left, with the status in [Exit Code Strategy](./exit-code-strategy.md#interactive-sessions)
 - Commands sent to all nodes
 - Ctrl+C removes the typed line. Otherwise the second press within a second sends the SSH `signal` request INT to all active nodes (`LineReader::handle_ctrl_c`). Their shells have no terminal, and `sshd` passes the signal to the process group, so most shells end with their command. A `trap` typed by bssh would keep them, but would also be input for forced commands, menus, `csh` and other programs, and after `a; b` a shell with a trap goes on with `b`
 - SIGINT from another program still ends the session: while no line is read, Linux tells where the signal comes from, and elsewhere Ctrl+C sends SIGINFO (`commands/interactive_key.rs`). `utils/tty/regular_mode.rs` restores the mode of the terminal, also after `exit`, SIGHUP and SIGQUIT. These two end the process at once. SIGINT and SIGTERM end the session, and the process if the session has not ended after three seconds, for example because nobody reads its output (`EndingLimit`). A shell gives the terminal its own mode after Ctrl+Z, so `CtrlCKey::keep_mode` sets that for SIGINFO again. A shell that does not, such as `dash` on macOS, has no Ctrl+C until `fg` and the end of the session, or `stty sane`
 - Synchronized output display
 - Node status tracking

### Future Enhancements

- Session persistence and detach/reattach
- File manager integration
- Performance metrics visualization


---

**Related Documentation:**
- [Main Architecture](../../ARCHITECTURE.md)
- [CLI Interface](./cli-interface.md)
- [SSH Client](./ssh-client.md)
- [Executor Architecture](./executor.md)
