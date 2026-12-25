# Parallel Executor Architecture

[← Back to Main Architecture](../../ARCHITECTURE.md)

## Table of Contents
- [Module Structure](#module-structure)
- [Design Decisions](#design-decisions)
- [Concurrency Model](#concurrency-model)
- [Performance Optimizations](#performance-optimizations)
- [Output](#output)
- [Signal Handling](#signal-handling)
- [Fail-Fast Mode](#fail-fast-mode)

## Module Structure

The parallel executor is organized into focused modules:

- `executor/parallel.rs` - ParallelExecutor core logic
- `executor/output_handlers.rs` - What stream, file and TUI mode do with the output, and the results of all three
- `executor/output_writer.rs` - Thread that owns all writes of a run. At a terminal, it waits while a question is open
- `executor/line_buffer.rs` - Lines that arrive in parts
- `executor/host_output.rs` - Output of normal mode until it is shown, in memory and in a temporary file
- `executor/execution_strategy.rs` - Task spawning and progress bars
- `executor/connection_manager.rs` - SSH connection setup
- `executor/result_types.rs` - Result types
- `executor/mod.rs` - Public API exports

## Design Decisions

- Tokio-based async execution for maximum concurrency
- Semaphore-based concurrency limiting to prevent resource exhaustion
- Progress bar visualization using `indicatif`
- Streaming output collection for real-time feedback

## Concurrency Model

The executor uses a semaphore-based concurrency model to limit parallel execution:

```rust
let semaphore = Arc::new(Semaphore::new(max_parallel));
let tasks: Vec<JoinHandle<Result<ExecutionResult>>> = nodes
 .into_iter
 .map(|node| {
 let permit = semaphore.clone.acquire_owned;
 tokio::spawn(async move {
 let _permit = permit.await;
 execute_on_node(node, command).await
 })
 })
 .collect;
```

This approach ensures:
- Limited number of concurrent SSH connections
- Efficient resource utilization
- Prevention of connection exhaustion
- Configurable parallelism via CLI flags

## Performance Optimizations

- **Connection reuse within same node** (planned)
- **Buffered I/O for output collection** - Reduces syscall overhead
- **Early termination on critical failures** - Stops execution when failures occur

## Output

`OutputWriter` is a `std::thread` that writes to standard output and error, fed by one bounded queue (64 pieces of at most 64 KiB) for all hosts, so the order stays. `execute_command` creates it and prints everything through it, from the header to the summary.

- A full queue makes the loop wait, then the channels of the hosts fill, and then the hosts wait. Nothing is dropped. Stream mode queues the output of one host before it looks at the next.
- The thread is never joined, because a write to a pipe that nobody reads never returns. `finish` waits for an answer from the thread instead, inside `CtrlC::wait_for`. The thread ends when the writer is dropped and the queue is empty. It writes to the file descriptors directly, since `exit` would flush the buffer of `std::io::stdout`.
- On `BrokenPipe` from standard output the thread ends (`WhenClosed::End`). The loop then returns `StdoutClosed`, `AbortOnDrop` aborts the tasks of the hosts, and `execute_command` exits with 141, or 255 for `bssh host command`. EIO from a terminal that is gone counts as `BrokenPipe`. File mode uses `WhenClosed::GoOn`, which only drops standard output, so that all files are written first. A closed standard error ends nothing. Other errors are reported once, and the exit code becomes 1.
- Messages about failed hosts go through the same queue. A task or the loop that wrote them itself would block while nobody reads standard error. Other diagnostics may still come from a task, so `utils::diagnostics` gives them to the thread `bssh-log`, unless they go to a file on disk, which is written directly. A writer waits until its line is written, which keeps the order, also with what is printed or asked afterwards. It waits in `block_in_place`, so the other tasks of its thread go on. The program turns this on in `main`. It is off for library users, because `block_in_place` panics in a `LocalSet`. A line that waits this way needs no other limit, because its writer waits with it.
- About 500 waiting messages take all threads of tokio, so `CtrlC` listens on the thread `bssh-signal` with a runtime of its own. A press ends all waits, and the lines stay queued, at most 16 MiB of them (`MAX_RELEASED_BYTES`). Further lines are dropped until there is room again, and then the log says how many are missing at that place. After the first press writers wait again. The second one gives the last message a fixed time and exits without the lines that are left. Any other exit writes the lines that Ctrl+C let go first, in an `atexit` handler. Lines whose tasks still wait are cut off with these tasks: they get 200 ms, because nobody may read them. When all hosts are done, `main` gives Ctrl+C its default action back, because the end of the runtime waits for such messages.
- The loop waits for `MultiNodeStreamManager::arrival`, for at most 50 ms, and then 1 ms for more output, so that many small chunks do not cause a look and a write each. The end of a task and parts of lines that are due are noticed by the regular look.
- Output that waits for a slow reader takes memory per host, so the hosts share a budget. The channels of all hosts hold 2048 chunks of up to 32 KB together (`channel_capacity`), from 16 to 128 for each. All hosts count, because the channel of one that is done stays full until somebody reads. The SSH library holds up to one receive window for each host that runs (`SshConnectionConfig::receive_window`). In stream mode there are 64 MB of them together, from 256 KB to 2 MB for each (more than 64 MB only with over 256 hosts at a time), so from 33 hosts at a time on, a single host whose answers take long is slower. The other modes take the output at once, and each host has 2 MB. Both are full when nobody takes from them, and then the server has to wait. 100 hosts need about 2 MB each. The TUI looks less often, so its channels hold up to 160 chunks, which is what one look takes, and those of all hosts 8192 together (`tui_channel_capacity`, at least 16 for each).
- `LineBuffer` holds the bytes after the last line break per host and stream, before decoding. It prints them when the line or the stream ends, after 200 ms without new bytes, at an age of one second, or at 1 MiB. New bytes are always added before these times are checked, so a loop that was blocked does not split a line. `RawStream` bypasses it.

### Normal Mode

Normal mode shows a host after all hosts are done, in their order. `HostOutput` keeps each stream of a host in a buffer. When it has more than 256 KB, the whole buffer goes to a temporary file (`TempFile`), and the stream remembers the place. The end always stays in memory, so small outputs need no file and no other thread.

- All hosts of a run share one file, so that the number of hosts does not matter for the limit of open files. Each write reserves its part first, and only full buffers are written, so the list of parts stays short.
- The file never has a name that stays: `O_TMPFILE` with `O_EXCL` on Linux, and a new file with a random name that is removed at once elsewhere or where the file system cannot do this. It has the mode 0600. The system frees it with the last descriptor, also after SIGKILL.
- The file may have 10 GB (`BSSH_MAX_TEMP_OUTPUT_MB`). That is enough for 100 MB from each of 100 hosts, and a command that prints without end stops before most disks are full. If there are several hosts, one gets a part only if all its parts together are not more than what is still free. So if it is the only one that prints without end, it stops at half, and the others share the rest. The same holds for the space that `fstatfs` reports as free, as the disk may have less than the limit.
- `TempFile` keeps one descriptor (`/dev/null`) until it creates the file, because the connections may have taken all others by then.
- `utils::fs::report_size_limit` gives SIGXFSZ a handler that does nothing, so a write beyond `ulimit -f` fails as on a full disk. A handler, unlike `SIG_IGN`, is not inherited by programs that bssh starts.
- After an error, the buffer goes back in front of what came later, `run_until` ends the remote command, and the host has an error instead of an exit status. What arrived is still shown. The run ends with 1 then, because the exit code strategies may look at other hosts only.
- `HostOutput` is outside of the work that `--timeout` and `--fail-fast` end, so nothing is lost with it.
- `exec.rs` prints it part by part. `OutputBox` indents and wraps lines that arrive in parts, so a line of any length needs no memory of its own. `OutputFormatter::format_node_output` uses it as well.

The library functions `ParallelExecutor::execute` and `Client::execute` return the output in their results, so they keep all of it in memory.

### File Mode

`host_result` turns the end of a task into the result for stream, file and TUI mode: any exit status is `Ok(CommandResult)`, and only a host without one has an error. `utils::output::OutputFiles` writes one set of files for file mode, while the output arrives. The loop writes the output of one host before it looks at the next, so hosts wait for a slow disk. It creates every file exclusively, so it neither replaces files nor follows links. The summary comes first and finds a number after the time that no other run uses. A file whose name is taken nevertheless gets a higher number. A header starts with the line `# Incomplete: end missing`, which has the length of the longest exit status. When the host has ended with a status and everything is written, a header of the same length replaces it, with blanks after the time. `utils::open_files::OpenFiles` closes a file then and reports an error of close(2), with which a network file system may tell that it has no room; the header says again that the end is missing. The connections need their descriptors first: `descriptors::beside_connections` tells how many files may stay open beside them, but at least one. If there are more, or if the system has no descriptor left, the file that was not used for the longest time is closed. For the next write it is opened again by its path, without following a link, and only if device and inode are still the same. Text of the server only appears in the reason of a failure, which `format_connection_error` escapes for all modes and files.

## Signal Handling

The executor supports two modes for handling Ctrl+C (SIGINT) signals during parallel execution.

### Default Mode (Two-Stage)

1. **First Ctrl+C**: Displays status (running/completed job counts)
2. **Second Ctrl+C** (within 1 second): Terminates all jobs immediately with exit code 130
3. **Time window reset**: If >1 second passes, next Ctrl+C restarts the sequence and shows status again
4. Provides users visibility into execution progress before termination

### Batch Mode (`--batch`)

- **Single Ctrl+C**: Immediately terminates all jobs with exit code 130
- Optimized for non-interactive environments (CI/CD, scripts)
- Compatible with pdsh `-b` option for tool compatibility

### Exit Code Handling

- **Normal completion**: Exit code determined by ExitCodeStrategy (MainRank/RequireAllSuccess/etc.)
- **Signal termination (Ctrl+C)**: Always exits with code 130 (standard SIGINT exit code)
- This ensures scripts can detect user interruption vs. command failure

### Implementation

`CtrlC` in `executor/ctrl_c.rs` listens for SIGINT and handles each press in one place, for `execute`, `upload_file`, `download_file`, `download_files`, `handle_stream_mode` and `handle_file_mode`:

- The first tokio listener replaces the default action of SIGINT for the rest of the process, and a listener does not see earlier signals. One listener is therefore created before the first host is contacted and kept until the operation is over.
- Work that may take long runs in `CtrlC::wait_for(work, &jobs)`, which polls one future to its end and handles presses meanwhile. Streaming and file mode pass the pause between two looks at the output.
- `Jobs` holds the abort handles of the tasks. They count finished hosts for the status line (a failed host counts as completed) and abort the rest.
- The public methods create their own listener. `upload` and `download` create one for the whole transfer in `src/commands/` and pass it to the `*_until_interrupted` variants, so it also covers the search for a pattern, the time between two files, and recursive directory downloads.
- Streaming and file mode take a limited amount of output per look (`NodeStream::poll`), so a host that never stops printing cannot keep them from `wait_for`. The limit is below the size of the buffers, so streaming mode, which empties them after each look, loses nothing. If output is left, the next look follows without the usual pause.
- The messages are written by a thread of their own, because standard error may be the same blocked pipe. The end of the process waits at most two seconds for the last one, which may be behind the output of the hosts.
- With one host, `CtrlC::listen_for_command` makes the first press end the run without a message, as with `ssh`.
- TUI mode has its own quit handling (q or Ctrl+C) and ignores the batch flag.

The `--batch` flag reaches the executor through `ExecuteCommandParams.batch`, `FileTransferParams.batch` and `ping_nodes_with_batch_mode`.

## File Transfers

`executor/transfer.rs` starts one task for each host, which holds one place of `--parallel` and one `TransferSession` (`ssh/tokio_client/transfer_session.rs`) until all files of the host are through.

- `TransferSession` logs in before its first step. A step is a closure that works in the SFTP session and does no harm if it runs twice: creating the directories, one file, reading one remote directory, or setting the final modes.
- An answer of the server with an error, or a local error, concerns only this step. For other errors, the session looks whether the server still answers. If not, it opens a new SFTP session on the same connection, or else logs in again, once for each host and command. The interrupted step runs again, except after a time limit on a connection that works.
- The second connection must reach the same server, or the files of one host could end up on two. `SshConnectionConfig::same_server` has the address of a direct connection and the host key of the first one. The name is not resolved again, bssh asks only for a host key of this type, and another key ends the connection before the login. The same key at another address is no proof: machines that were installed from one image often share it.
- The SFTP requests have no time limit, because the last of 64 requests can take long on a slow connection. Instead, `while_answered` watches each step. After 10 seconds without a byte from the server, it sends a request on the SSH level. Without an answer within 30 seconds, the connection is lost (`NoAnswer::AtAll`). Otherwise the step may go on until 5 minutes have passed without 32 KB of progress (`NoAnswer::ToStep`). `SftpClient` counts it: the content of files, and 32 KB for each other answer. Bytes that belong to no complete answer count only up to the size of the largest one, or a server could keep a transfer for ever with a byte now and then. After three such steps in a row, the host is given up, or a disk that hangs would take 5 minutes for each file. `SftpClient::patience` adds the time that a disk with 10 MB/s needs for the whole file when `fsync` and `close` follow an upload.
- `Attempts` tells a repeated upload what became of the first request to open the file. If it got no answer before the connection fell silent, the upload is not repeated: TCP or a jump host may still deliver the request, which would empty the file after the second upload. All other requests do no harm if they are late.
- The tasks get their places of `--parallel` in the order of the hosts. The first host of a download with a pattern is logged in already, and waits for nobody.
- The tasks send their results through a channel. `upload` and `download` in `src/commands/` show them in the order of the files or hosts, from a blocking thread, so that hosts go on and Ctrl+C works while nobody reads the output.
- All files that a command saves are in one `Created` list, with the number of the step that made them. A step that runs again may write its file again, and another step with the same file is an error.
- One file per host is in transfer at a time, with up to 64 requests in flight. At most 4 MB of the file are on their way (`MAX_AHEAD`), and thus in memory, which is enough for the 2 MB window of the SSH channel. A request of an upload holds what the server takes in about a second, from 32 KB to 255 KB. On a slow connection, the answer to a large one would take longer than bssh waits for a sign of the server.

## Fail-Fast Mode

The `--fail-fast` option enables immediate termination when any node fails. In
pdsh compatibility mode, the equivalent spelling is `-k`. This behavior is
useful for:
- Critical operations where partial execution is unacceptable
- Deployment scripts where all nodes must succeed
- Validation checks across clusters

### Implementation

It works in the same way in all output modes. The tasks of the hosts share a `FailFast` (`executor/fail_fast.rs`):

- `FailFast::acquire` waits for a place of `--parallel` and looks again whether a host has failed, and `FailFast::run` stores the first failure before the task gives its place back. After a failure, no other host starts. With `--parallel 1`, exactly one host runs if the first one fails.
- A host that is still connecting is dropped. A running command is ended by `ssh::command_stop::run_until`, which `--timeout` uses as well. A server lets a command without a terminal go on after its channel is closed, so `exchange` sends it SIGTERM, then after one second SIGKILL, and then closes the channel. Servers that do not support the `signal` request, such as sshd before OpenSSH 7.9, only get the end of the channel, and sshd refuses the request for forced commands.
- If the exit status of a command has arrived, it counts, also if a process that the command left behind keeps the channel open. That process is left alone.
- The other hosts have the error `Cancelled`. What had arrived is kept as for all other hosts, and `ParallelExecutor::execute` returns it as the context `ArrivedOutput`. They are shown and counted as cancelled in the summary, the files of `--output-dir` and the TUI.

### Integration with Other Flags

The fail-fast mode integrates with:
- Exit code: the status of the host that failed first, also if it is not the main rank. With `--require-all-success` it is 1, and with `--any-failure` the largest status of the hosts that were not cancelled
- `--parallel N`: Cancels pending tasks waiting in the semaphore queue

---

**Related Documentation:**
- [CLI Interface](./cli-interface.md)
- [SSH Client](./ssh-client.md)
- [Exit Code Strategy](./exit-code-strategy.md)
- [Main Architecture](../../ARCHITECTURE.md)
