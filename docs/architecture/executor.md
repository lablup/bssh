# Parallel Executor Architecture

[← Back to Main Architecture](../../ARCHITECTURE.md)

## Table of Contents
- [Module Structure](#module-structure)
- [Design Decisions](#design-decisions)
- [Concurrency Model](#concurrency-model)
- [Performance Optimizations](#performance-optimizations)
- [Signal Handling](#signal-handling)
- [Fail-Fast Mode](#fail-fast-mode)

## Module Structure

The parallel executor is organized into focused modules:

- `executor/parallel.rs` - ParallelExecutor core logic (412 lines)
- `executor/execution_strategy.rs` - Task spawning and progress bars (257 lines)
- `executor/connection_manager.rs` - SSH connection setup (168 lines)
- `executor/result_types.rs` - Result types (119 lines)
- `executor/mod.rs` - Public API exports (25 lines)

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
- The public methods create their own listener. `upload` and `download` create one for the whole transfer in `src/commands/` and pass it to the `*_until_interrupted` variants, so it also covers `mkdir -p`, `test -d`, the resolution of a pattern, the time between two files, and recursive directory downloads.
- Streaming and file mode take a limited amount of output per look (`NodeStream::poll`), so a host that never stops printing cannot keep them from `wait_for`. The limit is below the size of the buffers, so streaming mode, which empties them after each look, loses nothing. If output is left, the next look follows without the usual pause.
- TUI mode has its own quit handling (q or Ctrl+C) and ignores the batch flag. Fail-fast execution without streaming installs no listener, so Ctrl+C ends the process directly.

The `--batch` flag reaches the executor through `ExecuteCommandParams.batch`, `FileTransferParams.batch` and `ping_nodes_with_batch_mode`.

## Fail-Fast Mode

The `--fail-fast` option enables immediate termination when any node fails. In
pdsh compatibility mode, the equivalent spelling is `-k`. This behavior is
useful for:
- Critical operations where partial execution is unacceptable
- Deployment scripts where all nodes must succeed
- Validation checks across clusters

### Implementation

Implementation uses cancellation signaling via `tokio::sync::watch`:

```rust
// Cancellation signaling via tokio::sync::watch
let (cancel_tx, cancel_rx) = watch::channel(false);

// Task selection with cancellation check
tokio::select! {
 biased; // Prioritize cancellation check
 _ = cancel_rx.changed => {
 // Task cancelled due to fail-fast
 return Err(anyhow!("Execution cancelled due to fail-fast"));
 }
 permit = semaphore.acquire => {
 // Execute task normally
 }
}
```

### Integration with Other Flags

The fail-fast mode integrates with:
- `--require-all-success`: Both require all nodes to succeed, but fail-fast stops early
- `--check-all-nodes`: Fail-fast stops early, check-all-nodes affects final exit code
- `--parallel N`: Cancels pending tasks waiting in the semaphore queue

---

**Related Documentation:**
- [CLI Interface](./cli-interface.md)
- [SSH Client](./ssh-client.md)
- [Exit Code Strategy](./exit-code-strategy.md)
- [Main Architecture](../../ARCHITECTURE.md)
