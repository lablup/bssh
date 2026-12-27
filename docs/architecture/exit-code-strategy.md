# Exit Code Strategy Architecture

[← Back to Main Architecture](../../ARCHITECTURE.md)

## Table of Contents
- [Overview](#overview)
- [Design Rationale](#design-rationale)
- [Main Rank Detection](#main-rank-detection)
- [Exit Code Strategies](#exit-code-strategies)
- [Strategy Comparison](#strategy-comparison)
- [The ping Contract](#the-ping-contract)
- [Implementation Details](#implementation-details)
- [Migration Guide](#migration-guide)

## Overview

The exit code strategy system determines how bssh reports success or failure when executing commands across multiple nodes.

**Breaking Change**: The default exit code behavior matches standard MPI tools (mpirun, srun, mpiexec). This improves compatibility with distributed computing workflows and enables better error diagnostics.

**Old Behavior**:
- Returns exit code 0 only if **all nodes** succeeded
- Returns exit code 1 if **any node** failed (discarding actual exit codes)

**New Behavior**:
- Returns the **main rank's exit code** by default (matching MPI standard)
- Preserves actual exit codes (139=SIGSEGV, 137=OOM, 124=timeout, etc.)
- Use `--require-all-success` flag for old behavior

## Design Rationale

### Why MainRank is Default

1. **MPI Standard Compliance**: All standard MPI tools (mpirun, srun, mpiexec) return rank 0's exit code
2. **Better Diagnostics**: Actual exit codes preserved for debugging (segfault, OOM, timeout)
3. **CI/CD Integration**: Exit-code-based decisions work naturally
4. **Information Preservation**: No loss of error details
5. **Industry Practice**: Aligns with HPC and distributed computing conventions

### Use Case Alignment

- **90% of use cases**: MPI workloads, distributed computing, CI/CD
- **10% of use cases**: Health checks, monitoring (use `--require-all-success`)

## Main Rank Detection

The system identifies the "main rank" (rank 0) using hierarchical fallback:

```rust
pub fn identify_main_rank(nodes: &[Node]) -> Option<usize> {
 // 1. Check Backend.AI CLUSTER_ROLE environment variable
 if env::var("BACKENDAI_CLUSTER_ROLE").ok == Some("main".to_string) {
 // Try to match by hostname
 if let Ok(host) = env::var("BACKENDAI_CLUSTER_HOST") {
 if let Some(idx) = nodes.iter.position(|n| n.host == host) {
 return Some(idx);
 }
 }
 }

 // 2. The main container of the session, seen from another one
 if env::var_os("BACKENDAI_CLUSTER_HOSTS").is_some {
 if let Some(idx) = nodes.iter.position(|n| n.host == "main1") {
 return Some(idx);
 }
 }

 // 3. Fallback: First node is main rank (standard convention)
 if !nodes.is_empty {
 Some(0)
 } else {
 None
 }
}
```

**Detection Priority**:
1. `BACKENDAI_CLUSTER_ROLE=main` + `BACKENDAI_CLUSTER_HOST` match
2. In another container of a Backend.AI session, the node `main1`
3. First node in the node list (index 0)

`BACKENDAI_CLUSTER_ROLE` and `BACKENDAI_CLUSTER_HOST` describe the container that bssh runs in, so in a container with another role they do not name the main rank. Backend.AI names each container after its role and its number in this role, and a session has one container with the role `main`. The place of `main1` in `BACKENDAI_CLUSTER_HOSTS` is not fixed.

**Backend.AI Integration**: Automatic detection in multi-node sessions without configuration.

## Exit Code Strategies

Four strategies are available to handle different scenarios:

### 1. MainRank (Default)

**Behavior**: Returns the main rank's actual exit code.

**Use Cases**:
- MPI workloads and distributed computing
- CI/CD pipelines requiring exit code inspection
- Shell scripts with error handling logic
- When debugging requires specific exit codes

**Example**:
```bash
bssh --cluster production "mpirun -n 16 ./simulation"
EXIT_CODE=$?

case $EXIT_CODE in
 0) echo "Success!"; deploy_results ;;
 139) echo "Segfault!"; collect_core_dump ;;
 137) echo "OOM!"; retry_with_more_memory ;;
 124) echo "Timeout!"; extend_time_limit ;;
 *) echo "Failed: $EXIT_CODE"; exit $EXIT_CODE ;;
esac
```

**Implementation**:
```rust
ExitCodeStrategy::MainRank => {
 main_idx
 .and_then(|i| results.get(i))
 .map(|r| r.get_exit_code)
 .unwrap_or(1) // No main rank identified → failure
}
```

### 2. RequireAllSuccess

**Behavior**: Returns 0 only if all nodes succeeded, 1 otherwise.

**CLI Flag**: `--require-all-success`

**Use Cases**:
- Health checks and monitoring
- Cluster validation
- When any failure should be treated equally
- Legacy scripts requiring old behavior

**Example**:
```bash
bssh --require-all-success --cluster production "disk-check"
if [ $? -ne 0 ]; then
 alert_ops "Node failure detected"
fi
```

**Implementation**:
```rust
ExitCodeStrategy::RequireAllSuccess => {
 if results.iter.any(|r| !r.is_success) {
 1
 } else {
 0
 }
}
```

### 3. MainRankWithFailureCheck (Hybrid Mode)

**Behavior**: Returns main rank's exit code if non-zero, or 1 if main succeeded but others failed.

**CLI Flag**: `--check-all-nodes`

**Use Cases**:
- Production deployments requiring both diagnostics and completeness
- When you need detailed error codes but also want to catch failures on any node

**Example**:
```bash
bssh --check-all-nodes --cluster production "mpirun ./program"
# Main failed → main's exit code
# Main OK + others failed → 1
# All OK → 0
```

**Implementation**:
```rust
ExitCodeStrategy::MainRankWithFailureCheck => {
 let main_code = main_idx
 .and_then(|i| results.get(i))
 .map(|r| r.get_exit_code)
 .unwrap_or(0);

 let other_failed = results.iter
 .enumerate
 .any(|(i, r)| Some(i) != main_idx && !r.is_success);

 if main_code != 0 {
 main_code // Main failed → return its code
 } else if other_failed {
 1 // Main OK but others failed → 1
 } else {
 0 // All OK
 }
}
```

### 4. LargestExitCode

**Behavior**: Returns the largest exit code of all nodes. A node without an exit status, such as one that could not be reached, counts as 1. The system keeps only the lowest 8 bits of an exit code, so a node that returns a larger number counts with these, or as 1 if they are all 0.

**CLI Flag**: `--any-failure`, or `-S` in pdsh mode. It conflicts with the other two flags.

**Use Cases**:
- Scripts written for `pdsh -S`
- Finding the worst failure of build and test runs

**Implementation**:
```rust
ExitCodeStrategy::LargestExitCode => {
 results
 .iter
 .map(ExecutionResult::get_exit_code)
 .max_by_key(|code| match code { 0 => 0, code => (code & 0xff).max(1) })
 .unwrap_or(1)
}
```

## Strategy Comparison

| Scenario | Main Exit | Other Exits | MainRank | RequireAllSuccess | MainRankWithFailureCheck | LargestExitCode |
|----------|-----------|-------------|----------|-------------------|--------------------------|-----------------|
| All success | 0 | 0,0,0 | 0 | 0 | 0 | 0 |
| Main failed | 139 (SIGSEGV) | 0,0,0 | **139** | 1 | **139** | **139** |
| Other failed | 0 | 3,2,0 | **0** | 1 | 1 | **3** |
| All failed | 1 | 1,1,1 | 1 | 1 | 1 | 1 |
| Main timeout | 124 | 0,0,0 | **124** | 1 | **124** | **124** |
| Main OOM | 137 | 0,0,0 | **137** | 1 | **137** | **137** |

**Bold** values show where strategies differ.

A command that `--timeout` ended has the status 124, and a host that could not be reached has 1. If `--fail-fast` ended the run, the host that failed first takes the place of the main rank, and cancelled hosts do not count.

## The ping Contract

`bssh ping` does not use `ExitCodeStrategy` directly, because it runs no user command whose status could be forwarded. `MainRank` is therefore meaningless for it. Instead it reuses the `RequireAllSuccess` semantics for the 0/1 boundary (a health check is green only when every host is green) and adds one value it generates itself as a bssh-level signal: 255. The exec path can still report 255, but only when the default `MainRank` strategy forwards that exact status from a remote command.

| Scenario | Exit code |
|----------|-----------|
| Every targeted host connected and authenticated | 0 |
| At least one host reachable, at least one failed | 1 |
| No host succeeded | 255 |
| bssh failed before attempting any connection (config load failure, no host resolved) | 255 |

**Why 255**: OpenSSH reserves 255 for "ssh itself encountered an error" as opposed to a status forwarded from the remote command. Since ping has no remote command, every total failure is by definition an ssh-level failure. The split lets a caller distinguish a partially degraded cluster (1) from one it could not reach at all, or could not even start against (255).

**Implementation**: `src/commands/ping.rs` returns a `PingOutcome { total, succeeded, failed }` instead of `Result<()>`, and `PingOutcome::exit_code()` applies the table above:

```rust
pub fn exit_code(&self) -> i32 {
    if self.succeeded == 0 {
        PING_SSH_LEVEL_FAILURE // 255, including an empty host list
    } else if self.failed > 0 {
        1 // RequireAllSuccess: any failure is a failure
    } else {
        0
    }
}
```

A unit test asserts that `PingOutcome::exit_code()` equals `ExitCodeStrategy::RequireAllSuccess.calculate()` for every case where at least one host answered, so the two cannot drift apart.

**Error propagation**: an `Err` returned from the ping path is a hard failure raised before any per-host tally exists, so it maps to 255 rather than to the 1 that means "some hosts answered and some did not". `main::map_hard_failure` applies that mapping on the ping path only; every other subcommand keeps the default, where returning `Err` from `main` prints the chain and exits 1. Command-line usage errors are rejected by clap before this contract applies and keep clap's own exit code 2, as they do for every subcommand.

**Exit code plumbing**: `dispatch_command` returns `Result<i32>` and `main::dispatch_and_exit` is the single place that turns a nonzero command-level code into the process exit status. The `exec` path predates this and still calls `std::process::exit` itself from `src/commands/exec.rs` after applying its `ExitCodeStrategy`.

## Interactive Sessions

The strategies are for commands. The exit code of `bssh interactive` describes the session:

| Session | Exit code |
|---------|-----------|
| Several hosts, and the user leaves with `exit` or Ctrl+D | 0. The user has seen how each command ended. Without a terminal, bssh first waits for the end of the remote shells, and their status counts as in the next row |
| Several hosts, and all remote shells have ended | That of the main rank (see [Main Rank Detection](#main-rank-detection)) among the connected hosts, 255 if a signal ended its shell or its connection was lost |
| One host | That of the remote shell, 255 if a signal ended it. With redirected input, bssh waits for its end after the end of the input |
| No host can be connected, or all connections are lost | 255 |
| SIGINT from another program, or Ctrl+C at a question before the session | 130. Later, Ctrl+C at the terminal removes the line, or ends the remote shells at the second press |
| SIGTERM, SIGHUP or SIGQUIT ends the program | 143, 129 or 131 |
| The terminal is closed without a SIGHUP, or it is ignored | 255 with one host, 141 with several |

A host that cannot be connected at the start is reported and changes nothing, as long as there is another one. Only with redirected input, the exit code is then 255 instead of 0, because nobody may have seen the report.

## Implementation Details

### File Structure

```
src/executor/
├── rank_detector.rs # Main rank identification
├── exit_strategy.rs # Exit code calculation strategies
├── result_types.rs # ExecutionResult with is_main_rank field
├── mod.rs # Re-exports RankDetector and ExitCodeStrategy
└── parallel.rs # Marks main rank in results

src/commands/
├── exec.rs # Applies exit strategy based on CLI flags
└── ping.rs # PingOutcome and the 0/1/255 ping contract

src/app/
└── dispatcher.rs # Returns the command-level exit code to main

src/
└── cli.rs # CLI flags: --require-all-success, --check-all-nodes
```

### ExecutionResult Enhancement

```rust
pub struct ExecutionResult {
 pub node: Node,
 pub result: Result<CommandResult>,
 pub is_main_rank: bool,
}

impl ExecutionResult {
 pub fn get_exit_code(&self) -> i32 {
 match &self.result {
 Ok(cmd_result) => cmd_result.exit_status as i32,
 Err(_) => 1, // Connection error → exit code 1
 }
 }
}
```

### Executor Integration

The `ParallelExecutor` automatically marks the main rank:

```rust
fn collect_results(&self, results: Vec<...>) -> Result<Vec<ExecutionResult>> {
 let mut execution_results = Vec::new;
 // ... collect results ...

 // Identify and mark the main rank
 if let Some(main_idx) = RankDetector::identify_main_rank(&self.nodes) {
 if let Some(main_result) = execution_results.get_mut(main_idx) {
 main_result.is_main_rank = true;
 }
 }

 Ok(execution_results)
}
```

### Command Integration

The `exec` command determines strategy from CLI flags:

```rust
let strategy = if params.require_all_success {
 ExitCodeStrategy::RequireAllSuccess
} else if params.check_all_nodes {
 ExitCodeStrategy::MainRankWithFailureCheck
} else if params.any_failure {
 ExitCodeStrategy::LargestExitCode
} else {
 ExitCodeStrategy::MainRank // Default
};

let main_idx = RankDetector::identify_main_rank(&nodes);
let exit_code = strategy.calculate(&results, main_idx);

if exit_code != 0 {
 std::process::exit(exit_code);
}
```

## Migration Guide

### For MPI Workloads (No Changes Needed)

```bash
# Before: Exit code discarded
bssh --cluster production "mpirun ./program"
# Returns: 1 (just "failed", no details)

# After: Exit code preserved
bssh --cluster production "mpirun ./program"
# Returns: 139 (SIGSEGV - immediate diagnosis!)

# ✅ No changes needed - behavior improved
```

### For Health Checks (Add Flag)

```bash
# Before: Implicit all-must-succeed
bssh --cluster production "health-check"

# After: Add --require-all-success flag
bssh --require-all-success --cluster production "health-check"

# ⚠️ Action required: Add flag to preserve behavior
```

### Performance Considerations

- **Zero Overhead**: Main rank detection is O(n) single pass
- **Strategy Selection**: Compile-time resolution via enum dispatch
- **No Allocations**: All calculations on stack
- **Minimal Latency**: <1μs added to exit path

### Security Considerations

- **Exit Code Range**: Limited to 0-255 (POSIX standard). Of a larger remote status the system keeps the lowest 8 bits. If they are 0, as for 256, `execute_command` exits with 1 so that a failure does not look like success, except for `bssh host command`, where OpenSSH exits with 0 as well
- **No Injection**: Exit codes are integers, not strings
- **Deterministic**: Same inputs → same output (no randomness)

---

**Related Documentation:**
- [Executor Architecture](./executor.md)
- [CLI Interface](./cli-interface.md)
- [Main Architecture](../../ARCHITECTURE.md)
