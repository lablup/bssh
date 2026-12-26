// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use anyhow::Result;
use std::path::Path;
use std::sync::Arc;

use crate::executor::{
    Execution, ExecutionResult, ExitCodeStrategy, HostOutput, Jobs, OutputMode, OutputWriter,
    ParallelExecutor, RankDetector, StdoutClosed, StoreError, WhenClosed, wait_for,
};
use crate::node::Node;
use crate::security::{Password, SudoPassword};
use crate::ssh::tokio_client::{Error as SshError, SshConnectionConfigResolver};
use crate::ssh::{CliTtyMode, SshConfig};
use crate::ui::{OutputBox, OutputFormatter};
use crate::utils::interruption;

pub struct ExecuteCommandParams<'a> {
    pub nodes: Vec<Node>,
    pub command: &'a str,
    pub max_parallel: usize,
    pub key_path: Option<&'a Path>,
    pub use_agent: bool,
    pub use_password: bool,
    /// Pre-collected SSH password collected once by the dispatcher and shared
    /// (via `Arc::clone`) with every per-node SSH connection task. When
    /// `use_password` is `true`, this should be `Some(_)`.
    pub ssh_password: Option<Arc<Password>>,
    #[cfg(target_os = "macos")]
    pub use_keychain: bool,
    pub output_dir: Option<&'a Path>,
    pub stream: bool,
    pub no_prefix: bool,
    /// Print only what the hosts print, and errors.
    pub quiet: bool,
    /// Print as pdsh does.
    pub pdsh: bool,
    pub byte_transparent: bool,
    pub timeout: Option<u64>,
    pub connect_timeout: Option<u64>,
    /// Explicit CLI jump-host override. ssh_config and YAML fallbacks remain
    /// in `ssh_connection_config_resolver` so their precedence is preserved.
    pub jump_hosts: Option<&'a str>,
    pub require_all_success: bool,
    pub check_all_nodes: bool,
    /// Return the largest exit code of all nodes.
    pub any_failure: bool,
    pub sudo_password: Option<Arc<SudoPassword>>,
    pub batch: bool,
    pub fail_fast: bool,
    pub ssh_config: Option<&'a SshConfig>,
    pub tty_mode: CliTtyMode,
    /// Per-host SSH connection configuration resolver.
    pub ssh_connection_config_resolver: SshConnectionConfigResolver,
}

/// Without a command, each host has its own one.
pub(crate) fn shown_command(command: &str) -> &str {
    if command.is_empty() {
        "RemoteCommand of ssh_config"
    } else {
        command
    }
}

const SSH_CLIENT_FAILURE_EXIT_CODE: i32 = 255;

pub(crate) fn is_ssh_client_failure(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<SshError>()
            .is_some_and(SshError::is_ssh_client_failure)
    })
}

fn calculate_execution_exit_code(
    results: &[ExecutionResult],
    main_idx: Option<usize>,
    strategy: ExitCodeStrategy,
    ssh_single_destination: bool,
) -> i32 {
    if ssh_single_destination {
        return results
            .first()
            .map(|result| match &result.result {
                Ok(_) => result.get_exit_code(),
                Err(error) if is_ssh_client_failure(error) => SSH_CLIENT_FAILURE_EXIT_CODE,
                Err(_) => result.get_exit_code(),
            })
            .unwrap_or(SSH_CLIENT_FAILURE_EXIT_CODE);
    }

    strategy.calculate(results, main_idx)
}

/// Hosts that were cancelled because of the failure at `index` say nothing about
/// the command, so the main rank does not count.
fn fail_fast_exit_code(
    results: &[ExecutionResult],
    index: usize,
    strategy: ExitCodeStrategy,
) -> i32 {
    match strategy {
        // Failures at the same time count, as without `--fail-fast`.
        ExitCodeStrategy::LargestExitCode => strategy.calculate(results, None),
        ExitCodeStrategy::RequireAllSuccess => 1,
        ExitCodeStrategy::MainRank | ExitCodeStrategy::MainRankWithFailureCheck => {
            strategy.calculate(results, Some(index))
        }
    }
}

/// Execute a command on all nodes and print or save the output.
///
/// Ends the process unless the exit code is 0, also when nobody reads standard
/// output anymore.
pub async fn execute_command(params: ExecuteCommandParams<'_>) -> Result<()> {
    let output_mode = if params.byte_transparent && params.output_dir.is_none() {
        OutputMode::raw_stream()
    } else if params.pdsh {
        OutputMode::Pdsh {
            no_prefix: params.no_prefix,
        }
    } else {
        OutputMode::from_args_with_no_prefix(
            params.stream,
            params.output_dir.map(|p| p.to_path_buf()),
            params.no_prefix,
        )
    };

    match execute_in_mode(params, &output_mode).await {
        Ok(0) => Ok(()),
        Ok(exit_code) => std::process::exit(interruption::exit_code(process_exit_code(
            exit_code,
            &output_mode,
        ))),
        // Without a message, as programs that SIGPIPE ends. It wins over the
        // exit code strategies, since results may be missing.
        Err(error) if error.is::<StdoutClosed>() => {
            std::process::exit(stdout_closed_exit_code(&output_mode))
        }
        Err(error) => Err(error),
    }
}

/// The system keeps only the lowest 8 bits, and hosts may send larger numbers.
/// A failure must not become a success that way.
#[must_use]
pub fn keep_failure(exit_code: i32) -> i32 {
    let looks_like_success = exit_code != 0 && exit_code & 0xff == 0;
    if looks_like_success { 1 } else { exit_code }
}

/// `bssh host command` returns what OpenSSH does.
fn process_exit_code(exit_code: i32, output_mode: &OutputMode) -> i32 {
    if output_mode.is_raw_stream() {
        exit_code
    } else {
        keep_failure(exit_code)
    }
}

/// `bssh host command` ends as OpenSSH does.
fn stdout_closed_exit_code(output_mode: &OutputMode) -> i32 {
    if output_mode.is_raw_stream() {
        SSH_CLIENT_FAILURE_EXIT_CODE
    } else {
        crate::utils::stdout::CLOSED_EXIT_CODE
    }
}

/// [`OutputFormatter::format_node_output`] for an output that may be too large for
/// the memory. If a part of it is missing, the run fails, whichever host it is.
async fn print_host(
    output: &OutputWriter,
    result: &ExecutionResult,
    mut printed: HostOutput,
) -> Result<()> {
    let mut text = OutputFormatter::format_node_start(result).into_bytes();
    let mut read_error = None;
    for is_error in [false, true] {
        if is_error {
            if !printed.has_stderr() {
                continue;
            }
            text.extend(OutputFormatter::format_stderr_title(result).into_bytes());
        }
        let mut rows = OutputBox::new(is_error);
        loop {
            let part = match is_error {
                false => printed.next_stdout().await,
                true => printed.next_stderr().await,
            };
            match part {
                Ok(Some(part)) => rows.push(&part, &mut text),
                Ok(None) => break,
                Err(error) => {
                    read_error.get_or_insert(error);
                    break;
                }
            }
            output.stdout(std::mem::take(&mut text)).await?;
        }
        rows.finish(&mut text);
    }
    text.extend(OutputFormatter::format_node_end(result).into_bytes());
    output.stdout(text).await?;
    if result.result.as_ref().is_err_and(StoreError::is_cause_of) {
        output.set_failed();
    }
    if let Some(error) = read_error {
        output.set_failed();
        let message = format!(
            "Error: The output of {} is incomplete, because its temporary file cannot be read: \
             {error:#}",
            result.node
        );
        output.diagnostic(message).await?;
    }
    Ok(())
}

/// Returns the exit code, or [`StdoutClosed`] as an error.
async fn execute_in_mode(
    params: ExecuteCommandParams<'_>,
    output_mode: &OutputMode,
) -> Result<i32> {
    let output = OutputWriter::new(WhenClosed::of(output_mode))?;
    let has_summary = !params.byte_transparent && !params.quiet && !output_mode.is_pdsh();
    if has_summary {
        let header = OutputFormatter::format_command_header(
            shown_command(params.command),
            params.nodes.len(),
        );
        output.stdout(format!("{header}\n")).await?;
        // Ctrl+C still has its default action here.
        match output.finish().await {
            // The files are still wanted.
            Err(error) if output_mode.is_file() && error.is::<StdoutClosed>() => {}
            result => result?,
        }
    }

    // Save nodes for later use (before moving into executor)
    let nodes_for_rank_detection = params.nodes.clone();

    let key_path = params.key_path.map(|p| p.to_string_lossy().to_string());
    let executor = ParallelExecutor::new_with_all_options(
        params.nodes,
        params.max_parallel,
        key_path,
        None,
        params.use_agent,
        params.use_password,
    )
    .with_timeout(params.timeout)
    .with_connect_timeout(params.connect_timeout)
    .with_jump_hosts(params.jump_hosts.map(|s| s.to_string()))
    .with_sudo_password(params.sudo_password)
    .with_ssh_password(params.ssh_password)
    .with_batch_mode(params.batch)
    .with_fail_fast(params.fail_fast)
    .with_quiet(params.quiet)
    .with_ssh_config(params.ssh_config.cloned())
    .with_tty_mode(params.tty_mode)
    .with_ssh_connection_config_resolver(params.ssh_connection_config_resolver);

    // Set keychain usage if on macOS
    #[cfg(target_os = "macos")]
    let executor = executor.with_keychain(params.use_keychain);

    let mut ctrl_c = None;
    let Execution {
        results,
        outputs,
        first_failure,
    } = executor
        .execute_with_output(params.command, output_mode, &output, &mut ctrl_c)
        .await?;

    let jobs = Jobs::in_sequence("jobs", 0, results.len());
    let print = async {
        // The other modes have printed or saved the output.
        if output_mode.is_normal() {
            for (result, printed) in results.iter().zip(outputs) {
                print_host(&output, result, printed).await?;
            }
        }
        if has_summary {
            let success_count = results.iter().filter(|r| r.is_success()).count();
            let cancelled_count = results.iter().filter(|r| r.is_cancelled()).count();
            let failed_count = results.len() - success_count - cancelled_count;
            let summary = OutputFormatter::format_run_summary(
                results.len(),
                success_count,
                failed_count,
                cancelled_count,
            );
            output.stdout(format!("{summary}\n")).await?;
        }
        output.finish().await
    };
    wait_for(&mut ctrl_c, print, &jobs).await?;
    if output.has_failed() {
        // Already reported. The output is incomplete, whatever the hosts say.
        return Ok(1);
    }

    // Determine exit code strategy from CLI flags
    let strategy = if params.require_all_success {
        ExitCodeStrategy::RequireAllSuccess
    } else if params.check_all_nodes {
        ExitCodeStrategy::MainRankWithFailureCheck
    } else if params.any_failure {
        ExitCodeStrategy::LargestExitCode
    } else {
        ExitCodeStrategy::MainRank // Default in v1.2.0+
    };

    if let Some(index) = first_failure {
        return Ok(fail_fast_exit_code(&results, index, strategy));
    }

    // Identify main rank
    let main_idx = RankDetector::identify_main_rank(&nodes_for_rank_detection);

    // OpenSSH reserves 255 for client-side failures. Apply that contract only
    // to the byte-transparent, single-destination SSH mode; multi-host bssh
    // aggregation keeps its existing ExitCodeStrategy behavior.
    Ok(calculate_execution_exit_code(
        &results,
        main_idx,
        strategy,
        params.byte_transparent && nodes_for_rank_detection.len() == 1,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::client::CommandResult;
    use anyhow::anyhow;

    fn result(result: Result<CommandResult>) -> ExecutionResult {
        ExecutionResult {
            node: Node::new("host".to_string(), 22, "user".to_string()),
            result,
            is_main_rank: true,
        }
    }

    fn remote_status(status: u32) -> ExecutionResult {
        result(Ok(CommandResult {
            host: "host".to_string(),
            output: Vec::new(),
            stderr: Vec::new(),
            exit_status: status,
        }))
    }

    #[test]
    fn ssh_single_destination_client_failure_exits_255() {
        let results = [result(Err(anyhow::Error::new(SshError::TcpConnect {
            host: "host".to_string(),
            port: 22,
            source: std::io::Error::from_raw_os_error(libc::ECONNREFUSED),
        })))];

        assert_eq!(
            calculate_execution_exit_code(&results, Some(0), ExitCodeStrategy::MainRank, true,),
            255
        );

        let timeout = [result(Err(anyhow::Error::new(
            SshError::ConnectionTimeout {
                host: "host".to_string(),
                port: 22,
                seconds: 1,
                stage: "banner exchange",
            },
        )))];
        assert_eq!(
            calculate_execution_exit_code(&timeout, Some(0), ExitCodeStrategy::MainRank, true,),
            255
        );
    }

    #[test]
    fn a_closed_stdout_ends_only_the_ssh_mode_as_openssh_does() {
        let file = OutputMode::File {
            path: "output".into(),
            no_prefix: false,
        };
        let stream = OutputMode::Stream { no_prefix: false };
        for mode in [OutputMode::Normal, stream, file] {
            assert_eq!(stdout_closed_exit_code(&mode), 141, "{mode:?}");
        }
        assert_eq!(stdout_closed_exit_code(&OutputMode::RawStream), 255);
    }

    #[test]
    fn a_large_exit_status_does_not_become_a_success() {
        let stream = OutputMode::Stream { no_prefix: false };
        for (code, expected) in [(0, 0), (42, 42), (255, 255), (256, 1), (257, 257)] {
            assert_eq!(process_exit_code(code, &OutputMode::Normal), expected);
            assert_eq!(process_exit_code(code, &stream), expected);
            assert_eq!(process_exit_code(code, &OutputMode::RawStream), code);
        }
    }

    #[test]
    fn ssh_single_destination_preserves_remote_status() {
        for status in [0, 42, 255] {
            assert_eq!(
                calculate_execution_exit_code(
                    &[remote_status(status)],
                    Some(0),
                    ExitCodeStrategy::MainRank,
                    true,
                ),
                status as i32
            );
        }
    }

    #[test]
    fn ssh_single_destination_local_error_keeps_generic_status() {
        let results = [result(Err(anyhow!("local validation failed")))];

        assert_eq!(
            calculate_execution_exit_code(&results, Some(0), ExitCodeStrategy::MainRank, true,),
            1
        );
    }

    #[test]
    fn multi_host_connection_error_keeps_existing_aggregation_status() {
        let results = [result(Err(anyhow!("connection refused")))];

        assert_eq!(
            calculate_execution_exit_code(&results, Some(0), ExitCodeStrategy::MainRank, false,),
            1
        );
    }
}
