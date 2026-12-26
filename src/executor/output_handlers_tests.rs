//! The output modes with injected hosts, output and Ctrl+C. The real program is
//! checked by `tests/output_test.rs` and `tests/ctrl_c_test.rs`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};

use bytes::Bytes;
use tokio::sync::mpsc::Sender;

use super::super::ctrl_c::tests::{ends_the_process, injected};
use super::super::exit_strategy::ExitCodeStrategy;
use super::super::output_writer::tests::{Blocked, Recorder, closed};
use super::super::output_writer::{StdoutClosed, WhenClosed};
use super::super::stream_manager::CHANNEL;
use super::*;
use crate::ssh::tokio_client::CommandOutput;

const LIMIT: Duration = Duration::from_secs(10);

fn node(host: &str) -> Node {
    Node::new(host.to_string(), 22, "user".to_string())
}

/// An executor whose hosts are run by `add`, not by SSH.
struct Fixture {
    executor: ParallelExecutor,
    manager: MultiNodeStreamManager,
    tasks: Vec<HostTask>,
}

impl Fixture {
    fn new(hosts: &[&str]) -> Self {
        let nodes = hosts.iter().map(|host| node(host)).collect();
        Self {
            executor: ParallelExecutor::new(nodes, 10, None),
            manager: MultiNodeStreamManager::new(),
            tasks: Vec::new(),
        }
    }

    /// Run `host` for the next node, as the real tasks do.
    fn add<F>(&mut self, host: impl FnOnce(Sender<CommandOutput>) -> F)
    where
        F: Future<Output = Result<u32>> + Send + 'static,
    {
        let (sender, receiver) = tokio::sync::mpsc::channel(CHANNEL);
        let node = self.executor.nodes[self.tasks.len()].clone();
        self.manager.add_stream(node.clone(), receiver);
        let host = host(sender.clone());
        self.tasks.push(tokio::spawn(async move {
            let result = host.await;
            if let Ok(status) = &result {
                let _ = sender.send(CommandOutput::ExitCode(*status)).await;
            }
            (node, result)
        }));
    }

    async fn stream(
        mut self,
        output: &OutputWriter,
        ctrl_c: &mut CtrlC,
    ) -> Result<Vec<ExecutionResult>> {
        let _abort = AbortOnDrop::new(&self.tasks);
        self.executor
            .handle_stream_mode(
                &mut self.manager,
                self.tasks,
                LineStyle::Prefixed,
                &FailFast::new(false),
                output,
                ctrl_c,
            )
            .await
    }
}

fn stdout(text: &'static str) -> CommandOutput {
    CommandOutput::StdOut(Bytes::from_static(text.as_bytes()))
}

async fn pause(millis: u64) {
    tokio::time::sleep(Duration::from_millis(millis)).await;
}

async fn flood(sender: Sender<CommandOutput>) -> Result<u32> {
    let chunk = Bytes::from(vec![b'x'; 8000]);
    while sender
        .send(CommandOutput::StdOut(chunk.clone()))
        .await
        .is_ok()
    {}
    Ok(0)
}

/// Panics without the hook, which would write to the terminal.
fn panics<T>() -> T {
    std::panic::resume_unwind(Box::new("a defect"))
}

fn recorded() -> (OutputWriter, Recorder) {
    let sink = Recorder::default();
    let output = OutputWriter::with_sinks(WhenClosed::End, sink.clone(), sink.clone()).unwrap();
    (output, sink)
}

/// Neither mode waits for its hosts all the time, so a press may come while
/// they process output or sleep.
#[tokio::test]
async fn ctrl_c_is_heard_in_stream_and_file_mode_at_any_time() {
    for (is_file_mode, delay) in [(false, 0), (false, 120), (true, 0), (true, 120)] {
        let directory = tempfile::tempdir().unwrap();
        let output_dir = directory.path().to_path_buf();
        let operation = async move {
            let mut hosts = Fixture::new(&["host"]);
            // Runs until it is aborted, which Ctrl+C has to do.
            hosts.add(|_sender| std::future::pending());
            let (mut ctrl_c, key) = injected(true);
            tokio::spawn(async move {
                pause(delay).await;
                let _ = key.send(());
                std::future::pending::<()>().await;
            });
            let (output, _) = recorded();
            if is_file_mode {
                let Fixture {
                    executor,
                    mut manager,
                    tasks,
                } = hosts;
                let files = OutputFiles::create(&output_dir, "true", &executor.nodes, 2).await;
                let _ = executor
                    .handle_file_mode(
                        &mut manager,
                        tasks,
                        files,
                        &FailFast::new(false),
                        &output,
                        &mut ctrl_c,
                    )
                    .await;
            } else {
                let _ = hosts.stream(&output, &mut ctrl_c).await;
            }
        };
        assert!(ends_the_process(operation).await, "{is_file_mode} {delay}");
    }
}

/// While hosts print more than fits, and when only output is left.
#[tokio::test]
async fn ctrl_c_is_heard_while_nobody_reads_the_output() {
    for is_done in [false, true] {
        let operation = async move {
            let mut hosts = Fixture::new(&["host"]);
            if is_done {
                hosts.add(async |sender| {
                    sender.send(stdout("text\n")).await.unwrap();
                    Ok(0)
                });
            } else {
                hosts.add(flood);
            }
            let (_reader, paused) = mpsc::channel();
            let output =
                OutputWriter::with_sinks(WhenClosed::End, Blocked(paused), Recorder::default())
                    .unwrap();
            let (mut ctrl_c, key) = injected(true);
            let press = async {
                pause(300).await;
                key.send(()).unwrap();
                std::future::pending::<()>().await;
            };
            let work = async {
                hosts.stream(&output, &mut ctrl_c).await.unwrap();
                let jobs = Jobs::in_sequence("jobs", 0, 1);
                let _ = ctrl_c.wait_for(output.finish(), &jobs).await;
            };
            tokio::select! {
                () = press => {}
                () = work => {}
            }
        };
        assert!(ends_the_process(operation).await, "{is_done}");
    }
}

/// The parts are found by different looks.
#[tokio::test(start_paused = true)]
async fn a_line_in_two_parts_keeps_one_prefix_between_other_hosts() {
    let mut hosts = Fixture::new(&["a", "b"]);
    hosts.add(async |sender| {
        sender.send(stdout("par")).await?;
        sender
            .send(CommandOutput::StdErr(Bytes::from_static(b"\xe2\x82")))
            .await?;
        pause(150).await;
        sender.send(stdout("tial\n")).await?;
        sender
            .send(CommandOutput::StdErr(Bytes::from_static(b"\xac\n")))
            .await?;
        Ok(0)
    });
    hosts.add(async |sender| {
        pause(75).await;
        sender.send(stdout("between\n")).await?;
        pause(200).await;
        sender.send(stdout("last")).await?;
        Ok(0)
    });
    let (output, sink) = recorded();
    let (mut ctrl_c, _key) = injected(false);
    hosts.stream(&output, &mut ctrl_c).await.unwrap();
    output.finish().await.unwrap();
    assert_eq!(
        sink.text(),
        "[b] between\n[a] partial\n[a] \u{20ac}\n[b] last\n"
    );
}

#[tokio::test(start_paused = true)]
async fn a_prompt_appears_while_the_command_runs() {
    let (output, sink) = recorded();
    let mut hosts = Fixture::new(&["a"]);
    let shown = sink.clone();
    hosts.add(async move |sender| {
        sender.send(stdout("name: ")).await?;
        while !shown.text().contains("name: ") {
            pause(50).await;
        }
        sender.send(stdout("\nhello\n")).await?;
        Ok(0)
    });
    let (mut ctrl_c, _key) = injected(false);
    // The clock is paused, so this may take many short pauses.
    tokio::time::timeout(LIMIT * 100, hosts.stream(&output, &mut ctrl_c))
        .await
        .expect("the prompt does not appear")
        .unwrap();
    output.finish().await.unwrap();
    assert_eq!(sink.text(), "[a] name: \n[a] hello\n");
}

/// A pause of 50 ms after every full channel would take 40 times as long.
#[tokio::test(start_paused = true)]
async fn many_small_chunks_do_not_wait_for_the_next_regular_look() {
    const CHUNKS: usize = 100 * CHANNEL;
    let mut hosts = Fixture::new(&["a"]);
    hosts.add(async |sender| {
        for _ in 0..CHUNKS {
            sender.send(stdout("line\n")).await?;
        }
        Ok(0)
    });
    let (output, sink) = recorded();
    let (mut ctrl_c, _key) = injected(false);
    let start = Instant::now();
    hosts.stream(&output, &mut ctrl_c).await.unwrap();
    assert!(
        start.elapsed() < POLL_INTERVAL * 20,
        "{:?}",
        start.elapsed()
    );
    output.finish().await.unwrap();
    assert!(sink.text() == "[a] line\n".repeat(CHUNKS));
}

/// Counts the hosts that are still there.
struct Alive(Arc<AtomicUsize>);

impl Drop for Alive {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn a_closed_stdout_ends_all_hosts() {
    let mut hosts = Fixture::new(&["a", "b"]);
    let count = Arc::new(AtomicUsize::new(2));
    let (first, second) = (Alive(Arc::clone(&count)), Alive(Arc::clone(&count)));
    hosts.add(async move |sender| {
        let _alive = first;
        flood(sender).await
    });
    // Prints nothing and would run on.
    hosts.add(async move |_sender| {
        let _alive = second;
        std::future::pending().await
    });
    let output = OutputWriter::with_sinks(WhenClosed::End, closed(), Recorder::default()).unwrap();
    let (mut ctrl_c, _key) = injected(false);
    let result = tokio::time::timeout(LIMIT, hosts.stream(&output, &mut ctrl_c)).await;
    assert!(result.unwrap().unwrap_err().is::<StdoutClosed>());
    let ended = async {
        while count.load(Ordering::SeqCst) > 0 {
            pause(10).await;
        }
    };
    tokio::time::timeout(LIMIT, ended)
        .await
        .expect("hosts go on");
}

#[tokio::test]
async fn a_failed_host_is_reported_after_its_output() {
    let mut hosts = Fixture::new(&["a", "b"]);
    hosts.add(async |sender| {
        sender.send(stdout("text")).await?;
        anyhow::bail!("the connection broke")
    });
    hosts.add(async |_sender| panics());
    let (output, sink) = recorded();
    let (mut ctrl_c, _key) = injected(false);
    let results = hosts.stream(&output, &mut ctrl_c).await.unwrap();
    output.finish().await.unwrap();
    assert_eq!(sink.text(), "[a] text\n");
    let errors: Vec<_> = results
        .into_iter()
        .map(|result| result.result.unwrap_err().to_string())
        .collect();
    assert_eq!(errors[0], "the connection broke");
    assert!(errors[1].starts_with("Task execution failed"), "{errors:?}");
}

#[tokio::test]
async fn file_mode_keeps_the_output_of_a_host_that_failed() {
    let mut hosts = Fixture::new(&["a"]);
    hosts.add(async |sender| {
        sender.send(stdout("text")).await?;
        anyhow::bail!("the connection broke")
    });
    let directory = tempfile::tempdir().unwrap();
    let (output, _) = recorded();
    let (mut ctrl_c, _key) = injected(false);
    let files = OutputFiles::create(directory.path(), "true", &hosts.executor.nodes, 2).await;
    let results = hosts
        .executor
        .handle_file_mode(
            &mut hosts.manager,
            hosts.tasks,
            files,
            &FailFast::new(false),
            &output,
            &mut ctrl_c,
        )
        .await
        .unwrap();
    assert!(results[0].result.is_err());
    let mut saved: Vec<_> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    saved.sort();
    let kinds: Vec<_> = saved.iter().map(|path| path.extension().unwrap()).collect();
    assert_eq!(kinds, ["error", "stdout", "txt"]);
    let content = std::fs::read_to_string(&saved[1]).unwrap();
    assert!(content.ends_with("\n\ntext"), "{content}");
}

/// How a host may end.
#[derive(Clone, Copy, Debug)]
enum End {
    Status(u32),
    Unreachable,
    Panic,
}

fn hosts_that(ends: [End; 2]) -> Fixture {
    let mut hosts = Fixture::new(&["a", "b"]);
    for end in ends {
        hosts.add(async move |sender| match end {
            End::Status(status) => {
                sender.send(stdout("text\n")).await?;
                Ok(status)
            }
            End::Unreachable => anyhow::bail!("unreachable"),
            End::Panic => panics(),
        });
    }
    hosts
}

#[tokio::test]
async fn all_modes_have_the_same_exit_codes() {
    let ends = [
        End::Status(0),
        End::Status(42),
        End::Unreachable,
        End::Panic,
    ];
    let strategies = [
        ExitCodeStrategy::MainRank,
        ExitCodeStrategy::RequireAllSuccess,
        ExitCodeStrategy::MainRankWithFailureCheck,
    ];
    for first in ends {
        for second in ends {
            let (mut ctrl_c, _key) = injected(false);
            let (output, _) = recorded();
            let hosts = hosts_that([first, second]);
            let stream = hosts.stream(&output, &mut ctrl_c).await.unwrap();

            let directory = tempfile::tempdir().unwrap();
            let mut hosts = hosts_that([first, second]);
            let files =
                OutputFiles::create(directory.path(), "true", &hosts.executor.nodes, 2).await;
            let file = hosts
                .executor
                .handle_file_mode(
                    &mut hosts.manager,
                    hosts.tasks,
                    files,
                    &FailFast::new(false),
                    &output,
                    &mut ctrl_c,
                )
                .await
                .unwrap();

            let mut hosts = hosts_that([first, second]);
            while !hosts.manager.all_complete() {
                hosts.manager.poll_all();
                pause(1).await;
            }
            let tui = finish_tui(Ok(TuiExitReason::AllTasksCompleted), hosts, &output)
                .await
                .unwrap();
            if let End::Status(status) = first {
                let result = tui[0].result.as_ref().unwrap();
                assert_eq!(
                    (result.exit_status, &result.output[..]),
                    (status, &b"text\n"[..])
                );
            }

            for strategy in strategies {
                let codes = [&stream, &file, &tui].map(|run| strategy.calculate(run, Some(0)));
                let expected = match (strategy, first, second) {
                    (_, End::Status(0), End::Status(0)) => 0,
                    (ExitCodeStrategy::MainRank, End::Status(0), _) => 0,
                    (ExitCodeStrategy::RequireAllSuccess, ..) => 1,
                    (_, End::Status(42), _) => 42,
                    _ => 1,
                };
                assert_eq!(codes, [expected; 3], "{first:?} {second:?} {strategy:?}");
            }
        }
    }
}

async fn finish_tui(
    exit: Result<TuiExitReason>,
    mut hosts: Fixture,
    output: &OutputWriter,
) -> Result<Vec<ExecutionResult>> {
    let (ctrl_c, _key) = injected(false);
    let listen = || Ok(ctrl_c);
    let mut no_listener = None;
    let fail_fast = FailFast::new(false);
    let work = hosts.executor.finish_tui_mode(
        exit,
        &mut hosts.manager,
        hosts.tasks,
        &fail_fast,
        output,
        &mut no_listener,
        listen,
    );
    tokio::time::timeout(LIMIT, work)
        .await
        .expect("waits without end")
}

/// They have no exit status, which must not look like success.
#[tokio::test]
async fn hosts_that_run_when_the_tui_is_left_have_failed() {
    let mut hosts = Fixture::new(&["a", "b", "c"]);
    hosts.add(async |_sender| Ok(0));
    hosts.add(flood);
    hosts.add(async |_sender| std::future::pending().await);
    while !hosts.tasks[0].is_finished() {
        pause(1).await;
    }
    let (output, _) = recorded();
    let results = finish_tui(Ok(TuiExitReason::UserQuit), hosts, &output)
        .await
        .unwrap();
    let codes: Vec<_> = results.iter().map(ExecutionResult::get_exit_code).collect();
    assert_eq!(codes, [0, 1, 1]);
    assert!(results[1].result.is_err() && results[2].result.is_err());
}

/// The directory may belong to several users, so others may have put links there.
#[tokio::test]
async fn the_check_of_the_output_directory_changes_no_other_file() {
    let directory = tempfile::tempdir().unwrap();
    let other = directory.path().join("other");
    std::fs::write(&other, "text").unwrap();
    let output_dir = directory.path().join("output");
    std::fs::create_dir(&output_dir).unwrap();
    let link = output_dir.join(".bssh_test_write");
    std::os::unix::fs::symlink(&other, &link).unwrap();
    prepare_output_dir(&output_dir).await.unwrap();
    assert_eq!(std::fs::read_to_string(&other).unwrap(), "text");
    assert!(link.symlink_metadata().is_ok());
    assert_eq!(std::fs::read_dir(output_dir).unwrap().count(), 1);
}

/// More than the channels hold, so the host waits for somebody to take it.
#[tokio::test]
async fn an_error_of_the_tui_does_not_stop_hosts_that_print_a_lot() {
    const CHUNKS: usize = 5000;
    let mut hosts = Fixture::new(&["a"]);
    hosts.add(async |sender| {
        for _ in 0..CHUNKS {
            sender.send(stdout("line\n")).await?;
        }
        Ok(42)
    });
    let (output, sink) = recorded();
    let results = finish_tui(Err(anyhow::anyhow!("no terminal")), hosts, &output)
        .await
        .unwrap();
    output.finish().await.unwrap();
    assert_eq!(results[0].get_exit_code(), 42);
    assert!(sink.text() == "[a] line\n".repeat(CHUNKS));
}

#[tokio::test]
async fn the_output_directory_is_checked_before_any_host_is_contacted() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("file");
    std::fs::write(&file, "").unwrap();
    for path in [file.clone(), file.join("below")] {
        assert!(prepare_output_dir(&path).await.is_err(), "{path:?}");
    }
    let new = directory.path().join("new/sub");
    prepare_output_dir(&new).await.unwrap();
    assert_eq!(std::fs::read_dir(new).unwrap().count(), 0);
}
