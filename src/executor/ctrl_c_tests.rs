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

//! Tests with an injected source of presses. `tests/ctrl_c_test.rs` checks the
//! signal, the messages and the exit code.

use std::path::Path;

use futures::stream::StreamExt as _;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Duration, advance, sleep, timeout};

use super::super::parallel::ParallelExecutor;
use super::{CtrlC, Jobs};
use crate::node::Node;
use crate::utils::interruption::Interruption;

const LIMIT: Duration = Duration::from_secs(10);

fn end_of_process() -> ! {
    // Without the panic hook, which would write to the terminal.
    std::panic::resume_unwind(Box::new("the process ends"))
}

/// A listener and the key it listens to.
pub(in crate::executor) fn injected(batch: bool) -> (CtrlC, mpsc::UnboundedSender<()>) {
    let (key, mut presses) = mpsc::unbounded_channel();
    let presses = futures::stream::poll_fn(move |context| presses.poll_recv(context));
    let questions = Interruption::default();
    let ctrl_c = CtrlC::with_source(presses.boxed(), batch, questions, end_of_process);
    (ctrl_c, key)
}

/// Whether `operation` ends the process within [`LIMIT`].
pub(in crate::executor) async fn ends_the_process(
    operation: impl Future<Output = ()> + Send + 'static,
) -> bool {
    timeout(LIMIT, tokio::spawn(operation))
        .await
        .is_ok_and(|result| result.is_err_and(|error| error.is_panic()))
}

fn no_jobs() -> Jobs {
    Jobs::in_sequence("jobs", 1, 0)
}

#[tokio::test]
async fn finished_hosts_are_counted_and_not_waited_for_again() {
    let (mut ctrl_c, key) = injected(false);
    let (finish, may_finish) = oneshot::channel::<()>();
    let tasks = vec![
        tokio::spawn(async { 1 }),
        tokio::spawn(async move {
            let _ = may_finish.await;
            2
        }),
    ];
    let jobs = Jobs::new("jobs", &tasks);
    let work = async {
        let results = futures::future::join_all(tasks).await;
        results.into_iter().map(Result::unwrap).collect::<Vec<_>>()
    };
    let user = async {
        while jobs.count() != (1, 1) {
            tokio::task::yield_now().await;
        }
        key.send(()).unwrap();
        sleep(Duration::from_millis(100)).await;
        finish.send(()).unwrap();
    };
    let (results, ()) = timeout(LIMIT, async {
        tokio::join!(ctrl_c.wait_for(work, &jobs), user)
    })
    .await
    .unwrap();
    assert_eq!(results, [1, 2]);
    assert!(ctrl_c.first_press.is_some());
    assert_eq!(jobs.count(), (0, 2));
}

#[tokio::test(start_paused = true)]
async fn only_a_second_press_within_a_second_ends_the_process() {
    for (pause, ends) in [(0, true), (900, true), (1100, false)] {
        let ended = ends_the_process(async move {
            let (mut ctrl_c, key) = injected(false);
            key.send(()).unwrap();
            ctrl_c.wait_for(async {}, &no_jobs()).await;
            advance(Duration::from_millis(pause)).await;
            key.send(()).unwrap();
            ctrl_c.wait_for(async {}, &no_jobs()).await;
        })
        .await;
        assert_eq!(ended, ends, "{pause} ms");
    }
}

#[tokio::test]
async fn the_end_of_the_source_leaves_the_work_alone() {
    let (mut ctrl_c, key) = injected(true);
    drop(key);
    for _ in 0..2 {
        let polls = std::cell::Cell::new(0);
        let mut work = std::pin::pin!(sleep(Duration::from_millis(100)));
        let counted = std::future::poll_fn(|context| {
            polls.set(polls.get() + 1);
            work.as_mut().poll(context)
        });
        timeout(LIMIT, ctrl_c.wait_for(counted, &no_jobs()))
            .await
            .expect("waits without end");
        assert!(polls.get() < 10, "spins: {} polls", polls.get());
    }
}

#[tokio::test]
async fn aborted_jobs_end_the_wait() {
    let (mut ctrl_c, _key) = injected(false);
    let task = tokio::spawn(std::future::pending::<()>());
    let jobs = Jobs::new("jobs", std::slice::from_ref(&task));
    jobs.abort();
    let result = timeout(LIMIT, ctrl_c.wait_for(task, &jobs)).await.unwrap();
    assert!(result.unwrap_err().is_cancelled());
}

/// The press was made after the previous file, when nothing waited for it.
#[tokio::test]
async fn a_press_between_two_steps_of_a_transfer_is_handled() {
    // Nothing listens on the port of a closed listener.
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let executor = || {
        let node = Node::new("127.0.0.1".to_string(), port, "user".to_string());
        ParallelExecutor::new(vec![node], 1, None).with_connect_timeout(Some(5))
    };
    let directory = tempfile::tempdir().unwrap();
    let local = directory.path().join("file");
    std::fs::write(&local, "data").unwrap();
    let pressed = || {
        let (ctrl_c, key) = injected(true);
        key.send(()).unwrap();
        ctrl_c
    };

    let (runner, mut ctrl_c, file) = (executor(), pressed(), local.clone());
    let upload = async move {
        let _ = runner
            .upload_file_until_interrupted(&file, "/unused", &mut ctrl_c)
            .await;
    };
    assert!(ends_the_process(upload).await);

    let (runner, mut ctrl_c) = (executor(), pressed());
    let command = async move {
        let _ = runner
            .execute_until_interrupted("mkdir -p x", None, &mut ctrl_c)
            .await;
    };
    assert!(ends_the_process(command).await);

    let (runner, mut ctrl_c, file) = (executor(), pressed(), local.clone());
    let download = async move {
        let _ = runner
            .download_files_until_interrupted(vec!["/unused".to_string()], &file, None, &mut ctrl_c)
            .await;
    };
    assert!(ends_the_process(download).await);

    // One listener serves both files, and a single press ends neither.
    let (runner, (mut ctrl_c, key)) = (executor(), injected(false));
    key.send(()).unwrap();
    let files = vec!["/first".to_string(), "/second".to_string()];
    let results = runner
        .download_files_until_interrupted(files, Path::new(directory.path()), None, &mut ctrl_c)
        .await
        .unwrap();
    assert_eq!(results.len(), 2);
    assert!(ctrl_c.first_press.is_some());
}

/// The press takes longer than the work. The question was that of the only host,
/// or of the last one, so nobody has to confirm.
#[tokio::test(start_paused = true)]
async fn a_press_at_the_last_question_ends_the_run_also_if_it_arrives_late() {
    for other_hosts in 0..2 {
        let (mut ctrl_c, key) = injected(false);
        let questions = ctrl_c.questions.clone();
        let (finish, may_finish) = oneshot::channel::<()>();
        let mut tasks: Vec<_> = (0..other_hosts).map(|_| tokio::spawn(async {})).collect();
        while tasks.iter().any(|task| !task.is_finished()) {
            tokio::task::yield_now().await;
        }
        tasks.push(tokio::spawn(async move {
            may_finish.await.unwrap();
        }));
        let jobs = Jobs::new("jobs", &tasks);
        assert_eq!(jobs.count(), (1, other_hosts));
        let work = async {
            questions.question_starts();
            questions.question_ends();
            finish.send(()).unwrap();
            futures::future::join_all(tasks).await;
            // The work has ended when the press arrives.
            tokio::spawn(async move {
                sleep(Duration::from_millis(500)).await;
                key.send(()).unwrap();
                std::future::pending::<()>().await;
            });
        };
        timeout(LIMIT, ctrl_c.wait_for(work, &jobs)).await.unwrap();
        assert!(questions.is_over());
        assert!(!questions.is_unheard());
        assert!(ctrl_c.messages.0.is_none(), "there is a message");
    }
}

/// The host that goes on decides.
#[tokio::test(start_paused = true)]
async fn a_press_at_a_question_leaves_other_hosts_alone() {
    let (mut ctrl_c, key) = injected(false);
    let questions = ctrl_c.questions.clone();
    let jobs = Jobs::in_sequence("jobs", 2, 0);
    let work = async {
        questions.question_ends();
        key.send(()).unwrap();
        sleep(Duration::from_secs(3)).await;
    };
    ctrl_c.wait_for(work, &jobs).await;
    assert!(!questions.is_over());
    assert!(ctrl_c.messages.0.is_some());
}

/// The next step of the same command does not start, but its results are shown.
#[tokio::test]
async fn nothing_starts_after_the_user_has_ended_the_run() {
    let ended = |running| {
        ends_the_process(async move {
            let (mut ctrl_c, _key) = injected(false);
            ctrl_c.questions.watch(|| 1);
            ctrl_c.questions.question_ends();
            ctrl_c.questions.hear();
            let jobs = Jobs::in_sequence("jobs", running, 0);
            ctrl_c.wait_for(async {}, &jobs).await;
        })
    };
    assert!(ended(1).await);
    assert!(!ended(0).await);
}
