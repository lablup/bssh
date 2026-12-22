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

//! Ctrl+C while hosts are processed.

use std::future::Future;
use std::pin::pin;
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context, Result};
use futures::stream::{BoxStream, StreamExt as _};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::Instant;

use crate::diagnosticln;

/// A second press within this time after the first one ends all jobs.
const CONFIRMATION_WINDOW: Duration = Duration::from_secs(1);

/// How long the end of the process waits for the last message. The message may
/// go to a pipe that nobody reads.
const MESSAGE_LIMIT: Duration = Duration::from_millis(200);

/// Messages that wait while standard error is blocked. Later ones are dropped.
const MAX_MESSAGES: usize = 16;

/// The usual exit code of a process that SIGINT ended.
const INTERRUPTED: i32 = 130;

/// What Ctrl+C reports on and ends.
pub(crate) struct Jobs {
    /// Plural noun for messages.
    what: &'static str,
    tasks: Vec<AbortHandle>,
    /// Hosts that no task stands for.
    running: usize,
    completed: usize,
}

impl Jobs {
    /// One host per task. A failed host counts as completed.
    pub(crate) fn new<T>(what: &'static str, tasks: &[JoinHandle<T>]) -> Self {
        Self {
            what,
            tasks: tasks.iter().map(JoinHandle::abort_handle).collect(),
            running: 0,
            completed: 0,
        }
    }

    /// Hosts processed one after the other, without tasks.
    pub(crate) fn in_sequence(what: &'static str, running: usize, completed: usize) -> Self {
        Self {
            what,
            tasks: Vec::new(),
            running,
            completed,
        }
    }

    /// The numbers of running and completed hosts.
    fn count(&self) -> (usize, usize) {
        let finished = self.tasks.iter().filter(|task| task.is_finished()).count();
        (
            self.running + self.tasks.len() - finished,
            self.completed + finished,
        )
    }

    fn abort(&self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Writes messages on a thread of its own, which ends when this is dropped or,
/// if standard error is blocked, with the process.
#[derive(Default)]
struct Messages(Option<mpsc::SyncSender<(String, mpsc::Sender<()>)>>);

impl Messages {
    /// Write `text` and answer on the returned channel when that is done.
    fn write(&mut self, text: String) -> mpsc::Receiver<()> {
        let queue = self.0.get_or_insert_with(|| {
            let (queue, messages) = mpsc::sync_channel::<(String, mpsc::Sender<()>)>(MAX_MESSAGES);
            // Without the thread, Ctrl+C still works and only says nothing.
            let _ = std::thread::Builder::new()
                .name("bssh-ctrl-c".to_string())
                .spawn(move || {
                    for (text, done) in messages {
                        diagnosticln!("{text}");
                        let _ = done.send(());
                    }
                });
            queue
        });
        let (done, is_done) = mpsc::channel();
        let _ = queue.try_send((text, done));
        is_done
    }
}

/// Listens for Ctrl+C for as long as it exists.
///
/// The first listener replaces the default action of SIGINT for the rest of the
/// process, and a listener does not see earlier signals. One listener therefore
/// has to cover a whole operation, and everything that may take long has to run
/// in [`Self::wait_for`]. A press in between is handled by the next call.
pub(crate) struct CtrlC {
    presses: BoxStream<'static, ()>,
    /// The first press already ends all jobs.
    batch: bool,
    first_press: Option<Instant>,
    messages: Messages,
    terminate: fn() -> !,
}

impl CtrlC {
    /// Start listening. From here on Ctrl+C does not end the process by itself,
    /// so call this right before the first host is contacted.
    pub(crate) fn listen(batch: bool) -> Result<Self> {
        let mut interrupts =
            signal(SignalKind::interrupt()).context("Could not listen for Ctrl+C")?;
        let presses = futures::stream::poll_fn(move |context| interrupts.poll_recv(context));
        Ok(Self::with_source(presses.boxed(), batch, || {
            std::process::exit(INTERRUPTED)
        }))
    }

    pub(super) fn with_source(
        presses: BoxStream<'static, ()>,
        batch: bool,
        terminate: fn() -> !,
    ) -> Self {
        Self {
            presses: presses.fuse().boxed(),
            batch,
            first_press: None,
            messages: Messages::default(),
            terminate,
        }
    }

    /// Wait for `work` and handle Ctrl+C meanwhile, which either reports on
    /// `jobs` or ends them and the process. `work` is never restarted.
    pub(crate) async fn wait_for<F: Future>(&mut self, work: F, jobs: &Jobs) -> F::Output {
        let mut work = pin!(work);
        loop {
            tokio::select! {
                // A press is handled even if the work never has to wait.
                biased;
                // At the end of the source this branch is out for this turn, and
                // only the work wakes the loop.
                Some(()) = self.presses.next() => self.handle_press(jobs),
                output = &mut work => return output,
            }
        }
    }

    fn handle_press(&mut self, jobs: &Jobs) {
        let what = jobs.what;
        let message = if self.batch {
            format!("\nReceived Ctrl+C (batch mode). Terminating all {what}...")
        } else if self
            .first_press
            .is_some_and(|first| first.elapsed() <= CONFIRMATION_WINDOW)
        {
            format!("Received second Ctrl+C. Terminating all {what}...")
        } else {
            self.first_press = Some(Instant::now());
            let (running, completed) = jobs.count();
            self.messages.write(format!(
                "\nReceived Ctrl+C. Press Ctrl+C again within 1 second to terminate.\n\
                 Status: {running} running, {completed} completed"
            ));
            return;
        };
        let is_written = self.messages.write(message);
        jobs.abort();
        let _ = is_written.recv_timeout(MESSAGE_LIMIT);
        (self.terminate)()
    }
}

/// [`CtrlC::wait_for`] for operations that may leave Ctrl+C alone.
pub(crate) async fn wait_for<F: Future>(
    ctrl_c: &mut Option<CtrlC>,
    work: F,
    jobs: &Jobs,
) -> F::Output {
    match ctrl_c {
        Some(ctrl_c) => ctrl_c.wait_for(work, jobs).await,
        None => work.await,
    }
}

#[cfg(test)]
#[path = "ctrl_c_tests.rs"]
pub(super) mod tests;
