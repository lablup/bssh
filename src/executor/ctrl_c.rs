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
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::Instant;

use crate::utils::diagnostics;
use crate::utils::interruption::{INTERRUPTED, Interruption};

/// A second press within this time after the first one ends all jobs.
pub(crate) const CONFIRMATION_WINDOW: Duration = Duration::from_secs(1);

/// How long the end of the process waits for the last message. The message may go
/// to a pipe that nobody reads, or that is full of the output of hosts.
const MESSAGE_LIMIT: Duration = Duration::from_secs(2);

/// Messages that wait while standard error is blocked. Later ones are dropped.
const MAX_MESSAGES: usize = 16;

/// How long to wait for a press that ended a question. It is on its way.
const PRESS_LIMIT: Duration = Duration::from_secs(1);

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

    /// Counts the hosts that are not done.
    fn count_running(&self) -> impl Fn() -> usize + Send + 'static {
        let (running, tasks) = (self.running, self.tasks.clone());
        move || running + tasks.iter().filter(|task| !task.is_finished()).count()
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
                        diagnostics::write_message(format_args!("{text}"));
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

/// The presses that a thread with a runtime of its own hears.
///
/// All threads of the main runtime may wait for the reader of diagnostics. Each
/// press lets them go on, until it is handled.
struct Presses(tokio::sync::mpsc::UnboundedReceiver<()>);

impl Presses {
    fn listen() -> Result<Self> {
        let (sender, presses) = tokio::sync::mpsc::unbounded_channel();
        let (listens, is_listening) = mpsc::channel();
        std::thread::Builder::new()
            .name("bssh-signal".to_string())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .build();
                let runtime = match runtime {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = listens.send(Err(error));
                        return;
                    }
                };
                runtime.block_on(async {
                    match signal(SignalKind::interrupt()) {
                        Ok(interrupts) => {
                            let _ = listens.send(Ok(()));
                            pass_on(interrupts, sender).await;
                        }
                        Err(error) => {
                            let _ = listens.send(Err(error));
                        }
                    }
                });
            })?;
        is_listening.recv()??;
        Ok(Self(presses))
    }

    fn poll_next(&mut self, context: &mut std::task::Context<'_>) -> std::task::Poll<Option<()>> {
        self.0.poll_recv(context)
    }
}

/// Runs until the receiving side is gone.
async fn pass_on(mut interrupts: Signal, sender: tokio::sync::mpsc::UnboundedSender<()>) {
    loop {
        tokio::select! {
            biased;
            () = sender.closed() => return,
            press = interrupts.recv() => {
                if press.is_none() {
                    return;
                }
            }
        }
        diagnostics::release_writers();
        if sender.send(()).is_err() {
            diagnostics::hold_writers();
            return;
        }
    }
}

impl Drop for Presses {
    fn drop(&mut self) {
        self.0.close();
        // A press that nobody handles anymore.
        diagnostics::hold_writers();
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
    /// As with `ssh`, there is nothing to report on.
    has_one_host: bool,
    first_press: Option<Instant>,
    messages: Messages,
    questions: Interruption,
    terminate: fn() -> !,
}

impl CtrlC {
    /// Start listening. From here on Ctrl+C does not end the process by itself,
    /// so call this right before the first host is contacted.
    pub(crate) fn listen(batch: bool) -> Result<Self> {
        let mut presses = Presses::listen().context("Could not listen for Ctrl+C")?;
        let presses = futures::stream::poll_fn(move |context| presses.poll_next(context));
        let questions = Interruption::of_process();
        Ok(Self::with_source(presses.boxed(), batch, questions, || {
            // The last message had its time, and it is behind all lines.
            diagnostics::abandon_rest();
            std::process::exit(INTERRUPTED)
        }))
    }

    /// For a command on `hosts` hosts. With one, the first press ends the run without
    /// a message.
    pub(crate) fn listen_for_command(batch: bool, hosts: usize) -> Result<Self> {
        let mut listener = Self::listen(batch)?;
        listener.has_one_host = hosts == 1;
        Ok(listener)
    }

    pub(super) fn with_source(
        presses: BoxStream<'static, ()>,
        batch: bool,
        questions: Interruption,
        terminate: fn() -> !,
    ) -> Self {
        Self {
            presses: presses.fuse().boxed(),
            batch,
            has_one_host: false,
            first_press: None,
            messages: Messages::default(),
            questions,
            terminate,
        }
    }

    /// Wait for `work` and handle Ctrl+C meanwhile, which either reports on
    /// `jobs` or ends them and the process. `work` is never restarted.
    pub(crate) async fn wait_for<F: Future>(&mut self, work: F, jobs: &Jobs) -> F::Output {
        let is_work = jobs.count().0 > 0;
        if is_work && self.questions.is_over() {
            // Only what is printed remains of a run that the user has ended.
            (self.terminate)()
        }
        self.questions.watch(jobs.count_running());
        let mut work = pin!(work);
        loop {
            tokio::select! {
                // A press is handled even if the work never has to wait.
                biased;
                // At the end of the source this branch is out for this turn, and
                // only the work wakes the loop.
                Some(()) = self.presses.next() => self.handle_press(jobs),
                output = &mut work => {
                    self.wait_for_press(jobs).await;
                    return output;
                }
            }
        }
    }

    /// Handle the press that has ended a question, before anybody else does.
    async fn wait_for_press(&mut self, jobs: &Jobs) {
        if !self.questions.is_unheard() {
            return;
        }
        match tokio::time::timeout(PRESS_LIMIT, self.presses.next()).await {
            Ok(Some(())) => self.handle_press(jobs),
            _ => drop(self.questions.hear()),
        }
    }

    fn handle_press(&mut self, jobs: &Jobs) {
        let what = jobs.what;
        let has_ended_question = self.questions.hear();
        if has_ended_question && self.questions.is_over() && !self.batch {
            // No host is left to confirm for. The results are still printed.
            self.first_press = Some(Instant::now());
            diagnostics::hold_writers();
            return;
        }
        if self.has_one_host && !self.batch {
            jobs.abort();
            (self.terminate)()
        }
        let message = if self.batch {
            format!("\nReceived Ctrl+C (batch mode). Terminating all {what}...")
        } else if self
            .first_press
            .is_some_and(|first| first.elapsed() <= CONFIRMATION_WINDOW)
        {
            format!("Received second Ctrl+C. Terminating all {what}...")
        } else {
            self.first_press = Some(Instant::now());
            diagnostics::hold_writers();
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
