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

//! The queue of an exporter, and the task that empties it.
//!
//! Sessions only put events into the queue, which never waits. When it is full,
//! new events are lost and counted, and the count is written when the exporter
//! works again.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::event::{AuditEvent, EventResult, EventType, MAX_NAME, text};
use super::exporter::{AuditExporter, Unsent};

/// The first pause after an error. Each further one is twice as long.
const FIRST_PAUSE: Duration = Duration::from_millis(250);

const LONGEST_PAUSE: Duration = Duration::from_secs(30);

/// The pause when the server ends, which has not much time left.
const LAST_PAUSE: Duration = Duration::from_millis(100);

/// While events are lost without a pause, their count is written this often.
const REPORT_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Default)]
struct State {
    events: VecDeque<AuditEvent>,
    /// The size of `events` in memory.
    size: usize,
    /// Taken by the task, and not written yet.
    pending: usize,
    /// Not written yet as an event of its own.
    lost: u64,
    /// When the first of them was lost.
    lost_since: Option<Instant>,
    is_closed: bool,
}

impl State {
    /// Returns whether these are the first ones.
    fn lose(&mut self, count: u64) -> bool {
        self.lost = self.lost.saturating_add(count);
        let is_first = count > 0 && self.lost_since.is_none();
        if is_first {
            self.lost_since = Some(Instant::now());
        }
        is_first
    }

    /// How many events were lost, if it is time to write that: after the events
    /// that came before, or when the queue does not get empty.
    fn lost_to_report(&self) -> Option<u64> {
        let is_due = |since: Instant| since.elapsed() >= REPORT_INTERVAL;
        let is_time = self.events.is_empty() || self.lost_since.is_some_and(is_due);
        (self.lost > 0 && is_time).then_some(self.lost)
    }
}

/// The events of one exporter.
pub(super) struct Queue {
    /// The exporter, for the log of the server.
    name: String,
    max_events: usize,
    max_size: usize,
    state: Mutex<State>,
    is_filled: Notify,
    closed: CancellationToken,
}

impl Queue {
    pub fn new(name: String, max_events: usize, max_size: usize) -> Self {
        Self {
            name,
            max_events,
            max_size,
            state: Mutex::default(),
            is_filled: Notify::new(),
            closed: CancellationToken::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Add an event, or count it as lost. This never waits.
    pub fn push(&self, event: AuditEvent) {
        let size = event.size();
        let begins_to_lose = {
            let mut state = self.state();
            // Without room for one event, there would never be any.
            let is_full = !state.events.is_empty()
                && (state.events.len() >= self.max_events || state.size + size > self.max_size);
            if state.is_closed || is_full {
                state.lose(1) && !state.is_closed
            } else {
                state.size += size;
                state.events.push_back(event);
                false
            }
        };
        if begins_to_lose {
            tracing::error!(
                "Audit events are lost, because the queue for {} is full",
                self.name
            );
        }
        self.is_filled.notify_one();
    }

    /// Up to `max` events, as soon as there is one, or `None` after the end.
    pub async fn take(&self, max: usize) -> Option<Vec<AuditEvent>> {
        loop {
            {
                let mut state = self.state();
                if !state.events.is_empty() {
                    let count = state.events.len().min(max);
                    let events: Vec<_> = state.events.drain(..count).collect();
                    state.size -= events.iter().map(AuditEvent::size).sum::<usize>();
                    state.pending = count;
                    return Some(events);
                }
                if state.is_closed {
                    return None;
                }
            }
            self.is_filled.notified().await;
        }
    }

    /// Accept no more events. The task ends after the last one.
    pub fn close(&self) {
        self.state().is_closed = true;
        self.closed.cancel();
        self.is_filled.notify_one();
    }

    /// The events that are not written, with those that were lost before.
    pub fn unwritten(&self) -> u64 {
        let state = self.state();
        let waiting = state.events.len() + state.pending;
        state.lost.saturating_add(waiting as u64)
    }

    async fn pause(&self, failures: u32) {
        let factor = 1 << failures.saturating_sub(1).min(16);
        let pause = FIRST_PAUSE.saturating_mul(factor).min(LONGEST_PAUSE);
        if self.closed.is_cancelled() {
            return tokio::time::sleep(LAST_PAUSE).await;
        }
        tokio::select! {
            () = tokio::time::sleep(pause) => {}
            () = self.closed.cancelled() => {}
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Writes the events of one queue until it is closed.
pub(super) struct Worker {
    queue: Arc<Queue>,
    exporter: Box<dyn AuditExporter>,
    batch_size: usize,
    /// Errors since it worked the last time.
    failures: u32,
}

impl Worker {
    pub fn new(queue: Arc<Queue>, exporter: Box<dyn AuditExporter>, batch_size: usize) -> Self {
        Self {
            queue,
            exporter,
            batch_size: batch_size.max(1),
            failures: 0,
        }
    }

    pub async fn run(mut self) {
        let name = self.queue.name().to_string();
        if let Err(error) = self.exporter.connect().await {
            self.failures = 1;
            let error = text(format!("{error:#}").as_bytes(), MAX_NAME);
            tracing::warn!("Audit events have to wait, because {name} does not work: {error}");
        }
        while let Some(events) = self.queue.take(self.batch_size).await {
            let refused = self.write(events).await;
            self.queue.state().lose(refused as u64);
            self.report_lost().await;
        }
        if let Err(error) = self.exporter.close().await {
            tracing::error!("Cannot close {name}: {error:#}");
        }
    }

    /// Write `events`, and try again until that works. Returns how many the
    /// destination has refused.
    async fn write(&mut self, mut events: Vec<AuditEvent>) -> usize {
        while !events.is_empty() {
            let error = match self.exporter.export_batch(&events).await {
                Ok(refused) => {
                    self.queue.state().pending = 0;
                    self.succeeded(refused);
                    return refused;
                }
                Err(Unsent { written, error }) => {
                    events.drain(..written.min(events.len()));
                    let mut state = self.queue.state();
                    // The number of lost events is no event of its own.
                    state.pending = state.pending.min(events.len());
                    error
                }
            };
            let name = self.queue.name();
            // A collector can say anything, and a lot of it.
            let error = text(format!("{error:#}").as_bytes(), MAX_NAME);
            if self.failures == 0 {
                tracing::error!("Cannot write audit events to {name}, trying again: {error}");
            } else {
                tracing::debug!("Still cannot write audit events to {name}: {error}");
            }
            self.failures = self.failures.saturating_add(1);
            // Nobody waits for the end of this task or could tell what is lost.
            if self.queue.closed.is_cancelled() && Arc::strong_count(&self.queue) == 1 {
                let count = self.queue.unwritten();
                tracing::error!("{count} audit events for {name} are lost: {error}");
                return 0;
            }
            self.queue.pause(self.failures).await;
        }
        0
    }

    fn succeeded(&mut self, refused: usize) {
        let name = self.queue.name();
        if self.failures > 0 {
            self.failures = 0;
            tracing::warn!("Audit events are written to {name} again");
        }
        if refused > 0 {
            tracing::error!("{refused} audit events were refused by {name}");
        }
    }

    /// Write how many events were lost, if there is room again.
    async fn report_lost(&mut self) {
        let Some(lost) = self.queue.state().lost_to_report() else {
            return;
        };
        let details = match lost {
            1 => "1 event was lost".to_string(),
            _ => format!("{lost} events were lost"),
        };
        let event = AuditEvent::new(EventType::EventsLost, "", "")
            .with_result(EventResult::Error)
            .with_details(&details);
        // If the destination refuses it, the next one has the number again.
        if self.write(vec![event]).await == 0 {
            let mut state = self.queue.state();
            state.lost -= lost;
            state.lost_since = (state.lost > 0).then(Instant::now);
            drop(state);
            let name = self.queue.name();
            tracing::error!("{lost} audit events for {name} were lost");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;

    const LIMIT: Duration = Duration::from_secs(60);

    #[derive(Clone, Default)]
    struct Target {
        written: Arc<Mutex<Vec<AuditEvent>>>,
        /// How many events it takes until it has an error.
        room: Arc<Mutex<usize>>,
    }

    impl Target {
        fn details(&self) -> Vec<String> {
            let written = self.written.lock().unwrap();
            let details = written.iter().map(|event| event.details.clone());
            details.map(Option::unwrap).collect()
        }

        async fn wait_for(&self, count: usize) {
            let wait = async {
                while self.details().len() < count {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            tokio::time::timeout(LIMIT, wait).await.unwrap();
        }
    }

    #[async_trait]
    impl AuditExporter for Target {
        async fn export_batch(&self, events: &[AuditEvent]) -> Result<usize, Unsent> {
            let mut room = self.room.lock().unwrap();
            let written = events.len().min(*room);
            *room -= written;
            let mut all = self.written.lock().unwrap();
            all.extend_from_slice(&events[..written]);
            if written < events.len() {
                let error = anyhow::anyhow!("no room");
                return Err(Unsent { written, error });
            }
            Ok(0)
        }

        async fn close(&self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn event(number: usize) -> AuditEvent {
        AuditEvent::new(EventType::FileClose, "user", "session").with_details(&number.to_string())
    }

    fn start(target: &Target, max_events: usize) -> (Arc<Queue>, tokio::task::JoinHandle<()>) {
        let queue = Arc::new(Queue::new("a test".into(), max_events, usize::MAX));
        let worker = Worker::new(Arc::clone(&queue), Box::new(target.clone()), 10);
        (queue, tokio::spawn(worker.run()))
    }

    #[tokio::test(start_paused = true)]
    async fn events_after_an_error_are_written_once() {
        let target = Target::default();
        *target.room.lock().unwrap() = 13;
        let (queue, task) = start(&target, 100);
        (0..25).for_each(|number| queue.push(event(number)));
        target.wait_for(13).await;
        tokio::time::sleep(3 * LONGEST_PAUSE).await;
        assert_eq!(queue.unwritten(), 12);

        *target.room.lock().unwrap() = usize::MAX;
        queue.close();
        tokio::time::timeout(LIMIT, task).await.unwrap().unwrap();
        let expected: Vec<_> = (0..25).map(|number| number.to_string()).collect();
        assert_eq!(target.details(), expected);
        assert_eq!(queue.unwritten(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn lost_events_are_counted() {
        let target = Target::default();
        let (queue, task) = start(&target, 5);
        // The task takes the first one.
        queue.push(event(0));
        while queue.state().pending == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        (1..=12).for_each(|number| queue.push(event(number)));
        assert_eq!(queue.unwritten(), 13);
        *target.room.lock().unwrap() = usize::MAX;
        target.wait_for(7).await;
        let expected = ["0", "1", "2", "3", "4", "5", "7 events were lost"];
        assert_eq!(target.details(), expected);

        // It is ready for the next ones.
        queue.push(event(13));
        target.wait_for(8).await;
        queue.close();
        queue.push(event(14));
        tokio::time::timeout(LIMIT, task).await.unwrap().unwrap();
        assert_eq!(target.details()[7], "13");
        assert_eq!(queue.unwritten(), 1);
    }

    /// Nothing else may ever happen that would take the number along.
    #[tokio::test(start_paused = true)]
    async fn the_number_of_lost_events_is_tried_again() {
        let target = Target::default();
        let (queue, task) = start(&target, 5);
        queue.push(event(0));
        while queue.state().pending == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        (1..=7).for_each(|number| queue.push(event(number)));
        // Not for the number
        *target.room.lock().unwrap() = 6;
        target.wait_for(6).await;
        tokio::time::sleep(LONGEST_PAUSE).await;
        assert_eq!(queue.unwritten(), 2);
        *target.room.lock().unwrap() = 1;
        target.wait_for(7).await;
        assert_eq!(target.details()[6], "2 events were lost");
        queue.close();
        tokio::time::timeout(LIMIT, task).await.unwrap().unwrap();
        assert_eq!(queue.unwritten(), 0);
    }

    #[test]
    fn each_queue_has_room_for_one_event() {
        for (events, size) in [(0, 0), (1, 1), (0, usize::MAX)] {
            let queue = Queue::new("a test".into(), events, size);
            queue.push(event(1));
            queue.push(event(2));
            let state = queue.state();
            assert_eq!((state.events.len(), state.lost), (1, 1));
        }
    }

    #[test]
    fn the_size_of_a_queue_is_limited() {
        let size = event(1).size();
        let queue = Queue::new("a test".into(), 100, 3 * size);
        (0..5).for_each(|_| queue.push(event(1)));
        let state = queue.state();
        assert_eq!((state.events.len(), state.lost), (3, 2));
    }
}
