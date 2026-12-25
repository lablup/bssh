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

//! What a client sends to a program of bssh-server.
//!
//! russh keeps it in a queue until the program takes it. The window of the
//! channel limits the data in there, so the client waits for a slow program.
//! Two other things have no such limit:
//!
//! - The queue has a number of places. Data that follow each other share one,
//!   but each adjustment of the window of the client takes another. Once all are
//!   taken, the next data or the end of the input stop the whole connection. An
//!   adjustment that would let the program print its output does not arrive then,
//!   and a program that prints before it reads would wait forever. So the queue
//!   is emptied from time to time also while the program does not read.
//! - Requests can be long and take no part of the window. The server ends a
//!   connection that sends more of them than any client needs.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use bytes::{Bytes, BytesMut};
use futures::FutureExt as _;
use russh::{ChannelMsg, ChannelReadHalf};
use tokio::sync::Notify;

/// The places in the queue of a channel. The memory for them is taken only as
/// messages arrive.
pub(super) const CHANNEL_MESSAGES: usize = 65_536;

/// The queue is emptied after this many messages without data. It has room for
/// many more, because this can take a moment.
const MANY_MESSAGES: usize = 1000;

/// The most data that wait for a program outside the queue. This is the default
/// window, so a client can be at most two of them ahead.
const MAX_EARLY: u64 = 8 * 1024 * 1024;

/// The most bytes in the requests of one channel. A command must fit into one
/// packet, which is much shorter, and the variables of a client have no effect.
const MAX_REQUESTS: usize = 1024 * 1024;

/// What a request takes in the queue without its strings, at least.
const REQUEST: usize = 64;

/// Counts what arrives in a channel.
#[derive(Debug, Default)]
pub(super) struct Backlog {
    data: AtomicU64,
    /// Messages without data since the queue was emptied.
    messages: AtomicUsize,
    has_many: Notify,
    requests: AtomicUsize,
}

impl Backlog {
    pub fn add_data(&self, length: usize) {
        self.data.fetch_add(length as u64, Ordering::Relaxed);
    }

    /// A small message that takes a place in the queue.
    pub fn add_message(&self) {
        if self.messages.fetch_add(1, Ordering::Relaxed) >= MANY_MESSAGES {
            self.has_many.notify_one();
        }
    }

    /// A request with this many bytes of strings, or anything else that takes
    /// memory and no part of the window.
    ///
    /// # Errors
    ///
    /// The channel has too many of them, and the connection has to end.
    pub fn add_request(&self, length: usize) -> anyhow::Result<()> {
        self.add_message();
        let length = length.saturating_add(REQUEST);
        let before = self.requests.fetch_add(length, Ordering::Relaxed);
        anyhow::ensure!(
            before.saturating_add(length) <= MAX_REQUESTS,
            "The client sends too many requests in one channel"
        );
        Ok(())
    }
}

/// What the client sends to a program. It is read from the channel as the
/// program takes it.
pub struct ClientInput {
    reader: ChannelReadHalf,
    backlog: Arc<Backlog>,
    /// The bytes that were taken out of the queue so far.
    taken: u64,
    /// Taken out of the queue before the program wanted them.
    early: BytesMut,
    has_ended: bool,
}

impl ClientInput {
    /// Read from `reader`. `backlog` counts everything that arrives there.
    pub(super) fn new(reader: ChannelReadHalf, backlog: Arc<Backlog>) -> Self {
        Self {
            reader,
            backlog,
            taken: 0,
            early: BytesMut::new(),
            has_ended: false,
        }
    }

    /// The next part, or `None` when the client sends no more. Its length says
    /// nothing: parts that arrive before they are read become one.
    pub async fn next(&mut self) -> Option<Bytes> {
        if !self.early.is_empty() {
            return Some(std::mem::take(&mut self.early).freeze());
        }
        while !self.has_ended {
            let message = self.reader.wait().await;
            if let Some(data) = self.data_of(message) {
                return Some(data);
            }
        }
        None
    }

    /// Wait for `work`, which needs none of this input. Without this, the
    /// connection could stop meanwhile, see the documentation of this module.
    pub(super) async fn during<T>(&mut self, work: impl Future<Output = T>) -> T {
        let backlog = Arc::clone(&self.backlog);
        let mut work = std::pin::pin!(work);
        loop {
            tokio::select! {
                biased;
                result = &mut work => return result,
                () = backlog.has_many.notified() => self.empty_queue(),
            }
        }
    }

    fn data_of(&mut self, message: Option<ChannelMsg>) -> Option<Bytes> {
        match message {
            Some(ChannelMsg::Data { data }) => {
                self.taken += data.len() as u64;
                return Some(data);
            }
            // No program reads this.
            Some(ChannelMsg::ExtendedData { data, .. }) => self.taken += data.len() as u64,
            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => self.has_ended = true,
            Some(_) => {}
        }
        None
    }

    /// Take everything out of the queue, unless that are too many data: the
    /// client gets their part of the window back, and may send as many again.
    fn empty_queue(&mut self) {
        self.backlog.messages.store(0, Ordering::Relaxed);
        let arrived = self.backlog.data.load(Ordering::Relaxed);
        let waiting = arrived.saturating_sub(self.taken);
        if self.early.len() as u64 + waiting > MAX_EARLY {
            return;
        }
        // More may arrive meanwhile.
        for _ in 0..CHANNEL_MESSAGES {
            if self.has_ended || self.early.len() as u64 > MAX_EARLY {
                return;
            }
            let Some(message) = self.reader.wait().now_or_never() else {
                return;
            };
            if let Some(data) = self.data_of(message) {
                self.early.extend_from_slice(&data);
            }
        }
    }
}

impl Drop for ClientInput {
    /// russh drops what arrives from now on. What is there already would stay
    /// in its memory until the end of the connection, up to one window for each
    /// program, if the server closes the channel first.
    fn drop(&mut self) {
        // There can be no more without new data.
        for _ in 0..CHANNEL_MESSAGES {
            if !matches!(self.reader.wait().now_or_never(), Some(Some(_))) {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_have_a_limit() {
        let backlog = Backlog::default();
        for _ in 0..4 {
            backlog.add_request(MAX_REQUESTS / 4 - REQUEST).unwrap();
        }
        assert!(backlog.add_request(0).is_err());
        assert!(Backlog::default().add_request(usize::MAX).is_err());
    }
}
