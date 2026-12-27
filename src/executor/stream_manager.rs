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

//! Multi-node stream management for real-time output processing.
//!
//! This module provides independent stream buffering and management for each node
//! in a multi-node execution context. Each node maintains its own output buffers
//! and execution state, allowing for non-blocking polling and flexible output modes.

use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use crate::commands::error_format::format_connection_error;
use crate::node::Node;
use crate::ssh::tokio_client::CommandOutput;
use tokio::sync::mpsc;

use super::fail_fast::Cancelled;

/// Maximum buffer size per stream (10MB)
/// This prevents memory exhaustion when nodes produce large amounts of output
const MAX_BUFFER_SIZE: usize = 10 * 1024 * 1024; // 10MB

/// Chunks that one poll takes from a channel. A host that sends faster than
/// they are stored must not keep the caller from its other work, such as Ctrl+C.
const MAX_CHUNKS_PER_POLL: usize = 1000;

/// Bytes after which one poll ends. A caller that takes the output after every
/// poll must get all of it, so this is less than what a buffer keeps.
const MAX_BYTES_PER_POLL: usize = MAX_BUFFER_SIZE / 2;

/// Chunks that wait in the channels of all hosts together, about 64 MB at the usual
/// size of up to 32 KB.
const ALL_CHUNKS: usize = 2048;

/// The most of them for one host, which is enough for a fast network because
/// [`MultiNodeStreamManager::arrival`] ends the pause as soon as there is something.
pub(crate) const CHANNEL: usize = 128;

/// How many chunks may wait for each of `hosts`. Every host needs this much memory
/// while the reader of the output is slow, also one that is done. The SSH library
/// joins what arrives meanwhile, so many small chunks become a few large ones.
pub(crate) fn channel_capacity(hosts: usize) -> usize {
    (ALL_CHUNKS / hosts.max(1)).clamp(16, CHANNEL)
}

/// The same for the TUI, which looks for output only a few times per second. One look
/// takes no more from a host than fits into its channel.
pub(crate) fn tui_channel_capacity(hosts: usize) -> usize {
    const ALL_CHUNKS: usize = 8192;
    const MAX_CHUNKS: usize = MAX_BYTES_PER_POLL / (32 * 1024);

    (ALL_CHUNKS / hosts.max(1)).clamp(16, MAX_CHUNKS)
}

/// What the buffers of all hosts together keep for the TUI, which shows them until the
/// user ends it.
const ALL_BUFFERS: usize = 512 * 1024 * 1024;
const MIN_BUFFER_SIZE: usize = 256 * 1024;

/// A rolling buffer that maintains a fixed maximum size
/// When the buffer exceeds its limit, old data is discarded
#[derive(Debug)]
struct RollingBuffer {
    /// At most [`MAX_BUFFER_SIZE`].
    limit: usize,
    data: Vec<u8>,
    total_bytes_received: usize,
    bytes_dropped: usize,
}

impl RollingBuffer {
    fn new() -> Self {
        Self {
            limit: MAX_BUFFER_SIZE,
            data: Vec::new(),
            total_bytes_received: 0,
            bytes_dropped: 0,
        }
    }

    /// Append data to the buffer, dropping old data if necessary.
    ///
    /// Returns whether this is the first time that data is lost.
    fn append(&mut self, new_data: &[u8]) -> bool {
        let was_complete = self.bytes_dropped == 0 && self.data.len() <= self.limit;
        self.total_bytes_received += new_data.len();
        self.data.extend_from_slice(new_data);

        let is_first_loss = was_complete && self.data.len() > self.limit;
        // Moving everything for every chunk would be slower than the network.
        if self.data.len() > self.limit + self.limit / 4 {
            self.trim();
        }
        is_first_loss
    }

    /// Keep only the most recent data.
    fn trim(&mut self) {
        let overflow = self.data.len().saturating_sub(self.limit);
        self.bytes_dropped += overflow;
        self.data.drain(0..overflow);
    }

    /// Get the current buffer contents
    fn as_slice(&self) -> &[u8] {
        &self.data[self.data.len().saturating_sub(self.limit)..]
    }

    /// Take the buffer contents and clear it
    fn take(&mut self) -> Vec<u8> {
        self.trim();
        std::mem::take(&mut self.data)
    }
}

/// Execution status for a node's command
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionStatus {
    /// Command has not started yet
    Pending,
    /// Command is currently running
    Running,
    /// Command completed successfully
    Completed,
    /// Command failed with error message
    Failed(String),
    /// Not started, or ended early, because another host failed
    Cancelled,
}

impl ExecutionStatus {
    pub(crate) fn of_error(error: &anyhow::Error) -> Self {
        if Cancelled::is_cause_of(error) {
            Self::Cancelled
        } else {
            let text = format_connection_error(error);
            Self::Failed(text.lines().next().unwrap_or_default().to_string())
        }
    }
}

/// Independent output stream for a single node
///
/// Each node maintains its own buffers for stdout and stderr,
/// along with execution status and exit code. This allows for
/// independent processing of each node's output without blocking
/// on other nodes.
///
/// Buffers are limited to 10 MB, or less for the TUI with many nodes, to prevent
/// memory exhaustion.
/// When buffers exceed this limit, old data is automatically discarded.
pub struct NodeStream {
    /// The node this stream is associated with
    pub node: Node,
    /// Channel receiver for command output
    receiver: mpsc::Receiver<CommandOutput>,
    /// What [`Self::has_arrived`] had to take from the channel
    next: Option<CommandOutput>,
    /// Buffer for standard output (with overflow protection)
    stdout_buffer: RollingBuffer,
    /// Buffer for standard error (with overflow protection)
    stderr_buffer: RollingBuffer,
    /// Current execution status
    status: ExecutionStatus,
    /// Exit code (if completed)
    exit_code: Option<u32>,
    /// The status of a host without an exit code, set before the channel closes
    end: Arc<OnceLock<ExecutionStatus>>,
    /// Whether this stream has been closed
    closed: bool,
    /// Whether the last poll ended at its limit
    has_more: bool,
    /// Warnings that were not logged yet
    warnings: Vec<String>,
}

impl NodeStream {
    /// Create a new node stream
    pub fn new(node: Node, receiver: mpsc::Receiver<CommandOutput>) -> Self {
        Self {
            node,
            receiver,
            next: None,
            stdout_buffer: RollingBuffer::new(),
            stderr_buffer: RollingBuffer::new(),
            status: ExecutionStatus::Pending,
            exit_code: None,
            end: Arc::default(),
            closed: false,
            has_more: false,
            warnings: Vec::new(),
        }
    }

    /// Poll for new output (non-blocking)
    ///
    /// Returns true if new data was received, false if no data was available
    pub fn poll(&mut self) -> bool {
        let received_data = self.poll_silently();
        for warning in self.take_warnings() {
            tracing::warn!("{warning}");
        }
        received_data
    }

    /// Take the warnings of [`Self::poll_silently`].
    pub(crate) fn take_warnings(&mut self) -> Vec<String> {
        std::mem::take(&mut self.warnings)
    }

    /// Whether the last poll left output in the channel.
    pub(crate) fn has_more(&self) -> bool {
        self.has_more
    }

    /// [`Self::poll`] for callers that must not log at any level, because that
    /// would block them while nobody reads standard error.
    pub(crate) fn poll_silently(&mut self) -> bool {
        let mut received_data = false;
        let mut bytes = 0;
        self.has_more = false;

        // Update status to running if we receive any output
        if self.status == ExecutionStatus::Pending {
            self.status = ExecutionStatus::Running;
        }

        // Non-blocking poll of the channel. What is left is taken next time.
        for chunks in 0.. {
            if chunks == MAX_CHUNKS_PER_POLL || bytes >= MAX_BYTES_PER_POLL {
                self.has_more = true;
                break;
            }
            let received = match self.next.take() {
                Some(output) => Ok(output),
                None => self.receiver.try_recv(),
            };
            match received {
                Ok(output) => {
                    received_data = true;
                    match output {
                        CommandOutput::StdOut(data) => {
                            bytes += data.len();
                            if self.stdout_buffer.append(&data) {
                                self.warnings.push(format!(
                                    "Node {} stdout buffer overflow - old data discarded",
                                    self.node.label()
                                ));
                            }
                        }
                        CommandOutput::StdErr(data) => {
                            bytes += data.len();
                            if self.stderr_buffer.append(&data) {
                                self.warnings.push(format!(
                                    "Node {} stderr buffer overflow - old data discarded",
                                    self.node.label()
                                ));
                            }
                        }
                        CommandOutput::ExitCode(code) => self.exit_code = Some(code),
                    }
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    // No more data available right now
                    break;
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    // Channel closed - determine completion status based on exit code
                    self.closed = true;
                    // Only mark as completed/failed if not already set
                    if !matches!(self.status, ExecutionStatus::Failed(_)) {
                        if let Some(code) = self.exit_code {
                            if code != 0 {
                                self.status =
                                    ExecutionStatus::Failed(format!("Exit code: {}", code));
                            } else {
                                self.status = ExecutionStatus::Completed;
                            }
                        } else {
                            let end = self.end.get().cloned();
                            self.status = end.unwrap_or(ExecutionStatus::Completed);
                        }
                    }
                    break;
                }
            }
        }

        received_data
    }

    /// Whether the next poll finds output or the end of the channel. Otherwise
    /// `context` is woken when that changes.
    fn has_arrived(&mut self, context: &mut Context<'_>) -> bool {
        if self.next.is_some() {
            return true;
        }
        // The end is found only once. Its task may still have to finish.
        if self.closed {
            return false;
        }
        match self.receiver.poll_recv(context) {
            Poll::Ready(output) => {
                self.next = output;
                true
            }
            Poll::Pending => false,
        }
    }

    /// How much has arrived on standard output and standard error. Unlike the size
    /// of the buffers, it always grows.
    pub(crate) fn received(&self) -> (usize, usize) {
        (
            self.stdout_buffer.total_bytes_received,
            self.stderr_buffer.total_bytes_received,
        )
    }

    /// Get reference to stdout buffer
    pub fn stdout(&self) -> &[u8] {
        self.stdout_buffer.as_slice()
    }

    /// Get reference to stderr buffer
    pub fn stderr(&self) -> &[u8] {
        self.stderr_buffer.as_slice()
    }

    /// Take stdout buffer and clear it
    ///
    /// This is useful for consuming output in chunks while streaming
    pub fn take_stdout(&mut self) -> Vec<u8> {
        self.stdout_buffer.take()
    }

    /// Take stderr buffer and clear it
    ///
    /// This is useful for consuming output in chunks while streaming
    pub fn take_stderr(&mut self) -> Vec<u8> {
        self.stderr_buffer.take()
    }

    /// Get current execution status
    pub fn status(&self) -> &ExecutionStatus {
        &self.status
    }

    /// Set execution status
    pub fn set_status(&mut self, status: ExecutionStatus) {
        self.status = status;
    }

    /// Get exit code if available
    pub fn exit_code(&self) -> Option<u32> {
        self.exit_code
    }

    /// Set exit code
    pub fn set_exit_code(&mut self, code: u32) {
        self.exit_code = Some(code);
    }

    /// Check if stream is closed
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Check if execution is complete
    pub fn is_complete(&self) -> bool {
        matches!(
            self.status,
            ExecutionStatus::Completed | ExecutionStatus::Failed(_) | ExecutionStatus::Cancelled
        ) && self.closed
    }
}

/// Manager for coordinating multiple node streams
///
/// This manager handles polling all node streams in a non-blocking manner
/// and provides access to their current state and output.
pub struct MultiNodeStreamManager {
    streams: Vec<NodeStream>,
}

impl MultiNodeStreamManager {
    /// Create a new empty stream manager
    pub fn new() -> Self {
        Self {
            streams: Vec::new(),
        }
    }

    /// Add a new node stream
    pub fn add_stream(&mut self, node: Node, receiver: mpsc::Receiver<CommandOutput>) {
        self.streams.push(NodeStream::new(node, receiver));
    }

    /// The same for a host whose task sets `end` if there is no exit code.
    pub(crate) fn add_stream_with_end(
        &mut self,
        node: Node,
        receiver: mpsc::Receiver<CommandOutput>,
        end: Arc<OnceLock<ExecutionStatus>>,
    ) {
        let mut stream = NodeStream::new(node, receiver);
        stream.end = end;
        self.streams.push(stream);
    }

    /// Let all streams together keep a fixed amount, for a caller that does not take
    /// their output out of the buffers.
    pub(crate) fn share_buffers(&mut self) {
        let buffers = 2 * self.streams.len().max(1);
        self.limit_buffers((ALL_BUFFERS / buffers).clamp(MIN_BUFFER_SIZE, MAX_BUFFER_SIZE));
    }

    /// The end of [`Self::share_buffers`]. A caller that takes the output after every
    /// poll would otherwise not get all of it.
    pub(crate) fn unshare_buffers(&mut self) {
        self.limit_buffers(MAX_BUFFER_SIZE);
    }

    fn limit_buffers(&mut self, limit: usize) {
        for stream in &mut self.streams {
            stream.stdout_buffer.limit = limit;
            stream.stderr_buffer.limit = limit;
        }
    }

    /// Poll all streams for new output (non-blocking)
    ///
    /// Returns true if any stream received new data
    pub fn poll_all(&mut self) -> bool {
        let mut any_received = false;
        for stream in &mut self.streams {
            if stream.poll() {
                any_received = true;
            }
        }
        any_received
    }

    /// Wait until the next poll of a stream finds something.
    pub(crate) async fn arrival(&mut self) {
        std::future::poll_fn(|context| {
            let mut streams = self.streams.iter_mut();
            if streams.any(|stream| stream.has_arrived(context)) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    /// Whether a stream had more output than the last poll took.
    pub(crate) fn has_more(&self) -> bool {
        self.streams.iter().any(|stream| stream.has_more)
    }

    /// Get all streams
    pub fn streams(&self) -> &[NodeStream] {
        &self.streams
    }

    /// Get mutable access to all streams
    pub fn streams_mut(&mut self) -> &mut [NodeStream] {
        &mut self.streams
    }

    /// Check if all streams are complete
    pub fn all_complete(&self) -> bool {
        !self.streams.is_empty() && self.streams.iter().all(|s| s.is_complete())
    }

    /// Get count of successfully completed streams (not failed)
    pub fn completed_count(&self) -> usize {
        self.streams
            .iter()
            .filter(|s| matches!(s.status(), ExecutionStatus::Completed) && s.is_closed())
            .count()
    }

    /// Get count of failed streams
    pub fn failed_count(&self) -> usize {
        self.streams
            .iter()
            .filter(|s| matches!(s.status(), ExecutionStatus::Failed(_)))
            .count()
    }

    /// Get count of streams that were cancelled because another host failed
    pub fn cancelled_count(&self) -> usize {
        self.streams
            .iter()
            .filter(|s| matches!(s.status(), ExecutionStatus::Cancelled))
            .count()
    }

    /// Get total stream count
    pub fn total_count(&self) -> usize {
        self.streams.len()
    }
}

impl Default for MultiNodeStreamManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn test_node_stream_creation() {
        let node = Node::new("localhost".to_string(), 22, "test".to_string());
        let (_tx, rx) = mpsc::channel(100);
        let stream = NodeStream::new(node, rx);

        assert_eq!(stream.status(), &ExecutionStatus::Pending);
        assert_eq!(stream.exit_code(), None);
        assert!(!stream.is_closed());
        assert!(!stream.is_complete());
    }

    /// Not even with `-vvv`. The log may go to a pipe that nobody reads.
    #[tokio::test]
    async fn a_silent_poll_logs_nothing() {
        let log = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::sync::Arc::new(log.reopen().unwrap()))
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let node = Node::new("localhost".to_string(), 22, "test".to_string());
        let (tx, rx) = mpsc::channel(3);
        let mut stream = NodeStream::new(node, rx);
        let data = Bytes::from(vec![0; MAX_BUFFER_SIZE + 1]);
        tx.send(CommandOutput::StdOut(data)).await.unwrap();
        tx.send(CommandOutput::ExitCode(42)).await.unwrap();
        drop(tx);
        while !stream.is_complete() {
            stream.poll_silently();
        }
        assert_eq!(std::fs::read_to_string(log.path()).unwrap(), "");
        assert_eq!(stream.take_warnings().len(), 1);
    }

    #[tokio::test]
    async fn test_node_stream_polling() {
        let node = Node::new("localhost".to_string(), 22, "test".to_string());
        let (tx, rx) = mpsc::channel(100);
        let mut stream = NodeStream::new(node, rx);

        // Send some output
        let data = Bytes::from(b"test output".to_vec());
        tx.send(CommandOutput::StdOut(data)).await.unwrap();

        // Poll should receive data
        assert!(stream.poll());
        assert_eq!(stream.stdout(), b"test output");
        assert_eq!(stream.status(), &ExecutionStatus::Running);
    }

    #[tokio::test]
    async fn test_node_stream_take_buffers() {
        let node = Node::new("localhost".to_string(), 22, "test".to_string());
        let (tx, rx) = mpsc::channel(100);
        let mut stream = NodeStream::new(node, rx);

        // Send output
        let data = Bytes::from(b"test".to_vec());
        tx.send(CommandOutput::StdOut(data)).await.unwrap();

        stream.poll();
        let stdout = stream.take_stdout();
        assert_eq!(stdout, b"test");
        assert!(stream.stdout().is_empty());
    }

    #[tokio::test]
    async fn test_node_stream_completion() {
        let node = Node::new("localhost".to_string(), 22, "test".to_string());
        let (tx, rx) = mpsc::channel(100);
        let mut stream = NodeStream::new(node, rx);

        // Close channel
        drop(tx);

        // Poll should detect closure
        stream.poll();
        assert!(stream.is_closed());
        assert!(stream.is_complete());
        assert_eq!(stream.status(), &ExecutionStatus::Completed);
    }

    #[tokio::test]
    async fn test_multi_node_stream_manager() {
        let mut manager = MultiNodeStreamManager::new();

        // Add multiple streams
        let node1 = Node::new("host1".to_string(), 22, "node1".to_string());
        let (_tx1, rx1) = mpsc::channel(100);
        manager.add_stream(node1, rx1);

        let node2 = Node::new("host2".to_string(), 22, "node2".to_string());
        let (_tx2, rx2) = mpsc::channel(100);
        manager.add_stream(node2, rx2);

        assert_eq!(manager.total_count(), 2);
        assert_eq!(manager.completed_count(), 0);
    }

    #[tokio::test]
    async fn test_multi_node_stream_poll_all() {
        let mut manager = MultiNodeStreamManager::new();

        let node1 = Node::new("host1".to_string(), 22, "node1".to_string());
        let (tx1, rx1) = mpsc::channel(100);
        manager.add_stream(node1, rx1);

        // Send data
        let data = Bytes::from(b"output1".to_vec());
        tx1.send(CommandOutput::StdOut(data)).await.unwrap();

        // Poll all should receive data
        assert!(manager.poll_all());
        assert_eq!(manager.streams()[0].stdout(), b"output1");
    }

    #[tokio::test]
    async fn test_multi_node_stream_all_complete() {
        let mut manager = MultiNodeStreamManager::new();

        let node1 = Node::new("host1".to_string(), 22, "node1".to_string());
        let (tx1, rx1) = mpsc::channel(100);
        manager.add_stream(node1, rx1);

        let node2 = Node::new("host2".to_string(), 22, "node2".to_string());
        let (tx2, rx2) = mpsc::channel(100);
        manager.add_stream(node2, rx2);

        // Close both channels
        drop(tx1);
        drop(tx2);

        // Poll should detect both completed
        manager.poll_all();
        assert!(manager.all_complete());
        assert_eq!(manager.completed_count(), 2);
    }

    #[test]
    fn a_full_buffer_keeps_the_most_recent_data() {
        let mut buffer = RollingBuffer::new();
        let mut warnings = 0;
        for index in 0..=(MAX_BUFFER_SIZE + MAX_BUFFER_SIZE / 4) / 1024 {
            warnings += usize::from(buffer.append(&[index as u8; 1024]));
        }
        assert_eq!(warnings, 1);
        assert_eq!(buffer.data.len(), MAX_BUFFER_SIZE);
        assert_eq!(buffer.as_slice().len(), MAX_BUFFER_SIZE);

        // An endless output would cause a warning for every 2.5 MB.
        assert!(!buffer.append(b"end"), "warns again");
        assert_ne!(buffer.data.len(), MAX_BUFFER_SIZE, "moves data each time");
        assert_eq!(buffer.as_slice().len(), MAX_BUFFER_SIZE);
        assert!(buffer.as_slice().ends_with(b"end"));
        let expected = buffer.as_slice().to_vec();
        assert!(buffer.take() == expected);
        assert_eq!(
            buffer.bytes_dropped + MAX_BUFFER_SIZE,
            buffer.total_bytes_received
        );
        assert!(buffer.as_slice().is_empty());
    }

    /// The TUI keeps the output until it ends, so many hosts would need more memory than
    /// there is.
    #[tokio::test]
    async fn many_hosts_share_the_memory_of_the_tui() {
        const CHUNK: usize = 32 * 1024;
        for (hosts, expected) in [
            (1, MAX_BUFFER_SIZE),
            (25, MAX_BUFFER_SIZE),
            (100, ALL_BUFFERS / 200),
        ] {
            let mut manager = MultiNodeStreamManager::new();
            let mut senders = Vec::new();
            for host in 0..hosts {
                let node = Node::new(format!("host{host}"), 22, "test".to_string());
                let (sender, receiver) = mpsc::channel(tui_channel_capacity(hosts));
                manager.add_stream(node, receiver);
                senders.push(sender);
            }
            manager.share_buffers();
            let sender = &senders[hosts - 1];
            for index in 0..2 * MAX_BUFFER_SIZE / CHUNK {
                let chunk = Bytes::from(vec![index as u8; CHUNK]);
                while sender
                    .try_send(CommandOutput::StdOut(chunk.clone()))
                    .is_err()
                {
                    manager.poll_all();
                }
            }
            manager.poll_all();
            let stream = &mut manager.streams_mut()[hosts - 1];
            assert_eq!(stream.stdout().len(), expected, "{hosts}");
            assert!(stream.stdout_buffer.data.len() <= expected * 5 / 4);
            assert_eq!(stream.stdout().last(), Some(&127));
            // All together, as the server also waits when a channel is full.
            assert!(hosts * tui_channel_capacity(hosts) * CHUNK <= 256 * 1024 * 1024);

            // Another mode takes the output, and gets all of a poll.
            manager.unshare_buffers();
            let _ = manager.streams_mut()[hosts - 1].take_stdout();
            for _ in 0..16 {
                let chunk = Bytes::from(vec![0; 8 * CHUNK]);
                senders[hosts - 1]
                    .try_send(CommandOutput::StdOut(chunk))
                    .unwrap();
            }
            manager.poll_all();
            assert_eq!(manager.streams()[hosts - 1].stdout().len(), 128 * CHUNK);
        }
    }

    /// The channel of a fast host is never empty.
    #[tokio::test]
    async fn a_poll_ends_while_a_host_keeps_sending() {
        let node = Node::new("localhost".to_string(), 22, "test".to_string());
        let (sender, receiver) = mpsc::channel(2 * MAX_CHUNKS_PER_POLL);
        let mut stream = NodeStream::new(node, receiver);
        for _ in 0..MAX_CHUNKS_PER_POLL + 1 {
            let chunk = CommandOutput::StdOut(Bytes::from_static(b"x"));
            sender.try_send(chunk).unwrap();
        }
        drop(sender);

        assert!(stream.poll());
        assert_eq!(stream.stdout().len(), MAX_CHUNKS_PER_POLL);
        assert!(!stream.is_complete());
        assert!(stream.poll());
        assert_eq!(stream.stdout().len(), MAX_CHUNKS_PER_POLL + 1);
        assert!(stream.is_complete());
    }

    /// The first chunk is taken to wake the caller, and must not be lost.
    #[tokio::test(start_paused = true)]
    async fn the_arrival_of_output_and_the_end_of_a_host_end_the_wait() {
        async fn arrives(manager: &mut MultiNodeStreamManager) -> bool {
            let limit = std::time::Duration::from_secs(1);
            let wait = tokio::time::timeout(limit, manager.arrival());
            wait.await.is_ok()
        }

        let mut manager = MultiNodeStreamManager::new();
        let mut senders = Vec::new();
        for _ in 0..2 {
            let node = Node::new("localhost".to_string(), 22, "test".to_string());
            let (sender, receiver) = mpsc::channel(CHANNEL);
            manager.add_stream(node, receiver);
            senders.push(sender);
        }
        assert!(!arrives(&mut manager).await);

        let second = senders.pop().unwrap();
        let sending = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            for text in ["one ", "two ", "three"] {
                let chunk = CommandOutput::StdOut(Bytes::from_static(text.as_bytes()));
                second.send(chunk).await.unwrap();
            }
            second
        });
        assert!(arrives(&mut manager).await);
        assert!(arrives(&mut manager).await, "it is still there");
        let second = sending.await.unwrap();
        assert!(manager.poll_all());
        assert_eq!(manager.streams()[1].stdout(), b"one two three");
        assert!(!arrives(&mut manager).await);

        drop(second);
        assert!(arrives(&mut manager).await);
        manager.poll_all();
        assert!(manager.streams()[1].is_complete());
        assert!(!arrives(&mut manager).await, "the end arrives only once");
    }

    /// Streaming mode takes the output after each poll.
    #[tokio::test]
    async fn output_taken_after_every_poll_is_complete() {
        let node = Node::new("localhost".to_string(), 22, "test".to_string());
        let (sender, receiver) = mpsc::channel(MAX_CHUNKS_PER_POLL);
        let mut manager = MultiNodeStreamManager::new();
        manager.add_stream(node, receiver);
        // More than a buffer keeps, waiting after a pause of the reader.
        for index in 0..500 {
            let chunk = Bytes::from(vec![index as u8; 32 * 1024]);
            sender.try_send(CommandOutput::StdOut(chunk)).unwrap();
        }
        drop(sender);

        let mut chunks = 0;
        while !manager.all_complete() {
            manager.poll_all();
            assert_ne!(manager.has_more(), manager.all_complete());
            for chunk in manager.streams_mut()[0].take_stdout().chunks(32 * 1024) {
                assert!(chunk.iter().all(|byte| *byte == chunks as u8));
                chunks += 1;
            }
        }
        assert_eq!(chunks, 500);
    }
}
