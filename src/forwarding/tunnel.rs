//! Bidirectional data tunneling for SSH port forwarding
//!
//! This module provides efficient bidirectional data transfer between TCP sockets
//! and SSH channels using async I/O. It handles the core data pumping functionality
//! required by all port forwarding implementations.
//!
//! # Features
//!
//! - **Bidirectional Transfer**: Simultaneous data transfer in both directions
//! - **Zero-Copy Operations**: Efficient buffer management with pooling
//! - **Graceful Shutdown**: Proper cleanup on connection close or errors
//! - **Error Recovery**: Resilient handling of temporary I/O errors
//! - **Flow Control**: Respects SSH channel and TCP socket flow control
//! - **Metrics Collection**: Transfer statistics and error reporting
//!
//! # Architecture
//!
//! The tunnel consists of two directions that run at the same time:
//! - **Local→Remote**: Reads from local socket, writes to SSH channel
//! - **Remote→Local**: Reads from SSH channel, writes to local socket
//!
//! Neither waits for the other. A peer may read only while what it sends is
//! read, and would otherwise stop the tunnel for good. The end of one direction
//! is passed on and leaves the other one open.

use crate::ssh::tokio_client::channel_output::ChannelOutput;
use crate::utils::buffer_pool::global;
use anyhow::Result;
use bytes::Bytes;
use russh::{Channel, ChannelMsg, ChannelWriteHalf};
use std::io::ErrorKind;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, trace};

/// Statistics for a tunnel session
#[derive(Debug)]
pub struct TunnelStats {
    /// Bytes transferred from local to remote
    pub bytes_local_to_remote: Arc<AtomicU64>,
    /// Bytes transferred from remote to local
    pub bytes_remote_to_local: Arc<AtomicU64>,
    /// Start time of the tunnel
    pub started_at: Instant,
    /// Number of I/O errors encountered
    pub error_count: Arc<AtomicU64>,
}

impl Default for TunnelStats {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelStats {
    pub fn new() -> Self {
        Self {
            bytes_local_to_remote: Arc::new(AtomicU64::new(0)),
            bytes_remote_to_local: Arc::new(AtomicU64::new(0)),
            started_at: Instant::now(),
            error_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Get total bytes transferred in both directions
    pub fn total_bytes(&self) -> u64 {
        self.bytes_local_to_remote.load(Ordering::Relaxed)
            + self.bytes_remote_to_local.load(Ordering::Relaxed)
    }

    /// Get duration since tunnel started
    pub fn duration(&self) -> std::time::Duration {
        self.started_at.elapsed()
    }

    /// Get error count
    pub fn errors(&self) -> u64 {
        self.error_count.load(Ordering::Relaxed)
    }
}

/// Bidirectional tunnel between TCP socket and SSH channel
#[allow(dead_code)] // Individual fields used differently
pub struct Tunnel {
    stats: TunnelStats,
    cancel_token: CancellationToken,
}

impl Tunnel {
    /// Create a new tunnel
    pub fn new() -> Self {
        Self {
            stats: TunnelStats::new(),
            cancel_token: CancellationToken::new(),
        }
    }

    /// Start bidirectional data transfer between a local byte stream and an
    /// SSH channel.
    ///
    /// Both directions run at the same time, see the module documentation.
    /// The stream is usually a TCP socket, but Unix-domain forwarding passes a
    /// `UnixStream` through the same relay.
    ///
    /// # Arguments
    /// - `tcp_stream`: Local connection (TCP or Unix-domain)
    /// - `ssh_channel`: SSH channel for remote communication
    /// - `cancel_token`: Token for coordinated cancellation
    ///
    /// # Returns
    /// Transfer statistics upon completion
    pub async fn run<S>(
        tcp_stream: S,
        ssh_channel: Channel<russh::client::Msg>,
        cancel_token: CancellationToken,
    ) -> Result<TunnelStats>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (reader, writer) = ssh_channel.split();
        let reader = ChannelOutput::for_forwarding(reader);
        let result = Self::relay(tcp_stream, reader, &writer, cancel_token).await;
        // This fails only if the whole connection to the server is gone.
        if let Err(error) = writer.close().await {
            debug!("Failed to close SSH channel: {error}");
        }
        result
    }

    /// Like [`Self::run`], but the caller has to close the channel.
    pub(crate) async fn relay<S>(
        tcp_stream: S,
        mut remote_reader: ChannelOutput,
        remote_writer: &ChannelWriteHalf<russh::client::Msg>,
        cancel_token: CancellationToken,
    ) -> Result<TunnelStats>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let stats = TunnelStats::new();
        let (mut local_reader, mut local_writer) = tokio::io::split(tcp_stream);
        // Cancelled when the local side gets no more data.
        let delivered = CancellationToken::new();

        debug!("Starting bidirectional tunnel");

        // Ends with `Continue` when the other direction may go on.
        let upload = async {
            let mut buffer = global::get_medium_buffer();
            buffer.resize(buffer.capacity(), 0);
            loop {
                let count = match local_reader.read(buffer.as_mut_slice()).await {
                    Ok(0) => {
                        trace!("The local side sends no more");
                        if let Err(error) = remote_writer.eof().await {
                            debug!("Failed to send EOF to SSH channel: {error}");
                        }
                        return Ok(ControlFlow::Continue(()));
                    }
                    Ok(count) => count,
                    Err(error) => {
                        stats.error_count.fetch_add(1, Ordering::Relaxed);
                        if is_closed(&error) {
                            trace!("Local connection closed: {error}");
                            return Ok(ControlFlow::Break(()));
                        }
                        error!("TCP read error: {error}");
                        return Err(anyhow::anyhow!("TCP read error: {error}"));
                    }
                };
                let data = Bytes::copy_from_slice(&buffer.as_slice()[..count]);
                if let Err(error) = remote_writer.data_bytes(data).await {
                    stats.error_count.fetch_add(1, Ordering::Relaxed);
                    error!("Failed to write to SSH channel: {error}");
                    return Err(anyhow::anyhow!("SSH channel write error: {error}"));
                }
                stats
                    .bytes_local_to_remote
                    .fetch_add(count as u64, Ordering::Relaxed);
                trace!("Forwarded {count} bytes TCP→SSH");
            }
        };
        // Ends when the channel does.
        let download = async {
            while let Some(message) = remote_reader.wait().await {
                match message {
                    // The local side may have closed after its last data, which
                    // still has to reach the remote side. The rest from there is
                    // dropped, as OpenSSH does.
                    ChannelMsg::Data { .. } if delivered.is_cancelled() => {}
                    ChannelMsg::Data { data } => {
                        let written = remote_reader.during(local_writer.write_all(&data)).await;
                        if let Err(error) = written {
                            stats.error_count.fetch_add(1, Ordering::Relaxed);
                            if is_closed(&error) {
                                trace!("Local connection closed: {error}");
                                delivered.cancel();
                                continue;
                            }
                            error!("TCP write error: {error}");
                            return Err(anyhow::anyhow!("TCP write error: {error}"));
                        }
                        stats
                            .bytes_remote_to_local
                            .fetch_add(data.len() as u64, Ordering::Relaxed);
                        trace!("Forwarded {} bytes SSH→TCP", data.len());
                    }
                    ChannelMsg::Eof => {
                        trace!("The remote side sends no more");
                        if let Err(error) = local_writer.shutdown().await {
                            trace!("Failed to pass on the end: {error}");
                        }
                        delivered.cancel();
                    }
                    ChannelMsg::Close => break,
                    other => trace!("Ignoring SSH channel message: {other:?}"),
                }
            }
            Ok(())
        };
        let relay = async {
            tokio::pin!(upload, download);
            tokio::select! {
                biased;
                result = &mut download => return result,
                result = &mut upload => if result?.is_break() {
                    return Ok(());
                },
            }
            tokio::select! {
                biased;
                result = &mut download => result,
                () = delivered.cancelled() => Ok(()),
            }
        };
        tokio::select! {
            result = relay => result?,
            () = cancel_token.cancelled() => trace!("Tunnel cancelled"),
        }

        // Log final statistics
        let l2r_bytes = stats.bytes_local_to_remote.load(Ordering::Relaxed);
        let r2l_bytes = stats.bytes_remote_to_local.load(Ordering::Relaxed);
        let errors = stats.error_count.load(Ordering::Relaxed);
        let duration = stats.duration();

        debug!(
            "Tunnel completed: {} bytes L→R, {} bytes R→L, {} errors, duration: {:?}",
            l2r_bytes, r2l_bytes, errors, duration
        );

        Ok(stats)
    }

    /// Run tunnel with automatic statistics reporting
    ///
    /// Similar to `run` but periodically reports transfer statistics via a callback.
    /// Useful for monitoring long-running tunnels.
    pub async fn run_with_stats<S, F>(
        tcp_stream: S,
        ssh_channel: Channel<russh::client::Msg>,
        cancel_token: CancellationToken,
        mut stats_callback: F,
        report_interval: std::time::Duration,
    ) -> Result<TunnelStats>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        F: FnMut(&TunnelStats) + Send + 'static,
    {
        let stats = TunnelStats::new();
        let stats_clone = TunnelStats {
            bytes_local_to_remote: Arc::clone(&stats.bytes_local_to_remote),
            bytes_remote_to_local: Arc::clone(&stats.bytes_remote_to_local),
            started_at: stats.started_at,
            error_count: Arc::clone(&stats.error_count),
        };

        let reporting_cancel = cancel_token.clone();

        // Spawn stats reporting task
        let stats_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(report_interval);

            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        stats_callback(&stats_clone);
                    }
                    _ = reporting_cancel.cancelled() => {
                        // Final stats report
                        stats_callback(&stats_clone);
                        break;
                    }
                }
            }
        });

        // Run the main tunnel
        let result = Self::run(tcp_stream, ssh_channel, cancel_token).await;

        // Clean up stats reporting
        stats_task.abort();
        let _ = stats_task.await;

        result
    }
}

/// Whether the local peer closed the connection, which is no failure.
fn is_closed(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::BrokenPipe | ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset
    )
}

impl Default for Tunnel {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::sleep;

    #[test]
    fn test_tunnel_stats() {
        let stats = TunnelStats::new();

        assert_eq!(stats.total_bytes(), 0);
        assert_eq!(stats.errors(), 0);

        stats.bytes_local_to_remote.store(100, Ordering::Relaxed);
        stats.bytes_remote_to_local.store(200, Ordering::Relaxed);
        stats.error_count.store(1, Ordering::Relaxed);

        assert_eq!(stats.total_bytes(), 300);
        assert_eq!(stats.errors(), 1);
    }

    #[tokio::test]
    async fn test_tunnel_cancellation() {
        let cancel_token = CancellationToken::new();

        // Simulate immediate cancellation
        cancel_token.cancel();

        // The tunnel would need actual TCP and SSH channel for full testing
        // This test verifies the cancellation token works as expected
        tokio::select! {
            _ = cancel_token.cancelled() => {
                // Expected path
                // Test passes if we reach here
            }
            _ = sleep(Duration::from_millis(100)) => {
                panic!("Cancellation should be immediate");
            }
        }
    }

    #[test]
    fn test_stats_atomic_operations() {
        let stats = TunnelStats::new();

        // Test concurrent access (simulated)
        let bytes = Arc::clone(&stats.bytes_local_to_remote);
        bytes.fetch_add(50, Ordering::Relaxed);
        bytes.fetch_add(25, Ordering::Relaxed);

        assert_eq!(bytes.load(Ordering::Relaxed), 75);
        assert_eq!(stats.total_bytes(), 75);
    }
}
