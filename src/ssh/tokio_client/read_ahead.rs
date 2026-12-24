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

//! A connection that goes on reading while a write waits.
//!
//! A russh session does not read from its connection while it writes to it. Two
//! of them that both send a lot fill the buffers of both directions, and then
//! each one waits for the other to read. It is enough that one side reads, as
//! OpenSSH does, so the client reads into memory for as long as a write waits.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf as _, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::poll_read_buf;

/// The most to keep. The channel windows allow a server 2 MiB per channel, so
/// that only a server that ignores them, or fills very many, gets this far.
const LIMIT: usize = 64 * 1024 * 1024;
/// The room for one read.
const STEP: usize = 64 * 1024;

/// Both halves must belong to one task, as in a russh session: a read during a
/// write leaves only the task of the writer to be woken.
pub(crate) struct ReadAhead<S> {
    inner: S,
    ahead: BytesMut,
    /// The end of the input or its error, to be given after `ahead`.
    end: Option<io::Result<()>>,
}

impl<S: AsyncRead + Unpin> ReadAhead<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            ahead: BytesMut::new(),
            end: None,
        }
    }

    /// Read what there is, and have the task woken for more.
    fn read_ahead(&mut self, context: &mut Context<'_>) {
        while self.end.is_none() && self.ahead.len() < LIMIT {
            self.ahead.reserve(STEP);
            match poll_read_buf(Pin::new(&mut self.inner), context, &mut self.ahead) {
                Poll::Ready(Ok(0)) => self.end = Some(Ok(())),
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(error)) => self.end = Some(Err(error)),
                Poll::Pending => return,
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ReadAhead<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.ahead.is_empty() {
            let count = self.ahead.len().min(buffer.remaining());
            buffer.put_slice(&self.ahead[..count]);
            self.ahead.advance(count);
            if self.ahead.is_empty() {
                // Gives the memory back.
                self.ahead = BytesMut::new();
            }
            return Poll::Ready(Ok(()));
        }
        match self.end.take() {
            Some(Ok(())) => {
                self.end = Some(Ok(()));
                Poll::Ready(Ok(()))
            }
            Some(Err(error)) => Poll::Ready(Err(error)),
            None => Pin::new(&mut self.inner).poll_read(context, buffer),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ReadAhead<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(context, data);
        if result.is_pending() {
            self.read_ahead(context);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(context);
        if result.is_pending() {
            self.read_ahead(context);
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
    use tokio::time::timeout;

    const SIZE: usize = 1_000_000;

    /// Write everything, then read everything, like a session that is busy.
    async fn write_then_read(mut stream: impl AsyncRead + AsyncWrite + Unpin, value: u8) {
        stream.write_all(&vec![value; SIZE]).await.unwrap();
        stream.flush().await.unwrap();
        let mut received = vec![0; SIZE];
        stream.read_exact(&mut received).await.unwrap();
        assert!(received.iter().all(|byte| *byte == 3 - value));
    }

    async fn both<L, R>(left: L, right: R) -> bool
    where
        L: AsyncRead + AsyncWrite + Unpin,
        R: AsyncRead + AsyncWrite + Unpin,
    {
        let transfers = async {
            tokio::join!(write_then_read(left, 1), write_then_read(right, 2));
        };
        timeout(Duration::from_secs(5), transfers).await.is_ok()
    }

    #[tokio::test]
    async fn one_side_that_reads_ahead_is_enough() {
        let (left, right) = tokio::io::duplex(1000);
        assert!(!both(left, right).await);
        let (left, right) = tokio::io::duplex(1000);
        assert!(both(ReadAhead::new(left), right).await);
    }

    async fn blocked_write(stream: &mut ReadAhead<DuplexStream>) {
        let write = stream.write_all(&[0; 100]);
        assert!(timeout(Duration::from_millis(50), write).await.is_err());
    }

    #[tokio::test]
    async fn the_end_comes_after_the_data() {
        let (left, mut right) = tokio::io::duplex(10);
        let mut stream = ReadAhead::new(left);
        right.write_all(b"hello").await.unwrap();
        right.shutdown().await.unwrap();
        blocked_write(&mut stream).await;
        assert_eq!(stream.ahead.len(), 5);
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"hello");
        assert_eq!(stream.read(&mut [0; 4]).await.unwrap(), 0);
    }
}
