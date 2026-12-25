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
//! each one waits for the other to read, forever. It is enough that one side
//! reads, as OpenSSH does. bssh and bssh-server both do, for the sake of older
//! versions and other programs with russh at the other end: they read into memory
//! for as long as a write waits.
//!
//! No timer of russh runs during a write either. The streams inside this one limit
//! how long the other side may be silent: `ServerAlive` in bssh, `Watched` in
//! bssh-server.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf as _, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::poll_read_buf;

/// The size of the parts in memory.
const PART: usize = 64 * 1024;

/// Both halves must belong to one task, as in a russh session: a read during a
/// write leaves only the task of the writer to be woken.
pub(crate) struct ReadAhead<S, L> {
    inner: S,
    /// How many bytes may wait here. It can change.
    limit: L,
    ahead: Parts,
    /// The end of the input or its error, to be given after `ahead`.
    end: Option<io::Result<()>>,
}

/// Bytes in parts, so that growing copies nothing, and what was read is free.
#[derive(Default)]
struct Parts {
    parts: VecDeque<BytesMut>,
    length: usize,
}

impl Parts {
    /// The last part, with room for more.
    fn room(&mut self) -> &mut BytesMut {
        let is_full = |part: &BytesMut| part.len() == part.capacity();
        if self.parts.back().is_none_or(is_full) {
            self.parts.push_back(BytesMut::with_capacity(PART));
        }
        let last = self.parts.len() - 1;
        &mut self.parts[last]
    }

    fn drop_empty(&mut self) {
        if self.length == 0 {
            self.parts = VecDeque::new();
        }
    }

    fn take(&mut self, buffer: &mut ReadBuf<'_>) {
        while buffer.remaining() > 0
            && let Some(part) = self.parts.front_mut()
        {
            let count = part.len().min(buffer.remaining());
            buffer.put_slice(&part[..count]);
            part.advance(count);
            self.length -= count;
            if part.is_empty() {
                self.parts.pop_front();
            }
        }
        self.drop_empty();
    }
}

impl<S, L> ReadAhead<S, L>
where
    S: AsyncRead + Unpin,
    L: Fn() -> usize + Unpin,
{
    pub(crate) fn new(inner: S, limit: L) -> Self {
        Self {
            inner,
            limit,
            ahead: Parts::default(),
            end: None,
        }
    }

    /// Read what there is, and have the task woken for more.
    fn read_ahead(&mut self, context: &mut Context<'_>) {
        while self.end.is_none() && self.ahead.length < (self.limit)() {
            let room = self.ahead.room();
            match poll_read_buf(Pin::new(&mut self.inner), context, room) {
                Poll::Ready(Ok(0)) => self.end = Some(Ok(())),
                Poll::Ready(Ok(count)) => self.ahead.length += count,
                Poll::Ready(Err(error)) => self.end = Some(Err(error)),
                Poll::Pending => break,
            }
        }
    }

    /// Go on reading if a write waits.
    fn during_write<T>(
        &mut self,
        context: &mut Context<'_>,
        write: impl FnOnce(Pin<&mut S>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let result = write(Pin::new(&mut self.inner), context);
        if result.is_pending() {
            self.read_ahead(context);
        } else {
            self.ahead.drop_empty();
        }
        result
    }
}

impl<S, L> AsyncRead for ReadAhead<S, L>
where
    S: AsyncRead + Unpin,
    L: Fn() -> usize + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.ahead.length > 0 {
            self.ahead.take(buffer);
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

impl<S, L> AsyncWrite for ReadAhead<S, L>
where
    S: AsyncRead + AsyncWrite + Unpin,
    L: Fn() -> usize + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.during_write(context, |inner, context| inner.poll_write(context, data))
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.during_write(context, |inner, context| inner.poll_flush(context))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.during_write(context, |inner, context| inner.poll_shutdown(context))
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::task::ready;
    use std::time::Duration;

    use super::*;
    use futures::{FutureExt as _, poll};
    use rand::rngs::StdRng;
    use rand::{RngExt as _, SeedableRng as _};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
    use tokio::time::timeout;

    const SIZE: usize = 1_000_000;
    const NO_LIMIT: fn() -> usize = || usize::MAX;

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
        timeout(Duration::from_secs(60), transfers).await.is_ok()
    }

    /// Nothing else runs in these tests, so the time jumps over each wait.
    #[tokio::test(start_paused = true)]
    async fn one_side_that_reads_ahead_is_enough() {
        let (left, right) = tokio::io::duplex(1000);
        assert!(!both(left, right).await);
        let (left, right) = tokio::io::duplex(1000);
        assert!(both(ReadAhead::new(left, NO_LIMIT), right).await);
        let (left, right) = tokio::io::duplex(1000);
        assert!(both(left, ReadAhead::new(right, NO_LIMIT)).await);
    }

    type Stream<L> = ReadAhead<DuplexStream, L>;

    async fn blocked_write(stream: &mut Stream<impl Fn() -> usize + Unpin>) {
        let write = stream.write_all(&[0; 2000]);
        assert!(timeout(Duration::from_millis(50), write).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn the_end_comes_after_the_data() {
        let (left, mut right) = tokio::io::duplex(10);
        let mut stream = ReadAhead::new(left, NO_LIMIT);
        right.write_all(b"hello").await.unwrap();
        right.shutdown().await.unwrap();
        blocked_write(&mut stream).await;
        assert_eq!(stream.ahead.length, 5);
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"hello");
        assert_eq!(stream.read(&mut [0; 4]).await.unwrap(), 0);
    }

    /// The data stay in order over many parts, and the memory is given back.
    #[tokio::test(start_paused = true)]
    async fn the_data_are_as_they_were_sent() {
        let data: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
        let (left, mut right) = tokio::io::duplex(1000);
        let mut stream = ReadAhead::new(left, NO_LIMIT);
        let (sent, ()) = tokio::join!(right.write_all(&data), blocked_write(&mut stream));
        sent.unwrap();
        assert!(stream.ahead.length > SIZE - 1000);
        let mut received = vec![0; SIZE];
        for part in received.chunks_mut(777) {
            stream.read_exact(part).await.unwrap();
        }
        assert!(received == data);
        assert_eq!(stream.ahead.parts.capacity(), 0);
    }

    /// A peer that takes nothing cannot fill the memory. The limit may change
    /// while the write waits.
    #[tokio::test(start_paused = true)]
    async fn the_limit_holds() {
        let limit = std::cell::Cell::new(5000);
        let (left, mut right) = tokio::io::duplex(1000);
        let mut stream = ReadAhead::new(left, || limit.get());
        for expected in [5000, 300_000] {
            limit.set(expected);
            let sent = async {
                let _ = timeout(Duration::from_millis(40), right.write_all(&vec![1; SIZE])).await;
            };
            tokio::join!(sent, blocked_write(&mut stream));
            let length = stream.ahead.length;
            assert!((expected..=expected + PART).contains(&length), "{length}");
            assert!(stream.ahead.parts.len() <= expected / PART + 2);
        }
        // Reading makes room again.
        stream.read_exact(&mut [0; 300_000]).await.unwrap();
        blocked_write(&mut stream).await;
        assert!(right.write(&[1; 10]).now_or_never().is_some());
    }

    /// A stream that gives and takes less than it could, or nothing until it wakes
    /// the task.
    struct Moody {
        inner: DuplexStream,
        random: StdRng,
        /// So many bytes can be read before the connection fails.
        left: usize,
    }

    impl Moody {
        /// How many of `most` bytes to pass on now.
        fn count(&mut self, context: &Context<'_>, most: usize) -> Poll<usize> {
            if self.random.random_ratio(1, 4) {
                context.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(self.random.random_range(1..=most))
        }
    }

    impl AsyncRead for Moody {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.left == 0 {
                // A socket also wakes whoever waits to write then.
                context.waker().wake_by_ref();
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            let most = buffer.remaining().min(self.left);
            let mut part = vec![0; ready!(self.count(context, most))];
            let mut part = ReadBuf::new(&mut part);
            ready!(Pin::new(&mut self.inner).poll_read(context, &mut part))?;
            self.left -= part.filled().len();
            buffer.put_slice(part.filled());
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Moody {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.left == 0 {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let count = ready!(self.count(context, data.len()));
            Pin::new(&mut self.inner).poll_write(context, &data[..count])
        }

        fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(self.count(context, 1));
            Pin::new(&mut self.inner).poll_flush(context)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            ready!(self.count(context, 1));
            Pin::new(&mut self.inner).poll_shutdown(context)
        }
    }

    /// Send and receive as a russh session does: a read goes on over many turns, and
    /// a write is waited for. Returns what has arrived and how that ended.
    async fn session(
        stream: impl AsyncRead + AsyncWrite + Unpin,
        data: Vec<u8>,
        mut random: StdRng,
    ) -> (Vec<u8>, io::Result<()>) {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut received = Vec::new();
        let mut messages = data.chunks(random.random_range(1..20_000));
        let mut buffer = vec![0; random.random_range(1..9000)];
        let end = loop {
            let mut read = pin!(reader.read(&mut buffer));
            let result = loop {
                if random.random()
                    && let Poll::Ready(result) = poll!(read.as_mut())
                {
                    break result;
                }
                // It fails if the connection does.
                if let Some(message) = messages.next() {
                    let _ = writer.write_all(message).await;
                    let _ = writer.flush().await;
                } else {
                    let _ = writer.shutdown().await;
                    break read.await;
                }
            };
            match result {
                Ok(0) => break Ok(()),
                Ok(count) => received.extend_from_slice(&buffer[..count]),
                Err(error) => break Err(error),
            }
        };
        for message in messages {
            let _ = writer.write_all(message).await;
        }
        let _ = writer.shutdown().await;
        (received, end)
    }

    /// Whatever the sizes and the order of all steps are, both sides get what the
    /// other one has sent, and then its end or the error. A wakeup that got lost
    /// would stop them.
    #[tokio::test(start_paused = true)]
    async fn nothing_is_lost_in_any_order() {
        for seed in 0..100 {
            let mut random = StdRng::seed_from_u64(seed);
            let mut data = || {
                let mut data = vec![0; random.random_range(0..200_000)];
                random.fill(&mut data[..]);
                data
            };
            let (from_left, from_right) = (data(), data());
            let (left, right) = tokio::io::duplex(random.random_range(1..5000));
            let left = Moody {
                inner: left,
                left: match random.random_ratio(1, 4) {
                    true => random.random_range(0..=from_right.len()),
                    false => usize::MAX,
                },
                random: random.fork(),
            };
            let (fails, expected) = match from_right.get(..left.left) {
                Some(expected) => (true, expected),
                None => (false, &from_right[..]),
            };
            // A limit that changes is enough if the other side always reads.
            let has_limit = random.random();
            let limits = std::cell::RefCell::new(random.fork());
            let left = ReadAhead::new(left, || match has_limit {
                true => limits.borrow_mut().random_range(0..100_000),
                false => usize::MAX,
            });
            let left = session(left, from_left.clone(), random.fork());
            let right = async {
                if !has_limit {
                    return session(right, from_right.clone(), random.fork()).await.0;
                }
                let (mut reader, mut writer) = tokio::io::split(right);
                let mut received = Vec::new();
                let write = async {
                    let _ = writer.write_all(&from_right).await;
                    let _ = writer.shutdown().await;
                };
                let (_, _) = tokio::join!(write, reader.read_to_end(&mut received));
                received
            };
            let both = async { tokio::join!(left, right) };
            let ((at_left, end), at_right) = timeout(Duration::from_secs(60), both)
                .await
                .unwrap_or_else(|_| panic!("{seed} stops"));
            assert!(at_left == expected, "{seed}: {} bytes", at_left.len());
            assert_eq!(end.is_err(), fails, "{seed}");
            assert!(fails || at_right == from_left, "{seed}");
        }
    }

    /// Without any write that waits, nothing is held here.
    #[tokio::test(start_paused = true)]
    async fn no_memory_is_kept_after_a_write() {
        let (left, mut right) = tokio::io::duplex(10);
        let mut stream = ReadAhead::new(left, NO_LIMIT);
        let mut taken = [0; 100];
        let (written, read) =
            tokio::join!(stream.write_all(&[0; 100]), right.read_exact(&mut taken));
        written.unwrap();
        read.unwrap();
        assert_eq!(stream.ahead.parts.capacity(), 0);
    }
}
