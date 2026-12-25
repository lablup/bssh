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

//! Notices that a server is gone while bssh itself waits for it.
//!
//! russh asks the server for a sign of life only after the login, and not while
//! it writes. A server that disappears during the login, or while its connection
//! takes no more data, would keep bssh waiting for ever. So this counts the
//! intervals of `ServerAliveInterval` in which nothing happens, during a write
//! that does not go on and after a write that a server has to answer. After more
//! than `ServerAliveCountMax` of them the connection fails, as it does for
//! requests that are not answered.
//!
//! A server owes nothing while bssh asks the user or signs, because the last
//! thing that happened is then what the server has sent. A server may itself wait
//! for a person during the login, such as for a confirmation on a telephone.
//! OpenSSH waits for it as long as the server does unless `ServerAliveInterval`
//! is set, so [`DEFAULT_ANSWER_TIME`] applies with the default values of bssh.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use russh::client::Config;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

use super::connect_timeout::HandshakeProgress;
use super::connection::{DEFAULT_KEEPALIVE_INTERVAL, DEFAULT_KEEPALIVE_MAX};

/// How long a server may take for an answer if nobody has set a time. After the
/// login, russh notices a silent server earlier.
const DEFAULT_ANSWER_TIME: Duration = Duration::from_secs(600);

/// Goes around the stream of one connection, whose session reads and writes in
/// one task.
pub(crate) struct ServerAlive<S> {
    inner: S,
    /// Until the end of the key exchange, `ConnectTimeout` counts instead.
    handshake: Arc<HandshakeProgress>,
    is_handshake_over: bool,
    /// `None` without a limit.
    interval: Option<Duration>,
    /// So many intervals may pass during a write.
    write_limit: usize,
    /// So many intervals may pass until an answer.
    answer_limit: usize,
    /// How many have passed since something has happened.
    passed: usize,
    timer: Option<Pin<Box<Sleep>>>,
    /// The timer runs for the present silence.
    is_counting: bool,
    is_write_blocked: bool,
    /// Something was sent that the server has not reacted to.
    is_owed: bool,
}

impl<S> ServerAlive<S> {
    pub(crate) fn new(inner: S, config: &Config, handshake: Arc<HandshakeProgress>) -> Self {
        let write_limit = config.keepalive_max;
        let interval = config.keepalive_interval.filter(|_| write_limit > 0);
        let default_interval = Duration::from_secs(DEFAULT_KEEPALIVE_INTERVAL);
        let is_default = interval == Some(default_interval) && write_limit == DEFAULT_KEEPALIVE_MAX;
        let answer_limit = match is_default {
            true => (DEFAULT_ANSWER_TIME.as_secs() / DEFAULT_KEEPALIVE_INTERVAL) as usize - 1,
            false => write_limit,
        };
        Self {
            inner,
            handshake,
            is_handshake_over: false,
            interval,
            write_limit,
            answer_limit,
            passed: 0,
            timer: None,
            is_counting: false,
            is_write_blocked: false,
            is_owed: false,
        }
    }

    fn note_end_of_handshake(&mut self) {
        if !self.is_handshake_over && self.handshake.is_over() {
            self.is_handshake_over = true;
            // The server does not react to the last message of the key exchange,
            // and the user may have to unlock a key before the next one.
            self.is_owed = false;
            self.note_progress();
        }
    }

    fn note_progress(&mut self) {
        self.is_counting = false;
        self.passed = 0;
    }

    /// Fail if nothing has happened for more than `limit` intervals. Otherwise the
    /// task is woken to look again.
    fn check(&mut self, limit: usize, context: &mut Context<'_>) -> io::Result<()> {
        let Some(interval) = self.interval.filter(|_| self.is_handshake_over) else {
            return Ok(());
        };
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(interval)));
        if !self.is_counting {
            self.is_counting = true;
            timer.as_mut().reset(Instant::now() + interval);
        }
        // Counted one by one, so that a process that was stopped for long finds
        // what has arrived meanwhile before it gives up.
        while timer.as_mut().poll(context).is_ready() {
            self.passed += 1;
            if self.passed > limit {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the server does not respond",
                ));
            }
            timer.as_mut().reset(Instant::now() + interval);
        }
        Ok(())
    }

    fn after_write<T>(
        &mut self,
        context: &mut Context<'_>,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if result.is_pending() {
            self.is_write_blocked = true;
            if let Err(error) = self.check(self.write_limit, context) {
                return Poll::Ready(Err(error));
            }
        } else if self.is_write_blocked {
            self.is_write_blocked = false;
            self.note_progress();
        }
        result
    }

    /// Only the first of several messages starts the count, because bssh may
    /// send more of them during the silence.
    fn after_message<T>(&mut self, result: &Poll<io::Result<T>>) {
        if result.is_ready() && !self.is_owed {
            self.is_owed = true;
            self.note_progress();
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ServerAlive<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.note_end_of_handshake();
        let result = Pin::new(&mut this.inner).poll_read(context, buffer);
        if result.is_ready() {
            this.is_owed = false;
            this.note_progress();
        } else if this.is_owed {
            this.check(this.answer_limit, context)?;
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ServerAlive<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.note_end_of_handshake();
        let result = Pin::new(&mut this.inner).poll_write(context, data);
        this.after_message(&result);
        this.after_write(context, result)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_flush(context);
        this.after_write(context, result)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(context)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.note_end_of_handshake();
        let result = Pin::new(&mut this.inner).poll_write_vectored(context, buffers);
        this.after_message(&result);
        this.after_write(context, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
    use tokio::time::timeout;

    const INTERVAL: Duration = Duration::from_secs(10);

    fn alive(stream: DuplexStream, limit: usize) -> ServerAlive<DuplexStream> {
        alive_with(stream, INTERVAL, limit)
    }

    fn alive_with(
        stream: DuplexStream,
        interval: Duration,
        limit: usize,
    ) -> ServerAlive<DuplexStream> {
        let mut config = Config::default();
        config.keepalive_interval = Some(interval);
        config.keepalive_max = limit;
        let handshake = Arc::new(HandshakeProgress::default());
        handshake.disarm();
        ServerAlive::new(stream, &config, handshake)
    }

    /// The time after which reading or writing gives up, `None` if it does not.
    async fn gives_up<T>(work: impl Future<Output = io::Result<T>>) -> Option<Duration> {
        let start = Instant::now();
        let result = timeout(INTERVAL * 100, work).await.ok()?;
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
        Some(start.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_that_does_not_come_is_not_waited_for() {
        let (client, mut server) = tokio::io::duplex(100);
        let mut client = alive(client, 3);
        let mut buffer = [0; 10];
        // The server owes nothing yet, and nothing after its answer.
        assert_eq!(gives_up(client.read(&mut buffer)).await, None);
        client.write_all(b"question").await.unwrap();
        server.write_all(b"answer").await.unwrap();
        assert_eq!(client.read(&mut buffer).await.unwrap(), 6);
        assert_eq!(gives_up(client.read(&mut buffer)).await, None);

        client.write_all(b"question").await.unwrap();
        // More messages do not hide the silence.
        assert!(
            timeout(INTERVAL * 3, client.read(&mut buffer))
                .await
                .is_err()
        );
        client.write_all(b"question").await.unwrap();
        let time = gives_up(client.read(&mut buffer)).await.unwrap();
        assert!(time <= INTERVAL + Duration::from_secs(1), "{time:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_that_does_not_go_on_is_given_up() {
        let (client, mut server) = tokio::io::duplex(100);
        let mut client = alive(client, 2);
        let slow_reader = tokio::spawn(async move {
            let mut buffer = [0; 100];
            for _ in 0..10 {
                tokio::time::sleep(INTERVAL * 2).await;
                server.read_exact(&mut buffer).await.unwrap();
            }
            server
        });
        // It goes on, although slowly and without an answer.
        client.write_all(&[0; 1100]).await.unwrap();
        let _server = slow_reader.await.unwrap();
        let time = gives_up(client.write_all(b"more")).await.unwrap();
        assert!(time >= INTERVAL * 3, "{time:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_waits_for_a_person_has_more_time_by_default() {
        let interval = Duration::from_secs(DEFAULT_KEEPALIVE_INTERVAL);
        let (client, mut server) = tokio::io::duplex(100);
        let mut client = alive_with(client, interval, DEFAULT_KEEPALIVE_MAX);
        client.write_all(b"question").await.unwrap();
        let answer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(590)).await;
            server.write_all(b"answer").await.unwrap();
            server
        });
        assert_eq!(client.read(&mut [0; 10]).await.unwrap(), 6);
        let _server = answer.await.unwrap();

        client.write_all(b"question").await.unwrap();
        let time = gives_up(client.read(&mut [0; 10])).await.unwrap();
        assert_eq!(time.as_secs(), 600);
        // A connection that takes no more data does not wait for a person.
        let time = gives_up(client.write_all(&[0; 1000])).await.unwrap();
        assert!(time <= interval * 5, "{time:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn there_can_be_no_limit() {
        let (client, _server) = tokio::io::duplex(10);
        let mut client = alive(client, 0);
        assert_eq!(gives_up(client.write_all(&[0; 20])).await, None);
        assert_eq!(gives_up(client.read(&mut [0; 20])).await, None);
    }
}
