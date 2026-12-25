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

//! `ConnectTimeout` enforcement with OpenSSH's scope.
//!
//! OpenSSH applies `ConnectTimeout` (call it B) to three phases and nothing
//! else:
//!
//! * **Carrier connect.** `ssh_connect_direct` (sshconnect.c) resets the
//!   budget before every `timeout_connect` (misc.c) call, so each address in
//!   each `ConnectionAttempts` round gets a fresh B. DNS resolution and the
//!   one-second pause between rounds are not counted. The successful connect
//!   leaves `B - connect_time` for the next phase.
//! * **Banner exchange.** `kex_exchange_identification` (kex.c) turns the
//!   remainder into one deadline for the whole identification exchange.
//! * **Key exchange.** openssh-portable commit 81e0e434 calls
//!   `ssh_packet_set_timeout` before `ssh_kex2`, bounding the initial KEX.
//!
//! Authentication is never bounded by `ConnectTimeout`; after KEX the
//! `ServerAlive*` settings take over. `ConnectTimeout 0` disables every bound.
//!
//! russh performs the banner exchange and the initial KEX inside one
//! `connect_stream` call without per-packet hooks, so bssh bounds the two as a
//! single total with the budget left over from the carrier connect. That is
//! stricter than OpenSSH only for a KEX whose packets each arrive in time but
//! whose sum exceeds the budget. The host-key callback never waits on the
//! user (`StrictHostKeyChecking=ask` asks after the connection has ended, see
//! `host_key_question`, and `UpdateHostKeys=ask` refuses non-interactively), so
//! no prompt time is charged to the budget.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::task::AtomicWaker;
use russh::client::{Config, Handle, Handler};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::Error;
use crate::shared::read_ahead::ReadAhead;
use crate::ssh::ssh_config::diagnostic::escape_field;

/// Stage reported when a carrier TCP connect exceeds its budget.
pub(crate) const STAGE_TCP_CONNECT: &str = "tcp connect";
/// Stage reported when no complete SSH identification line arrived in time.
pub(crate) const STAGE_BANNER_EXCHANGE: &str = "banner exchange";
/// Stage reported when the key exchange did not finish in time.
pub(crate) const STAGE_KEY_EXCHANGE: &str = "key exchange";

/// The most to read ahead while a write waits. The channel windows allow a server
/// 2 MiB per channel, so that only a server that ignores them, or fills very many,
/// gets this far. It then waits until the write is done.
const MAX_AHEAD: usize = 64 * 1024 * 1024;

/// How long a server may be silent with `ServerAliveInterval` and
/// `ServerAliveCountMax`, as an interval and how often it may pass. russh asks no
/// server while it writes.
fn silence_limit(config: &Config) -> Option<(Duration, usize)> {
    let interval = config.keepalive_interval.filter(|it| !it.is_zero())?;
    let count = config.keepalive_max;
    (count > 0).then(|| (interval, count.saturating_add(1)))
}

/// Budget left for the banner exchange and key exchange after a carrier
/// connect that took `connect_elapsed` out of a total budget `total`.
///
/// Returns `None` when the connect used the whole budget, in which case the
/// handshake must fail immediately with the key-exchange stage.
pub(crate) fn remaining_handshake_budget(
    total: Duration,
    connect_elapsed: Duration,
) -> Option<Duration> {
    total
        .checked_sub(connect_elapsed)
        .filter(|remaining| !remaining.is_zero())
}

pub(crate) fn timeout_error(
    host: &str,
    port: u16,
    configured: Duration,
    stage: &'static str,
) -> Error {
    Error::ConnectionTimeout {
        host: host.to_string(),
        port,
        seconds: configured.as_secs(),
        stage,
    }
}

/// Run one carrier step (a TCP connect or a `direct-tcpip` channel open)
/// under `bound`. `None` leaves the step unbounded (`ConnectTimeout 0`).
pub(crate) async fn bounded_step<F: Future>(
    bound: Option<Duration>,
    host: &str,
    port: u16,
    stage: &'static str,
    step: F,
) -> Result<F::Output, Error> {
    match bound {
        Some(bound) => tokio::time::timeout(bound, step)
            .await
            .map_err(|_| timeout_error(host, port, bound, stage)),
        None => Ok(step.await),
    }
}

/// Bound for the banner exchange plus key exchange of one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HandshakeLimit {
    /// The configured `ConnectTimeout`, reported in timeout errors.
    pub configured: Duration,
    /// What is left of it once the carrier exists.
    pub remaining: Duration,
}

impl HandshakeLimit {
    /// The whole budget, for carriers that have no connect step of their own
    /// (`ProxyCommand`), matching OpenSSH.
    pub(crate) fn full(configured: Option<Duration>) -> Option<Self> {
        configured.map(|configured| Self {
            configured,
            remaining: configured,
        })
    }

    /// The budget left after a carrier step that took `elapsed`.
    pub(crate) fn after_carrier(configured: Option<Duration>, elapsed: Duration) -> Option<Self> {
        configured.map(|configured| Self {
            configured,
            remaining: remaining_handshake_budget(configured, elapsed).unwrap_or_default(),
        })
    }
}

/// Run russh's banner exchange and initial key exchange under `limit`.
///
/// The outer `Result` carries a bssh timeout, or that the server closed the
/// connection before it sent its version; the inner one is russh's own
/// outcome, so callers keep mapping protocol failures the way they did. A
/// zero remaining budget fails at once with the key-exchange stage.
pub(crate) async fn bounded_handshake<H, S>(
    config: Arc<Config>,
    stream: S,
    handler: H,
    limit: Option<HandshakeLimit>,
    host: &str,
    port: u16,
) -> Result<Result<Handle<H>, H::Error>, Error>
where
    H: Handler + Send + 'static,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if let Some(limit) = limit
        && limit.remaining.is_zero()
    {
        return Err(timeout_error(
            host,
            port,
            limit.configured,
            STAGE_KEY_EXCHANGE,
        ));
    }
    let progress = Arc::new(HandshakeProgress::default());
    let stream = HandshakeStream::new(stream, Arc::clone(&progress));
    let stream = ReadAhead::new(stream, || MAX_AHEAD).with_patience(silence_limit(&config));
    let handshake = russh::client::connect_stream(config, stream, handler);
    let result = match limit {
        None => handshake.await,
        Some(limit) => match tokio::time::timeout(limit.remaining, handshake).await {
            Ok(result) => result,
            Err(_) => {
                // russh keeps its session task alive after the caller stops
                // waiting; failing its I/O makes that task exit and release the
                // socket instead of lingering until the peer gives up.
                progress.abort();
                let stage = if progress.banner_received() {
                    STAGE_KEY_EXCHANGE
                } else {
                    STAGE_BANNER_EXCHANGE
                };
                return Err(timeout_error(host, port, limit.configured, stage));
            }
        },
    };
    progress.disarm();
    if result.is_err()
        && let Some(text) = progress.text_of_refusal()
    {
        return Err(Error::ClosedBeforeKeyExchange {
            host: host.to_string(),
            port,
            text,
        });
    }
    Ok(result)
}

#[derive(Debug)]
struct HandshakeProgress {
    armed: AtomicBool,
    aborted: AtomicBool,
    banner_received: AtomicBool,
    /// The connection ended or failed.
    ended: AtomicBool,
    /// What the server sent before its identification line.
    text: Mutex<Vec<u8>>,
    /// Wakers of the last pending read and write, kept apart so an abort
    /// reaches a session task stalled on either direction (a peer that never
    /// opens its window or stops reading must not pin the transport).
    read_waker: AtomicWaker,
    write_waker: AtomicWaker,
}

impl Default for HandshakeProgress {
    fn default() -> Self {
        Self {
            armed: AtomicBool::new(true),
            aborted: AtomicBool::new(false),
            banner_received: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            text: Mutex::default(),
            read_waker: AtomicWaker::new(),
            write_waker: AtomicWaker::new(),
        }
    }
}

impl HandshakeProgress {
    fn banner_received(&self) -> bool {
        self.banner_received.load(Ordering::Acquire)
    }

    fn note_text(&self, data: &[u8]) {
        // As much as the longest line that RFC 4253 allows a version to have.
        const MAX_TEXT: usize = 255;
        let mut text = self.text.lock().unwrap_or_else(PoisonError::into_inner);
        let room = MAX_TEXT.saturating_sub(text.len());
        text.extend_from_slice(&data[..data.len().min(room)]);
    }

    /// If the connection ended without an identification line, what the server
    /// sent instead, in one line.
    fn text_of_refusal(&self) -> Option<String> {
        if self.banner_received() || !self.ended.load(Ordering::Acquire) {
            return None;
        }
        let text = self.text.lock().unwrap_or_else(PoisonError::into_inner);
        let text = String::from_utf8_lossy(&text);
        let words: Vec<_> = text.split_whitespace().collect();
        Some(escape_field(&words.join(" ")).into_owned())
    }

    fn disarm(&self) {
        self.armed.store(false, Ordering::Release);
    }

    fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        self.read_waker.wake();
        self.write_waker.wake();
    }

    fn check(&self) -> io::Result<()> {
        if self.aborted.load(Ordering::Acquire) {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "ConnectTimeout expired before the SSH handshake finished",
            ))
        } else {
            Ok(())
        }
    }
}

/// Transport wrapper that notices the server identification line, or the end of
/// the connection before it, and lets
/// an expired handshake fail the russh session task's I/O. Once the
/// handshake succeeds it is disarmed and only forwards calls.
struct HandshakeStream<S> {
    inner: S,
    progress: Arc<HandshakeProgress>,
    /// `Some(n)`: the current line has matched the first `n` bytes of
    /// `SSH-`; `None`: the current line is not an identification line.
    line_prefix: Option<usize>,
}

impl<S> HandshakeStream<S> {
    fn new(inner: S, progress: Arc<HandshakeProgress>) -> Self {
        Self {
            inner,
            progress,
            line_prefix: Some(0),
        }
    }

    fn observe(&mut self, data: &[u8]) {
        const PREFIX: &[u8] = b"SSH-";
        for &byte in data {
            if byte == b'\n' {
                if self.line_prefix == Some(PREFIX.len()) {
                    self.progress.banner_received.store(true, Ordering::Release);
                    return;
                }
                self.line_prefix = Some(0);
                continue;
            }
            self.line_prefix = match self.line_prefix {
                Some(n) if n == PREFIX.len() => Some(n),
                Some(n) if PREFIX[n] == byte => Some(n + 1),
                _ => None,
            };
        }
    }

    fn armed(&self) -> bool {
        self.progress.armed.load(Ordering::Acquire)
    }

    /// Register the writer's waker before checking for an abort, so an abort
    /// that lands while a write is pending still wakes the writer.
    fn check_write(&self, cx: &Context<'_>) -> io::Result<()> {
        if !self.armed() {
            return Ok(());
        }
        self.progress.write_waker.register(cx.waker());
        self.progress.check()
    }

    /// russh reads nothing after a failed write. What the server sent before is
    /// still there then, for example from a `ProxyCommand` that has ended.
    fn note_write_error<T>(&mut self, cx: &mut Context<'_>, result: &Poll<io::Result<T>>)
    where
        S: AsyncRead + Unpin,
    {
        if !matches!(result, Poll::Ready(Err(_))) {
            return;
        }
        if !self.progress.banner_received() {
            let mut buffer = [0; 1024];
            let mut buffer = ReadBuf::new(&mut buffer);
            if let Poll::Ready(Ok(())) = Pin::new(&mut self.inner).poll_read(cx, &mut buffer) {
                self.note_data(buffer.filled());
            }
        }
        self.progress.ended.store(true, Ordering::Release);
    }

    fn note_data(&mut self, data: &[u8]) {
        self.progress.note_text(data);
        self.observe(data);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HandshakeStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.armed() {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        this.progress.read_waker.register(cx.waker());
        this.progress.check()?;
        let before = buf.filled().len();
        let has_room = buf.remaining() > 0;
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        match &result {
            Poll::Ready(Ok(())) if buf.filled().len() > before => {
                if !this.progress.banner_received() {
                    this.note_data(&buf.filled()[before..]);
                }
            }
            Poll::Ready(Ok(())) if !has_room => {}
            Poll::Ready(_) => this.progress.ended.store(true, Ordering::Release),
            Poll::Pending => {}
        }
        result
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for HandshakeStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_write(cx)?;
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.note_write_error(cx, &result);
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_write(cx)?;
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        this.note_write_error(cx, &result);
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_write(cx)?;
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.note_write_error(cx, &result);
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_budget_deducts_the_connect_time() {
        let total = Duration::from_secs(10);
        assert_eq!(
            remaining_handshake_budget(total, Duration::from_secs(4)),
            Some(Duration::from_secs(6))
        );
        assert_eq!(
            remaining_handshake_budget(total, Duration::from_secs(10)),
            None
        );
        assert_eq!(
            remaining_handshake_budget(total, Duration::from_secs(11)),
            None
        );
        assert_eq!(
            HandshakeLimit::after_carrier(Some(total), Duration::from_secs(4)),
            Some(HandshakeLimit {
                configured: total,
                remaining: Duration::from_secs(6),
            })
        );
        assert_eq!(
            HandshakeLimit::after_carrier(None, Duration::from_secs(4)),
            None
        );
    }

    #[tokio::test]
    async fn exhausted_budget_fails_the_handshake_immediately_with_the_kex_stage() {
        let limit =
            HandshakeLimit::after_carrier(Some(Duration::from_secs(10)), Duration::from_secs(10));
        let (client, _server) = tokio::io::duplex(64);
        let started = std::time::Instant::now();
        let handler = super::super::ClientHandler::new(
            "host".to_string(),
            "127.0.0.1:22".parse().expect("valid address"),
            super::super::ServerCheckMethod::NoCheck,
        );
        let error = bounded_handshake(
            Arc::new(Config::default()),
            client,
            handler,
            limit,
            "host",
            22,
        )
        .await
        .err()
        .expect("an exhausted budget must not start the handshake");
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(matches!(
            error,
            Error::ConnectionTimeout {
                seconds: 10,
                stage: STAGE_KEY_EXCHANGE,
                ..
            }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_carrier_step_reports_the_tcp_connect_stage() {
        let error = bounded_step(
            Some(Duration::from_secs(3)),
            "10.255.255.1",
            22,
            STAGE_TCP_CONNECT,
            std::future::pending::<()>(),
        )
        .await
        .expect_err("a step that never finishes must time out");
        assert!(matches!(
            error,
            Error::ConnectionTimeout {
                seconds: 3,
                stage: STAGE_TCP_CONNECT,
                ..
            }
        ));
        assert_eq!(
            bounded_step(None, "host", 22, STAGE_TCP_CONNECT, async { 7 })
                .await
                .expect("unbounded step completes"),
            7
        );
    }

    /// An expired handshake must not leave russh's session task holding the
    /// transport (and so the socket) open after the caller gives up.
    #[tokio::test]
    async fn expired_handshake_releases_the_transport() {
        use tokio::io::AsyncReadExt;

        let (client, mut server) = tokio::io::duplex(4096);
        let handler = super::super::ClientHandler::new(
            "host".to_string(),
            "127.0.0.1:22".parse().expect("valid address"),
            super::super::ServerCheckMethod::NoCheck,
        );
        bounded_handshake(
            Arc::new(Config::default()),
            client,
            handler,
            HandshakeLimit::full(Some(Duration::from_millis(200))),
            "host",
            22,
        )
        .await
        .err()
        .expect("a silent peer must time out");

        // Drain the client identification line, then expect EOF: the session
        // task has dropped its end of the transport.
        let mut buf = [0u8; 1024];
        let closed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match server.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => continue,
                }
            }
        })
        .await;
        assert!(
            closed.is_ok(),
            "the transport is still held after the timeout"
        );
    }

    /// Test transport that reports when the session task drops it.
    struct DropSignal<S> {
        inner: S,
        dropped: Option<tokio::sync::oneshot::Sender<()>>,
    }

    impl<S> Drop for DropSignal<S> {
        fn drop(&mut self) {
            if let Some(dropped) = self.dropped.take() {
                let _ = dropped.send(());
            }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for DropSignal<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for DropSignal<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// A peer that sends its banner and then never reads leaves the session
    /// task blocked on a write; the abort must still make it drop the
    /// transport. The peer end is kept alive and never read, so nothing but
    /// the abort can unblock the writer.
    #[tokio::test]
    async fn expired_handshake_releases_a_transport_stalled_on_write() {
        use tokio::io::AsyncWriteExt;

        // Room for the client identification line but not for its KEXINIT.
        let (client, mut server) = tokio::io::duplex(64);
        server
            .write_all(b"SSH-2.0-OpenSSH_10.0\r\n")
            .await
            .expect("write to duplex");
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
        let client = DropSignal {
            inner: client,
            dropped: Some(dropped_tx),
        };
        let handler = super::super::ClientHandler::new(
            "host".to_string(),
            "127.0.0.1:22".parse().expect("valid address"),
            super::super::ServerCheckMethod::NoCheck,
        );
        let error = bounded_handshake(
            Arc::new(Config::default()),
            client,
            handler,
            HandshakeLimit::full(Some(Duration::from_millis(300))),
            "host",
            22,
        )
        .await
        .err()
        .expect("a peer that stops reading must time out");
        assert!(matches!(
            error,
            Error::ConnectionTimeout {
                stage: STAGE_KEY_EXCHANGE,
                ..
            }
        ));

        let released = tokio::time::timeout(Duration::from_secs(5), dropped_rx).await;
        assert!(
            released.is_ok(),
            "the transport is still held by a writer stalled after the timeout"
        );
        drop(server);
    }

    /// russh asks no server whether it is still there while it writes.
    #[tokio::test(start_paused = true)]
    async fn a_silent_server_ends_a_write_as_with_keepalive() {
        use tokio::io::AsyncWriteExt;

        for (count, expected) in [(2, Some(30)), (0, None)] {
            // Room for the version of the client but not for its next packet.
            let (client, mut server) = tokio::io::duplex(64);
            server.write_all(b"SSH-2.0-Server\r\n").await.unwrap();
            let handler = super::super::ClientHandler::new(
                "host".to_string(),
                "127.0.0.1:22".parse().unwrap(),
                super::super::ServerCheckMethod::NoCheck,
            );
            let mut config = Config::default();
            config.keepalive_interval = Some(Duration::from_secs(10));
            config.keepalive_max = count;
            let start = tokio::time::Instant::now();
            let handshake = bounded_handshake(Arc::new(config), client, handler, None, "host", 22);
            let result = tokio::time::timeout(Duration::from_secs(1000), handshake).await;
            assert_eq!(result.is_ok(), expected.is_some());
            if let (Ok(result), Some(expected)) = (result, expected) {
                assert!(matches!(result, Ok(Err(_))));
                assert_eq!(start.elapsed().as_secs(), expected);
            }
        }
    }

    /// Only a connection that ends before the version of the server is one that
    /// the server did not want.
    #[tokio::test]
    async fn a_server_that_closes_before_its_version_is_reported() {
        use tokio::io::AsyncWriteExt;

        let many = "x".repeat(1000);
        for (sent, expected) in [
            ("", Some("")),
            (
                "Too many\x1b[31m\r\nconnections\r\n",
                Some("Too many\\u{1b}[31m connections"),
            ),
            (
                "Exceeded MaxStartups\r\nSSH-2",
                Some("Exceeded MaxStartups SSH-2"),
            ),
            (&many, Some(&many[..255])),
            ("SSH-2.0-Server\r\n", None),
            ("Welcome\r\nSSH-2.0-Server\r\n", None),
        ] {
            for limit in [None, HandshakeLimit::full(Some(Duration::from_secs(60)))] {
                let (client, mut server) = tokio::io::duplex(4096);
                server.write_all(sent.as_bytes()).await.unwrap();
                drop(server);
                let handler = super::super::ClientHandler::new(
                    "host".to_string(),
                    "127.0.0.1:22".parse().unwrap(),
                    super::super::ServerCheckMethod::NoCheck,
                );
                let config = Arc::new(Config::default());
                let result = bounded_handshake(config, client, handler, limit, "host", 22).await;
                match (result, expected) {
                    (Err(Error::ClosedBeforeKeyExchange { text, .. }), Some(expected)) => {
                        assert_eq!(text, expected);
                    }
                    (Ok(Err(Error::SshError(_))), None) => {}
                    (result, _) => panic!("{sent:?}: {:?}", result.map(|_| ())),
                }
            }
        }
    }

    #[tokio::test]
    async fn banner_stage_is_reported_until_an_identification_line_arrives() {
        use tokio::io::AsyncWriteExt;

        for (sent, expected) in [
            (&b""[..], STAGE_BANNER_EXCHANGE),
            (&b"hello\r\nSSH-2.0-partial"[..], STAGE_BANNER_EXCHANGE),
            (
                &b"pre-banner\r\nSSH-2.0-OpenSSH_10.0\r\n"[..],
                STAGE_KEY_EXCHANGE,
            ),
        ] {
            let (client, mut server) = tokio::io::duplex(4096);
            server.write_all(sent).await.expect("write to duplex");
            let handler = super::super::ClientHandler::new(
                "host".to_string(),
                "127.0.0.1:22".parse().expect("valid address"),
                super::super::ServerCheckMethod::NoCheck,
            );
            let error = bounded_handshake(
                Arc::new(Config::default()),
                client,
                handler,
                HandshakeLimit::full(Some(Duration::from_millis(300))),
                "host",
                22,
            )
            .await
            .err()
            .expect("a stalled peer must time out");
            match error {
                Error::ConnectionTimeout { stage, .. } => assert_eq!(stage, expected),
                other => panic!("expected a timeout, got {other:?}"),
            }
            drop(server);
        }
    }
}
