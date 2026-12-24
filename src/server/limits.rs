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
//! The time limits of a connection with a login, and its shared state.
//!
//! russh has timers for idle connections and for keepalive packets, but they
//! do not fit: every packet counts as activity there, also the answer to a
//! keepalive packet, and the packets start before the login, which ends the
//! OpenSSH client while its user still types a password.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use futures::FutureExt as _;
use russh::server::Handle;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::process::Child;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// How long a program may take to end after it was told to.
pub(super) const HANGUP_GRACE: Duration = Duration::from_secs(5);

/// How many keepalive packets in a row a client may leave without an answer.
const MAX_UNANSWERED: u32 = 3;

/// When something was used last, and whether it is in use without a pause. All
/// clones are the same.
#[derive(Clone, Debug)]
pub struct Activity(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    start: Instant,
    /// In milliseconds after the start.
    last: AtomicU64,
    /// How many [`Work`] there is.
    works: AtomicUsize,
}

impl Default for Activity {
    /// Used just now.
    fn default() -> Self {
        Self(Arc::new(Inner {
            start: Instant::now(),
            last: AtomicU64::new(0),
            works: AtomicUsize::new(0),
        }))
    }
}

impl Activity {
    /// It is used now.
    pub fn touch(&self) {
        let now = u64::try_from(self.0.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.0.last.fetch_max(now, Ordering::Relaxed);
    }

    /// When it was used, in milliseconds after its start.
    fn last(&self) -> u64 {
        self.0.last.load(Ordering::Relaxed)
    }

    /// It is in use until the result is dropped, also if nothing touches it.
    fn start_work(&self) -> Work {
        self.0.works.fetch_add(1, Ordering::AcqRel);
        Work(self.clone())
    }

    /// The time since it was used.
    pub fn idle(&self) -> Duration {
        // First, because the end of the last work is also a use.
        if self.0.works.load(Ordering::Acquire) > 0 {
            return Duration::ZERO;
        }
        let last = Duration::from_millis(self.last());
        self.0.start.elapsed().saturating_sub(last)
    }

    /// Wait until it was not used for `limit`.
    pub(super) async fn idle_for(&self, limit: Duration) {
        loop {
            let left = limit.saturating_sub(self.idle());
            if left.is_zero() {
                return;
            }
            tokio::time::sleep(left).await;
        }
    }
}

/// Uses an [`Activity`] until this is dropped.
struct Work(Activity);

impl Drop for Work {
    fn drop(&mut self) {
        self.0.touch();
        self.0.0.works.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Run `program`, which keeps its connection from being idle although it may be
/// silent for long. That ends when the channel is `closed`: a program that goes
/// on then does not need the connection anymore.
pub(super) async fn as_work(
    activity: Activity,
    closed: CancellationToken,
    program: impl Future<Output = ()>,
) {
    let work = activity.start_work();
    tokio::pin!(program);
    tokio::select! {
        biased;
        () = &mut program => return,
        () = closed.cancelled() => drop(work),
    }
    program.await;
}

/// What a connection shares with its programs.
#[derive(Clone, Debug, Default)]
pub struct ConnectionState {
    /// Requests, input and output, but no packets that only keep the
    /// connection open.
    pub activity: Activity,
    /// Cancelled when the programs of this connection have to end.
    pub stop: CancellationToken,
    /// The other end sees when the connection and its programs have ended,
    /// because all copies are gone then.
    #[expect(dead_code, reason = "nothing is sent")]
    pub(super) running: Option<mpsc::Sender<Infallible>>,
}

/// The stream of a client. Remembers when the client sent something, or took
/// something that it had left waiting.
pub(super) struct Watched<S> {
    stream: S,
    traffic: Activity,
    is_blocked: bool,
}

impl<S> Watched<S> {
    pub fn new(stream: S, traffic: Activity) -> Self {
        Self {
            stream,
            traffic,
            is_blocked: false,
        }
    }

    fn after_write<T>(&mut self, result: Poll<T>) -> Poll<T> {
        let was_blocked = std::mem::replace(&mut self.is_blocked, result.is_pending());
        if was_blocked && result.is_ready() {
            self.traffic.touch();
        }
        result
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buffer.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(context, buffer))?;
        if buffer.filled().len() > before {
            self.traffic.touch();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(context, data);
        self.after_write(result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(context, data);
        self.after_write(result)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// Ask a client that is silent for `interval` whether it is still there, and
/// wait until it has left [`MAX_UNANSWERED`] of these packets without an answer.
pub(super) async fn no_answer(client: &Handle, traffic: &Activity, interval: Duration) {
    'silent: loop {
        traffic.idle_for(interval).await;
        let last = traffic.last();
        for _ in 0..MAX_UNANSWERED {
            // Clients answer this request with a failure, because they have
            // asked for no such port. That is an answer. Nothing waits for it
            // here, or for room in the queue of a client that takes no output.
            let _ = client.cancel_forward_tcpip(String::new(), 0).now_or_never();
            tokio::time::sleep(interval).await;
            if traffic.last() != last {
                continue 'silent;
            }
        }
        return;
    }
}

/// End a program whose session has no time left, with everything in its process
/// group, which it must lead, and in the `foreground` group of its terminal.
#[cfg(unix)]
pub(super) async fn end_program(child: &mut Child, foreground: Option<nix::unistd::Pid>) {
    use nix::sys::signal::{Signal, killpg};

    let own = child.id().and_then(|pid| i32::try_from(pid).ok());
    let mut groups: Vec<_> = own.map(nix::unistd::Pid::from_raw).into_iter().collect();
    groups.extend(foreground.filter(|group| group.as_raw() > 1 && !groups.contains(group)));
    let signal_all = |signal: Signal| {
        for group in &groups {
            let _ = killpg(*group, signal);
        }
    };
    signal_all(Signal::SIGHUP);
    // A stopped program would not notice.
    signal_all(Signal::SIGCONT);
    let ended = async {
        let _ = child.wait().await;
        while groups.iter().any(|group| killpg(*group, None).is_ok()) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    if tokio::time::timeout(HANGUP_GRACE, ended).await.is_err() {
        signal_all(Signal::SIGKILL);
        let _ = child.wait().await;
    }
}

#[cfg(not(unix))]
pub(super) async fn end_program(child: &mut Child, _foreground: Option<()>) {
    let _ = child.kill().await;
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    #[tokio::test]
    async fn activity_restarts_the_wait() {
        let limit = Duration::from_millis(300);
        let activity = Activity::default();
        let copy = activity.clone();
        let start = Instant::now();
        let touch = async {
            tokio::time::sleep(limit / 2).await;
            copy.touch();
            start.elapsed()
        };
        let (touched, ()) = tokio::join!(touch, activity.idle_for(limit));
        // The time is kept in milliseconds.
        assert!(start.elapsed() + Duration::from_millis(1) >= touched + limit);
    }

    /// Silent work counts, and the time starts again after it.
    #[tokio::test]
    async fn work_is_never_idle() {
        let limit = Duration::from_millis(100);
        let activity = Activity::default();
        let closed = CancellationToken::new();
        let sleep = || tokio::time::sleep(3 * limit);

        let work = as_work(activity.clone(), closed.clone(), sleep());
        tokio::select! {
            biased;
            () = work => {}
            () = activity.idle_for(limit) => panic!("idle during the work"),
        }
        let end = Instant::now();
        assert!(activity.idle() < limit);
        activity.idle_for(limit).await;
        assert!(end.elapsed() + Duration::from_millis(1) >= limit);

        // Not anymore without its channel.
        closed.cancel();
        let work = as_work(activity.clone(), closed, std::future::pending());
        tokio::select! {
            () = work => {}
            () = activity.idle_for(limit) => {}
        }
    }

    /// Output that the client does not take is no sign of it.
    #[tokio::test]
    async fn traffic_is_what_the_client_does() {
        let (mut client, server) = tokio::io::duplex(4);
        let traffic = Activity::default();
        let mut server = Watched::new(server, traffic.clone());
        let pause = Duration::from_millis(50);

        tokio::time::sleep(pause).await;
        server.write_all(b"1234").await.unwrap();
        assert!(traffic.idle() >= pause);
        assert!(server.write_all(b"5").now_or_never().is_none());
        assert!(traffic.idle() >= pause);

        let before = traffic.last();
        client.read_exact(&mut [0; 4]).await.unwrap();
        server.write_all(b"5").await.unwrap();
        let after_write = traffic.last();
        assert!(after_write > before);

        tokio::time::sleep(pause).await;
        client.write_all(b"6").await.unwrap();
        server.read_exact(&mut [0; 1]).await.unwrap();
        assert!(traffic.last() > after_write);
    }
}
