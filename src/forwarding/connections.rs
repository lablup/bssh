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

//! The forwarded connections that are open on one SSH connection.
//!
//! They outlive the session that they were made with, and the forwarding that
//! has accepted them, as in OpenSSH: the listener of `ssh -L ... sleep 10` can be
//! used as long as something is connected to it. So they do not belong to the
//! forwarding, but are counted here.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// All clones are the same.
#[derive(Clone, Debug)]
pub(crate) struct ForwardedConnections {
    open: Arc<watch::Sender<usize>>,
    end: CancellationToken,
}

/// Counts one connection until it is dropped.
struct Open(Arc<watch::Sender<usize>>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.send_modify(|open| *open -= 1);
    }
}

impl Default for ForwardedConnections {
    fn default() -> Self {
        Self {
            open: Arc::new(watch::Sender::new(0)),
            end: CancellationToken::new(),
        }
    }
}

impl ForwardedConnections {
    /// Serve one connection until `task` or the SSH connection ends.
    pub(crate) fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        self.open.send_modify(|open| *open += 1);
        let open = Open(Arc::clone(&self.open));
        let end = self.end.clone();
        tokio::spawn(async move {
            let _open = open;
            tokio::select! {
                () = task => {}
                () = end.cancelled() => {}
            }
        });
    }

    /// Cancelled when all connections have to end.
    pub(crate) fn end_token(&self) -> CancellationToken {
        self.end.clone()
    }

    async fn wait_until(&self, is_reached: impl Fn(usize) -> bool) {
        // The sender lives as long as `self`.
        let _ = self
            .open
            .subscribe()
            .wait_for(|open| is_reached(*open))
            .await;
    }

    pub(crate) async fn wait_for_end(&self) {
        let open = *self.open.borrow();
        if open > 0 {
            tracing::info!("Waiting for the end of {open} forwarded connections");
        }
        self.wait_until(|open| open == 0).await;
    }

    /// Wait until no connection was open for `time`.
    pub(crate) async fn wait_for_pause(&self, time: Duration) {
        loop {
            self.wait_for_end().await;
            tokio::select! {
                () = tokio::time::sleep(time) => return,
                () = self.wait_until(|open| open > 0) => {}
            }
        }
    }

    pub(crate) fn are_open(&self) -> bool {
        *self.open.borrow() > 0
    }

    /// End all connections.
    pub(crate) async fn end(&self) {
        self.end.cancel();
        self.wait_until(|open| open == 0).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Instant, sleep};

    const SECOND: Duration = Duration::from_secs(1);

    #[tokio::test(start_paused = true)]
    async fn a_pause_starts_after_the_last_connection() {
        let connections = ForwardedConnections::default();
        let start = Instant::now();
        connections.spawn(sleep(SECOND * 5));
        let later = connections.clone();
        tokio::spawn(async move {
            sleep(SECOND * 8).await;
            later.spawn(sleep(SECOND));
        });
        connections.wait_for_end().await;
        assert_eq!(start.elapsed().as_secs(), 5);
        connections.wait_for_pause(SECOND * 4).await;
        assert_eq!(start.elapsed().as_secs(), 13);
    }

    #[tokio::test(start_paused = true)]
    async fn the_end_does_not_wait_for_a_peer() {
        let connections = ForwardedConnections::default();
        connections.spawn(std::future::pending());
        assert!(connections.are_open());
        connections.end().await;
        assert!(!connections.are_open());
        // One that comes later ends at once.
        connections.spawn(std::future::pending());
        connections.wait_for_end().await;
    }
}
