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

//! Ends remote commands from outside, because of a time limit or because another
//! host has failed.
//!
//! A server lets a command without a terminal go on after its channel is closed.
//! [`exchange`](super::tokio_client::exchange) therefore learns through a value of
//! its task that it has to end the command, and has time to do so.

use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio_util::sync::CancellationToken;

/// How long the end of a command may take, in which the server has to answer.
const LIMIT: Duration = Duration::from_secs(4);

tokio::task_local! {
    static CURRENT: Stop;
}

/// Whether a session has to end.
#[derive(Clone, Default)]
pub(crate) struct Stop {
    token: CancellationToken,
    /// Something listens for `token`.
    is_heard: Arc<AtomicBool>,
}

impl Stop {
    /// That of the innermost [`run_until`] around the caller, which has to listen.
    /// Elsewhere it never comes.
    pub(crate) fn hear() -> Self {
        let stop = CURRENT.try_with(Clone::clone).unwrap_or_default();
        stop.is_heard.store(true, Ordering::Release);
        stop
    }

    pub(crate) async fn requested(&self) {
        self.token.cancelled().await;
    }

    /// Also hears what the one around it does.
    fn nested() -> Self {
        CURRENT
            .try_with(|outer| Self {
                token: outer.token.child_token(),
                is_heard: Arc::clone(&outer.is_heard),
            })
            .unwrap_or_default()
    }
}

/// Run `work` until it is done or `reason` comes, which ends its remote command.
/// Without a command, `work` is dropped at once. The error is what it still returned.
pub(crate) async fn run_until<T>(
    work: impl Future<Output = T>,
    reason: impl Future<Output = ()>,
) -> Result<T, Option<T>> {
    let stop = Stop::nested();
    let mut work = pin!(CURRENT.scope(stop.clone(), work));
    tokio::select! {
        biased;
        output = &mut work => return Ok(output),
        () = reason => {}
    }
    if !stop.is_heard.load(Ordering::Acquire) {
        return Err(None);
    }
    stop.token.cancel();
    Err(tokio::time::timeout(LIMIT, work).await.ok())
}
