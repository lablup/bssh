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

//! Ends a login that its server draws out.
//!
//! `ServerAlive` gives up a server that is silent. A server that keeps sending
//! something, such as banners, or that asks again and again, would still hold a
//! login for ever, and with it a run on many hosts, because `--timeout` starts
//! only after the login. So this adds up how long bssh waits for the answers of
//! the server. The time for questions to the user and for signatures does not
//! count.

use std::cell::Cell;
use std::time::Duration;

use tokio::time::Instant;

/// For all answers of one login together. A server may wait for a person.
const LIMIT: Duration = Duration::from_secs(30 * 60);

tokio::task_local! {
    static WAITS: Waits;
}

#[derive(Default)]
struct Waits {
    /// When the present wait has begun.
    since: Cell<Option<Instant>>,
    before: Cell<Duration>,
}

impl Waits {
    fn total(&self) -> Duration {
        let now = self.since.get().map(|since| since.elapsed());
        self.before.get() + now.unwrap_or_default()
    }

    /// Returns whether it was waiting.
    fn change(&self, is_waiting: bool) -> bool {
        self.before.set(self.total());
        self.since.replace(is_waiting.then(Instant::now)).is_some()
    }
}

/// Futures are on the heap here. Each one that contains another would otherwise
/// be larger, and a login uses much of the stack of its thread.
fn during<T>(is_waiting: bool, work: impl Future<Output = T>) -> impl Future<Output = T> {
    // There are no waits to count for a program that uses the library.
    let change = |is_waiting| WAITS.try_with(|waits| waits.change(is_waiting));
    let work = Box::pin(work);
    async move {
        let before = change(is_waiting);
        let result = work.await;
        let _ = change(before.unwrap_or_default());
        result
    }
}

/// Send a `request` of the login and wait for the answer of the server.
pub(super) fn answer<T>(request: impl Future<Output = T>) -> impl Future<Output = T> {
    during(true, request)
}

/// Sign during an [`answer`]. The user may have to approve that.
pub(super) fn signature<T>(signing: impl Future<Output = T>) -> impl Future<Output = T> {
    during(false, signing)
}

/// Run `login`, but not longer than the server may let it wait.
pub(super) fn limit_waits<T>(
    login: impl Future<Output = Result<T, super::Error>>,
) -> impl Future<Output = Result<T, super::Error>> {
    // As long as the user is asked something, the rest stays the same.
    const SHORTEST: Duration = Duration::from_secs(1);

    let mut login = Box::pin(login);
    WAITS.scope(Waits::default(), async move {
        loop {
            let rest = LIMIT.saturating_sub(WAITS.with(Waits::total));
            if rest.is_zero() {
                return Err(super::Error::LoginTooLong {
                    minutes: LIMIT.as_secs() / 60,
                });
            }
            tokio::select! {
                result = &mut login => return result,
                () = tokio::time::sleep(rest.max(SHORTEST)) => {}
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::sleep;

    const MINUTE: Duration = Duration::from_secs(60);

    async fn time_of(login: impl Future<Output = Result<(), super::super::Error>>) -> Duration {
        let start = Instant::now();
        let result = limit_waits(login).await;
        assert!(
            matches!(result, Err(super::super::Error::LoginTooLong { .. })),
            "{result:?}"
        );
        start.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn many_answers_count_together() {
        let login = async {
            loop {
                answer(sleep(MINUTE)).await;
            }
        };
        assert_eq!(time_of(login).await.as_secs(), LIMIT.as_secs());
        let silent = async { answer(std::future::pending()).await };
        assert_eq!(time_of(silent).await.as_secs(), LIMIT.as_secs());
    }

    #[tokio::test(start_paused = true)]
    async fn the_user_has_as_much_time_as_he_needs() {
        let login = async {
            for _ in 0..2 {
                sleep(LIMIT * 2).await;
                answer(async {
                    sleep(MINUTE).await;
                    signature(sleep(LIMIT * 2)).await;
                    sleep(MINUTE).await;
                })
                .await;
            }
            // Four minutes are over.
            answer(sleep(LIMIT - MINUTE * 5)).await;
            Ok(())
        };
        limit_waits(login).await.unwrap();
    }
}
