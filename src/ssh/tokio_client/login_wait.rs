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

//! How long a login waited for its turn to ask, and connecting it again if the
//! server hung up meanwhile.
//!
//! Parallel hosts ask one at a time, so a host can wait longer than its server
//! allows for a login. [`connect_again_once`] runs everything that connects one
//! destination, including its jump hosts, as one [`Login`]. If a connection of
//! it ended while the login waited for its turn, and the user was not asked
//! anything for it yet, everything is connected a second time with the turn
//! kept. An answer therefore never reaches another connection than the one that
//! asked for it.
//!
//! russh (0.66 and 0.67) does not read the connection between a request of the
//! server for answers or a signature and the reply to it. For
//! keyboard-interactive answers, a security key PIN or touch, and
//! `AddKeysToAgent ask`, the end of the connection therefore shows only after
//! the answer. The wait is then named as a possible cause.

use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use super::login_prompt::{PromptTurn, lock_auth_prompt};

/// A server that hangs up this soon after its last answer, or after the login
/// has started, refuses the login. A time limit ends it later.
const REFUSAL: Duration = Duration::from_secs(1);
/// Shorter waits are not worth naming.
const NOTABLE_WAIT: Duration = Duration::from_secs(1);
/// How long russh may take from closing a connection to telling why.
const REASON_DELAY: Duration = Duration::from_secs(1);
/// Banners remembered per login, so that a server cannot use up the memory.
const MAX_BANNERS: usize = 16;

tokio::task_local! {
    static LOGIN: Arc<Login>;
}

/// When and how a connection ended. Its handler records it.
#[derive(Debug, Clone, Default)]
pub(crate) struct ConnectionEnd(Arc<EndState>);

#[derive(Debug, Default)]
struct EndState {
    end: OnceLock<End>,
    recorded: tokio::sync::Notify,
}

#[derive(Debug, Clone, Copy)]
struct End {
    at: Instant,
    how: How,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum How {
    /// The connection just ended.
    Silently,
    /// The server sent a message that says why.
    WithMessage,
    /// What the server sent was wrong.
    Corrupted,
}

impl ConnectionEnd {
    pub(super) fn record_message(&self) {
        self.record(How::WithMessage);
    }

    pub(super) fn record_error(&self, error: &super::Error) {
        self.record(match error {
            super::Error::IoError(_)
            | super::Error::SshError(
                russh::Error::Disconnect | russh::Error::HUP | russh::Error::IO(_),
            ) => How::Silently,
            _ => How::Corrupted,
        });
    }

    fn record(&self, how: How) {
        let at = Instant::now();
        let _ = self.0.end.set(End { at, how });
        self.0.recorded.notify_waiters();
    }

    fn is_recorded(&self) -> bool {
        self.0.end.get().is_some()
    }

    /// The end of a connection that russh has already closed.
    async fn wait(&self) -> End {
        let recorded = self.0.recorded.notified();
        if !self.is_recorded() {
            let _ = tokio::time::timeout(REASON_DELAY, recorded).await;
        }
        self.0.end.get().copied().unwrap_or(End {
            at: Instant::now(),
            how: How::Silently,
        })
    }
}

/// Records the end when the handler that owns this is dropped.
///
/// russh drops the handler without telling it anything if closing the stream
/// fails as well. That is so when a jump host has ended the connection around
/// this one.
#[derive(Debug)]
pub(super) struct EndOnDrop(ConnectionEnd);

impl EndOnDrop {
    pub(super) fn new(end: ConnectionEnd) -> Self {
        Self(end)
    }
}

impl Clone for EndOnDrop {
    /// A copy of a handler does not have the connection.
    fn clone(&self) -> Self {
        Self::new(ConnectionEnd::default())
    }
}

impl Drop for EndOnDrop {
    fn drop(&mut self) {
        self.0.record(How::Silently);
    }
}

/// One destination that is being connected, with its jump hosts.
#[derive(Default)]
struct Login {
    state: Mutex<State>,
    banners: Arc<Mutex<Vec<Banner>>>,
}

#[derive(Default)]
struct State {
    /// The connection that is being authenticated.
    connection: ConnectionEnd,
    /// When its server last did something.
    last_answer: Option<Instant>,
    /// How long it waited for turns.
    waited: Duration,
    /// The user was asked something, on any connection.
    asked: bool,
    /// The turn for the second connection, until it asks something.
    kept: Option<PromptTurn>,
    /// The wait that ended the first connection.
    first_wait: Option<Duration>,
}

/// Counts the time until it is dropped as waiting, also when the wait is given up.
struct Waiting(Arc<Login>, Instant);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.state().waited += self.1.elapsed();
    }
}

fn current() -> Option<Arc<Login>> {
    LOGIN.try_with(Arc::clone).ok()
}

impl Login {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How and when the current connection ended, which russh has closed.
    async fn end(&self) -> End {
        let connection = self.state().connection.clone();
        connection.wait().await
    }

    /// The wait on the current connection, if a server that ended it as in `end`
    /// may have done so because of a time limit.
    fn wait_that_led_to(&self, end: End) -> Option<Duration> {
        let state = self.state();
        let active = state.last_answer?;
        (end.how != How::Corrupted
            && end.at.saturating_duration_since(active) >= REFUSAL
            && state.waited >= NOTABLE_WAIT)
            .then_some(state.waited)
    }

    /// The error for a connection that ended while it waited for `turn`, which
    /// is kept if everything may be connected again.
    async fn ended_while_waiting(&self, turn: PromptTurn) -> super::Error {
        // This login sent nothing meanwhile, so even an end with a message is not
        // the answer to an attempt. Some servers name their time limit that way.
        let end = self.end().await;
        let Some(waited) = self.wait_that_led_to(end) else {
            return russh::Error::Disconnect.into();
        };
        let mut state = self.state();
        if !state.asked && state.first_wait.is_none() {
            state.first_wait = Some(waited);
            state.kept = Some(turn);
        }
        super::Error::DisconnectedWhileWaiting {
            seconds: waited.as_secs(),
        }
    }
}

/// The login continues on a new connection, whose handler records `end`.
pub(super) fn start_authentication(end: ConnectionEnd) {
    if let Some(login) = current() {
        let mut state = login.state();
        state.connection = end;
        state.last_answer = Some(Instant::now());
        state.waited = Duration::ZERO;
    }
}

/// The server answered an attempt.
pub(super) fn note_answer() {
    if let Some(login) = current() {
        login.state().last_answer = Some(Instant::now());
    }
}

/// The user is asked something, or was. This also covers what bssh does not ask
/// itself, such as the touch of a security key, which needs no turn: other hosts
/// may ask meanwhile.
pub(super) fn note_question() {
    if let Some(login) = current() {
        let mut state = login.state();
        state.asked = true;
        state.kept = None;
    }
}

/// Note a question if an operation since `started` took so long that an agent or
/// a keychain probably asked the user. They do not tell.
pub(super) fn note_possible_question(started: Instant) {
    const ASKED: Duration = Duration::from_secs(1);
    if started.elapsed() >= ASKED {
        note_question();
    }
}

/// Count the time until `turn` is there as waiting. For what bssh does not ask
/// itself, but does one after the other as well.
pub(super) async fn count_wait<T>(turn: impl Future<Output = T>) -> T {
    let _waiting = current().map(|login| Waiting(login, Instant::now()));
    turn.await
}

/// Whether the turn is held for the second connection and nobody is asked.
pub(super) fn keeps_turn() -> bool {
    current().is_some_and(|login| login.state().kept.is_some())
}

/// Wait for the turn to ask the user something for this login.
///
/// Fails if the connection has ended, because an answer could not be sent
/// anymore. `is_closed` checks the handle, if the caller has it.
///
/// The check cannot see the end of a connection whose server waits for answers
/// or a signature; see the module documentation.
pub(super) async fn take_turn(is_closed: impl Fn() -> bool) -> Result<PromptTurn, super::Error> {
    let login = current().unwrap_or_default();
    let connection = login.state().connection.clone();
    let has_ended = || is_closed() || connection.is_recorded();
    if has_ended() {
        return Err(russh::Error::Disconnect.into());
    }
    let kept = login.state().kept.take();
    let turn = match kept {
        Some(turn) => turn,
        None => {
            let _waiting = Waiting(Arc::clone(&login), Instant::now());
            lock_auth_prompt().await
        }
    };
    if has_ended() {
        return Err(login.ended_while_waiting(turn).await);
    }
    Ok(turn)
}

/// Add the wait to `error`, with which the login on a lost connection ended.
pub(super) async fn explain_lost_connection(error: super::Error) -> super::Error {
    if matches!(error, super::Error::DisconnectedWhileWaiting { .. }) {
        return error;
    }
    let Some(login) = current() else {
        return error;
    };
    let end = login.end().await;
    // A message may as well be the answer to what was sent after the wait, such
    // as "Too many authentication failures".
    if end.how == How::WithMessage {
        return error;
    }
    let Some(waited) = login.wait_that_led_to(end) else {
        return error;
    };
    super::Error::DisconnectedAfterWait {
        // Not a refusal, even if russh reports it as one.
        failure: Box::new(if error.is_connection_failure() {
            error
        } else {
            russh::Error::Disconnect.into()
        }),
        seconds: waited.as_secs(),
    }
}

#[derive(Debug)]
struct Banner {
    server: (String, u16),
    text: String,
}

/// Shows the banner of a server once, although it is sent on each connection.
#[derive(Debug, Clone)]
pub(super) struct ShownBanners {
    shown: Arc<Mutex<Vec<Banner>>>,
    is_first_connection: bool,
}

impl ShownBanners {
    /// The banners shown for this login, if it is one that may connect twice.
    pub(super) fn current() -> Option<Self> {
        let login = current()?;
        let is_first_connection = login.state().first_wait.is_none();
        Some(Self {
            shown: Arc::clone(&login.banners),
            is_first_connection,
        })
    }

    /// Whether `text` was not shown on the connection before this one.
    pub(super) fn is_new(&self, host: &str, port: u16, text: &str) -> bool {
        let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        if self.is_first_connection {
            if shown.len() < MAX_BANNERS {
                shown.push(Banner {
                    server: (host.to_string(), port),
                    text: text.to_string(),
                });
            }
            return true;
        }
        !shown.iter().any(|banner| {
            (banner.server.0.as_str(), banner.server.1) == (host, port) && banner.text == text
        })
    }
}

/// An error of a failed connection that can name the wait before it.
pub(crate) trait ConnectError {
    fn after_second_connection(self, waited: Duration) -> Self;
}

impl ConnectError for super::Error {
    fn after_second_connection(self, waited: Duration) -> Self {
        if !self.is_connection_failure() || self.names_wait() {
            return self;
        }
        Self::SecondConnectionFailed {
            failure: Box::new(self),
            seconds: waited.as_secs(),
        }
    }
}

impl ConnectError for anyhow::Error {
    fn after_second_connection(self, waited: Duration) -> Self {
        let mut causes = self
            .chain()
            .filter_map(|cause| cause.downcast_ref::<super::Error>());
        let lost = causes.any(|cause| cause.is_connection_failure() && !cause.names_wait());
        if !lost {
            return self;
        }
        let seconds = waited.as_secs();
        self.context(super::error::second_connection_failed(seconds))
    }
}

/// Run `connect`, which connects one destination, and run it a second time if
/// the server hung up while the login waited for its turn to ask.
///
/// Inside of another call this only runs `connect`: a jump host is not connected
/// again by itself.
pub(crate) async fn connect_again_once<T, E, Fut>(connect: impl Fn() -> Fut) -> Result<T, E>
where
    E: ConnectError,
    Fut: Future<Output = Result<T, E>>,
{
    if current().is_some() {
        return connect().await;
    }
    let login = Arc::new(Login::default());
    let scope = async {
        let mut result = connect().await;
        let is_kept = login.state().kept.is_some();
        if result.is_err() && is_kept {
            tracing::info!("The server hung up while the login waited; connecting again");
            result = connect().await;
            let waited = login.state().first_wait.unwrap_or_default();
            result = result.map_err(|error| error.after_second_connection(waited));
        }
        // Others may ask now, even if the second connection did not.
        login.state().kept = None;
        result
    };
    LOGIN.scope(Arc::clone(&login), scope).await
}

#[cfg(test)]
#[path = "login_wait_tests.rs"]
mod tests;
