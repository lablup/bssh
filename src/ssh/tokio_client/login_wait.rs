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
//! asked for it. What a server or the agent has refused is not tried again.
//!
//! russh 0.67.1 does not read the connection between a request of the server for
//! answers or a signature and the reply to it. For keyboard-interactive answers,
//! a security key PIN or touch, and `AddKeysToAgent ask`, the end of the
//! connection therefore shows only after the answer. The wait is then named as a
//! possible cause.

use std::collections::HashSet;
use std::hash::{BuildHasher as _, RandomState};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use russh::keys::ssh_key::public::KeyData;

use super::authentication::AuthMethod;
use super::login_prompt::{PromptTurn, lock_auth_prompt};
use crate::ssh::ssh_config::diagnostic::escape_field;

/// A server that hangs up this soon after its last answer, or after the login
/// has started, refuses the login. A time limit ends it later.
const REFUSAL: Duration = Duration::from_secs(1);
/// Shorter waits are not worth naming.
const NOTABLE_WAIT: Duration = Duration::from_secs(1);
/// How long russh may take from closing a connection to telling why.
const REASON_DELAY: Duration = Duration::from_secs(1);
/// How long the second connection may take to its first question before other
/// hosts may ask. A server that does not answer would otherwise stop them all.
const KEPT_TURN: Duration = Duration::from_secs(10);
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

    /// Wait until the end of a connection that russh has already closed is known.
    pub(super) async fn wait_for_record(&self) {
        let recorded = self.0.recorded.notified();
        if !self.is_recorded() {
            let _ = tokio::time::timeout(REASON_DELAY, recorded).await;
        }
    }

    /// The end of a connection that russh has already closed.
    async fn wait(&self) -> End {
        self.wait_for_record().await;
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
    banners: Arc<Banners>,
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
    /// How many connections were authenticated so far: one for each jump host
    /// and one for the destination. It starts over with the second connection.
    servers: usize,
    /// For each of these servers.
    refusals: Vec<Refusals>,
}

/// What the second connection to a server must not try again.
#[derive(Default)]
struct Refusals {
    /// Passwords and prepared answers that the server refused, because every
    /// attempt may count towards the lockout of the account. The number tells how
    /// many methods it had accepted before: a server may want the password only
    /// after a key.
    methods: Vec<(usize, AuthMethod)>,
    /// Key pairs whose use the agent did not approve.
    declined_keys: HashSet<KeyData>,
}

impl State {
    /// For the server that is being authenticated to.
    fn refusals(&mut self) -> &mut Refusals {
        let index = self.servers.saturating_sub(1);
        if self.refusals.len() <= index {
            self.refusals.resize_with(index + 1, Refusals::default);
        }
        &mut self.refusals[index]
    }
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
        state.servers += 1;
    }
}

/// The server refused `method` after it had accepted `accepted` others.
pub(super) fn note_refused(accepted: usize, method: &AuthMethod) {
    if let Some(login) = current() {
        let mut state = login.state();
        state.refusals().methods.push((accepted, method.clone()));
    }
}

pub(super) fn was_refused(accepted: usize, method: &AuthMethod) -> bool {
    current().is_some_and(|login| {
        let mut state = login.state();
        let mut refused = state.refusals().methods.iter();
        refused.any(|(after, refused)| *after == accepted && refused == method)
    })
}

/// The agent did not approve the use of `key`.
#[cfg(any(test, not(target_os = "windows")))]
pub(super) fn note_declined_key(key: &KeyData) {
    if let Some(login) = current() {
        login.state().refusals().declined_keys.insert(key.clone());
    }
}

/// The keys that the agent declined for this server on the first connection.
pub(super) fn declined_keys() -> HashSet<KeyData> {
    current()
        .map(|login| login.state().refusals().declined_keys.clone())
        .unwrap_or_default()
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

/// Whether the user was, or may have been, asked something for this login.
#[cfg(test)]
pub(super) fn has_asked() -> bool {
    current().is_some_and(|login| login.state().asked)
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

/// Wait for the turn to ask the user something while no connection waits for the
/// answer, so that there is no wait to explain or to count.
pub(super) async fn take_turn_between_connections() -> PromptTurn {
    let kept = current().and_then(|login| login.state().kept.take());
    match kept {
        Some(turn) => turn,
        None => lock_auth_prompt().await,
    }
}

/// Whether the server gave no reason for closing the current connection.
pub(super) async fn has_ended_without_reason() -> bool {
    match current() {
        Some(login) => login.end().await.how != How::WithMessage,
        None => true,
    }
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

/// The banners shown for a login, as hashes, because they can be long.
#[derive(Debug, Default)]
struct Banners {
    hasher: RandomState,
    shown: Mutex<Vec<u64>>,
}

/// Shows the banner of a server once, although it is sent on each connection.
#[derive(Debug, Clone)]
pub(super) struct ShownBanners {
    banners: Arc<Banners>,
    is_first_connection: bool,
}

impl ShownBanners {
    /// The banners shown for this login, if it is one that may connect twice.
    pub(super) fn current() -> Option<Self> {
        let login = current()?;
        let is_first_connection = login.state().first_wait.is_none();
        Some(Self {
            banners: Arc::clone(&login.banners),
            is_first_connection,
        })
    }

    /// Whether `text` was not shown on the connection before this one.
    pub(super) fn is_new(&self, host: &str, port: u16, text: &str) -> bool {
        let banner = self.banners.hasher.hash_one((host, port, text));
        let shown = self.banners.shown.lock();
        let mut shown = shown.unwrap_or_else(PoisonError::into_inner);
        if self.is_first_connection {
            if shown.len() < MAX_BANNERS {
                shown.push(banner);
            }
            return true;
        }
        !shown.contains(&banner)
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
        let causes = || {
            let causes = self.chain();
            causes.filter_map(|cause| cause.downcast_ref::<super::Error>())
        };
        if !causes().any(|cause| cause.is_connection_failure() && !cause.names_wait()) {
            return self;
        }
        let has_advice = causes().any(super::Error::advises_lower_parallel);
        let text = super::error::second_connection_failed(waited.as_secs(), has_advice);
        self.context(text)
    }
}

/// Run `connect`, which connects `host`, and run it a second time if the server
/// hung up while the login waited for its turn to ask.
///
/// The second run has the turn from its start, but only for [`KEPT_TURN`]. After
/// that it waits like everybody else if it has to ask.
///
/// Inside of another call this only runs `connect`: a jump host is not connected
/// again by itself.
pub(crate) async fn connect_again_once<T, E, Fut>(
    host: &str,
    connect: impl Fn() -> Fut,
) -> Result<T, E>
where
    E: ConnectError,
    Fut: Future<Output = Result<T, E>>,
{
    // On the heap, because calls are nested and each one connects in several
    // places. Their size would multiply and use up the stack of a thread.
    let connect = || Box::pin(connect());
    if current().is_some() {
        return connect().await;
    }
    let login = Arc::new(Login::default());
    let scope = async {
        let mut result = connect().await;
        let is_kept = login.state().kept.is_some();
        if result.is_err() && is_kept {
            let waited = login.state().first_wait.unwrap_or_default();
            tracing::info!(
                "{} hung up while the login waited {} s for its turn to ask; connecting again",
                escape_field(host),
                waited.as_secs()
            );
            login.state().servers = 0;
            let mut second = connect();
            result = match tokio::time::timeout(KEPT_TURN, &mut second).await {
                Ok(result) => result,
                Err(_) => {
                    login.state().kept = None;
                    second.await
                }
            };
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
pub(crate) mod tests;
