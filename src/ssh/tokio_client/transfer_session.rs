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

//! One connection to a host for all steps of a transfer.
//!
//! [`TransferSession`] logs in once, before its first step. If the connection is
//! lost, it logs in a second time and repeats only what was interrupted.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::anyhow;
use futures::future::{BoxFuture, FutureExt as _};
use russh_sftp::client::error::Error as SftpError;
use tokio::time::Instant;

use super::connection::{Client, ServerIdentity};
use super::sftp_client::{MIN_PROGRESS, SftpClient};

/// How long the server may send nothing before it is asked whether it is there.
const QUIET: Duration = if cfg!(test) {
    Duration::from_millis(200)
} else {
    Duration::from_secs(10)
};

/// How long its answer may take. On a slow connection, there is data before it.
const ALIVE_LIMIT: Duration = if cfg!(test) {
    Duration::from_secs(10)
} else {
    Duration::from_secs(30)
};

/// The largest answer. On a slow connection, its parts count as they come.
const MAX_ANSWER: u64 = 256 << 10;

/// How long a step may take without an answer for it, or [`MIN_PROGRESS`], from a server
/// that is there. A busy disk can take minutes for one request.
const STEP_LIMIT: Duration = if cfg!(test) {
    Duration::from_secs(5)
} else {
    Duration::from_secs(300)
};

/// How many steps in a row may end at this limit. If the disk of the server hangs, each
/// of thousands of files would take as long.
const MAX_STALLS: usize = 3;

/// Why a step was given up.
#[derive(Debug, PartialEq, thiserror::Error)]
pub(crate) enum NoAnswer {
    /// Everything on the connection waits.
    #[error("The server does not answer anymore")]
    AtAll,
    #[error("The server did not answer within {} minutes", STEP_LIMIT.as_secs() / 60)]
    ToStep,
}

/// Logs in to the host. With a [`ServerIdentity`], this server and no other one may
/// answer.
pub(crate) type Connect =
    Box<dyn Fn(Option<ServerIdentity>) -> BoxFuture<'static, anyhow::Result<Client>> + Send + Sync>;

struct Connection {
    client: Client,
    sftp: Arc<SftpClient>,
    /// How many bytes the server has sent for SFTP, whatever they mean.
    received: Arc<AtomicU64>,
}

impl Connection {
    async fn open(client: Client) -> anyhow::Result<Box<Self>> {
        let received = Arc::new(AtomicU64::new(0));
        let start = client.open_counted_sftp(Arc::clone(&received));
        let ask = || client.answers();
        let sftp = while_answered(&received, || 0, ask, || STEP_LIMIT, start).await??;
        Ok(Box::new(Self {
            client,
            sftp: Arc::new(sftp),
            received,
        }))
    }

    /// Wait for `work` in this session as long as the server answers.
    async fn wait_for<T>(&self, work: impl Future<Output = T>) -> Result<T, NoAnswer> {
        let ask = || self.client.answers();
        let limit = || STEP_LIMIT + self.sftp.patience();
        let progress = || self.sftp.progress();
        while_answered(&self.received, progress, ask, limit, work).await
    }

    /// Whether the server still works for this session.
    async fn is_usable(&self) -> bool {
        let answer = self.wait_for(self.sftp.stat(".")).await;
        matches!(answer, Ok(Ok(_) | Err(SftpError::Status(_))))
    }
}

enum State {
    /// Before the first step.
    New,
    Connected(Box<Connection>),
    /// No step is possible any more, for this reason.
    Gone(String),
}

/// What became of the connection after an error.
#[derive(PartialEq)]
enum Recovery {
    /// It works.
    Works,
    /// The SFTP session is a new one, and maybe also the connection.
    Renewed,
    Gone,
}

/// SFTP with one host. See the [module](self).
pub(crate) struct TransferSession {
    /// The host in messages.
    host: String,
    connect: Connect,
    may_reconnect: bool,
    /// The server of the first connection.
    server: Option<ServerIdentity>,
    /// How many steps in a row have ended with [`NoAnswer::ToStep`].
    stalls: usize,
    state: State,
}

impl TransferSession {
    pub(crate) fn new(host: String, connect: Connect) -> Self {
        Self {
            host,
            connect,
            may_reconnect: true,
            server: None,
            stalls: 0,
            state: State::New,
        }
    }

    /// Use the connection of `client`, and no other one.
    pub(super) fn of(client: &Client) -> Self {
        let client = client.clone();
        let host = if client.address.ip().is_unspecified() {
            "the server".to_string()
        } else {
            client.address.to_string()
        };
        let connect = move |_| std::future::ready(Ok(client.clone())).boxed();
        Self {
            may_reconnect: false,
            ..Self::new(host, Box::new(connect))
        }
    }

    /// Run one step, which has to do no harm if it runs twice.
    ///
    /// An error of the server or of a local file concerns only this step. After the
    /// loss of the connection, the step runs again with a new one. If there is none,
    /// this and all later steps fail. They also do so after [`MAX_STALLS`].
    pub(crate) async fn run<T, W>(
        &mut self,
        step: impl Fn(Arc<SftpClient>) -> W,
    ) -> anyhow::Result<T>
    where
        W: Future<Output = anyhow::Result<T>>,
    {
        self.log_in().await?;
        let mut is_repeated = false;
        loop {
            let State::Connected(connection) = &self.state else {
                return Err(self.reason());
            };
            connection.sftp.set_patience(Duration::ZERO);
            let work = step(Arc::clone(&connection.sftp));
            let result = connection.wait_for(work).await;
            let error = match result.unwrap_or_else(|error| Err(error.into())) {
                Ok(output) => {
                    self.stalls = 0;
                    return Ok(output);
                }
                Err(error) => error,
            };
            let is_stalled = no_answer(&error) == Some(&NoAnswer::ToStep);
            self.stalls = if is_stalled { self.stalls + 1 } else { 0 };
            if self.stalls == MAX_STALLS {
                self.state = State::Gone(format!(
                    "{} did not answer {MAX_STALLS} times in a row",
                    self.host
                ));
                return Err(error);
            }
            match self.recover(&error).await {
                Recovery::Works => return Err(error),
                // If the rest of the connection was fine, the step is the reason.
                Recovery::Renewed if is_repeated || is_stalled => return Err(error),
                Recovery::Renewed => is_repeated = true,
                Recovery::Gone => {
                    let State::Gone(reason) = &self.state else {
                        return Err(error);
                    };
                    return Err(error.context(reason.clone()));
                }
            }
        }
    }

    async fn log_in(&mut self) -> anyhow::Result<()> {
        if !matches!(self.state, State::New) {
            return Ok(());
        }
        match self.new_connection().await {
            Ok(connection) => {
                self.state = State::Connected(connection);
                Ok(())
            }
            Err(error) => {
                self.state = State::Gone(format!("{error:#}"));
                Err(error)
            }
        }
    }

    async fn new_connection(&mut self) -> anyhow::Result<Box<Connection>> {
        // A name can stand for several hosts, and each would get a part of the files.
        let client = (self.connect)(self.server.clone()).await?;
        self.server.get_or_insert_with(|| client.server_identity());
        Connection::open(client).await
    }

    fn reason(&self) -> anyhow::Error {
        match &self.state {
            State::Gone(reason) => anyhow!("{reason}"),
            _ => anyhow!("There is no connection to {}", self.host),
        }
    }

    /// Get the session to work again after `error`.
    async fn recover(&mut self, error: &anyhow::Error) -> Recovery {
        let State::Connected(connection) = &self.state else {
            return Recovery::Gone;
        };
        let no_answer = no_answer(error);
        if !may_be_lost(error) || (no_answer.is_none() && connection.is_usable().await) {
            return Recovery::Works;
        }
        // The program that serves SFTP may have ended, or may be stuck.
        let client = connection.client.clone();
        if no_answer != Some(&NoAnswer::AtAll)
            && !client.is_closed()
            && let Ok(connection) = Connection::open(client).await
        {
            self.state = State::Connected(connection);
            return Recovery::Renewed;
        }
        let host = self.host.clone();
        if !std::mem::take(&mut self.may_reconnect) {
            self.state = State::Gone(format!(
                "The connection to {host} was lost, and is not opened again"
            ));
            return Recovery::Gone;
        }
        crate::warningln!("Warning: the connection to {host} was lost. Connecting again");
        match self.new_connection().await {
            Ok(connection) => {
                self.state = State::Connected(connection);
                Recovery::Renewed
            }
            Err(error) => {
                self.state = State::Gone(format!(
                    "The connection to {host} was lost, and connecting again failed: {error:#}"
                ));
                Recovery::Gone
            }
        }
    }

    /// Finish what belongs to the connection, which may be the last use of it.
    pub(crate) async fn flush(&self) {
        if let State::Connected(connection) = &self.state {
            connection.client.flush_hostkey_updates().await;
        }
    }
}

/// Whether `error` can mean that the connection is gone.
fn may_be_lost(error: &anyhow::Error) -> bool {
    let sftp_error = |cause: &(dyn std::error::Error + 'static)| {
        let error = cause.downcast_ref();
        error.is_some_and(|error| !matches!(error, SftpError::Status(_)))
    };
    no_answer(error).is_some() || error.chain().any(sftp_error)
}

fn no_answer(error: &anyhow::Error) -> Option<&NoAnswer> {
    error.downcast_ref()
}

/// Wait for `work` as long as `progress` grows by [`MIN_PROGRESS`] within `limit`. If
/// `received` does not grow either, `is_there` has to tell that the connection works.
async fn while_answered<T, A: Future<Output = bool>>(
    received: &AtomicU64,
    progress: impl Fn() -> u64,
    is_there: impl Fn() -> A,
    limit: impl Fn() -> Duration,
    work: impl Future<Output = T>,
) -> Result<T, NoAnswer> {
    let mut work = std::pin::pin!(work);
    let mut seen = received.load(Ordering::Relaxed);
    // What the complete answers have brought, and all that was there by then.
    let mut complete = (progress(), seen);
    let (mut done, mut since) = (complete.0, Instant::now());
    loop {
        if let Ok(output) = tokio::time::timeout(QUIET, &mut work).await {
            return Ok(output);
        }
        let now = received.load(Ordering::Relaxed);
        if progress() != complete.0 {
            complete = (progress(), now);
        }
        let part = (now - complete.1).min(MAX_ANSWER);
        if complete.0 + part >= done + MIN_PROGRESS {
            (done, since) = (complete.0 + part, Instant::now());
        }
        if since.elapsed() >= limit() {
            return Err(NoAnswer::ToStep);
        }
        if now != seen {
            seen = now;
            continue;
        }
        let is_there = tokio::select! {
            output = &mut work => return Ok(output),
            answer = tokio::time::timeout(ALIVE_LIMIT, is_there()) => answer.unwrap_or(false),
        };
        if !is_there && received.load(Ordering::Relaxed) == seen {
            return Err(NoAnswer::AtAll);
        }
    }
}

#[cfg(test)]
#[path = "transfer_session_tests.rs"]
mod tests;
