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

use super::connection::Client;
use super::sftp_client::SftpClient;

/// How long a step may take without anything from the server. Each request has a
/// shorter limit of its own, so this is for all that is not a request.
const QUIET_LIMIT: Duration = Duration::from_secs(300);

/// How long a connection that did not answer in time may take for a new session.
const REOPEN_LIMIT: Duration = Duration::from_secs(10);

/// A step was given up after [`QUIET_LIMIT`].
#[derive(Debug, thiserror::Error)]
#[error("The server did not answer within 5 minutes")]
pub(crate) struct NoProgress;

/// Logs in to the host.
pub(crate) type Connect = Box<dyn Fn() -> BoxFuture<'static, anyhow::Result<Client>> + Send + Sync>;

struct Connection {
    client: Client,
    sftp: Arc<SftpClient>,
    /// How many bytes the server has sent for SFTP.
    received: Arc<AtomicU64>,
}

impl Connection {
    async fn open(client: Client) -> anyhow::Result<Self> {
        let received = Arc::new(AtomicU64::new(0));
        let start = client.open_counted_sftp(Arc::clone(&received));
        let sftp = while_answered(&received, start).await??;
        Ok(Self {
            client,
            sftp: Arc::new(sftp),
            received,
        })
    }
}

enum State {
    /// Before the first step.
    New,
    Connected(Connection),
    /// No step is possible any more, for this reason.
    Gone(String),
}

/// What became of the connection after an error.
#[derive(PartialEq)]
enum Recovery {
    /// It works.
    Works,
    /// It works with a new SFTP session.
    NewSession,
    /// It is a new one.
    NewConnection,
    Gone,
}

/// SFTP with one host. See the [module](self).
pub(crate) struct TransferSession {
    /// The host in messages.
    host: String,
    connect: Connect,
    may_reconnect: bool,
    state: State,
}

impl TransferSession {
    pub(crate) fn new(host: String, connect: Connect) -> Self {
        Self {
            host,
            connect,
            may_reconnect: true,
            state: State::New,
        }
    }

    /// Use the connection of `client`, and no other one.
    pub(super) fn of(client: &Client) -> Self {
        let client = client.clone();
        let host = client.address.to_string();
        let connect = move || std::future::ready(Ok(client.clone())).boxed();
        Self {
            may_reconnect: false,
            ..Self::new(host, Box::new(connect))
        }
    }

    /// Run one step, which has to do no harm if it runs twice.
    ///
    /// An error of the server or of a local file concerns only this step. After the
    /// loss of the connection, the step runs again with a new one. If there is none,
    /// this and all later steps fail.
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
            let work = step(Arc::clone(&connection.sftp));
            let result = while_answered(&connection.received, work).await;
            let error = match result.unwrap_or_else(|error| Err(error.into())) {
                Ok(output) => return Ok(output),
                Err(error) => error,
            };
            match self.recover(&error).await {
                Recovery::Works => return Err(error),
                // The rest of the connection is fine, so the step is the reason.
                Recovery::NewSession if is_timeout(&error) => return Err(error),
                Recovery::NewSession | Recovery::NewConnection if is_repeated => return Err(error),
                Recovery::NewSession | Recovery::NewConnection => is_repeated = true,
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

    async fn new_connection(&self) -> anyhow::Result<Connection> {
        Connection::open((self.connect)().await?).await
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
        if !may_be_lost(error) || (!is_timeout(error) && answers(&connection.sftp).await) {
            return Recovery::Works;
        }
        // The program that serves SFTP may have ended, or may be stuck.
        let client = connection.client.clone();
        if !client.is_closed()
            && let Ok(Ok(connection)) =
                tokio::time::timeout(REOPEN_LIMIT, Connection::open(client)).await
        {
            self.state = State::Connected(connection);
            return Recovery::NewSession;
        }
        let host = &self.host;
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
                Recovery::NewConnection
            }
            Err(error) => {
                self.state = State::Gone(format!(
                    "The connection to {host} was lost, and connecting again failed: {error:#}"
                ));
                Recovery::Gone
            }
        }
    }

    /// Finish what belongs to the connection.
    pub(crate) async fn close(self) {
        if let State::Connected(connection) = self.state {
            connection.client.flush_hostkey_updates().await;
        }
    }
}

/// Whether `error` can mean that the connection is gone.
fn may_be_lost(error: &anyhow::Error) -> bool {
    error.is::<NoProgress>()
        || sftp_error(error).is_some_and(|error| !matches!(error, SftpError::Status(_)))
}

fn is_timeout(error: &anyhow::Error) -> bool {
    error.is::<NoProgress>() || matches!(sftp_error(error), Some(SftpError::Timeout))
}

fn sftp_error(error: &anyhow::Error) -> Option<&SftpError> {
    error.chain().find_map(|cause| cause.downcast_ref())
}

async fn answers(sftp: &SftpClient) -> bool {
    matches!(sftp.stat(".").await, Ok(_) | Err(SftpError::Status(_)))
}

/// Wait for `work` as long as `received` grows.
async fn while_answered<T>(
    received: &AtomicU64,
    work: impl Future<Output = T>,
) -> Result<T, NoProgress> {
    let mut work = std::pin::pin!(work);
    let mut seen = received.load(Ordering::Relaxed);
    let mut since = Instant::now();
    loop {
        if let Ok(output) = tokio::time::timeout(QUIET_LIMIT / 60, &mut work).await {
            return Ok(output);
        }
        let now = received.load(Ordering::Relaxed);
        if now != seen {
            (seen, since) = (now, Instant::now());
        } else if since.elapsed() >= QUIET_LIMIT {
            return Err(NoProgress);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn work_goes_on_as_long_as_the_server_answers() {
        let received = AtomicU64::new(0);
        let slow = async {
            for _ in 0..10 {
                tokio::time::sleep(QUIET_LIMIT * 9 / 10).await;
                received.fetch_add(1, Ordering::Relaxed);
            }
        };
        assert!(while_answered(&received, slow).await.is_ok());

        let start = Instant::now();
        let stuck = std::future::pending::<()>();
        assert!(while_answered(&received, stuck).await.is_err());
        let waited = start.elapsed();
        assert!(
            waited >= QUIET_LIMIT && waited < QUIET_LIMIT * 2,
            "{waited:?}"
        );
    }

    #[test]
    fn only_errors_of_the_connection_ask_for_a_new_one() {
        let status = russh_sftp::protocol::Status {
            id: 0,
            status_code: russh_sftp::protocol::StatusCode::Failure,
            error_message: String::new(),
            language_tag: String::new(),
        };
        let error = |error: SftpError| {
            let error = super::super::Error::from(error);
            anyhow::Error::from(super::super::local_files::at_path("/file")(error))
        };
        assert!(!may_be_lost(&error(SftpError::Status(status))));
        assert!(!may_be_lost(&anyhow!("a local error")));
        assert!(may_be_lost(&error(SftpError::Timeout)));
        assert!(may_be_lost(&error(SftpError::UnexpectedBehavior(
            String::new()
        ))));
        assert!(may_be_lost(&NoProgress.into()));
    }
}
