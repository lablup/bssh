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

//! How long a session may take, by `--timeout` or the configuration file.

use std::num::NonZeroU64;
use std::time::Duration;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use super::command_stop::run_until;

/// The exit status of a command that took too long, as that of `timeout`.
pub const TIMED_OUT_STATUS: u8 = 124;

/// A session took longer than its [`TimeLimit`].
#[derive(Debug, thiserror::Error)]
#[error("Command execution timeout: {what} within {seconds} seconds on {server}")]
pub struct TimedOut {
    /// What did not happen.
    what: String,
    seconds: NonZeroU64,
    server: String,
}

impl TimedOut {
    /// Whether `error` is about this.
    #[must_use]
    pub fn is_cause_of(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| cause.is::<Self>())
    }
}

/// The limit for a session, from the request for it on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeLimit {
    seconds: NonZeroU64,
    server: String,
}

impl TimeLimit {
    /// `None` if there is no limit, which is also what 0 means.
    #[must_use]
    pub fn new(seconds: Option<u64>, host: &str, port: u16) -> Option<Self> {
        Some(Self {
            seconds: NonZeroU64::new(seconds?)?,
            server: format!("{host}:{port}"),
        })
    }

    /// Wait for `session`, but not longer than `limit`, which ends its command.
    /// The error is [`TimedOut`] then.
    pub async fn apply<T>(limit: Option<&Self>, session: impl Future<Output = T>) -> Result<T> {
        Self::apply_to("The session did not end", limit, session).await
    }

    /// [`Self::apply`] with another start of the message.
    pub(crate) async fn apply_to<T>(
        what: &str,
        limit: Option<&Self>,
        session: impl Future<Output = T>,
    ) -> Result<T> {
        let Some(Self { seconds, server }) = limit else {
            return Ok(session.await);
        };
        let limit = tokio::time::sleep(Duration::from_secs(seconds.get()));
        run_until(session, limit).await.map_err(|_| {
            anyhow::Error::new(TimedOut {
                what: what.to_string(),
                seconds: *seconds,
                server: server.clone(),
            })
        })
    }
}
