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

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};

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

    /// Wait for `session`, but not longer than `limit`. Dropping it has to end it.
    pub async fn apply<T>(limit: Option<&Self>, session: impl Future<Output = T>) -> Result<T> {
        let Some(Self { seconds, server }) = limit else {
            return Ok(session.await);
        };
        tokio::time::timeout(Duration::from_secs(seconds.get()), session)
            .await
            .with_context(|| {
                format!(
                    "Command execution timeout: The session did not end within {seconds} seconds on {server}"
                )
            })
    }
}
