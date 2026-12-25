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

//! The end of all hosts after the first one that fails (`--fail-fast`).

use std::pin::pin;
use std::sync::{Arc, OnceLock};

use anyhow::Result;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_util::sync::CancellationToken;

use crate::commands::error_format::format_connection_error;
use crate::node::Node;
use crate::ssh::client::ArrivedOutput;
use crate::ssh::command_stop::run_until;

use super::output_mode::{LineStyle, pdsh_name};

/// The host was not started or its command was ended, because another host has
/// failed.
#[derive(Debug, thiserror::Error)]
#[error("Cancelled because another host failed")]
pub(crate) struct Cancelled;

impl Cancelled {
    pub(crate) fn is_cause_of(error: &anyhow::Error) -> bool {
        error.is::<Self>()
    }
}

/// The first host that failed.
struct Failure {
    /// The place of the host in the list.
    index: usize,
    node: Node,
    reason: String,
}

/// What the tasks of the hosts share. Without `--fail-fast` it does nothing.
#[derive(Clone)]
pub(super) struct FailFast {
    is_enabled: bool,
    cancelled: CancellationToken,
    failure: Arc<OnceLock<Failure>>,
}

impl FailFast {
    pub(super) fn new(is_enabled: bool) -> Self {
        Self {
            is_enabled,
            cancelled: CancellationToken::new(),
            failure: Arc::default(),
        }
    }

    /// Wait for the turn of a host.
    pub(super) async fn acquire<'a>(
        &self,
        semaphore: &'a Semaphore,
    ) -> Result<SemaphorePermit<'a>> {
        let permit = tokio::select! {
            biased;
            () = self.cancelled.cancelled() => return Err(Cancelled.into()),
            permit = semaphore.acquire() => permit
                .map_err(|error| anyhow::anyhow!("Semaphore acquisition failed: {error}"))?,
        };
        // The host before this one may have failed at the same time.
        if self.cancelled.is_cancelled() {
            return Err(Cancelled.into());
        }
        Ok(permit)
    }

    /// Run the command of a host, for which `status` finds the exit status. The
    /// caller still has the permit, so that a failure is known before the next
    /// host has its turn.
    ///
    /// The result of a command that has ended before it was cancelled counts.
    pub(super) async fn run<T>(
        &self,
        index: usize,
        node: &Node,
        work: impl Future<Output = Result<T>>,
        status: impl FnOnce(&T) -> u32,
    ) -> Result<T> {
        if !self.is_enabled {
            return work.await;
        }
        let result = match run_until(work, self.cancelled.cancelled()).await {
            Ok(result) => result,
            Err(Some(Ok(output))) => Ok(output),
            Err(Some(Err(error))) => {
                let cancelled = anyhow::Error::new(Cancelled);
                return Err(match error.downcast::<ArrivedOutput>() {
                    Ok(arrived) => cancelled.context(arrived),
                    Err(_) => cancelled,
                });
            }
            Err(None) => return Err(Cancelled.into()),
        };
        let reason = match &result {
            Ok(output) => match status(output) {
                0 => return result,
                status => format!("exit code {status}"),
            },
            Err(error) => {
                let text = format_connection_error(error);
                text.lines().next().unwrap_or_default().to_string()
            }
        };
        let node = node.clone();
        // Only the first one counts.
        let _ = self.failure.set(Failure {
            index,
            node,
            reason,
        });
        self.cancelled.cancel();
        result
    }

    /// Wait for all `hosts`, and `tell` the message about the first failure without
    /// waiting for the others. The hosts may be done at the same moment.
    pub(super) async fn run_all<T>(
        &self,
        hosts: impl Future<Output = T>,
        tell: impl FnOnce(String),
    ) -> T {
        let mut hosts = pin!(hosts);
        let results = tokio::select! {
            results = &mut hosts => Some(results),
            () = self.cancelled.cancelled() => None,
        };
        if let Some(message) = self.known_message(LineStyle::Prefixed) {
            tell(message);
        }
        match results {
            Some(results) => results,
            None => hosts.await,
        }
    }

    /// The message about the first failure, if there is one yet.
    pub(super) fn known_message(&self, style: LineStyle) -> Option<String> {
        let Failure { node, reason, .. } = self.failure.get()?;
        Some(match style {
            LineStyle::Pdsh { .. } => format!(
                "{}: execution stopped: {} failed ({reason})",
                pdsh_name(),
                style.name(node)
            ),
            _ => format!("[fail-fast] Execution stopped: {node} failed ({reason})"),
        })
    }

    /// The place of the first host that failed.
    pub(super) fn first_failure(&self) -> Option<usize> {
        self.failure.get().map(|failure| failure.index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_message_is_told_also_if_all_hosts_are_done() {
        // Which of two things that are ready comes first is random.
        for _ in 0..32 {
            let fail_fast = FailFast::new(true);
            let node = Node::new("first".into(), 22, "tester".into());
            let failed = fail_fast.run(0, &node, async { Ok(3) }, |status| *status);
            failed.await.unwrap();
            let mut message = None;
            let hosts = std::future::ready("results");
            let results = fail_fast.run_all(hosts, |text| message = Some(text)).await;
            assert_eq!(results, "results");
            let message = message.expect("no message");
            assert!(
                message.contains("first") && message.contains("exit code 3"),
                "{message}"
            );
        }
    }

    /// The message about the host itself has the other lines.
    #[tokio::test]
    async fn the_message_is_one_line() {
        let fail_fast = FailFast::new(true);
        let node = Node::new("first".into(), 22, "tester".into());
        let refused = async { Err::<u32, _>(anyhow::anyhow!("denied.\nbssh: use another key")) };
        let failed = fail_fast.run(0, &node, refused, |status| *status);
        failed.await.unwrap_err();
        let pdsh = LineStyle::Pdsh { no_prefix: false };
        for style in [LineStyle::Prefixed, pdsh] {
            let message = fail_fast.known_message(style).unwrap();
            assert!(message.ends_with(" failed (denied.)"), "{message}");
            assert_eq!(message.lines().count(), 1, "{message}");
        }
    }
}
