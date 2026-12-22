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

//! `AddKeysToAgent`: adding a loaded private key to the user's agent, and
//! using the agent's copy of a configured identity.
//!
//! Adding a key never fails authentication, and an unreachable agent leaves
//! the key file in use: these problems are logged at debug level and dropped.
//! An agent that holds a key and does not approve its use is obeyed, though;
//! `authentication` then uses neither the agent's copy nor the file.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Instant;

use russh::client::{Handle, Handler};
use russh::keys::PrivateKey;
use russh::keys::agent::client::AgentClient;
use russh::keys::agent::{AgentIdentity, AgentSessionBinding, Constraint};
use russh::keys::ssh_key::public::KeyData;
use tokio::net::UnixStream;

use super::authentication::{
    AUTH_PROMPT_TIMEOUT, bind_agent_session, bounded_agent_setup_operation, connect_bound_agent,
    lock_auth_prompt,
};
use crate::ssh::ssh_config::diagnostic::escape_path;
use crate::ssh::ssh_config::{AddKeysMode, AddKeysToAgent};

/// Public keys this process has already tried to add. The first attempt
/// decides the constraints, also when it failed or was declined.
static ATTEMPTED: LazyLock<Mutex<HashSet<KeyData>>> = LazyLock::new(Mutex::default);

/// Claim the single add attempt for `key`. The lock covers only the insertion,
/// so parallel connections never wait for each other's agent or prompt.
fn claim_attempt(key: &KeyData) -> bool {
    ATTEMPTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key.clone())
}

/// Configured keys the agent has listed to this process.
static HELD: LazyLock<Mutex<HashSet<KeyData>>> = LazyLock::new(Mutex::default);

/// A pending request to add one private key to the agent.
#[derive(Debug)]
pub(super) struct AddToAgent {
    pub(super) setting: AddKeysToAgent,
    pub(super) path: PathBuf,
    /// `false` in `BatchMode`, where `ask` never adds.
    pub(super) interactive: bool,
    /// Proof of the SSH session. Without it the agent takes the connection for
    /// a local `ssh-add` and lets it replace a destination-constrained copy.
    pub(super) binding: Option<AgentSessionBinding>,
}

impl AddToAgent {
    /// Add `key` as `AddKeysToAgent` asks. Never fails and is bounded: five
    /// seconds each for connecting, binding and adding, plus the `ask` prompt.
    pub(super) async fn run(self, key: &PrivateKey) {
        let path = self.path.display();
        if !self.setting.is_enabled() {
            return;
        }
        if self.setting.mode() == AddKeysMode::Ask && !self.interactive {
            tracing::debug!("Not adding key '{path}' to the agent: BatchMode disables the prompt");
            return;
        }
        if !claim_attempt(key.public_key().key_data()) {
            tracing::debug!("Key '{path}' was already offered to the agent by this process");
            return;
        }
        // Connecting first avoids a question whose answer cannot matter.
        let mut agent = match bounded_agent_setup_operation("connect", async {
            AgentClient::connect_env()
                .await
                .map_err(|_| super::Error::AgentConnectionFailed)
        })
        .await
        {
            Ok(agent) => agent,
            Err(error) => {
                tracing::debug!("Not adding key '{path}' to the agent: {error}");
                return;
            }
        };
        if let Err(error) = bind_agent_session(&mut agent, self.binding.as_ref(), false).await {
            tracing::debug!("Not adding key '{path}' to the agent: {error}");
            return;
        }
        if self.setting.mode() == AddKeysMode::Ask {
            match self.ask().await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::debug!("Not adding key '{path}' to the agent: not confirmed");
                    return;
                }
                Err(error) => {
                    tracing::debug!("Not adding key '{path}' to the agent: {error:#}");
                    return;
                }
            }
        }
        let constraints = constraints(self.setting);
        let added = bounded_agent_setup_operation("add identity", async {
            agent
                .add_identity(key, &constraints)
                .await
                .map_err(super::Error::KeyInvalid)
        })
        .await;
        match added {
            Ok(()) => tracing::debug!("Added key '{path}' to the agent"),
            Err(error) => tracing::debug!("Could not add key '{path}' to the agent: {error}"),
        }
    }

    async fn ask(&self) -> anyhow::Result<bool> {
        let prompt = format!("Add key {} to agent? [y/N] ", escape_path(&self.path));
        // The server is waiting for the signature, so queueing behind another
        // host's prompt is bounded as well.
        let _prompt_guard = tokio::time::timeout(AUTH_PROMPT_TIMEOUT, lock_auth_prompt())
            .await
            .map_err(|_| anyhow::anyhow!("timed out waiting for another prompt"))?;
        tokio::task::spawn_blocking(move || {
            crate::utils::tty::confirm_on_tty(&prompt, AUTH_PROMPT_TIMEOUT)
        })
        .await?
    }
}

fn constraints(setting: AddKeysToAgent) -> Vec<Constraint> {
    let lifetime = setting.lifetime().map(|seconds| Constraint::KeyLifetime {
        seconds: seconds.get(),
    });
    let confirm = (setting.mode() == AddKeysMode::Confirm).then_some(Constraint::Confirm);
    lifetime.into_iter().chain(confirm).collect()
}

/// Result of looking for a configured identity in the agent.
pub(super) enum AgentCopy {
    /// The agent holds the private key; the connection is ready to sign.
    Held(AgentClient<UnixStream>, Box<AgentIdentity>),
    NotHeld,
    /// The agent is missing or unresponsive, so adding a key is pointless.
    Unavailable,
    /// The agent listed this key before and does not answer now.
    Busy,
}

/// Look for `public_key` in the agent before its file is read.
///
/// `ssh-agent` serves nobody while it shows a `confirm` question, so during a
/// question raised by one parallel connection the others get no list. Taking
/// that for a missing agent would sign with the file and skip the question.
/// A key the agent has listed before is therefore looked up for as long as a
/// prompt may take, and is reported as `Busy` after that.
pub(super) async fn find_agent_copy<H: Handler>(
    handle: &Handle<H>,
    public_key: &KeyData,
) -> AgentCopy {
    let started = Instant::now();
    loop {
        let error = match list_identities(handle).await {
            Ok((agent, identities)) => {
                let identity = identities.into_iter().find(|identity| {
                    matches!(identity, AgentIdentity::PublicKey { key, .. } if key.key_data() == public_key)
                });
                let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
                return if let Some(identity) = identity {
                    held.insert(public_key.clone());
                    AgentCopy::Held(agent, Box::new(identity))
                } else {
                    held.remove(public_key);
                    AgentCopy::NotHeld
                };
            }
            Err(error) => error,
        };
        let busy = matches!(error, super::Error::AgentOperationTimeout { .. })
            && HELD
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(public_key);
        if !busy {
            tracing::debug!("Agent not usable for a configured identity: {error}");
            return AgentCopy::Unavailable;
        }
        if started.elapsed() >= AUTH_PROMPT_TIMEOUT {
            tracing::debug!("The agent holds a configured identity but does not answer: {error}");
            return AgentCopy::Busy;
        }
    }
}

async fn list_identities<H: Handler>(
    handle: &Handle<H>,
) -> Result<(AgentClient<UnixStream>, Vec<AgentIdentity>), super::Error> {
    let mut agent = connect_bound_agent(handle).await?;
    let identities = bounded_agent_setup_operation("request identities", async {
        agent
            .request_identities()
            .await
            .map_err(|_| super::Error::AgentRequestIdentitiesFailed)
    })
    .await?;
    Ok((agent, identities))
}

/// Whether the agent connection was lost before the agent answered a signature
/// request. Any answer without a usable signature counts as a refusal.
pub(super) fn is_agent_transport_failure(error: &super::Error) -> bool {
    matches!(
        error,
        super::Error::AgentAuthError(russh::AgentAuthError::Key(russh::keys::Error::IO(_)))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::Algorithm;

    #[test]
    fn a_public_key_is_claimed_once_under_contention() {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let claims = std::thread::scope(|scope| {
            let threads = (0..16)
                .map(|_| scope.spawn(|| claim_attempt(key.public_key().key_data())))
                .collect::<Vec<_>>();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .filter(|claimed| *claimed)
                .count()
        });
        assert_eq!(claims, 1);
    }

    /// Only a lost connection may be followed by a signature from the file.
    #[test]
    fn answers_and_timeouts_are_not_transport_failures() {
        use russh::keys::Error as KeyError;

        let signing =
            |error| super::super::Error::AgentAuthError(russh::AgentAuthError::Key(error));
        let lost = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
        assert!(is_agent_transport_failure(&signing(KeyError::IO(lost))));
        for error in [
            signing(KeyError::AgentFailure),
            signing(KeyError::AgentProtocolError),
            super::super::Error::AgentSignerTimeout {
                action: "sign public key",
                seconds: 30,
            },
            super::super::Error::KeyAuthFailed,
        ] {
            assert!(!is_agent_transport_failure(&error), "{error}");
        }
    }
}
