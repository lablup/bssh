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
//! Nothing here may fail authentication. The caller holds, or can load, a
//! usable key, so every agent problem is logged at debug level and dropped.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use russh::client::{Handle, Handler};
use russh::keys::agent::client::AgentClient;
use russh::keys::agent::{AgentIdentity, Constraint};
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{Algorithm, PrivateKey};
use tokio::net::UnixStream;

use super::authentication::{
    AGENT_OPERATION_TIMEOUT, AUTH_PROMPT_TIMEOUT, bounded_agent_setup_operation,
    connect_bound_agent, lock_auth_prompt,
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

pub(super) fn is_security_key(algorithm: &Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256
    )
}

/// How long the agent may take to sign. An agent that asks its user first
/// (`confirm`, or a touch for an `sk-*` key) needs as long as a prompt.
pub(super) fn agent_sign_timeout(setting: AddKeysToAgent, algorithm: &Algorithm) -> Duration {
    if setting.mode() == AddKeysMode::Confirm || is_security_key(algorithm) {
        AUTH_PROMPT_TIMEOUT
    } else {
        AGENT_OPERATION_TIMEOUT
    }
}

/// A pending request to add one private key to the agent.
#[derive(Debug)]
pub(super) struct AddToAgent {
    pub(super) setting: AddKeysToAgent,
    pub(super) path: PathBuf,
    /// `false` in `BatchMode`, where `ask` never adds.
    pub(super) interactive: bool,
}

impl AddToAgent {
    /// Add `key` as `AddKeysToAgent` asks. Never fails and is bounded: five
    /// seconds each for connecting and adding, plus the `ask` prompt.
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
}

/// Look for `public_key` in the agent before its file is read.
pub(super) async fn find_agent_copy<H: Handler>(
    handle: &Handle<H>,
    public_key: &KeyData,
) -> AgentCopy {
    let lookup = async {
        let mut agent = connect_bound_agent(handle).await?;
        let identities = bounded_agent_setup_operation("request identities", async {
            agent
                .request_identities()
                .await
                .map_err(|_| super::Error::AgentRequestIdentitiesFailed)
        })
        .await?;
        Ok::<_, super::Error>((agent, identities))
    };
    match lookup.await {
        Ok((agent, identities)) => identities
            .into_iter()
            .find(|identity| {
                matches!(identity, AgentIdentity::PublicKey { key, .. } if key.key_data() == public_key)
            })
            .map_or(AgentCopy::NotHeld, |identity| {
                AgentCopy::Held(agent, Box::new(identity))
            }),
        Err(error) => {
            tracing::debug!("Agent not usable for a configured identity: {error}");
            AgentCopy::Unavailable
        }
    }
}

/// Whether a failed agent signature leaves the transport usable, so the key
/// file can still be tried. A rejection by the server is not such a failure.
pub(super) fn is_agent_signing_failure(error: &super::Error) -> bool {
    matches!(
        error,
        super::Error::AgentSignerTimeout { .. }
            | super::Error::AgentAuthError(russh::AgentAuthError::Key(_))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn agent_side_user_interaction_gets_the_prompt_timeout() {
        let parse = |value: &str| {
            AddKeysToAgent::parse(&value.split(' ').map(str::to_string).collect::<Vec<_>>())
                .unwrap()
        };
        for (value, algorithm, expected) in [
            ("yes", Algorithm::Ed25519, AGENT_OPERATION_TIMEOUT),
            ("1h", Algorithm::Ed25519, AGENT_OPERATION_TIMEOUT),
            ("yes", Algorithm::SkEd25519, AUTH_PROMPT_TIMEOUT),
            ("confirm 1h", Algorithm::Ed25519, AUTH_PROMPT_TIMEOUT),
        ] {
            assert_eq!(agent_sign_timeout(parse(value), &algorithm), expected);
        }
    }
}
