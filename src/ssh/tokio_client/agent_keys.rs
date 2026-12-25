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
use russh::keys::agent::{AgentIdentity, AgentSessionBinding};
use russh::keys::ssh_encoding::Encode as _;
use russh::keys::ssh_key::public::KeyData;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

use super::authentication::{
    AgentHistory, bind_agent_session, bounded_agent_setup_operation, connect_agent,
    connect_bound_agent,
};
use super::login_prompt::{AUTH_PROMPT_TIMEOUT, confirm};
use super::login_wait::take_turn;
use crate::ssh::ssh_config::diagnostic::escape_path;
use crate::ssh::ssh_config::{AddKeysMode, AddKeysToAgent, IdentityAgent};

/// Keys, each with the socket of an agent. The hosts of a run may have different ones.
type KeysOfAgents = LazyLock<Mutex<HashSet<(Option<PathBuf>, KeyData)>>>;

/// Public keys this process has already tried to add. The first attempt
/// decides the constraints, also when it failed or was declined.
static ATTEMPTED: KeysOfAgents = LazyLock::new(Mutex::default);

/// Claim the single add attempt for `key`. The lock covers only the insertion,
/// so parallel connections never wait for each other's agent or prompt.
fn claim_attempt(agent: &IdentityAgent, key: &KeyData) -> bool {
    ATTEMPTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert((agent.socket(), key.clone()))
}

/// Keys the agent has listed to this process. All listed keys count, not only
/// the one looked up: a question about one key also blocks the lookup of the
/// next one.
static HELD: KeysOfAgents = LazyLock::new(Mutex::default);

/// Remember the plain keys of one agent listing.
pub(super) fn remember_listed(agent: &IdentityAgent, identities: &[AgentIdentity]) {
    let socket = agent.socket();
    let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    held.extend(identities.iter().filter_map(|identity| match identity {
        AgentIdentity::PublicKey { key, .. } => Some((socket.clone(), key.key_data().clone())),
        AgentIdentity::Certificate { .. } => None,
    }));
}

/// Forget a key that the latest listing did not contain, for example because its
/// lifetime ended, so that a silent agent does not withhold its file.
fn forget_listed(agent: &IdentityAgent, key: &KeyData) {
    HELD.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&(agent.socket(), key.clone()));
}

fn was_listed(agent: &IdentityAgent, key: &KeyData) -> bool {
    HELD.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&(agent.socket(), key.clone()))
}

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
    pub(super) agent: IdentityAgent,
}

impl AddToAgent {
    /// Add `key` as `AddKeysToAgent` asks. Never fails and is bounded: five
    /// seconds each for connecting, binding and adding, plus the `ask` prompt.
    pub(super) async fn run(self, key: &PrivateKey) {
        let path = escape_path(&self.path);
        if !self.setting.is_enabled() {
            return;
        }
        if self.setting.mode() == AddKeysMode::Ask && !self.interactive {
            tracing::debug!("Not adding key '{path}' to the agent: BatchMode disables the prompt");
            return;
        }
        if !claim_attempt(&self.agent, key.public_key().key_data()) {
            tracing::debug!("Key '{path}' was already offered to the agent by this process");
            return;
        }
        // Connecting first avoids a question whose answer cannot matter.
        let mut agent = match connect_agent(&self.agent).await {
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
        let mut stream = agent.into_inner();
        let added = bounded_agent_setup_operation("add identity", async {
            add_identity(&mut stream, key, self.setting)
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
        let question = format!("Add key {} to agent?", escape_path(&self.path));
        // The server is waiting for the signature, so queueing behind another
        // host's prompt is bounded as well. russh does not read the connection
        // before it has the signature, so an end during this wait is not seen.
        let turn = tokio::time::timeout(AUTH_PROMPT_TIMEOUT, take_turn(|| false))
            .await
            .map_err(|_| anyhow::anyhow!("timed out waiting for another prompt"))??;
        Ok(confirm(turn, question, AUTH_PROMPT_TIMEOUT).await?)
    }
}

/// Send `key` with the constraints of `setting` and wait for the agent's reply.
///
/// `AgentClient::add_identity` leaves a copy of the private key in a buffer
/// that is freed without being wiped, so the request is encoded here instead.
async fn add_identity<S>(
    stream: &mut S,
    key: &PrivateKey,
    setting: AddKeysToAgent,
) -> Result<(), russh::keys::Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // draft-miller-ssh-agent, sections 3.2 and 5.
    const SUCCESS: u8 = 6;
    const ADD_IDENTITY: u8 = 17;
    const ADD_ID_CONSTRAINED: u8 = 25;
    const CONSTRAIN_LIFETIME: u8 = 1;
    const CONSTRAIN_CONFIRM: u8 = 2;
    /// Length, message type, empty comment, lifetime, and confirmation.
    const OVERHEAD: usize = 4 + 1 + 4 + 5 + 1;

    let confirm = setting.mode() == AddKeysMode::Confirm;
    // Allocated in full, because growing would leave unwiped copies behind.
    let capacity = key.key_data().encoded_len()? + OVERHEAD;
    let mut frame = Zeroizing::new(Vec::with_capacity(capacity));
    frame.extend_from_slice(&[0; 4]);
    frame.push(if confirm || setting.lifetime().is_some() {
        ADD_ID_CONSTRAINED
    } else {
        ADD_IDENTITY
    });
    key.key_data().encode(&mut *frame)?;
    "".encode(&mut *frame)?;
    if let Some(seconds) = setting.lifetime() {
        frame.push(CONSTRAIN_LIFETIME);
        frame.extend_from_slice(&seconds.get().to_be_bytes());
    }
    if confirm {
        frame.push(CONSTRAIN_CONFIRM);
    }
    debug_assert!(frame.len() <= capacity);
    let length =
        u32::try_from(frame.len() - 4).map_err(|_| russh::keys::Error::InvalidParameters)?;
    frame[..4].copy_from_slice(&length.to_be_bytes());
    stream.write_all(&frame).await?;
    stream.flush().await?;

    // Both replies are a single byte. The connection is not used again.
    let mut reply = [0; 5];
    stream.read_exact(&mut reply).await?;
    match reply {
        [0, 0, 0, 1, SUCCESS] => Ok(()),
        [0, 0, 0, 1, _] => Err(russh::keys::Error::AgentFailure),
        _ => Err(russh::keys::Error::AgentProtocolError),
    }
}

/// Whether the agent has listed any key in this process.
fn has_answered(agent: &IdentityAgent) -> bool {
    let socket = agent.socket();
    HELD.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(|(listed_by, _)| *listed_by == socket)
}

/// The plain keys that the agent holds. `None` if it does not answer.
pub(super) async fn held_keys<H: Handler>(
    handle: &Handle<H>,
    history: &mut AgentHistory,
) -> Option<HashSet<KeyData>> {
    match list_identities(handle, history).await {
        Ok((_, identities)) => Some(
            identities
                .into_iter()
                .filter_map(|identity| match identity {
                    AgentIdentity::PublicKey { key, .. } => Some(key.key_data().clone()),
                    AgentIdentity::Certificate { .. } => None,
                })
                .collect(),
        ),
        Err(error) => {
            // An agent that has answered before may be busy with a question for
            // another host. `find_agent_copy` waits for that.
            let timed_out = matches!(error, super::Error::AgentOperationTimeout { .. });
            history.unresponsive |= timed_out && !has_answered(&history.agent);
            tracing::debug!("The keys of the agent are not known: {error}");
            None
        }
    }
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
/// prompt may take, and is reported as `Busy` after that. That wait happens once
/// per connection: `history` remembers an agent that did not answer, so several
/// identities do not add up to the server's login grace time.
pub(super) async fn find_agent_copy<H: Handler>(
    handle: &Handle<H>,
    public_key: &KeyData,
    history: &mut AgentHistory,
) -> AgentCopy {
    if history.unresponsive && !was_listed(&history.agent, public_key) {
        return AgentCopy::Unavailable;
    }
    let started = Instant::now();
    loop {
        let error = match list_identities(handle, history).await {
            Ok((agent, identities)) => {
                history.unresponsive = false;
                let identity = identities.into_iter().find(|identity| {
                    matches!(identity, AgentIdentity::PublicKey { key, .. } if key.key_data() == public_key)
                });
                return if let Some(identity) = identity {
                    AgentCopy::Held(agent, Box::new(identity))
                } else {
                    forget_listed(&history.agent, public_key);
                    AgentCopy::NotHeld
                };
            }
            Err(error) => error,
        };
        let timed_out = matches!(error, super::Error::AgentOperationTimeout { .. });
        if !timed_out || !was_listed(&history.agent, public_key) {
            tracing::debug!("Agent not usable for a configured identity: {error}");
            history.unresponsive |= timed_out;
            return AgentCopy::Unavailable;
        }
        if history.unresponsive || started.elapsed() >= AUTH_PROMPT_TIMEOUT {
            history.unresponsive = true;
            tracing::debug!("The agent holds a configured identity but does not answer: {error}");
            return AgentCopy::Busy;
        }
    }
}

async fn list_identities<H: Handler>(
    handle: &Handle<H>,
    history: &mut AgentHistory,
) -> Result<(AgentClient<UnixStream>, Vec<AgentIdentity>), super::Error> {
    let mut agent = connect_bound_agent(handle, history).await?;
    let identities = bounded_agent_setup_operation("request identities", async {
        agent
            .request_identities()
            .await
            .map_err(|_| super::Error::AgentRequestIdentitiesFailed)
    })
    .await?;
    remember_listed(&history.agent, &identities);
    history.is_empty = identities.is_empty();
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
        let agent = IdentityAgent::Socket("/one".into());
        let claims = std::thread::scope(|scope| {
            let threads = (0..16)
                .map(|_| scope.spawn(|| claim_attempt(&agent, key.public_key().key_data())))
                .collect::<Vec<_>>();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .filter(|claimed| *claimed)
                .count()
        });
        assert_eq!(claims, 1);
        let other = IdentityAgent::Socket("/other".into());
        assert!(claim_attempt(&other, key.public_key().key_data()));
    }

    #[test]
    fn every_listed_key_is_remembered_until_a_listing_lacks_it() {
        let keys = [(); 2].map(|()| PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519));
        let keys = keys.map(|key| key.unwrap().public_key().clone());
        let listing = keys.clone().map(|key| AgentIdentity::PublicKey {
            key,
            comment: String::new(),
        });
        let agent = IdentityAgent::Socket("/one".into());
        remember_listed(&agent, &listing);
        assert!(keys.iter().all(|key| was_listed(&agent, key.key_data())));
        forget_listed(&agent, keys[0].key_data());
        assert!(!was_listed(&agent, keys[0].key_data()));
        assert!(was_listed(&agent, keys[1].key_data()));
    }

    /// The request must stay byte-identical to russh's for every key type.
    #[tokio::test]
    async fn add_requests_match_the_russh_encoding() {
        use russh::keys::agent::Constraint;

        async fn read_request(agent: &mut tokio::io::DuplexStream, reply: &[u8]) -> Vec<u8> {
            let length = agent.read_u32().await.unwrap();
            let mut request = vec![0; length as usize];
            agent.read_exact(&mut request).await.unwrap();
            agent.write_all(reply).await.unwrap();
            request
        }

        const ACCEPTED: &[u8] = &[0, 0, 0, 1, 6];
        let lifetime = || Constraint::KeyLifetime { seconds: 3600 };
        for algorithm in [
            Algorithm::Ed25519,
            Algorithm::Rsa { hash: None },
            Algorithm::Ecdsa {
                curve: russh::keys::EcdsaCurve::NistP256,
            },
        ] {
            let key = PrivateKey::random(&mut rand::rng(), algorithm).unwrap();
            for (value, constraints) in [
                (&["yes"][..], &[][..]),
                (&["1h"], &[lifetime()]),
                (&["confirm"], &[Constraint::Confirm]),
                (&["confirm", "1h"], &[lifetime(), Constraint::Confirm]),
            ] {
                let arguments = value.iter().map(ToString::to_string).collect::<Vec<_>>();
                let setting = AddKeysToAgent::parse(&arguments).unwrap();

                let (mut client, mut agent) = tokio::io::duplex(64);
                let (sent, request) = tokio::join!(
                    add_identity(&mut client, &key, setting),
                    read_request(&mut agent, ACCEPTED)
                );
                sent.unwrap();

                let (client, mut agent) = tokio::io::duplex(64);
                let mut client = AgentClient::connect(client);
                let (sent, expected) = tokio::join!(
                    client.add_identity(&key, constraints),
                    read_request(&mut agent, ACCEPTED)
                );
                sent.unwrap();
                assert!(request == expected, "{value:?}");
            }
        }

        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        for reply in [
            &[0, 0, 0, 1, 5][..],
            &[0, 0, 0, 0, 6],
            &[0, 0, 1, 0, 6],
            &[0xff; 5],
        ] {
            let (mut client, mut agent) = tokio::io::duplex(1024);
            let setting = AddKeysToAgent::parse(&["yes".to_string()]).unwrap();
            let (sent, _) = tokio::join!(
                add_identity(&mut client, &key, setting),
                read_request(&mut agent, reply)
            );
            assert!(sent.is_err(), "{reply:?}");
        }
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
