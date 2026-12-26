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

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use russh::client::{Handle, Handler};
use russh::keys::PrivateKey;
use russh::keys::agent::{AgentIdentity, AgentSessionBinding};
use russh::keys::ssh_encoding::{Decode as _, Decoder, Encode as _};
use russh::keys::ssh_key::HashAlg;
use russh::keys::ssh_key::public::KeyData;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use zeroize::Zeroizing;

use super::authentication::{
    AgentHistory, Offer, agent_limit, bind_agent_session, bounded_agent_operation,
    bounded_agent_setup_operation, connect_agent, connect_bound_agent,
};
use super::login_limit::signature;
use super::login_prompt::{AUTH_PROMPT_TIMEOUT, PromptTurn, confirm};
use super::login_wait::{note_possible_question, take_turn};
use crate::ssh::ssh_config::diagnostic::escape_path;
use crate::ssh::ssh_config::{AddKeysMode, AddKeysToAgent, IdentityAgent};

/// Keys for the socket of each agent. The hosts of a run may have different ones.
type KeysOfAgents = LazyLock<Mutex<HashMap<Option<PathBuf>, HashSet<KeyData>>>>;

/// Public keys this process has already tried to add. The first attempt
/// decides the constraints, also when it failed or was declined.
static ATTEMPTED: KeysOfAgents = LazyLock::new(Mutex::default);

/// Claim the single add attempt for `key`. The lock covers only the insertion,
/// so parallel connections never wait for each other's agent or prompt.
fn claim_attempt(agent: &IdentityAgent, key: &KeyData) -> bool {
    ATTEMPTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(agent.socket())
        .or_default()
        .insert(key.clone())
}

/// Keys the agent has listed to this process. All listed keys count, not only
/// the one looked up: a question about one key also blocks the lookup of the
/// next one. An agent without keys has an entry too, if it has answered.
static HELD: KeysOfAgents = LazyLock::new(Mutex::default);

/// Remember the plain keys of one agent listing.
pub(super) fn remember_listed(agent: &IdentityAgent, identities: &[AgentIdentity]) {
    let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    let held = held.entry(agent.socket()).or_default();
    held.extend(identities.iter().filter_map(plain_key).cloned());
}

/// Forget a key that the latest listing did not contain, for example because its
/// lifetime ended, so that a silent agent does not withhold its file.
fn forget_listed(agent: &IdentityAgent, key: &KeyData) {
    let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(held) = held.get_mut(&agent.socket()) {
        held.remove(key);
    }
}

fn was_listed(agent: &IdentityAgent, key: &KeyData) -> bool {
    let held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    held.get(&agent.socket())
        .is_some_and(|held| held.contains(key))
}

/// Whether the agent has listed its keys to this process, so that it is only busy if
/// it does not answer now.
pub(super) fn has_answered(agent: &IdentityAgent) -> bool {
    let held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    held.contains_key(&agent.socket())
}

/// The agents that let a login wait in vain and have not answered since.
static SILENT: LazyLock<Mutex<HashSet<Option<PathBuf>>>> = LazyLock::new(Mutex::default);

pub(super) fn is_silent(agent: &IdentityAgent) -> bool {
    let silent = SILENT.lock().unwrap_or_else(PoisonError::into_inner);
    silent.contains(&agent.socket())
}

pub(super) fn note_silent(agent: &IdentityAgent, is_silent: bool) {
    let mut silent = SILENT.lock().unwrap_or_else(PoisonError::into_inner);
    if is_silent {
        silent.insert(agent.socket());
    } else {
        silent.remove(&agent.socket());
    }
}

/// The key of an identity that is no certificate.
fn plain_key(identity: &AgentIdentity) -> Option<&KeyData> {
    match identity {
        AgentIdentity::PublicKey { key, .. } => Some(key.key_data()),
        AgentIdentity::Certificate { .. } => None,
    }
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
    /// seconds each for connecting, binding and adding, plus the `ask` prompt. That
    /// one uses `turn`, if the caller has it.
    pub(super) async fn run(self, key: &PrivateKey, turn: Option<&Arc<PromptTurn>>) {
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
            match self.ask(turn).await {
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

    async fn ask(&self, turn: Option<&Arc<PromptTurn>>) -> anyhow::Result<bool> {
        let question = format!("Add key {} to agent?", escape_path(&self.path));
        if let Some(turn) = turn {
            return Ok(confirm(Arc::clone(turn), question, AUTH_PROMPT_TIMEOUT).await?);
        }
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

/// Ask the agent for its identities.
///
/// `AgentClient::request_identities` gives up the whole list if it cannot read one entry,
/// for example because a comment is not UTF-8, and takes a refusal for an empty list. Here
/// the other entries stay usable. The limits are those of OpenSSH.
async fn list_identities<S>(stream: &mut S) -> Result<Vec<AgentIdentity>, russh::keys::Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // draft-miller-ssh-agent, section 3.5.
    const REQUEST: [u8; 5] = [0, 0, 0, 1, 11];
    const ANSWER: u8 = 12;
    const MAX_LENGTH: u32 = 256 * 1024;
    const MAX_IDENTITIES: u32 = 2048;

    stream.write_all(&REQUEST).await?;
    stream.flush().await?;
    let length = stream.read_u32().await?;
    if length > MAX_LENGTH {
        return Err(russh::keys::Error::AgentProtocolError);
    }
    let mut answer = vec![0; length as usize];
    stream.read_exact(&mut answer).await?;
    let Some((&ANSWER, entries)) = answer.split_first() else {
        return Err(russh::keys::Error::AgentFailure);
    };
    let mut entries = Decoder::new(entries)?;
    let count = u32::decode(&mut entries)?;
    if count > MAX_IDENTITIES {
        return Err(russh::keys::Error::AgentProtocolError);
    }
    let mut identities = Vec::new();
    for _ in 0..count {
        let key = Vec::<u8>::decode(&mut entries)?;
        let comment = Vec::<u8>::decode(&mut entries)?;
        // This also limits how deep certificates are nested.
        match russh::keys::key::parse_public_key(&key) {
            Ok(key) => {
                let comment = String::from_utf8_lossy(&comment).into_owned();
                identities.push(match key.key_data() {
                    KeyData::Certificate(certificate) => AgentIdentity::Certificate {
                        certificate: certificate.as_ref().clone(),
                        comment,
                    },
                    _ => AgentIdentity::PublicKey { key, comment },
                });
            }
            Err(error) => tracing::debug!("Skipping a key of the agent: {error}"),
        }
    }
    Ok(identities)
}

/// The identities that the agent lists, in its order. As in OpenSSH, a login asks for
/// them once. After that, [`AgentHistory`] knows them, or that there is no list.
///
/// `ssh-agent` serves nobody while it shows a `confirm` question, so during a question
/// raised by one parallel connection the others get no list. Taking that for a missing
/// agent would sign with the file and skip the question.
pub(super) async fn agent_identities<H: Handler>(
    handle: &Handle<H>,
    history: &mut AgentHistory,
) -> Result<Arc<[AgentIdentity]>, super::Error> {
    if let Some(identities) = &history.identities {
        return Ok(Arc::clone(identities));
    }
    let action = "request identities";
    if history.unreachable {
        return Err(super::Error::AgentConnectionFailed);
    }
    if history.lists_nothing {
        return Err(super::Error::AgentRequestIdentitiesFailed);
    }
    if history.unresponsive {
        return Err(super::Error::AgentOperationTimeout {
            action,
            seconds: agent_limit(&history.agent).as_secs(),
        });
    }
    // One limit for all steps.
    let listing = bounded_agent_operation(&history.agent, action, async {
        let agent = connect_bound_agent(&history.agent, handle.agent_session_binding()).await?;
        list_identities(&mut agent.into_inner())
            .await
            .map_err(|error| {
                tracing::debug!("The agent does not list its keys: {error}");
                super::Error::AgentRequestIdentitiesFailed
            })
    });
    match listing.await {
        Ok(identities) => {
            remember_listed(&history.agent, &identities);
            let identities: Arc<[AgentIdentity]> = identities.into();
            history.identities = Some(Arc::clone(&identities));
            Ok(identities)
        }
        Err(error) => {
            tracing::debug!("The keys of the agent are not known: {error}");
            history.unreachable = matches!(error, super::Error::AgentConnectionFailed);
            history.lists_nothing = matches!(error, super::Error::AgentRequestIdentitiesFailed);
            history.unresponsive = matches!(error, super::Error::AgentOperationTimeout { .. });
            Err(error)
        }
    }
}

/// Result of looking for a configured identity in the agent.
#[derive(Debug)]
pub(super) enum AgentCopy {
    /// The agent holds the private key, as this identity.
    Held(Box<AgentIdentity>),
    NotHeld,
    /// The agent is missing or unresponsive, so adding a key is pointless.
    Unavailable,
    /// The agent listed this key before and does not answer now.
    Busy,
}

/// Look for the key of `offer` in the agent before its file is read. For a
/// certificate, an agent that has only one with this key will do as well.
pub(super) async fn find_agent_copy<H: Handler>(
    handle: &Handle<H>,
    offer: &Offer<'_>,
    history: &mut AgentHistory,
) -> AgentCopy {
    let public_key = offer.key();
    let identities = match agent_identities(handle, history).await {
        Ok(identities) => identities,
        Err(_) if history.unresponsive && was_listed(&history.agent, public_key) => {
            tracing::debug!("The agent holds a configured identity but does not answer");
            return AgentCopy::Busy;
        }
        Err(_) => return AgentCopy::Unavailable,
    };
    let is_plain = |identity: &&AgentIdentity| plain_key(identity) == Some(public_key);
    let has_certificate = |identity: &&AgentIdentity| {
        matches!(offer, Offer::Certificate(_)) && identity.public_key().key_data() == public_key
    };
    let copy = identities.iter().find(is_plain);
    if copy.is_none() {
        forget_listed(&history.agent, public_key);
    }
    match copy.or_else(|| identities.iter().find(has_certificate)) {
        Some(identity) => AgentCopy::Held(Box::new(identity.clone())),
        None => AgentCopy::NotHeld,
    }
}

/// Signs with a key of the agent. It connects when the server wants the signature, so
/// that no connection is held while a login waits for the server or the user: an
/// agent serves a limited number of them.
pub(super) struct AgentSigner {
    pub(super) agent: IdentityAgent,
    pub(super) binding: Option<AgentSessionBinding>,
    pub(super) identity: AgentIdentity,
}

impl russh::Signer for AgentSigner {
    type Error = super::Error;

    async fn auth_sign(
        &mut self,
        _offered: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        let signing = async {
            let mut agent = connect_bound_agent(&self.agent, self.binding.as_ref()).await?;
            let signed = agent.sign_request(&self.identity, hash_alg, to_sign).await;
            signed.map_err(|error| russh::AgentAuthError::Key(error).into())
        };
        // The agent may be asking its user (a `confirm` key, a touch, a biometric
        // check) and cannot say so, so a signature gets as long as a prompt.
        let started = std::time::Instant::now();
        let signed = signature(tokio::time::timeout(AUTH_PROMPT_TIMEOUT, signing)).await;
        note_possible_question(started);
        signed.map_err(|_| super::Error::AgentSignerTimeout {
            action: match self.identity {
                AgentIdentity::PublicKey { .. } => "sign public key",
                AgentIdentity::Certificate { .. } => "sign certificate",
            },
            seconds: AUTH_PROMPT_TIMEOUT.as_secs(),
        })?
    }
}

/// Whether the agent connection was lost before the agent answered a signature
/// request. Any answer without a usable signature counts as a refusal.
pub(super) fn is_agent_transport_failure(error: &super::Error) -> bool {
    matches!(
        error,
        super::Error::AgentConnectionFailed
            | super::Error::AgentAuthError(russh::AgentAuthError::Key(russh::keys::Error::IO(_)))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::Algorithm;
    use russh::keys::agent::client::AgentClient;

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

    /// An agent that has listed its keys is only busy, for example with a question for
    /// another host, and gets as long as that may take.
    #[tokio::test(start_paused = true)]
    async fn an_agent_that_has_answered_before_is_waited_for() {
        use std::time::Duration;

        let known = IdentityAgent::Socket("/known-and-busy".into());
        // Also without keys.
        remember_listed(&known, &[]);
        let unknown = IdentityAgent::Socket("/unknown".into());
        for (agent, needed, expected) in [
            (&known, 29, None),
            (&known, 31, Some(30)),
            (&unknown, 4, None),
            (&unknown, 6, Some(5)),
            // It was silent once, until it answers again.
            (&unknown, 2, Some(1)),
            (&unknown, 0, None),
            (&unknown, 4, None),
            // Its answer comes after the first limit.
            (&known, 29, None),
        ] {
            let work = async {
                tokio::time::sleep(Duration::from_secs(needed)).await;
                Ok(())
            };
            let result = bounded_agent_operation(agent, "wait", work).await;
            let seconds = match result {
                Ok(()) => None,
                Err(super::super::Error::AgentOperationTimeout { seconds, .. }) => Some(seconds),
                Err(error) => panic!("{error}"),
            };
            assert_eq!(seconds, expected, "{agent:?} {needed}");
        }
    }

    /// Nobody reads the socket. The bound of a signature is that of a question.
    #[tokio::test(start_paused = true)]
    async fn a_signature_of_the_agent_has_a_retryable_typed_timeout_bound() {
        let directory = tempfile::TempDir::new().unwrap();
        let socket = directory.path().join("agent");
        let _listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let agent = IdentityAgent::Socket(socket);
        remember_listed(&agent, &[]);
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let identity = AgentIdentity::PublicKey {
            key: key.public_key().clone(),
            comment: String::new(),
        };
        let mut signer = AgentSigner {
            agent,
            binding: None,
            identity: identity.clone(),
        };
        let signed = russh::Signer::auth_sign(&mut signer, &identity, None, Vec::new());
        let error = signed.await.unwrap_err();
        assert!(matches!(
            error,
            super::super::Error::AgentSignerTimeout {
                action: "sign public key",
                seconds: 30,
            }
        ));
        assert!(super::super::authentication::is_retryable_rejection(&error));
        assert!(error.is_ssh_client_failure());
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
        let missing = super::super::Error::AgentConnectionFailed;
        assert!(is_agent_transport_failure(&missing));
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
