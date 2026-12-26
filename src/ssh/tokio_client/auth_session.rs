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

//! State and outcomes of authenticating one SSH connection.

use std::collections::HashSet;
use std::sync::Arc;

use russh::client::{AuthResult, Handle, Handler};
use russh::keys::ssh_key::public::KeyData;
use russh::keys::ssh_key::{Certificate, HashAlg};
use russh::{MethodKind, MethodSet};

use super::authentication::{AgentHistory, AuthMethod};
use super::login_prompt::LoginPrompter;
use super::rsa_size::{RsaSizeProblem, check_certificate, check_key};
use crate::ssh::ssh_config::IdentityAgent;

/// The server's answer to one authentication attempt.
///
/// Partial success is neither a login nor a rejection: the server accepted this
/// attempt and requires another one from `remaining`.
#[derive(Debug)]
pub(super) enum AttemptOutcome {
    Success,
    Partial {
        remaining: MethodSet,
    },
    Rejected {
        remaining: MethodSet,
        /// The error to report when no later attempt succeeds.
        reason: super::Error,
    },
}

impl AttemptOutcome {
    /// Whether another hash, key or answer of the same method may be tried.
    pub(super) fn is_rejected(&self) -> bool {
        matches!(self, Self::Rejected { .. })
    }
}

/// What happened so far during the authentication of one connection.
///
/// It outlives a restart of the plan after partial success, so a key the agent
/// declined stays declined and prompts keep counting towards their limit.
pub(super) struct AuthSession {
    pub(super) agent: AgentHistory,
    pub(super) prompter: Arc<dyn LoginPrompter>,
    /// Key pairs already accepted with partial success. A server that requires
    /// two keys does not take the same one twice.
    accepted_keys: HashSet<KeyData>,
    /// Plain keys that the server has refused since the last partial success.
    refused_keys: HashSet<KeyData>,
    /// The same for certificates.
    refused_certificates: Vec<Certificate>,
    /// The best hash for RSA keys that the server has announced, once it was asked for.
    /// The inner `None` is a server that announced nothing.
    best_rsa_hash: Option<Option<Option<HashAlg>>>,
    /// Methods listed in the server's latest answer; `None` before the first.
    offered: Option<MethodSet>,
    /// The user was asked for a password or a keyboard-interactive answer.
    pub(super) prompted: bool,
    pub(super) password_attempts: u32,
    pub(super) keyboard_interactive_attempts: u32,
    /// How many attempts ended with partial success.
    accepted_methods: usize,
    /// `RequiredRSASize` of this host.
    required_rsa_size: u32,
    /// `NumberOfPasswordPrompts`, which also counts for the passphrase of a key.
    pub(super) passphrase_attempts: u32,
    /// Why keys were left out, for the error of a login that fails.
    unused_keys: Vec<String>,
    /// Why keys could not even be offered.
    pub(super) unusable_keys: Vec<String>,
    /// The server had something to check in a plan of several methods.
    pub(super) has_offered: bool,
    /// There are default keys, but another one is named.
    pub(super) leaves_out_defaults: bool,
}

/// Without the comment, which an agent keeps apart from the certificate.
pub(super) fn is_same_certificate(left: &Certificate, right: &Certificate) -> bool {
    // Most differ here, and the copies below cost time.
    if left.public_key() != right.public_key() || left.serial() != right.serial() {
        return false;
    }
    let [left, right] = [left, right].map(|certificate| {
        let mut certificate = certificate.clone();
        certificate.set_comment("");
        certificate
    });
    left == right
}

impl AuthSession {
    pub(super) fn new(
        prompter: Arc<dyn LoginPrompter>,
        required_rsa_size: u32,
        agent: IdentityAgent,
    ) -> Self {
        Self {
            agent: AgentHistory::new(agent),
            prompter,
            accepted_keys: HashSet::new(),
            refused_keys: HashSet::new(),
            refused_certificates: Vec::new(),
            best_rsa_hash: None,
            offered: None,
            prompted: false,
            password_attempts: 0,
            keyboard_interactive_attempts: 0,
            accepted_methods: 0,
            required_rsa_size,
            passphrase_attempts: 1,
            unused_keys: Vec::new(),
            unusable_keys: Vec::new(),
            has_offered: false,
            leaves_out_defaults: false,
        }
    }

    /// Whether a login failed with `error` without anything for the server to check.
    /// Errors that say enough on their own are left out.
    pub(super) fn has_offered_nothing(&self, error: &super::Error) -> bool {
        let is_incomplete = matches!(
            error,
            super::Error::AuthenticationExhausted { .. }
                | super::Error::AgentConnectionFailed
                | super::Error::AgentNoIdentities
                | super::Error::AgentLacksKey(_)
        );
        is_incomplete && !self.has_offered && !self.knows_offered_methods()
    }

    /// Remember why a key could not be offered. The state of the agent is told apart
    /// from that.
    pub(super) fn note_unusable_key(&mut self, error: &super::Error) {
        let is_known = matches!(
            error,
            super::Error::AgentConnectionFailed | super::Error::AgentNoIdentities
        );
        let reason = error.to_string();
        if !is_known && !self.unusable_keys.contains(&reason) {
            self.unusable_keys.push(reason);
        }
    }

    /// Whether the server has refused `method` at this point of the login, on
    /// this connection or the one before.
    pub(super) fn was_refused(&self, method: &AuthMethod) -> bool {
        super::login_wait::was_refused(self.accepted_methods, method)
    }

    /// Do not try `method` again on the second connection to this server.
    pub(super) fn note_refused(&self, method: &AuthMethod) {
        super::login_wait::note_refused(self.accepted_methods, method);
    }

    /// Note the server's answer and turn it into the outcome of the attempt.
    pub(super) fn record(&mut self, result: AuthResult, reason: super::Error) -> AttemptOutcome {
        let AuthResult::Failure {
            remaining_methods: remaining,
            partial_success,
        } = result
        else {
            return AttemptOutcome::Success;
        };
        self.offered = Some(remaining.clone());
        if !self.is_disconnected() {
            super::login_wait::note_answer();
        }
        if partial_success {
            self.accepted_methods += 1;
            self.refused_keys.clear();
            self.refused_certificates.clear();
            AttemptOutcome::Partial { remaining }
        } else {
            AttemptOutcome::Rejected { remaining, reason }
        }
    }

    /// [`Self::record`] for an attempt with the plain `key`.
    pub(super) fn record_key(&mut self, result: AuthResult, key: &KeyData) -> AttemptOutcome {
        let outcome = self.record_signer(result, key);
        if outcome.is_rejected() && !self.is_disconnected() {
            self.refused_keys.insert(key.clone());
        }
        outcome
    }

    /// [`Self::record`] for an attempt with a certificate.
    pub(super) fn record_certificate(
        &mut self,
        result: AuthResult,
        certificate: &Certificate,
    ) -> AttemptOutcome {
        let outcome = self.record_signer(result, certificate.public_key());
        if outcome.is_rejected() && !self.is_disconnected() {
            self.refused_certificates.push(certificate.clone());
        }
        outcome
    }

    fn record_signer(&mut self, result: AuthResult, key: &KeyData) -> AttemptOutcome {
        let outcome = self.record(result, super::Error::KeyAuthFailed);
        if matches!(outcome, AttemptOutcome::Partial { .. }) {
            self.accepted_keys.insert(key.clone());
        }
        outcome
    }

    /// The best hash for RSA keys that the server has announced. `None` if it did not
    /// announce anything, which takes a second to find out, once for each connection.
    pub(super) async fn best_rsa_hash<H: Handler>(
        &mut self,
        handle: &Handle<H>,
    ) -> Result<Option<Option<HashAlg>>, super::Error> {
        if let Some(known) = self.best_rsa_hash {
            return Ok(known);
        }
        let best = handle.best_supported_rsa_hash().await?;
        self.best_rsa_hash = Some(best);
        Ok(best)
    }

    /// Refuse an RSA key that is smaller than this host may use.
    pub(super) fn check_size(&self, key: &KeyData) -> Result<(), super::Error> {
        check_key(key, self.required_rsa_size).map_err(|problem| too_small(key, problem))
    }

    /// [`Self::check_size`] for a certificate, with the key of its authority.
    pub(super) fn check_certificate_size(
        &self,
        certificate: &Certificate,
    ) -> Result<(), super::Error> {
        check_certificate(certificate, self.required_rsa_size)
            .map_err(|problem| too_small(certificate.public_key(), problem))
    }

    /// Remember why a key was not offered.
    pub(super) fn note_unused_key(&mut self, reason: &super::Error) {
        let reason = reason.to_string();
        if !self.unused_keys.contains(&reason) {
            self.unused_keys.push(reason);
        }
    }

    pub(super) fn unused_keys(&self) -> &[String] {
        &self.unused_keys
    }

    pub(super) fn is_accepted(&self, key: &KeyData) -> bool {
        self.accepted_keys.contains(key)
    }

    pub(super) fn is_refused(&self, key: &KeyData) -> bool {
        self.refused_keys.contains(key)
    }

    pub(super) fn is_refused_certificate(&self, certificate: &Certificate) -> bool {
        let mut refused = self.refused_certificates.iter();
        refused.any(|refused| is_same_certificate(refused, certificate))
    }

    /// Whether the server has answered any attempt yet.
    pub(super) fn knows_offered_methods(&self) -> bool {
        self.offered.is_some()
    }

    /// The connection ended instead of an answer: russh reports that as a
    /// rejection with an empty list, and gives up when a server sends one.
    pub(super) fn is_disconnected(&self) -> bool {
        self.offered.as_ref().is_some_and(|list| list.is_empty())
    }

    /// Whether the server's latest answer lists `method`.
    pub(super) fn offers(&self, method: MethodKind) -> bool {
        self.offered
            .as_ref()
            .is_some_and(|offered| offered.contains(&method))
    }

    /// Whether the server's latest answer rules out the method named `method`.
    /// A lost connection rules out nothing; the next attempt reports it.
    pub(super) fn excludes(&self, method: &str) -> bool {
        self.offered.as_ref().is_some_and(|offered| {
            !offered.is_empty() && !offered.iter().any(|kind| <&str>::from(kind) == method)
        })
    }

    /// The methods in the server's latest answer, separated by commas.
    pub(super) fn offered_names(&self) -> String {
        let offered = self.offered.iter().flat_map(|offered| offered.iter());
        offered.map(<&str>::from).collect::<Vec<_>>().join(",")
    }

    /// Tell a connection lost after a login prompt from one lost before it.
    ///
    /// Interactive mode asks for a password and reconnects when a server hangs
    /// up on a rejected key. A user who has already answered a prompt must not
    /// be asked once more because of that.
    pub(super) fn final_error(&self, error: super::Error) -> super::Error {
        match error {
            super::Error::SshError(
                source @ (russh::Error::Disconnect
                | russh::Error::RecvError
                | russh::Error::SendError),
            ) if self.prompted => super::Error::DisconnectedAfterPrompt { source },
            error => error,
        }
    }
}

/// Names the key by its fingerprint. The plan knows the file, if there is one.
fn too_small(key: &KeyData, problem: RsaSizeProblem) -> super::Error {
    super::Error::RsaKeyTooSmall {
        key: key.fingerprint(HashAlg::Sha256).to_string(),
        problem,
    }
}
