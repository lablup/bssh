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

use russh::client::AuthResult;
use russh::keys::ssh_key::public::KeyData;
use russh::{MethodKind, MethodSet};

use super::authentication::{AgentHistory, AuthMethod};
use super::login_prompt::LoginPrompter;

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
    /// Methods listed in the server's latest answer; `None` before the first.
    offered: Option<MethodSet>,
    /// The user was asked for a password or a keyboard-interactive answer.
    pub(super) prompted: bool,
    pub(super) password_attempts: u32,
    pub(super) keyboard_interactive_attempts: u32,
    /// How many attempts ended with partial success.
    accepted_methods: usize,
}

impl AuthSession {
    pub(super) fn new(prompter: Arc<dyn LoginPrompter>) -> Self {
        Self {
            agent: AgentHistory::default(),
            prompter,
            accepted_keys: HashSet::new(),
            offered: None,
            prompted: false,
            password_attempts: 0,
            keyboard_interactive_attempts: 0,
            accepted_methods: 0,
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
            AttemptOutcome::Partial { remaining }
        } else {
            AttemptOutcome::Rejected { remaining, reason }
        }
    }

    /// [`Self::record`] for an attempt with `key` or a certificate for it.
    pub(super) fn record_key(&mut self, result: AuthResult, key: &KeyData) -> AttemptOutcome {
        let outcome = self.record(result, super::Error::KeyAuthFailed);
        if matches!(outcome, AttemptOutcome::Partial { .. }) {
            self.accepted_keys.insert(key.clone());
        }
        outcome
    }

    pub(super) fn is_accepted(&self, key: &KeyData) -> bool {
        self.accepted_keys.contains(key)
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
