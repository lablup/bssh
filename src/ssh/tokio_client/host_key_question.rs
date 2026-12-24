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

//! The question of `StrictHostKeyChecking ask` about a new host key.
//!
//! OpenSSH asks in the middle of the key exchange, and the server and
//! `ConnectTimeout` may not wait as long as the user. With parallel hosts, which
//! ask one at a time, that would be the rule. So a connection with a new key ends
//! here, [`with_answers`] asks the user, and connects that host again. The answer
//! counts for this key only and for the whole run, so that parallel connections to
//! a host, such as a shared jump host, ask only once.

use std::net::IpAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use russh::keys::{HashAlg, PublicKey};

use super::host_verification::algorithm_display_name;
use super::known_hosts_file::known_hosts_entry_name;
use super::login_prompt::PromptTurn;
use crate::ssh::ssh_config::diagnostic::escape_field;

/// The time to compare a fingerprint. No connection waits meanwhile, but the
/// questions of other hosts do.
const LIMIT: Duration = Duration::from_secs(120);
/// How often the question is repeated, because a program may never give a valid
/// answer.
const MAX_ANSWERS: usize = 5;
/// A server that has another key on each connection would lead to one question
/// after the other.
const MAX_QUESTIONS: usize = 3;

/// A new key, and where it would be stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NewKey {
    pub hostname: String,
    pub port: u16,
    pub key: PublicKey,
    /// The known_hosts files that do not have the key.
    pub files: Vec<String>,
}

/// The answers so far. They are only as many as the user has given.
static ANSWERS: Mutex<Vec<(NewKey, bool)>> = Mutex::new(Vec::new());

impl NewKey {
    pub fn answer(&self) -> Option<bool> {
        let answers = ANSWERS.lock().unwrap_or_else(PoisonError::into_inner);
        let answer = answers.iter().find(|(asked, _)| asked == self);
        answer.map(|(_, is_accepted)| *is_accepted)
    }

    fn remember(&self, is_accepted: bool) {
        let mut answers = ANSWERS.lock().unwrap_or_else(PoisonError::into_inner);
        answers.push((self.clone(), is_accepted));
    }

    /// The error if the user has not agreed.
    pub fn refusal(&self, reason: impl Into<String>) -> super::Error {
        super::Error::HostKeyNotConfirmed {
            key_type: algorithm_display_name(&self.key),
            host: self.hostname.clone(),
            port: self.port,
            reason: reason.into(),
        }
    }

    fn fingerprint(&self) -> String {
        self.key.fingerprint(HashAlg::Sha256).to_string()
    }

    fn question(&self, address: Option<IpAddr>) -> String {
        let name = known_hosts_entry_name(&self.hostname, self.port);
        let address = address.map(|it| format!(" ({it})")).unwrap_or_default();
        format!(
            "The authenticity of host '{}'{address} can't be established.\n{} key fingerprint is: {}\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ",
            escape_field(&name),
            algorithm_display_name(&self.key),
            self.fingerprint(),
        )
    }
}

#[derive(Debug)]
struct Question {
    new_key: NewKey,
    /// The address, if it was connected to directly.
    address: Option<IpAddr>,
    batch_mode: bool,
}

/// Where a connection leaves the question that it needs an answer to.
#[derive(Debug, Clone, Default)]
pub(crate) struct QuestionSlot(Arc<Mutex<Option<Question>>>);

impl QuestionSlot {
    pub(super) fn put(&self, new_key: NewKey, address: Option<IpAddr>, batch_mode: bool) {
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *slot = Some(Question {
            new_key,
            address,
            batch_mode,
        });
    }

    pub(super) fn is_filled(&self) -> bool {
        let slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        slot.is_some()
    }

    fn take(&self) -> Option<Question> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

impl Question {
    /// Ask the user, unless the answer is known. Fails if it is not a yes.
    async fn ask(self) -> Result<(), super::Error> {
        let new_key = self.new_key;
        let check = |is_accepted| {
            if is_accepted {
                Ok(())
            } else {
                Err(new_key.refusal("the answer was no"))
            }
        };
        let nobody = |reason: &str| {
            Err(new_key.refusal(format!(
                "nobody can be asked: {reason}. Add the key to a known_hosts file beforehand, or set StrictHostKeyChecking to accept-new"
            )))
        };
        if let Some(answer) = new_key.answer() {
            return check(answer);
        }
        if self.batch_mode {
            return nobody("BatchMode is on");
        }
        if let Err(reason) = crate::utils::ask::availability() {
            return nobody(reason);
        }
        let turn = Arc::new(super::login_wait::take_turn_between_connections().await);
        // Another connection may have asked while this one waited.
        if let Some(answer) = new_key.answer() {
            return check(answer);
        }
        let question = new_key.question(self.address);
        match ask(Arc::clone(&turn), question, new_key.fingerprint()).await {
            Ok(answer) => {
                // Before the next one has its turn.
                new_key.remember(answer);
                check(answer)
            }
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                let seconds = LIMIT.as_secs();
                Err(new_key.refusal(format!("there was no answer within {seconds} seconds")))
            }
            Err(error) => Err(new_key.refusal(format!("there was no answer: {error}"))),
        }
    }
}

async fn ask(
    turn: Arc<PromptTurn>,
    question: String,
    fingerprint: String,
) -> std::io::Result<bool> {
    super::login_prompt::ask_between_connections(turn, move |cancelled| {
        read_decision(&question, &fingerprint, cancelled)
    })
    .await
    .map_err(std::io::Error::other)?
}

/// Ask until there is a valid answer, as `confirm` of OpenSSH does.
fn read_decision(
    question: &str,
    fingerprint: &str,
    cancelled: &AtomicBool,
) -> std::io::Result<bool> {
    let deadline = Instant::now() + LIMIT;
    let mut text = question;
    for _ in 0..MAX_ANSWERS {
        let left = deadline.saturating_duration_since(Instant::now());
        let answer = crate::utils::ask::read_answer(text, true, Some(left), cancelled)?;
        if let Some(decision) = decide(&answer, fingerprint) {
            return Ok(decision);
        }
        text = "Please type 'yes', 'no' or the fingerprint: ";
    }
    Err(std::io::Error::other("none of the answers was valid"))
}

/// Only the first word counts.
fn decide(answer: &str, fingerprint: &str) -> Option<bool> {
    match answer.split_whitespace().next() {
        None => Some(false),
        Some(word) if word.eq_ignore_ascii_case("no") => Some(false),
        Some(word) if word.eq_ignore_ascii_case("yes") || word == fingerprint => Some(true),
        Some(_) => None,
    }
}

/// Run `connect`, which makes one connection. If that fails because the key of
/// the host is new and needs an answer, ask for it, and run `connect` again after
/// a yes.
pub(crate) async fn with_answers<T, E, Fut>(connect: impl Fn(QuestionSlot) -> Fut) -> Result<T, E>
where
    E: From<super::Error>,
    Fut: Future<Output = Result<T, E>>,
{
    for asked in 0.. {
        let slot = QuestionSlot::default();
        // On the heap, as in `connect_again_once`.
        let result = Box::pin(connect(slot.clone())).await;
        let Some(question) = slot.take().filter(|_| result.is_err()) else {
            return result;
        };
        if asked == MAX_QUESTIONS {
            let reason = "it has another new key on each connection";
            return Err(question.new_key.refusal(reason).into());
        }
        question.ask().await?;
    }
    unreachable!("the loop only ends with a result")
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey};
    use std::cell::Cell;

    fn new_key() -> NewKey {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        NewKey {
            hostname: "node.example".into(),
            port: 2222,
            key: key.public_key().clone(),
            files: Vec::new(),
        }
    }

    #[test]
    fn only_a_clear_answer_counts() {
        for (answer, expected) in [
            ("yes", Some(true)),
            ("  YES  please", Some(true)),
            ("SHA256:abc", Some(true)),
            ("SHA256:ABC", None),
            ("no", Some(false)),
            ("No\r", Some(false)),
            ("", Some(false)),
            (" \t", Some(false)),
            ("y", None),
            ("yess", None),
        ] {
            assert_eq!(decide(answer, "SHA256:abc"), expected, "{answer:?}");
        }
    }

    #[test]
    fn the_question_names_the_host_and_the_key() {
        let new_key = new_key();
        let address = Some("192.0.2.1".parse().unwrap());
        assert_eq!(
            new_key.question(address),
            format!(
                "The authenticity of host '[node.example]:2222' (192.0.2.1) can't be established.\nED25519 key fingerprint is: {}\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ",
                new_key.fingerprint()
            )
        );
        assert!(new_key.question(None).contains("]:2222' can't be"));
    }

    /// An answer is for one key of one host.
    #[test]
    fn an_answer_does_not_count_for_another_key_host_or_file() {
        let asked = new_key();
        asked.remember(true);
        assert_eq!(asked.answer(), Some(true));
        let other = |change: fn(&mut NewKey)| {
            let mut other = asked.clone();
            change(&mut other);
            other.answer()
        };
        assert_eq!(other(|it| it.port = 22), None);
        assert_eq!(other(|it| it.hostname = "other.example".into()), None);
        assert_eq!(other(|it| it.files = vec!["file".into()]), None);
        assert_eq!(other(|it| it.key = new_key().key), None);
    }

    /// Everything but an answer ends the question, also a server that never has
    /// the same key again.
    #[tokio::test]
    async fn the_number_of_connections_is_limited() {
        let connections = Cell::new(0);
        let result = with_answers(|slot| {
            connections.set(connections.get() + 1);
            let new_key = new_key();
            new_key.remember(true);
            slot.put(new_key, None, false);
            async { Err::<(), _>(super::super::Error::ServerCheckFailed) }
        })
        .await;
        assert_eq!(connections.get(), MAX_QUESTIONS + 1);
        let error = result.unwrap_err().to_string();
        assert!(error.contains("another new key"), "{error}");
    }

    #[tokio::test]
    async fn without_an_answer_there_is_no_second_connection() {
        for (batch_mode, reason) in [(true, "BatchMode is on"), (false, "there is no terminal")] {
            let connections = Cell::new(0);
            let result = with_answers(|slot| {
                connections.set(connections.get() + 1);
                slot.put(new_key(), None, batch_mode);
                async { Err::<(), _>(super::super::Error::ServerCheckFailed) }
            })
            .await;
            assert_eq!(connections.get(), 1);
            let error = result.unwrap_err().to_string();
            assert!(error.contains(reason), "{error}");
            assert!(error.contains("accept-new"), "{error}");
        }
    }
}
