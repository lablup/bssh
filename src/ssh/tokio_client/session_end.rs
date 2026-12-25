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

//! What the server says about the end of a command or of the connection.
//!
//! russh reports it to the handler of the connection. A session only sees that
//! its channel ends without an exit status.

use std::sync::{Arc, Mutex, PoisonError};

use russh::Sig;

use super::Error;
use crate::ssh::ssh_config::diagnostic::escape_field;

/// Shared by the handler and the client of one connection.
#[derive(Clone, Debug, Default)]
pub(crate) struct SessionEnd(Arc<Mutex<Reasons>>);

#[derive(Debug, Default)]
struct Reasons {
    signal: Option<String>,
    message: Option<String>,
    /// The server that did not respond anymore.
    silent: Option<String>,
}

impl SessionEnd {
    /// A signal has ended a command.
    pub(super) fn record_signal(&self, signal: &Sig) {
        let name = match signal {
            Sig::Custom(name) => escape_field(name).into_owned(),
            known => format!("{known:?}"),
        };
        self.lock().signal = Some(name);
    }

    /// The server closes the connection with this text.
    pub(super) fn record_message(&self, message: &str) {
        let message = message.trim();
        if !message.is_empty() {
            self.lock().message = Some(escape_field(message).into_owned());
        }
    }

    /// bssh has given up the connection to `host`.
    pub(super) fn record_silence(&self, host: &str) {
        self.lock().silent = Some(escape_field(host).into_owned());
    }

    /// The error of a login, with the reason of the server if it hung up.
    pub(super) fn explain_login(&self, error: Error) -> Error {
        let reasons = self.lock();
        match &reasons.silent {
            Some(host) if error.is_connection_failure() => Error::ServerSilent(host.clone()),
            _ => error.with_last_words(reasons.message.as_deref()),
        }
    }

    /// What explains `error`, or `error` itself.
    pub(super) fn explain(&self, error: Error) -> Error {
        let mut reasons = self.lock();
        // Another command of this connection may be the one with the signal.
        if matches!(error, Error::CommandDidntExit)
            && let Some(name) = reasons.signal.take()
        {
            return Error::CommandEndedBySignal(name);
        }
        match (&reasons.silent, &reasons.message) {
            (Some(host), _) => Error::ServerSilent(host.clone()),
            (None, Some(message)) => Error::ClosedByServer(message.clone()),
            (None, None) => error,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Reasons> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_server_explains_the_end() {
        let end = SessionEnd::default();
        assert!(matches!(
            end.explain(Error::CommandDidntExit),
            Error::CommandDidntExit
        ));
        end.record_signal(&Sig::TERM);
        // That one has its own reason.
        assert!(matches!(
            end.explain(Error::PasswordWrong),
            Error::PasswordWrong
        ));
        let error = end.explain(Error::CommandDidntExit);
        assert_eq!(error.to_string(), "The command was ended by signal TERM");
        // The next command did not get it.
        assert!(matches!(
            end.explain(Error::CommandDidntExit),
            Error::CommandDidntExit
        ));
    }

    #[test]
    fn text_of_the_server_cannot_change_the_terminal() {
        let end = SessionEnd::default();
        end.record_signal(&Sig::Custom("\x1b[2J".into()));
        end.record_message("  too\nmany\x1b[2J \n");
        for _ in 0..2 {
            let text = end.explain(Error::CommandDidntExit).to_string();
            assert!(!text.contains(char::is_control), "{text:?}");
        }
        let text = end.explain(Error::CommandDidntExit).to_string();
        assert!(text.starts_with("The server closed the connection: too"));
    }
}
