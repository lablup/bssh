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

//! Keyboard-interactive authentication (RFC 4256) that asks the user, after
//! `userauth_kbdint` and `input_userauth_info_req` in OpenSSH.
//!
//! The server chooses every text shown here, so it is escaped and limited. The
//! answers are secrets and never logged.

use std::fmt::Write as _;

use russh::client::{AuthResult, Handle, Handler, KeyboardInteractiveAuthResponse, Prompt};
use russh::{MethodKind, MethodSet};

use super::auth_session::{AttemptOutcome, AuthSession};
use super::login_prompt::{Question, ask_user, ensure_available};
use super::login_wait::take_turn;
use crate::ssh::ssh_config::diagnostic::escape_field;

/// Information requests accepted within one attempt. PAM needs a handful.
const MAX_ROUNDS: usize = 32;
/// Prompts accepted within one information request.
const MAX_PROMPTS: usize = 16;
/// Bytes shown of the name, the instructions and each prompt.
const MAX_TEXT_BYTES: usize = 16 * 1024;

/// Counts the information requests of one attempt.
///
/// A server can send them without end, and without a prompt nothing would show
/// that it does. Going over a limit ends the connection: russh waits for the
/// answers to an information request and does not send anything else before.
#[derive(Default)]
pub(super) struct RoundLimit {
    rounds: usize,
}

impl RoundLimit {
    pub(super) fn admit(&mut self, prompts: usize) -> Result<(), super::Error> {
        self.rounds += 1;
        let exceeded = |what, limit| super::Error::KeyboardInteractiveLimit { what, limit };
        if self.rounds > MAX_ROUNDS {
            return Err(exceeded("information requests", MAX_ROUNDS));
        }
        if prompts > MAX_PROMPTS {
            return Err(exceeded("prompts in one request", MAX_PROMPTS));
        }
        Ok(())
    }

    fn any(&self) -> bool {
        self.rounds > 0
    }
}

/// Express a keyboard-interactive failure like that of every other method.
pub(super) fn failure(remaining_methods: MethodSet, partial_success: bool) -> AuthResult {
    AuthResult::Failure {
        remaining_methods,
        partial_success,
    }
}

/// Log in by asking the user what the server asks, at most `attempts` times on
/// one connection. `host` is only displayed.
///
/// Nothing is sent or shown unless the server lists the method.
pub(super) async fn authenticate_by_asking<H: Handler>(
    handle: &mut Handle<H>,
    username: &str,
    host: &str,
    attempts: u32,
    session: &mut AuthSession,
) -> Result<AttemptOutcome, super::Error> {
    if session.keyboard_interactive_attempts >= attempts {
        return Err(super::Error::KeyboardInteractiveAuthFailed);
    }
    ensure_available(&session.prompter, "keyboard-interactive")?;
    if !session.knows_offered_methods() {
        // A `none` request returns the list of methods. OpenSSH starts every
        // login with it; here only a plan that begins with this method needs it.
        let result = handle.authenticate_none(username).await?;
        let outcome = session.record(result, super::Error::KeyboardInteractiveAuthFailed);
        if matches!(outcome, AttemptOutcome::Success) {
            tracing::debug!("The server requires no authentication");
            return Ok(outcome);
        }
    }
    if session.is_disconnected() {
        return Err(russh::Error::Disconnect.into());
    }
    if !session.offers(MethodKind::KeyboardInteractive) {
        tracing::debug!("The server does not offer keyboard-interactive authentication");
        return Err(super::Error::KeyboardInteractiveNotOffered);
    }

    loop {
        session.keyboard_interactive_attempts += 1;
        let mut limit = RoundLimit::default();
        let result = attempt(handle, username, host, &mut limit, session).await?;
        let outcome = session.record(result, super::Error::KeyboardInteractiveAuthFailed);
        let AttemptOutcome::Rejected { remaining, .. } = &outcome else {
            return Ok(outcome);
        };
        if session.keyboard_interactive_attempts >= attempts
            // The server refused before asking, so asking again changes nothing.
            || !limit.any()
            || !remaining.contains(&MethodKind::KeyboardInteractive)
        {
            return Ok(outcome);
        }
    }
}

async fn attempt<H: Handler>(
    handle: &mut Handle<H>,
    username: &str,
    host: &str,
    limit: &mut RoundLimit,
    session: &mut AuthSession,
) -> Result<AuthResult, super::Error> {
    let mut response = handle
        .authenticate_keyboard_interactive_start(username, None)
        .await?;
    loop {
        let (name, instructions, prompts) = match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(AuthResult::Success),
            KeyboardInteractiveAuthResponse::Failure {
                remaining_methods,
                partial_success,
            } => return Ok(failure(remaining_methods, partial_success)),
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => (name, instructions, prompts),
        };
        limit.admit(prompts.len())?;

        let notice = display_paragraph(&name) + &display_paragraph(&instructions);
        let answers = if notice.is_empty() && prompts.is_empty() {
            Vec::new()
        } else {
            // This sees a connection that ended before the server asked, but
            // not one that ends now: russh reads nothing before it has the
            // answers. `login_wait` then names the wait as a possible cause.
            let turn = take_turn(|| handle.is_closed()).await?;
            session.prompted |= !prompts.is_empty();
            let questions = prompts
                .iter()
                .map(|prompt| question(username, host, prompt))
                .collect();
            ask_user(
                turn,
                &session.prompter,
                "keyboard-interactive",
                notice,
                questions,
            )
            .await?
        };
        // russh takes plain strings, so the copies made here are freed without
        // being wiped, as are those in its message queue and packet buffer.
        let answers = answers.iter().map(|answer| answer.to_string()).collect();
        response = handle
            .authenticate_keyboard_interactive_respond(answers)
            .await?;
    }
}

/// `prompt` with the prefix that tells the user, and not the server, which
/// login it belongs to.
fn question(username: &str, host: &str, prompt: &Prompt) -> Question {
    Question {
        prompt: format!(
            "({}@{}) {}",
            escape_field(username),
            escape_field(host),
            escape_lines(&prompt.prompt)
        ),
        echo: prompt.echo,
    }
}

/// `text` for display on lines of its own; empty if there is nothing to show.
fn display_paragraph(text: &str) -> String {
    let mut shown = escape_lines(text);
    if !shown.is_empty() && !shown.ends_with('\n') {
        shown.push('\n');
    }
    shown
}

/// Characters that are not control characters but are invisible or change the
/// order of the text around them, so what is shown is not what was sent.
/// Joiners are not listed, because some scripts and emoji need them.
pub(crate) fn is_deceptive(character: char) -> bool {
    matches!(
        character,
        '\u{ad}'
            | '\u{61c}'
            | '\u{180e}'
            | '\u{200b}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

/// Escape every control and deceptive character.
pub(crate) fn escape_line(line: &str) -> String {
    let mut escaped = String::with_capacity(line.len());
    for character in escape_field(line).chars() {
        if is_deceptive(character) {
            escaped.extend(character.escape_unicode());
        } else {
            escaped.push(character);
        }
    }
    escaped
}

/// Escape every control and deceptive character except line breaks.
pub(super) fn escape_lines(text: &str) -> String {
    let shown = &text[..text.floor_char_boundary(MAX_TEXT_BYTES)];
    let mut escaped = String::with_capacity(shown.len());
    for (index, line) in shown.split('\n').enumerate() {
        if index > 0 {
            escaped.push('\n');
        }
        escaped += &escape_line(line.strip_suffix('\r').unwrap_or(line));
    }
    if shown.len() < text.len() {
        let _ = write!(escaped, "[{} more bytes]", text.len() - shown.len());
    }
    escaped
}

#[cfg(test)]
#[path = "keyboard_interactive_tests.rs"]
mod tests;
