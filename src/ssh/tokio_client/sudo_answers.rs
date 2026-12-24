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

//! Finds the questions of sudo in the output of a session, and answers them.
//!
//! sudo asks in the last line of the output, which has no end yet, and then
//! waits. Everything else that looks like a question is text of a command.

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::sync::mpsc;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::channel_manager::CommandOutput;
use crate::security::{SudoPassword, contains_sudo_failure, contains_sudo_prompt};

/// How long the output has to pause after a question. The rest of a line that
/// arrives in parts takes less.
const PAUSE: Duration = Duration::from_millis(100);

/// The same for a line that starts like the question of sudo, but does not end
/// like a question.
const LONG_PAUSE: Duration = Duration::from_secs(1);

/// Questions are far shorter, even with a long user name.
const MAX_QUESTION_LENGTH: usize = 1024;

/// Several commands can use sudo, but wrong questions must not go on without end.
const MAX_ANSWERS: u32 = 10;

pub(super) struct Sudo<'a> {
    password: &'a SudoPassword,
    answers: mpsc::UnboundedSender<Zeroizing<Vec<u8>>>,
    /// Of standard output and of standard error.
    streams: [Stream; 2],
    answered: u32,
}

#[derive(Default)]
struct Stream {
    /// The last line, as far as it has arrived, without what is answered.
    line: Vec<u8>,
    /// When something has arrived last.
    changed: Option<Instant>,
    /// The next text tells whether the last answer was right.
    expects_reaction: bool,
    /// What the remote terminal repeats if its echo is still on.
    echo: Option<Echo>,
}

struct Echo {
    expected: Zeroizing<Vec<u8>>,
    seen: usize,
}

impl<'a> Sudo<'a> {
    pub(super) fn new(
        password: &'a SudoPassword,
        answers: mpsc::UnboundedSender<Zeroizing<Vec<u8>>>,
    ) -> Self {
        Self {
            password,
            answers,
            streams: Default::default(),
            answered: 0,
        }
    }

    /// When [`Self::answer_questions`] has something to do, if nothing else
    /// arrives.
    pub(super) fn question_since(&self) -> Option<Instant> {
        if self.answered >= MAX_ANSWERS {
            return None;
        }
        self.streams.iter().filter_map(Stream::question_since).min()
    }

    pub(super) fn answer_questions(&mut self) {
        let now = Instant::now();
        for stream in &mut self.streams {
            let is_due = stream.question_since().is_some_and(|since| since <= now);
            if self.answered < MAX_ANSWERS && is_due {
                self.answered += 1;
                tracing::debug!("Answering sudo, {} of {MAX_ANSWERS} times", self.answered);
                stream.line.clear();
                stream.expects_reaction = true;
                stream.echo = Some(Echo {
                    expected: Zeroizing::new(self.password.as_bytes().to_vec()),
                    seen: 0,
                });
                let _ = self.answers.send(self.password.with_newline());
            }
        }
    }

    /// Returns what of `output` to show, and a message for the user if sudo
    /// refused the password.
    pub(super) fn look_at(
        &mut self,
        output: CommandOutput,
    ) -> (Option<CommandOutput>, Option<CommandOutput>) {
        type Kind = fn(Bytes) -> CommandOutput;
        let (index, data, kind): (_, _, Kind) = match output {
            CommandOutput::StdOut(data) => (0, data, CommandOutput::StdOut),
            CommandOutput::StdErr(data) => (1, data, CommandOutput::StdErr),
            CommandOutput::ExitCode(_) => return (Some(output), None),
        };
        let stream = &mut self.streams[index];
        let data = stream.without_echo(data);
        let is_refused = stream.take(&data);
        let shown = (!data.is_empty()).then(|| kind(data));
        let failure = is_refused.then(|| {
            tracing::debug!("sudo refused answer {}", self.answered);
            let message = format!(
                "\n[bssh] Sudo authentication failed after {} attempt(s). \
                 Please verify your sudo password is correct.\n",
                self.answered
            );
            CommandOutput::StdErr(Bytes::from(message))
        });
        (shown, failure)
    }
}

impl Stream {
    fn question_since(&self) -> Option<Instant> {
        Some(self.changed? + pause_after(&self.line)?)
    }

    /// Returns whether sudo refused the last answer.
    fn take(&mut self, data: &[u8]) -> bool {
        if data.is_empty() {
            return false;
        }
        self.changed = Some(Instant::now());
        let mut is_refused = false;
        for part in data.split_inclusive(|byte| matches!(byte, b'\n' | b'\r')) {
            let ends = matches!(part.last(), Some(b'\n' | b'\r'));
            let text = part.strip_suffix(b"\n").unwrap_or(part);
            let text = text.strip_suffix(b"\r").unwrap_or(text);
            let room = (MAX_QUESTION_LENGTH + 1).saturating_sub(self.line.len());
            self.line.extend_from_slice(&text[..text.len().min(room)]);
            if !ends {
                continue;
            }
            if self.expects_reaction && !self.line.trim_ascii().is_empty() {
                self.expects_reaction = false;
                is_refused |= is_refusal(&self.line);
            }
            self.line.clear();
        }
        is_refused
    }

    /// Remove the password from the start of the output after an answer.
    fn without_echo(&mut self, data: Bytes) -> Bytes {
        let Some(echo) = &mut self.echo else {
            return data;
        };
        let expected = &echo.expected[echo.seen..];
        let same = data
            .iter()
            .zip(expected)
            .take_while(|(a, b)| a == b)
            .count();
        if same == expected.len() {
            self.echo = None;
            return data.slice(same..);
        }
        if same == data.len() {
            echo.seen += same;
            return Bytes::new();
        }
        // It is something else, which only started in the same way.
        let mut all = BytesMut::from(&echo.expected[..echo.seen]);
        all.extend_from_slice(&data);
        self.echo = None;
        all.freeze()
    }
}

/// How long the output has to pause after this last line until sudo certainly
/// waits for an answer. `None` if this is no question.
fn pause_after(line: &[u8]) -> Option<Duration> {
    if line.len() > MAX_QUESTION_LENGTH {
        return None;
    }
    let line = String::from_utf8_lossy(line);
    let line = without_colors(&line);
    let line = line.trim();
    // A program that moves the cursor draws a screen.
    if line.chars().any(char::is_control) || !contains_sudo_prompt(line) {
        None
    } else if line.ends_with([':', '：', '?', '>']) {
        Some(PAUSE)
    } else {
        line.starts_with("[sudo]").then_some(LONG_PAUSE)
    }
}

/// Whether sudo refuses the password with this line. "Permission denied" is
/// usually the message of a command.
fn is_refusal(line: &[u8]) -> bool {
    let line = String::from_utf8_lossy(line);
    let line = line.trim();
    contains_sudo_failure(line)
        && (line.starts_with("sudo:") || !line.to_lowercase().contains("permission denied"))
}

fn without_colors(line: &str) -> String {
    let mut parts = line.split("\x1b[");
    let mut text = parts.next().unwrap_or_default().to_string();
    for part in parts {
        match part.split_once('m') {
            Some((color, rest)) if color.chars().all(|c| c.is_ascii_digit() || c == ';') => {
                text.push_str(rest);
            }
            _ => {
                text.push('\x1b');
                text.push_str(part);
            }
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "s3cret";

    /// Shows `parts` of the standard output one after the other. An empty part
    /// is a pause. Returns the number of answers, what the user sees, and
    /// whether sudo refused an answer.
    async fn run(parts: &[&str]) -> (usize, String, bool) {
        let password = SudoPassword::new(PASSWORD.to_string()).unwrap();
        let (sender, mut answers) = mpsc::unbounded_channel();
        let mut sudo = Sudo::new(&password, sender);
        let mut shown = String::new();
        let mut is_refused = false;
        for part in parts {
            if part.is_empty() {
                if let Some(since) = sudo.question_since() {
                    tokio::time::sleep_until(since).await;
                    sudo.answer_questions();
                }
                continue;
            }
            let output = CommandOutput::StdOut(Bytes::from((*part).to_string()));
            let (output, failure) = sudo.look_at(output);
            if let Some(CommandOutput::StdOut(data)) = output {
                shown.push_str(std::str::from_utf8(&data).unwrap());
            }
            is_refused |= failure.is_some();
        }
        let mut count = 0;
        while let Ok(answer) = answers.try_recv() {
            assert_eq!(&**answer, format!("{PASSWORD}\n").as_bytes());
            count += 1;
        }
        (count, shown, is_refused)
    }

    #[tokio::test(start_paused = true)]
    async fn every_question_gets_one_answer() {
        for question in [
            "[sudo] password for me: ",
            "[sudo] me의 암호: ",
            "[sudo] me 的密码：",
            "[sudo] password for me on host ",
            "Password:",
            "me@host's password: ",
            "\x1b[1mPassword: \x1b[0m",
        ] {
            assert_eq!(run(&[question, ""]).await.0, 1, "{question}");
            let again = [question, "", "", "\r\nfirst\r\n", question, "", ""];
            assert_eq!(run(&again).await.0, 2, "{question}");
        }
        let parts = ["text\n[sudo] pass", "word for ", "me: ", "", "\r\n", ""];
        assert_eq!(run(&parts).await.0, 1);
        let parts = ["[sudo] password for me:", "", " ", "", "\r\n", ""];
        assert_eq!(run(&parts).await.0, 1);
        // Without a terminal, sudo does not end the line.
        let parts = ["Password:", "", "root\nPassword:", "", "Password:", ""];
        assert_eq!(run(&parts).await.0, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn text_about_passwords_gets_no_answer() {
        for parts in [
            &["set password: yes\n", ""][..],
            &["[sudo] password for me: \n", ""],
            &["password: ", "x\n", ""],
            &["password: changed", ""],
            &["\x1b[2;1Hpassword:\x1b[5;1H~ insert:", ""],
            &["enter a name:", ""],
        ] {
            assert_eq!(run(parts).await.0, 0, "{parts:?}");
        }
        let long = format!("{}password:", "x".repeat(MAX_QUESTION_LENGTH));
        assert_eq!(run(&[&long, "", "\n", "Password:", ""]).await.0, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_number_of_answers_is_limited() {
        let parts = ["Password:", "", "\n"].repeat(50);
        assert_eq!(run(&parts).await.0, MAX_ANSWERS as usize);
    }

    /// A question before the echo of the remote terminal is off.
    #[tokio::test(start_paused = true)]
    async fn an_echo_of_the_password_is_not_shown() {
        for (after, shown) in [
            (&["s3cret\r\nroot\r\n"][..], "Password:\r\nroot\r\n"),
            (&["s3", "cret", "\r\nroot"], "Password:\r\nroot"),
            (&["s3", "x\r\n"], "Password:s3x\r\n"),
            (&["\r\ns3cret\r\n"], "Password:\r\ns3cret\r\n"),
        ] {
            let parts = [&["Password:", ""], after].concat();
            assert_eq!(run(&parts).await.1, shown);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_next_line_tells_whether_the_password_was_right() {
        let ask = "[sudo] password for me: ";
        for (after, is_refused) in [
            ("Sorry, try again.\n", true),
            ("\r\nSorry, try again.\r\n", true),
            (
                "\r\n\r\nSorry, try again.\r\n[sudo] password for me: ",
                true,
            ),
            ("\r\nsudo: 3 incorrect password attempts\r\n", true),
            ("\r\nroot\r\nSorry, try again.\r\n", false),
            ("\r\ncat: x: Permission denied\r\n", false),
            ("\r\nroot\r\n", false),
        ] {
            assert_eq!(run(&[ask, "", after]).await.2, is_refused, "{after:?}");
        }
        assert!(!run(&["Sorry, try again.\n"]).await.2);
    }

    #[tokio::test(start_paused = true)]
    async fn output_of_one_stream_does_not_hide_a_question_of_the_other() {
        let password = SudoPassword::new(PASSWORD.to_string()).unwrap();
        let (sender, mut answers) = mpsc::unbounded_channel();
        let mut sudo = Sudo::new(&password, sender);
        sudo.look_at(CommandOutput::StdErr("Password:".into()));
        let since = sudo.question_since().unwrap();
        tokio::time::sleep_until(since).await;
        sudo.look_at(CommandOutput::StdOut("more\n".into()));
        sudo.answer_questions();
        assert!(answers.try_recv().is_ok());
        assert_eq!(sudo.question_since(), None);
    }
}
