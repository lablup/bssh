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
//!
//! Other programs ask for passwords as well, and some of them send the answer to
//! another host. The text of the question is all that tells them apart:
//!
//! - bssh asks the server to set `SUDO_PROMPT` to a text with a random mark. If
//!   it does (`AcceptEnv`), only a question with the mark is one of sudo. A server
//!   that does not say whether it has done it shows that with the first question.
//! - Otherwise, a question has to have the text that sudo uses by itself. Any
//!   other gets no answer, and the user is told.

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::channel_manager::CommandOutput;
use crate::security::{SudoPassword, contains_sudo_failure, contains_sudo_prompt};
use crate::ssh::{SessionPolicy, SessionRequest};

/// How long the output has to pause after a question. The rest of a line that
/// arrives in parts takes less.
const PAUSE: Duration = Duration::from_millis(100);

/// The same for a line that starts like the question of sudo, but does not end
/// like a question, and for a question that gets no answer.
const LONG_PAUSE: Duration = Duration::from_secs(1);

/// Questions are far shorter, even with a long user name.
const MAX_QUESTION_LENGTH: usize = 1024;

/// Several commands can use sudo, but wrong questions must not go on without end.
const MAX_ANSWERS: u32 = 10;

/// The variable from which sudo takes the text of its question.
pub(super) const PROMPT_VARIABLE: &str = "SUDO_PROMPT";

pub(crate) struct Sudo<'a> {
    password: &'a SudoPassword,
    /// Part of [`Self::prompt`], and unknown to everybody else.
    mark: String,
    /// The server has set [`PROMPT_VARIABLE`]. It has said so, or the mark was in
    /// the output.
    is_marked: bool,
    /// Has asked with [`Text::Sudo`], as it then always does.
    asks_in_brackets: bool,
    /// How often [`Text::Ambiguous`] may still be a question of sudo.
    plain_questions: usize,
    has_told: bool,
    /// Of standard output and of standard error.
    streams: [Stream; 2],
    answered: u32,
}

/// Who asks with the text of a question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Text {
    /// `[sudo] password for me:` in any language, or `[sudo: authenticate]
    /// Password:` of sudo-rs.
    Sudo,
    /// `Password:`, which is what sudo asks on macOS and FreeBSD, for example,
    /// but also what `su` and `docker login` do.
    Ambiguous,
    /// Something else about a password.
    Other,
}

/// What a question gets.
pub(super) enum Reply {
    Password(Zeroizing<Vec<u8>>),
    /// Nothing, but the user learns why.
    Message(CommandOutput),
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
    pub(super) fn for_session(password: &'a SudoPassword, policy: &SessionPolicy) -> Self {
        Self::new(
            password,
            match &policy.request {
                SessionRequest::Exec(command) => command,
                _ => "",
            },
        )
    }

    fn new(password: &'a SudoPassword, command: &str) -> Self {
        let words = command.split(|c: char| !(c.is_alphanumeric() || "_-.".contains(c)));
        Self {
            password,
            mark: uuid::Uuid::new_v4().simple().to_string(),
            is_marked: false,
            asks_in_brackets: false,
            plain_questions: words.filter(|word| *word == "sudo").count(),
            has_told: false,
            streams: Default::default(),
            answered: 0,
        }
    }

    /// The value for [`PROMPT_VARIABLE`]. sudo puts the name of the user into it.
    pub(super) fn prompt(&self) -> String {
        format!("[sudo {}] password for %p: ", self.mark)
    }

    /// The server has set [`PROMPT_VARIABLE`] to [`Self::prompt`].
    pub(super) fn prompt_is_set(&mut self) {
        self.is_marked = true;
    }

    /// When [`Self::reply`] has something to do, if nothing else arrives.
    pub(super) fn question_since(&self) -> Option<Instant> {
        self.questions().map(|(_, since, _)| since).min()
    }

    /// The streams with a question, since when it waits, and whether it is one
    /// of sudo.
    fn questions(&self) -> impl Iterator<Item = (usize, Instant, bool)> {
        self.streams
            .iter()
            .enumerate()
            .filter_map(|(index, stream)| {
                let (is_of_sudo, pause) = self.question(&stream.line)?;
                Some((index, stream.changed? + pause, is_of_sudo))
            })
    }

    /// Whether this last line is a question of sudo, and how long the output has
    /// to pause until it certainly waits. `None` if it is no question at all.
    fn question(&self, line: &[u8]) -> Option<(bool, Duration)> {
        let line = visible_line(line)?;
        let may_answer = self.answered < MAX_ANSWERS;
        if may_answer && line.contains(&self.mark) {
            return Some((true, PAUSE));
        }
        let (text, pause) = classify(&line)?;
        let is_of_sudo = !self.is_marked
            && match text {
                Text::Sudo => true,
                Text::Ambiguous => !self.asks_in_brackets && self.plain_questions > 0,
                Text::Other => false,
            };
        if is_of_sudo {
            may_answer.then_some((true, pause))
        } else {
            (!self.has_told).then_some((false, LONG_PAUSE))
        }
    }

    /// Reply to the first question that has waited long enough.
    pub(super) fn reply(&mut self) -> Option<Reply> {
        let now = Instant::now();
        let (index, _, is_of_sudo) = self.questions().find(|(_, since, _)| *since <= now)?;
        let stream = &mut self.streams[index];
        if !is_of_sudo {
            self.has_told = true;
            tracing::debug!("A question that is not certainly one of sudo gets no answer");
            let message = "\r\n[bssh] This may not be a question of sudo, so it does not get \
                           the sudo password.\r\n";
            return Some(Reply::Message(CommandOutput::StdErr(message.into())));
        }
        match visible_line(&stream.line).and_then(|line| classify(&line)) {
            Some((Text::Ambiguous, _)) => self.plain_questions -= 1,
            _ => self.asks_in_brackets = true,
        }
        self.answered += 1;
        tracing::debug!("Answering sudo, {} of {MAX_ANSWERS} times", self.answered);
        stream.line.clear();
        stream.expects_reaction = true;
        stream.echo = Some(Echo {
            expected: Zeroizing::new(self.password.as_bytes().to_vec()),
            seen: 0,
        });
        Some(Reply::Password(self.password.with_newline()))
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
        let data = self.without_mark(data);
        let shown = (!data.is_empty()).then(|| kind(data));
        let failure = is_refused.then(|| {
            tracing::debug!("sudo refused answer {}", self.answered);
            let message = format!(
                "\r\n[bssh] Sudo authentication failed after {} attempt(s). \
                 Please verify your sudo password is correct.\r\n",
                self.answered
            );
            CommandOutput::StdErr(Bytes::from(message))
        });
        (shown, failure)
    }

    /// The mark would make the output of every run and every host different.
    /// sudo writes its question at once, so it is usually in one piece.
    fn without_mark(&mut self, data: Bytes) -> Bytes {
        let mark = format!(" {}", self.mark);
        let is_mark = |window: &[u8]| window == mark.as_bytes();
        match data.windows(mark.len()).position(is_mark) {
            Some(start) => {
                self.is_marked = true;
                let mut shown = BytesMut::from(&data[..start]);
                shown.extend_from_slice(&data[start + mark.len()..]);
                shown.freeze()
            }
            None => data,
        }
    }
}

impl Stream {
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

/// What the user sees of a line, or `None` if it cannot be a question.
fn visible_line(line: &[u8]) -> Option<String> {
    if line.len() > MAX_QUESTION_LENGTH {
        return None;
    }
    let line = without_colors(&String::from_utf8_lossy(line));
    let line = line.trim();
    // A program that moves the cursor draws a screen.
    (!line.chars().any(char::is_control)).then(|| line.to_string())
}

/// Who asks with this line, and how long the output has to pause until the
/// program certainly waits for an answer. `None` if this is no question about a
/// password.
fn classify(line: &str) -> Option<(Text, Duration)> {
    // A command may have left text in the line before sudo asks.
    let brackets = [line.rfind("[sudo]"), line.rfind("[sudo: ")];
    let start = brackets.into_iter().flatten().max();
    if line.ends_with([':', '：', '?', '>']) {
        if start.is_some() {
            Some((Text::Sudo, PAUSE))
        } else if line == "Password:" {
            Some((Text::Ambiguous, PAUSE))
        } else {
            contains_sudo_prompt(line).then_some((Text::Other, PAUSE))
        }
    } else {
        (start == Some(0)).then_some((Text::Sudo, LONG_PAUSE))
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
    const TOLD: &str = "This may not be a question of sudo";

    struct Seen {
        answers: usize,
        /// Of the standard output.
        shown: String,
        is_refused: bool,
        /// How often the user learned that a question gets no answer.
        told: usize,
    }

    async fn run(parts: &[&str]) -> Seen {
        run_with(&["sudo"; 50].join(" "), false, parts).await
    }

    /// Shows `parts` of the standard output of `command` one after the other. An
    /// empty part is a pause. `MARK` stands for the mark, which the server has
    /// passed on to sudo if `is_marked` is set.
    async fn run_with(command: &str, is_marked: bool, parts: &[&str]) -> Seen {
        let password = SudoPassword::new(PASSWORD.to_string()).unwrap();
        let mut sudo = Sudo::new(&password, command);
        if is_marked {
            sudo.prompt_is_set();
        }
        let mut seen = Seen {
            answers: 0,
            shown: String::new(),
            is_refused: false,
            told: 0,
        };
        for part in parts {
            if part.is_empty() {
                while let Some(since) = sudo.question_since() {
                    tokio::time::sleep_until(since).await;
                    match sudo.reply().unwrap() {
                        Reply::Password(answer) => {
                            assert_eq!(&**answer, format!("{PASSWORD}\n").as_bytes());
                            seen.answers += 1;
                        }
                        Reply::Message(CommandOutput::StdErr(text)) => {
                            assert!(String::from_utf8_lossy(&text).contains(TOLD));
                            seen.told += 1;
                        }
                        Reply::Message(_) => panic!("it is part of the output"),
                    }
                }
                continue;
            }
            let part = part.replace("MARK", &sudo.mark);
            let (output, failure) = sudo.look_at(CommandOutput::StdOut(part.into()));
            if let Some(CommandOutput::StdOut(data)) = output {
                seen.shown.push_str(std::str::from_utf8(&data).unwrap());
            }
            seen.is_refused |= failure.is_some();
        }
        seen
    }

    #[tokio::test(start_paused = true)]
    async fn every_question_gets_one_answer() {
        for question in [
            "[sudo] password for me: ",
            "[sudo] me의 암호: ",
            "[sudo] me 的密码：",
            "[sudo] password for me on host ",
            "[sudo: authenticate] Password: ",
            "Restarting... [sudo] password for me: ",
            "Password:",
            "\x1b[1mPassword: \x1b[0m",
        ] {
            assert_eq!(run(&[question, ""]).await.answers, 1, "{question}");
            let again = [question, "", "", "\r\nfirst\r\n", question, "", ""];
            let seen = run(&again).await;
            assert_eq!((seen.answers, seen.told), (2, 0), "{question}");
        }
        let parts = ["text\n[sudo] pass", "word for ", "me: ", "", "\r\n", ""];
        assert_eq!(run(&parts).await.answers, 1);
        let parts = ["[sudo] password for me:", "", " ", "", "\r\n", ""];
        assert_eq!(run(&parts).await.answers, 1);
        // Without a terminal, sudo does not end the line.
        let parts = ["Password:", "", "root\nPassword:", "", "Password:", ""];
        assert_eq!(run(&parts).await.answers, 3);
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
            let seen = run(parts).await;
            assert_eq!((seen.answers, seen.told), (0, 0), "{parts:?}");
        }
        let long = format!("{}[sudo]:", "x".repeat(MAX_QUESTION_LENGTH));
        assert_eq!(run(&[&long, "", "\n", "Password:", ""]).await.answers, 1);
    }

    /// Some of these programs send the answer to another host.
    #[tokio::test(start_paused = true)]
    async fn questions_of_other_programs_get_no_answer_and_the_user_is_told() {
        for question in [
            "me@other's password: ",
            "Password for 'https://me@git.example.com': ",
            "Password for me@EXAMPLE.COM: ",
            "Password for user me: ",
            "Enter password: ",
            "(current) UNIX password: ",
            "BECOME password: ",
        ] {
            let parts = [question, "", "", "\n", question, "", ""];
            let seen = run(&parts).await;
            assert_eq!((seen.answers, seen.told), (0, 1), "{question}");
            // It gets the whole attention of the user, but only if it waits.
            assert_eq!(run(&[question, "\n", ""]).await.told, 0, "{question}");
        }
    }

    /// `Password:` alone can be sudo, `su`, `docker login` and many more.
    #[tokio::test(start_paused = true)]
    async fn a_bare_question_is_answered_as_often_as_the_command_uses_sudo() {
        let twice = ["Password: ", "", "\r\n", "Password: ", "", ""];
        for (command, answers) in [
            ("docker login", 0),
            ("./pseudo-sudo sudoers visudo sudo.sh", 0),
            ("sudo docker login", 1),
            ("/usr/bin/sudo -v; docker login", 1),
            ("sudo -k; sudo id", 2),
        ] {
            let seen = run_with(command, false, &twice).await;
            let told = usize::from(answers < 2);
            assert_eq!((seen.answers, seen.told), (answers, told), "{command}");
        }
        // The sudo of this host asks in another way.
        let ask = "[sudo] password for me: ";
        let parts = [ask, "", "\r\n", "Password: ", "", "\r\n", ask, ""];
        let seen = run_with("sudo id; su; sudo id", false, &parts).await;
        assert_eq!((seen.answers, seen.told), (2, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn with_a_mark_no_other_question_gets_an_answer() {
        for question in [
            "[sudo MARK] password for me: ",
            "[sudo: [sudo MARK] password for %p: ] Password: ",
        ] {
            let parts = [question, "", "\r\n", question, "", ""];
            let seen = run_with("./script", true, &parts).await;
            assert_eq!((seen.answers, seen.told), (2, 0), "{question}");
            assert_eq!(
                seen.shown,
                [question, "\r\n", question].concat().replace(" MARK", "")
            );
        }
        // The server has not said it, but the first question shows it.
        let first = "[sudo MARK] password for me: ";
        let parts = [first, "", "\r\n", "[sudo] password for me: ", "", ""];
        let seen = run_with("sudo id", false, &parts).await;
        assert_eq!((seen.answers, seen.told), (1, 1));
        assert!(!seen.shown.contains("MARK"), "{}", seen.shown);

        for question in [
            "[sudo] password for me: ",
            "[sudo 0123456789abcdef0123456789abcdef] password for me: ",
            "Password: ",
            "[sudo: authenticate] Password: ",
        ] {
            let seen = run_with("sudo id", true, &[question, "", ""]).await;
            assert_eq!((seen.answers, seen.told), (0, 1), "{question}");
            assert_eq!(seen.shown, question);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_number_of_answers_is_limited() {
        for question in ["Password:", "[sudo] password for me:"] {
            let parts = [question, "", "\n"].repeat(50);
            let seen = run(&parts).await;
            assert_eq!(seen.answers, MAX_ANSWERS as usize);
        }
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
            assert_eq!(run(&parts).await.shown, shown);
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
            assert_eq!(
                run(&[ask, "", after]).await.is_refused,
                is_refused,
                "{after:?}"
            );
        }
        assert!(!run(&["Sorry, try again.\n"]).await.is_refused);
    }

    #[tokio::test(start_paused = true)]
    async fn output_of_one_stream_does_not_hide_a_question_of_the_other() {
        let password = SudoPassword::new(PASSWORD.to_string()).unwrap();
        let mut sudo = Sudo::new(&password, "sudo id");
        sudo.look_at(CommandOutput::StdErr("Password:".into()));
        let since = sudo.question_since().unwrap();
        tokio::time::sleep_until(since).await;
        sudo.look_at(CommandOutput::StdOut("more\n".into()));
        assert!(matches!(sudo.reply(), Some(Reply::Password(_))));
        assert_eq!(sudo.question_since(), None);
    }
}
