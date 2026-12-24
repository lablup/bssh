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

//! The escape sequences of the user, as in `process_escapes` of OpenSSH.
//!
//! At the start of a line, the escape character is held back until the next key
//! tells what it is for: `~.` leaves the session, `~^Z` stops bssh, `~?` lists
//! these, and `~~` is one `~` for the remote side. Before every other key, both
//! are passed on.

use smallvec::SmallVec;

use crate::ssh::EscapeChar;

const CTRL_Z: u8 = 0x1a;

/// What the user wants, in the order of the keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LocalAction {
    Send(SmallVec<[u8; 64]>),
    Suspend,
    Help,
    /// Later keys are not for this session anymore.
    Disconnect,
}

/// Finds the escape sequences in what the user types.
#[derive(Debug)]
pub(super) struct LocalEscapeDetector {
    escape: Option<u8>,
    at_line_start: bool,
    is_pending: bool,
}

impl LocalEscapeDetector {
    pub(super) fn new(escape: EscapeChar) -> Self {
        Self {
            escape: escape.byte(),
            at_line_start: true,
            is_pending: false,
        }
    }

    /// Whatever was held back is lost when the input ends, as in OpenSSH.
    pub(super) fn process(&mut self, input: &[u8]) -> Vec<LocalAction> {
        let Some(escape) = self.escape else {
            return vec![LocalAction::Send(SmallVec::from_slice(input))];
        };
        let mut actions = Vec::new();
        let mut unchanged = SmallVec::new();
        for &byte in input {
            if std::mem::take(&mut self.is_pending) {
                let action = match byte {
                    b'.' => LocalAction::Disconnect,
                    CTRL_Z => LocalAction::Suspend,
                    b'?' => LocalAction::Help,
                    _ => {
                        if byte != escape {
                            unchanged.push(escape);
                        }
                        unchanged.push(byte);
                        self.at_line_start = matches!(byte, b'\r' | b'\n');
                        continue;
                    }
                };
                if !unchanged.is_empty() {
                    actions.push(LocalAction::Send(std::mem::take(&mut unchanged)));
                }
                let is_over = action == LocalAction::Disconnect;
                actions.push(action);
                if is_over {
                    return actions;
                }
            } else if self.at_line_start && byte == escape {
                self.is_pending = true;
            } else {
                unchanged.push(byte);
                self.at_line_start = matches!(byte, b'\r' | b'\n');
            }
        }
        if !unchanged.is_empty() {
            actions.push(LocalAction::Send(unchanged));
        }
        actions
    }
}

/// The list for `~?`.
pub(super) fn help(escape: EscapeChar) -> String {
    let name = escape.to_string();
    format!(
        "{name}?\r\nSupported escape sequences:\r\n \
         {name}.   - terminate session\r\n \
         {name}^Z  - suspend bssh\r\n \
         {name}?   - this message\r\n \
         {name}{name}   - send the escape character by typing it twice\r\n\
         (Note that escapes are only recognized immediately after newline.)\r\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send(text: &str) -> LocalAction {
        LocalAction::Send(SmallVec::from_slice(text.as_bytes()))
    }

    fn detector() -> LocalEscapeDetector {
        LocalEscapeDetector::new(EscapeChar::default())
    }

    #[test]
    fn sequences_count_only_at_the_start_of_a_line() {
        use LocalAction::{Disconnect, Help, Suspend};

        for (input, expected) in [
            ("hello", vec![send("hello")]),
            ("~.", vec![Disconnect]),
            ("a\r~.b", vec![send("a\r"), Disconnect]),
            ("a\n~\x1ab", vec![send("a\n"), Suspend, send("b")]),
            ("~?~.", vec![Help, Disconnect]),
            ("x~.", vec![send("x~.")]),
            ("~~.", vec![send("~.")]),
            ("~x.", vec![send("~x.")]),
            ("~\r~.", vec![send("~\r"), Disconnect]),
            (
                "\0\x01\x03\x04\x1b\x7f",
                vec![send("\0\x01\x03\x04\x1b\x7f")],
            ),
        ] {
            assert_eq!(detector().process(input.as_bytes()), expected, "{input:?}");
        }
    }

    #[test]
    fn a_sequence_may_come_in_pieces() {
        let mut detector = detector();
        assert_eq!(detector.process(b"\r"), [send("\r")]);
        assert_eq!(detector.process(b"~"), []);
        assert_eq!(detector.process(b"a"), [send("~a")]);
        assert_eq!(detector.process(b"\r~"), [send("\r")]);
        assert_eq!(detector.process(b"."), [LocalAction::Disconnect]);
    }

    #[test]
    fn the_escape_character_is_a_choice() {
        let mut detector = LocalEscapeDetector::new("none".parse().unwrap());
        assert_eq!(detector.process(b"~."), [send("~.")]);
        let mut detector = LocalEscapeDetector::new("^A".parse().unwrap());
        assert_eq!(
            detector.process(b"~.\r\x01."),
            [send("~.\r"), LocalAction::Disconnect]
        );
        assert!(help("^A".parse().unwrap()).starts_with("^A?\r\n"));
    }
}
