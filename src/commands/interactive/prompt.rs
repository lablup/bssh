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

//! The prompt of `--prompt-format`, and the colors of the nodes.

use std::io::IsTerminal as _;
use std::time::Duration;

use crate::node::Node;
use crate::ssh::ssh_config::diagnostic::escape_field;
use crate::ssh::tokio_client::keyboard_interactive::{escape_line, is_deceptive};

use super::types::{InteractiveCommand, NODES_TO_SHOW_IN_COMPACT, NodeSession};

/// How long to wait for a shell to tell its directory. Then the last known one is
/// shown.
pub(super) const WAIT_FOR_DIRECTORY: Duration = Duration::from_secs(2);

/// The prompt of a session that reads the lines for one host.
const DEFAULT_FORMAT: &str = "[{node}:{user}@{host}:{pwd}]$ ";

/// The names of the colors for nodes, with their codes.
const COLORS: &[(&str, &str)] = &[
    ("black", "30"),
    ("red", "31"),
    ("green", "32"),
    ("yellow", "33"),
    ("blue", "34"),
    ("magenta", "35"),
    ("cyan", "36"),
    ("white", "37"),
    ("bright_black", "90"),
    ("bright_red", "91"),
    ("bright_green", "92"),
    ("bright_yellow", "93"),
    ("bright_blue", "94"),
    ("bright_magenta", "95"),
    ("bright_cyan", "96"),
    ("bright_white", "97"),
];

const DEFAULT_COLOR: &str = "36";

/// The values of the variables for one host.
struct Place {
    node: String,
    user: String,
    host: String,
    directory: String,
}

impl Place {
    fn new(node: &Node, directory: &str) -> Self {
        Self {
            node: escape_line(&node.label_with_user()),
            user: escape_line(&node.username),
            host: escape_line(&node.host),
            directory: escape_line(directory),
        }
    }
}

type Value = fn(&Place) -> &str;

/// The variable for the directory of the remote shell.
const DIRECTORY: &str = "{pwd}";

const VARIABLES: [(&str, Value); 4] = [
    ("{node}", |place| &place.node),
    ("{user}", |place| &place.user),
    ("{host}", |place| &place.host),
    (DIRECTORY, |place| &place.directory),
];

/// `format` with its colors and line breaks. Everything else that changes the
/// terminal is escaped, because the file with the format may come from somebody
/// else, for example with a copied directory.
fn shown_format(format: &str) -> String {
    let mut shown = String::with_capacity(format.len());
    let mut rest = format;
    while let Some(start) = rest.find(|text: char| text.is_control() || is_deceptive(text)) {
        shown += &rest[..start];
        rest = &rest[start..];
        let line_break = || rest.starts_with('\n').then_some("\n");
        let length = if let Some(kept) = color_sequence(rest).or_else(line_break) {
            shown += kept;
            kept.len()
        } else {
            let length = rest.chars().next().map_or(0, char::len_utf8);
            shown += &escape_line(&rest[..length]);
            length
        };
        rest = &rest[length..];
    }
    shown + rest
}

/// The sequence at the start of `text` that sets colors, such as `ESC [ 1 ; 31 m`.
fn color_sequence(text: &str) -> Option<&str> {
    let numbers = text.strip_prefix("\u{1b}[")?;
    let (numbers, _) = numbers.split_once('m')?;
    let is_color = numbers
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b';');
    is_color.then(|| &text[..numbers.len() + 3])
}

/// Fill in `format`. Text in the values is not looked at again.
fn format_prompt(format: &str, places: &[Place]) -> String {
    let mut prompt = String::new();
    let mut rest = format;
    while let Some(start) = rest.find('{') {
        prompt += &rest[..start];
        rest = &rest[start..];
        let variable = VARIABLES.iter().find(|(name, _)| rest.starts_with(name));
        if let Some((name, value)) = variable {
            prompt += &join(places.iter().map(value));
            rest = &rest[name.len()..];
        } else {
            prompt.push('{');
            rest = &rest[1..];
        }
    }
    prompt + rest
}

/// The different ones of `values`, or the first of them and how many follow.
fn join<'a>(values: impl Iterator<Item = &'a str>) -> String {
    let mut different: Vec<&str> = Vec::new();
    for value in values {
        if !different.contains(&value) {
            different.push(value);
        }
    }
    match different.len() {
        0 => "none".to_string(),
        count if count > NODES_TO_SHOW_IN_COMPACT => format!(
            "{}... +{}",
            different[..NODES_TO_SHOW_IN_COMPACT].join(","),
            count - NODES_TO_SHOW_IN_COMPACT
        ),
        _ => different.join(","),
    }
}

impl InteractiveCommand {
    /// The format of the prompt, unless it shows the states of several nodes.
    fn format(&self) -> Option<&str> {
        match self.prompt_format.as_str() {
            "" => self.single_node.then_some(DEFAULT_FORMAT),
            format => Some(format),
        }
    }

    /// Whether the user sees the directories of the shells. Only then bssh may ask
    /// for them, because what reads the question may be a program that is no shell.
    pub(super) fn shows_directory(&self) -> bool {
        let shows_it = |format: &str| format.contains(DIRECTORY);
        std::io::stdin().is_terminal() && self.format().is_some_and(shows_it)
    }

    /// The prompt for lines that go to `sessions`.
    pub(super) fn prompt_of<'a>(
        &self,
        sessions: impl IntoIterator<Item = &'a NodeSession>,
    ) -> String {
        let format = shown_format(self.format().unwrap_or(DEFAULT_FORMAT));
        let places: Vec<_> = sessions
            .into_iter()
            .map(|session| Place::new(&session.node, session.directory.name()))
            .collect();
        format_prompt(&format, &places)
    }

    /// The code of the color for the name of `node`.
    pub(super) fn color_of(&self, node: &Node) -> &'static str {
        let names = [node.given_name(), &node.original_host, &node.host];
        names
            .iter()
            .find_map(|name| self.interactive_config.colors.get(*name))
            .and_then(|color| color_code(color))
            .unwrap_or(DEFAULT_COLOR)
    }

    pub(super) fn warn_unknown_colors(&self) {
        let mut unknown: Vec<_> = self
            .interactive_config
            .colors
            .iter()
            .filter(|(_, color)| color_code(color).is_none())
            .collect();
        unknown.sort();
        for (node, color) in unknown {
            let names: Vec<_> = COLORS[..8].iter().map(|(name, _)| *name).collect();
            crate::warningln!(
                "Warning: interactive.colors.{}: '{}' is no color; use {}, or one of them after 'bright_'",
                escape_field(node),
                escape_field(color),
                names.join(", ")
            );
        }
    }
}

fn color_code(name: &str) -> Option<&'static str> {
    let name = name.trim().to_ascii_lowercase().replace('-', "_");
    let known = COLORS.iter().find(|(known, _)| *known == name);
    known.map(|(_, code)| *code)
}

/// The working directory of a remote shell. Only the shell knows it, so the output
/// of the `pwd` that bssh sends at the start and after a `cd` is read. If no prompt
/// shows it, bssh sends none.
pub(super) struct Directory {
    is_shown: bool,
    name: Option<String>,
    /// The shell has not answered yet.
    is_awaited: bool,
    /// The next output belongs to the last `cd`.
    is_followed: bool,
    /// The start of a line of the output.
    line: Vec<u8>,
}

impl Directory {
    /// `is_shown` is [`InteractiveCommand::shows_directory`].
    pub fn new(is_shown: bool) -> Self {
        Self {
            is_shown,
            name: None,
            is_awaited: is_shown,
            is_followed: is_shown,
            line: Vec::new(),
        }
    }

    /// What to send at first, if anything. `cd` is the command that changes to the
    /// directory of `--work-dir`.
    pub fn first_line(&self, cd: Option<String>) -> Option<String> {
        match (cd, self.is_shown) {
            (Some(cd), true) => Some(format!("{cd} && pwd\n")),
            (Some(cd), false) => Some(cd + "\n"),
            (None, true) => Some("pwd\n".to_string()),
            (None, false) => None,
        }
    }

    pub fn name(&self) -> &str {
        self.name.as_deref().unwrap_or("~")
    }

    pub fn is_awaited(&self) -> bool {
        self.is_awaited
    }

    /// What to send for the line `command`: also a `pwd` if it is a `cd`.
    pub fn follow(&mut self, command: &str) -> String {
        if !self.is_shown {
            return command.to_string();
        }
        let first = command.split_whitespace().next();
        let is_cd = first == Some("cd");
        self.is_followed = is_cd;
        self.is_awaited = is_cd;
        self.line.clear();
        if is_cd {
            format!("{command}\npwd")
        } else {
            command.to_string()
        }
    }

    /// Look for the answer, which is a whole line. A command may print paths
    /// before it, so the last one counts.
    pub fn look_at(&mut self, output: &[u8]) {
        /// Longer than any path.
        const MAX_LINE: usize = 8192;
        if !self.is_followed {
            return;
        }
        for part in output.split_inclusive(|byte| *byte == b'\n') {
            if self.line.len() <= MAX_LINE {
                self.line.extend_from_slice(part);
            }
            if !part.ends_with(b"\n") {
                break;
            }
            let line = std::mem::take(&mut self.line);
            if line.starts_with(b"/") && line.len() <= MAX_LINE {
                let line = String::from_utf8_lossy(&line);
                self.name = Some(line.trim_end_matches(['\r', '\n']).to_string());
                self.is_awaited = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places(count: usize) -> Vec<Place> {
        (1..=count)
            .map(|index| {
                let node = Node::new(format!("web{index}"), 22, "alice".to_string());
                Place::new(&node, "/srv")
            })
            .collect()
    }

    #[test]
    fn a_format_shows_the_different_values_of_the_active_hosts() {
        let format = "[{node}:{user}@{host}:{pwd}]$ ";
        assert_eq!(
            format_prompt(format, &places(1)),
            "[alice@web1:alice@web1:/srv]$ "
        );
        assert_eq!(
            format_prompt("{user}@{host} {pwd}> ", &places(3)),
            "alice@web1,web2,web3 /srv> "
        );
        assert_eq!(
            format_prompt("{host}> ", &places(5)),
            "web1,web2,web3... +2> "
        );
        assert_eq!(format_prompt("{host}> ", &[]), "none> ");
        assert_eq!(format_prompt("{a}{{user}{", &places(1)), "{a}{alice{");
    }

    #[test]
    fn values_cannot_control_the_terminal_or_name_variables() {
        let node = Node::new("a\u{1b}[31m".to_string(), 22, "{pwd}\r".to_string());
        let place = Place::new(&node, "/tmp/\u{1b}]0;title\u{7}");
        assert_eq!(
            format_prompt("{node} {user} {host} {pwd}", &[place]),
            r"{pwd}\r@a\u{1b}[31m {pwd}\r a\u{1b}[31m /tmp/\u{1b}]0;title\u{7}"
        );
    }

    /// A server names its directories, and must not change the rest of the prompt.
    #[test]
    fn values_cannot_hide_or_reorder_the_text_around_them() {
        let node = Node::new("a\u{200b}".to_string(), 22, "b\u{2066}".to_string());
        let place = Place::new(&node, "/tmp/\u{202e}gpj");
        assert_eq!(
            format_prompt("{node} {user} {host} {pwd}", &[place]),
            r"b\u{2066}@a\u{200b} b\u{2066} a\u{200b} /tmp/\u{202e}gpj"
        );
    }

    #[test]
    fn a_format_can_only_set_colors() {
        let kept = "\u{1b}[1;38;5;208m{host}\u{1b}[0m\n데이터 \u{1b}[m> ";
        assert_eq!(shown_format(kept), kept);
        for (format, shown) in [
            ("\u{1b}]52;c;eA==\u{7}> ", r"\u{1b}]52;c;eA==\u{7}> "),
            ("\u{1b}[6n\u{1b}[31m> ", "\\u{1b}[6n\u{1b}[31m> "),
            ("\u{1b}[31", r"\u{1b}[31"),
            ("\u{1b}", r"\u{1b}"),
            ("a\rb\u{9b}31m\u{202e}", r"a\rb\u{9b}31m\u{202e}"),
        ] {
            assert_eq!(shown_format(format), shown, "{format:?}");
        }
    }

    #[test]
    fn the_directory_is_the_answer_to_the_last_cd() {
        let mut directory = Directory::new(true);
        assert_eq!(directory.name(), "~");
        directory.look_at(b"Welcome\n/home/al");
        assert!(directory.is_awaited());
        directory.look_at(b"ice\r\n");
        assert_eq!(directory.name(), "/home/alice");
        assert!(!directory.is_awaited());

        assert_eq!(directory.follow("ls /etc"), "ls /etc");
        directory.look_at(b"/etc/passwd\n");
        assert_eq!(directory.name(), "/home/alice");

        assert_eq!(
            directory.follow("cd - && ls -d /etc"),
            "cd - && ls -d /etc\npwd"
        );
        assert!(directory.is_awaited());
        directory.look_at(b"/tmp\n/etc\n/tmp\n");
        assert_eq!(directory.name(), "/tmp");
        assert_eq!(directory.follow("cdrecord"), "cdrecord");
    }

    #[test]
    fn nothing_asks_for_a_directory_that_is_not_shown() {
        let mut directory = Directory::new(false);
        assert!(!directory.is_awaited());
        assert_eq!(directory.first_line(None), None);
        let cd = Some("cd /tmp".to_string());
        assert_eq!(directory.first_line(cd).unwrap(), "cd /tmp\n");
        assert_eq!(directory.follow("cd /etc"), "cd /etc");
        assert!(!directory.is_awaited());
    }

    #[test]
    fn colors_have_names() {
        assert_eq!(color_code("Red"), Some("31"));
        assert_eq!(color_code("bright-blue"), Some("94"));
        assert_eq!(color_code("reddish"), None);
    }
}
