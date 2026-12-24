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

//! `Match` lines: their criteria, and whether they apply to a host.
//!
//! The rules are the ones of `match_cfg_line` in readconf.c of OpenSSH 10.3p1.

use anyhow::{Context, Result};

use super::pattern::{Case, matches_pattern_list};
use super::tokens::{check_command, local_user};
use super::value::{split_keyword, tokenize};

mod exec;
mod network;

pub(super) use exec::execute_match_command;
use network::Network;

/// What `Match version` compares: the version whose rules bssh follows.
const OPENSSH_VERSION: &str = "OpenSSH_10.3p1";

/// One criterion of a `Match` line.
#[derive(Debug, Clone, PartialEq)]
pub enum MatchCondition {
    /// The name to connect to, after `HostName`.
    Host(Vec<String>),
    /// The name as written on the command line.
    OriginalHost(Vec<String>),
    /// The user of the login.
    User(Vec<String>),
    /// The user of this machine.
    LocalUser(Vec<String>),
    /// A network that an address of this machine belongs to.
    LocalNetwork(Vec<Network>),
    /// The version of OpenSSH.
    Version(Vec<String>),
    /// The tag from `Tag` or `-P`. Empty for no tag.
    Tagged(Vec<String>),
    /// The command of the command line. Empty for no command.
    Command(Vec<String>),
    /// `shell`, `exec`, `subsystem` or `none`.
    SessionType(Vec<String>),
    /// The result of a command.
    Exec(String),
    /// Every host.
    All,
    /// The final pass, which this also requests.
    Final,
    /// The final pass, which something else requested.
    Canonical,
    /// The opposite of a criterion.
    Negated(Box<MatchCondition>),
}

/// What the criteria of a line compare.
#[derive(Debug, Clone)]
pub(super) struct MatchContext<'a> {
    pub(super) host: &'a str,
    pub(super) original_host: &'a str,
    pub(super) user: &'a str,
    pub(super) tag: &'a str,
    pub(super) command: &'a str,
    pub(super) session_type: &'a str,
    pub(super) final_pass: bool,
}

/// Whether a positive `final` is among the criteria. Reading the line is enough
/// to request the final pass, also if another criterion does not match.
pub(super) fn requests_final_pass(conditions: &[MatchCondition]) -> bool {
    conditions.contains(&MatchCondition::Final)
}

/// Whether an `exec` is among the criteria.
pub(super) fn has_command(conditions: &[MatchCondition]) -> bool {
    conditions.iter().any(|condition| match condition {
        MatchCondition::Negated(condition) => matches!(**condition, MatchCondition::Exec(_)),
        condition => matches!(condition, MatchCondition::Exec(_)),
    })
}

/// Whether all criteria match. `run` gives the result of an `exec` command. As
/// in OpenSSH, it is not called after a criterion that does not match.
pub(super) fn matches_all(
    conditions: &[MatchCondition],
    context: &MatchContext<'_>,
    mut run: impl FnMut(&str) -> Result<bool>,
) -> Result<bool> {
    for condition in conditions {
        let (condition, expected) = match condition {
            MatchCondition::Negated(condition) => (condition.as_ref(), false),
            condition => (condition, true),
        };
        if condition.matches(context, &mut run)? != expected {
            return Ok(false);
        }
    }
    Ok(true)
}

impl MatchCondition {
    /// Parse a `Match` line. Every criterion except `all`, `final` and
    /// `canonical` takes one argument, which may be a list with commas.
    pub(super) fn parse_match_line(line: &str, line_number: usize) -> Result<Vec<Self>> {
        let (keyword, value) = split_keyword(line);
        if keyword != "match" {
            anyhow::bail!("Invalid Match directive at line {line_number}");
        }
        parse_conditions(&tokenize(value, line_number)?)
            .with_context(|| format!("Invalid Match directive at line {line_number}"))
    }

    fn matches(
        &self,
        context: &MatchContext<'_>,
        run: &mut impl FnMut(&str) -> Result<bool>,
    ) -> Result<bool> {
        let is_in =
            |text: &str, patterns: &[String]| matches_pattern_list(text, patterns, Case::Sensitive);
        // Without a value, only an empty argument matches.
        let is_in_or_both_empty = |text: &str, patterns: &[String]| {
            if text.is_empty() {
                patterns.is_empty()
            } else {
                is_in(text, patterns)
            }
        };
        Ok(match self {
            Self::Host(patterns) => matches_pattern_list(context.host, patterns, Case::Ignored),
            Self::OriginalHost(patterns) => {
                matches_pattern_list(context.original_host, patterns, Case::Ignored)
            }
            Self::User(patterns) => is_in(context.user, patterns),
            Self::LocalUser(patterns) => is_in(local_user(), patterns),
            Self::LocalNetwork(networks) => network::has_local_address(networks),
            Self::Version(patterns) => is_in(OPENSSH_VERSION, patterns),
            Self::Tagged(patterns) => is_in_or_both_empty(context.tag, patterns),
            Self::Command(patterns) => is_in_or_both_empty(context.command, patterns),
            Self::SessionType(patterns) => is_in(context.session_type, patterns),
            Self::Exec(command) => run(command)?,
            Self::All => true,
            Self::Final | Self::Canonical => context.final_pass,
            Self::Negated(condition) => !condition.matches(context, run)?,
        })
    }
}

fn parse_conditions(words: &[String]) -> Result<Vec<MatchCondition>> {
    let mut conditions = Vec::new();
    let mut words = words.iter().map(String::as_str);
    while let Some(word) = words.next() {
        // A `#` in quotes also starts a comment here.
        if word.starts_with('#') {
            break;
        }
        let (is_negated, criterion) = word
            .strip_prefix('!')
            .map_or((false, word), |criterion| (true, criterion));
        let mut push = |condition| {
            conditions.push(if is_negated {
                MatchCondition::Negated(Box::new(condition))
            } else {
                condition
            });
        };
        if criterion.eq_ignore_ascii_case("all") {
            push(MatchCondition::All);
            let next = words.next().unwrap_or_default();
            anyhow::ensure!(
                conditions.len() <= 2
                    && (next.starts_with('#') || (next.is_empty() && words.next().is_none())),
                "'{word}' must be alone or after one other criterion"
            );
            return Ok(conditions);
        }
        match criterion.to_ascii_lowercase().as_str() {
            "final" => push(MatchCondition::Final),
            "canonical" => push(MatchCondition::Canonical),
            _ => {
                let (name, argument) = match criterion.split_once('=') {
                    Some((name, argument)) if allows_equals_sign(name) => (name, argument),
                    _ => (
                        criterion,
                        words
                            .next()
                            .with_context(|| format!("missing argument for '{word}'"))?,
                    ),
                };
                push(parse_condition(&name.to_ascii_lowercase(), argument)?);
            }
        }
    }
    anyhow::ensure!(!conditions.is_empty(), "it needs at least one criterion");
    Ok(conditions)
}

/// OpenSSH has `sessiontype` not in this list.
fn allows_equals_sign(name: &str) -> bool {
    const NAMES: [&str; 9] = [
        "host",
        "originalhost",
        "user",
        "localuser",
        "localnetwork",
        "version",
        "tagged",
        "command",
        "exec",
    ];
    NAMES.iter().any(|known| known.eq_ignore_ascii_case(name))
}

fn parse_condition(name: &str, argument: &str) -> Result<MatchCondition> {
    let may_be_empty = matches!(name, "tagged" | "command");
    if argument.starts_with('#') || (argument.is_empty() && !may_be_empty) {
        anyhow::bail!("missing argument for '{name}'");
    }
    let patterns = || match argument {
        "" => Vec::new(),
        _ => argument.split(',').map(str::to_string).collect(),
    };
    Ok(match name {
        "host" => MatchCondition::Host(patterns()),
        "originalhost" => MatchCondition::OriginalHost(patterns()),
        "user" => MatchCondition::User(patterns()),
        "localuser" => MatchCondition::LocalUser(patterns()),
        "localnetwork" => MatchCondition::LocalNetwork(network::parse_list(argument)?),
        "version" => MatchCondition::Version(patterns()),
        "tagged" => MatchCondition::Tagged(patterns()),
        "command" => MatchCondition::Command(patterns()),
        "sessiontype" => MatchCondition::SessionType(patterns()),
        "exec" => {
            check_command(argument)?;
            MatchCondition::Exec(argument.to_string())
        }
        _ => anyhow::bail!("Unknown Match condition '{name}'"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTEXT: MatchContext<'static> = MatchContext {
        host: "web.example.com",
        original_host: "web",
        user: "admin",
        tag: "",
        command: "",
        session_type: "shell",
        final_pass: false,
    };

    fn parse(line: &str) -> Result<Vec<MatchCondition>> {
        MatchCondition::parse_match_line(line, 1)
    }

    fn matches(line: &str, context: &MatchContext<'_>) -> bool {
        matches_all(&parse(line).unwrap(), context, |command| {
            Ok(command == "true")
        })
        .unwrap()
    }

    #[test]
    fn lines_are_parsed_as_in_openssh() {
        let patterns = |list: &[&str]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
        for (line, expected) in [
            (
                "Match host *.example.com,!db* user admin",
                vec![
                    MatchCondition::Host(patterns(&["*.example.com", "!db*"])),
                    MatchCondition::User(patterns(&["admin"])),
                ],
            ),
            ("Match all\t# comment", vec![MatchCondition::All]),
            ("Match all \"# comment\" x", vec![MatchCondition::All]),
            ("Match all \"\"", vec![MatchCondition::All]),
            (
                "Match final all",
                vec![MatchCondition::Final, MatchCondition::All],
            ),
            (
                "Match canonical !all",
                vec![
                    MatchCondition::Canonical,
                    MatchCondition::Negated(Box::new(MatchCondition::All)),
                ],
            ),
            (
                "Match exec=\"test x = x\" \"#x\" y",
                vec![MatchCondition::Exec("test x = x".into())],
            ),
            ("Match tagged \"\"", vec![MatchCondition::Tagged(vec![])]),
            ("Match command=", vec![MatchCondition::Command(vec![])]),
            (
                "Match tagged a,",
                vec![MatchCondition::Tagged(patterns(&["a", ""]))],
            ),
            // The next word is the argument, whatever it is.
            (
                "Match user host",
                vec![MatchCondition::User(patterns(&["host"]))],
            ),
        ] {
            assert_eq!(parse(line).unwrap(), expected, "{line}");
        }
        for line in [
            "Match",
            "Match # x",
            "Match \"#x\" host a",
            "Match host",
            "Match host=",
            "Match host \"\"",
            "Match host \"#a\"",
            "Match host a b",
            "Match tagged",
            "Match sessiontype=shell",
            "Match final=1",
            "Match bogus a",
            "Match ! host a",
            "Match all all",
            "Match all host a",
            "Match all \"\" x",
            "Match host a user b all",
            "Match final canonical all",
            "Match localnetwork 10/8",
            "Match host a localnetwork !10.0.0.0/8",
            "Match exec \"test %q\"",
            "Match host a exec \"test %\"",
        ] {
            assert!(parse(line).is_err(), "{line}");
        }
    }

    #[test]
    fn criteria_compare_the_values_of_the_host() {
        for (line, expected) in [
            ("Match host *.EXAMPLE.com", true),
            ("Match host web", false),
            ("Match originalhost WEB", true),
            ("Match user admin,root", true),
            ("Match user ADMIN", false),
            ("Match !user root", true),
            ("Match user *,!admin", false),
            ("Match user ,", false),
            ("Match localuser *", true),
            ("Match version OpenSSH_10.3*", true),
            ("Match version OpenSSH_9*", false),
            ("Match localnetwork 192.0.2.0/24", false),
            ("Match !localnetwork 192.0.2.0/24", true),
            ("Match tagged \"\"", true),
            ("Match tagged *", false),
            ("Match command \"\"", true),
            ("Match command *", false),
            ("Match sessiontype shell,exec", true),
            ("Match sessiontype none", false),
            ("Match all", true),
            ("Match !all", false),
            ("Match user admin all", true),
            ("Match user root all", false),
            ("Match final", false),
            ("Match !final", true),
            ("Match exec true", true),
            ("Match !exec true", false),
            ("Match exec other", false),
        ] {
            assert_eq!(matches(line, &CONTEXT), expected, "{line}");
        }
        let other = MatchContext {
            tag: "work",
            command: "uname -a",
            session_type: "exec",
            final_pass: true,
            ..CONTEXT
        };
        for (line, expected) in [
            ("Match tagged \"\"", false),
            ("Match tagged home,w*", true),
            ("Match command \"\"", false),
            ("Match command \"uname *\"", true),
            ("Match command uname", false),
            ("Match sessiontype exec", true),
            ("Match final", true),
            ("Match canonical", true),
            ("Match !canonical", false),
        ] {
            assert_eq!(matches(line, &other), expected, "{line}");
        }
    }

    #[test]
    fn a_command_runs_only_if_the_criteria_before_it_match() {
        for (line, runs) in [
            ("Match user root exec x", 0),
            ("Match exec x user root", 1),
            ("Match user admin exec x exec y", 1),
        ] {
            let mut count = 0;
            let result = matches_all(&parse(line).unwrap(), &CONTEXT, |_| {
                count += 1;
                Ok(false)
            });
            assert!(!result.unwrap(), "{line}");
            assert_eq!(count, runs, "{line}");
        }
        let conditions = parse("Match !exec x").unwrap();
        assert!(matches_all(&conditions, &CONTEXT, |_| anyhow::bail!("failed")).is_err());
    }

    #[test]
    fn only_a_positive_final_requests_the_final_pass() {
        for (line, expected) in [
            ("Match host x final", true),
            ("Match !final", false),
            ("Match canonical", false),
        ] {
            assert_eq!(requests_final_pass(&parse(line).unwrap()), expected);
        }
    }
}
