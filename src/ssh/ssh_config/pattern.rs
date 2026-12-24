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

//! Pattern matching utilities for SSH configuration
//!
//! This module provides wildcard pattern matching functionality for SSH host patterns,
//! supporting '*', '?', and negation patterns with '!'.

/// Whether upper and lower case letters are the same.
///
/// OpenSSH ignores the case only for `Match host` and `Match originalhost`.
/// `Host` lines and the other criteria compare the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Case {
    Sensitive,
    Ignored,
}

/// Check if `text` matches a list of patterns, as `match_pattern_list` does. A
/// pattern after `!` that matches decides against the whole list.
pub(super) fn matches_pattern_list(text: &str, patterns: &[String], case: Case) -> bool {
    let mut positive_match = false;
    for pattern in patterns {
        if let Some(negated) = pattern.strip_prefix('!') {
            if wildcard_match(text, negated, case) {
                return false;
            }
        } else {
            positive_match = positive_match || wildcard_match(text, pattern, case);
        }
    }
    positive_match
}

/// Simple wildcard matching for patterns. As in OpenSSH, `?` stands for one byte.
///
/// Only the last `*` is ever tried again, so the time does not grow
/// exponentially with the number of `*`.
fn wildcard_match(text: &str, pattern: &str, case: Case) -> bool {
    let (text, pattern) = (text.as_bytes(), pattern.as_bytes());
    let is_same = |one: u8, other: u8| match case {
        Case::Sensitive => one == other,
        Case::Ignored => one.eq_ignore_ascii_case(&other),
    };
    let (mut text_index, mut pattern_index) = (0, 0);
    // Where to continue in both when the bytes after the last `*` differ.
    let mut retry = None;
    while text_index < text.len() {
        match pattern.get(pattern_index) {
            Some(b'*') => {
                retry = Some((text_index, pattern_index + 1));
                pattern_index += 1;
                continue;
            }
            Some(&byte) if byte == b'?' || is_same(byte, text[text_index]) => {
                text_index += 1;
                pattern_index += 1;
                continue;
            }
            _ => {}
        }
        let Some((start, after_star)) = retry else {
            return false;
        };
        // The `*` takes one more byte.
        retry = Some((start + 1, after_star));
        text_index = start + 1;
        pattern_index = after_star;
    }
    pattern[pattern_index..].iter().all(|&byte| byte == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_match_as_in_openssh_in_a_short_time() {
        for (text, pattern, expected) in [
            ("", "", true),
            ("", "*", true),
            ("", "?", false),
            ("a", "", false),
            ("a", "a*", true),
            ("a", "**", true),
            ("abc", "a*c", true),
            ("abcbc", "a*bc", true),
            ("abcbd", "a*bc", false),
            ("abc", "*b", false),
            ("abc", "?*?", true),
            ("ab", "?*??", false),
            ("aXbXc", "a*X*c", true),
            ("web1.example.com", "web*.example.com", true),
            ("db1.example.com", "web*.example.com", false),
            // One character of two bytes.
            ("\u{e9}", "?", false),
            ("\u{e9}", "??", true),
        ] {
            let found = wildcard_match(text, pattern, Case::Sensitive);
            assert_eq!(found, expected, "{text} {pattern}");
        }
        for (pattern, ignored) in [("*b?", true), ("abc", true), ("abd", false)] {
            assert!(!wildcard_match("ABC", pattern, Case::Sensitive));
            assert_eq!(wildcard_match("ABC", pattern, Case::Ignored), ignored);
        }
        let text = "a".repeat(200);
        let pattern = "*a".repeat(60) + "*b";
        assert!(!wildcard_match(&text, &pattern, Case::Sensitive));
    }

    #[test]
    fn a_negated_pattern_decides_against_the_list() {
        for (list, expected) in [
            (&["web*", "db"][..], true),
            (&["db"], false),
            (&["!web1", "*"], false),
            (&["*", "!web1"], false),
            (&["!db", "*"], true),
            (&["!db"], false),
            (&[], false),
        ] {
            let patterns: Vec<_> = list.iter().map(ToString::to_string).collect();
            let found = matches_pattern_list("web1", &patterns, Case::Sensitive);
            assert_eq!(found, expected, "{list:?}");
        }
    }
}
