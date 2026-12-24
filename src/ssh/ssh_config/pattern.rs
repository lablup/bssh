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

/// Check if a hostname matches any of the host patterns
pub(super) fn matches_host_pattern(hostname: &str, patterns: &[String]) -> bool {
    let mut positive_match = false;
    for pattern in patterns {
        if let Some(negated) = pattern.strip_prefix('!') {
            if matches_pattern(hostname, negated) {
                return false;
            }
        } else if matches_pattern(hostname, pattern) {
            positive_match = true;
        }
    }
    positive_match
}

/// Check if a hostname matches a single pattern (supports wildcards)
pub(super) fn matches_pattern(hostname: &str, pattern: &str) -> bool {
    // Handle negation (!)
    if let Some(neg_pattern) = pattern.strip_prefix('!') {
        return !matches_pattern(hostname, neg_pattern);
    }

    // Simple wildcard matching
    if pattern.contains('*') || pattern.contains('?') {
        wildcard_match(hostname, pattern)
    } else {
        // Exact match (case insensitive)
        hostname.eq_ignore_ascii_case(pattern)
    }
}

/// Simple wildcard matching for patterns.
///
/// Only the last `*` is ever tried again, so the time does not grow
/// exponentially with the number of `*`.
pub(super) fn wildcard_match(text: &str, pattern: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();
    let (mut text_index, mut pattern_index) = (0, 0);
    // Where to continue in both when the characters after the last `*` differ.
    let mut retry = None;
    while text_index < text.len() {
        match pattern.get(pattern_index) {
            Some('*') => {
                retry = Some((text_index, pattern_index + 1));
                pattern_index += 1;
                continue;
            }
            Some(&ch) if ch == '?' || ch.eq_ignore_ascii_case(&text[text_index]) => {
                text_index += 1;
                pattern_index += 1;
                continue;
            }
            _ => {}
        }
        let Some((start, after_star)) = retry else {
            return false;
        };
        // The `*` takes one more character.
        retry = Some((start + 1, after_star));
        text_index = start + 1;
        pattern_index = after_star;
    }
    pattern[pattern_index..].iter().all(|&ch| ch == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wildcard_matching() {
        assert!(wildcard_match("web1.example.com", "web*.example.com"));
        assert!(wildcard_match("web123.example.com", "web*.example.com"));
        assert!(!wildcard_match("db1.example.com", "web*.example.com"));
        assert!(wildcard_match("test", "?est"));
        assert!(!wildcard_match("testing", "?est"));
        assert!(wildcard_match("anything", "*"));
    }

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
            ("ABC", "*b?", true),
            ("aXbXc", "a*X*c", true),
        ] {
            assert_eq!(wildcard_match(text, pattern), expected, "{text} {pattern}");
        }
        let text = "a".repeat(200);
        assert!(!wildcard_match(&text, &("*a".repeat(60) + "*b")));
    }

    #[test]
    fn test_pattern_matching_with_negation() {
        assert!(matches_pattern("web1.example.com", "web*.example.com"));
        assert!(!matches_pattern("web1.example.com", "!web*.example.com"));
        assert!(matches_pattern("db1.example.com", "!web*.example.com"));
    }

    #[test]
    fn test_host_pattern_matching() {
        let patterns = vec!["web*.example.com".to_string(), "*.test.com".to_string()];
        assert!(matches_host_pattern("web1.example.com", &patterns));
        assert!(matches_host_pattern("api.test.com", &patterns));
        assert!(!matches_host_pattern("db1.example.com", &patterns));
    }
}
