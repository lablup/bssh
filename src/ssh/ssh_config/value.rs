// Copyright 2025 Lablup Inc. and Jeongkyu Shin
// Licensed under the Apache License, Version 2.0.

//! OpenSSH-compatible configuration argument lexing and serialization.

use anyhow::Result;

/// The keyword of a configuration line in lower case, and what follows it.
///
/// This is the only place that decides where a keyword ends, so that no part of
/// the parser takes a line for something else than another part. It follows
/// `strdelim` of OpenSSH: any whitespace ends a keyword, one `=` may stand
/// between keyword and value, an `=` before the keyword is skipped, and the
/// keyword may be in double quotes. Other quotes stay in the keyword, and the
/// parser refuses that.
pub(crate) fn split_keyword(line: &str) -> (String, &str) {
    let (keyword, value) = split_at_delimiter(line.trim());
    if keyword.is_empty() {
        split_at_delimiter(value)
    } else {
        (keyword, value)
    }
}

fn split_at_delimiter(line: &str) -> (String, &str) {
    let is_delimiter = |ch: char| ch.is_whitespace() || matches!(ch, '=' | '"');
    let Some((start, rest)) = line
        .find(is_delimiter)
        .map(|index| (&line[..index], &line[index..]))
    else {
        return (line.to_ascii_lowercase(), "");
    };
    if let Some(quoted) = rest.strip_prefix('"') {
        return match quoted.split_once('"') {
            Some((keyword, value)) if start.is_empty() => {
                (keyword.to_ascii_lowercase(), value.trim_start())
            }
            _ => (line.to_ascii_lowercase(), ""),
        };
    }
    let value = rest.trim_start();
    let value = value.strip_prefix('=').map_or(value, str::trim_start);
    (start.to_ascii_lowercase(), value)
}

pub(super) fn tokenize(input: &str, line_number: usize) -> Result<Vec<String>> {
    let chars = input.chars().collect::<Vec<_>>();
    let mut result = Vec::new();
    let mut index = 0usize;
    while index < chars.len() {
        while index < chars.len() && matches!(chars[index], ' ' | '\t') {
            index += 1;
        }
        if index == chars.len() || chars[index] == '#' {
            break;
        }

        let mut value = String::new();
        let mut quote = None;
        while index < chars.len() {
            let ch = chars[index];
            if ch == '\\' {
                let next = chars.get(index + 1).copied();
                if next.is_some_and(|next| {
                    matches!(next, '\\' | '\'' | '"') || (quote.is_none() && next == ' ')
                }) {
                    index += 1;
                    value.push(chars[index]);
                } else {
                    value.push(ch);
                }
            } else if quote.is_none() && matches!(ch, '\'' | '"') {
                quote = Some(ch);
            } else if quote == Some(ch) {
                quote = None;
            } else if quote.is_none() && matches!(ch, ' ' | '\t') {
                break;
            } else {
                value.push(ch);
            }
            index += 1;
        }
        if quote.is_some() {
            anyhow::bail!("Invalid quotes at line {line_number}");
        }
        result.push(value);
    }
    Ok(result)
}

pub(crate) fn encode(value: &str) -> Result<String> {
    if value.chars().any(|ch| matches!(ch, '\0' | '\r' | '\n')) {
        anyhow::bail!("Resolved SSH configuration contains an unsafe value");
    }
    let needs_quotes = value.is_empty()
        || value
            .chars()
            .any(|ch| matches!(ch, ' ' | '\t' | '#' | '\\' | '\'' | '"'));
    if !needs_quotes {
        return Ok(value.to_string());
    }
    let mut encoded = String::with_capacity(value.len() + 2);
    encoded.push('"');
    for ch in value.chars() {
        if matches!(ch, '\\' | '\'' | '"') {
            encoded.push('\\');
        }
        encoded.push(ch);
    }
    encoded.push('"');
    Ok(encoded)
}

/// Whether the value of `keyword` is the rest of the line, with its quotes and
/// `#` characters.
pub(crate) fn takes_command_line(keyword: &str) -> bool {
    matches!(
        keyword,
        "proxycommand" | "localcommand" | "remotecommand" | "knownhostscommand"
    )
}

#[cfg(test)]
mod tests {
    use super::{encode, split_keyword, tokenize};

    #[test]
    fn a_keyword_ends_where_openssh_ends_it() {
        for line in [
            "Host a b",
            "HOST\ta b",
            " host  \t a b ",
            "Host=a b",
            "Host = a b",
            "Host\t=\ta b",
            "Host =a b",
            "=Host a b",
            "\"Host\" a b",
            "\"Host\"a b",
            "Host\ra b",
            "Host\x0ca b",
            "Host\u{a0}a b",
            "\tHost a b\r",
        ] {
            assert_eq!(split_keyword(line), ("host".into(), "a b"), "{line:?}");
        }
        for (line, keyword, value) in [
            ("", "", ""),
            ("=", "", ""),
            ("Host", "host", ""),
            ("Host==a", "host", "=a"),
            ("\"Host\" = a", "host", "= a"),
            ("HostName a", "hostname", "a"),
            ("Host:a b", "host:a", "b"),
            ("\u{feff}Host a", "\u{feff}host", "a"),
            ("\"Host a", "\"host a", ""),
            ("Host\"a\" b", "host\"a\" b", ""),
            ("Host \"a b\" 'c'", "host", "\"a b\" 'c'"),
        ] {
            assert_eq!(split_keyword(line), (keyword.into(), value), "{line:?}");
        }
    }

    #[test]
    fn matches_openssh_quote_escape_and_comment_rules() {
        assert_eq!(
            tokenize(
                r#"one "two three" 'four' five\ six seven\#eight # comment"#,
                1
            )
            .unwrap(),
            ["one", "two three", "four", "five six", r"seven\#eight"]
        );
        assert!(tokenize("'unterminated", 1).is_err());
    }

    #[test]
    fn encoded_values_round_trip_without_losing_boundaries() {
        for value in [
            "",
            "/tmp/a b",
            "a\tb",
            "a#b",
            "#",
            r#"a\"b'c"#,
            r"unknown\qescape",
        ] {
            let encoded = encode(value).unwrap();
            assert_eq!(tokenize(&encoded, 1).unwrap(), [value]);
        }
    }
}
