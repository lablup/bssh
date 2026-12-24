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

//! Progress parsing utilities for detecting progress indicators in command output.
//!
//! This module provides heuristics to parse progress information from command output,
//! detecting patterns like "78%", "23/100", or common progress bar formats.

use crate::ui::truncate;
use regex::Regex;
use std::sync::LazyLock;

/// Matches percentage patterns like "78%", "100.0%"
static PERCENT_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\d+(?:\.\d+)?)\s*%").unwrap());

/// Matches fraction patterns like "23/100", "45/50"
static FRACTION_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\d+)\s*/\s*(\d+)").unwrap());

/// Matches apt/dpkg progress patterns like "Reading package lists... 78%"
static APT_PROGRESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:Reading|Building|Preparing|Unpacking|Setting up|Processing).*?(\d+)%").unwrap()
});

/// Parse progress from a text string
///
/// Returns progress as a percentage (0.0 to 100.0) or None if no progress detected.
///
/// # Safety
///
/// This function is safe from ReDoS attacks because:
/// - All regex patterns are pre-compiled with LazyLock
/// - Patterns have no catastrophic backtracking (no nested quantifiers)
/// - Input is limited to reasonable line lengths
///
/// # Examples
///
/// ```
/// use bssh::ui::tui::progress::parse_progress;
///
/// assert_eq!(parse_progress("Downloading: 78%"), Some(78.0));
/// assert_eq!(parse_progress("Progress: 45/100"), Some(45.0));
/// assert_eq!(parse_progress("No progress here"), None);
/// ```
pub fn parse_progress(text: &str) -> Option<f32> {
    // Limit input length to prevent potential DoS
    // (though our regex patterns are safe, this is defense in depth)
    const MAX_LINE_LENGTH: usize = 1000;
    if text.len() > MAX_LINE_LENGTH {
        return None;
    }
    // Try apt-specific pattern first (more specific)
    if let Some(cap) = APT_PROGRESS.captures(text)
        && let Ok(percent) = cap[1].parse::<f32>()
    {
        return Some(percent.min(100.0));
    }

    // Try general percent pattern: "78%"
    if let Some(cap) = PERCENT_PATTERN.captures(text)
        && let Ok(percent) = cap[1].parse::<f32>()
    {
        return Some(percent.min(100.0));
    }

    // Try fraction pattern: "23/100"
    if let Some(cap) = FRACTION_PATTERN.captures(text)
        && let (Ok(current), Ok(total)) = (cap[1].parse::<f32>(), cap[2].parse::<f32>())
        && total > 0.0
    {
        return Some((current / total * 100.0).min(100.0));
    }

    None
}

/// The end of `output`, as much as the last lines take that are looked at here.
///
/// The summary does this for every host at each redraw, and a buffer has up to
/// 10 MB.
fn end_of(output: &[u8]) -> std::borrow::Cow<'_, str> {
    const MAX_END: usize = 64 * 1024;

    let end = match output.len().checked_sub(MAX_END) {
        None | Some(0) => output,
        // The first line is not complete.
        Some(start) => {
            let end = &output[start..];
            let first = end.iter().position(|byte| *byte == b'\n');
            &end[first.map_or(end.len(), |index| index + 1)..]
        }
    };
    String::from_utf8_lossy(end)
}

/// Parse progress from command output buffer
///
/// Looks for progress in the last few lines of output (most recent progress is usually
/// at the end). Returns the highest progress value found, or None if no progress detected.
///
/// # Examples
///
/// ```
/// use bssh::ui::tui::progress::parse_progress_from_output;
///
/// let output = b"Starting...\nDownloading: 50%\nDownloading: 75%\nDone";
/// assert_eq!(parse_progress_from_output(output), Some(75.0));
/// ```
pub fn parse_progress_from_output(output: &[u8]) -> Option<f32> {
    let text = end_of(output);

    // Look for progress in last 20 lines (performance optimization)
    // Take the maximum progress value found
    text.lines()
        .rev()
        .take(20)
        .filter_map(parse_progress)
        .max_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal))
}

/// Extract a human-readable status message from the last few lines of output
///
/// This tries to find meaningful status text near progress indicators,
/// like "Unpacking packages..." or "Configuring postgresql..."
pub fn extract_status_message(output: &[u8]) -> Option<String> {
    let text = end_of(output);

    // Look for the last non-empty line that contains useful info
    text.lines()
        .rev()
        .take(10)
        .find(|line| {
            let line = line.trim();
            !line.is_empty() && line.len() < 100 // Reasonable length for status
        })
        .map(|line| truncate(line.trim(), 80))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_percent() {
        assert_eq!(parse_progress("Progress: 78%"), Some(78.0));
        assert_eq!(parse_progress("100%"), Some(100.0));
        assert_eq!(parse_progress("50.5%"), Some(50.5));
        assert_eq!(parse_progress("  25 %  "), Some(25.0));
    }

    #[test]
    fn test_parse_fraction() {
        assert_eq!(parse_progress("23/100"), Some(23.0));
        assert_eq!(parse_progress("45 / 50"), Some(90.0));
        assert_eq!(parse_progress("1/2"), Some(50.0));
    }

    #[test]
    fn test_parse_apt_progress() {
        assert_eq!(parse_progress("Reading package lists... 78%"), Some(78.0));
        assert_eq!(
            parse_progress("Building dependency tree... 50%"),
            Some(50.0)
        );
        assert_eq!(parse_progress("Unpacking postgresql... 95%"), Some(95.0));
    }

    #[test]
    fn test_parse_no_progress() {
        assert_eq!(parse_progress("No progress here"), None);
        assert_eq!(parse_progress("Starting..."), None);
        assert_eq!(parse_progress(""), None);
    }

    #[test]
    fn only_the_end_of_a_large_output_is_read() {
        let long = "x".repeat(200_000);
        for (output, progress, message) in [
            (format!("{long}\nstep 50%\n"), Some(50.0), Some("step 50%")),
            // The start of the last line is far away, and it may say anything.
            (format!("step 50%\n{long}10%"), None, None),
            (format!("a 7%\n{}", "\n".repeat(9)), Some(7.0), Some("a 7%")),
        ] {
            assert_eq!(parse_progress_from_output(output.as_bytes()), progress);
            let found = extract_status_message(output.as_bytes());
            assert_eq!(found.as_deref(), message);
        }
    }

    #[test]
    fn test_parse_progress_from_output() {
        let output = b"Starting...\nDownloading: 50%\nDownloading: 75%\nDone";
        assert_eq!(parse_progress_from_output(output), Some(75.0));

        let no_progress = b"Just some text\nNo progress here";
        assert_eq!(parse_progress_from_output(no_progress), None);
    }

    #[test]
    fn test_parse_multiple_progress() {
        // Should return the highest value
        let output = b"Step 1: 25%\nStep 2: 50%\nStep 3: 75%\nStep 4: 60%";
        assert_eq!(parse_progress_from_output(output), Some(75.0));
    }

    /// Used to end the program with a panic.
    #[test]
    fn a_status_is_not_cut_through_a_character() {
        for start in ["", "x", "xx"] {
            let line = format!("{start}{}", "\u{d55c}".repeat(30));
            let status = extract_status_message(line.as_bytes()).unwrap();
            assert!(status.ends_with("\u{d55c}...") && status.len() <= 80);
            let shorter = truncate(&status, 40);
            assert!(shorter.ends_with("\u{d55c}...") && shorter.len() <= 40);
        }
        assert_eq!(truncate("short", 5), "short");
    }

    #[test]
    fn test_extract_status_message() {
        let output = b"Downloading packages...\nUnpacking postgresql-14...";
        assert_eq!(
            extract_status_message(output),
            Some("Unpacking postgresql-14...".to_string())
        );

        let empty = b"";
        assert_eq!(extract_status_message(empty), None);
    }
}
