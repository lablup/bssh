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

//! Output mode configuration for multi-node command execution.
//!
//! This module defines how command output should be displayed or saved:
//! - Normal: Traditional batch mode (show all output after completion)
//! - Stream: Real-time streaming with [node] prefixes
//! - File: Save per-node output to separate files

use std::borrow::Cow;
use std::path::PathBuf;

use crate::node::Node;
use crate::ssh::ssh_config::diagnostic::escape_field;

/// Output mode for command execution
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum OutputMode {
    /// Normal batch mode - show output after all nodes complete
    ///
    /// This is the default behavior, compatible with existing functionality.
    /// All output is collected and displayed together after execution completes.
    #[default]
    Normal,

    /// Stream mode - real-time output with [node] prefixes
    ///
    /// Each line of output is prefixed with [hostname] and displayed
    /// in real-time as it arrives. This allows monitoring long-running
    /// commands across multiple nodes.
    /// The bool indicates whether to disable the prefix (no_prefix option).
    Stream { no_prefix: bool },

    /// The output of pdsh: as [`Self::Stream`], but with `host: ` as the prefix
    /// and without a header and a summary.
    Pdsh { no_prefix: bool },

    /// Byte-transparent streaming for a single SSH-compatible destination.
    /// Chunks are written unchanged without prefixes or newline synthesis.
    RawStream,

    /// File mode - save per-node output to separate files
    ///
    /// Each node's output is saved to a separate file in the specified
    /// directory. Files are named with hostname and timestamp.
    /// `no_prefix` has no effect, because no status message has a prefix.
    File { path: PathBuf, no_prefix: bool },

    /// TUI mode - interactive terminal UI with multiple view modes
    ///
    /// Provides an interactive ratatui-based terminal UI for real-time
    /// monitoring of multiple nodes. Supports summary, detail, split, and
    /// diff view modes with keyboard navigation.
    Tui,
}

impl OutputMode {
    /// Create output mode from CLI arguments
    ///
    /// Priority:
    /// 1. --output-dir (File mode)
    /// 2. --stream (Stream mode)
    /// 3. Auto-detect TUI if TTY and no explicit mode
    /// 4. Default (Normal mode)
    pub fn from_args(stream: bool, output_dir: Option<PathBuf>) -> Self {
        Self::from_args_with_no_prefix(stream, output_dir, false)
    }

    /// Create output mode from CLI arguments with no_prefix option
    ///
    /// Priority:
    /// 1. --output-dir (File mode)
    /// 2. --stream (Stream mode)
    /// 3. Auto-detect TUI if TTY and no explicit mode
    /// 4. Default (Normal mode)
    pub fn from_args_with_no_prefix(
        stream: bool,
        output_dir: Option<PathBuf>,
        no_prefix: bool,
    ) -> Self {
        if let Some(dir) = output_dir {
            OutputMode::File {
                path: dir,
                no_prefix,
            }
        } else if stream {
            OutputMode::Stream { no_prefix }
        } else if is_tty() {
            // Auto-enable TUI mode for interactive terminals
            OutputMode::Tui
        } else {
            OutputMode::Normal
        }
    }

    /// Create output mode with explicit TUI disable option
    ///
    /// Used when --no-tui or similar flags are present
    pub fn from_args_explicit(stream: bool, output_dir: Option<PathBuf>, enable_tui: bool) -> Self {
        Self::from_args_explicit_with_no_prefix(stream, output_dir, enable_tui, false)
    }

    /// Create output mode with explicit TUI disable option and no_prefix
    ///
    /// Used when --no-tui or similar flags are present
    pub fn from_args_explicit_with_no_prefix(
        stream: bool,
        output_dir: Option<PathBuf>,
        enable_tui: bool,
        no_prefix: bool,
    ) -> Self {
        if let Some(dir) = output_dir {
            OutputMode::File {
                path: dir,
                no_prefix,
            }
        } else if stream {
            OutputMode::Stream { no_prefix }
        } else if enable_tui && is_tty() {
            OutputMode::Tui
        } else {
            OutputMode::Normal
        }
    }

    /// Create byte-transparent streaming mode for SSH compatibility.
    pub fn raw_stream() -> Self {
        OutputMode::RawStream
    }

    /// Check if this is normal mode
    pub fn is_normal(&self) -> bool {
        matches!(self, OutputMode::Normal)
    }

    /// Check if this is stream mode
    pub fn is_stream(&self) -> bool {
        matches!(
            self,
            OutputMode::Stream { .. } | OutputMode::Pdsh { .. } | OutputMode::RawStream
        )
    }

    /// Check if this is file mode
    pub fn is_file(&self) -> bool {
        matches!(self, OutputMode::File { .. })
    }

    /// Check if this is TUI mode
    pub fn is_tui(&self) -> bool {
        matches!(self, OutputMode::Tui)
    }

    /// Get output directory if in file mode
    pub fn output_dir(&self) -> Option<&PathBuf> {
        match self {
            OutputMode::File { path, .. } => Some(path),
            _ => None,
        }
    }

    /// Check if prefix is disabled for this output mode
    pub fn is_no_prefix(&self) -> bool {
        match self {
            OutputMode::Stream { no_prefix } | OutputMode::Pdsh { no_prefix } => *no_prefix,
            OutputMode::File { no_prefix, .. } => *no_prefix,
            OutputMode::RawStream => true,
            _ => false,
        }
    }

    /// Check if this prints as pdsh does.
    pub fn is_pdsh(&self) -> bool {
        matches!(self, OutputMode::Pdsh { .. })
    }

    /// How a mode that prints the output as it arrives shows a line.
    pub(crate) fn line_style(&self) -> LineStyle {
        match self {
            Self::RawStream => LineStyle::Raw,
            Self::Pdsh { no_prefix } => LineStyle::Pdsh {
                no_prefix: *no_prefix,
            },
            _ if self.is_no_prefix() => LineStyle::Plain,
            _ => LineStyle::Prefixed,
        }
    }

    /// Check whether stream chunks must be emitted byte-for-byte.
    pub fn is_raw_stream(&self) -> bool {
        matches!(self, OutputMode::RawStream)
    }
}

/// How the output of a host is shown while it arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LineStyle {
    /// Unchanged, not by lines.
    Raw,
    /// `[host] line`
    Prefixed,
    Plain,
    /// `host: line`, and messages in the form of pdsh.
    Pdsh {
        no_prefix: bool,
    },
}

impl LineStyle {
    /// What to call the host. As in pdsh, it is the host as given, without its
    /// user, and other programs that read the output rely on it.
    pub(crate) fn name(self, node: &Node) -> Cow<'_, str> {
        match self {
            Self::Pdsh { .. } => escape_field(node.name_in_pdsh_mode()),
            _ => node.label().into(),
        }
    }

    pub(crate) fn prefix(self, node: &Node) -> String {
        let host = self.name(node);
        match self {
            Self::Prefixed => format!("[{host}] "),
            Self::Pdsh { no_prefix: false } => format!("{host}: "),
            Self::Raw | Self::Plain | Self::Pdsh { no_prefix: true } => String::new(),
        }
    }
}

/// How pdsh starts its messages.
pub(super) fn pdsh_name() -> String {
    let host = whoami::hostname().unwrap_or_else(|_| "localhost".to_string());
    format!("pdsh@{}", host.split('.').next().unwrap_or_default())
}

/// Check if stdout is a TTY
///
/// This is used to automatically disable fancy output modes when
/// output is being piped or redirected, or when running in CI environments.
pub fn is_tty() -> bool {
    use std::io::IsTerminal;

    // Check if stdout is a terminal
    let is_terminal = std::io::stdout().is_terminal();

    // Check if we're in CI environment
    let is_ci = std::env::var("CI").is_ok()
        || std::env::var("GITHUB_ACTIONS").is_ok()
        || std::env::var("GITLAB_CI").is_ok()
        || std::env::var("JENKINS_URL").is_ok()
        || std::env::var("TRAVIS").is_ok();

    is_terminal && !is_ci
}

/// Check if colors should be enabled
///
/// Colors are enabled when:
/// - Output is a TTY
/// - NO_COLOR environment variable is not set
/// - TERM is not "dumb"
pub fn should_use_colors() -> bool {
    if !is_tty() {
        return false;
    }

    // Check NO_COLOR convention
    if std::env::var("NO_COLOR").is_ok() {
        return false;
    }

    // Check TERM
    if let Ok(term) = std::env::var("TERM")
        && term == "dumb"
    {
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_output_mode_from_args() {
        // Default is Normal
        let mode = OutputMode::from_args(false, None);
        assert!(mode.is_normal());

        // Stream mode
        let mode = OutputMode::from_args(true, None);
        assert!(mode.is_stream());

        // File mode takes precedence
        let dir = PathBuf::from("/tmp/output");
        let mode = OutputMode::from_args(true, Some(dir.clone()));
        assert!(mode.is_file());
        assert_eq!(mode.output_dir(), Some(&dir));
    }

    #[test]
    fn test_output_mode_checks() {
        let normal = OutputMode::Normal;
        assert!(normal.is_normal());
        assert!(!normal.is_stream());
        assert!(!normal.is_file());

        let stream = OutputMode::Stream { no_prefix: false };
        assert!(!stream.is_normal());
        assert!(stream.is_stream());
        assert!(!stream.is_file());

        let file = OutputMode::File {
            path: PathBuf::from("/tmp"),
            no_prefix: false,
        };
        assert!(!file.is_normal());
        assert!(!file.is_stream());
        assert!(file.is_file());
    }

    #[test]
    fn test_default_output_mode() {
        let mode = OutputMode::default();
        assert!(mode.is_normal());
    }

    #[test]
    fn test_no_prefix_option() {
        // Stream mode with no_prefix
        let mode = OutputMode::from_args_with_no_prefix(true, None, true);
        assert!(mode.is_stream());
        assert!(mode.is_no_prefix());

        // Stream mode without no_prefix
        let mode = OutputMode::from_args_with_no_prefix(true, None, false);
        assert!(mode.is_stream());
        assert!(!mode.is_no_prefix());

        // File mode with no_prefix
        let dir = PathBuf::from("/tmp/output");
        let mode = OutputMode::from_args_with_no_prefix(false, Some(dir.clone()), true);
        assert!(mode.is_file());
        assert!(mode.is_no_prefix());
        assert_eq!(mode.output_dir(), Some(&dir));

        // Normal mode (no_prefix doesn't apply)
        let mode = OutputMode::Normal;
        assert!(!mode.is_no_prefix());
    }
}
