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

use crate::ui::tui::log_buffer::LogBuffer;
use crate::ui::tui::log_layer::TuiLogLayer;
use crate::ui::{OutputStream, colors_enabled};
use crate::utils::diagnostics::{self, DiagnosticMakeWriter};
use std::fmt;
use std::io::IsTerminal;
use std::sync::{Arc, Mutex, OnceLock};
use tracing::field::{Field, Visit};
use tracing_subscriber::field::{RecordFields, VisitOutput as _};
use tracing_subscriber::fmt::FormatFields;
use tracing_subscriber::fmt::format::{DefaultVisitor, Writer};
use tracing_subscriber::{EnvFilter, prelude::*};

/// Global log buffer for TUI mode
static LOG_BUFFER: OnceLock<Arc<Mutex<LogBuffer>>> = OnceLock::new();

/// Formats the values of an event as `tracing_subscriber` does. They may come
/// from a server or a client, so control characters are escaped, and the lines
/// after the first are indented, so that none looks like another event.
#[derive(Default)]
struct PrintableFields;

impl<'writer> FormatFields<'writer> for PrintableFields {
    fn format_fields<R: RecordFields>(&self, writer: Writer<'writer>, fields: R) -> fmt::Result {
        let mut visitor = PrintableValues(DefaultVisitor::new(writer, true));
        fields.record(&mut visitor);
        visitor.0.finish()
    }
}

struct PrintableValues<'writer>(DefaultVisitor<'writer>);

impl PrintableValues<'_> {
    fn record(&mut self, field: &Field, value: &str) {
        let value = diagnostics::printable(value).replace('\n', "\n    ");
        self.0.record_debug(field, &format_args!("{value}"));
    }
}

impl Visit for PrintableValues<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.record(field, &format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.record(field, value);
        } else {
            self.record_debug(field, &value);
        }
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        let causes = std::iter::successors(Some(value), |error| error.source());
        let causes: Vec<_> = causes.map(ToString::to_string).collect();
        self.record(field, &causes.join(": "));
    }
}

/// Create an environment filter based on verbosity level
pub fn create_env_filter(verbosity: u8) -> EnvFilter {
    if std::env::var("RUST_LOG").is_ok() {
        // Use RUST_LOG if set (allows debugging russh and other dependencies)
        EnvFilter::from_default_env()
    } else {
        // Fall back to verbosity-based filter
        match verbosity {
            0 => EnvFilter::new("bssh=warn"),
            1 => EnvFilter::new("bssh=info"),
            // -vv: Include russh debug logs for SSH troubleshooting
            2 => EnvFilter::new("bssh=debug,russh=debug"),
            // -vvv: Full trace including all dependencies
            _ => EnvFilter::new("bssh=trace,russh=trace,russh_sftp=debug"),
        }
    }
}

/// Check if TUI mode is likely to be used
///
/// TUI is used when:
/// - stdout is a TTY (interactive terminal)
/// - CI environment variable is not set
fn is_tui_likely() -> bool {
    // Check if stdout is a TTY
    let is_tty = std::io::stdout().is_terminal();

    // Check if we're in a CI environment
    let in_ci = std::env::var("CI").is_ok();

    is_tty && !in_ci
}

/// Initialize logging with TUI support
///
/// Automatically detects whether TUI mode is likely and sets up appropriate logging:
/// - TUI mode: Uses TuiLogLayer to capture logs in a buffer (prevents screen corruption)
/// - Non-TUI mode: Uses standard fmt layer for console output
///
/// Returns the shared log buffer (may be empty if TUI is not used).
pub fn init_logging(verbosity: u8) -> Arc<Mutex<LogBuffer>> {
    let log_buffer = Arc::new(Mutex::new(LogBuffer::default()));
    let _ = LOG_BUFFER.set(Arc::clone(&log_buffer));

    let filter = create_env_filter(verbosity);

    if diagnostics::has_log_file() {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(true)
            .with_ansi(false)
            .fmt_fields(PrintableFields)
            .with_writer(DiagnosticMakeWriter)
            .init();
    } else if is_tui_likely() {
        // TUI mode: use TuiLogLayer to capture logs in buffer
        let tui_layer = TuiLogLayer::new(Arc::clone(&log_buffer));

        tracing_subscriber::registry()
            .with(filter)
            .with(tui_layer)
            .init();
    } else {
        // Non-TUI mode: use standard fmt layer for console output
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(true)
            .with_ansi(colors_enabled(OutputStream::Stderr))
            .fmt_fields(PrintableFields)
            .with_writer(DiagnosticMakeWriter)
            .init();
    }

    log_buffer
}

/// Initialize logging for console output only (non-TUI mode)
///
/// Use this when you know TUI will not be used (e.g., stream mode, file output).
pub fn init_logging_console_only(verbosity: u8) {
    let filter = create_env_filter(verbosity);

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_ansi(colors_enabled(OutputStream::Stderr))
        .fmt_fields(PrintableFields)
        .with_writer(DiagnosticMakeWriter)
        .init();
}

/// Initialize logging for TUI mode only
///
/// Use this when you know TUI will be used.
/// Returns the shared log buffer for TUI display.
pub fn init_logging_tui_only(verbosity: u8) -> Arc<Mutex<LogBuffer>> {
    let log_buffer = Arc::new(Mutex::new(LogBuffer::default()));
    let _ = LOG_BUFFER.set(Arc::clone(&log_buffer));

    let filter = create_env_filter(verbosity);
    let tui_layer = TuiLogLayer::new(Arc::clone(&log_buffer));

    tracing_subscriber::registry()
        .with(filter)
        .with(tui_layer)
        .init();

    log_buffer
}

/// Get the global log buffer
///
/// Returns the shared log buffer if logging has been initialized.
pub fn get_log_buffer() -> Option<Arc<Mutex<LogBuffer>>> {
    LOG_BUFFER.get().cloned()
}

// Stub functions for compatibility (no-op in non-reload mode)
pub fn disable_fmt_logging() {
    // No-op: fmt layer cannot be disabled without reload feature
    // In TUI mode, we initialize with TuiLogLayer only, so no fmt output
}

pub fn enable_fmt_logging() {
    // No-op: fmt layer cannot be re-enabled without reload feature
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_env_filter() {
        // Test verbosity levels create valid filters
        let _ = create_env_filter(0);
        let _ = create_env_filter(1);
        let _ = create_env_filter(2);
        let _ = create_env_filter(3);
    }
    #[test]
    fn values_of_an_event_cannot_control_the_terminal() {
        #[derive(Clone, Default)]
        struct Log(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .fmt_fields(PrintableFields)
            .with_writer(move || writer.clone())
            .finish();
        let value = "one\n2026-01-01 INFO two\rthree\u{1b}[2J";
        let error = std::io::Error::other(value);
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(user = %value, "Login");
            tracing::warn!(value, "Login");
            tracing::warn!("Login of {value}");
            tracing::warn!(error = &error as &dyn std::error::Error, "Login");
            tracing::info_span!("session", user = %value).in_scope(|| tracing::warn!("Login"));
        });
        let shown = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        let expected = "one\n    2026-01-01 INFO two\\rthree\\u{1b}[2J";
        assert_eq!(shown.matches(expected).count(), 4, "{shown}");
        assert!(shown.contains("value=\"one\\n2026"), "{shown}");
        assert!(
            !shown.replace('\n', "").contains(char::is_control),
            "{shown}"
        );
        let events = shown.lines().filter(|line| !line.starts_with(' '));
        assert_eq!(events.count(), 5, "{shown}");
    }
}
