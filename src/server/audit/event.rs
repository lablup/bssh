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

//! Audit event types for logging security and operational events.
//!
//! This module defines the core audit event types used throughout the SSH server
//! to track authentication, file operations, and other security-relevant activities.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use super::files::FileEvent;
use crate::ssh::tokio_client::keyboard_interactive::is_deceptive;

/// The most bytes of a name or a reason in a record.
pub(super) const MAX_NAME: usize = 1024;

/// The same for a path, which no system has longer.
const MAX_PATH: usize = 4096;

/// The same for a command.
const MAX_COMMAND: usize = 8192;

/// What a client gave, as text for a record.
///
/// Characters that could look like the end of a record or like another text are
/// written as escapes: `\n`, `\r`, `\t`, `\x1b` for other control
/// characters, `\u{202e}` for characters that are invisible or change the text
/// around them, and `\xff` for bytes that are not UTF-8. A backslash becomes two,
/// so each text belongs to one input only.
///
/// A longer text ends after about `limit` bytes with `\[N more bytes]`, which no
/// input can write.
pub(super) fn text(input: &[u8], limit: usize) -> String {
    let mut text = String::with_capacity(input.len().min(limit));
    let mut used = 0;
    for chunk in input.utf8_chunks() {
        for character in chunk.valid().chars() {
            if text.len() >= limit {
                return cut(text, input.len() - used);
            }
            used += character.len_utf8();
            // Writing to a string has no errors.
            let _ = match character {
                '\\' => text.write_str("\\\\"),
                '\n' => text.write_str("\\n"),
                '\r' => text.write_str("\\r"),
                '\t' => text.write_str("\\t"),
                character if character.is_ascii_control() => {
                    write!(text, "\\x{:02x}", u32::from(character))
                }
                character if character.is_control() || is_unclear(character) => {
                    write!(text, "{}", character.escape_unicode())
                }
                character => text.write_char(character),
            };
        }
        for byte in chunk.invalid() {
            if text.len() >= limit {
                return cut(text, input.len() - used);
            }
            used += 1;
            let _ = write!(text, "\\x{byte:02x}");
        }
    }
    text
}

/// Whether nobody can see what this is. Names in some languages and emoji need
/// joiners and selectors, but a record has to tell two names apart.
fn is_unclear(character: char) -> bool {
    let is_other_space = character.is_whitespace() && character != ' ';
    is_other_space
        || is_deceptive(character)
        || matches!(
            character,
            '\u{34f}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200c}'..='\u{200d}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{ffa0}'
                | '\u{e0080}'..='\u{e0fff}'
        )
}

fn cut(mut text: String, left: usize) -> String {
    let _ = write!(text, "\\[{left} more bytes]");
    text
}

/// Audit event for logging security and operational events.
///
/// Each audit event represents a single discrete action or occurrence
/// that should be tracked for compliance, security monitoring, or debugging.
///
/// The methods that take a text escape it and limit its length, because most of
/// them come from clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Unique event identifier. An event that is sent again after an error has
    /// the same one.
    pub id: String,

    /// Timestamp when the event occurred (serialized as RFC 3339 UTC with `Z`)
    #[serde(with = "super::timestamp")]
    pub timestamp: Timestamp,

    /// Type of event
    pub event_type: EventType,

    /// The connection of this event, or empty if there is none.
    pub session_id: String,

    /// The user of the connection. Before the login, the name that the client
    /// gave, which can be anything.
    pub user: String,

    /// Client IP address (if available)
    pub client_ip: Option<IpAddr>,

    /// File path for file operations, on the host
    pub path: Option<String>,

    /// Destination path for rename/copy operations, or the target of a link
    pub dest_path: Option<String>,

    /// Number of bytes transferred
    pub bytes: Option<u64>,

    /// Result of the operation
    pub result: EventResult,

    /// Why the operation has this result, or more about it
    pub details: Option<String>,

    /// Protocol used (ssh, sftp, scp)
    pub protocol: Option<String>,

    /// How the client logs in
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,

    /// The fingerprint of the key that the client logs in with
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,

    /// The command as the client gave it.
    ///
    /// # Security Warning
    ///
    /// Commands can contain passwords and other secrets of the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,

    /// The exit status of a command or shell
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_status: Option<i32>,

    /// The number of the signal that ended a command or shell
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,

    /// The operation that the filter has decided about
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,

    /// The rule of the filter that has decided
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,

    /// How long the session, command or shell took, in milliseconds
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// Type of audit event.
///
/// This enum categorizes different types of security and operational events
/// that can occur in the SSH server.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    // Authentication events
    /// Successful authentication
    AuthSuccess,
    /// Failed authentication attempt
    AuthFailure,
    /// Authentication rate limited
    AuthRateLimited,

    // Session events
    /// Session started
    SessionStart,
    /// Session ended
    SessionEnd,

    // Command execution
    /// Command started. [`Self::CommandExecuted`] follows at its end.
    CommandStarted,
    /// Command executed, which has ended
    CommandExecuted,
    /// Command blocked by policy
    CommandBlocked,
    /// Shell started, without a command
    ShellStarted,
    /// Shell ended
    ShellEnded,

    // File operations
    /// File opened for reading
    FileOpenRead,
    /// File opened for writing
    FileOpenWrite,
    /// File read operation
    FileRead,
    /// File write operation
    FileWrite,
    /// File closed
    FileClose,
    /// File uploaded
    FileUploaded,
    /// File downloaded
    FileDownloaded,
    /// File deleted
    FileDeleted,
    /// File renamed
    FileRenamed,
    /// Size, permissions, times or owner changed
    AttributesChanged,
    /// Symbolic link created
    LinkCreated,

    // Directory operations
    /// Directory created
    DirectoryCreated,
    /// Directory deleted
    DirectoryDeleted,
    /// Directory listed
    DirectoryListed,

    // Filter events
    /// Transfer denied by filter
    TransferDenied,
    /// Transfer allowed
    TransferAllowed,

    // Security events
    /// IP address blocked
    IpBlocked,
    /// IP address unblocked
    IpUnblocked,
    /// Suspicious activity detected
    SuspiciousActivity,

    // About the audit log
    /// Events before this one were lost
    EventsLost,
}

/// Result of an audit event.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EventResult {
    /// Operation succeeded
    Success,
    /// Operation failed
    Failure,
    /// Operation denied by policy
    Denied,
    /// Operation allowed by policy. Another event has its result.
    Allowed,
    /// Operation resulted in error
    Error,
}

impl EventType {
    /// The name in records, such as `auth_success`.
    pub fn name(self) -> String {
        name(&self)
    }
}

impl EventResult {
    /// The name in records, such as `success`.
    pub fn name(self) -> String {
        name(&self)
    }
}

/// The name that serde gives to a variant without content.
fn name(variant: &impl Serialize) -> String {
    match serde_json::to_value(variant) {
        Ok(serde_json::Value::String(name)) => name,
        _ => String::new(),
    }
}

impl AuditEvent {
    /// Create a new audit event with the minimum required fields.
    ///
    /// # Arguments
    ///
    /// * `event_type` - Type of event
    /// * `user` - Username associated with the event
    /// * `session_id` - Session ID
    ///
    /// # Example
    ///
    /// ```
    /// use bssh::server::audit::event::{AuditEvent, EventType};
    ///
    /// let event = AuditEvent::new(EventType::AuthSuccess, "alice", "session-123");
    /// ```
    pub fn new(event_type: EventType, user: &str, session_id: &str) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: Timestamp::now(),
            event_type,
            session_id: text(session_id.as_bytes(), MAX_NAME),
            user: text(user.as_bytes(), MAX_NAME),
            client_ip: None,
            path: None,
            dest_path: None,
            bytes: None,
            result: EventResult::Success,
            details: None,
            protocol: None,
            method: None,
            key: None,
            command: None,
            exit_status: None,
            signal: None,
            operation: None,
            rule: None,
            duration_ms: None,
        }
    }

    /// Set the client IP address.
    pub fn with_client_ip(mut self, ip: IpAddr) -> Self {
        self.client_ip = Some(ip);
        self
    }

    /// Set the file path.
    pub fn with_path(mut self, path: impl AsRef<Path>) -> Self {
        self.path = Some(path_text(path.as_ref()));
        self
    }

    /// Set the destination path (for rename/copy operations).
    pub fn with_dest_path(mut self, path: impl AsRef<Path>) -> Self {
        self.dest_path = Some(path_text(path.as_ref()));
        self
    }

    /// Set the number of bytes transferred.
    pub fn with_bytes(mut self, bytes: u64) -> Self {
        self.bytes = Some(bytes);
        self
    }

    /// Set the operation result.
    pub fn with_result(mut self, result: EventResult) -> Self {
        self.result = result;
        self
    }

    /// Set additional details. They may not contain secrets.
    pub fn with_details(mut self, details: &str) -> Self {
        self.details = Some(text(details.as_bytes(), MAX_NAME));
        self
    }

    /// Set the protocol.
    pub fn with_protocol(mut self, protocol: &str) -> Self {
        self.protocol = Some(text(protocol.as_bytes(), MAX_NAME));
        self
    }

    /// Set the method of a login, and the fingerprint of its key.
    pub fn with_login(mut self, method: &str, key: Option<&str>) -> Self {
        self.method = Some(text(method.as_bytes(), MAX_NAME));
        self.key = key.map(|key| text(key.as_bytes(), MAX_NAME));
        self
    }

    /// Set the command, as the client gave it.
    pub fn with_command(mut self, command: &[u8]) -> Self {
        self.command = Some(text(command, MAX_COMMAND));
        self
    }

    /// Take over what happened to a file.
    pub(super) fn with_file(mut self, event: FileEvent) -> Self {
        self.path = Some(event.path);
        self.dest_path = event.target;
        self.result = event.result;
        self.bytes = event.bytes;
        self.details = event.details;
        self.operation = event.operation;
        self.rule = event.rule;
        self
    }

    /// Set how long it took.
    pub fn with_duration(mut self, duration: Duration) -> Self {
        self.duration_ms = Some(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX));
        self
    }

    /// About as many bytes of memory as this uses.
    pub(super) fn size(&self) -> usize {
        let texts = [
            &self.path,
            &self.dest_path,
            &self.details,
            &self.protocol,
            &self.method,
            &self.key,
            &self.command,
            &self.operation,
            &self.rule,
        ];
        let texts = texts.into_iter().flatten().map(String::len).sum::<usize>();
        size_of::<Self>() + self.id.len() + self.session_id.len() + self.user.len() + texts
    }
}

#[cfg(unix)]
pub(super) fn path_text(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt as _;
    text(path.as_os_str().as_bytes(), MAX_PATH)
}

#[cfg(not(unix))]
pub(super) fn path_text(path: &Path) -> String {
    text(path.to_string_lossy().as_bytes(), MAX_PATH)
}

// Note: Default implementation removed as it creates sentinel values with empty
// user and session_id fields, which are semantically invalid for audit events.
// Use AuditEvent::new() to create audit events with meaningful values.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_event_creation() {
        let event = AuditEvent::new(EventType::AuthSuccess, "alice", "session-123");

        assert_eq!(event.event_type, EventType::AuthSuccess);
        assert_eq!(event.user, "alice");
        assert_eq!(event.session_id, "session-123");
        assert_eq!(event.result, EventResult::Success);
        assert!(event.client_ip.is_none());
        assert!(event.path.is_none());
        assert!(!event.id.is_empty());
    }

    #[test]
    fn test_audit_event_builder() {
        let ip: IpAddr = "192.168.1.100".parse().unwrap();
        let event = AuditEvent::new(EventType::FileUploaded, "bob", "session-456")
            .with_client_ip(ip)
            .with_path("/home/bob/file.txt")
            .with_bytes(1024)
            .with_result(EventResult::Success)
            .with_protocol("sftp")
            .with_details("Upload completed");

        assert_eq!(event.client_ip, Some(ip));
        assert_eq!(event.path, Some("/home/bob/file.txt".into()));
        assert_eq!(event.bytes, Some(1024));
        assert_eq!(event.result, EventResult::Success);
        assert_eq!(event.protocol, Some("sftp".into()));
        assert_eq!(event.details, Some("Upload completed".into()));
    }

    #[test]
    fn test_event_type_serialization() {
        let event_type = EventType::AuthSuccess;
        let serialized = serde_json::to_string(&event_type).unwrap();
        assert_eq!(serialized, r#""auth_success""#);

        let deserialized: EventType = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized, EventType::AuthSuccess);
    }

    #[test]
    fn test_event_result_serialization() {
        let result = EventResult::Denied;
        let serialized = serde_json::to_string(&result).unwrap();
        assert_eq!(serialized, r#""denied""#);

        let deserialized: EventResult = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized, EventResult::Denied);
    }

    #[test]
    fn test_full_event_serialization() {
        let event = AuditEvent::new(EventType::SessionStart, "charlie", "session-789")
            .with_client_ip("10.0.0.1".parse().unwrap())
            .with_protocol("ssh");

        let serialized = serde_json::to_string(&event).unwrap();
        let deserialized: AuditEvent = serde_json::from_str(&serialized).unwrap();

        assert_eq!(deserialized.event_type, event.event_type);
        assert_eq!(deserialized.user, event.user);
        assert_eq!(deserialized.session_id, event.session_id);
        assert_eq!(deserialized.client_ip, event.client_ip);
        assert_eq!(deserialized.protocol, event.protocol);
        assert_eq!(deserialized.timestamp, event.timestamp);
    }

    #[test]
    fn test_timestamp_serializes_as_rfc3339_utc() {
        let mut event = AuditEvent::new(EventType::SessionStart, "erin", "session-202");

        let value = serde_json::to_value(&event).unwrap();
        let ts = value["timestamp"].as_str().unwrap();
        assert!(ts.ends_with('Z'), "timestamp must use Z suffix: {ts}");
        assert_eq!(ts.parse::<Timestamp>().unwrap(), event.timestamp);

        event.timestamp = "2026-11-20T01:02:03.123456789Z".parse().unwrap();
        let value = serde_json::to_value(&event).unwrap();
        assert_eq!(value["timestamp"], "2026-11-20T01:02:03.123456789Z");

        event.timestamp = "2026-11-20T01:02:03Z".parse().unwrap();
        let value = serde_json::to_value(&event).unwrap();
        assert_eq!(value["timestamp"], "2026-11-20T01:02:03Z");
    }

    #[test]
    fn test_deserializes_chrono_written_json() {
        // Records in the exact shape the previous chrono-based code wrote.
        for (raw, nanos) in [
            ("2026-11-20T01:02:03.123456789Z", 123_456_789),
            ("2026-11-20T01:02:03.123456Z", 123_456_000),
            ("2026-11-20T01:02:03.123Z", 123_000_000),
            ("2026-11-20T01:02:03Z", 0),
        ] {
            let json = format!(
                r#"{{"id":"e1","timestamp":"{raw}","event_type":"session_start","session_id":"s1","user":"frank","client_ip":"10.0.0.1","path":null,"dest_path":null,"bytes":null,"result":"success","details":null,"protocol":"ssh"}}"#
            );
            let event: AuditEvent = serde_json::from_str(&json).unwrap();
            assert_eq!(event.timestamp.as_second(), 1_795_136_523);
            assert_eq!(event.timestamp.subsec_nanosecond(), nanos);

            // Re-serializing yields the identical string chrono produced.
            let value = serde_json::to_value(&event).unwrap();
            assert_eq!(value["timestamp"], raw);
        }
    }

    #[test]
    fn test_event_with_dest_path() {
        let event = AuditEvent::new(EventType::FileRenamed, "dave", "session-101")
            .with_path("/home/dave/old.txt")
            .with_dest_path("/home/dave/new.txt");

        assert_eq!(event.path, Some("/home/dave/old.txt".into()));
        assert_eq!(event.dest_path, Some("/home/dave/new.txt".into()));
    }

    /// Each input has a text of its own, on one line, without characters that
    /// change what is around them.
    #[test]
    fn texts_of_clients_cannot_look_like_others() {
        for (input, expected) in [
            (&b"ls -l /a b"[..], "ls -l /a b"),
            (
                "\u{d55c}\u{ae00} \u{e9}".as_bytes(),
                "\u{d55c}\u{ae00} \u{e9}",
            ),
            (b"a\nb\r\t\0\x1b[2J\x7f", r"a\nb\r\t\x00\x1b[2J\x7f"),
            (br"a\nb", r"a\\nb"),
            (b"a\xffb\xc3", r"a\xffb\xc3"),
            (
                "\u{202e}\u{2028}\u{85}".as_bytes(),
                r"\u{202e}\u{2028}\u{85}",
            ),
            (b"\"}", "\"}"),
            // Invisible, or like a space
            (
                "root\u{200d}\u{fe0f}\u{3164}\u{34f}\u{e0101}".as_bytes(),
                r"root\u{200d}\u{fe0f}\u{3164}\u{34f}\u{e0101}",
            ),
            ("a\u{a0}b\u{3000}".as_bytes(), r"a\u{a0}b\u{3000}"),
        ] {
            assert_eq!(text(input, 100), expected);
        }
    }

    #[test]
    fn long_texts_are_cut_with_a_mark() {
        assert_eq!(text(b"12345", 5), "12345");
        assert_eq!(text(b"1234567", 5), r"12345\[2 more bytes]");
        assert_eq!(text(b"1234\xff\xff\xff", 5), r"1234\xff\[2 more bytes]");
        // The mark cannot be written by a client.
        assert_eq!(text(br"1\[2 more bytes]", 100), r"1\\[2 more bytes]");
        let long = AuditEvent::new(EventType::CommandBlocked, &"u".repeat(100_000), "s")
            .with_path("p".repeat(100_000))
            .with_details(&"d".repeat(100_000))
            .with_command(&[0; 100_000]);
        assert!(long.size() < 20_000, "{}", long.size());
    }

    #[test]
    fn names_are_those_of_the_records() {
        assert_eq!(EventType::FileUploaded.name(), "file_uploaded");
        assert_eq!(EventResult::Allowed.name(), "allowed");
    }
}
