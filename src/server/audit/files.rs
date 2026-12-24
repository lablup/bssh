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

//! What the SFTP and SCP handlers report about files.
//!
//! A [`FileEvent`] is plain data of limited length that can be serialized, and
//! [`FileLog`] takes it. Nothing here knows the connection, the handler or the
//! runtime, so transfers could also be done somewhere else and send their events.

use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::event::{MAX_NAME, path_text, text};
use super::{EventResult, EventType};
use crate::server::filter::FilterResult;
use crate::server::filter::gate::{Decision, DecisionLog, ServerLog};
use crate::server::place::Problem;

/// One operation on a file, a decision about it, or a part of a transfer.
///
/// All texts are escaped and cut already, see [`super::event`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::server) struct FileEvent {
    pub kind: EventType,
    pub path: String,
    /// The new path, or the target of a link.
    pub target: Option<String>,
    pub result: EventResult,
    pub bytes: Option<u64>,
    /// The reason of the result.
    pub details: Option<String>,
    /// What the filter has decided about, and the rule for it.
    pub operation: Option<String>,
    pub rule: Option<String>,
}

impl FileEvent {
    fn new(kind: EventType, path: &Path) -> Self {
        Self {
            kind,
            path: path_text(path),
            target: None,
            result: EventResult::Success,
            bytes: None,
            details: None,
            operation: None,
            rule: None,
        }
    }

    fn with_target(mut self, target: Option<&Path>) -> Self {
        self.target = target.map(path_text);
        self
    }

    fn with_result(mut self, result: EventResult, details: &str) -> Self {
        self.result = result;
        self.details = Some(text(details.as_bytes(), MAX_NAME));
        self
    }
}

/// Takes what happens to files. This must not wait for anything.
pub(in crate::server) trait FileLog: Send + Sync {
    fn report(&self, event: FileEvent);
}

/// Reports file operations to a [`FileLog`], or nothing without one.
#[derive(Clone, Default)]
pub(in crate::server) struct FileReporter(Option<Arc<dyn FileLog>>);

impl FileReporter {
    pub fn new(log: Arc<dyn FileLog>) -> Self {
        Self(Some(log))
    }

    pub fn is_active(&self) -> bool {
        self.0.is_some()
    }

    fn report(&self, event: FileEvent) {
        if let Some(log) = &self.0 {
            log.report(event);
        }
    }

    /// Somebody tries to leave the root of file transfers.
    pub fn suspicious(&self, path: &Path, reason: &str) {
        if self.is_active() {
            let event = FileEvent::new(EventType::SuspiciousActivity, path);
            self.report(event.with_result(EventResult::Denied, reason));
        }
    }

    /// Report the result of an operation. The filter has reported its own
    /// refusal.
    pub fn done<T>(
        &self,
        kind: EventType,
        path: &Path,
        target: Option<&Path>,
        result: &Result<T, Problem>,
    ) {
        if !self.is_active() || matches!(result, Err(Problem::Refused)) {
            return;
        }
        let event = FileEvent::new(kind, path).with_target(target);
        self.report(match result {
            Ok(_) => event,
            Err(error) => event.with_result(EventResult::Failure, &error.to_string()),
        });
    }

    /// Do `work`, which is one operation, and report its result. This is for the
    /// thread that does it, because the connection can end before that.
    pub fn record<T>(
        self,
        kind: EventType,
        path: PathBuf,
        target: Option<PathBuf>,
        work: impl FnOnce() -> Result<T, Problem>,
    ) -> impl FnOnce() -> Result<T, Problem> {
        move || {
            let result = work();
            self.done(kind, &path, target.as_deref(), &result);
            result
        }
    }
}

impl DecisionLog for FileReporter {
    fn decided(&self, decision: &Decision<'_>) {
        ServerLog.decided(decision);
        let (kind, result) = match decision.result {
            _ if !self.is_active() => return,
            FilterResult::Allow => return,
            FilterResult::Log => (EventType::TransferAllowed, EventResult::Allowed),
            FilterResult::Deny => (EventType::TransferDenied, EventResult::Denied),
        };
        let mut event = FileEvent::new(kind, decision.path).with_target(decision.target);
        event.result = result;
        event.operation = Some(decision.operation.to_string());
        event.rule = decision.rule.map(|rule| text(rule.as_bytes(), MAX_NAME));
        self.report(event);
    }
}

struct OpenFile {
    log: FileReporter,
    path: PathBuf,
    /// For a transfer to the server, also if the client reads as well.
    is_upload: bool,
    read: u64,
    written: u64,
    /// The first error.
    failure: Option<String>,
    is_refused: bool,
}

/// Counts what is read from and written to one file, and writes the result when
/// it is closed. If this is dropped before, the transfer has failed.
#[derive(Default)]
pub(in crate::server) struct FileAudit(Option<Box<OpenFile>>);

impl FileAudit {
    /// Write that a file was opened, or why not.
    pub fn open<T>(
        log: &FileReporter,
        path: &Path,
        is_upload: bool,
        result: &Result<T, Problem>,
    ) -> Self {
        if !log.is_active() {
            return Self(None);
        }
        let kind = match is_upload {
            true => EventType::FileOpenWrite,
            false => EventType::FileOpenRead,
        };
        log.done(kind, path, None, result);
        Self(result.is_ok().then(|| {
            Box::new(OpenFile {
                log: log.clone(),
                path: path.to_path_buf(),
                is_upload,
                read: 0,
                written: 0,
                failure: None,
                is_refused: false,
            })
        }))
    }

    pub fn read(&mut self, count: u64) {
        if let Some(file) = &mut self.0 {
            file.read = file.read.saturating_add(count);
        }
    }

    pub fn written(&mut self, count: u64) {
        if let Some(file) = &mut self.0 {
            file.written = file.written.saturating_add(count);
        }
    }

    /// A part could not be read or written.
    pub fn failed(&mut self, error: &impl Display) {
        if let Some(file) = &mut self.0 {
            file.failure.get_or_insert_with(|| error.to_string());
        }
    }

    /// The filter has refused a part.
    pub fn refused(&mut self) {
        if let Some(file) = &mut self.0
            && file.failure.is_none()
        {
            file.is_refused = true;
            file.failure = Some("The filter refused more data".into());
        }
    }

    /// The client has closed the file. For a download, `size` is the one of the
    /// file, if that is known.
    pub fn close(mut self, size: Option<u64>) {
        if let Some(file) = self.0.take() {
            file.finish(size);
        }
    }

    pub fn is_active(&self) -> bool {
        self.0.is_some()
    }
}

impl Drop for FileAudit {
    fn drop(&mut self) {
        if let Some(mut file) = self.0.take() {
            let error = "The transfer ended before the file was closed";
            file.failure.get_or_insert_with(|| error.into());
            file.finish(None);
        }
    }
}

impl OpenFile {
    fn finish(self, size: Option<u64>) {
        let transfer = |kind, bytes, note: Option<String>| {
            let mut event = FileEvent::new(kind, &self.path);
            event.bytes = Some(bytes);
            event = match (&self.failure, note) {
                (Some(failure), _) if self.is_refused => {
                    event.with_result(EventResult::Denied, failure)
                }
                (Some(failure), _) => event.with_result(EventResult::Failure, failure),
                (None, Some(note)) => event.with_result(EventResult::Success, &note),
                (None, None) => event,
            };
            self.log.report(event);
        };
        if self.is_upload {
            transfer(EventType::FileUploaded, self.written, None);
        }
        if !self.is_upload || self.read > 0 {
            let part = size.filter(|size| self.read < *size);
            let note = part.map(|size| format!("Only a part of the file, which has {size} bytes"));
            transfer(EventType::FileDownloaded, self.read, note);
        }
        let closed = FileEvent::new(EventType::FileClose, &self.path);
        self.log.report(closed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whoever sends them somewhere can use a buffer of a known size.
    #[test]
    fn events_have_a_limited_length() {
        for character in ["\\\\", "\0", "\u{202e}", "\""] {
            let long = character.repeat(100_000);
            let mut event = FileEvent::new(EventType::FileRenamed, Path::new(&long))
                .with_target(Some(Path::new(&long)))
                .with_result(EventResult::Failure, &long);
            event.rule = event.details.clone();
            let line = serde_json::to_string(&event).unwrap();
            assert!(line.len() < 24 * 1024, "{character:?}: {}", line.len());
            assert_eq!(serde_json::from_str::<FileEvent>(&line).unwrap(), event);
        }
    }
}
