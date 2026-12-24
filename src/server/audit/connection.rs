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

//! The events of one connection.
//!
//! Without an audit log, everything here does nothing and needs no memory.

use std::convert::Infallible;
use std::fmt::Display;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use russh::MethodKind;
use tokio::sync::mpsc;

use super::{AuditEvent, AuditManager, EventResult, EventType};
use crate::server::filter::FilterResult;
use crate::server::filter::gate::{Decision, DecisionLog, ServerLog};
use crate::server::place::Problem;

struct Context {
    manager: Arc<AuditManager>,
    session_id: String,
    client_ip: IpAddr,
    /// The user, and the time of the login.
    login: OnceLock<(String, Instant)>,
    /// The server waits at its end until nobody can write events any more.
    _running: mpsc::Sender<Infallible>,
}

/// Writes events of one connection. Copies are for its programs.
#[derive(Clone)]
pub(in crate::server) struct Audit {
    context: Option<Arc<Context>>,
    protocol: &'static str,
}

impl Default for Audit {
    /// Writes nothing.
    fn default() -> Self {
        Self {
            context: None,
            protocol: "ssh",
        }
    }
}

impl Audit {
    pub fn is_active(&self) -> bool {
        self.context.is_some()
    }

    /// The same for the events of `protocol`.
    pub fn of(&self, protocol: &'static str) -> Self {
        Self {
            context: self.context.clone(),
            protocol,
        }
    }

    /// Write an event, which `change` completes. Without an audit log, `change` is
    /// not called.
    pub fn write(&self, kind: EventType, change: impl FnOnce(AuditEvent) -> AuditEvent) {
        if let Some(context) = &self.context {
            let user = context.login.get().map_or("", |(user, _)| user);
            self.write_as(kind, user, change);
        }
    }

    fn write_as(&self, kind: EventType, user: &str, change: impl FnOnce(AuditEvent) -> AuditEvent) {
        if let Some(context) = &self.context {
            let event = AuditEvent::new(kind, user, &context.session_id)
                .with_client_ip(context.client_ip)
                .with_protocol(self.protocol);
            context.manager.log(change(event));
        }
    }

    /// `user` has logged in, and the session begins.
    ///
    /// `key` is the fingerprint of a key, here and below.
    pub fn logged_in(&self, user: &str, method: &MethodKind, key: Option<&str>) {
        let Some(context) = &self.context else { return };
        let _ = context.login.set((user.to_string(), Instant::now()));
        self.write(EventType::AuthSuccess, |event| {
            event.with_login(method.into(), key)
        });
        self.write(EventType::SessionStart, |event| event);
    }

    /// `user` is what the client gave. `reason` is not for the client.
    pub fn login_refused(
        &self,
        kind: EventType,
        user: &str,
        method: &MethodKind,
        key: Option<&str>,
        result: EventResult,
        reason: &str,
    ) {
        self.write_as(kind, user, |event| {
            event
                .with_login(method.into(), key)
                .with_result(result)
                .with_details(reason)
        });
    }

    /// The address of this connection is banned now.
    pub fn banned(&self) {
        self.write(EventType::IpBlocked, |event| {
            event.with_details("Banned after too many failed logins")
        });
    }

    /// A command, or the name of a subsystem, was refused.
    pub fn blocked(&self, command: &[u8], reason: &str) {
        self.write(EventType::CommandBlocked, |event| {
            event
                .with_command(command)
                .with_result(EventResult::Denied)
                .with_details(reason)
        });
    }

    /// Somebody tries to leave the root of file transfers.
    pub fn suspicious(&self, path: &Path, reason: &str) {
        self.write(EventType::SuspiciousActivity, |event| {
            event
                .with_path(path)
                .with_result(EventResult::Denied)
                .with_details(reason)
        });
    }

    /// Write the result of an operation. The filter has written its own refusal.
    pub fn done<T>(
        &self,
        kind: EventType,
        path: &Path,
        target: Option<&Path>,
        result: &Result<T, Problem>,
    ) {
        if matches!(result, Err(Problem::Refused)) {
            return;
        }
        self.write(kind, |event| {
            let event = event.with_path(path);
            let event = match target {
                Some(target) => event.with_dest_path(target),
                None => event,
            };
            match result {
                Ok(_) => event,
                Err(error) => event
                    .with_result(EventResult::Failure)
                    .with_details(&error.to_string()),
            }
        });
    }

    /// Like [`Self::record`], for a part of an operation that has its success
    /// written later.
    pub fn record_failure<T>(
        self,
        kind: EventType,
        path: PathBuf,
        work: impl FnOnce() -> Result<T, Problem>,
    ) -> impl FnOnce() -> Result<T, Problem> {
        move || {
            let result = work();
            if result.is_err() {
                self.done(kind, &path, None, &result);
            }
            result
        }
    }

    /// Do `work`, which is one operation, and write its result. This is for the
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

impl DecisionLog for Audit {
    fn decided(&self, decision: &Decision<'_>) {
        ServerLog.decided(decision);
        let (kind, result) = match decision.result {
            FilterResult::Allow => return,
            FilterResult::Log => (EventType::TransferAllowed, EventResult::Allowed),
            FilterResult::Deny => (EventType::TransferDenied, EventResult::Denied),
        };
        self.write(kind, |event| {
            let event = event
                .with_path(decision.path)
                .with_result(result)
                .with_decision(&decision.operation.to_string(), decision.rule);
            match decision.target {
                Some(target) => event.with_dest_path(target),
                None => event,
            }
        });
    }
}

/// Belongs to the connection, and writes its end when it is dropped.
pub(in crate::server) struct ConnectionAudit {
    audit: Audit,
    end: String,
}

impl ConnectionAudit {
    pub fn new(
        manager: Option<&Arc<AuditManager>>,
        client_ip: IpAddr,
        running: mpsc::Sender<Infallible>,
    ) -> Self {
        let context = manager.map(|manager| {
            Arc::new(Context {
                manager: Arc::clone(manager),
                session_id: uuid::Uuid::new_v4().to_string(),
                client_ip,
                login: OnceLock::new(),
                _running: running,
            })
        });
        Self {
            audit: Audit {
                context,
                protocol: "ssh",
            },
            end: "The server ended the connection".into(),
        }
    }

    /// For the handlers of the connection.
    pub fn audit(&self) -> Audit {
        self.audit.clone()
    }

    /// Why the connection ends.
    pub fn end(&mut self, reason: &str) {
        self.end = reason.into();
    }
}

impl Drop for ConnectionAudit {
    fn drop(&mut self) {
        let context = self.audit.context.as_ref();
        if let Some((_, start)) = context.and_then(|context| context.login.get()) {
            self.audit.write(EventType::SessionEnd, |event| {
                event.with_duration(start.elapsed()).with_details(&self.end)
            });
        }
    }
}

struct OpenFile {
    audit: Audit,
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
        audit: &Audit,
        path: &Path,
        is_upload: bool,
        result: &Result<T, Problem>,
    ) -> Self {
        if !audit.is_active() {
            return Self(None);
        }
        let kind = match is_upload {
            true => EventType::FileOpenWrite,
            false => EventType::FileOpenRead,
        };
        audit.done(kind, path, None, result);
        Self(result.is_ok().then(|| {
            Box::new(OpenFile {
                audit: audit.clone(),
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
            self.audit.write(kind, |event| {
                let event = event.with_path(&self.path).with_bytes(bytes);
                match (&self.failure, note) {
                    (Some(failure), _) if self.is_refused => {
                        event.with_result(EventResult::Denied).with_details(failure)
                    }
                    (Some(failure), _) => event
                        .with_result(EventResult::Failure)
                        .with_details(failure),
                    (None, Some(note)) => event.with_details(&note),
                    (None, None) => event,
                }
            });
        };
        if self.is_upload {
            transfer(EventType::FileUploaded, self.written, None);
        }
        if !self.is_upload || self.read > 0 {
            let part = size.filter(|size| self.read < *size);
            let note = part.map(|size| format!("Only a part of the file, which has {size} bytes"));
            transfer(EventType::FileDownloaded, self.read, note);
        }
        self.audit
            .write(EventType::FileClose, |event| event.with_path(&self.path));
    }
}

/// Writes the start and the end of a command or shell. If this is dropped before
/// the end is known, the server or the connection has ended it.
#[derive(Default)]
pub(in crate::server) struct ProgramAudit(Option<Box<Program>>);

struct Program {
    audit: Audit,
    /// `None` for a shell.
    command: Option<String>,
    started: OnceLock<Instant>,
    is_done: AtomicBool,
}

impl ProgramAudit {
    pub fn new(audit: &Audit, command: Option<&str>) -> Self {
        Self(audit.is_active().then(|| {
            Box::new(Program {
                audit: audit.clone(),
                command: command.map(str::to_string),
                started: OnceLock::new(),
                is_done: AtomicBool::new(false),
            })
        }))
    }

    /// The program runs.
    pub fn started(&self) {
        let Some(program) = &self.0 else { return };
        if program.started.set(Instant::now()).is_ok() {
            program.write(
                EventType::CommandStarted,
                EventType::ShellStarted,
                |event| event,
            );
        }
    }

    /// The command is not allowed.
    pub fn blocked(&self, reason: &impl Display) {
        let Some(program) = &self.0 else { return };
        if program.finish() {
            let command = program.command.as_deref().unwrap_or_default();
            program
                .audit
                .blocked(command.as_bytes(), &reason.to_string());
        }
    }

    /// The program has ended by itself.
    pub fn ended(&self, status: ExitStatus) {
        #[cfg(unix)]
        let signal = std::os::unix::process::ExitStatusExt::signal(&status);
        #[cfg(not(unix))]
        let signal = None;
        self.exited(status.code(), signal);
    }

    /// Like [`Self::ended`], with an exit status or the number of a signal.
    pub fn exited(&self, code: Option<i32>, signal: Option<i32>) {
        let result = match code {
            Some(0) => EventResult::Success,
            _ => EventResult::Failure,
        };
        self.end(|mut event| {
            event.exit_status = code;
            event.signal = signal;
            event.with_result(result)
        });
    }

    /// The program did not run, or not to its end.
    pub fn failed(&self, reason: &str) {
        self.end(|event| event.with_result(EventResult::Error).with_details(reason));
    }

    fn end(&self, change: impl FnOnce(AuditEvent) -> AuditEvent) {
        let Some(program) = &self.0 else { return };
        if !program.finish() {
            return;
        }
        program.write(EventType::CommandExecuted, EventType::ShellEnded, |event| {
            change(match program.started.get() {
                Some(start) => event.with_duration(start.elapsed()),
                None => event,
            })
        });
    }
}

impl Drop for ProgramAudit {
    fn drop(&mut self) {
        let has_started = |program: &Program| program.started.get().is_some();
        self.failed(match self.0.as_deref().is_some_and(has_started) {
            true => "The server or the end of the connection ended it",
            false => "It could not be started",
        });
    }
}

impl Program {
    /// Whether this is the first end.
    fn finish(&self) -> bool {
        !self.is_done.swap(true, Ordering::AcqRel)
    }

    fn write(
        &self,
        of_command: EventType,
        of_shell: EventType,
        change: impl FnOnce(AuditEvent) -> AuditEvent,
    ) {
        let kind = match self.command {
            Some(_) => of_command,
            None => of_shell,
        };
        self.audit.write(kind, |event| {
            let event = match &self.command {
                Some(command) => event.with_command(command.as_bytes()),
                None => event,
            };
            change(event)
        });
    }
}
