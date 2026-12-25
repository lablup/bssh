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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use russh::MethodKind;
use russh::keys::ssh_key;
use tokio::sync::mpsc;

use super::files::{FileEvent, FileLog, FileReporter};
use super::{AuditEvent, AuditManager, EventResult, EventType};
use crate::server::program_io::ProgramEnd;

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

    /// For the file operations of `protocol`.
    pub fn files(&self, protocol: &'static str) -> FileReporter {
        match self.context {
            Some(_) => FileReporter::new(Arc::new(self.of(protocol))),
            None => FileReporter::default(),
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
            context.manager.log(change(self.event(context, kind, user)));
        }
    }

    fn event(&self, context: &Context, kind: EventType, user: &str) -> AuditEvent {
        AuditEvent::new(kind, user, &context.session_id)
            .with_client_ip(context.client_ip)
            .with_protocol(self.protocol)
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

    /// The client had no login before the server ended the connection.
    pub fn no_login(&self, reason: &str) {
        self.write(EventType::AuthFailure, |event| {
            event.with_result(EventResult::Denied).with_details(reason)
        });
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
}

/// Keys that a client says to have. The transport checks its signature, and tells
/// nobody that there was a wrong one or none.
///
/// A client can offer any number of keys, so all of them together make one event,
/// at the login or at the end of the connection.
#[derive(Default)]
pub(in crate::server) struct KeyOffers {
    /// The signature can still come.
    last: Option<Box<Offer>>,
    unproven: Option<Box<Offer>>,
    count: u64,
}

struct Offer {
    audit: Audit,
    event: AuditEvent,
}

impl KeyOffers {
    pub fn offered(&mut self, audit: &Audit, user: &str, key: &ssh_key::PublicKey) {
        let Some(context) = &audit.context else {
            return;
        };
        self.expire();
        let key = key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
        let event = audit
            .event(context, EventType::AuthFailure, user)
            .with_login((&MethodKind::PublicKey).into(), Some(&key))
            .with_result(EventResult::Failure);
        let audit = audit.clone();
        self.last = Some(Box::new(Offer { audit, event }));
    }

    /// The signature for the last offer is valid.
    pub fn proven(&mut self) {
        self.last = None;
    }

    fn expire(&mut self) {
        if let Some(offer) = self.last.take() {
            self.unproven = Some(offer);
            self.count += 1;
        }
    }

    /// Write an event if there were offers without a signature.
    pub fn report(&mut self) {
        self.expire();
        let count = std::mem::take(&mut self.count);
        let Some(offer) = self.unproven.take() else {
            return;
        };
        let details = match count {
            1 => "The client sent no valid signature for this key".into(),
            _ => {
                format!("The client sent no valid signature for {count} keys, and this is the last")
            }
        };
        if let Some(context) = &offer.audit.context {
            context.manager.log(offer.event.with_details(&details));
        }
    }
}

impl Drop for KeyOffers {
    fn drop(&mut self) {
        self.report();
    }
}

/// Adds the connection to what happens to its files.
impl FileLog for Audit {
    fn report(&self, event: FileEvent) {
        self.write(event.kind, |record| record.with_file(event));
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

/// Writes the start and the end of a command or shell. If this is dropped before
/// the end is known, the server or the connection has ended it.
#[derive(Default)]
pub(in crate::server) struct ProgramAudit(Option<Box<Program>>);

struct Program {
    audit: Audit,
    /// `None` for a shell.
    command: Option<Vec<u8>>,
    started: OnceLock<Instant>,
    is_done: AtomicBool,
}

impl ProgramAudit {
    pub fn new(audit: &Audit, command: Option<&[u8]>) -> Self {
        Self(audit.is_active().then(|| {
            Box::new(Program {
                audit: audit.clone(),
                command: command.map(<[u8]>::to_vec),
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
            program.audit.blocked(command, &reason.to_string());
        }
    }

    /// The program has ended by itself, or because its channel is closed.
    pub fn ended(&self, end: ProgramEnd, is_closed: bool) {
        let (code, signal) = match end {
            ProgramEnd::Status(code) => (Some(code), None),
            ProgramEnd::Signal { number, .. } => (None, Some(number)),
        };
        let result = match code {
            Some(0) => EventResult::Success,
            _ => EventResult::Failure,
        };
        self.end(|mut event| {
            event.exit_status = code;
            event.signal = signal;
            let event = event.with_result(result);
            match is_closed {
                true => event.with_details("Its channel was closed before"),
                false => event,
            }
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
                Some(command) => event.with_command(command),
                None => event,
            };
            change(event)
        });
    }
}
