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

//! Audit event exporters for sending events to various destinations.
//!
//! This module defines the trait that all audit exporters must implement,
//! as well as built-in exporters like the null exporter.

use super::event::AuditEvent;
use anyhow::Result;
use async_trait::async_trait;
use tokio_rustls::rustls::RootCertStore;

/// The authorities that the system trusts, for the certificate of a collector.
///
/// # Errors
///
/// There are none, so no certificate would be valid.
pub(super) fn root_certificates() -> Result<RootCertStore> {
    let found = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(found.certs);
    if added > 0 {
        return Ok(roots);
    }
    let errors: Vec<_> = found.errors.iter().map(ToString::to_string).collect();
    match &*errors {
        [] => anyhow::bail!("The system has no root certificates"),
        errors => anyhow::bail!("The system has no root certificates: {}", errors.join(", ")),
    }
}

/// A batch that was not written, or not all of it.
#[derive(Debug, thiserror::Error)]
#[error("{error:#}")]
pub struct Unsent {
    /// So many of the first events were written. The others are sent again.
    pub written: usize,
    /// Why the next one was not.
    pub error: anyhow::Error,
}

impl From<anyhow::Error> for Unsent {
    /// Nothing was written.
    fn from(error: anyhow::Error) -> Self {
        Self { written: 0, error }
    }
}

/// Trait for audit log exporters.
///
/// Exporters are responsible for taking audit events and sending them
/// to their destination (file, network, etc.). Each one has a task and a queue
/// of its own in [`AuditManager`](super::AuditManager), which also tries again
/// after an error. No method may wait without a time limit for something that
/// can fail.
#[async_trait]
pub trait AuditExporter: Send + Sync {
    /// Try whether the destination can be reached, before there are events.
    ///
    /// # Errors
    ///
    /// It cannot be reached now.
    async fn connect(&self) -> Result<()> {
        Ok(())
    }

    /// Export events in their order. When this returns, they are on the way to
    /// their destination, and nothing keeps them here.
    ///
    /// Returns how many of them the destination has refused for good.
    ///
    /// # Errors
    ///
    /// Not all events were written. The others can be tried again.
    async fn export_batch(&self, events: &[AuditEvent]) -> Result<usize, Unsent>;

    /// Close the exporter and release resources.
    ///
    /// After calling close, no more events should be exported.
    ///
    /// # Errors
    ///
    /// Returns an error if cleanup fails.
    async fn close(&self) -> Result<()>;
}

/// Null exporter that discards all events.
///
/// All operations succeed immediately without doing any work.
#[derive(Debug, Clone, Default)]
pub struct NullExporter;

impl NullExporter {
    /// Create a new null exporter.
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl AuditExporter for NullExporter {
    async fn export_batch(&self, _events: &[AuditEvent]) -> Result<usize, Unsent> {
        Ok(0)
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}
