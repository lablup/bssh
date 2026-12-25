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

//! Audit logging infrastructure for the SSH server.
//!
//! This module writes logins, sessions, commands, file operations and refusals to
//! files and collectors.
//!
//! # Overview
//!
//! The audit system consists of:
//!
//! - [`AuditEvent`]: One record. It escapes what clients give.
//! - [`AuditManager`]: Takes the events of all connections, and gives them to the
//!   exporters. This never waits.
//! - [`AuditExporter`]: Trait for implementing audit event destinations
//! - `ConnectionAudit`, `Audit` and `ProgramAudit`: write the events of one
//!   connection
//! - `FileReporter` and `FileAudit`: what the SFTP and SCP handlers report
//!
//! # Example
//!
//! ```no_run
//! use std::time::Duration;
//! use bssh::server::audit::{AuditConfig, AuditExporterConfig, AuditManager};
//! use bssh::server::audit::event::{AuditEvent, EventType};
//!
//! # async fn example() -> anyhow::Result<()> {
//! let file = AuditExporterConfig::File { path: "/var/log/bssh/audit.log".into() };
//! let config = AuditConfig::new().with_enabled(true).with_exporters(vec![file]);
//! let manager = AuditManager::new(&config)?;
//!
//! manager.log(AuditEvent::new(EventType::AuthSuccess, "alice", "session-123"));
//! manager.shutdown(Duration::from_secs(5)).await;
//! # Ok(())
//! # }
//! ```

mod connection;
pub mod event;
pub mod exporter;
pub mod file;
mod files;
pub mod logstash;
pub mod otel;
mod queue;
mod refusals;
mod timestamp;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::task::JoinHandle;

pub(super) use connection::{Audit, ConnectionAudit, KeyOffers, ProgramAudit};
pub use event::{AuditEvent, EventResult, EventType};
pub use exporter::{AuditExporter, NullExporter, Unsent};
pub use file::FileExporter;
pub(super) use files::{FileAudit, FileReporter};
pub use logstash::LogstashExporter;
pub use otel::OtelExporter;
use queue::{Queue, Worker};
pub(super) use refusals::Refusals;

/// Configuration for the audit system.
#[derive(Debug, Clone)]
pub struct AuditConfig {
    /// Whether audit logging is enabled
    pub enabled: bool,

    /// How many events can wait for each exporter. More are lost.
    pub buffer_size: usize,

    /// How many bytes of memory these events can use
    pub buffer_bytes: usize,

    /// Maximum events that an exporter gets at once
    pub batch_size: usize,

    /// Exporters to use
    pub exporters: Vec<AuditExporterConfig>,
}

/// Configuration for an audit exporter.
#[derive(Debug, Clone)]
pub enum AuditExporterConfig {
    /// Null exporter (discards events)
    Null,
    /// File exporter
    File {
        /// Path to the audit log file
        path: PathBuf,
    },
    /// OpenTelemetry exporter
    Otel {
        /// OTLP endpoint URL
        endpoint: String,
    },
    /// Logstash exporter
    Logstash {
        /// Logstash host
        host: String,
        /// Logstash port
        port: u16,
        /// Encrypt the connection
        tls: bool,
    },
}

/// The name of the destination, for the log of the server.
impl std::fmt::Display for AuditExporterConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Null => write!(f, "nothing"),
            Self::File { path } => write!(f, "the file {}", path.display()),
            Self::Otel { endpoint } => write!(f, "the collector {endpoint}"),
            Self::Logstash { host, port, .. } => write!(f, "Logstash at {host}, port {port}"),
        }
    }
}

impl AuditExporterConfig {
    /// Create the exporter, and its name.
    fn build(&self) -> Result<(String, Box<dyn AuditExporter>)> {
        let exporter: Box<dyn AuditExporter> = match self {
            Self::Null => Box::new(NullExporter::new()),
            Self::File { path } => Box::new(FileExporter::new(path)?),
            Self::Otel { endpoint } => Box::new(OtelExporter::new(endpoint)?),
            Self::Logstash { host, port, tls } => {
                let exporter = LogstashExporter::new(host, *port)?;
                Box::new(match tls {
                    true => exporter.with_tls()?,
                    false => exporter,
                })
            }
        };
        Ok((self.to_string(), exporter))
    }
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            buffer_size: 10_000,
            buffer_bytes: 16 * 1024 * 1024,
            batch_size: 100,
            exporters: Vec::new(),
        }
    }
}

impl From<&super::config::AuditConfig> for AuditConfig {
    fn from(config: &super::config::AuditConfig) -> Self {
        use super::config::AuditExporterConfig as File;
        let exporters = config
            .exporters
            .iter()
            .cloned()
            .map(|exporter| match exporter {
                File::File { path } => AuditExporterConfig::File { path },
                File::Otel { endpoint } => AuditExporterConfig::Otel { endpoint },
                File::Logstash { host, port, tls } => {
                    AuditExporterConfig::Logstash { host, port, tls }
                }
            });
        Self {
            enabled: config.enabled,
            exporters: exporters.collect(),
            ..Self::default()
        }
    }
}

impl AuditConfig {
    /// Create a new audit configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable audit logging.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Set how many events can wait for each exporter. One always can.
    pub fn with_buffer_size(mut self, size: usize) -> Self {
        self.buffer_size = size;
        self
    }

    /// Set how many events an exporter gets at once, which is at least one.
    pub fn with_batch_size(mut self, size: usize) -> Self {
        self.batch_size = size;
        self
    }

    /// Set the exporters.
    pub fn with_exporters(mut self, exporters: Vec<AuditExporterConfig>) -> Self {
        self.exporters = exporters;
        self
    }
}

/// Manages audit logging with multiple exporters.
///
/// Each exporter has a queue and a task of its own, so one that is slow or does
/// not work keeps neither the others nor the sessions waiting.
pub struct AuditManager {
    queues: Vec<Arc<Queue>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl AuditManager {
    /// Create a new audit manager with the given configuration, and start its
    /// tasks. This needs a runtime of tokio.
    ///
    /// # Errors
    ///
    /// Returns an error if any exporter cannot be created. A collector that cannot
    /// be reached is no error, because that can change.
    pub fn new(config: &AuditConfig) -> Result<Self> {
        let exporters = match config.enabled {
            true => &*config.exporters,
            false => &[],
        };
        // First all of them, because each task starts at once.
        let exporters = exporters
            .iter()
            .map(AuditExporterConfig::build)
            .collect::<Result<Vec<_>>>()
            .context("audit.exporters")?;
        let mut queues = Vec::new();
        let mut workers = Vec::new();
        for (name, exporter) in exporters {
            tracing::info!("Audit events go to {name}");
            let queue = Queue::new(name, config.buffer_size, config.buffer_bytes);
            let queue = Arc::new(queue);
            let worker = Worker::new(Arc::clone(&queue), exporter, config.batch_size);
            workers.push(tokio::spawn(worker.run()));
            queues.push(queue);
        }
        Ok(Self {
            queues,
            workers: Mutex::new(workers),
        })
    }

    /// Log an audit event. This never waits: when an exporter has no room, the
    /// event is lost for it, and counted.
    pub fn log(&self, event: AuditEvent) {
        let Some((last, others)) = self.queues.split_last() else {
            return;
        };
        for queue in others {
            queue.push(event.clone());
        }
        last.push(event);
    }

    /// Check if audit logging is enabled.
    pub fn is_enabled(&self) -> bool {
        !self.queues.is_empty()
    }

    /// Write the events that are waiting, for at most `limit`, and accept no more.
    /// The log of the server tells how many are lost.
    pub async fn shutdown(&self, limit: Duration) {
        for queue in &self.queues {
            queue.close();
        }
        let workers = {
            let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *workers)
        };
        let end = tokio::time::Instant::now() + limit;
        for (queue, mut worker) in self.queues.iter().zip(workers) {
            if tokio::time::timeout_at(end, &mut worker).await.is_err() {
                worker.abort();
            }
            let unwritten = queue.unwritten();
            if unwritten > 0 {
                let name = queue.name();
                tracing::error!(
                    "{unwritten} audit events for {name} are lost: they were not written \
                     before the end of the server"
                );
            }
        }
    }
}

impl Drop for AuditManager {
    /// Otherwise the tasks would wait for events forever.
    fn drop(&mut self) {
        for queue in &self.queues {
            queue.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_secs(60);

    fn event(user: &str) -> AuditEvent {
        AuditEvent::new(EventType::SessionStart, user, "session")
    }

    #[tokio::test]
    async fn a_disabled_log_has_no_exporters() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.log");
        let file = AuditExporterConfig::File { path: path.clone() };
        let config = AuditConfig::new().with_exporters(vec![file]);
        let manager = AuditManager::new(&config).unwrap();
        assert!(!manager.is_enabled());
        manager.log(event("alice"));
        manager.shutdown(LIMIT).await;
        assert!(!path.exists());
    }

    /// Nobody listens at the second one.
    #[tokio::test]
    async fn an_exporter_does_not_need_the_others() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.log");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let config = AuditConfig::new().with_enabled(true).with_exporters(vec![
            AuditExporterConfig::Logstash {
                host: "127.0.0.1".into(),
                port,
                tls: false,
            },
            AuditExporterConfig::File { path: path.clone() },
        ]);
        let manager = AuditManager::new(&config).unwrap();
        assert!(manager.is_enabled());
        (0..500).for_each(|number| manager.log(event(&number.to_string())));
        let wait = async {
            while std::fs::read_to_string(&path).unwrap().lines().count() < 500 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(LIMIT, wait).await.unwrap();
        manager.shutdown(Duration::from_millis(100)).await;
        assert_eq!(manager.queues[0].unwritten(), 500);
        assert_eq!(manager.queues[1].unwritten(), 0);
    }

    #[tokio::test]
    async fn null_exporter_takes_everything() {
        let config = AuditConfig::new()
            .with_enabled(true)
            .with_buffer_size(0)
            .with_batch_size(0)
            .with_exporters(vec![AuditExporterConfig::Null]);
        let manager = AuditManager::new(&config).unwrap();
        assert!(manager.is_enabled());
        for _ in 0..3 {
            manager.log(event("alice"));
            let wait = async {
                while manager.queues[0].unwritten() > 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            tokio::time::timeout(LIMIT, wait).await.unwrap();
        }
        manager.shutdown(LIMIT).await;
    }

    /// As after an error at the start of the server.
    #[tokio::test]
    async fn tasks_end_with_their_manager() {
        let directory = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let config = AuditConfig::new().with_enabled(true).with_exporters(vec![
            AuditExporterConfig::Logstash {
                host: "127.0.0.1".into(),
                port,
                tls: false,
            },
            AuditExporterConfig::File {
                path: directory.path().join("audit.log"),
            },
        ]);
        let manager = AuditManager::new(&config).unwrap();
        manager.log(event("alice"));
        let workers = std::mem::take(&mut *manager.workers.lock().unwrap());
        drop(manager);
        for worker in workers {
            tokio::time::timeout(LIMIT / 4, worker)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[test]
    fn exporters_with_an_error_do_not_start() {
        let link = AuditExporterConfig::File { path: "".into() };
        let config = AuditConfig::new()
            .with_enabled(true)
            .with_exporters(vec![link]);
        let error = AuditManager::new(&config).err().unwrap();
        assert!(
            format!("{error:#}").contains("audit.exporters"),
            "{error:#}"
        );
    }
}
