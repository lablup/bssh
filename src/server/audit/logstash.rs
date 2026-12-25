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

//! Logstash audit exporter for sending events to Logstash via TCP.
//!
//! This module provides a Logstash exporter that sends audit events to a
//! Logstash server using TCP with JSON Lines protocol. Each event is
//! serialized as JSON and sent with a newline delimiter.
//!
//! The protocol has no answers. Events that the system has accepted for a
//! connection are lost when that connection breaks before the server has them.
//!
//! # Security
//!
//! Without TLS, everybody on the way can read and change the events. With it, the
//! certificate of the server has to be valid for its name, and one of the
//! authorities of the system must have signed it.
//!
//! # Example
//!
//! ```no_run
//! use bssh::server::audit::logstash::LogstashExporter;
//!
//! # fn example() -> anyhow::Result<()> {
//! let exporter = LogstashExporter::new("logstash.example.com", 5044)?.with_tls()?;
//! # Ok(())
//! # }
//! ```

use std::net::IpAddr;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use async_trait::async_trait;
use futures::FutureExt as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::pki_types::ServerName;

use super::event::AuditEvent;
use super::exporter::{AuditExporter, Unsent, root_certificates};

/// How long the connection, with TLS, and each batch may take.
const LIMIT: Duration = Duration::from_secs(10);

/// How long the end of the connection may take.
const CLOSE_LIMIT: Duration = Duration::from_secs(1);

/// The log tells at most this often that the server has closed a connection.
const REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// The system asks a silent server so often whether it is still there.
const KEEPALIVE: Duration = Duration::from_secs(30);

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> Stream for S {}

/// Whether the server has closed the connection. Data after that would seem to
/// be sent, and be lost.
fn is_closed(stream: &mut dyn Stream) -> bool {
    let mut buffer = [0; 1024];
    loop {
        match stream.read(&mut buffer).now_or_never() {
            None => return false,
            // Nothing that the server says matters.
            Some(Ok(1..)) => {}
            Some(Ok(0) | Err(_)) => return true,
        }
    }
}

/// Logstash audit exporter.
///
/// Sends audit events to a Logstash server via TCP using JSON Lines protocol.
/// The connection is made for the first event, and again after an error.
pub struct LogstashExporter {
    /// Logstash server hostname or IP address
    host: String,

    /// Logstash server port
    port: u16,

    connection: Mutex<Option<Box<dyn Stream>>>,

    /// When the log told that the server has closed a connection.
    reported: std::sync::Mutex<Option<Instant>>,

    limit: Duration,

    /// Encrypts the connection.
    tls: Option<TlsConnector>,
}

impl LogstashExporter {
    /// Create a new Logstash exporter without encryption.
    ///
    /// # Errors
    ///
    /// Returns an error if the host is invalid (empty, or not a valid hostname/IP).
    pub fn new(host: &str, port: u16) -> Result<Self> {
        if !Self::is_valid_host(host) {
            anyhow::bail!("{host:?} is not a host name or an IP address");
        }
        Ok(Self {
            host: host.to_string(),
            port,
            connection: Mutex::default(),
            reported: std::sync::Mutex::default(),
            limit: LIMIT,
            tls: None,
        })
    }

    /// Encrypt the connection, and check the certificate of the server with the
    /// root certificates of the system.
    ///
    /// # Errors
    ///
    /// The system has no root certificates.
    pub fn with_tls(mut self) -> Result<Self> {
        let provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .context("Cannot use TLS")?
            .with_root_certificates(root_certificates()?)
            .with_no_client_auth();
        self.tls = Some(TlsConnector::from(Arc::new(config)));
        Ok(self)
    }

    /// Validate that the host string is a valid hostname or IP address.
    ///
    /// # Arguments
    ///
    /// * `host` - The host string to validate
    ///
    /// # Returns
    ///
    /// `true` if the host is a valid hostname or IP address, `false` otherwise.
    fn is_valid_host(host: &str) -> bool {
        // Try to parse as IP address first
        if host.parse::<IpAddr>().is_ok() {
            return true;
        }

        // Validate as hostname (RFC 1123)
        // - Must be 1-253 characters
        // - Each label must be 1-63 characters
        // - Labels can contain alphanumeric characters, hyphens and underscores
        // - Labels cannot start or end with a hyphen
        // - Labels are separated by dots
        if host.len() > 253 {
            return false;
        }

        let labels: Vec<&str> = host.split('.').collect();
        if labels.is_empty() {
            return false;
        }

        for label in labels {
            if label.is_empty() || label.len() > 63 {
                return false;
            }

            // Check first and last characters
            let chars: Vec<char> = label.chars().collect();
            if chars[0] == '-' || chars[chars.len() - 1] == '-' {
                return false;
            }

            // Containers can have names with an underscore.
            if !chars
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            {
                return false;
            }
        }

        true
    }

    /// The server has closed the connection, perhaps before it had all events. It
    /// tells nobody what it has, so this is all that can be known.
    fn report_end(&self) {
        let mut reported = self.reported.lock().unwrap_or_else(PoisonError::into_inner);
        if reported.is_none_or(|time| time.elapsed() >= REPORT_INTERVAL) {
            *reported = Some(Instant::now());
            tracing::warn!(
                "Logstash at {}, port {} has closed the connection. Audit events that were sent \
                 just before can be lost",
                self.host,
                self.port
            );
        }
    }

    /// Establish a connection to the Logstash server (TCP or TLS).
    async fn open(&self) -> Result<Box<dyn Stream>> {
        let connect = async {
            let stream = TcpStream::connect((&*self.host, self.port))
                .await
                .context("Cannot connect")?;
            let keepalive = socket2::TcpKeepalive::new()
                .with_time(KEEPALIVE)
                .with_interval(KEEPALIVE);
            let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
            let Some(tls) = &self.tls else {
                return Ok(Box::new(stream) as Box<dyn Stream>);
            };
            let name = ServerName::try_from(self.host.clone())
                .context("The name cannot be that of a certificate")?;
            let stream = tls.connect(name, stream).await.context("TLS failed")?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        };
        let connection = tokio::time::timeout(self.limit, connect);
        connection.await.context("No connection in time")?
    }
}

#[async_trait]
impl AuditExporter for LogstashExporter {
    async fn connect(&self) -> Result<()> {
        *self.connection.lock().await = Some(self.open().await?);
        Ok(())
    }

    async fn export_batch(&self, events: &[AuditEvent]) -> Result<usize, Unsent> {
        let mut data = Vec::new();
        for event in events {
            serde_json::to_writer(&mut data, event).map_err(anyhow::Error::from)?;
            data.push(b'\n');
        }
        let mut connection = self.connection.lock().await;
        // Without an error, it is put back.
        let mut open = connection.take();
        if open.as_mut().is_some_and(|stream| is_closed(&mut **stream)) {
            self.report_end();
            open = None;
        }
        let mut stream = match open {
            Some(stream) => stream,
            None => self.open().await?,
        };
        let write = async {
            stream.write_all(&data).await?;
            stream.flush().await
        };
        match tokio::time::timeout(self.limit, write).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                return Err(anyhow::Error::from(error).context("Cannot send").into());
            }
            Err(_) => return Err(anyhow::anyhow!("The server does not read").into()),
        }
        *connection = Some(stream);
        Ok(0)
    }

    async fn close(&self) -> Result<()> {
        if let Some(mut stream) = self.connection.lock().await.take() {
            let end = tokio::time::timeout(CLOSE_LIMIT, stream.shutdown());
            end.await.context("The server does not read")??;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::audit::event::EventType;
    use tokio::io::{AsyncBufReadExt as _, BufReader};
    use tokio::net::TcpListener;

    const WAIT: Duration = Duration::from_secs(60);

    async fn listen() -> (TcpListener, LogstashExporter) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, LogstashExporter::new("127.0.0.1", port).unwrap())
    }

    fn event(user: &str) -> AuditEvent {
        AuditEvent::new(EventType::SessionStart, user, "session")
    }

    /// The users of the next `count` events.
    async fn users(stream: &mut BufReader<TcpStream>, count: usize) -> Vec<String> {
        let mut users = Vec::new();
        for _ in 0..count {
            let mut line = String::new();
            let read = tokio::time::timeout(WAIT, stream.read_line(&mut line));
            read.await.unwrap().unwrap();
            users.push(serde_json::from_str::<AuditEvent>(&line).unwrap().user);
        }
        users
    }

    #[test]
    fn hosts_are_names_or_addresses() {
        for host in [
            "localhost",
            "logstash.example.com",
            "my-server-01.internal.example.com",
            "my_container",
            "127.0.0.1",
            "::1",
            "2001:db8::1",
        ] {
            assert!(LogstashExporter::new(host, 5044).is_ok(), "{host}");
        }
        for host in ["", "-invalid", "invalid-", "a..b", "a b", "a@b", "a:1"] {
            assert!(LogstashExporter::new(host, 5044).is_err(), "{host}");
        }
    }

    #[tokio::test]
    async fn events_are_lines_on_one_connection() {
        let (listener, exporter) = listen().await;
        exporter.connect().await.unwrap();
        let mut server = BufReader::new(listener.accept().await.unwrap().0);
        exporter
            .export_batch(&[event("1"), event("2")])
            .await
            .unwrap();
        exporter.export_batch(&[event("3")]).await.unwrap();
        assert_eq!(users(&mut server, 3).await, ["1", "2", "3"]);
        exporter.close().await.unwrap();
        exporter.close().await.unwrap();
        assert_eq!(server.read_line(&mut String::new()).await.unwrap(), 0);
    }

    /// The first write after the end of the server would have no error.
    #[tokio::test]
    async fn a_closed_connection_is_made_again() {
        let (listener, exporter) = listen().await;
        exporter.export_batch(&[event("1")]).await.unwrap();
        let mut server = BufReader::new(listener.accept().await.unwrap().0);
        assert_eq!(users(&mut server, 1).await, ["1"]);
        drop(server);
        let closed = async {
            loop {
                let mut connection = exporter.connection.lock().await;
                if is_closed(&mut **connection.as_mut().unwrap()) {
                    return;
                }
                drop(connection);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(WAIT, closed).await.unwrap();
        exporter.export_batch(&[event("2")]).await.unwrap();
        let mut server = BufReader::new(listener.accept().await.unwrap().0);
        assert_eq!(users(&mut server, 1).await, ["2"]);

        drop((server, listener));
        let error = async {
            loop {
                if let Err(error) = exporter.export_batch(&[event("3")]).await {
                    return error;
                }
            }
        };
        let error = tokio::time::timeout(WAIT, error).await.unwrap();
        assert_eq!(error.written, 0);
    }

    /// It accepts the connection, and never says anything.
    #[tokio::test]
    async fn tls_with_a_silent_server_is_an_error() {
        let (listener, mut exporter) = listen().await;
        let provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(tokio_rustls::rustls::RootCertStore::empty())
            .with_no_client_auth();
        exporter.tls = Some(TlsConnector::from(Arc::new(config)));
        exporter.limit = Duration::from_millis(200);
        let events = [event("1")];
        let export = tokio::time::timeout(WAIT, exporter.export_batch(&events));
        let (error, _server) = tokio::join!(export, listener.accept());
        let error = error.unwrap().unwrap_err().to_string();
        assert!(error.contains("No connection in time"), "{error}");
    }

    #[tokio::test]
    async fn a_server_that_does_not_read_is_an_error() {
        let (listener, mut exporter) = listen().await;
        exporter.limit = Duration::from_millis(200);
        let events = vec![event("1").with_details(&"x".repeat(1000)); 1000];
        exporter.connect().await.unwrap();
        let _server = listener.accept().await.unwrap();
        let fill = async {
            loop {
                if let Err(error) = exporter.export_batch(&events).await {
                    return error.to_string();
                }
            }
        };
        let error = tokio::time::timeout(WAIT, fill).await.unwrap();
        assert_eq!(error, "The server does not read");
    }
}
