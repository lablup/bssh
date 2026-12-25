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

//! OpenTelemetry audit event exporter.
//!
//! This module provides an exporter that sends audit events as log records to an
//! OpenTelemetry Collector using the OTLP protocol over gRPC.

use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_client::LogsServiceClient;
use opentelemetry_proto::tonic::common::v1::{
    AnyValue, InstrumentationScope, KeyValue, any_value::Value,
};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs, SeverityNumber};
use opentelemetry_proto::tonic::resource::v1::Resource;
use tonic::Code;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};

use super::event::{AuditEvent, EventResult, EventType};
use super::exporter::{AuditExporter, Unsent, root_certificates};

/// How long the connection and each request may take.
const LIMIT: Duration = Duration::from_secs(10);

/// What is wrong with the address of a collector.
///
/// # Errors
///
/// The reason, without the address, which can have a password.
pub fn check_endpoint(endpoint: &str) -> Result<url::Url, &'static str> {
    let url = url::Url::parse(endpoint).map_err(|_| "is not a URL")?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("must begin with http:// or https://");
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("has no host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not have a user name or a password, because they are not used");
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(
            "must have only a host and a port, because events are sent with \
             OTLP over gRPC, for which collectors use port 4317",
        );
    }
    Ok(url)
}

/// OpenTelemetry audit exporter.
///
/// Exports audit events as OpenTelemetry log records to an OTLP collector
/// using gRPC protocol. With an `https` endpoint, the certificate of the
/// collector is checked with the root certificates of the system.
///
/// # Example
///
/// ```no_run
/// use bssh::server::audit::otel::OtelExporter;
///
/// # async fn example() -> anyhow::Result<()> {
/// let exporter = OtelExporter::new("https://otel-collector.example.com:4317")?;
/// # Ok(())
/// # }
/// ```
pub struct OtelExporter {
    client: LogsServiceClient<Channel>,
}

/// How to connect to a collector. This needs no runtime.
///
/// # Errors
///
/// The endpoint is not valid, or the system has no root certificates for it.
fn channel(endpoint: &str) -> Result<Endpoint> {
    let url =
        check_endpoint(endpoint).map_err(|problem| anyhow::anyhow!("The endpoint {problem}"))?;
    let channel = Endpoint::from_shared(url.to_string())
        .context("Invalid endpoint")?
        .connect_timeout(LIMIT)
        .timeout(LIMIT)
        .http2_keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(LIMIT);
    if url.scheme() == "http" {
        return Ok(channel);
    }
    // Without a limit, the channel would wait forever for somebody who takes the
    // connection and says nothing, also after the limits of its requests.
    let tls = ClientTlsConfig::new()
        .trust_anchors(root_certificates()?.roots)
        .timeout(LIMIT);
    channel.tls_config(tls).context("Cannot use TLS")
}

/// What keeps an exporter for `endpoint`, which [`check_endpoint`] accepts, from
/// its start.
///
/// # Errors
///
/// See [`OtelExporter::new`].
pub(in crate::server) fn check_channel(endpoint: &str) -> Result<()> {
    channel(endpoint).map(drop)
}

impl OtelExporter {
    /// Create a new OpenTelemetry exporter. It connects for the first event, and
    /// again after an error.
    ///
    /// # Errors
    ///
    /// The endpoint is invalid, or the system has no root certificates for it.
    pub fn new(endpoint: &str) -> Result<Self> {
        let client = LogsServiceClient::new(channel(endpoint)?.connect_lazy());
        Ok(Self { client })
    }

    /// Returns how many records the collector refuses.
    async fn send(&self, events: &[AuditEvent]) -> Result<usize, tonic::Status> {
        let request = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(Resource {
                    attributes: vec![
                        attribute("service.name", "bssh-server"),
                        attribute("service.version", env!("CARGO_PKG_VERSION")),
                    ],
                    ..Resource::default()
                }),
                scope_logs: vec![ScopeLogs {
                    scope: Some(InstrumentationScope {
                        name: "bssh-audit".into(),
                        ..InstrumentationScope::default()
                    }),
                    log_records: events.iter().map(record).collect(),
                    ..ScopeLogs::default()
                }],
                ..ResourceLogs::default()
            }],
        };
        // The limit of the channel is only for the answer.
        let mut client = self.client.clone();
        let export = tokio::time::timeout(LIMIT, client.export(request));
        let response = export
            .await
            .map_err(|_| tonic::Status::deadline_exceeded("no answer in time"))??;
        let refused = response.into_inner().partial_success;
        let refused = refused.map_or(0, |partial| partial.rejected_log_records);
        Ok(usize::try_from(refused).unwrap_or(0).min(events.len()))
    }
}

fn attribute(key: &str, value: impl Into<String>) -> KeyValue {
    number_or_text(key, Value::StringValue(value.into()))
}

fn number_or_text(key: &str, value: Value) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue { value: Some(value) }),
        ..KeyValue::default()
    }
}

/// An event as a log record. The names of events and results are those of the
/// records in a file.
fn record(event: &AuditEvent) -> LogRecord {
    let (kind, result) = (event.event_type.name(), event.result.name());
    let time = u64::try_from(event.timestamp.as_nanosecond()).unwrap_or(0);
    let severity = severity(event.event_type, event.result);
    let texts = [
        ("event.id", Some(&event.id)),
        ("event.type", Some(&kind)),
        ("session.id", Some(&event.session_id)),
        ("user.name", Some(&event.user)),
        ("result", Some(&result)),
        (
            "client.ip",
            event.client_ip.map(|ip| ip.to_string()).as_ref(),
        ),
        ("file.path", event.path.as_ref()),
        ("file.dest_path", event.dest_path.as_ref()),
        ("protocol", event.protocol.as_ref()),
        ("details", event.details.as_ref()),
        ("method", event.method.as_ref()),
        ("key", event.key.as_ref()),
        ("command", event.command.as_ref()),
        ("operation", event.operation.as_ref()),
        ("rule", event.rule.as_ref()),
    ]
    .into_iter()
    .filter_map(|(key, value)| Some(attribute(key, value?)))
    .collect::<Vec<_>>();
    let count = |value: Option<u64>| value.map(|value| i64::try_from(value).unwrap_or(i64::MAX));
    let numbers = [
        ("file.bytes", count(event.bytes)),
        ("exit_status", event.exit_status.map(i64::from)),
        ("signal", event.signal.map(i64::from)),
        ("duration_ms", count(event.duration_ms)),
    ]
    .into_iter()
    .filter_map(|(key, value)| Some(number_or_text(key, Value::IntValue(value?))));
    LogRecord {
        time_unix_nano: time,
        observed_time_unix_nano: time,
        severity_number: severity.into(),
        severity_text: severity
            .as_str_name()
            .trim_start_matches("SEVERITY_NUMBER_")
            .into(),
        body: Some(AnyValue {
            value: Some(Value::StringValue(format!(
                "{kind} - {} - {result}",
                event.user
            ))),
        }),
        attributes: texts.into_iter().chain(numbers).collect(),
        ..LogRecord::default()
    }
}

/// Map event type and result to OpenTelemetry severity level.
fn severity(event_type: EventType, result: EventResult) -> SeverityNumber {
    match event_type {
        EventType::SuspiciousActivity | EventType::IpBlocked | EventType::EventsLost => {
            SeverityNumber::Error
        }
        // Many commands and shells end with another status than 0.
        EventType::CommandExecuted | EventType::ShellEnded if result == EventResult::Failure => {
            SeverityNumber::Info
        }
        _ => match result {
            EventResult::Success | EventResult::Allowed => SeverityNumber::Info,
            EventResult::Failure | EventResult::Denied => SeverityNumber::Warn,
            EventResult::Error => SeverityNumber::Error,
        },
    }
}

#[async_trait]
impl AuditExporter for OtelExporter {
    async fn connect(&self) -> Result<()> {
        self.send(&[]).await.context("Cannot reach the collector")?;
        Ok(())
    }

    async fn export_batch(&self, events: &[AuditEvent]) -> Result<usize, Unsent> {
        match self.send(events).await {
            Ok(refused) => Ok(refused),
            // It would refuse them again. After all other errors, the collector or
            // its configuration may change.
            Err(status) if status.code() == Code::InvalidArgument => {
                tracing::debug!("The collector refuses events: {status}");
                Ok(events.len())
            }
            Err(status) => Err(anyhow::Error::from(status).into()),
        }
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_have_a_host_and_a_port() {
        for endpoint in [
            "http://localhost:4317",
            "https://otel-collector.example.com:4317/",
            "http://[::1]:4317",
        ] {
            assert!(check_endpoint(endpoint).is_ok(), "{endpoint}");
        }
        for (endpoint, expected) in [
            ("", "not a URL"),
            ("collector", "not a URL"),
            ("collector:4317", "must begin"),
            ("grpc://collector:4317", "must begin"),
            ("http://user:secret@collector:4317", "password"),
            ("http://collector:4318/v1/logs", "gRPC"),
            ("http://collector:4317?a=b", "gRPC"),
        ] {
            let problem = check_endpoint(endpoint).unwrap_err();
            assert!(problem.contains(expected), "{endpoint}: {problem}");
        }
    }

    #[test]
    fn records_have_all_fields_of_an_event() {
        let event = AuditEvent::new(EventType::FileUploaded, "alice", "session")
            .with_client_ip("192.0.2.1".parse().unwrap())
            .with_path("/a\nb")
            .with_bytes(7)
            .with_result(EventResult::Failure)
            .with_duration(Duration::from_secs(2));
        let record = record(&event);
        assert_eq!(record.severity_text, "WARN");
        let time = i128::from(record.time_unix_nano);
        assert_eq!(time, event.timestamp.as_nanosecond());
        let value = |key: &str| {
            let attribute = record.attributes.iter().find(|found| found.key == key);
            attribute.and_then(|found| found.value.clone()?.value)
        };
        let text = |text: &str| Some(Value::StringValue(text.into()));
        assert_eq!(value("event.type"), text("file_uploaded"));
        assert_eq!(value("event.id"), text(&event.id));
        assert_eq!(value("result"), text("failure"));
        assert_eq!(value("user.name"), text("alice"));
        assert_eq!(value("client.ip"), text("192.0.2.1"));
        assert_eq!(value("file.path"), text(r"/a\nb"));
        assert_eq!(value("file.bytes"), Some(Value::IntValue(7)));
        assert_eq!(value("duration_ms"), Some(Value::IntValue(2000)));
        assert_eq!(value("command"), None);
    }

    #[test]
    fn severity_depends_on_type_and_result() {
        for (kind, result, expected) in [
            (
                EventType::AuthSuccess,
                EventResult::Success,
                SeverityNumber::Info,
            ),
            (
                EventType::AuthFailure,
                EventResult::Failure,
                SeverityNumber::Warn,
            ),
            (
                EventType::TransferDenied,
                EventResult::Denied,
                SeverityNumber::Warn,
            ),
            (
                EventType::CommandExecuted,
                EventResult::Failure,
                SeverityNumber::Info,
            ),
            (
                EventType::CommandExecuted,
                EventResult::Error,
                SeverityNumber::Error,
            ),
            (
                EventType::IpBlocked,
                EventResult::Denied,
                SeverityNumber::Error,
            ),
        ] {
            assert_eq!(severity(kind, result), expected, "{kind:?} {result:?}");
        }
    }
}
