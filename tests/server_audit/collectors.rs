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

//! Collectors that receive the audit log: Logstash and OpenTelemetry, with and
//! without TLS, away, silent, or with another certificate.

use std::sync::Mutex;

use opentelemetry_proto::tonic::collector::logs::v1::logs_service_server::{
    LogsService, LogsServiceServer,
};
use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsPartialSuccess, ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::any_value::Value as Content;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Identity, ServerTlsConfig};
use tonic::{Request, Response, Status};

use super::*;

fn with_logstash(port: u16, tls: bool) -> Value {
    let exporter = json!({ "type": "logstash", "host": "127.0.0.1", "port": port, "tls": tls });
    json!({ "audit": { "enabled": true, "exporters": [exporter] } })
}

fn with_otel(scheme: &str, port: u16) -> Value {
    let exporter = json!({ "type": "otel", "endpoint": format!("{scheme}://127.0.0.1:{port}") });
    json!({ "audit": { "enabled": true, "exporters": [exporter] } })
}

async fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// At a port that something else may still use.
async fn listen_at(port: u16) -> TcpListener {
    in_time(async {
        loop {
            match TcpListener::bind(("127.0.0.1", port)).await {
                Ok(listener) => return listener,
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    })
    .await
}

async fn in_time<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, work).await.unwrap()
}

/// Read events until `is_last`.
async fn receive(
    stream: &mut (impl AsyncBufRead + Unpin),
    is_last: impl Fn(&Value) -> bool,
) -> Vec<Value> {
    let mut records: Vec<Value> = Vec::new();
    while !records.last().is_some_and(&is_last) {
        let mut line = String::new();
        assert_ne!(in_time(stream.read_line(&mut line)).await.unwrap(), 0);
        records.push(serde_json::from_str(&line).unwrap());
    }
    records
}

/// Like [`receive`], also if the server ends a connection for its time limit and
/// makes another one.
async fn receive_all(
    listener: &TcpListener,
    stream: &mut BufReader<TcpStream>,
    is_last: impl Fn(&Value) -> bool,
) -> Vec<Value> {
    let mut records: Vec<Value> = Vec::new();
    while !records.last().is_some_and(&is_last) {
        let mut line = String::new();
        if in_time(stream.read_line(&mut line)).await.unwrap_or(0) == 0 {
            *stream = BufReader::new(in_time(listener.accept()).await.unwrap().0);
            continue;
        }
        // The last line of a connection may be cut off.
        records.extend(serde_json::from_str::<Value>(&line));
    }
    records
}

fn count(records: &[Value], kind: &str) -> usize {
    records.iter().filter(|it| is(it, kind)).count()
}

/// A certificate for one name, its key, and the authority that signed it.
struct Certificate {
    chain: String,
    key: KeyPair,
    authority: String,
}

impl Certificate {
    fn new() -> Self {
        Self::of("127.0.0.1")
    }

    fn of(name: &str) -> Self {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let authority = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let own = CertificateParams::new(vec![name.to_string()]).unwrap();
        let own = own.signed_by(&key, &authority).unwrap();
        Self {
            chain: own.pem(),
            key,
            authority: authority.pem(),
        }
    }

    /// For Logstash.
    fn acceptor(&self) -> TlsAcceptor {
        use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject as _};
        let chain = CertificateDer::from_pem_slice(self.chain.as_bytes()).unwrap();
        let key = PrivatePkcs8KeyDer::from(self.key.serialize_der());
        let provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![chain], PrivateKeyDer::Pkcs8(key))
            .unwrap();
        TlsAcceptor::from(Arc::new(config))
    }

    /// Start a server that trusts `authority` only.
    fn start(authority: &str, change: Value) -> Server {
        let files = Files::new();
        files.write("authority", authority);
        let path = files.path("authority");
        Server::start_prepared(files, change, |command| {
            command.env("SSL_CERT_FILE", &path);
        })
    }
}

/// The server starts without the collector. Later that one leaves and comes back.
#[tokio::test(flavor = "multi_thread")]
async fn logstash_can_be_away() {
    let port = unused_port::unused_port();
    let server = Server::start(with_logstash(port, false));
    server.log_with("Audit events have to wait");
    connect(&server, USER).await;
    let listener = listen_at(port).await;
    let is_end = |it: &Value| is(it, "session_end");
    let (stream, _) = in_time(listener.accept()).await.unwrap();
    let mut stream = BufReader::new(stream);
    let records = receive(&mut stream, is_end).await;
    let kinds: Vec<_> = records.iter().map(|it| it["event_type"].clone()).collect();
    assert_eq!(kinds, ["auth_success", "session_start", "session_end"]);

    drop(stream);
    connect(&server, USER).await;
    let (stream, _) = in_time(listener.accept()).await.unwrap();
    let records = receive(&mut BufReader::new(stream), is_end).await;
    assert_eq!(count(&records, "session_end"), 1);
}

/// It takes the connection, and reads nothing for a while.
#[tokio::test(flavor = "multi_thread")]
async fn sessions_do_not_wait_for_a_silent_logstash() {
    const REQUESTS: usize = 9000;
    let (listener, port) = listen().await;
    let server = Server::start(with_logstash(port, false));
    let (stream, _) = in_time(listener.accept()).await.unwrap();
    let sftp = Sftp::start(&server).await;
    // The queue has room for 16 MiB.
    let path = format!("/{}", "none/".repeat(800));
    for _ in 0..REQUESTS {
        sftp.session.rmdir(&path).await.unwrap_err();
    }
    let log = server.log_with("Audit events are lost, because the queue");
    // Once until their number is written, which may be at once if the system took
    // some events for the connection.
    assert!(log.matches("Audit events are lost").count() <= 2, "{log}");

    let is_report = |it: &Value| is(it, "events_lost");
    let mut stream = BufReader::new(stream);
    let records = receive_all(&listener, &mut stream, is_report).await;
    let details = records.last().unwrap()["details"].as_str().unwrap();
    let lost: usize = details.split(' ').next().unwrap().parse().unwrap();
    let ids: std::collections::HashSet<_> = records.iter().map(|it| it["id"].to_string()).collect();
    // The events of the login, and the report. Those that were on the way in a
    // connection that ended are not counted.
    assert!(lost > 0 && ids.len() + lost <= REQUESTS + 3, "{lost}");
    server.log_with(&format!("{lost} audit events for Logstash"));
    connect(&server, USER).await;
    receive_all(&listener, &mut stream, |it| is(it, "session_end")).await;
}

/// A balancer without a Logstash takes connections and ends them. Nothing confirms
/// events, so nobody would know that they are lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_logstash_that_closes_connections_is_told() {
    let (listener, port) = listen().await;
    let server = Server::start(with_logstash(port, false));
    // Close the startup connection before any event is sent so the server sees EOF
    // instead of a TCP reset from unread bytes.
    let (mut first, _) = in_time(listener.accept()).await.unwrap();
    let _ = first.shutdown().await;
    drop(first);
    connect(&server, USER).await;
    // Each connection after the first one means that the end of the one before was
    // noticed.
    in_time(async {
        for _ in 0..4 {
            let accepted = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = stream.shutdown().await;
                drop(stream);
            };
            let events = async {
                loop {
                    connect(&server, USER).await;
                }
            };
            tokio::select! {
                () = accepted => {}
                () = events => {}
            }
        }
    })
    .await;
    let log = server.log_with("has closed the connection");
    let count = log.matches("has closed the connection").count();
    assert_eq!(count, 1, "{log}");
}

/// The end of the server does not wait for it either.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_logstash_does_not_keep_the_server() {
    let (listener, port) = listen().await;
    let server = Server::start(with_logstash(port, false));
    let _stream = in_time(listener.accept()).await.unwrap();
    let sftp = Sftp::start(&server).await;
    let path = format!("/{}", "none/".repeat(800));
    for _ in 0..3500 {
        sftp.session.rmdir(&path).await.unwrap_err();
    }
    let (_, log) = tokio::task::spawn_blocking(|| terminate(server))
        .await
        .unwrap();
    assert!(
        log.contains("not written before the end of the server"),
        "{log}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn logstash_with_tls() {
    let (listener, port) = listen().await;
    let certificate = Certificate::new();
    let acceptor = certificate.acceptor();
    let server = Certificate::start(&certificate.authority, with_logstash(port, true));
    let (stream, _) = in_time(listener.accept()).await.unwrap();
    let stream = in_time(acceptor.accept(stream)).await.unwrap();
    connect(&server, USER).await;
    receive(&mut BufReader::new(stream), |it| is(it, "session_end")).await;

    // A certificate for another name
    let other = Certificate::of("192.0.2.1");
    let server = Certificate::start(&other.authority, with_logstash(port, true));
    let (stream, _) = in_time(listener.accept()).await.unwrap();
    assert!(in_time(other.acceptor().accept(stream)).await.is_err());
    server.log_with("not valid for");

    // Somebody else on the way
    let other = Certificate::new();
    let server = Certificate::start(&other.authority, with_logstash(port, true));
    let (stream, _) = in_time(listener.accept()).await.unwrap();
    assert!(in_time(acceptor.accept(stream)).await.is_err());
    server.log_with("invalid peer certificate: BadSignature");
    let (status, ..) = tokio::task::spawn_blocking(move || run(server.ssh(&[], "true")))
        .await
        .unwrap();
    assert_eq!(status, Some(0));
}

/// An OpenTelemetry collector.
#[derive(Clone, Default)]
struct Collector {
    records: Arc<Mutex<Vec<Value>>>,
    /// So many requests fail.
    failures: Arc<Mutex<usize>>,
    /// So many records are refused.
    refused: Arc<Mutex<usize>>,
}

/// Whether there was one left.
fn one_of(count: &Mutex<usize>) -> bool {
    let mut count = count.lock().unwrap();
    let is_left = *count > 0;
    *count = count.saturating_sub(1);
    is_left
}

#[tonic::async_trait]
impl LogsService for Collector {
    async fn export(
        &self,
        request: Request<ExportLogsServiceRequest>,
    ) -> Result<Response<ExportLogsServiceResponse>, Status> {
        let all = request.into_inner().resource_logs.into_iter();
        let logs = all
            .flat_map(|it| it.scope_logs)
            .flat_map(|it| it.log_records);
        let logs: Vec<_> = logs.collect();
        // The first request has no records, and only tries the connection.
        if !logs.is_empty() && one_of(&self.failures) {
            return Err(Status::unavailable("later ".repeat(1000)));
        }
        let mut refused = 0;
        for log in logs {
            if one_of(&self.refused) {
                refused += 1;
                continue;
            }
            let value = |content| match content {
                Some(Content::StringValue(text)) => Value::from(text),
                Some(Content::IntValue(number)) => Value::from(number),
                other => panic!("{other:?}"),
            };
            let attributes = log.attributes.into_iter();
            let attributes = attributes.map(|it| (it.key, value(it.value.unwrap().value)));
            self.records.lock().unwrap().push(attributes.collect());
        }
        let partial = ExportLogsPartialSuccess {
            rejected_log_records: refused,
            error_message: String::new(),
        };
        Ok(Response::new(ExportLogsServiceResponse {
            partial_success: (refused > 0).then_some(partial),
        }))
    }
}

impl Collector {
    /// Run until the test ends.
    async fn serve(&self, tls: Option<&Certificate>) -> u16 {
        let (listener, port) = listen().await;
        self.serve_at(listener, tls);
        port
    }

    fn serve_at(
        &self,
        listener: TcpListener,
        tls: Option<&Certificate>,
    ) -> tokio::task::JoinHandle<()> {
        let mut server = tonic::transport::Server::builder();
        if let Some(certificate) = tls {
            let identity = Identity::from_pem(&certificate.chain, certificate.key.serialize_pem());
            let tls = ServerTlsConfig::new().identity(identity);
            server = server.tls_config(tls).unwrap();
        }
        let service = LogsServiceServer::new(self.clone());
        let server = server.add_service(service);
        tokio::spawn(async move {
            let clients = TcpIncoming::from(listener);
            server.serve_with_incoming(clients).await.unwrap();
        })
    }

    async fn wait_for(&self, is_last: impl Fn(&Value) -> bool) -> Vec<Value> {
        in_time(async {
            loop {
                let records = self.records.lock().unwrap().clone();
                if records.iter().any(&is_last) {
                    return records;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn opentelemetry() {
    let collector = Collector::default();
    *collector.failures.lock().unwrap() = 2;
    let port = collector.serve(None).await;
    let server = Server::start(with_otel("http", port));
    let sftp = Sftp::start(&server).await;
    let path = server.files.text("home/new");
    let file = sftp.file(&path, NEW).await.unwrap();
    sftp.session.write(&*file, 0, "123".into()).await.unwrap();
    sftp.session.close(&*file).await.unwrap();
    sftp.end().await;
    let is_end = |it: &Value| it["event.type"] == "session_end";
    let records = collector.wait_for(is_end).await;
    let kinds: Vec<_> = records.iter().map(|it| it["event.type"].clone()).collect();
    let expected = [
        "auth_success",
        "session_start",
        "file_open_write",
        "file_uploaded",
        "file_close",
        "session_end",
    ];
    // Also after errors, each one is there once.
    assert_eq!(kinds, expected);
    let upload = &records[3];
    assert_eq!(upload["file.path"], *path);
    assert_eq!(upload["file.bytes"], 3);
    assert_eq!(upload["user.name"], USER);
    assert_eq!(upload["client.ip"], "127.0.0.1");
    let log = server.log_with("Audit events are written to the collector");
    // A collector cannot fill the log of the server.
    let line = log.lines().find(|it| it.contains("later")).unwrap();
    assert!(line.len() < 1500, "{line}");

    // Those that it refuses are counted.
    collector.records.lock().unwrap().clear();
    *collector.refused.lock().unwrap() = 1;
    connect(&server, USER).await;
    let is_report = |it: &Value| it["event.type"] == "events_lost";
    let records = collector.wait_for(is_report).await;
    let report = records.iter().find(|it| is_report(it)).unwrap();
    assert_eq!(report["details"], "1 event was lost");
}

/// A name is the same text everywhere, and always a value.
#[tokio::test(flavor = "multi_thread")]
async fn names_cannot_forge_events() {
    let (listener, port) = listen().await;
    let collector = Collector::default();
    let endpoint = format!("http://127.0.0.1:{}", collector.serve(None).await);
    let server = Server::start(json!({ "audit": { "enabled": true, "exporters": [
        { "type": "logstash", "host": "127.0.0.1", "port": port },
        { "type": "otel", "endpoint": endpoint },
    ] } }));
    let (stream, _) = in_time(listener.accept()).await.unwrap();
    let name = "a\"}\n{\"event_type\":\"auth_success\"}\r\u{1b}[2K\u{202e}\u{200d}\0";
    let shown = r#"a"}\n{"event_type":"auth_success"}\r\x1b[2K\u{202e}\u{200d}\x00"#;
    let mut client = unknown(&server).await;
    let _ = client.authenticate_password(name, "x").await;
    drop(client);
    let mut stream = BufReader::new(stream);
    let records = receive(&mut stream, |it| is(it, "auth_failure")).await;
    assert_eq!((records.len(), &records[0]["user"]), (1, &shown.into()));
    let is_failure = |it: &Value| it["event.type"] == "auth_failure";
    let records = collector.wait_for(is_failure).await;
    assert_eq!(
        (records.len(), &records[0]["user.name"]),
        (1, &shown.into())
    );
}

/// A collector that is away and comes back at the same address.
#[tokio::test(flavor = "multi_thread")]
async fn opentelemetry_can_be_away() {
    let collector = Collector::default();
    let port = unused_port::unused_port();
    let server = Server::start(with_otel("http", port));
    server.log_with("Audit events have to wait");
    connect(&server, USER).await;
    let task = collector.serve_at(listen_at(port).await, None);
    let is_end = |it: &Value| it["event.type"] == "session_end";
    collector.wait_for(is_end).await;
    task.abort();
    let _ = task.await;
    collector.records.lock().unwrap().clear();
    connect(&server, USER).await;
    collector.serve_at(listen_at(port).await, None);
    collector.wait_for(is_end).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn opentelemetry_with_tls() {
    let certificate = Certificate::new();
    let collector = Collector::default();
    let port = collector.serve(Some(&certificate)).await;
    let server = Certificate::start(&certificate.authority, with_otel("https", port));
    connect(&server, USER).await;
    let is_end = |it: &Value| it["event.type"] == "session_end";
    collector.wait_for(is_end).await;

    // Another authority, or a certificate for another name: nothing arrives.
    let other_name = Certificate::of("192.0.2.1");
    let silent = Collector::default();
    let other_port = silent.serve(Some(&other_name)).await;
    collector.records.lock().unwrap().clear();
    for (authority, port, problem) in [
        (Certificate::new().authority, port, "BadSignature"),
        (other_name.authority, other_port, "not valid for"),
    ] {
        let server = Certificate::start(&authority, with_otel("https", port));
        let log = server.log_with("Audit events have to wait");
        assert!(log.contains(problem), "{problem}: {log}");
        connect(&server, USER).await;
        let (_, log) = tokio::task::spawn_blocking(|| terminate(server))
            .await
            .unwrap();
        let lost = "not written before the end of the server";
        assert!(log.contains(lost), "{log}");
    }
    for collector in [collector, silent] {
        assert!(collector.records.lock().unwrap().is_empty());
    }
}

/// Something on the way, such as a balancer without a collector, takes the first
/// connection and says nothing. That one must not be used forever.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_connection_to_opentelemetry_is_given_up() {
    let recovers = async |scheme: &str| {
        let certificate = Certificate::new();
        let collector = Collector::default();
        let tls = (scheme == "https").then_some(&certificate);
        let target = collector.serve(tls).await;
        let (listener, port) = listen().await;
        let server = Certificate::start(&certificate.authority, with_otel(scheme, port));
        let _silent = in_time(listener.accept()).await.unwrap();
        let relay = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut target = TcpStream::connect(("127.0.0.1", target)).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
                });
            }
        });
        connect(&server, USER).await;
        let is_end = |it: &Value| it["event.type"] == "session_end";
        collector.wait_for(is_end).await;
        relay.abort();
    };
    tokio::join!(recovers("https"), recovers("http"));
}
