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

//! Sessions with a server that does not answer everything.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Data, FileAttributes, Handle, OpenFlags, SftpHandle, Status, StatusCode, Version,
};

use super::super::file_transfer::{Attempts, download_file_with, upload_file_with};
use super::super::{AuthMethod, ServerCheckMethod};
use super::*;

/// The path of a file that is never opened.
const STUCK: &str = "/stuck";

/// Every other file has its path as content.
struct Files;

impl russh_sftp::server::Handler for Files {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, StatusCode> {
        Ok(Version::new())
    }

    async fn open(
        &mut self,
        id: u32,
        path: String,
        _flags: OpenFlags,
        _attributes: FileAttributes,
    ) -> Result<Handle, StatusCode> {
        if path == STUCK {
            std::future::pending().await
        }
        let handle = path.into();
        Ok(Handle { id, handle })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        _length: u32,
    ) -> Result<Data, StatusCode> {
        match handle.as_bytes().get(offset as usize..) {
            Some(data @ [_, ..]) => Ok(Data {
                id,
                data: data.to_vec(),
            }),
            _ => Err(StatusCode::Eof),
        }
    }

    /// The disk of the server hangs.
    async fn write(
        &mut self,
        _id: u32,
        _handle: SftpHandle,
        _offset: u64,
        _data: Vec<u8>,
    ) -> Result<Status, StatusCode> {
        std::future::pending().await
    }

    async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, StatusCode> {
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: String::new(),
        })
    }
}

/// Lets everybody in.
struct TestServer {
    has_sftp: bool,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        _name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.has_sftp {
            // As OpenSSH does, this leaves the channel open.
            return session.channel_failure(id);
        }
        session.channel_success(id)?;
        let channel = self.channels.remove(&id).unwrap();
        crate::server::sftp_loop::run(channel.into_stream(), Files).await;
        Ok(())
    }
}

/// A session with a server of its own, and how often it has logged in.
async fn start(has_sftp: bool) -> (TransferSession, Arc<AtomicU64>) {
    let mut config = server::Config::default();
    let key = russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519);
    let key = key.unwrap();
    let line = key.public_key().to_openssh().unwrap();
    // This check writes to no file.
    let check = ServerCheckMethod::with_public_key(line.split(' ').nth(1).unwrap());
    config.keys = vec![key];
    // As bssh-server has them.
    config.maximum_packet_size = 65535;
    config.window_size = 8 << 20;
    let config = Arc::new(config);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0));
    let listener = listener.await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let handler = TestServer {
                has_sftp,
                channels: HashMap::new(),
            };
            let config = Arc::clone(&config);
            tokio::spawn(async move {
                if let Ok(session) = server::run_stream(config, socket, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    let logins = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&logins);
    let connect = move || {
        counted.fetch_add(1, Ordering::Relaxed);
        let check = check.clone();
        async move {
            let password = AuthMethod::with_password("secret");
            Ok(Client::connect(address, "user", password, check).await?)
        }
        .boxed()
    };
    let session = TransferSession::new("the host".to_string(), Box::new(connect));
    (session, logins)
}

async fn download(session: &mut TransferSession, path: &str, to: &Path) -> anyhow::Result<()> {
    let created = Arc::new(Mutex::default());
    let step = |sftp: Arc<SftpClient>| {
        let created = Arc::clone(&created);
        async move { Ok(download_file_with(&sftp, path, to, created, 0).await?) }
    };
    session.run(step).await
}

/// The connection works, so this is not a reason for another login either.
#[tokio::test]
async fn a_file_without_an_answer_ends_alone() {
    let directory = tempfile::tempdir().unwrap();
    let (mut session, logins) = start(true).await;
    for path in ["/first", STUCK, "/last", STUCK, STUCK, STUCK] {
        let local = directory.path().join(&path[1..]);
        let result = download(&mut session, path, &local).await;
        if path == STUCK {
            let error = result.unwrap_err();
            assert_eq!(no_answer(&error), Some(&NoAnswer::ToStep), "{error:#}");
        } else {
            result.unwrap();
            assert_eq!(std::fs::read_to_string(local).unwrap(), path);
        }
    }
    // Now it is time to give up.
    let result = download(&mut session, "/first", &directory.path().join("first")).await;
    let error = format!("{:#}", result.unwrap_err());
    assert_eq!(error, "the host did not answer 3 times in a row");
    assert_eq!(logins.load(Ordering::Relaxed), 1);
}

/// More data waits than the server takes, and it still tells that it is there.
#[tokio::test]
async fn a_disk_that_hangs_is_no_lost_connection() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source");
    let file = std::fs::File::create(&source).unwrap();
    file.set_len(64 << 20).unwrap();
    let (mut session, logins) = start(true).await;
    let attempts = Arc::new(Attempts::default());
    let step = |sftp: Arc<SftpClient>| {
        let (source, attempts) = (source.clone(), Arc::clone(&attempts));
        async move { Ok(upload_file_with(&sftp, &source, "/copy", &attempts).await?) }
    };
    let error = session.run(step).await.unwrap_err();
    assert_eq!(no_answer(&error), Some(&NoAnswer::ToStep), "{error:#}");
    let path = directory.path().join("file");
    download(&mut session, "/first", &path).await.unwrap();
    assert_eq!(logins.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_server_without_sftp_is_an_error_at_once() {
    let directory = tempfile::tempdir().unwrap();
    let (mut session, logins) = start(false).await;
    for path in ["/first", "/second"] {
        let result = download(&mut session, path, &directory.path().join("file")).await;
        let error = format!("{:#}", result.unwrap_err());
        // And not that a time is over.
        assert!(error.contains("SFTP request failed"), "{error}");
    }
    assert_eq!(logins.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn work_goes_on_as_long_as_the_server_answers() {
    let received = AtomicU64::new(0);
    let slow = async |pause| {
        for _ in 0..10 {
            tokio::time::sleep(pause).await;
            received.fetch_add(1, Ordering::Relaxed);
        }
    };
    let limit = || STEP_LIMIT;
    let yes = || std::future::ready(true);
    let work = slow(STEP_LIMIT * 9 / 10);
    assert_eq!(while_answered(&received, yes, limit, work).await, Ok(()));
    // The answer to the question waits behind the data on a slow connection.
    let never = std::future::pending;
    let work = slow(ALIVE_LIMIT);
    assert_eq!(while_answered(&received, never, limit, work).await, Ok(()));
}

#[tokio::test(start_paused = true)]
async fn work_ends_without_an_answer() {
    let received = AtomicU64::new(0);
    for (limit, is_there, expected, longest) in [
        (STEP_LIMIT, true, NoAnswer::ToStep, STEP_LIMIT * 2),
        // As at the end of a large file.
        (STEP_LIMIT * 5, true, NoAnswer::ToStep, STEP_LIMIT * 6),
        (STEP_LIMIT, false, NoAnswer::AtAll, QUIET + ALIVE_LIMIT * 2),
    ] {
        let start = Instant::now();
        let answer = async || is_there || std::future::pending().await;
        let stuck = std::future::pending::<()>();
        let ended = while_answered(&received, answer, || limit, stuck).await;
        assert_eq!(ended, Err(expected));
        let shortest = if is_there { limit } else { ALIVE_LIMIT };
        let waited = start.elapsed();
        assert!(waited >= shortest && waited <= longest, "{waited:?}");
    }
}

#[test]
fn only_errors_of_the_connection_ask_for_a_new_one() {
    let status = russh_sftp::protocol::Status {
        id: 0,
        status_code: russh_sftp::protocol::StatusCode::Failure,
        error_message: String::new(),
        language_tag: String::new(),
    };
    let error = |error: SftpError| {
        let error = super::super::Error::from(error);
        anyhow::Error::from(super::super::local_files::at_path("/file")(error))
    };
    assert!(!may_be_lost(&error(SftpError::Status(status))));
    assert!(!may_be_lost(&anyhow!("a local error")));
    assert!(may_be_lost(&error(SftpError::Timeout)));
    assert!(may_be_lost(&error(SftpError::UnexpectedBehavior(
        String::new()
    ))));
    assert!(may_be_lost(&NoAnswer::ToStep.into()));
}

#[test]
fn another_address_or_key_is_another_server() {
    let key = |algorithm| {
        let key = russh::keys::PrivateKey::random(&mut rand::rng(), algorithm).unwrap();
        Some(key.public_key().key_data().clone())
    };
    let (ed25519, ecdsa) = (
        key(russh::keys::Algorithm::Ed25519),
        key(russh::keys::Algorithm::Ecdsa {
            curve: russh::keys::EcdsaCurve::NistP256,
        }),
    );
    let server = |address: Option<&str>, host_key: &Option<_>| ServerIdentity {
        address: address.map(|address| address.parse().unwrap()),
        host_key: host_key.clone(),
    };
    let first = server(Some("192.0.2.1"), &ed25519);
    let other_key = key(russh::keys::Algorithm::Ed25519);
    for (second, difference) in [
        (server(Some("192.0.2.1"), &ed25519), None),
        // One server has a key of each type.
        (server(Some("192.0.2.1"), &ecdsa), None),
        (
            server(Some("192.0.2.1"), &other_key),
            Some("another host key"),
        ),
        (server(Some("192.0.2.2"), &ed25519), Some("another address")),
        (server(Some("192.0.2.2"), &ecdsa), Some("another address")),
    ] {
        assert_eq!(first.difference(&second), difference, "{second:?}");
    }
    // Behind a jump host there is no address.
    let (first, second) = (server(None, &ed25519), server(None, &other_key));
    assert_eq!(first.difference(&first), None);
    assert_eq!(first.difference(&second), Some("another host key"));
}
