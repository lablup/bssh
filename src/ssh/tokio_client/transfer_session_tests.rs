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
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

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

/// What a server does with a request for SFTP.
#[derive(Clone, Copy)]
enum Sftp {
    Files,
    Refused,
    /// Sends this again and again after its version, whatever it is asked for.
    Noise {
        start: &'static [u8],
        repeated: &'static [u8],
        pause: Duration,
    },
}

/// Lets everybody in.
struct TestServer {
    sftp: Sftp,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

async fn send_noise(channel: Channel<Msg>, start: &[u8], repeated: &[u8], pause: Duration) {
    let (mut requests, mut answers) = tokio::io::split(channel.into_stream());
    let version = [0, 0, 0, 5, 2, 0, 0, 0, 3];
    let _ = requests.read_exact(&mut [0; 9]).await;
    let mut result = answers.write_all(&[&version, start].concat()).await;
    tokio::spawn(async move { while let Ok(1..) = requests.read(&mut [0; 1000]).await {} });
    while result.is_ok() {
        tokio::time::sleep(pause).await;
        result = answers.write_all(repeated).await;
    }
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
        if matches!(self.sftp, Sftp::Refused) {
            // As OpenSSH does, this leaves the channel open.
            return session.channel_failure(id);
        }
        session.channel_success(id)?;
        let channel = self.channels.remove(&id).unwrap();
        if let Sftp::Noise {
            start,
            repeated,
            pause,
        } = self.sftp
        {
            tokio::spawn(send_noise(channel, start, repeated, pause));
        } else {
            crate::server::sftp_loop::run(channel.into_stream(), Files).await;
        }
        Ok(())
    }
}

/// A session with a server of its own, and how often it has logged in.
async fn start(sftp: Sftp) -> (TransferSession, Arc<AtomicU64>) {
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
                sftp,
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
    let connect = move |_| {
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
    let (mut session, logins) = start(Sftp::Files).await;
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
    let (mut session, logins) = start(Sftp::Files).await;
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

/// Bytes alone do not bring a file any further.
#[tokio::test]
async fn a_server_that_only_makes_noise_is_given_up() {
    let runs = [
        // The parts of an answer that is never complete.
        (&[0, 3, 0, 0, 103][..], &[0][..], Duration::from_millis(50)),
        // Answers to a request that nobody has made.
        (
            &[],
            &[
                0, 0, 0, 17, 101, 0, 99, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
            Duration::from_millis(10),
        ),
    ]
    .map(|(start, repeated, pause)| async move {
        let directory = tempfile::tempdir().unwrap();
        let (mut session, logins) = self::start(Sftp::Noise {
            start,
            repeated,
            pause,
        })
        .await;
        let path = directory.path().join("file");
        let result = download(&mut session, "/file", &path);
        let result = tokio::time::timeout(STEP_LIMIT * 12, result).await;
        let error = result.expect("the transfer has no end").unwrap_err();
        assert_eq!(no_answer(&error), Some(&NoAnswer::ToStep), "{error:#}");
        assert_eq!(logins.load(Ordering::Relaxed), 1);
    });
    futures::future::join_all(runs).await;
}

#[tokio::test]
async fn a_server_without_sftp_is_an_error_at_once() {
    let directory = tempfile::tempdir().unwrap();
    let (mut session, logins) = start(Sftp::Refused).await;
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
    let (received, progress) = (AtomicU64::new(0), AtomicU64::new(0));
    // The parts of answers, and how much each one has.
    let slow = async |pause, parts, count| {
        for part in 1..=10 * parts {
            tokio::time::sleep(pause).await;
            received.fetch_add(1, Ordering::Relaxed);
            if part % parts == 0 {
                progress.fetch_add(count, Ordering::Relaxed);
            }
        }
    };
    let done = || progress.load(Ordering::Relaxed);
    let limit = || STEP_LIMIT;
    let yes = || std::future::ready(true);
    let work = slow(STEP_LIMIT * 9 / 10, 1, MIN_PROGRESS);
    let ended = while_answered(&received, done, yes, limit, work).await;
    assert_eq!(ended, Ok(()));
    // The answer to the question waits behind the data on a slow connection.
    let never = std::future::pending;
    let limit = || ALIVE_LIMIT * 4;
    let work = slow(ALIVE_LIMIT, 3, MIN_PROGRESS);
    let ended = while_answered(&received, done, never, limit, work).await;
    assert_eq!(ended, Ok(()));
    // Two answers whose parts take longer than the limit.
    let large = async {
        for part in 1..=16 {
            tokio::time::sleep(STEP_LIMIT * 9 / 10).await;
            received.fetch_add(MAX_ANSWER / 8, Ordering::Relaxed);
            if part % 8 == 0 {
                progress.fetch_add(MAX_ANSWER, Ordering::Relaxed);
            }
        }
    };
    let ended = while_answered(&received, done, yes, || STEP_LIMIT, large).await;
    assert_eq!(ended, Ok(()));
    // An answer that never ends.
    let endless = async {
        loop {
            tokio::time::sleep(STEP_LIMIT * 9 / 10).await;
            received.fetch_add(MAX_ANSWER / 8, Ordering::Relaxed);
        }
    };
    let ended = while_answered(&received, done, yes, || STEP_LIMIT, endless).await;
    assert_eq!(ended, Err::<(), _>(NoAnswer::ToStep));
    // Too little to matter, so that a server cannot keep a transfer for ever.
    let work = slow(QUIET / 2, 1000, MIN_PROGRESS / 1000);
    let limit = || QUIET * 1000;
    let ended = while_answered(&received, done, never, limit, work).await;
    assert_eq!(ended, Err(NoAnswer::ToStep));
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
        let ended = while_answered(&received, || 0, answer, || limit, stuck).await;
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
