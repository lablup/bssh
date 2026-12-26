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

//! An in-process SSH server that takes the password `fallback` and the code
//! `123456`, and logs what happens.

// Each test binary uses its own part of this module.
#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{Algorithm, Certificate, PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};

#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    /// Accepts the right code.
    Code,
    /// The same with another prompt.
    CodeFor(&'static str),
    /// Accepts the right code, and logs the input of a command until its end.
    CodeThenInput,
    /// Accepts any key.
    AcceptKey,
    /// Requires a public key first, then the right code.
    KeyThenCode,
    /// The same, and asks for a password again after a wrong one.
    PasswordAgain,
    /// The same as `Code` with a banner before the login.
    CodeAfterBanner(&'static str),
    /// Closes the connection when it receives a code.
    HangUpOnCode,
    /// Closes the connection when it receives a key. Offers no codes.
    HangUpOnKey,
    /// Closes the connection when it receives a password, the only method.
    HangUpOnPassword,
    /// Hangs up with a reason when it receives a password: the question for the
    /// methods was the only attempt that it allows.
    NoAttemptLeft,
    /// Accepts any password and then requires a public key.
    PasswordThenKey,
    /// Never answers when a key is offered.
    Silent,
}

#[derive(Clone)]
struct TestServer {
    mode: Mode,
    /// Authentication and session events of all connections, in order.
    log: Arc<Mutex<Vec<String>>>,
    /// The user name of each verified key, in order.
    users: Arc<Mutex<Vec<String>>>,
    /// The verified keys, in the same order.
    keys: Arc<Mutex<Vec<PublicKey>>>,
    /// `NAME=value` of each environment request.
    environment: Arc<Mutex<Vec<String>>>,
    /// See [`RunningServer::only_key`].
    only_key: Arc<Mutex<Option<PublicKey>>>,
    /// See [`RunningServer::offers`].
    offers: Arc<Mutex<Vec<(PublicKey, String)>>>,
}

impl TestServer {
    fn log(&self, event: impl Into<String>) {
        self.log.lock().unwrap().push(event.into());
    }

    fn finish(&self, name: &str, id: ChannelId, session: &mut Session) -> anyhow::Result<()> {
        self.log(name);
        session.channel_success(id)?;
        session.exit_status_request(id, 0)?;
        session.eof(id)?;
        session.close(id)?;
        Ok(())
    }
}

impl server::Server for TestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl server::Handler for TestServer {
    type Error = anyhow::Error;

    async fn authentication_banner(&mut self) -> anyhow::Result<Option<String>> {
        Ok(match self.mode {
            Mode::CodeAfterBanner(banner) => Some(banner.to_string()),
            _ => None,
        })
    }

    async fn auth_password(&mut self, _user: &str, password: &str) -> anyhow::Result<Auth> {
        self.log(format!("password {password}"));
        if self.mode == Mode::HangUpOnPassword {
            anyhow::bail!("hang up");
        }
        Ok(if self.mode == Mode::PasswordThenKey {
            Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::PublicKey][..])),
                partial_success: true,
            }
        } else if password == "fallback" {
            Auth::Accept
        } else if self.mode == Mode::PasswordAgain {
            Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::Password][..])),
                partial_success: false,
            }
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: server::PublicKeyOffer<'_>,
    ) -> anyhow::Result<Auth> {
        let offered = (offer.public_key.clone(), offer.algorithm.to_string());
        self.offers.lock().unwrap().push(offered);
        let only_key = self.only_key.lock().unwrap().clone();
        if only_key.is_some_and(|key| key.key_data() != offer.public_key.key_data()) {
            return Ok(Auth::reject());
        }
        if self.mode == Mode::Silent {
            self.log("offer");
            std::future::pending::<()>().await;
        }
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> anyhow::Result<Auth> {
        self.log("key");
        self.users.lock().unwrap().push(user.to_owned());
        self.keys.lock().unwrap().push(key.public_key.clone());
        match self.mode {
            Mode::KeyThenCode => Ok(Auth::Reject {
                // Keys stay listed, so the client has to skip used ones.
                proceed_with_methods: Some(MethodSet::from(
                    &[MethodKind::PublicKey, MethodKind::KeyboardInteractive][..],
                )),
                partial_success: true,
            }),
            Mode::AcceptKey | Mode::PasswordThenKey => Ok(Auth::Accept),
            Mode::HangUpOnKey => anyhow::bail!("hang up"),
            _ => Ok(Auth::reject()),
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> anyhow::Result<Auth> {
        let Some(mut answers) = response else {
            self.log("start");
            let prompt = match self.mode {
                Mode::CodeFor(prompt) => prompt,
                _ => "Code: ",
            };
            return Ok(Auth::Partial {
                name: "Second factor".into(),
                instructions: "".into(),
                prompts: vec![(prompt.into(), false)].into(),
            });
        };
        let code = answers.next().unwrap_or_default();
        self.log(format!("code {}", String::from_utf8_lossy(&code)));
        if self.mode == Mode::HangUpOnCode {
            anyhow::bail!("hang up");
        }
        Ok(if &code[..] == b"123456" {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> anyhow::Result<()> {
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _origin: &str,
        _origin_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> anyhow::Result<()> {
        self.log("jump");
        let mut tcp = tokio::net::TcpStream::connect((host, port as u16)).await?;
        reply.accept().await;
        tokio::spawn(async move {
            let mut ssh = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ssh).await;
        });
        Ok(())
    }

    async fn agent_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> anyhow::Result<bool> {
        self.log("agent");
        session.channel_success(id)?;
        Ok(true)
    }

    /// Accepts the request without listening.
    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        _session: &mut Session,
    ) -> anyhow::Result<bool> {
        self.log(format!("forward {address}:{port}"));
        Ok(true)
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        _term: &str,
        _columns: u32,
        _rows: u32,
        _width: u32,
        _height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> anyhow::Result<()> {
        session.channel_success(id)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        _id: ChannelId,
        name: &str,
        value: &str,
        _session: &mut Session,
    ) -> anyhow::Result<()> {
        let request = format!("{name}={value}");
        self.environment.lock().unwrap().push(request);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> anyhow::Result<()> {
        // What a recursive download asks first.
        if command.starts_with(b"test -d ") {
            session.data(id, b"dir\n".to_vec())?;
        }
        if self.mode == Mode::CodeThenInput {
            session.channel_success(id)?;
            return Ok(());
        }
        self.finish("exec", id, session)
    }

    async fn data(
        &mut self,
        _id: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> anyhow::Result<()> {
        if self.mode == Mode::CodeThenInput {
            self.log(format!("input {}", String::from_utf8_lossy(data)));
        }
        Ok(())
    }

    async fn channel_eof(&mut self, id: ChannelId, session: &mut Session) -> anyhow::Result<()> {
        if self.mode == Mode::CodeThenInput {
            return self.finish("exec", id, session);
        }
        Ok(())
    }

    async fn shell_request(&mut self, id: ChannelId, session: &mut Session) -> anyhow::Result<()> {
        self.finish("shell", id, session)
    }

    // Transfers are only followed up to the authenticated subsystem request.
    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> anyhow::Result<()> {
        self.log(name);
        session.channel_failure(id)?;
        session.close(id)?;
        Ok(())
    }
}

pub async fn start_server(mode: Mode) -> (u16, Arc<Mutex<Vec<String>>>) {
    start_server_with_key(mode, new_key(), None).await
}

/// Like [`start_server`], for tests that look at the host key.
pub async fn start_server_with_key(
    mode: Mode,
    host_key: PrivateKey,
    certificate: Option<Certificate>,
) -> (u16, Arc<Mutex<Vec<String>>>) {
    start_server_with_keys(mode, vec![host_key], certificate).await
}

/// Like [`start_server_with_key`], with a key of each type.
pub async fn start_server_with_keys(
    mode: Mode,
    host_keys: Vec<PrivateKey>,
    certificate: Option<Certificate>,
) -> (u16, Arc<Mutex<Vec<String>>>) {
    let server = start_recording_server_with_keys(mode, host_keys, certificate).await;
    (server.port, server.log)
}

pub struct RunningServer {
    pub port: u16,
    pub log: Arc<Mutex<Vec<String>>>,
    /// The user names of logins with a key. They are not in `log`.
    pub users: Arc<Mutex<Vec<String>>>,
    /// The keys of these logins.
    pub keys: Arc<Mutex<Vec<PublicKey>>>,
    /// `NAME=value` of each environment request. They are not in `log` either.
    pub environment: Arc<Mutex<Vec<String>>>,
    /// The server takes no other key than this one, if it is set.
    pub only_key: Arc<Mutex<Option<PublicKey>>>,
    /// Each key that was offered, and that a signature came with, with the algorithm.
    pub offers: Arc<Mutex<Vec<(PublicKey, String)>>>,
}

/// Like [`start_server_with_key`], for tests that look at the user name.
pub async fn start_recording_server(
    mode: Mode,
    host_key: PrivateKey,
    certificate: Option<Certificate>,
) -> RunningServer {
    start_recording_server_with_keys(mode, vec![host_key], certificate).await
}

async fn start_recording_server_with_keys(
    mode: Mode,
    host_keys: Vec<PrivateKey>,
    certificate: Option<Certificate>,
) -> RunningServer {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::default();
    let users = Arc::default();
    let keys = Arc::default();
    let environment = Arc::default();
    let only_key = Arc::default();
    let offers = Arc::default();
    let mut server = TestServer {
        mode,
        log: Arc::clone(&log),
        users: Arc::clone(&users),
        keys: Arc::clone(&keys),
        environment: Arc::clone(&environment),
        only_key: Arc::clone(&only_key),
        offers: Arc::clone(&offers),
    };
    let methods: &[MethodKind] = match mode {
        Mode::HangUpOnKey => &[MethodKind::PublicKey, MethodKind::Password],
        Mode::HangUpOnPassword | Mode::NoAttemptLeft => &[MethodKind::Password],
        _ => &[
            MethodKind::PublicKey,
            MethodKind::KeyboardInteractive,
            MethodKind::Password,
        ],
    };
    let mut config = server::Config::default();
    config.keys = host_keys;
    config.certificates = certificate.into_iter().collect();
    config.methods = MethodSet::from(methods);
    config.auth_rejection_time = Duration::ZERO;
    config.auth_rejection_time_initial = Some(Duration::ZERO);
    if mode == Mode::NoAttemptLeft {
        config.max_auth_attempts = 1;
    }
    let config = Arc::new(config);
    tokio::spawn(async move { server.run_on_socket(config, &listener).await });
    RunningServer {
        port,
        log,
        users,
        keys,
        environment,
        only_key,
        offers,
    }
}

/// Lets a server close its connection.
#[derive(Clone, Default)]
pub struct Goodbye {
    pub is_due: Arc<AtomicBool>,
    pub is_said: Arc<AtomicBool>,
}

/// A server for one connection. It closes that with `message`, which may be empty,
/// when the [`Goodbye`] is due.
pub async fn start_server_that_leaves(message: &'static str) -> (u16, Goodbye) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0));
    let listener = listener.await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let goodbye = Goodbye::default();
    let Goodbye { is_due, is_said } = goodbye.clone();
    let server = TestServer {
        mode: Mode::AcceptKey,
        log: Arc::default(),
        users: Arc::default(),
        keys: Arc::default(),
        environment: Arc::default(),
        only_key: Arc::default(),
        offers: Arc::default(),
    };
    tokio::spawn(async move {
        let mut config = server::Config::default();
        config.keys = vec![new_key()];
        let (stream, _) = listener.accept().await.unwrap();
        let session = server::run_stream(Arc::new(config), stream, server);
        let session = session.await.unwrap();
        while !is_due.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let reason = russh::Disconnect::ByApplication;
        let handle = session.handle();
        let _ = handle
            .disconnect(reason, message.into(), String::new())
            .await;
        let _ = session.await;
        is_said.store(true, Ordering::SeqCst);
    });
    (port, goodbye)
}

pub fn new_key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

pub fn events(log: &Mutex<Vec<String>>) -> Vec<String> {
    log.lock().unwrap().clone()
}
