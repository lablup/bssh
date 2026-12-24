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

//! Accepting connections, and their limits.
//!
//! A connection must log in within the time of the configuration, and there may
//! be [`MAX_PENDING`] without a login, as with `MaxStartups` of OpenSSH. After
//! the login, a connection ends when it is idle or open for too long, or when
//! its client does not answer. See [`super::limits`].

use std::collections::HashMap;
use std::future::pending;
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, Result};
use russh::server::Handle;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use super::auth::AuthProvider;
use super::limits::{self, Activity, ConnectionState, Watched};
use super::{
    AccessPolicy, AuthRateLimiter, ServerConfig, SessionManager, SharedIpAccessControl, SshHandler,
};
use crate::shared::rate_limit::RateLimiter;

const MAX_PENDING: usize = 100;

/// One address cannot keep all others out.
const MAX_PENDING_PER_ADDRESS: usize = MAX_PENDING / 2;

/// How long a client may take to receive why the server ends its connection.
const LAST_MESSAGE_TIME: Duration = Duration::from_secs(5);

/// The wait after `accept()` has failed for a lack of file descriptors or memory.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

#[derive(Default)]
struct Counts {
    total: usize,
    by_address: HashMap<IpAddr, usize>,
    /// The log has told that connections are refused.
    is_reported: bool,
}

/// The connections without a login.
#[derive(Clone, Default)]
struct PendingLogins(Arc<Mutex<Counts>>);

impl PendingLogins {
    fn counts(&self) -> MutexGuard<'_, Counts> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `None` if there are too many already.
    fn add(&self, address: IpAddr) -> Option<PendingLogin> {
        let mut counts = self.counts();
        let of_address = counts.by_address.get(&address).copied().unwrap_or(0);
        if counts.total >= MAX_PENDING || of_address >= MAX_PENDING_PER_ADDRESS {
            if !counts.is_reported {
                counts.is_reported = true;
                tracing::warn!(
                    total = counts.total,
                    %address,
                    of_address,
                    "Refusing connections, because too many have no login yet"
                );
            }
            return None;
        }
        counts.total += 1;
        counts.by_address.insert(address, of_address + 1);
        Some(PendingLogin {
            all: self.clone(),
            address,
            ended: CancellationToken::new(),
        })
    }
}

/// Counts one connection until its login or its end, when this is dropped.
pub(super) struct PendingLogin {
    all: PendingLogins,
    address: IpAddr,
    ended: CancellationToken,
}

impl Drop for PendingLogin {
    fn drop(&mut self) {
        self.ended.cancel();
        let mut counts = self.all.counts();
        counts.total = counts.total.saturating_sub(1);
        if counts.total < MAX_PENDING / 4 {
            counts.is_reported = false;
        }
        if let Some(of_address) = counts.by_address.get_mut(&self.address) {
            *of_address -= 1;
            if *of_address == 0 {
                counts.by_address.remove(&self.address);
            }
        }
    }
}

/// What all connections share.
pub(super) struct Connections {
    pub config: Arc<ServerConfig>,
    pub russh_config: Arc<russh::server::Config>,
    pub sessions: Arc<RwLock<SessionManager>>,
    pub auth_provider: Arc<dyn AuthProvider>,
    /// Limits the attempts to log in.
    pub rate_limiter: RateLimiter<String>,
    /// Bans addresses after failed attempts.
    pub auth_rate_limiter: AuthRateLimiter,
    pub ip_access_control: SharedIpAccessControl,
}

impl Connections {
    /// Serve the clients that connect to `listener`. Only an error of the
    /// listener itself ends this.
    pub async fn serve(self, listener: &TcpListener) -> Result<()> {
        let connections = Arc::new(self);
        let pending = PendingLogins::default();
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) if is_fatal(&error) => {
                    return Err(error).context("Cannot accept connections");
                }
                Err(error) => {
                    tracing::warn!("accept() failed: {error}");
                    if !is_of_connection(&error) {
                        tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    }
                    continue;
                }
            };
            // A listener for IPv6 shows IPv4 clients as ::ffff:192.0.2.1, which
            // no rule for IPv4 addresses matches.
            let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
            if !connections.admits(peer.ip()).await {
                continue;
            }
            let Some(login) = pending.add(peer.ip()) else {
                refuse(stream);
                continue;
            };
            tracing::info!(%peer, "New client connection");
            tokio::spawn(Arc::clone(&connections).run(stream, peer, login));
        }
    }

    async fn admits(&self, address: IpAddr) -> bool {
        if self.ip_access_control.check(&address).await == AccessPolicy::Deny {
            tracing::info!(ip = %address, "Connection rejected by IP access control");
            return false;
        }
        if self.auth_rate_limiter.is_banned(&address).await {
            tracing::info!(ip = %address, "Connection rejected from banned IP");
            return false;
        }
        true
    }

    async fn run(self: Arc<Self>, stream: TcpStream, peer: SocketAddr, login: PendingLogin) {
        let has_login = login.ended.clone();
        let state = ConnectionState::default();
        let traffic = Activity::default();
        let client = OnceLock::new();
        let session = async {
            if self.russh_config.nodelay
                && let Err(error) = stream.set_nodelay(true)
            {
                tracing::debug!(%peer, "Cannot set TCP_NODELAY: {error}");
            }
            if let Err(error) = self.auth_provider.reload().await {
                tracing::error!("Going on with the users as they were: {error:#}");
            }
            let handler = SshHandler::with_auth_provider(
                Some(peer),
                Arc::clone(&self.config),
                Arc::clone(&self.sessions),
                Arc::clone(&self.auth_provider),
            )
            .with_rate_limiters(self.rate_limiter.clone(), self.auth_rate_limiter.clone())
            .with_pending_login(login)
            .with_state(state.clone());
            let stream = Watched::new(stream, traffic.clone());
            let (handle, session) =
                russh::server::start_stream(Arc::clone(&self.russh_config), stream, handler)
                    .await?;
            let _ = client.set(handle);
            session.await
        };
        tokio::pin!(session);
        let end = tokio::select! {
            result = &mut session => {
                match result {
                    Ok(()) => tracing::debug!(%peer, "Connection closed"),
                    Err(error) if is_client_disconnect_error(&error) => {
                        tracing::debug!(%error, "Session ended by client disconnect");
                    }
                    Err(error) => tracing::error!(%error, "Session error"),
                }
                return;
            }
            end = self.limit(&has_login, &state.activity, &traffic, &client) => end,
        };
        tracing::info!(%peer, "Closing a connection: {end}");
        // The client may not take the message, so nothing waits for long.
        if let (Some(message), Some(client)) = (end.message(), client.get()) {
            let tell = async {
                let reason = russh::Disconnect::ByApplication;
                let told = client.disconnect(reason, message, String::new());
                let _ = tokio::time::timeout(LAST_MESSAGE_TIME, told).await;
                if end == End::SessionTime {
                    state.stop.cancel();
                }
            };
            let end = async { tokio::join!(tell, &mut session) };
            let _ = tokio::time::timeout(2 * LAST_MESSAGE_TIME, end).await;
        }
    }

    /// Wait until a time limit of the connection is over.
    async fn limit(
        &self,
        has_login: &CancellationToken,
        activity: &Activity,
        traffic: &Activity,
        client: &OnceLock<Handle>,
    ) -> End {
        let config = &self.config;
        if let Some(limit) = config.auth_timeout() {
            let login = tokio::time::timeout(limit, has_login.cancelled());
            if login.await.is_err() {
                return End::NoLogin;
            }
        } else {
            has_login.cancelled().await;
        }
        let session_time = async {
            match config.session_timeout() {
                Some(limit) => tokio::time::sleep(limit).await,
                None => pending().await,
            }
        };
        let idle = async {
            match config.idle_timeout() {
                Some(limit) => activity.idle_for(limit).await,
                None => pending().await,
            }
        };
        let no_answer = async {
            match (config.keepalive_interval(), client.get()) {
                (Some(interval), Some(client)) => {
                    limits::no_answer(client, traffic, interval).await
                }
                _ => pending().await,
            }
        };
        tokio::select! {
            () = session_time => End::SessionTime,
            () = idle => End::Idle,
            () = no_answer => End::NoAnswer,
        }
    }
}

/// Why the server ends a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
enum End {
    #[error("There is no login in time")]
    NoLogin,
    #[error("The client does not answer")]
    NoAnswer,
    #[error("Idle time limit reached")]
    Idle,
    #[error("Session time limit reached")]
    SessionTime,
}

impl End {
    /// What the user is told.
    fn message(self) -> Option<String> {
        matches!(self, Self::Idle | Self::SessionTime).then(|| self.to_string())
    }
}

/// Say why the connection ends, as OpenSSH does, in a line before the version.
fn refuse(stream: TcpStream) {
    // The buffer of a new connection has room, and nothing waits if it has not.
    if let Ok(mut stream) = stream.into_std() {
        let _ = stream.write_all(b"Too many connections without a login\r\n");
    }
}

/// The listener cannot accept anything any more.
fn is_fatal(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::InvalidInput {
        return true;
    }
    #[cfg(unix)]
    if matches!(error.raw_os_error(), Some(libc::EBADF | libc::ENOTSOCK)) {
        return true;
    }
    false
}

/// The error belongs to the connection that was being accepted (see
/// `accept(2)`), so the next one can be tried right away.
fn is_of_connection(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        error.kind(),
        ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::Interrupted
            | ErrorKind::TimedOut
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::NetworkDown
    )
}

/// Whether a session error is an ordinary client-side disconnect (abrupt
/// client exit, network cut) rather than a server fault. Logging these expected
/// disconnects at ERROR would create operational noise. russh's `Error::IO` is
/// `#[error(transparent)]`, which forwards `source()` past the contained
/// io::Error, so the io::Error never appears in the anyhow chain on its own;
/// it has to be matched through `russh::Error` as well.
fn is_client_disconnect_error(error: &anyhow::Error) -> bool {
    fn is_disconnect_io(io: &std::io::Error) -> bool {
        matches!(
            io.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
        )
    }
    error.chain().any(|cause| {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            return is_disconnect_io(io);
        }
        if let Some(russh_error) = cause.downcast_ref::<russh::Error>() {
            return matches!(russh_error, russh::Error::IO(io) if is_disconnect_io(io));
        }
        false
    })
}

#[cfg(test)]
mod tests {
    use russh::keys::{Algorithm, PrivateKey, PublicKeyOrCertificate};
    use tokio::io::AsyncReadExt as _;

    use super::*;
    use crate::server::handler::tests::AcceptAllAuthProvider;
    use crate::server::security::{AuthRateLimitConfig, IpAccessControl};

    struct Client;

    impl russh::client::Handler for Client {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    async fn connect(address: SocketAddr) -> russh::client::Handle<Client> {
        let config = Arc::new(russh::client::Config::default());
        let handle = russh::client::connect(config, address, Client).await;
        handle.unwrap()
    }

    /// Only the connections without a login end after the time for it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_has_a_time_limit() {
        const LIMIT: Duration = Duration::from_secs(60);
        // Enough for the login of this test on a busy machine.
        let config = ServerConfig::builder()
            .allow_password_auth(true)
            .auth_timeout_secs(5)
            .build();
        let mut russh_config = russh::server::Config::default();
        russh_config
            .keys
            .push(PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap());
        let connections = Connections {
            auth_provider: Arc::new(AcceptAllAuthProvider),
            config: Arc::new(config),
            russh_config: Arc::new(russh_config),
            sessions: Arc::default(),
            rate_limiter: RateLimiter::with_simple_config(100, 10.0),
            auth_rate_limiter: AuthRateLimiter::new(AuthRateLimitConfig::default()),
            ip_access_control: SharedIpAccessControl::new(
                IpAccessControl::from_config(&[], &[]).unwrap(),
            ),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { connections.serve(&listener).await });

        let mut with_login = connect(address).await;
        let login = with_login.authenticate_password("tester", "password").await;
        assert!(login.unwrap().success());
        let silent = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            // The greeting, and then the end.
            let _ = stream.read_to_end(&mut Vec::new()).await;
        };
        let without_login = async {
            let mut handle = connect(address).await;
            let login = handle.authenticate_none("tester").await;
            assert!(!login.unwrap().success());
            while !handle.is_closed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(LIMIT, async { tokio::join!(silent, without_login) })
            .await
            .expect("a connection without a login does not end");
        with_login.channel_open_session().await.unwrap();
    }

    #[test]
    fn client_disconnect_errors_are_classified() {
        // russh wraps disconnect I/O errors in its transparent `IO` variant.
        let reset = anyhow::Error::from(russh::Error::IO(std::io::Error::from(
            std::io::ErrorKind::ConnectionReset,
        )));
        assert!(is_client_disconnect_error(&reset));

        // A bare io::Error in the chain must be recognized too.
        let pipe = anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        assert!(is_client_disconnect_error(&pipe));

        // Genuine server faults stay at ERROR.
        let decrypt = anyhow::Error::from(russh::Error::DecryptionError);
        assert!(!is_client_disconnect_error(&decrypt));
        let denied =
            anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(!is_client_disconnect_error(&denied));
    }

    #[test]
    fn connections_without_a_login_are_limited() {
        let pending = PendingLogins::default();
        let address = |last: u8| IpAddr::from([192, 0, 2, last]);
        let fill = |last: u8| -> Vec<_> {
            std::iter::from_fn(|| pending.add(address(last)))
                .take(1000)
                .collect()
        };
        let mut first = fill(1);
        assert_eq!(first.len(), MAX_PENDING_PER_ADDRESS);
        let second = fill(2);
        assert_eq!(second.len(), MAX_PENDING - MAX_PENDING_PER_ADDRESS);
        assert!(pending.add(address(3)).is_none());

        first.pop();
        assert!(pending.add(address(3)).is_some());
        drop((first, second));
        let counts = pending.counts();
        assert_eq!((counts.total, counts.by_address.len()), (0, 0));
    }
}
