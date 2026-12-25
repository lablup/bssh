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
//! A connection must log in within the time of the configuration, and only some
//! may be without a login, as with `MaxStartups` of OpenSSH. After the login, a
//! connection ends when it is idle or open for too long, or when its client does
//! not answer. See [`super::limits`]. All of them end with the server.
//!
//! When the system has no files or processes left, new connections are refused,
//! and the others go on.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::pending;
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use futures::FutureExt as _;
use russh::server::Handle;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, RwLock, mpsc};
use tokio_util::sync::CancellationToken;

use super::audit::{AuditManager, ConnectionAudit, Refusals};
use super::auth::AuthProvider;
use super::filter::FilterPolicy;
use super::handler::MAX_SESSIONS;
use super::limits::{self, Activity, ConnectionState, Watched};
use super::program_io::INPUT_GRACE;
use super::{
    AccessPolicy, AuthRateLimiter, ServerConfig, SessionManager, SharedIpAccessControl, SshHandler,
};
use crate::shared::rate_limit::RateLimiter;
use crate::shared::read_ahead::ReadAhead;

/// How long a client may take to receive why the server ends its connection.
const LAST_MESSAGE_TIME: Duration = Duration::from_secs(5);

/// The same when the server ends. Together with [`limits::HANGUP_GRACE`], this
/// has to be less than the 10 seconds that `docker stop` waits.
const LAST_MESSAGE_TIME_OF_SERVER: Duration = Duration::from_secs(1);

/// The wait after `accept()` has failed for a lack of file descriptors or memory.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

#[derive(Default)]
struct Counts {
    total: usize,
    by_address: HashMap<IpAddr, usize>,
    /// The log has told that connections are refused.
    is_reported: bool,
}

/// The most to read ahead while a write to a client without a login waits. Its
/// requests are small, and there can be many such clients.
const MAX_AHEAD_BEFORE_LOGIN: usize = 256 * 1024;

/// The connections without a login.
#[derive(Clone)]
struct PendingLogins {
    counts: Arc<Mutex<Counts>>,
    max: usize,
    max_per_address: usize,
}

impl PendingLogins {
    fn new(max: usize, max_per_address: usize) -> Self {
        Self {
            counts: Arc::default(),
            max,
            max_per_address,
        }
    }

    fn counts(&self) -> MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `None` if there are too many already.
    fn add(&self, address: IpAddr) -> Option<PendingLogin> {
        let mut counts = self.counts();
        let of_address = counts.by_address.get(&address).copied().unwrap_or(0);
        if counts.total >= self.max || of_address >= self.max_per_address {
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
        if counts.total <= self.all.max / 4 {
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
    /// The filter for file transfers, if it is enabled.
    pub filter: Option<Arc<FilterPolicy>>,
    /// Limits the attempts to log in.
    pub rate_limiter: RateLimiter<String>,
    /// Bans addresses after failed attempts.
    pub auth_rate_limiter: AuthRateLimiter,
    pub ip_access_control: SharedIpAccessControl,
    /// The audit log, if it is enabled.
    pub audit: Option<Arc<AuditManager>>,
    /// Writes there which connections are refused.
    pub refusals: Arc<Refusals>,
}

impl Connections {
    /// Serve the clients that connect to `listener`, until `stop` is cancelled
    /// or the listener has an error. Then end all connections and programs.
    pub async fn serve(self, listener: TcpListener, stop: CancellationToken) -> Result<()> {
        // Nothing is ever sent. The receiver sees when the last copy is gone.
        let (running, mut all) = mpsc::channel(1);
        let programs = CancellationToken::new();
        let shared = Shared {
            stop: stop.clone(),
            programs: programs.clone(),
            running,
            ended: Arc::default(),
        };
        let ended = Arc::clone(&shared.ended);
        let result = tokio::select! {
            result = self.accept(&listener, shared) => result,
            () = give_back_memory(&ended) => Ok(()),
            () = stop.cancelled() => Ok(()),
        };
        drop(listener);
        // This ends the connections also after an error.
        stop.cancel();
        // First each client is told and its programs end, and then the programs
        // whose clients have left before.
        let ended = all.recv();
        tokio::pin!(ended);
        let told = tokio::time::timeout(LAST_MESSAGE_TIME_OF_SERVER, &mut ended);
        if told.await.is_err() {
            programs.cancel();
            let limit = limits::HANGUP_GRACE + LAST_MESSAGE_TIME_OF_SERVER;
            if tokio::time::timeout(limit, ended).await.is_err() {
                tracing::warn!("Some connections or programs do not end");
            }
        }
        result
    }

    /// Accept connections until the listener has an error.
    async fn accept(self, listener: &TcpListener, shared: Shared) -> Result<()> {
        let connections = Arc::new(self);
        let config = &connections.config;
        let pending = PendingLogins::new(
            config.max_pending_logins,
            config.max_pending_logins_per_address,
        );
        let mut shortage = Shortage::new();
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) if is_fatal(&error) => {
                    return Err(error).context("Cannot accept connections");
                }
                Err(error) if is_of_connection(&error) => {
                    tracing::warn!("accept() failed: {error}");
                    continue;
                }
                Err(error) => {
                    shortage.report(&error);
                    // The client would stay first in the queue.
                    match shortage.refuse_next(listener) {
                        Some(peer) => {
                            let address = peer.ip().to_canonical();
                            connections.refusals.refused(address, NO_RESOURCES);
                        }
                        None => tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await,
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
            if let Err(error) = has_resources(&stream) {
                shortage.report(&error);
                connections.refusals.refused(peer.ip(), NO_RESOURCES);
                refuse(stream, NO_RESOURCES);
                continue;
            }
            let Some(login) = pending.add(peer.ip()) else {
                let reason = "Too many connections without a login";
                connections.refusals.refused(peer.ip(), reason);
                refuse(stream, reason);
                continue;
            };
            tracing::info!(%peer, "New client connection");
            let ended = Arc::clone(&shared.ended);
            let connection = Arc::clone(&connections).run(stream, peer, login, shared.clone());
            tokio::spawn(async move {
                connection.await;
                ended.notify_one();
            });
        }
    }

    async fn admits(&self, address: IpAddr) -> bool {
        if self.ip_access_control.check(&address).await == AccessPolicy::Deny {
            tracing::info!(ip = %address, "Connection rejected by IP access control");
            let reason = "The address is not allowed";
            self.refusals.refused(address, reason);
            return false;
        }
        if self.auth_rate_limiter.is_banned(&address).await {
            tracing::info!(ip = %address, "Connection rejected from banned IP");
            self.refusals.refused(address, "The address is banned");
            return false;
        }
        true
    }

    async fn run(
        self: Arc<Self>,
        stream: TcpStream,
        peer: SocketAddr,
        login: PendingLogin,
        shared: Shared,
    ) {
        let has_login = login.ended.clone();
        let state = ConnectionState {
            activity: Activity::default(),
            stop: shared.programs.child_token(),
            running: Some(shared.running.clone()),
        };
        let mut audit = ConnectionAudit::new(self.audit.as_ref(), peer.ip(), shared.running);
        let handler_audit = audit.audit();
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
            .with_filter(self.filter.clone())
            .with_pending_login(login)
            .with_state(state.clone())
            .with_audit(handler_audit);
            let stream = Watched::new(stream, traffic.clone());
            let (has_login, max_ahead) = (has_login.clone(), self.max_ahead());
            let stream = ReadAhead::new(stream, move || {
                if has_login.is_cancelled() {
                    max_ahead
                } else {
                    MAX_AHEAD_BEFORE_LOGIN
                }
            });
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
                    Ok(()) => {
                        audit.end("The client closed the connection");
                        tracing::debug!(%peer, "Connection closed");
                    }
                    Err(error) if is_client_disconnect_error(&error) => {
                        audit.end("The client left");
                        tracing::debug!(%error, "Session ended by client disconnect");
                    }
                    Err(error) => {
                        audit.end("The connection had an error");
                        // It can quote what the client has sent.
                        let mut error = error.to_string();
                        error.truncate(error.floor_char_boundary(MAX_ERROR));
                        tracing::error!(%peer, %error, "Session error");
                    }
                }
                return;
            }
            end = self.limit(&has_login, &state.activity, &traffic, &client) => end,
            () = shared.stop.cancelled() => End::Server,
        };
        tracing::info!(%peer, "Closing a connection: {end}");
        audit.end(&end.to_string());
        if end == End::NoLogin {
            audit.audit().no_login(&end.to_string());
        }
        // The client may not take the message, so nothing waits for long.
        if let (Some(message), Some(client)) = (end.message(), client.get()) {
            let limit = end.message_time();
            let tell = async {
                let reason = russh::Disconnect::ByApplication;
                let told = client.disconnect(reason, message, String::new());
                let _ = tokio::time::timeout(limit, told).await;
                if end.is_of_programs() {
                    state.stop.cancel();
                }
            };
            let end = async { tokio::join!(tell, &mut session) };
            let _ = tokio::time::timeout(2 * limit, end).await;
        }
        if end.is_of_programs() {
            state.stop.cancel();
        }
    }

    /// The most to read ahead while a write to a client with a login waits. A
    /// client can have so much on its way, if it fills the windows of all its
    /// channels. With less, the connection could stop.
    fn max_ahead(&self) -> usize {
        let window = self.config.effective_window_size() as usize;
        window
            .saturating_mul(MAX_SESSIONS)
            .saturating_add(MAX_AHEAD_BEFORE_LOGIN)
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

/// What all connections have of the end of the server.
#[derive(Clone)]
struct Shared {
    /// Cancelled when the connections have to end.
    stop: CancellationToken,
    /// Cancelled when all programs have to end.
    programs: CancellationToken,
    /// Connections and programs keep a copy while they run.
    running: mpsc::Sender<Infallible>,
    /// Told when a connection has ended.
    ended: Arc<Notify>,
}

/// Give free memory back to the system some time after a connection has `ended`.
/// Does not return.
///
/// glibc only does so for what is free at the end of its stores, and it has one for
/// each thread. Clients that send as much as they may would leave some hundred
/// megabytes there. Other C libraries need no help.
async fn give_back_memory(ended: &Notify) {
    loop {
        ended.notified().await;
        // The input of programs that go on is free by then, and many connections at
        // once cost no more than one.
        tokio::time::sleep(INPUT_GRACE + Duration::from_secs(1)).await;
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        // SAFETY: the function has no conditions.
        let _ = tokio::task::spawn_blocking(|| unsafe { libc::malloc_trim(0) }).await;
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
    #[error("The server is stopping")]
    Server,
}

impl End {
    /// What the user is told.
    fn message(self) -> Option<String> {
        let is_told = matches!(self, Self::Idle | Self::SessionTime | Self::Server);
        is_told.then(|| self.to_string())
    }

    /// Whether the programs of the connection end as well. Otherwise it is for
    /// them as if the client had left.
    fn is_of_programs(self) -> bool {
        matches!(self, Self::SessionTime | Self::Server)
    }

    fn message_time(self) -> Duration {
        match self {
            // Half of it is for the end of the session after the message.
            Self::Server => LAST_MESSAGE_TIME_OF_SERVER / 2,
            _ => LAST_MESSAGE_TIME,
        }
    }
}

/// Say why the connection ends, as OpenSSH does, in a line before the version.
fn refuse(stream: TcpStream, reason: &str) {
    // The buffer of a new connection has room, and nothing waits if it has not.
    if let Ok(mut stream) = stream.into_std() {
        let _ = stream.write_all(format!("{reason}\r\n").as_bytes());
    }
}

/// What a client is told. The log has more.
const NO_RESOURCES: &str = "The server has no resources left";

/// Try whether the system has what the login and the first program of a client
/// need. Otherwise the login would fail or hang in the middle.
fn has_resources(stream: &TcpStream) -> std::io::Result<()> {
    /// A program needs almost that many for a moment.
    #[cfg(unix)]
    const DESCRIPTORS: usize = 10;

    #[cfg(unix)]
    {
        use std::os::fd::{AsFd as _, OwnedFd};
        let copies = (0..DESCRIPTORS).map(|_| stream.as_fd().try_clone_to_owned());
        copies.collect::<std::io::Result<Vec<OwnedFd>>>()?;
    }
    #[cfg(not(unix))]
    let _ = stream;
    // A thread counts as a process.
    let thread = std::thread::Builder::new().stack_size(64 * 1024);
    thread.spawn(|| ())?;
    Ok(())
}

/// Refuses clients while the system has nothing left for them.
struct Shortage {
    /// Given up for a moment, to accept a client that is then refused.
    spare: Option<std::fs::File>,
    reported: Option<Instant>,
}

impl Shortage {
    /// One line of the log is enough for all clients in this time.
    const LOG_INTERVAL: Duration = Duration::from_secs(60);

    fn new() -> Self {
        Self {
            spare: Self::open_spare(),
            reported: None,
        }
    }

    fn open_spare() -> Option<std::fs::File> {
        std::fs::File::open("/dev/null").ok()
    }

    fn report(&mut self, error: &std::io::Error) {
        if self
            .reported
            .is_none_or(|time| time.elapsed() >= Self::LOG_INTERVAL)
        {
            self.reported = Some(Instant::now());
            tracing::error!("Refusing connections, because the system has no resources: {error}");
        }
    }

    /// Refuse the client that `accept()` has failed for. Returns its address, or
    /// `None` if that is not possible.
    fn refuse_next(&mut self, listener: &TcpListener) -> Option<SocketAddr> {
        // Without it, the next try can only be better.
        let had_spare = self.spare.take().is_some();
        let client = had_spare
            .then(|| listener.accept().now_or_never())
            .flatten();
        let refused = client.and_then(Result::ok).map(|(stream, peer)| {
            refuse(stream, NO_RESOURCES);
            peer
        });
        self.spare = Self::open_spare();
        refused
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

/// The most bytes of an error in the log, about as with OpenSSH.
const MAX_ERROR: usize = 1000;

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
            return match russh_error {
                russh::Error::IO(io) => is_disconnect_io(io),
                // The client left before it said its version, as port checks do.
                russh::Error::Disconnect => true,
                _ => false,
            };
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
            filter: None,
            config: Arc::new(config),
            russh_config: Arc::new(russh_config),
            sessions: Arc::default(),
            rate_limiter: RateLimiter::with_simple_config(100, 10.0),
            auth_rate_limiter: AuthRateLimiter::new(AuthRateLimitConfig::default()),
            ip_access_control: SharedIpAccessControl::new(
                IpAccessControl::from_config(&[], &[]).unwrap(),
            ),
            audit: None,
            refusals: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let serve = tokio::spawn(connections.serve(listener, stop.clone()));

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

        // The end of the server is also that of its connections.
        stop.cancel();
        let end = tokio::time::timeout(LIMIT, async {
            serve.await.unwrap().unwrap();
            while !with_login.is_closed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        end.await
            .expect("the connection goes on without the server");
        assert!(TcpStream::connect(address).await.is_err());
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

        let port_check = anyhow::Error::from(russh::Error::Disconnect);
        assert!(is_client_disconnect_error(&port_check));

        // Genuine server faults stay at ERROR.
        let decrypt = anyhow::Error::from(russh::Error::DecryptionError);
        assert!(!is_client_disconnect_error(&decrypt));
        let denied =
            anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(!is_client_disconnect_error(&denied));
    }

    #[test]
    fn connections_without_a_login_are_limited() {
        const MAX: usize = 100;
        const MAX_PER_ADDRESS: usize = 60;
        let pending = PendingLogins::new(MAX, MAX_PER_ADDRESS);
        let address = |last: u8| IpAddr::from([192, 0, 2, last]);
        let fill = |last: u8| -> Vec<_> {
            std::iter::from_fn(|| pending.add(address(last)))
                .take(1000)
                .collect()
        };
        let mut first = fill(1);
        assert_eq!(first.len(), MAX_PER_ADDRESS);
        let second = fill(2);
        assert_eq!(second.len(), MAX - MAX_PER_ADDRESS);
        assert!(pending.add(address(3)).is_none());

        first.pop();
        assert!(pending.add(address(3)).is_some());
        drop((first, second));
        let counts = pending.counts();
        assert_eq!((counts.total, counts.by_address.len()), (0, 0));
    }
}
