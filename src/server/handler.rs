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

//! SSH handler implementation for the russh server.
//!
//! This module implements the `russh::server::Handler` trait which handles
//! all SSH protocol events for a single connection.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures::FutureExt;
use russh::keys::ssh_key;
use russh::server::{Auth, ChannelOpenHandle, Handle, Msg, Session};
use russh::{Channel, ChannelId, ChannelOpenFailure, MethodKind, MethodSet, Pty, Sig};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use super::audit::{Audit, EventResult, EventType, FileReporter, KeyOffers, ProgramAudit};
use super::auth::AuthProvider;
use super::config::ServerConfig;
use super::connections::PendingLogin;
use super::exec::{CommandExecutor, loggable};
use super::filter::{FilterPolicy, FilterResult, TransferGate};
use super::input::Backlog;
use super::limits::{Activity, ConnectionState, as_work};
use super::program::shell_problem;
use super::program_io::{ChannelOutput, ClientInput, OutputStream, ProgramEnd, run_with_pipes};
use super::pty::PtyConfig as PtyMasterConfig;
use super::reason::reason_of_system;
use super::scp::{ScpCommand, ScpHandler};
use super::security::AuthRateLimiter;
use super::session::{
    ChannelState, PtyConfig, SessionError, SessionId, SessionInfo, SessionManager,
};
use super::sftp::SftpHandler;
use super::shell::{ShellSession, run_shell_io, spawn_without_terminal};
use crate::shared::auth_types::{AuthResult, UserInfo};
use crate::shared::rate_limit::RateLimiter;
use crate::ssh::tokio_client::rsa_size::bits_above_maximum;
use crate::utils::descriptors::is_from_shortage;

/// SSH handler for a single client connection.
///
/// This struct implements the `russh::server::Handler` trait to handle
/// SSH protocol events such as authentication, channel operations, and data transfer.
pub struct SshHandler {
    /// Remote address of the connected client.
    peer_addr: Option<SocketAddr>,

    /// Server configuration.
    config: Arc<ServerConfig>,

    /// Shared session manager.
    sessions: Arc<RwLock<SessionManager>>,

    /// Authentication provider for verifying credentials.
    auth_provider: Arc<dyn AuthProvider>,

    /// The filter for file transfers, if it was made before.
    filter: Option<Arc<FilterPolicy>>,

    /// Rate limiter for authentication attempts.
    rate_limiter: RateLimiter<String>,

    /// Auth rate limiter with ban support (fail2ban-like).
    auth_rate_limiter: Option<AuthRateLimiter>,

    /// Session information for this connection.
    session_info: Option<SessionInfo>,

    /// Active channels for this connection.
    channels: HashMap<ChannelId, ChannelState>,

    /// Counts this connection as one without a login.
    pending_login: Option<PendingLogin>,

    /// Why the connection ends right after a login with valid credentials.
    refusal: Option<String>,

    /// The log has told that the connection has too many sessions.
    has_refused_session: bool,

    /// Number of attempts to log in.
    auth_attempts: u32,

    /// Shared with the programs, and with the time limits.
    state: ConnectionState,

    /// Writes events of this connection to the audit log, if there is one.
    audit: Audit,

    /// Keys without a signature, for the audit log.
    key_offers: KeyOffers,

    /// The audit log has that the server has too many connections.
    has_refused_login: bool,
}

impl SshHandler {
    /// Create a new SSH handler for a client connection.
    ///
    /// # Errors
    ///
    /// The users of the configuration cannot be loaded.
    pub fn new(
        peer_addr: Option<SocketAddr>,
        config: Arc<ServerConfig>,
        sessions: Arc<RwLock<SessionManager>>,
    ) -> anyhow::Result<Self> {
        let auth_provider = config.create_auth_provider()?;
        Ok(Self::with_auth_provider(
            peer_addr,
            config,
            sessions,
            auth_provider,
        ))
    }

    /// Create a new SSH handler with a custom auth provider.
    ///
    /// It limits only its own attempts to log in, until
    /// [`Self::with_rate_limiters`] is called.
    pub fn with_auth_provider(
        peer_addr: Option<SocketAddr>,
        config: Arc<ServerConfig>,
        sessions: Arc<RwLock<SessionManager>>,
        auth_provider: Arc<dyn AuthProvider>,
    ) -> Self {
        Self {
            peer_addr,
            config,
            sessions,
            auth_provider,
            filter: None,
            // A burst of 5 attempts, and then 1 for each second.
            rate_limiter: RateLimiter::with_simple_config(5, 1.0),
            auth_rate_limiter: None,
            session_info: None,
            channels: HashMap::new(),
            pending_login: None,
            refusal: None,
            has_refused_session: false,
            auth_attempts: 0,
            state: ConnectionState::default(),
            audit: Audit::default(),
            key_offers: KeyOffers::default(),
            has_refused_login: false,
        }
    }

    /// Share the limits of attempts, and the bans, with other connections.
    pub fn with_rate_limiters(
        mut self,
        rate_limiter: RateLimiter<String>,
        auth_rate_limiter: AuthRateLimiter,
    ) -> Self {
        self.rate_limiter = rate_limiter;
        self.auth_rate_limiter = Some(auth_rate_limiter);
        self
    }

    /// Count this connection as one without a login until its login or its end.
    pub(super) fn with_pending_login(mut self, pending_login: PendingLogin) -> Self {
        self.pending_login = Some(pending_login);
        self
    }

    /// Share the activity of this connection, and the end of its programs.
    pub(super) fn with_state(mut self, state: ConnectionState) -> Self {
        self.state = state;
        self
    }

    /// Write events to the audit log.
    pub(super) fn with_audit(mut self, audit: Audit) -> Self {
        self.audit = audit;
        self
    }

    /// Get the peer address of the connected client.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr
    }

    /// Get the session ID, if the session has been created.
    pub fn session_id(&self) -> Option<SessionId> {
        self.session_info.as_ref().map(|s| s.id)
    }

    /// Check if the connection is authenticated.
    pub fn is_authenticated(&self) -> bool {
        self.session_info.as_ref().is_some_and(|s| s.authenticated)
    }

    /// Get the authenticated username, if any.
    pub fn username(&self) -> Option<&str> {
        self.session_info.as_ref().and_then(|s| s.user.as_deref())
    }

    /// Build the method set of allowed authentication methods.
    fn allowed_methods(&self) -> MethodSet {
        let mut methods = MethodSet::empty();

        if self.config.allow_publickey_auth {
            methods.push(MethodKind::PublicKey);
        }
        if self.config.allow_password_auth {
            methods.push(MethodKind::Password);
        }

        methods
    }

    /// Count an attempt to log in. Every login method asks this first, so that a
    /// ban also ends the attempts of connections that were there before it.
    ///
    /// # Errors
    ///
    /// Why it may not be made.
    async fn may_attempt(&mut self, user: &str) -> Result<(), &'static str> {
        self.auth_attempts += 1;
        let peer = self.peer_addr;
        if let (Some(limiter), Some(peer)) = (&self.auth_rate_limiter, peer)
            && limiter.is_banned(&peer.ip()).await
        {
            tracing::warn!(%user, %peer, "Rejected authentication from banned IP");
            return Err("The address is banned");
        }
        if self.auth_attempts > self.config.max_auth_attempts {
            tracing::warn!(%user, ?peer, "Max authentication attempts exceeded");
            return Err("Too many attempts of this connection");
        }
        if self
            .rate_limiter
            .try_acquire(&self.rate_key())
            .await
            .is_err()
        {
            tracing::warn!(%user, ?peer, "Rate limited authentication attempt");
            return Err("Too many attempts of this address");
        }
        Ok(())
    }

    /// Whose attempts to log in are counted together.
    fn rate_key(&self) -> String {
        self.peer_addr
            .map_or_else(|| "unknown".to_string(), |peer| peer.ip().to_string())
    }

    /// Why no RSA key of this size can log in.
    fn size_problem(&self, key: &ssh_key::PublicKey) -> Option<String> {
        super::rsa_size_problem(key, self.config.required_rsa_size).or_else(|| {
            let bits = bits_above_maximum(key.key_data())?;
            Some(format!(
                "an RSA key with {bits} bits, because its signature cannot be verified"
            ))
        })
    }

    /// Tell the audit log about a login that is refused whatever its credentials.
    fn refuse_login(
        &self,
        user: &str,
        method: &MethodKind,
        key: Option<&ssh_key::public::KeyData>,
        reason: &str,
    ) {
        if !self.audit.is_active() {
            return;
        }
        let key = key.map(|key| key.fingerprint(ssh_key::HashAlg::Sha256).to_string());
        self.audit.login_refused(
            EventType::AuthFailure,
            user,
            method,
            key.as_deref(),
            EventResult::Denied,
            reason,
        );
    }

    /// Log `user` in with `credential`, or refuse that.
    async fn log_in(&mut self, user: &str, credential: Credential<'_>) -> Auth {
        let reject = |methods| Auth::Reject {
            proceed_with_methods: Some(methods),
            partial_success: false,
        };
        let peer = self.peer_addr;
        let method = credential.method();
        let audit = self.audit.clone();
        let key = match &credential {
            Credential::PublicKey(key) if audit.is_active() => {
                Some(key.fingerprint(ssh_key::HashAlg::Sha256).to_string())
            }
            _ => None,
        };
        let refused = |kind, result, reason: &str| {
            audit.login_refused(kind, user, &method, key.as_deref(), result, reason);
        };
        // The log gets only the start of a longer name.
        let length = user.len();
        let user = &user[..user.floor_char_boundary(MAX_USER_NAME)];
        tracing::debug!(%user, ?peer, ?method, "Authentication attempt");
        if let Err(reason) = self.may_attempt(user).await {
            refused(EventType::AuthRateLimited, EventResult::Denied, reason);
            return reject(MethodSet::empty());
        }
        // Also the method of this attempt: the client may have another key, or
        // ask for the password again.
        let methods = self.allowed_methods();
        if !methods.contains(&method) {
            tracing::debug!(%user, ?method, "This authentication method is disabled");
            refused(EventType::AuthFailure, EventResult::Denied, DISABLED);
            return reject(methods);
        }

        let result = match credential {
            _ if length > MAX_USER_NAME => Err(anyhow::anyhow!("The user name has {length} bytes")),
            Credential::PublicKey(key) => match self.size_problem(key) {
                Some(problem) => {
                    tracing::info!(%user, ?peer, "Refusing {problem}");
                    Ok(AuthResult::Reject)
                }
                None => self.auth_provider.verify_publickey(user, key).await,
            },
            Credential::Password(password) => {
                self.auth_provider.verify_password(user, password).await
            }
        };
        let ip = peer.map(|peer| peer.ip());
        match result {
            Ok(result) if result.is_accepted() => {
                // The rate is for guesses, not for many connections at once.
                self.rate_limiter.give_back(&self.rate_key()).await;
                if !has_usable_account(&*self.auth_provider, user).await {
                    let reason = "The account of this user cannot be used";
                    refused(EventType::AuthFailure, EventResult::Denied, reason);
                    return reject(MethodSet::empty());
                }
                let activity = self.state.activity.clone();
                let info = match register_login(&self.sessions, peer, user, activity).await {
                    Ok(info) => info,
                    Err(reason) => {
                        // A refused login has no text. The connection ends with
                        // the reason instead, and has no user until then.
                        refused(EventType::AuthFailure, EventResult::Denied, &reason);
                        self.refusal = Some(reason);
                        return Auth::Accept;
                    }
                };
                tracing::info!(%user, ?peer, ?method, "Authentication successful");
                self.key_offers.report();
                audit.logged_in(user, &method, key.as_deref());
                self.session_info = Some(info);
                if let (Some(limiter), Some(ip)) = (&self.auth_rate_limiter, &ip) {
                    limiter.record_success(ip, user).await;
                }
                return Auth::Accept;
            }
            Ok(_) => {
                tracing::info!(%user, ?peer, ?method, "Authentication rejected");
                let reason = "The user or the credentials are not accepted";
                refused(EventType::AuthFailure, EventResult::Failure, reason);
            }
            Err(error) => {
                let is_shortage = is_from_shortage(&error);
                let error = format!("{error:#}");
                tracing::error!(%user, ?peer, ?method, %error, "Error during authentication");
                let reason = "The credentials cannot be checked, see the log of the server";
                refused(EventType::AuthFailure, EventResult::Error, reason);
                // The client may have the right key, so this counts for no ban.
                if is_shortage {
                    return reject(methods);
                }
            }
        }
        if let (Some(limiter), Some(ip)) = (&self.auth_rate_limiter, ip)
            && limiter.record_failure(ip, user).await
        {
            audit.banned();
        }
        reject(methods)
    }

    /// Authorize a public key whose signature the transport has verified.
    ///
    /// Verifies the public key against the user's authorized_keys file.
    pub async fn authenticate_publickey(
        &mut self,
        user: &str,
        public_key: &ssh_key::PublicKey,
    ) -> Result<Auth, anyhow::Error> {
        Ok(self.log_in(user, Credential::PublicKey(public_key)).await)
    }
}

/// What a client logs in with.
enum Credential<'a> {
    /// The transport has verified its signature.
    PublicKey(&'a ssh_key::PublicKey),
    Password(&'a str),
}

impl Credential<'_> {
    fn method(&self) -> MethodKind {
        match self {
            Self::PublicKey(_) => MethodKind::PublicKey,
            Self::Password(_) => MethodKind::Password,
        }
    }
}

/// Shells, commands and subsystems that one connection can have at a time, as
/// with `MaxSessions` of OpenSSH.
pub(super) const MAX_SESSIONS: usize = 10;

/// The most bytes in the name of a user. No system has longer ones.
const MAX_USER_NAME: usize = 255;

/// Why a login is refused, for the audit log.
const DISABLED: &str = "This method is disabled";

/// What a client is told, which cannot log in at all then.
const TOO_MANY_CONNECTIONS: &str = "The server has too many connections";

/// For the audit log, if a client asks for another one.
const HAS_PROGRAM: &str = "The channel already has a program";

/// The same if the system has none left.
const NO_TERMINAL: &str = "The server cannot open a terminal";

/// What a client is told. The reason may contain paths of the server.
const CANNOT_START: &str = "The server cannot start the shell of this user";

/// The terminal that a client asked for.
fn terminal_config(pty: &PtyConfig) -> PtyMasterConfig {
    PtyMasterConfig::new(
        pty.term.clone(),
        pty.col_width,
        pty.row_height,
        pty.pix_width,
        pty.pix_height,
    )
}

/// The terminal for the program of a channel, if its client asked for one. An
/// error is in the log.
fn open_terminal(
    channel_id: ChannelId,
    config: Option<&PtyConfig>,
) -> Result<Option<ShellSession>, ()> {
    let Some(config) = config else {
        return Ok(None);
    };
    match ShellSession::new(channel_id, terminal_config(config)) {
        Ok(terminal) => Ok(Some(terminal)),
        Err(error) => {
            tracing::error!(channel = ?channel_id, "Cannot open a terminal: {error:#}");
            Err(())
        }
    }
}

/// Why a program does not run, for the client. Only the reason of the system
/// goes to it, because everything else may contain paths of the server.
fn start_problem(error: &anyhow::Error) -> String {
    let reason = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .and_then(reason_of_system);
    match reason {
        Some(reason) => format!("{CANNOT_START}: {reason}"),
        None => CANNOT_START.to_string(),
    }
}

/// The authenticated user of a request, or `None` after an error was logged.
async fn lookup_user(auth_provider: &dyn AuthProvider, username: &str) -> Option<UserInfo> {
    match auth_provider.get_user_info(username).await {
        Ok(Some(info)) => Some(info),
        Ok(None) => {
            tracing::error!(user = %username, "User not found after authentication");
            None
        }
        Err(error) => {
            tracing::error!(user = %username, %error, "Failed to get user info");
            None
        }
    }
}

/// Whether `username` can use the server. OpenSSH also refuses the login of a
/// user whose shell cannot be started, even if it would use SFTP only.
async fn has_usable_account(auth_provider: &dyn AuthProvider, username: &str) -> bool {
    let Some(info) = lookup_user(auth_provider, username).await else {
        return false;
    };
    if let Some(problem) = shell_problem(&info.shell) {
        let shell = info.shell.display();
        tracing::warn!(user = %username, "Login not allowed, because the shell {problem}: {shell}");
        return false;
    }
    true
}

/// Report the end of the SFTP subsystem and close its channel. Clients such as
/// `scp` report a failure without a status.
async fn finish_sftp(
    handle: &Handle,
    channel_id: ChannelId,
    exit_code: u32,
    closing_mark: &AtomicBool,
) {
    let _ = handle.exit_status_request(channel_id, exit_code).await;
    let _ = handle.eof(channel_id).await;
    closing_mark.store(true, Ordering::Release);
    let _ = handle.close(channel_id).await;
}

impl SshHandler {
    fn backlog(&self, channel_id: ChannelId) -> Option<&Backlog> {
        self.channels.get(&channel_id).map(ChannelState::backlog)
    }

    /// Count a request that has `length` bytes of strings.
    ///
    /// # Errors
    ///
    /// These are too many for one channel, which ends the connection.
    fn count_request(&self, channel_id: ChannelId, length: usize) -> anyhow::Result<()> {
        let Some(backlog) = self.backlog(channel_id) else {
            return Ok(());
        };
        backlog.add_request(length)
    }

    /// Refuse a request. The channel gets no program, so nothing would read
    /// what the client sends to it.
    fn refuse(&mut self, channel_id: ChannelId, session: &mut Session) {
        if let Some(state) = self.channels.get_mut(&channel_id) {
            state.drop_input_until_use();
        }
        let _ = session.channel_failure(channel_id);
    }

    /// Use a filter that was made at the start for all connections. Without
    /// this, the one of the configuration is made for each transfer.
    pub(super) fn with_filter(mut self, filter: Option<Arc<FilterPolicy>>) -> Self {
        self.filter = filter;
        self
    }

    /// What the SFTP and SCP handlers of `user` ask before each operation, and
    /// tell their results.
    fn transfer_gate(&self, user: &str, protocol: &'static str) -> (TransferGate, FileReporter) {
        let files = self.audit.files(protocol);
        (self.gate(user, files.clone()), files)
    }

    fn gate(&self, user: &str, files: FileReporter) -> TransferGate {
        let config = &self.config.filter;
        if !config.enabled {
            return TransferGate::default();
        }
        let policy = self.filter.clone().unwrap_or_else(|| {
            let policy = FilterPolicy::from_config(config).unwrap_or_else(|error| {
                tracing::error!("Refusing all file transfers: {error:#}");
                FilterPolicy::new().with_default(FilterResult::Deny)
            });
            Arc::new(policy)
        });
        TransferGate::new(policy, user, Arc::new(files))
    }

    /// The transfer that `command` asks for, or `None` if it is another command.
    ///
    /// # Errors
    ///
    /// The message for the client, if it is an scp command that is not served.
    fn scp_command(&self, command: &[u8]) -> Result<Option<ScpCommand>, String> {
        if !ScpCommand::is_scp_command(command) {
            return Ok(None);
        }
        if !self.config.scp_enabled {
            return Err("scp is disabled on this server".into());
        }
        let command = ScpCommand::parse(command);
        command.map(Some).map_err(|error| {
            format!("scp: {error}. This server serves only transfers of an scp client")
        })
    }

    /// Answer a command with `message` and a failure instead of a program.
    fn fail_scp(&mut self, channel_id: ChannelId, message: String, session: &mut Session) {
        tracing::info!(peer = ?self.peer_addr, "Refusing a command: {}", loggable(&message));
        let connection = self.state.clone();
        let output = self
            .start_program(channel_id)
            .and_then(|(state, closed, _)| {
                let writer = state.take_writer()?;
                let output = ChannelOutput::new(writer, session.handle(), closed, connection);
                Some(output.with_closing_mark(state.closing_mark()))
            });
        let Some(output) = output else {
            return self.refuse(channel_id, session);
        };
        let _ = session.channel_success(channel_id);
        let task = tokio::spawn(async move {
            let _ = output
                .send(OutputStream::Stderr, format!("{message}\n"))
                .await;
            output.finish(1).await;
        });
        if let Some(state) = self.channels.get_mut(&channel_id) {
            state.set_task(&task);
        }
    }

    /// Start the only program of a channel. Returns the channel, a token that
    /// is cancelled when the channel or the connection is gone, and the user.
    fn start_program(
        &mut self,
        channel_id: ChannelId,
    ) -> Option<(&mut ChannelState, CancellationToken, String)> {
        self.state.activity.touch();
        let Some(username) = self.session_info.as_ref().and_then(|s| s.user.clone()) else {
            tracing::warn!(channel = ?channel_id, "Request without authenticated user");
            return None;
        };
        let state = self.channels.get_mut(&channel_id)?;
        let Some(closed) = state.start_program(&self.state.stop) else {
            tracing::warn!(channel = ?channel_id, "The channel already runs a program");
            return None;
        };
        Some((state, closed, username))
    }

    /// Like [`Self::start_program`], for a program that gets input. Returns both
    /// directions of the channel.
    async fn start_program_with_input(
        &mut self,
        channel_id: ChannelId,
        handle: Handle,
    ) -> Option<(&mut ChannelState, ClientInput, ChannelOutput, String)> {
        let connection = self.state.clone();
        let (state, closed, username) = self.start_program(channel_id)?;
        let (input, writer) = state.take_input().await?;
        let output = ChannelOutput::new(writer, handle, closed, connection)
            .with_closing_mark(state.closing_mark());
        Some((state, input, output, username))
    }
}

/// Register a login. The error is for the client, if there are too many of all
/// users or of this one.
async fn register_login(
    sessions: &RwLock<SessionManager>,
    peer_addr: Option<SocketAddr>,
    user: &str,
    activity: Activity,
) -> Result<SessionInfo, String> {
    let mut sessions = sessions.write().await;
    let Some(mut info) = sessions.create_session_with(peer_addr, activity) else {
        tracing::warn!(peer = ?peer_addr, "Session limit reached, rejecting authentication");
        return Err(TOO_MANY_CONNECTIONS.into());
    };
    if let Err(error) = sessions.authenticate_session(info.id, user) {
        sessions.remove(info.id);
        tracing::warn!(user = %user, peer = ?peer_addr, %error, "Rejecting authentication");
        let user: String = user.chars().filter(|c| !c.is_control()).collect();
        return Err(match error {
            SessionError::TooManyUserSessions { limit, .. } => {
                format!("Too many sessions for user {user} (limit {limit})")
            }
            _ => TOO_MANY_CONNECTIONS.into(),
        });
    }
    info.authenticate(user);
    Ok(info)
}

impl russh::server::Handler for SshHandler {
    type Error = anyhow::Error;

    /// Called when a new session channel is created.
    fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        let channel_id = channel.id();
        tracing::debug!(
            peer = ?self.peer_addr,
            channel = ?channel_id,
            "Channel opened for session"
        );

        self.state.activity.touch();

        // russh reports no close for a channel that this side closed first, as
        // it does at the end of every program.
        self.channels.retain(|_, state| !state.is_finished());
        let has_room = self.channels.len() < MAX_SESSIONS;
        if has_room {
            // Kept until a request starts a program, which reads or drops it.
            self.channels
                .insert(channel_id, ChannelState::with_channel(channel));
        } else if !self.has_refused_session {
            // The client may go on trying, and one line is enough.
            self.has_refused_session = true;
            tracing::warn!(
                peer = ?self.peer_addr,
                "Refusing more sessions, because this connection has {MAX_SESSIONS} already"
            );
        }
        async move {
            if has_room {
                reply.accept().await;
            } else {
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
            }
            Ok(())
        }
    }

    /// The client sends input, or a request to a program such as SFTP.
    async fn data(
        &mut self,
        channel_id: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state.activity.touch();
        if let Some(backlog) = self.backlog(channel_id) {
            backlog.add_data(data.len());
        }
        Ok(())
    }

    /// Nothing reads this, but russh keeps it like input.
    async fn extended_data(
        &mut self,
        channel_id: ChannelId,
        _code: u32,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.data(channel_id, data, session).await?;
        self.count_request(channel_id, 0)
    }

    /// The client has taken output.
    async fn window_adjusted(
        &mut self,
        channel_id: ChannelId,
        _new_size: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state.activity.touch();
        if let Some(backlog) = self.backlog(channel_id) {
            backlog.add_message();
        }
        Ok(())
    }

    /// Variables of the client are not used. OpenSSH ignores this answer, and
    /// other clients may wait for it.
    async fn env_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.count_request(channel_id, name.len() + value.len())?;
        session.channel_failure(channel_id)?;
        Ok(())
    }

    /// The server forwards no graphical programs.
    async fn x11_request(
        &mut self,
        channel_id: ChannelId,
        _single_connection: bool,
        protocol: &str,
        cookie: &str,
        _screen: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.count_request(channel_id, protocol.len() + cookie.len())?;
        session.channel_failure(channel_id)?;
        Ok(())
    }

    /// Signals of the client are ignored. There is no answer to this request.
    async fn signal(
        &mut self,
        channel_id: ChannelId,
        signal: Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        match signal {
            Sig::Custom(name) => self.count_request(channel_id, name.len()),
            _ => self.count_request(channel_id, 0),
        }
    }

    /// The message that clients show before the login.
    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        let banner = self.config.banner.clone();
        if !self.sessions.read().await.is_at_capacity() {
            return Ok(banner);
        }
        // `auth_none` refuses the client, which then only shows that.
        Ok(Some(format!(
            "{}{TOO_MANY_CONNECTIONS}\r\n",
            banner.unwrap_or_default()
        )))
    }

    /// Handle 'none' authentication.
    ///
    /// Always rejects and advertises available authentication methods.
    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        tracing::debug!(
            user = %user,
            peer = ?self.peer_addr,
            "Auth none attempt"
        );

        // Ask nobody for a password in vain.
        if self.sessions.read().await.is_at_capacity() {
            tracing::warn!("Session limit reached, rejecting connection");
            if !std::mem::replace(&mut self.has_refused_login, true) {
                self.refuse_login(user, &MethodKind::None, None, TOO_MANY_CONNECTIONS);
            }
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        }

        let methods = self.allowed_methods();
        tracing::debug!(
            methods = ?methods,
            "Rejecting auth_none, advertising methods"
        );
        Ok(Auth::Reject {
            proceed_with_methods: Some(methods),
            partial_success: false,
        })
    }

    /// The connection has a login, and no longer counts as one without.
    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        if let Some(reason) = &self.refusal {
            session.disconnect(russh::Disconnect::TooManyConnections, reason, "")?;
            return Ok(());
        }
        self.pending_login = None;
        Ok(())
    }

    /// The client asks whether to sign with this key. One that is too small or
    /// too large is refused here, because russh may not be able to verify its
    /// signature, and would not say so.
    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        match self.size_problem(offer.public_key) {
            Some(_) => self.authenticate_publickey(user, offer.public_key).await,
            None => {
                self.key_offers.offered(&self.audit, user, offer.public_key);
                Ok(Auth::Accept)
            }
        }
    }

    /// Handle public key authentication.
    ///
    /// russh has verified the request signature before calling this, and
    /// `VerifiedPublicKey` cannot be constructed elsewhere, so the policy lives
    /// in [`SshHandler::authenticate_publickey`].
    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.key_offers.proven();
        self.authenticate_publickey(user, key.public_key).await
    }

    /// The server knows no authorities that sign keys of users.
    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &ssh_key::Certificate,
    ) -> Result<Auth, Self::Error> {
        self.key_offers.proven();
        let reason = "Certificates are not accepted";
        let key = certificate.public_key();
        self.refuse_login(user, &MethodKind::PublicKey, Some(key), reason);
        Ok(Auth::reject())
    }

    /// The server never offers this method.
    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        _response: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        self.refuse_login(user, &MethodKind::KeyboardInteractive, None, DISABLED);
        Ok(Auth::reject())
    }

    /// Handle password authentication.
    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(self.log_in(user, Credential::Password(password)).await)
    }

    /// Handle PTY request.
    ///
    /// Stores the PTY configuration for the channel.
    #[allow(clippy::too_many_arguments)]
    fn pty_request(
        &mut self,
        channel_id: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        tracing::debug!(
            term = %term,
            cols = %col_width,
            rows = %row_height,
            "PTY request"
        );
        let counted = self.count_request(channel_id, term.len() + size_of_val(modes));

        if let Some(channel_state) = self.channels.get_mut(&channel_id) {
            let pty_config = PtyConfig::new(
                term.to_string(),
                col_width,
                row_height,
                pix_width,
                pix_height,
            );
            channel_state.set_pty(pty_config);
            let _ = session.channel_success(channel_id);
        } else {
            tracing::warn!("PTY request for unknown channel");
            let _ = session.channel_failure(channel_id);
        }

        async { counted }
    }

    /// Handle exec request.
    ///
    /// Executes the requested command and streams output back to the client.
    /// The command is executed via the configured shell with proper environment
    /// setup based on the authenticated user.
    ///
    /// Special handling is provided for SCP commands, which require bidirectional
    /// communication with the client.
    async fn exec_request(
        &mut self,
        channel_id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.count_request(channel_id, data.len())?;
        // The shell gets the bytes of the client, as with OpenSSH.
        let command = OsStr::from_bytes(data).to_os_string();
        let logged = loggable(&command.to_string_lossy());
        tracing::debug!(
            channel = ?channel_id,
            command = %logged,
            "Exec request received"
        );

        // Check if this is an SCP command, which gets the input of the client.
        // It never runs the scp of the system instead, because that knows
        // neither `scp.enabled` nor `scp.root`.
        let scp_command = match self.scp_command(data) {
            Ok(scp_command) => scp_command,
            Err(message) => {
                self.audit.of("scp").blocked(data, &message);
                self.fail_scp(channel_id, message, session);
                return Ok(());
            }
        };
        let audit = match scp_command {
            Some(_) => self.audit.of("scp"),
            None => self.audit.clone(),
        };
        let audit = ProgramAudit::new(&audit, Some(data));
        let program = self
            .start_program_with_input(channel_id, session.handle())
            .await;
        let Some((state, input, output, username)) = program else {
            audit.failed(HAS_PROGRAM);
            self.refuse(channel_id, session);
            return Ok(());
        };
        state.set_exec(command.to_string_lossy());
        // A transfer has none, also if the client asked for one.
        let config = state.pty.as_ref().filter(|_| scp_command.is_none());
        let terminal = match open_terminal(channel_id, config) {
            Ok(terminal) => terminal,
            Err(()) => {
                audit.failed(NO_TERMINAL);
                self.refuse(channel_id, session);
                return Ok(());
            }
        };
        if let Some(terminal) = &terminal {
            state.shell_pty = Arc::downgrade(terminal.pty());
        }
        // A silent command may do its work. At a terminal, somebody may have
        // forgotten it.
        let is_work = scp_command.is_some() || !state.has_pty();

        let auth_provider = Arc::clone(&self.auth_provider);
        let exec_config = self.config.exec.clone();
        // Honor the configured chroot. When None, no chroot is applied,
        // matching OpenSSH semantics.
        let scp_root = self.config.effective_scp_root().cloned();
        let (gate, transfers) = self.transfer_gate(&username, "scp");
        let peer_addr = self.peer_addr;

        // Signal channel success before executing
        let _ = session.channel_success(channel_id);

        // The connection waits for this function, so the program runs in its
        // own task. Otherwise it would stop all channels, and also itself once
        // its output fills the queue of the connection.
        let work = output.clone();
        let program = async move {
            let end = async {
                let user_info = lookup_user(&*auth_provider, &username).await?;
                if let Some(scp_command) = scp_command {
                    tracing::info!(
                        user = %username,
                        peer = ?peer_addr,
                        mode = %scp_command.mode,
                        path = %loggable(&scp_command.path.to_string_lossy()),
                        recursive = %scp_command.recursive,
                        "Executing SCP command"
                    );
                    let home = user_info.home_dir.clone();
                    let scp = ScpHandler::from_command(&scp_command, user_info, scp_root, home)
                        .with_filter(gate)
                        .with_audit(transfers);
                    audit.started();
                    return tokio::select! {
                        status = scp.run(input, &output) => {
                            let end = ProgramEnd::Status(status);
                            audit.ended(end, output.is_closed());
                            Some(end)
                        }
                        () = output.stopped() => None,
                    };
                }
                tracing::info!(
                    user = %username,
                    peer = ?peer_addr,
                    command = %logged,
                    "Executing command"
                );
                let executor = CommandExecutor::new(exec_config).with_audit(audit);
                let run = executor.execute(&command, &user_info, terminal, input, &output);
                match run.await {
                    Ok(end) => Some(end),
                    Err(error) => {
                        tracing::error!(
                            user = %username,
                            command = %logged,
                            "Command execution failed: {error:#}"
                        );
                        let message = format!("{}\n", start_problem(&error));
                        let _ = output.send(OutputStream::Stderr, message).await;
                        None
                    }
                }
            }
            .await
            .unwrap_or(ProgramEnd::Status(1));
            tracing::debug!(user = %username, command = %logged, ?end, "Command completed");
            output.finish(end).await;
        };
        let task = if is_work {
            tokio::spawn(async move { work.as_work(program).await })
        } else {
            tokio::spawn(program)
        };
        if let Some(state) = self.channels.get_mut(&channel_id) {
            state.set_task(&task);
        }
        Ok(())
    }

    /// Handle shell request.
    ///
    /// Starts an interactive shell session for the authenticated user. See
    /// [`crate::server::shell`] for how it moves the data.
    async fn shell_request(
        &mut self,
        channel_id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        tracing::debug!(channel = ?channel_id, "Shell request");

        let audit = ProgramAudit::new(&self.audit, None);
        let program = self
            .start_program_with_input(channel_id, session.handle())
            .await;
        let Some((state, input, output, username)) = program else {
            audit.failed(HAS_PROGRAM);
            self.refuse(channel_id, session);
            return Ok(());
        };
        let mut terminal = match open_terminal(channel_id, state.pty.as_ref()) {
            Ok(terminal) => terminal,
            Err(()) => {
                audit.failed(NO_TERMINAL);
                self.refuse(channel_id, session);
                return Ok(());
            }
        };
        match &terminal {
            Some(terminal) => state.set_shell_pty(terminal.pty()),
            None => state.set_shell(),
        }

        let auth_provider = Arc::clone(&self.auth_provider);
        let config = Arc::clone(&self.config);
        let peer_addr = self.peer_addr;

        // Signal success before starting shell
        let _ = session.channel_success(channel_id);

        // The connection waits for this function and must go on, to send the
        // output, so the shell has its own task.
        let has_terminal = terminal.is_some();
        let work = output.clone();
        let program = async move {
            let run = async {
                let user_info = lookup_user(&*auth_provider, &username).await?;
                tracing::info!(
                    user = %username,
                    peer = ?peer_addr,
                    terminal = ?terminal.as_ref().map(|terminal| terminal.pty().config()),
                    "Starting shell session"
                );
                let env = &config.exec.env;
                let started = match &mut terminal {
                    Some(terminal) => terminal
                        .spawn_shell_process(&user_info, env)
                        .await
                        .map(|()| terminal.take_child()),
                    None => spawn_without_terminal(&user_info, env).map(Some),
                };
                let mut child = match started {
                    Ok(child) => child?,
                    Err(error) => {
                        tracing::error!(user = %username, "Cannot start the shell: {error:#}");
                        let message = format!("{}\r\n", start_problem(&error));
                        let _ = output.send(OutputStream::Stderr, message).await;
                        return None;
                    }
                };
                audit.started();
                // This holds the terminal, which has to end with the client.
                let Some(pty) = terminal.take().map(|terminal| Arc::clone(terminal.pty())) else {
                    let status = run_with_pipes(&mut child, Some(input), &output, None).await;
                    let end = ProgramEnd::from(status.ok().flatten()?);
                    audit.ended(end, output.is_closed());
                    return Some(end);
                };
                let end = run_shell_io(input, pty, child, &output, None).await?;
                audit.ended(end, output.is_closed());
                Some(end)
            };
            let end = run.await.unwrap_or(ProgramEnd::Status(1));
            tracing::info!(channel = ?channel_id, ?end, "Shell session completed");
            output.finish(end).await;
        };
        // Without a terminal, it runs a script of the client.
        let task = if has_terminal {
            tokio::spawn(program)
        } else {
            tokio::spawn(async move { work.as_work(program).await })
        };
        if let Some(state) = self.channels.get_mut(&channel_id) {
            state.set_task(&task);
        }
        Ok(())
    }

    /// Handle subsystem request.
    ///
    /// Handles SFTP subsystem requests by creating an SftpHandler and running
    /// the SFTP server on the channel stream.
    fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        tracing::debug!(
            subsystem = %loggable(name),
            channel = ?channel_id,
            peer = ?self.peer_addr,
            "Subsystem request"
        );
        if let Err(error) = self.count_request(channel_id, name.len()) {
            return async { Err(error) }.boxed();
        }

        // Handle SFTP subsystem
        if name == "sftp" && !self.config.sftp_enabled {
            tracing::info!(peer = ?self.peer_addr, "Refusing SFTP, which is disabled");
            let audit = self.audit.of("sftp");
            audit.blocked(name.as_bytes(), "SFTP is disabled on this server");
        } else if name == "sftp" {
            let program = self
                .start_program(channel_id)
                .and_then(|(state, closed, username)| {
                    state.set_sftp();
                    Some((
                        state.take_channel()?,
                        closed,
                        username,
                        state.closing_mark(),
                    ))
                });
            let Some((channel, closed, username, closing_mark)) = program else {
                self.audit.of("sftp").blocked(name.as_bytes(), HAS_PROGRAM);
                self.refuse(channel_id, session);
                return async { Ok(()) }.boxed();
            };

            let auth_provider = Arc::clone(&self.auth_provider);
            // Honor the configured chroot. When `sftp_root` is None, run
            // without chroot, matching OpenSSH `sftp-server` defaults.
            let sftp_root = self.config.sftp_root.clone();
            let (gate, audit) = self.transfer_gate(&username, "sftp");
            let peer_addr = self.peer_addr;
            let handle = session.handle();
            let connection = self.state.clone();
            let activity = connection.activity.clone();

            // Signal success before spawning the SFTP handler
            let _ = session.channel_success(channel_id);

            let program = async move {
                let Some(user_info) = lookup_user(&*auth_provider, &username).await else {
                    drop(channel);
                    finish_sftp(&handle, channel_id, 1, &closing_mark).await;
                    return;
                };
                tracing::info!(
                    user = %username,
                    peer = ?peer_addr,
                    home = %user_info.home_dir.display(),
                    "Starting SFTP session"
                );
                let home = user_info.home_dir.clone();
                let mut sftp_handler = SftpHandler::new(user_info, sftp_root, home)
                    .with_filter(gate)
                    .with_audit(audit);
                let config = super::sftp_loop::Config::default();
                // The stream closes the channel when it is dropped, so the
                // status is sent before. Clients such as `scp` report a
                // failure without one.
                let serve = super::sftp_loop::serve(
                    channel.into_stream(),
                    &mut sftp_handler,
                    &config,
                    |end| async move {
                        tracing::info!(user = %username, peer = ?peer_addr, ?end, "SFTP session ended");
                        let exit_code = match end {
                            super::sftp_loop::End::Client => 0,
                            super::sftp_loop::End::Failure => 255,
                        };
                        finish_sftp(&handle, channel_id, exit_code, &closing_mark).await;
                    },
                );
                tokio::select! {
                    () = serve => {}
                    () = connection.stop.cancelled() => {}
                }
            };
            // Clients keep it open for a transfer, or while they prepare one.
            let task = tokio::spawn(as_work(activity, closed, program));
            if let Some(state) = self.channels.get_mut(&channel_id) {
                state.set_task(&task);
            }
            return async { Ok(()) }.boxed();
        }

        // Unknown or disabled subsystem - reject
        if name != "sftp" {
            let reason = "The server does not have this subsystem";
            self.audit.blocked(name.as_bytes(), reason);
        }
        tracing::debug!(
            subsystem = %loggable(name),
            "Rejecting the subsystem"
        );
        self.refuse(channel_id, session);
        async { Ok(()) }.boxed()
    }

    /// Handle window size change request.
    ///
    /// Updates the PTY window size for active shell sessions.
    #[allow(clippy::too_many_arguments)]
    fn window_change_request(
        &mut self,
        channel_id: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        _session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        tracing::debug!(
            channel = ?channel_id,
            cols = col_width,
            rows = row_height,
            "Window change request"
        );

        self.state.activity.touch();
        if let Some(backlog) = self.backlog(channel_id) {
            backlog.add_message();
        }
        if let Some(state) = self.channels.get_mut(&channel_id)
            && let Some(ref mut pty) = state.pty
        {
            pty.col_width = col_width;
            pty.row_height = row_height;
            pty.pix_width = pix_width;
            pty.pix_height = pix_height;
            let config = terminal_config(pty);
            // This must not wait for the reads and writes of the shell.
            if let Some(shell_pty) = state.shell_pty.upgrade()
                && let Err(error) = shell_pty.set_window_size(&config)
            {
                tracing::debug!(channel = ?channel_id, %error, "Error resizing shell PTY");
            }
        }

        async { Ok(()) }
    }

    /// Handle channel EOF from the client.
    fn channel_eof(
        &mut self,
        channel_id: ChannelId,
        _session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        tracing::debug!("Channel EOF received");

        if let Some(channel_state) = self.channels.get_mut(&channel_id) {
            channel_state.mark_eof();
        }

        async { Ok(()) }
    }

    /// Handle channel close from the client.
    fn channel_close(
        &mut self,
        channel_id: ChannelId,
        _session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        tracing::debug!("Channel closed");

        self.channels.remove(&channel_id);
        async { Ok(()) }
    }
}

impl Drop for SshHandler {
    fn drop(&mut self) {
        if let Some(ref info) = self.session_info {
            let session_id = info.id;

            tracing::info!(
                session_id = %session_id,
                peer = ?self.peer_addr,
                duration_secs = %info.duration_secs(),
                authenticated = %info.authenticated,
                "Session ended"
            );

            if let Ok(mut sessions) = self.sessions.try_write() {
                sessions.remove(session_id);
            } else if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let sessions = Arc::clone(&self.sessions);
                runtime.spawn(async move { sessions.write().await.remove(session_id) });
            }
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::server::security::AuthRateLimitConfig;
    use async_trait::async_trait;
    use russh::keys::PrivateKey;
    use std::net::{IpAddr, Ipv4Addr};

    fn test_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 22222)
    }

    fn test_config() -> Arc<ServerConfig> {
        Arc::new(
            ServerConfig::builder()
                .allow_password_auth(true)
                .allow_publickey_auth(true)
                .build(),
        )
    }

    fn test_sessions() -> Arc<RwLock<SessionManager>> {
        Arc::new(RwLock::new(SessionManager::new()))
    }

    /// Test auth provider that always accepts
    pub(in crate::server) struct AcceptAllAuthProvider;

    #[async_trait]
    impl AuthProvider for AcceptAllAuthProvider {
        async fn verify_publickey(
            &self,
            _username: &str,
            _key: &ssh_key::PublicKey,
        ) -> anyhow::Result<AuthResult> {
            Ok(AuthResult::Accept)
        }

        async fn verify_password(
            &self,
            _username: &str,
            _password: &str,
        ) -> anyhow::Result<AuthResult> {
            Ok(AuthResult::Accept)
        }

        async fn get_user_info(&self, username: &str) -> anyhow::Result<Option<UserInfo>> {
            Ok(Some(UserInfo::new(username)))
        }

        async fn user_exists(&self, _username: &str) -> anyhow::Result<bool> {
            Ok(true)
        }
    }

    /// Test auth provider that always rejects
    #[allow(dead_code)] // May be used in future tests
    struct RejectAllAuthProvider;

    #[async_trait]
    impl AuthProvider for RejectAllAuthProvider {
        async fn verify_publickey(
            &self,
            _username: &str,
            _key: &ssh_key::PublicKey,
        ) -> anyhow::Result<AuthResult> {
            Ok(AuthResult::Reject)
        }

        async fn verify_password(
            &self,
            _username: &str,
            _password: &str,
        ) -> anyhow::Result<AuthResult> {
            Ok(AuthResult::Reject)
        }

        async fn get_user_info(&self, _username: &str) -> anyhow::Result<Option<UserInfo>> {
            Ok(None)
        }

        async fn user_exists(&self, _username: &str) -> anyhow::Result<bool> {
            Ok(false)
        }
    }

    #[test]
    fn test_handler_creation() {
        let handler = SshHandler::new(Some(test_addr()), test_config(), test_sessions()).unwrap();

        assert_eq!(handler.peer_addr(), Some(test_addr()));
        // Session is registered with SessionManager during auth, not at construction
        assert!(handler.session_id().is_none());
        assert!(!handler.is_authenticated());
        assert!(handler.username().is_none());
    }

    #[test]
    fn test_handler_with_custom_auth_provider() {
        let handler = SshHandler::with_auth_provider(
            Some(test_addr()),
            test_config(),
            test_sessions(),
            Arc::new(AcceptAllAuthProvider),
        );

        assert_eq!(handler.peer_addr(), Some(test_addr()));
    }

    #[test]
    fn test_allowed_methods_all() {
        let config = Arc::new(
            ServerConfig::builder()
                .allow_password_auth(true)
                .allow_publickey_auth(true)
                .build(),
        );
        let handler = SshHandler::new(Some(test_addr()), config, test_sessions()).unwrap();
        let methods = handler.allowed_methods();

        assert!(methods.contains(&MethodKind::Password));
        assert!(methods.contains(&MethodKind::PublicKey));
        assert!(!methods.contains(&MethodKind::KeyboardInteractive));
    }

    #[test]
    fn test_allowed_methods_none() {
        let config = Arc::new(
            ServerConfig::builder()
                .allow_password_auth(false)
                .allow_publickey_auth(false)
                .build(),
        );
        let handler = SshHandler::new(Some(test_addr()), config, test_sessions()).unwrap();
        let methods = handler.allowed_methods();

        assert!(methods.is_empty());
    }

    #[tokio::test]
    async fn attempts_are_limited_and_end_with_a_ban() {
        let config = Arc::new(ServerConfig::builder().max_auth_attempts(3).build());
        let mut handler = SshHandler::new(Some(test_addr()), config, test_sessions()).unwrap();
        for expected in [true, true, true, false] {
            assert_eq!(handler.may_attempt("user").await.is_ok(), expected);
        }

        let limiter = AuthRateLimiter::new(AuthRateLimitConfig::new(3, 300, 300));
        let provider = Arc::new(AcceptAllAuthProvider);
        let connect = || {
            SshHandler::with_auth_provider(
                Some(test_addr()),
                test_config(),
                test_sessions(),
                Arc::clone(&provider) as Arc<dyn AuthProvider>,
            )
            .with_rate_limiters(RateLimiter::new(), limiter.clone())
        };
        let mut before = connect();
        assert!(before.may_attempt("user").await.is_ok());
        limiter.ban(test_addr().ip()).await;
        for mut handler in [before, connect()] {
            let key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
            for credential in [
                Credential::PublicKey(key.public_key()),
                Credential::Password("password"),
            ] {
                let answer = handler.log_in("user", credential).await;
                assert!(matches!(answer, Auth::Reject { .. }), "{answer:?}");
            }
        }
    }

    #[tokio::test]
    async fn small_rsa_keys_are_refused() {
        use crate::ssh::tokio_client::rsa_size::tests::rsa_key;

        for (bits, required, is_accepted) in [
            (1023, 0, false),
            (1024, 0, true),
            (1024, 1025, false),
            // The length of the modulus counts, not that of its bytes.
            (2041, 2048, false),
            (2048, 2048, true),
            // The transport could not verify its signature.
            (8193, 0, false),
        ] {
            let config = ServerConfig::builder().required_rsa_size(required).build();
            let mut handler = SshHandler::with_auth_provider(
                Some(test_addr()),
                Arc::new(config),
                test_sessions(),
                Arc::new(AcceptAllAuthProvider),
            );
            let key = rsa_key(bits);
            let answer = handler.authenticate_publickey("user", &key).await.unwrap();
            assert_eq!(answer == Auth::Accept, is_accepted, "{bits}, {required}");
        }
    }

    /// A login says nothing about attempts to log in as somebody else.
    #[tokio::test]
    async fn a_login_clears_the_failures_of_its_user_only() {
        struct Passwords;

        #[async_trait]
        impl AuthProvider for Passwords {
            async fn verify_publickey(
                &self,
                _username: &str,
                _key: &ssh_key::PublicKey,
            ) -> anyhow::Result<AuthResult> {
                Ok(AuthResult::Reject)
            }

            async fn verify_password(
                &self,
                _username: &str,
                password: &str,
            ) -> anyhow::Result<AuthResult> {
                Ok(if password == "right" {
                    AuthResult::Accept
                } else {
                    AuthResult::Reject
                })
            }

            async fn get_user_info(&self, username: &str) -> anyhow::Result<Option<UserInfo>> {
                Ok(Some(UserInfo::new(username)))
            }

            async fn user_exists(&self, _username: &str) -> anyhow::Result<bool> {
                Ok(true)
            }
        }

        for (guessed, is_banned) in [("own", false), ("other", true)] {
            let limiter = AuthRateLimiter::new(AuthRateLimitConfig::new(3, 300, 300));
            for (user, password) in [(guessed, "wrong"), ("own", "right")].repeat(3) {
                let mut handler = SshHandler::with_auth_provider(
                    Some(test_addr()),
                    test_config(),
                    test_sessions(),
                    Arc::new(Passwords),
                )
                .with_rate_limiters(RateLimiter::new(), limiter.clone());
                handler.log_in(user, Credential::Password(password)).await;
            }
            let ip = test_addr().ip();
            assert_eq!(limiter.is_banned(&ip).await, is_banned, "{guessed}");
        }
    }

    /// The system had no descriptor for the keys. That says nothing about the
    /// client, which may not be banned for it.
    #[tokio::test]
    async fn a_shortage_of_the_system_counts_for_no_ban() {
        struct Failing(fn() -> anyhow::Error);

        #[async_trait]
        impl AuthProvider for Failing {
            async fn verify_publickey(
                &self,
                _username: &str,
                _key: &ssh_key::PublicKey,
            ) -> anyhow::Result<AuthResult> {
                Err((self.0)())
            }

            async fn verify_password(
                &self,
                _username: &str,
                _password: &str,
            ) -> anyhow::Result<AuthResult> {
                Err((self.0)())
            }

            async fn get_user_info(&self, username: &str) -> anyhow::Result<Option<UserInfo>> {
                Ok(Some(UserInfo::new(username)))
            }

            async fn user_exists(&self, _username: &str) -> anyhow::Result<bool> {
                Ok(true)
            }
        }

        let shortage: fn() -> anyhow::Error = || {
            let error = std::io::Error::from_raw_os_error(nix::libc::EMFILE);
            anyhow::Error::new(error).context("Failed to read authorized_keys file")
        };
        for (error, is_banned) in [
            (shortage, false),
            (|| anyhow::anyhow!("Invalid username"), true),
        ] {
            let limiter = AuthRateLimiter::new(AuthRateLimitConfig::new(1, 300, 300));
            let mut handler = SshHandler::with_auth_provider(
                Some(test_addr()),
                test_config(),
                test_sessions(),
                Arc::new(Failing(error)),
            )
            .with_rate_limiters(RateLimiter::new(), limiter.clone());
            let answer = handler.log_in("user", Credential::Password("password"));
            assert!(matches!(answer.await, Auth::Reject { .. }));
            assert_eq!(limiter.is_banned(&test_addr().ip()).await, is_banned);
        }
    }

    #[test]
    fn test_handler_no_peer_addr() {
        let handler = SshHandler::new(None, test_config(), test_sessions()).unwrap();

        assert!(handler.peer_addr().is_none());
        // Session is registered with SessionManager during auth, not at construction
        assert!(handler.session_id().is_none());
        assert!(!handler.is_authenticated());
    }

    #[test]
    fn test_allowed_methods_publickey_only() {
        let config = Arc::new(
            ServerConfig::builder()
                .allow_password_auth(false)
                .allow_publickey_auth(true)
                .build(),
        );
        let handler = SshHandler::new(Some(test_addr()), config, test_sessions()).unwrap();
        let methods = handler.allowed_methods();

        assert!(methods.contains(&MethodKind::PublicKey));
        assert!(!methods.contains(&MethodKind::Password));
        assert!(!methods.contains(&MethodKind::KeyboardInteractive));
    }

    #[test]
    fn test_allowed_methods_password_only() {
        let config = Arc::new(
            ServerConfig::builder()
                .allow_password_auth(true)
                .allow_publickey_auth(false)
                .build(),
        );
        let handler = SshHandler::new(Some(test_addr()), config, test_sessions()).unwrap();
        let methods = handler.allowed_methods();

        assert!(!methods.contains(&MethodKind::PublicKey));
        assert!(methods.contains(&MethodKind::Password));
        assert!(!methods.contains(&MethodKind::KeyboardInteractive));
    }
}
