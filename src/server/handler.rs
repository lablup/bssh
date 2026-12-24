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
use std::net::SocketAddr;
use std::sync::Arc;

use futures::FutureExt;
use russh::keys::ssh_key;
use russh::server::{Auth, ChannelOpenHandle, Handle, Msg, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::auth::AuthProvider;
use super::config::ServerConfig;
use super::exec::CommandExecutor;
use super::program_io::{ChannelOutput, ClientInput, run_with_pipes};
use super::pty::PtyConfig as PtyMasterConfig;
use super::scp::{ScpCommand, ScpHandler};
use super::security::AuthRateLimiter;
use super::session::{
    ChannelState, PtyConfig, SessionError, SessionId, SessionInfo, SessionManager,
};
use super::sftp::SftpHandler;
use super::shell::{ShellSession, run_shell_io, spawn_without_terminal};
use crate::shared::auth_types::UserInfo;
use crate::shared::rate_limit::RateLimiter;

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

    /// Rate limiter for authentication attempts.
    rate_limiter: RateLimiter<String>,

    /// Auth rate limiter with ban support (fail2ban-like).
    auth_rate_limiter: Option<AuthRateLimiter>,

    /// Session information for this connection.
    session_info: Option<SessionInfo>,

    /// Active channels for this connection.
    channels: HashMap<ChannelId, ChannelState>,

    /// Whether this connection should be immediately rejected.
    /// Set when IP access control denies the connection.
    rejected: bool,
}

impl SshHandler {
    /// Create a new SSH handler for a client connection.
    pub fn new(
        peer_addr: Option<SocketAddr>,
        config: Arc<ServerConfig>,
        sessions: Arc<RwLock<SessionManager>>,
    ) -> Self {
        let auth_provider = config.create_auth_provider();
        // Rate limiter: allow burst of 5 attempts, refill 1 attempt per second
        // Note: This creates a per-handler rate limiter. For production use,
        // prefer with_rate_limiter() to share a rate limiter across handlers.
        let rate_limiter = RateLimiter::with_simple_config(5, 1.0);

        Self {
            peer_addr,
            config,
            sessions,
            auth_provider,
            rate_limiter,
            auth_rate_limiter: None,
            session_info: None,
            channels: HashMap::new(),
            rejected: false,
        }
    }

    /// Create a new SSH handler with a shared rate limiter.
    ///
    /// This is the preferred constructor for production use as it shares
    /// the rate limiter across all handlers, providing server-wide rate limiting.
    pub fn with_rate_limiter(
        peer_addr: Option<SocketAddr>,
        config: Arc<ServerConfig>,
        sessions: Arc<RwLock<SessionManager>>,
        rate_limiter: RateLimiter<String>,
    ) -> Self {
        let auth_provider = config.create_auth_provider();

        Self {
            peer_addr,
            config,
            sessions,
            auth_provider,
            rate_limiter,
            auth_rate_limiter: None,
            session_info: None,
            channels: HashMap::new(),
            rejected: false,
        }
    }

    /// Create a new SSH handler with shared rate limiters including auth ban support.
    ///
    /// This is the preferred constructor for production use as it shares
    /// both rate limiters across all handlers, providing server-wide rate limiting
    /// and fail2ban-like functionality.
    pub fn with_rate_limiters(
        peer_addr: Option<SocketAddr>,
        config: Arc<ServerConfig>,
        sessions: Arc<RwLock<SessionManager>>,
        rate_limiter: RateLimiter<String>,
        auth_rate_limiter: AuthRateLimiter,
    ) -> Self {
        let auth_provider = config.create_auth_provider();

        Self {
            peer_addr,
            config,
            sessions,
            auth_provider,
            rate_limiter,
            auth_rate_limiter: Some(auth_rate_limiter),
            session_info: None,
            channels: HashMap::new(),
            rejected: false,
        }
    }

    /// Create a new SSH handler with a custom auth provider.
    ///
    /// This is useful for testing or when you need a different auth provider.
    pub fn with_auth_provider(
        peer_addr: Option<SocketAddr>,
        config: Arc<ServerConfig>,
        sessions: Arc<RwLock<SessionManager>>,
        auth_provider: Arc<dyn AuthProvider>,
    ) -> Self {
        let rate_limiter = RateLimiter::with_simple_config(5, 1.0);

        Self {
            peer_addr,
            config,
            sessions,
            auth_provider,
            rate_limiter,
            auth_rate_limiter: None,
            session_info: None,
            channels: HashMap::new(),
            rejected: false,
        }
    }

    /// Create a handler for a rejected connection.
    ///
    /// This handler will immediately reject all authentication attempts.
    /// Used when IP access control denies a connection.
    pub fn rejected(
        peer_addr: Option<SocketAddr>,
        config: Arc<ServerConfig>,
        sessions: Arc<RwLock<SessionManager>>,
    ) -> Self {
        let auth_provider = config.create_auth_provider();
        let rate_limiter = RateLimiter::with_simple_config(1, 0.1);

        Self {
            peer_addr,
            config,
            sessions,
            auth_provider,
            rate_limiter,
            auth_rate_limiter: None,
            session_info: None, // No session for rejected connections
            channels: HashMap::new(),
            rejected: true,
        }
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
        if self.config.allow_keyboard_interactive {
            methods.push(MethodKind::KeyboardInteractive);
        }

        methods
    }

    /// Check if the maximum authentication attempts has been exceeded.
    fn auth_attempts_exceeded(&self) -> bool {
        self.session_info
            .as_ref()
            .is_some_and(|s| s.auth_attempts >= self.config.max_auth_attempts)
    }

    /// Authorize a public key whose signature the transport has verified.
    ///
    /// Verifies the public key against the user's authorized_keys file.
    pub fn authenticate_publickey(
        &mut self,
        user: &str,
        public_key: &ssh_key::PublicKey,
    ) -> impl std::future::Future<Output = Result<Auth, anyhow::Error>> + Send {
        tracing::debug!(
            user = %user,
            peer = ?self.peer_addr,
            key_type = %public_key.algorithm(),
            "Public key authentication attempt"
        );

        // Increment auth attempts
        if let Some(ref mut info) = self.session_info {
            info.increment_auth_attempts();
        }

        // Check if max attempts exceeded
        let exceeded = self.auth_attempts_exceeded();
        let mut methods = self.allowed_methods();
        methods.remove(MethodKind::PublicKey);

        // Clone what we need for the async block
        let auth_provider = Arc::clone(&self.auth_provider);
        let sessions = Arc::clone(&self.sessions);
        let rate_limiter = self.rate_limiter.clone();
        let auth_rate_limiter = self.auth_rate_limiter.clone();
        let peer_addr = self.peer_addr;
        let user = user.to_string();
        let public_key = public_key.clone();

        // Get mutable reference to session_info for authentication update
        let mut session_info = &mut self.session_info;

        async move {
            // Check if IP is banned (fail2ban-like check)
            if let Some(ref limiter) = auth_rate_limiter
                && let Some(ip) = peer_addr.map(|a| a.ip())
                && limiter.is_banned(&ip).await
            {
                tracing::warn!(
                    user = %user,
                    peer = ?peer_addr,
                    "Rejected auth from banned IP"
                );
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                });
            }

            if exceeded {
                tracing::warn!(
                    user = %user,
                    peer = ?peer_addr,
                    "Max authentication attempts exceeded"
                );
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                });
            }

            // Check rate limiting based on peer address
            let rate_key = peer_addr
                .map(|addr| addr.ip().to_string())
                .unwrap_or_else(|| "unknown".to_string());

            if rate_limiter.is_rate_limited(&rate_key).await {
                tracing::warn!(
                    user = %user,
                    peer = ?peer_addr,
                    "Rate limited authentication attempt"
                );
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                });
            }

            // Try to acquire a rate limit token
            if rate_limiter.try_acquire(&rate_key).await.is_err() {
                tracing::warn!(
                    user = %user,
                    peer = ?peer_addr,
                    "Rate limit exceeded"
                );
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                });
            }

            // Verify public key using auth provider
            match auth_provider.verify_publickey(&user, &public_key).await {
                Ok(result) if result.is_accepted() => {
                    tracing::info!(
                        user = %user,
                        peer = ?peer_addr,
                        key_type = %public_key.algorithm(),
                        "Public key authentication successful"
                    );

                    // Ensure session is registered with SessionManager
                    {
                        let mut sessions_guard = sessions.write().await;
                        if session_info.is_none() {
                            if let Some(info) = sessions_guard.create_session(peer_addr) {
                                tracing::debug!(
                                    session_id = %info.id,
                                    peer = ?peer_addr,
                                    "Session created during pubkey auth"
                                );
                                *session_info = Some(info);
                            } else {
                                tracing::warn!(
                                    peer = ?peer_addr,
                                    "Session limit reached, rejecting authentication"
                                );
                                return Ok(Auth::Reject {
                                    proceed_with_methods: None,
                                    partial_success: false,
                                });
                            }
                        }

                        // Try to authenticate session with per-user limits
                        let info = session_info.as_ref().unwrap();
                        match sessions_guard.authenticate_session(info.id, &user) {
                            Ok(()) => {
                                drop(sessions_guard);
                                if let Some(local_info) = &mut session_info {
                                    local_info.authenticate(&user);
                                }
                            }
                            Err(SessionError::TooManyUserSessions { user: u, limit }) => {
                                tracing::warn!(
                                    user = %u,
                                    limit = limit,
                                    peer = ?peer_addr,
                                    "Per-user session limit reached, rejecting authentication"
                                );
                                return Ok(Auth::Reject {
                                    proceed_with_methods: None,
                                    partial_success: false,
                                });
                            }
                            Err(e) => {
                                tracing::error!(
                                    user = %user,
                                    error = %e,
                                    "Failed to authenticate session"
                                );
                                return Ok(Auth::Reject {
                                    proceed_with_methods: None,
                                    partial_success: false,
                                });
                            }
                        }
                    }

                    // Record success to reset failure counter
                    if let Some(ref limiter) = auth_rate_limiter
                        && let Some(ip) = peer_addr.map(|a| a.ip())
                    {
                        limiter.record_success(&ip).await;
                    }

                    Ok(Auth::Accept)
                }
                Ok(_) => {
                    tracing::debug!(
                        user = %user,
                        peer = ?peer_addr,
                        key_type = %public_key.algorithm(),
                        "Public key authentication rejected"
                    );

                    // Record failure for ban tracking
                    if let Some(ref limiter) = auth_rate_limiter
                        && let Some(ip) = peer_addr.map(|a| a.ip())
                    {
                        let banned = limiter.record_failure(ip).await;
                        if banned {
                            tracing::warn!(
                                user = %user,
                                peer = ?peer_addr,
                                "IP banned due to too many failed auth attempts"
                            );
                        }
                    }

                    let proceed = if methods.is_empty() {
                        None
                    } else {
                        Some(methods)
                    };

                    Ok(Auth::Reject {
                        proceed_with_methods: proceed,
                        partial_success: false,
                    })
                }
                Err(e) => {
                    tracing::error!(
                        user = %user,
                        peer = ?peer_addr,
                        error = %e,
                        "Error during public key verification"
                    );

                    // Record failure for ban tracking
                    if let Some(ref limiter) = auth_rate_limiter
                        && let Some(ip) = peer_addr.map(|a| a.ip())
                    {
                        limiter.record_failure(ip).await;
                    }

                    let proceed = if methods.is_empty() {
                        None
                    } else {
                        Some(methods)
                    };

                    Ok(Auth::Reject {
                        proceed_with_methods: proceed,
                        partial_success: false,
                    })
                }
            }
        }
    }
}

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

/// Report the end of the SFTP subsystem and close its channel. Clients such as
/// `scp` report a failure without a status.
async fn finish_sftp(handle: &Handle, channel_id: ChannelId, exit_code: u32) {
    let _ = handle.exit_status_request(channel_id, exit_code).await;
    let _ = handle.eof(channel_id).await;
    let _ = handle.close(channel_id).await;
}

impl SshHandler {
    /// Refuse a request. The channel gets no program, so nothing would read
    /// what the client sends to it.
    fn refuse(&mut self, channel_id: ChannelId, session: &mut Session) {
        if let Some(state) = self.channels.get_mut(&channel_id) {
            state.drop_reader();
        }
        let _ = session.channel_failure(channel_id);
    }

    /// Start the only program of a channel. Returns the channel, a token that
    /// is cancelled when the channel or the connection is gone, and the user.
    fn start_program(
        &mut self,
        channel_id: ChannelId,
    ) -> Option<(&mut ChannelState, CancellationToken, String)> {
        let Some(username) = self.session_info.as_ref().and_then(|s| s.user.clone()) else {
            tracing::warn!(channel = ?channel_id, "Request without authenticated user");
            return None;
        };
        let state = self.channels.get_mut(&channel_id)?;
        let Some(closed) = state.start_program() else {
            tracing::warn!(channel = ?channel_id, "The channel already runs a program");
            return None;
        };
        Some((state, closed, username))
    }

    /// Like [`Self::start_program`], for a program that gets input. Returns both
    /// directions of the channel, or `None` also after a refused request.
    fn start_program_with_input(
        &mut self,
        channel_id: ChannelId,
    ) -> Option<(&mut ChannelState, ClientInput, ChannelOutput, String)> {
        let (state, closed, username) = self.start_program(channel_id)?;
        let Some(channel) = state.take_channel() else {
            tracing::warn!(channel = ?channel_id, "The channel had a refused request");
            return None;
        };
        let (reader, writer) = channel.split();
        let output = ChannelOutput::new(writer, closed);
        Some((state, ClientInput::new(reader), output, username))
    }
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

        // russh reports no close for a channel that this side closed first, as
        // it does at the end of every program.
        self.channels.retain(|_, state| !state.is_finished());
        // Kept until a request starts a program, which reads or drops it.
        self.channels
            .insert(channel_id, ChannelState::with_channel(channel));
        async move {
            reply.accept().await;
            Ok(())
        }
    }

    /// Handle 'none' authentication.
    ///
    /// Always rejects and advertises available authentication methods.
    fn auth_none(
        &mut self,
        user: &str,
    ) -> impl std::future::Future<Output = Result<Auth, Self::Error>> + Send {
        tracing::debug!(
            user = %user,
            peer = ?self.peer_addr,
            "Auth none attempt"
        );

        // If connection was rejected by IP access control, immediately reject
        if self.rejected {
            tracing::debug!(
                peer = ?self.peer_addr,
                "Rejecting auth for IP-blocked connection"
            );
            return std::future::ready(Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            }))
            .left_future();
        }

        // Create session info if not already created
        let peer_addr = self.peer_addr;
        let sessions = Arc::clone(&self.sessions);
        let methods = self.allowed_methods();

        // We need to handle session creation
        let session_info_ref = &mut self.session_info;

        async move {
            if session_info_ref.is_none() {
                let mut sessions_guard = sessions.write().await;
                if let Some(info) = sessions_guard.create_session(peer_addr) {
                    tracing::info!(
                        session_id = %info.id,
                        peer = ?peer_addr,
                        "New session created"
                    );
                    *session_info_ref = Some(info);
                } else {
                    tracing::warn!(
                        peer = ?peer_addr,
                        "Session limit reached, rejecting connection"
                    );
                    return Ok(Auth::Reject {
                        proceed_with_methods: None,
                        partial_success: false,
                    });
                }
            }

            // Reject with available methods
            tracing::debug!(
                methods = ?methods,
                "Rejecting auth_none, advertising methods"
            );

            Ok(Auth::Reject {
                proceed_with_methods: Some(methods),
                partial_success: false,
            })
        }
        .right_future()
    }

    /// Handle public key authentication.
    ///
    /// russh has verified the request signature before calling this, and
    /// `VerifiedPublicKey` cannot be constructed elsewhere, so the policy lives
    /// in [`SshHandler::authenticate_publickey`].
    fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> impl std::future::Future<Output = Result<Auth, Self::Error>> + Send {
        self.authenticate_publickey(user, key.public_key)
    }

    /// Handle password authentication.
    ///
    /// Verifies the password against configured users using the auth provider.
    /// Implements rate limiting and tracks failed authentication attempts.
    fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> impl std::future::Future<Output = Result<Auth, Self::Error>> + Send {
        tracing::debug!(
            user = %user,
            peer = ?self.peer_addr,
            "Password authentication attempt"
        );

        // Increment auth attempts
        if let Some(ref mut info) = self.session_info {
            info.increment_auth_attempts();
        }

        // Check if max attempts exceeded
        let exceeded = self.auth_attempts_exceeded();
        let mut methods = self.allowed_methods();
        methods.remove(MethodKind::Password);

        // Clone what we need for the async block
        let auth_provider = Arc::clone(&self.auth_provider);
        let sessions = Arc::clone(&self.sessions);
        let rate_limiter = self.rate_limiter.clone();
        let auth_rate_limiter = self.auth_rate_limiter.clone();
        let peer_addr = self.peer_addr;
        let user = user.to_string();
        // Use Zeroizing to ensure password is securely cleared from memory when dropped
        let password = Zeroizing::new(password.to_string());
        let allow_password = self.config.allow_password_auth;

        // Get mutable reference to session_info for authentication update
        let mut session_info = &mut self.session_info;

        async move {
            // Check if IP is banned (fail2ban-like check)
            if let Some(ref limiter) = auth_rate_limiter
                && let Some(ip) = peer_addr.map(|a| a.ip())
                && limiter.is_banned(&ip).await
            {
                tracing::warn!(
                    user = %user,
                    peer = ?peer_addr,
                    "Rejected password auth from banned IP"
                );
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                });
            }

            // Check if password auth is enabled
            if !allow_password {
                tracing::debug!(
                    user = %user,
                    "Password authentication disabled"
                );
                let proceed = if methods.is_empty() {
                    None
                } else {
                    Some(methods)
                };
                return Ok(Auth::Reject {
                    proceed_with_methods: proceed,
                    partial_success: false,
                });
            }

            if exceeded {
                tracing::warn!(
                    user = %user,
                    peer = ?peer_addr,
                    "Max authentication attempts exceeded"
                );
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                });
            }

            // Check rate limiting based on peer address
            let rate_key = peer_addr
                .map(|addr| addr.ip().to_string())
                .unwrap_or_else(|| "unknown".to_string());

            if rate_limiter.is_rate_limited(&rate_key).await {
                tracing::warn!(
                    user = %user,
                    peer = ?peer_addr,
                    "Rate limited password authentication attempt"
                );
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                });
            }

            // Try to acquire a rate limit token
            if rate_limiter.try_acquire(&rate_key).await.is_err() {
                tracing::warn!(
                    user = %user,
                    peer = ?peer_addr,
                    "Rate limit exceeded for password authentication"
                );
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                });
            }

            // Verify password using auth provider
            match auth_provider.verify_password(&user, &password).await {
                Ok(result) if result.is_accepted() => {
                    tracing::info!(
                        user = %user,
                        peer = ?peer_addr,
                        "Password authentication successful"
                    );

                    // Ensure session is registered with SessionManager
                    {
                        let mut sessions_guard = sessions.write().await;
                        if session_info.is_none() {
                            if let Some(info) = sessions_guard.create_session(peer_addr) {
                                tracing::debug!(
                                    session_id = %info.id,
                                    peer = ?peer_addr,
                                    "Session created during password auth"
                                );
                                *session_info = Some(info);
                            } else {
                                tracing::warn!(
                                    peer = ?peer_addr,
                                    "Session limit reached, rejecting authentication"
                                );
                                return Ok(Auth::Reject {
                                    proceed_with_methods: None,
                                    partial_success: false,
                                });
                            }
                        }

                        // Try to authenticate session with per-user limits
                        let info = session_info.as_ref().unwrap();
                        match sessions_guard.authenticate_session(info.id, &user) {
                            Ok(()) => {
                                drop(sessions_guard);
                                if let Some(local_info) = &mut session_info {
                                    local_info.authenticate(&user);
                                }
                            }
                            Err(SessionError::TooManyUserSessions { user: u, limit }) => {
                                tracing::warn!(
                                    user = %u,
                                    limit = limit,
                                    peer = ?peer_addr,
                                    "Per-user session limit reached, rejecting authentication"
                                );
                                return Ok(Auth::Reject {
                                    proceed_with_methods: None,
                                    partial_success: false,
                                });
                            }
                            Err(e) => {
                                tracing::error!(
                                    user = %user,
                                    error = %e,
                                    "Failed to authenticate session"
                                );
                                return Ok(Auth::Reject {
                                    proceed_with_methods: None,
                                    partial_success: false,
                                });
                            }
                        }
                    }

                    // Record success to reset failure counter
                    if let Some(ref limiter) = auth_rate_limiter
                        && let Some(ip) = peer_addr.map(|a| a.ip())
                    {
                        limiter.record_success(&ip).await;
                    }

                    Ok(Auth::Accept)
                }
                Ok(_) => {
                    tracing::debug!(
                        user = %user,
                        peer = ?peer_addr,
                        "Password authentication rejected"
                    );

                    // Record failure for ban tracking
                    if let Some(ref limiter) = auth_rate_limiter
                        && let Some(ip) = peer_addr.map(|a| a.ip())
                    {
                        let banned = limiter.record_failure(ip).await;
                        if banned {
                            tracing::warn!(
                                user = %user,
                                peer = ?peer_addr,
                                "IP banned due to too many failed password auth attempts"
                            );
                        }
                    }

                    let proceed = if methods.is_empty() {
                        None
                    } else {
                        Some(methods)
                    };

                    Ok(Auth::Reject {
                        proceed_with_methods: proceed,
                        partial_success: false,
                    })
                }
                Err(e) => {
                    tracing::error!(
                        user = %user,
                        peer = ?peer_addr,
                        error = %e,
                        "Error during password verification"
                    );

                    // Record failure for ban tracking
                    if let Some(ref limiter) = auth_rate_limiter
                        && let Some(ip) = peer_addr.map(|a| a.ip())
                    {
                        limiter.record_failure(ip).await;
                    }

                    let proceed = if methods.is_empty() {
                        None
                    } else {
                        Some(methods)
                    };

                    Ok(Auth::Reject {
                        proceed_with_methods: proceed,
                        partial_success: false,
                    })
                }
            }
        }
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
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        tracing::debug!(
            term = %term,
            cols = %col_width,
            rows = %row_height,
            "PTY request"
        );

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

        async { Ok(()) }
    }

    /// Handle exec request.
    ///
    /// Executes the requested command and streams output back to the client.
    /// The command is executed via the configured shell with proper environment
    /// setup based on the authenticated user.
    ///
    /// Special handling is provided for SCP commands, which require bidirectional
    /// communication with the client.
    fn exec_request(
        &mut self,
        channel_id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        // Parse command from data
        let command = match std::str::from_utf8(data) {
            Ok(cmd) => cmd.to_string(),
            Err(e) => {
                tracing::warn!(
                    channel = ?channel_id,
                    error = %e,
                    "Invalid UTF-8 in exec command"
                );
                self.refuse(channel_id, session);
                return async { Ok(()) }.boxed();
            }
        };

        tracing::debug!(
            channel = ?channel_id,
            command = %command,
            "Exec request received"
        );

        // Check if this is an SCP command, which gets the input of the client.
        let scp_command = if self.config.scp_enabled && ScpCommand::is_scp_command(&command) {
            ScpCommand::parse(&command).ok()
        } else {
            None
        };
        let program = match scp_command {
            Some(scp_command) => {
                self.start_program_with_input(channel_id)
                    .map(|(state, input, output, username)| {
                        (state, Some((scp_command, input)), output, username)
                    })
            }
            // Other commands get no input.
            None => self
                .start_program(channel_id)
                .and_then(|(state, closed, username)| {
                    let output = ChannelOutput::new(state.take_writer()?, closed);
                    Some((state, None, output, username))
                }),
        };
        let Some((state, scp, output, username)) = program else {
            self.refuse(channel_id, session);
            return async { Ok(()) }.boxed();
        };
        state.set_exec(command.clone());

        let auth_provider = Arc::clone(&self.auth_provider);
        let exec_config = self.config.exec.clone();
        // Honor the configured chroot. SCP falls back to sftp_root (already
        // merged in into_server_config). When None, no chroot is applied,
        // matching OpenSSH semantics.
        let scp_root = self.config.scp_root.clone();
        let peer_addr = self.peer_addr;

        // Signal channel success before executing
        let _ = session.channel_success(channel_id);

        // The connection waits for this function, so the program runs in its
        // own task. Otherwise it would stop all channels, and also itself once
        // its output fills the queue of the connection.
        let task = tokio::spawn(async move {
            let exit_code = async {
                let user_info = lookup_user(&*auth_provider, &username).await?;
                if let Some((scp_command, input)) = scp {
                    tracing::info!(
                        user = %username,
                        peer = ?peer_addr,
                        mode = %scp_command.mode,
                        path = %scp_command.path.display(),
                        recursive = %scp_command.recursive,
                        "Executing SCP command"
                    );
                    let home = user_info.home_dir.clone();
                    let scp = ScpHandler::from_command(&scp_command, user_info, scp_root, home);
                    return Some(scp.run(input, &output).await);
                }
                tracing::info!(
                    user = %username,
                    peer = ?peer_addr,
                    command = %command,
                    "Executing command"
                );
                CommandExecutor::new(exec_config)
                    .execute(&command, &user_info, &output)
                    .await
                    .inspect_err(|error| {
                        tracing::error!(
                            user = %username,
                            command = %command,
                            %error,
                            "Command execution failed"
                        );
                    })
                    .ok()
            }
            .await
            .unwrap_or(1);
            tracing::debug!(
                user = %username,
                command = %command,
                exit_code = %exit_code,
                "Command completed"
            );
            output.finish(exit_code).await;
        });
        if let Some(state) = self.channels.get_mut(&channel_id) {
            state.set_task(&task);
        }
        async { Ok(()) }.boxed()
    }

    /// Handle shell request.
    ///
    /// Starts an interactive shell session for the authenticated user. See
    /// [`crate::server::shell`] for how it moves the data.
    fn shell_request(
        &mut self,
        channel_id: ChannelId,
        session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        tracing::debug!(channel = ?channel_id, "Shell request");

        let program = self.start_program_with_input(channel_id);
        let Some((state, input, output, username)) = program else {
            self.refuse(channel_id, session);
            return async { Ok(()) }.boxed();
        };
        // Create the terminal, if the client asked for one
        let mut terminal = match state.pty.as_ref().map(terminal_config) {
            Some(config) => match ShellSession::new(channel_id, config) {
                Ok(terminal) => Some(terminal),
                Err(e) => {
                    tracing::error!(
                        channel = ?channel_id,
                        error = %e,
                        "Failed to create shell session"
                    );
                    self.refuse(channel_id, session);
                    return async { Ok(()) }.boxed();
                }
            },
            None => None,
        };
        match &terminal {
            Some(terminal) => state.set_shell_pty(terminal.pty()),
            None => state.set_shell(),
        }

        let auth_provider = Arc::clone(&self.auth_provider);
        let peer_addr = self.peer_addr;

        // Signal success before starting shell
        let _ = session.channel_success(channel_id);

        // The connection waits for this function and must go on, to send the
        // output, so the shell has its own task.
        let task = tokio::spawn(async move {
            let run = async {
                let user_info = lookup_user(&*auth_provider, &username).await?;
                tracing::info!(
                    user = %username,
                    peer = ?peer_addr,
                    terminal = ?terminal.as_ref().map(|terminal| terminal.pty().config()),
                    "Starting shell session"
                );
                let Some(mut terminal) = terminal.take() else {
                    let mut child = spawn_without_terminal(&user_info)
                        .inspect_err(|error| {
                            tracing::error!(user = %username, %error, "Failed to spawn shell process");
                        })
                        .ok()?;
                    let status = run_with_pipes(&mut child, Some(input), &output, None).await;
                    return status.ok().flatten()?.code();
                };
                if let Err(error) = terminal.spawn_shell_process(&user_info).await {
                    tracing::error!(user = %username, %error, "Failed to spawn shell process");
                    return None;
                }
                let child = terminal.take_child()?;
                let pty = Arc::clone(terminal.pty());
                // It holds the terminal, which has to end with the client.
                drop(terminal);
                Some(run_shell_io(input, pty, child, &output).await)
            };
            let exit_code = run.await.unwrap_or(1);
            tracing::info!(channel = ?channel_id, exit_code, "Shell session completed");
            output.finish(exit_code).await;
        });
        if let Some(state) = self.channels.get_mut(&channel_id) {
            state.set_task(&task);
        }
        async { Ok(()) }.boxed()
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
            subsystem = %name,
            channel = ?channel_id,
            peer = ?self.peer_addr,
            "Subsystem request"
        );

        // Handle SFTP subsystem
        if name == "sftp" {
            // Check if SFTP is enabled (default: enabled)
            // In future, this should check config.sftp.enabled

            let program = self
                .start_program(channel_id)
                .and_then(|(state, _closed, username)| {
                    state.set_sftp();
                    Some((state.take_channel()?, username))
                });
            let Some((channel, username)) = program else {
                self.refuse(channel_id, session);
                return async { Ok(()) }.boxed();
            };

            let auth_provider = Arc::clone(&self.auth_provider);
            // Honor the configured chroot. When `sftp_root` is None, run
            // without chroot, matching OpenSSH `sftp-server` defaults.
            let sftp_root = self.config.sftp_root.clone();
            let peer_addr = self.peer_addr;
            let handle = session.handle();

            // Signal success before spawning the SFTP handler
            let _ = session.channel_success(channel_id);

            let task = tokio::spawn(async move {
                let Some(user_info) = lookup_user(&*auth_provider, &username).await else {
                    drop(channel);
                    finish_sftp(&handle, channel_id, 1).await;
                    return;
                };
                tracing::info!(
                    user = %username,
                    peer = ?peer_addr,
                    home = %user_info.home_dir.display(),
                    "Starting SFTP session"
                );
                let home = user_info.home_dir.clone();
                let mut sftp_handler = SftpHandler::new(user_info, sftp_root, home);
                let config = super::sftp_loop::Config::default();
                // The stream closes the channel when it is dropped, so the
                // status is sent before. Clients such as `scp` report a
                // failure without one.
                super::sftp_loop::serve(channel.into_stream(), &mut sftp_handler, &config, |end| async move {
                    tracing::info!(user = %username, peer = ?peer_addr, ?end, "SFTP session ended");
                    let exit_code = match end {
                        super::sftp_loop::End::Client => 0,
                        super::sftp_loop::End::Failure => 255,
                    };
                    finish_sftp(&handle, channel_id, exit_code).await;
                })
                .await;
            });
            if let Some(state) = self.channels.get_mut(&channel_id) {
                state.set_task(&task);
            }
            return async { Ok(()) }.boxed();
        }

        // Unknown subsystem - reject
        tracing::debug!(
            subsystem = %name,
            "Unknown subsystem, rejecting"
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

            // Remove session from manager with retry mechanism
            // We use try_write with retries to ensure cleanup even under contention.
            // This is important to prevent session leaks that could exhaust limits.
            let mut retries = 0;
            const MAX_RETRIES: u32 = 5;

            loop {
                if let Ok(mut sessions_guard) = self.sessions.try_write() {
                    sessions_guard.remove(session_id);
                    tracing::debug!(
                        session_id = %session_id,
                        retries = retries,
                        "Session removed from manager"
                    );
                    break;
                }

                retries += 1;
                if retries >= MAX_RETRIES {
                    tracing::error!(
                        session_id = %session_id,
                        retries = retries,
                        "Failed to remove session after max retries - session may leak"
                    );
                    break;
                }

                // Brief delay before retry (exponential backoff in microseconds)
                // This is safe in Drop as we're in a sync context
                std::thread::sleep(std::time::Duration::from_micros(100 * (1 << retries)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::auth_types::{AuthResult, UserInfo};
    use async_trait::async_trait;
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
    struct AcceptAllAuthProvider;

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
        let handler = SshHandler::new(Some(test_addr()), test_config(), test_sessions());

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
                .allow_keyboard_interactive(true)
                .build(),
        );
        let handler = SshHandler::new(Some(test_addr()), config, test_sessions());
        let methods = handler.allowed_methods();

        assert!(methods.contains(&MethodKind::Password));
        assert!(methods.contains(&MethodKind::PublicKey));
        assert!(methods.contains(&MethodKind::KeyboardInteractive));
    }

    #[test]
    fn test_allowed_methods_none() {
        let config = Arc::new(
            ServerConfig::builder()
                .allow_password_auth(false)
                .allow_publickey_auth(false)
                .allow_keyboard_interactive(false)
                .build(),
        );
        let handler = SshHandler::new(Some(test_addr()), config, test_sessions());
        let methods = handler.allowed_methods();

        assert!(methods.is_empty());
    }

    #[test]
    fn test_auth_attempts_not_exceeded() {
        let config = Arc::new(ServerConfig::builder().max_auth_attempts(3).build());
        let handler = SshHandler::new(Some(test_addr()), config, test_sessions());

        assert!(!handler.auth_attempts_exceeded());
    }

    #[test]
    fn test_handler_no_peer_addr() {
        let handler = SshHandler::new(None, test_config(), test_sessions());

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
                .allow_keyboard_interactive(false)
                .build(),
        );
        let handler = SshHandler::new(Some(test_addr()), config, test_sessions());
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
                .allow_keyboard_interactive(false)
                .build(),
        );
        let handler = SshHandler::new(Some(test_addr()), config, test_sessions());
        let methods = handler.allowed_methods();

        assert!(!methods.contains(&MethodKind::PublicKey));
        assert!(methods.contains(&MethodKind::Password));
        assert!(!methods.contains(&MethodKind::KeyboardInteractive));
    }
}
