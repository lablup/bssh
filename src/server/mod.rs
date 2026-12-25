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

//! SSH server implementation using russh.
//!
//! This module provides the core SSH server functionality for bssh-server,
//! including connection handling, authentication, and session management.
//!
//! # Overview
//!
//! The server module consists of:
//!
//! - [`BsshServer`]: Main server struct that accepts connections
//! - [`SshHandler`]: Handles SSH protocol events for each connection
//! - [`SessionManager`]: Tracks active sessions
//! - [`ServerConfig`]: Server configuration options
//! - [`auth`]: Authentication providers (public key, password)
//!
//! # Example
//!
//! ```no_run
//! use bssh::server::{BsshServer, ServerConfig};
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//!     let config = ServerConfig::builder()
//!         .host_key("/path/to/ssh_host_ed25519_key")
//!         .listen_address("0.0.0.0:2222")
//!         .build();
//!
//!     let server = BsshServer::new(config);
//!     server.run().await
//! }
//! ```

mod attributes;
pub mod audit;
pub mod auth;
pub mod config;
mod confine;
mod connections;
mod environment;
pub mod exec;
pub mod filter;
pub mod handler;
mod input;
pub mod limits;
mod place;
mod program;
pub mod program_io;
pub mod pty;
mod reason;
pub mod scp;
pub mod security;
pub mod session;
pub mod sftp;
pub mod sftp_loop;
pub mod shell;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::{TcpListener, ToSocketAddrs};
use tokio::sync::RwLock;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::shared::rate_limit::RateLimiter;
use crate::ssh::tokio_client::rsa_size::check_key;

use self::audit::{AuditManager, Refusals};
pub use self::config::{ServerConfig, ServerConfigBuilder};
use self::connections::Connections;
pub use self::exec::{CommandExecutor, ExecConfig};
use self::filter::FilterPolicy;
pub use self::handler::SshHandler;
pub use self::pty::{PtyConfig as PtyMasterConfig, PtyMaster};
pub use self::security::{
    AccessPolicy, AuthRateLimitConfig, AuthRateLimiter, IpAccessControl, SharedIpAccessControl,
};
pub use self::session::{
    ChannelMode, ChannelState, PtyConfig, SessionConfig, SessionError, SessionId, SessionInfo,
    SessionManager, SessionStats,
};
pub use self::shell::ShellSession;

/// Let this process open as many files as the system allows, because each
/// connection needs some. The programs that it starts for clients get the limit
/// that it has had before.
///
/// This is for programs that are only a server, such as `bssh-server`.
pub fn raise_open_file_limit() {
    if let Err(error) = crate::utils::descriptors::raise_limit() {
        tracing::warn!("Cannot raise the limit of open files: {error}");
    }
}

/// Keep the memory of this process, which has the host keys, from clients that
/// may open files in `/proc`, as `sftp-server` of OpenSSH does. Programs that it
/// starts are not changed.
///
/// This is for programs that are only a server, such as `bssh-server`. They leave
/// no core dump then. It does nothing on systems other than Linux.
pub fn protect_memory() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(error) = nix::sys::prctl::set_dumpable(false) {
        tracing::warn!("Cannot protect the memory of the server: {error}");
    }
}

/// Let this process give free memory back to the system soon. By default, glibc comes
/// to keep up to 64 MiB for each thread once a client has sent much.
///
/// This is for programs that are only a server, such as `bssh-server`. It does nothing
/// with other C libraries.
pub fn keep_little_free_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // More than the parts of a transfer, which are used again and again.
        const LIMIT: libc::c_int = 1024 * 1024;
        for option in [libc::M_MMAP_THRESHOLD, libc::M_TRIM_THRESHOLD] {
            // SAFETY: both options accept this value.
            if unsafe { libc::mallopt(option, LIMIT) } == 0 {
                tracing::debug!("Cannot limit the free memory of the server");
            }
        }
    }
}

/// The main SSH server struct.
///
/// `BsshServer` manages the SSH server lifecycle, including accepting
/// connections and creating handlers for each client.
pub struct BsshServer {
    /// Server configuration.
    config: Arc<ServerConfig>,

    /// Shared session manager for tracking active connections.
    sessions: Arc<RwLock<SessionManager>>,
}

impl BsshServer {
    /// Create a new SSH server with the given configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - Server configuration
    ///
    /// # Example
    ///
    /// ```
    /// use bssh::server::{BsshServer, ServerConfig};
    ///
    /// let config = ServerConfig::builder()
    ///     .host_key("/etc/ssh/ssh_host_ed25519_key")
    ///     .build();
    /// let server = BsshServer::new(config);
    /// ```
    pub fn new(config: ServerConfig) -> Self {
        let session_config = config.session_config();
        let sessions = SessionManager::with_config(session_config);
        Self {
            config: Arc::new(config),
            sessions: Arc::new(RwLock::new(sessions)),
        }
    }

    /// Get the server configuration.
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// Get the session manager.
    pub fn sessions(&self) -> &Arc<RwLock<SessionManager>> {
        &self.sessions
    }

    /// Run the SSH server, listening on the configured address.
    ///
    /// This method starts the server and blocks until it is shut down.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The configuration has errors, see [`ServerConfig::check`]
    /// - The server fails to bind to the configured address
    ///
    /// # Example
    ///
    /// ```no_run
    /// use bssh::server::{BsshServer, ServerConfig};
    ///
    /// #[tokio::main]
    /// async fn main() -> anyhow::Result<()> {
    ///     let config = ServerConfig::builder()
    ///         .host_key("/etc/ssh/ssh_host_ed25519_key")
    ///         .listen_address("0.0.0.0:2222")
    ///         .build();
    ///
    ///     let server = BsshServer::new(config);
    ///     server.run().await
    /// }
    /// ```
    pub async fn run(&self) -> Result<()> {
        self.run_until(std::future::pending()).await
    }

    /// Like [`Self::run`], until `stop` is done.
    ///
    /// The server then accepts no more connections and ends those that it has,
    /// with their programs: they get SIGHUP, and SIGKILL if they still run after
    /// 5 seconds. This returns when all have ended, after less than 10 seconds.
    ///
    /// # Errors
    ///
    /// As for [`Self::run`].
    pub async fn run_until(&self, stop: impl Future<Output = ()>) -> Result<()> {
        let token = CancellationToken::new();
        let run = self.run_on_address(&self.config.listen_address, token.clone());
        tokio::pin!(run);
        tokio::select! {
            result = &mut run => return result,
            () = stop => token.cancel(),
        }
        run.await
    }

    /// Run the SSH server on a specific address.
    ///
    /// This allows running on a different address than the one in the config.
    ///
    /// # Arguments
    ///
    /// * `addr` - The address to listen on
    pub async fn run_at(&self, addr: impl ToSocketAddrs + std::fmt::Debug) -> Result<()> {
        self.run_on_address(addr, CancellationToken::new()).await
    }

    /// Refuse to start with settings that cannot take effect, and tell about
    /// those that are not used.
    fn check_config(&self) -> Result<()> {
        let report = self.config.check();
        for warning in &report.warnings {
            tracing::warn!("{warning}");
        }
        report.into_result()
    }

    /// Build the russh server configuration from our config.
    fn build_russh_config(&self) -> Result<russh::server::Config> {
        let mut keys = Vec::new();
        for key_path in &self.config.host_keys {
            let key = load_host_key(key_path)?;
            keys.push(key);
        }

        tracing::info!(key_count = keys.len(), "Loaded host keys");

        // russh's delayed zlib (`zlib@openssh.com`) compression desyncs and
        // corrupts the channel stream after a few packets, so any client that
        // negotiates compression (Cyberduck, `sftp -C`) fails mid-session
        // with "SshEncoding: length invalid" (reproducible in russh 0.61.1 and
        // 0.62.1). By default, advertise only "none" so clients fall back to
        // the uncompressed transport, matching the Dropbear/OpenSSH
        // sftp-server defaults used in Backend.AI containers. Operators can
        // opt back in via the `compression` config option once the upstream
        // russh bug is fixed. See https://github.com/lablup/bssh/issues/215
        // and https://github.com/lablup/bssh/issues/220.
        // Like the client, never offer SHA-1 `ssh-rsa` host-key signatures.
        let base_preferred = russh::Preferred {
            kex: std::borrow::Cow::Owned(kex_algorithms()),
            key: std::borrow::Cow::Owned(advertised_host_key_algorithms(&keys)),
            ..russh::Preferred::DEFAULT
        };
        let preferred = if self.config.compression {
            tracing::warn!(
                "SSH transport compression enabled; russh's delayed-zlib \
                 (zlib@openssh.com) desync may drop clients that negotiate \
                 compression mid-session; enable it only after testing every \
                 deployed client"
            );
            base_preferred
        } else {
            const NO_COMPRESSION: &[russh::compression::Name] = &[russh::compression::NONE];
            russh::Preferred {
                compression: std::borrow::Cow::Borrowed(NO_COMPRESSION),
                ..base_preferred
            }
        };

        // Channel sizing (issue #187): russh's library defaults
        // (maximum_packet_size 32768, window_size 2 MiB) fragment a 256 KiB
        // SFTP write into 8 CHANNEL_DATA packets, multiplying per-packet
        // cipher and copy overhead. Advertise larger, configurable values.
        let mut config = russh::server::Config::default();
        config.channel_buffer_size = input::CHANNEL_MESSAGES;
        config.keys = keys;
        config.preferred = preferred;
        config.auth_rejection_time = Duration::from_secs(3);
        config.auth_rejection_time_initial = Some(Duration::from_secs(0));
        // Clients begin with the method `none`, to learn the others. Here this
        // counts as an attempt, for OpenSSH and `SshHandler` it does not.
        config.max_auth_attempts = (self.config.max_auth_attempts as usize).saturating_add(1);
        // See `limits` for the timers that are used instead.
        config.inactivity_timeout = None;
        config.keepalive_interval = None;
        config.maximum_packet_size = self.config.effective_packet_size();
        config.window_size = self.config.effective_window_size();
        // TCP_NODELAY on accepted sockets, matching OpenSSH. russh defaults
        // this off, which leaves Nagle's algorithm to interact with delayed
        // ACKs: request/response SFTP traffic then stalls ~40 ms per round
        // trip, and paramiko's read prefetch hangs outright (issue #227).
        config.nodelay = true;
        Ok(config)
    }

    /// Internal method to run the server on an address, until `stop` is
    /// cancelled.
    async fn run_on_address(
        &self,
        addr: impl ToSocketAddrs + std::fmt::Debug,
        stop: CancellationToken,
    ) -> Result<()> {
        self.check_config()?;
        tracing::info!(address = ?addr, "Starting SSH server");
        let russh_config = Arc::new(self.build_russh_config()?);
        let auth_provider = self.config.create_auth_provider()?;
        let filter = &self.config.filter;
        let filter = filter
            .enabled
            .then(|| FilterPolicy::from_config(filter).map(Arc::new))
            .transpose()?;
        // An audit log that cannot be written is an error now. Later, sessions go
        // on without it.
        let audit = &self.config.audit;
        let audit = audit
            .enabled
            .then(|| AuditManager::new(&audit.into()).map(Arc::new))
            .transpose()?;
        let socket = TcpListener::bind(addr)
            .await
            .context("Failed to bind to address")?;

        tracing::info!(
            local_addr = ?socket.local_addr(),
            "SSH server listening"
        );

        // Create shared rate limiter for all handlers
        // Attempts that fail, for each address: 100 at once, and then 10 per
        // second.
        let rate_limiter = RateLimiter::with_simple_config(100, 10.0);

        // Create auth rate limiter with configuration
        let whitelist = self.config.whitelist_ips.iter();
        let whitelist: Vec<ipnetwork::IpNetwork> = whitelist
            .map(|entry| {
                let network = entry.parse();
                network.with_context(|| format!("Invalid entry of whitelist_ips: {entry}"))
            })
            .collect::<Result<_>>()?;

        let auth_config = AuthRateLimitConfig::new(
            self.config.max_auth_attempts,
            self.config.auth_window_secs,
            // The clock cannot count much further.
            self.config.ban_time_secs.min(u32::MAX.into()),
        )
        .with_whitelist(whitelist);

        let auth_rate_limiter = AuthRateLimiter::new(auth_config);

        tracing::info!(
            max_attempts = self.config.max_auth_attempts,
            auth_window_secs = self.config.auth_window_secs,
            ban_time_secs = self.config.ban_time_secs,
            whitelist_count = self.config.whitelist_ips.len(),
            "Auth rate limiter configured"
        );

        // Create IP access control from configuration
        let ip_access_control =
            IpAccessControl::from_config(&self.config.allowed_ips, &self.config.blocked_ips)
                .context("Failed to configure IP access control")?;

        let shared_ip_access = SharedIpAccessControl::new(ip_access_control);

        let cleanup_limiter = auth_rate_limiter.clone();
        let refusals = Arc::new(Refusals::new(audit.clone()));
        let cleanup_refusals = Arc::clone(&refusals);
        // The audit log tells when a ban is over, so short ones need more visits.
        let cleanup_secs = match audit {
            Some(_) => self.config.ban_time_secs.clamp(1, 60),
            None => 60,
        };
        let cleanup = async move {
            let mut interval = tokio::time::interval(Duration::from_secs(cleanup_secs));
            loop {
                interval.tick().await;
                let unbanned = cleanup_limiter.cleanup().await;
                cleanup_refusals.unbanned(unbanned);
                cleanup_refusals.report(false);
            }
        };

        let connections = Connections {
            config: Arc::clone(&self.config),
            russh_config,
            sessions: Arc::clone(&self.sessions),
            auth_provider,
            filter,
            rate_limiter,
            auth_rate_limiter,
            ip_access_control: shared_ip_access,
            audit: audit.clone(),
            refusals: Arc::clone(&refusals),
        };
        // `serve` cancels `stop` also after an error.
        let stop_time = async {
            stop.cancelled().await;
            Instant::now()
        };
        let serve = async { tokio::join!(connections.serve(socket, stop.clone()), stop_time) };
        let (result, stop_time) = tokio::select! {
            result = serve => result,
            () = cleanup => return Ok(()),
        };
        if let Some(audit) = audit {
            refusals.report(true);
            let left = STOP_TIME.saturating_sub(stop_time.elapsed());
            audit.shutdown(left.clamp(AUDIT_TIME.0, AUDIT_TIME.1)).await;
        }
        result
    }

    /// Get the number of active sessions.
    pub async fn session_count(&self) -> usize {
        self.sessions.read().await.session_count()
    }

    /// Check if the server is at connection capacity.
    pub async fn is_at_capacity(&self) -> bool {
        self.sessions.read().await.is_at_capacity()
    }
}

/// The end of the server takes about this long at most, with its connections and
/// its audit log. `docker stop` waits 10 seconds, and the program needs the rest
/// for its own end.
const STOP_TIME: Duration = Duration::from_millis(8500);

/// The least and the most time for the last events of the audit log.
const AUDIT_TIME: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(5));

/// Load an SSH host key from a file.
///
/// # Arguments
///
/// * `path` - Path to the private key file
///
/// # Errors
///
/// Returns an error if the key file cannot be read or parsed.
fn load_host_key(path: impl AsRef<Path>) -> Result<russh::keys::PrivateKey> {
    let path = path.as_ref();
    tracing::debug!(path = %path.display(), "Loading host key");

    // The error of the system says more than the one of the key format.
    std::fs::File::open(path)
        .map_err(anyhow::Error::from)
        .and_then(|_| Ok(russh::keys::PrivateKey::read_openssh_file(path)?))
        .with_context(|| format!("Failed to load host key from {}", path.display()))
}

/// What is wrong with `key` if it is an RSA key with fewer than `required` bits.
fn rsa_size_problem(key: &russh::keys::PublicKey, required: u32) -> Option<String> {
    let problem = check_key(key.key_data(), required).err()?;
    Some(format!(
        "an RSA key with {} bits, and at least {} are needed (security.required_rsa_size)",
        problem.bits, problem.limit
    ))
}

/// The key exchange algorithms of the server: those of russh, and ECDH with the
/// NIST curves where OpenSSH has it, for clients that know nothing newer. The
/// larger groups of Diffie-Hellman stay out, because each exchange with one
/// costs the server much time, and a client needs no login for it.
fn kex_algorithms() -> Vec<russh::kex::Name> {
    use russh::kex;

    let mut names = russh::Preferred::DEFAULT.kex.to_vec();
    let before = kex::CURVE25519_PRE_RFC_8731;
    let position = names.iter().position(|name| *name == before);
    let position = position.map_or(0, |position| position + 1);
    let curves = [
        kex::ECDH_SHA2_NISTP256,
        kex::ECDH_SHA2_NISTP384,
        kex::ECDH_SHA2_NISTP521,
    ];
    names.splice(position..position, curves);
    names
}

/// Host-key algorithms the server advertises: the client defaults (OpenSSH's
/// order, without SHA-1 `ssh-rsa`), followed by the algorithm of any loaded
/// host key the defaults leave out, such as `ssh-mldsa87-p384`. Without the
/// extension a server whose only key is of such a type would offer nothing.
/// russh still offers only the entries a loaded key can serve.
fn advertised_host_key_algorithms(keys: &[russh::keys::PrivateKey]) -> Vec<russh::keys::Algorithm> {
    let mut algorithms =
        crate::ssh::tokio_client::algorithms::default_host_key_algorithms().to_vec();
    for key in keys {
        let algorithm = key.algorithm();
        let covered = algorithms
            .iter()
            .any(|candidate| match (candidate, &algorithm) {
                (russh::keys::Algorithm::Rsa { .. }, russh::keys::Algorithm::Rsa { .. }) => true,
                _ => candidate == &algorithm,
            });
        if !covered {
            algorithms.push(algorithm);
        }
    }
    algorithms
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertised_host_keys_extend_defaults_with_loaded_key_types() {
        use russh::keys::{Algorithm, PrivateKey};
        let defaults = crate::ssh::tokio_client::algorithms::default_host_key_algorithms();

        let ed25519 = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        assert_eq!(advertised_host_key_algorithms(&[ed25519]), defaults);

        let mldsa87 = PrivateKey::random(&mut rand::rng(), Algorithm::MlDsa87P384).unwrap();
        let advertised = advertised_host_key_algorithms(&[mldsa87.clone(), mldsa87]);
        assert_eq!(&advertised[..defaults.len()], defaults);
        assert_eq!(&advertised[defaults.len()..], [Algorithm::MlDsa87P384]);
    }

    #[test]
    fn test_server_creation() {
        let config = ServerConfig::builder()
            .listen_address("127.0.0.1:2222")
            .max_connections(50)
            .build();

        let server = BsshServer::new(config);

        assert_eq!(server.config().listen_address, "127.0.0.1:2222");
        assert_eq!(server.config().max_connections, 50);
    }

    #[test]
    fn test_config_without_keys() {
        let server = BsshServer::new(ServerConfig::builder().build());
        let error = server.check_config().unwrap_err().to_string();
        assert!(error.contains("No host keys"), "{error}");
    }

    #[test]
    fn test_build_russh_config_advertises_only_none_compression() {
        // Regression guard for #215: by default the server must advertise
        // only `none` compression so clients that prefer `zlib@openssh.com`
        // (Cyberduck, `sftp -C`) fall back to the uncompressed transport
        // instead of hitting russh's delayed-zlib desync. The default config
        // leaves `compression` off, so this covers the disabled setting.
        let key = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_keys/ssh_host_ed25519_key"
        );
        let config = ServerConfig::builder().host_key(key).build();
        assert!(
            !config.compression,
            "compression must default to off (see #215/#220)"
        );
        let server = BsshServer::new(config);

        let russh_config = server
            .build_russh_config()
            .expect("config should build with a valid host key");
        assert_eq!(
            russh_config.preferred.compression.as_ref(),
            [russh::compression::NONE],
            "server must advertise only `none` compression (see #215)"
        );
    }

    #[test]
    fn test_build_russh_config_compression_opt_in_advertises_zlib() {
        // #220: opting in via the `compression` config option restores the
        // russh default advertisement (none, zlib, zlib@openssh.com) so
        // clients may negotiate a compressed transport.
        let key = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_keys/ssh_host_ed25519_key"
        );
        let config = ServerConfig::builder()
            .host_key(key)
            .compression(true)
            .build();
        let server = BsshServer::new(config);

        let russh_config = server
            .build_russh_config()
            .expect("config should build with a valid host key");
        assert_eq!(
            russh_config.preferred.compression,
            russh::Preferred::DEFAULT.compression,
            "opt-in must advertise russh's default compression list"
        );
        assert!(
            russh_config
                .preferred
                .compression
                .as_ref()
                .contains(&russh::compression::ZLIB_LEGACY),
            "opt-in advertisement must include zlib@openssh.com"
        );
    }

    #[test]
    fn test_build_russh_config_never_offers_sha1_rsa_host_signatures() {
        let key = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_keys/ssh_host_ed25519_key"
        );
        for compression in [false, true] {
            let config = ServerConfig::builder()
                .host_key(key)
                .compression(compression)
                .build();
            let russh_config = BsshServer::new(config)
                .build_russh_config()
                .expect("config should build with a valid host key");
            let keys = russh_config.preferred.key.as_ref();
            assert!(!keys.contains(&ssh_key::Algorithm::Rsa { hash: None }));
            assert!(keys.contains(&ssh_key::Algorithm::Rsa {
                hash: Some(ssh_key::HashAlg::Sha512)
            }));
        }
    }

    #[test]
    fn test_build_russh_config_channel_sizing_defaults() {
        // #187: by default the server advertises the russh packet-size cap
        // and an 8 MiB window instead of the library defaults (32768 / 2 MiB)
        // so SFTP writes are not fragmented into 8 packets each.
        let key = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_keys/ssh_host_ed25519_key"
        );
        let config = ServerConfig::builder().host_key(key).build();
        let server = BsshServer::new(config);

        let russh_config = server
            .build_russh_config()
            .expect("config should build with a valid host key");
        assert_eq!(russh_config.maximum_packet_size, 65535);
        assert_eq!(russh_config.window_size, 8 * 1024 * 1024);
    }

    #[test]
    fn test_build_russh_config_channel_sizing_clamped() {
        // Out-of-range values are clamped: packet size to [4096, 65535] and
        // the window to at least one packet.
        let key = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_keys/ssh_host_ed25519_key"
        );
        let config = ServerConfig::builder()
            .host_key(key)
            .maximum_packet_size(1_000_000)
            .window_size(1024)
            .build();
        let server = BsshServer::new(config);

        let russh_config = server
            .build_russh_config()
            .expect("config should build with a valid host key");
        assert_eq!(russh_config.maximum_packet_size, 65535);
        assert_eq!(
            russh_config.window_size, 65535,
            "window must be raised to at least one packet"
        );

        let config = ServerConfig::builder()
            .host_key(key)
            .maximum_packet_size(16)
            .build();
        let server = BsshServer::new(config);
        let russh_config = server
            .build_russh_config()
            .expect("config should build with a valid host key");
        assert_eq!(russh_config.maximum_packet_size, 4096);
    }

    /// Each exchange with one of the large groups costs the server much time,
    /// and a client can have it start one without a login.
    #[test]
    fn large_groups_are_not_offered() {
        let key = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_keys/ssh_host_ed25519_key"
        );
        let config = ServerConfig::builder().host_key(key).build();
        let config = BsshServer::new(config).build_russh_config().unwrap();
        let names: Vec<_> = config.preferred.kex.iter().map(AsRef::as_ref).collect();
        for group in ["group15", "group16", "group17", "group18"] {
            assert!(!names.iter().any(|name| name.contains(group)), "{names:?}");
        }
        let expected = [
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group14-sha256",
            "ext-info-c",
            "ext-info-s",
            "kex-strict-c-v00@openssh.com",
            "kex-strict-s-v00@openssh.com",
        ];
        assert_eq!(names, expected);
    }

    #[test]
    fn test_build_russh_config_channel_sizing_custom() {
        // In-range custom values pass through unchanged.
        let key = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_keys/ssh_host_ed25519_key"
        );
        let config = ServerConfig::builder()
            .host_key(key)
            .maximum_packet_size(32768)
            .window_size(2 * 1024 * 1024)
            .build();
        let server = BsshServer::new(config);

        let russh_config = server
            .build_russh_config()
            .expect("config should build with a valid host key");
        assert_eq!(russh_config.maximum_packet_size, 32768);
        assert_eq!(russh_config.window_size, 2 * 1024 * 1024);
    }

    #[tokio::test]
    async fn test_session_count() {
        let config = ServerConfig::builder().host_key("/nonexistent/key").build();
        let server = BsshServer::new(config);

        assert_eq!(server.session_count().await, 0);
        assert!(!server.is_at_capacity().await);
    }

    #[tokio::test]
    async fn test_session_manager_access() {
        let config = ServerConfig::builder()
            .max_connections(10)
            .host_key("/nonexistent/key")
            .build();
        let server = BsshServer::new(config);

        {
            let mut sessions = server.sessions().write().await;
            let info = sessions.create_session(None);
            assert!(info.is_some());
        }

        assert_eq!(server.session_count().await, 1);
    }
}
