//! This module is an internalized version of async-ssh2-tokio library.
//! It provides an asynchronous and easy-to-use high level SSH client
//! for rust with the tokio runtime. Powered by the rust ssh implementation
//! russh.
//!
//! The heart of this module is [`Client`]. Use this for connection, authentication and execution.
//!
//! # Features
//! * Connect to a SSH Host via IP
//! * Execute commands on the remote host
//! * Get the stdout and exit code of the command
//! * SFTP file upload/download
//! * SSH agent authentication
//! * Multiple authentication methods

// Module declarations
pub mod address_family;
#[cfg(not(target_os = "windows"))]
mod agent_keys;
pub(crate) mod algorithms;
pub mod auth_policy;
mod auth_session;
pub mod authentication;
pub mod channel_manager;
pub(crate) mod channel_output;
pub(crate) mod connect_timeout;
pub mod connection;
#[cfg(test)]
mod connection_tests;
pub mod error;
pub(crate) mod exchange;
pub mod file_transfer;
mod host_certificate;
pub(crate) mod host_key_question;
mod host_key_type;
mod hostkey_rotation;
mod jump_host_key;
mod kex_diagnostics;
pub(crate) mod keyboard_interactive;
mod known_hosts_command;
mod known_hosts_file;
pub(crate) mod local_files;
mod login_limit;
pub(crate) mod login_prompt;
pub(crate) mod login_wait;
pub(crate) mod process_stdin;
mod proxy_command;
pub(crate) mod rsa_size;
mod security_key_signer;
mod server_alive;
mod session;
mod session_end;
pub mod sftp_client;
mod sshfp;
mod sudo_answers;
// `pub(crate)` so the client-facing error message builders in `ssh::client` can
// reuse `known_hosts_entry_name` instead of duplicating the `[host]:port` rule.
pub(crate) mod host_verification;
mod to_socket_addrs_with_hostname;
pub(crate) mod transfer_session;

// Re-export public API types for backward compatibility
pub use address_family::AddressFamily;
pub use algorithms::{supported_cipher_names, supported_kex_names, supported_mac_names};
pub use auth_policy::SshAuthenticationPolicy;
pub use authentication::{AuthKeyboardInteractive, AuthMethod, ServerCheckMethod};
pub use channel_manager::{CommandExecutedResult, CommandOutput};
pub(crate) use connection::AgentForwardingLease;
pub use connection::{
    Client, ClientHandler, ConnectionInfo, DEFAULT_CONNECT_TIMEOUT_SECS,
    DEFAULT_KEEPALIVE_INTERVAL, DEFAULT_KEEPALIVE_MAX, SshConnectionConfig,
    SshConnectionConfigResolver,
};
pub use error::{Error, JumpHostKeyRefusal, KnownHostsPlace, TransportIntegrityCause};
pub use kex_diagnostics::{AskedCompression, KexDiagnostics};
pub(crate) use proxy_command::is_direct_proxy_jump;
pub use proxy_command::{ProxyCommandConfig, ProxyMode};
pub use rsa_size::{MIN_RSA_BITS, RsaSizeProblem};
pub(crate) use session::TerminalRequest;
pub use sftp_client::{RemoteKind, SftpClient};
pub use to_socket_addrs_with_hostname::ToSocketAddrsWithHostname;

// Re-export russh types commonly used with this module
pub use russh::client::Config;
