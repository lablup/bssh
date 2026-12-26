use super::AddressFamily;
use super::rsa_size::RsaSizeProblem;
use crate::ssh::ssh_config::diagnostic::{escape_field, escape_path};
use std::io;

/// A fatal packet-integrity failure reported by the SSH transport.
///
/// These variants mirror the narrow set of russh errors emitted while
/// authenticating or decoding an encrypted packet. Keeping this typed avoids
/// relabeling ordinary authentication or channel failures as corruption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportIntegrityCause {
    PacketAuthentication,
    Decryption,
    PacketSize(usize),
    InvalidPadding,
}

impl std::fmt::Display for TransportIntegrityCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PacketAuthentication => {
                f.write_str("Corrupted MAC: message authentication code incorrect")
            }
            Self::Decryption => f.write_str(
                "Corrupted MAC: authenticated packet decryption failed \
                 (message authentication code incorrect)",
            ),
            Self::PacketSize(size) => write!(f, "Bad packet size: {size}"),
            Self::InvalidPadding => f.write_str("padding error: invalid packet padding"),
        }
    }
}

/// A line of a known_hosts file, or of the output of `KnownHostsCommand`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KnownHostsPlace {
    /// The path without control characters, or `KnownHostsCommand`.
    pub path: String,
    pub line: usize,
    /// The line is not only for one name, so it must not be removed for one.
    pub(crate) is_shared: bool,
}

impl KnownHostsPlace {
    pub(super) fn new(line: &super::known_hosts_file::StoredLine) -> Self {
        Self {
            path: line.path.to_string(),
            line: line.line,
            is_shared: line.is_shared,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self {
            path: "/tmp/known_hosts".into(),
            line: 7,
            is_shared: false,
        }
    }
}

impl std::fmt::Display for KnownHostsPlace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.path, self.line)
    }
}

/// What helps against a wait that is too long.
const WAIT_ADVICE: &str = "Hosts ask one at a time; with a lower --parallel, fewer of them wait";

/// What helps against a limit such as `MaxStartups` of OpenSSH.
const STARTUPS_ADVICE: &str =
    "With many hosts behind one address or jump host, a lower --parallel can help";

fn said(text: &str) -> String {
    if text.is_empty() {
        String::new()
    } else {
        format!(": {text}")
    }
}

/// What to do if `message` of a server says that it has refused too many keys.
fn key_limit(message: &str) -> &'static str {
    if message.contains("Too many authentication failures") {
        "\nbssh: A server takes only a few keys for each login. If the agent holds many, IdentitiesOnly yes offers only the named ones"
    } else {
        ""
    }
}

/// The text of an error of russh.
///
/// russh checks the signature before bssh sees the host key, and takes RSA keys
/// only in this range. Others look like a wrong signature, although OpenSSH also
/// takes up to 16384 bits. The text ends with that of the source, which is then
/// not printed again.
fn explained(error: &russh::Error) -> String {
    match error {
        russh::Error::WrongServerSig => format!(
            "The signature of the host key is not valid, or it is an RSA key with less than 1024 or more than 8192 bits, which bssh cannot check: {error}"
        ),
        _ => error.to_string(),
    }
}

fn in_seconds(seconds: u64) -> String {
    format!("{seconds} second{}", if seconds == 1 { "" } else { "s" })
}

/// What precedes the failure of a second connection. `has_advice` is whether the
/// text of the failure says already that a lower `--parallel` helps.
pub(super) fn second_connection_failed(seconds: u64, has_advice: bool) -> String {
    let waited = in_seconds(seconds);
    let text = format!(
        "The server closed the first connection while this host waited {waited} for its turn to ask, and connecting again failed"
    );
    if has_advice {
        text
    } else {
        format!("{text}. {WAIT_ADVICE}")
    }
}

/// Why [`Error::JumpHostKeyRefused`] refuses a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JumpHostKeyRefusal {
    /// The key is revoked.
    Revoked,
    /// The authority that signed the certificate of the key is revoked.
    RevokedAuthority,
    /// The jump host is known with another key of the same type.
    AnotherKey,
    /// The jump host is known with keys of other types only.
    AnotherType,
    /// The key stored for the jump host cannot be read.
    UnusableKey,
    /// The authority of the certificate is trusted, but the certificate is not valid.
    InvalidCertificate,
    /// The file cannot be read, so the key may be revoked.
    UnreadableFile,
}

impl JumpHostKeyRefusal {
    /// Whether this counts also if the jump host knows the key, and with
    /// `StrictHostKeyChecking no`, which only ignores an unreadable file.
    pub(super) fn is_final(self) -> bool {
        matches!(
            self,
            Self::Revoked | Self::RevokedAuthority | Self::UnreadableFile
        )
    }
}

impl std::fmt::Display for JumpHostKeyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Revoked => "it is revoked",
            Self::RevokedAuthority => "the authority of its certificate is revoked",
            Self::AnotherKey => "another key is stored",
            Self::AnotherType => "a key of another type is stored",
            Self::UnusableKey => "an unusable key is stored",
            Self::InvalidCertificate => "its certificate is not a valid one of the authority",
            Self::UnreadableFile => "it cannot be looked up",
        })
    }
}

/// This is the `thiserror` error for all crate errors.
///
/// Most ssh related error is wrapped in the `SshError` variant,
/// giving access to the underlying [`russh::Error`] type.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum Error {
    /// The ssh_config settings of the host are not known.
    #[error("{0}")]
    ConfigEvaluation(String),
    #[error("Permission denied (keyboard-interactive).")]
    KeyboardInteractiveAuthFailed,
    #[error(
        "No keyboard-interactive response for prompt: {}",
        super::keyboard_interactive::escape_lines(.0)
    )]
    KeyboardInteractiveNoResponseForPrompt(String),
    #[error("The server does not offer keyboard-interactive authentication")]
    KeyboardInteractiveNotOffered,
    #[error("The server sent more than {limit} keyboard-interactive {what}")]
    KeyboardInteractiveLimit { what: &'static str, limit: usize },
    /// The connection was lost after the user had answered, or was asked for, a
    /// password or keyboard-interactive answer. Unlike the bare transport error
    /// it must not lead to another password prompt.
    #[error("The server closed the connection during authentication: {source}")]
    DisconnectedAfterPrompt {
        #[source]
        source: russh::Error,
    },
    /// The server hung up while the login waited for its turn to ask, and it was
    /// not connected again.
    #[error(
        "The server closed the connection while this host waited {} for its turn to ask\nbssh: {WAIT_ADVICE}", in_seconds(*.seconds)
    )]
    DisconnectedWhileWaiting { seconds: u64 },
    /// The login ended with `failure` after the server had hung up. Whether that
    /// was during the wait for the turn to ask is not known.
    #[error(
        "{failure}\nbssh: The server may have closed the connection because this host waited {} for its turn to ask. {WAIT_ADVICE}", in_seconds(*.seconds)
    )]
    DisconnectedAfterWait {
        // Not named `source`: its text would be shown twice.
        failure: Box<Error>,
        seconds: u64,
    },
    /// The server hung up while the login waited for its turn to ask, and the
    /// second connection ended with `failure`.
    #[error("{}: {failure}", second_connection_failed(*.seconds, .failure.advises_lower_parallel()))]
    SecondConnectionFailed { failure: Box<Error>, seconds: u64 },
    #[error("Permission denied (publickey).")]
    KeyAuthFailed,
    /// A key was not offered, because it is smaller than `RequiredRSASize` or the
    /// fixed minimum. `key` is its file or its fingerprint.
    #[error("The key {key} is not used: {problem}")]
    RsaKeyTooSmall {
        key: String,
        problem: RsaSizeProblem,
    },
    /// bssh cannot decrypt a private key, whatever the passphrase is. `key` is its
    /// file.
    #[error("The key {key} is not used: {reason}. This converts it: ssh-keygen -p -f FILE")]
    KeyEncryptionUnsupported { key: String, reason: String },
    /// Other users may read or change the file of a private key.
    #[error(
        "The key {key} is not used: its permissions {mode:04o} are too open, because only its owner may have access. This corrects them: chmod 600 FILE"
    )]
    KeyFileTooOpen { key: String, mode: u32 },
    /// A certificate cannot be used with any key. The login goes on without it.
    #[error("The certificate {0}")]
    CertificateUnusable(String),
    #[error("Unable to load key, bad format or passphrase: {0}")]
    KeyInvalid(russh::keys::Error),
    /// Only an encrypted key in a PEM file can turn out so late to be another one.
    #[error("the private key '{0}' does not belong to the public key '{0}.pub'", escape_path(.path))]
    KeyMismatch { path: std::path::PathBuf },
    #[error("SSH authentication policy rejected the configured credential: {0}")]
    AuthenticationPolicy(String),
    #[error("SSH identity algorithm is excluded by PubkeyAcceptedAlgorithms: {0}")]
    IdentityAlgorithmExcluded(String),
    /// An authenticator-hosted (`sk-*`) identity could not be used because no
    /// usable `SecurityKeyProvider` was available before it was offered;
    /// authentication continues with the next identity.
    #[error("authenticator-hosted key {path} skipped: {reason}")]
    SecurityKeyUnavailable {
        path: std::path::PathBuf,
        reason: String,
    },
    /// The security-key provider failed after the server accepted the key.
    /// russh abandons the request without sending a signature, so
    /// authentication continues with the next identity on the same transport.
    #[error("security key signing failed for {path}: {reason}")]
    SecurityKeySignFailed {
        path: std::path::PathBuf,
        reason: String,
    },
    #[error("Permission denied (password).")]
    PasswordWrong,
    #[error("The server does not offer password authentication")]
    PasswordNotOffered,
    #[error(
        "Permission denied ({methods}).\nbssh: SSH identities: {identity_status}\nbssh: SSH agent: {agent_status}\nbssh: Default SSH keys: {default_keys_status}\nbssh: Password authentication: {password_status}\nbssh: use -i/--identity, --password, or ssh-add to configure an authentication method"
    )]
    AuthenticationExhausted {
        methods: String,
        identity_status: String,
        agent_status: String,
        default_keys_status: &'static str,
        password_status: &'static str,
    },
    /// There was no key or other secret for the server to check.
    #[error(
        "Cannot log in, because there is no key to offer and no other method.\nbssh: Files of keys: {key_status}\nbssh: SSH agent: {agent_status}\nbssh: Password authentication: {password_status}\nbssh: name a key with -i or IdentityFile, create one with bssh-keygen, add one with ssh-add, or use --password"
    )]
    NothingToOffer {
        key_status: String,
        agent_status: String,
        password_status: &'static str,
    },
    /// The failure of a login that did not use the default keys.
    #[error(
        "{failure}\nbssh: Files of keys that were tried: {named}. Not tried, because -i or IdentityFile names a key: {defaults}. Name one of them as well to use it"
    )]
    DefaultKeysUnused {
        failure: Box<Error>,
        named: String,
        defaults: String,
    },
    #[error("Invalid address was provided: {0}")]
    AddressInvalid(io::Error),
    #[error("ssh: Could not resolve hostname {host}: {source}")]
    DnsResolution {
        host: String,
        #[source]
        source: io::Error,
    },
    #[error("ssh: connect to host {host} port {port}: {source}")]
    TcpConnect {
        host: String,
        port: u16,
        #[source]
        source: io::Error,
    },
    #[error("failed to resolve BindAddress '{bind_address}' for {family}: {source}")]
    BindAddressResolution {
        bind_address: String,
        family: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("BindAddress '{bind_address}' has no {family} address for destination {destination}")]
    BindAddressFamily {
        bind_address: String,
        family: &'static str,
        destination: std::net::SocketAddr,
    },
    #[error("BindInterface '{interface}' cannot select a {family} source address: {source}")]
    BindInterface {
        interface: String,
        family: &'static str,
        #[source]
        source: io::Error,
    },
    #[error(
        "failed to bind source address {source_address} for destination {destination}: {source}"
    )]
    SourceBind {
        source_address: std::net::SocketAddr,
        destination: std::net::SocketAddr,
        #[source]
        source: io::Error,
    },
    #[error("failed to apply IPQoS {value:#04x} to {family} destination {destination}: {source}")]
    IpQos {
        value: u8,
        family: &'static str,
        destination: std::net::SocketAddr,
        #[source]
        source: io::Error,
    },
    #[error("connection failed after {attempts} carrier attempts: {source}")]
    ConnectionAttemptsExhausted {
        attempts: usize,
        #[source]
        source: Box<Error>,
    },
    #[error(
        "ssh: connect to host {host} port {port}: Connection timed out\nbssh: timed out after {seconds} seconds during {stage}"
    )]
    ConnectionTimeout {
        host: String,
        port: u16,
        seconds: u64,
        stage: &'static str,
    },
    /// The server accepted the connection, but closed it before it sent its
    /// version. `text` is what it sent instead, which is often nothing.
    #[error(
        "ssh: connect to host {host} port {port}: Connection closed by the server before the key exchange{}\nbssh: The server may refuse this address, or have too many connections without a login. {STARTUPS_ADVICE}", said(.text)
    )]
    ClosedBeforeKeyExchange {
        host: String,
        port: u16,
        text: String,
    },
    #[error(
        "SSH protocol or version negotiation failed for {host} port {port}: {}",
        explained(.source)
    )]
    ProtocolNegotiation {
        host: String,
        port: u16,
        #[source]
        source: russh::Error,
    },
    #[error("BatchMode prohibits passphrase or keychain prompting for key '{path}'")]
    KeyPassphrasePromptDisabled { path: std::path::PathBuf },
    #[error("nobody can be asked for the passphrase of key '{}': {reason}", escape_path(.path))]
    KeyPassphraseUnavailable {
        path: std::path::PathBuf,
        reason: &'static str,
    },
    #[error("nobody can be asked for the PIN of key '{}': {reason}", escape_path(.path))]
    SecurityKeyPinUnavailable {
        path: std::path::PathBuf,
        reason: &'static str,
    },
    /// The server hung up during the login, maybe with a `message` without
    /// control characters. See [`Error::login_failure`].
    #[error("The server closed the connection during the login{}{}", said(.message), key_limit(.message))]
    ClosedDuringLogin {
        // Not named `source`: its text says less.
        failure: Box<Error>,
        message: String,
    },
    /// The login ended with `failure`, and `methods` were left out because
    /// nobody can be asked. See [`Error::login_failure`].
    #[error("{failure}\nbssh: Skipped {methods}, because nobody can be asked: {reason}")]
    MethodsSkipped {
        // Not named `source`: its text would be shown twice.
        failure: Box<Error>,
        methods: String,
        reason: &'static str,
    },
    /// Nobody answered, for example because the askpass program failed.
    #[error("Cannot ask for the {prompt}: {reason}")]
    AuthenticationPromptFailed {
        prompt: &'static str,
        reason: String,
    },
    #[error("Authentication {prompt} prompt timed out after {seconds} seconds")]
    AuthenticationPromptTimeout { prompt: &'static str, seconds: u64 },
    #[error("ProxyCommand '{command}' contains unsupported token '{token}'")]
    InvalidProxyCommandToken { command: String, token: String },
    #[error(
        "ProxyCommand token {token} contains unsafe endpoint data; use nonempty ASCII letters, digits, '.', '_', ':', '@', or '-', without a leading '-'"
    )]
    UnsafeProxyCommandValue { token: &'static str },
    #[error("Failed to start ProxyCommand '{command}': {source}")]
    ProxyCommandSpawn {
        command: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to configure TCPKeepAlive on socket {address}: {source}")]
    TcpKeepAlive {
        address: std::net::SocketAddr,
        #[source]
        source: io::Error,
    },
    #[error("ProxyCommand '{command}' failed ({status}): {stderr}")]
    ProxyCommandFailed {
        command: String,
        status: String,
        stderr: String,
    },
    #[error(
        "ProxyUseFdpass yes is not supported for ProxyCommand '{command}'; remove ProxyUseFdpass or set it to no"
    )]
    ProxyUseFdpassUnsupported { command: String },
    /// An address family was forced (`-4`/`-6`, or ssh_config `AddressFamily`)
    /// and name resolution produced no address of that family. This is a hard
    /// failure with no fallback to the other family, matching OpenSSH, and it
    /// replaces the generic "could not resolve to any addresses" so the user
    /// can tell a forced-family mismatch from a genuine resolution failure.
    #[error("no {family} address found for {host}")]
    NoAddressForFamily { host: String, family: AddressFamily },
    #[error("Remote command failed: server did not send an exit status")]
    CommandDidntExit,
    #[error("The command was ended by signal {0}")]
    CommandEndedBySignal(String),
    #[error("The command was ended before it was done")]
    CommandStopped,
    /// The text of the server, without control characters.
    #[error("The server closed the connection: {0}")]
    ClosedByServer(String),
    /// `ServerAliveInterval` and `ServerAliveCountMax` have ended the connection
    /// to this host.
    #[error("Timeout, server {0} not responding.")]
    ServerSilent(String),
    /// The server is there, but the login has taken too much time.
    #[error(
        "The login was given up after {minutes} minutes in which bssh waited for answers of the server"
    )]
    LoginTooLong { minutes: u64 },
    /// The server refused what the session is for, such as a subsystem that it
    /// does not have, or a terminal that was asked for.
    #[error("{0} request failed: the server refused it")]
    RequestRefused(&'static str),
    /// A session on the connection of a control master ended without an exit
    /// status. The text comes from the master.
    #[error("{0}")]
    SharedSessionFailed(String),
    #[error("Host key verification failed")]
    ServerCheckFailed,
    /// The host key is refused for a reason that has no error of its own.
    #[error("Host key verification failed: {0}")]
    HostKeyRefused(String),
    /// The server's host key (or certified key) does not have the type the
    /// key exchange negotiated; OpenSSH's `kex_verify_host_key` fails the
    /// same case with `SSH_ERR_KEY_TYPE_MISMATCH`.
    #[error(
        "Host key verification failed: host key type {received} does not match the negotiated host key algorithm {negotiated}"
    )]
    HostKeyTypeMismatch {
        negotiated: String,
        received: String,
    },
    #[error("KnownHostsCommand failed: {reason}")]
    KnownHostsCommandFailed { reason: String },
    /// The host has no key in known_hosts, and `StrictHostKeyChecking yes` does
    /// not store one.
    #[error(
        "No {key_type} host key is known for {name} and you have requested strict checking.",
        name = super::known_hosts_file::known_hosts_entry_name(.host, *.port)
    )]
    HostKeyUnknown {
        key_type: String,
        host: String,
        port: u16,
    },
    /// The host has no key in known_hosts, and with `StrictHostKeyChecking ask`
    /// the user has not agreed to the offered one, for example because nobody can
    /// be asked.
    #[error(
        "The {key_type} key of host {name} is new and was not confirmed, because {reason}",
        name = super::known_hosts_file::known_hosts_entry_name(.host, *.port)
    )]
    HostKeyNotConfirmed {
        key_type: String,
        host: String,
        port: u16,
        reason: String,
    },
    /// The login ended with `failure`, and no password was sent because the host key
    /// has changed. That is no reason to ask for a password.
    #[error(
        "{failure}
bssh: Password and keyboard-interactive authentication are not used, because the host key has changed"
    )]
    SecretsWithheld {
        // Not named `source`: its text would be shown twice.
        failure: Box<Error>,
    },
    #[error("The sudo password is not sent, because the host key has changed")]
    SudoPasswordWithheld,
    /// The host only has keys in known_hosts that cannot be read, so nobody knows
    /// whether one of them is the offered one. `host` is the name with its port.
    #[error(
        "Host key verification failed: the key for '{host}' in {place} cannot be used, because {problem}. Correct or remove this line"
    )]
    HostKeyUnusable {
        host: String,
        place: KnownHostsPlace,
        problem: String,
    },
    /// `port` is not interpolated into the `Display` text, but carrying it is
    /// what lets the client-facing messages name the actual known_hosts entry
    /// (`[host]:port` for non-standard ports) in their `ssh-keygen -R`
    /// remediation hint.
    #[error(
        "Host key for '{host}' has changed and no longer matches {entry}",
        entry = match .place {
            Some(place) => format!("the known_hosts entry at {place}"),
            None => "the key that this run accepted before".to_string(),
        }
    )]
    HostKeyChanged {
        host: String,
        port: u16,
        /// Absent if an earlier connection of this run had the other key.
        place: Option<KnownHostsPlace>,
    },
    /// The offered key exactly matches a key an operator explicitly
    /// blocklisted with a known_hosts `@revoked` marker line, or in a
    /// `RevokedHostKeys` file. `port` is
    /// carried for the same reason `HostKeyChanged` carries it (naming the
    /// actual known_hosts entry in client-facing guidance), but unlike a
    /// changed key there is no `ssh-keygen -R` remediation to suggest: the
    /// marker was placed deliberately, and removing it would silence the
    /// warning rather than fix anything.
    #[error("Host key for '{host}' is explicitly revoked by the entry at {place}")]
    HostKeyRevoked {
        host: String,
        port: u16,
        place: KnownHostsPlace,
    },
    /// The RSA key of the server, of its certificate or of the authority is
    /// smaller than `RequiredRSASize` or the fixed minimum.
    #[error(
        "Bad server host key of {name}: {problem}",
        name = match .jump_host {
            Some(name) => format!("jump host '{}'", escape_field(name)),
            None => format!("'{}'", super::known_hosts_file::known_hosts_entry_name(.host, *.port)),
        }
    )]
    HostKeyTooSmall {
        host: String,
        port: u16,
        /// The name of the jump host, if this is one.
        jump_host: Option<String>,
        problem: RsaSizeProblem,
    },
    /// A known_hosts file that `option` gives the destination speaks against the
    /// key of a jump host.
    #[error(
        "Host key for jump host '{jump_host}' is refused: {reason} in {file}{place} (-o {option})",
        place = .line.map(|line| format!(":{line}")).unwrap_or_default()
    )]
    JumpHostKeyRefused {
        jump_host: String,
        option: &'static str,
        file: String,
        /// Absent if the file as a whole is the reason.
        line: Option<usize>,
        reason: JumpHostKeyRefusal,
    },
    #[error("SSH protocol error: {}", explained(.0))]
    SshError(#[from] russh::Error),
    #[error("SSH channel send failed: {0}")]
    SendError(#[from] russh::SendError),
    #[error("{cause}")]
    TransportIntegrity { cause: TransportIntegrityCause },
    #[error("SSH agent authentication error: {0}")]
    AgentAuthError(#[from] russh::AgentAuthError),
    #[error("Failed to connect to SSH agent")]
    AgentConnectionFailed,
    #[error("Failed to request identities from SSH agent")]
    AgentRequestIdentitiesFailed,
    /// Timed out before russh requested an SSH signature, so another planned
    /// authentication method may safely reuse the transport.
    #[error("SSH agent setup operation '{action}' timed out after {seconds} seconds")]
    AgentOperationTimeout { action: &'static str, seconds: u64 },
    /// Timed out after russh requested a signature. The transport may still
    /// be waiting for `Msg::Signed` and must not be reused.
    #[error("SSH agent signing operation '{action}' timed out after {seconds} seconds")]
    AgentSignerTimeout { action: &'static str, seconds: u64 },
    /// Only the public half of a key is there, and the agent has not the other one.
    #[error("the agent does not hold the key of '{0}'")]
    AgentLacksKey(String),
    #[error("SSH agent has no identities")]
    AgentNoIdentities,
    #[error("Permission denied (publickey). SSH agent identities were rejected")]
    AgentAuthenticationFailed,
    /// A local certificate signer failed after russh requested a signature;
    /// unlike key-loading errors, this is fatal to the current transport.
    #[error(
        "Local SSH certificate signing failed after the server requested a signature: {source}"
    )]
    LocalSignerFailed {
        #[source]
        source: russh::keys::Error,
    },
    #[error("SFTP error occurred: {0}")]
    SftpError(#[from] russh_sftp::client::error::Error),
    #[error("Cannot create the remote directory {}: {reason}", escape_field(.path))]
    RemoteDirectory { path: String, reason: String },
    #[error("{} is a directory. Use -r to download it", escape_field(.0))]
    RemoteIsDirectory(String),
    #[error("{} is not a regular file", escape_field(.0))]
    NotRegularFile(String),
    /// A local link at the place of a file or directory of a download.
    #[error("{} is a link. A download does not write through links, so remove it first", escape_field(.0))]
    LocalLink(String),
    /// An error of one file or directory in a transfer of many.
    #[error("{}: {source}", escape_field(.path))]
    AtPath { path: String, source: Box<Error> },
    /// Two names of a remote directory are the same for the local file system.
    #[error("{} and {} would be saved under the same name", escape_field(.first), escape_field(.second))]
    SameLocalName { first: String, second: String },
    #[error("I/O operation failed: {0}")]
    IoError(#[from] io::Error),

    /// For example a full disk. This is no failure of the connection.
    #[error("Could not write to standard output: {0}")]
    OutputWrite(#[source] io::Error),
    #[error("SSH channel open failed: {source}")]
    ChannelOpen {
        #[source]
        source: russh::Error,
    },
    #[error("Remote command execution failed during {action}: {source}")]
    CommandExecution {
        action: &'static str,
        #[source]
        source: russh::Error,
    },
    #[error("Command validation failed: {0}")]
    CommandValidationFailed(String),
    #[error("Port forwarding request failed: {0}")]
    PortForwardRequestFailed(String),
    #[error("Remote port forwarding setup failed: {0}")]
    RemotePortForwardFailed(String),
    #[error("Port forwarding is not supported by the SSH server")]
    PortForwardingNotSupported,
    #[error("Global request failed: {0}")]
    GlobalRequestFailed(String),
    #[error("Task join error: {0}")]
    JoinError(#[from] tokio::task::JoinError),
}

impl Error {
    #[must_use]
    pub fn is_ssh_client_failure(&self) -> bool {
        matches!(
            self.login_failure(),
            Self::KeyboardInteractiveAuthFailed
                | Self::KeyboardInteractiveNoResponseForPrompt(_)
                | Self::KeyboardInteractiveNotOffered
                | Self::KeyboardInteractiveLimit { .. }
                | Self::DisconnectedAfterPrompt { .. }
                | Self::DisconnectedWhileWaiting { .. }
                | Self::DisconnectedAfterWait { .. }
                | Self::ClosedDuringLogin { .. }
                | Self::SecondConnectionFailed { .. }
                | Self::KeyAuthFailed
                | Self::RsaKeyTooSmall { .. }
                | Self::KeyEncryptionUnsupported { .. }
                | Self::KeyFileTooOpen { .. }
                | Self::CertificateUnusable(_)
                | Self::KeyInvalid(_)
                | Self::KeyMismatch { .. }
                | Self::AuthenticationPolicy(_)
                | Self::KeyPassphrasePromptDisabled { .. }
                | Self::KeyPassphraseUnavailable { .. }
                | Self::SecurityKeyPinUnavailable { .. }
                | Self::AuthenticationPromptFailed { .. }
                | Self::AuthenticationPromptTimeout { .. }
                | Self::PasswordWrong
                | Self::PasswordNotOffered
                | Self::AuthenticationExhausted { .. }
                | Self::NothingToOffer { .. }
                | Self::AddressInvalid(_)
                | Self::DnsResolution { .. }
                | Self::TcpConnect { .. }
                | Self::BindAddressResolution { .. }
                | Self::BindAddressFamily { .. }
                | Self::BindInterface { .. }
                | Self::SourceBind { .. }
                | Self::IpQos { .. }
                | Self::ConnectionAttemptsExhausted { .. }
                | Self::ConnectionTimeout { .. }
                | Self::ClosedBeforeKeyExchange { .. }
                | Self::ProtocolNegotiation { .. }
                | Self::InvalidProxyCommandToken { .. }
                | Self::UnsafeProxyCommandValue { .. }
                | Self::ProxyCommandSpawn { .. }
                | Self::ProxyCommandFailed { .. }
                | Self::ProxyUseFdpassUnsupported { .. }
                | Self::NoAddressForFamily { .. }
                | Self::CommandDidntExit
                | Self::CommandEndedBySignal(_)
                | Self::CommandStopped
                | Self::ClosedByServer(_)
                | Self::ServerSilent(_)
                | Self::LoginTooLong { .. }
                | Self::RequestRefused(_)
                | Self::SharedSessionFailed(_)
                | Self::ServerCheckFailed
                | Self::HostKeyRefused(_)
                | Self::HostKeyTypeMismatch { .. }
                | Self::KnownHostsCommandFailed { .. }
                | Self::HostKeyUnknown { .. }
                | Self::HostKeyNotConfirmed { .. }
                | Self::SecretsWithheld { .. }
                | Self::SudoPasswordWithheld
                | Self::HostKeyUnusable { .. }
                | Self::HostKeyChanged { .. }
                | Self::HostKeyRevoked { .. }
                | Self::HostKeyTooSmall { .. }
                | Self::JumpHostKeyRefused { .. }
                | Self::SshError(_)
                | Self::SendError(_)
                | Self::TransportIntegrity { .. }
                | Self::AgentAuthError(_)
                | Self::IdentityAlgorithmExcluded(_)
                | Self::SecurityKeyUnavailable { .. }
                | Self::SecurityKeySignFailed { .. }
                | Self::AgentConnectionFailed
                | Self::AgentRequestIdentitiesFailed
                | Self::AgentOperationTimeout { .. }
                | Self::AgentSignerTimeout { .. }
                | Self::AgentNoIdentities
                | Self::AgentLacksKey(_)
                | Self::AgentAuthenticationFailed
                | Self::LocalSignerFailed { .. }
                | Self::SftpError(_)
                | Self::IoError(_)
                | Self::ChannelOpen { .. }
                | Self::CommandExecution { .. }
                | Self::PortForwardRequestFailed(_)
                | Self::RemotePortForwardFailed(_)
                | Self::PortForwardingNotSupported
                | Self::GlobalRequestFailed(_)
        )
    }

    /// Add to the error of a failed login which `methods` nobody could be asked for.
    pub(crate) fn with_skipped(failure: Self, methods: &[&str], reason: &'static str) -> Self {
        if methods.is_empty() {
            return failure;
        }
        Self::MethodsSkipped {
            failure: Box::new(failure),
            methods: methods.join(" and "),
            reason,
        }
    }

    /// Add to the error of a failed login that it did not use the default keys.
    pub(crate) fn with_unused_defaults(
        self,
        unused: super::authentication::UnusedDefaults,
    ) -> Self {
        Self::DefaultKeysUnused {
            failure: Box::new(self),
            named: unused.named,
            defaults: unused.defaults,
        }
    }

    pub(super) fn agent_lacks(path: &std::path::Path) -> Self {
        Self::AgentLacksKey(escape_path(path).into_owned())
    }

    /// Whether a key was given up before the server heard of it.
    pub(super) fn is_before_offer(&self) -> bool {
        matches!(
            self,
            Self::KeyInvalid(_)
                | Self::KeyEncryptionUnsupported { .. }
                | Self::KeyFileTooOpen { .. }
                | Self::KeyPassphrasePromptDisabled { .. }
                | Self::KeyPassphraseUnavailable { .. }
                | Self::SecurityKeyUnavailable { .. }
                | Self::CertificateUnusable(_)
                | Self::IdentityAlgorithmExcluded(_)
                | Self::RsaKeyTooSmall { .. }
                | Self::AgentConnectionFailed
                | Self::AgentRequestIdentitiesFailed
                | Self::AgentOperationTimeout { .. }
                | Self::AgentNoIdentities
                | Self::AgentLacksKey(_)
        )
    }

    /// Add what the server said when it closed the connection, to the error of a
    /// failed login. Without that, only errors get another text that name a part of
    /// russh.
    pub(super) fn with_last_words(self, message: Option<&str>) -> Self {
        match self {
            Self::MethodsSkipped {
                failure,
                methods,
                reason,
            } => Self::MethodsSkipped {
                failure: Box::new(failure.with_last_words(message)),
                methods,
                reason,
            },
            Self::DefaultKeysUnused {
                failure,
                named,
                defaults,
            } => Self::DefaultKeysUnused {
                failure: Box::new(failure.with_last_words(message)),
                named,
                defaults,
            },
            Self::SshError(russh::Error::SendError | russh::Error::RecvError)
            | Self::SendError(_)
            | Self::DisconnectedAfterPrompt { .. } => Self::ClosedDuringLogin {
                failure: Box::new(self),
                message: message.unwrap_or_default().to_string(),
            },
            Self::SshError(russh::Error::Disconnect | russh::Error::HUP | russh::Error::IO(_)) => {
                match message {
                    Some(message) => Self::ClosedDuringLogin {
                        failure: Box::new(self),
                        message: message.to_string(),
                    },
                    None => self,
                }
            }
            error => error,
        }
    }

    /// The error itself, or the one that [`Error::MethodsSkipped`],
    /// [`Error::DefaultKeysUnused`] or [`Error::ClosedDuringLogin`] adds to.
    #[must_use]
    pub fn login_failure(&self) -> &Self {
        match self {
            Self::MethodsSkipped { failure, .. }
            | Self::DefaultKeysUnused { failure, .. }
            | Self::ClosedDuringLogin { failure, .. } => failure.login_failure(),
            error => error,
        }
    }

    /// Whether the connection could not be made or was lost, as opposed to a
    /// refusal of the host key or of the login.
    pub(super) fn is_connection_failure(&self) -> bool {
        matches!(
            self.login_failure(),
            Self::SshError(
                russh::Error::Disconnect
                    | russh::Error::HUP
                    | russh::Error::IO(_)
                    | russh::Error::RecvError
                    | russh::Error::SendError
                    | russh::Error::ConnectionTimeout
            ) | Self::SendError(_)
                | Self::AgentAuthError(russh::AgentAuthError::Send(_))
                | Self::DisconnectedAfterPrompt { .. }
                | Self::DisconnectedWhileWaiting { .. }
                | Self::DisconnectedAfterWait { .. }
                | Self::SecondConnectionFailed { .. }
                | Self::DnsResolution { .. }
                | Self::TcpConnect { .. }
                | Self::ConnectionAttemptsExhausted { .. }
                | Self::ConnectionTimeout { .. }
                | Self::ClosedBeforeKeyExchange { .. }
                | Self::ServerSilent(_)
                | Self::LoginTooLong { .. }
                | Self::ProtocolNegotiation { .. }
                | Self::ProxyCommandSpawn { .. }
                | Self::ProxyCommandFailed { .. }
                | Self::ChannelOpen { .. }
        )
    }

    /// Whether a connection has ended because the server did not respond.
    pub(super) fn is_silence(&self) -> bool {
        match self {
            Self::SshError(russh::Error::KeepaliveTimeout) => true,
            Self::SshError(russh::Error::IO(error)) | Self::IoError(error) => {
                error.kind() == io::ErrorKind::TimedOut
            }
            _ => false,
        }
    }

    /// Whether the text already says that a lower `--parallel` helps against a
    /// refused connection.
    pub(super) fn advises_lower_parallel(&self) -> bool {
        matches!(self.login_failure(), Self::ClosedBeforeKeyExchange { .. })
    }

    /// Whether the text already names the wait for the turn to ask.
    pub(super) fn names_wait(&self) -> bool {
        matches!(
            self.login_failure(),
            Self::DisconnectedWhileWaiting { .. }
                | Self::DisconnectedAfterWait { .. }
                | Self::SecondConnectionFailed { .. }
        )
    }

    /// Add connection-target context only to transport-level handshake errors.
    /// Typed host-key and other client errors must remain intact for callers.
    pub(super) fn during_protocol_negotiation(host: String, port: u16, source: Self) -> Self {
        match source {
            Self::SshError(source) => Self::ProtocolNegotiation { host, port, source },
            source => source,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, KnownHostsPlace, TransportIntegrityCause};
    use std::io;

    /// An agent with many keys can use up the attempts, as with ssh.
    #[test]
    fn a_server_that_has_refused_too_many_keys_gets_a_hint() {
        for (message, expected) in [
            ("Too many authentication failures", true),
            ("Too many authentication failures for alice", true),
            ("Too many connections", false),
            ("", false),
        ] {
            let error = Error::ClosedDuringLogin {
                failure: Box::new(Error::KeyAuthFailed),
                message: message.to_string(),
            };
            let shown = error.to_string();
            assert!(shown.contains(message), "{shown}");
            assert_eq!(shown.contains("IdentitiesOnly yes"), expected, "{shown}");
        }
    }

    #[test]
    fn io_backed_errors_name_the_layer_and_preserve_the_os_cause() {
        let refused = Error::TcpConnect {
            host: "127.0.0.1".to_string(),
            port: 22,
            source: io::Error::from_raw_os_error(libc::ECONNREFUSED),
        };
        let unreachable = Error::TcpConnect {
            host: "192.0.2.1".to_string(),
            port: 22,
            source: io::Error::from_raw_os_error(libc::ENETUNREACH),
        };
        let dns = Error::DnsResolution {
            host: "does-not-exist.invalid".to_string(),
            source: io::Error::new(io::ErrorKind::NotFound, "Name or service not known"),
        };

        let refused = refused.to_string();
        let unreachable = unreachable.to_string();
        let dns = dns.to_string();

        assert!(refused.contains("connect to host 127.0.0.1 port 22"));
        assert!(refused.to_ascii_lowercase().contains("refused"));
        assert!(refused.contains("os error"));
        assert!(unreachable.to_ascii_lowercase().contains("unreachable"));
        assert!(unreachable.contains("os error"));
        assert!(dns.contains("Could not resolve hostname does-not-exist.invalid"));
        assert!(dns.contains("Name or service not known"));
    }

    #[test]
    fn connection_timeout_names_target_and_stage() {
        let error = Error::ConnectionTimeout {
            host: "host.example".to_string(),
            port: 2222,
            seconds: 7,
            stage: "protocol negotiation",
        };

        let rendered = error.to_string();
        let mut lines = rendered.lines();
        assert_eq!(
            lines.next(),
            Some("ssh: connect to host host.example port 2222: Connection timed out")
        );
        assert_eq!(
            lines.next(),
            Some("bssh: timed out after 7 seconds during protocol negotiation")
        );
        assert!(error.is_ssh_client_failure());
    }

    #[test]
    fn authentication_errors_name_the_refused_method() {
        assert_eq!(
            Error::KeyAuthFailed.to_string(),
            "Permission denied (publickey)."
        );
        assert_eq!(
            Error::PasswordWrong.to_string(),
            "Permission denied (password)."
        );
        assert_eq!(
            Error::KeyboardInteractiveAuthFailed.to_string(),
            "Permission denied (keyboard-interactive)."
        );
        assert!(
            Error::AgentAuthenticationFailed
                .to_string()
                .starts_with("Permission denied (publickey).")
        );
    }

    #[test]
    fn authentication_exhaustion_lists_attempted_methods_and_remediation() {
        let error = Error::AuthenticationExhausted {
            methods: "publickey".to_string(),
            identity_status: "attempted /tmp/missing-key".to_string(),
            agent_status: "not available".to_string(),
            default_keys_status: "not found or not authorized",
            password_status: "not available in non-interactive mode",
        };

        let rendered = error.to_string();
        assert!(rendered.contains("bssh: SSH identities: attempted /tmp/missing-key"));
        assert!(rendered.starts_with("Permission denied (publickey).\n"));
        assert!(rendered.contains("bssh: SSH agent: not available"));
        assert!(rendered.contains("bssh: Default SSH keys: not found or not authorized"));
        assert!(rendered.contains("bssh: Password authentication: not available"));
        assert!(error.is_ssh_client_failure());
    }

    #[test]
    fn io_backed_error_variants_never_render_as_bare_io_error() {
        let errors = vec![
            Error::AddressInvalid(io::Error::new(io::ErrorKind::InvalidInput, "bad address")),
            Error::DnsResolution {
                host: "host.invalid".to_string(),
                source: io::Error::new(io::ErrorKind::NotFound, "name lookup failed"),
            },
            Error::TcpConnect {
                host: "host".to_string(),
                port: 22,
                source: io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused"),
            },
            Error::ProxyCommandSpawn {
                command: "proxy".to_string(),
                source: io::Error::new(io::ErrorKind::NotFound, "executable not found"),
            },
            Error::SshError(russh::Error::IO(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "transport closed",
            ))),
            Error::IoError(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed")),
        ];

        for error in errors {
            let rendered = error.to_string();
            assert_ne!(rendered, "I/O error");
            assert_ne!(rendered, "IO error");
            assert!(rendered.contains(": "), "missing cause in {rendered:?}");
        }
    }

    #[test]
    fn host_key_mismatch_is_distinct_from_other_client_failures() {
        let rendered = Error::HostKeyChanged {
            host: "host.example".to_string(),
            port: 22,
            place: Some(KnownHostsPlace::for_test()),
        }
        .to_string();

        assert!(rendered.contains("host.example"));
        assert!(rendered.contains("has changed"));
        assert!(rendered.contains("known_hosts entry at /tmp/known_hosts:7"));
        assert!(!rendered.contains("Permission denied"));
        assert!(!rendered.contains("Could not resolve hostname"));
    }

    #[test]
    fn retry_exhaustion_preserves_attempt_count_and_typed_source_chain() {
        let error = Error::ConnectionAttemptsExhausted {
            attempts: 3,
            source: Box::new(Error::TcpConnect {
                host: "host.example".to_string(),
                port: 2222,
                source: io::Error::from_raw_os_error(libc::ECONNREFUSED),
            }),
        };

        assert!(error.to_string().contains("after 3 carrier attempts"));
        match error {
            Error::ConnectionAttemptsExhausted { attempts, source } => {
                assert_eq!(attempts, 3);
                assert!(matches!(*source, Error::TcpConnect { port: 2222, .. }));
            }
            other => panic!("unexpected retry error: {other:?}"),
        }
    }

    /// russh checks the signature before bssh sees the key.
    #[test]
    fn a_wrong_signature_names_the_sizes_that_cannot_be_checked() {
        let wrong = || Error::SshError(russh::Error::WrongServerSig);
        let direct = Error::during_protocol_negotiation("host.example".to_string(), 22, wrong());
        for error in [direct, wrong()] {
            let text = error.to_string();
            assert!(
                text.ends_with(
                    " or it is an RSA key with less than 1024 or more than 8192 bits, which bssh cannot check: Wrong server signature"
                ),
                "{text}"
            );
        }
        let other = Error::SshError(russh::Error::KexInit).to_string();
        assert!(!other.contains("RSA"), "{other}");
    }

    #[test]
    fn protocol_context_wraps_only_untyped_ssh_errors() {
        let protocol = Error::during_protocol_negotiation(
            "host.example".to_string(),
            2222,
            Error::SshError(russh::Error::IO(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "transport closed",
            ))),
        );
        assert!(matches!(
            protocol,
            Error::ProtocolNegotiation { port: 2222, .. }
        ));

        let host_key = Error::during_protocol_negotiation(
            "host.example".to_string(),
            2222,
            Error::HostKeyChanged {
                host: "host.example".to_string(),
                port: 2222,
                place: Some(KnownHostsPlace::for_test()),
            },
        );
        assert!(matches!(
            host_key,
            Error::HostKeyChanged { place: Some(_), .. }
        ));

        let auth = Error::during_protocol_negotiation(
            "host.example".to_string(),
            2222,
            Error::KeyAuthFailed,
        );
        assert!(matches!(auth, Error::KeyAuthFailed));
    }

    #[test]
    fn transport_integrity_display_is_specific_to_each_typed_cause() {
        let packet_auth = Error::TransportIntegrity {
            cause: TransportIntegrityCause::PacketAuthentication,
        }
        .to_string();
        assert_eq!(
            packet_auth,
            "Corrupted MAC: message authentication code incorrect"
        );

        let decryption = Error::TransportIntegrity {
            cause: TransportIntegrityCause::Decryption,
        }
        .to_string();
        assert!(decryption.starts_with("Corrupted MAC: authenticated packet decryption failed"));
        assert!(decryption.contains("message authentication code incorrect"));

        let packet_size = Error::TransportIntegrity {
            cause: TransportIntegrityCause::PacketSize(262_145),
        }
        .to_string();
        assert_eq!(packet_size, "Bad packet size: 262145");
        assert!(!packet_size.contains("message authentication code incorrect"));

        let padding = Error::TransportIntegrity {
            cause: TransportIntegrityCause::InvalidPadding,
        }
        .to_string();
        assert_eq!(padding, "padding error: invalid packet padding");
        assert!(!padding.contains("message authentication code incorrect"));

        assert!(
            !Error::KeyAuthFailed
                .to_string()
                .contains("message authentication code incorrect")
        );
    }
}
