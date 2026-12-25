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

//! SSH authentication methods and server verification.
//!
//! This module provides authentication mechanisms including:
//! - Password authentication
//! - Private key authentication (file or in-memory)
//! - Public key authentication
//! - SSH agent authentication
//! - Keyboard-interactive authentication (scripted responses here, prompting in
//!   `keyboard_interactive`)
//!
//! It also provides server verification methods via `ServerCheckMethod`.

use russh::MethodKind;
use russh::client::{AuthResult, Handle, Handler};
use russh::keys::ssh_key::public::KeyData;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use zeroize::Zeroizing;

#[cfg(not(target_os = "windows"))]
use super::agent_keys::{
    AddToAgent, AgentCopy, find_agent_copy, held_keys, is_agent_transport_failure, remember_listed,
};
use super::auth_session::{AttemptOutcome, AuthSession};
use super::keyboard_interactive::{RoundLimit, authenticate_by_asking, failure};
use super::login_limit::{answer, limit_waits, signature};
use super::login_prompt::{
    AUTH_PROMPT_TIMEOUT, LoginPrompter, Question, UserPrompter, ask_secret, ask_user,
    ensure_available,
};
use super::login_wait::{ConnectionEnd, note_possible_question, take_turn};
use crate::ssh::private_key;
use crate::ssh::ssh_config::diagnostic::{escape_field, escape_path};
use crate::ssh::ssh_config::{AddKeysToAgent, IdentityAgent, system_message};
use crate::utils::diagnostics::log_warning_once;

/// An authentification token.
///
/// Used when creating a [`Client`] for authentification.
/// Supports password, private key, public key, SSH agent, and keyboard interactive authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthMethod {
    Password(Zeroizing<String>),
    PrivateKey {
        /// entire contents of private key file
        key_data: Zeroizing<String>,
        key_pass: Option<Zeroizing<String>>,
    },
    PrivateKeyFile {
        key_file_path: PathBuf,
        key_pass: Option<Zeroizing<String>>,
    },
    PrivateKeyFileWithPolicy {
        key_file_path: PathBuf,
        key_pass: Option<Zeroizing<String>>,
        accepted_algorithms: Vec<String>,
        allow_passphrase_prompt: bool,
        use_keychain: bool,
        /// `SecurityKeyProvider` for `sk-*` identities; `None` is the
        /// OpenSSH default (`internal`).
        security_key_provider: Option<String>,
        /// Whether the key is added to the agent once the server accepts it.
        add_keys_to_agent: AddKeysToAgent,
        /// The public half, when known without decrypting the file.
        public_key: Option<KeyData>,
    },
    OpenSshCertificateFile {
        key_file_path: PathBuf,
        certificate_file_path: PathBuf,
        allow_passphrase_prompt: bool,
        use_keychain: bool,
        key_pass: Option<Zeroizing<String>>,
        accepted_algorithms: Vec<String>,
        /// `SecurityKeyProvider` for `sk-*` identities; `None` is the
        /// OpenSSH default (`internal`).
        security_key_provider: Option<String>,
        /// Whether the plain key is added to the agent once the server accepts
        /// the certificate.
        add_keys_to_agent: AddKeysToAgent,
    },
    /// Asks the user for the password.
    PasswordPrompt {
        attempts: u32,
        /// Name shown in the question; not used to connect.
        host: String,
    },
    Methods(Vec<AuthMethod>),
    /// Never tried. Stands in a plan for the methods left out because nobody can
    /// be asked, so that a login that fails can say so.
    Skipped {
        methods: Vec<&'static str>,
        reason: &'static str,
    },
    /// Never tried. Tells a login that fails about the files of the keys.
    KeyFiles(KeyFiles),
    #[cfg(not(target_os = "windows"))]
    PublicKeyFile {
        key_file_path: PathBuf,
    },
    #[cfg(not(target_os = "windows"))]
    Agent,
    #[cfg(not(target_os = "windows"))]
    AgentWithPolicy {
        accepted_algorithms: Vec<String>,
    },
    #[cfg(not(target_os = "windows"))]
    AgentPublicKeyFile {
        key_file_path: PathBuf,
        accepted_algorithms: Vec<String>,
    },
    #[cfg(not(target_os = "windows"))]
    AgentCertificateFile {
        certificate_file_path: PathBuf,
        accepted_algorithms: Vec<String>,
    },
    /// Replays prepared responses without asking the user.
    KeyboardInteractive(AuthKeyboardInteractive),
    /// Asks the user what the server asks.
    KeyboardInteractivePrompt {
        /// `NumberOfPasswordPrompts`, counted separately from password prompts.
        attempts: u32,
        /// Name shown in front of every prompt; not used to connect.
        host: String,
    },
}

/// What a login that fails says about the files of the keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyFiles {
    /// Why no file can be used.
    pub(crate) problem: Option<String>,
    /// The default keys that exist and were left out.
    pub(crate) unused_defaults: Option<UnusedDefaults>,
    /// Why no password can be used.
    pub(crate) password_status: &'static str,
}

/// Default keys that are not used, because another key is named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnusedDefaults {
    /// The named files.
    pub(crate) named: String,
    pub(crate) defaults: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PromptResponse {
    exact: bool,
    prompt: String,
    response: Zeroizing<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct AuthKeyboardInteractive {
    /// Hnts to the server the preferred methods to be used for authentication.
    submethods: Option<String>,
    responses: Vec<PromptResponse>,
}

impl AuthMethod {
    /// Convenience method to create a [`AuthMethod`] from a string literal.
    pub fn with_password(password: &str) -> Self {
        Self::Password(Zeroizing::new(password.to_string()))
    }

    pub fn with_key(key: &str, passphrase: Option<&str>) -> Self {
        Self::PrivateKey {
            key_data: Zeroizing::new(key.to_string()),
            key_pass: passphrase.map(|p| Zeroizing::new(p.to_string())),
        }
    }

    pub fn with_key_file<T: AsRef<std::path::Path>>(
        key_file_path: T,
        passphrase: Option<&str>,
    ) -> Self {
        Self::PrivateKeyFile {
            key_file_path: key_file_path.as_ref().to_path_buf(),
            key_pass: passphrase.map(|p| Zeroizing::new(p.to_string())),
        }
    }

    pub fn with_key_file_policy<T: AsRef<std::path::Path>>(
        key_file_path: T,
        passphrase: Option<&str>,
        accepted_algorithms: Vec<String>,
    ) -> Self {
        Self::PrivateKeyFileWithPolicy {
            key_file_path: key_file_path.as_ref().to_path_buf(),
            key_pass: passphrase.map(|p| Zeroizing::new(p.to_string())),
            accepted_algorithms,
            allow_passphrase_prompt: false,
            use_keychain: false,
            security_key_provider: None,
            add_keys_to_agent: AddKeysToAgent::default(),
            public_key: None,
        }
    }

    pub fn with_certificate_file<T: AsRef<std::path::Path>, U: AsRef<std::path::Path>>(
        key_file_path: T,
        certificate_file_path: U,
        passphrase: Option<&str>,
        accepted_algorithms: Vec<String>,
    ) -> Self {
        Self::OpenSshCertificateFile {
            key_file_path: key_file_path.as_ref().to_path_buf(),
            certificate_file_path: certificate_file_path.as_ref().to_path_buf(),
            key_pass: passphrase.map(|p| Zeroizing::new(p.to_string())),
            accepted_algorithms,
            allow_passphrase_prompt: false,
            use_keychain: false,
            security_key_provider: None,
            add_keys_to_agent: AddKeysToAgent::default(),
        }
    }

    pub(crate) fn with_configured_key_file<T: AsRef<std::path::Path>>(
        key_file_path: T,
        accepted_algorithms: Vec<String>,
        allow_passphrase_prompt: bool,
        use_keychain: bool,
        security_key_provider: Option<String>,
    ) -> Self {
        Self::PrivateKeyFileWithPolicy {
            key_file_path: key_file_path.as_ref().to_path_buf(),
            key_pass: None,
            accepted_algorithms,
            allow_passphrase_prompt,
            use_keychain,
            security_key_provider,
            add_keys_to_agent: AddKeysToAgent::default(),
            public_key: None,
        }
    }

    pub(crate) fn with_configured_certificate_file<
        T: AsRef<std::path::Path>,
        U: AsRef<std::path::Path>,
    >(
        key_file_path: T,
        certificate_file_path: U,
        accepted_algorithms: Vec<String>,
        allow_passphrase_prompt: bool,
        use_keychain: bool,
        security_key_provider: Option<String>,
    ) -> Self {
        Self::OpenSshCertificateFile {
            key_file_path: key_file_path.as_ref().to_path_buf(),
            certificate_file_path: certificate_file_path.as_ref().to_path_buf(),
            key_pass: None,
            accepted_algorithms,
            allow_passphrase_prompt,
            use_keychain,
            security_key_provider,
            add_keys_to_agent: AddKeysToAgent::default(),
        }
    }

    /// Attach the resolved `AddKeysToAgent` setting. Methods that do not read a
    /// private key from a configured identity ignore it.
    pub(crate) fn with_add_keys_to_agent(
        mut self,
        setting: AddKeysToAgent,
        known_public_key: Option<KeyData>,
    ) -> Self {
        match &mut self {
            Self::PrivateKeyFileWithPolicy {
                add_keys_to_agent,
                public_key,
                ..
            } => {
                *add_keys_to_agent = setting;
                *public_key = known_public_key;
            }
            Self::OpenSshCertificateFile {
                add_keys_to_agent, ..
            } => *add_keys_to_agent = setting,
            _ => {}
        }
        self
    }

    /// Ask for the password of `user@host` at most `attempts` times.
    pub fn with_password_prompt(attempts: u32, host: impl Into<String>) -> Self {
        Self::PasswordPrompt {
            attempts,
            host: host.into(),
        }
    }

    pub fn with_methods(methods: Vec<Self>) -> Self {
        match methods.as_slice() {
            [method] => method.clone(),
            _ => Self::Methods(methods),
        }
    }

    #[cfg(not(target_os = "windows"))]
    pub fn with_public_key_file<T: AsRef<std::path::Path>>(key_file_path: T) -> Self {
        Self::PublicKeyFile {
            key_file_path: key_file_path.as_ref().to_path_buf(),
        }
    }

    /// Creates a new SSH agent authentication method.
    ///
    /// This will attempt to authenticate using all identities available in the SSH agent.
    /// The SSH agent must be running and the SSH_AUTH_SOCK environment variable must be set.
    ///
    /// # Example
    /// ```no_run
    /// use bssh::ssh::tokio_client::AuthMethod;
    ///
    /// let auth = AuthMethod::with_agent();
    /// ```
    ///
    /// # Platform Support
    /// This method is only available on Unix-like systems (Linux, macOS, etc.).
    /// It is not available on Windows.
    #[cfg(not(target_os = "windows"))]
    pub fn with_agent() -> Self {
        Self::Agent
    }

    #[cfg(not(target_os = "windows"))]
    pub fn with_agent_policy(accepted_algorithms: Vec<String>) -> Self {
        Self::AgentWithPolicy {
            accepted_algorithms,
        }
    }

    #[cfg(not(target_os = "windows"))]
    pub(crate) fn with_agent_public_key_file<T: AsRef<std::path::Path>>(
        key_file_path: T,
        accepted_algorithms: Vec<String>,
    ) -> Self {
        Self::AgentPublicKeyFile {
            key_file_path: key_file_path.as_ref().to_path_buf(),
            accepted_algorithms,
        }
    }

    #[cfg(not(target_os = "windows"))]
    pub fn with_agent_certificate_file<T: AsRef<std::path::Path>>(
        certificate_file_path: T,
        accepted_algorithms: Vec<String>,
    ) -> Self {
        Self::AgentCertificateFile {
            certificate_file_path: certificate_file_path.as_ref().to_path_buf(),
            accepted_algorithms,
        }
    }

    pub const fn with_keyboard_interactive(auth: AuthKeyboardInteractive) -> Self {
        Self::KeyboardInteractive(auth)
    }

    /// Ask the user, naming `host` in front of every prompt.
    pub fn with_keyboard_interactive_prompt(attempts: u32, host: impl Into<String>) -> Self {
        Self::KeyboardInteractivePrompt {
            attempts,
            host: host.into(),
        }
    }

    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Password(_) | Self::PasswordPrompt { .. } => "password",
            Self::KeyboardInteractive(_) | Self::KeyboardInteractivePrompt { .. } => {
                "keyboard-interactive"
            }
            Self::Methods(_) => "multiple",
            Self::Skipped { .. } | Self::KeyFiles(_) => "none",
            _ => "publickey",
        }
    }

    /// The error of a refusal, if this sends a password or answers that are known
    /// without asking the user. A second connection would send them again.
    fn refusal_of_known_secret(&self) -> Option<super::Error> {
        match self {
            Self::Password(_) => Some(super::Error::PasswordWrong),
            Self::KeyboardInteractive(_) => Some(super::Error::KeyboardInteractiveAuthFailed),
            _ => None,
        }
    }

    /// Whether one entry of the plan stands for every key of the agent.
    fn tries_all_agent_keys(&self) -> bool {
        #[cfg(not(target_os = "windows"))]
        {
            matches!(self, Self::Agent | Self::AgentWithPolicy { .. })
        }
        #[cfg(target_os = "windows")]
        {
            false
        }
    }

    /// The file with the key or certificate that this offers.
    fn offered_file(&self) -> Option<&std::path::Path> {
        match self {
            Self::PrivateKeyFile { key_file_path, .. }
            | Self::PrivateKeyFileWithPolicy { key_file_path, .. } => Some(key_file_path),
            #[cfg(not(target_os = "windows"))]
            Self::PublicKeyFile { key_file_path }
            | Self::AgentPublicKeyFile { key_file_path, .. } => Some(key_file_path),
            Self::OpenSshCertificateFile {
                certificate_file_path,
                ..
            } => Some(certificate_file_path),
            #[cfg(not(target_os = "windows"))]
            Self::AgentCertificateFile {
                certificate_file_path,
                ..
            } => Some(certificate_file_path),
            _ => None,
        }
    }

    /// What to say if `error` means that the private key could not be read.
    fn load_problem(&self, error: &super::Error) -> Option<String> {
        use russh::keys::{Error as KeyError, ssh_key};

        let path = match self {
            Self::PrivateKeyFile { key_file_path, .. }
            | Self::PrivateKeyFileWithPolicy { key_file_path, .. }
            | Self::OpenSshCertificateFile { key_file_path, .. } => key_file_path,
            _ => return None,
        };
        let problem = match error {
            super::Error::KeyEncryptionUnsupported { .. }
            | super::Error::KeyFileTooOpen { .. }
            | super::Error::CertificateUnusable(_) => return Some(error.to_string()),
            super::Error::KeyInvalid(KeyError::SshKey(ssh_key::Error::Crypto)) => {
                "incorrect passphrase supplied to decrypt private key".to_string()
            }
            super::Error::KeyInvalid(problem) => problem.to_string(),
            _ => return None,
        };
        Some(format!("Load key \"{}\": {problem}", escape_path(path)))
    }

    fn identity_description(&self) -> Option<String> {
        match self {
            Self::PrivateKeyFile { key_file_path, .. }
            | Self::PrivateKeyFileWithPolicy { key_file_path, .. } => {
                Some(escape_path(key_file_path).into_owned())
            }
            #[cfg(not(target_os = "windows"))]
            Self::PublicKeyFile { key_file_path }
            | Self::AgentPublicKeyFile { key_file_path, .. } => {
                Some(escape_path(key_file_path).into_owned())
            }
            Self::OpenSshCertificateFile {
                key_file_path,
                certificate_file_path,
                ..
            } => Some(format!(
                "{} (key {})",
                escape_path(certificate_file_path),
                escape_path(key_file_path)
            )),
            Self::AgentCertificateFile {
                #[cfg(not(target_os = "windows"))]
                certificate_file_path,
                ..
            } => Some(escape_path(certificate_file_path).into_owned()),
            _ => None,
        }
    }
}

impl AuthKeyboardInteractive {
    pub fn new() -> Self {
        Default::default()
    }

    /// Hnts to the server the preferred methods to be used for authentication.
    pub fn with_submethods(mut self, submethods: impl Into<String>) -> Self {
        self.submethods = Some(submethods.into());
        self
    }

    /// Adds a response to the list of responses for a given prompt.
    ///
    /// The comparison for the prompt is done using a "contains".
    pub fn with_response(mut self, prompt: impl Into<String>, response: impl Into<String>) -> Self {
        self.responses.push(PromptResponse {
            exact: false,
            prompt: prompt.into(),
            response: Zeroizing::new(response.into()),
        });

        self
    }

    /// Adds a response to the list of responses for a given exact prompt.
    pub fn with_response_exact(
        mut self,
        prompt: impl Into<String>,
        response: impl Into<String>,
    ) -> Self {
        self.responses.push(PromptResponse {
            exact: true,
            prompt: prompt.into(),
            response: Zeroizing::new(response.into()),
        });

        self
    }
}

impl PromptResponse {
    fn matches(&self, received_prompt: &str) -> bool {
        if self.exact {
            self.prompt.eq(received_prompt)
        } else {
            received_prompt.contains(&self.prompt)
        }
    }
}

impl From<AuthKeyboardInteractive> for AuthMethod {
    fn from(value: AuthKeyboardInteractive) -> Self {
        Self::with_keyboard_interactive(value)
    }
}

/// Server host key verification methods.
///
/// These methods control how the client verifies the server's host key during connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ServerCheckMethod {
    /// No verification - accept any host key (insecure, for testing only)
    NoCheck,
    /// Verify against a specific base64 encoded public key
    PublicKey(String),
    /// Verify against a public key file
    PublicKeyFile(String),
    /// Use default known_hosts file (~/.ssh/known_hosts)
    DefaultKnownHostsFile,
    /// Use a specific known_hosts file path
    KnownHostsFile(String),
    /// Verify against several known_hosts files in declared lookup order.
    KnownHostsFiles(Vec<String>),
    /// Trust On First Use across several read stores, recording only to the
    /// first explicitly configured user store when one exists.
    AcceptNewKnownHostsFiles {
        files: Vec<String>,
        write_path: Option<String>,
    },
    /// Like `AcceptNewKnownHostsFiles`, but the user is asked about the key of an
    /// unknown host. The host is refused if nobody can be asked.
    AskKnownHostsFiles {
        files: Vec<String>,
        write_path: Option<String>,
    },
    /// Trust On First Use against a specific known_hosts file path:
    /// matching keys are accepted, unknown hosts are recorded and accepted,
    /// changed keys are rejected (OpenSSH `StrictHostKeyChecking=accept-new`)
    AcceptNewKnownHostsFile(String),
    /// Trust On First Use for the lifetime of this process only.
    ///
    /// Used when `StrictHostKeyChecking=accept-new` is requested but no
    /// default known_hosts path can be determined. This keeps the default from
    /// becoming unconditional `NoCheck`: the first key seen for a host:port is
    /// accepted, and a different key later in the same run is rejected.
    AcceptNewInMemory,
    /// Use `alias` as the known-hosts identity for the wrapped verification
    /// method. The alias has logical port 22 so it remains unbracketed even
    /// when the network connection uses a non-default port.
    HostKeyAlias {
        alias: String,
        method: Box<ServerCheckMethod>,
    },
}

impl ServerCheckMethod {
    /// Convenience method to create a [`ServerCheckMethod`] from a string literal.
    pub fn with_public_key(key: &str) -> Self {
        Self::PublicKey(key.to_string())
    }

    /// Convenience method to create a [`ServerCheckMethod`] from a string literal.
    pub fn with_public_key_file(key_file_name: &str) -> Self {
        Self::PublicKeyFile(key_file_name.to_string())
    }

    /// Convenience method to create a [`ServerCheckMethod`] from a string literal.
    pub fn with_known_hosts_file(known_hosts_file: &str) -> Self {
        Self::KnownHostsFile(known_hosts_file.to_string())
    }

    /// Convenience method to create a [`ServerCheckMethod`] from a string literal.
    pub fn with_accept_new_known_hosts_file(known_hosts_file: &str) -> Self {
        Self::AcceptNewKnownHostsFile(known_hosts_file.to_string())
    }
}

pub(crate) fn public_key_allowed(
    algorithm: &russh::keys::ssh_key::Algorithm,
    accepted: &[String],
) -> bool {
    if accepted.is_empty() {
        return true;
    }
    if matches!(algorithm, russh::keys::ssh_key::Algorithm::Rsa { .. }) {
        return accepted.iter().any(|candidate| {
            matches!(
                candidate.as_str(),
                "rsa-sha2-512" | "rsa-sha2-256" | "ssh-rsa"
            )
        });
    }
    accepted.contains(&algorithm.to_string())
}

/// The experimental ML-DSA name OpenSSH 10.5 wrote into key files
/// (`ssh-mldsa44-ed25519@openssh.com`). OpenSSH 10.6 renamed it to the
/// draft-ietf-sshm-composite-sigs name that ssh-key implements, so such a key
/// parses only as an opaque algorithm and cannot sign.
pub(crate) fn legacy_mldsa_key_name(algorithm: &russh::keys::ssh_key::Algorithm) -> Option<&str> {
    match algorithm {
        russh::keys::ssh_key::Algorithm::Other(name)
            if name.as_str().starts_with("ssh-mldsa")
                && name.as_str().ends_with("@openssh.com") =>
        {
            Some(name.as_str())
        }
        _ => None,
    }
}

fn policy_hashes(
    algorithm: &russh::keys::ssh_key::Algorithm,
    accepted: &[String],
) -> Vec<Option<russh::keys::ssh_key::HashAlg>> {
    if !matches!(algorithm, russh::keys::ssh_key::Algorithm::Rsa { .. }) {
        return accepted
            .iter()
            .any(|candidate| candidate == &algorithm.to_string())
            .then_some(None)
            .into_iter()
            .collect();
    }

    let mut hashes = Vec::new();
    for candidate in accepted {
        let hash = match candidate.as_str() {
            "rsa-sha2-512" => Some(Some(russh::keys::ssh_key::HashAlg::Sha512)),
            "rsa-sha2-256" => Some(Some(russh::keys::ssh_key::HashAlg::Sha256)),
            "ssh-rsa" => Some(None),
            _ => None,
        };
        if let Some(hash) = hash
            && !hashes.contains(&hash)
        {
            hashes.push(hash);
        }
    }
    hashes
}

pub(crate) fn certificate_allowed(
    certificate: &russh::keys::ssh_key::Certificate,
    accepted: &[String],
) -> bool {
    if accepted.is_empty() {
        return true;
    }

    let algorithm = certificate.algorithm();
    if matches!(algorithm, russh::keys::ssh_key::Algorithm::Rsa { .. }) {
        return accepted.iter().any(|candidate| {
            matches!(
                candidate.as_str(),
                "rsa-sha2-512-cert-v01@openssh.com"
                    | "rsa-sha2-256-cert-v01@openssh.com"
                    | "ssh-rsa-cert-v01@openssh.com"
            )
        });
    }

    accepted.contains(&algorithm.to_certificate_type().to_string())
}

pub(crate) fn local_certificate_allowed(
    certificate: &russh::keys::ssh_key::Certificate,
    accepted: &[String],
) -> bool {
    accepted.is_empty() || !certificate_policy_hashes(&certificate.algorithm(), accepted).is_empty()
}

fn certificate_policy_hashes(
    algorithm: &russh::keys::ssh_key::Algorithm,
    accepted: &[String],
) -> Vec<Option<russh::keys::ssh_key::HashAlg>> {
    if !matches!(algorithm, russh::keys::ssh_key::Algorithm::Rsa { .. }) {
        return accepted
            .contains(&algorithm.to_certificate_type().to_string())
            .then_some(None)
            .into_iter()
            .collect();
    }

    let mut hashes = Vec::new();
    for candidate in accepted {
        let hash = match candidate.as_str() {
            "rsa-sha2-512-cert-v01@openssh.com" => {
                Some(Some(russh::keys::ssh_key::HashAlg::Sha512))
            }
            "rsa-sha2-256-cert-v01@openssh.com" => {
                Some(Some(russh::keys::ssh_key::HashAlg::Sha256))
            }
            "ssh-rsa-cert-v01@openssh.com" => Some(None),
            _ => None,
        };
        if let Some(hash) = hash
            && !hashes.contains(&hash)
        {
            hashes.push(hash);
        }
    }
    hashes
}

#[cfg(not(target_os = "windows"))]
pub(super) const AGENT_OPERATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[cfg(not(target_os = "windows"))]
pub(super) async fn bounded_agent_setup_operation<T, F>(
    action: &'static str,
    operation: F,
) -> Result<T, super::Error>
where
    F: std::future::Future<Output = Result<T, super::Error>>,
{
    tokio::time::timeout(AGENT_OPERATION_TIMEOUT, operation)
        .await
        .map_err(|_| super::Error::AgentOperationTimeout {
            action,
            seconds: AGENT_OPERATION_TIMEOUT.as_secs(),
        })?
}

/// Send `session-bind@openssh.com` on one agent connection.
///
/// Like `ssh_agent_bind_hostkey` in OpenSSH, an agent's refusal is not fatal:
/// agents without the extension keep working, and an agent enforcing
/// destination constraints refuses the constrained keys on an unbound
/// connection. A timeout is reported because a late reply would desynchronize
/// the stream, so the connection must not be used afterwards.
#[cfg(not(target_os = "windows"))]
pub(super) async fn bind_agent_session<S>(
    agent: &mut russh::keys::agent::client::AgentClient<S>,
    binding: Option<&russh::keys::agent::AgentSessionBinding>,
    forwarding: bool,
) -> Result<(), super::Error>
where
    S: russh::keys::agent::client::AgentStream + Unpin,
{
    let Some(binding) = binding else {
        return Ok(());
    };
    bounded_agent_setup_operation("bind session", async {
        match agent.bind_session(binding, forwarding).await {
            Ok(()) => tracing::debug!(forwarding, "Bound SSH agent to the session host key"),
            Err(error) => tracing::debug!(forwarding, %error, "SSH agent session binding failed"),
        }
        Ok(())
    })
    .await
}

/// Connect to the agent of `IdentityAgent`.
#[cfg(not(target_os = "windows"))]
pub(super) async fn connect_agent(
    agent: &IdentityAgent,
) -> Result<russh::keys::agent::client::AgentClient<tokio::net::UnixStream>, super::Error> {
    use russh::keys::agent::client::AgentClient;

    let Some(socket) = agent.socket() else {
        return Err(super::Error::AgentConnectionFailed);
    };
    let connect = connect_when_accepting(|| AgentClient::connect_uds(&socket));
    bounded_agent_setup_operation("connect", connect).await
}

/// Repeat `connect` while the agent's queue of pending connections is full.
///
/// Linux reports that at once as `WouldBlock`. It means the agent is busy, for
/// example with a `confirm` question, and must not be taken for a missing agent,
/// which would release the key file. The caller bounds the wait.
#[cfg(not(target_os = "windows"))]
async fn connect_when_accepting<T, F, Fut>(mut connect: F) -> Result<T, super::Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, russh::keys::Error>>,
{
    loop {
        match connect().await {
            Err(russh::keys::Error::IO(error))
                if error.kind() == std::io::ErrorKind::WouldBlock =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(error) => {
                let reason = match &error {
                    russh::keys::Error::IO(error) => system_message(error),
                    error => error.to_string(),
                };
                // OpenSSH says this with `-v` too.
                tracing::info!("get_agent_identities: ssh_get_authentication_socket: {reason}");
                return Err(super::Error::AgentConnectionFailed);
            }
            Ok(agent) => return Ok(agent),
        }
    }
}

/// Connect to the agent and bind it for direct authentication, which the agent
/// requires before it lists or uses destination-constrained keys.
#[cfg(not(target_os = "windows"))]
pub(super) async fn connect_bound_agent<H: Handler>(
    handle: &Handle<H>,
    history: &mut AgentHistory,
) -> Result<russh::keys::agent::client::AgentClient<tokio::net::UnixStream>, super::Error> {
    if history.unreachable {
        return Err(super::Error::AgentConnectionFailed);
    }
    let connection = connect_agent(&history.agent).await;
    history.unreachable = matches!(connection, Err(super::Error::AgentConnectionFailed));
    let mut agent = connection?;
    bind_agent_session(&mut agent, handle.agent_session_binding(), false).await?;
    Ok(agent)
}

#[cfg(not(target_os = "windows"))]
async fn bounded_agent_signer_operation<T, F>(
    action: &'static str,
    operation: F,
) -> Result<T, super::Error>
where
    F: std::future::Future<Output = Result<T, super::Error>>,
{
    // The agent may be asking its user (a `confirm` key, a touch, a biometric
    // check) and cannot say so, so a signature gets as long as a prompt.
    let started = std::time::Instant::now();
    let signed = tokio::time::timeout(AUTH_PROMPT_TIMEOUT, operation).await;
    note_possible_question(started);
    signed.map_err(|_| super::Error::AgentSignerTimeout {
        action,
        seconds: AUTH_PROMPT_TIMEOUT.as_secs(),
    })?
}

#[cfg(not(target_os = "windows"))]
/// Starts the timeout only when russh has received a `SignRequest` and calls
/// the wrapped signer. Waiting for the server to accept or reject the offered
/// identity is deliberately outside this agent-operation bound.
struct BoundedAgentSigner<'a, S> {
    signer: &'a mut S,
    action: &'static str,
}

#[cfg(not(target_os = "windows"))]
impl<S> russh::Signer for BoundedAgentSigner<'_, S>
where
    S: russh::Signer<Error = russh::AgentAuthError> + Send,
{
    type Error = super::Error;

    fn auth_sign(
        &mut self,
        key: &russh::keys::agent::AgentIdentity,
        hash_alg: Option<russh::keys::ssh_key::HashAlg>,
        to_sign: Vec<u8>,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, Self::Error>> + Send {
        let action = self.action;
        async move {
            let signing = bounded_agent_signer_operation(action, async {
                self.signer
                    .auth_sign(key, hash_alg, to_sign)
                    .await
                    .map_err(super::Error::from)
            });
            signature(signing).await
        }
    }
}

#[cfg(test)]
static KEY_USER_INTERACTION_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
fn record_key_user_interaction() {
    KEY_USER_INTERACTION_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(target_os = "macos")]
async fn bounded_auth_prompt<T, F>(prompt: &'static str, operation: F) -> Result<T, super::Error>
where
    F: std::future::Future<Output = Result<T, super::Error>>,
{
    tokio::time::timeout(AUTH_PROMPT_TIMEOUT, operation)
        .await
        .map_err(|_| super::Error::AuthenticationPromptTimeout {
            prompt,
            seconds: AUTH_PROMPT_TIMEOUT.as_secs(),
        })?
}

/// `is_closed` tells whether the connection that needs the key has ended.
async fn load_policy_private_key(
    is_closed: impl Fn() -> bool,
    key_file_path: &std::path::Path,
    key_pass: Option<Zeroizing<String>>,
    allow_passphrase_prompt: bool,
    use_keychain: bool,
) -> Result<russh::keys::PrivateKey, super::Error> {
    if key_pass.is_some() {
        return private_key::load(key_file_path, key_pass.as_ref()).await;
    }

    match private_key::load(key_file_path, None).await {
        Err(super::Error::KeyInvalid(russh::keys::Error::KeyIsEncrypted)) => {}
        result => return result,
    }

    // BatchMode must reject before even consulting macOS Keychain: a locked
    // keychain may display its own user-authentication prompt.
    if !allow_passphrase_prompt {
        return Err(super::Error::KeyPassphrasePromptDisabled {
            path: key_file_path.to_path_buf(),
        });
    }
    // Only actual user-interaction paths are serialized. Key parsing, agent
    // authentication, and use of pre-collected credentials remain concurrent.
    let prompt_turn = Arc::new(take_turn(is_closed).await?);

    #[cfg(target_os = "macos")]
    let cached_passphrase = if use_keychain {
        #[cfg(test)]
        record_key_user_interaction();
        let started = std::time::Instant::now();
        let retrieved = bounded_auth_prompt("macOS Keychain retrieval", async {
            crate::ssh::keychain_macos::retrieve_passphrase(key_file_path)
                .await
                .map_err(|error| super::Error::AuthenticationPolicy(error.to_string()))
        })
        .await;
        note_possible_question(started);
        match retrieved {
            Ok(passphrase) => passphrase,
            Err(error @ super::Error::AuthenticationPromptTimeout { .. }) => return Err(error),
            Err(error) => {
                tracing::warn!(
                    "Failed to retrieve passphrase for '{}' from Keychain: {error}",
                    escape_path(key_file_path)
                );
                None
            }
        }
    } else {
        None
    };
    #[cfg(not(target_os = "macos"))]
    let cached_passphrase = {
        let _ = use_keychain;
        None
    };

    decrypt_with_passphrase_fallback(
        key_file_path,
        cached_passphrase,
        || async {
            #[cfg(test)]
            record_key_user_interaction();
            // Not an answer that was refused: the next identity may need none.
            if let Err(reason) = crate::utils::ask::availability() {
                return Err(super::Error::KeyPassphraseUnavailable {
                    path: key_file_path.to_path_buf(),
                    reason,
                });
            }
            let display_path = escape_path(key_file_path).into_owned();
            ask_secret(
                &prompt_turn,
                "private-key passphrase",
                format!("Enter passphrase for key {display_path}: "),
            )
            .await
        },
        |passphrase| async move {
            #[cfg(target_os = "macos")]
            if use_keychain {
                return bounded_auth_prompt("macOS Keychain storage", async {
                    crate::ssh::keychain_macos::store_passphrase(key_file_path, &passphrase)
                        .await
                        .map_err(|error| super::Error::AuthenticationPolicy(error.to_string()))
                })
                .await;
            }
            let _ = passphrase;
            Ok(())
        },
    )
    .await
}

async fn decrypt_with_passphrase_fallback<P, PF, S, SF>(
    key_file_path: &std::path::Path,
    cached_passphrase: Option<Zeroizing<String>>,
    prompt: P,
    store: S,
) -> Result<russh::keys::PrivateKey, super::Error>
where
    P: FnOnce() -> PF,
    PF: std::future::Future<Output = Result<Zeroizing<String>, super::Error>>,
    S: FnOnce(Zeroizing<String>) -> SF,
    SF: std::future::Future<Output = Result<(), super::Error>>,
{
    if let Some(passphrase) = cached_passphrase {
        match private_key::load(key_file_path, Some(&passphrase)).await {
            Ok(key) => return Ok(key),
            Err(error) => tracing::warn!(
                "Stored Keychain passphrase could not decrypt '{}': {error}; prompting for a replacement",
                escape_path(key_file_path)
            ),
        }
    }

    let passphrase = prompt().await?;
    let key = private_key::load(key_file_path, Some(&passphrase)).await?;
    if let Err(error) = store(passphrase).await {
        tracing::warn!(
            "Failed to store passphrase for '{}' in Keychain: {error}",
            escape_path(key_file_path)
        );
    }
    Ok(key)
}

async fn default_hashes<H: Handler>(
    handle: &mut Handle<H>,
    algorithm: &russh::keys::ssh_key::Algorithm,
) -> Result<Vec<Option<russh::keys::ssh_key::HashAlg>>, super::Error> {
    if matches!(algorithm, russh::keys::ssh_key::Algorithm::Rsa { .. }) {
        let negotiated = handle.best_supported_rsa_hash().await?.flatten();
        Ok(negotiated.map(|hash| vec![Some(hash)]).unwrap_or_else(|| {
            vec![
                Some(russh::keys::ssh_key::HashAlg::Sha512),
                Some(russh::keys::ssh_key::HashAlg::Sha256),
            ]
        }))
    } else {
        Ok(vec![None])
    }
}

/// The hash for the methods that have no list of algorithms and make one attempt.
async fn signature_hash<H: Handler>(
    handle: &mut Handle<H>,
    algorithm: &russh::keys::ssh_key::Algorithm,
) -> Result<Option<russh::keys::ssh_key::HashAlg>, super::Error> {
    let hashes = default_hashes(handle, algorithm).await?;
    Ok(hashes.into_iter().next().flatten())
}

#[allow(clippy::too_many_arguments)]
async fn authenticate_private_key_with_policy<H: Handler>(
    handle: &mut Handle<H>,
    username: &String,
    key: russh::keys::PrivateKey,
    key_file_path: &std::path::Path,
    accepted: &[String],
    security_key: SecurityKeySource<'_>,
    interactive: bool,
    add_keys_to_agent: AddKeysToAgent,
    session: &mut AuthSession,
) -> Result<AttemptOutcome, super::Error> {
    let hashes = if accepted.is_empty() {
        default_hashes(handle, &key.algorithm()).await?
    } else {
        policy_hashes(&key.algorithm(), accepted)
    };
    if hashes.is_empty() {
        return Err(super::Error::IdentityAlgorithmExcluded(format!(
            "key algorithm '{}' is excluded by PubkeyAcceptedAlgorithms",
            key.algorithm()
        )));
    }

    let public_key = key.public_key().clone();
    let mut signer = LocalSigner::for_private_key(
        key,
        key_file_path,
        security_key,
        interactive,
        add_keys_to_agent,
        handle.agent_session_binding(),
        &session.agent.agent,
    )
    .await?;
    let mut outcome = Err(super::Error::KeyAuthFailed);
    for hash in hashes {
        let result = answer(handle.authenticate_publickey_with(
            username,
            public_key.clone(),
            hash,
            &mut signer,
        ))
        .await?;
        let answer = session.record_key(result, public_key.key_data());
        if !answer.is_rejected() {
            return Ok(answer);
        }
        outcome = Ok(answer);
    }
    outcome
}

/// What the agent did during the authentication of one connection.
#[derive(Debug, Default)]
pub(super) struct AgentHistory {
    /// Where the agent is.
    pub(super) agent: IdentityAgent,
    /// There is no agent, or nothing answers there.
    #[cfg(not(target_os = "windows"))]
    unreachable: bool,
    /// It has no keys.
    #[cfg(not(target_os = "windows"))]
    pub(super) is_empty: bool,
    /// Key pairs the agent held but did not approve for use.
    ///
    /// Neither the agent nor a key file is asked for them again: a declined
    /// `confirm` question must not be followed by a signature from the same key.
    /// This includes the connection to the same server before this one.
    declined: HashSet<KeyData>,
    /// The agent let a request time out and has not answered since.
    #[cfg(not(target_os = "windows"))]
    pub(super) unresponsive: bool,
}

impl AgentHistory {
    pub(super) fn new(agent: IdentityAgent) -> Self {
        Self {
            agent,
            ..Self::default()
        }
    }

    /// For the error of a login that fails.
    fn status(&self) -> String {
        if let Some(problem) = self.agent.problem() {
            return problem;
        }
        #[cfg(not(target_os = "windows"))]
        {
            let socket = self.agent.socket().unwrap_or_default();
            if self.unreachable {
                return format!("nothing answers at '{}'", escape_path(&socket));
            }
            if self.is_empty {
                return format!("the one at '{}' has no keys", escape_path(&socket));
            }
        }
        "attempted only identities allowed by ssh_config".to_string()
    }
}

/// Refuse a key that is too small, that the agent declined, or that already
/// counted towards a partial success. Every key passes through here before it is
/// offered, and before the user is asked for its passphrase if that is possible.
fn ensure_may_sign(session: &AuthSession, key: &KeyData) -> Result<(), super::Error> {
    session.check_size(key)?;
    if session.agent.declined.contains(key) {
        tracing::debug!("Skipping an identity whose key the agent declined to use");
        return Err(super::Error::KeyAuthFailed);
    }
    if session.is_accepted(key) {
        tracing::debug!("Skipping an identity whose key the server already accepted");
        return Err(super::Error::KeyAuthFailed);
    }
    Ok(())
}

/// [`ensure_may_sign`] for a plain key, which is offered once, as in OpenSSH, also if
/// both the agent and a file have it.
fn ensure_usable(session: &AuthSession, key: &KeyData) -> Result<(), super::Error> {
    ensure_may_sign(session, key)?;
    if session.is_refused(key) {
        tracing::debug!("Skipping an identity whose key the server already refused");
        return Err(super::Error::KeyAuthFailed);
    }
    Ok(())
}

/// [`ensure_may_sign`] for a certificate.
fn ensure_certificate_usable(
    session: &AuthSession,
    certificate: &russh::keys::ssh_key::Certificate,
) -> Result<(), super::Error> {
    session.check_certificate_size(certificate)?;
    ensure_may_sign(session, certificate.public_key())
}

/// Record `key` when a failed agent signature was the agent's decision, or the
/// lack of one in time, and not a lost agent connection.
#[cfg(not(target_os = "windows"))]
fn note_declined(history: &mut AgentHistory, key: &KeyData, error: &super::Error) {
    let not_approved = matches!(
        error,
        super::Error::AgentSignerTimeout { .. }
            | super::Error::AgentAuthError(russh::AgentAuthError::Key(_))
    ) && !is_agent_transport_failure(error);
    if not_approved {
        tracing::debug!("The agent did not approve the use of a key: {error}");
        history.unresponsive |= matches!(error, super::Error::AgentSignerTimeout { .. });
        history.declined.insert(key.clone());
        super::login_wait::note_declined_key(key);
    }
}

/// Authenticate with the agent's copy of a configured identity, if it has one. As in
/// OpenSSH, it is used before the file is read, which could need a passphrase.
///
/// Returns `None` when the identity's file has to be used: the agent does not
/// hold the key, or is unreachable. There is no point in adding the key to an
/// unreachable agent, so `setting` is then switched off for this attempt. An agent that holds the key and does not
/// approve its use decides for the file as well, as in OpenSSH.
#[cfg(not(target_os = "windows"))]
async fn authenticate_with_agent_copy<H: Handler>(
    handle: &mut Handle<H>,
    username: &String,
    public_key: &KeyData,
    certificate: Option<&russh::keys::ssh_key::Certificate>,
    accepted: &[String],
    setting: &mut AddKeysToAgent,
    session: &mut AuthSession,
) -> Option<Result<AttemptOutcome, super::Error>> {
    use russh::keys::agent::AgentIdentity;

    let (mut agent, identity) = match find_agent_copy(handle, public_key, &mut session.agent).await
    {
        AgentCopy::Held(agent, identity) => (agent, *identity),
        AgentCopy::NotHeld => return None,
        AgentCopy::Unavailable => {
            *setting = AddKeysToAgent::default();
            return None;
        }
        AgentCopy::Busy => {
            session.agent.declined.insert(public_key.clone());
            return Some(Err(super::Error::KeyAuthFailed));
        }
    };
    let result = match (certificate, identity) {
        (Some(certificate), identity) => {
            let mut signer = AgentIdentitySigner { agent, identity };
            authenticate_agent_certificate(
                handle,
                username,
                certificate,
                accepted,
                &mut signer,
                session,
            )
            .await
        }
        (None, AgentIdentity::PublicKey { key, .. }) => {
            authenticate_agent_public_key(handle, username, &key, accepted, &mut agent, session)
                .await
        }
        (None, AgentIdentity::Certificate { .. }) => return None,
    };
    match result {
        Err(error) if is_agent_transport_failure(&error) => {
            tracing::debug!("Lost the agent while signing with a configured identity: {error}");
            *setting = AddKeysToAgent::default();
            None
        }
        result => Some(result),
    }
}

#[cfg(target_os = "windows")]
async fn authenticate_with_agent_copy<H: Handler>(
    _handle: &mut Handle<H>,
    _username: &String,
    _public_key: &KeyData,
    _certificate: Option<&russh::keys::ssh_key::Certificate>,
    _accepted: &[String],
    _setting: &mut AddKeysToAgent,
    _session: &mut AuthSession,
) -> Option<Result<AttemptOutcome, super::Error>> {
    None
}

/// How an `sk-*` identity reaches its provider: the raw `SecurityKeyProvider`
/// setting, plus the provider `preflight_security_key_file` already opened
/// before the private key was decrypted.
struct SecurityKeySource<'a> {
    setting: Option<&'a str>,
    preopened: Option<Arc<dyn crate::ssh::security_key::SecurityKeyProvider>>,
}

/// Signs locally held identities: software keys in process, `sk-*` keys
/// through the configured security-key provider.
#[derive(Debug)]
enum LocalSigner {
    Software {
        key: Arc<russh::keys::PrivateKey>,
        /// Taken by the first signature, which is only requested after the
        /// server accepted the key.
        #[cfg(not(target_os = "windows"))]
        add_to_agent: Option<AddToAgent>,
    },
    SecurityKey(super::security_key_signer::SecurityKeySigner),
}

impl LocalSigner {
    /// Pick the signer for `key`; `sk-*` keys need a usable provider before
    /// the identity is offered, so provider failures surface here (or
    /// earlier, in `preflight_security_key_file`, which hands its provider
    /// over as `preopened`).
    async fn for_private_key(
        key: russh::keys::PrivateKey,
        path: &std::path::Path,
        security_key: SecurityKeySource<'_>,
        interactive: bool,
        add_keys_to_agent: AddKeysToAgent,
        agent_binding: Option<&russh::keys::agent::AgentSessionBinding>,
        agent: &IdentityAgent,
    ) -> Result<Self, super::Error> {
        #[cfg(target_os = "windows")]
        let _ = (agent_binding, agent);
        match super::security_key_signer::SecurityKeyIdentity::from_private_key(&key, path) {
            Some(identity) => {
                if add_keys_to_agent.is_enabled() {
                    tracing::debug!(
                        "Not adding security key '{}' to the agent: its provider cannot be passed on",
                        escape_path(path)
                    );
                }
                let provider = match security_key.preopened {
                    Some(provider) => provider,
                    None => {
                        super::security_key_signer::open_security_key_provider(
                            security_key.setting,
                            path,
                        )
                        .await?
                    }
                };
                Ok(Self::SecurityKey(
                    super::security_key_signer::SecurityKeySigner::new(
                        provider,
                        identity,
                        interactive,
                    ),
                ))
            }
            None => Ok(Self::Software {
                key: Arc::new(key),
                #[cfg(not(target_os = "windows"))]
                add_to_agent: add_keys_to_agent.is_enabled().then(|| AddToAgent {
                    setting: add_keys_to_agent,
                    path: path.to_path_buf(),
                    interactive,
                    binding: agent_binding.cloned(),
                    agent: agent.clone(),
                }),
            }),
        }
    }
}

impl russh::Signer for LocalSigner {
    type Error = super::Error;

    async fn auth_sign(
        &mut self,
        key: &russh::keys::agent::AgentIdentity,
        hash_alg: Option<russh::keys::ssh_key::HashAlg>,
        to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        signature(self.sign(key, hash_alg, to_sign)).await
    }
}

impl LocalSigner {
    async fn sign(
        &mut self,
        key: &russh::keys::agent::AgentIdentity,
        hash_alg: Option<russh::keys::ssh_key::HashAlg>,
        to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, super::Error> {
        match self {
            Self::Software {
                key: private_key,
                #[cfg(not(target_os = "windows"))]
                add_to_agent,
            } => {
                #[cfg(not(target_os = "windows"))]
                if let Some(request) = add_to_agent.take() {
                    request.run(private_key).await;
                }
                let signature = sign_local_private_key(Arc::clone(private_key), hash_alg, &to_sign);
                complete_local_signature(to_sign, signature)
            }
            Self::SecurityKey(signer) => {
                russh::Signer::auth_sign(signer, key, hash_alg, to_sign).await
            }
        }
    }
}

fn complete_local_signature(
    mut to_sign: Vec<u8>,
    signature: Result<Vec<u8>, russh::keys::Error>,
) -> Result<Vec<u8>, super::Error> {
    use russh::keys::ssh_encoding::Encode as _;

    let signature = signature.map_err(|source| super::Error::LocalSignerFailed { source })?;
    signature
        .encode(&mut to_sign)
        .map_err(|source| super::Error::LocalSignerFailed {
            source: source.into(),
        })?;
    Ok(to_sign)
}

fn sign_local_private_key(
    key: Arc<russh::keys::PrivateKey>,
    hash_alg: Option<russh::keys::ssh_key::HashAlg>,
    data: &[u8],
) -> Result<Vec<u8>, russh::keys::Error> {
    use russh::keys::ssh_encoding::Encode as _;

    let key = russh::keys::PrivateKeyWithHashAlg::new(key, hash_alg);
    let signature = match key.key_data() {
        russh::keys::ssh_key::private::KeypairData::Rsa(rsa_keypair) => {
            let russh::keys::ssh_key::Algorithm::Rsa { hash } = key.algorithm() else {
                return Err(russh::keys::Error::InvalidParameters);
            };
            russh::keys::signature::Signer::try_sign(&(rsa_keypair, hash), data)
        }
        keypair => russh::keys::signature::Signer::try_sign(keypair, data),
    }
    .map_err(|error| russh::keys::Error::SshKey(error.into()))?;
    let mut encoded = Vec::new();
    signature.encode(&mut encoded)?;
    Ok(encoded)
}

#[allow(clippy::too_many_arguments)]
async fn authenticate_certificate_file<H: Handler>(
    handle: &mut Handle<H>,
    username: &String,
    key_file_path: PathBuf,
    certificate_file_path: PathBuf,
    key_pass: Option<Zeroizing<String>>,
    accepted: Vec<String>,
    allow_passphrase_prompt: bool,
    use_keychain: bool,
    security_key_provider: Option<String>,
    mut add_keys_to_agent: AddKeysToAgent,
    session: &mut AuthSession,
) -> Result<AttemptOutcome, super::Error> {
    // Problems with the certificate are reported below, after the key.
    let certificate = russh::keys::load_openssh_certificate(&certificate_file_path);
    if let Ok(certificate) = &certificate
        && certificate.cert_type() == russh::keys::ssh_key::certificate::CertType::User
    {
        ensure_certificate_usable(session, certificate)?;
        if let Some(result) = authenticate_with_agent_copy(
            handle,
            username,
            certificate.public_key(),
            Some(certificate),
            &accepted,
            &mut add_keys_to_agent,
            session,
        )
        .await
        {
            return result;
        }
    }
    let preopened_provider = super::security_key_signer::preflight_security_key_file(
        security_key_provider.as_deref(),
        &key_file_path,
    )
    .await?;
    let key = load_policy_private_key(
        || handle.is_closed(),
        &key_file_path,
        key_pass,
        allow_passphrase_prompt,
        use_keychain,
    )
    .await?;
    let certificate = certificate.map_err(|error| {
        super::Error::CertificateUnusable(format!(
            "'{}' cannot be read: {error}",
            escape_path(&certificate_file_path)
        ))
    })?;
    if certificate.cert_type() != russh::keys::ssh_key::certificate::CertType::User {
        return Err(super::Error::CertificateUnusable(format!(
            "'{}' is not one of a user",
            escape_path(&certificate_file_path)
        )));
    }
    if certificate.public_key() != key.public_key().key_data() {
        return Err(super::Error::CertificateUnusable(format!(
            "'{}' does not match the private key '{}'",
            escape_path(&certificate_file_path),
            escape_path(&key_file_path)
        )));
    }
    let hashes = if accepted.is_empty() {
        default_hashes(handle, &certificate.algorithm()).await?
    } else {
        certificate_policy_hashes(&certificate.algorithm(), &accepted)
    };
    if hashes.is_empty() {
        return Err(super::Error::IdentityAlgorithmExcluded(format!(
            "certificate algorithm '{}' is excluded by PubkeyAcceptedAlgorithms",
            certificate.algorithm().to_certificate_type()
        )));
    }

    let mut signer = LocalSigner::for_private_key(
        key,
        &key_file_path,
        SecurityKeySource {
            setting: security_key_provider.as_deref(),
            preopened: preopened_provider,
        },
        allow_passphrase_prompt,
        add_keys_to_agent,
        handle.agent_session_binding(),
        &session.agent.agent,
    )
    .await?;
    let mut outcome = Err(super::Error::KeyAuthFailed);
    for hash in hashes {
        let result = answer(handle.authenticate_certificate_with(
            username,
            certificate.clone(),
            hash,
            &mut signer,
        ))
        .await?;
        let answer = session.record_certificate(result, certificate.public_key());
        if !answer.is_rejected() {
            return Ok(answer);
        }
        outcome = Ok(answer);
    }
    outcome
}

/// The question of `userauth_passwd` in OpenSSH. `host` is the `HostKeyAlias`, if
/// there is one.
pub(crate) fn password_question(username: &str, host: &str) -> String {
    format!(
        "{}@{}'s password: ",
        escape_field(username),
        escape_field(host)
    )
}

async fn send_password<H: Handler>(
    handle: &mut Handle<H>,
    username: &str,
    password: &str,
) -> Result<russh::client::AuthResult, super::Error> {
    use russh::client::AuthResult::Success;

    // The question may have taken longer than the server allows.
    let was_open = !handle.is_closed();
    let result = answer(handle.authenticate_password(username, password)).await;
    // russh also calls the end of the connection a refusal.
    if was_open
        && !matches!(result, Ok(Success))
        && handle.is_closed()
        && super::login_wait::has_ended_without_reason().await
    {
        // A server may ask for a new password instead, which russh ignores.
        log_warning_once!(
            "The connection has ended before the server answered the password. If the password has expired, change it with ssh first"
        );
    }
    Ok(result?)
}

async fn authenticate_password_prompt<H: Handler>(
    handle: &mut Handle<H>,
    username: &str,
    host: &str,
    attempts: u32,
    session: &mut AuthSession,
) -> Result<AttemptOutcome, super::Error> {
    ensure_available(&session.prompter, "password")?;
    let mut outcome = Err(super::Error::PasswordWrong);
    while session.password_attempts < attempts {
        if session.is_disconnected() {
            return Err(russh::Error::Disconnect.into());
        }
        // The server would refuse it without checking it.
        if session.knows_offered_methods() && !session.offers(MethodKind::Password) {
            tracing::debug!("The server does not offer password authentication");
            return match outcome {
                Err(_) => Err(super::Error::PasswordNotOffered),
                rejected => rejected,
            };
        }
        let turn = take_turn(|| handle.is_closed()).await?;
        let question = Question {
            prompt: password_question(username, host),
            echo: false,
        };
        session.prompted = true;
        let answers = ask_user(
            turn,
            &session.prompter,
            "password",
            String::new(),
            vec![question],
        )
        .await?;
        let password = answers.into_iter().next().unwrap_or_default();
        let result = send_password(handle, username, &password).await?;
        let answer = session.record(result, super::Error::PasswordWrong);
        if !answer.is_rejected() {
            return Ok(answer);
        }
        session.password_attempts += 1;
        outcome = Ok(answer);
    }
    outcome
}

#[cfg(not(target_os = "windows"))]
async fn authenticate_agent_public_key_file<H: Handler>(
    handle: &mut Handle<H>,
    username: &String,
    key_file_path: PathBuf,
    accepted: &[String],
    session: &mut AuthSession,
) -> Result<AttemptOutcome, super::Error> {
    use russh::keys::agent::AgentIdentity;

    let public_key =
        russh::keys::load_public_key(&key_file_path).map_err(super::Error::KeyInvalid)?;
    if !public_key_allowed(&public_key.algorithm(), accepted) {
        return Err(super::Error::IdentityAlgorithmExcluded(format!(
            "key algorithm '{}' is excluded by PubkeyAcceptedAlgorithms",
            public_key.algorithm()
        )));
    }
    ensure_usable(session, public_key.key_data())?;
    let mut agent = connect_bound_agent(handle, &mut session.agent).await?;
    let identities = bounded_agent_setup_operation("request identities", async {
        agent
            .request_identities()
            .await
            .map_err(|_| super::Error::AgentRequestIdentitiesFailed)
    })
    .await?;
    let matching_key = identities.into_iter().find_map(|identity| match identity {
        AgentIdentity::PublicKey { key, .. } if key.key_data() == public_key.key_data() => {
            Some(key)
        }
        _ => None,
    });
    let Some(matching_key) = matching_key else {
        return Err(super::Error::agent_lacks(&key_file_path));
    };
    authenticate_agent_public_key(
        handle,
        username,
        &matching_key,
        accepted,
        &mut agent,
        session,
    )
    .await
}

/// Offer one plain key held by the agent, unless it was declined before.
#[cfg(not(target_os = "windows"))]
async fn authenticate_agent_public_key<H, S>(
    handle: &mut Handle<H>,
    username: &String,
    key: &russh::keys::PublicKey,
    accepted: &[String],
    signer: &mut S,
    session: &mut AuthSession,
) -> Result<AttemptOutcome, super::Error>
where
    H: Handler,
    S: russh::Signer<Error = russh::AgentAuthError> + Send,
{
    ensure_usable(session, key.key_data())?;
    let hashes = if accepted.is_empty() {
        default_hashes(handle, &key.algorithm()).await?
    } else {
        policy_hashes(&key.algorithm(), accepted)
    };
    let mut outcome = Err(super::Error::KeyAuthFailed);
    for hash in hashes {
        let mut signer = BoundedAgentSigner {
            signer: &mut *signer,
            action: "sign public key",
        };
        let result =
            answer(handle.authenticate_publickey_with(username, key.clone(), hash, &mut signer))
                .await
                .inspect_err(|error| note_declined(&mut session.agent, key.key_data(), error))?;
        let answer = session.record_key(result, key.key_data());
        if !answer.is_rejected() {
            return Ok(answer);
        }
        outcome = Ok(answer);
    }
    outcome
}

/// Offer `certificate`, signing with a key held by the agent, unless that key
/// was declined before.
#[cfg(not(target_os = "windows"))]
async fn authenticate_agent_certificate<H, S>(
    handle: &mut Handle<H>,
    username: &String,
    certificate: &russh::keys::ssh_key::Certificate,
    accepted: &[String],
    signer: &mut S,
    session: &mut AuthSession,
) -> Result<AttemptOutcome, super::Error>
where
    H: Handler,
    S: russh::Signer<Error = russh::AgentAuthError> + Send,
{
    ensure_certificate_usable(session, certificate)?;
    let hashes = if accepted.is_empty() {
        default_hashes(handle, &certificate.algorithm()).await?
    } else {
        certificate_policy_hashes(&certificate.algorithm(), accepted)
    };
    let mut outcome = Err(super::Error::KeyAuthFailed);
    for hash in hashes {
        let mut signer = BoundedAgentSigner {
            signer: &mut *signer,
            action: "sign certificate",
        };
        let result = answer(handle.authenticate_certificate_with(
            username,
            certificate.clone(),
            hash,
            &mut signer,
        ))
        .await
        .inspect_err(|error| note_declined(&mut session.agent, certificate.public_key(), error))?;
        let answer = session.record_certificate(result, certificate.public_key());
        if !answer.is_rejected() {
            return Ok(answer);
        }
        outcome = Ok(answer);
    }
    outcome
}

/// The keys of the agent that are too small. It may hold them for other hosts, so
/// this is no news for the user unless the login fails.
#[cfg(not(target_os = "windows"))]
struct SmallAgentKeys {
    /// How many keys are not known to be too small.
    others: usize,
    first: Option<super::Error>,
}

#[cfg(not(target_os = "windows"))]
impl SmallAgentKeys {
    fn of(keys: usize) -> Self {
        Self {
            others: keys,
            first: None,
        }
    }

    fn note(&mut self, session: &mut AuthSession, error: super::Error) {
        tracing::debug!("Ignoring a key of the agent. {error}");
        session.note_unused_key(&error);
        self.others -= 1;
        self.first.get_or_insert(error);
    }

    /// Why no key of the agent worked. The server rejected none if it saw none.
    fn reason(self) -> super::Error {
        self.first
            .filter(|_| self.others == 0)
            .unwrap_or(super::Error::AgentAuthenticationFailed)
    }
}

#[cfg(not(target_os = "windows"))]
async fn authenticate_agent_with_policy<H: Handler>(
    handle: &mut Handle<H>,
    username: &String,
    accepted: &[String],
    session: &mut AuthSession,
) -> Result<AttemptOutcome, super::Error> {
    use russh::keys::agent::AgentIdentity;

    let mut agent = connect_bound_agent(handle, &mut session.agent).await?;
    let identities = bounded_agent_setup_operation("request identities", async {
        agent
            .request_identities()
            .await
            .map_err(|_| super::Error::AgentRequestIdentitiesFailed)
    })
    .await?;
    if identities.is_empty() {
        session.agent.is_empty = true;
        return Err(super::Error::AgentNoIdentities);
    }
    remember_listed(&session.agent.agent, &identities);

    let mut last_answer = None;
    let mut small_keys = SmallAgentKeys::of(identities.len());
    for identity in identities {
        let result = match &identity {
            AgentIdentity::PublicKey { key, .. } => {
                authenticate_agent_public_key(handle, username, key, accepted, &mut agent, session)
                    .await
            }
            AgentIdentity::Certificate { certificate, .. } => {
                authenticate_agent_certificate(
                    handle,
                    username,
                    certificate,
                    accepted,
                    &mut agent,
                    session,
                )
                .await
            }
        };
        match result {
            Ok(AttemptOutcome::Rejected { remaining, .. }) => last_answer = Some(remaining),
            Ok(outcome) => return Ok(outcome),
            Err(super::Error::KeyAuthFailed) => {}
            Err(error @ super::Error::RsaKeyTooSmall { .. }) => small_keys.note(session, error),
            // The agent refused this key; its other identities may still work.
            // Any other failure ends the method: after a lost connection, a
            // timeout, or a malformed reply the stream is no longer in step.
            Err(super::Error::AgentAuthError(russh::AgentAuthError::Key(
                russh::keys::Error::AgentFailure,
            ))) => {}
            Err(error) => return Err(error),
        }
    }

    let reason = small_keys.reason();
    match last_answer {
        Some(remaining) => Ok(AttemptOutcome::Rejected { remaining, reason }),
        None => Err(reason),
    }
}

#[cfg(not(target_os = "windows"))]
struct AgentIdentitySigner {
    agent: russh::keys::agent::client::AgentClient<tokio::net::UnixStream>,
    identity: russh::keys::agent::AgentIdentity,
}

#[cfg(not(target_os = "windows"))]
impl russh::Signer for AgentIdentitySigner {
    type Error = russh::AgentAuthError;

    async fn auth_sign(
        &mut self,
        _certificate: &russh::keys::agent::AgentIdentity,
        hash_alg: Option<russh::keys::ssh_key::HashAlg>,
        to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        self.agent
            .sign_request(&self.identity, hash_alg, to_sign)
            .await
            .map_err(Into::into)
    }
}

#[cfg(not(target_os = "windows"))]
async fn authenticate_agent_certificate_file<H: Handler>(
    handle: &mut Handle<H>,
    username: &String,
    certificate_file_path: PathBuf,
    accepted: &[String],
    session: &mut AuthSession,
) -> Result<AttemptOutcome, super::Error> {
    let certificate =
        russh::keys::load_openssh_certificate(&certificate_file_path).map_err(|error| {
            super::Error::CertificateUnusable(format!(
                "'{}' cannot be read: {error}",
                escape_path(&certificate_file_path)
            ))
        })?;
    if certificate.cert_type() != russh::keys::ssh_key::certificate::CertType::User {
        return Err(super::Error::CertificateUnusable(format!(
            "'{}' is not one of a user",
            escape_path(&certificate_file_path)
        )));
    }
    if !certificate_allowed(&certificate, accepted) {
        return Err(super::Error::IdentityAlgorithmExcluded(format!(
            "certificate algorithm '{}' is excluded by PubkeyAcceptedAlgorithms",
            certificate.algorithm().to_certificate_type()
        )));
    }
    ensure_certificate_usable(session, &certificate)?;

    let mut agent = connect_bound_agent(handle, &mut session.agent).await?;
    let identities = bounded_agent_setup_operation("request identities", async {
        agent
            .request_identities()
            .await
            .map_err(|_| super::Error::AgentRequestIdentitiesFailed)
    })
    .await?;
    let Some(identity) = identities
        .into_iter()
        .find(|identity| identity.public_key().key_data() == certificate.public_key())
    else {
        return Err(super::Error::agent_lacks(&certificate_file_path));
    };
    let mut signer = AgentIdentitySigner { agent, identity };
    authenticate_agent_certificate(
        handle,
        username,
        &certificate,
        accepted,
        &mut signer,
        session,
    )
    .await
}

/// Try an ordered authentication plan on one established SSH transport, whose
/// handler records its end in `end`. RSA keys with fewer bits than
/// `required_rsa_size` are not offered. `agent` is the one of `IdentityAgent`.
pub(crate) async fn authenticate<H: Handler>(
    handle: &mut Handle<H>,
    username: &String,
    auth: AuthMethod,
    end: ConnectionEnd,
    has_changed_key: bool,
    required_rsa_size: u32,
    agent: &IdentityAgent,
) -> Result<(), super::Error> {
    super::login_wait::start_authentication(end);
    let prompter = Arc::new(UserPrompter);
    if !has_changed_key {
        let login =
            authenticate_with_prompter(handle, username, auth, prompter, required_rsa_size, agent);
        return limit_waits(login).await;
    }
    let (auth, withheld) = without_secrets(auth);
    for method in &withheld {
        crate::utils::diagnostics::write_line_once(&format!(
            "{method} authentication is disabled to avoid man-in-the-middle attacks."
        ));
    }
    let is_empty = matches!(&auth, AuthMethod::Methods(plan) if plan.is_empty());
    let result = if is_empty {
        Err(super::Error::AuthenticationPolicy(
            "no other method is left".to_string(),
        ))
    } else {
        let login =
            authenticate_with_prompter(handle, username, auth, prompter, required_rsa_size, agent);
        limit_waits(login).await
    };
    result.map_err(|failure| super::Error::SecretsWithheld {
        failure: Box::new(failure),
    })
}

/// Leave out the methods that would give a secret to somebody in between, and
/// return their names. A key is safe, because it signs for this connection only.
fn without_secrets(auth: AuthMethod) -> (AuthMethod, Vec<&'static str>) {
    let plan = match auth {
        AuthMethod::Methods(methods) => methods,
        method => vec![method],
    };
    let mut withheld = Vec::new();
    let mut left = Vec::with_capacity(plan.len());
    for method in plan {
        let name = match method.label() {
            "password" => "Password",
            "keyboard-interactive" => "Keyboard-interactive",
            _ => {
                left.push(method);
                continue;
            }
        };
        if !withheld.contains(&name) {
            withheld.push(name);
        }
    }
    (AuthMethod::with_methods(left), withheld)
}

/// [`authenticate`] with the user replaced by `prompter`.
pub(super) async fn authenticate_with_prompter<H: Handler>(
    handle: &mut Handle<H>,
    username: &String,
    auth: AuthMethod,
    prompter: Arc<dyn LoginPrompter>,
    required_rsa_size: u32,
    agent: &IdentityAgent,
) -> Result<(), super::Error> {
    let mut session = AuthSession::new(prompter, required_rsa_size, agent.clone());
    session.agent.declined = super::login_wait::declined_keys();
    let (auth, key_files) = split_key_files(auth);
    let (auth, skipped) = split_skipped(auth);
    let key_files = key_files.unwrap_or_default();
    session.leaves_out_defaults = key_files.unused_defaults.is_some();
    #[cfg(not(target_os = "windows"))]
    let auth = held_keys_first(handle, auth, &mut session).await;
    let Err(error) = run_plan(handle, username, auth, &mut session).await else {
        return Ok(());
    };
    let is_lost = session.is_disconnected() || error.is_connection_failure();
    let mut error = session.final_error(error);
    if session.has_offered_nothing(&error) {
        let mut problems: Vec<_> = key_files.problem.into_iter().collect();
        if matches!(error, super::Error::AgentLacksKey(_)) {
            problems.push(error.to_string());
        }
        problems.append(&mut session.unusable_keys);
        problems.dedup();
        error = super::Error::NothingToOffer {
            key_status: problems.join("; "),
            agent_status: session.agent.status(),
            password_status: key_files.password_status,
        };
    }
    if !is_lost && let Some(unused) = key_files.unused_defaults {
        error = error.with_unused_defaults(unused);
    }
    if is_lost {
        error = super::login_wait::explain_lost_connection(error).await;
    }
    let Some((mut methods, reason)) = skipped else {
        return Err(error);
    };
    // Asking would not have helped with what the server does not take.
    methods.retain(|method| !session.excludes(method));
    Err(super::Error::with_skipped(error, &methods, reason))
}

/// Take the note about the files of the keys from the plan.
fn split_key_files(auth: AuthMethod) -> (AuthMethod, Option<KeyFiles>) {
    let AuthMethod::Methods(mut plan) = auth else {
        return (auth, None);
    };
    let mut files = None;
    plan.retain(|method| {
        if let AuthMethod::KeyFiles(found) = method {
            files = Some(found.clone());
            return false;
        }
        true
    });
    (AuthMethod::with_methods(plan), files)
}

/// Move the named keys that the agent holds before the ones that it does not hold, as
/// OpenSSH does, so that nobody is asked for a passphrase that is not needed.
#[cfg(not(target_os = "windows"))]
async fn held_keys_first<H: Handler>(
    handle: &Handle<H>,
    auth: AuthMethod,
    session: &mut AuthSession,
) -> AuthMethod {
    /// The key that this reads from a file, if it is known.
    fn key(method: &AuthMethod) -> Option<KeyData> {
        match method {
            AuthMethod::PrivateKeyFileWithPolicy { public_key, .. } => public_key.clone(),
            AuthMethod::OpenSshCertificateFile {
                certificate_file_path,
                ..
            } => russh::keys::load_openssh_certificate(certificate_file_path)
                .ok()
                .map(|certificate| certificate.public_key().clone()),
            _ => None,
        }
    }

    let AuthMethod::Methods(mut plan) = auth else {
        return auth;
    };
    let is_file = |method: &AuthMethod| method.offered_file().is_some();
    let groups = |first: &AuthMethod, second: &AuthMethod| is_file(first) == is_file(second);
    let has_choice = |group: &[AuthMethod]| group.len() > 1 && is_file(&group[0]);
    if session.agent.agent.socket().is_none() || !plan.chunk_by(groups).any(has_choice) {
        return AuthMethod::Methods(plan);
    }
    let Some(held) = held_keys(handle, &mut session.agent).await else {
        return AuthMethod::Methods(plan);
    };
    for group in plan.chunk_by_mut(groups).filter(|group| has_choice(group)) {
        // The others are only in the agent.
        let reads_file = |method: &AuthMethod| {
            matches!(
                method,
                AuthMethod::PrivateKeyFileWithPolicy { .. }
                    | AuthMethod::OpenSshCertificateFile { .. }
            )
        };
        group.sort_by_cached_key(|method| {
            reads_file(method) && key(method).is_none_or(|key| !held.contains(&key))
        });
    }
    AuthMethod::Methods(plan)
}

/// Take the methods that were left out of the plan from it. A plan of one method
/// is then one again.
pub(crate) fn split_skipped(
    auth: AuthMethod,
) -> (AuthMethod, Option<(Vec<&'static str>, &'static str)>) {
    let AuthMethod::Methods(plan) = auth else {
        return (auth, None);
    };
    let mut skipped = None;
    let mut methods = Vec::with_capacity(plan.len());
    for method in plan {
        match method {
            AuthMethod::Skipped { methods, reason } => skipped = Some((methods, reason)),
            AuthMethod::KeyFiles(_) => {}
            method => methods.push(method),
        }
    }
    (AuthMethod::with_methods(methods), skipped)
}

async fn run_plan<H: Handler>(
    handle: &mut Handle<H>,
    username: &String,
    auth: AuthMethod,
    session: &mut AuthSession,
) -> Result<(), super::Error> {
    // A plan of one method reports that method's own error.
    let (mut plan, is_single) = match auth {
        AuthMethod::Methods(methods) => (methods, false),
        method => (vec![method], true),
    };
    if plan.is_empty() {
        return Err(super::Error::AuthenticationPolicy(
            "no authentication methods remain after applying ssh_config".to_string(),
        ));
    }

    let mut attempted = Vec::new();
    let mut attempted_identities = Vec::new();
    let mut still_required = None;
    let mut unusable = Vec::new();
    // Partial success restarts the plan without the attempt that succeeded.
    // This ends because every restart uses up either an entry of the plan or,
    // for an entry that covers all agent keys, one more key.
    'plan: loop {
        for index in 0..plan.len() {
            let method = plan[index].clone();
            let label = method.label();
            // Like OpenSSH, do not send a password, or ask for the passphrase
            // of a key, that the server has already said it does not take.
            if session.excludes(label) {
                tracing::debug!("Skipping {label}, which the server does not offer");
                continue;
            }
            if let Some(identity) = method.identity_description()
                && !attempted_identities.contains(&identity)
            {
                attempted_identities.push(identity);
            }
            let refusal = method.refusal_of_known_secret();
            let result = match refusal {
                Some(error) if session.was_refused(&plan[index]) => {
                    tracing::info!("Not trying {label} again, which the server has refused");
                    Err(error)
                }
                _ => authenticate_single(handle, username, method, session).await,
            };
            if !attempted.contains(&label)
                && !matches!(
                    result,
                    Err(super::Error::KeyboardInteractiveNotOffered
                        | super::Error::PasswordNotOffered)
                )
            {
                attempted.push(label);
            }
            let error = match result {
                Ok(AttemptOutcome::Success) => return Ok(()),
                Ok(AttemptOutcome::Partial { remaining }) => {
                    let remaining = remaining.iter().map(<&str>::from).collect::<Vec<_>>();
                    tracing::debug!(
                        "Partial success with {label}; the server still requires one of: {}",
                        remaining.join(",")
                    );
                    if !plan[index].tries_all_agent_keys() {
                        plan.remove(index);
                    }
                    plan.retain(|method| remaining.contains(&method.label()));
                    still_required = Some(remaining.join(","));
                    continue 'plan;
                }
                Ok(AttemptOutcome::Rejected { .. }) if session.is_disconnected() => {
                    // The server has not said what it thinks.
                    return Err(russh::Error::Disconnect.into());
                }
                Ok(AttemptOutcome::Rejected { reason, .. }) => {
                    if plan[index].refusal_of_known_secret().is_some() {
                        session.note_refused(&plan[index]);
                    }
                    reason
                }
                Err(super::Error::RsaKeyTooSmall { mut key, problem }) => {
                    if let Some(path) = plan[index].offered_file() {
                        key = format!("\"{}\"", escape_path(path));
                        crate::utils::diagnostics::write_warning_line_once(&format!(
                            "load pubkey {key}: {problem}"
                        ));
                    }
                    let identity = plan[index].identity_description();
                    attempted_identities.retain(|attempted| Some(attempted) != identity.as_ref());
                    let error = super::Error::RsaKeyTooSmall { key, problem };
                    session.note_unused_key(&error);
                    error
                }
                Err(error) => error,
            };
            if !is_retryable_rejection(&error) || (is_single && still_required.is_none()) {
                return Err(error);
            }
            if matches!(
                error,
                super::Error::KeyPassphraseUnavailable { .. }
                    | super::Error::SecurityKeyPinUnavailable { .. }
                    | super::Error::AgentLacksKey(_)
            ) {
                unusable.push(error.to_string());
            }
            // OpenSSH also names a key that it cannot load.
            if let Some(problem) = plan[index].load_problem(&error) {
                crate::utils::diagnostics::write_warning_line_once(&problem);
                unusable.push(problem);
            }
            if error.is_before_offer() {
                session.note_unusable_key(&error);
            } else {
                session.has_offered = true;
            }
        }
        break;
    }

    let mut identity_status = if attempted_identities.is_empty() {
        "none".to_string()
    } else {
        format!("attempted {}", attempted_identities.join(", "))
    };
    unusable.sort();
    unusable.dedup();
    for problem in unusable
        .iter()
        .map(String::as_str)
        .chain(session.unused_keys().iter().map(String::as_str))
    {
        identity_status.push_str(&format!("; {problem}"));
    }
    if let Some(methods) = still_required {
        identity_status.push_str(&format!(
            "; the server accepted one method and also requires {methods}"
        ));
    }
    Err(super::Error::AuthenticationExhausted {
        methods: if attempted.is_empty() {
            // Like OpenSSH, name what the server would have taken.
            session.offered_names()
        } else {
            attempted.join(",")
        },
        identity_status,
        agent_status: session.agent.status(),
        default_keys_status: if session.leaves_out_defaults {
            "not used"
        } else {
            "not found or not authorized"
        },
        password_status: "disabled, unavailable, or all configured attempts were rejected",
    })
}

pub(super) fn is_retryable_rejection(error: &super::Error) -> bool {
    // A failed signer leaves the transport usable: russh abandons the pending
    // request, so the plan moves on as OpenSSH's `sign_and_send_pubkey` does.
    // `AgentAuthError::Send` means the session itself is gone. An information
    // request that stays unanswered is not listed, because russh would never
    // send the next request.
    matches!(
        error,
        super::Error::KeyboardInteractiveAuthFailed
            | super::Error::KeyboardInteractiveNotOffered
            | super::Error::KeyAuthFailed
            | super::Error::RsaKeyTooSmall { .. }
            | super::Error::KeyEncryptionUnsupported { .. }
            | super::Error::KeyFileTooOpen { .. }
            | super::Error::CertificateUnusable(_)
            | super::Error::KeyInvalid(_)
            | super::Error::KeyPassphrasePromptDisabled { .. }
            | super::Error::KeyPassphraseUnavailable { .. }
            | super::Error::SecurityKeyPinUnavailable { .. }
            | super::Error::IdentityAlgorithmExcluded(_)
            | super::Error::SecurityKeyUnavailable { .. }
            | super::Error::SecurityKeySignFailed { .. }
            | super::Error::PasswordWrong
            | super::Error::PasswordNotOffered
            | super::Error::AgentConnectionFailed
            | super::Error::AgentRequestIdentitiesFailed
            | super::Error::AgentOperationTimeout { .. }
            | super::Error::AgentSignerTimeout { .. }
            | super::Error::AgentAuthError(russh::AgentAuthError::Key(_))
            | super::Error::LocalSignerFailed { .. }
            | super::Error::AgentNoIdentities
            | super::Error::AgentLacksKey(_)
            | super::Error::AgentAuthenticationFailed
    )
}

/// This takes a handle and performs authentification with the given method.
async fn authenticate_single<H: Handler>(
    handle: &mut Handle<H>,
    username: &String,
    auth: AuthMethod,
    session: &mut AuthSession,
) -> Result<AttemptOutcome, super::Error> {
    use russh::client::KeyboardInteractiveAuthResponse;

    match auth {
        AuthMethod::Password(password) => {
            let result = send_password(handle, username, &password).await?;
            Ok(session.record(result, super::Error::PasswordWrong))
        }
        AuthMethod::PrivateKey { key_data, key_pass } => {
            let cprivk = private_key::decode(key_data, key_pass).await?;
            let public_key = cprivk.public_key().key_data().clone();
            ensure_usable(session, &public_key)?;
            let hash = signature_hash(handle, &public_key.algorithm()).await?;
            let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(cprivk), hash);
            let result = answer(handle.authenticate_publickey(username, key)).await?;
            Ok(session.record_key(result, &public_key))
        }
        AuthMethod::PrivateKeyFile {
            key_file_path,
            key_pass,
        } => {
            let cprivk = private_key::load(&key_file_path, key_pass.as_ref()).await?;
            let public_key = cprivk.public_key().key_data().clone();
            ensure_usable(session, &public_key)?;
            let hash = signature_hash(handle, &public_key.algorithm()).await?;
            let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(cprivk), hash);
            let result = answer(handle.authenticate_publickey(username, key)).await?;
            Ok(session.record_key(result, &public_key))
        }
        AuthMethod::PrivateKeyFileWithPolicy {
            key_file_path,
            key_pass,
            accepted_algorithms,
            allow_passphrase_prompt,
            use_keychain,
            security_key_provider,
            mut add_keys_to_agent,
            public_key,
        } => {
            if let Some(public_key) = &public_key {
                ensure_usable(session, public_key)?;
                if let Some(result) = authenticate_with_agent_copy(
                    handle,
                    username,
                    public_key,
                    None,
                    &accepted_algorithms,
                    &mut add_keys_to_agent,
                    session,
                )
                .await
                {
                    return result;
                }
            }
            let preopened_provider = super::security_key_signer::preflight_security_key_file(
                security_key_provider.as_deref(),
                &key_file_path,
            )
            .await?;
            let key = load_policy_private_key(
                || handle.is_closed(),
                &key_file_path,
                key_pass,
                allow_passphrase_prompt,
                use_keychain,
            )
            .await?;
            // The public half may only be known now, for example for an
            // encrypted PEM key without a `.pub` file.
            ensure_usable(session, key.public_key().key_data())?;
            authenticate_private_key_with_policy(
                handle,
                username,
                key,
                &key_file_path,
                &accepted_algorithms,
                SecurityKeySource {
                    setting: security_key_provider.as_deref(),
                    preopened: preopened_provider,
                },
                allow_passphrase_prompt,
                add_keys_to_agent,
                session,
            )
            .await
        }
        AuthMethod::OpenSshCertificateFile {
            key_file_path,
            certificate_file_path,
            key_pass,
            accepted_algorithms,
            allow_passphrase_prompt,
            use_keychain,
            security_key_provider,
            add_keys_to_agent,
        } => {
            authenticate_certificate_file(
                handle,
                username,
                key_file_path,
                certificate_file_path,
                key_pass,
                accepted_algorithms,
                allow_passphrase_prompt,
                use_keychain,
                security_key_provider,
                add_keys_to_agent,
                session,
            )
            .await
        }
        AuthMethod::PasswordPrompt { attempts, host } => {
            authenticate_password_prompt(handle, username, &host, attempts, session).await
        }
        AuthMethod::KeyboardInteractivePrompt { attempts, host } => {
            authenticate_by_asking(handle, username, &host, attempts, session).await
        }
        AuthMethod::Methods(_) => Err(super::Error::AuthenticationPolicy(
            "nested authentication plans are not supported".to_string(),
        )),
        AuthMethod::Skipped { reason, .. } => {
            Err(super::Error::AuthenticationPolicy(reason.to_string()))
        }
        AuthMethod::KeyFiles(_) => Err(super::Error::AuthenticationPolicy(
            "a note about files is no method".to_string(),
        )),
        #[cfg(not(target_os = "windows"))]
        AuthMethod::PublicKeyFile { key_file_path } => {
            let cpubk =
                russh::keys::load_public_key(&key_file_path).map_err(super::Error::KeyInvalid)?;
            ensure_usable(session, cpubk.key_data())?;
            let mut agent = connect_bound_agent(handle, &mut session.agent).await?;
            let mut auth_identity_found = false;
            for identity in agent
                .request_identities()
                .await
                .map_err(super::Error::KeyInvalid)?
            {
                if *identity.public_key() == cpubk {
                    auth_identity_found = true;
                    break;
                }
            }

            if !auth_identity_found {
                return Err(super::Error::agent_lacks(&key_file_path));
            }

            let mut signer = BoundedAgentSigner {
                signer: &mut agent,
                action: "sign public key",
            };
            let hash = signature_hash(handle, &cpubk.algorithm()).await?;
            let result = answer(handle.authenticate_publickey_with(
                username,
                cpubk.clone(),
                hash,
                &mut signer,
            ))
            .await
            .inspect_err(|error| note_declined(&mut session.agent, cpubk.key_data(), error))?;
            Ok(session.record_key(result, cpubk.key_data()))
        }
        #[cfg(not(target_os = "windows"))]
        AuthMethod::Agent => {
            let mut agent = connect_bound_agent(handle, &mut session.agent).await?;

            let identities = agent
                .request_identities()
                .await
                .map_err(|_| super::Error::AgentRequestIdentitiesFailed)?;

            if identities.is_empty() {
                return Err(super::Error::AgentNoIdentities);
            }

            let mut last_answer = None;
            let mut small_keys = SmallAgentKeys::of(identities.len());
            for identity in identities {
                let public_key = identity.public_key().into_owned();
                match ensure_usable(session, public_key.key_data()) {
                    Ok(()) => {}
                    Err(error @ super::Error::RsaKeyTooSmall { .. }) => {
                        small_keys.note(session, error);
                        continue;
                    }
                    Err(_) => continue,
                }
                let mut signer = BoundedAgentSigner {
                    signer: &mut agent,
                    action: "sign public key",
                };
                let hash = signature_hash(handle, &public_key.algorithm()).await?;
                let result = answer(handle.authenticate_publickey_with(
                    username,
                    public_key.clone(),
                    hash,
                    &mut signer,
                ))
                .await
                .inspect_err(|error| {
                    note_declined(&mut session.agent, public_key.key_data(), error)
                });

                match result {
                    Ok(result) => match session.record_key(result, public_key.key_data()) {
                        AttemptOutcome::Rejected { remaining, .. } => last_answer = Some(remaining),
                        outcome => return Ok(outcome),
                    },
                    // A late reply would be taken for the one to the next key.
                    Err(error @ super::Error::AgentSignerTimeout { .. }) => return Err(error),
                    Err(_) => {}
                }
            }

            let reason = small_keys.reason();
            match last_answer {
                Some(remaining) => Ok(AttemptOutcome::Rejected { remaining, reason }),
                None => Err(reason),
            }
        }
        #[cfg(not(target_os = "windows"))]
        AuthMethod::AgentPublicKeyFile {
            key_file_path,
            accepted_algorithms,
        } => {
            authenticate_agent_public_key_file(
                handle,
                username,
                key_file_path,
                &accepted_algorithms,
                session,
            )
            .await
        }
        #[cfg(not(target_os = "windows"))]
        AuthMethod::AgentWithPolicy {
            accepted_algorithms,
        } => authenticate_agent_with_policy(handle, username, &accepted_algorithms, session).await,
        #[cfg(not(target_os = "windows"))]
        AuthMethod::AgentCertificateFile {
            certificate_file_path,
            accepted_algorithms,
        } => {
            authenticate_agent_certificate_file(
                handle,
                username,
                certificate_file_path,
                &accepted_algorithms,
                session,
            )
            .await
        }
        AuthMethod::KeyboardInteractive(mut kbd) => {
            let mut res =
                answer(handle.authenticate_keyboard_interactive_start(username, kbd.submethods))
                    .await?;
            let mut limit = RoundLimit::default();
            let result = loop {
                let prompts = match res {
                    KeyboardInteractiveAuthResponse::Success => break AuthResult::Success,
                    KeyboardInteractiveAuthResponse::Failure {
                        remaining_methods,
                        partial_success,
                    } => break failure(remaining_methods, partial_success),
                    KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => prompts,
                };
                limit.admit(prompts.len())?;

                let mut responses = vec![];
                for prompt in prompts {
                    let Some(pos) = kbd
                        .responses
                        .iter()
                        .position(|pr| pr.matches(&prompt.prompt))
                    else {
                        return Err(super::Error::KeyboardInteractiveNoResponseForPrompt(
                            prompt.prompt,
                        ));
                    };
                    let pr = kbd.responses.remove(pos);
                    responses.push(pr.response.to_string());
                }

                res = answer(handle.authenticate_keyboard_interactive_respond(responses)).await?;
            };
            Ok(session.record(result, super::Error::KeyboardInteractiveAuthFailed))
        }
    }
}

#[cfg(test)]
mod policy_execution_tests {
    use super::*;
    use russh::keys::ssh_key::{Algorithm, LineEnding};
    use russh::server::{Auth, Session};
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use tokio::sync::Mutex;

    struct ScriptedAuthServer {
        attempts: Arc<Mutex<Vec<String>>>,
        key_names: HashMap<russh::keys::ssh_key::public::KeyData, String>,
        accepted_key: Option<String>,
        accepted_certificate: Option<String>,
    }

    impl russh::server::Handler for ScriptedAuthServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            _user: &str,
            _password: &str,
        ) -> Result<Auth, Self::Error> {
            self.attempts.lock().await.push("password".to_string());
            Ok(Auth::reject())
        }

        async fn auth_publickey_offered(
            &mut self,
            _user: &str,
            _offer: russh::server::PublicKeyOffer<'_>,
        ) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn auth_publickey(
            &mut self,
            _user: &str,
            key: russh::server::VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            let name = self
                .key_names
                .get(key.public_key.key_data())
                .cloned()
                .unwrap_or_else(|| "unknown-key".to_string());
            self.attempts.lock().await.push(name.clone());
            if self.accepted_key.as_ref() == Some(&name) {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn auth_openssh_certificate(
            &mut self,
            _user: &str,
            certificate: &russh::keys::ssh_key::Certificate,
        ) -> Result<Auth, Self::Error> {
            let key_id = certificate.key_id().to_string();
            self.attempts.lock().await.push(format!("cert:{key_id}"));
            if self.accepted_certificate.as_ref() == Some(&key_id) {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            channel: russh::Channel<russh::server::Msg>,
            _reply: russh::server::ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            drop(channel);
            Ok(())
        }
    }

    async fn start_server(server: ScriptedAuthServer) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        start_server_with(server, russh::server::Config::default()).await
    }

    async fn start_server_with(
        server: impl russh::server::Handler + Send + 'static,
        mut config: russh::server::Config,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        config.auth_rejection_time = std::time::Duration::ZERO;
        config.auth_rejection_time_initial = Some(std::time::Duration::ZERO);
        config.inactivity_timeout = None;
        config
            .keys
            .push(russh::keys::PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap());
        let config = Arc::new(config);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = russh::server::run_stream(config, socket, server).await;
        });
        (address, task)
    }

    async fn connect(address: SocketAddr) -> Handle<super::super::ClientHandler> {
        let handler = super::super::ClientHandler::new(
            "127.0.0.1".to_string(),
            address,
            ServerCheckMethod::NoCheck,
        );
        russh::client::connect(Arc::new(russh::client::Config::default()), address, handler)
            .await
            .unwrap()
    }

    fn write_key(path: &std::path::Path) -> russh::keys::PrivateKey {
        let key = russh::keys::PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        crate::test_helpers::write_private(
            path,
            key.to_openssh(LineEnding::LF).unwrap().as_bytes(),
        );
        key
    }

    /// Never answers the last message of a login.
    struct UndecidedServer;

    impl russh::server::Handler for UndecidedServer {
        type Error = russh::Error;

        async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
            std::future::pending().await
        }

        async fn auth_publickey(
            &mut self,
            _: &str,
            _: russh::server::VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            std::future::pending().await
        }

        async fn auth_keyboard_interactive<'a>(
            &'a mut self,
            _: &str,
            _: &str,
            response: Option<russh::server::Response<'a>>,
        ) -> Result<Auth, Self::Error> {
            if response.is_some() {
                std::future::pending().await
            }
            Ok(Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![].into(),
            })
        }
    }

    #[tokio::test]
    async fn a_server_cannot_draw_out_a_login_for_ever() {
        const LONG: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);
        let directory = tempfile::TempDir::new().unwrap();
        let path = directory.path().join("key");
        write_key(&path);
        for method in [
            AuthMethod::with_password("password"),
            AuthMethod::with_key_file(&path, None),
            AuthMethod::with_key_file_policy(&path, None, vec!["ssh-ed25519".into()]),
            AuthMethod::with_keyboard_interactive(super::super::AuthKeyboardInteractive::new()),
        ] {
            let (address, task) = start_server_with(UndecidedServer, Default::default()).await;
            let mut handle = connect(address).await;
            let label = method.label();
            tokio::time::pause();
            let user = "user".to_string();
            let agent = IdentityAgent::default();
            let login = authenticate(
                &mut handle,
                &user,
                method,
                Default::default(),
                false,
                0,
                &agent,
            );
            let result = tokio::time::timeout(LONG, login).await;
            tokio::time::resume();
            assert!(result.unwrap_or_else(|_| panic!("{label} waits")).is_err());
            task.abort();
        }
    }

    #[tokio::test]
    async fn scripted_server_observes_exact_method_and_key_order() {
        let directory = tempfile::TempDir::new().unwrap();
        let first_path = directory.path().join("first-key");
        let second_path = directory.path().join("second-key");
        let first = write_key(&first_path);
        let second = write_key(&second_path);
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let key_names = HashMap::from([
            (
                first.public_key().key_data().clone(),
                "first-key".to_string(),
            ),
            (
                second.public_key().key_data().clone(),
                "second-key".to_string(),
            ),
        ]);
        let (address, task) = start_server(ScriptedAuthServer {
            attempts: Arc::clone(&attempts),
            key_names,
            accepted_key: Some("second-key".to_string()),
            accepted_certificate: None,
        })
        .await;
        let mut handle = connect(address).await;
        let methods = AuthMethod::with_methods(vec![
            AuthMethod::with_password("wrong"),
            AuthMethod::with_key_file_policy(&first_path, None, vec!["ssh-ed25519".into()]),
            AuthMethod::with_key_file_policy(&second_path, None, vec!["ssh-ed25519".into()]),
        ]);

        authenticate(
            &mut handle,
            &"user".to_string(),
            methods,
            ConnectionEnd::default(),
            false,
            0,
            &Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            attempts.lock().await.as_slice(),
            ["password", "first-key", "second-key"]
        );
        task.abort();
    }

    #[tokio::test]
    async fn scripted_server_accepts_matching_user_certificate() {
        let directory = tempfile::TempDir::new().unwrap();
        let key_path = directory.path().join("user-key");
        let certificate_path = directory.path().join("user-cert.pub");
        let subject = write_key(&key_path);
        let ca = russh::keys::PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let mut builder = russh::keys::ssh_key::certificate::Builder::new_with_random_nonce(
            &mut rand::rng(),
            subject.public_key(),
            0,
            u64::MAX,
        )
        .unwrap();
        builder.key_id("matching-user-cert").unwrap();
        builder
            .cert_type(russh::keys::ssh_key::certificate::CertType::User)
            .unwrap();
        builder.valid_principal("user").unwrap();
        crate::test_helpers::write_private(
            &certificate_path,
            builder.sign(&ca).unwrap().to_openssh().unwrap(),
        );

        let attempts = Arc::new(Mutex::new(Vec::new()));
        let (address, task) = start_server(ScriptedAuthServer {
            attempts: Arc::clone(&attempts),
            key_names: HashMap::new(),
            accepted_key: None,
            accepted_certificate: Some("matching-user-cert".to_string()),
        })
        .await;
        let mut handle = connect(address).await;
        let method = AuthMethod::with_certificate_file(
            key_path,
            certificate_path,
            None,
            vec!["ssh-ed25519-cert-v01@openssh.com".into()],
        );

        authenticate(
            &mut handle,
            &"user".to_string(),
            method,
            ConnectionEnd::default(),
            false,
            0,
            &Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            attempts.lock().await.as_slice(),
            ["cert:matching-user-cert"]
        );
        task.abort();
    }

    /// A security-key signing failure after the server accepted the key
    /// (device absent, PIN needed in BatchMode) must leave the transport
    /// usable, so the next identity authenticates on the same connection as
    /// it does after OpenSSH's `sign_and_send_pubkey` failure.
    #[tokio::test]
    async fn security_key_sign_failure_moves_on_to_the_next_identity() {
        use crate::ssh::security_key::{
            SecurityKeyError, SecurityKeyProvider, SkSignRequest, SkSignResponse,
        };
        use russh::keys::ssh_key::private::{KeypairData, SkEd25519 as SkEd25519Private};
        use russh::keys::ssh_key::public::{Ed25519PublicKey, SkEd25519 as SkEd25519Public};

        #[derive(Debug)]
        struct AbsentDevice(std::sync::atomic::AtomicUsize);
        impl SecurityKeyProvider for AbsentDevice {
            fn sign(
                &self,
                _: &SkSignRequest<'_>,
                _: Option<&str>,
            ) -> Result<SkSignResponse, SecurityKeyError> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err(SecurityKeyError::DeviceNotFound)
            }
            fn describe(&self) -> String {
                "absent".to_string()
            }
        }

        let sk_public = SkEd25519Public::new(Ed25519PublicKey([7u8; 32]), "ssh:");
        let sk_private = SkEd25519Private::new(sk_public, 0x01, vec![1, 2, 3]).unwrap();
        let sk_key =
            russh::keys::PrivateKey::new(KeypairData::SkEd25519(sk_private), "sk").unwrap();
        let directory = tempfile::TempDir::new().unwrap();
        let software_path = directory.path().join("software-key");
        let software = write_key(&software_path);
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let (address, task) = start_server(ScriptedAuthServer {
            attempts: Arc::clone(&attempts),
            key_names: HashMap::from([
                (sk_key.public_key().key_data().clone(), "sk-key".to_string()),
                (
                    software.public_key().key_data().clone(),
                    "software-key".to_string(),
                ),
            ]),
            accepted_key: Some("software-key".to_string()),
            accepted_certificate: None,
        })
        .await;
        let mut handle = connect(address).await;

        let provider = Arc::new(AbsentDevice(std::sync::atomic::AtomicUsize::new(0)));
        let identity = super::super::security_key_signer::SecurityKeyIdentity::from_private_key(
            &sk_key,
            std::path::Path::new("/id_ed25519_sk"),
        )
        .unwrap();
        let mut signer = super::super::security_key_signer::SecurityKeySigner::new(
            provider.clone(),
            identity,
            false,
        );
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let error = handle
                .authenticate_publickey_with("user", sk_key.public_key().clone(), None, &mut signer)
                .await
                .unwrap_err();
            assert!(is_retryable_rejection(&error), "{error:?}");
            assert!(error.to_string().contains("device not found"), "{error}");

            let methods =
                AuthMethod::with_key_file_policy(&software_path, None, vec!["ssh-ed25519".into()]);
            authenticate(
                &mut handle,
                &"user".to_string(),
                methods,
                ConnectionEnd::default(),
                false,
                0,
                &Default::default(),
            )
            .await
        })
        .await
        .expect("the transport must stay usable after a declined security-key signature");
        outcome.unwrap();
        assert_eq!(
            provider.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the server accepted the sk key, so the provider was asked to sign"
        );
        assert_eq!(attempts.lock().await.as_slice(), ["software-key"]);
        task.abort();
    }

    /// Read one framed agent request and answer it with `reply`.
    async fn answer_agent_frame(agent: &mut tokio::io::DuplexStream, reply: u8) -> Vec<u8> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut length = [0u8; 4];
        agent.read_exact(&mut length).await.unwrap();
        let mut frame = vec![0u8; u32::from_be_bytes(length) as usize];
        agent.read_exact(&mut frame).await.unwrap();
        agent.write_all(&[0, 0, 0, 1, reply]).await.unwrap();
        frame
    }

    fn read_string<'a>(frame: &mut &'a [u8]) -> &'a [u8] {
        let (length, rest) = frame.split_at(4);
        let (value, rest) = rest.split_at(u32::from_be_bytes(length.try_into().unwrap()) as usize);
        *frame = rest;
        value
    }

    /// Both binding modes send the initial host key, session ID, and server
    /// signature from the real key exchange, differing only in the final flag.
    #[tokio::test]
    async fn session_bind_carries_the_key_exchange_proof_in_both_modes() {
        const SSH_AGENTC_EXTENSION: u8 = 27;
        const SSH_AGENT_SUCCESS: u8 = 6;

        let (address, task) = start_server(ScriptedAuthServer {
            attempts: Arc::new(Mutex::new(Vec::new())),
            key_names: HashMap::new(),
            accepted_key: None,
            accepted_certificate: None,
        })
        .await;
        let handle = connect(address).await;
        let binding = handle
            .agent_session_binding()
            .expect("initial key exchange")
            .clone();

        for forwarding in [false, true] {
            let (client, mut agent) = tokio::io::duplex(4096);
            let mut client = russh::keys::agent::client::AgentClient::connect(client);
            let (result, frame) = tokio::join!(
                bind_agent_session(&mut client, Some(&binding), forwarding),
                answer_agent_frame(&mut agent, SSH_AGENT_SUCCESS)
            );
            result.unwrap();

            let (kind, mut body) = frame.split_first().unwrap();
            assert_eq!(*kind, SSH_AGENTC_EXTENSION);
            assert_eq!(read_string(&mut body), b"session-bind@openssh.com");
            assert_eq!(read_string(&mut body), binding.host_key());
            assert_eq!(read_string(&mut body), &binding.session_id()[..]);
            assert_eq!(read_string(&mut body), binding.signature());
            assert_eq!(body, [u8::from(forwarding)]);
        }
        task.abort();
    }

    /// An agent without the extension still serves unconstrained keys.
    #[tokio::test]
    async fn session_bind_refusal_is_not_fatal() {
        const SSH_AGENT_FAILURE: u8 = 5;

        let (address, task) = start_server(ScriptedAuthServer {
            attempts: Arc::new(Mutex::new(Vec::new())),
            key_names: HashMap::new(),
            accepted_key: None,
            accepted_certificate: None,
        })
        .await;
        let handle = connect(address).await;
        let (client, mut agent) = tokio::io::duplex(4096);
        let mut client = russh::keys::agent::client::AgentClient::connect(client);
        let (result, _) = tokio::join!(
            bind_agent_session(&mut client, handle.agent_session_binding(), false),
            answer_agent_frame(&mut agent, SSH_AGENT_FAILURE)
        );
        result.unwrap();
        task.abort();
    }

    /// A stalled agent must not hang authentication, and the caller must see
    /// the timeout because a late reply would desynchronize the connection.
    #[tokio::test(start_paused = true)]
    async fn session_bind_timeout_is_reported() {
        let (address, task) = start_server(ScriptedAuthServer {
            attempts: Arc::new(Mutex::new(Vec::new())),
            key_names: HashMap::new(),
            accepted_key: None,
            accepted_certificate: None,
        })
        .await;
        let handle = connect(address).await;
        let (client, _agent) = tokio::io::duplex(4096);
        let mut client = russh::keys::agent::client::AgentClient::connect(client);
        let error = bind_agent_session(&mut client, handle.agent_session_binding(), false)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            super::super::Error::AgentOperationTimeout {
                action: "bind session",
                ..
            }
        ));
        task.abort();
    }

    /// An encrypted `sk-*` identity without a usable provider is skipped from
    /// its public half, before any passphrase handling, as OpenSSH does.
    #[tokio::test]
    async fn security_key_identity_without_provider_is_skipped_before_decryption() {
        use russh::keys::ssh_key::private::{KeypairData, SkEd25519 as SkEd25519Private};
        use russh::keys::ssh_key::public::{Ed25519PublicKey, SkEd25519 as SkEd25519Public};

        let sk_public = SkEd25519Public::new(Ed25519PublicKey([3u8; 32]), "ssh:");
        let sk_private = SkEd25519Private::new(sk_public, 0x01, vec![9, 9]).unwrap();
        let encrypted = russh::keys::PrivateKey::new(KeypairData::SkEd25519(sk_private), "sk")
            .unwrap()
            .encrypt(&mut rand::rng(), "passphrase")
            .unwrap();
        let directory = tempfile::TempDir::new().unwrap();
        let path = directory.path().join("id_ed25519_sk");
        crate::test_helpers::write_private(
            &path,
            encrypted.to_openssh(LineEnding::LF).unwrap().as_bytes(),
        );

        let (address, task) = start_server(ScriptedAuthServer {
            attempts: Arc::new(Mutex::new(Vec::new())),
            key_names: HashMap::new(),
            accepted_key: None,
            accepted_certificate: None,
        })
        .await;
        let mut handle = connect(address).await;
        let method = AuthMethod::with_configured_key_file(
            &path,
            vec!["sk-ssh-ed25519@openssh.com".into()],
            false,
            false,
            Some("none".to_string()),
        );
        let error = authenticate_single(
            &mut handle,
            &"user".to_string(),
            method,
            &mut AuthSession::new(Arc::new(UserPrompter), 0, Default::default()),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, super::super::Error::SecurityKeyUnavailable { .. }),
            "{error:?}"
        );
        task.abort();
    }

    /// Also if the server does not say that it takes SHA-2, or says that it does
    /// not.
    #[tokio::test]
    async fn no_method_signs_with_sha1_by_itself() {
        use russh::keys::ssh_key::HashAlg;

        let rsa = |hash| Algorithm::Rsa { hash };
        for (announced, expected) in [
            (vec![], HashAlg::Sha512),
            (vec![rsa(None)], HashAlg::Sha512),
            (vec![rsa(None), rsa(Some(HashAlg::Sha256))], HashAlg::Sha256),
        ] {
            let mut config = russh::server::Config::default();
            config.preferred.key = [vec![Algorithm::Ed25519], announced].concat().into();
            let server = ScriptedAuthServer {
                attempts: Arc::default(),
                key_names: HashMap::new(),
                accepted_key: None,
                accepted_certificate: None,
            };
            let (address, task) = start_server_with(server, config).await;
            let mut handle = connect(address).await;
            let hash = signature_hash(&mut handle, &rsa(None)).await.unwrap();
            assert_eq!(hash, Some(expected));
            let hash = signature_hash(&mut handle, &Algorithm::Ed25519).await;
            assert_eq!(hash.unwrap(), None);
            task.abort();
        }
    }

    /// An agent with one key, which takes long to say that it cannot sign.
    #[cfg(unix)]
    fn start_slow_agent(
        socket: &std::path::Path,
        key: &russh::keys::PublicKey,
    ) -> tokio::task::JoinHandle<()> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let blob = key.to_bytes().unwrap();
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                while let Ok(length) = stream.read_u32().await {
                    let mut request = vec![0; length as usize];
                    stream.read_exact(&mut request).await.unwrap();
                    let mut reply = vec![5];
                    match request[0] {
                        // SSH_AGENTC_REQUEST_IDENTITIES
                        11 => {
                            reply = vec![12, 0, 0, 0, 1];
                            reply.extend((blob.len() as u32).to_be_bytes());
                            reply.extend(&blob);
                            reply.extend([0; 4]);
                        }
                        // SSH_AGENTC_SIGN_REQUEST
                        13 => tokio::time::sleep(std::time::Duration::from_millis(1200)).await,
                        _ => {}
                    }
                    stream.write_u32(reply.len() as u32).await.unwrap();
                    stream.write_all(&reply).await.unwrap();
                }
            }
        })
    }

    /// Every method that has a key checks its size before the server sees it.
    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial]
    async fn no_method_offers_a_small_key() {
        use russh::keys::ssh_key::private::{KeypairData, RsaKeypair};

        let directory = tempfile::TempDir::new().unwrap();
        let [socket, path, public_path] =
            ["agent", "key", "key.pub"].map(|name| directory.path().join(name));
        let pair = RsaKeypair::random(&mut rand::rng(), 1024).unwrap();
        let key = russh::keys::PrivateKey::new(KeypairData::Rsa(pair), "").unwrap();
        let private = key.to_openssh(LineEnding::LF).unwrap();
        crate::test_helpers::write_private(&path, private.as_bytes());
        std::fs::write(&public_path, key.public_key().to_openssh().unwrap()).unwrap();
        let agent = start_slow_agent(&socket, key.public_key());
        let _socket = crate::test_helpers::EnvGuard::set("SSH_AUTH_SOCK", &socket);
        for method in [
            AuthMethod::with_key(&private, None),
            AuthMethod::with_key_file(&path, None),
            AuthMethod::with_key_file_policy(&path, None, Vec::new()),
            AuthMethod::with_public_key_file(&public_path),
            AuthMethod::with_agent_public_key_file(&public_path, Vec::new()),
            AuthMethod::with_agent(),
            AuthMethod::with_agent_policy(Vec::new()),
        ] {
            let attempts = Arc::new(Mutex::new(Vec::new()));
            let (address, task) = start_server(ScriptedAuthServer {
                attempts: Arc::clone(&attempts),
                key_names: HashMap::new(),
                accepted_key: None,
                accepted_certificate: None,
            })
            .await;
            let mut handle = connect(address).await;
            let (user, end) = ("user".to_string(), ConnectionEnd::default());
            let error = authenticate(
                &mut handle,
                &user,
                method.clone(),
                end,
                false,
                2048,
                &Default::default(),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&error, super::super::Error::RsaKeyTooSmall { problem, .. }
                    if (problem.bits, problem.limit) == (1024, 2048)),
                "{method:?}: {error:?}"
            );
            assert!(attempts.lock().await.is_empty(), "{method:?}");
            task.abort();
        }
        agent.abort();
    }

    /// An agent that takes long has probably asked its user, and there is no
    /// second connection after a question.
    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial]
    async fn a_slow_agent_counts_as_a_question_with_every_agent_method() {
        use super::super::login_wait::{connect_again_once, has_asked};

        let directory = tempfile::TempDir::new().unwrap();
        let socket = directory.path().join("agent");
        let key = write_key(&directory.path().join("key"));
        let public_path = directory.path().join("key.pub");
        std::fs::write(&public_path, key.public_key().to_openssh().unwrap()).unwrap();
        let agent = start_slow_agent(&socket, key.public_key());
        let _socket = crate::test_helpers::EnvGuard::set("SSH_AUTH_SOCK", &socket);
        for method in [
            AuthMethod::with_agent(),
            AuthMethod::with_public_key_file(&public_path),
            AuthMethod::AgentWithPolicy {
                accepted_algorithms: Vec::new(),
            },
        ] {
            let (address, task) = start_server(ScriptedAuthServer {
                attempts: Arc::default(),
                key_names: HashMap::new(),
                accepted_key: None,
                accepted_certificate: None,
            })
            .await;
            let asked = connect_again_once("host", || async {
                let mut handle = connect(address).await;
                let (user, end) = ("user".to_string(), ConnectionEnd::default());
                let result = authenticate(
                    &mut handle,
                    &user,
                    method.clone(),
                    end,
                    false,
                    0,
                    &Default::default(),
                )
                .await;
                assert!(result.is_err());
                Ok::<_, super::super::Error>(has_asked())
            });
            assert!(asked.await.unwrap(), "{method:?}");
            task.abort();
        }
        agent.abort();
    }

    #[tokio::test]
    async fn unavailable_cli_identities_are_retryable_before_a_valid_key() {
        let directory = tempfile::TempDir::new().unwrap();
        let missing_path = directory.path().join("missing-key");
        let malformed_path = directory.path().join("malformed-key");
        let valid_path = directory.path().join("valid-key");
        crate::test_helpers::write_private(&malformed_path, "not an SSH private key");
        let valid = write_key(&valid_path);
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let (address, task) = start_server(ScriptedAuthServer {
            attempts: Arc::clone(&attempts),
            key_names: HashMap::from([(
                valid.public_key().key_data().clone(),
                "valid-key".to_string(),
            )]),
            accepted_key: Some("valid-key".to_string()),
            accepted_certificate: None,
        })
        .await;
        let mut handle = connect(address).await;
        let methods = AuthMethod::with_methods(vec![
            AuthMethod::with_configured_key_file(
                missing_path,
                vec!["ssh-ed25519".into()],
                false,
                false,
                None,
            ),
            AuthMethod::with_configured_key_file(
                malformed_path,
                vec!["ssh-ed25519".into()],
                false,
                false,
                None,
            ),
            AuthMethod::with_configured_key_file(
                valid_path,
                vec!["ssh-ed25519".into()],
                false,
                false,
                None,
            ),
        ]);

        authenticate(
            &mut handle,
            &"user".to_string(),
            methods,
            ConnectionEnd::default(),
            false,
            0,
            &Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(attempts.lock().await.as_slice(), ["valid-key"]);
        task.abort();
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn batch_mode_and_earlier_success_cause_zero_key_interactions() {
        KEY_USER_INTERACTION_COUNT.store(0, std::sync::atomic::Ordering::SeqCst);
        let directory = tempfile::TempDir::new().unwrap();
        let first_path = directory.path().join("first-key");
        let encrypted_path = directory.path().join("encrypted-key");
        let malformed_path = directory.path().join("malformed-key");
        let first = write_key(&first_path);
        let encrypted = russh::keys::PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .unwrap()
            .encrypt(&mut rand::rng(), "secret")
            .unwrap();
        crate::test_helpers::write_private(
            &encrypted_path,
            encrypted.to_openssh(LineEnding::LF).unwrap().as_bytes(),
        );

        crate::test_helpers::write_private(&malformed_path, "not an SSH private key");

        let attempts = Arc::new(Mutex::new(Vec::new()));
        let (address, task) = start_server(ScriptedAuthServer {
            attempts: Arc::clone(&attempts),
            key_names: HashMap::from([(
                first.public_key().key_data().clone(),
                "first-key".to_string(),
            )]),
            accepted_key: Some("first-key".to_string()),
            accepted_certificate: None,
        })
        .await;
        let mut handle = connect(address).await;
        let methods = AuthMethod::with_methods(vec![
            AuthMethod::with_configured_key_file(
                &first_path,
                vec!["ssh-ed25519".into()],
                true,
                false,
                None,
            ),
            AuthMethod::with_configured_key_file(
                &encrypted_path,
                vec!["ssh-ed25519".into()],
                true,
                false,
                None,
            ),
            AuthMethod::with_configured_key_file(
                &malformed_path,
                vec!["ssh-ed25519".into()],
                true,
                false,
                None,
            ),
        ]);
        authenticate(
            &mut handle,
            &"user".to_string(),
            methods,
            ConnectionEnd::default(),
            false,
            0,
            &Default::default(),
        )
        .await
        .unwrap();
        task.abort();

        let error = load_policy_private_key(|| false, &encrypted_path, None, false, true)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            super::super::Error::KeyPassphrasePromptDisabled { .. }
        ));
        assert_eq!(
            KEY_USER_INTERACTION_COUNT.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "BatchMode must skip Keychain and passphrase prompts, and a later key must stay lazy"
        );
    }

    #[tokio::test]
    async fn use_keychain_fallback_decrypts_before_storing() {
        let directory = tempfile::TempDir::new().unwrap();
        let key_path = directory.path().join("encrypted-key");
        let expected =
            russh::keys::PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let encrypted = expected
            .clone()
            .encrypt(&mut rand::rng(), "correct")
            .unwrap();
        crate::test_helpers::write_private(
            &key_path,
            encrypted.to_openssh(LineEnding::LF).unwrap().as_bytes(),
        );

        // cached, entered, storage failure, success, prompts, stores
        for (cached, entered, storage_fails, succeeds, prompts, stores) in [
            (Some("correct"), Some("unused"), false, true, 0, 0),
            (Some("stale"), Some("correct"), false, true, 1, 1),
            (None, Some("correct"), false, true, 1, 1),
            (Some("stale"), Some("wrong"), false, false, 1, 0),
            (None, Some("wrong"), false, false, 1, 0),
            (Some("stale"), None, false, false, 1, 0),
            (Some("stale"), Some("correct"), true, true, 1, 1),
        ] {
            let prompt_count = std::sync::atomic::AtomicUsize::new(0);
            let store_count = std::sync::atomic::AtomicUsize::new(0);
            let result = decrypt_with_passphrase_fallback(
                &key_path,
                cached.map(|value| Zeroizing::new(value.to_owned())),
                || async {
                    prompt_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    entered.map(|value| Zeroizing::new(value.to_owned())).ok_or(
                        super::super::Error::AuthenticationPromptTimeout {
                            prompt: "test prompt",
                            seconds: 30,
                        },
                    )
                },
                |value| {
                    store_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    assert_eq!(value.as_str(), "correct", "never persist invalid input");
                    async move {
                        if storage_fails {
                            Err(super::super::Error::AuthenticationPolicy(
                                "storage denied".into(),
                            ))
                        } else {
                            Ok(())
                        }
                    }
                },
            )
            .await;
            assert_eq!(
                result.is_ok(),
                succeeds,
                "cached={cached:?}, entered={entered:?}"
            );
            match result {
                Ok(key) => assert_eq!(key.public_key(), expected.public_key()),
                Err(super::super::Error::AuthenticationPromptTimeout { .. }) => {
                    assert!(entered.is_none());
                }
                Err(super::super::Error::KeyInvalid(_)) => assert_eq!(entered, Some("wrong")),
                Err(error) => panic!("unexpected failure: {error}"),
            }
            assert_eq!(
                prompt_count.load(std::sync::atomic::Ordering::SeqCst),
                prompts
            );
            assert_eq!(
                store_count.load(std::sync::atomic::Ordering::SeqCst),
                stores
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    #[serial_test::serial]
    async fn use_keychain_decrypts_an_encrypted_policy_key() {
        let directory = tempfile::TempDir::new().unwrap();
        let key_path = directory.path().join("encrypted-key");
        let expected =
            russh::keys::PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let encrypted = expected
            .clone()
            .encrypt(&mut rand::rng(), "keychain-test-passphrase")
            .unwrap();
        crate::test_helpers::write_private(
            &key_path,
            encrypted.to_openssh(LineEnding::LF).unwrap().as_bytes(),
        );

        if let Err(error) =
            crate::ssh::keychain_macos::store_passphrase(&key_path, "keychain-test-passphrase")
                .await
        {
            let message = format!("{error:#}");
            if message.contains("authorization was canceled")
                || message.contains("Keychain access is denied")
                || message.contains("Keychain is locked")
            {
                eprintln!("skipping Keychain-backed test: {message}");
                return;
            }
            panic!("failed to prepare Keychain-backed test: {message}");
        }

        let loaded = load_policy_private_key(|| false, &key_path, None, true, true).await;
        let cleanup = crate::ssh::keychain_macos::delete_passphrase(&key_path).await;
        let loaded = loaded.expect("UseKeychain should decrypt the configured key");
        cleanup.expect("test Keychain entry should be deleted");

        assert_eq!(loaded.public_key(), expected.public_key());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test(start_paused = true)]
    async fn keychain_prompts_have_a_typed_timeout_bound() {
        let error = bounded_auth_prompt("macOS Keychain retrieval", async {
            std::future::pending::<Result<(), super::super::Error>>().await
        })
        .await
        .unwrap_err();
        assert!(matches!(
            error,
            super::super::Error::AuthenticationPromptTimeout {
                prompt: "macOS Keychain retrieval",
                seconds: 30,
            }
        ));
    }

    #[test]
    fn identity_descriptions_escape_control_characters() {
        let path = "id\u{1b}[2J\n";
        for method in [
            AuthMethod::with_key_file(path, None),
            AuthMethod::with_certificate_file(path, path, None, Vec::new()),
            AuthMethod::with_agent_certificate_file(path, Vec::new()),
        ] {
            let description = method.identity_description().unwrap();
            assert!(!description.chars().any(char::is_control), "{method:?}");
        }
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test(start_paused = true)]
    async fn a_full_agent_queue_is_waited_for_and_is_not_a_missing_agent() {
        use std::io::ErrorKind;

        let failure = |kind: ErrorKind| russh::keys::Error::IO(kind.into());
        let mut attempts = 0;
        let connected = connect_when_accepting(|| {
            attempts += 1;
            std::future::ready(if attempts < 3 {
                Err(failure(ErrorKind::WouldBlock))
            } else {
                Ok(())
            })
        });
        assert!(connected.await.is_ok());

        let full = || std::future::ready(Err::<(), _>(failure(ErrorKind::WouldBlock)));
        let error = bounded_agent_setup_operation("connect", connect_when_accepting(full))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            super::super::Error::AgentOperationTimeout { .. }
        ));

        let refused = || std::future::ready(Err::<(), _>(failure(ErrorKind::ConnectionRefused)));
        assert!(matches!(
            connect_when_accepting(refused).await,
            Err(super::super::Error::AgentConnectionFailed)
        ));
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test(start_paused = true)]
    async fn agent_setup_operations_have_a_retryable_typed_timeout_bound() {
        let error = bounded_agent_setup_operation("request identities", async {
            std::future::pending::<Result<(), super::super::Error>>().await
        })
        .await
        .unwrap_err();

        assert!(matches!(
            &error,
            super::super::Error::AgentOperationTimeout {
                action: "request identities",
                seconds: 5,
            }
        ));
        assert!(is_retryable_rejection(&error));
        assert!(error.is_ssh_client_failure());
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test(start_paused = true)]
    async fn agent_signer_operations_have_a_retryable_typed_timeout_bound() {
        let error = bounded_agent_signer_operation("sign certificate", async {
            std::future::pending::<Result<(), super::super::Error>>().await
        })
        .await
        .unwrap_err();

        assert!(matches!(
            &error,
            super::super::Error::AgentSignerTimeout {
                action: "sign certificate",
                seconds: 30,
            }
        ));
        assert!(is_retryable_rejection(&error));
        assert!(error.is_ssh_client_failure());
    }

    #[test]
    fn rsa_public_key_and_certificate_hashes_preserve_policy_order() {
        let rsa = Algorithm::Rsa { hash: None };
        let defaults = super::super::algorithms::default_pubkey_algorithms();
        let default_hashes = policy_hashes(&rsa, &defaults);
        assert!(default_hashes.contains(&Some(russh::keys::ssh_key::HashAlg::Sha512)));
        assert!(default_hashes.contains(&Some(russh::keys::ssh_key::HashAlg::Sha256)));
        assert!(!default_hashes.contains(&None));

        let sha1_opt_in =
            super::super::algorithms::resolve_pubkey_algorithms(&["+ssh-rsa".to_string()]).unwrap();
        assert!(policy_hashes(&rsa, &sha1_opt_in).contains(&None));
        assert_eq!(
            policy_hashes(&rsa, &["rsa-sha2-256".into(), "rsa-sha2-512".into()]),
            [
                Some(russh::keys::ssh_key::HashAlg::Sha256),
                Some(russh::keys::ssh_key::HashAlg::Sha512)
            ]
        );
        assert_eq!(
            certificate_policy_hashes(
                &rsa,
                &[
                    "rsa-sha2-256-cert-v01@openssh.com".into(),
                    "rsa-sha2-512-cert-v01@openssh.com".into(),
                ]
            ),
            [
                Some(russh::keys::ssh_key::HashAlg::Sha256),
                Some(russh::keys::ssh_key::HashAlg::Sha512)
            ]
        );
        let cert_sha1_opt_in = super::super::algorithms::resolve_pubkey_algorithms(&[
            "+ssh-rsa-cert-v01@openssh.com".to_string(),
        ])
        .unwrap();
        assert!(certificate_policy_hashes(&rsa, &cert_sha1_opt_in).contains(&None));
        assert!(!public_key_allowed(&rsa, &["ssh-ed25519".into()]));
    }

    #[test]
    fn legacy_openssh_mldsa_key_names_are_recognized() {
        use russh::keys::ssh_key::{Algorithm, AlgorithmName};
        let legacy =
            Algorithm::Other(AlgorithmName::new("ssh-mldsa44-ed25519@openssh.com").unwrap());
        assert_eq!(
            legacy_mldsa_key_name(&legacy),
            Some("ssh-mldsa44-ed25519@openssh.com")
        );
        assert_eq!(legacy_mldsa_key_name(&Algorithm::MlDsa44Ed25519), None);
        let unrelated = Algorithm::Other(AlgorithmName::new("ssh-foo@example.com").unwrap());
        assert_eq!(legacy_mldsa_key_name(&unrelated), None);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn prompt_mutex_serializes_only_actual_user_interactions() {
        let directory = tempfile::TempDir::new().unwrap();
        let plain_path = directory.path().join("plain-key");
        write_key(&plain_path);

        let guard = super::super::login_prompt::lock_auth_prompt().await;
        let loaded = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            load_policy_private_key(|| false, &plain_path, None, true, false),
        )
        .await
        .expect("unencrypted key loading must not wait for the prompt mutex");
        assert!(loaded.is_ok());
        drop(guard);

        let first = super::super::login_prompt::lock_auth_prompt().await;
        let second = super::super::login_prompt::lock_auth_prompt();
        tokio::pin!(second);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), &mut second)
                .await
                .is_err(),
            "a second interactive prompt must wait for the first"
        );
        drop(first);
        second.await;
    }

    #[test]
    fn local_rsa_signer_emits_the_selected_wire_signature_algorithm() {
        let directory = tempfile::TempDir::new().unwrap();
        let key_path = directory.path().join("rsa-key");
        crate::keygen::generate_rsa(&key_path, 2048, None).unwrap();
        let key = Arc::new(russh::keys::load_secret_key(&key_path, None).unwrap());
        for hash in [
            Some(russh::keys::ssh_key::HashAlg::Sha512),
            Some(russh::keys::ssh_key::HashAlg::Sha256),
            None,
        ] {
            let encoded = sign_local_private_key(Arc::clone(&key), hash, b"authenticate").unwrap();
            // try_from rejects trailing bytes, so this also checks the blob is fully consumed.
            let signature = russh::keys::ssh_key::Signature::try_from(encoded.as_slice()).unwrap();
            assert_eq!(signature.algorithm(), Algorithm::Rsa { hash });
        }
    }

    #[test]
    fn authentication_error_retryability_tracks_the_wire_state() {
        assert!(is_retryable_rejection(
            &super::super::Error::AgentOperationTimeout {
                action: "request identities",
                seconds: 5,
            }
        ));
        assert!(is_retryable_rejection(
            &super::super::Error::AgentSignerTimeout {
                action: "sign public key",
                seconds: 5,
            }
        ));
        assert!(is_retryable_rejection(
            &super::super::Error::AgentAuthError(russh::AgentAuthError::Key(
                russh::keys::Error::AgentFailure,
            ))
        ));
        assert!(!is_retryable_rejection(
            &super::super::Error::AgentAuthError(russh::AgentAuthError::Send(russh::SendError {},))
        ));
        assert!(is_retryable_rejection(&super::super::Error::KeyInvalid(
            russh::keys::Error::KeyIsCorrupt
        )));
        assert!(is_retryable_rejection(
            &super::super::Error::LocalSignerFailed {
                source: russh::keys::Error::KeyIsCorrupt,
            }
        ));
    }

    #[test]
    fn local_certificate_signer_wraps_post_request_failures_as_retryable() {
        let error = complete_local_signature(
            b"signed-userauth-request".to_vec(),
            Err(russh::keys::Error::KeyIsCorrupt),
        )
        .unwrap_err();

        assert!(is_retryable_rejection(&error));
        assert!(error.is_ssh_client_failure());
        assert!(matches!(
            error,
            super::super::Error::LocalSignerFailed {
                source: russh::keys::Error::KeyIsCorrupt,
            }
        ));
    }

    #[tokio::test]
    async fn exhausted_plan_diagnostic_preserves_unavailable_identity_paths() {
        let directory = tempfile::TempDir::new().unwrap();
        let missing_path = directory.path().join("missing-key");
        let rejected_path = directory.path().join("rejected-key");
        let rejected = write_key(&rejected_path);
        let (address, task) = start_server(ScriptedAuthServer {
            attempts: Arc::new(Mutex::new(Vec::new())),
            key_names: HashMap::from([(
                rejected.public_key().key_data().clone(),
                "rejected-key".to_string(),
            )]),
            accepted_key: None,
            accepted_certificate: None,
        })
        .await;
        let mut handle = connect(address).await;
        let methods = AuthMethod::with_methods(vec![
            AuthMethod::with_configured_key_file(
                &missing_path,
                vec!["ssh-ed25519".into()],
                false,
                false,
                None,
            ),
            AuthMethod::with_configured_key_file(
                &rejected_path,
                vec!["ssh-ed25519".into()],
                false,
                false,
                None,
            ),
        ]);

        let error = authenticate(
            &mut handle,
            &"user".to_string(),
            methods,
            ConnectionEnd::default(),
            false,
            0,
            &Default::default(),
        )
        .await
        .unwrap_err();
        let rendered = error.to_string();
        assert!(rendered.contains(&missing_path.display().to_string()));
        assert!(rendered.contains(&rejected_path.display().to_string()));
        task.abort();
    }
}
