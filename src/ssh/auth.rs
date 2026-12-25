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

//! Centralized authentication logic for SSH connections.
//!
//! This module consolidates all authentication-related functionality to eliminate
//! duplication across the codebase and provide a single source of truth for
//! authentication method determination.
//!
//! # Security Considerations
//! - All credential data is protected using `Zeroizing` to ensure secure memory cleanup
//! - File paths are validated to prevent path traversal attacks
//! - Authentication attempts use constant-time operations where possible
//! - Error messages do not leak sensitive information

use anyhow::Result;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

use super::private_key;
use super::tokio_client::authentication::{KeyFiles, UnusedDefaults};
use super::tokio_client::{AuthMethod, Error as SshError, SshAuthenticationPolicy};
use crate::security::Password;
use crate::ssh::ssh_config::diagnostic::escape_path;
use crate::ssh::ssh_config::{IdentityAgent, system_message};
use crate::utils::diagnostics::{log_warning_once, write_warning_line_once};

/// Maximum username length to prevent DoS attacks
const MAX_USERNAME_LENGTH: usize = 256;

/// Maximum hostname length per RFC 1035
const MAX_HOSTNAME_LENGTH: usize = 253;

/// The keys in `~/.ssh` that are tried without a setting, in this order, which is that
/// of OpenSSH. It has no `id_dsa` any more.
///
/// OpenSSH also tries the FIDO `*_sk` defaults; they are skipped before any prompt
/// when no SecurityKeyProvider is usable.
pub(crate) const DEFAULT_KEY_FILES: [&str; 7] = [
    "id_rsa",
    "id_ecdsa",
    "id_ecdsa_sk",
    "id_ed25519",
    "id_ed25519_sk",
    "id_mldsa44_ed25519",
    "id_dsa",
];

struct PreparedIdentity {
    path: PathBuf,
    agent_public_path: Option<PathBuf>,
    algorithm: Option<russh::keys::ssh_key::Algorithm>,
    public_key: Option<russh::keys::ssh_key::public::KeyData>,
}

/// Where the name of a key file is from.
enum NamedFile<'a> {
    /// `-i`
    Option(&'a PathBuf),
    /// The configuration file of bssh, or the caller.
    KeyPath(&'a Path),
    /// `IdentityFile`, with its place in the policy.
    Config((usize, &'a PathBuf)),
}

/// Context for determining SSH authentication method.
///
/// This structure encapsulates all parameters needed to determine the appropriate
/// authentication method for an SSH connection.
///
/// # Security
/// - Usernames and hostnames are validated to prevent injection attacks
/// - File paths are canonicalized to prevent path traversal
/// - All sensitive data uses `Zeroizing` for secure cleanup
#[derive(Debug, Clone)]
pub struct AuthContext {
    /// Optional path to SSH key file (validated and canonicalized)
    pub key_path: Option<PathBuf>,
    /// Whether to use SSH agent for authentication
    pub use_agent: bool,
    /// Whether to use password authentication
    pub use_password: bool,
    /// Whether to allow automatic password fallback (for interactive mode)
    pub allow_password_fallback: bool,
    /// Whether to use macOS Keychain for passphrase storage/retrieval (macOS only)
    #[cfg(target_os = "macos")]
    pub use_keychain: bool,
    /// Username for authentication prompts (validated)
    pub username: String,
    /// Host for authentication prompts (validated)
    pub host: String,
    /// Pre-collected SSH password shared across all per-node connection tasks.
    ///
    /// When set, `password_auth()` consumes this value instead of prompting,
    /// so the user is asked exactly once per command (in the dispatcher) and
    /// the same password is reused for every node and for the password
    /// fallback path. Wrapped in `Arc` so cloning the context across tasks
    /// does not duplicate the underlying secret.
    pub password: Option<Arc<Password>>,
    /// Resolved ssh_config authentication policy for this destination.
    pub policy: SshAuthenticationPolicy,
    /// The keys of the command line and of `key_path` are the ones of the destination.
    is_jump_host: bool,
    /// `key_path` is the key of this jump host, though.
    has_own_key: bool,
    /// Test seam for whether the user can be asked; production leaves this unset.
    prompt_available: Option<bool>,
}

impl AuthContext {
    /// Create a new authentication context with validation.
    ///
    /// # Errors
    /// Returns an error if username or hostname are invalid
    pub fn new(username: String, host: String) -> Result<Self> {
        // Validate username to prevent injection attacks
        if username.is_empty() {
            anyhow::bail!("Username cannot be empty");
        }
        if username.len() > MAX_USERNAME_LENGTH {
            anyhow::bail!("Username too long (max {MAX_USERNAME_LENGTH} characters)");
        }
        if username.contains(['/', '\0', '\n', '\r']) {
            anyhow::bail!("Username contains invalid characters");
        }

        // Validate hostname
        if host.is_empty() {
            anyhow::bail!("Hostname cannot be empty");
        }
        if host.len() > MAX_HOSTNAME_LENGTH {
            anyhow::bail!("Hostname too long (max {MAX_HOSTNAME_LENGTH} characters)");
        }
        if host.contains(['\0', '\n', '\r']) {
            anyhow::bail!("Hostname contains invalid characters");
        }

        Ok(Self {
            key_path: None,
            use_agent: false,
            use_password: false,
            allow_password_fallback: false,
            #[cfg(target_os = "macos")]
            use_keychain: false,
            username,
            host,
            password: None,
            policy: SshAuthenticationPolicy::default(),
            is_jump_host: false,
            has_own_key: false,
            prompt_available: None,
        })
    }

    /// Set the preferred SSH key path without touching the filesystem.
    ///
    /// Loading, canonicalization, and validation are intentionally deferred to
    /// the ordered authentication attempt so an unavailable `-i` entry cannot
    /// prevent a later identity, agent, or password method from succeeding.
    pub fn with_key_path(mut self, key_path: Option<PathBuf>) -> Result<Self> {
        self.key_path = key_path;
        Ok(self)
    }

    /// This is for a jump host, which also gets the keys of the destination. If
    /// `has_own_key`, the key path is not one of them.
    pub fn for_jump_host(mut self, has_own_key: bool) -> Self {
        self.is_jump_host = true;
        self.has_own_key = has_own_key;
        self
    }

    /// Enable SSH agent authentication.
    pub fn with_agent(mut self, use_agent: bool) -> Self {
        self.use_agent = use_agent;
        self
    }

    /// Enable password authentication.
    pub fn with_password(mut self, use_password: bool) -> Self {
        self.use_password = use_password;
        self
    }

    /// Enable automatic password fallback (for interactive mode).
    ///
    /// When enabled, password authentication will be attempted automatically
    /// after SSH key authentication fails, matching OpenSSH behavior.
    pub fn with_password_fallback(mut self, allow: bool) -> Self {
        self.allow_password_fallback = allow;
        self
    }

    /// Enable macOS Keychain integration for passphrase storage/retrieval.
    ///
    /// This method is only available on macOS.
    #[cfg(target_os = "macos")]
    pub fn with_keychain(mut self, use_keychain: bool) -> Self {
        self.use_keychain = use_keychain;
        self
    }

    /// Provide a pre-collected SSH password.
    ///
    /// Used by callers (the dispatcher) that prompt for the password once,
    /// up-front, before fanning out parallel SSH connections. When set,
    /// `password_auth()` consumes this value instead of prompting interactively.
    ///
    /// The password is shared via `Arc`, so cloning this context (e.g.,
    /// per-node) does not duplicate the underlying secret material.
    pub fn with_pre_collected_password(mut self, password: Option<Arc<Password>>) -> Self {
        self.password = password;
        self
    }

    /// Apply the concrete host's resolved ssh_config authentication policy.
    pub fn with_policy(mut self, policy: SshAuthenticationPolicy) -> Self {
        self.policy = policy;
        self
    }

    #[cfg(test)]
    fn with_prompt_available(mut self, available: bool) -> Self {
        self.prompt_available = Some(available);
        self
    }

    /// Determine the appropriate authentication method based on the context.
    ///
    /// The plan follows `PreferredAuthentications`, by default:
    /// 1. Public keys: each `CertificateFile`, the SSH agent, the specified and
    ///    configured key files, or the default key files (~/.ssh/id_rsa, etc.) if none
    ///    is named. During the login, the files whose key the agent holds move before
    ///    its other keys
    /// 2. Keyboard-interactive prompts
    /// 3. Password
    ///
    /// Prompting requires a terminal or an `SSH_ASKPASS` program and is disabled
    /// by `BatchMode`. If there is neither, the plan ends with
    /// [`AuthMethod::Skipped`]. With `--password`, the password is tried before
    /// keyboard-interactive regardless of the preferred order.
    ///
    /// # Security
    /// - All file operations use canonical paths
    /// - Authentication timing is normalized to prevent timing attacks
    /// - Credentials are securely zeroized after use
    /// - Passwords are only asked for on a terminal or by an `SSH_ASKPASS` program
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - No authentication method is available (non-interactive environment)
    /// - SSH key file cannot be read or is invalid
    /// - Password/passphrase prompt fails or times out
    /// - SSH agent is requested but not available (Windows)
    pub async fn determine_method(&self) -> Result<AuthMethod> {
        // Use async operations to prevent timing attacks
        let start_time = std::time::Instant::now();

        let result = self.determine_method_internal().await;

        // Normalize timing to prevent timing attacks
        let elapsed = start_time.elapsed();
        if elapsed < Duration::from_millis(50) {
            tokio::time::sleep(Duration::from_millis(50) - elapsed).await;
        }

        result
    }

    /// Why the password cannot be used, for the error of a login that has nothing to
    /// try.
    fn password_status(&self) -> &'static str {
        if self.policy.batch_mode {
            "disabled by BatchMode"
        } else if !self.policy.password_authentication {
            "disabled by PasswordAuthentication"
        } else {
            "not available, because nobody can be asked"
        }
    }

    fn nothing_to_offer(&self, key_files: KeyFiles) -> SshError {
        let agent_status = if !self.policy.method_enabled("publickey") {
            "not used either".to_string()
        } else if let Some(problem) = self.policy.identity_agent.problem() {
            problem
        } else {
            "may only be used for the named keys, because of IdentitiesOnly".to_string()
        };
        let error = SshError::NothingToOffer {
            key_status: key_files.problem.unwrap_or_default(),
            agent_status,
            password_status: key_files.password_status,
        };
        match key_files.unused_defaults {
            Some(unused) => error.with_unused_defaults(unused),
            None => error,
        }
    }

    /// Whether there may be an agent.
    fn has_agent(&self) -> bool {
        let agent = &self.policy.identity_agent;
        !cfg!(target_os = "windows")
            && (agent.socket().is_some()
                || (self.use_agent && *agent == IdentityAgent::Environment))
    }

    async fn determine_method_internal(&self) -> Result<AuthMethod> {
        let (publickey_methods, key_files) = if self.policy.method_enabled("publickey") {
            self.publickey_methods().await?
        } else {
            let problem = "not used, because PubkeyAuthentication or PreferredAuthentications excludes publickey";
            let files = KeyFiles {
                problem: Some(problem.to_string()),
                password_status: self.password_status(),
                ..Default::default()
            };
            (Vec::new(), files)
        };
        let password_method = if self.policy.method_enabled("password") {
            self.password_method().await?
        } else {
            None
        };

        let keyboard_interactive_method = self.keyboard_interactive_method();

        let mut methods = Vec::new();
        let mut publickey_added = false;
        let mut keyboard_interactive_added = false;
        let mut password_added = false;
        for preferred in &self.policy.preferred_authentications {
            match preferred.to_ascii_lowercase().as_str() {
                "publickey" if !publickey_added => {
                    methods.extend(publickey_methods.iter().cloned());
                    publickey_added = true;
                }
                "keyboard-interactive" if !keyboard_interactive_added => {
                    // The server words these prompts, so a password given with
                    // `--password` is never sent as an answer. It is tried
                    // first instead, before the user is asked for anything.
                    if self.use_password && !password_added {
                        methods.extend(password_method.iter().cloned());
                        password_added = true;
                    }
                    methods.extend(keyboard_interactive_method.iter().cloned());
                    keyboard_interactive_added = true;
                }
                "password" if !password_added => {
                    methods.extend(password_method.iter().cloned());
                    password_added = true;
                }
                _ => {}
            }
        }

        let skipped = self.skipped_methods(password_method.is_some());
        if let Some((methods, reason)) = &skipped {
            tracing::info!(
                "Skipping {}, because nobody can be asked: {reason}",
                methods.join(" and ")
            );
        }

        if methods.is_empty() {
            let error = self.nothing_to_offer(key_files);
            return Err(anyhow::Error::new(match skipped {
                Some((methods, reason)) => SshError::with_skipped(error, &methods, reason),
                None => error,
            }));
        }
        if let Some((names, reason)) = skipped {
            methods.push(AuthMethod::Skipped {
                methods: names,
                reason,
            });
        }
        if !publickey_methods.is_empty() {
            methods.push(AuthMethod::KeyFiles(key_files));
        }

        Ok(AuthMethod::with_methods(methods))
    }

    /// The enabled methods that need an answer nobody can give, and why.
    fn skipped_methods(&self, has_password: bool) -> Option<(Vec<&'static str>, &'static str)> {
        if self.policy.batch_mode || self.policy.number_of_password_prompts == 0 {
            return None;
        }
        let mut methods = vec!["keyboard-interactive", "password"];
        methods.retain(|method| {
            self.policy.method_enabled(method) && !(has_password && *method == "password")
        });
        if methods.is_empty() {
            return None;
        }
        Some((methods, self.prompt_availability().err()?))
    }

    fn prompt_available(&self) -> bool {
        self.prompt_availability().is_ok()
    }

    /// Whether the user can be asked for a password or a code, or why not.
    fn prompt_availability(&self) -> Result<(), &'static str> {
        match self.prompt_available {
            None => crate::utils::ask::availability(),
            Some(true) => Ok(()),
            Some(false) => Err("there is no terminal; see SSH_ASKPASS"),
        }
    }

    /// Prompt for whatever the server asks, if prompting is possible at all.
    fn keyboard_interactive_method(&self) -> Option<AuthMethod> {
        let attempts = self.policy.number_of_password_prompts;
        let usable = self.policy.method_enabled("keyboard-interactive")
            && !self.policy.batch_mode
            && attempts > 0
            && self.prompt_available();
        usable.then(|| AuthMethod::with_keyboard_interactive_prompt(attempts, self.shown_host()))
    }

    /// The host that questions name, as in OpenSSH.
    fn shown_host(&self) -> &str {
        let alias = self.policy.host_key_alias.as_deref();
        alias
            .or(self.policy.shown_host.as_deref())
            .unwrap_or(&self.host)
    }

    async fn password_method(&self) -> Result<Option<AuthMethod>> {
        if self.policy.batch_mode {
            return Ok(None);
        }
        if self.use_password {
            if let Some(password) = &self.password {
                return Ok(Some(AuthMethod::with_password(password.as_str())));
            }
            if !self.prompt_available() {
                return Ok(None);
            }
            return Ok(Some(AuthMethod::with_password_prompt(
                self.policy.number_of_password_prompts,
                self.shown_host(),
            )));
        }
        if !self.prompt_available() {
            return Ok(None);
        }
        Ok(Some(AuthMethod::with_password_prompt(
            self.policy.number_of_password_prompts,
            self.shown_host(),
        )))
    }

    /// Read what is known about a key without its passphrase. `None` if there is
    /// neither the file nor `FILE.pub`.
    async fn prepare_identity(&self, path: &Path) -> Option<PreparedIdentity> {
        let unresolved = |path: PathBuf| PreparedIdentity {
            path,
            agent_public_path: None,
            algorithm: None,
            public_key: None,
        };
        let canonical_path = match path.canonicalize() {
            Ok(path) if path.is_file() => path,
            Ok(_) | Err(_) => {
                // OpenSSH keeps an IdentityFile eligible for agent
                // authentication when its private half is unavailable but a
                // readable `<identity>.pub` companion remains. This is the
                // normal shape after a key has been loaded into ssh-agent and
                // the private file has deliberately been moved offline. In
                // particular, IdentitiesOnly=yes must still allow that one
                // listed public identity instead of suppressing the agent
                // altogether.
                let companion = with_suffix(path, ".pub").canonicalize().ok()?;
                let public_key = russh::keys::load_public_key(&companion).ok()?;
                return Some(PreparedIdentity {
                    path: path.to_path_buf(),
                    agent_public_path: Some(companion),
                    algorithm: Some(public_key.algorithm()),
                    public_key: Some(public_key.key_data().clone()),
                });
            }
        };

        let metadata = canonical_path.metadata();
        let is_too_large = metadata.is_ok_and(|metadata| private_key::is_too_large(&metadata));
        if !is_too_large && let Ok(public_key) = russh::keys::load_public_key(&canonical_path) {
            return Some(PreparedIdentity {
                agent_public_path: Some(canonical_path.clone()),
                path: canonical_path,
                algorithm: Some(public_key.algorithm()),
                public_key: Some(public_key.key_data().clone()),
            });
        }

        let companion_key = || {
            let public_key = russh::keys::load_public_key(with_suffix(&canonical_path, ".pub"));
            match public_key {
                Ok(key) => (Some(key.algorithm()), Some(key.key_data().clone())),
                Err(_) => (None, None),
            }
        };
        let contents = if is_too_large {
            None
        } else {
            tokio::fs::read_to_string(&canonical_path).await.ok()
        };
        let (algorithm, public_key) = match contents {
            Some(contents) => {
                let contents = Zeroizing::new(contents);
                // Only the OpenSSH format shows the public half of an encrypted key.
                let key = match russh::keys::PrivateKey::from_openssh(contents.as_bytes()) {
                    Ok(key) => Ok(key),
                    Err(_) => private_key::decode(contents, None).await,
                };
                match key {
                    Ok(key) => (
                        Some(key.algorithm()),
                        Some(key.public_key().key_data().clone()),
                    ),
                    Err(_) => companion_key(),
                }
            }
            // The login says why the file cannot be read, if it needs it.
            None => companion_key(),
        };
        Some(PreparedIdentity {
            algorithm,
            public_key,
            ..unresolved(canonical_path)
        })
    }

    /// The key that the configuration file of bssh, or the caller, names.
    fn configured_key_path(&self) -> Option<&Path> {
        let path = self.key_path.as_deref()?;
        let is_option = |file: &PathBuf| file == path;
        (!self.policy.cli_identity_files.iter().any(is_option)).then_some(path)
    }

    /// The methods with keys, and what a failed login says about the files.
    async fn publickey_methods(&self) -> Result<(Vec<AuthMethod>, KeyFiles)> {
        let mut configured: Vec<PreparedIdentity> = Vec::new();
        // The files as a failed login names them.
        let mut named = Vec::new();
        // As in OpenSSH, the usual files count only if no other one is named. A
        // jump host also gets the keys of the destination. In OpenSSH it does not,
        // so these do not keep it from its usual ones.
        let mut replaces_defaults = false;
        let mut names_file = false;

        let mut files = self.policy.identity_files.iter().enumerate();
        let options = self.policy.cli_identity_files.iter().enumerate();
        let key_path = self.configured_key_path().map(NamedFile::KeyPath);
        let mut sources = Vec::new();
        for (index, path) in options {
            let positions = &self.policy.cli_identity_positions;
            let position = positions.get(index).copied().unwrap_or_default();
            let before = position.saturating_sub(self.policy.identity_files.len() - files.len());
            sources.extend(files.by_ref().take(before).map(NamedFile::Config));
            sources.push(NamedFile::Option(path));
        }
        sources.extend(key_path);
        sources.extend(files.map(NamedFile::Config));

        for source in sources {
            let (path, replaces) = match source {
                NamedFile::Option(path) => (path.as_path(), !self.is_jump_host),
                NamedFile::KeyPath(path) => (path, !self.is_jump_host || self.has_own_key),
                NamedFile::Config((index, path)) => (
                    path.as_path(),
                    index >= self.policy.passed_on_identity_files,
                ),
            };
            let identity = self.prepare_identity(path).await;
            if identity.is_none() && matches!(source, NamedFile::Option(_)) {
                // As in OpenSSH, this one does not count as named.
                let reason = path.metadata().err().map_or_else(
                    || "Not a regular file".to_string(),
                    |error| system_message(&error),
                );
                write_warning_line_once(&format!(
                    "Warning: Identity file {} not accessible: {reason}.",
                    escape_path(path)
                ));
                continue;
            }
            names_file = true;
            replaces_defaults |= replaces;
            match identity {
                Some(identity) => add_identity(&mut configured, &mut named, path, identity),
                None => {
                    if matches!(source, NamedFile::KeyPath(_)) {
                        log_warning_once!(
                            "Identity file '{}' is not accessible",
                            escape_path(path)
                        );
                    }
                    named.push(missing_file(path));
                }
            }
        }
        replaces_defaults |= self.policy.identities_only && names_file;

        let mut defaults = Vec::new();
        let mut unused_defaults = Vec::new();
        for path in self.default_key_paths() {
            let is_known = |identities: &[PreparedIdentity], path: &Path| {
                identities.iter().any(|known| known.path == path)
            };
            if replaces_defaults {
                let real_path = path.canonicalize();
                if real_path.is_ok_and(|real| real.is_file() && !is_known(&configured, &real)) {
                    unused_defaults.push(escape_path(&path).into_owned());
                }
            } else if !self.policy.identity_file_none
                && let Some(identity) = self.prepare_identity(&path).await
                && !is_known(&configured, &identity.path)
                && !is_known(&defaults, &identity.path)
            {
                defaults.push(identity);
            }
        }
        let problem = if !configured.is_empty() || !defaults.is_empty() {
            None
        } else if !named.is_empty() {
            Some(format!("none can be used: {}", named.join(", ")))
        } else if self.policy.identity_file_none {
            Some("not used, because of IdentityFile none".to_string())
        } else {
            Some(format!(
                "no key is named, and ~/.ssh has none of {}",
                DEFAULT_KEY_FILES.join(", ")
            ))
        };
        let mut key_files = KeyFiles {
            certificates: 0,
            passphrase_attempts: self.policy.number_of_password_prompts,
            problem,
            unused_defaults: (!unused_defaults.is_empty()).then(|| UnusedDefaults {
                named: named.join(", "),
                defaults: unused_defaults.join(", "),
            }),
            password_status: self.password_status(),
        };

        let all_identities = configured.iter().chain(defaults.iter()).collect::<Vec<_>>();
        let mut certificates_by_identity = vec![Vec::<PathBuf>::new(); all_identities.len()];
        let accepted = self
            .policy
            .pubkey_accepted_algorithms
            .clone()
            .unwrap_or_default();
        #[cfg(target_os = "macos")]
        let use_keychain = self.use_keychain || self.policy.use_keychain;
        #[cfg(not(target_os = "macos"))]
        let use_keychain = false;
        let mut explicit_certificates = Vec::new();
        for certificate_path in &self.policy.certificate_files {
            // As in OpenSSH, the login goes on without it.
            let certificate = match russh::keys::load_openssh_certificate(certificate_path) {
                Ok(certificate)
                    if certificate.cert_type()
                        == russh::keys::ssh_key::certificate::CertType::User =>
                {
                    certificate
                }
                Ok(_) => {
                    log_warning_once!(
                        "Certificate '{}' is not used, because it is not one of a user",
                        escape_path(certificate_path)
                    );
                    continue;
                }
                Err(error) => {
                    log_warning_once!(
                        "Certificate '{}' is not used, because it cannot be read: {error}",
                        escape_path(certificate_path)
                    );
                    continue;
                }
            };
            let index = all_identities
                .iter()
                .position(|identity| identity.public_key.as_ref() == Some(certificate.public_key()))
                .or_else(|| {
                    let mut unknown = all_identities
                        .iter()
                        .enumerate()
                        .filter(|(_, identity)| identity.public_key.is_none());
                    let candidate = unknown.next().map(|(index, _)| index);
                    candidate.filter(|_| unknown.next().is_none())
                });
            let Some(index) = index else {
                if crate::ssh::tokio_client::authentication::certificate_allowed(
                    &certificate,
                    &accepted,
                ) {
                    #[cfg(not(target_os = "windows"))]
                    explicit_certificates.push(AuthMethod::with_agent_certificate_file(
                        certificate_path,
                        accepted.clone(),
                    ));
                }
                continue;
            };
            if crate::ssh::tokio_client::authentication::local_certificate_allowed(
                &certificate,
                &accepted,
            ) {
                let identity = all_identities[index];
                #[cfg(not(target_os = "windows"))]
                if identity.agent_public_path.is_some() {
                    explicit_certificates.push(AuthMethod::with_agent_certificate_file(
                        certificate_path,
                        accepted.clone(),
                    ));
                    continue;
                }
                explicit_certificates.push(
                    AuthMethod::with_configured_certificate_file(
                        &identity.path,
                        certificate_path,
                        accepted.clone(),
                        !self.policy.batch_mode,
                        use_keychain,
                        self.policy.security_key_provider.clone(),
                    )
                    .with_add_keys_to_agent(self.policy.add_keys_to_agent, None),
                );
            }
        }

        // OpenSSH automatically considers a certificate stored next to an
        // identity as either `<identity>-cert.pub` or a certificate-valued
        // `<identity>.pub`, unless one is named. Plain public-key companions are
        // ignored here.
        for (index, identity) in all_identities.iter().enumerate() {
            if !self.policy.certificate_files.is_empty() {
                break;
            }
            for certificate_path in Self::automatic_certificate_paths(&identity.path) {
                if certificates_by_identity[index].contains(&certificate_path) {
                    continue;
                }
                let Ok(certificate) = russh::keys::load_openssh_certificate(&certificate_path)
                else {
                    continue;
                };
                if certificate.cert_type() == russh::keys::ssh_key::certificate::CertType::User
                    && identity.public_key.as_ref() == Some(certificate.public_key())
                    && crate::ssh::tokio_client::authentication::local_certificate_allowed(
                        &certificate,
                        &accepted,
                    )
                {
                    certificates_by_identity[index].push(certificate_path);
                }
            }
        }

        // The order of OpenSSH for keys that the agent does not hold. The login moves
        // the ones that it holds between the certificates and its other keys.
        key_files.certificates = explicit_certificates.len();
        let mut methods = explicit_certificates;
        #[cfg(not(target_os = "windows"))]
        {
            if self.has_agent() && !self.policy.identities_only {
                methods.push(AuthMethod::with_agent_policy(accepted));
            }
        }
        self.append_identity_methods(&mut methods, &all_identities, &certificates_by_identity);
        Ok((methods, key_files))
    }

    fn automatic_certificate_paths(identity_path: &Path) -> [PathBuf; 2] {
        ["-cert.pub", ".pub"].map(|suffix| with_suffix(identity_path, suffix))
    }

    fn append_identity_methods(
        &self,
        methods: &mut Vec<AuthMethod>,
        identities: &[&PreparedIdentity],
        certificates: &[Vec<PathBuf>],
    ) {
        let accepted = self
            .policy
            .pubkey_accepted_algorithms
            .clone()
            .unwrap_or_default();
        #[cfg(target_os = "macos")]
        let use_keychain = self.use_keychain || self.policy.use_keychain;
        #[cfg(not(target_os = "macos"))]
        let use_keychain = false;
        let allow_passphrase_prompt = !self.policy.batch_mode;

        for (identity, certificate_paths) in identities.iter().zip(certificates) {
            // For OpenSSH, a certificate in `<identity>.pub` is the identity.
            let is_identity = |path: &PathBuf| *path == with_suffix(&identity.path, ".pub");
            #[cfg(not(target_os = "windows"))]
            if let Some(public_path) = &identity.agent_public_path {
                if self.has_agent() {
                    let certificate = |path: &PathBuf| {
                        AuthMethod::with_agent_certificate_file(path, accepted.clone())
                    };
                    let paths = certificate_paths.iter();
                    methods.extend(
                        paths
                            .clone()
                            .filter(|path| is_identity(path))
                            .map(certificate),
                    );
                    methods.push(AuthMethod::with_agent_public_key_file(
                        public_path,
                        accepted.clone(),
                    ));
                    methods.extend(paths.filter(|path| !is_identity(path)).map(certificate));
                }
                continue;
            }

            let certificate = |path: &PathBuf| {
                AuthMethod::with_configured_certificate_file(
                    &identity.path,
                    path,
                    accepted.clone(),
                    allow_passphrase_prompt,
                    use_keychain,
                    self.policy.security_key_provider.clone(),
                )
                .with_add_keys_to_agent(self.policy.add_keys_to_agent, None)
            };
            let paths = certificate_paths.iter();
            methods.extend(
                paths
                    .clone()
                    .filter(|path| is_identity(path))
                    .map(certificate),
            );
            if let Some(name) = identity
                .algorithm
                .as_ref()
                .and_then(crate::ssh::tokio_client::authentication::legacy_mldsa_key_name)
            {
                tracing::warn!(
                    path = %identity.path.display(),
                    "Skipping identity of type {name}: this experimental OpenSSH 10.5 ML-DSA name is \
                     unsupported; regenerate the key with OpenSSH 10.6+ or `bssh-keygen -t mldsa44-ed25519`"
                );
            }
            if identity.algorithm.as_ref().is_none_or(|algorithm| {
                crate::ssh::tokio_client::authentication::public_key_allowed(algorithm, &accepted)
            }) {
                methods.push(
                    AuthMethod::with_configured_key_file(
                        &identity.path,
                        accepted.clone(),
                        allow_passphrase_prompt,
                        use_keychain,
                        self.policy.security_key_provider.clone(),
                    )
                    .with_add_keys_to_agent(
                        self.policy.add_keys_to_agent,
                        identity.public_key.clone(),
                    ),
                );
            }
            methods.extend(paths.filter(|path| !is_identity(path)).map(certificate));
        }
    }

    fn default_key_paths(&self) -> Vec<PathBuf> {
        let Some(home_dir) = dirs::home_dir() else {
            return Vec::new();
        };
        let ssh_dir = home_dir.join(".ssh");
        DEFAULT_KEY_FILES.map(|name| ssh_dir.join(name)).to_vec()
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut path = path.as_os_str().to_os_string();
    path.push(suffix);
    path.into()
}

/// Whether `path`, which `-i` gives, names a key. OpenSSH goes on as if the option
/// were not there if the file is missing.
pub fn is_accessible_identity(path: &Path) -> bool {
    path.exists() || with_suffix(path, ".pub").exists()
}

fn missing_file(path: &Path) -> String {
    format!("{} (not accessible)", escape_path(path))
}

fn add_identity(
    identities: &mut Vec<PreparedIdentity>,
    named: &mut Vec<String>,
    path: &Path,
    identity: PreparedIdentity,
) {
    if identities.iter().any(|known| known.path == identity.path) {
        return;
    }
    named.push(escape_path(path).into_owned());
    identities.push(identity);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::tokio_client::authentication::split_skipped;
    use crate::test_helpers::EnvGuard;
    use russh::keys::ssh_key::LineEnding;
    use serial_test::serial;
    use tempfile::TempDir;

    fn write_test_key(path: &Path) -> russh::keys::PrivateKey {
        let key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::ssh_key::Algorithm::Ed25519,
        )
        .unwrap();
        crate::test_helpers::write_private(
            path,
            key.to_openssh(LineEnding::LF).unwrap().as_bytes(),
        );
        key
    }

    #[tokio::test]
    async fn test_auth_context_creation() {
        let ctx = AuthContext::new("testuser".to_string(), "testhost".to_string()).unwrap();
        assert_eq!(ctx.username, "testuser");
        assert_eq!(ctx.host, "testhost");
        assert_eq!(ctx.key_path, None);
        assert!(!ctx.use_agent);
        assert!(!ctx.use_password);
        assert!(ctx.password.is_none());
    }

    #[test]
    fn default_identities_include_the_fido_key_files() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let ctx = AuthContext::new("user".to_string(), "host".to_string()).unwrap();
        let names = ctx
            .default_key_paths()
            .iter()
            .filter_map(|path| path.file_name()?.to_str().map(str::to_string))
            .collect::<Vec<_>>();
        if dirs::home_dir().is_none() {
            assert!(names.is_empty());
            return;
        }
        for name in [
            "id_ed25519_sk",
            "id_ecdsa_sk",
            "id_ed25519",
            "id_rsa",
            "id_ecdsa",
            "id_mldsa44_ed25519",
        ] {
            assert!(names.iter().any(|found| found == name), "{name}: {names:?}");
        }
    }

    #[tokio::test]
    async fn test_auth_context_with_pre_collected_password() {
        let password = Arc::new(Password::new("test123".to_string()).unwrap());
        let ctx = AuthContext::new("user".to_string(), "host".to_string())
            .unwrap()
            .with_password(true)
            .with_pre_collected_password(Some(Arc::clone(&password)));

        assert!(ctx.use_password);
        assert!(ctx.password.is_some());
        assert_eq!(ctx.password.as_ref().unwrap().as_str(), "test123");
        // Both the test holder and the AuthContext share the same Arc.
        assert_eq!(Arc::strong_count(&password), 2);
    }

    #[tokio::test]
    async fn test_password_auth_uses_pre_collected_password() {
        // Verifies that when a pre-collected password is provided, password_method()
        // returns immediately with AuthMethod::Password(...) instead of prompting.
        // Critically, this means it never blocks on stdin — even in a non-interactive
        // test environment.
        let password = Arc::new(Password::new("pre_collected_secret".to_string()).unwrap());
        let ctx = AuthContext::new("user".to_string(), "host".to_string())
            .unwrap()
            .with_password(true)
            .with_pre_collected_password(Some(password));

        let auth = ctx
            .password_method()
            .await
            .expect("should not prompt")
            .expect("password method");

        match auth {
            AuthMethod::Password(stored) => {
                assert_eq!(stored.as_str(), "pre_collected_secret");
            }
            other => panic!("Expected AuthMethod::Password, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_auth_context_validation() {
        // Test empty username
        let result = AuthContext::new("".to_string(), "host".to_string());
        assert!(result.is_err());

        // Test username with invalid characters
        let result = AuthContext::new("user/name".to_string(), "host".to_string());
        assert!(result.is_err());

        // Test empty hostname
        let result = AuthContext::new("user".to_string(), "".to_string());
        assert!(result.is_err());

        // Test overly long username
        let long_username = "a".repeat(MAX_USERNAME_LENGTH + 1);
        let result = AuthContext::new(long_username, "host".to_string());
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_auth_context_with_key_path() {
        let temp_dir = TempDir::new().unwrap();
        let key_path = temp_dir.path().join("test_key");
        std::fs::write(&key_path, "fake key content").unwrap();

        let ctx = AuthContext::new("user".to_string(), "host".to_string())
            .unwrap()
            .with_key_path(Some(key_path.clone()))
            .unwrap();
        assert_eq!(ctx.key_path.as_deref(), Some(key_path.as_path()));
    }

    #[tokio::test]
    async fn test_auth_context_defers_invalid_key_path_failure_to_attempt_time() {
        let temp_dir = TempDir::new().unwrap();
        let key_path = temp_dir.path().join("missing-key");
        let ctx = AuthContext::new("user".to_string(), "host".to_string())
            .unwrap()
            .with_key_path(Some(key_path.clone()))
            .unwrap();
        assert_eq!(ctx.key_path.as_deref(), Some(key_path.as_path()));
    }

    #[tokio::test]
    async fn test_auth_context_with_agent() {
        let ctx = AuthContext::new("user".to_string(), "host".to_string())
            .unwrap()
            .with_agent(true);

        assert!(ctx.use_agent);
    }

    #[tokio::test]
    async fn test_auth_context_with_password() {
        let ctx = AuthContext::new("user".to_string(), "host".to_string())
            .unwrap()
            .with_password(true);

        assert!(ctx.use_password);
    }

    #[tokio::test]
    async fn test_determine_method_with_key_file() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let temp_dir = TempDir::new().unwrap();
        let key_path = temp_dir.path().join("test_key");
        write_test_key(&key_path);

        let ctx = AuthContext::new("user".to_string(), "host".to_string())
            .unwrap()
            .with_key_path(Some(key_path.clone()))
            .unwrap()
            .with_policy(SshAuthenticationPolicy {
                identities_only: true,
                preferred_authentications: vec!["publickey".into()],
                ..SshAuthenticationPolicy::default()
            });

        let auth = ctx.determine_method().await.unwrap();

        match split_skipped(auth).0 {
            AuthMethod::PrivateKeyFileWithPolicy { key_file_path, .. } => {
                // Path should be canonicalized
                assert!(key_file_path.is_absolute());
            }
            _ => panic!("Expected policy-aware private-key auth method"),
        }
    }

    #[tokio::test]
    async fn test_timing_attack_mitigation() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let ctx = AuthContext::new("user".to_string(), "host".to_string()).unwrap();

        // Measure time for failed authentication
        let start = std::time::Instant::now();
        let _ = ctx.determine_method().await;
        let duration = start.elapsed();

        // Should take at least 50ms due to timing normalization
        assert!(duration >= Duration::from_millis(50));
    }

    #[tokio::test]
    #[serial]
    async fn test_password_fallback_in_non_interactive() {
        // Create a fake home directory WITHOUT default keys (to trigger fallback)
        let temp_dir = TempDir::new().unwrap();
        let ssh_dir = temp_dir.path().join(".ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        // Intentionally NOT creating any key files

        // Set test environment; guards restore prior values on drop.
        let _home = EnvGuard::set("HOME", temp_dir.path().to_str().unwrap());
        let _sock = EnvGuard::remove("SSH_AUTH_SOCK");

        let ctx = AuthContext::new("user".to_string(), "host".to_string()).unwrap();

        // In non-interactive environment (like tests), should fail with helpful error
        let result = ctx.determine_method().await;
        assert!(result.is_err());

        // Error message should mention authentication failure
        let error_msg = result.unwrap_err().to_string();
        assert!(error_msg.contains("authentication"));
    }
    fn write_user_certificate(
        path: &Path,
        subject: &russh::keys::PrivateKey,
        ca: &russh::keys::PrivateKey,
    ) {
        let mut builder = russh::keys::ssh_key::certificate::Builder::new_with_random_nonce(
            &mut rand::rng(),
            subject.public_key(),
            0,
            u64::MAX,
        )
        .unwrap();
        builder.key_id("issue-296").unwrap();
        builder
            .cert_type(russh::keys::ssh_key::certificate::CertType::User)
            .unwrap();
        builder.valid_principal("user").unwrap();
        std::fs::write(path, builder.sign(ca).unwrap().to_openssh().unwrap()).unwrap();
    }

    /// The methods of a plan that may be tried.
    fn method_names(auth: AuthMethod) -> Vec<String> {
        let methods = match split_skipped(auth).0 {
            AuthMethod::Methods(methods) => methods,
            method => vec![method],
        };
        methods
            .into_iter()
            .map(|method| match method {
                AuthMethod::Password(_) => "password".to_string(),
                AuthMethod::PasswordPrompt { attempts, host } => {
                    format!("password-prompt:{attempts}:{host}")
                }
                AuthMethod::KeyboardInteractivePrompt { attempts, host } => {
                    format!("keyboard-interactive:{attempts}:{host}")
                }
                AuthMethod::PrivateKeyFileWithPolicy { key_file_path, .. } => format!(
                    "key:{}",
                    key_file_path.file_name().unwrap().to_string_lossy()
                ),
                AuthMethod::OpenSshCertificateFile {
                    certificate_file_path,
                    ..
                } => format!(
                    "cert:{}",
                    certificate_file_path.file_name().unwrap().to_string_lossy()
                ),
                #[cfg(not(target_os = "windows"))]
                AuthMethod::AgentWithPolicy { .. } => "agent".to_string(),
                #[cfg(not(target_os = "windows"))]
                AuthMethod::AgentPublicKeyFile { key_file_path, .. } => format!(
                    "agent-key:{}",
                    key_file_path.file_name().unwrap().to_string_lossy()
                ),
                #[cfg(not(target_os = "windows"))]
                AuthMethod::AgentCertificateFile {
                    certificate_file_path,
                    ..
                } => format!(
                    "agent-cert:{}",
                    certificate_file_path.file_name().unwrap().to_string_lossy()
                ),
                other => format!("unexpected:{other:?}"),
            })
            .collect()
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[serial]
    async fn policy_orders_explicit_credentials_before_ssh_config_candidates() {
        let home = TempDir::new().unwrap();
        std::fs::create_dir(home.path().join(".ssh")).unwrap();
        let _home = EnvGuard::set("HOME", home.path());
        let _socket = EnvGuard::set("SSH_AUTH_SOCK", home.path().join("agent.sock"));
        let cli_key = home.path().join("cli-key");
        let cli_second = home.path().join("cli-second");
        let config_key = home.path().join("config-key");
        write_test_key(&cli_key);
        write_test_key(&cli_second);
        write_test_key(&config_key);
        let policy = SshAuthenticationPolicy {
            cli_identity_files: vec![cli_key.clone(), cli_second],
            identity_files: vec![config_key],
            preferred_authentications: vec!["password".into(), "publickey".into()],
            pubkey_accepted_algorithms: Some(vec!["ssh-ed25519".into()]),
            ..SshAuthenticationPolicy::default()
        };
        let password = Arc::new(Password::new("secret".to_string()).unwrap());
        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_key_path(Some(cli_key))
            .unwrap()
            .with_agent(true)
            .with_password(true)
            .with_pre_collected_password(Some(password))
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();
        assert_eq!(
            method_names(auth),
            [
                "password",
                "agent",
                "key:cli-key",
                "key:cli-second",
                "key:config-key",
            ]
        );
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[serial]
    async fn identities_only_blocks_agent_and_default_keys() {
        let home = TempDir::new().unwrap();
        let ssh_dir = home.path().join(".ssh");
        std::fs::create_dir(&ssh_dir).unwrap();
        let _home = EnvGuard::set("HOME", home.path());
        let _socket = EnvGuard::set("SSH_AUTH_SOCK", home.path().join("agent.sock"));
        let configured = home.path().join("configured-key");
        write_test_key(&configured);
        write_test_key(&ssh_dir.join("id_ed25519"));
        let policy = SshAuthenticationPolicy {
            identity_files: vec![configured],
            identities_only: true,
            preferred_authentications: vec!["publickey".into()],
            ..SshAuthenticationPolicy::default()
        };
        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_agent(true)
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();
        assert_eq!(method_names(auth), ["key:configured-key"]);
    }

    #[tokio::test]
    async fn disabled_and_unpreferred_methods_are_never_planned() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let home = TempDir::new().unwrap();
        let key_path = home.path().join("identity");
        write_test_key(&key_path);
        let password = Arc::new(Password::new("secret".to_string()).unwrap());
        let policy = SshAuthenticationPolicy {
            identity_files: vec![key_path],
            identities_only: true,
            preferred_authentications: vec!["password".into(), "publickey".into()],
            pubkey_authentication: false,
            ..SshAuthenticationPolicy::default()
        };
        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_password(true)
            .with_pre_collected_password(Some(password))
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();
        assert_eq!(method_names(auth), ["password"]);

        let policy = SshAuthenticationPolicy {
            preferred_authentications: vec!["publickey".into()],
            pubkey_authentication: false,
            ..SshAuthenticationPolicy::default()
        };
        let error = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_prompt_available(true)
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap_err();
        assert!(error.to_string().contains("no key to offer"), "{error}");
    }

    #[tokio::test]
    async fn batch_mode_never_plans_password_or_passphrase_prompts() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let password_policy = SshAuthenticationPolicy {
            preferred_authentications: vec!["password".into()],
            pubkey_authentication: false,
            batch_mode: true,
            ..SshAuthenticationPolicy::default()
        };
        let password = Arc::new(Password::new("already-collected".to_string()).unwrap());
        let error = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_password(true)
            .with_pre_collected_password(Some(password))
            .with_prompt_available(true)
            .with_policy(password_policy)
            .determine_method()
            .await
            .unwrap_err();
        assert!(error.to_string().contains("BatchMode"));

        let home = TempDir::new().unwrap();
        let encrypted_key = home.path().join("encrypted-key");
        let key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::ssh_key::Algorithm::Ed25519,
        )
        .unwrap();
        let encrypted = key.encrypt(&mut rand::rng(), "secret").unwrap();
        crate::test_helpers::write_private(
            &encrypted_key,
            encrypted.to_openssh(LineEnding::LF).unwrap().as_bytes(),
        );
        let key_policy = SshAuthenticationPolicy {
            identities_only: true,
            preferred_authentications: vec!["publickey".into()],
            batch_mode: true,
            ..SshAuthenticationPolicy::default()
        };
        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_key_path(Some(encrypted_key))
            .unwrap()
            .with_prompt_available(true)
            .with_policy(key_policy)
            .determine_method()
            .await
            .unwrap();
        assert!(matches!(
            split_skipped(auth).0,
            AuthMethod::PrivateKeyFileWithPolicy {
                allow_passphrase_prompt: false,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn later_invalid_keys_and_password_prompt_stay_lazy_and_ordered() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let home = TempDir::new().unwrap();
        let first_key = home.path().join("first-key");
        let encrypted_key = home.path().join("encrypted-key");
        let malformed_key = home.path().join("malformed-key");
        write_test_key(&first_key);
        let encrypted = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::ssh_key::Algorithm::Ed25519,
        )
        .unwrap()
        .encrypt(&mut rand::rng(), "secret")
        .unwrap();
        crate::test_helpers::write_private(
            &encrypted_key,
            encrypted.to_openssh(LineEnding::LF).unwrap().as_bytes(),
        );
        crate::test_helpers::write_private(&malformed_key, "not an SSH private key");

        let policy = SshAuthenticationPolicy {
            cli_identity_files: vec![first_key.clone(), encrypted_key, malformed_key],
            identities_only: true,
            preferred_authentications: vec!["publickey".into(), "password".into()],
            ..SshAuthenticationPolicy::default()
        };
        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_key_path(Some(first_key))
            .unwrap()
            .with_password(true)
            .with_prompt_available(true)
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();

        assert_eq!(
            method_names(auth),
            [
                "key:first-key",
                "key:encrypted-key",
                "key:malformed-key",
                "password-prompt:3:host",
            ]
        );
    }
    #[tokio::test]
    async fn number_of_password_prompts_is_the_exact_attempt_bound() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let policy = SshAuthenticationPolicy {
            preferred_authentications: vec!["password".into()],
            pubkey_authentication: false,
            number_of_password_prompts: 2,
            ..SshAuthenticationPolicy::default()
        };
        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_prompt_available(true)
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();
        assert_eq!(method_names(auth), ["password-prompt:2:host"]);
    }

    #[tokio::test]
    async fn matching_user_certificate_precedes_plain_key() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let home = TempDir::new().unwrap();
        let key_path = home.path().join("user-key");
        let certificate_path = home.path().join("user-cert.pub");
        let subject = write_test_key(&key_path);
        let ca = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::ssh_key::Algorithm::Ed25519,
        )
        .unwrap();
        write_user_certificate(&certificate_path, &subject, &ca);
        let policy = SshAuthenticationPolicy {
            identity_files: vec![key_path],
            certificate_files: vec![certificate_path],
            identities_only: true,
            preferred_authentications: vec!["publickey".into()],
            pubkey_accepted_algorithms: Some(vec![
                "ssh-ed25519-cert-v01@openssh.com".into(),
                "ssh-ed25519".into(),
            ]),
            ..SshAuthenticationPolicy::default()
        };
        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();
        assert_eq!(method_names(auth), ["cert:user-cert.pub", "key:user-key"]);
    }

    #[tokio::test]
    async fn automatic_certificate_companion_precedes_plain_identity() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let home = TempDir::new().unwrap();
        let key_path = home.path().join("automatic-key");
        let certificate_path = AuthContext::automatic_certificate_paths(&key_path)[1].clone();
        let subject = write_test_key(&key_path);
        let ca = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::ssh_key::Algorithm::Ed25519,
        )
        .unwrap();
        write_user_certificate(&certificate_path, &subject, &ca);
        let policy = SshAuthenticationPolicy {
            identity_files: vec![key_path],
            identities_only: true,
            preferred_authentications: vec!["publickey".into()],
            ..SshAuthenticationPolicy::default()
        };

        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();

        assert_eq!(
            method_names(auth),
            ["cert:automatic-key.pub", "key:automatic-key"]
        );
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[serial]
    async fn identities_only_allows_only_a_listed_agent_public_identity() {
        let home = TempDir::new().unwrap();
        std::fs::create_dir(home.path().join(".ssh")).unwrap();
        let _home = EnvGuard::set("HOME", home.path());
        let socket_path = home.path().join("agent.sock");
        std::fs::write(&socket_path, []).unwrap();
        let _socket = EnvGuard::set("SSH_AUTH_SOCK", &socket_path);
        let private_path = home.path().join("listed-key");
        let public_path = home.path().join("listed-key.pub");
        let key = write_test_key(&private_path);
        std::fs::write(&public_path, key.public_key().to_openssh().unwrap()).unwrap();
        let policy = SshAuthenticationPolicy {
            identity_files: vec![public_path],
            identities_only: true,
            preferred_authentications: vec!["publickey".into()],
            ..SshAuthenticationPolicy::default()
        };

        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_agent(true)
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();

        assert_eq!(method_names(auth), ["agent-key:listed-key.pub"]);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[serial]
    async fn identities_only_uses_public_companion_when_private_identity_is_offline() {
        let home = TempDir::new().unwrap();
        std::fs::create_dir(home.path().join(".ssh")).unwrap();
        let _home = EnvGuard::set("HOME", home.path());
        let socket_path = home.path().join("agent.sock");
        std::fs::write(&socket_path, []).unwrap();
        let _socket = EnvGuard::set("SSH_AUTH_SOCK", &socket_path);
        let private_path = home.path().join("listed-key");
        let public_path = home.path().join("listed-key.pub");
        let key = write_test_key(&private_path);
        std::fs::write(&public_path, key.public_key().to_openssh().unwrap()).unwrap();
        std::fs::remove_file(&private_path).unwrap();
        let policy = SshAuthenticationPolicy {
            identity_files: vec![private_path],
            identities_only: true,
            preferred_authentications: vec!["publickey".into()],
            ..SshAuthenticationPolicy::default()
        };

        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();

        assert_eq!(method_names(auth), ["agent-key:listed-key.pub"]);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[serial]
    async fn explicit_cli_identity_uses_public_companion_when_private_identity_is_offline() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let home = TempDir::new().unwrap();
        let _socket = EnvGuard::remove("SSH_AUTH_SOCK");
        let private_path = home.path().join("cli-key");
        let public_path = home.path().join("cli-key.pub");
        let key = write_test_key(&private_path);
        std::fs::write(&public_path, key.public_key().to_openssh().unwrap()).unwrap();
        std::fs::remove_file(&private_path).unwrap();
        let policy = SshAuthenticationPolicy {
            cli_identity_files: vec![private_path],
            identities_only: true,
            preferred_authentications: vec!["publickey".into()],
            ..SshAuthenticationPolicy::default()
        };

        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_agent(true)
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();

        assert_eq!(method_names(auth), ["agent-key:cli-key.pub"]);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[serial]
    async fn offline_cli_identity_preserves_base_path_for_automatic_certificate() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let home = TempDir::new().unwrap();
        let _socket = EnvGuard::remove("SSH_AUTH_SOCK");
        let private_path = home.path().join("cli-key");
        let public_path = home.path().join("cli-key.pub");
        let certificate_path = home.path().join("cli-key-cert.pub");
        let subject = write_test_key(&private_path);
        std::fs::write(&public_path, subject.public_key().to_openssh().unwrap()).unwrap();
        let ca = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::ssh_key::Algorithm::Ed25519,
        )
        .unwrap();
        write_user_certificate(&certificate_path, &subject, &ca);
        std::fs::remove_file(&private_path).unwrap();
        let policy = SshAuthenticationPolicy {
            cli_identity_files: vec![private_path],
            identities_only: true,
            preferred_authentications: vec!["publickey".into()],
            ..SshAuthenticationPolicy::default()
        };

        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_agent(true)
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();

        assert_eq!(
            method_names(auth),
            ["agent-key:cli-key.pub", "agent-cert:cli-key-cert.pub"]
        );
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[serial]
    async fn certificate_file_can_pair_with_an_allowed_agent_identity() {
        let home = TempDir::new().unwrap();
        std::fs::create_dir(home.path().join(".ssh")).unwrap();
        let _home = EnvGuard::set("HOME", home.path());
        let socket_path = home.path().join("agent.sock");
        std::fs::write(&socket_path, []).unwrap();
        let _socket = EnvGuard::set("SSH_AUTH_SOCK", &socket_path);
        let key_path = home.path().join("agent-key");
        let certificate_path = home.path().join("agent-cert.pub");
        let subject = write_test_key(&key_path);
        let ca = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::ssh_key::Algorithm::Ed25519,
        )
        .unwrap();
        write_user_certificate(&certificate_path, &subject, &ca);
        let policy = SshAuthenticationPolicy {
            certificate_files: vec![certificate_path],
            identities_only: true,
            preferred_authentications: vec!["publickey".into()],
            ..SshAuthenticationPolicy::default()
        };

        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();

        assert_eq!(method_names(auth), ["agent-cert:agent-cert.pub"]);
    }

    #[tokio::test]
    #[serial]
    async fn mismatched_local_certificate_remains_a_retryable_agent_candidate() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let home = TempDir::new().unwrap();
        let _socket = EnvGuard::remove("SSH_AUTH_SOCK");
        let key_path = home.path().join("configured-key");
        write_test_key(&key_path);
        let other_key_path = home.path().join("other-key");
        let other_subject = write_test_key(&other_key_path);
        let ca = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::ssh_key::Algorithm::Ed25519,
        )
        .unwrap();
        let certificate_path = home.path().join("mismatch-cert.pub");
        write_user_certificate(&certificate_path, &other_subject, &ca);
        let policy = SshAuthenticationPolicy {
            identity_files: vec![key_path],
            certificate_files: vec![certificate_path],
            identities_only: true,
            preferred_authentications: vec!["publickey".into()],
            ..SshAuthenticationPolicy::default()
        };
        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();
        assert_eq!(
            method_names(auth),
            ["agent-cert:mismatch-cert.pub", "key:configured-key"]
        );
    }

    #[tokio::test]
    async fn missing_and_malformed_cli_identities_leave_later_keys_reachable() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let home = TempDir::new().unwrap();
        let missing = home.path().join("missing-key");
        let malformed = home.path().join("malformed-key");
        let valid = home.path().join("valid-key");
        crate::test_helpers::write_private(&malformed, "not an SSH private key");
        write_test_key(&valid);
        let policy = SshAuthenticationPolicy {
            cli_identity_files: vec![missing, malformed, valid],
            identities_only: true,
            preferred_authentications: vec!["publickey".into()],
            ..SshAuthenticationPolicy::default()
        };

        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();

        assert_eq!(method_names(auth), ["key:malformed-key", "key:valid-key"]);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[serial]
    async fn identities_only_public_identity_keeps_matching_agent_certificate_first() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let home = TempDir::new().unwrap();
        let private_path = home.path().join("listed-key");
        let public_path = home.path().join("listed-key.pub");
        let certificate_path = home.path().join("listed-cert.pub");
        let subject = write_test_key(&private_path);
        std::fs::write(&public_path, subject.public_key().to_openssh().unwrap()).unwrap();
        let ca = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::ssh_key::Algorithm::Ed25519,
        )
        .unwrap();
        write_user_certificate(&certificate_path, &subject, &ca);
        let policy = SshAuthenticationPolicy {
            identity_files: vec![public_path],
            certificate_files: vec![certificate_path],
            identities_only: true,
            preferred_authentications: vec!["publickey".into()],
            ..SshAuthenticationPolicy::default()
        };

        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_agent(true)
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();

        assert_eq!(
            method_names(auth),
            ["agent-cert:listed-cert.pub", "agent-key:listed-key.pub"]
        );
    }

    #[tokio::test]
    async fn encrypted_rsa_companion_is_filtered_before_any_passphrase_prompt() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let home = TempDir::new().unwrap();
        let rsa_path = home.path().join("encrypted-rsa");
        crate::keygen::generate_rsa(&rsa_path, 2048, None).unwrap();
        let rsa = russh::keys::load_secret_key(&rsa_path, None).unwrap();
        let encrypted = rsa.encrypt(&mut rand::rng(), "secret").unwrap();
        crate::test_helpers::write_private(
            &rsa_path,
            encrypted.to_openssh(LineEnding::LF).unwrap().as_bytes(),
        );
        let ed25519_path = home.path().join("valid-ed25519");
        write_test_key(&ed25519_path);
        let policy = SshAuthenticationPolicy {
            cli_identity_files: vec![rsa_path, ed25519_path],
            identities_only: true,
            preferred_authentications: vec!["publickey".into()],
            pubkey_accepted_algorithms: Some(vec!["ssh-ed25519".into()]),
            ..SshAuthenticationPolicy::default()
        };

        let auth = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_prompt_available(true)
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();

        assert_eq!(method_names(auth), ["key:valid-ed25519"]);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[serial]
    async fn identity_file_none_suppresses_defaults_but_keeps_ambient_agent() {
        let home = TempDir::new().unwrap();
        let ssh_dir = home.path().join(".ssh");
        std::fs::create_dir(&ssh_dir).unwrap();
        write_test_key(&ssh_dir.join("id_ed25519"));
        let _home = EnvGuard::set("HOME", home.path());
        let _socket = EnvGuard::set("SSH_AUTH_SOCK", home.path().join("agent.sock"));
        let ssh_config = crate::ssh::SshConfig::parse(
            "Host target\n    IdentityFile none\n    IdentitiesOnly no\n",
        )
        .unwrap();
        let resolved = crate::ssh::tokio_client::SshConnectionConfigResolver::new()
            .with_ssh_config(Some(ssh_config))
            .resolve_for_host("target");
        assert!(resolved.auth_policy.identity_file_none);
        assert!(resolved.auth_policy.identity_files.is_empty());
        let password = Arc::new(Password::new("secret".to_string()).unwrap());

        let auth = AuthContext::new("user".into(), "target".into())
            .unwrap()
            .with_agent(true)
            .with_password(true)
            .with_pre_collected_password(Some(password))
            .with_policy(resolved.auth_policy)
            .determine_method()
            .await
            .unwrap();

        assert_eq!(method_names(auth), ["agent", "password"]);
    }

    /// Plan for a host without keys, as resolved from `config`.
    async fn prompt_plan(
        config: &str,
        prompt_available: bool,
        password: Option<&str>,
    ) -> Result<AuthMethod> {
        let config = format!("Host target\n    PubkeyAuthentication no\n{config}\n");
        let resolved = crate::ssh::tokio_client::SshConnectionConfigResolver::new()
            .with_ssh_config(Some(crate::ssh::SshConfig::parse(&config).unwrap()))
            .resolve_for_host("target");
        let password = password.map(|value| Arc::new(Password::new(value.to_string()).unwrap()));
        AuthContext::new("user".into(), "host.example".into())
            .unwrap()
            .with_password(password.is_some())
            .with_pre_collected_password(password)
            .with_prompt_available(prompt_available)
            .with_policy(resolved.auth_policy)
            .determine_method()
            .await
    }

    #[tokio::test]
    async fn keyboard_interactive_follows_the_preferred_order() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let asking = "keyboard-interactive:3:host.example";
        let typing = "password-prompt:3:host.example";
        for (config, password, expected) in [
            ("", None, vec![asking, typing]),
            (
                "    PreferredAuthentications password,keyboard-interactive",
                None,
                vec![typing, asking],
            ),
            (
                "    PreferredAuthentications Keyboard-Interactive,keyboard-interactive",
                None,
                vec![asking],
            ),
            (
                "    NumberOfPasswordPrompts 2\n    HostKeyAlias alias",
                None,
                vec!["keyboard-interactive:2:alias", "password-prompt:2:alias"],
            ),
            // The collected password goes first, and prompting stays possible.
            ("", Some("secret"), vec!["password", asking]),
            (
                "    PasswordAuthentication no",
                Some("secret"),
                vec![asking],
            ),
            (
                "    PreferredAuthentications keyboard-interactive",
                Some("secret"),
                vec![asking],
            ),
        ] {
            let plan = prompt_plan(config, true, password).await.unwrap();
            assert_eq!(method_names(plan), expected, "{config:?} {password:?}");
        }
    }

    /// `--password` moves the password before the prompts, not before the keys.
    #[tokio::test]
    async fn a_collected_password_follows_keys_and_precedes_prompts() {
        use russh::keys::ssh_key::{Algorithm, LineEnding};

        let directory = tempfile::tempdir().unwrap();
        let key_path = directory.path().join("id");
        let key = russh::keys::PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        crate::test_helpers::write_private(
            &key_path,
            key.to_openssh(LineEnding::LF).unwrap().as_bytes(),
        );
        let policy = SshAuthenticationPolicy {
            identities_only: true,
            ..SshAuthenticationPolicy::default()
        };
        let password = Password::new("secret".to_string()).unwrap();
        let plan = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_key_path(Some(key_path))
            .unwrap()
            .with_password(true)
            .with_pre_collected_password(Some(Arc::new(password)))
            .with_prompt_available(true)
            .with_policy(policy)
            .determine_method()
            .await
            .unwrap();
        assert_eq!(
            method_names(plan),
            ["key:id", "password", "keyboard-interactive:3:host"]
        );
    }

    #[tokio::test]
    async fn keyboard_interactive_is_planned_only_when_it_can_prompt() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        for (config, prompt_available) in [
            ("    KbdInteractiveAuthentication no", true),
            ("    ChallengeResponseAuthentication no", true),
            ("    PreferredAuthentications password", true),
            ("", false),
        ] {
            // The collected password keeps the plan from being empty.
            let plan = prompt_plan(config, prompt_available, Some("secret"))
                .await
                .unwrap();
            let skipped = split_skipped(plan.clone()).1.map(|(methods, _)| methods);
            let expected = (!prompt_available).then(|| vec!["keyboard-interactive"]);
            assert_eq!(skipped, expected, "{config:?}");
            assert_eq!(method_names(plan), ["password"], "{config:?}");
        }
        // Without any other method the error says it.
        for (config, skipped) in [
            ("", "keyboard-interactive and password"),
            ("    KbdInteractiveAuthentication no", "password"),
            ("    PasswordAuthentication no", "keyboard-interactive"),
        ] {
            let error = prompt_plan(config, false, None).await.unwrap_err();
            let note = format!("bssh: Skipped {skipped}, because nobody can be asked: ");
            assert!(error.to_string().contains(&note), "{config:?}: {error}");
        }
        for config in [
            "    BatchMode yes",
            "    PasswordAuthentication no\n    BatchMode yes",
        ] {
            for prompt_available in [true, false] {
                let error = prompt_plan(config, prompt_available, None).await;
                let error = error.unwrap_err().to_string();
                assert!(!error.contains("Skipped"), "{config:?}: {error}");
            }
        }

        let policy = SshAuthenticationPolicy {
            number_of_password_prompts: 0,
            ..SshAuthenticationPolicy::default()
        };
        let context = AuthContext::new("user".into(), "host".into())
            .unwrap()
            .with_prompt_available(true)
            .with_policy(policy);
        assert!(context.keyboard_interactive_method().is_none());
    }
}
