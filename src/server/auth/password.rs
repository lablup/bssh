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

//! Password authentication verifier.
//!
//! This module provides the [`PasswordVerifier`] which implements password
//! authentication using Argon2id hashing with proper security measures.
//!
//! # Security Features
//!
//! - **Argon2id hashing**: Uses the recommended password hashing algorithm
//! - **Timing attack mitigation**: Ensures constant-time verification
//! - **Memory cleanup**: Uses `zeroize` for secure password memory cleanup
//! - **User enumeration protection**: Performs dummy verification for non-existent users
//!
//! # Configuration
//!
//! Users can be configured in two ways:
//!
//! 1. **External file**: A YAML file containing user definitions
//! 2. **Inline configuration**: Users defined directly in the server config
//!
//! # Example
//!
//! ```no_run
//! use bssh::server::auth::password::{PasswordAuthConfig, PasswordVerifier};
//! use std::path::PathBuf;
//!
//! # async fn example() -> anyhow::Result<()> {
//! let config = PasswordAuthConfig {
//!     users_file: Some(PathBuf::from("/etc/bssh/users.yaml")),
//!     users: vec![],
//! };
//!
//! let verifier = PasswordVerifier::new(config).await?;
//! let result = verifier.verify("username", "password").await?;
//! # Ok(())
//! # }
//! ```

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHasher, PasswordVerifier as _, phc::PasswordHash},
};
use async_trait::async_trait;
use russh::keys::ssh_key::PublicKey;
use serde::Deserialize;
use tokio::sync::{RwLock, Semaphore};
use zeroize::Zeroizing;

use super::provider::AuthProvider;
use crate::server::config::{UserDefinition, yaml};
use crate::server::environment;
use crate::shared::auth_types::{AuthResult, UserInfo};
use crate::shared::validation::validate_username;

/// Configuration for password authentication.
#[derive(Debug, Clone, Default)]
pub struct PasswordAuthConfig {
    /// Path to YAML file containing user definitions.
    pub users_file: Option<PathBuf>,

    /// Inline user definitions.
    pub users: Vec<UserDefinition>,
}

impl PasswordAuthConfig {
    /// Create a new configuration with a users file path.
    pub fn with_users_file(path: impl Into<PathBuf>) -> Self {
        Self {
            users_file: Some(path.into()),
            users: vec![],
        }
    }

    /// Create a new configuration with inline users.
    pub fn with_users(users: Vec<UserDefinition>) -> Self {
        Self {
            users_file: None,
            users,
        }
    }
}

/// Password verifier with Argon2id hashing.
///
/// This struct implements secure password verification with:
/// - Argon2id password hashing (also supports bcrypt for compatibility)
/// - Timing attack mitigation
/// - User enumeration protection
/// - Secure memory handling via `zeroize`
pub struct PasswordVerifier {
    /// Configuration for password authentication.
    config: PasswordAuthConfig,

    /// Loaded users (keyed by username).
    users: RwLock<HashMap<String, UserDefinition>>,

    /// The shell of users without one.
    default_shell: Option<PathBuf>,

    hashing: Arc<Hashing>,
}

impl PasswordVerifier {
    /// Create a new password verifier.
    ///
    /// This loads users from the configuration on initialization.
    ///
    /// # Arguments
    ///
    /// * `config` - Password authentication configuration
    ///
    /// # Returns
    ///
    /// A new password verifier, or an error if user loading fails.
    pub async fn new(config: PasswordAuthConfig) -> Result<Self> {
        Self::load(config)
    }

    /// Like [`Self::new`], outside of asynchronous code.
    pub fn load(config: PasswordAuthConfig) -> Result<Self> {
        let users = load_users(&config)?;
        tracing::info!(user_count = users.len(), "Users loaded");
        Ok(Self {
            config,
            users: RwLock::new(users),
            default_shell: None,
            hashing: Arc::new(Hashing::new()?),
        })
    }

    /// Set the shell of the users that have none of their own.
    pub fn with_default_shell(mut self, shell: impl Into<PathBuf>) -> Self {
        self.default_shell = Some(shell.into());
        self
    }

    /// Reload users from configuration.
    ///
    /// This method reloads users from both the users file (if configured)
    /// and inline user definitions. Inline users override file users.
    ///
    /// # Errors
    ///
    /// The users file cannot be read, or a user of it has wrong settings. The
    /// users stay as they were then.
    pub async fn reload_users(&self) -> Result<()> {
        let content = match &self.config.users_file {
            Some(path) => Some(
                tokio::fs::read_to_string(path)
                    .await
                    .with_context(|| cannot_read(path))?,
            ),
            None => None,
        };
        let users = merge_users(&self.config, content.as_deref())?;
        let mut current = self.users.write().await;
        // Flag changed users that can never log in. The auth path already fails
        // closed, this only surfaces the misconfiguration. Never log the hash.
        for (name, user) in &users {
            if !is_supported_hash_format(&user.password_hash) && current.get(name) != Some(user) {
                tracing::warn!(
                    user = %name,
                    "Unsupported password hash format; supported formats are Argon2id (bssh-server hash-password) and bcrypt ($2a$/$2b$/$2x$/$2y$). This user cannot log in with a password."
                );
            }
        }
        tracing::debug!(user_count = users.len(), "Users loaded again");
        *current = users;
        Ok(())
    }

    /// Verify a password for a user.
    ///
    /// This method implements timing attack mitigation by ensuring
    /// verification takes a minimum amount of time, regardless of
    /// whether the user exists or the password is correct.
    ///
    /// # Arguments
    ///
    /// * `username` - The username to verify
    /// * `password` - The password to verify
    ///
    /// # Returns
    ///
    /// `Ok(true)` if the password is correct, `Ok(false)` otherwise.
    pub async fn verify(&self, username: &str, password: &str) -> Result<bool> {
        // Wrap password in Zeroizing for secure cleanup
        let password = Zeroizing::new(password.to_string());

        // Timing attack mitigation: ensure minimum time for verification
        let start = Instant::now();
        let min_time = Duration::from_millis(100);

        let result = self.verify_internal(username, &password).await;

        // Normalize timing by sleeping if we finished early
        let elapsed = start.elapsed();
        if elapsed < min_time {
            tokio::time::sleep(min_time - elapsed).await;
        }

        result
    }

    /// Internal verification logic.
    async fn verify_internal(&self, username: &str, password: &Zeroizing<String>) -> Result<bool> {
        let hash = match validate_username(username) {
            // The hash is copied, so that the users can change during the check.
            Ok(name) => {
                let users = self.users.read().await;
                users.get(&name).map(|user| user.password_hash.clone())
            }
            Err(_) => None,
        };
        let is_user = hash.is_some();
        let hash = hash.filter(|hash| {
            let is_known = hash.starts_with("$argon2") || hash.starts_with("$2");
            if !is_known {
                tracing::warn!(user = %username, "Unknown password hash format");
            }
            is_known
        });
        // Without a hash, the check fails after the same work.
        let verified = self.hashing.verify(password.clone(), hash).await?;
        if verified {
            tracing::info!(user = %username, "Password authentication successful");
        } else if is_user {
            tracing::debug!(user = %username, "Password authentication failed: incorrect password");
        } else {
            tracing::debug!(user = %username, "Password authentication failed: no such user");
        }
        Ok(verified)
    }

    /// Get user information for an authenticated user.
    ///
    /// # Arguments
    ///
    /// * `username` - The username to get info for
    ///
    /// # Returns
    ///
    /// User information if the user exists, None otherwise.
    pub async fn get_user(&self, username: &str) -> Option<UserInfo> {
        let users: tokio::sync::RwLockReadGuard<'_, HashMap<String, UserDefinition>> =
            self.users.read().await;
        users.get(username).map(|u| {
            let mut info = UserInfo::new(&u.name).with_env(u.env.clone());

            if let Some(home) = &u.home {
                info = info.with_home_dir(home.clone());
            }
            if let Some(shell) = u.shell.as_ref().or(self.default_shell.as_ref()) {
                info = info.with_shell(shell.clone());
            }

            info
        })
    }

    /// Check if a user exists (for user enumeration, use with caution).
    ///
    /// # Warning
    ///
    /// This method reveals whether a user exists. Consider using
    /// `verify` instead which provides timing attack protection.
    pub async fn user_exists_internal(&self, username: &str) -> bool {
        let users: tokio::sync::RwLockReadGuard<'_, HashMap<String, UserDefinition>> =
            self.users.read().await;
        users.contains_key(username)
    }
}

/// Checks passwords against hashes.
///
/// A check takes many milliseconds and megabytes on purpose, and clients can ask
/// for one without a login. So the checks have threads of their own, and use at
/// most half of the processors at a time. The others wait in order.
struct Hashing {
    permits: Arc<Semaphore>,

    /// Pre-computed dummy hash for timing attack mitigation.
    /// This hash is verified against when the user doesn't exist.
    dummy_hash: String,

    /// Number of `verify_dummy_hash` calls, used by tests to check that every
    /// failure path does the same hashing work without relying on wall-clock time.
    #[cfg(test)]
    dummy_hash_calls: std::sync::atomic::AtomicUsize,
}

impl Hashing {
    fn new() -> Result<Self> {
        let processors = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        Ok(Self {
            permits: Arc::new(Semaphore::new((processors / 2).max(1))),
            dummy_hash: hash_password("dummy_password_for_timing_attack_mitigation")?,
            #[cfg(test)]
            dummy_hash_calls: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Whether `password` has this `hash`, which is Argon2 or bcrypt.
    async fn verify(
        self: &Arc<Self>,
        password: Zeroizing<String>,
        hash: Option<String>,
    ) -> Result<bool> {
        let permit = Arc::clone(&self.permits).acquire_owned().await?;
        let hashing = Arc::clone(self);
        let check = move || {
            // The check goes on when the client leaves, and counts until its end.
            let _permit = permit;
            hashing.verify_now(&password, hash.as_deref())
        };
        tokio::task::spawn_blocking(check)
            .await
            .context("The check of a password has failed")?
    }

    fn verify_now(&self, password: &Zeroizing<String>, hash: Option<&str>) -> Result<bool> {
        let Some(hash) = hash else {
            self.verify_dummy_hash(password);
            return Ok(false);
        };
        if hash.starts_with("$argon2") {
            // Malformed hash fails fast; do the dummy work so the response time
            // matches users with a usable hash.
            return verify_argon2(password.as_bytes(), hash).inspect_err(|_| {
                self.verify_dummy_hash(password);
            });
        }
        // bcrypt hash format ($2a$, $2b$, $2x$, $2y$)
        Ok(
            bcrypt::verify(password.as_str(), hash).unwrap_or_else(|error| {
                tracing::warn!(%error, "bcrypt verification error");
                // Malformed hash fails before any hashing; do the dummy work.
                self.verify_dummy_hash(password);
                false
            }),
        )
    }

    /// Perform dummy hash verification for timing attack mitigation.
    ///
    /// This ensures that verification takes the same amount of time
    /// regardless of whether the user exists.
    fn verify_dummy_hash(&self, password: &Zeroizing<String>) {
        #[cfg(test)]
        self.dummy_hash_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _ = verify_password_hash(password, &self.dummy_hash);
    }
}

/// Verify password against an Argon2 hash.
fn verify_argon2(password: &[u8], hash_str: &str) -> Result<bool> {
    let hash = PasswordHash::new(hash_str)
        .map_err(|e| anyhow::anyhow!("Invalid Argon2 hash format: {}", e))?;
    if !is_complete_argon2(&hash) {
        // argon2 reports PasswordInvalid for these without hashing anything,
        // so surface them as malformed to keep the dummy-hash timing path.
        anyhow::bail!("Invalid Argon2 hash format: missing salt or hash output");
    }
    match Argon2::default().verify_password(password, &hash) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::PasswordInvalid) => Ok(false),
        Err(e) => Err(anyhow::anyhow!("Argon2 verification error: {}", e)),
    }
}

#[async_trait]
impl AuthProvider for PasswordVerifier {
    async fn verify_publickey(&self, _username: &str, _key: &PublicKey) -> Result<AuthResult> {
        // Password verifier doesn't handle public key auth
        Ok(AuthResult::Reject)
    }

    async fn verify_password(&self, username: &str, password: &str) -> Result<AuthResult> {
        match self.verify(username, password).await {
            Ok(true) => Ok(AuthResult::Accept),
            Ok(false) => Ok(AuthResult::Reject),
            Err(e) => {
                tracing::error!(
                    user = %username,
                    error = %e,
                    "Error during password verification"
                );
                Ok(AuthResult::Reject)
            }
        }
    }

    async fn get_user_info(&self, username: &str) -> Result<Option<UserInfo>> {
        Ok(self.get_user(username).await)
    }

    async fn user_exists(&self, username: &str) -> Result<bool> {
        // SECURITY: Use timing-safe verification to prevent user enumeration
        // We always do a full verification cycle regardless of user existence
        let start = Instant::now();
        let min_time = Duration::from_millis(50);

        let exists = self.user_exists_internal(username).await;

        // Normalize timing
        let elapsed = start.elapsed();
        if elapsed < min_time {
            tokio::time::sleep(min_time - elapsed).await;
        }

        Ok(exists)
    }
}

/// Users file structure for YAML parsing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UsersFile {
    users: Vec<UserDefinition>,
}

fn cannot_read(path: &Path) -> String {
    format!("Failed to read users_file: {}", path.display())
}

/// Load the users of `config`, by name.
///
/// # Errors
///
/// The users file cannot be read, or a user has wrong settings.
pub(in crate::server) fn load_users(
    config: &PasswordAuthConfig,
) -> Result<HashMap<String, UserDefinition>> {
    let content = match &config.users_file {
        Some(path) => Some(std::fs::read_to_string(path).with_context(|| cannot_read(path))?),
        None => None,
    };
    merge_users(config, content.as_deref())
}

/// The users of the file with this `content`, and those of `config`, which
/// replace users of the file.
fn merge_users(
    config: &PasswordAuthConfig,
    content: Option<&str>,
) -> Result<HashMap<String, UserDefinition>> {
    let mut users = HashMap::new();
    if let (Some(path), Some(content)) = (&config.users_file, content) {
        let of_file: UsersFile = yaml::parse(content)
            .with_context(|| format!("Failed to parse users_file: {}", path.display()))?;
        for user in of_file.users {
            check_user(&user).with_context(|| format!("users_file: {}", path.display()))?;
            users.insert(user.name.clone(), user);
        }
    }
    for user in &config.users {
        check_user(user).context("users")?;
        users.insert(user.name.clone(), user.clone());
    }
    Ok(users)
}

/// Check the settings of a user that can never be right. The shell may still
/// come, and the login looks for it.
fn check_user(user: &UserDefinition) -> Result<()> {
    for (name, value) in &user.env {
        if let Some(problem) = environment::problem(name, value) {
            anyhow::bail!("user {}: env: {name:?} {problem}", user.name);
        }
    }
    Ok(())
}

/// Generate an Argon2id password hash.
///
/// This function generates a secure password hash using Argon2id
/// with recommended parameters.
///
/// # Arguments
///
/// * `password` - The plaintext password to hash
///
/// # Returns
///
/// The Argon2id hash string, or an error if hashing fails.
///
/// # Example
///
/// ```no_run
/// use bssh::server::auth::password::hash_password;
///
/// let hash = hash_password("my_secure_password").unwrap();
/// println!("Hash: {}", hash);
/// ```
pub fn hash_password(password: &str) -> Result<String> {
    // Use Argon2id with secure parameters
    // These parameters balance security and performance:
    // - m=19456 KiB (19 MiB memory)
    // - t=2 iterations
    // - p=1 parallelism
    let params = Params::new(
        19456, // m_cost (memory in KiB)
        2,     // t_cost (iterations)
        1,     // p_cost (parallelism)
        None,  // output_len (use default)
    )
    .map_err(|e| anyhow::anyhow!("Invalid Argon2 parameters: {}", e))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let hash: PasswordHash = argon2
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow::anyhow!("Failed to hash password: {}", e))?;

    Ok(hash.to_string())
}

/// Verify a password against an Argon2id hash.
///
/// # Arguments
///
/// * `password` - The plaintext password
/// * `hash` - The Argon2id hash string
///
/// # Returns
///
/// `true` if the password matches, `false` otherwise.
pub fn verify_password_hash(password: &str, hash: &str) -> Result<bool> {
    let parsed_hash =
        PasswordHash::new(hash).map_err(|e| anyhow::anyhow!("Invalid hash format: {}", e))?;

    let argon2 = Argon2::default();

    match argon2.verify_password(password.as_bytes(), &parsed_hash) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::PasswordInvalid) => Ok(false),
        Err(e) => Err(anyhow::anyhow!("Verification error: {}", e)),
    }
}

/// Check whether a stored hash is in a format the verifier can handle.
///
/// Mirrors the formats accepted by [`Hashing`] (Argon2 and bcrypt) without
/// changing its dispatch. Used only to warn.
pub(in crate::server) fn is_supported_hash_format(hash: &str) -> bool {
    if hash.starts_with("$argon2") {
        return PasswordHash::new(hash).is_ok_and(|h| is_complete_argon2(&h));
    }
    hash.starts_with("$2a$")
        || hash.starts_with("$2b$")
        || hash.starts_with("$2x$")
        || hash.starts_with("$2y$")
}

/// An Argon2 PHC string can parse without a salt or hash output (for example
/// `$argon2id`), but such a hash can never verify a password.
fn is_complete_argon2(hash: &PasswordHash) -> bool {
    hash.salt.is_some() && hash.hash.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering::Relaxed;
    use std::time::Instant;

    #[test]
    fn test_hash_password() {
        let password = "test_password_123";
        let hash = hash_password(password).unwrap();

        // Verify the hash starts with the Argon2id identifier
        assert!(hash.starts_with("$argon2id$"));

        // Verify the hash can be parsed
        let parsed = PasswordHash::new(&hash).unwrap();
        assert_eq!(parsed.algorithm, argon2::Algorithm::Argon2id.ident());
    }

    #[test]
    fn test_verify_password_hash() {
        let password = "test_password_123";
        let hash = hash_password(password).unwrap();

        // Correct password should verify
        assert!(verify_password_hash(password, &hash).unwrap());

        // Incorrect password should not verify
        assert!(!verify_password_hash("wrong_password", &hash).unwrap());
    }

    #[test]
    fn test_hash_uniqueness() {
        let password = "same_password";
        let hash1 = hash_password(password).unwrap();
        let hash2 = hash_password(password).unwrap();

        // Each hash should be unique due to random salt
        assert_ne!(hash1, hash2);

        // Both should verify correctly
        assert!(verify_password_hash(password, &hash1).unwrap());
        assert!(verify_password_hash(password, &hash2).unwrap());
    }

    #[test]
    fn test_verify_invalid_hash_format() {
        let result = verify_password_hash("password", "invalid_hash");
        assert!(result.is_err());
    }

    #[test]
    fn test_password_auth_config_with_users_file() {
        let config = PasswordAuthConfig::with_users_file("/etc/bssh/users.yaml");
        assert!(config.users_file.is_some());
        assert!(config.users.is_empty());
    }

    #[test]
    fn test_password_auth_config_with_users() {
        let users = vec![UserDefinition {
            name: "testuser".to_string(),
            password_hash: hash_password("password").unwrap(),
            shell: None,
            home: None,
            env: HashMap::new(),
        }];

        let config = PasswordAuthConfig::with_users(users);
        assert!(config.users_file.is_none());
        assert_eq!(config.users.len(), 1);
    }

    #[tokio::test]
    async fn test_password_verifier_inline_users() {
        let hash = hash_password("correct_password").unwrap();
        let users = vec![UserDefinition {
            name: "testuser".to_string(),
            password_hash: hash,
            shell: None,
            home: None,
            env: HashMap::new(),
        }];

        let config = PasswordAuthConfig::with_users(users);
        let verifier = PasswordVerifier::new(config).await.unwrap();

        // Correct password should verify
        assert!(
            verifier
                .verify("testuser", "correct_password")
                .await
                .unwrap()
        );

        // Incorrect password should not verify
        assert!(!verifier.verify("testuser", "wrong_password").await.unwrap());

        // Non-existent user should not verify
        assert!(!verifier.verify("nonexistent", "password").await.unwrap());
    }

    #[tokio::test]
    async fn test_password_verifier_bcrypt_compatibility() {
        // Create a bcrypt hash
        let bcrypt_hash = bcrypt::hash("bcrypt_password", 4).unwrap();
        let users = vec![UserDefinition {
            name: "bcryptuser".to_string(),
            password_hash: bcrypt_hash,
            shell: None,
            home: None,
            env: HashMap::new(),
        }];

        let config = PasswordAuthConfig::with_users(users);
        let verifier = PasswordVerifier::new(config).await.unwrap();

        // bcrypt password should verify
        assert!(
            verifier
                .verify("bcryptuser", "bcrypt_password")
                .await
                .unwrap()
        );

        // Wrong password should not verify
        assert!(!verifier.verify("bcryptuser", "wrong").await.unwrap());
    }

    #[tokio::test]
    #[ignore = "Timing-based test is flaky in CI; run locally with: cargo test test_password_verifier_timing_attack_mitigation --lib -- --ignored"]
    async fn test_password_verifier_timing_attack_mitigation() {
        let hash = hash_password("password").unwrap();
        let users = vec![UserDefinition {
            name: "testuser".to_string(),
            password_hash: hash,
            shell: None,
            home: None,
            env: HashMap::new(),
        }];

        let config = PasswordAuthConfig::with_users(users);
        let verifier = PasswordVerifier::new(config).await.unwrap();

        // Measure time for existing user with wrong password
        let start = Instant::now();
        let _ = verifier.verify("testuser", "wrong_password").await;
        let time_existing = start.elapsed();

        // Measure time for non-existing user
        let start = Instant::now();
        let _ = verifier.verify("nonexistent_user", "password").await;
        let time_nonexistent = start.elapsed();

        // Both should take at least the minimum time (100ms)
        assert!(time_existing >= Duration::from_millis(90)); // Allow small margin
        assert!(time_nonexistent >= Duration::from_millis(90));

        // The times should be roughly similar (within 200ms margin for CI environments)
        // CI environments have high timing variability due to shared resources
        let diff = time_existing.abs_diff(time_nonexistent);
        assert!(
            diff < Duration::from_millis(200),
            "Timing difference too large: {:?}",
            diff
        );
    }

    #[tokio::test]
    async fn test_password_verifier_invalid_username() {
        let config = PasswordAuthConfig::default();
        let verifier = PasswordVerifier::new(config).await.unwrap();

        // Path traversal attempt should fail safely
        let result = verifier.verify("../etc/passwd", "password").await;
        assert!(result.is_ok());
        assert!(!result.unwrap());

        // Empty username should fail safely
        let result = verifier.verify("", "password").await;
        assert!(result.is_ok());
        assert!(!result.unwrap());
    }

    #[tokio::test]
    async fn test_password_verifier_get_user() {
        let hash = hash_password("password").unwrap();
        let users = vec![UserDefinition {
            name: "testuser".to_string(),
            password_hash: hash,
            shell: Some(PathBuf::from("/bin/bash")),
            home: Some(PathBuf::from("/home/testuser")),
            env: HashMap::new(),
        }];

        let config = PasswordAuthConfig::with_users(users);
        let verifier = PasswordVerifier::new(config).await.unwrap();

        // Existing user should return info
        let user_info = verifier.get_user("testuser").await;
        assert!(user_info.is_some());
        let info = user_info.unwrap();
        assert_eq!(info.username, "testuser");
        assert_eq!(info.shell, PathBuf::from("/bin/bash"));
        assert_eq!(info.home_dir, PathBuf::from("/home/testuser"));

        // Non-existing user should return None
        let user_info = verifier.get_user("nonexistent").await;
        assert!(user_info.is_none());
    }

    #[tokio::test]
    async fn test_auth_provider_trait() {
        let hash = hash_password("password").unwrap();
        let users = vec![UserDefinition {
            name: "testuser".to_string(),
            password_hash: hash,
            shell: None,
            home: None,
            env: HashMap::new(),
        }];

        let config = PasswordAuthConfig::with_users(users);
        let verifier = PasswordVerifier::new(config).await.unwrap();

        // Test verify_password via AuthProvider trait
        let result = verifier
            .verify_password("testuser", "password")
            .await
            .unwrap();
        assert!(result.is_accepted());

        let result = verifier.verify_password("testuser", "wrong").await.unwrap();
        assert!(result.is_rejected());

        // Test get_user_info via AuthProvider trait
        let info = verifier.get_user_info("testuser").await.unwrap();
        assert!(info.is_some());

        // Test user_exists via AuthProvider trait
        let exists = verifier.user_exists("testuser").await.unwrap();
        assert!(exists);

        let exists = verifier.user_exists("nonexistent").await.unwrap();
        assert!(!exists);

        // Test verify_publickey (should always reject)
        let key_str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let key = russh::keys::parse_public_key_base64(key_str.split_whitespace().nth(1).unwrap())
            .unwrap();
        let result = verifier.verify_publickey("testuser", &key).await.unwrap();
        assert!(result.is_rejected());
    }

    #[tokio::test]
    async fn test_password_verifier_reload_users() {
        let hash = hash_password("password").unwrap();
        let users = vec![UserDefinition {
            name: "user1".to_string(),
            password_hash: hash.clone(),
            shell: None,
            home: None,
            env: HashMap::new(),
        }];

        let config = PasswordAuthConfig::with_users(users);
        let verifier = PasswordVerifier::new(config).await.unwrap();

        // Initial user should exist
        assert!(verifier.user_exists_internal("user1").await);
        assert!(!verifier.user_exists_internal("user2").await);

        // Reload should work without error
        let result = verifier.reload_users().await;
        assert!(result.is_ok());
    }

    #[test]
    fn test_empty_password() {
        // Empty password should still hash correctly
        let hash = hash_password("").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password_hash("", &hash).unwrap());
        assert!(!verify_password_hash("notempty", &hash).unwrap());
    }

    #[test]
    fn test_unicode_password() {
        // Unicode passwords should work correctly
        let password = "p@ssw\u{00f6}rd\u{1f512}";
        let hash = hash_password(password).unwrap();
        assert!(verify_password_hash(password, &hash).unwrap());
        assert!(!verify_password_hash("password", &hash).unwrap());
    }

    #[test]
    fn test_long_password() {
        // Long passwords should work correctly
        let password = "a".repeat(1000);
        let hash = hash_password(&password).unwrap();
        assert!(verify_password_hash(&password, &hash).unwrap());
        assert!(!verify_password_hash(&"a".repeat(999), &hash).unwrap());
    }

    #[test]
    fn test_is_supported_hash_format() {
        assert!(is_supported_hash_format(&hash_password("pw").unwrap()));
        assert!(is_supported_hash_format(&bcrypt::hash("pw", 4).unwrap()));
        assert!(is_supported_hash_format(&bcrypt_2x_hash("pw2x")));
        for bad in [
            "$6$rounds=5000$salt$hash",
            "$5$salt$hash",
            "*",
            "!",
            "",
            "$argon2id$v=19$",
            "$argon2id",
            "$argon2id$v=19$m=19456,t=2,p=1",
            "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0",
        ] {
            assert!(!is_supported_hash_format(bad), "should reject {bad:?}");
        }
    }

    /// Build a `$2x$` hash from a cost-4 bcrypt hash by swapping the version.
    fn bcrypt_2x_hash(password: &str) -> String {
        let hash = bcrypt::hash(password, 4).unwrap();
        format!("$2x{}", &hash[3..])
    }

    fn user_with_hash(name: &str, hash: String) -> UserDefinition {
        UserDefinition {
            name: name.to_string(),
            password_hash: hash,
            shell: None,
            home: None,
            env: HashMap::new(),
        }
    }

    #[tokio::test]
    async fn test_verifier_builds_with_unsupported_hashes() {
        let users = vec![
            user_with_hash("locked", "*".to_string()),
            user_with_hash("shacrypt", "$6$rounds=5000$saltsalt$abc".to_string()),
        ];
        let verifier = PasswordVerifier::new(PasswordAuthConfig::with_users(users)).await;
        assert!(verifier.is_ok());
    }

    #[tokio::test]
    async fn test_unsupported_hashes_reject_all_password_lengths() {
        let users = vec![
            user_with_hash("star", "*".to_string()),
            user_with_hash("bang", "!".to_string()),
            user_with_hash("empty", String::new()),
            user_with_hash("shacrypt", "$6$rounds=5000$saltsalt$abc".to_string()),
            user_with_hash("argonuser", hash_password("argon_pw").unwrap()),
            user_with_hash("bcryptuser", bcrypt::hash("bcrypt_pw", 4).unwrap()),
        ];
        let verifier = PasswordVerifier::new(PasswordAuthConfig::with_users(users))
            .await
            .unwrap();

        for user in ["star", "bang", "empty", "shacrypt"] {
            for len in [0usize, 1, 72, 256, 257, 1024] {
                let pw = "a".repeat(len);
                assert!(
                    !verifier.verify(user, &pw).await.unwrap(),
                    "user {user} must not authenticate with a password of length {len}"
                );
            }
        }

        assert!(verifier.verify("argonuser", "argon_pw").await.unwrap());
        assert!(!verifier.verify("argonuser", "wrong").await.unwrap());
        assert!(verifier.verify("bcryptuser", "bcrypt_pw").await.unwrap());
        assert!(!verifier.verify("bcryptuser", "wrong").await.unwrap());
    }

    #[tokio::test]
    async fn test_bcrypt_2x_hash_verifies() {
        let hash = bcrypt_2x_hash("pw2x");
        assert!(hash.starts_with("$2x$"));
        let users = vec![user_with_hash("legacy", hash)];
        let verifier = PasswordVerifier::new(PasswordAuthConfig::with_users(users))
            .await
            .unwrap();
        assert!(verifier.verify("legacy", "pw2x").await.unwrap());
        assert!(!verifier.verify("legacy", "wrong").await.unwrap());
    }

    async fn dummy_calls_for(
        verifier: &PasswordVerifier,
        user: &str,
        password: &str,
    ) -> (usize, Result<bool>) {
        use std::sync::atomic::Ordering;
        let before = verifier.hashing.dummy_hash_calls.load(Ordering::Relaxed);
        let result = verifier
            .verify_internal(user, &Zeroizing::new(password.to_string()))
            .await;
        let after = verifier.hashing.dummy_hash_calls.load(Ordering::Relaxed);
        (after - before, result)
    }

    #[tokio::test]
    async fn test_unusable_hashes_run_dummy_hash_once() {
        let bad_version_bcrypt = format!("$2z$04${}", "A".repeat(53));
        assert_eq!(bad_version_bcrypt.len(), 60);
        let unusable = [
            ("star", "*".to_string()),
            ("bang", "!".to_string()),
            ("empty", String::new()),
            ("shacrypt", "$6$rounds=5000$saltsalt$abc".to_string()),
            ("badargon", "$argon2id$v=19$".to_string()),
            ("nosalt", "$argon2id$v=19$m=19456,t=2,p=1".to_string()),
            (
                "nooutput",
                "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0".to_string(),
            ),
            ("badbcrypt", bad_version_bcrypt),
        ];
        let mut users: Vec<UserDefinition> = unusable
            .iter()
            .map(|(n, h)| user_with_hash(n, h.clone()))
            .collect();
        users.push(user_with_hash(
            "argonuser",
            hash_password("argon_pw").unwrap(),
        ));
        users.push(user_with_hash(
            "bcryptuser",
            bcrypt::hash("bcrypt_pw", 4).unwrap(),
        ));
        let verifier = PasswordVerifier::new(PasswordAuthConfig::with_users(users))
            .await
            .unwrap();

        for (name, _) in &unusable {
            let (calls, result) = dummy_calls_for(&verifier, name, "any_password").await;
            assert_eq!(calls, 1, "user {name} should trigger one dummy hash");
            if ["badargon", "nosalt", "nooutput"].contains(name) {
                assert!(result.is_err(), "malformed Argon2 must stay an error");
            } else {
                assert!(!result.unwrap());
            }
        }

        let (calls, result) = dummy_calls_for(&verifier, "nosuchuser", "any_password").await;
        assert_eq!(calls, 1);
        assert!(!result.unwrap());

        for (name, good, bad) in [
            ("argonuser", "argon_pw", "wrong"),
            ("bcryptuser", "bcrypt_pw", "wrong"),
        ] {
            let (calls, result) = dummy_calls_for(&verifier, name, good).await;
            assert_eq!(calls, 0, "valid {name} must not run the dummy hash");
            assert!(result.unwrap());
            let (calls, result) = dummy_calls_for(&verifier, name, bad).await;
            assert_eq!(calls, 0, "valid {name} must not run the dummy hash");
            assert!(!result.unwrap());
        }
    }

    /// A check takes many milliseconds. On a thread of the runtime, it would hold
    /// up the sessions of others, and with the users a new connection.
    #[tokio::test]
    async fn a_password_check_does_not_hold_up_others() {
        let users = vec![user_with_hash("user", hash_password("right").unwrap())];
        let verifier = PasswordVerifier::new(PasswordAuthConfig::with_users(users))
            .await
            .unwrap();
        for (user, password, expected) in [
            ("user", "right", true),
            ("user", "wrong", false),
            ("nobody", "right", false),
            ("not valid", "right", false),
        ] {
            let password = Zeroizing::new(password.to_string());
            let mut check = std::pin::pin!(verifier.verify_internal(user, &password));
            assert!(futures::poll!(&mut check).is_pending(), "{user}");
            assert!(verifier.users.try_write().is_ok(), "{user}");
            assert_eq!(check.await.unwrap(), expected, "{user}");
        }
    }

    /// However many clients ask, some processors stay free for others.
    #[tokio::test]
    async fn password_checks_wait_for_each_other() {
        let verifier = PasswordVerifier::new(PasswordAuthConfig::default())
            .await
            .unwrap();
        let permits = &verifier.hashing.permits;
        let most = permits.available_permits();
        let processors = std::thread::available_parallelism().unwrap().get();
        assert!(most == 1 || most <= processors / 2, "{most}");
        let all = u32::try_from(most).unwrap();
        let running = permits.acquire_many(all).await.unwrap();
        let password = Zeroizing::new("password".to_string());
        let mut check = std::pin::pin!(verifier.verify_internal("nobody", &password));
        assert!(futures::poll!(&mut check).is_pending());
        assert_eq!(verifier.hashing.dummy_hash_calls.load(Relaxed), 0);
        drop(running);
        assert!(!check.await.unwrap());
        assert_eq!(verifier.hashing.dummy_hash_calls.load(Relaxed), 1);
        assert_eq!(permits.available_permits(), most);
    }

    #[tokio::test]
    async fn test_malformed_argon2_user_is_rejected() {
        let users = vec![user_with_hash("badargon", "$argon2id$v=19$".to_string())];
        let verifier = PasswordVerifier::new(PasswordAuthConfig::with_users(users))
            .await
            .unwrap();
        assert!(verifier.verify("badargon", "pw").await.is_err());
        let result = verifier.verify_password("badargon", "pw").await.unwrap();
        assert!(matches!(result, AuthResult::Reject));
    }
}
