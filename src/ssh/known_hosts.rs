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

use super::ssh_config::diagnostic::escape_field;
use super::tokens::{canonical_host, connection_hash};
use super::tokio_client::host_verification::ensure_readable;
use super::tokio_client::{ServerCheckMethod, SshConnectionConfig};
use anyhow::{Context as _, Result, bail};
use std::collections::HashSet;
use std::env::VarError;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{LazyLock, Mutex, PoisonError};

use crate::diagnosticln as eprintln;

/// Get the default known_hosts file path
pub fn get_default_known_hosts_path() -> Option<PathBuf> {
    dirs::home_dir().map(|home| home.join(".ssh").join("known_hosts"))
}

/// The files of `UserKnownHostsFile` if it is not set.
pub(crate) const DEFAULT_USER_FILES: [&str; 2] = ["~/.ssh/known_hosts", "~/.ssh/known_hosts2"];

/// The files of `GlobalKnownHostsFile` if it is not set.
pub(crate) fn default_global_files() -> [String; 2] {
    // For tests. A release build must not take the path from its environment.
    #[cfg(debug_assertions)]
    if let Ok(path) = std::env::var("BSSH_TEST_SYSTEM_KNOWN_HOSTS") {
        return [path.clone(), format!("{path}2")];
    }
    [
        "/etc/ssh/ssh_known_hosts".to_string(),
        "/etc/ssh/ssh_known_hosts2".to_string(),
    ]
}

/// The default files of the system that can be read. As in OpenSSH, the others
/// are no error, because the user did not name them and may not be able to
/// change them.
fn readable_global_files() -> Vec<String> {
    static REPORTED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

    // Unit tests do not depend on the machine.
    if cfg!(test) && std::env::var_os("BSSH_TEST_SYSTEM_KNOWN_HOSTS").is_none() {
        return Vec::new();
    }
    let is_readable = |path: &String| match ensure_readable(path) {
        Ok(exists) => exists,
        Err(error) => {
            let mut reported = REPORTED.lock().unwrap_or_else(PoisonError::into_inner);
            if reported.insert(path.clone()) {
                tracing::info!("Ignoring {path}, which cannot be read: {error}");
            }
            false
        }
    };
    default_global_files()
        .into_iter()
        .filter(is_readable)
        .collect()
}

/// All known_hosts files that are used without any setting.
pub(crate) fn default_known_hosts_files() -> Vec<String> {
    let mut files = default_user_files();
    files.extend(readable_global_files());
    files
}

pub(crate) fn default_user_files() -> Vec<String> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    let paths = DEFAULT_USER_FILES
        .iter()
        .map(|path| home.join(path.trim_start_matches("~/")));
    paths
        .map(|path| path.to_string_lossy().into_owned())
        .collect()
}

/// Create a ServerCheckMethod for the default known_hosts files.
///
/// A missing known_hosts file is handled at verification time: it is like an
/// empty one, so strict mode rejects unknown hosts and accept-new mode records
/// them, creating the file on first recording.
pub fn get_check_method(strict_mode: StrictHostKeyChecking) -> ServerCheckMethod {
    let user_files = default_user_files();
    if user_files.is_empty() {
        warn_without_home(strict_mode);
    }
    check_method(strict_mode, user_files, readable_global_files())
}

/// Without a home directory, strict mode refuses all hosts that the system-wide
/// files do not have, and accept-new keeps the keys in memory, so that it can
/// still detect a changed key during this run.
fn warn_without_home(strict_mode: StrictHostKeyChecking) {
    let consequence = match strict_mode {
        StrictHostKeyChecking::No => return,
        StrictHostKeyChecking::Yes => "hosts that only it can have are refused",
        StrictHostKeyChecking::AcceptNew | StrictHostKeyChecking::Ask => {
            "host keys will be pinned only for this bssh process"
        }
    };
    tracing::warn!("Could not determine the known_hosts path; {consequence}");
    if strict_mode != StrictHostKeyChecking::Yes {
        eprintln!("Warning: could not determine the known_hosts path; {consequence}");
    }
}

fn check_method(
    strict_mode: StrictHostKeyChecking,
    user_files: Vec<String>,
    global_files: Vec<String>,
) -> ServerCheckMethod {
    let write_path = user_files.first().cloned();
    let files = user_files.into_iter().chain(global_files).collect();
    match strict_mode {
        StrictHostKeyChecking::Yes => ServerCheckMethod::KnownHostsFiles(files),
        StrictHostKeyChecking::AcceptNew => {
            ServerCheckMethod::AcceptNewKnownHostsFiles { files, write_path }
        }
        StrictHostKeyChecking::Ask => ServerCheckMethod::AskKnownHostsFiles { files, write_path },
        StrictHostKeyChecking::No => ServerCheckMethod::NoCheck,
    }
}

/// Select host-key verification from the effective ssh_config for a target.
///
/// OpenSSH accepts multiple user and global files. bssh preserves their
/// declared order, reads user files before global files, and records a new
/// key only into the first usable user file. Each directive replaces only the
/// default files of its own kind.
pub fn get_check_method_for_target(
    strict_mode: StrictHostKeyChecking,
    connection_config: &SshConnectionConfig,
    hostname: &str,
    port: u16,
    remote_username: &str,
) -> ServerCheckMethod {
    let (user_files, global_files) =
        known_hosts_files(connection_config, hostname, port, remote_username);
    if user_files.is_empty() && connection_config.user_known_hosts_files.is_none() {
        warn_without_home(strict_mode);
    }
    wrap_host_key_alias(
        check_method(strict_mode, user_files, global_files),
        connection_config.host_key_alias.as_deref(),
    )
}

/// The user files and the global files for a target.
fn known_hosts_files(
    connection_config: &SshConnectionConfig,
    hostname: &str,
    port: u16,
    remote_username: &str,
) -> (Vec<String>, Vec<String>) {
    let expand = |templates: &Vec<String>| {
        expand_known_hosts_files(
            templates,
            connection_config,
            hostname,
            port,
            remote_username,
        )
    };
    let user_files = connection_config.user_known_hosts_files.as_ref();
    let global_files = connection_config.global_known_hosts_files.as_ref();
    (
        user_files.map_or_else(default_user_files, expand),
        global_files.map_or_else(readable_global_files, expand),
    )
}

fn wrap_host_key_alias(method: ServerCheckMethod, alias: Option<&str>) -> ServerCheckMethod {
    match alias {
        Some(alias) => ServerCheckMethod::HostKeyAlias {
            alias: alias.to_string(),
            method: Box::new(method),
        },
        None => method,
    }
}

fn expand_known_hosts_files(
    templates: &[String],
    connection_config: &SshConnectionConfig,
    hostname: &str,
    port: u16,
    remote_username: &str,
) -> Vec<String> {
    templates
        .iter()
        .filter_map(|template| {
            // `check_configured_file` has reported an error.
            expand_known_hosts_path(template, connection_config, hostname, port, remote_username)
                .ok()?
        })
        .collect()
}

/// The paths of `UserKnownHostsFile`, `GlobalKnownHostsFile` and
/// `RevokedHostKeys`, each with the name of its option. For a jump host, this has
/// the files of the destination too, because they can refuse it.
pub(crate) fn configured_files(
    config: &SshConnectionConfig,
) -> impl Iterator<Item = (&'static str, &String)> {
    let (user, global) = ("UserKnownHostsFile", "GlobalKnownHostsFile");
    let own = [
        (user, config.user_known_hosts_files.as_ref()),
        (global, config.global_known_hosts_files.as_ref()),
        ("RevokedHostKeys", Some(&config.revoked_host_keys)),
    ];
    let of_destination = config.destination_host_key_options.as_ref().map(|options| {
        [
            (user, Some(&options.user_known_hosts_file)),
            (global, Some(&options.global_known_hosts_file)),
        ]
    });
    own.into_iter()
        .chain(of_destination.into_iter().flatten())
        .flat_map(|(option, paths)| paths.into_iter().flatten().map(move |path| (option, path)))
}

/// Check that a path has a meaning. As in OpenSSH, one with a variable that is not
/// set is an error: without the file, bssh could trust a key that the file refuses.
pub(crate) fn check_configured_file(
    (option, template): (&str, &str),
    connection_config: &SshConnectionConfig,
    hostname: &str,
    port: u16,
    remote_username: &str,
) -> Result<()> {
    expand_known_hosts_path(template, connection_config, hostname, port, remote_username)
        .map(drop)
        .with_context(|| format!("{option} '{}' cannot be used", escape_field(template)))
}

/// The path that an option names. `None` is no file: `none`, `/dev/null`, or a path
/// in the home directory if there is none.
pub(crate) fn expand_known_hosts_path(
    template: &str,
    connection_config: &SshConnectionConfig,
    hostname: &str,
    port: u16,
    remote_username: &str,
) -> Result<Option<String>> {
    if template.eq_ignore_ascii_case("none") || template == "/dev/null" {
        return Ok(None);
    }

    let home = dirs::home_dir().map(|path| path.to_string_lossy().into_owned());
    let local_username = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| whoami::username().unwrap_or_else(|_| "user".to_string()));
    let local_hostname = whoami::hostname().unwrap_or_else(|_| "localhost".to_string());
    let local_hostname_short = local_hostname.split('.').next().unwrap_or(&local_hostname);
    let original_host = connection_config
        .original_host
        .as_deref()
        .unwrap_or(hostname);
    let host_key_alias = connection_config
        .host_key_alias
        .as_deref()
        .unwrap_or(original_host);
    let jump_host = connection_config.last_jump_host();
    let port = port.to_string();
    let canonical_host = canonical_host(hostname);
    let connection_hash = connection_hash(
        &local_hostname,
        &canonical_host,
        &port,
        remote_username,
        &jump_host,
    );
    let mut expanded = String::with_capacity(template.len());
    let mut chars = template.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '$' && chars.peek() == Some(&'$') {
            chars.next();
            expanded.push('$');
            continue;
        }
        if ch == '$' && chars.peek() == Some(&'{') {
            chars.next();
            let mut name = String::new();
            loop {
                match chars.next() {
                    Some('}') => break,
                    Some(character) => name.push(character),
                    None => bail!("an environment variable is missing the closing '}}'"),
                }
            }
            if !valid_environment_name(&name) {
                bail!("'{}' is no name of a variable", escape_field(&name));
            }
            match std::env::var(&name) {
                Ok(value) => expanded.push_str(&value),
                Err(VarError::NotPresent) => bail!("the environment variable {name} is not set"),
                Err(VarError::NotUnicode(_)) => {
                    bail!("the environment variable {name} is not valid UTF-8")
                }
            }
            continue;
        }
        if ch != '%' {
            expanded.push(ch);
            continue;
        }
        let token = chars.next().context("it ends with an incomplete token")?;
        match token {
            '%' => expanded.push('%'),
            'C' => expanded.push_str(&connection_hash),
            'd' => {
                let Some(home) = home.as_deref() else {
                    tracing::warn!(
                        "Ignoring known_hosts path requiring %d because no home directory is available: {template}"
                    );
                    return Ok(None);
                };
                expanded.push_str(home);
            }
            'h' => expanded.push_str(&canonical_host),
            'i' => expanded.push_str(&local_uid()),
            'j' => expanded.push_str(&jump_host),
            'k' => expanded.push_str(host_key_alias),
            'L' => expanded.push_str(local_hostname_short),
            'l' => expanded.push_str(&local_hostname),
            'n' => expanded.push_str(original_host),
            'p' => expanded.push_str(&port),
            'r' => expanded.push_str(remote_username),
            'u' => expanded.push_str(&local_username),
            other => bail!("%{} is not supported", other.escape_debug()),
        }
    }

    if let Some(rest) = expanded.strip_prefix('~') {
        let suffix = rest.trim_start_matches('/');
        if !rest.is_empty() && suffix.len() == rest.len() {
            bail!("bssh finds only your own home directory, so use the full path");
        }
        let Some(home) = home else {
            tracing::warn!(
                "Ignoring known_hosts path requiring tilde expansion because no home directory is available: {template}"
            );
            return Ok(None);
        };
        let path = PathBuf::from(home).join(suffix);
        return Ok(Some(path.to_string_lossy().into_owned()));
    }

    if expanded.eq_ignore_ascii_case("none") || expanded == "/dev/null" {
        return Ok(None);
    }

    Ok(Some(expanded))
}

fn valid_environment_name(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|character| character == '_' || character.is_ascii_alphabetic())
        && characters.all(|character| character == '_' || character.is_ascii_alphanumeric())
}

#[cfg(unix)]
fn local_uid() -> String {
    // SAFETY: getuid has no arguments, dereferences no pointers, and cannot fail.
    unsafe { libc::getuid() }.to_string()
}

#[cfg(not(unix))]
fn local_uid() -> String {
    "0".to_string()
}

/// Mode for host key checking
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StrictHostKeyChecking {
    /// Always verify host keys (fail on unknown/changed)
    Yes,
    /// Never verify host keys (accept all)
    No,
    /// Verify known hosts, add new ones automatically (TOFU)
    #[default]
    AcceptNew,
    /// Verify known hosts, ask about new ones, and refuse them if nobody can be
    /// asked
    Ask,
}

impl StrictHostKeyChecking {
    pub fn to_bool(&self) -> bool {
        matches!(self, Self::Yes)
    }

    /// Whether no unknown key is accepted without the user.
    pub(crate) fn is_strict(self) -> bool {
        matches!(self, Self::Yes | Self::Ask)
    }

    /// The value of the ssh_config keyword `StrictHostKeyChecking`.
    pub(crate) fn config_value(self) -> &'static str {
        match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::AcceptNew => "accept-new",
            Self::Ask => "ask",
        }
    }

    /// Parse a value of the ssh_config keyword `StrictHostKeyChecking`.
    pub fn from_config_value(value: &str) -> Result<Self, UnknownStrictHostKeyChecking> {
        match value.to_ascii_lowercase().as_str() {
            "yes" | "true" => Ok(Self::Yes),
            "no" | "off" | "false" => Ok(Self::No),
            "accept-new" => Ok(Self::AcceptNew),
            "ask" => Ok(Self::Ask),
            _ => Err(UnknownStrictHostKeyChecking(value.to_string())),
        }
    }
}

/// A word that is not a mode of host key checking.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown mode {0:?}, use yes, true, no, off, false, accept-new or ask")]
pub struct UnknownStrictHostKeyChecking(String);

/// The values of `--strict-host-key-checking`: those of ssh_config and `tofu`.
impl FromStr for StrictHostKeyChecking {
    type Err = UnknownStrictHostKeyChecking;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.eq_ignore_ascii_case("tofu") {
            return Ok(Self::AcceptNew);
        }
        Self::from_config_value(value)
    }
}

/// Return all writable user known_hosts paths for proven host-key rotation.
pub(crate) fn user_known_hosts_paths(
    connection_config: &SshConnectionConfig,
    hostname: &str,
    port: u16,
    remote_username: &str,
) -> Vec<String> {
    known_hosts_files(connection_config, hostname, port, remote_username).0
}

/// Return every user and global known_hosts path used for read-only lookup.
pub(crate) fn read_known_hosts_paths(
    connection_config: &SshConnectionConfig,
    hostname: &str,
    port: u16,
    remote_username: &str,
) -> Vec<String> {
    let (mut files, global_files) =
        known_hosts_files(connection_config, hostname, port, remote_username);
    files.extend(global_files);
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::tokio_client::ProxyMode;
    use sha1::{Digest as _, Sha1};

    #[test]
    fn test_strict_host_key_checking_from_str() {
        assert_eq!(
            StrictHostKeyChecking::from_str("yes").unwrap(),
            StrictHostKeyChecking::Yes
        );
        assert_eq!(
            StrictHostKeyChecking::from_str("true").unwrap(),
            StrictHostKeyChecking::Yes
        );
        assert_eq!(
            StrictHostKeyChecking::from_str("no").unwrap(),
            StrictHostKeyChecking::No
        );
        assert_eq!(
            StrictHostKeyChecking::from_str("false").unwrap(),
            StrictHostKeyChecking::No
        );
        assert_eq!(
            StrictHostKeyChecking::from_str("accept-new").unwrap(),
            StrictHostKeyChecking::AcceptNew
        );
        assert_eq!(
            StrictHostKeyChecking::from_str("tofu").unwrap(),
            StrictHostKeyChecking::AcceptNew
        );
        for value in ["off", "OFF"] {
            let mode = StrictHostKeyChecking::from_str(value).unwrap();
            assert_eq!(mode, StrictHostKeyChecking::No);
        }
        assert_eq!(
            StrictHostKeyChecking::from_str("ask").unwrap(),
            StrictHostKeyChecking::Ask
        );
        for value in ["invalid", "", "yes "] {
            let error = StrictHostKeyChecking::from_str(value).unwrap_err();
            assert!(error.to_string().contains(&format!("{value:?}")), "{error}");
        }
        assert!(StrictHostKeyChecking::from_config_value("tofu").is_err());
    }

    #[test]
    fn test_strict_host_key_checking_to_bool() {
        assert!(StrictHostKeyChecking::Yes.to_bool());
        assert!(!StrictHostKeyChecking::No.to_bool());
        assert!(!StrictHostKeyChecking::AcceptNew.to_bool());
    }

    #[test]
    fn test_strict_host_key_checking_default() {
        assert_eq!(
            StrictHostKeyChecking::default(),
            StrictHostKeyChecking::AcceptNew
        );
    }

    #[test]
    fn test_get_default_known_hosts_path() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let path = get_default_known_hosts_path();
        assert!(path.is_some());
        if let Some(p) = path {
            assert!(p.to_str().unwrap().contains(".ssh/known_hosts"));
        }
    }

    #[test]
    fn test_get_check_method() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // Test with No mode
        let method = get_check_method(StrictHostKeyChecking::No);
        assert!(matches!(method, ServerCheckMethod::NoCheck));

        // AcceptNew must map to the TOFU variant carrying the default
        // known_hosts path, whether or not the file exists yet (#239).
        let method = get_check_method(StrictHostKeyChecking::AcceptNew);
        match method {
            ServerCheckMethod::AcceptNewKnownHostsFiles { files, write_path } => {
                assert_eq!(files, default_user_files());
                assert_eq!(write_path.as_ref(), files.first());
            }
            other => panic!("accept-new must record unknown hosts, got {other:?}"),
        }

        // Yes must never disable verification, even when the known_hosts
        // file is missing: a missing file behaves as an empty one (#239).
        let method = get_check_method(StrictHostKeyChecking::Yes);
        match method {
            ServerCheckMethod::KnownHostsFiles(files) => {
                assert_eq!(files, default_user_files());
                assert!(files[0].ends_with("/.ssh/known_hosts"));
                assert!(files[1].ends_with("/.ssh/known_hosts2"));
            }
            other => panic!("strict mode must keep verification enabled, got {other:?}"),
        }
    }

    #[test]
    fn configured_known_hosts_files_preserve_order_and_expand_tokens() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let config = SshConnectionConfig::new().with_known_hosts_files(
            Some(vec![
                "/tmp/user-first".to_string(),
                "none".to_string(),
                "/dev/null".to_string(),
                "/tmp/%h-%p-%r-%u".to_string(),
            ]),
            Some(vec!["/tmp/global".to_string()]),
        );
        let local_username = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .or_else(|_| std::env::var("LOGNAME"))
            .unwrap_or_else(|_| whoami::username().unwrap_or_else(|_| "user".to_string()));

        let method = get_check_method_for_target(
            StrictHostKeyChecking::Yes,
            &config,
            "node.example.com",
            2222,
            "remote",
        );
        assert_eq!(
            method,
            ServerCheckMethod::KnownHostsFiles(vec![
                "/tmp/user-first".to_string(),
                format!("/tmp/node.example.com-2222-remote-{local_username}"),
                "/tmp/global".to_string(),
            ])
        );
    }

    #[test]
    fn accept_new_records_only_to_first_expanded_user_file() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let config = SshConnectionConfig::new().with_known_hosts_files(
            Some(vec!["/tmp/%h-first".to_string(), "/tmp/second".to_string()]),
            Some(vec!["/tmp/global".to_string()]),
        );

        let method = get_check_method_for_target(
            StrictHostKeyChecking::AcceptNew,
            &config,
            "node",
            22,
            "remote",
        );
        assert_eq!(
            method,
            ServerCheckMethod::AcceptNewKnownHostsFiles {
                files: vec![
                    "/tmp/node-first".to_string(),
                    "/tmp/second".to_string(),
                    "/tmp/global".to_string(),
                ],
                write_path: Some("/tmp/node-first".to_string()),
            }
        );
    }

    #[test]
    fn configured_empty_stores_do_not_fall_back_to_default() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let config = SshConnectionConfig::new().with_known_hosts_files(
            Some(vec!["none".to_string(), "/dev/null".to_string()]),
            None,
        );

        let method =
            get_check_method_for_target(StrictHostKeyChecking::Yes, &config, "node", 22, "remote");
        assert_eq!(method, ServerCheckMethod::KnownHostsFiles(Vec::new()));
    }

    #[test]
    fn resolver_preserves_multiple_known_hosts_paths_and_empty_sentinels() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let ssh_config = crate::ssh::SshConfig::parse(
            "Host target\n  HostKeyAlias config-alias.example.com\n  UserKnownHostsFile ~/.ssh/one /dev/null none\n  GlobalKnownHostsFile %d/global %h-%p-%r-%u\n",
        )
        .unwrap();
        let host = crate::ssh::tokio_client::SshConnectionConfigResolver::new()
            .with_ssh_config(Some(ssh_config))
            .resolve_for_host("target");
        assert_eq!(
            host.user_known_hosts_files,
            Some(vec!["~/.ssh/one".into(), "/dev/null".into(), "none".into()])
        );
        assert_eq!(
            host.global_known_hosts_files,
            Some(vec!["%d/global".into(), "%h-%p-%r-%u".into()])
        );
        assert_eq!(
            host.host_key_alias.as_deref(),
            Some("config-alias.example.com")
        );
    }

    #[test]
    fn cli_host_key_alias_overrides_effective_host_config() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let ssh_config = crate::ssh::SshConfig::parse(
            "Host target\n  HostKeyAlias config-alias.example.com\n  UserKnownHostsFile /tmp/known_hosts\n",
        )
        .unwrap();
        let config = crate::ssh::tokio_client::SshConnectionConfigResolver::new()
            .with_ssh_config(Some(ssh_config))
            .with_cli_host_key_alias(Some("cli-alias.example.com".into()))
            .resolve_for_host("target");

        assert_eq!(
            config.host_key_alias.as_deref(),
            Some("cli-alias.example.com")
        );
        assert_eq!(
            get_check_method_for_target(
                StrictHostKeyChecking::Yes,
                &config,
                "target",
                4242,
                "user"
            ),
            ServerCheckMethod::HostKeyAlias {
                alias: "cli-alias.example.com".into(),
                method: Box::new(ServerCheckMethod::KnownHostsFiles(vec![
                    "/tmp/known_hosts".into()
                ])),
            }
        );
    }

    #[test]
    fn expands_home_directory_tokens_and_tilde() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let home = dirs::home_dir().expect("test environment must have a home directory");
        let config = SshConnectionConfig::new();
        assert_eq!(
            expand_known_hosts_path("%d/.ssh/custom", &config, "node", 22, "remote").unwrap(),
            Some(home.join(".ssh/custom").to_string_lossy().into_owned())
        );
        assert_eq!(
            expand_known_hosts_path("~/.ssh/other", &config, "node", 22, "remote").unwrap(),
            Some(home.join(".ssh/other").to_string_lossy().into_owned())
        );
    }

    #[test]
    fn a_known_hosts_path_can_have_the_name_of_the_last_jump_host() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let expand = |mode| {
            let config = SshConnectionConfig::new().with_proxy_mode(mode);
            let path = expand_known_hosts_path("/tmp/%j-%C", &config, "node", 22, "remote");
            path.unwrap().unwrap()
        };
        let direct = expand(None);
        assert!(direct.starts_with("/tmp/-"), "{direct}");
        let jump = |hosts: &str| expand(Some(ProxyMode::Jump(hosts.into())));
        let through_inner = jump("inner");
        assert!(through_inner.starts_with("/tmp/inner-"), "{through_inner}");
        assert_eq!(jump("a@outer:1,b@inner:2"), through_inner);
        assert_ne!(jump("inner,outer")[10..], through_inner[10..]);
    }

    #[test]
    fn expands_full_known_hosts_token_set_and_environment() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let config = SshConnectionConfig::new()
            .with_original_host("alias")
            .with_host_key_alias(Some("key-alias".to_string()))
            .with_proxy_mode(Some(ProxyMode::Jump("jump.example".to_string())));
        let local_host = whoami::hostname().unwrap_or_else(|_| "localhost".to_string());
        let local_short = local_host.split('.').next().unwrap_or(&local_host);
        let home = std::env::var("HOME").expect("test environment must define HOME");
        let mut hasher = Sha1::new();
        for value in [
            local_host.as_str(),
            "effective.example",
            "2222",
            "remote",
            "jump.example",
        ] {
            hasher.update(value.as_bytes());
        }
        let connection_hash = hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();

        assert_eq!(
            expand_known_hosts_path(
                "${HOME}/%C-%i-%L-%l-%n-%k-%%-$$",
                &config,
                "effective.example",
                2222,
                "remote",
            )
            .unwrap(),
            Some(format!(
                "{home}/{connection_hash}-{}-{local_short}-{local_host}-alias-key-alias-%-$",
                local_uid()
            ))
        );
    }
}
