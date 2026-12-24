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

//! The `%` tokens of `Match exec` commands and `Include` paths.

use std::cell::OnceCell;
use std::sync::LazyLock;

use anyhow::{Context, Result};
use sha1::{Digest, Sha1};

/// The tokens whose values depend on the host.
const HOST_TOKENS: [char; 7] = ['C', 'h', 'j', 'k', 'n', 'p', 'r'];

/// Names of this machine and its user. They are the same for all hosts, and
/// asking for them can take longer than everything else.
struct LocalIdentity {
    user: String,
    host: String,
}

fn local_identity() -> &'static LocalIdentity {
    static IDENTITY: LazyLock<LocalIdentity> = LazyLock::new(|| LocalIdentity {
        user: whoami::username().unwrap_or_else(|_| "user".to_string()),
        host: whoami::hostname().unwrap_or_else(|_| "localhost".to_string()),
    });
    &IDENTITY
}

pub(super) fn local_user() -> &'static str {
    &local_identity().user
}

/// The values of one host at one place in the configuration.
#[derive(Debug, Default)]
pub(super) struct HostTokens {
    /// `%h`
    pub(super) host: String,
    /// `%n`
    pub(super) original_host: String,
    /// `%r`
    pub(super) user: String,
    /// `%p`
    pub(super) port: u16,
    /// `%k`
    pub(super) key_alias: String,
    /// `%j`, empty without a jump host.
    pub(super) jump_host: String,
    /// `%C`, which few lines use.
    pub(super) hash: OnceCell<String>,
}

impl HostTokens {
    fn value(&self, token: char) -> Option<String> {
        Some(match token {
            'C' => self.hash.get_or_init(|| self.connection_hash()).clone(),
            'h' => self.host.clone(),
            'j' => self.jump_host.clone(),
            'k' => self.key_alias.clone(),
            'n' => self.original_host.clone(),
            'p' => self.port.to_string(),
            'r' => self.user.clone(),
            _ => return None,
        })
    }

    fn connection_hash(&self) -> String {
        let mut digest = Sha1::new();
        digest.update(&local_identity().host);
        digest.update(&self.host);
        digest.update(self.port.to_string());
        digest.update(&self.user);
        digest.update(&self.jump_host);
        let digest = digest.finalize();
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

/// A value that is the same for all hosts.
fn local_value(token: char) -> Option<String> {
    let host = || local_identity().host.as_str();
    Some(match token {
        '%' => "%".to_string(),
        'L' => host().split('.').next().unwrap_or_default().to_string(),
        'd' => dirs::home_dir()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        'i' => local_uid(),
        'l' => host().to_string(),
        'u' => local_user().to_string(),
        _ => return None,
    })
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

/// Expand the tokens of a `Match exec` command.
pub(super) fn expand_command(command: &str, host: &HostTokens) -> Result<String> {
    expand(command, false, |token| host.value(token))
}

/// Expand the tokens and `${VARIABLES}` of an `Include` path. As in OpenSSH, a
/// value is not expanded again.
pub(super) fn expand_path(path: &str, host: &HostTokens) -> Result<String> {
    expand(path, true, |token| host.value(token))
}

/// Expand an `Include` path that is the same for all hosts. Without a value, it
/// has a token that depends on the host, or a variable that is not set, which
/// matters only to the hosts that use the line.
pub(super) fn expand_common_path(path: &str) -> Result<Option<String>> {
    let mut needs_host = false;
    let expanded = expand(path, true, |token| {
        let is_known = HOST_TOKENS.contains(&token);
        needs_host |= is_known;
        is_known.then(String::new)
    });
    match expanded {
        Ok(expanded) => Ok((!needs_host).then_some(expanded)),
        Err(error) if error.is::<UnsetVariable>() => Ok(None),
        Err(error) => Err(error),
    }
}

/// An `Include` path names an environment variable that is not set.
#[derive(Debug, thiserror::Error)]
#[error("Include environment variable ${{{0}}} is not set")]
pub(super) struct UnsetVariable(String);

/// Check the tokens of a `Match exec` command. OpenSSH refuses an unknown one,
/// also if the command does not run.
pub(super) fn check_command(command: &str) -> Result<()> {
    let known = |token| HOST_TOKENS.contains(&token).then(String::new);
    expand(command, false, known).map(drop)
}

fn expand(
    text: &str,
    has_variables: bool,
    mut host_value: impl FnMut(char) -> Option<String>,
) -> Result<String> {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find(['%', '$']) {
        output.push_str(&rest[..index]);
        let special = &rest[index..];
        if let Some(variable) = special.strip_prefix("${").filter(|_| has_variables) {
            let end = variable
                .find('}')
                .context("Include environment variable is missing closing '}'")?;
            output.push_str(&environment_value(&variable[..end])?);
            rest = &variable[end + 1..];
        } else if let Some(token) = special.strip_prefix('%') {
            let token = token
                .chars()
                .next()
                .context("Incomplete '%' token at the end")?;
            let value = local_value(token)
                .or_else(|| host_value(token))
                .with_context(|| format!("Unsupported percent token: %{token}"))?;
            output.push_str(&value);
            rest = &special[1 + token.len_utf8()..];
        } else {
            output.push('$');
            rest = &special[1..];
        }
    }
    output.push_str(rest);
    Ok(output)
}

fn environment_value(name: &str) -> Result<String> {
    if name.is_empty()
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        anyhow::bail!("Include contains an invalid environment variable name");
    }
    let value = match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => return Err(UnsetVariable(name.to_string()).into()),
        value => {
            value.with_context(|| format!("Cannot use the environment variable ${{{name}}}"))?
        }
    };
    if value.chars().any(|ch| matches!(ch, '\0' | '\r' | '\n')) {
        anyhow::bail!("Include environment variable contains a control character");
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens() -> HostTokens {
        HostTokens {
            host: "effective.example".into(),
            original_host: "alias".into(),
            user: "deploy".into(),
            port: 2200,
            key_alias: "key-alias".into(),
            jump_host: "jump".into(),
            hash: OnceCell::new(),
        }
    }

    #[test]
    fn tokens_have_the_values_of_the_host() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let expanded = expand_command("%h-%n-%r-%p-%k-%j-%%-$x-${HOME}", &tokens()).unwrap();
        assert_eq!(
            expanded,
            "effective.example-alias-deploy-2200-key-alias-jump-%-$x-${HOME}"
        );
        for text in ["%Z", "a %", "%"] {
            assert!(expand_command(text, &tokens()).is_err(), "{text}");
            assert!(check_command(text).is_err(), "{text}");
            assert!(expand_common_path(text).is_err(), "{text}");
        }
        for token in "%CLdhijklnpru".chars() {
            check_command(&format!("%{token}")).unwrap();
        }
    }

    #[test]
    fn a_path_without_host_tokens_is_the_same_for_all_hosts() {
        let _environment = crate::test_helpers::EnvGuard::set("HOME", "/a%h");
        let common = |path: &str| expand_common_path(path).unwrap();
        assert_eq!(common("/a/%%h").as_deref(), Some("/a/%h"));
        // The value of a variable is not expanded again.
        let path = "${HOME}/x";
        assert_eq!(common(path).as_deref(), Some("/a%h/x"));
        assert_eq!(expand_path(path, &tokens()).unwrap(), "/a%h/x");
        for token in HOST_TOKENS {
            assert_eq!(common(&format!("/a/%{token}")), None);
        }
        for path in ["${", "${}", "${a-b}"] {
            assert!(expand_common_path(path).is_err(), "{path}");
        }
        let path = "${BSSH_NOT_SET_TEST}";
        assert_eq!(common(path), None);
        let error = expand_path(path, &tokens()).unwrap_err();
        assert!(error.is::<UnsetVariable>(), "{error}");
    }
}
