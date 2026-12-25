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

//! `IdentityAgent`: which agent holds the keys of the user for a host.
//!
//! OpenSSH puts the choice into `SSH_AUTH_SOCK` of its own process, so one
//! agent is used for the login, for `AddKeysToAgent` and for `ForwardAgent`.
//! bssh connects to several hosts at once and gives each its [`IdentityAgent`].

use std::ffi::OsString;
use std::path::PathBuf;

use anyhow::Result;

use super::diagnostic::escape_field;

const SOCKET_VARIABLE: &str = "SSH_AUTH_SOCK";

/// The agent of a host. A variable is looked up when the agent is used.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum IdentityAgent {
    /// The one at `SSH_AUTH_SOCK`.
    #[default]
    Environment,
    /// `none`
    Disabled,
    /// `$NAME`
    Variable(String),
    /// The path of a socket.
    Socket(PathBuf),
}

impl IdentityAgent {
    /// Read a value whose `~`, tokens and `${NAME}` are already replaced.
    pub(crate) fn from_value(value: &str) -> Self {
        if value.eq_ignore_ascii_case("none") {
            return Self::Disabled;
        }
        if value == SOCKET_VARIABLE {
            return Self::Environment;
        }
        match variable_name(value) {
            Some(SOCKET_VARIABLE) => Self::Environment,
            Some(name) => Self::Variable(name.to_string()),
            None => Self::Socket(value.into()),
        }
    }

    /// The path of the socket, if there may be an agent.
    #[must_use]
    pub fn socket(&self) -> Option<PathBuf> {
        let variable = |name: &str| std::env::var_os(name).map(PathBuf::from);
        let path = match self {
            Self::Environment => variable(SOCKET_VARIABLE),
            Self::Disabled => None,
            Self::Variable(name) => variable(name),
            Self::Socket(path) => Some(path.clone()),
        };
        path.filter(|path| !path.as_os_str().is_empty())
    }

    /// Why there is no agent, for the error of a login that fails.
    pub(crate) fn problem(&self) -> Option<String> {
        if cfg!(target_os = "windows") {
            return Some("not supported on Windows".to_string());
        }
        if self.socket().is_some() {
            return None;
        }
        Some(match self {
            Self::Environment => format!("not available ({SOCKET_VARIABLE} is not set)"),
            Self::Disabled => "not used, because of IdentityAgent none".to_string(),
            Self::Variable(name) => {
                format!("not available ({name}, which IdentityAgent names, is not set)")
            }
            Self::Socket(_) => "not available (IdentityAgent is empty)".to_string(),
        })
    }

    /// The value of `SSH_AUTH_SOCK` for a command that OpenSSH starts after it has
    /// connected.
    pub(crate) fn set_for(&self, command: &mut tokio::process::Command) {
        match self.socket().map(OsString::from) {
            _ if *self == Self::Environment => {}
            Some(socket) => {
                command.env(SOCKET_VARIABLE, socket);
            }
            None => {
                command.env_remove(SOCKET_VARIABLE);
            }
        }
    }
}

/// The text of the operating system, as OpenSSH shows it.
pub(crate) fn system_message(error: &std::io::Error) -> String {
    let text = error.to_string();
    match text.rfind(" (os error ") {
        Some(end) => text[..end].to_string(),
        None => text,
    }
}

/// The name in the form `$NAME`, which OpenSSH calls the legacy one. `${NAME}` is a
/// part of a path instead.
fn variable_name(value: &str) -> Option<&str> {
    value
        .strip_prefix('$')
        .filter(|name| !name.starts_with('{'))
}

/// Whether the value is no path in which `~`, tokens and `${NAME}` are replaced.
pub(super) fn is_no_path(value: &str) -> bool {
    variable_name(value).is_some() || value == SOCKET_VARIABLE || value.eq_ignore_ascii_case("none")
}

/// Check what can be known without the host.
pub(super) fn check(value: &str) -> Result<()> {
    if value.is_empty() {
        anyhow::bail!("IdentityAgent requires a value");
    }
    if value.contains('\0') {
        anyhow::bail!("The path of IdentityAgent contains a null byte");
    }
    if let Some(name) = variable_name(value) {
        let is_valid = |byte: u8| byte == b'_' || byte.is_ascii_alphanumeric();
        anyhow::ensure!(
            !name.is_empty() && name.bytes().all(is_valid),
            "Invalid environment variable name in IdentityAgent '{}'",
            escape_field(value)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_forms_of_openssh_are_known() {
        let variable = |name: &str| IdentityAgent::Variable(name.to_string());
        for (value, expected) in [
            ("none", IdentityAgent::Disabled),
            ("NONE", IdentityAgent::Disabled),
            ("SSH_AUTH_SOCK", IdentityAgent::Environment),
            ("$SSH_AUTH_SOCK", IdentityAgent::Environment),
            ("$OTHER", variable("OTHER")),
            ("agent.sock", IdentityAgent::Socket("agent.sock".into())),
            ("/a/$OTHER", IdentityAgent::Socket("/a/$OTHER".into())),
        ] {
            assert_eq!(IdentityAgent::from_value(value), expected, "{value}");
        }
        assert_eq!(IdentityAgent::Disabled.socket(), None);
        assert_eq!(variable("BSSH_TEST_NEVER_SET").socket(), None);
        assert!(IdentityAgent::Disabled.problem().is_some());
        assert_eq!(IdentityAgent::Socket("/x".into()).problem(), None);
    }

    #[test]
    fn a_wrong_value_is_an_error() {
        for value in ["", "$", "$A/x", "$A-B", "a\0b"] {
            assert!(check(value).is_err(), "{value:?}");
        }
        for value in ["none", "$A_1", "${A}/x", "../x", "x", "/x/$A/y"] {
            assert!(check(value).is_ok(), "{value:?}");
        }
    }
}
