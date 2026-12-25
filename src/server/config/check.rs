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
//! Finds what a configuration cannot do, before the server starts.
//!
//! A setting that would keep the server from starting, or that cannot take
//! effect although someone relies on it, is an error. One that is valid and
//! not used is a warning.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use super::{AuditExporterConfig, FilterAction, ServerConfig, ServerFileConfig};
use crate::server::audit::otel::{check_channel, check_endpoint};
use crate::server::audit::{LogstashExporter, file};
use crate::server::auth::password::{is_supported_hash_format, load_users};
use crate::server::environment;
use crate::server::filter::{FilterPolicy, FilterResult};
use crate::server::program::shell_problem;
use crate::server::rsa_size_problem;
use crate::ssh::tokio_client::MIN_RSA_BITS;

/// What is wrong with a configuration. Each message names its setting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigReport {
    /// The server does not start with these.
    pub errors: Vec<String>,
    /// These settings have no effect, or another one than they say.
    pub warnings: Vec<String>,
}

impl ConfigReport {
    /// An error with all errors.
    pub fn into_result(self) -> anyhow::Result<()> {
        match &*self.errors {
            [] => Ok(()),
            [error] => anyhow::bail!("Invalid configuration: {error}"),
            errors => anyhow::bail!("Invalid configuration:\n  - {}", errors.join("\n  - ")),
        }
    }

    fn error(&mut self, message: impl Into<String>) {
        self.errors.push(message.into());
    }

    fn warn(&mut self, message: impl Into<String>) {
        self.warnings.push(message.into());
    }

    fn at_least_one(&mut self, name: &str, value: usize) {
        if value == 0 {
            self.error(format!("{name} must be greater than 0"));
        }
    }

    /// Warn if others can read a file with secrets.
    fn secret_file(&mut self, name: &str, path: &Path) {
        #[cfg(unix)]
        if let Ok(metadata) = path.metadata() {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                self.warn(format!(
                    "{name}: other users have access to {} (mode {mode:o}); use chmod 600",
                    path.display()
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = (name, path);
    }

    /// Warn if events go through a network where others can read them.
    fn unencrypted(&mut self, name: &str, host: &str, remedy: &str) {
        let host = host.trim_matches(['[', ']']);
        let is_local = match host.parse::<IpAddr>() {
            Ok(address) => address.is_loopback(),
            Err(_) => host.eq_ignore_ascii_case("localhost"),
        };
        if !is_local {
            self.warn(format!(
                "{name}: events are sent to {host} without encryption; use {remedy} \
                 if the network is not trusted"
            ));
        }
    }

    /// A root that is not there would let every transfer fail.
    fn root(&mut self, name: &str, root: Option<&Path>, is_used: bool) {
        let Some(root) = root else { return };
        if !is_used {
            self.warn(format!(
                "{name} has no effect, because what uses it is disabled"
            ));
        } else if !root.is_dir() {
            self.error(format!("{name} is not a directory: {}", root.display()));
        }
    }

    fn environment(&mut self, name: &str, variables: &HashMap<String, String>) {
        for (variable, value) in sorted(variables) {
            if let Some(problem) = environment::problem(variable, value) {
                self.error(format!("{name}: {variable:?} {problem}"));
            } else if environment::is_of_user(variable) {
                self.warn(format!(
                    "{name}: {variable} has no effect, because it always describes the user; \
                     use the home and shell of the user in auth.password"
                ));
            }
        }
    }
}

/// In the same order each time.
fn sorted<T>(map: &HashMap<String, T>) -> Vec<(&String, &T)> {
    let mut entries: Vec<_> = map.iter().collect();
    entries.sort_unstable_by_key(|(name, _)| *name);
    entries
}

/// Why nobody can log in, or not everybody, with this pattern.
fn pattern_problem(pattern: &str) -> Option<&'static str> {
    if pattern.contains("..") {
        return Some("contains '..', which allows path traversal");
    }
    let path = pattern.replace("{user}", "");
    let is_anchored = path.starts_with('/') || pattern.contains("{user}") && path.starts_with("./");
    (!is_anchored).then_some("must use absolute paths")
}

/// An address to bind to. IPv6 addresses may have brackets.
pub(super) fn bind_address(text: &str) -> Option<IpAddr> {
    let bare = text
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'));
    match bare {
        Some(bare) => bare.parse().ok().filter(IpAddr::is_ipv6),
        None => text.parse().ok(),
    }
}

impl ServerConfig {
    /// Find everything that would keep a server with this configuration from
    /// starting, and every setting that has no effect.
    ///
    /// [`BsshServer::run`](crate::server::BsshServer::run) does this as well.
    pub fn check(&self) -> ConfigReport {
        let mut report = ConfigReport::default();
        self.check_connections(&mut report);
        self.check_login(&mut report);
        self.check_users(&mut report);
        self.check_programs(&mut report);
        self.check_filter(&mut report);
        self.check_audit(&mut report);
        report
    }

    fn check_connections(&self, report: &mut ConfigReport) {
        if self.host_keys.is_empty() {
            report.error(
                "No host keys configured. At least one is required (server.host_keys, \
                 -k/--host-key or BSSH_HOST_KEY). \
                 Generate one with: bssh-server gen-host-key -o /path/to/key",
            );
        }
        for path in &self.host_keys {
            match crate::server::load_host_key(path) {
                Ok(key) => {
                    let key = key.public_key();
                    if let Some(problem) = rsa_size_problem(key, self.required_rsa_size) {
                        let path = path.display();
                        report.error(format!("server.host_keys: {path} is {problem}"));
                    }
                }
                Err(error) => report.error(format!("server.host_keys: {error:#}")),
            }
            report.secret_file("server.host_keys", path);
        }
        report.at_least_one(
            "security.max_auth_attempts",
            self.max_auth_attempts as usize,
        );
        report.at_least_one("security.max_pending_logins", self.max_pending_logins);
        report.at_least_one(
            "security.max_pending_logins_per_address",
            self.max_pending_logins_per_address,
        );
        let (packet, window) = (self.effective_packet_size(), self.effective_window_size());
        let rsa_size = self.required_rsa_size.max(MIN_RSA_BITS);
        for (name, configured, effective) in [
            (
                "server.maximum_packet_size",
                self.maximum_packet_size,
                packet,
            ),
            ("server.window_size", self.window_size, window),
            (
                "security.required_rsa_size",
                self.required_rsa_size,
                rsa_size,
            ),
        ] {
            if configured != effective {
                report.warn(format!(
                    "{name}: {effective} is used instead of {configured}"
                ));
            }
        }
        for (name, entries) in [
            ("security.whitelist_ips", &self.whitelist_ips),
            ("security.allowed_ips", &self.allowed_ips),
            ("security.blocked_ips", &self.blocked_ips),
        ] {
            for entry in entries {
                if entry.parse::<ipnetwork::IpNetwork>().is_err() {
                    report.error(format!(
                        "{name}: {entry:?} is not an address or a network in CIDR notation"
                    ));
                }
            }
        }
    }

    fn check_login(&self, report: &mut ConfigReport) {
        if self.allow_keyboard_interactive {
            report.error(
                "allow_keyboard_interactive: this server has no keyboard-interactive login; \
                 use password or public key authentication",
            );
        }
        if !self.allow_publickey_auth && !self.allow_password_auth {
            report.error(
                "At least one authentication method must be enabled \
                 (auth.methods: publickey, password)",
            );
        }
        let keys = &self.publickey_auth;
        if keys.authorized_keys_dir.is_some() && keys.authorized_keys_pattern.is_some() {
            report.error(
                "auth.publickey: only one of authorized_keys_dir and authorized_keys_pattern \
                 can take effect; remove the other one",
            );
        }
        let pattern = keys.authorized_keys_pattern.as_deref();
        if let Some((pattern, problem)) =
            pattern.and_then(|text| Some((text, pattern_problem(text)?)))
        {
            report.error(format!(
                "auth.publickey.authorized_keys_pattern {problem}: {pattern}"
            ));
        }
        let has_keys = keys.authorized_keys_dir.is_some() || pattern.is_some();
        if has_keys && !self.allow_publickey_auth {
            report.warn("auth.publickey has no effect, because publickey is not in auth.methods");
        }
        let has_users =
            self.password_auth.users_file.is_some() || !self.password_auth.users.is_empty();
        if has_users && !self.allow_password_auth {
            report.warn(
                "auth.password: the passwords have no effect, because password is not in \
                 auth.methods; the home, shell and env of the users are used",
            );
        }
    }

    fn check_users(&self, report: &mut ConfigReport) {
        // Its errors include wrong settings of a user.
        let users = match load_users(&self.password_auth.clone().into()) {
            Ok(users) => users,
            Err(error) => return report.error(format!("auth.password: {error:#}")),
        };
        if let Some(path) = &self.password_auth.users_file {
            report.secret_file("auth.password.users_file", path);
        }
        for (name, user) in sorted(&users) {
            let name = format!("auth.password: user {name}");
            if self.allow_password_auth && !is_supported_hash_format(&user.password_hash) {
                report.warn(format!(
                    "{name}: the format of password_hash is not supported, so the user cannot \
                     log in with a password; generate a hash with: bssh-server hash-password"
                ));
            }
            // Nobody else is kept out because of it.
            if let Some((shell, problem)) = user
                .shell
                .as_deref()
                .and_then(|shell| Some((shell, shell_problem(shell)?)))
            {
                report.warn(format!(
                    "{name}: shell {problem}, so the user cannot log in: {}",
                    shell.display()
                ));
            }
            if let Some(home) = user.home.as_deref().filter(|home| !home.is_dir()) {
                report.warn(format!(
                    "{name}: home is not a directory, so programs start in /: {}",
                    home.display()
                ));
            }
            report.environment(&format!("{name}: env"), &user.env);
        }
    }

    fn check_programs(&self, report: &mut ConfigReport) {
        let shell = &self.exec.default_shell;
        if let Some(problem) = shell_problem(shell) {
            report.error(format!("shell.default {problem}: {}", shell.display()));
        }
        report.environment("shell.env", &self.exec.env);
        let scp_uses_sftp_root = self.scp_enabled && self.scp_root.is_none();
        report.root(
            "sftp.root",
            self.sftp_root.as_deref(),
            self.sftp_enabled || scp_uses_sftp_root,
        );
        report.root("scp.root", self.scp_root.as_deref(), self.scp_enabled);
    }

    fn check_filter(&self, report: &mut ConfigReport) {
        let filter = &self.filter;
        if !filter.enabled {
            if !filter.rules.is_empty() {
                report.warn("filter.rules has no effect, because filter.enabled is false");
            } else if filter.default_action.is_some() {
                report.warn("filter.default_action has no effect, because filter.enabled is false");
            }
            return;
        }
        if let Err(problems) = FilterPolicy::compile(filter) {
            report.errors.extend(problems);
        }
        if !self.sftp_enabled && !self.scp_enabled {
            report.warn("filter has no effect, because SFTP and SCP are disabled");
        }
        let is_action = |action: &FilterAction, other| FilterResult::from(action) == other;
        let default = filter.default_action.as_ref();
        if filter.rules.is_empty()
            && default.is_none_or(|action| is_action(action, FilterResult::Allow))
        {
            report.warn("filter.enabled has no effect, because there are no rules");
        }
        let rules = filter.rules.iter().map(|rule| &rule.action);
        let logs = |action: &FilterAction| is_action(action, FilterResult::Log);
        if rules.chain(default).any(logs) && !self.audit.enabled {
            report.warn(
                "filter: the action log writes only to the log of the server, at the level info \
                 (-v), because audit.enabled is false",
            );
        }
        report.warn(format!("filter.enabled: {}", crate::server::filter::LIMITS));
    }

    fn check_audit(&self, report: &mut ConfigReport) {
        let audit = &self.audit;
        if !audit.enabled {
            if !audit.exporters.is_empty() {
                report.warn("audit.exporters has no effect, because audit.enabled is false");
            }
            return;
        }
        if audit.exporters.is_empty() {
            report
                .error("audit.enabled: the audit log needs at least one entry in audit.exporters");
        }
        let mut files = Vec::new();
        for (index, exporter) in audit.exporters.iter().enumerate() {
            let name = format!("audit.exporters[{index}]");
            match exporter {
                AuditExporterConfig::File { path } => {
                    if let Some(problem) = file::problem(path) {
                        report.error(format!("{name}: path {path:?} {problem}"));
                    } else if files.contains(&file::location(path)) {
                        report.error(format!("{name}: path {path:?} is there twice"));
                    }
                    files.push(file::location(path));
                    report.secret_file(&name, path);
                    if let Some(problem) = file::exposure(path) {
                        report.warn(format!("{name}: {problem}"));
                    }
                }
                AuditExporterConfig::Otel { endpoint } => match check_endpoint(endpoint) {
                    // It is not shown, because it can have a password.
                    Err(problem) => report.error(format!("{name}: endpoint {problem}")),
                    Ok(url) => {
                        if let Err(error) = check_channel(endpoint) {
                            report.error(format!("{name}: {error:#}"));
                        } else if url.scheme() == "http" {
                            report.unencrypted(&name, url.host_str().unwrap_or_default(), "https");
                        }
                    }
                },
                AuditExporterConfig::Logstash { host, port, tls } => {
                    let exporter = LogstashExporter::new(host, *port);
                    let exporter = match tls {
                        true => exporter.and_then(LogstashExporter::with_tls),
                        false => exporter,
                    };
                    if let Err(error) = exporter {
                        report.error(format!("{name}: {error:#}"));
                    } else if !tls {
                        report.unencrypted(&name, host, "tls: true");
                    }
                    if *port == 0 {
                        report.error(format!("{name}: port cannot be 0"));
                    }
                }
            }
        }
    }
}

impl ServerFileConfig {
    /// Find everything that would keep a server with this configuration from
    /// starting, and every setting that has no effect.
    pub fn check(&self) -> ConfigReport {
        let mut report = ConfigReport::default();
        if self.server.port == 0 {
            report.error("server.port cannot be 0");
        }
        let address = &self.server.bind_address;
        if bind_address(address).is_none() {
            report.error(format!(
                "server.bind_address is not an IP address: {address}"
            ));
        }
        let rest = self.clone().into_server_config().check();
        report.errors.extend(rest.errors);
        report.warnings.extend(rest.warnings);
        report
    }
}
