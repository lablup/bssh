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

//! What a user can learn about a completed key exchange.

use super::host_verification::known_hosts_entry_name;
use crate::ssh::ssh_config::diagnostic::escape_field;
use crate::utils::diagnostics::is_new_warning;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KexDiagnostics {
    /// Show the lines of OpenSSH, as a `LogLevel DEBUG*` of ssh_config asks for,
    /// also if the verbosity of the command line does not.
    pub lines: bool,
    pub compression: AskedCompression,
}

/// Who asked for compression.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AskedCompression {
    #[default]
    Nobody,
    /// `Compression yes` in a file or with `-o`, often for servers of all kinds.
    Configuration,
    /// `-C`
    CommandLine,
}

impl AskedCompression {
    pub(super) fn new(enabled: bool, by_command_line: bool) -> Self {
        match (enabled, by_command_line) {
            (false, _) => Self::Nobody,
            (true, false) => Self::Configuration,
            (true, true) => Self::CommandLine,
        }
    }

    pub(super) fn report(self, host: &str, port: u16, names: &russh::Names) {
        if self == Self::Nobody {
            return;
        }
        // Several hosts may differ in the port only.
        let entry = known_hosts_entry_name(host, port);
        let server = escape_field(&entry);
        let to_server = compression_name(&names.client_compression);
        let from_server = compression_name(&names.server_compression);
        tracing::info!(
            "Compression of the connection to {server}: {to_server} to the server, {from_server} from the server"
        );
        if self == Self::CommandLine && (to_server, from_server) == ("none", "none") {
            let warning = format!(
                "Warning: {server} does not offer compression (zlib@openssh.com), so this connection is not compressed"
            );
            if is_new_warning(&warning) {
                crate::warningln!("{warning}");
            }
        }
    }
}

pub(super) fn compression_name(compression: &russh::compression::Compression) -> &'static str {
    match compression {
        russh::compression::Compression::None => "none",
        russh::compression::Compression::Zlib => "zlib",
        russh::compression::Compression::ZlibOpenSSH => "zlib@openssh.com",
    }
}

/// OpenSSH-style `-vv` lines describing one completed key exchange.
pub(super) fn kex_diagnostic_lines(names: &russh::Names) -> [String; 5] {
    [
        format!("debug1: kex: algorithm: {}", names.kex.as_ref()),
        format!("debug1: kex: host key algorithm: {}", names.key.as_str()),
        format!(
            "debug1: kex: client->server cipher: {} MAC: {} compression: {}",
            names.client_cipher.as_ref(),
            names.client_mac.as_ref(),
            compression_name(&names.client_compression),
        ),
        format!(
            "debug1: kex: server->client cipher: {} MAC: {} compression: {}",
            names.server_cipher.as_ref(),
            names.server_mac.as_ref(),
            compression_name(&names.server_compression),
        ),
        "debug1: SSH2_MSG_NEWKEYS sent".to_string(),
    ]
}
