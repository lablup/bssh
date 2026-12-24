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

//! Keeps logins of tests out of the known_hosts file of whoever runs them.

use bssh::ssh::tokio_client::SshConnectionConfig;

/// `config` without any known_hosts file.
///
/// As in OpenSSH, bssh records new host keys in the file of the user even if
/// host key checking is off, for example with `ServerCheckMethod::NoCheck`.
pub fn without_known_hosts(config: SshConnectionConfig) -> SshConnectionConfig {
    let none = || Some(vec!["none".to_string()]);
    config.with_known_hosts_files(none(), none())
}
