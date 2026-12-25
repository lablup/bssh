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

pub mod auth;
pub mod client;
pub(crate) mod command_stop;
pub mod config_cache;
pub mod control;
pub mod handler;
pub mod known_hosts;
pub mod pool;
pub(crate) mod private_key;
pub mod security_key;
pub mod session_policy;
pub mod ssh_config;
pub mod time_limit;
pub mod tokens;
pub mod tokio_client;

#[cfg(target_os = "macos")]
pub mod keychain_macos;

pub use auth::AuthContext;
pub use client::SshClient;
pub use config_cache::{CacheConfig, CacheStats, GLOBAL_CACHE, SshConfigCache};
pub use control::{
    ControlCommand, ControlMasterMode, ControlPathContext, ControlPersist, ControlPolicy,
};
pub use handler::BsshHandler;
pub use pool::ConnectionPool;
pub use session_policy::{
    CliTtyMode, EscapeChar, LEFT_SESSION_STATUS, SessionPolicy, SessionPurpose, SessionRequest,
};
pub use ssh_config::{SshConfig, SshHostConfig};
pub use time_limit::{TIMED_OUT_STATUS, TimeLimit, TimedOut};
