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

#[cfg(unix)]
pub(crate) mod ask;
#[cfg(unix)]
mod askpass;
pub mod buffer_pool;
pub(crate) mod convtime;
pub mod descriptors;
pub mod diagnostics;
pub mod env_vars;
pub mod fs;
pub mod interruption;
pub mod logging;
pub(crate) mod open_files;
pub mod output;
pub(crate) mod progress;
pub mod sanitize;
#[cfg(unix)]
pub(crate) mod socket_file;
pub mod stdout;
#[cfg(unix)]
pub(crate) mod tty;
pub mod yaml_scalar;

pub use buffer_pool::{BufferPool, PooledBuffer, global_buffer_pool};
pub use fs::{SourceFiles, format_bytes, resolve_source_files, walk_directory};
pub use logging::{get_log_buffer, init_logging};
pub use output::save_outputs_to_files;
pub use sanitize::{sanitize_command, sanitize_hostname, sanitize_username};
#[cfg(unix)]
pub use tty::HeldSignals;
