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

//! The files that `Include` lines name.
//!
//! The parser asks for them while it reads a file, see [`super::parser`]. A path
//! without tokens that depend on the host has the same files for all hosts, and
//! they are loaded with the file. The others are loaded for each host by
//! [`super::evaluation`].

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use super::diagnostic::{escape_field, escape_path};
use super::once_map::{OnceMap, SharedError};

mod resolver;
mod validation;

pub use resolver::{parse_include_line, resolve_include_pattern};
pub(super) use validation::read_config_file;

/// Maximum include depth to prevent infinite recursion
pub(super) const MAX_INCLUDE_DEPTH: usize = 16;

/// Maximum number of files that can be included (DoS prevention). A directory
/// with one file per host is common, and with several hosts a configuration
/// that cannot be read stops the run.
pub(super) const MAX_INCLUDED_FILES: usize = 10_000;

/// Where the Includes of one configuration source start. It is the same for the
/// files that they name.
#[derive(Debug, Clone)]
pub struct IncludeSource {
    /// Immutable OpenSSH origin for all nested relative Includes.
    pub anchor: PathBuf,
    /// Where bssh looked for relative Includes of this file before it followed
    /// OpenSSH. A match that is only there is reported.
    former_anchor: Option<PathBuf>,
    /// Whether this source has OpenSSH's USERCONF tilde-expansion flag.
    allow_tilde: bool,
}

impl IncludeSource {
    #[cfg(test)]
    pub fn new(config_path: &Path) -> Self {
        Self::with_anchor(config_path.parent().unwrap().to_path_buf(), true)
    }

    pub fn with_anchor(anchor: PathBuf, allow_tilde: bool) -> Self {
        Self {
            anchor,
            former_anchor: None,
            allow_tilde,
        }
    }

    /// Report relative Includes that match nothing, except in `directory`.
    pub fn with_former_anchor(mut self, directory: PathBuf) -> Self {
        self.former_anchor = (directory != self.anchor).then_some(directory);
        self
    }

    /// Warn if `pattern`, which matched nothing, has a match in the former place.
    pub(super) fn warn_about_former_match(&self, pattern: &str, file: &Path, line_number: usize) {
        let Some(former_anchor) = &self.former_anchor else {
            return;
        };
        if pattern.starts_with(['/', '~']) {
            return;
        }
        let former = Self::with_anchor(former_anchor.clone(), self.allow_tilde);
        if resolve_include_pattern(pattern, &former).is_ok_and(|files| !files.is_empty()) {
            crate::warningln!(
                "Warning: Include '{}' at {}:{line_number} matches no file in {}, where relative paths start, but it does in {}, where bssh used to look. Those settings do not apply. Move the files or use an absolute path",
                escape_field(pattern),
                escape_path(file),
                escape_path(&self.anchor),
                escape_path(former_anchor),
            );
        }
    }
}

type Content = Result<Option<Arc<str>>, SharedError>;

/// The content of the included files. Each one is read once in a run, so all
/// hosts and both passes see the same text.
#[derive(Debug, Default)]
pub(super) struct FileStore(OnceMap<PathBuf, Content>);

impl FileStore {
    /// The content of an included file, or nothing if it does not exist.
    pub(super) fn read_included(&self, path: &Path) -> Result<Option<Arc<str>>> {
        let read = || read_with_timeout(path).map_err(SharedError::from);
        Ok(self.0.get_or_compute(path.to_path_buf(), read)?)
    }
}

/// A network file system may not answer. The thread that waits for it is left
/// behind.
fn read_with_timeout(path: &Path) -> Result<Option<Arc<str>>> {
    const TIMEOUT: Duration = Duration::from_secs(5);

    let (sender, receiver) = mpsc::channel();
    let to_read = path.to_path_buf();
    std::thread::Builder::new()
        .spawn(move || {
            // Nobody listens after a timeout.
            let _ = sender.send(read_config_file(&to_read, true, true));
        })
        .context("Cannot start a thread to read an include file")?;
    let content = receiver
        .recv_timeout(TIMEOUT)
        .with_context(|| format!("Timeout reading include file: {}", escape_path(path)))?
        .with_context(|| format!("Failed to read include file: {}", escape_path(path)))?;
    Ok(content.map(Arc::from))
}

#[cfg(test)]
mod tests;
