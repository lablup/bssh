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

use anyhow::{Context, Result};
use glob::glob;
use std::path::{Path, PathBuf};

/// Let a write fail if the file would get larger than this process may write
/// (`ulimit -f`). By default, the signal for it would end the process, and with it the
/// output of all hosts. Programs that this one starts get the default action.
#[cfg(unix)]
pub fn report_size_limit() {
    use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};

    extern "C" fn ignore(_: libc::c_int) {}

    // Unlike an ignored signal, one with a handler has its default action again in
    // another program.
    let action = SigAction::new(
        SigHandler::Handler(ignore),
        SaFlags::SA_RESTART,
        SigSet::empty(),
    );
    // SAFETY: the handler does nothing.
    let previous = unsafe { sigaction(Signal::SIGXFSZ, &action) };
    if let Ok(previous) = previous
        && matches!(previous.handler(), SigHandler::SigIgn)
    {
        // SAFETY: this restores the action that was just replaced.
        let _ = unsafe { sigaction(Signal::SIGXFSZ, &previous) };
    }
}

/// Other systems have no such signal.
#[cfg(not(unix))]
pub fn report_size_limit() {}

/// The files that a source stands for.
#[derive(Debug, Default)]
pub struct SourceFiles {
    pub files: Vec<PathBuf>,
    /// Directories below the source with no file or directory to upload.
    pub empty_directories: Vec<PathBuf>,
    /// Directories that match a pattern without `recursive`.
    pub directories: usize,
    /// Links and special files, which are left out.
    pub skipped: usize,
}

impl SourceFiles {
    /// Add what matches a pattern.
    fn add_match(&mut self, path: PathBuf, recursive: bool) -> Result<()> {
        if path.is_file() {
            self.files.push(path);
        } else if !path.is_dir() {
            self.skipped += 1;
        } else if recursive {
            self.add_directory(&path)?;
        } else {
            self.directories += 1;
        }
        Ok(())
    }

    /// Add the files below `directory`.
    fn add_directory(&mut self, directory: &Path) -> Result<()> {
        let cannot_read = || format!("Cannot read the directory {directory:?}");
        let mut is_empty = true;
        for entry in std::fs::read_dir(directory).with_context(cannot_read)? {
            let entry = entry.with_context(cannot_read)?;
            // This does not follow a link.
            let kind = entry.file_type().with_context(cannot_read)?;
            is_empty &= !kind.is_file() && !kind.is_dir();
            if kind.is_file() {
                self.files.push(entry.path());
            } else if kind.is_dir() {
                self.add_directory(&entry.path())?;
            } else {
                self.skipped += 1;
            }
        }
        if is_empty {
            self.empty_directories.push(directory.to_path_buf());
        }
        Ok(())
    }
}

pub fn resolve_source_files(source: &Path, recursive: bool) -> Result<SourceFiles> {
    let source_str = source.to_string_lossy();
    let mut found = SourceFiles::default();

    // Check if it's a glob pattern (contains *, ?, [, ])
    if source_str.contains('*') || source_str.contains('?') || source_str.contains('[') {
        // Use glob to find matching files
        for entry in
            glob(&source_str).with_context(|| format!("Invalid glob pattern: {source_str}"))?
        {
            match entry {
                Ok(path) => found.add_match(path, recursive)?,
                Err(e) => tracing::warn!("Failed to read glob entry: {}", e),
            }
        }
        Ok(found)
    } else if source.is_file() {
        // Single file
        found.files.push(source.to_path_buf());
        Ok(found)
    } else if source.is_dir() {
        if !recursive {
            anyhow::bail!(
                "Source is a directory. Use --recursive flag or a glob pattern like '{source_str}/*' to upload files"
            );
        }
        found.add_directory(source)?;
        Ok(found)
    } else if source.exists() {
        anyhow::bail!("Source is not a regular file: {source:?}");
    } else {
        // Try as glob pattern even without special characters (might be escaped)
        for path in glob(&source_str)
            .unwrap_or_else(|_| glob::glob("").unwrap())
            .flatten()
        {
            found.add_match(path, recursive)?;
        }

        if found.files.is_empty() {
            anyhow::bail!("Source file does not exist: {source:?}");
        }
        Ok(found)
    }
}

/// The files below a directory. Links and special files are left out.
pub fn walk_directory(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut found = SourceFiles::default();
    found.add_directory(dir)?;
    Ok(found.files)
}

// Helper function to format bytes in human-readable format
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit_idx = 0;

    while size >= 1024.0 && unit_idx < UNITS.len() - 1 {
        size /= 1024.0;
        unit_idx += 1;
    }

    if unit_idx == 0 {
        format!("{} {}", size as u64, UNITS[unit_idx])
    } else {
        format!("{:.2} {}", size, UNITS[unit_idx])
    }
}
