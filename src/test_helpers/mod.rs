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

//! Shared test utilities.
//!
//! This module is compiled only under `#[cfg(test)]` (gated at the `lib.rs`
//! declaration) and is not linked into release binaries. Integration tests
//! under `tests/` access this code via `tests/common/mod.rs`, which includes
//! `env_guard.rs` directly with `#[path]` so both unit and integration tests
//! share one implementation.

mod env_guard;
pub use env_guard::EnvGuard;

/// Write a file that only its owner can read, as a private key must be.
pub(crate) fn write_private(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) {
    use std::io::Write as _;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).unwrap();
    file.write_all(content.as_ref()).unwrap();
}

/// The part of the man page of bssh below a heading of `.SH`, without the
/// backslashes before hyphens.
pub fn man_section(title: &str) -> String {
    let page = include_str!("../../docs/man/bssh.1").replace("\\-", "-");
    let (_, section) = page
        .split_once(&format!("\n.SH {title}\n"))
        .unwrap_or_else(|| panic!("the man page has no section {title}"));
    let end = section.find("\n.SH ").unwrap_or(section.len());
    section[..end].to_string()
}

/// The first lines of the entries in a part of the man page.
pub fn man_entries(part: &str) -> impl Iterator<Item = &str> {
    part.split("\n.TP\n")
        .skip(1)
        .filter_map(|entry| entry.lines().next())
}
