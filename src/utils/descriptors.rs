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

//! File descriptors that the caller left open.

/// Give the programs that bssh starts only the three standard descriptors.
///
/// The other ones may be secret, and a process that stays in the background would
/// keep them open. OpenSSH closes them all when it starts. bssh itself can still
/// use them, so `-F <(command)` works.
///
/// Rust opens its own descriptors in this way, so one call at the start of the
/// program is enough.
#[cfg(unix)]
pub fn keep_from_children() {
    const FIRST: libc::c_int = libc::STDERR_FILENO + 1;
    /// If the system has no list, a high limit must not take seconds.
    const MAX_GUESSED: libc::c_int = 65_536;

    let keep = |descriptor: libc::c_int| {
        // SAFETY: this changes one flag of a descriptor. Its number may be unused,
        // which is an error without any effect.
        unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) };
    };
    if let Ok(open) = std::fs::read_dir("/dev/fd") {
        open.flatten()
            .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
            .filter(|descriptor| *descriptor >= FIRST)
            .for_each(keep);
    } else {
        // SAFETY: sysconf has no memory requirements.
        let limit = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
        let limit = libc::c_int::try_from(limit).unwrap_or(MAX_GUESSED);
        (FIRST..limit.clamp(FIRST, MAX_GUESSED)).for_each(keep);
    }
}

#[cfg(not(unix))]
pub fn keep_from_children() {}
