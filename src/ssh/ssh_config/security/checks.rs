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

//! Security checks for different file types

use anyhow::Result;
use std::path::Path;

use super::super::diagnostic::escape_path;

/// Whether `pattern`, which is an absolute path or a part of a name, is in `path`.
/// `/home/me/dev/key` is not in `/dev/`.
fn is_in(path: &str, pattern: &str) -> bool {
    if pattern.starts_with('/') {
        // macOS has `/etc` as a link to `/private/etc`.
        let path = path.strip_prefix("/private").unwrap_or(path);
        path.starts_with(pattern)
    } else {
        path.contains(pattern)
    }
}

/// Validate security properties of identity files
pub fn validate_identity_file_security(path: &Path, line_number: usize) -> Result<()> {
    // Check for sensitive system paths
    let path_str = path.to_string_lossy();
    let escaped_path = escape_path(path);

    // The usual way to name no key.
    if path == Path::new("/dev/null") {
        return Ok(());
    }

    // Block access to critical system files
    let sensitive_patterns = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/proc/",
        "/sys/",
        "/dev/",
        "/boot/",
        "/usr/bin/",
        "/bin/",
        "/sbin/",
        "\\Windows\\",
        "\\System32\\",
        "\\Program Files\\",
    ];

    for pattern in &sensitive_patterns {
        if is_in(&path_str, pattern) {
            anyhow::bail!(
                "Security violation: Identity file path '{escaped_path}' at line {line_number} points to sensitive system location. \
                 Access to system files is not allowed for security reasons."
            );
        }
    }

    Ok(())
}

/// Validate security properties of known_hosts files
pub fn validate_known_hosts_file_security(path: &Path, line_number: usize) -> Result<()> {
    let path_str = path.to_string_lossy();
    let escaped_path = escape_path(path);

    // Block access to critical system files
    let sensitive_patterns = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/proc/",
        "/sys/",
        "/dev/",
        "/boot/",
        "/usr/bin/",
        "/bin/",
        "/sbin/",
        "\\Windows\\",
        "\\System32\\",
        "\\Program Files\\",
    ];

    for pattern in &sensitive_patterns {
        if is_in(&path_str, pattern) {
            anyhow::bail!(
                "Security violation: Known hosts file path '{escaped_path}' at line {line_number} points to sensitive system location. \
                 Access to system files is not allowed for security reasons."
            );
        }
    }

    // Ensure known_hosts files are in reasonable locations
    let path_lower = path_str.to_lowercase();
    if !path_lower.contains("ssh")
        && !path_lower.contains("known")
        && !path_str.contains("/.")
        && !path_str.starts_with("/etc/ssh/")
        && !path_str.starts_with("/usr/")
        && !path_str.contains("/home/")
        && !path_str.contains("/Users/")
    {
        tracing::warn!(
            "Security warning: Known hosts file '{}' at line {} is in an unusual location. \
             Ensure this is intentional and the file is trustworthy.",
            escaped_path,
            line_number
        );
    }

    Ok(())
}

/// Validate security properties of certificate files
pub fn validate_certificate_file_security(path: &Path, line_number: usize) -> Result<()> {
    let path_str = path.to_string_lossy();
    let escaped_path = escape_path(path);

    // Block access to critical system files that should never be certificates
    let forbidden_patterns = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/sudoers",
        "/etc/master.passwd", // BSD systems
        "/etc/security/",
        "/proc/",
        "/sys/",
        "/dev/",
        "/boot/",
        "/usr/bin/",
        "/bin/",
        "/sbin/",
        "\\Windows\\System32\\",
        "\\Windows\\SysWOW64\\",
        "\\SAM", // Windows SAM database
        ".bash_history",
        ".zsh_history",
        ".mysql_history",
        ".psql_history",
    ];

    for pattern in &forbidden_patterns {
        if is_in(&path_str, pattern) {
            anyhow::bail!(
                "Security violation: Certificate file path '{escaped_path}' at line {line_number} points to forbidden system location. \
                 System files and sensitive locations cannot be used as SSH certificates."
            );
        }
    }

    // Warn about unusual certificate file extensions
    if !path_str.ends_with(".pub")
        && !path_str.ends_with(".pem")
        && !path_str.ends_with(".crt")
        && !path_str.ends_with(".cert")
    {
        tracing::warn!(
            "Security warning: Certificate file '{}' at line {} has an unusual extension. \
             SSH certificates typically end with '.pub', '-cert.pub', '.pem', or '.crt'.",
            escaped_path,
            line_number
        );
    }

    // Ensure certificate files are in reasonable locations
    let path_lower = path_str.to_lowercase();
    if !path_lower.contains("ssh")
        && !path_lower.contains("cert")
        && !path_str.contains("/.")  // Hidden directories like ~/.ssh
        && !path_str.starts_with("/etc/ssh/")
        && !path_str.starts_with("/usr/")
        && !path_str.contains("/home/")
        && !path_str.contains("/Users/")  // macOS
        && !path_str.contains("/var/lib/")
    // System service directories
    {
        tracing::warn!(
            "Security warning: Certificate file '{}' at line {} is in an unusual location. \
             Ensure this is intentional and the file is a valid SSH certificate.",
            escaped_path,
            line_number
        );
    }

    Ok(())
}

/// Validate security properties of general files
pub fn validate_general_file_security(path: &Path, line_number: usize) -> Result<()> {
    let path_str = path.to_string_lossy();
    let escaped_path = escape_path(path);

    // Block access to the most critical system files
    let forbidden_patterns = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/sudoers",
        "/proc/",
        "/sys/",
        "/dev/random",
        "/dev/urandom",
        "/boot/",
        "/usr/bin/",
        "/bin/",
        "/sbin/",
        "\\Windows\\System32\\",
        "\\Windows\\SysWOW64\\",
    ];

    for pattern in &forbidden_patterns {
        if is_in(&path_str, pattern) {
            anyhow::bail!(
                "Security violation: File path '{escaped_path}' at line {line_number} points to forbidden system location. \
                 Access to this location is not allowed for security reasons."
            );
        }
    }

    Ok(())
}
