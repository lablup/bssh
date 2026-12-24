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

//! Security validation for Include directive

use anyhow::{Context, Result};
use std::io::Read as _;
use std::path::Path;

use super::super::diagnostic::{escape_field, escape_path, invalid_line};
use super::super::value::{split_keyword, takes_command_line, tokenize};

/// The same limit as for the configuration file of bssh. Without one, `/dev/zero`
/// or a wildcard that matches a large file would fill the memory.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Validate a glob pattern for security
pub fn validate_glob_pattern(pattern: &str) -> Result<()> {
    // Check for dangerous glob patterns
    if pattern.contains("**") {
        anyhow::bail!("Recursive glob patterns (**) are not allowed for security reasons");
    }

    // Check for excessive wildcards that could cause exponential expansion
    let wildcard_count = pattern.chars().filter(|&c| c == '*').count();
    if wildcard_count > 5 {
        anyhow::bail!(
            "Too many wildcards in pattern '{}'. Maximum 5 wildcards allowed.",
            escape_field(pattern)
        );
    }

    // Check for overly broad patterns that could match system files
    // But allow common SSH config patterns like ~/.ssh/config.d/*
    if (pattern == "*" || pattern == "/*") && !pattern.contains("ssh") {
        anyhow::bail!(
            "Pattern '{}' is too broad and could match system files",
            escape_field(pattern)
        );
    }

    // Check pattern length
    if pattern.len() > 512 {
        anyhow::bail!("Pattern is too long (max 512 characters)");
    }

    Ok(())
}

fn validate_opened_metadata(path: &Path, metadata: &std::fs::Metadata) -> Result<()> {
    if !metadata.is_file() {
        anyhow::bail!("Include path is not a regular file: {}", escape_path(path));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = unsafe { libc::getuid() };
        if metadata.uid() != 0 && metadata.uid() != uid {
            anyhow::bail!("Bad owner for SSH config file {}", escape_path(path));
        }
        if metadata.mode() & 0o22 != 0 {
            anyhow::bail!("Bad permissions for SSH config file {}", escape_path(path));
        }
    }

    Ok(())
}

/// Open, validate with `fstat`, and read from the same handle.
///
/// Without a check of the permissions, the path may also be a device or a pipe,
/// as for `-F` in OpenSSH.
pub(crate) fn read_config_file(
    path: &Path,
    check_permissions: bool,
    missing_ok: bool,
) -> Result<Option<String>> {
    read_config_file_with_hook(path, check_permissions, missing_ok, || {})
}

/// With a check, a named pipe is refused after opening, so it must not block.
#[cfg_attr(not(unix), allow(unused_variables))]
fn open(path: &Path, is_checked: bool) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    if is_checked {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    options.open(path)
}

fn read_config_file_with_hook<F>(
    path: &Path,
    check_permissions: bool,
    missing_ok: bool,
    after_open: F,
) -> Result<Option<String>>
where
    F: FnOnce(),
{
    let file = match open(path, check_permissions) {
        Ok(file) => file,
        Err(error) if missing_ok && error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to open SSH config file: {}", escape_path(path)));
        }
    };
    after_open();
    let metadata = file.metadata().with_context(|| {
        format!(
            "Failed to inspect opened SSH config file: {}",
            escape_path(path)
        )
    })?;
    if check_permissions {
        validate_opened_metadata(path, &metadata)?;
    }
    let mut content = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut content)
        .with_context(|| format!("Failed to read SSH config file: {}", escape_path(path)))?;
    anyhow::ensure!(
        content.len() as u64 <= MAX_BYTES,
        "SSH config file {} is larger than {} MiB",
        escape_path(path),
        MAX_BYTES / (1024 * 1024)
    );
    decode_config(path, content).map(Some)
}

/// Convert the content of a configuration file to text.
///
/// Comments may have any encoding. Other text must be UTF-8: a replaced
/// character would change a name or a path without notice.
pub(crate) fn decode_config(path: &Path, content: Vec<u8>) -> Result<String> {
    let content = match String::from_utf8(content) {
        Ok(content) => return Ok(content),
        Err(error) => error.into_bytes(),
    };
    for (index, line) in content.split(|byte| *byte == b'\n').enumerate() {
        if std::str::from_utf8(line).is_ok() {
            continue;
        }
        let line = String::from_utf8_lossy(line);
        let (keyword, value) = split_keyword(line.trim());
        let is_replaced = |text: &str| text.contains('\u{FFFD}');
        let is_affected = is_replaced(&keyword)
            || (takes_command_line(&keyword) && is_replaced(value))
            || tokenize(value, index + 1)
                .map_or(true, |words| words.iter().any(|word| is_replaced(word)));
        if !keyword.starts_with('#') && is_affected {
            return Err(anyhow::anyhow!("The text is not valid UTF-8")
                .context(invalid_line(path, index + 1)));
        }
    }
    Ok(String::from_utf8_lossy(&content).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_comments_may_have_another_encoding() {
        let path = Path::new("/config");
        for text in [
            &b"# caf\xe9\nHost a\n Port 22 # \xc7\xd1\n"[..],
            b"  #\xe9\nHost a\n Port 22\n",
        ] {
            let decoded = decode_config(path, text.to_vec()).unwrap();
            assert!(decoded.contains("\nHost a\n Port 22"), "{decoded}");
        }
        assert_eq!(
            decode_config(path, "Host \u{e9} \u{fffd}".into()).unwrap(),
            "Host \u{e9} \u{fffd}"
        );
        for text in [
            &b"\nHost caf\xe9\n"[..],
            b"\nHost a \"\xe9 # b\"\n",
            b"\nHost\xe9 a\n",
            b"\nProxyCommand nc %h # \xe9\n",
            b"\n\xff\xfeH\0o\0s\0t\0",
        ] {
            let error = format!("{:#}", decode_config(path, text.to_vec()).unwrap_err());
            assert!(
                error.contains("line 2") && error.contains("UTF-8"),
                "{error}"
            );
        }
    }

    #[test]
    fn test_validate_glob_pattern_security() {
        // Test recursive glob rejection
        let result = validate_glob_pattern("config.d/**/*.conf");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Recursive glob"));

        // Test too many wildcards
        let result = validate_glob_pattern("a*/b*/c*/d*/e*/f*");
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Too many wildcards")
        );

        // Test too-long pattern
        let long_pattern = "a".repeat(600);
        let result = validate_glob_pattern(&long_pattern);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("too long"));

        // Test overly broad pattern
        let result = validate_glob_pattern("/*");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("too broad"));

        // Test valid patterns
        assert!(validate_glob_pattern("~/.ssh/config.d/*.conf").is_ok());
        assert!(validate_glob_pattern("/etc/ssh/*.conf").is_ok());
        assert!(validate_glob_pattern("config.d/[0-9][0-9]-*.conf").is_ok());
        // Path with ../ is allowed in pattern validation (checked later by is_path_allowed)
        assert!(validate_glob_pattern("../../../etc/passwd").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_swap_after_open_reads_and_checks_the_opened_target() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let directory = tempfile::tempdir().unwrap();
        let safe = directory.path().join("safe.conf");
        let unsafe_file = directory.path().join("unsafe.conf");
        let link = directory.path().join("config");
        std::fs::write(&safe, "User safe\n").unwrap();
        std::fs::write(&unsafe_file, "User unsafe\n").unwrap();
        std::fs::set_permissions(&safe, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&unsafe_file, std::fs::Permissions::from_mode(0o622)).unwrap();
        symlink(&safe, &link).unwrap();

        let content = read_config_file_with_hook(&link, true, false, || {
            std::fs::remove_file(&link).unwrap();
            symlink(&unsafe_file, &link).unwrap();
        })
        .unwrap()
        .unwrap();
        assert_eq!(content, "User safe\n");
    }

    /// A mistake like `Include /var/log/*` must not fill the memory.
    #[test]
    fn a_file_has_a_maximum_size() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config");
        std::fs::write(&path, "#").unwrap();
        for is_checked in [false, true] {
            for (size, is_ok) in [(16 * 1024 * 1024, true), (16 * 1024 * 1024 + 1, false)] {
                let file = std::fs::OpenOptions::new().write(true).open(&path);
                file.unwrap().set_len(size).unwrap();
                let content = read_config_file(&path, is_checked, false);
                assert_eq!(content.is_ok(), is_ok, "{size}");
                if let Err(error) = content {
                    let error = format!("{error:#}");
                    assert!(error.contains("16 MiB"), "{error}");
                    assert!(error.contains("config"), "{error}");
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_a_file_whose_permissions_are_checked_must_be_regular() {
        let path = Path::new("/dev/null");

        assert_eq!(
            read_config_file(path, false, false).unwrap(),
            Some(String::new())
        );
        assert!(read_config_file(path, true, false).is_err());

        let directory = tempfile::tempdir().unwrap();
        let fifo = directory.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let error = read_config_file(&fifo, true, false).unwrap_err();
        assert!(error.to_string().contains("not a regular file"), "{error}");
        assert!(read_config_file(directory.path(), false, false).is_err());
    }
}
