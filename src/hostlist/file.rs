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

//! Reads the files that `^PATH` names in a list of hosts.

use std::collections::HashMap;
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::error::HostlistError;
use crate::ssh::ssh_config::diagnostic::{escape_field, escape_path};

/// The largest host file (1 MiB).
const MAX_FILE_SIZE: usize = 1024 * 1024;

/// The highest number of lines in a host file.
const MAX_FILE_LINES: usize = 100_000;

/// What a file is called that stands for standard input.
const STANDARD_INPUT: [&str; 3] = ["/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"];

/// A line with hosts or patterns, without its comment.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Line {
    pub(super) number: usize,
    pub(super) text: String,
}

/// The files that were read. A file that is named twice is read once, because
/// standard input and named pipes would have nothing left the second time.
#[derive(Default)]
pub(super) struct HostFiles(HashMap<PathBuf, Rc<Vec<Line>>>);

impl HostFiles {
    /// The lines of the file that the item `^path` names.
    pub(super) fn lines(&mut self, path: &str) -> Result<Rc<Vec<Line>>, HostlistError> {
        if path.is_empty() {
            return Err(HostlistError::Invalid {
                reason: "'^' needs the path of a file".to_string(),
            });
        }
        let key = if STANDARD_INPUT.contains(&path) {
            PathBuf::from(STANDARD_INPUT[0])
        } else {
            crate::config::expand_tilde(Path::new(path))
        };
        if let Some(lines) = self.0.get(&key) {
            return Ok(Rc::clone(lines));
        }
        let lines = Rc::new(parse(path, &read(path, &key)?)?);
        self.0.insert(key, Rc::clone(&lines));
        Ok(lines)
    }
}

/// Read `path`, which the user has written as `shown`. The size of a pipe is not
/// known before, so the limit applies to what was read.
fn read(shown: &str, path: &Path) -> Result<Vec<u8>, HostlistError> {
    let failed = |error: std::io::Error| match error.kind() {
        ErrorKind::NotFound => HostlistError::FileNotFound {
            path: escape_field(shown).into_owned(),
        },
        _ => HostlistError::FileReadError {
            path: escape_field(shown).into_owned(),
            reason: match error.kind() {
                ErrorKind::IsADirectory => "it is a directory".to_string(),
                ErrorKind::PermissionDenied => "permission denied".to_string(),
                _ => error.to_string(),
            },
        },
    };
    let mut content = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(MAX_FILE_SIZE as u64 + 1)
                .read_to_end(&mut content)
        })
        .map_err(failed)?;
    if content.len() > MAX_FILE_SIZE {
        return Err(HostlistError::FileReadError {
            path: escape_field(shown).into_owned(),
            reason: "it is larger than 1 MiB".to_string(),
        });
    }
    Ok(content)
}

/// An error in line `number` of the file `path`.
pub(super) fn in_line(path: &str, number: usize, reason: impl ToString) -> HostlistError {
    HostlistError::InFile {
        path: escape_path(Path::new(path)).into_owned(),
        line: number,
        reason: escape_field(&reason.to_string()).into_owned(),
    }
}

fn parse(path: &str, content: &[u8]) -> Result<Vec<Line>, HostlistError> {
    let content = content
        .strip_prefix(b"\xef\xbb\xbf".as_slice())
        .unwrap_or(content);
    let mut lines = Vec::new();
    for (index, bytes) in content.split(|byte| *byte == b'\n').enumerate() {
        let number = index + 1;
        // The last line break is followed by an empty text, which is no line.
        if number > MAX_FILE_LINES && !(number == MAX_FILE_LINES + 1 && bytes.is_empty()) {
            return Err(HostlistError::FileReadError {
                path: escape_field(path).into_owned(),
                reason: format!("it has more than {MAX_FILE_LINES} lines"),
            });
        }
        let line = std::str::from_utf8(bytes)
            .map_err(|_| in_line(path, number, "the text is not UTF-8"))?
            .trim();
        if let Some(rest) = line.strip_prefix("#include") {
            // pdsh would read the hosts of another file here. A comment may
            // start with this word too, but it has more words.
            let argument = rest.split('#').next().unwrap_or_default();
            if rest.starts_with(char::is_whitespace) && argument.split_whitespace().count() == 1 {
                return Err(in_line(path, number, "#include is not supported"));
            }
        }
        let text = line.split('#').next().unwrap_or_default().trim();
        if !text.is_empty() {
            lines.push(Line {
                number,
                text: text.to_string(),
            });
        }
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(content: &[u8]) -> Vec<(usize, String)> {
        let lines = parse("hosts", content).unwrap();
        lines
            .into_iter()
            .map(|line| (line.number, line.text))
            .collect()
    }

    #[test]
    fn space_and_comments_are_left_out() {
        let content =
            b"\xef\xbb\xbf a1 \r\n\r\n# all\n\tb1#second\n#include the hosts below\n#included\nc1";
        let expected = [(1, "a1"), (4, "b1"), (7, "c1")];
        assert_eq!(
            texts(content),
            expected.map(|(number, text)| (number, text.to_string()))
        );
        assert!(texts(b"").is_empty());
    }

    #[test]
    fn an_include_is_refused_wherever_pdsh_would_follow_it() {
        for line in ["#include more", "  #include\tmore  ", "#include more # c"] {
            let error = parse("hosts", format!("a1\n{line}\n").as_bytes()).unwrap_err();
            assert_eq!(error.to_string(), "hosts:2: #include is not supported");
        }
    }

    #[test]
    fn a_text_that_is_not_utf_8_has_a_line_number() {
        let error = parse("ho\nsts", b"a1\n\xff\n").unwrap_err();
        assert_eq!(error.to_string(), "ho\\nsts:2: the text is not UTF-8");
    }

    #[test]
    fn the_limits_are_exact() {
        let lines = "\n".repeat(MAX_FILE_LINES);
        assert!(parse("hosts", lines.as_bytes()).is_ok());
        for more in ["\n", "a"] {
            let error = parse("hosts", format!("{lines}{more}").as_bytes()).unwrap_err();
            assert!(error.to_string().contains("more than 100000 lines"));
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("hosts");
        for (size, is_valid) in [(MAX_FILE_SIZE, true), (MAX_FILE_SIZE + 1, false)] {
            std::fs::write(&path, " ".repeat(size)).unwrap();
            assert_eq!(read("hosts", &path).is_ok(), is_valid, "{size}");
        }
    }
}
