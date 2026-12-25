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

//! The words of the system for an error, for clients.

use std::io;

/// Why something failed, such as `No space left on device`, or `None` if the
/// error does not come from the system. It names no path.
pub(super) fn reason_of_system(error: &io::Error) -> Option<String> {
    let code = error.raw_os_error()?;
    let text = io::Error::from_raw_os_error(code).to_string();
    let words = text.strip_suffix(&format!(" (os error {code})"));
    Some(words.unwrap_or(&text).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_words_are_left() {
        let error = io::Error::from_raw_os_error(nix::libc::ENOENT);
        let words = reason_of_system(&error);
        assert_eq!(words.as_deref(), Some("No such file or directory"));
        assert_eq!(reason_of_system(&io::Error::other("/a/path")), None);
    }
}
