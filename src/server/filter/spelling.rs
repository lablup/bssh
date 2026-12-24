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

//! Names that the file system takes for the same file.
//!
//! On macOS a name can be written in upper or lower case and with composed or
//! decomposed characters. Rules must not depend on how a client writes it.
//! Elsewhere such names are different files, except on the few file systems that
//! ignore the case, which the documentation names.

/// Whether there are other spellings of a name.
pub(super) const MATTERS: bool = cfg!(target_os = "macos");

/// All spellings of a name become the same text.
#[cfg(target_os = "macos")]
pub(super) fn same(text: &str) -> String {
    use unicode_normalization::UnicodeNormalization as _;

    // Upper case first, because some characters differ only in lower case, such
    // as both forms of a sigma. A second decomposition covers what these changes
    // may compose.
    text.nfd()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .nfd()
        .collect()
}

#[cfg(not(target_os = "macos"))]
pub(super) fn same(text: &str) -> String {
    text.to_owned()
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn spellings_of_a_name_are_the_same() {
        for (one, other) in [
            ("SECRET.Key", "secret.key"),
            ("\u{e4}", "A\u{308}"),
            ("\u{212a}", "k"),
            ("\u{17f}", "S"),
            ("\u{df}", "SS"),
            ("\u{3c2}", "\u{3c3}"),
        ] {
            assert_eq!(same(one), same(other), "{one}");
        }
        assert_ne!(same("a"), same("b"));
    }
}
