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

/// All spellings of a name become the same text, with composed characters, so
/// that `?` and `[...]` of a pattern mean one of them.
#[cfg(target_os = "macos")]
pub(super) fn same(text: &str) -> String {
    use unicode_normalization::UnicodeNormalization as _;

    if text.is_ascii() {
        return text.to_ascii_lowercase();
    }
    // Upper case in between, because some characters differ only in lower case,
    // such as both forms of a sigma. A capital sharp s becomes a small one first,
    // whose upper case is two letters. A dotless i counts as an i here, but not
    // on the disk.
    text.nfd()
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .nfc()
        .collect()
}

#[cfg(not(target_os = "macos"))]
pub(super) fn same(text: &str) -> String {
    text.to_owned()
}

/// Whether `same`, which is [`same`] of `text`, has the characters of `text` one
/// by one. Some become two, such as a sharp s.
#[cfg(target_os = "macos")]
pub(super) fn keeps_count(text: &str, same: &str) -> bool {
    use unicode_normalization::UnicodeNormalization as _;
    text.is_ascii() || text.nfc().count() == same.chars().count()
}

#[cfg(not(target_os = "macos"))]
pub(super) fn keeps_count(_text: &str, _same: &str) -> bool {
    true
}

/// Whether the range of characters from `first` to `last` still means the same
/// ones when both are in the form of [`same`]. `A-Z` does, but `Z-a` is empty
/// then.
pub(super) fn keeps_range(first: char, last: char) -> bool {
    let number = |character: char| {
        let same = same(character.encode_utf8(&mut [0; 4]));
        let mut characters = same.chars();
        let first = characters.next().map(u32::from);
        first.filter(|_| characters.next().is_none())
    };
    let Some(begin) = number(first) else {
        return false;
    };
    let mut range = first..=last;
    range.all(|it| number(it) == Some(begin + (u32::from(it) - u32::from(first))))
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
            ("\u{df}", "\u{1e9e}"),
            ("\u{3c2}", "\u{3c3}"),
        ] {
            assert_eq!(same(one), same(other), "{one}");
        }
        assert_ne!(same("a"), same("b"));
        assert!(keeps_count("a\u{308}B", &same("a\u{308}B")));
        assert!(!keeps_count("a\u{df}", &same("a\u{df}")));
    }

    #[test]
    fn some_ranges_need_both_cases() {
        for (first, last) in [('a', 'z'), ('A', 'Z'), ('0', '9'), ('\u{ac00}', '\u{d7a3}')] {
            assert!(keeps_range(first, last), "{first}-{last}");
        }
        for (first, last) in [('Z', 'a'), ('A', 'z'), ('A', '_'), ('\u{df}', '\u{df}')] {
            assert!(!keeps_range(first, last), "{first}-{last}");
        }
    }
}
