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

//! Reading YAML that may contain password hashes and tokens.

use std::borrow::Cow;

use anyhow::{Result, anyhow};
use serde::de::DeserializeOwned;
use serde_saphyr::{Error, MessageFormatter, SnippetMode, UserMessageFormatter};

/// Read `text`. An error has the position and the keys, but no lines and no
/// values of it, because errors come to logs and to others who help.
pub(in crate::server) fn parse<T: DeserializeOwned>(text: &str) -> Result<T> {
    let options = serde_saphyr::options! { with_snippet: false };
    serde_saphyr::from_str_with_options(text, options).map_err(|error| {
        let reason = error.render_with_options(serde_saphyr::render_options! {
            formatter: &WithoutValues,
            snippets: SnippetMode::Off,
        });
        anyhow!(reason)
    })
}

struct WithoutValues;

impl MessageFormatter for WithoutValues {
    fn format_message<'a>(&self, error: &'a Error) -> Cow<'a, str> {
        match error {
            Error::SerdeInvalidType {
                unexpected,
                expected,
                ..
            }
            | Error::SerdeInvalidValue {
                unexpected,
                expected,
                ..
            } => format!("invalid value: {}, expected {expected}", kind(unexpected)).into(),
            // A value without quotes that starts with an exclamation mark.
            Error::UnsupportedTag { .. } => "unsupported tag".into(),
            error => UserMessageFormatter.format_message(error),
        }
    }
}

/// What serde calls a value, without the value: `string` of `string "x"`.
fn kind(unexpected: &str) -> &str {
    let end = unexpected.find(['"', '`']).unwrap_or(unexpected.len());
    unexpected[..end].trim_end()
}
