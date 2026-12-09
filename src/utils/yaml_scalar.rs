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

//! Deserializers for numeric and boolean config fields that also accept quoted values.
//!
//! serde-saphyr 3 reads every quoted or block scalar without an explicit tag as a
//! string, so `port: "2222"` no longer deserializes into a `u16`. Configuration
//! files often quote such values, and earlier releases accepted them. Attach
//! [`lenient`] or [`lenient_option`] with `#[serde(deserialize_with = ...)]` to a
//! field to accept both `port: 2222` and `port: "2222"`. A quoted value must be
//! the exact text of a valid value: surrounding whitespace, signs on unsigned
//! types and out-of-range numbers are rejected.

use serde::de::{self, Deserialize, Deserializer, Unexpected, Visitor};
use std::fmt;
use std::marker::PhantomData;

/// A scalar type that can be read from a YAML number, boolean or quoted string.
pub trait LenientScalar: Sized {
    /// What the error message says was expected.
    const EXPECTING: &'static str;

    fn from_u64(_value: u64) -> Option<Self> {
        None
    }

    fn from_i64(_value: i64) -> Option<Self> {
        None
    }

    fn from_bool(_value: bool) -> Option<Self> {
        None
    }

    fn from_text(value: &str) -> Option<Self>;
}

macro_rules! lenient_integer {
    ($($ty:ty => $expecting:literal),* $(,)?) => {$(
        impl LenientScalar for $ty {
            const EXPECTING: &'static str = $expecting;

            fn from_u64(value: u64) -> Option<Self> {
                Self::try_from(value).ok()
            }

            fn from_i64(value: i64) -> Option<Self> {
                Self::try_from(value).ok()
            }

            fn from_text(value: &str) -> Option<Self> {
                // `str::parse` accepts a leading `+`, which is not a YAML integer spelling.
                if value.starts_with('+') {
                    return None;
                }
                value.parse().ok()
            }
        }
    )*};
}

lenient_integer! {
    u16 => "an integer between 0 and 65535",
    u32 => "an integer between 0 and 4294967295",
    u64 => "a non-negative integer",
    usize => "a non-negative integer",
}

impl LenientScalar for bool {
    const EXPECTING: &'static str = "a boolean (true or false)";

    fn from_bool(value: bool) -> Option<Self> {
        Some(value)
    }

    fn from_text(value: &str) -> Option<Self> {
        // The YAML 1.2 core schema spellings.
        match value {
            "true" | "True" | "TRUE" => Some(true),
            "false" | "False" | "FALSE" => Some(false),
            _ => None,
        }
    }
}

struct LenientVisitor<T>(PhantomData<T>);

impl<T: LenientScalar> LenientVisitor<T> {
    fn convert<E: de::Error>(value: Option<T>, unexpected: Unexpected<'_>) -> Result<T, E> {
        value.ok_or_else(|| E::invalid_value(unexpected, &T::EXPECTING))
    }
}

impl<'de, T: LenientScalar> Visitor<'de> for LenientVisitor<T> {
    type Value = T;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(T::EXPECTING)
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<T, E> {
        Self::convert(T::from_bool(value), Unexpected::Bool(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<T, E> {
        Self::convert(T::from_u64(value), Unexpected::Unsigned(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<T, E> {
        Self::convert(T::from_i64(value), Unexpected::Signed(value))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<T, E> {
        Self::convert(T::from_text(value), Unexpected::Str(value))
    }
}

struct Lenient<T>(T);

impl<'de, T: LenientScalar> Deserialize<'de> for Lenient<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_any(LenientVisitor(PhantomData))
            .map(Lenient)
    }
}

/// Deserialize a number or boolean that may be written as a quoted string.
pub fn lenient<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: LenientScalar,
{
    Lenient::deserialize(deserializer).map(|Lenient(value)| value)
}

/// Like [`lenient`], for an optional field. Pair it with `#[serde(default)]` so an
/// absent key still reads as `None`.
pub fn lenient_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: LenientScalar,
{
    Option::<Lenient<T>>::deserialize(deserializer).map(|value| value.map(|Lenient(v)| v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    struct Sample {
        #[serde(deserialize_with = "lenient")]
        port: u16,
        #[serde(default, deserialize_with = "lenient_option")]
        timeout: Option<u64>,
        #[serde(default, deserialize_with = "lenient")]
        enabled: bool,
    }

    fn parse(yaml: &str) -> Result<Sample, serde_saphyr::Error> {
        serde_saphyr::from_str(yaml)
    }

    #[test]
    fn accepts_plain_scalars() {
        let sample = parse("port: 2222\ntimeout: 30\nenabled: true\n").unwrap();
        assert_eq!(sample.port, 2222);
        assert_eq!(sample.timeout, Some(30));
        assert!(sample.enabled);
    }

    #[test]
    fn accepts_quoted_scalars() {
        let sample = parse("port: \"2222\"\ntimeout: '30'\nenabled: \"True\"\n").unwrap();
        assert_eq!(sample.port, 2222);
        assert_eq!(sample.timeout, Some(30));
        assert!(sample.enabled);
    }

    #[test]
    fn accepts_explicit_int_tag() {
        let sample = parse("port: !!int \"2222\"\n").unwrap();
        assert_eq!(sample.port, 2222);
    }

    #[test]
    fn optional_field_absent_or_null_is_none() {
        assert_eq!(parse("port: 22\n").unwrap().timeout, None);
        assert_eq!(parse("port: 22\ntimeout: ~\n").unwrap().timeout, None);
        assert_eq!(parse("port: 22\ntimeout: null\n").unwrap().timeout, None);
    }

    #[test]
    fn rejects_invalid_values() {
        for yaml in [
            "port: 70000\n",
            "port: \"70000\"\n",
            "port: -1\n",
            "port: \"-1\"\n",
            "port: \"+22\"\n",
            "port: \" 22\"\n",
            "port: \"\"\n",
            "port: ssh\n",
            "port: true\n",
            "port: 22\nenabled: \"yes\"\n",
            "port: 22\nenabled: 1\n",
            "port: 22\ntimeout: \"1.5\"\n",
        ] {
            assert!(parse(yaml).is_err(), "accepted {yaml:?}");
        }
    }

    #[test]
    fn error_names_expected_range() {
        let err = parse("port: \"70000\"\n").unwrap_err().to_string();
        assert!(err.contains("between 0 and 65535"), "{err}");
    }
}
