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
//! OpenSSH `convtime` durations (`90`, `10m`, `1h30m`).

use thiserror::Error;

/// Why a duration was rejected. Callers add the option name and the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub(crate) enum ConvtimeError {
    #[error("invalid duration")]
    Invalid,
    #[error("duration is too large")]
    TooLarge,
}

// convtime() returns an int and rejects anything larger than INT_MAX. Keeping
// the same ceiling avoids platform-dependent timer behavior.
const MAX_SECONDS: u32 = i32::MAX as u32;

/// Parse a sequence of `<integer>[s|m|h|d|w]` terms into seconds. Units are
/// case-insensitive and a term without a unit is only valid at the end.
pub(crate) fn parse_convtime(value: &str) -> Result<u32, ConvtimeError> {
    if value.is_empty() {
        return Err(ConvtimeError::Invalid);
    }

    let mut bytes = value.bytes().peekable();
    let mut total = 0u64;
    while bytes.peek().is_some() {
        let mut integer = 0u64;
        let mut has_digits = false;
        while let Some(digit) = bytes.next_if(u8::is_ascii_digit) {
            integer = integer
                .checked_mul(10)
                .and_then(|number| number.checked_add(u64::from(digit - b'0')))
                .ok_or(ConvtimeError::TooLarge)?;
            has_digits = true;
        }
        if !has_digits {
            return Err(ConvtimeError::Invalid);
        }
        let multiplier = match bytes.next().map(|unit| unit.to_ascii_lowercase()) {
            None | Some(b's') => 1,
            Some(b'm') => 60,
            Some(b'h') => 3_600,
            Some(b'd') => 86_400,
            Some(b'w') => 604_800,
            Some(_) => return Err(ConvtimeError::Invalid),
        };
        total = integer
            .checked_mul(multiplier)
            .and_then(|seconds| total.checked_add(seconds))
            .filter(|total| *total <= u64::from(MAX_SECONDS))
            .ok_or(ConvtimeError::TooLarge)?;
    }

    u32::try_from(total).map_err(|_| ConvtimeError::TooLarge)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_compound_durations_up_to_int_max() {
        for (value, seconds) in [
            ("0", 0),
            ("30", 30),
            ("1h30m", 5_400),
            ("1W2d3H4m5S", 788_645),
            ("1s2s", 3),
            ("1m30", 90),
            ("2147483647", 2_147_483_647),
        ] {
            assert_eq!(parse_convtime(value), Ok(seconds), "{value}");
        }
    }

    #[test]
    fn distinguishes_malformed_and_oversized_values() {
        for value in ["", "x", "1x", "1.5m", "-1", " 1", "1 m", "m"] {
            assert_eq!(
                parse_convtime(value),
                Err(ConvtimeError::Invalid),
                "{value:?}"
            );
        }
        for value in ["2147483648", "99999999999999999999999w", "3551w"] {
            assert_eq!(
                parse_convtime(value),
                Err(ConvtimeError::TooLarge),
                "{value}"
            );
        }
    }
}
