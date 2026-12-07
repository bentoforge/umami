//! Timestamp helpers that keep umami's stored and wire formats stable.
//!
//! Every timestamp umami persists (DynamoDB attributes, Postgres `data` documents and text
//! columns) or returns from its API is an RFC 3339 string in UTC with a `Z` suffix. Those strings
//! are compared lexicographically (sort keys, cursors, freshness checks), so their exact shape is
//! part of the contract:
//!
//! - [`millis`] — always three fractional digits (`2025-01-05T10:00:00.120Z`), for the explicit
//!   string attributes and columns.
//! - [`rfc3339`] / [`rfc3339_option`] — serde helpers that pad the fraction to 0, 3, 6 or 9 digits
//!   (`.120Z`, never `.12Z`). jiff's own serde prints the shortest fraction, which would change
//!   every serialized record and API response; these keep the established shape.

use wasabi::jiff::tz::TimeZone;
use wasabi::jiff::{SignedDuration, Timestamp, Zoned};

/// `ts` as RFC 3339 with whole seconds (`2025-01-05T10:00:00Z`); the fraction is truncated.
pub fn secs(ts: Timestamp) -> String {
    format!("{ts:.0}")
}

/// `ts` as RFC 3339 with exactly three fractional digits (`2025-01-05T10:00:00.120Z`); finer
/// digits are truncated.
pub fn millis(ts: Timestamp) -> String {
    format!("{ts:.3}")
}

/// `ts` as RFC 3339 with the fraction padded to 0, 3, 6 or 9 digits — the shortest of those that
/// holds the value exactly.
pub fn auto(ts: Timestamp) -> String {
    let nanos = ts.subsec_nanosecond();
    if nanos == 0 {
        format!("{ts:.0}")
    } else if nanos % 1_000_000 == 0 {
        format!("{ts:.3}")
    } else if nanos % 1_000 == 0 {
        format!("{ts:.6}")
    } else {
        format!("{ts:.9}")
    }
}

/// `ts` truncated to whole milliseconds — the precision [`millis`] keeps, so a value that went
/// through a string round-trip compares equal to the original.
pub fn trunc_millis(ts: Timestamp) -> Timestamp {
    Timestamp::from_millisecond(ts.as_millisecond()).unwrap_or(ts)
}

/// `ts` truncated to whole seconds.
pub fn trunc_secs(ts: Timestamp) -> Timestamp {
    Timestamp::from_second(ts.as_second()).unwrap_or(ts)
}

/// The instant `secs` seconds after the Unix epoch, or `None` outside jiff's supported range.
pub fn from_epoch(secs: i64) -> Option<Timestamp> {
    Timestamp::from_second(secs).ok()
}

/// `ts` as a calendar date-time in UTC — for month/day bucketing.
pub fn utc(ts: Timestamp) -> Zoned {
    ts.to_zoned(TimeZone::UTC)
}

/// `secs` seconds as a signed duration, for adding TTLs to an instant.
pub const fn seconds(secs: i64) -> SignedDuration {
    SignedDuration::from_secs(secs)
}

/// `days` whole days of 86 400 seconds each.
pub const fn days(days: i64) -> SignedDuration {
    SignedDuration::from_secs(days * 86_400)
}

/// Serde helper for a [`Timestamp`] field: serializes with [`auto`] and accepts any RFC 3339
/// string (`Z` or a numeric offset).
pub mod rfc3339 {
    use serde::{Deserialize, Deserializer, Serializer};
    use wasabi::jiff::Timestamp;

    /// Serializes `ts` with [`super::auto`].
    pub fn serialize<S: Serializer>(ts: &Timestamp, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::auto(*ts))
    }

    /// Parses an RFC 3339 string.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Timestamp, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// [`rfc3339`] for an `Option<Timestamp>` field. Pair it with `#[serde(default)]` so a missing
/// field still reads as `None`.
pub mod rfc3339_option {
    use serde::{Deserialize, Deserializer, Serializer};
    use wasabi::jiff::Timestamp;

    /// Serializes `Some` with [`super::auto`] and `None` as null.
    pub fn serialize<S: Serializer>(
        ts: &Option<Timestamp>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match ts {
            Some(ts) => serializer.serialize_some(&super::auto(*ts)),
            None => serializer.serialize_none(),
        }
    }

    /// Parses an optional RFC 3339 string.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Timestamp>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| text.parse().map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use wasabi::jiff::civil::date;

    fn at(nanos: i32) -> Timestamp {
        date(2025, 1, 5)
            .at(10, 0, 0, nanos)
            .to_zoned(TimeZone::UTC)
            .unwrap()
            .timestamp()
    }

    #[test]
    fn millis_always_has_three_digits_and_truncates() {
        assert_eq!(millis(at(0)), "2025-01-05T10:00:00.000Z");
        assert_eq!(millis(at(120_000_000)), "2025-01-05T10:00:00.120Z");
        assert_eq!(millis(at(123_999_999)), "2025-01-05T10:00:00.123Z");
    }

    #[test]
    fn secs_truncates_the_fraction() {
        assert_eq!(secs(at(999_999_999)), "2025-01-05T10:00:00Z");
    }

    #[test]
    fn auto_pads_to_whole_groups_of_three() {
        assert_eq!(auto(at(0)), "2025-01-05T10:00:00Z");
        assert_eq!(auto(at(120_000_000)), "2025-01-05T10:00:00.120Z");
        assert_eq!(auto(at(120_500_000)), "2025-01-05T10:00:00.120500Z");
        assert_eq!(auto(at(120_000_001)), "2025-01-05T10:00:00.120000001Z");
    }

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Record {
        #[serde(with = "rfc3339")]
        created: Timestamp,
        #[serde(default, with = "rfc3339_option")]
        seen: Option<Timestamp>,
    }

    #[test]
    fn serde_round_trips_in_the_padded_shape() {
        let record = Record {
            created: at(120_000_000),
            seen: Some(at(0)),
        };
        let json = serde_json::to_string(&record).unwrap();
        assert_eq!(
            json,
            r#"{"created":"2025-01-05T10:00:00.120Z","seen":"2025-01-05T10:00:00Z"}"#
        );
        assert_eq!(serde_json::from_str::<Record>(&json).unwrap(), record);
    }

    #[test]
    fn serde_accepts_offsets_and_missing_options() {
        let record: Record =
            serde_json::from_str(r#"{"created":"2025-01-05T10:00:00.12+00:00"}"#).unwrap();
        assert_eq!(record.created, at(120_000_000));
        assert_eq!(record.seen, None);
    }
}
