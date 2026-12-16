//! UTC instants for the public contracts and civil values for calendar arithmetic.
//!
//! Instants always carry an offset on the wire. Calendar dates and floating
//! times have no offset and must be resolved by the caller's zone policy.
use std::borrow::Cow;
use std::fmt;
use std::ops::{Add, Sub};
use std::str::FromStr;

pub use jiff::SignedDuration;
pub use jiff::civil::{Date as CivilDate, DateTime as CivilTime, Time as WallTime, Weekday};
use jiff::{Timestamp, tz::TimeZone};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An absolute instant serialized as UTC with zero, three, six or nine fractional digits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct UtcInstant(pub Timestamp);

/// Construct a Gregorian date from calendar fields, rejecting out-of-range values.
pub fn date(year: i32, month: u32, day: u32) -> Option<CivilDate> {
    CivilDate::new(year.try_into().ok()?, month.try_into().ok()?, day.try_into().ok()?).ok()
}

/// Construct a time of day from whole-second fields.
pub fn hms(hour: u32, minute: u32, second: u32) -> Option<WallTime> {
    WallTime::new(
        hour.try_into().ok()?,
        minute.try_into().ok()?,
        second.try_into().ok()?,
        0,
    )
    .ok()
}

/// A fixed number of 24-hour days for elapsed-time arithmetic.
pub const fn days(count: i64) -> SignedDuration {
    SignedDuration::from_secs(count * 86400)
}

/// Checked conversion of a day count supplied by a client.
pub fn try_days(count: i64) -> Option<SignedDuration> {
    count.checked_mul(86400).map(SignedDuration::from_secs)
}

/// Constrain a user-provided interval to the supported millisecond range.
pub fn try_seconds(count: i64) -> Option<SignedDuration> {
    count.checked_mul(1000).map(SignedDuration::from_millis)
}

impl UtcInstant {
    /// Parse a timestamp with an explicit UTC offset.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid calendar date, missing offset or unsupported instant.
    pub fn parse(text: &str) -> Result<Self, String> {
        text.parse()
    }

    /// Format in UTC using a calendar format string.
    pub fn strftime(self, fmt: &str) -> impl fmt::Display + '_ {
        self.0.strftime(fmt)
    }

    /// Signed elapsed time from the supplied instant.
    pub fn duration_since(self, earlier: Self) -> SignedDuration {
        self - earlier
    }

    /// Earliest instant for saturating retention cutoffs.
    pub const MIN: Self = Self(Timestamp::MIN);
    /// Last representable instant, for saturating lease deadlines.
    pub const MAX: Self = Self(Timestamp::MAX);
    /// Midnight at the start of 1970, UTC.
    pub const UNIX_EPOCH: Self = Self(Timestamp::UNIX_EPOCH);

    /// Interpret a civil time in UTC.
    pub fn from_utc(local: CivilTime) -> Option<Self> {
        TimeZone::UTC.to_timestamp(local).ok().map(Self)
    }

    /// Build a UTC instant from calendar fields.
    pub fn from_fields(year: i32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Option<Self> {
        Self::from_utc(date(year, month, day)?.to_datetime(hms(hour, minute, second)?))
    }

    /// Seconds since the epoch plus a nonnegative subsecond fraction.
    pub fn from_timestamp(seconds: i64, nanos: u32) -> Option<Self> {
        if nanos >= 1_000_000_000 {
            return None;
        }
        Timestamp::new(seconds, nanos.try_into().ok()?).ok().map(Self)
    }

    /// Whole Unix seconds, rounded toward the past including before 1970.
    pub fn timestamp(self) -> i64 {
        self.0.as_second() - i64::from(self.0.subsec_nanosecond() < 0)
    }

    /// Nanoseconds elapsed since the beginning of the current UTC second.
    pub fn timestamp_subsec_nanos(self) -> u32 {
        self.0.subsec_nanosecond().rem_euclid(1_000_000_000).unsigned_abs()
    }

    /// Unix microseconds, rounded toward the past for persisted search cursors.
    pub fn timestamp_micros(self) -> i64 {
        self.timestamp() * 1_000_000 + i64::from(self.timestamp_subsec_nanos() / 1000)
    }

    /// Unix milliseconds, rounded toward the past.
    pub fn timestamp_millis(self) -> i64 {
        self.timestamp_micros().div_euclid(1000)
    }

    /// The corresponding civil time in UTC.
    pub fn civil(self) -> CivilTime {
        TimeZone::UTC.to_datetime(self.0)
    }

    /// Add elapsed time, rejecting overflow.
    pub fn checked_add(self, delta: SignedDuration) -> Option<Self> {
        self.0.checked_add(delta).ok().map(Self)
    }

    /// Subtract elapsed time, rejecting overflow.
    pub fn checked_sub(self, delta: SignedDuration) -> Option<Self> {
        self.0.checked_sub(delta).ok().map(Self)
    }

    /// Whole seconds in the RFC 3339 representation used by the provider APIs.
    pub fn seconds_text(self) -> String {
        format!("{:.0}", self.0)
    }

    /// RFC 3339 with an explicit UTC offset for existing external transports.
    pub fn to_rfc3339(self) -> String {
        self.to_string().replace('Z', "+00:00")
    }
}

impl fmt::Display for UtcInstant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.timestamp_subsec_nanos();
        let width = if n == 0 {
            0
        } else if n.is_multiple_of(1_000_000) {
            3
        } else if n.is_multiple_of(1000) {
            6
        } else {
            9
        };
        write!(f, "{:.*}", width, self.0)
    }
}

impl FromStr for UtcInstant {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        // The general Temporal grammar also accepts bracketed zones and
        // shortened times, neither of which belongs in an RFC 3339 field.
        let invalid = || "invalid RFC 3339 timestamp".to_owned();
        if !matches!(text.as_bytes().get(10), Some(b'T' | b't' | b' '))
            || text.as_bytes().get(13) != Some(&b':')
            || text.as_bytes().get(16) != Some(&b':')
            || text.as_bytes().get(4) != Some(&b'-')
            || text.as_bytes().get(7) != Some(&b'-')
        {
            return Err(invalid());
        }
        let tail = text.get(19..).ok_or_else(invalid)?;
        let offset = if let Some(digits) = tail.strip_prefix('.') {
            let suffix = digits.trim_start_matches(|c: char| c.is_ascii_digit());
            if suffix.len() == digits.len() {
                return Err(invalid());
            }
            suffix
        } else {
            tail
        };
        if !matches!(offset.as_bytes(), [b'Z' | b'z'] | [b'+' | b'-', _, _, b':', _, _]) {
            return Err(invalid());
        }
        text.parse().map(Self).map_err(|_| invalid())
    }
}

impl Serialize for UtcInstant {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for UtcInstant {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Cow::<'de, str>::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for UtcInstant {
    fn inline_schema() -> bool {
        true
    }
    fn schema_name() -> Cow<'static, str> {
        "DateTime".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type":"string","format":"date-time"})
    }
}

impl std::ops::AddAssign<SignedDuration> for UtcInstant {
    fn add_assign(&mut self, rhs: SignedDuration) {
        self.0 += rhs;
    }
}

impl Add<SignedDuration> for UtcInstant {
    type Output = Self;
    fn add(self, rhs: SignedDuration) -> Self {
        Self(self.0 + rhs)
    }
}
impl Sub<SignedDuration> for UtcInstant {
    type Output = Self;
    fn sub(self, rhs: SignedDuration) -> Self {
        Self(self.0 - rhs)
    }
}
impl Sub for UtcInstant {
    type Output = SignedDuration;
    fn sub(self, rhs: Self) -> SignedDuration {
        self.0.duration_since(rhs.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_instants_keep_their_precision_and_normalize_offsets() {
        for (text, canonical) in [
            ("1970-01-01T00:00:00+00:00", "1970-01-01T00:00:00Z"),
            ("1969-12-31T23:59:59.1Z", "1969-12-31T23:59:59.100Z"),
            ("2027-01-01T00:00:00.12340+05:30", "2026-12-31T18:30:00.123400Z"),
            ("2024-02-29T23:59:59.123456780Z", "2024-02-29T23:59:59.123456780Z"),
        ] {
            let time = UtcInstant::parse(text).unwrap();
            assert_eq!(time.to_string(), canonical);
            let encoded = serde_json::to_value(time).unwrap();
            assert_eq!(encoded, canonical);
            assert_eq!(serde_json::from_value::<UtcInstant>(encoded).unwrap(), time);
            assert_eq!(
                UtcInstant::from_timestamp(time.timestamp(), time.timestamp_subsec_nanos()),
                Some(time)
            );
        }
    }

    #[test]
    fn negative_subseconds_keep_their_search_cursor_and_clock_buckets() {
        let instant = UtcInstant::UNIX_EPOCH - SignedDuration::from_nanos(1);
        assert_eq!(instant.timestamp(), -1);
        assert_eq!(instant.timestamp_subsec_nanos(), 999_999_999);
        assert_eq!(instant.timestamp_micros(), -1);
        assert_eq!(instant.timestamp_millis(), -1);
    }

    #[test]
    fn instants_require_a_complete_date_time_and_offset() {
        for value in [
            "2027-02-29T00:00:00Z",
            "2027-01-01",
            "2027-01-01T00:00:00",
            "2027-01-01T00:00Z",
            "2027-01-01T00:00:00Z[UTC]",
            "2027-01-01T00:00:00+03",
            "2027-01-01T00:00:00.",
        ] {
            assert!(UtcInstant::parse(value).is_err(), "{value}");
        }
    }
}
