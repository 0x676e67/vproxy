//! JSON consumers receive decimal strings for lossless integers. Durable revisions
//! fit SQLite INTEGER, whereas in-memory counters can use the entire u64 range.

use std::{fmt, io, num::NonZeroU64, str::FromStr};

use rusqlite::types::{FromSql, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
use serde_with::{DeserializeFromStr, SerializeDisplay};
use utoipa::ToSchema;

/// Canonical decimal text for positive SQLite revisions. Parse without floating point.
#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    DeserializeFromStr,
    SerializeDisplay,
    ToSchema,
)]
#[schema(value_type = String, pattern = "^[1-9][0-9]{0,18}$", max_length = 19)]
pub struct Revision(NonZeroU64);

impl Revision {
    pub(crate) const INITIAL: Self = Self(NonZeroU64::MIN);

    pub(crate) fn new(value: u64) -> io::Result<Self> {
        NonZeroU64::new(Sequence::new(value)?.get())
            .map(Self)
            .ok_or_else(invalid_decimal)
    }

    pub(crate) const fn get(self) -> u64 {
        self.0.get()
    }

    pub(crate) fn next(self) -> io::Result<Self> {
        // Every revision is at most i64::MAX, so u64 can represent its successor.
        Self::new(self.get() + 1).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "management revision is exhausted",
            )
        })
    }
}

/// A durable sequence or configuration generation may be zero before the first write.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    Eq,
    Ord,
    PartialEq,
    PartialOrd,
    DeserializeFromStr,
    SerializeDisplay,
    ToSchema,
)]
#[schema(value_type = String, pattern = "^(0|[1-9][0-9]{0,18})$", max_length = 19)]
pub struct Sequence(u64);

impl Sequence {
    pub(crate) const ZERO: Self = Self(0);

    pub(crate) fn new(value: u64) -> io::Result<Self> {
        if value > i64::MAX as u64 {
            return Err(invalid_decimal());
        }
        Ok(Self(value))
    }

    pub(crate) const fn get(self) -> u64 {
        self.0
    }

    pub(crate) fn next(self) -> io::Result<Self> {
        Self::new(self.get() + 1)
    }
}

impl From<Revision> for Sequence {
    fn from(value: Revision) -> Self {
        Self(value.get())
    }
}

// The SQL column is a signed INTEGER. Its upper bound is already guaranteed,
// while the underlying Rust scalar determines whether zero is allowed.
macro_rules! sqlite_decimal {
    ($name:ident, $scalar:ty) => {
        impl TryFrom<u64> for $name {
            type Error = io::Error;

            fn try_from(value: u64) -> io::Result<Self> {
                Self::new(value)
            }
        }

        impl From<$name> for u64 {
            fn from(value: $name) -> Self {
                value.get()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl FromStr for $name {
            type Err = io::Error;

            fn from_str(text: &str) -> io::Result<Self> {
                Self::new(number(text).ok_or_else(invalid_decimal)?)
            }
        }

        impl FromSql for $name {
            fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
                <$scalar>::column_result(value).map(Self)
            }
        }

        impl ToSql for $name {
            fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
                self.0.to_sql()
            }
        }
    };
}

sqlite_decimal!(Revision, NonZeroU64);
sqlite_decimal!(Sequence, u64);

fn invalid_decimal() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid decimal for a management revision or sequence",
    )
}

/// Canonical decimal u64. Preserve as a string or an exact big integer.
#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    Ord,
    PartialEq,
    PartialOrd,
    DeserializeFromStr,
    SerializeDisplay,
    ToSchema,
)]
#[schema(value_type = String, pattern = "^(0|[1-9][0-9]{0,19})$", max_length = 20)]
pub(crate) struct Counter(pub(crate) u64);

impl Counter {
    pub(crate) const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for Counter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for Counter {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        number(text).map(Self).ok_or("invalid management counter")
    }
}

/// Positive exact u64 decimal. Incident IDs and revisions are local to the current boot.
#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    DeserializeFromStr,
    SerializeDisplay,
    ToSchema,
)]
#[schema(value_type = String, pattern = "^[1-9][0-9]{0,19}$", max_length = 20)]
pub(crate) struct PositiveCounter(pub(crate) NonZeroU64);

impl PositiveCounter {
    pub(crate) const fn get(self) -> u64 {
        self.0.get()
    }
}

impl fmt::Display for PositiveCounter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for PositiveCounter {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        number(text)
            .and_then(NonZeroU64::new)
            .map(Self)
            .ok_or("invalid positive counter")
    }
}

/// Parse a canonical decimal before applying its domain-specific limit.
pub(crate) fn number(value: &str) -> Option<u64> {
    if value.is_empty()
        || value.len() > 20
        || value.len() > 1 && value.starts_with('0')
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::from_str;

    #[test]
    fn decimal_text_preserves_sql_and_observation_limits() -> io::Result<()> {
        for input in ["1", r#""01""#, r#""+1""#, r#""18446744073709551616""#] {
            assert!(from_str::<Counter>(input).is_err());
        }
        assert_eq!(from_str::<Sequence>(r#""0""#)?, Sequence::ZERO);
        assert!(from_str::<Revision>(r#""0""#).is_err());
        let last = from_str::<Revision>(r#""9223372036854775807""#)?;
        assert!(last.next().is_err());
        assert!(from_str::<Sequence>(r#""9223372036854775808""#).is_err());
        let max = r#""18446744073709551615""#;
        assert_eq!(from_str::<PositiveCounter>(max)?.get(), u64::MAX);
        assert_eq!(serde_json::to_string(&Counter(u64::MAX))?, max);
        Ok(())
    }
}
