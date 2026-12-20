//! Canonical management values shared by requests, policy records and SQLite.

use std::{
    borrow::Borrow,
    cmp::Ordering,
    fmt,
    hash::{Hash, Hasher},
    io,
    marker::PhantomData,
    ops::Deref,
    str::FromStr,
    sync::Arc,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
use serde::{Deserialize, Serialize};
use serde_with::{DeserializeFromStr, SerializeDisplay};
use utoipa::ToSchema;

use super::{
    CredentialView, UserRecord,
    routing::{AddressRecord, PoolRecord, PrefixRecord},
};

pub(crate) type UserId = Id<UserRecord>;
pub(crate) type CredentialId = Id<CredentialView>;
pub(crate) type PrefixId = Id<PrefixRecord>;
pub(crate) type AddressId = Id<AddressRecord>;
pub(crate) type PoolId = Id<PoolRecord>;

pub enum Listener {}
pub enum AlertResource {}

pub(crate) type ListenerId = Id<Listener>;
pub(crate) type AlertResourceId = Id<AlertResource>;

// A single alert column identifies either a TLS listener or an egress address.
// There is no reverse conversion: the alert kind determines its interpretation.
impl From<&AddressId> for AlertResourceId {
    fn from(address: &AddressId) -> Self {
        Self(address.0.clone(), PhantomData)
    }
}

impl From<&ListenerId> for AlertResourceId {
    fn from(listener: &ListenerId) -> Self {
        Self(listener.0.clone(), PhantomData)
    }
}

/// A canonical 128-bit identity. `T` names the resource without storing a
/// record or inheriting its trait bounds. Only the base64url text is persisted.
#[repr(transparent)]
#[derive(SerializeDisplay, DeserializeFromStr)]
pub struct Id<T>(Arc<str>, PhantomData<fn() -> T>);

// Utoipa sees a two-field tuple as an array. Every role has the same scalar wire format.
impl<T> ToSchema for Id<T> {}

impl<T> utoipa::PartialSchema for Id<T> {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::Schema> {
        use utoipa::openapi::schema::{ObjectBuilder, Type};

        ObjectBuilder::new()
            .schema_type(Type::String)
            .description(Some(
                "Canonical unpadded base64url encoding of a 128-bit identity.",
            ))
            .min_length(Some(22))
            .max_length(Some(22))
            .pattern(Some("^[A-Za-z0-9_-]{21}[AQgw]$"))
            .into()
    }
}

impl<T> Id<T> {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn to_bytes(&self) -> io::Result<[u8; 16]> {
        decode_id(self)
    }

    pub(crate) fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(URL_SAFE_NO_PAD.encode(bytes).into(), PhantomData)
    }

    pub(crate) fn random() -> io::Result<Self> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes)
            .map_err(|_| io::Error::other("cannot obtain randomness for management identity"))?;
        Ok(Self::from_bytes(bytes))
    }
}

fn decode_id(value: &str) -> io::Result<[u8; 16]> {
    let mut bytes = [0; 16];
    if value.len() != 22 || !matches!(URL_SAFE_NO_PAD.decode_slice(value, &mut bytes), Ok(16)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid management identity",
        ));
    }
    Ok(bytes)
}

/// Inspect a composite key or raw backup row without allocating its text.
pub(crate) fn valid_id(value: &str) -> bool {
    decode_id(value).is_ok()
}

impl<T> FromStr for Id<T> {
    type Err = io::Error;

    fn from_str(value: &str) -> io::Result<Self> {
        decode_id(value)?;
        Ok(Self(value.into(), PhantomData))
    }
}

// Deriving these traits would also require them on the record. Only the
// canonical text participates in identity, including Borrow<str> lookups.
impl<T> Clone for Id<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone(), PhantomData)
    }
}

impl<T> fmt::Debug for Id<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Id").field(&self.0).finish()
    }
}

impl<T> PartialEq for Id<T> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<T> Eq for Id<T> {}

impl<T> PartialOrd for Id<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for Id<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

impl<T> Hash for Id<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

/// A nonempty, trimmed resource name without control characters. The length
/// limit applies to UTF-8 bytes, including for non-ASCII names.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(try_from = "String")]
#[schema(min_length = 1, pattern = r"^[^\u0000-\u001f\u007f-\u009f]+$")]
pub struct Name(String);

impl Name {
    pub(crate) const MAX_BYTES: usize = 128;

    fn check(value: &str) -> io::Result<()> {
        if value.is_empty()
            || value.len() > Self::MAX_BYTES
            || value.trim() != value
            || value.chars().any(char::is_control)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid resource name",
            ));
        }
        Ok(())
    }
}

impl TryFrom<String> for Name {
    type Error = io::Error;

    fn try_from(value: String) -> io::Result<Self> {
        Self::check(&value)?;
        Ok(Self(value))
    }
}

impl FromStr for Name {
    type Err = io::Error;

    fn from_str(value: &str) -> io::Result<Self> {
        Self::check(value)?;
        Ok(Self(value.into()))
    }
}

macro_rules! text_value {
    ($ty:ident $(<$record:ident>)?) => {
        impl $(<$record>)? Deref for $ty $(<$record>)? {
            type Target = str;

            fn deref(&self) -> &str {
                &self.0
            }
        }

        impl $(<$record>)? Borrow<str> for $ty $(<$record>)? {
            fn borrow(&self) -> &str {
                &self.0
            }
        }

        impl $(<$record>)? fmt::Display for $ty $(<$record>)? {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self)
            }
        }

        impl $(<$record>)? FromSql for $ty $(<$record>)? {
            fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
                value
                    .as_str()?
                    .parse()
                    .map_err(|err: io::Error| FromSqlError::Other(err.into()))
            }
        }

        impl $(<$record>)? ToSql for $ty $(<$record>)? {
            fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
                self.0.to_sql()
            }
        }
    };
}

text_value!(Id<T>);
text_value!(Name);
