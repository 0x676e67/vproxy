//! The browser and node APIs accept the same cursors, row bounds and filters.
//! A misspelled or repeated filter must not turn into a wider query.

use utoipa::openapi::schema::{ObjectBuilder, Type};

use super::{ApiError, Deserialize, DeserializeOwned, StatusCode, Uri};
use crate::access::{AddressId, CredentialId, PoolId, PrefixId, Revision, UserId};
use crate::manage::{store::PageRequest, views};

pub(in crate::manage) const MAX_QUERY_BYTES: usize = 1024;
pub(in crate::manage) const DEFAULT_LIMIT: u32 = 25;
pub(in crate::manage) const MAX_LIMIT: u32 = 50;

fn invalid() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_pagination")
}

/// Deserialize bounded query fields. Callers supply their own error code and
/// a closed parameter struct so an unknown filter never widens a result.
pub(super) fn parameters<T: DeserializeOwned>(uri: &Uri, max_bytes: usize) -> Option<T> {
    let raw = uri.query().unwrap_or_default();
    if raw.len() > max_bytes {
        return None;
    }
    serde_urlencoded::from_str(raw).ok()
}

/// Preserve literal filters. Form decoding alone tolerates stray '%' and
/// replaces malformed UTF-8, either of which can change what a search matches.
pub(in crate::manage) fn search_parameters<T: DeserializeOwned>(raw: &str) -> Option<T> {
    if raw.len() > MAX_QUERY_BYTES {
        return None;
    }
    if raw.contains('%') {
        for part in raw.split('%').skip(1) {
            if !part
                .as_bytes()
                .first_chunk::<2>()?
                .iter()
                .all(u8::is_ascii_hexdigit)
            {
                return None;
            }
        }
        percent_encoding::percent_decode_str(raw)
            .decode_utf8()
            .ok()?;
    }
    serde_urlencoded::from_str(raw).ok()
}

pub(in crate::manage) fn limit(text: Option<&str>, default: u32, max: u32) -> Option<u32> {
    let Some(text) = text else {
        return Some(default);
    };
    let size = u32::try_from(views::number(text)?).ok()?;
    (1..=max).contains(&size).then_some(size)
}

// The wire limit is canonical decimal text. Keep it as text until validation,
// while clients get an integer with the exact bounds used by the parser.
pub(in crate::manage) fn limit_schema<const DEFAULT: u32, const MAX: u32>() -> ObjectBuilder {
    ObjectBuilder::new()
        .schema_type(Type::Integer)
        .minimum(Some(1))
        .maximum(Some(MAX))
        .default(Some(DEFAULT.into()))
}

macro_rules! catalog_query {
    ($name:ident, $parse:ident, $cursor:ty, $default:tt, $max:tt) => {
        catalog_query!($name, $cursor, $default, $max {});
        pub(in crate::manage) fn $parse(uri: &Uri) -> Result<PageRequest<$cursor>, ApiError> {
            parameters::<$name>(uri, MAX_QUERY_BYTES).ok_or_else(invalid)?.page()
        }
    };
    ($name:ident, $cursor:ty, $default:tt, $max:tt { $($filter:tt)* }) => {
        #[derive(Deserialize, utoipa::IntoParams)]
        #[serde(deny_unknown_fields)]
        #[into_params(parameter_in = Query)]
        pub(super) struct $name {
            after: Option<$cursor>,
            #[param(schema_with = limit_schema::<$default, $max>)]
            limit: Option<String>,
            $($filter)*
        }

        impl $name {
            fn page(self) -> Result<PageRequest<$cursor>, ApiError> {
                Ok(PageRequest {
                    after: self.after,
                    limit: limit(self.limit.as_deref(), $default, $max).ok_or_else(invalid)?,
                })
            }
        }
    };
}

catalog_query!(Users, UserId, DEFAULT_LIMIT, MAX_LIMIT {
    #[param(default = false)]
    include_deleted: Option<bool>,
});
catalog_query!(Credentials, CredentialId, DEFAULT_LIMIT, MAX_LIMIT {
    user_id: Option<UserId>,
});
catalog_query!(Prefixes, prefixes, PrefixId, DEFAULT_LIMIT, MAX_LIMIT);
catalog_query!(Addresses, addresses, AddressId, DEFAULT_LIMIT, MAX_LIMIT);
catalog_query!(Pools, pools, PoolId, DEFAULT_LIMIT, MAX_LIMIT);
// Each address can carry five checks. Keep the page below 32 KiB.
catalog_query!(Health, health, AddressId, 10, 16);

pub(super) fn users(uri: &Uri) -> Result<(PageRequest<UserId>, bool), ApiError> {
    let input: Users = parameters(uri, MAX_QUERY_BYTES).ok_or_else(invalid)?;
    let include_deleted = input.include_deleted.unwrap_or(false);
    Ok((input.page()?, include_deleted))
}

pub(super) fn credentials(
    uri: &Uri,
) -> Result<(PageRequest<CredentialId>, Option<UserId>), ApiError> {
    let mut input: Credentials = parameters(uri, MAX_QUERY_BYTES).ok_or_else(invalid)?;
    let user_id = input.user_id.take();
    Ok((input.page()?, user_id))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(super) struct History {
    before: Option<Revision>,
    #[param(schema_with = limit_schema::<DEFAULT_LIMIT, MAX_LIMIT>)]
    limit: Option<String>,
}

pub(super) fn history(uri: &Uri) -> Result<(Option<Revision>, u32), ApiError> {
    let input: History = parameters(uri, MAX_QUERY_BYTES).ok_or_else(invalid)?;
    let limit = limit(input.limit.as_deref(), DEFAULT_LIMIT, MAX_LIMIT).ok_or_else(invalid)?;
    Ok((input.before, limit))
}
