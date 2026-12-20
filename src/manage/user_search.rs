//! Bounded user-search inputs shared by browser and node transports.
//!
//! Cursors bind an observation, not authority: current authentication and node
//! ownership must still be checked before reading the corresponding snapshot.

use crate::manage::NodeId;
use std::io;

use super::{
    api::pagination::{self, DEFAULT_LIMIT, MAX_LIMIT},
    views::{Page, User},
};
use crate::access::{Name, Revision, UserId};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest as _, Sha256};

const CURSOR_BYTES: usize = 73;
const CURSOR_LENGTH: usize = 102;
const CURSOR_PREFIX: &str = "us1_";

/// Explicit interpretation prevents an ID-shaped display name changing modes.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Name,
    Id,
}

/// Keep the original substring for forwarding. Lowercasing Unicode may expand
/// the text beyond the input bound, while an exact ID is always case sensitive.
#[derive(Clone)]
pub(super) enum Term {
    Name { original: Name, needle: String },
    Id(UserId),
}

impl Term {
    pub(super) fn name(original: Name) -> Self {
        Self::Name {
            needle: original.to_lowercase(),
            original,
        }
    }
}

#[derive(serde::Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(super) struct Parameters {
    #[param(inline)]
    mode: Mode,
    #[param(value_type = Name)]
    q: String,
    #[param(value_type = Option<UserSearchCursor>)]
    after: Option<String>,
    #[param(schema_with = pagination::limit_schema::<DEFAULT_LIMIT, MAX_LIMIT>)]
    limit: Option<String>,
    #[serde(default)]
    #[param(default = false)]
    include_deleted: bool,
}

/// Stable transport errors do not include submitted names or cursor contents.
#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("user search query is invalid")]
    InvalidQuery,
    #[error("user search cursor is invalid")]
    InvalidCursor,
    #[error("user search snapshot changed")]
    Changed,
}

impl Error {
    pub(super) const fn code(&self) -> &'static str {
        match self {
            Self::InvalidQuery => "invalid_user_search",
            Self::InvalidCursor => "invalid_user_search_cursor",
            Self::Changed => "user_search_changed",
        }
    }

    fn error(self) -> io::Error {
        let kind = match self {
            Self::InvalidQuery | Self::InvalidCursor => io::ErrorKind::InvalidInput,
            Self::Changed => io::ErrorKind::AlreadyExists,
        };
        io::Error::new(kind, self)
    }
}

/// A continuation binds the node, search options, policy revision and last ID.
/// Keep the canonical wire value for forwarding and verify the binding before use.
#[derive(Clone, serde::Deserialize)]
#[serde(try_from = "String")]
pub(super) struct UserSearchCursor {
    wire: String,
    node_id: NodeId,
    fingerprint: [u8; 32],
    revision: Revision,
    after: UserId,
}

impl utoipa::ToSchema for UserSearchCursor {}

impl utoipa::PartialSchema for UserSearchCursor {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::Schema> {
        use utoipa::openapi::schema::{ObjectBuilder, Type};
        ObjectBuilder::new()
            .schema_type(Type::String)
            .min_length(Some(CURSOR_LENGTH))
            .max_length(Some(CURSOR_LENGTH))
            .pattern(Some("^us1_[A-Za-z0-9_-]{97}[AQgw]$"))
            .into()
    }
}

impl serde::Serialize for UserSearchCursor {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.wire)
    }
}

impl TryFrom<String> for UserSearchCursor {
    type Error = io::Error;

    fn try_from(wire: String) -> io::Result<Self> {
        let encoded = wire
            .strip_prefix(CURSOR_PREFIX)
            .filter(|_| wire.len() == CURSOR_LENGTH)
            .ok_or_else(|| Error::InvalidCursor.error())?;
        let mut bytes = [0; CURSOR_BYTES];
        if !matches!(
            URL_SAFE_NO_PAD.decode_slice(encoded, &mut bytes),
            Ok(CURSOR_BYTES)
        ) || bytes[0] != 1
        {
            return Err(Error::InvalidCursor.error());
        }
        let invalid = |_| Error::InvalidCursor.error();
        let revision = u64::from_be_bytes(bytes[49..57].try_into().map_err(invalid)?);
        Ok(Self {
            node_id: NodeId::from_bytes(bytes[1..17].try_into().map_err(invalid)?),
            fingerprint: bytes[17..49].try_into().map_err(invalid)?,
            revision: Revision::new(revision).map_err(|_| Error::InvalidCursor.error())?,
            after: UserId::from_bytes(bytes[57..73].try_into().map_err(invalid)?),
            wire,
        })
    }
}

/// A search with its filter and continuation bound to one observation.
#[derive(Clone)]
pub(super) struct Query {
    term: Term,
    include_deleted: bool,
    limit: u32,
    cursor: Option<UserSearchCursor>,
    fingerprint: [u8; 32],
}

impl Query {
    /// Parses an allowlisted form query with strict percent and UTF-8 decoding.
    /// Both `mode` and nonempty `q` are required; duplicate decoded names fail.
    pub(super) fn parse(raw: Option<&str>) -> io::Result<Self> {
        let invalid = || Error::InvalidQuery.error();
        let raw = raw.ok_or_else(invalid)?;
        let params: Parameters = pagination::search_parameters(raw).ok_or_else(invalid)?;
        if raw.split('&').any(|part| !part.contains('=')) {
            return Err(invalid());
        }
        let term = match params.mode {
            Mode::Name => Term::name(params.q.try_into().map_err(|_| invalid())?),
            Mode::Id => Term::Id(params.q.parse().map_err(|_| invalid())?),
        };
        let limit = pagination::limit(params.limit.as_deref(), DEFAULT_LIMIT, MAX_LIMIT)
            .ok_or_else(invalid)?;
        Self::new(term, params.include_deleted, limit, params.after)
    }

    /// Constructs a bounded request before any blocking work is admitted.
    /// Name matching uses Unicode lowercase, not normalization or full casefold.
    pub(super) fn new(
        term: Term,
        include_deleted: bool,
        limit: u32,
        after: Option<String>,
    ) -> io::Result<Self> {
        if matches!(term, Term::Id(_)) && after.is_some() {
            return Err(Error::InvalidCursor.error());
        }
        let (kind, needle) = match &term {
            Term::Name { needle, .. } => (0, needle.as_str()),
            Term::Id(id) => (1, id.as_str()),
        };
        let mut hash = Sha256::new();
        hash.update(b"vproxy-user-search-v1\0");
        hash.update([
            kind,
            u8::from(include_deleted),
            u8::try_from(limit).map_err(|_| Error::InvalidQuery.error())?,
        ]);
        hash.update(
            u16::try_from(needle.len())
                .map_err(|_| Error::InvalidQuery.error())?
                .to_be_bytes(),
        );
        hash.update(needle.as_bytes());
        let fingerprint: [u8; 32] = hash.finalize().into();
        let cursor = after.map(UserSearchCursor::try_from).transpose()?;
        if cursor
            .as_ref()
            .is_some_and(|cursor| cursor.fingerprint != fingerprint)
        {
            return Err(Error::InvalidCursor.error());
        }
        Ok(Self {
            term,
            include_deleted,
            limit,
            cursor,
            fingerprint,
        })
    }

    pub(super) fn id(&self) -> Option<&UserId> {
        match &self.term {
            Term::Id(id) => Some(id),
            Term::Name { .. } => None,
        }
    }

    pub(super) const fn include_deleted(&self) -> bool {
        self.include_deleted
    }
    pub(super) const fn limit(&self) -> u32 {
        self.limit
    }
    pub(super) fn encode(&self) -> String {
        let mut encoded = url::form_urlencoded::Serializer::new(String::new());
        let (mode, q): (_, &str) = match &self.term {
            Term::Name { original, .. } => ("name", original),
            Term::Id(id) => ("id", id),
        };
        encoded.append_pair("mode", mode);
        encoded.append_pair("q", q);
        encoded.append_pair("limit", &self.limit.to_string());
        encoded.append_pair(
            "include_deleted",
            if self.include_deleted {
                "true"
            } else {
                "false"
            },
        );
        if let Some(cursor) = &self.cursor {
            encoded.append_pair("after", &cursor.wire);
        }
        encoded.finish()
    }

    /// The mTLS caller knows the target ID. The CLI learns it from the first
    /// cursor, then requires the same node and policy revision on later pages.
    pub(super) fn check_page(
        &self,
        page: &Page<User, UserSearchCursor>,
        expected: Option<&NodeId>,
    ) -> io::Result<()> {
        let invalid =
            || io::Error::new(io::ErrorKind::InvalidData, "inconsistent user search page");
        if page.items.len() > self.limit as usize {
            return Err(invalid());
        }
        let mut previous = None;
        let mut node = expected;
        if let Some(cursor) = &self.cursor {
            if cursor.revision != page.revision || expected.is_some_and(|id| id != &cursor.node_id)
            {
                return Err(invalid());
            }
            previous = Some(&cursor.after);
            node = Some(&cursor.node_id);
        }
        for user in &page.items {
            user.validate(page.revision)?;
            if (!self.include_deleted && user.deleted)
                || !self.matches(&user.id, &user.name)
                || previous.is_some_and(|id| &user.id <= id)
            {
                return Err(invalid());
            }
            previous = Some(&user.id);
        }
        if let Some(next) = &page.next_cursor
            && (next.fingerprint != self.fingerprint
                || self.id().is_some()
                || page.items.len() != self.limit as usize
                || next.revision != page.revision
                || Some(&next.after) != previous
                || node.is_some_and(|id| id != &next.node_id))
        {
            return Err(invalid());
        }
        Ok(())
    }

    /// Literal matching deliberately gives `%` and `_` no SQL wildcard meaning.
    pub(super) fn matches(&self, id: &UserId, name: &Name) -> bool {
        match &self.term {
            Term::Name { needle, .. } => name.to_lowercase().contains(needle),
            Term::Id(expected) => id == expected,
        }
    }

    /// Checks the already-authorized snapshot. A changed revision requires a new
    /// search; this does not silently continue through a different policy state.
    pub(super) fn check_cursor(
        &self,
        node_id: &NodeId,
        revision: Revision,
    ) -> io::Result<Option<&UserId>> {
        let Some(cursor) = &self.cursor else {
            return Ok(None);
        };
        if &cursor.node_id != node_id {
            return Err(Error::InvalidCursor.error());
        }
        if cursor.revision != revision {
            return Err(Error::Changed.error());
        }
        Ok(Some(&cursor.after))
    }

    /// Encodes one fixed-size observation marker. It is not signed and must
    /// never replace authentication, ownership checks, or the actual filter.
    pub(super) fn next_cursor(
        &self,
        node_id: &NodeId,
        revision: Revision,
        last_id: &UserId,
    ) -> io::Result<UserSearchCursor> {
        let mut bytes = [0; CURSOR_BYTES];
        bytes[0] = 1;
        bytes[1..17].copy_from_slice(&node_id.to_bytes()?);
        bytes[17..49].copy_from_slice(&self.fingerprint);
        bytes[49..57].copy_from_slice(&revision.get().to_be_bytes());
        bytes[57..73].copy_from_slice(&last_id.to_bytes()?);
        Ok(UserSearchCursor {
            wire: format!("{CURSOR_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes)),
            node_id: node_id.clone(),
            fingerprint: self.fingerprint,
            revision,
            after: last_id.clone(),
        })
    }
}
