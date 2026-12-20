//! Local-file-managed, node-bound automation identities for user management.
//!
//! Secrets are delivered once. Read identities inspect metadata; explicitly
//! issued write identities may use their own local user operations. Neither is
//! an administrator or remote peer.
//! Key rotation preserves scope and permanent revocation serializes through the
//! existing update gate, without taking the serve author or publishing policy.

use std::{collections::HashMap, io, num::NonZeroU64, path::Path, time::SystemTime};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Connection, Row, params};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{MAX_AUDIT_RECORDS, invalid_data, read_node, sqlite_error};
use crate::access::{Name, Revision};
use crate::manage::{NodeId, PrincipalId};

const MAX_PRINCIPALS: usize = 64;
pub(in crate::manage) const MAX_VALID_SECONDS: u64 = 90 * 24 * 60 * 60;

/// Business capability fixed at creation; write includes user metadata reads.
/// Rotation cannot broaden it, and the verifier's distinct digest domain binds
/// the key to this stored capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    UsersRead,
    UsersWrite,
}

impl Scope {
    pub(in crate::manage) const fn as_str(self) -> &'static str {
        match self {
            Self::UsersRead => "users:read",
            Self::UsersWrite => "users:write",
        }
    }

    const fn permits(self, required: Self) -> bool {
        matches!(required, Self::UsersRead) || matches!(self, Self::UsersWrite)
    }

    const fn digest_domain(self) -> &'static [u8] {
        match self {
            Self::UsersRead => b"vproxy:automation:users-read:v1\0",
            Self::UsersWrite => b"vproxy:automation:users-write:v1\0",
        }
    }
}

/// Non-secret identity of the key verified in the current transaction. This is
/// audit attribution, not a reusable authorization for a later transaction.
pub(in crate::manage) struct Authorized {
    pub(in crate::manage) id: PrincipalId,
    pub(in crate::manage) generation: Revision,
}

/// Fixed failures distinguish rejected credentials from unavailable/corrupt
/// storage. The latter retain their I/O error and must not become HTTP 401.
#[derive(Debug, thiserror::Error)]
pub(in crate::manage) enum Error {
    #[error("automation credential is not authorized")]
    Unauthorized,
    #[error("automation credential lacks the required scope")]
    InsufficientScope,
    #[error("invalid automation identity input")]
    InvalidInput,
    #[error("automation identity generation or state changed")]
    Conflict,
    #[error("automation identity capacity is exhausted")]
    Capacity,
}

impl Error {
    pub(in crate::manage) const fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized => "automation_unauthorized",
            Self::InsufficientScope => "automation_insufficient_scope",
            Self::InvalidInput => "invalid_automation_identity",
            Self::Conflict => "automation_conflict",
            Self::Capacity => "automation_capacity",
        }
    }

    fn error(self) -> io::Error {
        let kind = match self {
            Self::Unauthorized | Self::InsufficientScope => io::ErrorKind::PermissionDenied,
            Self::InvalidInput => io::ErrorKind::InvalidInput,
            Self::Conflict => io::ErrorKind::AlreadyExists,
            Self::Capacity => io::ErrorKind::Other,
        };
        io::Error::new(kind, self)
    }
}

/// Parsed secret material has no Debug/Serialize/Clone implementation. A request
/// may share one `Arc<Credential>` with its owned blocking read, not log it.
pub(in crate::manage) struct Credential {
    id: PrincipalId,
    generation: Revision,
    secret: Zeroizing<[u8; 32]>,
}

impl Credential {
    /// Accept only the canonical vpa1.ID.GENERATION.SECRET representation (73 to
    /// 91 ASCII bytes). A malformed token has the same fixed unauthorized error
    /// as a wrong, expired, revoked or previous-generation credential.
    pub(in crate::manage) fn parse(value: &str) -> io::Result<Self> {
        let invalid = || Error::Unauthorized.error();
        if !(73..=91).contains(&value.len()) {
            return Err(invalid());
        }
        let raw = value.strip_prefix("vpa1.").ok_or_else(invalid)?;
        let (id, raw) = raw.split_once('.').ok_or_else(invalid)?;
        let (generation, encoded) = raw.split_once('.').ok_or_else(invalid)?;
        let id = id.parse().map_err(|_| invalid())?;
        let generation = generation.parse().map_err(|_| invalid())?;
        if encoded.len() != 43 {
            return Err(invalid());
        }
        let mut secret = Zeroizing::new([0; 32]);
        if !matches!(URL_SAFE_NO_PAD.decode_slice(encoded, &mut *secret), Ok(32)) {
            return Err(invalid());
        }
        Ok(Self {
            id,
            generation,
            secret,
        })
    }
}

/// Public local-file metadata; names are not identities and no verifier or token
/// is reconstructed. Millisecond times describe this principal/current key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct View {
    pub(in crate::manage) id: PrincipalId,
    pub(in crate::manage) name: Name,
    pub(in crate::manage) generation: Revision,
    pub(in crate::manage) scope: Scope,
    pub(in crate::manage) created_at_unix_ms: u64,
    pub(in crate::manage) expires_at_unix_ms: u64,
    pub(in crate::manage) revoked: bool,
}

struct Stored {
    id: PrincipalId,
    name: Name,
    generation: Revision,
    scope: Scope,
    created_at: u64,
    issued_at: u64,
    expires_at: u64,
    digest: Option<[u8; 32]>,
}

impl Stored {
    fn into_view(self) -> View {
        View {
            id: self.id,
            name: self.name,
            generation: self.generation,
            scope: self.scope,
            created_at_unix_ms: self.created_at,
            expires_at_unix_ms: self.expires_at,
            revoked: self.digest.is_none(),
        }
    }
}

/// Principal rows, including revoked tombstones, are never reused. The latest
/// audit row carries the sequence even after older entries have been pruned.
/// Clearing the verifier permanently revokes the principal.
pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection
        .execute_batch(
            "CREATE TABLE automation_principals(
           id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=22),
           name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),
           generation INTEGER NOT NULL CHECK(generation>=1),
           scope TEXT NOT NULL CHECK(scope IN('users:read','users:write')),
           created_at INTEGER NOT NULL CHECK(created_at>=1),
           issued_at INTEGER NOT NULL CHECK(issued_at>=created_at),
           expires_at INTEGER NOT NULL CHECK(expires_at-issued_at BETWEEN 60000 AND 7776000000),
           secret_digest BLOB CHECK(length(secret_digest)=32)
         ) STRICT;
         CREATE TABLE automation_audit(
           sequence INTEGER PRIMARY KEY CHECK(sequence>=1),
           action TEXT NOT NULL CHECK(action IN('create','rotate','revoke')),
           principal_id TEXT NOT NULL REFERENCES automation_principals(id) ON DELETE RESTRICT,
           generation INTEGER NOT NULL CHECK(generation>=1),
           observed_at INTEGER NOT NULL CHECK(observed_at>=1),
           expires_at INTEGER NOT NULL CHECK(expires_at>=1),
           CHECK(action='revoke' OR expires_at-observed_at BETWEEN 60000 AND 7776000000)
         ) STRICT;",
        )
        .map_err(|error| sqlite_error("cannot create automation identity namespace", error))
}

/// Ordinary opens need only the namespace and principal bound. Validating
/// individual audit events is reserved for the immutable backup snapshot.
pub(super) fn validate_schema(connection: &Connection) -> io::Result<()> {
    let (principals, has_audit): (usize, bool) = connection
        .query_row(
            "SELECT count(*), EXISTS(SELECT 1 FROM automation_audit) FROM automation_principals",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|error| sqlite_error("cannot inspect automation principals", error))?;
    if principals > MAX_PRINCIPALS || (principals != 0) != has_audit {
        return Err(corrupt());
    }
    Ok(())
}

pub(super) fn validate_snapshot(connection: &Connection) -> io::Result<()> {
    let generations: HashMap<_, _> = read_all(connection)?
        .into_iter()
        .map(|view| (view.id, view.generation))
        .collect();
    let latest = last_sequence(connection)?;
    // Every successful mutation consumes one sequence. Retention removes an
    // old prefix only, so the retained tail must be contiguous.
    let mut expected = latest.saturating_sub(u64::from(MAX_AUDIT_RECORDS));
    let mut statement = connection
        .prepare("SELECT * FROM automation_audit ORDER BY sequence LIMIT ?1")
        .map_err(|error| sqlite_error("cannot prepare automation audit validation", error))?;
    let mut rows = statement
        .query([MAX_AUDIT_RECORDS + 1])
        .map_err(|error| sqlite_error("cannot query automation audit validation", error))?;
    while let Some(row) = rows
        .next()
        .map_err(|error| sqlite_error("cannot read automation audit validation", error))?
    {
        expected += 1;
        let sequence = positive(row, "sequence")?;
        let action = text(row, "action", 6)?;
        let id = text(row, "principal_id", 22)?;
        let generation: Revision = row.get("generation").map_err(|_| corrupt())?;
        let observed = positive(row, "observed_at")?;
        let expires = positive(row, "expires_at")?;
        let current = generations.get(id).ok_or_else(corrupt)?;
        if sequence != expected
            || !matches!(action, "create" | "rotate" | "revoke")
            || generation > *current
            || (action == "create" && generation != Revision::INITIAL)
            || (action != "revoke" && !valid_duration(observed, expires))
        {
            return Err(corrupt());
        }
    }
    if expected != latest {
        return Err(corrupt());
    }
    Ok(())
}

/// File authority may inspect bounded metadata while serve is running. This does
/// not authenticate as an administrator and never returns secret material.
pub(in crate::manage) fn list(directory: &Path) -> io::Result<Vec<View>> {
    super::read_snapshot(directory, |transaction| {
        read_node(transaction)?;
        read_all(transaction)
    })
}

/// The callback receives the new token once, before commit. Delivery failure
/// rolls back the principal and audit together. On commit failure, inspect
/// metadata because the private output may already exist.
pub(in crate::manage) fn create(
    directory: &Path,
    name: Name,
    scope: Scope,
    valid_for_seconds: u64,
    deliver: impl FnOnce(&str) -> io::Result<()>,
) -> io::Result<View> {
    validate_seconds(valid_for_seconds)?;
    super::update_lock(directory)?.transaction(|transaction| {
        let overview = read_node(transaction)?;
        let count: usize = transaction
            .query_row("SELECT count(*) FROM automation_principals", [], |row| {
                row.get(0)
            })
            .map_err(|error| sqlite_error("cannot inspect automation principal capacity", error))?;
        if count >= MAX_PRINCIPALS {
            return Err(Error::Capacity.error());
        }
        let now = now()?;
        let view = View {
            id: PrincipalId::random()?,
            name,
            scope,
            generation: Revision::INITIAL,
            created_at_unix_ms: now,
            expires_at_unix_ms: expiration(now, valid_for_seconds)?,
            revoked: false,
        };
        let (token, digest) = new_key(&overview.node_id, &view)?;
        exactly_one(transaction.execute(
            "INSERT INTO automation_principals(id,name,generation,scope,created_at,issued_at,expires_at,secret_digest)
             VALUES(?1,?2,1,?3,?4,?4,?5,?6)",
            params![view.id, view.name, scope.as_str(), now, view.expires_at_unix_ms, digest.as_slice()],
        ), "cannot store automation principal")?;
        audit(transaction, "create", &view, now)?;
        deliver(&token)?;
        Ok(view)
    })
}

/// Replace the current key without changing identity or scope. Delivery and
/// commit have the same one-shot semantics as creation.
pub(in crate::manage) fn rotate(
    directory: &Path,
    id: &PrincipalId,
    expected_generation: Revision,
    valid_for_seconds: u64,
    deliver: impl FnOnce(&str) -> io::Result<()>,
) -> io::Result<View> {
    validate_seconds(valid_for_seconds)?;
    edit_principal(
        directory,
        id,
        expected_generation,
        |transaction, node, previous| {
            if previous.digest.is_none() {
                return Err(Error::Conflict.error());
            }
            let generation = expected_generation
                .next()
                .map_err(|_| Error::Capacity.error())?;
            let now = now()?;
            if now < previous.issued_at {
                return Err(invalid_data("automation issue clock moved backwards"));
            }
            let mut view = previous.into_view();
            view.generation = generation;
            view.expires_at_unix_ms = expiration(now, valid_for_seconds)?;
            let (token, digest) = new_key(node, &view)?;
            exactly_one(transaction.execute(
                "UPDATE automation_principals SET generation=?1,issued_at=?2,expires_at=?3,secret_digest=?4 WHERE id=?5",
                params![view.generation, now, view.expires_at_unix_ms, digest.as_slice(), id],
            ), "cannot rotate automation credential")?;
            audit(transaction, "rotate", &view, now)?;
            deliver(&token)?;
            Ok(view)
        },
    )
}

/// Permanent revocation keeps the generation, including at i64::MAX. A repeat
/// for that same generation succeeds without a second audit entry.
pub(in crate::manage) fn revoke(
    directory: &Path,
    id: &PrincipalId,
    expected_generation: Revision,
) -> io::Result<View> {
    edit_principal(
        directory,
        id,
        expected_generation,
        |transaction, _, mut previous| {
            if previous.digest.take().is_none() {
                return Ok(previous.into_view());
            }
            exactly_one(
                transaction.execute(
                    "UPDATE automation_principals SET secret_digest=NULL WHERE id=?1",
                    [id],
                ),
                "cannot revoke automation credential",
            )?;
            let view = previous.into_view();
            audit(transaction, "revoke", &view, now()?)?;
            Ok(view)
        },
    )
}

/// Check generation once under the same immediate transaction as the edit.
fn edit_principal(
    directory: &Path,
    id: &PrincipalId,
    expected_generation: Revision,
    edit: impl FnOnce(&Connection, &NodeId, Stored) -> io::Result<View>,
) -> io::Result<View> {
    super::update_lock(directory)?.transaction(|transaction| {
        let overview = read_node(transaction)?;
        let previous = find(transaction, id)?
            .filter(|identity| identity.generation == expected_generation)
            .ok_or_else(|| Error::Conflict.error())?;
        edit(transaction, &overview.node_id, previous)
    })
}

/// Revalidate the key and then its scope in the consuming SQLite transaction.
/// The first database read establishes its snapshot before sampling wall time.
/// Invalid keys retain the same unauthorized error even when write scope is
/// required; storage failures are not converted into credential rejections.
pub(super) fn authorize_in(
    connection: &Connection,
    overview: &super::Overview,
    credential: &Credential,
    required: Scope,
) -> io::Result<Authorized> {
    let stored = find(connection, &credential.id)?.ok_or_else(|| Error::Unauthorized.error())?;
    let now = now()?;
    let expected = stored
        .digest
        .as_ref()
        .ok_or_else(|| Error::Unauthorized.error())?;
    if stored.generation != credential.generation
        || now < stored.issued_at
        || now >= stored.expires_at
    {
        return Err(Error::Unauthorized.error());
    }
    let digest = key_digest(
        &overview.node_id,
        &credential.id,
        credential.generation,
        &credential.secret,
        stored.scope,
    );
    if !bool::from(expected.ct_eq(&digest)) {
        return Err(Error::Unauthorized.error());
    }
    if !stored.scope.permits(required) {
        return Err(Error::InsufficientScope.error());
    }
    Ok(Authorized {
        id: stored.id,
        generation: credential.generation,
    })
}

fn find(connection: &Connection, id: &PrincipalId) -> io::Result<Option<Stored>> {
    let mut statement = connection
        .prepare("SELECT * FROM automation_principals WHERE id=?1")
        .map_err(|error| sqlite_error("cannot prepare automation identity", error))?;
    let mut rows = statement
        .query([id])
        .map_err(|error| sqlite_error("cannot query automation identity", error))?;
    rows.next()
        .map_err(|error| sqlite_error("cannot read automation identity", error))?
        .map(read_stored)
        .transpose()
}

fn read_all(connection: &Connection) -> io::Result<Vec<View>> {
    let mut statement = connection
        .prepare("SELECT * FROM automation_principals ORDER BY id LIMIT ?1")
        .map_err(|error| sqlite_error("cannot prepare automation listing", error))?;
    let mut rows = statement
        .query([MAX_PRINCIPALS + 1])
        .map_err(|error| sqlite_error("cannot query automation listing", error))?;
    let mut values = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|error| sqlite_error("cannot read automation listing", error))?
    {
        if values.len() == MAX_PRINCIPALS {
            return Err(corrupt());
        }
        values.push(read_stored(row)?.into_view());
    }
    Ok(values)
}

fn read_stored(row: &Row<'_>) -> io::Result<Stored> {
    let created_at = positive(row, "created_at")?;
    let issued_at = positive(row, "issued_at")?;
    let expires_at = positive(row, "expires_at")?;
    let digest = row.get("secret_digest").map_err(|_| corrupt())?;
    let scope = match text(row, "scope", 11)? {
        "users:read" => Scope::UsersRead,
        "users:write" => Scope::UsersWrite,
        _ => return Err(corrupt()),
    };
    if issued_at < created_at || !valid_duration(issued_at, expires_at) {
        return Err(corrupt());
    }
    Ok(Stored {
        id: row.get("id").map_err(|_| corrupt())?,
        name: row.get("name").map_err(|_| corrupt())?,
        generation: row.get("generation").map_err(|_| corrupt())?,
        scope,
        created_at,
        expires_at,
        issued_at,
        digest,
    })
}

fn new_key(node: &NodeId, view: &View) -> io::Result<(Zeroizing<String>, [u8; 32])> {
    let id = &view.id;
    let generation = view.generation;
    let mut secret = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *secret)
        .map_err(|_| io::Error::other("cannot obtain automation key randomness"))?;
    let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(secret.as_slice()));
    let token = Zeroizing::new(format!("vpa1.{id}.{generation}.{}", encoded.as_str()));
    Ok((token, key_digest(node, id, generation, &secret, view.scope)))
}

fn key_digest(
    node: &NodeId,
    id: &PrincipalId,
    generation: Revision,
    secret: &[u8; 32],
    scope: Scope,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(scope.digest_domain());
    hash.update(node.as_bytes());
    hash.update(id.as_bytes());
    hash.update(generation.get().to_be_bytes());
    hash.update(secret);
    hash.finalize().into()
}

fn audit(connection: &Connection, action: &str, view: &View, observed: u64) -> io::Result<()> {
    let next = last_sequence(connection)?
        .checked_add(1)
        .filter(|n| *n <= i64::MAX as u64)
        .ok_or_else(|| Error::Capacity.error())?;
    exactly_one(connection.execute(
        "INSERT INTO automation_audit(sequence,action,principal_id,generation,observed_at,expires_at)
         VALUES(?1,?2,?3,?4,?5,?6)",
        params![next, action, view.id, view.generation, observed, view.expires_at_unix_ms],
    ), "cannot audit automation identity")?;
    // A successful edit appends exactly one row to the contiguous tail.
    if next > u64::from(MAX_AUDIT_RECORDS) {
        exactly_one(
            connection.execute(
                "DELETE FROM automation_audit WHERE sequence=?1",
                [next - u64::from(MAX_AUDIT_RECORDS)],
            ),
            "cannot prune automation audit",
        )?;
    }
    Ok(())
}

fn last_sequence(connection: &Connection) -> io::Result<u64> {
    connection
        .query_row(
            "SELECT coalesce(max(sequence),0) FROM automation_audit",
            [],
            |row| row.get(0),
        )
        .map_err(|error| sqlite_error("cannot read automation audit sequence", error))
}

fn text<'row>(row: &'row Row<'_>, column: &str, maximum: usize) -> io::Result<&'row str> {
    super::read_text(row, column, maximum).map_err(|_| corrupt())
}

fn positive(row: &Row<'_>, column: &str) -> io::Result<u64> {
    row.get::<_, NonZeroU64>(column)
        .map(NonZeroU64::get)
        .map_err(|_| corrupt())
}

fn validate_seconds(value: u64) -> io::Result<()> {
    if !(60..=MAX_VALID_SECONDS).contains(&value) {
        return Err(Error::InvalidInput.error());
    }
    Ok(())
}

fn valid_duration(issued: u64, expires: u64) -> bool {
    expires
        .checked_sub(issued)
        .is_some_and(|duration| (60_000..=MAX_VALID_SECONDS * 1000).contains(&duration))
}

fn expiration(now: u64, seconds: u64) -> io::Result<u64> {
    now.checked_add(
        seconds
            .checked_mul(1000)
            .ok_or_else(|| Error::InvalidInput.error())?,
    )
    .filter(|n| *n <= i64::MAX as u64)
    .ok_or_else(|| Error::InvalidInput.error())
}

fn now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|value| u64::try_from(value.as_millis()).ok())
        .filter(|value| *value > 0 && *value <= i64::MAX as u64)
        .ok_or_else(|| io::Error::other("automation clock is unavailable"))
}

fn exactly_one(result: rusqlite::Result<usize>, context: &'static str) -> io::Result<()> {
    if result.map_err(|error| sqlite_error(context, error))? != 1 {
        return Err(corrupt());
    }
    Ok(())
}

fn corrupt() -> io::Error {
    invalid_data("automation identity storage is malformed")
}
