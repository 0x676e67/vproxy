//! Durable peer enrollment, compare-and-swap authorization and certificate tombstones.
//!
//! These synchronous operations are for bounded blocking workers or offline CLI
//! commands, never proxy data-plane tasks. TLS validates certificate contents;
//! this module binds the exact leaf bytes to a locally authorized node identity.

use crate::access::{Name, Revision};
use crate::manage::NodeId;
use std::{io, path::Path};

use rusqlite::{Connection, OptionalExtension, params};

use super::{RemoteAuthorization, invalid_data, read_bool, sqlite_error};

const MAX_PEERS: u32 = 1_024;
const MAX_CERTIFICATES: u32 = 8_192;
const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;

/// Non-secret enrollment facts; certificate count includes permanent tombstones.
#[derive(Debug, Eq, PartialEq)]
pub(in crate::manage) struct PeerSummary {
    /// Stable remote identity, independent of its name or certificate rotation.
    pub(in crate::manage) node_id: NodeId,
    /// Local operator's display name, never an authentication claim.
    pub(in crate::manage) name: Name,
    /// Whether currently valid certificates may authorize requests for this peer.
    pub(in crate::manage) active: bool,
    /// Local authorization generation, not a configuration or control-owner epoch.
    pub(in crate::manage) authorization_revision: Revision,
    /// All registered leaf certificates, including permanently revoked ones.
    pub(in crate::manage) certificate_count: u32,
}

/// A current authorization decision for an exact, TLS-verified peer leaf.
#[derive(Debug, Eq, PartialEq)]
pub(in crate::manage) struct PeerAuthorization {
    /// Stable identity obtained from local enrollment, never from request JSON.
    pub(in crate::manage) node_id: NodeId,
    /// Locally configured display name.
    pub(in crate::manage) name: Name,
    /// Trusted reference name for the TLS layer's additional client SAN check.
    pub(in crate::manage) expected_san: String,
    /// Rechecked for every request so keep-alive cannot retain revoked authority.
    pub(in crate::manage) authorization_revision: Revision,
}

impl PeerAuthorization {
    /// TLS already checked the certificate chain. The local registration
    /// additionally requires the operator-selected SAN for this exact leaf.
    pub(in crate::manage) fn verify(
        self,
        leaf: std::sync::Arc<[u8]>,
    ) -> io::Result<RemoteAuthorization> {
        super::super::tls::verify_peer_name(&leaf, &self.expected_san)?;
        Ok(RemoteAuthorization {
            leaf,
            node_id: self.node_id,
            authorization_revision: self.authorization_revision,
        })
    }
}

pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection
        .execute_batch(
            "CREATE TABLE peers (
                node_id TEXT PRIMARY KEY NOT NULL CHECK (length(node_id) = 22),
                name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
                active INTEGER NOT NULL CHECK (active IN (0, 1)),
                authorization_revision INTEGER NOT NULL CHECK (authorization_revision >= 1)
             ) STRICT;
             CREATE TABLE peer_certificates (
                der BLOB PRIMARY KEY NOT NULL CHECK (length(der) BETWEEN 1 AND 16384),
                node_id TEXT NOT NULL REFERENCES peers(node_id) ON DELETE RESTRICT,
                expected_san TEXT NOT NULL CHECK (length(expected_san) BETWEEN 1 AND 253),
                revoked INTEGER NOT NULL CHECK (revoked IN (0, 1))
             ) STRICT;
             CREATE INDEX peer_certificates_node ON peer_certificates(node_id);
             CREATE TABLE peer_audit (
                sequence INTEGER PRIMARY KEY,
                action TEXT NOT NULL CHECK (action IN ('register', 'update', 'enable', 'disable', 'revoke')),
                node_id TEXT NOT NULL REFERENCES peers(node_id) ON DELETE RESTRICT,
                authorization_revision INTEGER NOT NULL CHECK (authorization_revision >= 1)
             ) STRICT;",
        )
        .map_err(|error| sqlite_error("cannot create peer enrollment schema", error))
}

/// Registers a new peer or updates an existing peer using its expected revision.
///
/// IDs must use the canonical local 128-bit encoding and cannot identify this
/// node. Names are trimmed, non-control text up to 128 bytes; TLS-verified DER
/// must be nonempty and at most 16 KiB, with an ASCII SAN up to 253 bytes. New
/// peers require `None`; existing names/rotations require a matching `Some` CAS.
/// Reusing this peer's active DER updates its name/SAN without adding a row.
/// Revoked or differently owned DER always conflicts. Tombstones count toward
/// capacity, are never erased, and failures do not consume a revision. Blocking
/// writes use an immediate transaction, FULL durability and bounded lock waits.
pub(in crate::manage) fn register_peer(
    directory: &Path,
    node_id: &NodeId,
    name: &Name,
    der: &[u8],
    expected_san: &str,
    expected_revision: Option<Revision>,
) -> io::Result<PeerSummary> {
    let update = super::update_lock(directory)?;
    validate_certificate(der)?;
    validate_san(expected_san)?;
    update.transaction(|transaction| {
        register_transaction(
            transaction,
            node_id,
            name,
            der,
            expected_san,
            expected_revision,
        )
    })
}

fn register_transaction(
    transaction: &Connection,
    node_id: &NodeId,
    name: &Name,
    der: &[u8],
    expected_san: &str,
    expected_revision: Option<Revision>,
) -> io::Result<PeerSummary> {
    let overview = super::read_node(transaction)?;
    if *node_id == overview.node_id {
        return Err(invalid_input("a node cannot enroll itself as a peer"));
    }
    let existing = find_summary(transaction, node_id)?;
    let revision = match (&existing, expected_revision) {
        (None, None) => {
            check_capacity(transaction, "SELECT count(*) FROM peers", MAX_PEERS)?;
            Revision::INITIAL
        }
        (Some(peer), Some(expected)) => next_revision(peer, expected)?,
        (None, Some(_)) => return Err(not_found("peer is not registered")),
        (Some(_), None) => return Err(conflict("peer registration requires its current revision")),
    };
    let certificate: Option<(NodeId, i64)> = transaction
        .query_row(
            "SELECT node_id, revoked FROM peer_certificates WHERE der = ?1",
            [der],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| sqlite_error("cannot inspect peer certificate ownership", error))?;
    if certificate
        .as_ref()
        .is_some_and(|(_, revoked)| ![0, 1].contains(revoked))
    {
        return Err(invalid_data(
            "peer certificate revocation state is malformed",
        ));
    }
    if certificate
        .as_ref()
        .is_some_and(|(owner, revoked)| owner != node_id || *revoked == 1)
    {
        return Err(conflict(
            "certificate is revoked or already belongs to another peer",
        ));
    }
    if certificate.is_none() {
        check_capacity(
            transaction,
            "SELECT count(*) FROM peer_certificates",
            MAX_CERTIFICATES,
        )?;
    }
    if existing.is_some() {
        transaction
            .execute(
                "UPDATE peers SET name = ?1, authorization_revision = ?2 WHERE node_id = ?3",
                params![name, revision, node_id],
            )
            .map_err(|error| sqlite_error("cannot update peer registration", error))?;
    } else {
        transaction
            .execute(
                "INSERT INTO peers (node_id, name, active, authorization_revision)
                 VALUES (?1, ?2, 1, ?3)",
                params![node_id, name, revision],
            )
            .map_err(|error| sqlite_error("cannot register peer", error))?;
    }
    if certificate.is_some() {
        transaction
            .execute(
                "UPDATE peer_certificates SET expected_san = ?1 WHERE der = ?2",
                params![expected_san, der],
            )
            .map_err(|error| {
                sqlite_error("cannot update peer certificate reference name", error)
            })?;
    } else {
        transaction
            .execute(
                "INSERT INTO peer_certificates (der, node_id, expected_san, revoked)
                 VALUES (?1, ?2, ?3, 0)",
                params![der, node_id, expected_san],
            )
            .map_err(|error| sqlite_error("cannot register peer certificate", error))?;
    }
    audit(
        transaction,
        if existing.is_some() {
            "update"
        } else {
            "register"
        },
        node_id,
        revision,
    )?;
    changed_peer(transaction, node_id)
}

/// Enables/disables an existing peer with CAS, advancing even an unchanged value.
///
/// Disabling does not erase certificates or undo permanent revocations. Invalid
/// IDs/revisions, missing peers and stale CAS fail without a partial write. This
/// is synchronous blocking work with a bounded SQLite lock wait.
pub(in crate::manage) fn set_peer_active(
    directory: &Path,
    node_id: &NodeId,
    expected_revision: Revision,
    active: bool,
) -> io::Result<PeerSummary> {
    let update = super::update_lock(directory)?;
    update.transaction(|transaction| {
        active_transaction(transaction, node_id, expected_revision, active)
    })
}

fn active_transaction(
    transaction: &Connection,
    node_id: &NodeId,
    expected_revision: Revision,
    active: bool,
) -> io::Result<PeerSummary> {
    super::read_node(transaction)?;
    let peer =
        find_summary(transaction, node_id)?.ok_or_else(|| not_found("peer is not registered"))?;
    let revision = next_revision(&peer, expected_revision)?;
    transaction
        .execute(
            "UPDATE peers SET active = ?1, authorization_revision = ?2 WHERE node_id = ?3",
            params![active, revision, node_id],
        )
        .map_err(|error| sqlite_error("cannot update peer status", error))?;
    audit(
        transaction,
        if active { "enable" } else { "disable" },
        node_id,
        revision,
    )?;
    changed_peer(transaction, node_id)
}

/// Permanently revokes one exact DER and advances its owner's expected revision.
///
/// A missing certificate returns `NotFound`; stale CAS or an existing tombstone
/// returns `AlreadyExists`. Revoked bytes cannot be enrolled again, even for a
/// different node. No certificate or audit data is returned to the caller.
/// This blocking operation uses one FULL-durable immediate transaction.
pub(in crate::manage) fn revoke_certificate(
    directory: &Path,
    der: &[u8],
    expected_revision: Revision,
) -> io::Result<PeerSummary> {
    let update = super::update_lock(directory)?;
    validate_certificate(der)?;
    update.transaction(|transaction| revoke_transaction(transaction, der, expected_revision))
}

fn revoke_transaction(
    transaction: &Connection,
    der: &[u8],
    expected_revision: Revision,
) -> io::Result<PeerSummary> {
    super::read_node(transaction)?;
    let certificate: Option<(NodeId, i64)> = transaction
        .query_row(
            "SELECT node_id, revoked FROM peer_certificates WHERE der = ?1",
            [der],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| sqlite_error("cannot read certificate for revocation", error))?;
    let (node_id, revoked) =
        certificate.ok_or_else(|| not_found("certificate is not registered"))?;
    if ![0, 1].contains(&revoked) {
        return Err(invalid_data(
            "peer certificate revocation state is malformed",
        ));
    }
    if revoked == 1 {
        return Err(conflict("certificate is permanently revoked"));
    }
    let peer = find_summary(transaction, &node_id)?
        .ok_or_else(|| invalid_data("registered certificate has no peer"))?;
    let revision = next_revision(&peer, expected_revision)?;
    transaction
        .execute(
            "UPDATE peer_certificates SET revoked = 1 WHERE der = ?1",
            [der],
        )
        .and_then(|_| {
            transaction.execute(
                "UPDATE peers SET authorization_revision = ?1 WHERE node_id = ?2",
                params![revision, node_id],
            )
        })
        .map_err(|error| sqlite_error("cannot persist certificate revocation", error))?;
    audit(transaction, "revoke", &node_id, revision)?;
    changed_peer(transaction, &node_id)
}

/// Reads a bounded, deterministic peer list from one read-only snapshot.
///
/// Unreadable or malformed storage is an
/// error, never an empty list. Performs blocking SQLite work and bounded waits.
pub(in crate::manage) fn list_peers(directory: &Path) -> io::Result<Vec<PeerSummary>> {
    super::read_snapshot(directory, |transaction| {
        super::read_node(transaction)?;
        list_peers_in(transaction)
    })
}

/// Read peer summaries from the caller's validated schema and SQLite snapshot.
pub(super) fn list_peers_in(connection: &Connection) -> io::Result<Vec<PeerSummary>> {
    let mut statement = connection
        .prepare(
            "SELECT p.node_id, p.name, p.active, p.authorization_revision,
                    count(c.node_id) AS certificate_count
             FROM peers p LEFT JOIN peer_certificates c ON c.node_id = p.node_id
             GROUP BY p.node_id ORDER BY p.node_id LIMIT ?1",
        )
        .map_err(|error| sqlite_error("cannot prepare peer inspection", error))?;
    let rows = statement
        .query_map([MAX_PEERS + 1], peer_summary)
        .map_err(|error| sqlite_error("cannot query peer inspection", error))?;
    let mut peers = Vec::new();
    for row in rows {
        let peer = row.map_err(|error| sqlite_error("cannot read peer inspection", error))?;
        if peers.len() >= MAX_PEERS as usize {
            return Err(invalid_data("peer registry exceeds its capacity"));
        }
        peers.push(peer);
    }
    Ok(peers)
}

/// Looks up current local permission for TLS-verified DER on every request.
///
/// Unknown, inactive or revoked identities return `None`. Schema, I/O, busy or
/// corrupt-state failures remain errors and must fail closed, not be cached as a
/// valid decision. The caller still verifies the returned trusted SAN and compares
/// revisions with its connection context. This is bounded blocking DB work.
pub(in crate::manage) fn authorize_peer(
    directory: &Path,
    der: &[u8],
) -> io::Result<Option<PeerAuthorization>> {
    super::read_snapshot(directory, |connection| {
        super::read_node(connection)?;
        authorized_leaf(connection, der)
    })
}

/// Used inside a snapshot that has already established the node and schema.
/// Always select the exact leaf again when consuming a previous observation.
pub(super) fn authorized_leaf(
    connection: &Connection,
    der: &[u8],
) -> io::Result<Option<PeerAuthorization>> {
    validate_certificate(der)?;
    let record = connection
        .query_row(
            "SELECT c.node_id, p.name, c.expected_san, p.authorization_revision, p.active, c.revoked
             FROM peer_certificates c LEFT JOIN peers p ON p.node_id = c.node_id WHERE c.der = ?1",
            [der],
            |row| {
                let peer = PeerAuthorization {
                    node_id: row.get(0)?,
                    name: row.get(1)?,
                    expected_san: row.get(2)?,
                    authorization_revision: row.get(3)?,
                };
                Ok((peer, read_bool(row, 4)?, read_bool(row, 5)?))
            },
        )
        .optional()
        .map_err(|error| sqlite_error("cannot read current peer authorization", error))?;
    let Some((peer, active, revoked)) = record else {
        return Ok(None);
    };
    validate_san(&peer.expected_san)
        .map_err(|_| invalid_data("peer authorization record is malformed"))?;
    Ok((active && !revoked).then_some(peer))
}

/// Reads one peer with its full certificate count, including revoked DER.
fn find_summary(connection: &Connection, node_id: &NodeId) -> io::Result<Option<PeerSummary>> {
    let mut statement = connection
        .prepare(
            "SELECT p.node_id, p.name, p.active, p.authorization_revision,
                    count(c.node_id) AS certificate_count
             FROM peers p LEFT JOIN peer_certificates c ON c.node_id = p.node_id
             WHERE p.node_id = ?1 GROUP BY p.node_id",
        )
        .map_err(|error| sqlite_error("cannot prepare peer registration", error))?;
    statement
        .query_row([node_id], peer_summary)
        .optional()
        .map_err(|error| sqlite_error("cannot read peer registration", error))
}

fn peer_summary(row: &rusqlite::Row<'_>) -> rusqlite::Result<PeerSummary> {
    let certificate_count = row.get(4)?;
    if certificate_count > MAX_CERTIFICATES {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(PeerSummary {
        node_id: row.get(0)?,
        name: row.get(1)?,
        active: read_bool(row, 2)?,
        authorization_revision: row.get(3)?,
        certificate_count,
    })
}

/// Performs a signed-range CAS before incrementing, avoiding revision wraparound.
fn next_revision(peer: &PeerSummary, expected: Revision) -> io::Result<Revision> {
    if expected != peer.authorization_revision {
        return Err(conflict("peer authorization revision changed"));
    }
    expected.next()
}

/// Checks capacity while the immediate transaction excludes competing writers.
fn check_capacity(connection: &Connection, query: &str, maximum: u32) -> io::Result<()> {
    let count: u32 = connection
        .query_row(query, [], |row| row.get(0))
        .map_err(|error| sqlite_error("cannot check peer registry capacity", error))?;
    if count >= maximum {
        return Err(io::Error::other("peer registry capacity is exhausted"));
    }
    Ok(())
}

/// Keeps fixed, non-secret audit metadata bounded without deleting certificate tombstones.
fn audit(
    connection: &Connection,
    action: &str,
    node_id: &NodeId,
    revision: Revision,
) -> io::Result<()> {
    connection
        .execute(
            "INSERT INTO peer_audit (action, node_id, authorization_revision, recorded_at_ms)
             VALUES (?1, ?2, ?3, round(unixepoch('subsec')*1000))",
            params![action, node_id, revision],
        )
        .map_err(|error| sqlite_error("cannot record peer authorization audit", error))?;
    super::prune_audit(connection, "peer_audit")
}

/// Read back staged metadata; only the enclosing confirmed writer may publish it.
fn changed_peer(transaction: &Connection, node_id: &NodeId) -> io::Result<PeerSummary> {
    find_summary(transaction, node_id)?
        .ok_or_else(|| invalid_data("peer mutation lost its registration"))
}

/// Bounds public bytes before binding; TLS owns certificate parsing and trust checks.
fn validate_certificate(der: &[u8]) -> io::Result<()> {
    if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
        return Err(invalid_input(
            "peer certificate must contain 1 to 16384 DER bytes",
        ));
    }
    Ok(())
}

/// Bounds a trusted ASCII reference; TLS still validates DNS/IP syntax and matching.
fn validate_san(san: &str) -> io::Result<()> {
    if san.is_empty()
        || san.len() > 253
        || !san.is_ascii()
        || san
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(invalid_input(
            "peer reference name must be 1 to 253 non-control ASCII bytes",
        ));
    }
    Ok(())
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn conflict(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, message)
}
fn not_found(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, message)
}
