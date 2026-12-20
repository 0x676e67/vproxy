//! Controller-local target registration, availability and observed rollback floors.

use crate::access::{Name, Revision};
use std::{io, net::IpAddr, path::Path};

use rusqlite::{Connection, OptionalExtension, params};

use super::{
    PageRequest, UpdateGuard, control::check_administrator, read_bool, read_node, read_snapshot,
    sqlite_error,
};
use crate::manage::{AdminId, NodeId, api::PublicOrigin, contract};

pub(in crate::manage) const MAX_TARGETS: u32 = 128;
/// Accept numeric IP syntax and canonicalize it when storing/serializing. RFC
/// 5952 accepts all RFC 4291 IPv6 representations, not just recommended output:
/// <https://www.rfc-editor.org/rfc/rfc5952.html>. Section 4 defines output form.
/// Private/loopback registration is display metadata, not verified ownership,
/// reachability, public egress, TLS identity or a connection destination.
pub(in crate::manage) fn parse_server_ip(value: &str) -> io::Result<IpAddr> {
    let address: IpAddr = value.parse().map_err(|_| input())?;
    if !valid_server_ip(address) {
        return Err(input());
    }
    Ok(address)
}

fn valid_server_ip(address: IpAddr) -> bool {
    // Classify mapped IPv4 by its actual address range without changing the
    // originally registered family in the display value.
    match address.to_canonical() {
        IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
        IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
    }
}

pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection
        .execute_batch(
            "CREATE TABLE managed_targets (
            peer_id TEXT PRIMARY KEY NOT NULL REFERENCES peers(node_id) ON DELETE RESTRICT,
            origin TEXT NOT NULL CHECK (length(origin) BETWEEN 1 AND 300),
            state TEXT NOT NULL CHECK (state IN ('active','paused','retired')),
            revision INTEGER NOT NULL CHECK (revision >= 1),
            observed_epoch INTEGER CHECK (observed_epoch >= 1),
            server_ip TEXT CHECK(server_ip IS NULL OR length(server_ip) BETWEEN 2 AND 45),
            observed_policy_revision INTEGER CHECK (observed_policy_revision >= 1),
            rollback_detected INTEGER NOT NULL CHECK (rollback_detected IN (0,1)),
            CHECK ((observed_epoch IS NULL) = (observed_policy_revision IS NULL))
         ) STRICT;
         CREATE TABLE controller_audit (
            sequence INTEGER PRIMARY KEY,
            administrator_id TEXT NOT NULL REFERENCES administrators(id) ON DELETE RESTRICT,
            action TEXT NOT NULL CHECK (action IN ('register','update','state','retire')),
            peer_id TEXT NOT NULL REFERENCES managed_targets(peer_id) ON DELETE RESTRICT,
            target_revision INTEGER NOT NULL CHECK(target_revision>=1),
            recorded_at INTEGER NOT NULL CHECK(recorded_at>=0)
         ) STRICT;",
        )
        .map_err(|error| sqlite_error("cannot create controller target schema", error))
}

/// Retirement hides the registration from the default list. Neither pausing
/// nor retiring a registration revokes the peer certificate.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = TargetState)]
pub(in crate::manage) enum State {
    Active,
    Paused,
    Retired,
}

impl State {
    pub(in crate::manage) fn is_active(self) -> bool {
        self == Self::Active
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Retired => "retired",
        }
    }
}

impl rusqlite::types::FromSql for State {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        use serde::{Deserialize, de::value::StrDeserializer};
        Self::deserialize(StrDeserializer::<serde::de::value::Error>::new(
            value.as_str()?,
        ))
        .map_err(|error| rusqlite::types::FromSqlError::Other(error.into()))
    }
}

/// Controller-local registration. Observations are rollback floors, not a
/// claim that this peer or its proxy is currently reachable or healthy.
#[derive(Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct Target {
    #[serde(rename = "node_id")]
    pub(in crate::manage) peer_id: NodeId,
    pub(in crate::manage) name: Name,
    #[schema(schema_with = contract::target_origin)]
    pub(in crate::manage) origin: String,
    /// Display-only registration, not a TLS identity, destination or observed egress.
    #[schema(schema_with = contract::target_server_ip, required)]
    pub(in crate::manage) server_ip: Option<IpAddr>,
    pub(in crate::manage) state: State,
    pub(in crate::manage) revision: Revision,
    #[schema(required)]
    pub(in crate::manage) observed: Option<Position>,
    pub(in crate::manage) rollback_detected: bool,
}

fn corrupt() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "controller target state is malformed",
    )
}

/// A consistent bounded page; no per-card network calls are made by storage.
pub(in crate::manage) struct TargetPage {
    pub(in crate::manage) items: Vec<Target>,
    pub(in crate::manage) next_cursor: Option<NodeId>,
}

/// Filter before LIMIT, keeping ordinary ID continuation and snapshot semantics.
/// Matching is literal, ASCII-case-insensitive for names/origins/IP text and
/// case-sensitive for node IDs. Full numeric IPs also match canonical spelling.
/// Callers must keep the same filter/retirement options on following pages;
/// this is not a revision-bound multi-request snapshot or operation receipt.
/// The API validates the cursor, filter and page size. The traffic collector
/// requests the complete bounded registry in a single snapshot.
pub(in crate::manage) fn list(
    directory: &Path,
    page: PageRequest<NodeId>,
    include_retired: bool,
    query: &str,
) -> io::Result<TargetPage> {
    let canonical_ip = query.parse::<IpAddr>().ok().map(|ip| ip.to_string());
    super::read_snapshot(directory, |transaction| {
        read_node(transaction)?;
        let mut items = {
            let mut statement = transaction
                .prepare(
                    "SELECT t.peer_id,p.name,t.origin,t.state,t.revision,t.observed_epoch,
                 t.observed_policy_revision,t.rollback_detected,t.server_ip
                 FROM managed_targets t LEFT JOIN peers p ON p.node_id=t.peer_id
                 WHERE t.peer_id>?1 AND (?2 OR t.state!='retired')
                 AND (?4='' OR instr(lower(p.name),lower(?4))>0
                      OR instr(lower(t.origin),lower(?4))>0 OR instr(t.peer_id,?4)>0
                      OR instr(lower(COALESCE(t.server_ip,'')),lower(?4))>0
                      OR (?5 IS NOT NULL AND t.server_ip=?5))
                 ORDER BY t.peer_id LIMIT ?3",
                )
                .map_err(|e| sqlite_error("cannot prepare target listing", e))?;
            let rows = statement
                .query_map(
                    params![
                        page.start(),
                        include_retired,
                        page.fetch_limit(),
                        query,
                        canonical_ip
                    ],
                    target_row,
                )
                .map_err(|e| sqlite_error("cannot query targets", e))?;
            let mut items = Vec::new();
            for row in rows {
                let target = row.map_err(|e| sqlite_error("cannot read target", e))?;
                validate_target(&target)?;
                items.push(target);
            }
            items
        };
        let next_cursor = page.truncate(&mut items, |item| &item.peer_id);
        Ok(TargetPage { items, next_cursor })
    })
}

pub(in crate::manage) fn get(directory: &Path, peer: &NodeId) -> io::Result<Target> {
    read_snapshot(directory, |db| get_in(db, peer))
}

/// The registration and the caller are checked in one snapshot before the
/// network request, and again before releasing its result to the browser.
pub(in crate::manage) fn authorize(
    directory: &Path,
    peer: &NodeId,
    administrator: Option<&AdminId>,
    expected_revision: Option<Revision>,
) -> io::Result<Target> {
    read_snapshot(directory, |connection| {
        authorized_in(connection, peer, administrator, expected_revision)
    })
}

pub(super) fn authorized_in(
    connection: &Connection,
    peer: &NodeId,
    administrator: Option<&AdminId>,
    expected_revision: Option<Revision>,
) -> io::Result<Target> {
    read_node(connection)?;
    if let Some(actor) = administrator {
        check_administrator(connection, actor)?;
        require_peer(connection, peer)?;
    }
    let target = find_target(connection, peer)?.ok_or_else(missing)?;
    if !target.state.is_active() || target.rollback_detected {
        return Err(denied());
    }
    if expected_revision.is_some_and(|expected| expected != target.revision) {
        return Err(conflict());
    }
    Ok(target)
}

/// Reuses an existing snapshot when registration must agree with imported data.
pub(super) fn get_in(connection: &Connection, peer: &NodeId) -> io::Result<Target> {
    read_node(connection)?;
    find_target(connection, peer)?.ok_or_else(missing)
}

/// Add or replace an explicit destination using its local configuration CAS.
/// Retiring/reactivating preserves both observation floors.
/// `server_ip` is missing to preserve existing metadata, `Some(None)` to clear,
/// or `Some(Some(address))` to set. Registration without metadata stores NULL.
pub(in crate::manage) fn configure(
    directory: &Path,
    administrator: &AdminId,
    peer: &NodeId,
    expected_revision: Option<Revision>,
    origin: &str,
    active: bool,
    server_ip: Option<Option<IpAddr>>,
) -> io::Result<Target> {
    validate_configuration(origin, server_ip)?;
    let gate = super::update_lock(directory)?;
    gate.transaction(|transaction| {
        let local = read_node(transaction)?.node_id;
        check_administrator(transaction, administrator)?;
        if peer == &local {
            return Err(input());
        }
        require_peer(transaction, peer)?;
        let previous = find_target(transaction, peer)?;
        let server_ip =
            server_ip.unwrap_or_else(|| previous.as_ref().and_then(|target| target.server_ip));
        let (next, action) = match previous {
            Some(previous) => {
                if expected_revision != Some(previous.revision) {
                    return Err(conflict());
                }
                (previous.revision.next().map_err(|_| conflict())?, "update")
            }
            None => {
                if expected_revision.is_some() {
                    return Err(conflict());
                }
                let count: u32 = transaction
                    .query_row("SELECT count(*) FROM managed_targets", [], |r| r.get(0))
                    .map_err(|e| sqlite_error("cannot count managed targets", e))?;
                if count >= MAX_TARGETS {
                    return Err(conflict());
                }
                (Revision::INITIAL, "register")
            }
        };
        let state = if active { State::Active } else { State::Paused };
        transaction.execute(
            "INSERT INTO managed_targets(peer_id,origin,state,revision,rollback_detected,server_ip)
             VALUES(?1,?2,?3,?4,0,?5) ON CONFLICT(peer_id) DO UPDATE SET origin=excluded.origin,
             state=excluded.state,revision=excluded.revision,server_ip=excluded.server_ip",
            params![peer, origin, state.as_str(), next, server_ip.map(|ip| ip.to_string())],
        ).map_err(|e| sqlite_error("cannot save managed target", e))?;
        audit(transaction, administrator, action, peer, next)?;
        find_target(transaction, peer)?.ok_or_else(corrupt)
    })
}

/// Pausing stops future calls. A request the target already accepted can still finish.
pub(in crate::manage) fn set_state(
    directory: &Path,
    administrator: &AdminId,
    peer: &NodeId,
    expected_revision: Revision,
    state: State,
) -> io::Result<Target> {
    let gate = super::update_lock(directory)?;
    gate.transaction(|transaction| {
        read_node(transaction)?;
        check_administrator(transaction, administrator)?;
        let previous = find_target(transaction, peer)?.ok_or_else(missing)?;
        if previous.revision != expected_revision {
            return Err(conflict());
        }
        let next = previous.revision.next().map_err(|_| conflict())?;
        transaction
            .execute(
                "UPDATE managed_targets SET state=?1,revision=?2 WHERE peer_id=?3",
                params![state.as_str(), next, peer],
            )
            .map_err(|e| sqlite_error("cannot save target state", e))?;
        audit(
            transaction,
            administrator,
            if state == State::Retired {
                "retire"
            } else {
                "state"
            },
            peer,
            next,
        )?;
        find_target(transaction, peer)?.ok_or_else(corrupt)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TargetPosition)]
pub(in crate::manage) struct Position {
    pub(in crate::manage) epoch: Revision,
    pub(in crate::manage) policy_revision: Revision,
}

impl Position {
    pub(in crate::manage) fn older_than(self, target: &Target) -> bool {
        target.observed.is_some_and(|known| {
            self.epoch < known.epoch || self.policy_revision < known.policy_revision
        })
    }
}

/// The request's starting position is the rollback floor. A different, faster
/// exchange may advance the floor while this reply is in flight. In that case
/// discard the stale reply without marking the node as rolled back.
pub(in crate::manage) fn observe(
    gate: &UpdateGuard,
    before: &Target,
    administrator: Option<&AdminId>,
    received: Position,
) -> io::Result<()> {
    let rollback = received.older_than(before);
    gate.transaction(|tx| {
        let peer = &before.peer_id;
        let current = authorized_in(tx, peer, administrator, Some(before.revision))?;
        if rollback {
            tx.execute(
                "UPDATE managed_targets SET rollback_detected=1 WHERE peer_id=?1",
                [peer],
            )
            .map_err(|e| sqlite_error("cannot record target rollback", e))?;
        } else if received.older_than(&current) {
            return Err(conflict());
        } else if current.observed != Some(received) {
            tx.execute(
                "UPDATE managed_targets SET observed_epoch=?1,
                 observed_policy_revision=?2 WHERE peer_id=?3",
                params![received.epoch, received.policy_revision, peer],
            )
            .map_err(|e| sqlite_error("cannot save target observation", e))?;
        }
        Ok(())
    })?;
    if rollback {
        return Err(denied());
    }
    Ok(())
}

fn validate_configuration(origin: &str, server_ip: Option<Option<IpAddr>>) -> io::Result<()> {
    PublicOrigin::parse(origin).map_err(|_| input())?;
    if server_ip.flatten().is_some_and(|ip| !valid_server_ip(ip)) {
        return Err(input());
    }
    Ok(())
}

fn require_peer(connection: &Connection, peer: &NodeId) -> io::Result<()> {
    let state: Option<(i64, i64, i64)> = connection
        .query_row(
            "SELECT p.active,
                    count(*) FILTER (WHERE c.revoked=0),
                    count(*) FILTER (WHERE c.revoked NOT IN (0,1))
             FROM peers p LEFT JOIN peer_certificates c ON c.node_id=p.node_id
             WHERE p.node_id=?1 GROUP BY p.node_id",
            [peer],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|error| sqlite_error("cannot authorize controller destination", error))?;
    match state {
        Some((active, _, bad)) if ![0, 1].contains(&active) || bad != 0 => Err(corrupt()),
        Some((1, certificates, 0)) if certificates > 0 => Ok(()),
        _ => Err(denied()),
    }
}
pub(super) fn find_target(connection: &Connection, peer: &NodeId) -> io::Result<Option<Target>> {
    let target = connection
        .query_row(
            "SELECT t.peer_id,p.name,t.origin,t.state,t.revision,
        t.observed_epoch,t.observed_policy_revision,t.rollback_detected,t.server_ip
        FROM managed_targets t LEFT JOIN peers p ON p.node_id=t.peer_id WHERE t.peer_id=?1",
            [peer],
            target_row,
        )
        .optional()
        .map_err(|e| sqlite_error("cannot inspect managed target", e))?;
    if let Some(target) = &target {
        validate_target(target)?;
    }
    Ok(target)
}
fn target_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Target> {
    Ok(Target {
        peer_id: row.get(0)?,
        name: row.get(1)?,
        origin: row.get(2)?,
        state: row.get(3)?,
        revision: row.get(4)?,
        observed: match (
            row.get::<_, Option<Revision>>(5)?,
            row.get::<_, Option<Revision>>(6)?,
        ) {
            (None, None) => None,
            (Some(epoch), Some(policy_revision)) => Some(Position {
                epoch,
                policy_revision,
            }),
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        rollback_detected: read_bool(row, 7)?,
        server_ip: row
            .get::<_, Option<String>>(8)?
            .map(|value| {
                parse_server_ip(&value)
                    .and_then(|ip| {
                        if ip.to_string() == value {
                            Ok(ip)
                        } else {
                            Err(corrupt())
                        }
                    })
                    .map_err(|_| {
                        rusqlite::Error::FromSqlConversionFailure(
                            8,
                            rusqlite::types::Type::Text,
                            Box::new(corrupt()),
                        )
                    })
            })
            .transpose()?,
    })
}
fn validate_target(target: &Target) -> io::Result<()> {
    if PublicOrigin::parse(&target.origin).is_err() {
        return Err(corrupt());
    }
    Ok(())
}
fn audit(
    connection: &Connection,
    administrator: &AdminId,
    action: &str,
    peer: &NodeId,
    revision: Revision,
) -> io::Result<()> {
    connection
        .execute(
            "INSERT INTO controller_audit(administrator_id,action,peer_id,target_revision,recorded_at)
             VALUES(?1,?2,?3,?4,unixepoch())",
            params![administrator, action, peer, revision],
        )
        .map_err(|e| sqlite_error("cannot audit controller operation", e))?;
    super::prune_audit(connection, "controller_audit")
}

fn input() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid controller target input",
    )
}
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "controller operation is not authorized",
    )
}
fn conflict() -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, "controller target changed")
}
fn missing() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "controller target not found")
}
