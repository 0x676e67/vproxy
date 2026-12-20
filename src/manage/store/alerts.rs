//! Minimal read-only facts for the in-process operations monitor.
//!
//! Each round uses one SQLite read transaction and one bounded JOIN for all
//! targets. It never opens a connection per node, reads command/snapshot blobs,
//! starts a write transaction, or changes schema, ownership or authorization.

pub(in crate::manage) mod history;

use std::{io, path::Path};

use rusqlite::Connection;
use serde_with::{BoolFromInt, DefaultOnNull, TryFromInto, serde_as};

use super::{invalid_data, read_node, read_snapshot, sqlite_error};
use crate::access::Revision;
use crate::manage::{MeterId, NodeId};

pub(in crate::manage) struct Snapshot {
    pub(in crate::manage) policy_revision: Revision,
    pub(in crate::manage) node_id: NodeId,
    pub(in crate::manage) ownership: super::Ownership,
    pub(in crate::manage) accepting: bool,
    pub(in crate::manage) targets: Vec<Target>,
}

#[serde_as]
#[derive(serde::Deserialize)]
pub(in crate::manage) struct Target {
    pub(in crate::manage) id: NodeId,
    #[serde_as(as = "TryFromInto<u64>")]
    pub(in crate::manage) revision: Revision,
    pub(in crate::manage) state: super::targets::State,
    #[serde_as(as = "BoolFromInt")]
    pub(in crate::manage) rollback: bool,
    #[serde_as(as = "BoolFromInt")]
    pub(in crate::manage) peer_active: bool,
    #[serde_as(as = "TryFromInto<u64>")]
    pub(in crate::manage) authorization_revision: Revision,
    #[serde_as(as = "Option<TryFromInto<u64>>")]
    pub(in crate::manage) source_authorization_revision: Option<Revision>,
    #[serde_as(as = "Option<TryFromInto<u64>>")]
    pub(in crate::manage) source_target_revision: Option<Revision>,
    pub(in crate::manage) last_success_at: Option<u64>,
    pub(in crate::manage) meter_epoch: Option<MeterId>,
    pub(in crate::manage) cursor: Option<u64>,
    pub(in crate::manage) source_error: Option<super::remote_traffic::Failure>,
    #[serde_as(as = "DefaultOnNull<BoolFromInt>")]
    pub(in crate::manage) quarantined: bool,
}

/// Read at most 128 target rows without loading credentials or traffic series.
/// Maintenance intent and revision must describe the same saved policy.
pub(in crate::manage) fn read(directory: &Path) -> io::Result<Snapshot> {
    read_snapshot(directory, |transaction| {
        let overview = read_node(transaction)?;
        let state = super::policy::read_state(transaction)?;
        Ok(Snapshot {
            policy_revision: state.revision,
            ownership: super::control::read_ownership_in(transaction, &overview)?,
            accepting: state.accepting,
            node_id: overview.node_id,
            targets: targets_in(transaction)?,
        })
    })
}

fn targets_in(connection: &Connection) -> io::Result<Vec<Target>> {
    let mut statement = connection
        .prepare(
            "SELECT t.peer_id AS id,t.revision,t.state,t.rollback_detected AS rollback,
         p.active AS peer_active,p.authorization_revision,
         s.authorization_revision AS source_authorization_revision,
         s.target_revision AS source_target_revision,s.last_success_at,s.error AS source_error,
         s.quarantined,s.meter_epoch,s.cursor
         FROM managed_targets t LEFT JOIN peers p ON p.node_id=t.peer_id
         LEFT JOIN remote_traffic_sources s ON s.peer_id=t.peer_id
         ORDER BY t.peer_id LIMIT 129",
        )
        .map_err(sql_error)?;
    let rows = serde_rusqlite::from_rows::<Target>(statement.query([]).map_err(sql_error)?);
    let mut targets = Vec::new();
    for row in rows {
        let target = row.map_err(sql_error)?;
        if targets.len() == 128
            || target.meter_epoch.is_some() != target.cursor.is_some()
            || target.meter_epoch.is_some() != target.source_authorization_revision.is_some()
            || target.last_success_at.is_some() && target.meter_epoch.is_none()
        {
            return Err(corrupt());
        }
        targets.push(target);
    }
    Ok(targets)
}

fn corrupt() -> io::Error {
    invalid_data("operations observation metadata is malformed")
}

fn sql_error(error: impl Into<serde_rusqlite::Error>) -> io::Error {
    sqlite_error("cannot read operations observation metadata", error)
}
