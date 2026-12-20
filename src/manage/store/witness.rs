//! Witness-side durable, bounded high-water records. Nothing in this module
//! activates a restored source or pretends that the source has journaled all
//! writes. SQLite FULL and the existing update gate protect each transition.

use super::{RemoteAuthorization, UpdateGuard, invalid_data, read_node, sqlite_error};
use crate::access::revision::Sequence;
use crate::manage::{
    BindingId, NodeId,
    witness::{Enrollment, Error, Phase, Record, Transition, digest},
};
use rusqlite::{Connection, OptionalExtension, Row, params, types::ValueRef};
use std::{io, path::Path};

const MAX_BINDINGS: i64 = 1024;
const MAX_RECORD_BYTES: usize = 2048;

pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection
        .execute_batch(
            "CREATE TABLE recovery_witness (
        binding_id TEXT PRIMARY KEY NOT NULL CHECK(length(binding_id)=22),
        peer_node_id TEXT NOT NULL UNIQUE REFERENCES peers(node_id) CHECK(length(peer_node_id)=22),
        payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 2048)
    ) STRICT;",
        )
        .map_err(|e| sqlite_error("cannot create recovery witness records", e))
}

/// Catalog/capacity validation also runs for read-only overview. A missing
/// schema is never interpreted as a missing binding to recreate automatically.
pub(super) fn validate_schema(connection: &Connection) -> io::Result<()> {
    let count: i64 = connection
        .query_row("SELECT count(*) FROM recovery_witness", [], |r| r.get(0))
        .map_err(|e| sqlite_error("cannot inspect witness records", e))?;
    if !(0..=MAX_BINDINGS).contains(&count) {
        return Err(corrupt());
    }
    Ok(())
}

fn corrupt() -> io::Error {
    invalid_data("recovery witness record is malformed")
}

fn encode(record: &Record) -> io::Result<Vec<u8>> {
    let bytes = serde_json::to_vec(record).map_err(|_| corrupt())?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(corrupt());
    }
    Ok(bytes)
}

/// Validate SQL indexes against the entire bounded record, including canonical
/// encoding and the baseline/transition shape. Corruption is not a CAS conflict.
fn decode(row: &Row<'_>, binding: &BindingId, witness: &NodeId) -> io::Result<Record> {
    let (Ok(ValueRef::Text(peer)), Ok(ValueRef::Blob(bytes))) =
        (row.get_ref("peer_node_id"), row.get_ref("payload"))
    else {
        return Err(corrupt());
    };
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(corrupt());
    }
    let record: Record = serde_json::from_slice(bytes).map_err(|_| corrupt())?;
    record.validate().map_err(|_| corrupt())?;
    if &record.enrollment.binding_id != binding
        || record.enrollment.peer_node_id.as_bytes() != peer
        || &record.enrollment.witness_node_id != witness
        || encode(&record)? != bytes
    {
        return Err(corrupt());
    }
    Ok(record)
}

fn load(
    connection: &Connection,
    binding: &BindingId,
    witness: &NodeId,
) -> io::Result<Option<Record>> {
    connection
        .query_row(
            "SELECT peer_node_id,payload FROM recovery_witness WHERE binding_id=?1",
            [binding],
            |row| Ok(decode(row, binding, witness)),
        )
        .optional()
        .map_err(|e| sqlite_error("cannot read witness record", e))?
        .transpose()
}

/// Explicit offline enrollment is idempotent only for an identical immutable
/// request. A retired peer/binding is not reusable and no request erases a floor.
pub(in crate::manage) fn bind(directory: &Path, enrollment: &Enrollment) -> io::Result<Record> {
    enrollment.validate()?;
    let _author = super::lock(directory)?;
    super::update_lock(directory)?.transaction(|tx| {
        let witness = read_node(tx)?.node_id;
        if enrollment.witness_node_id != witness {
            return Err(Error::Conflict.error());
        }
        if let Some(record) = load(tx, &enrollment.binding_id, &witness)? {
            if record.enrollment != *enrollment || record.retired {
                return Err(Error::Conflict.error());
            }
            return Ok(record);
        }
        let authorized: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM peers p JOIN peer_certificates c ON p.node_id=c.node_id WHERE p.node_id=?1 AND p.active=1 AND c.revoked=0)", [&enrollment.peer_node_id], |r| r.get(0))
        .map_err(|e| sqlite_error("cannot check witness peer enrollment", e))?;
        if !authorized {
            return Err(Error::Denied.error());
        }
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM recovery_witness WHERE peer_node_id=?1)",
                [&enrollment.peer_node_id],
                |r| r.get(0),
            )
            .map_err(|e| sqlite_error("cannot check witness peer binding", e))?;
        if exists {
            return Err(Error::Conflict.error());
        }
        let count: i64 = tx
            .query_row("SELECT count(*) FROM recovery_witness", [], |r| r.get(0))
            .map_err(|e| sqlite_error("cannot count witness bindings", e))?;
        if count >= MAX_BINDINGS {
            return Err(Error::Capacity.error());
        }
        let record = Record {
            enrollment: enrollment.clone(),
            sequence: Sequence::ZERO,
            previous: None,
            commitment: enrollment.baseline.clone(),
            phase: Phase::Confirmed,
            retired: false,
        };
        let inserted = tx
            .execute(
                "INSERT INTO recovery_witness VALUES(?1,?2,?3)",
                params![
                    enrollment.binding_id,
                    enrollment.peer_node_id,
                    encode(&record)?
                ],
            )
            .map_err(|e| sqlite_error("cannot enroll witness binding", e))?;
        if inserted != 1 || load(tx, &enrollment.binding_id, &witness)?.as_ref() != Some(&record) {
            return Err(corrupt());
        }
        Ok(record)
    })
}

/// Offline read remains possible after retirement/revocation for diagnosis.
/// It does not recreate missing records or claim the source can be recovered.
pub(in crate::manage) fn inspect(directory: &Path, binding: &BindingId) -> io::Result<Record> {
    super::read_snapshot(directory, |connection| {
        let witness = read_node(connection)?.node_id;
        load(connection, binding, &witness)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "witness binding not found"))
    })
}

/// Current handshake DER, SAN and authorization revision are checked inside the
/// *same* transaction as the witness read/write. Proxy ownership grants nothing.
fn authorize(
    connection: &Connection,
    authorization: &RemoteAuthorization,
    record: &Record,
) -> io::Result<()> {
    if record.retired
        || authorization.node_id != record.enrollment.peer_node_id
        || !authorization.is_current(connection)?
    {
        return Err(Error::Denied.error());
    }
    Ok(())
}

pub(in crate::manage) fn remote_inspect(
    directory: &Path,
    authorization: &RemoteAuthorization,
    binding: &BindingId,
) -> io::Result<Record> {
    super::read_snapshot(directory, |connection| {
        let witness = read_node(connection)?.node_id;
        // Missing and other-peer bindings have the same response remotely.
        let record = load(connection, binding, &witness)?.ok_or_else(|| Error::Denied.error())?;
        authorize(connection, authorization, &record)?;
        Ok(record)
    })
}

/// Reserve advances one step from a confirmed floor. Confirm acknowledges only
/// that exact reservation; it cannot jump, cancel or change the payload. Reply
/// loss permits exact replay; later sequences make the original outcome expired,
/// never a new advance. The worker retains its update gate through commit even
/// if the network task is cancelled. I/O failure leaves the result unknown.
pub(in crate::manage) fn transition(
    guard: &UpdateGuard,
    authorization: &RemoteAuthorization,
    request: &Transition,
    confirm: bool,
) -> io::Result<Record> {
    request.validate()?;
    guard.transaction(|tx| {
        let witness = read_node(tx)?.node_id;
        let mut record =
            load(tx, &request.binding_id, &witness)?.ok_or_else(|| Error::Denied.error())?;
        authorize(tx, authorization, &record)?;
        if request.witness_node_id != witness || request.writer_id != record.enrollment.writer_id {
            return Err(Error::Conflict.error());
        }
        let next = Sequence::from(request.sequence);
        let changed = if next == record.sequence {
            if record.previous.as_ref() != Some(&request.previous)
                || record.commitment != request.commitment
            {
                return Err(Error::Conflict.error());
            }
            let changed = confirm && record.phase != Phase::Confirmed;
            if changed {
                record.phase = Phase::Confirmed;
            }
            // Reserve replay after confirmation must not reopen a pending state.
            changed
        } else if !confirm
            && record.phase == Phase::Confirmed
            && record.sequence.next().is_ok_and(|value| value == next)
            && record.commitment == request.previous
        {
            record.sequence = next;
            record.previous = Some(request.previous.clone());
            record.commitment = request.commitment.clone();
            record.phase = Phase::Pending;
            true
        } else {
            return Err(Error::Conflict.error());
        };
        if changed {
            save(tx, &record)?;
        }
        Ok(record)
    })
}

fn save(connection: &Connection, record: &Record) -> io::Result<()> {
    let changed = connection
        .execute(
            "UPDATE recovery_witness SET payload=?1 WHERE binding_id=?2",
            params![encode(record)?, record.enrollment.binding_id],
        )
        .map_err(|e| sqlite_error("cannot update witness record", e))?;
    if changed != 1
        || load(
            connection,
            &record.enrollment.binding_id,
            &record.enrollment.witness_node_id,
        )?
        .as_ref()
            != Some(record)
    {
        return Err(corrupt());
    }
    Ok(())
}

/// Retirement is permanent and CAS-bound to an observed sequence/commitment.
/// Exact repeats are safe, but neither a new baseline nor a new binding for the
/// same peer can erase its tombstone. This is not an infrastructure fence.
pub(in crate::manage) fn retire(
    directory: &Path,
    binding: &BindingId,
    expected_sequence: Sequence,
    expected_commitment: &str,
) -> io::Result<Record> {
    if !digest(expected_commitment) {
        return Err(Error::Invalid.error());
    }
    let _author = super::lock(directory)?;
    super::update_lock(directory)?.transaction(|tx| {
        let witness = read_node(tx)?.node_id;
        let mut record = load(tx, binding, &witness)?.ok_or_else(|| Error::Conflict.error())?;
        if record.sequence != expected_sequence || record.commitment != expected_commitment {
            return Err(Error::Conflict.error());
        }
        if !record.retired {
            record.retired = true;
            save(tx, &record)?;
        }
        Ok(record)
    })
}

/// Backup integrity validation, not a freshness proof. A restored witness must
/// never be auto-enrolled using an old package's contents.
pub(super) fn validate_snapshot(connection: &Connection, witness: &NodeId) -> io::Result<()> {
    let mut stmt = connection
        .prepare("SELECT binding_id,peer_node_id,payload FROM recovery_witness LIMIT 1025")
        .map_err(|e| sqlite_error("cannot inspect witness snapshot", e))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| sqlite_error("cannot read witness snapshot", e))?;
    let mut count = 0;
    while let Some(row) = rows
        .next()
        .map_err(|e| sqlite_error("cannot scan witness snapshot", e))?
    {
        count += 1;
        if count > MAX_BINDINGS {
            return Err(corrupt());
        }
        let binding: BindingId = row.get(0).map_err(|_| corrupt())?;
        decode(row, &binding, witness)?;
    }
    Ok(())
}
