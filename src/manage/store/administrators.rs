//! Administrator verifiers and bounded audit, separate from proxy credentials.
//!
//! Offline recovery uses filesystem authority and requires the serve-lifetime
//! author lock, so it cannot run alongside a live API process. Online self-service
//! instead requires a verified session/current password and an in-process login
//! fence; both paths share verifier storage and one bounded audit history.

use crate::manage::AdminId;
use std::{io, path::Path};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use zeroize::Zeroizing;

use super::{
    Overview, backup::backup_existing, invalid_data, open_existing, read_overview, sqlite_error,
};

pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection
        .execute_batch(
            "CREATE TABLE administrator_audit (
            sequence INTEGER PRIMARY KEY CHECK(sequence>=1),
            action TEXT NOT NULL CHECK(action IN ('reset_password','change_password')),
            administrator_id TEXT NOT NULL REFERENCES administrators(id) ON DELETE RESTRICT,
            recorded_at INTEGER NOT NULL CHECK(recorded_at>=0)
         ) STRICT;",
        )
        .map_err(|error| sqlite_error("cannot create administrator audit", error))
}

/// Replace only the named existing administrator's verifier after a new backup.
///
/// The caller supplies an Argon2id PHC derived from bounded, protected input,
/// never plaintext. No identity, proxy policy, authorization or owner changes.
/// The backup holds the committed pre-change state even if commit fails.
/// The author lock excludes a live server. The verifier and its audit commit
/// together and old sessions end before the server restarts.
pub(in crate::manage) fn reset_password(
    directory: &Path,
    administrator: &str,
    password_hash: &str,
    backup_path: &Path,
) -> io::Result<Overview> {
    let _author = super::lock(directory)?;
    let update = super::update_lock(directory)?;
    update.transaction(|transaction| {
        let overview = read_overview(transaction)?;
        let id: AdminId = transaction
            .query_row(
                "SELECT id FROM administrators WHERE username = ?1",
                [administrator],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| sqlite_error("cannot select recovery administrator", error))?
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "administrator is not registered")
            })?;
        backup_existing(directory, backup_path, &overview, None)?;
        let changed = transaction
            .execute(
                "UPDATE administrators SET password_hash = ?1 WHERE id = ?2",
                params![password_hash, id],
            )
            .map_err(|error| sqlite_error("cannot update administrator verifier", error))?;
        if changed != 1 {
            return Err(invalid_data(
                "administrator recovery did not update one identity",
            ));
        }
        append_audit(transaction, &id, "reset_password")?;
        Ok(overview)
    })
}

/// Only the oldest entries are pruned. Allocate from the last retained row
/// and return its successor for the online commit confirmation.
fn append_audit(connection: &Connection, id: &AdminId, action: &str) -> io::Result<i64> {
    let sequence = connection
        .query_row(
            "INSERT INTO administrator_audit(sequence, action, administrator_id, recorded_at)
         SELECT coalesce(max(sequence),0)+1, ?1, ?2, unixepoch() FROM administrator_audit
         RETURNING sequence",
            params![action, id],
            |row| row.get(0),
        )
        .map_err(|error| sqlite_error("cannot audit administrator password change", error))?;
    super::prune_audit(connection, "administrator_audit")?;
    Ok(sequence)
}

/// Verified comparison token, never serialized, logged, cloned or sent to a UI.
/// Both verifiers stay zeroizing and the stable ID prevents username substitution.
pub(in crate::manage) struct PasswordChange {
    administrator_id: AdminId,
    expected_hash: Zeroizing<String>,
    new_hash: Zeroizing<String>,
}

/// Distinguishes CAS rejection and an uncertain commit without exposing SQL.
pub(in crate::manage) enum PasswordChangeOutcome {
    Committed,
    Conflict,
    NotCommitted,
    Unknown,
}

/// Read one credential snapshot, finish its SQL read, then perform Argon2 work.
/// The caller bounds input and owns the password-work permit through commit.
/// A missing identity or incorrect current password returns None, not a mutation.
pub(in crate::manage) fn prepare_password_change(
    directory: &Path,
    id: &AdminId,
    username: &str,
    current_password: &[u8],
    new_password: &[u8],
) -> io::Result<Option<PasswordChange>> {
    let expected_hash = super::read_snapshot(directory, |transaction| {
        super::read_node(transaction)?;
        transaction
            .query_row(
                "SELECT password_hash FROM administrators WHERE id=?1 AND username=?2",
                params![id, username],
                |row| Ok(Zeroizing::new(row.get::<_, String>(0)?)),
            )
            .optional()
            .map_err(|error| sqlite_error("cannot inspect current administrator verifier", error))
    })?;
    let Some(expected_hash) = expected_hash else {
        return Ok(None);
    };
    if !super::verify_password(&expected_hash, current_password)? {
        return Ok(None);
    }
    let new_hash = super::super::hash_password(new_password)?;
    Ok(Some(PasswordChange {
        administrator_id: id.to_owned(),
        expected_hash,
        new_hash,
    }))
}

/// Commit only if the verified PHC is still current, using the existing update
/// gate (not the serve-lifetime author lock). Audit and verifier share one commit.
/// A commit error gets one new read snapshot under the same gate, never a replay;
/// any result other than proven old/no-audit or new/exact-audit remains Unknown.
pub(in crate::manage) fn change_password(
    guard: &super::UpdateGuard,
    change: &PasswordChange,
) -> io::Result<PasswordChangeOutcome> {
    let directory = guard.directory();
    let mut connection = open_existing(directory, true)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| sqlite_error("cannot begin administrator password change", error))?;
    let Some(sequence) = replace_password_in(&transaction, change)? else {
        return Ok(PasswordChangeOutcome::Conflict);
    };
    if transaction.commit().is_ok() {
        return Ok(PasswordChangeOutcome::Committed);
    }
    drop(connection);
    Ok(confirm_password_change(directory, change, sequence)
        .unwrap_or(PasswordChangeOutcome::Unknown))
}

fn replace_password_in(
    transaction: &rusqlite::Transaction<'_>,
    change: &PasswordChange,
) -> io::Result<Option<i64>> {
    let changed = transaction
        .execute(
            "UPDATE administrators SET password_hash=?1 WHERE id=?2 AND password_hash=?3",
            params![
                change.new_hash.as_str(),
                change.administrator_id,
                change.expected_hash.as_str()
            ],
        )
        .map_err(|error| sqlite_error("cannot replace administrator verifier", error))?;
    if changed == 0 {
        return Ok(None);
    }
    append_audit(transaction, &change.administrator_id, "change_password").map(Some)
}

/// Confirmation is evidence only, not permission to repeat a possibly committed
/// write. No cooperating writer can prune this operation while its gate is held.
fn confirm_password_change(
    directory: &Path,
    change: &PasswordChange,
    sequence: i64,
) -> io::Result<PasswordChangeOutcome> {
    super::read_snapshot(directory, |transaction| {
        let evidence = transaction
            .query_row(
                "SELECT password_hash=?1, password_hash=?2,
                    EXISTS(SELECT 1 FROM administrator_audit WHERE sequence=?3
                           AND action='change_password' AND administrator_id=?4),
                    (SELECT coalesce(max(sequence),0) FROM administrator_audit)
             FROM administrators WHERE id=?4",
                params![
                    change.new_hash.as_str(),
                    change.expected_hash.as_str(),
                    sequence,
                    change.administrator_id
                ],
                |row| {
                    Ok((
                        row.get::<_, bool>(0)?,
                        row.get::<_, bool>(1)?,
                        row.get::<_, bool>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .map_err(|error| sqlite_error("cannot confirm administrator password change", error))?;
        Ok(match evidence {
            (true, _, true, last) if last == sequence => PasswordChangeOutcome::Committed,
            (_, true, false, last) if last.checked_add(1) == Some(sequence) => {
                PasswordChangeOutcome::NotCommitted
            }
            _ => PasswordChangeOutcome::Unknown,
        })
    })
}
