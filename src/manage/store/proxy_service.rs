//! The latest operation holds the desired listener settings, even if applying
//! them failed or was interrupted. Only the live owner knows which sockets are
//! running. No SQL transaction waits for a bind, TLS handshake or drain.

use std::{io, path::Path};

use rusqlite::{
    Connection, OptionalExtension, Row, named_params, params,
    types::{FromSql, FromSqlError, FromSqlResult, ValueRef},
};

use super::{UpdateGuard, admission, control, invalid_data, read_snapshot, sqlite_error};
use crate::access::Revision;
use crate::manage::{AdminId, ServiceRequestId, proxy::settings::Configuration};

const MAX_HISTORY: u64 = 256;

#[derive(Debug, thiserror::Error)]
pub(in crate::manage) enum Error {
    #[error("managed service configuration changed")]
    RevisionConflict,
    #[error("managed service operation is still pending")]
    Pending,
    #[error("managed service operation does not match")]
    OperationConflict,
}

impl Error {
    fn io(self) -> io::Error {
        let kind = match self {
            Self::Pending => io::ErrorKind::WouldBlock,
            Self::RevisionConflict | Self::OperationConflict => io::ErrorKind::AlreadyExists,
        };
        io::Error::new(kind, self)
    }
}

/// Persisted configuration revision is monotonically increasing across normal
/// process restarts. It is not the policy revision or a runtime generation.
#[derive(Debug, Eq, PartialEq, serde::Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProxyServiceSaved)]
pub(in crate::manage) struct State {
    pub(in crate::manage) revision: Revision,
    pub(in crate::manage) enabled: bool,
    #[schema(required)]
    pub(in crate::manage) configuration: Option<Configuration>,
}

impl State {
    const INITIAL: Self = Self {
        revision: Revision::INITIAL,
        enabled: false,
        configuration: None,
    };
}

/// Only fixed public result classes survive. Applied means that particular
/// operation reached its desired state then, not that a socket is live now.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = ProxyServiceOutcome)]
pub(in crate::manage) enum Outcome {
    Pending,
    Applied,
    Failed,
    Interrupted,
}

impl Outcome {
    fn text(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applied => "applied",
            Self::Failed => "failed",
            Self::Interrupted => "interrupted",
        }
    }
}

impl FromSql for Outcome {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value.as_str()? {
            "pending" => Ok(Self::Pending),
            "applied" => Ok(Self::Applied),
            "failed" => Ok(Self::Failed),
            "interrupted" => Ok(Self::Interrupted),
            _ => Err(FromSqlError::Other(corrupt().into())),
        }
    }
}

impl FromSql for Configuration {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        Configuration::decode(value.as_blob()?).map_err(|error| FromSqlError::Other(error.into()))
    }
}

/// Exact receipt namespace includes its revision, random request identity and
/// real administrator. Expired receipts are not replayed: their old expected
/// revision can never become current again. A process restart interrupts a
/// pending receipt rather than claiming the original socket work succeeded.
#[derive(Debug, Eq, PartialEq)]
pub(in crate::manage) struct Receipt {
    pub(in crate::manage) state: State,
    pub(in crate::manage) request_id: ServiceRequestId,
    pub(in crate::manage) administrator_id: AdminId,
    pub(in crate::manage) owner_epoch: Revision,
    pub(in crate::manage) outcome: Outcome,
}

/// Prepared once at admission. The native worker uses the checked listener
/// settings and persists those exact bytes, even if the HTTP waiter leaves.
pub(in crate::manage) struct Request {
    assertion: admission::Assertion,
    revision: Revision,
    request_id: ServiceRequestId,
    enabled: bool,
    configuration: Configuration,
    encoded: Vec<u8>,
}

impl Request {
    /// The API parses the positive next revision and the canonical request ID.
    pub(in crate::manage) fn new(
        assertion: admission::Assertion,
        revision: Revision,
        request_id: ServiceRequestId,
        enabled: bool,
        configuration: Configuration,
    ) -> io::Result<Self> {
        let encoded = configuration.encode()?;
        Ok(Self {
            assertion,
            revision,
            request_id,
            enabled,
            configuration,
            encoded,
        })
    }

    pub(in crate::manage) fn configuration(&self) -> &Configuration {
        &self.configuration
    }

    pub(in crate::manage) fn enabled(&self) -> bool {
        self.enabled
    }
}

pub(in crate::manage) enum Acceptance {
    Apply {
        receipt: Receipt,
        assertion: admission::Assertion,
    },
    Existing(Receipt),
}

pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection
        .execute_batch(
            "CREATE TABLE proxy_service_operations(
           revision INTEGER PRIMARY KEY CHECK(revision>=2),
           request_id TEXT NOT NULL CHECK(length(request_id)=22),
           administrator_id TEXT NOT NULL REFERENCES administrators(id) ON DELETE RESTRICT,
           owner_epoch INTEGER NOT NULL CHECK(owner_epoch>=1),
           enabled INTEGER NOT NULL CHECK(enabled IN(0,1)),
           configuration BLOB NOT NULL CHECK(length(configuration) BETWEEN 1 AND 8192),
           outcome TEXT NOT NULL CHECK(outcome IN('pending','applied','failed','interrupted'))
         ) STRICT;",
        )
        .map_err(|e| sqlite_error("cannot create managed service settings", e))
}

pub(super) fn validate_schema(connection: &Connection) -> io::Result<()> {
    let Some(latest) = latest(connection)? else {
        return Ok(());
    };
    let current = latest.state.revision;
    let retained = (current.get() - 1).min(MAX_HISTORY);
    // Unique revision keys filling this interval prove the retained history is
    // contiguous. Only its latest operation may still be awaiting socket work.
    let valid: bool = connection
        .query_row(
            "SELECT count(*) = :retained
                AND min(revision) = :current - :retained + 1
                AND count(*) FILTER (WHERE outcome='pending' AND revision <> :current) = 0
               FROM proxy_service_operations",
            named_params! { ":retained": retained, ":current": current },
            |row| row.get(0),
        )
        .map_err(|e| sqlite_error("cannot inspect managed service receipts", e))?;
    if !valid {
        return Err(corrupt());
    }
    Ok(())
}

impl Receipt {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        let revision = row.get("revision")?;
        let enabled: i64 = row.get("enabled")?;
        if revision == Revision::INITIAL || !matches!(enabled, 0 | 1) {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(Self {
            state: State {
                revision,
                enabled: enabled == 1,
                configuration: Some(row.get("configuration")?),
            },
            request_id: row.get("request_id")?,
            administrator_id: row.get("administrator_id")?,
            owner_epoch: row.get("owner_epoch")?,
            outcome: row.get("outcome")?,
        })
    }

    fn matches(
        &self,
        administrator: &AdminId,
        epoch: Revision,
        request_id: &ServiceRequestId,
    ) -> bool {
        &self.request_id == request_id
            && &self.administrator_id == administrator
            && self.owner_epoch == epoch
    }
}

fn latest(connection: &Connection) -> io::Result<Option<Receipt>> {
    connection
        .query_row(
            "SELECT * FROM proxy_service_operations ORDER BY revision DESC LIMIT 1",
            [],
            Receipt::from_row,
        )
        .optional()
        .map_err(|error| sqlite_error("cannot read managed service settings", error))
}

fn read_in(connection: &Connection) -> io::Result<State> {
    Ok(latest(connection)?.map_or(State::INITIAL, |receipt| receipt.state))
}

fn receipt_in(connection: &Connection, revision: Revision) -> io::Result<Option<Receipt>> {
    connection
        .query_row(
            "SELECT * FROM proxy_service_operations WHERE revision=?1",
            [revision],
            Receipt::from_row,
        )
        .optional()
        .map_err(|error| sqlite_error("cannot read managed service receipt", error))
}

/// Observing settings requires an administrator, including on a delegated node.
pub(in crate::manage) fn read(directory: &Path, administrator: &AdminId) -> io::Result<State> {
    read_snapshot(directory, |connection| {
        control::check_administrator(connection, administrator)?;
        super::read_node(connection)?;
        read_in(connection)
    })
}

/// Backup verification already checked the version and continuity in
/// read_overview. Decode all original receipts in one pass over the same file.
pub(super) fn validate_snapshot(connection: &Connection) -> io::Result<()> {
    let mut statement = connection
        .prepare("SELECT * FROM proxy_service_operations")
        .map_err(|error| sqlite_error("cannot inspect service history", error))?;
    let receipts = statement
        .query_map([], Receipt::from_row)
        .map_err(|error| sqlite_error("cannot read service history", error))?;
    for receipt in receipts {
        receipt.map_err(|error| sqlite_error("cannot decode service receipt", error))?;
    }
    Ok(())
}

fn authorize(
    connection: &Connection,
    administrator: &AdminId,
    assertion: &admission::Assertion,
) -> io::Result<()> {
    super::policy::authorize_local(connection, administrator, assertion).map(|_| ())
}

/// Only a new, authorized revision can trigger socket work. Repeating an
/// identical request returns the original receipt without trying to bind.
pub(in crate::manage) fn accept(
    guard: &UpdateGuard,
    administrator: AdminId,
    request: Request,
) -> io::Result<Acceptance> {
    guard.transaction(|connection| {
        authorize(connection, &administrator, &request.assertion)?;
        let current = latest(connection)?;
        let saved_revision = current
            .as_ref()
            .map_or(State::INITIAL.revision, |receipt| receipt.state.revision);
        let revision = request.revision;
        let state = State {
            revision,
            enabled: request.enabled,
            configuration: Some(request.configuration),
        };
        if revision.get() - 1 != saved_revision.get() {
            let original = if revision == saved_revision {
                current
            } else {
                receipt_in(connection, revision)?
            }
            .ok_or_else(|| Error::RevisionConflict.io())?;
            if !original.matches(&administrator, request.assertion.epoch, &request.request_id)
                || original.state != state
            {
                return Err(Error::OperationConflict.io());
            }
            return Ok(Acceptance::Existing(original));
        }

        if current.is_some_and(|receipt| receipt.outcome == Outcome::Pending) {
            return Err(Error::Pending.io());
        }
        connection
            .execute(
                "INSERT INTO proxy_service_operations
                   (revision, request_id, administrator_id, owner_epoch, enabled, configuration, outcome, recorded_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', round(unixepoch('subsec')*1000))",
                params![
                    revision,
                    request.request_id,
                    administrator,
                    request.assertion.epoch,
                    request.enabled,
                    request.encoded
                ],
            )
            .map_err(|error| sqlite_error("cannot save service operation", error))?;
        connection
            .execute(
                "DELETE FROM proxy_service_operations WHERE revision<=?1",
                [revision.get().saturating_sub(MAX_HISTORY)],
            )
            .map_err(|error| sqlite_error("cannot retain bounded service history", error))?;
        Ok(Acceptance::Apply {
            receipt: Receipt {
                state,
                request_id: request.request_id,
                administrator_id: administrator,
                owner_epoch: request.assertion.epoch,
                outcome: Outcome::Pending,
            },
            assertion: request.assertion,
        })
    })
}

/// The traffic meter can acquire the writer between save and activation.
/// Recheck the same owner and revision before touching the listeners.
pub(in crate::manage) fn verify_activation(
    directory: &Path,
    administrator: &AdminId,
    assertion: &admission::Assertion,
    saved: &State,
) -> io::Result<()> {
    read_snapshot(directory, |connection| {
        authorize(connection, administrator, assertion)?;
        if read_in(connection)? != *saved {
            return Err(Error::RevisionConflict.io());
        }
        Ok(())
    })
}

/// Completion belongs to the original request. A revoked administrator or
/// superseded owner must not see the result, but must not undo it either.
pub(in crate::manage) fn finish(
    guard: &UpdateGuard,
    mut receipt: Receipt,
    assertion: &admission::Assertion,
    outcome: Outcome,
) -> io::Result<Receipt> {
    guard.transaction(|connection| {
        let changed = connection
            .execute(
                "UPDATE proxy_service_operations SET outcome=?1
                  WHERE revision=?2 AND request_id=?3 AND administrator_id=?4 AND owner_epoch=?5
                    AND outcome IN ('pending',?1)",
                params![
                    outcome.text(),
                    receipt.state.revision,
                    receipt.request_id,
                    receipt.administrator_id,
                    receipt.owner_epoch
                ],
            )
            .map_err(|error| sqlite_error("cannot save service result", error))?;
        if changed != 1 {
            return Err(Error::OperationConflict.io());
        }
        receipt.outcome = outcome;
        // Return the visibility decision only after committing the result.
        Ok(authorize(connection, &receipt.administrator_id, assertion).map(|_| receipt))
    })?
}

/// A previous process cannot complete its socket work after a restart. Keep
/// that fact distinct from restoring its desired settings in this process.
pub(in crate::manage) fn restore(guard: &UpdateGuard) -> io::Result<State> {
    guard.transaction(|connection| {
        let Some(latest) = latest(connection)? else {
            return Ok(State::INITIAL);
        };
        if latest.outcome != Outcome::Pending {
            return Ok(latest.state);
        }
        connection
            .execute(
                "UPDATE proxy_service_operations SET outcome='interrupted' WHERE revision=?1",
                [latest.state.revision],
            )
            .map_err(|error| sqlite_error("cannot interrupt old service operation", error))?;
        Ok(latest.state)
    })
}

/// Recheck the real current administrator and owner even for historical results.
pub(in crate::manage) fn exact(
    directory: &Path,
    administrator: &AdminId,
    assertion: &admission::Assertion,
    revision: Revision,
    request_id: &ServiceRequestId,
) -> io::Result<Receipt> {
    read_snapshot(directory, |connection| {
        authorize(connection, administrator, assertion)?;
        receipt_in(connection, revision)?
            .filter(|receipt| receipt.matches(administrator, assertion.epoch, request_id))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "service operation not found"))
    })
}

fn corrupt() -> io::Error {
    invalid_data("managed service settings are malformed")
}
