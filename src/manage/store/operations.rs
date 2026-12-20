//! Bounded, actor-bound identities for non-secret local user changes.
//!
//! Reservations do not alter policy. Only an existing reservation may execute;
//! clearing old rows never turns their IDs into permission to execute again.
//! Policy and its terminal saved receipt commit in one immediate transaction.

use std::{collections::HashMap, io, path::Path, sync::Arc};

use rusqlite::{Connection, Params, Row, TransactionBehavior, params, types::ValueRef};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::policy::Actor;
use super::{
    UpdateGuard, UserChange, automation, control, invalid_data, open_existing, policy, read_node,
    read_text, sqlite_error,
};
use crate::access::{Revision, UserId, UserRecord};
use crate::manage::{AdminId, NodeId, OperationId, PrincipalId, contract};

const MAX_OPERATIONS: usize = 4_096;
const MAX_ACTOR_OPERATIONS: usize = 256;
const MAX_PAGE: u32 = 50;

/// Verified request material is retained until the real transaction rechecks it.
/// An automation principal never borrows its creator's administrator authority.
#[derive(Clone)]
pub(in crate::manage) enum Caller {
    Administrator(AdminId),
    Automation(Arc<automation::Credential>),
}

/// Reservations belong to a stable principal. Only a verified request also
/// carries the automation key generation used for the policy audit.
#[derive(Eq, Hash, PartialEq)]
enum Principal<Generation = ()> {
    Administrator(AdminId),
    Automation {
        id: PrincipalId,
        generation: Generation,
    },
}

impl<Generation> Principal<Generation> {
    fn binding(&self) -> (&'static str, &str) {
        match self {
            Self::Administrator(id) => ("administrator_id", id),
            Self::Automation { id, .. } => ("automation_principal_id", id),
        }
    }
}

struct Authorized {
    overview: super::Overview,
    actor: Principal<Revision>,
}

/// One authorized read snapshot, not permission for a later mutation. An owned
/// node remains inspectable so callers can explain why local writes are denied.
#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = OperationContext)]
pub(in crate::manage) struct Context {
    pub(in crate::manage) node_id: NodeId,
    pub(in crate::manage) policy_revision: Revision,
    pub(in crate::manage) expected_epoch: Revision,
    pub(in crate::manage) local: bool,
}

/// Fixed, wire-safe failures. A missing/pruned ID is never an invitation to
/// reserve or execute that ID again, and is not proof that no effect occurred.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub(in crate::manage) enum Error {
    #[error("invalid local user operation")]
    InvalidOperation,
    #[error("operation result is not queryable")]
    NotQueryable,
    #[error("operation binding conflicts")]
    Conflict,
    #[error("operation sequence capacity is exhausted")]
    Capacity,
    #[error("operation administrator is not authorized")]
    Denied,
}

impl Error {
    pub(in crate::manage) const fn code(self) -> &'static str {
        match self {
            Self::InvalidOperation => "invalid_operation",
            Self::NotQueryable => "operation_not_queryable",
            Self::Conflict => "operation_conflict",
            Self::Capacity => "operation_capacity",
            Self::Denied => "operation_denied",
        }
    }

    fn error(self) -> io::Error {
        let kind = match self {
            Self::InvalidOperation => io::ErrorKind::InvalidInput,
            Self::NotQueryable => io::ErrorKind::NotFound,
            Self::Conflict | Self::Capacity => io::ErrorKind::AlreadyExists,
            Self::Denied => io::ErrorKind::PermissionDenied,
        };
        io::Error::new(kind, self)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(in crate::manage) enum Action {
    CreateUser,
    UpdateUser,
    SetUserActive,
    DeleteUser,
}

impl Action {
    fn code(self) -> &'static str {
        match self {
            Self::CreateUser => "create_user",
            Self::UpdateUser => "update_user",
            Self::SetUserActive => "set_user_active",
            Self::DeleteUser => "delete_user",
        }
    }
}

impl UserChange {
    pub(in crate::manage) const fn action(&self) -> Action {
        match self {
            Self::CreateUser { .. } => Action::CreateUser,
            Self::UpdateUser { .. } => Action::UpdateUser,
            Self::SetUserActive { .. } => Action::SetUserActive,
            Self::DeleteUser { .. } => Action::DeleteUser,
        }
    }

    pub(in crate::manage) fn user_id(&self) -> Option<&UserId> {
        match self {
            Self::CreateUser { .. } => None,
            Self::UpdateUser { id, .. }
            | Self::SetUserActive { id, .. }
            | Self::DeleteUser { id } => Some(id),
        }
    }

    pub(in crate::manage) fn validate(&self) -> io::Result<()> {
        match self {
            Self::CreateUser {
                protocols,
                concurrent_limit,
                ..
            }
            | Self::UpdateUser {
                protocols,
                concurrent_limit,
                ..
            } => UserRecord::validate_input(protocols, *concurrent_limit)
                .map(|_| ())
                .map_err(|_| Error::InvalidOperation.error()),
            _ => Ok(()),
        }
    }
}

/// The reservation and execution endpoints can only carry a user edit.
pub(in crate::manage) type Input = crate::manage::changes::Input<UserChange>;

impl Input {
    fn digest(&self) -> io::Result<[u8; 32]> {
        let mut hash = Sha256::new();
        hash.update(b"vproxy-local-user-operation-v1\0");
        hash.update(self.expected_revision.get().to_be_bytes());
        hash.update(self.expected_epoch.get().to_be_bytes());
        text(&mut hash, self.change.action().code());
        if let Some(id) = self.change.user_id() {
            text(&mut hash, id);
        }
        match &self.change {
            UserChange::CreateUser {
                name,
                protocols,
                concurrent_limit,
            }
            | UserChange::UpdateUser {
                name,
                protocols,
                concurrent_limit,
                ..
            } => {
                text(&mut hash, name);
                let mask = UserRecord::validate_input(protocols, *concurrent_limit)
                    .map_err(|_| Error::InvalidOperation.error())?;
                hash.update([mask]);
                hash.update(concurrent_limit.to_be_bytes());
            }
            UserChange::SetUserActive { active, .. } => hash.update([u8::from(*active)]),
            UserChange::DeleteUser { .. } => {}
        }
        Ok(hash.finalize().into())
    }

    /// The caller has already been reauthorized in the write transaction. A
    /// mismatched node must fail before allocation, execution or terminal replay.
    fn require_node(&self, node: &NodeId) -> io::Result<()> {
        if &self.expected_node_id != node {
            return Err(Error::Conflict.error());
        }
        Ok(())
    }

    fn require_local_owner(&self, owner: &super::Ownership) -> Result<(), control::ControlError> {
        if owner.controller_node_id.is_some() {
            return Err(control::ControlError::ResourceManaged);
        }
        if owner.epoch != self.expected_epoch {
            return Err(control::ControlError::OwnerConflict);
        }
        Ok(())
    }
}

fn text(hash: &mut Sha256, value: &str) {
    // Only bounded, already-validated action/name/ID text reaches here.
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value.as_bytes());
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, utoipa::ToSchema)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
#[schema(as = OperationState)]
enum State {
    Reserved {},
    Saved { saved_revision: Revision },
    Rejected { rejection: Rejection },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OperationRejection)]
enum Rejection {
    InvalidPolicy,
    PolicyConflict,
    ResourceNotFound,
    PolicyCapacity,
    ResourceManaged,
    OwnerConflict,
}

/// Immutable request identity plus a non-secret historical result. Saved does
/// not mean that any current runtime or restart has published that revision.
#[derive(Debug, Deserialize, Eq, PartialEq, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = OperationResult)]
pub struct Operation {
    pub(in crate::manage) id: OperationId,
    pub(in crate::manage) node_id: NodeId,
    pub(in crate::manage) sequence: Revision,
    pub(in crate::manage) expected_revision: Revision,
    pub(in crate::manage) expected_epoch: Revision,
    #[schema(inline)]
    pub(in crate::manage) action: Action,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    pub(in crate::manage) user_id: Option<UserId>,
    result: State,
}

impl Operation {
    pub(in crate::manage) fn is_reserved(&self) -> bool {
        matches!(self.result, State::Reserved {})
    }

    /// The private sequence suffix of a database ID stays opaque on the CLI.
    pub(in crate::manage) fn matches_node(&self, node_id: &NodeId) -> bool {
        &self.node_id == node_id && self.valid_result()
    }

    // Check the two relationships that depend on other fields in this receipt.
    fn valid_result(&self) -> bool {
        let user = &self.user_id;
        match self.result {
            State::Saved { saved_revision } => {
                self.expected_revision.next().ok() == Some(saved_revision) && user.is_some()
            }
            _ if self.action == Action::CreateUser => user.is_none(),
            _ => user.is_some(),
        }
    }
}

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = OperationPage)]
pub(in crate::manage) struct Page {
    #[schema(schema_with = contract::items::<Operation, { MAX_PAGE as usize }>)]
    pub(in crate::manage) items: Vec<Operation>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    pub(in crate::manage) next_cursor: Option<Revision>,
}

/// Only first acceptance contains a policy candidate. Replays must not publish
/// an old policy or reconstruct a user from mutable current data.
pub(in crate::manage) enum Outcome {
    Accepted {
        policy: Box<crate::access::Policy>,
        operation: Operation,
    },
    Replayed(Operation),
    Rejected(Operation),
}

/// Metadata inspection failures cannot invalidate a live Reader. Once policy
/// SQL is attempted, uncertain rollback/commit failures must fail closed in the
/// coordinator. The original I/O error remains available to its usual mapper.
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub(in crate::manage) struct ExecuteError {
    policy_uncertain: bool,
    #[source]
    error: io::Error,
}

impl ExecuteError {
    pub(in crate::manage) const fn policy_uncertain(&self) -> bool {
        self.policy_uncertain
    }
    pub(in crate::manage) fn into_error(self) -> io::Error {
        self.error
    }
    fn before(error: io::Error) -> Self {
        Self {
            policy_uncertain: false,
            error,
        }
    }
    fn uncertain(error: io::Error) -> Self {
        Self {
            policy_uncertain: true,
            error,
        }
    }
}

pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection
        .execute_batch(
            "CREATE TABLE user_operations (
           id TEXT NOT NULL UNIQUE CHECK(length(id)=22),
           administrator_id TEXT REFERENCES administrators(id) ON DELETE RESTRICT,
           sequence INTEGER PRIMARY KEY CHECK(sequence>=1),
           expected_revision INTEGER NOT NULL CHECK(expected_revision>=1),
           expected_epoch INTEGER NOT NULL CHECK(expected_epoch>=1),
           action TEXT NOT NULL CHECK(action IN('create_user','update_user','set_user_active','delete_user')),
           digest BLOB NOT NULL CHECK(length(digest)=32),
           user_id TEXT CHECK(length(user_id)=22),
           saved_revision INTEGER,
           rejection TEXT CHECK(rejection IN('invalid_policy','policy_conflict','resource_not_found','policy_capacity','resource_managed','owner_conflict')),
           automation_principal_id TEXT REFERENCES automation_principals(id) ON DELETE RESTRICT,
           CHECK((administrator_id IS NOT NULL AND automation_principal_id IS NULL)
             OR (administrator_id IS NULL AND automation_principal_id IS NOT NULL)),
           CHECK((user_id IS NOT NULL) = (action<>'create_user' OR saved_revision IS NOT NULL)),
           CHECK(saved_revision IS NULL OR (saved_revision=expected_revision+1 AND rejection IS NULL))
         ) STRICT;
         CREATE INDEX user_operations_actor_sequence ON user_operations(administrator_id,sequence);
         CREATE INDEX user_operations_principal_sequence ON user_operations(automation_principal_id,sequence);",
        )
        .map_err(|error| sqlite_error("cannot create local user operation identities", error))
}

/// Validate retained results in the same snapshot as the node. Revocation
/// preserves history, but read-only keys never owned writes.
pub(super) fn validate_snapshot(
    connection: &Connection,
    overview: &super::Overview,
) -> io::Result<()> {
    let mut statement = connection.prepare(
        "SELECT o.*,
            (EXISTS (SELECT 1 FROM administrators a WHERE a.id=o.administrator_id)
              OR EXISTS (SELECT 1 FROM automation_principals p
                         WHERE p.id=o.automation_principal_id AND p.scope='users:write')) AS valid_actor
         FROM user_operations o LIMIT ?1"
    ).map_err(|error| sqlite_error("cannot prepare operation validation", error))?;
    let mut rows = statement
        .query([MAX_OPERATIONS + 1])
        .map_err(|error| sqlite_error("cannot inspect operation validation", error))?;
    let mut counts: HashMap<Principal, usize> = HashMap::new();
    let mut total = 0;
    while let Some(row) = rows
        .next()
        .map_err(|error| sqlite_error("cannot read operation validation", error))?
    {
        total += 1;
        if total > MAX_OPERATIONS || !row.get::<_, bool>("valid_actor").map_err(|_| corrupt())? {
            return Err(corrupt());
        }
        let stored = read_operation(row, &overview.node_id)?;
        let count = counts.entry(stored.actor).or_default();
        *count += 1;
        if *count > MAX_ACTOR_OPERATIONS {
            return Err(corrupt());
        }
    }
    Ok(())
}

/// Reserve an actor-bound ID without changing policy, under the current
/// administrator or write-scoped key. Retention is sequence-based; after an
/// uncertain response, inspect the reservation rather than allocate another.
pub(in crate::manage) fn reserve(
    guard: &UpdateGuard,
    caller: &Caller,
    input: &Input,
) -> io::Result<Operation> {
    let digest = input.digest()?;
    guard.transaction(|transaction| reserve_with_digest(transaction, caller, input, digest))
}

fn reserve_with_digest(
    transaction: &Connection,
    caller: &Caller,
    input: &Input,
    digest: [u8; 32],
) -> io::Result<Operation> {
    let authorized = authorize(transaction, caller)?;
    input.require_node(&authorized.overview.node_id)?;
    let actor = &authorized.actor;
    let ownership = control::read_ownership_in(transaction, &authorized.overview)?;
    input
        .require_local_owner(&ownership)
        .map_err(control::ControlError::error)?;
    let revision = policy::read_state(transaction)?.revision;
    if revision != input.expected_revision {
        return Err(Error::Conflict.error());
    }
    let sequence = allocate_sequence(transaction, actor)?;
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes[..8])
        .map_err(|_| io::Error::other("cannot obtain operation identity randomness"))?;
    bytes[8..].copy_from_slice(&sequence.get().to_be_bytes());
    let id = OperationId::from_bytes(bytes);
    let (column, actor_id) = actor.binding();
    let sql = format!(
        "INSERT INTO user_operations(
            id, {column}, sequence, expected_revision, expected_epoch, action, digest, user_id
        ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) RETURNING *"
    );
    let stored = authorized
        .query_one(
            transaction,
            &sql,
            params![
                id,
                actor_id,
                sequence,
                input.expected_revision,
                input.expected_epoch,
                input.change.action().code(),
                digest.as_slice(),
                input.change.user_id()
            ],
        )?
        .ok_or_else(corrupt)?;
    Ok(stored.operation)
}

/// Reauthenticate the same actor before both first execution and terminal replay.
/// Rotation changes key authority, not the principal's reservation namespace.
/// Terminal replay returns no policy; rejected writes roll back to a savepoint.
/// The caller retains writer/update ownership even if HTTP work is cancelled.
pub(in crate::manage) fn execute(
    guard: &UpdateGuard,
    caller: &Caller,
    id: &OperationId,
    input: Input,
) -> Result<Outcome, ExecuteError> {
    let directory = guard.directory();
    let digest = input.digest().map_err(ExecuteError::before)?;
    let mut connection = open_existing(directory, true).map_err(ExecuteError::before)?;
    let mut transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| {
            ExecuteError::before(sqlite_error("cannot begin reserved user operation", error))
        })?;
    let outcome = match execute_with_digest(&mut transaction, caller, id, input, digest) {
        Ok(outcome) => outcome,
        Err(error) => {
            transaction.rollback().map_err(|error| {
                ExecuteError::uncertain(sqlite_error(
                    "cannot roll back failed reserved operation",
                    error,
                ))
            })?;
            return Err(error);
        }
    };
    if matches!(&outcome, Outcome::Replayed(_)) {
        return Ok(outcome);
    }
    let uncertain = matches!(&outcome, Outcome::Accepted { .. });
    transaction.commit().map_err(|error| ExecuteError {
        policy_uncertain: uncertain,
        error: sqlite_error("cannot commit reserved operation result", error),
    })?;
    Ok(outcome)
}

fn execute_with_digest(
    transaction: &mut rusqlite::Transaction<'_>,
    caller: &Caller,
    id: &OperationId,
    input: Input,
    digest: [u8; 32],
) -> Result<Outcome, ExecuteError> {
    let authorized = authorize(transaction, caller).map_err(ExecuteError::before)?;
    input
        .require_node(&authorized.overview.node_id)
        .map_err(ExecuteError::before)?;
    let stored = authorized
        .find(transaction, id)
        .map_err(ExecuteError::before)?;
    if stored.digest != digest {
        return Err(ExecuteError::before(Error::Conflict.error()));
    }
    if !stored.operation.is_reserved() {
        // A read-only terminal replay deliberately ends by rolling back this
        // empty transaction; no second commit can obscure its known result.
        return Ok(Outcome::Replayed(stored.operation));
    }
    let ownership = control::read_ownership_in(transaction, &authorized.overview)
        .map_err(ExecuteError::before)?;
    let candidate = if let Err(rejection) = input.require_local_owner(&ownership) {
        Err(rejection.code())
    } else {
        let savepoint = transaction.savepoint().map_err(|error| {
            ExecuteError::before(sqlite_error(
                "cannot begin reserved operation candidate",
                error,
            ))
        })?;
        match policy::apply_in(
            &savepoint,
            &authorized.overview.node_id,
            match &authorized.actor {
                Principal::Administrator(id) => Actor::Local(id),
                Principal::Automation { id, generation } => Actor::Automation {
                    id,
                    generation: *generation,
                },
            },
            input.expected_revision,
            input.change,
        ) {
            Ok(change) => {
                savepoint.commit().map_err(|error| {
                    ExecuteError::uncertain(sqlite_error(
                        "cannot release reserved operation candidate",
                        error,
                    ))
                })?;
                Ok(change)
            }
            Err(error) => {
                // Finish a default savepoint by rolling back its changes and releasing it.
                savepoint.finish().map_err(|error| {
                    ExecuteError::uncertain(sqlite_error(
                        "cannot roll back reserved operation candidate",
                        error,
                    ))
                })?;
                Err(rejection_code(&error).ok_or_else(|| ExecuteError::before(error))?)
            }
        }
    };
    let (user_id, revision, rejection) = match &candidate {
        Ok(change) => (Some(&change.value.id), Some(change.policy.revision()), None),
        Err(code) => (stored.operation.user_id.as_ref(), None, Some(*code)),
    };
    let operation = authorized
        .query_one(
            transaction,
            "UPDATE user_operations SET user_id=?1,saved_revision=?2,rejection=?3
             WHERE id=?4 AND saved_revision IS NULL AND rejection IS NULL RETURNING *",
            params![user_id, revision, rejection, id],
        )
        .and_then(|row| row.ok_or_else(corrupt))
        .map_err(|error| ExecuteError {
            policy_uncertain: candidate.is_ok(),
            error,
        })?
        .operation;
    Ok(match candidate {
        Ok(change) => Outcome::Accepted {
            policy: Box::new(change.policy),
            operation,
        },
        Err(_) => Outcome::Rejected(operation),
    })
}

/// Read only this caller's result in one authenticated snapshot. Owner changes
/// do not erase the caller's historical read authority.
pub(in crate::manage) fn get(
    directory: &Path,
    caller: &Caller,
    id: &OperationId,
) -> io::Result<Operation> {
    super::read_snapshot(directory, |transaction| {
        let authorized = authorize(transaction, caller)?;
        Ok(authorized.find(transaction, id)?.operation)
    })
}

/// Read at most fifty metadata results, newest first. The exclusive sequence
/// cursor gives neither authorization nor a guarantee that older rows remain.
pub(in crate::manage) fn list(
    directory: &Path,
    caller: &Caller,
    before: Option<Revision>,
    limit: u32,
) -> io::Result<Page> {
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(Error::InvalidOperation.error());
    }
    super::read_snapshot(directory, |transaction| {
        let authorized = authorize(transaction, caller)?;
        let (column, actor_id) = authorized.actor.binding();
        let mut statement = transaction
            .prepare(&format!(
                "SELECT * FROM user_operations WHERE {column}=?1 AND (?2 IS NULL OR sequence<?2)
             ORDER BY sequence DESC LIMIT ?3"
            ))
            .map_err(|error| sqlite_error("cannot prepare operation listing", error))?;
        let mut rows = statement
            .query(params![actor_id, before, i64::from(limit) + 1])
            .map_err(|error| sqlite_error("cannot query operation listing", error))?;
        let mut items = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|error| sqlite_error("cannot read operation listing", error))?
        {
            items.push(read_operation(row, &authorized.overview.node_id)?.operation);
        }
        let next_cursor = if items.len() > limit as usize {
            items.pop();
            items.last().map(|operation| operation.sequence)
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    })
}

struct Stored {
    operation: Operation,
    actor: Principal,
    digest: [u8; 32],
}

fn authorize(connection: &Connection, caller: &Caller) -> io::Result<Authorized> {
    let overview = read_node(connection)?;
    let actor = match caller {
        Caller::Administrator(id) => {
            control::check_administrator(connection, id).map_err(|error| {
                if error.kind() == io::ErrorKind::PermissionDenied {
                    Error::Denied.error()
                } else {
                    error
                }
            })?;
            Principal::Administrator(id.clone())
        }
        Caller::Automation(credential) => {
            let identity = automation::authorize_in(
                connection,
                &overview,
                credential,
                automation::Scope::UsersWrite,
            )?;
            Principal::Automation {
                id: identity.id,
                generation: identity.generation,
            }
        }
    };
    Ok(Authorized { overview, actor })
}

/// Read the context and caller's current authority in one SQLite snapshot.
pub(in crate::manage) fn context(directory: &Path, caller: &Caller) -> io::Result<Context> {
    super::read_snapshot(directory, |transaction| {
        let authorized = authorize(transaction, caller)?;
        let overview = authorized.overview;
        let ownership = control::read_ownership_in(transaction, &overview)?;
        let policy_revision = policy::read_state(transaction)?.revision;
        Ok(Context {
            node_id: overview.node_id,
            policy_revision,
            expected_epoch: ownership.epoch,
            local: ownership.controller_node_id.is_none(),
        })
    })
}

impl Authorized {
    fn find(&self, connection: &Connection, id: &OperationId) -> io::Result<Stored> {
        let (column, actor_id) = self.actor.binding();
        self.query_one(
            connection,
            &format!("SELECT * FROM user_operations WHERE id=?1 AND {column}=?2"),
            params![id, actor_id],
        )?
        .ok_or_else(|| Error::NotQueryable.error())
    }

    // The insert and update return the same row shape as an exact lookup.
    // No second query is needed to assemble the committed receipt.
    fn query_one(
        &self,
        connection: &Connection,
        sql: &str,
        bindings: impl Params,
    ) -> io::Result<Option<Stored>> {
        let mut statement = connection
            .prepare(sql)
            .map_err(|error| sqlite_error("cannot prepare operation result", error))?;
        let mut rows = statement
            .query(bindings)
            .map_err(|error| sqlite_error("cannot query operation result", error))?;
        rows.next()
            .map_err(|error| sqlite_error("cannot read operation result", error))?
            .map(|row| read_operation(row, &self.overview.node_id))
            .transpose()
    }
}

/// The latest row is the sequence counter. Under the immediate write lock,
/// compute the next value before evicting at most one oldest entry. An actor
/// eviction also frees space at the node limit. Failed inserts roll it back.
fn allocate_sequence(connection: &Connection, actor: &Principal<Revision>) -> io::Result<Revision> {
    let (column, actor_id) = actor.binding();
    let (last, total, own): (Option<Revision>, usize, usize) = connection
        .query_row(
            &format!(
                "SELECT (SELECT max(sequence) FROM user_operations),
                         (SELECT count(*) FROM user_operations),
                         (SELECT count(*) FROM user_operations WHERE {column}=?1)"
            ),
            [actor_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|error| sqlite_error("cannot inspect operation retention capacity", error))?;
    let next = last
        .map_or(Ok(Revision::INITIAL), Revision::next)
        .map_err(|_| Error::Capacity.error())?;
    if total > MAX_OPERATIONS || own > MAX_ACTOR_OPERATIONS {
        return Err(corrupt());
    }
    let prune = if own == MAX_ACTOR_OPERATIONS {
        connection.execute(
            &format!(
                "DELETE FROM user_operations WHERE sequence=(
                SELECT min(sequence) FROM user_operations WHERE {column}=?1
            )"
            ),
            [actor_id],
        )
    } else if total == MAX_OPERATIONS {
        connection.execute(
            "DELETE FROM user_operations WHERE sequence=(SELECT min(sequence) FROM user_operations)",
            [],
        )
    } else {
        return Ok(next);
    };
    exactly_one(prune, "cannot prune oldest operation")?;
    Ok(next)
}

// Operations never move between nodes. The authenticated snapshot supplies
// the node identity for every response, including terminal replays.
fn read_operation(row: &Row<'_>, node: &NodeId) -> io::Result<Stored> {
    let read = || -> rusqlite::Result<Stored> {
        let administrator = row.get("administrator_id")?;
        let principal = row.get("automation_principal_id")?;
        let actor = match (administrator, principal) {
            (Some(id), None) => Principal::Administrator(id),
            (None, Some(id)) => Principal::Automation { id, generation: () },
            _ => return Err(rusqlite::Error::InvalidQuery),
        };
        let saved_revision = row.get("saved_revision")?;
        let result = match (saved_revision, row.get_ref("rejection")?) {
            (None, ValueRef::Null) => State::Reserved {},
            (Some(saved_revision), ValueRef::Null) => State::Saved { saved_revision },
            (None, reason) => State::Rejected {
                rejection: tag(reason.as_str()?)?,
            },
            (Some(_), _) => return Err(rusqlite::Error::InvalidQuery),
        };
        Ok(Stored {
            operation: Operation {
                id: row.get("id")?,
                node_id: node.clone(),
                sequence: row.get("sequence")?,
                expected_revision: row.get("expected_revision")?,
                expected_epoch: row.get("expected_epoch")?,
                action: tag(read_text(row, "action", 15)?)?,
                user_id: row.get("user_id")?,
                result,
            },
            actor,
            digest: row.get("digest")?,
        })
    };
    let stored = read().map_err(|_| corrupt())?;
    let op = &stored.operation;
    let id = op.id.to_bytes()?;
    if id[8..] != op.sequence.get().to_be_bytes() || !op.valid_result() {
        return Err(corrupt());
    }
    Ok(stored)
}

// SQLite and JSON use the same closed set of operation tags.
fn tag<'a, T: Deserialize<'a>>(text: &'a str) -> rusqlite::Result<T> {
    use serde::de::value::{Error, StrDeserializer};
    T::deserialize(StrDeserializer::<Error>::new(text)).map_err(|_| rusqlite::Error::InvalidQuery)
}

fn rejection_code(error: &io::Error) -> Option<&'static str> {
    if error
        .get_ref()
        .and_then(|error| error.downcast_ref::<super::control::ControlError>())
        == Some(&super::control::ControlError::PolicyCapacity)
    {
        return Some("policy_capacity");
    }
    match error.kind() {
        io::ErrorKind::InvalidInput => Some("invalid_policy"),
        io::ErrorKind::AlreadyExists => Some("policy_conflict"),
        io::ErrorKind::NotFound => Some("resource_not_found"),
        _ => None,
    }
}
fn exactly_one(result: rusqlite::Result<usize>, context: &'static str) -> io::Result<()> {
    let changed = result.map_err(|error| sqlite_error(context, error))?;
    if changed != 1 {
        return Err(corrupt());
    }
    Ok(())
}
fn corrupt() -> io::Error {
    invalid_data("local user operation state is malformed")
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use super::*;
    use crate::{access::Protocol, manage::store};

    const PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$Zml4dHVyZQ";

    fn error_code(error: &io::Error) -> Option<Error> {
        error
            .get_ref()
            .and_then(|error| error.downcast_ref::<Error>())
            .copied()
    }

    #[test]
    fn concurrent_same_id_commits_once_and_other_actor_cannot_read_or_execute() -> io::Result<()> {
        let fixture = store::TestNode::new()?;
        let directory = &fixture.directory;
        let admin = &Caller::Administrator(fixture.administrator.clone());
        let _author = store::lock(directory)?;
        let input = Input {
            expected_node_id: context(directory, admin)?.node_id,
            expected_revision: Revision::INITIAL,
            expected_epoch: Revision::INITIAL,
            change: UserChange::CreateUser {
                name: "Literal_% user".parse()?,
                protocols: vec![Protocol::Http, Protocol::Socks5],
                concurrent_limit: 8,
            },
        };
        let reserve_id = |change: &Input| -> io::Result<OperationId> {
            Ok(reserve(&store::update_lock(directory)?, admin, change)?.id)
        };
        let id = reserve_id(&input)?;
        let stale = reserve_id(&input)?;
        let submit = |caller: &Caller, id: &OperationId, change: &Input| {
            let guard = store::update_lock(directory).map_err(ExecuteError::before)?;
            execute(&guard, caller, id, change.clone())
        };
        let barrier = Barrier::new(2);
        let attempt = || {
            barrier.wait();
            submit(admin, &id, &input)
        };
        let results = std::thread::scope(|scope| {
            let other = scope.spawn(attempt);
            [attempt(), other.join().unwrap()]
        });
        let mut accepted = 0;
        for result in results {
            match result {
                Ok(Outcome::Accepted { .. }) => accepted += 1,
                Ok(Outcome::Replayed(_)) => {}
                // The nonblocking update gate may refuse the competing writer.
                Err(error) if error.error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error.into_error()),
                Ok(Outcome::Rejected(_)) => panic!("same binding cannot reject its own success"),
            }
        }
        assert_eq!(accepted, 1);
        assert_eq!(
            get(directory, admin, &id)?.result,
            State::Saved {
                saved_revision: Revision::new(2)?
            }
        );
        // A stale revision fails before the policy edit. A missing user fails
        // after advancing the revision, which the savepoint must roll back.
        let missing = Input {
            expected_node_id: input.expected_node_id.clone(),
            expected_revision: Revision::new(2)?,
            expected_epoch: Revision::INITIAL,
            change: UserChange::DeleteUser {
                id: UserId::random()?,
            },
        };
        for (reservation, request, reason) in [
            (stale, &input, Rejection::PolicyConflict),
            (reserve_id(&missing)?, &missing, Rejection::ResourceNotFound),
        ] {
            let Ok(Outcome::Rejected(rejected)) = submit(admin, &reservation, request) else {
                panic!("expected rejection for {reason:?}");
            };
            assert_eq!(rejected.result, State::Rejected { rejection: reason });
            assert!(
                matches!(submit(admin, &reservation, request), Ok(Outcome::Replayed(receipt)) if receipt == rejected)
            );
        }
        let policy = store::load_policy(directory)?;
        assert_eq!((policy.revision.get(), policy.users.len()), (2, 1));

        let connection = open_existing(directory, true)?;
        let audit: (u64, u64) = connection
            .query_row(
                "SELECT count(*),max(policy_revision) FROM proxy_policy_audit",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(audit, (1, 2));
        let other = AdminId::random()?;
        connection
            .execute(
                "INSERT INTO administrators VALUES(?1,'other',?2)",
                params![other, PHC],
            )
            .map_err(|error| sqlite_error("cannot create second fixture actor", error))?;
        let other = Caller::Administrator(other);
        assert_eq!(
            error_code(&get(directory, &other, &id).unwrap_err()),
            Some(Error::NotQueryable)
        );
        let error = submit(&other, &id, &input).err().unwrap();
        assert_eq!(error_code(&error.into_error()), Some(Error::NotQueryable));
        let unknown = Caller::Administrator(AdminId::random()?);
        assert_eq!(
            error_code(&get(directory, &unknown, &id).unwrap_err()),
            Some(Error::Denied)
        );
        Ok(())
    }
}
