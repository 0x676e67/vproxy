//! Durable public-address declarations, never instructions to bind a socket.
//!
//! The inventory is supplied by this process's validated startup configuration.
//! Only an identity tuple and its explicit override survive restart. Detached
//! overrides remain visible and removable; startup never silently removes them.

use crate::access::Revision;
use std::{collections::HashSet, io, net::SocketAddr, path::Path};

use rusqlite::{Connection, params, types::ValueRef};
use serde::{Deserialize, Serialize};

use super::policy::Actor;
use super::{MAX_AUDIT_RECORDS, Overview, invalid_data, read_node, read_text, sqlite_error};
use crate::manage::{ListenerId, NodeId, contract, proxy::Protocol};

pub(in crate::manage) const MAX_OVERRIDES: usize = 256;

/// Public errors distinguish metadata conflicts from access policy conflicts.
#[derive(Debug, thiserror::Error)]
pub(in crate::manage) enum Error {
    #[error("invalid public endpoint mutation")]
    InvalidEndpoint,
    #[error("endpoint metadata revision changed")]
    RevisionConflict,
    #[error("endpoint startup configuration changed")]
    GenerationConflict,
    #[error("endpoint override capacity is exhausted")]
    Capacity,
}

impl Error {
    pub(in crate::manage) const fn code(&self) -> &'static str {
        match self {
            Self::InvalidEndpoint => "invalid_endpoint",
            Self::RevisionConflict => "endpoint_revision_changed",
            Self::GenerationConflict => "endpoint_configuration_changed",
            Self::Capacity => "endpoint_capacity",
        }
    }
}

/// Immutable startup identity and its optional file-configured default. This
/// value is never loaded from the endpoint tables to create a listener.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::manage) struct ListenerKey {
    pub(in crate::manage) id: ListenerId,
    pub(in crate::manage) protocol: Protocol,
    pub(in crate::manage) bind: SocketAddr,
    pub(in crate::manage) configured_public_address: Option<String>,
}

/// At most sixteen already-validated configured listeners. The digest includes
/// their defaults as well as their identities, independently of array order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::manage) struct Inventory {
    pub(in crate::manage) digest: String,
    pub(in crate::manage) listeners: Vec<ListenerKey>,
}

/// Inherit uses the current startup default; Hidden explicitly suppresses it,
/// including after restart. Custom contains a credential-free authority only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, utoipa::ToSchema)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
#[schema(as = EndpointSelection)]
pub(in crate::manage) enum AddressSelection {
    Inherit {},
    Custom {
        #[schema(schema_with = contract::public_address)]
        public_address: String,
    },
    Hidden {},
}

/// The generation binds this selection to one startup listener inventory.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = EndpointMutation)]
pub(in crate::manage) struct Change {
    #[schema(schema_with = contract::endpoint_generation)]
    pub(in crate::manage) generation: String,
    pub(in crate::manage) listener_id: ListenerId,
    #[serde(deserialize_with = "crate::manage::views::object")]
    pub(in crate::manage) selection: AddressSelection,
}

/// Saved descriptive identity, not runtime configuration. Inherit has no row;
/// removing a row does not reset the singleton's monotonically increasing CAS.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::manage) struct Override {
    pub(in crate::manage) listener_id: ListenerId,
    pub(in crate::manage) protocol: Protocol,
    pub(in crate::manage) bind: SocketAddr,
    pub(in crate::manage) selection: AddressSelection,
}

/// A bounded snapshot. Empty digest is permitted only for a fresh revision-one
/// singleton with no overrides or audit. Every configured digest is lower hex.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::manage) struct State {
    pub(in crate::manage) revision: Revision,
    pub(in crate::manage) digest: String,
    pub(in crate::manage) overrides: Vec<Override>,
}

/// Audit sequence is the permanent metadata revision, so pruning cannot reuse
/// an old sequence and startup configuration changes may leave harmless gaps.
pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection.execute_batch(
        "CREATE TABLE endpoint_state (
           singleton INTEGER PRIMARY KEY CHECK(singleton=1),
           revision INTEGER NOT NULL CHECK(revision>=1),
           digest TEXT NOT NULL CHECK(digest='' OR (length(digest)=64 AND digest NOT GLOB '*[^0-9a-f]*')),
           CHECK(digest<>'' OR revision=1)
         ) STRICT;
         INSERT INTO endpoint_state VALUES(1,1,'');
         CREATE TABLE endpoint_overrides (
           listener_id TEXT PRIMARY KEY NOT NULL CHECK(length(listener_id)=22),
           protocol TEXT NOT NULL CHECK(protocol IN('http','https','socks5','masque','auto')),
           bind TEXT NOT NULL CHECK(length(bind) BETWEEN 3 AND 80),
           selection TEXT NOT NULL CHECK(selection IN('custom','hidden')),
           public_address TEXT,
           CHECK((selection='custom' AND public_address IS NOT NULL AND length(public_address) BETWEEN 1 AND 259)
              OR (selection='hidden' AND public_address IS NULL)),
           UNIQUE(protocol,bind)
         ) STRICT;
         CREATE TABLE endpoint_audit (
           sequence INTEGER PRIMARY KEY CHECK(sequence>=2),
           administrator_id TEXT REFERENCES administrators(id) ON DELETE RESTRICT,
           controller_node_id TEXT REFERENCES peers(node_id) ON DELETE RESTRICT,
           controller_epoch INTEGER CHECK(controller_epoch>=1),
           source_administrator_id TEXT CHECK(length(source_administrator_id)=22),
           listener_id TEXT NOT NULL CHECK(length(listener_id)=22),
           selection TEXT NOT NULL CHECK(selection IN('inherit','custom','hidden')),
           CHECK((administrator_id IS NULL) != (controller_node_id IS NULL)),
           CHECK((controller_node_id IS NULL) = (controller_epoch IS NULL)
             AND (controller_node_id IS NULL) = (source_administrator_id IS NULL))
         ) STRICT;"
    ).map_err(|error| sqlite_error("cannot create public endpoint metadata", error))
}

/// Read a single bounded SQL snapshot; callers that need a coherent inventory
/// must retain the corresponding immutable startup value themselves.
pub(in crate::manage) fn read(directory: &Path) -> io::Result<State> {
    super::read_snapshot(directory, |transaction| {
        read_in(transaction, &read_node(transaction)?.node_id)
    })
}

/// Offline/startup reconciliation while the caller retains the process author.
/// The supplied update guard is directory-bound; Pending recovery fails before
/// SQL mutation. Returns the revision of this inventory.
pub(in crate::manage) fn configure(
    guard: &super::UpdateGuard,
    inventory: &Inventory,
) -> io::Result<Revision> {
    guard.transaction(|db| {
        let before = inventory_state(db, &read_node(db)?, inventory)?;
        if before.digest == inventory.digest {
            return Ok(before.revision);
        }
        let next = increment(before.revision)?;
        save_state(db, &before, next, &inventory.digest)?;
        Ok(next)
    })
}

/// Authorization and the inventory/revision check share the actual transaction.
/// Endpoint declarations never advance or publish the proxy access policy.
pub(in crate::manage) fn change(
    guard: &super::UpdateGuard,
    writer: &super::Writer,
    expected_revision: Revision,
    inventory: &Inventory,
    change: &Change,
) -> io::Result<Revision> {
    guard.transaction(|db| {
        let (overview, actor) = writer.authorize(db)?;
        let before = inventory_state(db, &overview, inventory)?;
        apply_in(db, &before, inventory, expected_revision, change, actor)
    })
}

/// Typed row validation also runs on immutable backup connections: SQLite's
/// read-only CHECK handling must not be the only validation of these values.
pub(super) fn read_in(connection: &Connection, node: &NodeId) -> io::Result<State> {
    let (revision, digest): (Revision, String) = connection
        .query_row(
            "SELECT revision,digest FROM endpoint_state
             WHERE singleton=1 AND (SELECT count(*) FROM endpoint_state)=1",
            [],
            |row| Ok((row.get(0)?, read_text(row, 1, 64)?.to_owned())),
        )
        .map_err(|error| sqlite_error("cannot read endpoint metadata state", error))?;
    if !digest.is_empty() && !valid_digest(&digest) {
        return Err(corrupt());
    }
    let mut statement = connection.prepare(
        "SELECT listener_id,protocol,bind,selection,public_address FROM endpoint_overrides ORDER BY listener_id LIMIT 257",
    ).map_err(|error| sqlite_error("cannot prepare endpoint overrides", error))?;
    let mut rows = statement
        .query([])
        .map_err(|error| sqlite_error("cannot read endpoint overrides", error))?;
    let mut overrides = Vec::new();
    let mut identities = HashSet::new();
    while let Some(row) = rows
        .next()
        .map_err(|error| sqlite_error("cannot read endpoint override", error))?
    {
        if overrides.len() == MAX_OVERRIDES {
            return Err(corrupt());
        }
        let listener_id: ListenerId = row.get(0).map_err(|_| corrupt())?;
        let protocol = protocol(read_text(row, 1, 6).map_err(|_| corrupt())?)?;
        let bind_text = read_text(row, 2, 80).map_err(|_| corrupt())?;
        let bind = bind_text.parse::<SocketAddr>().map_err(|_| corrupt())?;
        if bind.port() == 0
            || bind.to_string() != bind_text
            || crate::manage::proxy::endpoint_id(node, protocol, bind) != listener_id
            || !identities.insert(listener_id.clone())
        {
            return Err(corrupt());
        }
        let selection = match read_text(row, 3, 6).map_err(|_| corrupt())? {
            "custom" => {
                let value = read_text(row, 4, 259).map_err(|_| corrupt())?;
                let public_address =
                    crate::manage::proxy::public_address(value).map_err(|_| corrupt())?;
                if public_address != value {
                    return Err(corrupt());
                }
                AddressSelection::Custom { public_address }
            }
            "hidden"
                if matches!(
                    row.get_ref(4)
                        .map_err(|error| sqlite_error("cannot decode hidden endpoint", error))?,
                    ValueRef::Null
                ) =>
            {
                AddressSelection::Hidden {}
            }
            _ => return Err(corrupt()),
        };
        overrides.push(Override {
            listener_id,
            protocol,
            bind,
            selection,
        });
    }
    let (audit_count, first, last): (u32, Option<Revision>, Option<Revision>) = connection
        .query_row(
            "SELECT count(*),min(sequence),max(sequence) FROM endpoint_audit",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|error| sqlite_error("cannot inspect endpoint audit high water", error))?;
    if audit_count > MAX_AUDIT_RECORDS
        || first == Some(Revision::INITIAL)
        || last.is_some_and(|n| n > revision)
        || digest.is_empty()
            && (revision != Revision::INITIAL || !overrides.is_empty() || audit_count != 0)
    {
        return Err(corrupt());
    }
    Ok(State {
        revision,
        digest,
        overrides,
    })
}

/// Startup and authorized edits match declarations against the same listener
/// identities. Detached rows survive until an explicit reset to Inherit.
fn inventory_state(
    connection: &Connection,
    overview: &Overview,
    inventory: &Inventory,
) -> io::Result<State> {
    inventory.validate(&overview.node_id)?;
    let before = read_in(connection, &overview.node_id)?;
    validate_attached(&before, inventory)?;
    Ok(before)
}

/// Successful no-ops consume a revision too; deletion never resets the
/// permanent CAS/audit high water.
fn apply_in(
    connection: &Connection,
    before: &State,
    inventory: &Inventory,
    expected_revision: Revision,
    change: &Change,
    actor: Actor<'_>,
) -> io::Result<Revision> {
    let expected_digest = change.generation.as_str();
    if !valid_digest(expected_digest) {
        return Err(rejected(Error::InvalidEndpoint));
    }
    if before.digest != expected_digest || inventory.digest != expected_digest {
        return Err(rejected(Error::GenerationConflict));
    }
    if before.revision != expected_revision {
        return Err(rejected(Error::RevisionConflict));
    }
    let configured = inventory
        .listeners
        .iter()
        .find(|listener| listener.id == change.listener_id);
    let saved = before
        .overrides
        .iter()
        .find(|saved| saved.listener_id == change.listener_id);
    if configured.is_none()
        && (saved.is_none() || !matches!(change.selection, AddressSelection::Inherit {}))
    {
        return Err(rejected(Error::InvalidEndpoint));
    }
    let next = increment(before.revision)?;
    let (mode, address) = match &change.selection {
        AddressSelection::Inherit {} => ("inherit", None),
        AddressSelection::Hidden {} => ("hidden", None),
        AddressSelection::Custom { public_address } => (
            "custom",
            Some(
                crate::manage::proxy::public_address(public_address)
                    .map_err(|_| rejected(Error::InvalidEndpoint))?,
            ),
        ),
    };
    if mode == "inherit" {
        let changed = connection
            .execute(
                "DELETE FROM endpoint_overrides WHERE listener_id=?1",
                [&change.listener_id],
            )
            .map_err(|error| sqlite_error("cannot clear endpoint override", error))?;
        if changed != usize::from(saved.is_some()) {
            return Err(corrupt());
        }
    } else {
        let listener = configured.ok_or_else(|| rejected(Error::InvalidEndpoint))?;
        if saved.is_none() && before.overrides.len() == MAX_OVERRIDES {
            return Err(rejected(Error::Capacity));
        }
        let changed = connection.execute(
            "INSERT INTO endpoint_overrides(listener_id,protocol,bind,selection,public_address) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(listener_id) DO UPDATE SET selection=excluded.selection,public_address=excluded.public_address",
            params![listener.id, protocol_name(listener.protocol), listener.bind.to_string(), mode, address],
        ).map_err(|error| sqlite_error("cannot save endpoint override", error))?;
        if changed != 1 {
            return Err(corrupt());
        }
    }
    save_state(connection, before, next, expected_digest)?;
    audit(connection, actor, next, &change.listener_id, mode)?;
    Ok(next)
}

fn validate_attached(state: &State, inventory: &Inventory) -> io::Result<()> {
    for saved in &state.overrides {
        if let Some(current) = inventory
            .listeners
            .iter()
            .find(|listener| listener.id == saved.listener_id)
            && (saved.protocol != current.protocol || saved.bind != current.bind)
        {
            return Err(invalid_data(
                "endpoint identity collided with a different configured listener",
            ));
        }
    }
    Ok(())
}

fn save_state(
    connection: &Connection,
    before: &State,
    next: Revision,
    digest: &str,
) -> io::Result<()> {
    let changed = connection.execute(
        "UPDATE endpoint_state SET revision=?1,digest=?2 WHERE singleton=1 AND revision=?3 AND digest=?4",
        params![next, digest, before.revision, before.digest],
    ).map_err(|error| sqlite_error("cannot save endpoint metadata revision", error))?;
    if changed != 1 {
        return Err(rejected(Error::RevisionConflict));
    }
    Ok(())
}

fn audit(
    connection: &Connection,
    actor: Actor<'_>,
    revision: Revision,
    listener: &ListenerId,
    selection: &str,
) -> io::Result<()> {
    let actor = actor.audit();
    let changed = connection
        .execute(
            "INSERT INTO endpoint_audit(
            sequence, administrator_id, controller_node_id, controller_epoch,
            source_administrator_id, listener_id, selection, recorded_at_ms
        ) VALUES(?1,?2,?3,?4,?5,?6,?7,round(unixepoch('subsec')*1000))",
            params![
                revision,
                actor.administrator,
                actor.controller,
                actor.epoch,
                actor.source,
                listener,
                selection
            ],
        )
        .map_err(|error| sqlite_error("cannot record endpoint mutation actor", error))?;
    if changed != 1 {
        return Err(corrupt());
    }
    super::prune_audit(connection, "endpoint_audit")
}

fn protocol(value: &str) -> io::Result<Protocol> {
    match value {
        "http" => Ok(Protocol::Http),
        "https" => Ok(Protocol::Https),
        "socks5" => Ok(Protocol::Socks5),
        "masque" => Ok(Protocol::Masque),
        "auto" => Ok(Protocol::Auto),
        _ => Err(corrupt()),
    }
}
fn protocol_name(value: Protocol) -> &'static str {
    match value {
        Protocol::Http => "http",
        Protocol::Https => "https",
        Protocol::Socks5 => "socks5",
        Protocol::Masque => "masque",
        Protocol::Auto => "auto",
    }
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn increment(value: Revision) -> io::Result<Revision> {
    value.next().map_err(|_| rejected(Error::RevisionConflict))
}
fn corrupt() -> io::Error {
    invalid_data("public endpoint metadata is malformed")
}
fn rejected(error: Error) -> io::Error {
    io::Error::new(
        match error {
            Error::InvalidEndpoint => io::ErrorKind::InvalidInput,
            _ => io::ErrorKind::AlreadyExists,
        },
        error,
    )
}
