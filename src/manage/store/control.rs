//! Node-local ownership and authenticated reads. The target checks the TLS
//! peer and its current grant inside the same transaction as each operation.

use crate::access::Revision;
use crate::manage::{AdminId, NodeId};
use std::{fmt, io, path::Path, sync::Arc};

use rusqlite::{Connection, OptionalExtension, params};

use super::{Overview, UpdateGuard, peers, read_node, read_snapshot, sqlite_error};

/// Stable domain rejection, not a wrapper for arbitrary database/I/O failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::manage) enum ControlError {
    ResourceManaged,
    OwnerConflict,
    PeerNotAuthorized,
    TargetMismatch,
    EpochConflict,
    PolicyCapacity,
}

impl ControlError {
    /// Fixed wire-safe code; diagnostics contain no request or credential data.
    pub(in crate::manage) const fn code(self) -> &'static str {
        match self {
            Self::ResourceManaged => "resource_managed",
            Self::OwnerConflict => "owner_conflict",
            Self::PeerNotAuthorized => "peer_not_authorized",
            Self::TargetMismatch => "target_mismatch",
            Self::EpochConflict => "controller_epoch_changed",
            Self::PolicyCapacity => "policy_capacity",
        }
    }
    pub(super) fn error(self) -> io::Error {
        io::Error::new(
            if self == Self::PeerNotAuthorized {
                io::ErrorKind::PermissionDenied
            } else {
                io::ErrorKind::AlreadyExists
            },
            self,
        )
    }
}
impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for ControlError {}

/// One owner for this node's proxy policy; NULL owner means explicit local control.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = UserPolicyOwner)]
pub(in crate::manage) struct Ownership {
    #[serde(deserialize_with = "serde::Deserialize::deserialize")]
    #[schema(required)]
    pub(in crate::manage) controller_node_id: Option<NodeId>,
    pub(in crate::manage) epoch: Revision,
}

/// Binds the peer and its authorization revision to the exact TLS handshake leaf.
/// Recheck this proof before using it on another request or transaction.
#[derive(Clone)]
pub(in crate::manage) struct RemoteAuthorization {
    pub(in crate::manage) node_id: NodeId,
    pub(in crate::manage) authorization_revision: Revision,
    pub(in crate::manage) leaf: Arc<[u8]>,
}

impl RemoteAuthorization {
    /// Recheck a TLS proof against the current database in the consuming
    /// transaction. The caller determines whether a controller grant, an
    /// enrollment or a target registration is required for its operation.
    pub(super) fn is_current(&self, connection: &Connection) -> io::Result<bool> {
        let peer = peers::authorized_leaf(connection, &self.leaf)?;
        Ok(peer.is_some_and(|peer| {
            peer.node_id == self.node_id
                && peer.authorization_revision == self.authorization_revision
                && super::super::tls::verify_peer_name(&self.leaf, &peer.expected_san).is_ok()
        }))
    }
}

/// The latest grant is the owner. The same record identifies who made the
/// change. Epoch 1 starts in local control, without an administrator action.
pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection
        .execute_batch(
            "CREATE TABLE control_ownership (
            epoch INTEGER PRIMARY KEY CHECK(epoch >= 1),
            controller_node_id TEXT REFERENCES peers(node_id) ON DELETE RESTRICT,
            administrator_id TEXT REFERENCES administrators(id) ON DELETE RESTRICT
         ) STRICT;
         INSERT INTO control_ownership(epoch) VALUES(1);",
        )
        .map_err(|error| sqlite_error("cannot create node ownership", error))
}

/// Reads local ownership without acquiring or repairing a database. Blocking cold path.
pub(in crate::manage) fn ownership(directory: &Path) -> io::Result<Ownership> {
    read_snapshot(directory, read_ownership)
}

/// Explicit local grant/takeover, serialized with policy apply and peer mutations.
///
/// The real local administrator and selected active peer are rechecked inside
/// the immediate transaction. Every successful grant, even same owner, increments
/// the epoch and invalidates the previous grant. The policy stays unchanged.
pub(in crate::manage) fn set_owner(
    guard: &UpdateGuard,
    administrator_id: &AdminId,
    expected_epoch: Revision,
    controller: Option<&NodeId>,
) -> io::Result<Ownership> {
    set_owner_as(
        guard,
        OwnerActor::Administrator(administrator_id),
        expected_epoch,
        controller,
    )
}

/// Filesystem authority is deliberately not a named browser administrator.
enum OwnerActor<'a> {
    Administrator(&'a AdminId),
    Offline,
}

/// Explicit local grant/takeover while no serve process owns this directory.
/// This never contacts a peer, stops a service, repairs state or retries a write.
/// Both locks fail immediately on contention and outlive the SQL commit.
pub(in crate::manage) fn set_owner_offline(
    directory: &Path,
    expected_epoch: Revision,
    controller: Option<&NodeId>,
) -> io::Result<Ownership> {
    let _author = super::lock(directory).map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            io::Error::new(error.kind(), "management directory is in use; stop manage serve (including managed proxy listeners) or other offline operations explicitly before changing its owner")
        } else {
            error
        }
    })?;
    let gate = super::update_lock(directory)?;
    set_owner_as(&gate, OwnerActor::Offline, expected_epoch, controller)
}

fn set_owner_as(
    guard: &UpdateGuard,
    actor: OwnerActor<'_>,
    expected_epoch: Revision,
    controller: Option<&NodeId>,
) -> io::Result<Ownership> {
    guard.transaction(|transaction| {
        let overview = read_node(transaction)?;
        let administrator = match actor {
            OwnerActor::Administrator(id) => {
                check_administrator(transaction, id)?;
                Some(id)
            }
            OwnerActor::Offline => None,
        };
        let before = read_ownership_in(transaction, &overview)?;
        if before.epoch != expected_epoch {
            return Err(ControlError::OwnerConflict.error());
        }
        if let Some(id) = controller {
            let active: Option<i64> = transaction
                .query_row("SELECT active FROM peers WHERE node_id=?1", [id], |row| {
                    row.get(0)
                })
                .optional()
                .map_err(|error| sqlite_error("cannot inspect selected controller", error))?;
            match active {
                Some(1) => {}
                Some(0) | None => return Err(ControlError::PeerNotAuthorized.error()),
                _ => return Err(data("controller state is malformed")),
            }
            if overview.node_id == *id {
                return Err(input("a node cannot control itself"));
            }
        }
        let epoch = before.epoch.next()?;
        transaction
            .execute(
                "INSERT INTO control_ownership(epoch, controller_node_id, administrator_id, recorded_at_ms)
             VALUES(?1,?2,?3,round(unixepoch('subsec')*1000))",
                params![epoch, controller, administrator],
            )
            .map_err(|error| sqlite_error("cannot save control ownership", error))?;
        super::prune_audit(transaction, "control_ownership")?;
        Ok(Ownership {
            controller_node_id: controller.cloned(),
            epoch,
        })
    })
}

pub(in crate::manage) fn remote_endpoints(
    directory: &Path,
    authorization: &RemoteAuthorization,
) -> io::Result<super::endpoints::State> {
    read_snapshot(directory, |connection| {
        let (node, _) = authorize_in(connection, authorization)?;
        super::endpoints::read_in(connection, &node.node_id)
    })
}

/// Sample bounded, nonblocking in-memory metadata while current DER/owner
/// authorization's read transaction remains alive. The callback must not await,
/// mutate SQLite, perform I/O or acquire the policy writer/update gate.
pub(in crate::manage) fn remote_authorized<T>(
    directory: &Path,
    authorization: &RemoteAuthorization,
    sample: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    read_snapshot(directory, |connection| {
        authorize_in(connection, authorization)?;
        sample()
    })
}

pub(super) fn read_ownership(connection: &Connection) -> io::Result<Ownership> {
    read_ownership_in(connection, &read_node(connection)?)
}

/// Reuse metadata from this same unchanged transaction while validating the
/// owner rows and peer binding. It is not authority for another snapshot.
pub(super) fn read_ownership_in(
    connection: &Connection,
    overview: &Overview,
) -> io::Result<Ownership> {
    let (owner, registered) = connection
        .query_row(
            "SELECT controller_node_id, epoch,
                    EXISTS(SELECT 1 FROM peers WHERE node_id=control_ownership.controller_node_id)
             FROM control_ownership
             ORDER BY epoch DESC LIMIT 1",
            [],
            |row| {
                Ok((
                    Ownership {
                        controller_node_id: row.get(0)?,
                        epoch: row.get(1)?,
                    },
                    row.get::<_, bool>(2)?,
                ))
            },
        )
        .map_err(|error| sqlite_error("cannot read control ownership", error))?;
    if let Some(id) = &owner.controller_node_id
        && (!registered || *id == overview.node_id)
    {
        return Err(data("control ownership has an invalid peer binding"));
    }
    Ok(owner)
}

/// Read local authority without requiring that the policy is locally owned.
pub(super) fn administrator_in(
    connection: &Connection,
    administrator: &AdminId,
) -> io::Result<(Overview, Ownership)> {
    check_administrator(connection, administrator)?;
    let node = read_node(connection)?;
    let owner = read_ownership_in(connection, &node)?;
    Ok((node, owner))
}

/// Recheck exact bytes, current permission/SAN and owner in this transaction.
/// Returned metadata may be reused before any writes in the same snapshot.
pub(super) fn authorize_in(
    connection: &Connection,
    authorization: &RemoteAuthorization,
) -> io::Result<(Overview, Ownership)> {
    let overview = read_node(connection)?;
    if !authorization.is_current(connection)? {
        return Err(ControlError::PeerNotAuthorized.error());
    }
    let owner = read_ownership_in(connection, &overview)?;
    if owner.controller_node_id.as_ref() != Some(&authorization.node_id) {
        return Err(ControlError::PeerNotAuthorized.error());
    }
    Ok((overview, owner))
}

pub(super) fn check_administrator(connection: &Connection, id: &AdminId) -> io::Result<()> {
    let exists: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM administrators WHERE id=?1)",
            [id],
            |row| row.get(0),
        )
        .map_err(|error| sqlite_error("cannot verify ownership administrator", error))?;
    if !exists {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "administrator is not authorized",
        ));
    }
    Ok(())
}

fn input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::Id;
    use crate::manage::store::{self, TestNode, update_lock};

    #[test]
    fn late_reply_is_stale_but_a_regression_since_request_start_blocks_the_target() -> io::Result<()>
    {
        use store::targets::{self, Position};
        let node = TestNode::new()?;
        let peer = node.enroll("controller.example")?;
        let directory = &node.directory;
        let initial = targets::configure(
            directory,
            &node.administrator,
            &peer.node_id,
            None,
            "https://controller.example",
            true,
            None,
        )?;
        let gate = update_lock(directory)?;
        let ahead = Position {
            epoch: Revision::new(2)?,
            policy_revision: Revision::new(6)?,
        };
        let late = Position {
            epoch: Revision::new(2)?,
            policy_revision: Revision::new(5)?,
        };
        targets::observe(&gate, &initial, None, ahead)?;
        let error = targets::observe(&gate, &initial, None, late).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        let latest = targets::authorize(directory, &peer.node_id, None, None)?;
        assert_eq!(latest.observed, Some(ahead));

        let error = targets::observe(&gate, &latest, None, late).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(targets::get(directory, &peer.node_id)?.rollback_detected);
        Ok(())
    }

    #[test]
    fn delegated_access_checks_actor_epoch_and_revision() -> io::Result<()> {
        use store::admission::{Assertion, Authority};

        let node = TestNode::new()?;
        let peer = node.enroll("controller.example")?;
        let epoch = set_owner(
            &update_lock(&node.directory)?,
            &node.administrator,
            Revision::INITIAL,
            Some(&peer.node_id),
        )?
        .epoch;
        let stale = node.assertion();
        let local = Authority::Local(node.administrator.clone());
        let remote = Authority::Remote(peer.clone());
        let stale_peer = Authority::Remote(RemoteAuthorization {
            authorization_revision: Revision::new(2)?,
            ..peer.clone()
        });
        for (authority, expected) in [
            (local, ControlError::ResourceManaged),
            (remote, ControlError::EpochConflict),
            (stale_peer, ControlError::PeerNotAuthorized),
        ] {
            let refusal = store::secrets::reveal(
                &node.directory,
                &authority,
                &stale,
                &Id::random()?,
                &Id::random()?,
                Revision::INITIAL,
            )
            .err()
            .unwrap();
            assert_eq!(
                refusal
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<ControlError>()),
                Some(&expected)
            );
        }
        let apply = |epoch, revision, accepting, can_resume| {
            let target = Assertion {
                node_id: node.id.clone(),
                epoch,
            };
            let writer = store::Writer {
                peer: Some(peer.clone()),
                target,
                administrator: node.administrator.clone(),
            };
            store::apply_policy(
                &update_lock(&node.directory)?,
                &writer,
                revision,
                store::admission::SetAdmission {
                    accepting,
                    can_resume,
                },
            )
        };
        assert!(apply(Revision::INITIAL, Revision::INITIAL, false, true).is_err());
        let paused = apply(epoch, Revision::INITIAL, false, true)?;
        let stale = apply(epoch, Revision::new(i64::MAX as u64)?, true, true)
            .err()
            .unwrap();
        assert_eq!(stale.kind(), io::ErrorKind::AlreadyExists);
        assert!(apply(epoch, paused.policy.revision(), true, false).is_err());
        assert!(!store::load_policy(&node.directory)?.accepting);
        let resumed = apply(epoch, paused.policy.revision(), true, true)?;
        let audit = serde_json::to_value(store::audit::list(
            &node.directory,
            &node.administrator,
            None,
            None,
        )?)?;
        let writes = audit["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| {
                row["source"] == "controller"
                    && row["actor_id"] == peer.node_id.as_str()
                    && row["actor_revision"] == "2"
                    && row["source_administrator_id"] == node.administrator.as_str()
            })
            .count();
        assert_eq!(writes, 2);
        set_owner(
            &update_lock(&node.directory)?,
            &node.administrator,
            epoch,
            None,
        )?;
        assert!(apply(epoch, resumed.policy.revision(), false, true).is_err());
        Ok(())
    }
}
