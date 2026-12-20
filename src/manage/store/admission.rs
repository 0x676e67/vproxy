//! Durable node-wide proxy admission, sharing the access-policy revision and
//! publication boundary. This is not permission to terminate admitted flows.

use crate::access::Revision;
use crate::manage::{AdminId, NodeId};
use std::{io, path::Path};

use rusqlite::Connection;

use super::{
    Overview, Ownership, RemoteAuthorization, control,
    policy::{self, Edit, PolicyEdit, Recorded},
    sqlite_error,
};

/// The selected node and ownership epoch. Authentication is independent of
/// the caller's assertion.
#[derive(Clone)]
pub(in crate::manage) struct Assertion {
    pub(in crate::manage) node_id: NodeId,
    pub(in crate::manage) epoch: Revision,
}

/// One coherent durable observation. Applied is historical publication of the
/// policy, not this process's readiness or evidence that its flows have drained.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::manage) struct Snapshot {
    pub(in crate::manage) node_id: NodeId,
    pub(in crate::manage) ownership: Ownership,
    pub(in crate::manage) saved_revision: Revision,
    pub(in crate::manage) durable_applied_revision: Option<Revision>,
    pub(in crate::manage) accepting: bool,
}

/// A local administrator can inspect a delegated node. Only the current
/// controller can act on it. Both checks use the same snapshot as the policy.
pub(in crate::manage) enum Authority {
    Local(AdminId),
    Remote(RemoteAuthorization),
}

impl Authority {
    /// Status without a target allows local inspection of a delegated node.
    /// A selected target also requires current ownership and the exact epoch.
    pub(super) fn authorize_in(
        &self,
        connection: &Connection,
        target: Option<&Assertion>,
    ) -> io::Result<(Overview, Ownership)> {
        match self {
            Self::Local(administrator) => {
                let (node, owner) = control::administrator_in(connection, administrator)?;
                if let Some(target) = target {
                    target.check_local(&node, &owner)?;
                }
                Ok((node, owner))
            }
            Self::Remote(peer) => {
                let (node, owner) = control::authorize_in(connection, peer)?;
                if let Some(target) = target {
                    target.check(&node, &owner)?;
                }
                Ok((node, owner))
            }
        }
    }

    pub(in crate::manage) fn snapshot(
        &self,
        directory: &Path,
        target: Option<&Assertion>,
    ) -> io::Result<Snapshot> {
        super::read_snapshot(directory, |connection| {
            let (node, ownership) = self.authorize_in(connection, target)?;
            let state = policy::read_state(connection)?;
            Ok(Snapshot {
                node_id: node.node_id,
                ownership,
                saved_revision: state.revision,
                durable_applied_revision: state.applied_revision,
                accepting: state.accepting,
            })
        })
    }
}

impl Assertion {
    pub(super) fn check(&self, overview: &Overview, owner: &Ownership) -> io::Result<()> {
        if self.node_id != overview.node_id {
            return Err(super::ControlError::TargetMismatch.error());
        }
        if self.epoch != owner.epoch {
            return Err(super::ControlError::EpochConflict.error());
        }
        Ok(())
    }

    pub(super) fn check_local(&self, overview: &Overview, owner: &Ownership) -> io::Result<()> {
        if owner.controller_node_id.is_some() {
            return Err(super::ControlError::ResourceManaged.error());
        }
        self.check(overview, owner)
    }
}

pub(in crate::manage) struct SetAdmission {
    pub(in crate::manage) accepting: bool,
    pub(in crate::manage) can_resume: bool,
}

impl PolicyEdit for SetAdmission {
    type Output = bool;

    fn apply(self, edit: Edit<'_>) -> io::Result<Recorded<Self::Output>> {
        if self.accepting && !self.can_resume {
            return Err(crate::manage::drain::Error::RestartRequired.error());
        }
        edit.connection
            .execute(
                "UPDATE proxy_policy_state SET accepting=?1 WHERE singleton=1",
                [self.accepting],
            )
            .map_err(|error| sqlite_error("cannot save proxy admission state", error))?;
        let action = if self.accepting {
            "resume_admission"
        } else {
            "pause_admission"
        };
        Ok(edit.record(action, None)?.with(self.accepting))
    }
}
