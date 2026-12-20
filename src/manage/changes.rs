//! Direct proxy edits shared by local sessions and authenticated nodes.
//! A writer carries the caller and the ownership assertion into the same
//! transaction as the edit. Only the selected edit can supply its reply.

use crate::manage::{ListenerId, NodeId, contract};
use serde::{Deserialize, Serialize};

use super::{store, views};
use crate::access::{
    Revision,
    presets::{PoolPreset, UserPreset},
};
use store::{CredentialChange, UserChange};

/// The caller selects the permitted command set. Direct sessions and node
/// requests carry an Edit. A reserved user operation only accepts UserChange.
#[derive(Clone, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
pub(super) struct Input<T = Edit> {
    pub(super) expected_node_id: NodeId,
    pub(super) expected_epoch: Revision,
    pub(super) expected_revision: Revision,
    #[serde(deserialize_with = "views::object")]
    #[schema(schema_with = contract::reference::<T>)]
    pub(super) change: T,
}

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
#[schema(as = ProxyEdit)]
pub(super) enum Edit {
    User(#[serde(deserialize_with = "views::object")] UserChange),
    Credential(#[serde(deserialize_with = "views::object")] CredentialChange),
    Routing(#[serde(deserialize_with = "views::object")] store::RoutingMutation),
    UserPresets(#[serde(deserialize_with = "views::object")] UserPreset),
    PoolPreset(#[serde(deserialize_with = "views::object")] PoolPreset),
    Admission { accepting: bool },
    Endpoint(#[serde(deserialize_with = "views::object")] store::endpoints::Change),
}

impl Input {
    /// Only policy edits are ordered against the controller's observed policy.
    /// An endpoint's expected revision belongs to its settings catalog.
    pub(super) fn expected_policy_revision(&self) -> Option<Revision> {
        (!matches!(self.change, Edit::Endpoint(_))).then_some(self.expected_revision)
    }
}

/// Endpoint declarations are metadata and do not publish an access policy.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProxyChangeResult)]
pub(super) struct Saved {
    pub(super) controller_epoch: Revision,
    pub(super) revision: Revision,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    pub(super) applied: Option<bool>,
    pub(super) result: Updated,
}

#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
#[schema(as = ProxyUpdate)]
pub(super) enum Updated {
    Identity(views::IdentityUpdate),
    Routing(views::Entity),
    UserPresets(UserPreset),
    PoolPreset(PoolPreset),
    Admission { accepting: bool },
    Endpoint { listener_id: ListenerId },
}
