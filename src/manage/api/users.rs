//! Administrator HTTP adapter for the shared policy and ownership service.
//!
//! Session middleware supplies the real administrator identity; neither JSON
//! nor the node transport can impersonate this actor. Passwords never enter
//! audit/logs; explicit current-generation reads are separate from mutations.

use super::*;
use crate::manage::store;

mod operations;

pub(super) fn definition() -> OpenApiRouter<Arc<AppState>> {
    operations::definition().routes(routes!(set_policy_owner))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = UserPolicyOwnerInput)]
pub(super) struct OwnerInput {
    expected_epoch: Revision,
    // Missing and explicit null must not mean the same thing: a missing field
    // cannot accidentally turn a partial update into an ownership revocation.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    controller_node_id: Option<NodeId>,
}

#[utoipa::path(
    put, path = "/api/v1/proxy/owner", tag = "Users",
    summary = "Change local policy ownership",
    description = "Supply the current ownership epoch and an enrolled controller ID. An explicit null takes local ownership. This does not enroll peers or revoke their trust. Read ownership after an uncertain response before deciding on another write.",
    responses(
        (status = 200, description = "Ownership after the accepted change.", body = store::Ownership),
    )
)]
async fn set_policy_owner(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    body::Json(input): body::Json<OwnerInput>,
) -> Result<Json<store::Ownership>, ApiError> {
    let owner = state
        .policy
        .set_owner(actor, input.expected_epoch, input.controller_node_id)
        .await
        .map_err(policy_error)?;
    Ok(Json(owner))
}
