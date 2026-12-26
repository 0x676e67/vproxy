//! Only an authenticated browser may request disclosure of a specific generation.
//! Both destinations require the session administrator, even for this read.

use super::{
    catalog::Resource,
    scope::{Executor, Scope},
    *,
};
use crate::access::CredentialId;
use crate::manage::{
    store::{admission::Authority, audit},
    views::{CredentialSecret, SecretRequest},
};

/// Read a saved proxy password
///
/// This explicit session request checks the administrator, selected node,
/// ownership epoch, user and current credential generation. A registered
/// target also requires its registration revision and a live connection.
/// Revoked credentials and deleted users cannot reveal passwords. Missing
/// encrypted copies return credential_secret_not_saved. This read never
/// generates, rotates or reconstructs a password. A database backup alone
/// cannot recover the separately protected decryption key.
/// A successful read records the selected generation and authenticated
/// authority before disclosure. A failed audit write withholds the password.
#[utoipa::path(
    post, path = "/credentials/{resource}/secret", tag = "Users",
    request_body = SecretRequest,
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "The current saved credential generation.", body = CredentialSecret),
    )
)]
pub(super) async fn read_proxy_password(
    State(state): State<Arc<AppState>>,
    scope: Scope,
    Extension(actor): Extension<AdminId>,
    ResourcePath(path): ResourcePath<Resource<CredentialId>>,
    request: Request,
) -> Result<Json<CredentialSecret>, ApiError> {
    let credential = path.resource;
    let (executor, input) = scope
        .command(request, |input: &SecretRequest| &input.expected_node_id)
        .await?;
    let secret = match executor {
        Executor::Local(policy) => policy
            .credential_secret(Authority::Local(actor), credential, input)
            .await
            .map_err(policy_error)?,
        Executor::Target { service, revision } => {
            let target = input.expected_node_id.clone();
            let secret = service
                .credential_secret(actor.clone(), revision, credential, input)
                .await
                .map_err(targets::remote_error)?;
            let id = secret.credential_id.clone();
            let generation = secret.verifier_revision;
            state
                .policy
                .store_write(move |gate| {
                    audit::target_disclosure(gate, &actor, &target, &id, generation)
                })
                .await
                .map_err(policy_error)?;
            secret
        }
    };
    Ok(Json(secret))
}
