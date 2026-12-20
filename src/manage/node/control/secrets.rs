//! Current-generation disclosure to the authenticated policy owner. No command,
//! receipt or snapshot stores this response; cancellation discards plaintext.

use super::*;
use crate::access::{CredentialId, Revision};
use axum::extract::{Path, rejection::PathRejection};

pub(super) const SECRET: Resource = Resource {
    name: "proxy_credential_secret",
    limit: 2048,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct CredentialSecret {
    controller_epoch: Revision,
    pub(in crate::manage) credential: views::CredentialSecret,
}

pub(super) fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/node/v1/proxy/credentials/{id}/secret", post(reveal))
}

async fn reveal(
    State(state): State<Arc<AppState>>,
    Extension(peer): Extension<RemoteAuthorization>,
    path: Result<Path<CredentialId>, PathRejection>,
    _: NoQuery,
    request: axum::extract::Request,
) -> Result<Response, ApiError> {
    let Path(id) = path.map_err(|_| bad("invalid_proxy_secret"))?;
    let input: views::SecretRequest = request_json(request).await?;
    let controller_epoch = input.controller_epoch;
    let credential = state
        .policy
        .credential_secret(store::admission::Authority::Remote(peer), id, input)
        .await
        .map_err(storage_error)?;
    SECRET.reply(
        &state.node_id,
        CredentialSecret {
            controller_epoch,
            credential,
        },
    )
}

pub(super) fn check(
    id: &CredentialId,
    input: &views::SecretRequest,
    value: &CredentialSecret,
) -> io::Result<()> {
    let credential = &value.credential;
    if &credential.credential_id != id
        || credential.user_id != input.user_id
        || value.controller_epoch != input.controller_epoch
        || credential.verifier_revision != input.verifier_revision
        || !valid_secret(&credential.secret)
    {
        return Err(invalid(
            "proxy secret response changed its selected identity",
        ));
    }
    Ok(())
}
