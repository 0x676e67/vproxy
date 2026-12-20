//! Node-local browser settings only. No automation scope, peer authorization or
//! remote-control command grants permission to change this outbound authority.

use super::*;
use crate::manage::{
    notifications::{Change, Retry, View},
    store::notifications as storage,
};

pub(super) fn definition() -> OpenApiRouter<Arc<AppState>> {
    OpenApiRouter::new()
        .routes(routes!(webhook_status, configure_webhook))
        .routes(routes!(retry_webhook))
}

fn failure(error: io::Error) -> ApiError {
    if let Some(error) = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<storage::Error>())
    {
        let (status, code) = match error {
            storage::Error::Invalid => (StatusCode::BAD_REQUEST, "invalid_webhook"),
            storage::Error::Conflict => (StatusCode::CONFLICT, "webhook_changed"),
            storage::Error::Denied => (StatusCode::FORBIDDEN, "webhook_denied"),
        };
        return ApiError::new(status, code);
    }
    policy_error(error)
}

#[utoipa::path(
    get, path = "/api/v1/notifications/webhook", tag = "Notifications",
    summary = "Read the local webhook configuration and delivery status",
    description = "Accepts no query and starts no collection, network request or retry. The saved enabled flag describes configuration. Sending records admission and does not prove the receiver saw any bytes. URL, token, request digest and raw transport errors stay private.",
    extensions(("x-vproxy-max-query-bytes" = json!(0)), ("x-vproxy-max-response-bytes" = json!(32768))),
    responses(
        (status = 200, description = "Saved configuration and pending delivery without secrets.", body = View),
    )
)]
async fn webhook_status(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    _: NoQuery,
) -> Result<Json<View>, ApiError> {
    let view = state
        .policy
        .read(move |directory| storage::status(directory, &actor))
        .await
        .map_err(failure)?;
    Ok(Json(view))
}

#[utoipa::path(
    post, path = "/api/v1/notifications/webhook", tag = "Notifications",
    summary = "Configure local alert delivery",
    description = "Malformed IDs or revisions return 400 invalid_json. A query string returns 400 invalid_query. Invalid settings return 400 invalid_webhook. A caller without current permission receives 403 webhook_denied. Changes start at the current history watermark. Discarding a pending delivery requires discard_pending and cannot recall an admitted request. Only public HTTPS destinations are allowed. DNS is checked and pinned on each attempt. Automatic retries require receiver deduplication by observer_node_id and delivery_id. After a lost reply compare operation_id and the next revision with saved status. Never replay secrets. A later replacement can leave the previous result unknown.",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Status after saving. No test delivery occurs.", body = View),
        (status = 409, description = "webhook_changed means the saved node, revision, actor or request changed, or a pending delivery still requires explicit discard.", body = ErrorBody),
    )
)]
async fn configure_webhook(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    _: NoQuery,
    body::Json(input): body::Json<Change>,
) -> Result<Json<View>, ApiError> {
    let view = state
        .policy
        .store_write(move |gate| storage::change(gate, &actor, &input))
        .await
        .map_err(failure)?;
    Ok(Json(view))
}

#[utoipa::path(
    post, path = "/api/v1/notifications/webhook/retry", tag = "Notifications",
    summary = "Allow one more attempt for the retained webhook batch",
    description = "No query. Match the node, configuration revision, delivery ID and attempt count. Only unknown, rejected, deferred or destination_blocked batches can be retried. Confirm receiver deduplication and waiting policy first. A manual retry preserves the automatic attempt budget. After a lost reply inspect the retained batch or acceptance, never retry automatically.",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Status after admitting a retry. Receiver acceptance is separate.", body = View),
        (status = 409, description = "webhook_changed means the original delivery or configuration can no longer be retried as requested. Read the status again.", body = ErrorBody),
    )
)]
async fn retry_webhook(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    _: NoQuery,
    body::Json(input): body::Json<Retry>,
) -> Result<Json<View>, ApiError> {
    let view = state
        .policy
        .store_write(move |gate| storage::retry(gate, &actor, &input))
        .await
        .map_err(failure)?;
    Ok(Json(view))
}
