//! A drain acts on one live listener. The original request can be inspected
//! until that runtime is replaced.

use super::*;
use crate::manage::{DrainRequestId, NodeId, RuntimeId, drain as model};

pub(super) const RUNTIME: Resource = Resource {
    name: "proxy_runtime",
    limit: 32 * 1024,
};
const RUNTIME_PATH: &str = "/node/v1/proxy/runtime";
pub(super) const DRAIN_PATH: &str = "/node/v1/proxy/runtime/drain";

pub(super) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(RUNTIME_PATH, get(status))
        .route(DRAIN_PATH, post(start))
        .route(
            "/node/v1/proxy/runtime/drains/{runtime_id}/{request_id}",
            get(status),
        )
}

async fn status(
    State(state): State<Arc<AppState>>,
    Extension(peer): Extension<RemoteAuthorization>,
    path: Result<
        Option<Path<(RuntimeId, DrainRequestId)>>,
        axum::extract::rejection::PathRejection,
    >,
    _: NoQuery,
) -> Result<Response, ApiError> {
    let exact = path
        .map_err(|_| bad("invalid_request"))?
        .map(|Path(ids)| ids);
    let value = state
        .policy
        .runtime_status(store::admission::Authority::Remote(peer), exact)
        .await
        .map_err(storage_error)?;
    reply(&state, value)
}

async fn start(
    State(state): State<Arc<AppState>>,
    Extension(peer): Extension<RemoteAuthorization>,
    _: NoQuery,
    request: axum::extract::Request,
) -> Result<Response, ApiError> {
    let input: Delegated<model::Request> = request_json(request).await?;
    if input.request.expected_node_id != state.node_id {
        return Err(ApiError::new(StatusCode::CONFLICT, "target_mismatch"));
    }
    // The coordinator rechecks this peer's current owner/DER, asserted epoch,
    // paused revision and actual runtime before the process-local transition.
    let value = state
        .policy
        .request_drain(input.source_administrator_id, Some(peer), input.request)
        .await
        .map_err(storage_error)?;
    Ok((StatusCode::ACCEPTED, reply(&state, value)?).into_response())
}

fn reply(state: &AppState, value: model::Status) -> Result<Response, ApiError> {
    if value.node_id != state.node_id {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "policy_unavailable",
        ));
    }
    RUNTIME.reply(&state.node_id, value)
}

impl Query<model::Status> {
    pub(in crate::manage) fn runtime() -> Self {
        Self::get(RUNTIME_PATH.into(), RUNTIME, model::Status::validate).observed(position)
    }

    pub(in crate::manage) fn drain_status(
        runtime_id: RuntimeId,
        request_id: DrainRequestId,
    ) -> Self {
        Self::get(
            format!("{RUNTIME_PATH}/drains/{runtime_id}/{request_id}"),
            RUNTIME,
            move |value, peer| {
                value.validate(peer)?;
                if !value.matches(&runtime_id, &request_id) {
                    return Err(invalid("runtime response differs from original request"));
                }
                Ok(())
            },
        )
        .observed(position)
    }
}

pub(super) fn position(
    value: &model::Status,
    local: &NodeId,
) -> io::Result<Option<store::targets::Position>> {
    client::observed_position(
        value.ownership.controller_node_id.as_ref(),
        value.ownership.epoch,
        value.saved_revision,
        local,
    )
}

pub(super) fn check(command: &Delegated<model::Request>, value: &model::Status) -> io::Result<()> {
    value.validate(&command.request.expected_node_id)?;
    if value.ownership.epoch != command.request.expected_epoch
        || value
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.request.as_ref())
            != Some(&command.request)
    {
        return Err(invalid(
            "runtime response differs from original drain intent",
        ));
    }
    Ok(())
}
