//! The dedicated witness binding, not proxy-owner authority. Uses the existing
//! mandatory-mTLS router, bounded coordinator and per-transaction peer checks.
//! There is no remote enrollment, retirement or takeover endpoint.

use super::*;
use crate::manage::{
    BindingId,
    witness::{Error, Transition},
};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    routing::{get, post},
};

pub(super) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/node/v1/witness/bindings/{binding}", get(inspect))
        .route("/node/v1/witness/reserve", post(reserve))
        .route("/node/v1/witness/confirm", post(confirm))
}

fn no_query(uri: &http::Uri) -> Result<(), ApiError> {
    if uri.query().is_some() {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid_query"));
    }
    Ok(())
}
fn error(error: io::Error) -> ApiError {
    if let Some(domain) = error.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
        let (status, code) = match domain {
            Error::Invalid => (StatusCode::BAD_REQUEST, "witness_invalid"),
            Error::Conflict => (StatusCode::CONFLICT, "witness_conflict"),
            Error::Denied => (StatusCode::FORBIDDEN, "witness_denied"),
            Error::Capacity => (StatusCode::CONFLICT, "witness_capacity"),
        };
        return ApiError::new(status, code);
    }
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        if error.kind() == io::ErrorKind::WouldBlock {
            "witness_busy"
        } else {
            "witness_unavailable"
        },
    )
}

async fn inspect(
    State(state): State<Arc<AppState>>,
    Extension(authorization): Extension<RemoteAuthorization>,
    path: Result<Path<BindingId>, axum::extract::rejection::PathRejection>,
    uri: http::Uri,
) -> Result<Response, ApiError> {
    no_query(&uri)?;
    let Path(binding) =
        path.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "witness_invalid"))?;
    let value = state
        .policy
        .witness_inspect(authorization, binding)
        .await
        .map_err(error)?;
    Ok(Json(value).into_response())
}

async fn reserve(
    State(state): State<Arc<AppState>>,
    Extension(authorization): Extension<RemoteAuthorization>,
    request: Request,
) -> Result<Response, ApiError> {
    transition(state, authorization, request, false).await
}
async fn confirm(
    State(state): State<Arc<AppState>>,
    Extension(authorization): Extension<RemoteAuthorization>,
    request: Request,
) -> Result<Response, ApiError> {
    transition(state, authorization, request, true).await
}

/// Cancellation before admission submits nothing. After admission the blocking
/// worker owns the directory author, writer slot and update gate through COMMIT;
/// a timeout may therefore have an unknown result, resolved by the exact tuple.
async fn transition(
    state: Arc<AppState>,
    authorization: RemoteAuthorization,
    request: Request,
    confirm: bool,
) -> Result<Response, ApiError> {
    no_query(request.uri())?;
    let input: Transition = control::request_json(request).await?;
    input.validate().map_err(error)?;
    let value = state
        .policy
        .witness_transition(authorization, input, confirm)
        .await
        .map_err(error)?;
    Ok(Json(value).into_response())
}
