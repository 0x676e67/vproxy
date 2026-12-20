//! Session-only snapshot of this process's browser HTTPS certificate state.
//!
//! Reads never inspect the ACME cache, contact a CA, or trigger an attempt. The
//! supervisor owns the bounded in-memory view; manual TLS exposes only its mode.

use super::*;
use crate::manage::acme::View;

#[utoipa::path(
    get, path = "/api/v1/tls/acme", tag = "TLS",
    summary = "Read this process's browser HTTPS certificate state",
    description = "Reads memory without opening the cache, contacting a CA or triggering issuance. ACME reports the most recently activated normal certificate. Waiting includes its next scheduled attempt. Working and stopped omit that field. A staging certificate does not establish public trust. If issuance has yet to provide a usable browser identity, check local startup diagnostics.",
    extensions(("x-vproxy-max-query-bytes" = json!(0)), ("x-vproxy-max-response-bytes" = json!(2048))),
    responses(
        (status = 200, description = "Manual mode or the current ACME snapshot.", body = View),
        (status = 400, description = "invalid_query means this resource accepts no query string.", body = ErrorBody),
        (status = 503, description = "acme_status_unavailable means the snapshot cannot be read. No CA operation was triggered.", body = ErrorBody),
    )
)]
pub(super) async fn acme_status(
    State(state): State<Arc<AppState>>,
    _: NoQuery,
) -> Result<Json<View>, ApiError> {
    let view = match &state.acme {
        Some(handle) => handle.view().map_err(|_| unavailable())?,
        None => View::Manual,
    };
    Ok(Json(view))
}

fn unavailable() -> ApiError {
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "acme_status_unavailable")
}
