//! A drain identifies one process and one request. After cancellation the
//! status route can still read that exact request without resubmitting it.

use axum::extract::{Path, rejection::PathRejection};

use super::{
    scope::{Executor, Scope},
    *,
};
use crate::manage::{DrainRequestId, RuntimeId, drain, node::control::Query, store};

pub(super) fn definition() -> OpenApiRouter<Arc<AppState>> {
    OpenApiRouter::new()
        .routes(routes!(proxy_runtime))
        .routes(routes!(drain_proxy))
        .routes(routes!(get_proxy_drain))
}

#[derive(Deserialize, utoipa::IntoParams)]
struct Selection {
    runtime_id: RuntimeId,
    request_id: DrainRequestId,
}

/// Read the node's proxy runtime
///
/// Read ownership, saved admission, durable publication and listener status
/// together. An API-only node has no current runtime. Durable publication can
/// describe an earlier process.
#[utoipa::path(
    get, path = "/runtime", tag = "Maintenance",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Current admission and listener status.", body = drain::Status),
        (status = 503, description = "Runtime status unavailable.", body = ErrorBody),
    )
)]
async fn proxy_runtime(
    scope: Scope,
    Extension(actor): Extension<AdminId>,
    _: NoQuery,
) -> Result<Response, ApiError> {
    status(scope, actor, None).await
}

/// Read the original process drain
///
/// Both IDs must match the original request. Drain history belongs to the
/// original process. An unavailable record does not prove that the drain
/// was rejected and must not trigger an automatic replacement request.
#[utoipa::path(
    get, path = "/runtime/drains/{runtime_id}/{request_id}", tag = "Maintenance",
    params(Selection),
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "The original accepted drain.", body = drain::Status),
        (status = 404, description = "The original drain is unavailable.", body = ErrorBody),
    )
)]
async fn get_proxy_drain(
    scope: Scope,
    Extension(actor): Extension<AdminId>,
    path: Result<Path<Selection>, PathRejection>,
    _: NoQuery,
) -> Result<Response, ApiError> {
    let Path(Selection {
        runtime_id,
        request_id,
    }) = path.map_err(|_| invalid())?;
    status(scope, actor, Some((runtime_id, request_id))).await
}

async fn status(
    scope: Scope,
    actor: AdminId,
    exact: Option<(RuntimeId, DrainRequestId)>,
) -> Result<Response, ApiError> {
    scope
        .read(
            exact,
            async move |state, exact| {
                state
                    .policy
                    .runtime_status(store::admission::Authority::Local(actor), exact)
                    .await
                    .map_err(policy_error)
            },
            |exact| match exact {
                Some((runtime, request)) => Query::drain_status(runtime, request),
                None => Query::runtime(),
            },
        )
        .await
}

/// Accept one explicit drain of this runtime
///
/// Pause admission and confirm publication of that exact revision first.
/// The server checks the caller, node, ownership epoch, policy and runtime.
/// A registered target also requires its current registration revision.
/// Draining closes listeners while admitted drivers finish. Management stays
/// online. Restart explicitly to restore listeners. A lost reply leaves the
/// outcome unknown. Read the original runtime_id and request_id without
/// automatically posting again or assigning a new ID.
#[utoipa::path(
    post, path = "/runtime/drain", tag = "Maintenance",
    request_body = drain::Request,
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 202, description = "Accepted. Inspect the original request to confirm completion.", body = drain::Status,
            headers(("Location" = String, description = "Read this URL to check the original runtime and request, including after a disconnect."))),
        (status = 400, description = "Invalid drain request.", body = ErrorBody),
        (status = 409, description = "The runtime, admission, owner or revision changed.", body = ErrorBody),
    )
)]
async fn drain_proxy(
    scope: Scope,
    Extension(actor): Extension<AdminId>,
    request: Request,
) -> Result<Response, ApiError> {
    let (executor, input) = scope
        .command(request, |input: &drain::Request| &input.expected_node_id)
        .await?;
    let lookup = format!(
        "proxy/runtime/drains/{}/{}",
        input.runtime_id, input.request_id
    );
    let (location, value) = match executor {
        Executor::Local(policy) => (
            format!("/api/v1/{lookup}"),
            policy
                .request_drain(actor, None, input)
                .await
                .map_err(policy_error)?,
        ),
        Executor::Target { service, revision } => (
            format!("/api/v1/targets/{}/{lookup}", input.expected_node_id),
            service
                .drain_runtime(actor, revision, input)
                .await
                .map_err(targets::remote_error)?,
        ),
    };
    Ok((
        StatusCode::ACCEPTED,
        [(header::LOCATION, location)],
        Json(value),
    )
        .into_response())
}

fn invalid() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_request")
}
