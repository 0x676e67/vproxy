//! Local Session/CSRF service control. Desired settings, exact durable receipts
//! and current listener facts are separate projections; a saved flag is never
//! reported as proof that forwarding or an external connection succeeded.

use super::*;
use crate::access::revision::Counter;
use crate::manage::{
    ServiceRequestId,
    proxy::{self, service::Phase},
    store,
};
use axum::extract::{
    Path, Query,
    rejection::{PathRejection, QueryRejection},
};

const MAX_CHANGE_BYTES: usize = 10 * 1024;

pub(super) fn definition() -> OpenApiRouter<Arc<AppState>> {
    OpenApiRouter::new()
        .routes(routes!(proxy_service, configure_proxy_service))
        .routes(routes!(get_service_operation))
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
enum ServiceFailure {
    AddressInUse,
    AddressUnavailable,
    PermissionDenied,
    TimedOut,
    NotReady,
    ServiceFailed,
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ProxyServiceMode)]
enum Mode {
    Web,
    Startup,
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProxyServiceRuntime)]
struct Runtime {
    #[schema(required)]
    generation: Option<Counter>,
    #[schema(required)]
    configuration_revision: Option<Revision>,
    #[schema(inline)]
    state: Phase,
    #[schema(inline, required)]
    error: Option<ServiceFailure>,
    #[schema(schema_with = contract::items::<proxy::ListenerView, { proxy::MAX_LISTENERS }>)]
    listeners: Vec<proxy::ListenerView>,
}
impl From<proxy::service::View> for Runtime {
    fn from(value: proxy::service::View) -> Self {
        Self {
            generation: Some(Counter(value.generation)),
            configuration_revision: value.configuration_revision,
            state: value.phase,
            error: value.failure.map(|kind| match kind {
                io::ErrorKind::AddrInUse => ServiceFailure::AddressInUse,
                io::ErrorKind::AddrNotAvailable => ServiceFailure::AddressUnavailable,
                io::ErrorKind::PermissionDenied => ServiceFailure::PermissionDenied,
                io::ErrorKind::TimedOut => ServiceFailure::TimedOut,
                io::ErrorKind::WouldBlock => ServiceFailure::NotReady,
                _ => ServiceFailure::ServiceFailed,
            }),
            listeners: value.endpoints,
        }
    }
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProxyServiceStatus)]
struct Status {
    node_id: NodeId,
    #[schema(inline)]
    mode: Mode,
    saved: store::proxy_service::State,
    runtime: Runtime,
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProxyServiceReceipt)]
struct Receipt {
    node_id: NodeId,
    revision: Revision,
    request_id: ServiceRequestId,
    controller_epoch: Revision,
    enabled: bool,
    #[schema(inline)]
    state: store::proxy_service::Outcome,
}
fn receipt(node_id: &NodeId, value: store::proxy_service::Receipt) -> Receipt {
    Receipt {
        node_id: node_id.clone(),
        revision: value.state.revision,
        request_id: value.request_id,
        controller_epoch: value.owner_epoch,
        enabled: value.state.enabled,
        state: value.outcome,
    }
}

fn storage_error(error: io::Error) -> ApiError {
    if let Some(cause) = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<store::proxy_service::Error>())
    {
        use store::proxy_service::Error;
        return match cause {
            Error::RevisionConflict => {
                ApiError::new(StatusCode::CONFLICT, "service_configuration_changed")
            }
            Error::OperationConflict => {
                ApiError::new(StatusCode::CONFLICT, "service_operation_changed")
            }
            Error::Pending => ApiError::new(StatusCode::CONFLICT, "service_operation_pending"),
        };
    }
    if let Some(cause) = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<proxy::service::Error>())
    {
        use proxy::service::Error;
        return match cause {
            Error::Busy => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "service_busy"),
            _ => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "service_unavailable"),
        };
    }
    policy_error(error)
}

/// Read desired settings and current listeners
///
/// Only Web-managed services accept writes. A process generation is local to
/// one run. Its configuration revision can lag the saved, desired revision.
#[utoipa::path(
    get, path = "/api/v1/proxy/service", tag = "Service",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Saved state and runtime observation.", body = Status),
    )
)]
async fn proxy_service(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    _: NoQuery,
) -> Result<Json<Status>, ApiError> {
    let policy = &state.policy;
    let saved = policy
        .read(move |directory| store::proxy_service::read(directory, &actor))
        .await
        .map_err(storage_error)?;
    let mode = if policy.service().is_some() {
        Mode::Web
    } else {
        Mode::Startup
    };
    let runtime = if let Some(control) = policy.service() {
        control
            .snapshot()
            .map(Runtime::from)
            .map_err(storage_error)?
    } else {
        Runtime {
            generation: None,
            configuration_revision: None,
            state: if policy.is_running() {
                Phase::Running
            } else {
                Phase::Stopped
            },
            error: None,
            listeners: policy.startup_listeners(),
        }
    };
    Ok(Json(Status {
        node_id: state.node.node_id.clone(),
        mode,
        saved,
        runtime,
    }))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProxyServiceInput)]
struct Change {
    expected_node_id: NodeId,
    controller_epoch: Revision,
    expected_revision: Revision,
    request_id: ServiceRequestId,
    enabled: bool,
    configuration: proxy::settings::Configuration,
}
#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProxyServiceSubmission)]
struct Submission {
    operation: Receipt,
    runtime: Runtime,
}

/// Save the desired service configuration
///
/// Requires local ownership, the current controller epoch and the expected
/// configuration revision. Listeners drain before replacement. TLS listeners
/// use the normal node identity. A timeout does not cancel admitted work.
/// After response loss query the original request ID at expected_revision + 1
/// and the same controller epoch. Never automatically submit a replacement.
/// Restart interrupts pending receipts and restores desired state separately.
/// A malformed ID or revision returns 400 invalid_json. An expected revision
/// with no representable successor returns 400 invalid_revision.
#[utoipa::path(
    put, path = "/api/v1/proxy/service", tag = "Service",
    extensions(("x-vproxy-max-body-bytes" = json!(MAX_CHANGE_BYTES)), ("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 202, description = "Inspect the operation state. Acceptance alone does not confirm application.", body = Submission),
    )
)]
async fn configure_proxy_service(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    _: NoQuery,
    body::Json(input): body::Json<Change, MAX_CHANGE_BYTES>,
) -> Result<(StatusCode, Json<Submission>), ApiError> {
    if input.expected_node_id != state.node.node_id {
        return Err(ApiError::new(StatusCode::CONFLICT, "target_mismatch"));
    }
    let assertion = store::admission::Assertion {
        node_id: input.expected_node_id,
        epoch: input.controller_epoch,
    };
    let revision = input
        .expected_revision
        .next()
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_revision"))?;
    let request = store::proxy_service::Request::new(
        assertion,
        revision,
        input.request_id,
        input.enabled,
        input.configuration,
    )
    .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_service_configuration"))?;
    let control = state
        .policy
        .service()
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "service_startup_managed"))?;
    let submission = control
        .configure(actor, request)
        .await
        .map_err(storage_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(Submission {
            operation: receipt(&state.node.node_id, submission.operation),
            runtime: submission.runtime.into(),
        }),
    ))
}

#[derive(Deserialize, utoipa::IntoParams)]
struct Original {
    revision: Revision,
    request_id: ServiceRequestId,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct ExactQuery {
    controller_epoch: Revision,
}

/// Read an original service receipt
///
/// The administrator, owner epoch, revision and request ID must still match.
/// Only the last 256 receipts are retained. Missing or denied results do not
/// rule out a previous change. This read never resumes interrupted work.
/// A malformed path returns 400 invalid_request. An invalid or missing
/// controller_epoch returns 400 invalid_query.
#[utoipa::path(
    get, path = "/api/v1/proxy/service/operations/{revision}/{request_id}", tag = "Service",
    params(Original, ExactQuery),
    responses(
        (status = 200, description = "Original receipt. This does not test connectivity.", body = Receipt),
    )
)]
async fn get_service_operation(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    path: Result<Path<Original>, PathRejection>,
    query: Result<Query<ExactQuery>, QueryRejection>,
) -> Result<Json<Receipt>, ApiError> {
    let Path(Original {
        revision,
        request_id,
    }) = path.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request"))?;
    let Query(query) =
        query.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_query"))?;
    let assertion = store::admission::Assertion {
        node_id: state.node.node_id.clone(),
        epoch: query.controller_epoch,
    };
    let original = state
        .policy
        .read(move |directory| {
            store::proxy_service::exact(directory, &actor, &assertion, revision, &request_id)
        })
        .await
        .map_err(storage_error)?;
    Ok(Json(receipt(&state.node.node_id, original)))
}
