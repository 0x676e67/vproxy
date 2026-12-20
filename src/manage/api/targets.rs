//! Browser adapter for locally configured mTLS targets and direct changes.
//! Session and CSRF identity are shared with local policy administration; a
//! remote actor, endpoint or certificate cannot be supplied in change JSON.

use utoipa::openapi::{
    extensions::ExtensionsBuilder,
    schema::{ObjectBuilder, Type},
};

use super::*;
use crate::manage::{
    contract, controller,
    node::control,
    store::{self, targets as storage},
};

const PAGE_SIZE: u32 = 25;
const MAX_FILTER_BYTES: usize = 256;

pub(super) fn definition() -> OpenApiRouter<Arc<AppState>> {
    OpenApiRouter::new()
        .routes(routes!(list_targets, register_target))
        .routes(routes!(get_target, configure_target))
        .routes(routes!(set_target_state))
}

pub(super) fn service(state: &AppState) -> Result<Arc<controller::Service>, ApiError> {
    state
        .controller
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "node_control_unavailable"))
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TargetPage)]
struct Page {
    #[schema(schema_with = contract::items::<storage::Target, { PAGE_SIZE as usize }>)]
    items: Vec<storage::Target>,
    #[schema(required)]
    next_cursor: Option<NodeId>,
    controller_available: bool,
}

fn filter_schema() -> ObjectBuilder {
    ObjectBuilder::new()
        .schema_type(Type::String)
        .max_length(Some(MAX_FILTER_BYTES))
        .pattern(Some(r"^[^\u0000-\u001f\u007f-\u009f]*$"))
        .extensions(Some(
            ExtensionsBuilder::new()
                .add("x-vproxy-utf8-max-bytes", MAX_FILTER_BYTES)
                .build(),
        ))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct ListQuery {
    after: Option<NodeId>,
    #[param(schema_with = pagination::limit_schema::<PAGE_SIZE, PAGE_SIZE>)]
    limit: Option<String>,
    #[param(default = false)]
    include_retired: Option<bool>,
    #[param(schema_with = filter_schema)]
    q: Option<String>,
}

/// List locally registered targets
///
/// Search registered names, origins, display IPs and node IDs with a literal
/// q. Outer whitespace is trimmed. Matching ignores ASCII case except for
/// node IDs and accepts equivalent numeric IPs. Malformed percent escapes,
/// invalid UTF-8 and duplicate or unknown fields fail. Keep q and
/// include_retired unchanged between pages. No remote lookup occurs.
#[utoipa::path(
    get, path = "/api/v1/targets", tag = "Targets",
    params(ListQuery),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES))),
    responses(
        (status = 200, description = "Local registrations and controller availability.", body = Page),
    )
)]
async fn list_targets(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<Page>, ApiError> {
    let invalid = || ApiError::new(StatusCode::BAD_REQUEST, "invalid_pagination");
    let input: ListQuery =
        pagination::search_parameters(uri.query().unwrap_or_default()).ok_or_else(invalid)?;
    if input
        .q
        .as_ref()
        .is_some_and(|q| q.len() > MAX_FILTER_BYTES || q.chars().any(char::is_control))
    {
        return Err(invalid());
    }
    let limit =
        pagination::limit(input.limit.as_deref(), PAGE_SIZE, PAGE_SIZE).ok_or_else(invalid)?;
    let page = state
        .policy
        .read(move |dir| {
            storage::list(
                dir,
                store::PageRequest {
                    after: input.after,
                    limit,
                },
                input.include_retired.unwrap_or(false),
                input.q.as_deref().unwrap_or("").trim(),
            )
        })
        .await
        .map_err(policy_error)?;
    Ok(Json(Page {
        items: page.items,
        next_cursor: page.next_cursor,
        controller_available: state.controller.is_some(),
    }))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TargetRegisterInput, description = "New enrollment is not performed here. Omitted server_ip stores null for a new registration; null explicitly clears the display metadata.")]
struct RegisterInput {
    node_id: NodeId,
    #[schema(schema_with = contract::target_origin)]
    origin: String,
    active: bool,
    #[serde(default, deserialize_with = "server_ip_update")]
    #[schema(schema_with = contract::target_server_ip)]
    server_ip: Option<Option<std::net::IpAddr>>,
}

/// Omission preserves the saved display address. Explicit null clears it.
/// Validation is deliberately unrelated to origin, TLS and node authorization.
fn server_ip_update<'de, D>(deserializer: D) -> Result<Option<Option<std::net::IpAddr>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)?
        .map(|value| {
            storage::parse_server_ip(&value)
                .map_err(|_| serde::de::Error::custom("invalid server IP"))
        })
        .transpose()
        .map(Some)
}

/// Register an already enrolled target
///
/// Select an active peer with a current certificate other than this node.
/// Registration leaves ownership and certificates unchanged and does not
/// test connectivity.
#[utoipa::path(
    post, path = "/api/v1/targets", tag = "Targets",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 201, description = "Created registration.", body = storage::Target),
    )
)]
async fn register_target(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    _: NoQuery,
    body::Json(input): body::Json<RegisterInput>,
) -> Result<(StatusCode, Json<storage::Target>), ApiError> {
    let target = state
        .policy
        .metadata_write(move |dir| {
            storage::configure(
                dir,
                &actor,
                &input.node_id,
                None,
                &input.origin,
                input.active,
                input.server_ip,
            )
        })
        .await
        .map_err(policy_error)?;
    Ok((StatusCode::CREATED, Json(target)))
}

/// Read one local target registration
///
/// The controller uses the observed epoch and policy revision to check for
/// remote rollback. This read does not contact the target.
#[utoipa::path(
    get, path = "/api/v1/targets/{id}", tag = "Targets",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Stored registration.", body = storage::Target),
    )
)]
async fn get_target(
    State(state): State<Arc<AppState>>,
    _: NoQuery,
    ResourcePath(id): ResourcePath<NodeId>,
) -> Result<Json<storage::Target>, ApiError> {
    let target = state
        .policy
        .read(move |dir| storage::get(dir, &id))
        .await
        .map_err(policy_error)?;
    Ok(Json(target))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TargetConfigureInput, description = "Omitting server_ip preserves the saved display value; null clears it. Target revision CAS is separate from remote policy CAS.")]
struct ConfigureInput {
    expected_revision: Revision,
    #[schema(schema_with = contract::target_origin)]
    origin: String,
    active: bool,
    #[serde(default, deserialize_with = "server_ip_update")]
    #[schema(schema_with = contract::target_server_ip)]
    server_ip: Option<Option<std::net::IpAddr>>,
}

/// Change a target registration
///
/// Supply the current local registration revision. The remote policy and
/// certificate grant are unchanged.
#[utoipa::path(
    put, path = "/api/v1/targets/{id}", tag = "Targets",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Updated registration.", body = storage::Target),
    )
)]
async fn configure_target(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    _: NoQuery,
    ResourcePath(id): ResourcePath<NodeId>,
    body::Json(input): body::Json<ConfigureInput>,
) -> Result<Json<storage::Target>, ApiError> {
    let target = state
        .policy
        .metadata_write(move |dir| {
            storage::configure(
                dir,
                &actor,
                &id,
                Some(input.expected_revision),
                &input.origin,
                input.active,
                input.server_ip,
            )
        })
        .await
        .map_err(policy_error)?;
    Ok(Json(target))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TargetStateInput)]
struct StateInput {
    expected_revision: Revision,
    state: storage::State,
}

/// Activate, pause or retire a registration
///
/// Supply the current registration revision. Pause and retire block new
/// calls. Retirement also hides the entry from default listings. Existing
/// calls, observations and certificate grants remain unchanged.
#[utoipa::path(
    post, path = "/api/v1/targets/{id}/state", tag = "Targets",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Registration with the new state.", body = storage::Target),
    )
)]
async fn set_target_state(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    _: NoQuery,
    ResourcePath(id): ResourcePath<NodeId>,
    body::Json(input): body::Json<StateInput>,
) -> Result<Json<storage::Target>, ApiError> {
    state
        .policy
        .metadata_write(move |dir| {
            storage::set_state(dir, &actor, &id, input.expected_revision, input.state)
        })
        .await
        .map(Json)
        .map_err(policy_error)
}

pub(super) fn remote_error(error: io::Error) -> ApiError {
    use io::ErrorKind;

    if let Some(cause) = error.get_ref() {
        if let Some(remote) = cause.downcast_ref::<control::RemoteError>() {
            // Only recognized node errors describe a browser request. A peer's
            // authentication failure cannot invalidate the browser session.
            let status = match (remote.status, remote.code) {
                (_, "node_request_rejected") => StatusCode::BAD_GATEWAY,
                (400, _) => StatusCode::BAD_REQUEST,
                (403, _) => StatusCode::FORBIDDEN,
                (404, "resource_not_found") => StatusCode::NOT_FOUND,
                (409, _) => StatusCode::CONFLICT,
                (503, _) => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::BAD_GATEWAY,
            };
            return ApiError::new(status, remote.code);
        }
        if cause.is::<control::OutcomeUnknown>() {
            return ApiError::new(StatusCode::BAD_GATEWAY, "node_change_unknown");
        }
        // A socket permission error says nothing about the target's policy.
        if cause.is::<control::TransportError>() && error.kind() != ErrorKind::TimedOut {
            return ApiError::new(StatusCode::BAD_GATEWAY, "node_unavailable");
        }
    }
    match error.kind() {
        ErrorKind::TimedOut => ApiError::new(StatusCode::GATEWAY_TIMEOUT, "node_timeout"),
        ErrorKind::WouldBlock => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "node_busy"),
        ErrorKind::PermissionDenied => ApiError::new(StatusCode::FORBIDDEN, "node_control_denied"),
        ErrorKind::NotFound => ApiError::new(StatusCode::NOT_FOUND, "resource_not_found"),
        ErrorKind::AlreadyExists => ApiError::new(StatusCode::CONFLICT, "target_changed"),
        ErrorKind::InvalidInput => ApiError::new(StatusCode::BAD_REQUEST, "invalid_policy"),
        _ => ApiError::new(StatusCode::BAD_GATEWAY, "node_unavailable"),
    }
}
