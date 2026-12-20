//! Caller-bound local user operations. IDs identify records, not capabilities;
//! every store snapshot rechecks the administrator or current machine key.

use super::*;
use crate::manage::{
    OperationId,
    changes::Input,
    store::operations::{self, Caller, Context, Operation},
};

pub(super) fn definition() -> OpenApiRouter<Arc<AppState>> {
    OpenApiRouter::new()
        .routes(routes!(list_user_operations, reserve_user_operation))
        .routes(routes!(user_operation_context))
        .routes(routes!(get_user_operation))
        .routes(routes!(execute_user_operation))
}

fn storage(error: io::Error) -> ApiError {
    if let Some(known) = error
        .get_ref()
        .and_then(|error| error.downcast_ref::<operations::Error>())
    {
        let status = match known {
            operations::Error::InvalidOperation => StatusCode::BAD_REQUEST,
            operations::Error::NotQueryable => StatusCode::NOT_FOUND,
            operations::Error::Conflict | operations::Error::Capacity => StatusCode::CONFLICT,
            operations::Error::Denied => StatusCode::FORBIDDEN,
        };
        return ApiError::new(status, known.code());
    }
    automation::storage_error(error)
}

/// Authentication middleware installs exactly one caller. The store checks
/// its current authority inside the snapshot that reads or writes the result.
impl axum::extract::FromRequestParts<Arc<AppState>> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let administrator = parts.extensions.remove::<AdminId>();
        let key = parts.extensions.remove::<automation::Key>();
        match (administrator, key) {
            (Some(id), None) => Ok(Self::Administrator(id)),
            (None, Some(key)) => Ok(Self::Automation(key)),
            _ => Err(ApiError::authentication_required()),
        }
    }
}

/// Read one local user-operation context snapshot
///
/// Requires an administrator session or a users:write key. Read node ID,
/// policy revision, ownership epoch and local authority together. Local
/// writes are blocked when local is false. Reserve and execute recheck the
/// caller, ownership and revision. Unknown query fields are rejected.
#[utoipa::path(
    get, path = "/api/v1/proxy/user-operations/context", tag = "User operations",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Current node, policy and ownership.", body = Context),
    )
)]
async fn user_operation_context(
    State(state): State<Arc<AppState>>,
    caller: Caller,
    _: NoQuery,
) -> Result<Json<Context>, ApiError> {
    let context = state
        .policy
        .read(move |directory| operations::context(directory, &caller))
        .await
        .map_err(storage)?;
    Ok(Json(context))
}

/// Reserve a local user operation identity
///
/// Requires an administrator session or a users:write key. The server checks
/// the node, local ownership, epoch and policy revision before assigning a
/// caller-bound ID. The reservation binds one validated user edit without
/// changing policy. Credentials are excluded. If the response is lost, inspect
/// history. Never guess the ID from the latest row or automatically resubmit.
#[utoipa::path(
    post, path = "/api/v1/proxy/user-operations", tag = "User operations",
    responses(
        (status = 201, description = "Reservation awaiting execution.", body = ref("#/components/schemas/OperationReserved")),
    )
)]
async fn reserve_user_operation(
    State(state): State<Arc<AppState>>,
    caller: Caller,
    body::Json(input): body::Json<Input<store::UserChange>>,
) -> Result<(StatusCode, Json<Operation>), ApiError> {
    let operation = state
        .policy
        .reserve_user_operation(caller, input)
        .await
        .map_err(storage)?;
    Ok((StatusCode::CREATED, Json(operation)))
}

/// Execute one matching reserved user operation
///
/// Requires an administrator session or a users:write key. Supply the same
/// change, revision, epoch and node used to reserve this ID. Each call checks
/// the current caller, node and binding. A matching terminal replay returns
/// history without changing policy. A new decision commits the change and its
/// saved record together, or records rejection. A publication failure can
/// follow a saved commit. After an error, timeout or disconnect, read this
/// exact ID. Do not automatically execute again.
#[utoipa::path(
    post, path = "/api/v1/proxy/user-operations/{id}/execute", tag = "User operations",
    responses(
        (status = 200, description = "Read result.state for saved or rejected. Saved alone does not confirm runtime application.", body = ref("#/components/schemas/OperationTerminal")),
    )
)]
async fn execute_user_operation(
    State(state): State<Arc<AppState>>,
    caller: Caller,
    ResourcePath(id): ResourcePath<OperationId>,
    body::Json(input): body::Json<Input<store::UserChange>>,
) -> Result<Json<Operation>, ApiError> {
    let operation = state
        .policy
        .execute_user_operation(caller, id, input)
        .await
        .map_err(storage)?;
    Ok(Json(operation))
}

/// Read an exact local user operation result
///
/// Requires an administrator session or a users:write key. The server checks
/// current authority and only returns this caller's retained record, even
/// after an ownership change. A rotated key retains the principal's history.
/// A missing, pruned or inaccessible ID returns operation_not_queryable and
/// does not justify a replacement write. No edit or secret is reconstructed.
#[utoipa::path(
    get, path = "/api/v1/proxy/user-operations/{id}", tag = "User operations",
    responses(
        (status = 200, description = "Exact retained reserved, saved or rejected record.", body = Operation),
    )
)]
async fn get_user_operation(
    State(state): State<Arc<AppState>>,
    caller: Caller,
    ResourcePath(id): ResourcePath<OperationId>,
) -> Result<Json<Operation>, ApiError> {
    let operation = state
        .policy
        .read(move |directory| operations::get(directory, &caller, &id))
        .await
        .map_err(storage)?;
    Ok(Json(operation))
}

/// Read this caller's local operation history
///
/// Requires an administrator session or a users:write key. Records are ordered
/// by descending sequence. Pass next_cursor unchanged as the exclusive before
/// bound. Invalid, unknown or duplicate query fields return invalid_pagination.
/// Retention includes reservations and is bounded to 256 records per caller
/// and 4096 per node. The latest record cannot identify a lost request.
#[utoipa::path(
    get, path = "/api/v1/proxy/user-operations", tag = "User operations",
    params(pagination::History),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES))),
    responses(
        (status = 200, description = "Retained records without the original payload or a policy snapshot.", body = operations::Page),
    )
)]
async fn list_user_operations(
    State(state): State<Arc<AppState>>,
    caller: Caller,
    uri: Uri,
) -> Result<Json<operations::Page>, ApiError> {
    let (before, limit) = pagination::history(&uri)?;
    let page = state
        .policy
        .read(move |directory| operations::list(directory, &caller, before, limit))
        .await
        .map_err(storage)?;
    Ok(Json(page))
}
