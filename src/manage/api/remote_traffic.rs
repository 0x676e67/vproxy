//! Browser access to fixed remote traffic scopes. Cached node facts retain
//! their source and age; unavailable fine-grained reads never become local or
//! fabricated zero data. Only the controller selects the enrolled TLS origin.

use super::*;
use crate::manage::{
    contract,
    node::control,
    remote_traffic,
    store::{
        remote_traffic as cache,
        traffic::{self as durable, Scope},
    },
};

#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Envelope<T> {
    source: Source,
    // Flattened traffic models inline as allOf and lose null when inferred as Option<T>.
    #[schema(schema_with = contract::optional::<T>, required)]
    data: Option<T>,
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
enum RemoteTrafficState {
    Ready,
    Pending,
    Paused,
    Stale,
    NotAuthorized,
    ContinuityError,
    Unsupported,
    Unavailable,
}

impl From<cache::Failure> for RemoteTrafficState {
    fn from(failure: cache::Failure) -> Self {
        match failure {
            cache::Failure::Unavailable => Self::Unavailable,
            cache::Failure::Unsupported => Self::Unsupported,
            cache::Failure::NotAuthorized => Self::NotAuthorized,
            cache::Failure::Continuity => Self::ContinuityError,
        }
    }
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = RemoteTrafficSource)]
struct Source {
    origin_node_id: NodeId,
    cached: bool,
    collector_available: bool,
    state: RemoteTrafficState,
    #[schema(schema_with = contract::observation_time, required)]
    last_success_at_unix_ms: Option<u64>,
    #[schema(schema_with = contract::observation_age, required)]
    age_millis: Option<u64>,
    target_revision: Revision,
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "remote_traffic_unavailable",
    )
}

fn failure(error: io::Error) -> ApiError {
    // OS/filesystem/transport failures are not evidence that a remote entity
    // is absent or that the child rejected its controller's authorization.
    if error.raw_os_error().is_some()
        || error
            .get_ref()
            .is_some_and(|source| source.is::<control::TransportError>())
    {
        return unavailable();
    }
    if let Some(error) = error
        .get_ref()
        .and_then(|error| error.downcast_ref::<control::RemoteError>())
        && error.code == "resource_not_found"
    {
        return ApiError::new(StatusCode::NOT_FOUND, "resource_not_found");
    }
    if error.kind() == io::ErrorKind::NotFound {
        return ApiError::new(StatusCode::NOT_FOUND, "resource_not_found");
    }
    let code = match remote_traffic::classify(&error) {
        cache::Failure::Unsupported => "remote_traffic_unsupported",
        cache::Failure::NotAuthorized => "remote_traffic_not_authorized",
        cache::Failure::Unavailable | cache::Failure::Continuity => "remote_traffic_unavailable",
    };
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, code)
}

fn cached_view(
    current: cache::BrowserRead,
    available: bool,
    observed: Option<u64>,
) -> (Source, Option<durable::NodeSnapshot>) {
    let captured = current.cache.source.last_success_at;
    let age = observed
        .zip(captured)
        .and_then(|(now, then)| now.checked_sub(then));
    let state = if current.cache.source.quarantined || current.target.rollback_detected {
        RemoteTrafficState::ContinuityError
    } else if !current.target.state.is_active() {
        RemoteTrafficState::Paused
    } else if !current.peer_active {
        RemoteTrafficState::NotAuthorized
    } else if current.cache.source.target_revision != Some(current.target.revision)
        || current
            .cache
            .source
            .authorization_revision
            .is_some_and(|revision| revision != current.authorization_revision)
    {
        if current.cache.snapshot.is_some() {
            RemoteTrafficState::Stale
        } else {
            RemoteTrafficState::Pending
        }
    } else if let Some(error) = current.cache.source.error {
        error.into()
    } else if current.cache.snapshot.is_none() {
        RemoteTrafficState::Pending
    } else if !available || age.is_none_or(|age| age > cache::FRESH_MILLIS) {
        RemoteTrafficState::Stale
    } else {
        RemoteTrafficState::Ready
    };
    (
        Source {
            origin_node_id: current.target.peer_id,
            cached: true,
            collector_available: available,
            state,
            last_success_at_unix_ms: captured,
            age_millis: age,
            target_revision: current.target.revision,
        },
        current.cache.snapshot,
    )
}

/// Node traffic comes from the last authenticated snapshot. Finer scopes
/// require a direct read, so a failed peer cannot produce synthetic zeroes.
async fn read<T>(
    state: &AppState,
    peer: NodeId,
    scope: &Scope,
    request: impl FnOnce() -> control::Query<T>,
    project: impl FnOnce(durable::NodeSnapshot) -> T,
) -> Result<(Source, Option<T>), ApiError> {
    if matches!(scope, Scope::Node) {
        let current = state
            .policy
            .read(move |directory| cache::browser_read(directory, &peer))
            .await
            .map_err(failure)?;
        let (source, snapshot) = cached_view(
            current,
            state.controller.is_some(),
            super::super::traffic::now(),
        );
        return Ok((source, snapshot.map(project)));
    }

    let controller = state.controller.as_ref().ok_or_else(unavailable)?;
    let (revision, reply) = controller
        .remote_with_revision(peer.clone(), request())
        .await
        .map_err(failure)?;
    let observed = super::super::traffic::now();
    Ok((
        Source {
            origin_node_id: peer,
            cached: false,
            collector_available: true,
            state: RemoteTrafficState::Ready,
            last_success_at_unix_ms: observed,
            age_millis: observed.map(|_| 0),
            target_revision: revision,
        },
        Some(reply),
    ))
}

/// Read one target's durable traffic totals
///
/// The path ID selects a target. The query id selects a resource on that
/// target. Node totals can come from a cached snapshot. Check the source
/// state and age. Null data means unavailable. Other scopes need a live
/// authorized connection to the target.
#[utoipa::path(
    get, path = "/api/v1/targets/{id}/proxy/traffic", tag = "Traffic observations",
    params(traffic::TotalsQuery),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES)), ("x-vproxy-max-response-bytes" = json!(traffic::MAX_RESPONSE_BYTES))),
    responses(
        (status = 200, description = "Source status and optional durable totals without inferred live counters.", body = Envelope<traffic::TotalsView>),
    )
)]
pub(super) async fn remote_traffic_totals(
    State(state): State<Arc<AppState>>,
    ResourcePath(peer): ResourcePath<NodeId>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let (scope, protocol) = traffic::totals_query(&uri)?;
    let (source, totals) = read(
        &state,
        peer,
        &scope,
        || control::Query::traffic_totals(scope.clone()),
        |snapshot| durable::Totals {
            status: snapshot.status,
            values: snapshot.totals,
        },
    )
    .await?;
    response(
        source,
        totals
            .as_ref()
            .map(|totals| traffic::totals_view(&scope, protocol, totals, None, None)),
    )
}

/// Read one target's retained durable traffic buckets
///
/// The path ID selects a target. For cached node history, display the source
/// state, age and retention flags. User and pool history require a query id
/// and a live authorized connection. Credential history is unavailable.
#[utoipa::path(
    get, path = "/api/v1/targets/{id}/proxy/traffic/buckets", tag = "Traffic observations",
    params(traffic::BucketsQuery),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES)), ("x-vproxy-max-response-bytes" = json!(traffic::MAX_RESPONSE_BYTES))),
    responses(
        (status = 200, description = "Source status and optional retained data.", body = Envelope<traffic::BucketsView>),
    )
)]
pub(super) async fn remote_traffic_buckets(
    State(state): State<Arc<AppState>>,
    ResourcePath(peer): ResourcePath<NodeId>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let (request, protocol) = traffic::buckets_query(&uri)?;
    let (source, page) = read(
        &state,
        peer,
        request.scope(),
        || control::Query::traffic_buckets(request.clone()),
        |snapshot| snapshot.into_bucket_page(&request),
    )
    .await?;
    response(
        source,
        page.as_ref()
            .map(|page| traffic::bucket_view(&request, protocol, page)),
    )
}

/// Serialize the same local projection inside its source envelope and apply
/// the byte limit to the entire response.
fn response<T: Serialize>(source: Source, data: Option<T>) -> Result<Response, ApiError> {
    let bytes = serde_json::to_vec(&Envelope { source, data }).map_err(|_| unavailable())?;
    if bytes.len() > traffic::MAX_RESPONSE_BYTES {
        return Err(unavailable());
    }
    Ok(([(header::CONTENT_TYPE, "application/json")], bytes).into_response())
}
