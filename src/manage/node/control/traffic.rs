//! Read-only traffic snapshots use the same definition as browser projections.
//!
//! The response is not a command receipt, live meter or billing guarantee. The
//! TLS client attaches its actual, twice-checked peer authorization only after
//! reading the complete bounded body. Importers must recheck that proof together
//! with their registered target generation in the committing transaction.

use super::*;
use crate::access::traffic::Protocol;
use crate::manage::{
    NodeId,
    api::traffic as traffic_api,
    store::traffic::{self as durable, BucketRequest, Resolution, Scope},
};

const TOTALS: &str = "/node/v1/proxy/traffic";
const BUCKETS: &str = "/node/v1/proxy/traffic/buckets";
const SNAPSHOT: &str = "/node/v1/proxy/traffic/snapshot";
const TRAFFIC: Resource = Resource {
    name: traffic_api::DEFINITION,
    limit: 64 * 1024,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Totals {
    scope: Scope,
    data: durable::Totals,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Buckets {
    scope: Scope,
    resolution: Resolution,
    data: durable::BucketPage,
}

impl Query<Fetched<durable::NodeSnapshot>> {
    pub(in crate::manage) fn traffic_snapshot() -> Self {
        // The importer checks origin and continuity against this TLS authorization
        // in the same transaction that saves the snapshot.
        Self::verified(SNAPSHOT.into(), TRAFFIC, |value, authorization| {
            Ok(Fetched {
                authorization,
                value,
            })
        })
    }
}

fn scope_query(scope: &Scope) -> url::form_urlencoded::Serializer<'static, String> {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    let (kind, id) = scope.parts();
    query.append_pair("scope", kind);
    if let Some(id) = id {
        query.append_pair("id", id);
    }
    query
}

impl Query<durable::Totals> {
    pub(in crate::manage) fn traffic_totals(scope: Scope) -> Self {
        let path = format!("{TOTALS}?{}", scope_query(&scope).finish());
        Self::verified(path, TRAFFIC, move |value: Totals, peer| {
            if value.scope != scope || value.data.status.node_id != peer.node_id {
                return Err(invalid("traffic totals changed their origin or scope"));
            }
            value.data.status.validate()?;
            Ok(value.data)
        })
    }
}

impl Query<durable::BucketPage> {
    pub(in crate::manage) fn traffic_buckets(request: BucketRequest) -> Self {
        let mut params = scope_query(request.scope());
        params.append_pair("resolution", request.resolution.name());
        params.append_pair("limit", &request.limit().to_string());
        if let Some(after) = request.after() {
            params.append_pair("after", &after.to_string());
        }
        let path = format!("{BUCKETS}?{}", params.finish());
        Self::verified(path, TRAFFIC, move |value: Buckets, peer| {
            let page = value.data;
            if &value.scope != request.scope()
                || value.resolution != request.resolution
                || page.status.node_id != peer.node_id
            {
                return Err(invalid(
                    "traffic history changed its origin, scope or resolution",
                ));
            }
            page.status.validate()?;
            let limit = request.limit() as usize;
            if page.items.len() > limit
                || (!page.items.is_empty() && page.floor.is_none())
                || page.next_cursor.is_some_and(|next| {
                    page.items.len() != limit
                        || page.items.last().is_none_or(|last| last.window_id != next)
                })
            {
                return Err(invalid("invalid traffic history cursor or retention floor"));
            }
            durable::validate_windows(
                &page.items,
                request.resolution,
                page.floor,
                request.after(),
            )?;
            Ok(page)
        })
    }
}

pub(super) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(TOTALS, get(totals))
        .route(BUCKETS, get(buckets))
        .route(SNAPSHOT, get(snapshot))
}

async fn snapshot(
    State(state): State<Arc<AppState>>,
    Extension(authorization): Extension<RemoteAuthorization>,
    _: NoQuery,
) -> Result<Response, ApiError> {
    let value = state
        .policy
        .read(move |directory| store::remote_traffic::export_snapshot(directory, &authorization))
        .await
        .map_err(storage_error)?;
    store::remote_traffic::validate_snapshot(&value).map_err(storage_error)?;
    respond(&state.node_id, &value.status, &value)
}

async fn totals(
    State(state): State<Arc<AppState>>,
    Extension(authorization): Extension<RemoteAuthorization>,
    uri: http::Uri,
) -> Result<Response, ApiError> {
    let scope = unfiltered(traffic_api::totals_query(&uri)?)?;
    let response = state
        .policy
        .read(move |directory| {
            let data = store::remote_traffic::export_totals(directory, &authorization, &scope)?;
            Ok(Totals { scope, data })
        })
        .await
        .map_err(storage_error)?;
    respond(&state.node_id, &response.data.status, &response)
}

async fn buckets(
    State(state): State<Arc<AppState>>,
    Extension(authorization): Extension<RemoteAuthorization>,
    uri: http::Uri,
) -> Result<Response, ApiError> {
    let request = unfiltered(traffic_api::buckets_query(&uri)?)?;
    let response = state
        .policy
        .read(move |directory| {
            let data = store::remote_traffic::export_buckets(directory, &authorization, &request)?;
            Ok(Buckets {
                scope: request.scope().clone(),
                resolution: request.resolution,
                data,
            })
        })
        .await
        .map_err(storage_error)?;
    respond(&state.node_id, &response.data.status, &response)
}

fn unfiltered<T>((request, protocol): (T, Option<Protocol>)) -> Result<T, ApiError> {
    // A peer supplies all counter slots. Filtering is a browser projection.
    if protocol.is_some() {
        return Err(bad("invalid_traffic_query"));
    }
    Ok(request)
}

fn respond<T: Serialize>(
    node_id: &NodeId,
    status: &durable::Status,
    data: &T,
) -> Result<Response, ApiError> {
    if &status.node_id != node_id {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "traffic_unavailable",
        ));
    }
    TRAFFIC.reply(node_id, data)
}

fn storage_error(error: io::Error) -> ApiError {
    match error.kind() {
        io::ErrorKind::WouldBlock => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "traffic_busy"),
        io::ErrorKind::InvalidData => {
            ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "traffic_unavailable")
        }
        _ => super::storage_error(error),
    }
}
