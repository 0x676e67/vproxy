//! Export only this node's incidents. The egress projection uses its own
//! observation revision, coverage, counts and cursor namespace.

use std::collections::HashSet;

use super::*;
use crate::access::revision::PositiveCounter;
use crate::manage::{
    NodeId,
    alerts::{
        Alert, EgressPage, Filter, Handle, Kind, NodePage, NodeSnapshot, PageError, PageScope,
        Query, RemotePage, SnapshotError, Status,
    },
};

use api::alerts::page_error;

const SNAPSHOT: Resource = Resource {
    name: "proxy_operations_snapshot",
    limit: 512 * 1024,
};
const SNAPSHOT_PATH: &str = "/node/v1/proxy/operations-snapshot";

pub(super) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/node/v1/proxy/egress-alerts", get(observations))
        .route("/node/v1/proxy/operations-alerts", get(operations))
        .route(SNAPSHOT_PATH, get(snapshot))
}

async fn snapshot(
    State(state): State<Arc<AppState>>,
    Extension(authorization): Extension<RemoteAuthorization>,
    _: NoQuery,
) -> Result<Response, ApiError> {
    let monitor = state.alerts.clone();
    let snapshot = state
        .policy
        .read(move |directory| {
            store::remote_authorized(directory, &authorization, || {
                Ok(monitor
                    .as_ref()
                    .ok_or(SnapshotError::Unavailable)
                    .and_then(Handle::node_snapshot))
            })
        })
        .await
        .map_err(storage_error)?
        .map_err(|error| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                match error {
                    SnapshotError::Unavailable => "alerts_unavailable",
                    SnapshotError::Capacity => "operations_alerts_capacity",
                },
            )
        })?;
    SNAPSHOT.reply(&state.node_id, snapshot)
}

async fn operations(
    State(state): State<Arc<AppState>>,
    Extension(authorization): Extension<RemoteAuthorization>,
    uri: http::Uri,
) -> Result<Response, ApiError> {
    page(&state, authorization, &uri, Handle::node_page).await
}

async fn observations(
    State(state): State<Arc<AppState>>,
    Extension(authorization): Extension<RemoteAuthorization>,
    uri: http::Uri,
) -> Result<Response, ApiError> {
    page(&state, authorization, &uri, Handle::egress_page).await
}

async fn page<T: Serialize + Send + 'static>(
    state: &AppState,
    authorization: RemoteAuthorization,
    uri: &http::Uri,
    select: fn(&Handle, Filter, Option<&str>, u32) -> Result<T, PageError>,
) -> Result<Response, ApiError> {
    let query = Query::parse(uri.query()).map_err(page_error)?;
    let monitor = state.alerts.clone();
    let page = state
        .policy
        .read(move |directory| {
            // Authorization and the RAM read share the current ownership transaction.
            store::remote_authorized(directory, &authorization, || {
                Ok(monitor
                    .as_ref()
                    .ok_or(PageError::Unavailable)
                    .and_then(|handle| {
                        select(handle, query.filter, query.after.as_deref(), query.limit)
                    }))
            })
        })
        .await
        .map_err(storage_error)?
        .map_err(page_error)?;
    POLICY.reply(&state.node_id, page)
}

impl super::Query<Fetched<NodeSnapshot>> {
    pub(in crate::manage) fn operations_snapshot() -> Self {
        Self::verified(SNAPSHOT_PATH.into(), SNAPSHOT, check_snapshot)
    }
}

impl super::Query<EgressPage> {
    pub(in crate::manage) fn egress_alerts(query: Query) -> Self {
        Self::get(
            encode_path(&query, "egress-alerts"),
            POLICY,
            move |page, peer| {
                if !page.coverage.local_egress
                    && (page.active_count != 0
                        || page.recent_count != 0
                        || page.age_millis.is_some()
                        || page.dropped.get() != 0)
                {
                    return Err(invalid());
                }
                check_page(&query, page, peer, PageScope::Egress)
            },
        )
    }
}

impl super::Query<NodePage> {
    pub(in crate::manage) fn operations_alerts(query: Query) -> Self {
        Self::get(
            encode_path(&query, "operations-alerts"),
            POLICY,
            move |page, peer| check_page(&query, page, peer, PageScope::Node),
        )
    }
}

fn encode_path(query: &Query, route: &str) -> String {
    let mut encoded = url::form_urlencoded::Serializer::new(String::new());
    encoded.append_pair(
        "state",
        match query.filter {
            Filter::Active => "active",
            Filter::Recent => "recent",
        },
    );
    encoded.append_pair("limit", &query.limit.to_string());
    if let Some(after) = &query.after {
        encoded.append_pair("after", after);
    }
    format!("{PREFIX}/{route}?{}", encoded.finish())
}

fn check_page<C>(
    query: &Query,
    page: &RemotePage<C>,
    expected: &NodeId,
    scope: PageScope,
) -> io::Result<()> {
    if &page.node_id != expected || page.observed_at_unix_ms.is_some() && page.age_millis.is_none()
    {
        return Err(invalid());
    }
    page.check_pagination(query, scope).map_err(|_| invalid())?;
    let mut ids = HashSet::with_capacity(page.items.len());
    for item in &page.items {
        if matches!(scope, PageScope::Egress)
            && !matches!(item.kind, Kind::EgressCheck | Kind::HealthCatalog)
        {
            return Err(invalid());
        }
        check_item(item, expected, query.filter, &mut ids)?;
    }
    Ok(())
}

fn check_snapshot(
    snapshot: NodeSnapshot,
    authorization: store::RemoteAuthorization,
) -> io::Result<Fetched<NodeSnapshot>> {
    let expected = &authorization.node_id;
    if &snapshot.node_id != expected
        || snapshot.active.len() > 256
        || snapshot.recent.len() > 256
        || snapshot.active.len() != snapshot.active_count as usize
        || snapshot.recent.len() != snapshot.recent_count as usize
        || snapshot.observed_at_unix_ms.is_some() && snapshot.age_millis.is_none()
    {
        return Err(invalid());
    }
    let mut ids = HashSet::with_capacity(snapshot.active.len() + snapshot.recent.len());
    for item in &snapshot.active {
        check_item(item, expected, Filter::Active, &mut ids)?;
    }
    for item in &snapshot.recent {
        check_item(item, expected, Filter::Recent, &mut ids)?;
    }
    Ok(Fetched {
        authorization,
        value: snapshot,
    })
}

fn check_item(
    item: &Alert,
    expected: &NodeId,
    filter: Filter,
    ids: &mut HashSet<PositiveCounter>,
) -> io::Result<()> {
    if &item.origin_node_id != expected
        || !ids.insert(item.id)
        || !item.kind.local()
        || item
            .kind
            .observation(
                &item.code,
                item.resource_id.as_ref(),
                item.check,
                item.target,
            )
            .is_none()
        || (filter == Filter::Active) != (item.status == Status::Active)
        || item.status == Status::Active && item.ended_at_unix_ms.is_some()
        || item.status == Status::Unmonitored && item.evidence_fresh
        || item.status == Status::Recovered && !item.evidence_fresh
    {
        return Err(invalid());
    }
    Ok(())
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid node alert response")
}
