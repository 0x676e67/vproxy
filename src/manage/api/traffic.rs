//! Fixed-scope traffic reads. A page observes one node/entity, not an arbitrary
//! aggregation expression or a browser-selected source URL.

use super::*;
use crate::{
    access::traffic::{PROTOCOL_COUNT, PROTOCOLS, Protocol, protocol_index},
    access::{
        Id,
        revision::{Counter, Sequence},
    },
    manage::{
        MeterId, RunId, contract,
        store::traffic::{self as durable, BucketRequest, Resolution, Scope},
        traffic as collector,
    },
    traffic::Snapshot,
};

#[derive(utoipa::OpenApi)]
#[openapi(components(schemas(TotalView, BucketTotal, Bucket)))]
pub(super) struct Contract;

pub(in crate::manage) const DEFINITION: &str = "accepted_effective_payload_v1";
pub(super) const MAX_RESPONSE_BYTES: usize = 64 * 1024;

fn scope_schema(kinds: &[&str]) -> utoipa::openapi::schema::ObjectBuilder {
    utoipa::openapi::schema::ObjectBuilder::new()
        .schema_type(utoipa::openapi::schema::Type::String)
        .enum_values(Some(kinds.iter().copied()))
        .default(Some(Scope::NODE.into()))
}

fn totals_scope() -> utoipa::openapi::schema::ObjectBuilder {
    scope_schema(&Scope::KINDS)
}

fn buckets_scope() -> utoipa::openapi::schema::ObjectBuilder {
    scope_schema(&BucketRequest::KINDS)
}

// A query can put id before scope. Scope::parse selects the ID type once
// both fields are available, before any local read or node request.
#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(super) struct TotalsQuery {
    #[param(schema_with = totals_scope)]
    scope: Option<String>,
    #[param(schema_with = contract::reference::<Id<Scope>>)]
    id: Option<String>,
    protocol: Option<Protocol>,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(super) struct BucketsQuery {
    #[param(schema_with = buckets_scope)]
    scope: Option<String>,
    #[param(schema_with = contract::reference::<Id<Scope>>)]
    id: Option<String>,
    protocol: Option<Protocol>,
    #[param(default = "hour")]
    resolution: Option<Resolution>,
    #[param(schema_with = contract::traffic_cursor)]
    after: Option<Counter>,
    #[param(schema_with = pagination::limit_schema::<{ pagination::DEFAULT_LIMIT }, { durable::MAX_PAGE }>)]
    limit: Option<Counter>,
}

pub(in crate::manage) fn totals_query(uri: &Uri) -> Result<(Scope, Option<Protocol>), ApiError> {
    let input: TotalsQuery =
        pagination::parameters(uri, pagination::MAX_QUERY_BYTES).ok_or_else(invalid)?;
    let scope = Scope::parse(input.scope.as_deref(), input.id.as_deref()).ok_or_else(invalid)?;
    Ok((scope, input.protocol))
}

pub(in crate::manage) fn buckets_query(
    uri: &Uri,
) -> Result<(BucketRequest, Option<Protocol>), ApiError> {
    let input: BucketsQuery =
        pagination::parameters(uri, pagination::MAX_QUERY_BYTES).ok_or_else(invalid)?;
    let scope = Scope::parse(input.scope.as_deref(), input.id.as_deref()).ok_or_else(invalid)?;
    let request = BucketRequest::new(
        scope,
        input.resolution.unwrap_or(Resolution::Hour),
        input.after.map(Counter::get),
        input
            .limit
            .map_or(u64::from(pagination::DEFAULT_LIMIT), Counter::get),
    )
    .ok_or_else(invalid)?;
    Ok((request, input.protocol))
}

fn invalid() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_traffic_query")
}

fn storage(error: io::Error) -> ApiError {
    match error.kind() {
        io::ErrorKind::WouldBlock => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "traffic_busy"),
        io::ErrorKind::NotFound if error.raw_os_error().is_none() => {
            ApiError::new(StatusCode::NOT_FOUND, "resource_not_found")
        }
        _ => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "traffic_unavailable"),
    }
}

fn handle(state: &AppState) -> Result<&collector::Handle, ApiError> {
    state
        .traffic
        .as_ref()
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "traffic_unavailable"))
}

fn history_scope() -> utoipa::openapi::Ref {
    utoipa::openapi::Ref::from_schema_name("TrafficHistoryScope")
}

fn definition_schema() -> utoipa::openapi::schema::ObjectBuilder {
    utoipa::openapi::schema::ObjectBuilder::new()
        .schema_type(utoipa::openapi::schema::Type::String)
        .enum_values(Some([DEFINITION]))
}

#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = TrafficMetadata)]
struct Metadata<'a> {
    #[schema(schema_with = definition_schema)]
    definition: &'static str,
    origin_node_id: &'a NodeId,
    meter_epoch: &'a MeterId,
    #[schema(schema_with = contract::observation_time, required)]
    meter_started_at_unix_ms: Option<u64>,
    checkpoint_cursor: Sequence,
    #[schema(schema_with = contract::observation_time, required)]
    last_checkpoint_at_unix_ms: Option<u64>,
    last_run_clean: bool,
    loss_possible: bool,
    history_gap: bool,
    time_uncertain: bool,
    #[schema(schema_with = contract::observation_time, required)]
    observed_at_unix_ms: Option<u64>,
}

fn metadata(status: &durable::Status) -> Metadata<'_> {
    Metadata {
        definition: DEFINITION,
        origin_node_id: &status.node_id,
        meter_epoch: &status.meter_epoch,
        meter_started_at_unix_ms: status.meter_started_at,
        checkpoint_cursor: status.cursor,
        last_checkpoint_at_unix_ms: status.last_checkpoint_at,
        last_run_clean: status.clean,
        loss_possible: status.loss_possible,
        history_gap: status.history_gap,
        time_uncertain: status.time_uncertain,
        observed_at_unix_ms: collector::now(),
    }
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TrafficTotal)]
struct TotalView {
    protocol: Protocol,
    durable_upload_bytes: Counter,
    durable_download_bytes: Counter,
    durable_saturated: bool,
    #[schema(required)]
    live_upload_bytes: Option<Counter>,
    #[schema(required)]
    live_download_bytes: Option<Counter>,
    #[schema(required)]
    live_saturated: Option<bool>,
}

fn project<T>(
    selected: Option<Protocol>,
    values: [Option<Snapshot>; PROTOCOL_COUNT],
    mut row: impl FnMut(Protocol, Snapshot) -> T,
) -> Vec<T> {
    PROTOCOLS
        .into_iter()
        .zip(values)
        .filter(|(protocol, _)| selected.is_none_or(|choice| choice == *protocol))
        .filter_map(|(protocol, value)| value.map(|value| row(protocol, value)))
        .collect()
}

/// Read payload traffic totals for one local scope
///
/// Omit id for node totals. User, credential and pool totals require id.
/// Live counters can overlap durable checkpoints. Do not add the two readings.
#[utoipa::path(
    get, path = "/api/v1/proxy/traffic", tag = "Traffic observations",
    params(TotalsQuery),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES)), ("x-vproxy-max-response-bytes" = json!(MAX_RESPONSE_BYTES))),
    responses(
        (status = 200, description = "Counters, loss, continuity and checkpoint information.", body = TotalsView),
    )
)]
pub(super) async fn traffic_totals(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let (scope, protocol) = totals_query(&uri)?;
    let observer = handle(&state)?;
    let (mut durable, live) = observer.totals(scope.clone()).await.map_err(storage)?;
    let observation = observer.observation().map_err(storage)?;
    durable.status.loss_possible =
        collector::observed_loss(&durable.status, observation.active_run.as_ref());
    if observation.durable.meter_epoch != durable.status.meter_epoch {
        return Err(storage(io::ErrorKind::InvalidData.into()));
    }
    let current = observation.active_run.as_ref().map(|_| live);
    let view = totals_view(&scope, protocol, &durable, Some(&observation), current);
    Ok(Json(view).into_response())
}

#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = TrafficTotals)]
pub(super) struct TotalsView<'a> {
    #[serde(flatten)]
    metadata: Metadata<'a>,
    scope: &'a Scope,
    #[schema(required)]
    active_run_id: Option<&'a RunId>,
    checkpoint_error: bool,
    #[schema(required)]
    checkpoint_failure_stage: Option<collector::CheckpointStage>,
    #[schema(schema_with = contract::observation_time, required)]
    last_completed_cycle_at_unix_ms: Option<u64>,
    #[schema(schema_with = contract::observation_age, required)]
    last_completed_cycle_age_millis: Option<u64>,
    #[schema(schema_with = contract::items::<TotalView, PROTOCOL_COUNT>)]
    items: Vec<TotalView>,
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TrafficBucketTotal)]
struct BucketTotal {
    protocol: Protocol,
    upload_bytes: Counter,
    download_bytes: Counter,
    saturated: bool,
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TrafficBucket)]
struct Bucket {
    #[schema(schema_with = contract::traffic_cursor)]
    window_id: Counter,
    #[schema(schema_with = contract::items::<BucketTotal, PROTOCOL_COUNT>)]
    items: Vec<BucketTotal>,
}

#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = TrafficBuckets)]
pub(super) struct BucketsView<'a> {
    #[serde(flatten)]
    metadata: Metadata<'a>,
    #[schema(schema_with = history_scope)]
    scope: &'a Scope,
    resolution: Resolution,
    #[schema(schema_with = contract::nullable_cursor, required)]
    next_cursor: Option<Counter>,
    #[schema(schema_with = contract::nullable_cursor, required)]
    retention_floor: Option<Counter>,
    retention_gap: bool,
    #[schema(schema_with = contract::items::<Bucket, { durable::MAX_PAGE as usize }>)]
    items: Vec<Bucket>,
}

/// A remote run marker alone never implies that counters are live. Only a
/// local observation provides collector health and an optional live sample.
pub(super) fn totals_view<'a>(
    scope: &'a Scope,
    protocol: Option<Protocol>,
    totals: &'a durable::Totals,
    observation: Option<&'a collector::Observation>,
    current: Option<[Snapshot; PROTOCOL_COUNT]>,
) -> TotalsView<'a> {
    let items = project(protocol, totals.values.map(Some), |protocol, value| {
        let live = current
            .as_ref()
            .map(|counters| counters[protocol_index(protocol)]);
        TotalView {
            protocol,
            durable_upload_bytes: Counter(value.upload),
            durable_download_bytes: Counter(value.download),
            durable_saturated: value.saturated,
            live_upload_bytes: live.map(|value| Counter(value.upload)),
            live_download_bytes: live.map(|value| Counter(value.download)),
            live_saturated: live.map(|value| value.saturated),
        }
    });
    TotalsView {
        metadata: metadata(&totals.status),
        scope,
        active_run_id: observation.and_then(|status| status.active_run.as_ref()),
        checkpoint_error: observation.is_some_and(|status| status.checkpoint_error),
        checkpoint_failure_stage: observation.and_then(|status| status.checkpoint_failure_stage),
        last_completed_cycle_at_unix_ms: observation.and_then(|status| status.last_completed_at),
        last_completed_cycle_age_millis: observation.and_then(|status| status.age_millis),
        items,
    }
}

/// Read retained UTC traffic buckets
///
/// Omit id for node history. User and pool history require id. Credential
/// history is unavailable. Pass each parameter once. The after cursor is an
/// exclusive UTC window ID. Check retention gaps and clock uncertainty before
/// comparing windows.
#[utoipa::path(
    get, path = "/api/v1/proxy/traffic/buckets", tag = "Traffic observations",
    params(BucketsQuery),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES)), ("x-vproxy-max-response-bytes" = json!(MAX_RESPONSE_BYTES))),
    responses(
        (status = 200, description = "Bounded retained bucket page.", body = BucketsView),
    )
)]
pub(super) async fn traffic_buckets(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let (request, protocol) = buckets_query(&uri)?;
    let (request, mut page) = state
        .policy
        .read(move |directory| {
            let page = durable::buckets(directory, &request)?;
            Ok((request, page))
        })
        .await
        .map_err(storage)?;
    let observation = handle(&state)?.observation().map_err(storage)?;
    page.status.loss_possible =
        collector::observed_loss(&page.status, observation.active_run.as_ref());
    Ok(Json(bucket_view(&request, protocol, &page)).into_response())
}

pub(super) fn bucket_view<'a>(
    request: &'a BucketRequest,
    protocol: Option<Protocol>,
    page: &'a durable::BucketPage,
) -> BucketsView<'a> {
    let items = page
        .items
        .iter()
        .map(|bucket| Bucket {
            window_id: Counter(bucket.window_id),
            items: project(protocol, bucket.values, |protocol, value| BucketTotal {
                protocol,
                upload_bytes: Counter(value.upload),
                download_bytes: Counter(value.download),
                saturated: value.saturated,
            }),
        })
        .collect();
    BucketsView {
        metadata: metadata(&page.status),
        scope: request.scope(),
        resolution: request.resolution,
        retention_gap: matches!((request.after(), page.floor), (Some(after), Some(floor)) if after < floor),
        next_cursor: page.next_cursor.map(Counter),
        retention_floor: page.floor.map(Counter),
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totals_and_buckets_enforce_distinct_query_parameters() {
        let uri = Uri::from_static("/?id=AAAAAAAAAAAAAAAAAAAAAA&protocol=https&scope=credential");
        let (scope, protocol) = totals_query(&uri).unwrap();
        assert!(matches!(scope, Scope::Credential { .. }));
        assert_eq!(protocol, Some(Protocol::Https));
        assert!(buckets_query(&uri).is_err());

        let (request, protocol) = buckets_query(&Uri::from_static("/")).unwrap();
        assert!(matches!(request.scope(), Scope::Node));
        assert!(request.resolution == Resolution::Hour);
        assert_eq!(
            (request.after(), request.limit(), protocol),
            (None, 25, None)
        );

        let uri = Uri::from_static(
            "/?limit=50&id=AAAAAAAAAAAAAAAAAAAAAA&resolution=day&after=9007199254740991&scope=pool",
        );
        assert!(totals_query(&uri).is_err());
        let (request, _) = buckets_query(&uri).unwrap();
        assert!(matches!(request.scope(), Scope::Pool { .. }));
        assert!(request.resolution == Resolution::Day);
        assert_eq!(
            (request.after(), request.limit()),
            (Some(durable::MAX_TIME), 50)
        );

        assert!(totals_query(&Uri::from_static("/?scope=user")).is_err());
        for query in [
            "/?id=AAAAAAAAAAAAAAAAAAAAAA",
            "/?scope=pool&id=bad",
            "/?protocol=http&%70rotocol=https",
            "/?unknown=1",
            "/?after=9007199254740992",
            "/?limit=0",
            "/?limit=51",
            "/?limit=01",
            "/?limit=4294967297",
        ] {
            let error = buckets_query(&Uri::from_static(query)).err().unwrap();
            assert_eq!(
                (error.status, error.code),
                (StatusCode::BAD_REQUEST, "invalid_traffic_query"),
                "{query}"
            );
        }
    }
}
