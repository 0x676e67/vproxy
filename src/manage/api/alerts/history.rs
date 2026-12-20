//! Local, non-secret event history. Historical origin does not grant remote
//! control; administrator checks also run inside the store snapshot/transaction.

use super::*;
use crate::access::revision::{Counter, PositiveCounter, Sequence};
use crate::manage::{
    AlertBootId, AlertResourceId,
    alerts::{self, Kind, Status},
    contract,
    health::CheckKind,
    store::alerts::history as storage,
};

const INBOX_QUERY_BYTES: usize = 256;
const PAGE_BYTES: usize = 128 * 1024;

pub(super) fn definition() -> OpenApiRouter<Arc<AppState>> {
    OpenApiRouter::new()
        .routes(routes!(list_alert_events))
        .routes(routes!(get_alert_event))
        .routes(routes!(list_unread_episodes))
        .routes(routes!(acknowledge_episodes))
        .routes(routes!(get_alert_episode))
        .routes(routes!(acknowledge_episode))
        .routes(routes!(alert_summary))
}

/// Wall times are nullable display values. Decimal counters preserve the full
/// u64 observation domain without rounding through JavaScript Number.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = AlertHistorySource)]
struct Source {
    incident_id: PositiveCounter,
    kind: Kind,
    origin_node_id: NodeId,
    #[schema(required)]
    resource_id: Option<AlertResourceId>,
    #[schema(required)]
    check: Option<CheckKind>,
    #[schema(value_type = Option<String>, max_length = 64, required)]
    target: Option<std::net::SocketAddr>,
    #[schema(schema_with = alerts::alert_code)]
    code: String,
    #[schema(required)]
    first_observed_at_unix_ms: Option<Counter>,
    #[schema(required)]
    last_observed_at_unix_ms: Option<Counter>,
    #[schema(required)]
    evidence_sequence: Option<Counter>,
}

impl From<storage::Observation> for Source {
    fn from(value: storage::Observation) -> Self {
        Self {
            incident_id: PositiveCounter(value.incident_id),
            kind: value.kind,
            origin_node_id: value.origin_node_id,
            resource_id: value.resource_id,
            check: value.check,
            target: value.target,
            code: value.code,
            first_observed_at_unix_ms: value.first_observed_at_unix_ms.map(Counter),
            last_observed_at_unix_ms: value.last_observed_at_unix_ms.map(Counter),
            evidence_sequence: value.evidence_sequence.map(Counter),
        }
    }
}

/// An immutable transition recorded by node_id about origin_node_id. Durable
/// sequence and episode IDs are independent of the incident's boot-local ID.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = AlertHistoryEvent)]
struct Event {
    sequence: Revision,
    node_id: NodeId,
    episode_id: Revision,
    boot_id: AlertBootId,
    transition: storage::EventKind,
    #[serde(flatten)]
    source: Source,
    #[schema(required)]
    observed_at_unix_ms: Option<Counter>,
    #[schema(required)]
    recorded_at_unix_ms: Option<Counter>,
    #[schema(required)]
    end_reason: Option<storage::EndReason>,
    #[schema(required)]
    administrator_id: Option<AdminId>,
    #[schema(required)]
    acknowledged_transition_sequence: Option<Revision>,
}

impl From<storage::Event> for Event {
    fn from(value: storage::Event) -> Self {
        Self {
            sequence: value.sequence,
            node_id: value.observer_node_id,
            episode_id: value.episode_id,
            boot_id: value.boot_id,
            transition: value.kind,
            source: value.observation.into(),
            observed_at_unix_ms: value.observed_at_unix_ms.map(Counter),
            recorded_at_unix_ms: value.recorded_at_unix_ms.map(Counter),
            end_reason: value.ended_reason,
            administrator_id: value.administrator_id,
            acknowledged_transition_sequence: (value.kind == storage::EventKind::Acknowledged)
                .then_some(value.transition_sequence),
        }
    }
}

/// Last retained incident projection, separate from the live monitor. An old
/// acknowledgement remains visible when a new transition needs another review.
/// Confirmation does not change health. Restart ends old active episodes as
/// unmonitored. A missing or pruned episode does not prove non-execution.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = AlertHistoryEpisode)]
struct Episode {
    id: Revision,
    node_id: NodeId,
    boot_id: AlertBootId,
    #[serde(flatten)]
    source: Source,
    status: Status,
    #[schema(required)]
    ended_at_unix_ms: Option<Counter>,
    #[schema(required)]
    end_reason: Option<storage::EndReason>,
    latest_transition_sequence: Revision,
    #[schema(required)]
    acknowledged_transition_sequence: Option<Revision>,
    #[schema(required)]
    acknowledged_by: Option<AdminId>,
    #[schema(required)]
    acknowledged_at_unix_ms: Option<Counter>,
    #[schema(required)]
    acknowledgement_event_sequence: Option<Revision>,
    is_acknowledged: bool,
}

impl From<storage::Episode> for Episode {
    fn from(value: storage::Episode) -> Self {
        let is_acknowledged = value.current_ack().is_some();
        let acknowledgement = value.acknowledgement;
        Self {
            id: value.id,
            node_id: value.observer_node_id,
            boot_id: value.boot_id,
            source: value.observation.into(),
            status: value.status,
            ended_at_unix_ms: value.ended_at_unix_ms.map(Counter),
            end_reason: value.ended_reason,
            latest_transition_sequence: value.last_transition_sequence,
            acknowledged_transition_sequence: acknowledgement
                .as_ref()
                .map(|value| value.transition_sequence),
            acknowledged_at_unix_ms: acknowledgement
                .as_ref()
                .and_then(|value| value.observed_at_unix_ms)
                .map(Counter),
            acknowledgement_event_sequence: acknowledgement
                .as_ref()
                .map(|value| value.event_sequence),
            acknowledged_by: acknowledgement.and_then(|value| value.administrator_id),
            is_acknowledged,
        }
    }
}

/// Descending event sequences with an exclusive cursor. The oldest sequence
/// covers all retained events even when the filter selects no rows.
#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AlertHistoryPage)]
struct Page {
    node_id: NodeId,
    #[schema(schema_with = contract::items::<Event, { storage::MAX_PAGE as usize }>)]
    items: Vec<Event>,
    #[schema(required)]
    next_cursor: Option<Revision>,
    #[schema(required)]
    oldest_sequence: Option<Revision>,
    trimmed: Counter,
}

const MAX_EPISODES: usize = storage::MAX_ACTIVE + storage::MAX_CLOSED;

/// Local retained counts include ended episodes. A failed read leaves counts unknown.
#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AlertHistorySummary)]
struct Summary {
    node_id: NodeId,
    #[schema(schema_with = contract::count::<MAX_EPISODES>)]
    retained_episode_count: u32,
    #[schema(schema_with = contract::count::<{ storage::MAX_EVENTS }>)]
    retained_event_count: u32,
    #[schema(schema_with = contract::count::<MAX_EPISODES>)]
    unacknowledged_count: u32,
    #[schema(required)]
    oldest_sequence: Option<Revision>,
    trimmed: Counter,
}

fn invalid() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_alert_history")
}

fn missing() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "alert_history_not_queryable")
}

fn storage_error(error: io::Error) -> ApiError {
    if let Some(value) = error
        .get_ref()
        .and_then(|value| value.downcast_ref::<storage::Error>())
    {
        let status = match value {
            storage::Error::Invalid => StatusCode::BAD_REQUEST,
            storage::Error::Conflict => StatusCode::CONFLICT,
            storage::Error::NotQueryable => StatusCode::NOT_FOUND,
            storage::Error::Denied => StatusCode::FORBIDDEN,
            storage::Error::Capacity => StatusCode::SERVICE_UNAVAILABLE,
        };
        return ApiError::new(status, value.code());
    }
    policy_error(error)
}

#[derive(Deserialize, utoipa::IntoParams)]
struct HistoryItem {
    /// Positive durable event or episode sequence.
    id: Revision,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct Parameters {
    before: Option<Revision>,
    #[param(schema_with = pagination::limit_schema::<{ pagination::DEFAULT_LIMIT }, { storage::MAX_PAGE }>)]
    limit: Option<String>,
    origin_node_id: Option<NodeId>,
    episode_id: Option<Revision>,
}

fn query(uri: &Uri) -> Result<storage::Query, ApiError> {
    let query: Parameters =
        pagination::parameters(uri, pagination::MAX_QUERY_BYTES).ok_or_else(invalid)?;
    let limit = pagination::limit(
        query.limit.as_deref(),
        pagination::DEFAULT_LIMIT,
        storage::MAX_PAGE,
    )
    .ok_or_else(invalid)?;
    Ok(storage::Query {
        before: query.before,
        limit,
        origin_node_id: query.origin_node_id,
        episode_id: query.episode_id,
    })
}

#[utoipa::path(
    get, path = "/api/v1/alert-events", tag = "Operations",
    summary = "Read retained local alert transitions",
    description = "Reads one local snapshot in descending sequence order. Invalid history parameters return 400 invalid_alert_history. The cursor is exclusive. Filters affect rows only. Retention and restarts can hide an event without establishing recovery. No remote call or acknowledgement occurs.",
    params(Parameters),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES)), ("x-vproxy-max-response-bytes" = json!(PAGE_BYTES))),
    responses(
        (status = 200, description = "Retained transitions and retention bounds.", body = Page),
        (status = 403, description = "alert_history_denied means the stored administrator no longer has access.", body = ErrorBody),
    )
)]
async fn list_alert_events(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    uri: Uri,
) -> Result<Json<Page>, ApiError> {
    let query = query(&uri)?;
    let page = state
        .policy
        .read(move |directory| storage::list(directory, &actor, &query))
        .await
        .map_err(storage_error)?;
    Ok(Json(Page {
        node_id: state.node.node_id.clone(),
        items: page.items.into_iter().map(Event::from).collect(),
        next_cursor: page.next_cursor,
        oldest_sequence: page.oldest_event_sequence,
        trimmed: Counter(page.trimmed),
    }))
}

#[utoipa::path(
    get, path = "/api/v1/alert-events/{id}", tag = "Operations",
    summary = "Read one retained event by sequence",
    description = "No query. A 404 can mean the original record was pruned. It does not establish that an action was never performed.",
    params(HistoryItem),
    extensions(("x-vproxy-max-query-bytes" = json!(0)), ("x-vproxy-max-response-bytes" = json!(32768))),
    responses(
        (status = 200, description = "The original immutable transition.", body = Event),
        (status = 404, description = "alert_history_not_queryable means this sequence is missing or pruned.", body = ErrorBody),
    )
)]
async fn get_alert_event(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    _: NoQuery,
    ResourcePath(path): ResourcePath<HistoryItem>,
) -> Result<Json<Event>, ApiError> {
    let value = state
        .policy
        .read(move |directory| storage::get(directory, &actor, path.id))
        .await
        .map_err(storage_error)?
        .ok_or_else(missing)?;
    Ok(Json(Event::from(value)))
}

#[utoipa::path(
    get, path = "/api/v1/alert-episodes/{id}", tag = "Operations",
    summary = "Read one retained episode",
    description = "No query. After a lost acknowledgement reply this shows which transition was reviewed. It cannot identify which individual request succeeded.",
    params(HistoryItem),
    extensions(("x-vproxy-max-query-bytes" = json!(0)), ("x-vproxy-max-response-bytes" = json!(32768))),
    responses(
        (status = 200, description = "Latest retained episode and acknowledgement.", body = Episode),
        (status = 404, description = "alert_history_not_queryable means the original episode is no longer available.", body = ErrorBody),
    )
)]
async fn get_alert_episode(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    _: NoQuery,
    ResourcePath(path): ResourcePath<HistoryItem>,
) -> Result<Json<Episode>, ApiError> {
    let value = state
        .policy
        .read(move |directory| storage::episode(directory, &actor, path.id))
        .await
        .map_err(storage_error)?
        .ok_or_else(missing)?;
    Ok(Json(Episode::from(value)))
}

#[utoipa::path(
    get, path = "/api/v1/alert-summary", tag = "Operations",
    summary = "Read local retention and unread counts",
    extensions(("x-vproxy-max-query-bytes" = json!(0)), ("x-vproxy-max-response-bytes" = json!(32768))),
    responses(
        (status = 200, description = "Counts from one retained snapshot. No query or remote lookup.", body = Summary),
    )
)]
async fn alert_summary(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    _: NoQuery,
) -> Result<Json<Summary>, ApiError> {
    let value = state
        .policy
        .read(move |directory| storage::summary(directory, &actor))
        .await
        .map_err(storage_error)?;
    Ok(Json(Summary {
        node_id: value.observer_node_id,
        retained_episode_count: value.episode_count,
        retained_event_count: value.event_count,
        unacknowledged_count: value.unacknowledged_count,
        oldest_sequence: value.oldest_event_sequence,
        trimmed: Counter(value.trimmed),
    }))
}

/// Carry through_sequence into each continuation. Newer transitions stay unread.
#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AlertUnreadPage)]
struct UnreadPage {
    node_id: NodeId,
    #[schema(schema_with = contract::items::<Episode, { storage::MAX_ACK_BATCH }>)]
    items: Vec<Episode>,
    #[schema(required)]
    next_cursor: Option<Revision>,
    through_sequence: Sequence,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct InboxParameters {
    before: Option<Revision>,
    through: Option<Sequence>,
}

#[utoipa::path(
    get, path = "/api/v1/alert-episodes", tag = "Operations",
    summary = "Read unread episodes at a fixed transition watermark",
    description = "Descending episode IDs. Reuse through_sequence as through when paging to keep newer transitions outside the current review. Reading leaves the episodes unread and never contacts their origin nodes.",
    params(InboxParameters),
    extensions(("x-vproxy-max-query-bytes" = json!(INBOX_QUERY_BYTES)), ("x-vproxy-max-response-bytes" = json!(PAGE_BYTES))),
    responses(
        (status = 200, description = "Unread retained episodes.", body = UnreadPage),
        (status = 409, description = "alert_history_conflict means through exceeds the current watermark. Start a new review.", body = ErrorBody),
    )
)]
async fn list_unread_episodes(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    uri: Uri,
) -> Result<Json<UnreadPage>, ApiError> {
    let input: InboxParameters =
        pagination::parameters(&uri, INBOX_QUERY_BYTES).ok_or_else(invalid)?;
    let query = storage::UnreadQuery {
        before: input.before,
        through: input.through,
    };
    let page = state
        .policy
        .read(move |directory| storage::unread(directory, &actor, &query))
        .await
        .map_err(storage_error)?;
    Ok(Json(UnreadPage {
        node_id: state.node.node_id.clone(),
        items: page.items.into_iter().map(Episode::from).collect(),
        next_cursor: page.next_cursor,
        through_sequence: page.through_sequence,
    }))
}

fn acknowledgement_items<T: utoipa::ToSchema>() -> utoipa::openapi::schema::ArrayBuilder {
    contract::items::<T, { storage::MAX_ACK_BATCH }>().min_items(Some(1))
}

/// One transaction confirms the specified transitions or none of them.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AlertAcknowledgementBatch)]
struct BatchInput {
    expected_node_id: NodeId,
    #[schema(schema_with = acknowledgement_items::<storage::Ack>)]
    items: Vec<storage::Ack>,
}
#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AlertAcknowledgementBatchResult)]
struct BatchResult {
    node_id: NodeId,
    #[schema(schema_with = acknowledgement_items::<Episode>)]
    items: Vec<Episode>,
}

#[utoipa::path(
    post, path = "/api/v1/alert-episodes/acknowledge", tag = "Operations",
    summary = "Mark a batch of original transitions as read",
    description = "No query. Episode IDs must be unique. Node and transitions are checked in one transaction. Repeating a confirmed state is idempotent. History capacity exhaustion returns 503 alert_history_capacity.",
    extensions(("x-vproxy-max-query-bytes" = json!(0)), ("x-vproxy-max-response-bytes" = json!(PAGE_BYTES))),
    responses(
        (status = 200, description = "Reviewed episodes in input order. Health remains unchanged.", body = BatchResult),
        (status = 404, description = "At least one episode is no longer retained. The transaction wrote no acknowledgements.", body = ErrorBody),
        (status = 409, description = "The node or a transition changed. Read the updated episodes before confirming the batch again.", body = ErrorBody),
        (status = 503, description = "After a timeout or lost response inspect each original episode. Do not replay automatically.", body = ErrorBody),
    )
)]
async fn acknowledge_episodes(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    _: NoQuery,
    body::Json(input): body::Json<BatchInput>,
) -> Result<Json<BatchResult>, ApiError> {
    if input.items.is_empty() || input.items.len() > storage::MAX_ACK_BATCH {
        return Err(invalid());
    }
    let mut ids = std::collections::HashSet::with_capacity(input.items.len());
    if input.items.iter().any(|item| !ids.insert(item.episode_id)) {
        return Err(invalid());
    }
    let values = state
        .policy
        .store_write(move |gate| {
            storage::acknowledge(gate, &actor, &input.expected_node_id, |review| {
                input
                    .items
                    .into_iter()
                    .map(|item| review.mark(item))
                    .collect::<io::Result<Vec<_>>>()
            })
        })
        .await
        .map_err(storage_error)?;
    Ok(Json(BatchResult {
        node_id: state.node.node_id.clone(),
        items: values.into_iter().map(Episode::from).collect(),
    }))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AlertHistoryAcknowledgementInput)]
struct Input {
    expected_node_id: NodeId,
    expected_transition_sequence: Revision,
}

#[utoipa::path(
    post, path = "/api/v1/alert-episodes/{id}/acknowledge", tag = "Operations",
    summary = "Mark one original transition as read",
    description = "No query. The node and expected transition must still match. Repeating an existing acknowledgement preserves its original actor.",
    params(HistoryItem),
    extensions(("x-vproxy-max-query-bytes" = json!(0)), ("x-vproxy-max-response-bytes" = json!(32768))),
    responses(
        (status = 200, description = "Reviewed episode without changing its observed health.", body = Episode),
        (status = 404, description = "The episode is missing or pruned.", body = ErrorBody),
        (status = 409, description = "alert_history_conflict leaves the episode unchanged. Read and explicitly confirm the new transition.", body = ErrorBody),
        (status = 503, description = "After a timeout or lost response inspect the original episode. Never advance the expected transition automatically.", body = ErrorBody),
    )
)]
async fn acknowledge_episode(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    _: NoQuery,
    ResourcePath(path): ResourcePath<HistoryItem>,
    body::Json(input): body::Json<Input>,
) -> Result<Json<Episode>, ApiError> {
    let item = storage::Ack {
        episode_id: path.id,
        expected_transition_sequence: input.expected_transition_sequence,
    };
    let value = state
        .policy
        .store_write(move |gate| {
            storage::acknowledge(gate, &actor, &input.expected_node_id, |review| {
                review.mark(item)
            })
        })
        .await
        .map_err(storage_error)?;
    Ok(Json(Episode::from(value)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manage::{
        alerts::Kind,
        api::tests::{managed_app, request},
        store,
    };
    use http_body_util::BodyExt as _;
    use serde_json::{Value, json};

    fn observation(node: &NodeId) -> storage::Observation {
        storage::Observation {
            incident_id: std::num::NonZeroU64::MAX,
            kind: Kind::HealthCatalog,
            origin_node_id: node.clone(),
            resource_id: None,
            slot: "catalog".into(),
            check: None,
            target: None,
            code: "health_catalog_unavailable".into(),
            first_observed_at_unix_ms: Some(u64::MAX),
            last_observed_at_unix_ms: Some(u64::MAX),
            evidence_sequence: Some(u64::MAX),
        }
    }

    #[tokio::test]
    async fn unread_inbox_batch_is_atomic_bounded_and_keeps_later_transitions_unread() {
        let app = managed_app();
        let node = app.state.node.node_id.clone();
        let mut batch = storage::Batch {
            boot_id: AlertBootId::from_bytes([0; 16]),
            sequence: 1,
            transitions: vec![storage::Transition {
                kind: storage::TransitionKind::Opened,
                observation: observation(&node),
                observed_at_unix_ms: Some(u64::MAX),
            }],
        };
        {
            let gate = store::update_lock(&app.state.directory).unwrap();
            storage::start(&gate, &batch.boot_id).unwrap();
            storage::record(&gate, &batch).unwrap();
        }

        let send = async |method: Method, path: &str, input: &str, status: StatusCode| {
            let mut req = request(method, path, input);
            req.headers_mut()
                .insert(header::COOKIE, app.cookie.parse().unwrap());
            req.headers_mut()
                .insert("x-csrf-token", "c".repeat(43).parse().unwrap());
            let response = app.call(req).await;
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert!(!response.headers().contains_key(header::WWW_AUTHENTICATE));
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            assert!(bytes.len() <= 128 * 1024);
            serde_json::from_slice::<Value>(&bytes).unwrap()
        };
        let list = "/api/v1/alert-episodes";
        let path = "/api/v1/alert-episodes/acknowledge";
        let first = send(Method::GET, list, "", StatusCode::OK).await;
        assert_eq!(first["through_sequence"], "1");
        assert_eq!(first["items"][0]["id"], "1");
        assert_eq!(first["items"][0]["is_acknowledged"], false);
        let item = json!({"episode_id":"1","expected_transition_sequence":"1"});
        let input = json!({"expected_node_id":node,"items":[item]}).to_string();
        let partial = json!({"expected_node_id":node,"items":[
            item, {"episode_id":"99","expected_transition_sequence":"99"}
        ]})
        .to_string();
        send(Method::POST, path, &partial, StatusCode::NOT_FOUND).await;
        assert_eq!(
            send(Method::GET, list, "", StatusCode::OK).await,
            first,
            "a later missing row must roll back the first acknowledgement"
        );
        let confirmed = send(Method::POST, path, &input, StatusCode::OK).await;
        assert_eq!(confirmed["items"][0]["is_acknowledged"], true);
        assert_eq!(confirmed["items"][0]["status"], "active");
        assert_eq!(confirmed["items"][0]["acknowledgement_event_sequence"], "2");
        assert_eq!(
            send(Method::POST, path, &input, StatusCode::OK).await,
            confirmed
        );

        batch.sequence = 2;
        let change = &mut batch.transitions[0];
        change.kind = storage::TransitionKind::ReasonChanged;
        change.observation.code = "health_catalog_stale".into();
        change.observed_at_unix_ms = None;
        {
            let gate = store::update_lock(&app.state.directory).unwrap();
            storage::record(&gate, &batch).unwrap();
        }
        let old = send(
            Method::GET,
            &format!("{list}?through=1"),
            "",
            StatusCode::OK,
        )
        .await;
        assert_eq!(old["items"], json!([]));
        let fresh = send(Method::GET, list, "", StatusCode::OK).await;
        assert_eq!(fresh["items"][0]["latest_transition_sequence"], "3");
        assert_eq!(fresh["items"][0]["acknowledgement_event_sequence"], "2");
        assert_eq!(fresh["items"][0]["is_acknowledged"], false);
        send(Method::POST, path, &input, StatusCode::CONFLICT).await;
        assert_eq!(send(Method::GET, list, "", StatusCode::OK).await, fresh);
        let page = send(
            Method::GET,
            "/api/v1/alert-events?episode_id=1&limit=2",
            "",
            StatusCode::OK,
        )
        .await;
        assert_eq!(page["next_cursor"], "2");
        assert_eq!(page["items"][1]["acknowledged_transition_sequence"], "1");
        let db =
            rusqlite::Connection::open(app.state.directory.join("management.sqlite3")).unwrap();
        storage::validate_snapshot(&db, &node).unwrap();
    }
}
