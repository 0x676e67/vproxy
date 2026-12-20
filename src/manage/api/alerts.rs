//! Live operations incidents and separate durable event history. Reads perform
//! no collection or remediation; an explicit acknowledgement only records review.

use serde_json::{Value, json};
use utoipa::PartialSchema;

use super::{scope::Scope, *};
use crate::manage::{
    alerts::{self as live, Kind, PageError, Query},
    node::control,
};

mod history;

// Bounded arrays and scoped pages refer to their elements by component name.
#[derive(utoipa::OpenApi)]
#[openapi(components(schemas(
    live::Alert,
    live::LocalCoverage,
    live::EgressCoverage,
    crate::manage::store::alerts::history::Ack,
)))]
pub(super) struct Contract;

/// The live monitor and retained observations share their code vocabulary.
/// Scope selects a subset of kinds without changing the wire fields of a page.
pub(in crate::manage) fn bind_contract(schemas: &mut Value) -> io::Result<()> {
    let kinds: Vec<Kind> = serde_json::from_value(schemas["AlertKind"]["enum"].clone())?;
    let mut codes = Vec::new();
    let mut variants = Vec::new();
    for kind in &kinds {
        let reasons: Vec<_> = kind.codes().map(|(code, _)| code).collect();
        let resource = if kind.requires_resource() {
            json!({ "$ref": "#/components/schemas/Id" })
        } else {
            json!({ "type": "null" })
        };
        variants.push(json!({
            "properties": { "kind": { "const": kind }, "code": { "enum": reasons }, "resource_id": resource }
        }));
        codes.extend(reasons);
    }
    schemas["AlertCode"]["enum"] = json!(codes);
    schemas["AlertObservation"]["oneOf"] = json!(variants);
    for model in ["AlertIncident", "AlertHistorySource"] {
        schemas[model]["allOf"] = json!([{ "$ref": "#/components/schemas/AlertObservation" }]);
    }
    // These conditions apply to the complete event or episode after flattening.
    for model in ["AlertHistoryEvent", "AlertHistoryEpisode"] {
        let parts = schemas[model]["allOf"].as_array_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing flattened alert source")
        })?;
        parts.push(json!({ "$ref": format!("#/components/schemas/{model}Rules") }));
    }
    for (scope, wire, accepts) in [
        (
            "Node",
            live::NodePage::schema(),
            Kind::local as fn(Kind) -> bool,
        ),
        ("Egress", live::EgressPage::schema(), Kind::egress),
    ] {
        let incident = format!("{scope}AlertIncident");
        schemas[&incident]["properties"]["kind"]["enum"] = json!(
            kinds
                .iter()
                .copied()
                .filter(|kind| accepts(*kind))
                .collect::<Vec<_>>()
        );
        let mut page = serde_json::to_value(wire)?;
        page["properties"]["items"]["items"] =
            json!({ "$ref": format!("#/components/schemas/{incident}") });
        schemas[format!("{scope}AlertPage")] = page;
    }
    Ok(())
}

pub(super) fn definition() -> OpenApiRouter<Arc<AppState>> {
    let nodes = scope::mounted(
        "/api/v1",
        "/api/v1/targets/{id}",
        OpenApiRouter::new().routes(routes!(list_node_alerts)),
    );
    history::definition()
        .merge(nodes)
        .routes(routes!(list_alerts))
        .routes(routes!(list_target_egress_alerts))
}

/// Only this resource's state and cursor are accepted. A cursor belongs to one
/// boot, filter and evidence revision, not the inventory/search pagination APIs.
fn query(uri: &Uri) -> Result<Query, ApiError> {
    Query::parse(uri.query()).map_err(page_error)
}

#[utoipa::path(
    get, path = "/api/v1/alerts", tag = "Operations",
    summary = "Read live operations incidents",
    description = "Reads the current monitor without starting a probe, collection, repair or notification. Invalid filters or malformed cursors return 400 invalid_alert_query. Opt-in target collection preserves origins and excludes downstream incidents. Stale or missing evidence cannot establish recovery. Acknowledgements and retained events use the separate local history API.",
    params(live::Parameters),
    extensions(("x-vproxy-max-query-bytes" = json!(live::MAX_QUERY_BYTES)), ("x-vproxy-max-response-bytes" = json!(32768))),
    responses(
        (status = 200, description = "Live page, source coverage and age of the last observation.", body = live::Page),
        (status = 409, description = "alerts_changed means the cursor is stale. Restart from the first page.", body = ErrorBody),
        (status = 503, description = "alerts_unavailable means the monitor cannot provide a snapshot.", body = ErrorBody),
    )
)]
async fn list_alerts(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<live::Page>, ApiError> {
    let query = query(&uri)?;
    let monitor = state.alerts.as_ref().ok_or_else(unavailable)?;
    let page = monitor
        .page(query.filter, query.after.as_deref(), query.limit)
        .map_err(page_error)?;
    Ok(Json(page))
}

#[utoipa::path(
    get, path = "/operations-alerts", tag = "Operations",
    summary = "Read a node's own live incidents",
    description = "Excludes foreign and downstream observations before counting or paging. The local route reads memory. The target route makes one authenticated request to its registered peer and never falls back to local data. Age and errors describe the whole collector.",
    params(live::Parameters),
    extensions(("x-vproxy-max-query-bytes" = json!(live::MAX_QUERY_BYTES)), ("x-vproxy-max-response-bytes" = json!(32768))),
    responses(
        (status = 200, description = "Node-local incidents and configured sources. An empty page does not establish health.", body = ref("#/components/schemas/NodeAlertPage")),
        (status = 409, description = "On alerts_changed restart pagination. Activity outside this view can invalidate the cursor.", body = ErrorBody),
        (status = 503, description = "The monitor is unavailable or the controller cannot dispatch the request.", body = ErrorBody),
    )
)]
async fn list_node_alerts(scope: Scope, uri: Uri) -> Result<Response, ApiError> {
    scope
        .read(
            query(&uri)?,
            async |state, query| {
                state
                    .alerts
                    .as_ref()
                    .ok_or_else(unavailable)?
                    .node_page(query.filter, query.after.as_deref(), query.limit)
                    .map_err(page_error)
            },
            control::Query::operations_alerts,
        )
        .await
}

#[utoipa::path(
    get, path = "/api/v1/targets/{id}/egress-alerts", tags = ["Operations", "Targets"],
    summary = "Read one registered node's egress incidents",
    description = "One authenticated request returns only the target's own egress checks and health catalog. No probes, downstream queries or local fallback. Counts and cursors cover egress only. Restart clears the monitor.",
    params(live::Parameters),
    extensions(("x-vproxy-max-query-bytes" = json!(live::MAX_QUERY_BYTES)), ("x-vproxy-max-response-bytes" = json!(32768))),
    responses(
        (status = 200, description = "The selected target's live egress snapshot.", body = ref("#/components/schemas/EgressAlertPage")),
        (status = 403, description = "Permission to read this target is missing.", body = ErrorBody),
        (status = 409, description = "On alerts_changed restart pagination. On target_changed verify the registration first.", body = ErrorBody),
        (status = 502, description = "node_protocol_unsupported means the target lacks the requested route. Connection or reply failures also leave the observation unknown.", body = ErrorBody),
        (status = 503, description = "The target monitor is unavailable or the controller cannot dispatch the request.", body = ErrorBody),
        (status = 504, description = "node_timeout means the bounded exchange did not finish.", body = ErrorBody),
    )
)]
async fn list_target_egress_alerts(
    State(state): State<Arc<AppState>>,
    path: Result<ResourcePath<NodeId>, ApiError>,
    uri: Uri,
) -> Result<Json<live::EgressPage>, ApiError> {
    let query = query(&uri)?;
    let ResourcePath(peer) = path?;
    let page = targets::service(&state)?
        .remote(peer, control::Query::egress_alerts(query))
        .await
        .map_err(targets::remote_error)?;
    Ok(Json(page))
}

fn invalid() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_alert_query")
}

fn unavailable() -> ApiError {
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "alerts_unavailable")
}

pub(in crate::manage) fn page_error(error: PageError) -> ApiError {
    match error {
        PageError::InvalidQuery => invalid(),
        PageError::Changed => ApiError::new(StatusCode::CONFLICT, "alerts_changed"),
        PageError::Unavailable => unavailable(),
    }
}
