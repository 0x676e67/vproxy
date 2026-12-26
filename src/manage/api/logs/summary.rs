//! Per-peer totals for the current node, computed from the visible journal.

use super::*;
use crate::server::activity::TlsFailure;

// At most 32,768 sources, outcome groups and TLS groups each. With five-digit
// counts and up to 20 timestamp digits, compact JSON needs at most
// 30 + 32,768 * (262 + 54 + 57) bytes, including separators.
const MAX_RESPONSE_BYTES: usize = 12 * 1024 * 1024;

#[derive(Serialize, utoipa::ToSchema)]
struct OutcomeCount {
    outcome: Outcome,
    count: Counter,
}

#[derive(Serialize, utoipa::ToSchema)]
struct TlsFailureCount {
    /// Null for older or unclassified TLS failures.
    #[schema(required)]
    tls_failure: Option<TlsFailure>,
    count: Counter,
}

#[derive(Serialize, utoipa::ToSchema)]
struct AccessSummary {
    #[schema(value_type = String)]
    source_ip: IpAddr,
    /// All observed decisions for this peer, including failed handshakes.
    count: Counter,
    first_at_unix_ms: Counter,
    last_at_unix_ms: Counter,
    /// Decisions with a verified managed identity, regardless of outcome.
    verified_count: Counter,
    /// Latest such decision, or null if none was observed.
    #[schema(required)]
    last_verified_at_unix_ms: Option<Counter>,
    /// Only outcomes seen for this peer.
    outcomes: Vec<OutcomeCount>,
    /// Breakdown of the tls_failed outcome, excluding zero counts.
    tls_failures: Vec<TlsFailureCount>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub(in crate::manage::api) struct AccessSummaryPage {
    items: Vec<AccessSummary>,
    /// The scan reached its budget or encountered a damaged access event.
    truncated: bool,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct SummaryQuery {
    /// Exact IPv4 or IPv6 address of the direct peer.
    #[param(value_type = Option<String>)]
    source_ip: Option<IpAddr>,
    /// Select peers with this outcome while counting all their decisions in the interval.
    has_outcome: Option<Outcome>,
    /// Inclusive journal receipt time in Unix milliseconds.
    since_unix_ms: Option<Counter>,
    /// Exclusive journal receipt time in Unix milliseconds.
    until_unix_ms: Option<Counter>,
}

#[utoipa::path(
    get, path = "/api/v1/logs/access/summary", tag = "Operations",
    summary = "Summarize this node's proxy decisions by source IP",
    description = "Returns all selected peers in the scan, ordered by descending count then IP. has_outcome selects peers after aggregation. Times are journal receipt times in Unix milliseconds. A truncated scan gives partial counts and time ranges. Several people can share one IP.",
    params(SummaryQuery),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES)), ("x-vproxy-max-response-bytes" = json!(MAX_RESPONSE_BYTES))),
    responses(
        (status = 200, description = "Local proxy activity by direct peer.", body = AccessSummaryPage),
        (status = 400, description = "invalid_query for invalid filters or an empty, inverted or unrepresentable interval.", body = ErrorBody),
        (status = 503, description = "access_log_unavailable if the local service journal cannot be read or identified.", body = ErrorBody)
    )
)]
pub(in crate::manage::api) async fn access_summary(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<AccessSummaryPage>, ApiError> {
    let query: SummaryQuery =
        pagination::parameters(&uri, pagination::MAX_QUERY_BYTES).ok_or_else(invalid_query)?;
    let bounds = bounds(query.since_unix_ms, query.until_unix_ms).ok_or_else(invalid_query)?;
    let node = state.node.node_id.clone();
    state
        .policy
        .read(move |_| summarize(&node, query.source_ip, query.has_outcome, bounds))
        .await
        .map(Json)
        .map_err(journal_unavailable)
}

#[cfg(not(target_os = "linux"))]
fn summarize(
    _: &NodeId,
    _: Option<IpAddr>,
    _: Option<Outcome>,
    _: (u64, u64),
) -> io::Result<AccessSummaryPage> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(target_os = "linux")]
fn summarize(
    node: &NodeId,
    source_ip: Option<IpAddr>,
    has_outcome: Option<Outcome>,
    bounds: (u64, u64),
) -> io::Result<AccessSummaryPage> {
    let mut sources = HashMap::new();
    let truncated = visit_journal(bounds, |message, time| {
        if let Some(entry) = crate::server::activity::decode(message, time, node.as_str())?
            && source_ip.is_none_or(|ip| ip == entry.source_ip)
        {
            count_decision(&mut sources, entry);
        }
        Ok(false)
    })?;
    Ok(AccessSummaryPage {
        items: selected_sources(sources, has_outcome),
        truncated,
    })
}

#[cfg(any(target_os = "linux", test))]
fn count_decision(sources: &mut HashMap<IpAddr, AccessSummary>, entry: AccessLogEntry) {
    let time = entry.observed_at_unix_ms;
    let source = sources
        .entry(entry.source_ip)
        .or_insert_with(|| AccessSummary {
            source_ip: entry.source_ip,
            count: Counter(0),
            first_at_unix_ms: time,
            last_at_unix_ms: time,
            verified_count: Counter(0),
            last_verified_at_unix_ms: None,
            outcomes: Vec::with_capacity(1),
            tls_failures: Vec::new(),
        });
    // Each counter is bounded by the number of service entries in this scan.
    source.count.0 += 1;
    source.first_at_unix_ms = source.first_at_unix_ms.min(time);
    source.last_at_unix_ms = source.last_at_unix_ms.max(time);
    // The decoder admits user and credential IDs only as a verified pair.
    if entry.credential_id.is_some() {
        source.verified_count.0 += 1;
        source.last_verified_at_unix_ms = source.last_verified_at_unix_ms.max(Some(time));
    }
    if let Some(group) = source
        .outcomes
        .iter_mut()
        .find(|group| group.outcome == entry.outcome)
    {
        group.count.0 += 1;
    } else {
        source.outcomes.push(OutcomeCount {
            outcome: entry.outcome,
            count: Counter(1),
        });
    }
    if entry.outcome == Outcome::TlsFailed {
        if let Some(group) = source
            .tls_failures
            .iter_mut()
            .find(|group| group.tls_failure == entry.tls_failure)
        {
            group.count.0 += 1;
        } else {
            source.tls_failures.push(TlsFailureCount {
                tls_failure: entry.tls_failure,
                count: Counter(1),
            });
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn selected_sources(
    sources: HashMap<IpAddr, AccessSummary>,
    has_outcome: Option<Outcome>,
) -> Vec<AccessSummary> {
    // A peer's first matching outcome may be its oldest visible decision.
    let mut items: Vec<_> = sources
        .into_values()
        .filter(|source| {
            has_outcome
                .is_none_or(|outcome| source.outcomes.iter().any(|group| group.outcome == outcome))
        })
        .collect();
    items.sort_unstable_by_key(|source| (std::cmp::Reverse(source.count), source.source_ip));
    items
}

#[test]
fn outcome_selects_sources_after_counting_the_whole_interval() {
    use crate::server::activity::decode;

    let mut sources = HashMap::new();
    let mut add = |ip: &str, time, decision: &str| {
        let node = "AQEBAQEBAQEBAQEBAQEBAQ";
        let message = format!(
            r#"INFO vproxy::server::activity: proxy access node_id="{node}" source_ip={ip} listener_port=8443 protocol="https" outcome={decision}"#
        );
        count_decision(&mut sources, decode(&message, time, node).unwrap().unwrap());
    };
    let peer = "2001:db8::1";
    for time in (4..=132).rev() {
        add(peer, time, r#""authentication_required""#);
    }
    let verified = r#"user_id="AQEBAQEBAQEBAQEBAQEBAQ" credential_id="AgICAgICAgICAgICAgICAg""#;
    add(peer, 3, &format!(r#""upstream_failed" {verified}"#));
    add(peer, 2, &format!(r#""established" {verified}"#));
    add(peer, 1, r#""tls_failed""#);
    add("192.0.2.9", 4, r#""denied""#);
    for suffix in (1..=130).rev() {
        add(
            &format!("198.51.100.{suffix}"),
            5,
            r#""tls_failed" tls_failure="early_close""#,
        );
    }
    let rows = selected_sources(sources, Some(Outcome::TlsFailed));
    assert_eq!(rows.len(), 131);
    let first = &rows[0];
    assert_eq!(first.source_ip.to_string(), peer);
    assert_eq!(first.count, Counter(132));
    assert_eq!(first.first_at_unix_ms, Counter(1));
    assert_eq!(first.last_at_unix_ms, Counter(132));
    assert_eq!(first.verified_count, Counter(2));
    assert_eq!(first.last_verified_at_unix_ms, Some(Counter(3)));
    assert_eq!(first.outcomes.len(), 4);
    assert!(first.outcomes.iter().any(|group| {
        group.outcome == Outcome::AuthenticationRequired && group.count == Counter(129)
    }));
    assert_eq!(first.tls_failures.len(), 1);
    assert_eq!(first.tls_failures[0].tls_failure, None);
    let next = &rows[1];
    assert_eq!(next.source_ip.to_string(), "198.51.100.1");
    assert_eq!(next.verified_count, Counter(0));
    assert_eq!(next.last_verified_at_unix_ms, None);
    assert_eq!(
        next.tls_failures[0].tls_failure,
        Some(TlsFailure::EarlyClose)
    );
}
