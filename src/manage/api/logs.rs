//! Local administrator reads. These routes have no registered-target mount.

use super::*;
use crate::access::revision::Counter;
use crate::manage::store::audit::{self, AuditLogPage, ResourceId};
use crate::server::activity::{AccessLogEntry, Outcome};

#[derive(Serialize, utoipa::ToSchema)]
pub(super) struct AccessLogPage {
    items: Vec<AccessLogEntry>,
    /// More matches exist, or the journal could only be searched in part.
    truncated: bool,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct AccessQuery {
    /// Exact IPv4 or IPv6 address of the direct peer.
    #[param(value_type = Option<String>)]
    source_ip: Option<IpAddr>,
    outcome: Option<Outcome>,
    /// Inclusive journal receipt time in Unix milliseconds.
    since_unix_ms: Option<Counter>,
    /// Exclusive journal receipt time in Unix milliseconds.
    until_unix_ms: Option<Counter>,
}

impl AccessQuery {
    // sdjournal takes inclusive microsecond bounds.
    fn bounds(&self) -> Option<(u64, u64)> {
        let first = self
            .since_unix_ms
            .map_or(0, Counter::get)
            .checked_mul(1000)?;
        let last = match self.until_unix_ms {
            Some(end) => end.get().checked_mul(1000)?.checked_sub(1)?,
            None => u64::MAX,
        };
        (first <= last).then_some((first, last))
    }
}

#[utoipa::path(
    get, path = "/api/v1/logs/access", tag = "Operations",
    summary = "Search this node's proxy decisions in the local systemd journal",
    description = "Up to 128 matching node-tagged decisions across runs of the same service, newest first. Older untagged messages are excluded. Combine exact peer and outcome filters with a half-open time interval. Narrow the interval if truncated. Journal retention, filtering and permissions limit coverage. Several people can share one peer IP.",
    params(AccessQuery),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES)), ("x-vproxy-max-response-bytes" = json!(65536))),
    responses(
        (status = 200, description = "Retained local proxy decisions.", body = AccessLogPage),
        (status = 400, description = "invalid_query for invalid filters or an empty, inverted or unrepresentable interval.", body = ErrorBody),
        (status = 503, description = "access_log_unavailable if the local service journal is unsupported, inaccessible or cannot be identified.", body = ErrorBody)
    )
)]
pub(super) async fn access_log(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<AccessLogPage>, ApiError> {
    let invalid = || ApiError::new(StatusCode::BAD_REQUEST, "invalid_query");
    let query: AccessQuery =
        pagination::parameters(&uri, pagination::MAX_QUERY_BYTES).ok_or_else(invalid)?;
    let bounds = query.bounds().ok_or_else(invalid)?;
    let node = state.node.node_id.clone();
    state
        .policy
        .read(move |_| history(&node, query.source_ip, query.outcome, bounds))
        .await
        .map(Json)
        .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "access_log_unavailable"))
}

#[cfg(not(target_os = "linux"))]
fn history(
    _: &NodeId,
    _: Option<IpAddr>,
    _: Option<Outcome>,
    _: (u64, u64),
) -> io::Result<AccessLogPage> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(target_os = "linux")]
fn service_journal() -> io::Result<sdjournal::JournalQuery> {
    // Opening a journal may succeed with only unrelated files readable. Require
    // a trusted record from this process before reporting even an empty page.
    let invocation = std::env::var("INVOCATION_ID").map_err(io::Error::other)?;
    let machine = std::fs::read_to_string("/etc/machine-id")?;
    let roots =
        ["/run/log/journal", "/var/log/journal"].map(|root| Path::new(root).join(machine.trim()));
    let journal = sdjournal::Journal::open_dirs(&roots).map_err(io::Error::other)?;
    let mut scope = journal.query();
    scope
        .match_exact("_TRANSPORT", b"stdout")
        .match_exact(
            "_UID",
            rustix::process::geteuid().as_raw().to_string().as_bytes(),
        )
        .seek_tail();
    let current = scope
        .clone()
        .match_exact("_SYSTEMD_INVOCATION_ID", invocation.as_bytes())
        .match_exact("_PID", std::process::id().to_string().as_bytes())
        .limit(1)
        .iter()
        .map_err(io::Error::other)?
        .next()
        .transpose()
        .map_err(io::Error::other)?
        .ok_or(io::ErrorKind::NotFound)?;
    let unit = current
        .get("_SYSTEMD_UNIT")
        .ok_or(io::ErrorKind::NotFound)?;
    if !unit.ends_with(b".service") {
        return Err(io::ErrorKind::Unsupported.into());
    }
    scope.match_exact("_SYSTEMD_UNIT", unit);
    // A user manager shares its system unit with every service of that user.
    if let Some(user_unit) = current.get("_SYSTEMD_USER_UNIT") {
        if !user_unit.ends_with(b".service") {
            return Err(io::ErrorKind::Unsupported.into());
        }
        scope.match_exact("_SYSTEMD_USER_UNIT", user_unit);
    } else if unit.starts_with(b"user@") {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(scope)
}

#[cfg(target_os = "linux")]
fn history(
    node: &NodeId,
    source_ip: Option<IpAddr>,
    outcome: Option<Outcome>,
    (first, last): (u64, u64),
) -> io::Result<AccessLogPage> {
    const PAGE_SIZE: usize = 128;
    const SCAN_LIMIT: usize = 32_768;
    let started = Instant::now();
    let entries = service_journal()?
        .since_realtime(first)
        .until_realtime(last)
        .iter()
        .map_err(io::Error::other)?;
    let mut items = Vec::new();
    let mut truncated = false;
    for (index, entry) in entries.enumerate() {
        let entry = entry.map_err(io::Error::other)?;
        if index == SCAN_LIMIT || started.elapsed() >= REQUEST_TIMEOUT / 2 {
            truncated = true;
            break;
        }
        let Some(message) = entry
            .get("MESSAGE")
            .and_then(|bytes| str::from_utf8(bytes).ok())
        else {
            continue;
        };
        let item = match crate::server::activity::decode(
            message,
            entry.realtime_usec() / 1000,
            node.as_str(),
        ) {
            Ok(Some(item)) => item,
            Ok(None) => continue,
            Err(_) => {
                truncated = true;
                continue;
            }
        };
        if source_ip.is_some_and(|ip| item.source_ip != ip)
            || outcome.is_some_and(|expected| item.outcome != expected)
        {
            continue;
        }
        if items.len() == PAGE_SIZE {
            truncated = true;
            break;
        }
        items.push(item);
    }
    Ok(AccessLogPage { items, truncated })
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct Parameters {
    /// Exact resource ID, including a verified proxy credential ID.
    resource_id: Option<ResourceId>,
    /// Select one retained policy change, including changes with no timestamp.
    policy_revision: Option<Revision>,
}

#[utoipa::path(
    get, path = "/api/v1/logs/audit", tag = "Operations",
    summary = "Read retained management operations on this node",
    description = "Returns up to 128 matching rows, newest timestamps first. Undated changes follow in source order with descending sequence. Truncated means more matching rows remain in storage. A saved change does not prove activation. Both filters are exact and may be combined.",
    params(Parameters),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES)), ("x-vproxy-max-response-bytes" = json!(65536))),
    responses((status = 200, description = "Local management audit records.", body = AuditLogPage))
)]
pub(super) async fn audit_log(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AdminId>,
    uri: Uri,
) -> Result<Json<AuditLogPage>, ApiError> {
    let query: Parameters = pagination::parameters(&uri, pagination::MAX_QUERY_BYTES)
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_query"))?;
    state
        .policy
        .read(move |directory| {
            audit::list(
                directory,
                &actor,
                query.resource_id.as_ref(),
                query.policy_revision,
            )
        })
        .await
        .map(Json)
        .map_err(policy_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manage::api::tests::{managed_app, request};
    use http_body_util::BodyExt as _;

    #[test]
    fn access_filters_are_closed_and_the_upper_millisecond_is_excluded() {
        let parse = |text: &str| {
            let uri = format!("/api/v1/logs/access?{text}").parse().unwrap();
            pagination::parameters::<AccessQuery>(&uri, pagination::MAX_QUERY_BYTES)
        };
        let query = parse("source_ip=2001%3Adb8%3A%3A1&outcome=invalid_credentials&since_unix_ms=8&until_unix_ms=9").unwrap();
        assert_eq!(query.bounds(), Some((8000, 8999)));
        assert_eq!(query.source_ip.unwrap().to_string(), "2001:db8::1");
        assert_eq!(query.outcome, Some(Outcome::InvalidCredentials));
        for text in [
            "unit=other.service",
            "source_ip=192.0.2.0/24",
            "outcome=all",
            "since_unix_ms=0&since_unix_ms=1",
            "until_unix_ms=0",
            "since_unix_ms=1&until_unix_ms=1",
            "since_unix_ms=18446744073709552",
        ] {
            assert!(
                parse(text).and_then(|query| query.bounds()).is_none(),
                "{text}"
            );
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn unsupported_journals_do_not_report_an_empty_history() {
        let app = managed_app();
        let mut req = request(Method::GET, "/api/v1/logs/access", "");
        req.headers_mut()
            .insert(header::COOKIE, app.cookie.parse().unwrap());
        let response = app.call(req).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(error_code(&body), Some("access_log_unavailable"));
    }

    #[tokio::test]
    async fn logins_attribute_only_issued_sessions_and_never_echo_input() {
        let app = managed_app();
        for (name, status) in [
            ("unknown-name", StatusCode::FORBIDDEN),
            ("admin", StatusCode::OK),
        ] {
            let input = serde_json::json!({"username": name, "password": "fixture-password"});
            let login = request(Method::POST, "/api/v1/auth/login", &input.to_string());
            assert_eq!(app.call(login).await.status(), status);
        }
        let mut req = request(Method::GET, "/api/v1/logs/audit", "");
        req.headers_mut()
            .insert(header::COOKIE, app.cookie.parse().unwrap());
        let response = app.call(req).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let page: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let rows = page["items"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["action"], "login_succeeded");
        assert!(rows[0]["actor_id"].is_string());
        assert_eq!(rows[1]["action"], "login_failed");
        assert!(rows[1]["actor_id"].is_null());
        assert_eq!(rows[1]["source_ip"], "127.0.0.1");
        for input in [
            "unknown-name",
            "fixture-password",
            "csrf_token",
            COOKIE_NAME,
        ] {
            assert!(!page.to_string().contains(input));
        }
    }
}
