//! Local administrator reads. These routes have no registered-target mount.

pub(super) mod network;
pub(super) mod runtime;
pub(super) mod storage;
pub(super) mod summary;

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

fn invalid_query() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_query")
}

fn journal_unavailable(_: io::Error) -> ApiError {
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "access_log_unavailable")
}

// sdjournal takes inclusive microsecond bounds.
fn bounds(since: Option<Counter>, until: Option<Counter>) -> Option<(u64, u64)> {
    let first = since.map_or(0, Counter::get).checked_mul(1000)?;
    let last = match until {
        Some(end) => end.get().checked_mul(1000)?.checked_sub(1)?,
        None => u64::MAX,
    };
    (first <= last).then_some((first, last))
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
    let query: AccessQuery =
        pagination::parameters(&uri, pagination::MAX_QUERY_BYTES).ok_or_else(invalid_query)?;
    let bounds = bounds(query.since_unix_ms, query.until_unix_ms).ok_or_else(invalid_query)?;
    let node = state.node.node_id.clone();
    state
        .policy
        .read(move |_| history(&node, query.source_ip, query.outcome, bounds))
        .await
        .map(Json)
        .map_err(journal_unavailable)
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

/// Visit the scoped service journal newest first. A full page can stop early.
/// A malformed event leaves a gap but does not hide older records.
#[cfg(target_os = "linux")]
fn visit_journal(
    (first, last): (u64, u64),
    mut visit: impl FnMut(&str, u64) -> io::Result<bool>,
) -> io::Result<bool> {
    const SCAN_LIMIT: usize = 32_768;
    let started = Instant::now();
    let entries = service_journal()?
        .since_realtime(first)
        .until_realtime(last)
        .iter()
        .map_err(io::Error::other)?;
    let mut truncated = false;
    for (index, entry) in entries.enumerate() {
        let entry = entry.map_err(io::Error::other)?;
        if index == SCAN_LIMIT || started.elapsed() >= REQUEST_TIMEOUT / 2 {
            return Ok(true);
        }
        let Some(message) = entry
            .get("MESSAGE")
            .and_then(|bytes| str::from_utf8(bytes).ok())
        else {
            continue;
        };
        match visit(message, entry.realtime_usec() / 1000) {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(_) => truncated = true,
        }
    }
    Ok(truncated)
}

#[cfg(target_os = "linux")]
fn scan<T>(
    bounds: (u64, u64),
    decode: impl Fn(&str, u64) -> io::Result<Option<T>>,
) -> io::Result<(Vec<T>, bool)> {
    const PAGE_SIZE: usize = 128;
    let mut items = Vec::new();
    let truncated = visit_journal(bounds, |message, time| {
        if let Some(item) = decode(message, time)? {
            if items.len() == PAGE_SIZE {
                return Ok(true);
            }
            items.push(item);
        }
        Ok(false)
    })?;
    Ok((items, truncated))
}

#[cfg(target_os = "linux")]
fn history(
    node: &NodeId,
    source_ip: Option<IpAddr>,
    outcome: Option<Outcome>,
    bounds: (u64, u64),
) -> io::Result<AccessLogPage> {
    let (items, truncated) = scan(bounds, |message, time| {
        let entry = crate::server::activity::decode(message, time, node.as_str())?;
        Ok(entry.filter(|item| {
            source_ip.is_none_or(|ip| item.source_ip == ip)
                && outcome.is_none_or(|expected| item.outcome == expected)
        }))
    })?;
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
    let query: Parameters =
        pagination::parameters(&uri, pagination::MAX_QUERY_BYTES).ok_or_else(invalid_query)?;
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
        assert_eq!(
            bounds(query.since_unix_ms, query.until_unix_ms),
            Some((8000, 8999))
        );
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
                parse(text)
                    .and_then(|query| bounds(query.since_unix_ms, query.until_unix_ms))
                    .is_none(),
                "{text}"
            );
        }
    }

    #[tokio::test]
    async fn journal_reads_are_local_and_reject_unsupported_queries() {
        let app = managed_app();
        let get = |path: &str| {
            let mut req = request(Method::GET, path, "");
            req.headers_mut()
                .insert(header::COOKIE, app.cookie.parse().unwrap());
            app.call(req)
        };
        for path in [
            "/api/v1/logs/access/summary?outcome=denied",
            "/api/v1/logs/runtime?level=debug",
            "/api/v1/logs/runtime?unit=other.service",
            "/api/v1/logs/storage?node=other",
        ] {
            assert_eq!(get(path).await.status(), StatusCode::BAD_REQUEST);
        }
        for log in ["access/summary", "runtime", "storage"] {
            let path = format!("/api/v1/targets/AAAAAAAAAAAAAAAAAAAAAA/logs/{log}");
            assert_eq!(get(&path).await.status(), StatusCode::NOT_FOUND);
        }
        #[cfg(not(target_os = "linux"))]
        for log in ["access", "access/summary", "runtime", "storage"] {
            let response = get(&format!("/api/v1/logs/{log}")).await;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(error_code(&body), Some("access_log_unavailable"));
        }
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
