//! Project known tracing events from this service onto fixed public summaries.

use super::*;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
enum RuntimeLogLevel {
    Info,
    Warn,
    Error,
}

#[derive(Serialize, utoipa::ToSchema)]
struct RuntimeLogEntry {
    /// Journal receipt time, in Unix milliseconds.
    observed_at_unix_ms: Counter,
    level: RuntimeLogLevel,
    component: &'static str,
    message: &'static str,
}

#[derive(Serialize, utoipa::ToSchema)]
pub(in crate::manage::api) struct RuntimeLogPage {
    items: Vec<RuntimeLogEntry>,
    /// More matches exist, or the journal could only be searched in part.
    truncated: bool,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct RuntimeQuery {
    /// Exact severity, not a minimum.
    level: Option<RuntimeLogLevel>,
    /// Inclusive journal receipt time in Unix milliseconds.
    since_unix_ms: Option<Counter>,
    /// Exclusive journal receipt time in Unix milliseconds.
    until_unix_ms: Option<Counter>,
}

#[utoipa::path(
    get, path = "/api/v1/logs/runtime", tag = "Operations",
    summary = "Search this service's runtime events in the local systemd journal",
    description = "Up to 128 recognized events across runs of this service, newest first. Summaries exclude dynamic fields, proxy requests and raw journal messages. Narrow the time interval if truncated.",
    params(RuntimeQuery),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES)), ("x-vproxy-max-response-bytes" = json!(65536))),
    responses(
        (status = 200, description = "Local service event summaries.", body = RuntimeLogPage),
        (status = 400, description = "invalid_query for invalid filters or an empty, inverted or unrepresentable interval.", body = ErrorBody),
        (status = 503, description = "access_log_unavailable if the local service journal cannot be read or identified.", body = ErrorBody)
    )
)]
pub(in crate::manage::api) async fn runtime_log(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<RuntimeLogPage>, ApiError> {
    let query: RuntimeQuery =
        pagination::parameters(&uri, pagination::MAX_QUERY_BYTES).ok_or_else(invalid_query)?;
    let bounds = bounds(query.since_unix_ms, query.until_unix_ms).ok_or_else(invalid_query)?;
    state
        .policy
        .read(move |_| events(query.level, bounds))
        .await
        .map(Json)
        .map_err(journal_unavailable)
}

#[cfg(not(target_os = "linux"))]
fn events(_: Option<RuntimeLogLevel>, _: (u64, u64)) -> io::Result<RuntimeLogPage> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(target_os = "linux")]
fn events(level: Option<RuntimeLogLevel>, bounds: (u64, u64)) -> io::Result<RuntimeLogPage> {
    let (items, truncated) = scan(bounds, |message, time| {
        Ok(decode(message, time)
            .filter(|event| level.is_none_or(|expected| event.level == expected)))
    })?;
    Ok(RuntimeLogPage { items, truncated })
}

// journald sees stderr as one stream. The severity and target are part of
// FmtSubscriber's line. Only static text may cross the API boundary.
#[cfg(any(target_os = "linux", test))]
fn decode(line: &str, time: u64) -> Option<RuntimeLogEntry> {
    use RuntimeLogLevel::*;

    let (first, rest) = line.trim_start().split_once(' ')?;
    let (severity, rest) = if first.as_bytes().get(10) == Some(&b'T') && first.ends_with('Z') {
        rest.trim_start().split_once(' ')?
    } else {
        (first, rest)
    };
    let level = match severity {
        "INFO" => Info,
        "WARN" => Warn,
        "ERROR" => Error,
        _ => return None,
    };
    let (target, text) = rest
        .trim_start()
        .strip_prefix("vproxy::")?
        .split_once(": ")?;
    let (component, summaries): (_, &[&str]) = match (target, level) {
        ("manage::api", Info) => (
            "management",
            &[
                "management service starting",
                "management HTTPS API listening",
                "node mTLS API listening",
                "ACME challenge-only HTTP listener ready",
                "management service stopped",
            ],
        ),
        ("manage::api", Warn) => (
            "management",
            &[
                "cannot store administrator login audit",
                "management accept temporarily unavailable; retrying",
            ],
        ),
        ("manage::api", Error) => (
            "management",
            &[
                "management service exited with an error",
                "management stopped after an earlier proxy drain error",
                "managed proxy completion reported an error after an earlier service error",
                "managed service cleanup failed after earlier service error",
                "final traffic checkpoint failed after an earlier service error",
            ],
        ),
        ("manage::node", Warn) => ("node", &["node accept temporarily unavailable; retrying"]),
        ("manage::acme", Info) => ("acme", &["ACME browser certificate saved and activated"]),
        ("manage::acme", Warn) => (
            "acme",
            &[
                "ACME staging selected; issued certificates are not browser-trusted",
                "ACME issuance unavailable; durable state and current identity retained",
                "ACME durable identity could not be reloaded",
            ],
        ),
        ("manage::acme::http", Warn) => (
            "acme",
            &["ACME HTTP accept temporarily unavailable; retrying"],
        ),
        ("manage::traffic", Warn) => (
            "traffic",
            &["traffic checkpoint delayed; live counters retained"],
        ),
        ("manage::store::traffic::write", Warn) => (
            "traffic",
            &[
                "previous traffic run did not close cleanly, final bytes may be missing",
                "traffic history capacity reached, checkpoint omitted new windows",
                "traffic clock unavailable or discontinuous",
            ],
        ),
        ("manage::remote_traffic", Warn) => (
            "node",
            &[
                "remote observation target scan delayed",
                "remote operations directory reconciliation delayed",
                "remote operations cache update delayed",
            ],
        ),
        ("manage::alerts::collect", Info) => {
            ("alerts", &["operations observation collection resumed"])
        }
        ("manage::alerts::collect", Warn) => {
            ("alerts", &["operations observation collection incomplete"])
        }
        ("manage::alerts::journal", Info) => (
            "alerts",
            &["operations history persistence resumed; awaiting a new observation"],
        ),
        ("manage::alerts::journal", Warn) => (
            "alerts",
            &["operations history persistence unavailable; prior evidence retained"],
        ),
        ("manage::notifications", Warn) => (
            "notifications",
            &[
                "webhook result could not be recorded; inspect delivery status",
                "webhook journal is unavailable; no request submitted",
            ],
        ),
        ("manage::proxy::service::managed", Warn) => {
            ("proxy", &["managed service did not reach desired state"])
        }
        ("server::auto", Info) => ("proxy", &["Http(s)/Socks5 proxy server listening"]),
        ("server::http", Info) => ("proxy", &["Http(s) proxy server listening"]),
        ("server::masque", Info) => ("proxy", &["HTTP/3 CONNECT-UDP proxy server listening"]),
        ("server::socks", Info) => ("proxy", &["Socks5 proxy server listening"]),
        _ => return None,
    };
    let message = summaries.iter().copied().find(|summary| {
        let Some(tail) = text.strip_prefix(summary) else {
            return false;
        };
        tail.is_empty()
            || tail.starts_with(" on ")
            || tail
                .strip_prefix(' ')
                .and_then(|fields| fields.split_ascii_whitespace().next())
                .is_some_and(|field| field.contains('='))
    })?;
    Some(RuntimeLogEntry {
        observed_at_unix_ms: Counter(time),
        level,
        component,
        message,
    })
}

#[test]
fn only_recognized_runtime_summaries_cross_the_journal_boundary() {
    let started = decode("2026-12-26T12:00:00Z  INFO vproxy::manage::api: management HTTPS API listening address=192.0.2.5:8443", 123).unwrap();
    assert_eq!(started.message, "management HTTPS API listening");
    let failed = decode(" WARN vproxy::manage::acme: ACME issuance unavailable; durable state and current identity retained kind=Other reason=https://private.invalid/token", 124).unwrap();
    assert_eq!(failed.component, "acme");
    assert!(!failed.message.contains("private"));
    for unrelated in [
        "INFO vproxy::server::activity: proxy access source_ip=192.0.2.5",
        "INFO other::manage::api: management HTTPS API listening",
        "WARN vproxy::manage::api: management HTTPS API listening",
        "INFO vproxy::manage::api: management HTTPS API listening failed",
    ] {
        assert!(decode(unrelated, 123).is_none());
    }
}
