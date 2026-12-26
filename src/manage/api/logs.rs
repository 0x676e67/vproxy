//! Local administrator reads. These routes have no registered-target mount.

use super::*;
use crate::manage::store::audit::{self, AuditLogPage, ResourceId};
use crate::server::activity::{self, AccessLogPage};

#[utoipa::path(
    get, path = "/api/v1/logs/access", tag = "Operations",
    summary = "Read recent proxy decisions in this process",
    description = "Newest first. Restart clears this short cache. A truncated result means at least one decision was skipped or evicted. Several users can share one peer IP.",
    extensions(("x-vproxy-max-query-bytes" = json!(0)), ("x-vproxy-max-response-bytes" = json!(65536))),
    responses((status = 200, description = "Recent local proxy decisions.", body = AccessLogPage))
)]
pub(super) async fn access_log(_: NoQuery) -> Json<AccessLogPage> {
    Json(activity::recent())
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
