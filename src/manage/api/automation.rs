//! Header-only machine authentication for local users and non-secret operations.
//!
//! Parsing never creates an administrator or grants authority. The store checks
//! the key again in the same transaction that reads users or manages operations.

use super::*;
use crate::manage::store::automation::{Credential, Error, Scope};

pub(super) type Key = Arc<Credential>;

const REALM: &str = "Bearer realm=\"vproxy\"";
const INVALID_TOKEN: &str = "Bearer realm=\"vproxy\", error=\"invalid_token\"";
const INVALID_REQUEST: &str = "Bearer realm=\"vproxy\", error=\"invalid_request\"";
const WRITE_SCOPE: &str =
    "Bearer realm=\"vproxy\", error=\"insufficient_scope\", scope=\"users:write\"";

/// A literal request and an OpenAPI template share the same grants. Only
/// their spelling of the operation id differs. HEAD follows the GET grant.
pub(in crate::manage) fn grant(
    method: &Method,
    path: &str,
    operation_id: impl FnOnce(&str) -> bool,
) -> Option<Scope> {
    let read = matches!(*method, Method::GET | Method::HEAD);
    let allowed = match path {
        "/api/v1/proxy/users" | "/api/v1/proxy/users/search" => {
            return read.then_some(Scope::UsersRead);
        }
        "/api/v1/proxy/user-operations" => read || *method == Method::POST,
        "/api/v1/proxy/user-operations/context" => read,
        path => {
            let tail = path.strip_prefix("/api/v1/proxy/user-operations/")?;
            match tail.strip_suffix("/execute") {
                Some(id) => *method == Method::POST && operation_id(id),
                None => read && operation_id(tail),
            }
        }
    };
    allowed.then_some(Scope::UsersWrite)
}

pub(super) fn enabled(method: &Method, uri: &Uri) -> bool {
    grant(method, uri.path(), |id| {
        // Reject nested or encoded separators before looking up a credential.
        // The handler validates the canonical resource id.
        id.len() == 22
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
    })
    .is_some()
}

/// Run at the outer boundary, including login, session and static fallbacks.
/// An Authorization header cannot be ignored in favor of an ambient Cookie.
/// Unsupported resources are denied before identity lookup; this is a route
/// policy decision, not a claim that an unverified token has a particular scope.
pub(super) fn validate_request(
    headers: &HeaderMap,
    method: &Method,
    uri: &Uri,
) -> Result<(), ApiError> {
    // Do not advertise Bearer as an authentication option on Cookie-only
    // resources. Their header-policy rejection has no HTTP challenge.
    let malformed = || {
        if enabled(method, uri) {
            invalid_request()
        } else {
            ApiError::new(StatusCode::BAD_REQUEST, "invalid_automation_authentication")
        }
    };
    if headers.contains_key(header::PROXY_AUTHORIZATION) {
        return Err(malformed());
    }
    let Some(_) = single_header(headers, header::AUTHORIZATION).map_err(|_| malformed())? else {
        return Ok(());
    };
    if headers.contains_key(header::COOKIE) || headers.contains_key("x-csrf-token") {
        return Err(malformed());
    }
    if !enabled(method, uri) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "automation_route_denied",
        ));
    }
    Ok(())
}

/// RFC 6750 section 2.1 allows one or more SP after the case-insensitive scheme.
/// Field OWS is not part of the credential; internal token bytes stay strict.
/// Unsupported schemes use a challenge without an error, while a malformed or
/// expired issued token uses invalid_token (section 3.1).
/// https://www.rfc-editor.org/rfc/rfc6750.html#section-2.1
/// https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1
pub(super) fn credential(headers: &HeaderMap) -> Result<Option<Key>, ApiError> {
    let Some(value) =
        single_header(headers, header::AUTHORIZATION).map_err(|_| invalid_request())?
    else {
        return Ok(None);
    };
    if value.len() > 256 {
        return Err(invalid_request());
    }
    let value = value.trim_matches([' ', '\t']);
    if value.contains('\t') {
        return Err(invalid_request());
    }
    let Some((scheme, token)) = value.split_once(' ') else {
        return Err(if value.eq_ignore_ascii_case("Bearer") {
            invalid_request()
        } else {
            authentication_required()
        });
    };
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(authentication_required());
    }
    Credential::parse(token.trim_start_matches(' '))
        .map(Arc::new)
        .map(Some)
        .map_err(storage_error)
}

/// These resources now support a real HTTP challenge; Cookie-only endpoints
/// retain their separate form/session semantics. No error attribute is sent
/// when no supported HTTP credential was supplied (RFC 6750 section 3.1).
pub(super) const fn authentication_required() -> ApiError {
    ApiError {
        status: StatusCode::UNAUTHORIZED,
        code: "authentication_required",
        challenge: Some(REALM),
    }
}

fn invalid_request() -> ApiError {
    ApiError {
        status: StatusCode::BAD_REQUEST,
        code: "invalid_automation_authentication",
        challenge: Some(INVALID_REQUEST),
    }
}

pub(super) fn storage_error(error: io::Error) -> ApiError {
    if let Some(error) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<Error>())
    {
        return match error {
            Error::Unauthorized => ApiError {
                status: StatusCode::UNAUTHORIZED,
                code: "invalid_token",
                challenge: Some(INVALID_TOKEN),
            },
            // Authentication is already checked inside the store snapshot;
            // never reveal a required scope for an invalid/revoked key.
            // https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1
            Error::InsufficientScope => ApiError {
                status: StatusCode::FORBIDDEN,
                code: "insufficient_scope",
                challenge: Some(WRITE_SCOPE),
            },
            Error::InvalidInput => ApiError::new(StatusCode::BAD_REQUEST, error.code()),
            Error::Conflict | Error::Capacity => ApiError::new(StatusCode::CONFLICT, error.code()),
        };
    }
    // I/O, SQL, worker and search errors keep their original storage class;
    // they must not become a false credential rejection.
    policy_error(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manage::{
        api::tests::{managed_app, request},
        store::automation::{self as identities, Scope},
    };
    use axum::body::Body;
    use http_body_util::BodyExt as _;
    use serde_json::Value;
    use zeroize::Zeroizing;

    const USERS: &str = "/api/v1/proxy/users";

    const OPERATIONS: &str = "/api/v1/proxy/user-operations";

    fn issue(state: &AppState, scope: Scope) -> (identities::View, Zeroizing<String>) {
        let mut token = Zeroizing::new(String::new());
        let view = identities::create(
            &state.directory,
            "API automation".parse().unwrap(),
            scope,
            3600,
            |value| {
                token.push_str(value);
                Ok(())
            },
        )
        .unwrap();
        (view, token)
    }

    fn authorized(method: Method, path: &str, token: &str) -> Request {
        let mut input = request(method, path, "null");
        let header = Zeroizing::new(format!("Bearer {token}"));
        input.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&header).unwrap(),
        );
        input
    }

    fn submission(node: &crate::manage::NodeId, path: &str, token: &str) -> Request {
        let mut input = authorized(Method::POST, path, token);
        input.headers_mut().remove(header::ORIGIN);
        *input.body_mut() = Body::from(
            serde_json::json!({
                "expected_node_id": node, "expected_revision":"1", "expected_epoch":"1",
                "change": { "action":"create_user", "name":"Automation user",
                            "protocols":["http"], "concurrent_limit":2 }
            })
            .to_string(),
        );
        input
    }

    async fn body(response: Response) -> Value {
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn the_outer_guard_never_falls_back_to_cookie_or_another_resource() {
        let app = managed_app();
        let (_, token) = issue(&app.state, Scope::UsersRead);
        let valid = Zeroizing::new(format!("Bearer {}", token.as_str()));
        for scheme in ["Bearer malformed", "Basic malformed", valid.as_str()] {
            let mut input = request(Method::GET, USERS, "");
            input
                .headers_mut()
                .insert(header::AUTHORIZATION, scheme.parse().unwrap());
            input
                .headers_mut()
                .insert(header::COOKIE, app.cookie.parse().unwrap());
            let response = app.call(input).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                response.headers()[header::WWW_AUTHENTICATE],
                INVALID_REQUEST
            );
        }
        for (method, path) in [
            (Method::POST, USERS),
            (Method::GET, "/api/v1/targets"),
            (Method::GET, "/api/v1/logs/access"),
            (Method::GET, "/api/v1/logs/access/summary"),
            (Method::POST, "/api/v1/logs/access/network"),
            (Method::GET, "/api/v1/logs/runtime"),
            (Method::GET, "/api/v1/logs/storage"),
            (Method::GET, "/api/v1/logs/audit"),
            (Method::GET, "/index.html"),
        ] {
            let response = app.call(authorized(method, path, &token)).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert!(!response.headers().contains_key(header::WWW_AUTHENTICATE));
            assert_eq!(
                body(response).await["error"]["code"],
                "automation_route_denied"
            );
        }
        let response = app
            .call(submission(&app.state.node.node_id, OPERATIONS, &token))
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(response.headers()[header::WWW_AUTHENTICATE], WRITE_SCOPE);
        let mut duplicate = authorized(Method::GET, USERS, &token);
        duplicate.headers_mut().append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer malformed"),
        );
        assert_eq!(app.call(duplicate).await.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn write_scope_uses_canonical_operations_and_same_principal_history_after_rotation() {
        let app = managed_app();
        let (identity, token) = issue(&app.state, Scope::UsersWrite);
        let reserved = app
            .call(submission(&app.state.node.node_id, OPERATIONS, &token))
            .await;
        assert_eq!(reserved.status(), StatusCode::CREATED);
        let reserved = body(reserved).await;
        let id = reserved["id"].as_str().unwrap();
        let path = format!("{OPERATIONS}/{id}");
        let execute = format!("{path}/execute");
        let saved = app
            .call(submission(&app.state.node.node_id, &execute, &token))
            .await;
        assert_eq!(saved.status(), StatusCode::OK);
        let saved = body(saved).await;
        assert_eq!(
            saved["result"],
            serde_json::json!({"state":"saved", "saved_revision":"2"})
        );

        let mut browser = request(Method::GET, &path, "null");
        browser
            .headers_mut()
            .insert(header::COOKIE, app.cookie.parse().unwrap());
        assert_eq!(app.call(browser).await.status(), StatusCode::NOT_FOUND);
        let (_, other) = issue(&app.state, Scope::UsersWrite);
        assert_eq!(
            app.call(authorized(Method::GET, &path, &other))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        let mut current = Zeroizing::new(String::new());
        identities::rotate(
            &app.state.directory,
            &identity.id,
            identity.generation,
            3600,
            |value| {
                current.push_str(value);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            app.call(authorized(Method::GET, &path, &token))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let recovered = app.call(authorized(Method::GET, &path, &current)).await;
        assert_eq!(recovered.status(), StatusCode::OK);
        assert_eq!(body(recovered).await, saved);
        let replay = app
            .call(submission(&app.state.node.node_id, &execute, &current))
            .await;
        assert_eq!(replay.status(), StatusCode::OK);
        assert_eq!(body(replay).await, saved);
        let read = app.call(authorized(Method::GET, USERS, &current)).await;
        assert_eq!(read.status(), StatusCode::OK);

        // A replay using the rotated key must leave the original attribution intact.
        let mut audit = request(Method::GET, "/api/v1/logs/audit?policy_revision=2", "");
        audit
            .headers_mut()
            .insert(header::COOKIE, app.cookie.parse().unwrap());
        let page = body(app.call(audit).await).await;
        let rows = page["items"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["source"], "automation");
        assert_eq!(rows[0]["actor_id"], identity.id.as_str());
        assert_eq!(rows[0]["actor_revision"], "1");
    }

    #[test]
    fn queued_reads_and_write_check_revocation_in_their_sql_workers() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let app = managed_app();
            let (identity, token) = issue(&app.state, Scope::UsersWrite);
            let (started, entered) = tokio::sync::oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel::<()>();
            // Dropping the sender on panic releases the worker too.
            let worker = tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                wait.recv_timeout(Duration::from_secs(5))
            });
            entered.await.unwrap();
            // The third page read must wait for a reader even when both
            // workers are occupied. No request may reuse the old authority.
            let mut pending = [
                submission(&app.state.node.node_id, OPERATIONS, &token),
                authorized(Method::GET, USERS, &token),
                authorized(Method::GET, OPERATIONS, &token),
                authorized(Method::GET, USERS, &token),
            ]
            .map(|request| Box::pin(app.call(request)));
            for request in &mut pending {
                assert!(futures_util::poll!(request).is_pending());
            }
            identities::revoke(&app.state.directory, &identity.id, identity.generation).unwrap();
            release.send(()).unwrap();
            for request in pending {
                let response = tokio::time::timeout(Duration::from_secs(5), request)
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                assert_eq!(response.headers()[header::WWW_AUTHENTICATE], INVALID_TOKEN);
                assert_eq!(body(response).await["error"]["code"], "invalid_token");
            }
            worker.await.unwrap().unwrap();
            let connection =
                rusqlite::Connection::open(app.state.directory.join("management.sqlite3")).unwrap();
            let reserved: i64 = connection
                .query_row("SELECT count(*) FROM user_operations", [], |row| row.get(0))
                .unwrap();
            assert_eq!(reserved, 0);
            assert_eq!(
                app.state.policy.reader().revision().unwrap(),
                Revision::INITIAL
            );
        });
    }
}
