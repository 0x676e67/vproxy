//! One mTLS protocol for node management.
//!
//! TLS supplies the private connection identity. Every store operation repeats
//! that identity's current ownership/DER authorization in its own transaction;
//! parsing an actor or revision from JSON never grants authority.

mod alerts;
pub(in crate::manage) mod changes;
pub(super) mod client;
pub(in crate::manage) mod presets;
mod routing;
mod runtime;
mod secrets;
mod traffic;
pub(in crate::manage) mod witness;
pub(in crate::manage) use crate::manage::views::{Credential, Page, Policy, User};
pub(in crate::manage) use client::{Offline, Query, RemoteError, Rpc, TransportError, request};
pub(in crate::manage) use presets::preset_catalog;
pub(in crate::manage) use secrets::CredentialSecret;

use axum::{
    Extension, Router,
    extract::{Path, State},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::*;
use crate::manage::{
    AdminId, NodeId,
    api::{NoQuery, policy_error as storage_error},
    policy,
    proxy::SettingsCatalog,
    store::{self, PageRequest},
    user_search, views,
};

const PREFIX: &str = "/node/v1/proxy";
const POLICY: Resource = Resource {
    name: "proxy_policy",
    limit: 32 * 1024,
};
const ENDPOINT_SETTINGS: Resource = Resource {
    name: "proxy_endpoints",
    limit: 256 * 1024,
};

/// Actual, twice-checked TLS identity evidence, never accepted from wire JSON.
/// Importers must repeat authorization and target-generation checks in the
/// transaction publishing a fetch; success here is not commit-time authority.
pub(in crate::manage) struct Fetched<T> {
    pub(in crate::manage) authorization: store::RemoteAuthorization,
    pub(in crate::manage) value: T,
}

/// The verified controller attributes a write to an administrator. The claim
/// accompanies the original request and never grants local authority.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
struct Delegated<T> {
    source_administrator_id: AdminId,
    #[serde(deserialize_with = "views::object")]
    request: T,
}

/// Every control reply identifies the actual target and fixed vocabulary.
/// Clients verify this only after TLS/local registration, never as identity.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'wire, T> {
    version: u8,
    node_id: &'wire str,
    resource: &'wire str,
    data: T,
}

/// A resource binds both halves of an RPC to one vocabulary and byte limit.
#[derive(Clone, Copy)]
struct Resource {
    name: &'static str,
    limit: usize,
}

pub(super) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/node/v1/proxy/policy", get(policy))
        .route("/node/v1/proxy/endpoint-settings", get(endpoint_settings))
        .nest(PREFIX, api::catalog::definition().into())
        .route(changes::PATH, post(changes::change))
        .merge(routing::routes())
        .merge(presets::routes())
        .merge(traffic::routes())
        .merge(alerts::routes())
        .merge(runtime::routes())
        .merge(secrets::routes())
}

async fn policy(
    State(state): State<Arc<AppState>>,
    Extension(peer): Extension<RemoteAuthorization>,
    _: NoQuery,
) -> Result<Response, ApiError> {
    let status = state
        .policy
        .status(Some(peer))
        .await
        .map_err(storage_error)?;
    if status.node_id != state.node_id {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "policy_unavailable",
        ));
    }
    POLICY.reply(&state.node_id, status)
}

async fn endpoint_settings(
    State(state): State<Arc<AppState>>,
    Extension(peer): Extension<RemoteAuthorization>,
    _: NoQuery,
) -> Result<Response, ApiError> {
    let settings = state
        .policy
        .endpoint_settings(&state.node_id, Some(peer))
        .await
        .map_err(storage_error)?;
    ENDPOINT_SETTINGS.reply(&state.node_id, settings)
}

impl axum::extract::FromRequestParts<Arc<AppState>> for api::catalog::Reader {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, ApiError> {
        let peer = parts
            .extensions
            .get::<RemoteAuthorization>()
            .cloned()
            .ok_or_else(|| ApiError::new(StatusCode::FORBIDDEN, "peer_not_authorized"))?;
        Ok(Self::Here {
            policy: state.policy.clone(),
            peer: Some((state.node_id.clone(), peer)),
        })
    }
}

pub(in crate::manage) fn policy_reply(
    node_id: &NodeId,
    value: impl Serialize,
) -> Result<Response, ApiError> {
    POLICY.reply(node_id, value)
}

/// Node write routes accept a single JSON representation over authenticated TLS.
pub(super) async fn request_json<T: serde::de::DeserializeOwned>(
    request: axum::extract::Request,
) -> Result<T, ApiError> {
    api::require_json(request.headers())?;
    api::json(request).await
}

impl Resource {
    fn decode<T: serde::de::DeserializeOwned>(
        self,
        bytes: &[u8],
        expected: &NodeId,
    ) -> io::Result<T> {
        let value: Envelope<'_, T> =
            serde_json::from_slice(bytes).map_err(|_| invalid("invalid node control response"))?;
        if value.version != PROTOCOL_VERSION
            || value.node_id != expected.as_str()
            || value.resource != self.name
        {
            return Err(invalid(
                "node response does not match the selected identity and protocol",
            ));
        }
        Ok(value.data)
    }

    /// Keep transient secrets in one bounded buffer until the HTTPS stack
    /// takes ownership. Serialization failures wipe partial output.
    fn reply(self, node_id: &NodeId, data: impl Serialize) -> Result<Response, ApiError> {
        let mut bytes = Zeroizing::new(vec![0; self.limit]);
        let mut remaining = bytes.as_mut_slice();
        serde_json::to_writer(
            &mut remaining,
            &Envelope {
                version: PROTOCOL_VERSION,
                node_id,
                resource: self.name,
                data,
            },
        )
        .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "response_too_large"))?;
        let length = self.limit - remaining.len();
        bytes.truncate(length);
        Ok((
            [(header::CONTENT_TYPE, "application/json")],
            std::mem::take(&mut *bytes),
        )
            .into_response())
    }
}

fn valid_secret(value: &str) -> bool {
    let mut decoded = Zeroizing::new([0; 32]);
    matches!(URL_SAFE_NO_PAD.decode_slice(value, &mut *decoded), Ok(32))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn bad(code: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, code)
}
/// A request reached the HTTP transport, but the authenticated response was
/// lost, invalid, or no longer attributable to this target. Never replay it.
#[derive(Debug, thiserror::Error)]
#[error("the remote operation may have taken effect")]
pub(in crate::manage) struct OutcomeUnknown;

impl OutcomeUnknown {
    pub(in crate::manage) fn error() -> io::Error {
        io::Error::other(Self)
    }
}
