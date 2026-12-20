//! The browser selects a local node or a registered peer by route. The
//! authenticated session supplies the administrator for either destination.

use axum::extract::FromRequestParts;
use utoipa::{
    PartialSchema, ToSchema,
    openapi::{Ref, RefOr, Schema},
};

use super::*;
use crate::manage::{
    changes::{Edit, Input, Saved},
    contract, controller,
    node::control::{Query, presets::PresetCatalog},
    policy::Coordinator,
    proxy::SettingsCatalog,
    views,
};

/// Mount identical handlers for a local session and a registered target.
/// Only local reads admit automation. The controller also checks the target
/// revision on each command before sending the enclosed request.
pub(super) fn mounted(
    local: &str,
    target: &str,
    routes: OpenApiRouter<Arc<AppState>>,
) -> OpenApiRouter<Arc<AppState>> {
    let mut remote = routes.clone();
    let api = remote.get_openapi_mut();
    let schemas = &mut api.components.get_or_insert_default().schemas;
    for item in api.paths.paths.values_mut() {
        if let Some(post) = &mut item.post
            && let Some(RefOr::T(body)) = &mut post.request_body
            && let Some(RefOr::T(content)) = body.content.get_mut("application/json")
            && let Some(RefOr::Ref(schema)) = &mut content.schema
            && let Some(name) = schema.ref_location.strip_prefix("#/components/schemas/")
            && let RefOr::T(Schema::Object(mut envelope)) = Registered::<()>::schema()
        {
            // Reuse the exact local reference, including nested generic arguments.
            let name = format!("{}_{name}", Registered::<()>::name());
            let request = std::mem::replace(schema, Ref::from_schema_name(&name));
            envelope.properties.insert("request".into(), request.into());
            schemas.insert(name, envelope.into());
        }
        for operation in item.get.iter_mut().chain(item.post.iter_mut()) {
            if let Some(id) = &mut operation.operation_id {
                id.push_str("_on_target");
            }
            operation.tags = Some(vec!["Targets".into()]);
            for status in ["502", "503", "504"] {
                operation
                    .responses
                    .responses
                    .entry(status.into())
                    .or_insert_with(|| contract::error().into());
            }
        }
    }
    OpenApiRouter::new()
        .nest(local, routes)
        .nest(target, remote)
}

pub(super) fn definition() -> OpenApiRouter<Arc<AppState>> {
    let routes = catalog::definition()
        .routes(routes!(get_proxy_policy))
        .routes(routes!(get_presets))
        .routes(routes!(get_health))
        .routes(routes!(change_proxy))
        .routes(routes!(get_endpoint_settings))
        .routes(routes!(secrets::read_proxy_password))
        .merge(runtime::definition());
    mounted("/api/v1/proxy", "/api/v1/targets/{id}/proxy", routes)
}

pub(super) enum Scope {
    Local(Arc<AppState>),
    Target {
        service: Arc<controller::Service>,
        id: NodeId,
    },
}

impl FromRequestParts<Arc<AppState>> for Scope {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, ApiError> {
        #[derive(Deserialize)]
        struct Mount {
            id: Option<NodeId>,
        }
        let ResourcePath(mount) = ResourcePath::<Mount>::from_request_parts(parts, state).await?;
        match mount.id {
            Some(id) => Ok(Self::Target {
                id,
                service: targets::service(state)?,
            }),
            None => Ok(Self::Local(state.clone())),
        }
    }
}

impl Scope {
    /// Only build the selected read. A registered node is never served from
    /// the controller's local policy when its connection fails.
    pub(super) async fn read<A, T: Serialize>(
        self,
        selection: A,
        local: impl AsyncFnOnce(&AppState, A) -> Result<T, ApiError>,
        remote: impl FnOnce(A) -> Query<T>,
    ) -> Result<Response, ApiError> {
        let value = match self {
            Self::Local(state) => local(&state, selection).await?,
            Self::Target { service, id } => service
                .remote(id, remote(selection))
                .await
                .map_err(targets::remote_error)?,
        };
        Ok(Json(value).into_response())
    }
}

#[utoipa::path(
    get, path = "/policy", tag = "Users",
    summary = "Read proxy policy status",
    description = "A null controller_node_id indicates local control. A node without a running proxy reports applied_revision as null. The durable receipt can still describe an earlier process.",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Node identity, policy and ownership from one snapshot.", body = views::Policy),
    )
)]
async fn get_proxy_policy(scope: Scope, _: NoQuery) -> Result<Response, ApiError> {
    scope
        .read(
            (),
            async |state, ()| state.policy.status(None).await.map_err(policy_error),
            |()| Query::policy(),
        )
        .await
}

/// Read persistent public-address settings
///
/// Metadata has its own revision and startup inventory generation. Detached
/// overrides describe past listeners and cannot create new ones.
#[utoipa::path(
    get, path = "/endpoint-settings", tag = "Proxy",
    extensions(
        ("x-vproxy-max-query-bytes" = json!(0)),
        ("x-vproxy-max-response-bytes" = json!(256 * 1024)),
    ),
    responses(
        (status = 200, description = "Listener inventory and saved overrides.", body = SettingsCatalog),
    )
)]
async fn get_endpoint_settings(scope: Scope, _: NoQuery) -> Result<Response, ApiError> {
    scope
        .read(
            (),
            async |state, ()| {
                state
                    .policy
                    .endpoint_settings(&state.node.node_id, None)
                    .await
                    .map_err(policy_error)
            },
            |()| Query::endpoint_settings(),
        )
        .await
}

#[utoipa::path(
    get, path = "/presets", tag = "TCP presets",
    summary = "Read the node's preset capability",
    description = "Read the configured preset backend. Readiness alone does not confirm application to any specific route or connection.",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Available presets at startup.", body = PresetCatalog),
    )
)]
async fn get_presets(scope: Scope, _: NoQuery) -> Result<Response, ApiError> {
    scope
        .read(
            (),
            async |state, ()| {
                Ok(crate::manage::node::control::preset_catalog(
                    &state.node.node_id,
                    state.policy.preset_config(),
                ))
            },
            |()| Query::preset_catalog(),
        )
        .await
}

#[utoipa::path(
    get, path = "/health", tag = "Health observations",
    summary = "Read the latest bounded health snapshot",
    description = "Read observations without starting a probe. Missing or expired measurements indicate unknown health.",
    params(pagination::Health),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES))),
    responses(
        (status = 200, description = "Latest address checks with boot and catalog provenance.", body = crate::manage::health::Snapshot),
    )
)]
async fn get_health(scope: Scope, uri: Uri) -> Result<Response, ApiError> {
    scope
        .read(
            pagination::health(&uri)?,
            async |state, page| {
                let unavailable =
                    || ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "health_unavailable");
                let observer = state.health.as_ref().ok_or_else(unavailable)?;
                observer.snapshot(Some(&page)).map_err(|_| unavailable())
            },
            Query::health,
        )
        .await
}

/// The browser submits the same command to either route. Only the controller
/// uses the registration revision. It is never forwarded as policy authority.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
pub(super) struct Registered<T> {
    expected_target_revision: Revision,
    #[serde(deserialize_with = "views::object")]
    request: T,
}

pub(super) enum Executor {
    Local(Arc<Coordinator>),
    Target {
        service: Arc<controller::Service>,
        revision: Revision,
    },
}

impl Scope {
    pub(super) async fn command<T: DeserializeOwned>(
        self,
        request: Request,
        node: fn(&T) -> &NodeId,
    ) -> Result<(Executor, T), ApiError> {
        no_query(request.uri())?;
        let (executor, selected, input) = match self {
            Self::Local(state) => (
                Executor::Local(state.policy.clone()),
                state.node.node_id.clone(),
                json(request).await?,
            ),
            Self::Target { service, id } => {
                let Registered {
                    expected_target_revision,
                    request,
                } = json(request).await?;
                (
                    Executor::Target {
                        service,
                        revision: expected_target_revision,
                    },
                    id,
                    request,
                )
            }
        };
        if node(&input) != &selected {
            return Err(ApiError::new(StatusCode::CONFLICT, "target_mismatch"));
        }
        Ok((executor, input))
    }
}

/// Apply one proxy change
///
/// Supply the selected node ID and ownership epoch. Policy edits require
/// saved_revision. Endpoint edits use the settings revision and inventory
/// generation. Local changes require local ownership. For a registered
/// target, wrap the change in request and supply expected_target_revision.
/// The controller sends it once over mTLS without queueing offline work.
/// A timeout or lost reply can follow a commit. Reload the affected resource
/// before deciding whether to submit another change.
#[utoipa::path(
    post, path = "/changes", tag = "Proxy",
    request_body = Input<Edit>,
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Saved change and publication result.", body = Saved),
        (status = 409, description = "Node, ownership, revision or policy conflict.", body = ErrorBody),
        (status = 503, description = "The change or publication result is unavailable.", body = ErrorBody),
    )
)]
async fn change_proxy(
    scope: Scope,
    Extension(actor): Extension<AdminId>,
    request: Request,
) -> Result<Json<Saved>, ApiError> {
    let (executor, input) = scope
        .command(request, |input: &Input| &input.expected_node_id)
        .await?;
    let saved = match executor {
        Executor::Local(policy) => policy
            .change(actor, None, input)
            .await
            .map_err(policy_error)?,
        Executor::Target { service, revision } => service
            .change(actor, revision, input)
            .await
            .map_err(targets::remote_error)?,
    };
    Ok(Json(saved))
}
