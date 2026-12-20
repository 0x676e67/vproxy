//! Read the same catalog locally, through a registered target or over node TLS.
//! Authentication selects the reader. Each endpoint parses its arguments once
//! and pairs one database query with the corresponding typed RPC.

use super::*;
use crate::access::{
    AddressId, PoolId, PrefixId, UserId,
    presets::{PoolPreset, UserPreset},
    routing::RoutePermission,
};
use crate::manage::{
    controller,
    node::control::{self, Query},
    policy::Coordinator,
    store, user_search, views,
};

pub(in crate::manage) fn definition<S>() -> OpenApiRouter<S>
where
    S: Clone + Send + Sync + 'static,
    Reader: FromRequestParts<S, Rejection = ApiError>,
{
    OpenApiRouter::new()
        .routes(routes!(list_users))
        .routes(routes!(search_users))
        .routes(routes!(list_credentials))
        .routes(routes!(list_prefixes))
        .routes(routes!(list_addresses))
        .routes(routes!(get_address))
        .routes(routes!(list_pools))
        .routes(routes!(list_pool_members))
        .routes(routes!(get_user_routing))
        .routes(routes!(get_user_presets))
        .routes(routes!(get_pool_preset))
}

pub(in crate::manage) enum Reader {
    Here {
        policy: Arc<Coordinator>,
        peer: Option<(NodeId, store::RemoteAuthorization)>,
    },
    Target {
        service: Arc<controller::Service>,
        id: NodeId,
    },
}

impl FromRequestParts<Arc<AppState>> for Reader {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, ApiError> {
        use super::scope::Scope;
        Ok(match Scope::from_request_parts(parts, state).await? {
            Scope::Local(state) => Self::Here {
                policy: state.policy.clone(),
                peer: None,
            },
            Scope::Target { service, id } => Self::Target { service, id },
        })
    }
}

/// The RPC fixes the response type for both branches. Pages already carry
/// the snapshot revision. Single resources pair it with the selected record.
impl Reader {
    async fn read<A, T, V>(
        self,
        args: A,
        load: impl FnOnce(store::Catalog<'_>, A) -> io::Result<T> + Send + 'static,
        request: impl FnOnce(A) -> Query<V>,
    ) -> Result<Response, ApiError>
    where
        A: Send + 'static,
        T: Send + 'static,
        V: From<T> + Serialize + Send,
    {
        match self {
            Self::Target { service, id } => {
                let value = service
                    .remote(id, request(args))
                    .await
                    .map_err(targets::remote_error)?;
                Ok(Json(value).into_response())
            }
            Self::Here { policy, peer } => {
                let (node_id, authorization) = peer.unzip();
                let result = policy
                    .read(move |directory| {
                        let catalog = store::Catalog::new(directory, authorization.as_ref());
                        load(catalog, args)
                    })
                    .await
                    .map_err(automation::storage_error)?;
                let value = V::from(result);
                match node_id {
                    Some(id) => control::policy_reply(&id, value),
                    None => Ok(Json(value).into_response()),
                }
            }
        }
    }
}

#[derive(Deserialize)]
pub(super) struct Resource<T> {
    pub(super) resource: T,
}

#[utoipa::path(
    get, path = "/users", tag = "Users",
    summary = "Read one user page",
    description = "Users are ordered by ID. Each page reads a single policy revision. Continue with the last ID and unchanged filters. Deleted users are hidden by default. Supply one canonical decimal limit without leading zeroes. Duplicate or unknown fields fail.",
    params(pagination::Users),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES))),
    responses(
        (status = 200, description = "Public user metadata without credentials or verifiers.", body = views::Page<views::User>),
    )
)]
async fn list_users(
    reader: Reader,
    key: Option<Extension<automation::Key>>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let selection = pagination::users(&uri)?;
    reader
        .read(
            selection,
            move |db, (page, deleted)| {
                db.users(key.as_ref().map(|key| key.0.as_ref()))
                    .list(page, deleted)
            },
            |(page, deleted)| Query::users(page, deleted),
        )
        .await
}

#[utoipa::path(
    get, path = "/users/search", tag = "Users",
    summary = "Find users by name or exact ID",
    description = "Form-encode a name or a complete ID. Name matching uses Unicode lowercase and literal substring search without normalization. Exact ID matching is case-sensitive and rejects a cursor. Keep search options fixed when continuing. Restart explicitly after a 409 user_search_changed. Malformed escapes or UTF-8 and duplicate or unknown fields fail.",
    params(user_search::Parameters),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES))),
    responses(
        (status = 200, description = "Matching public users in ID order. A cursor binds an observation and grants no authority.", body = views::Page<views::User, user_search::UserSearchCursor>),
    )
)]
async fn search_users(
    reader: Reader,
    key: Option<Extension<automation::Key>>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let query = user_search::Query::parse(uri.query()).map_err(policy_error)?;
    reader
        .read(
            query,
            move |db, query| {
                db.users(key.as_ref().map(|key| key.0.as_ref()))
                    .search(&query)
            },
            Query::search_users,
        )
        .await
}

#[utoipa::path(
    get, path = "/credentials", tag = "Credentials",
    summary = "Read one proxy credential metadata page",
    description = "Credential IDs are ordered within each snapshot. An optional user_id narrows the results. Revoked credentials remain visible. Use the last credential ID for the next page. Duplicate or unknown fields fail.",
    params(pagination::Credentials),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES))),
    responses(
        (status = 200, description = "Credential metadata without secrets or verifiers.", body = views::Page<views::Credential>),
    )
)]
async fn list_credentials(reader: Reader, uri: Uri) -> Result<Response, ApiError> {
    reader
        .read(
            pagination::credentials(&uri)?,
            |db, (page, user)| db.list_credentials(page, user.as_ref()),
            |(page, user)| Query::credentials(page, user),
        )
        .await
}

#[utoipa::path(
    get, path = "/prefixes", tag = "IP inventory",
    summary = "List registered IP prefixes",
    description = "Use the last ID for the next page. Each page can observe a newer policy revision. Duplicate or unknown fields fail.",
    params(pagination::Prefixes),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES))),
    responses(
        (status = 200, description = "Registered prefixes. Registration leaves OS settings unchanged.", body = views::Page<views::Prefix, PrefixId>),
    )
)]
async fn list_prefixes(reader: Reader, uri: Uri) -> Result<Response, ApiError> {
    reader
        .read(
            pagination::prefixes(&uri)?,
            |db, page| db.prefixes(page).map(views::Page::project),
            Query::prefixes,
        )
        .await
}

#[utoipa::path(
    get, path = "/addresses", tag = "IP inventory",
    summary = "List registered concrete addresses",
    description = "Use the last ID for the next page. Each page can observe a newer policy revision.",
    params(pagination::Addresses),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES))),
    responses(
        (status = 200, description = "Registered address metadata.", body = views::Page<views::Address, AddressId>),
    )
)]
async fn list_addresses(reader: Reader, uri: Uri) -> Result<Response, ApiError> {
    reader
        .read(
            pagination::addresses(&uri)?,
            |db, page| db.addresses(page).map(views::Page::project),
            Query::addresses,
        )
        .await
}

#[utoipa::path(
    get, path = "/addresses/{resource}", tag = "IP inventory",
    summary = "Read one registered concrete address",
    description = "Read one canonical ID without a query string. The address and global policy revision come from the same snapshot. The address revision cannot exceed the policy revision. Retired addresses remain readable. This read leaves host configuration and health probes untouched.",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Address and admission state at the indicated policy revision.", body = views::Versioned<views::Address>),
        (status = 404, description = "resource_not_found when the address ID is unknown.", body = ErrorBody),
    )
)]
async fn get_address(
    reader: Reader,
    _: NoQuery,
    ResourcePath(path): ResourcePath<Resource<AddressId>>,
) -> Result<Response, ApiError> {
    reader
        .read(path.resource, |db, id| db.address(&id), Query::address)
        .await
}

#[utoipa::path(
    get, path = "/pools", tag = "IP inventory",
    summary = "List address pools",
    description = "Pool members have a separate paginated resource.",
    params(pagination::Pools),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES))),
    responses(
        (status = 200, description = "Registered pool metadata.", body = views::Page<views::Pool, PoolId>),
    )
)]
async fn list_pools(reader: Reader, uri: Uri) -> Result<Response, ApiError> {
    reader
        .read(
            pagination::pools(&uri)?,
            |db, page| db.pools(page).map(views::Page::project),
            Query::pools,
        )
        .await
}

#[utoipa::path(
    get, path = "/pools/{resource}/members", tag = "IP inventory",
    summary = "List a pool's address IDs",
    description = "Each page observes one policy revision. Use the last address ID to continue.",
    params(pagination::Addresses),
    extensions(("x-vproxy-max-query-bytes" = json!(pagination::MAX_QUERY_BYTES))),
    responses(
        (status = 200, description = "Member address IDs.", body = views::Page<AddressId, AddressId>),
    )
)]
async fn list_pool_members(
    reader: Reader,
    ResourcePath(path): ResourcePath<Resource<PoolId>>,
    uri: Uri,
) -> Result<Response, ApiError> {
    reader
        .read(
            (path.resource, pagination::addresses(&uri)?),
            |db, (id, page)| db.pool_members(&id, page),
            |(id, page)| Query::pool_members(&id, page),
        )
        .await
}

#[utoipa::path(
    get, path = "/users/{resource}/routing", tag = "IP inventory",
    summary = "Read one user's route grants",
    description = "Reading or saving a grant does not test an exit.",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Permission and its policy revision.", body = views::Versioned<RoutePermission>),
    )
)]
async fn get_user_routing(
    reader: Reader,
    _: NoQuery,
    ResourcePath(path): ResourcePath<Resource<UserId>>,
) -> Result<Response, ApiError> {
    reader
        .read(
            path.resource,
            |db, id| db.route_permission(&id),
            Query::user_routing,
        )
        .await
}

#[utoipa::path(
    get, path = "/users/{resource}/presets", tag = "TCP presets",
    summary = "Read one user's preset grant",
    description = "A missing grant gives no additional permissions.",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Policy revision and explicit grant.", body = views::Versioned<UserPreset>),
    )
)]
async fn get_user_presets(
    reader: Reader,
    _: NoQuery,
    ResourcePath(path): ResourcePath<Resource<UserId>>,
) -> Result<Response, ApiError> {
    reader
        .read(
            path.resource,
            |db, id| db.user_presets(&id),
            Query::user_presets,
        )
        .await
}

#[utoipa::path(
    get, path = "/pools/{resource}/presets", tag = "TCP presets",
    summary = "Read one pool's suggested preset",
    description = "A pool default cannot grant additional user permissions.",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    responses(
        (status = 200, description = "Policy revision and explicit pool default.", body = views::Versioned<PoolPreset>),
    )
)]
async fn get_pool_preset(
    reader: Reader,
    _: NoQuery,
    ResourcePath(path): ResourcePath<Resource<PoolId>>,
) -> Result<Response, ApiError> {
    reader
        .read(
            path.resource,
            |db, id| db.pool_preset(&id),
            Query::pool_preset,
        )
        .await
}
