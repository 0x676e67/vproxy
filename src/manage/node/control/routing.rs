//! Validate remote routing results and expose node-local health observations.

use super::*;
use crate::access::{AddressId, Id, PoolId, PrefixId, Revision, UserId};
use crate::{
    access::routing::{self as model, ResourceState},
    manage::{
        api::pagination,
        health,
        store::RoutingMutation,
        views::{self, Address, Pool, Prefix, Versioned},
    },
};
use std::collections::HashSet;

pub(super) fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/node/v1/proxy/health", get(observations))
}

async fn observations(
    State(state): State<Arc<AppState>>,
    Extension(authorization): Extension<RemoteAuthorization>,
    uri: http::Uri,
) -> Result<Response, ApiError> {
    let page = pagination::health(&uri)?;
    let handle = state.health.clone();
    let snapshot = state
        .policy
        .read(move |directory| {
            store::remote_authorized(directory, &authorization, || {
                handle
                    .as_ref()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::Unsupported, "health observer not configured")
                    })?
                    .snapshot(Some(&page))
            })
        })
        .await
        .map_err(|e| {
            if e.kind() == io::ErrorKind::Unsupported {
                ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "health_unavailable")
            } else {
                storage_error(e)
            }
        })?;
    POLICY.reply(&state.node_id, snapshot)
}

fn page_path<T>(resource: &str, request: &PageRequest<Id<T>>) -> String {
    let query = client::pagination(request).finish();
    format!("{PREFIX}/{resource}?{query}")
}

impl<T: serde::de::DeserializeOwned, Target: 'static> Query<Page<T, Id<Target>>> {
    fn routing_page(
        resource: &str,
        request: PageRequest<Id<Target>>,
        inspect: impl Fn(&T) -> io::Result<(&Id<Target>, Option<Revision>)> + Send + 'static,
    ) -> Self {
        let path = page_path(resource, &request);
        Self::get(path, POLICY, move |page, _| {
            page.check(&request, |item| {
                let (id, revision) = inspect(item)?;
                if revision.is_some_and(|value| value > page.revision) {
                    return Err(invalid("routing resource is newer than its page"));
                }
                Ok(id)
            })
        })
    }
}

impl Query<Page<Prefix, PrefixId>> {
    pub(in crate::manage) fn prefixes(request: PageRequest<PrefixId>) -> Self {
        Self::routing_page("prefixes", request, |prefix| {
            validate_prefix(prefix)?;
            Ok((&prefix.id, Some(prefix.revision)))
        })
    }
}

impl Query<Page<Address, AddressId>> {
    pub(in crate::manage) fn addresses(request: PageRequest<AddressId>) -> Self {
        Self::routing_page("addresses", request, |address| {
            validate_address(address)?;
            Ok((&address.id, Some(address.revision)))
        })
    }
}

impl Query<Versioned<Address>> {
    pub(in crate::manage) fn address(address_id: AddressId) -> Self {
        let path = format!("{PREFIX}/addresses/{address_id}");
        Self::get(path, POLICY, move |value, _| {
            validate_address(&value.item)?;
            if value.item.id != address_id || value.item.revision > value.revision {
                return Err(invalid(
                    "address does not match the requested catalog identity",
                ));
            }
            Ok(())
        })
    }
}

impl Query<Page<Pool, PoolId>> {
    pub(in crate::manage) fn pools(request: PageRequest<PoolId>) -> Self {
        Self::routing_page("pools", request, |pool| {
            validate_pool(pool)?;
            Ok((&pool.id, Some(pool.revision)))
        })
    }
}

impl Query<Page<AddressId, AddressId>> {
    pub(in crate::manage) fn pool_members(
        pool_id: &PoolId,
        request: PageRequest<AddressId>,
    ) -> Self {
        let path = format!("pools/{pool_id}/members");
        Self::routing_page(&path, request, |id| Ok((id, None)))
    }
}

impl Query<Versioned<model::RoutePermission>> {
    pub(in crate::manage) fn user_routing(user_id: UserId) -> Self {
        let path = format!("{PREFIX}/users/{user_id}/routing");
        Self::get(path, POLICY, move |value, _| {
            value.item.validate_grants()?;
            if value.item.user_id != user_id {
                return Err(invalid("routing permission belongs to another user"));
            }
            Ok(())
        })
    }
}

impl Query<health::Snapshot> {
    pub(in crate::manage) fn health(request: PageRequest<AddressId>) -> Self {
        let path = page_path("health", &request);
        Self::get(path, POLICY, move |value, _| {
            validate_health(value, &request)
        })
    }
}

fn validate_prefix(value: &Prefix) -> io::Result<()> {
    if value
        .cidr
        .parse::<cidr::IpCidr>()
        .ok()
        .is_none_or(|v| v.to_string() != value.cidr)
    {
        return Err(invalid("invalid prefix metadata"));
    }
    Ok(())
}

fn validate_address(value: &Address) -> io::Result<()> {
    if !model::valid_ip(value.ip) {
        return Err(invalid("invalid address metadata"));
    }
    Ok(())
}

fn validate_pool(value: &Pool) -> io::Result<()> {
    if value.member_count > model::MAX_ADDRESSES {
        return Err(invalid("invalid pool metadata"));
    }
    Ok(())
}

pub(super) fn validate_change(
    change: &RoutingMutation,
    entity: &views::Entity,
    revision: Revision,
) -> io::Result<()> {
    match entity {
        views::Entity::Prefix(v) if v.revision == revision => validate_prefix(v)?,
        views::Entity::Address(v) if v.revision == revision => validate_address(v)?,
        views::Entity::Pool(v) if v.revision == revision => validate_pool(v)?,
        views::Entity::Permission(v) => v.validate_grants()?,
        _ => {
            return Err(invalid(
                "routing identity or revision differs from the request",
            ));
        }
    }
    let matches = match (change, entity) {
        (RoutingMutation::CreatePrefix { name, cidr }, views::Entity::Prefix(v)) => {
            v.name == *name && v.cidr == cidr.to_string() && !v.retired
        }
        (RoutingMutation::RetirePrefix { id }, views::Entity::Prefix(v)) => {
            &v.id == id && v.retired
        }
        (
            RoutingMutation::CreateAddress {
                name,
                ip,
                prefix_id,
            },
            views::Entity::Address(v),
        ) => {
            v.name == *name
                && v.ip == *ip
                && v.prefix_id == *prefix_id
                && v.state == ResourceState::Active
        }
        (RoutingMutation::SetAddressState { id, state }, views::Entity::Address(v)) => {
            &v.id == id && v.state == *state
        }
        (RoutingMutation::CreatePool { name, family }, views::Entity::Pool(v)) => {
            v.name == *name
                && v.family == *family
                && v.state == ResourceState::Active
                && v.member_count == 0
        }
        (RoutingMutation::SetPoolState { id, state }, views::Entity::Pool(v)) => {
            &v.id == id && v.state == *state
        }
        (
            RoutingMutation::AddPoolMember { pool_id, .. }
            | RoutingMutation::RemovePoolMember { pool_id, .. },
            views::Entity::Pool(pool),
        ) => &pool.id == pool_id,
        (RoutingMutation::SetRoutePermission { permission }, views::Entity::Permission(v)) => {
            v.user_id == permission.user_id
                && v.legacy_allowed == permission.legacy_allowed
                && matches_grants(&v.exits, &permission.exits)
                && matches_grants(&v.pools, &permission.pools)
        }
        _ => false,
    };
    if !matches {
        return Err(invalid("routing entity differs from requested mutation"));
    }
    Ok(())
}

/// The validated reply is bounded and distinct. With equal lengths,
/// finding each in the request also excludes duplicates there, in any order.
fn matches_grants<T>(reply: &[Id<T>], request: &[Id<T>]) -> bool {
    reply.len() == request.len() && reply.iter().all(|id| request.contains(id))
}

fn validate_health(value: &health::Snapshot, request: &PageRequest<AddressId>) -> io::Result<()> {
    let catalog = value.catalog_revision;
    if value.in_flight > health::MAX_CONCURRENCY
        || value.entries.len() > request.limit as usize
        || value
            .catalog_error
            .as_deref()
            .is_some_and(|v| v != health::CATALOG_UNAVAILABLE)
        || (value.catalog_loaded && (catalog.is_none() || value.catalog_age_millis.is_none()))
        || (!value.catalog_loaded
            && (catalog.is_some()
                || value.catalog_observed_at_unix_ms.is_some()
                || value.catalog_age_millis.is_some()
                || !value.entries.is_empty()))
    {
        return Err(invalid("invalid health catalog"));
    }
    let safe = |v: Option<u64>| v.is_none_or(|v| v <= 9_007_199_254_740_991);
    if !safe(value.catalog_observed_at_unix_ms) || !safe(value.catalog_age_millis) {
        return Err(invalid("invalid health timestamp"));
    }
    let mut previous = request.after.as_ref();
    for entry in &value.entries {
        if previous.is_some_and(|v| v >= &entry.address_id)
            || !model::valid_ip(entry.ip)
            || catalog.is_none_or(|v| entry.address_revision > v)
            || entry.checks.is_empty()
            || entry.checks.len() > health::MAX_TCP_TARGETS + 1
        {
            return Err(invalid("invalid health address metadata"));
        }
        previous = Some(&entry.address_id);
        let mut bind = 0;
        let mut targets = HashSet::new();
        for check in &entry.checks {
            match (check.kind, check.target) {
                (health::CheckKind::Bind, None) => bind += 1,
                (health::CheckKind::Tcp, Some(target))
                    if health::valid_target(target) && targets.insert(target) => {}
                _ => return Err(invalid("invalid health target")),
            }
            if check
                .sequence
                .is_some_and(|v| v.get() > value.sequence.get())
                || !safe(check.observed_at_unix_ms)
                || !safe(check.age_millis)
                || !safe(check.latency_millis)
                || (check.sequence.is_none()
                    && (check.outcome != health::FixedOutcome::Unknown
                        || check.observed_at_unix_ms.is_some()
                        || check.age_millis.is_some()
                        || check.latency_millis.is_some()))
                || (check.sequence.is_some()
                    && (check.age_millis.is_none() || check.latency_millis.is_none()))
            {
                return Err(invalid("invalid health observation"));
            }
        }
        if bind != 1 {
            return Err(invalid("health address requires one bind observation"));
        }
    }
    if value
        .next_cursor
        .as_ref()
        .is_some_and(|v| Some(v) != previous)
        || value.entries.is_empty() && value.next_cursor.is_some()
    {
        return Err(invalid("invalid health cursor"));
    }
    Ok(())
}
