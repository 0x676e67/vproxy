//! Finite node-local shared egress assets and immutable admission indexes.
//!
//! Prefixes describe inventory only. No routing, interface or health claim is
//! inferred from registration; concrete addresses must already be usable by
//! this node. Selection never accesses storage or a parent and never falls back.

use super::schema as contract;
use super::{AddressId, Error, Id, Name, PoolId, PrefixId, Revision, UserId};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use cidr::IpCidr;
use serde::{Deserialize, Serialize};
use serde_with::{BoolFromInt, TryFromInto, serde_as};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::IpAddr,
};

pub(crate) const MAX_PREFIXES: usize = 256;
pub(crate) const MAX_ADDRESSES: usize = 1024;
pub(crate) const MAX_POOLS: usize = 128;
pub(crate) const MAX_MEMBERS: usize = 8192;
pub(crate) const MAX_GRANTS: usize = 32;

/// A reversible drain stops new selections; retirement permanently preserves ID/IP.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ResourceState {
    Active,
    Draining,
    Retired,
}
impl ResourceState {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Draining => "draining",
            Self::Retired => "retired",
        }
    }
}
/// Pool membership cannot silently introduce a different address family.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AddressFamily {
    V4,
    V6,
}
impl AddressFamily {
    pub(crate) const fn of(ip: IpAddr) -> Self {
        if ip.is_ipv4() { Self::V4 } else { Self::V6 }
    }
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::V4 => "v4",
            Self::V6 => "v6",
        }
    }
}
/// Canonical owned prefix asset, not proof that its entire address space is healthy.
#[serde_as]
#[derive(Clone, Deserialize)]
pub(crate) struct PrefixRecord {
    pub(crate) id: PrefixId,
    pub(crate) name: Name,
    #[serde(deserialize_with = "canonical_ip")]
    pub(crate) cidr: IpCidr,
    #[serde_as(as = "BoolFromInt")]
    pub(crate) retired: bool,
    #[serde_as(as = "TryFromInto<u64>")]
    pub(crate) revision: Revision,
}
/// Immutable concrete IP identity; retirement never frees its uniqueness key.
#[serde_as]
#[derive(Clone, Deserialize)]
pub(crate) struct AddressRecord {
    pub(crate) id: AddressId,
    pub(crate) name: Name,
    #[serde(rename = "address", deserialize_with = "canonical_ip")]
    pub(crate) ip: IpAddr,
    pub(crate) prefix_id: Option<PrefixId>,
    pub(crate) state: ResourceState,
    #[serde_as(as = "TryFromInto<u64>")]
    pub(crate) revision: Revision,
}
/// One shared, single-family finite set. Membership is explicit, never a CIDR expansion.
#[serde_as]
#[derive(Clone, Deserialize)]
pub(crate) struct PoolRecord {
    pub(crate) id: PoolId,
    pub(crate) name: Name,
    pub(crate) family: AddressFamily,
    #[serde(skip_deserializing)]
    pub(crate) members: Vec<AddressId>,
    pub(crate) state: ResourceState,
    #[serde_as(as = "TryFromInto<u64>")]
    pub(crate) revision: Revision,
}

/// Stored addresses and prefixes retain their exact Display form, including
/// bare host prefixes, so reloading preserves their database keys.
pub(crate) fn canonical_ip<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: std::str::FromStr + std::fmt::Display,
{
    let text = String::deserialize(deserializer)?;
    text.parse::<T>()
        .ok()
        .filter(|value| value.to_string() == text)
        .ok_or_else(|| serde::de::Error::custom("canonical IP address or prefix required"))
}
/// User-scoped permissions. Empty grants deny explicit selectors, not all users' assets.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoutePermission {
    pub(crate) user_id: UserId,
    pub(crate) legacy_allowed: bool,
    #[schema(schema_with = contract::choices::<AddressId, MAX_GRANTS>)]
    pub(crate) exits: Vec<AddressId>,
    #[schema(schema_with = contract::choices::<PoolId, MAX_GRANTS>)]
    pub(crate) pools: Vec<PoolId>,
}
impl RoutePermission {
    /// Untrusted writes and node replies must both contain bounded, distinct grants.
    pub(crate) fn validate_grants(&self) -> io::Result<()> {
        fn valid<T>(ids: &[Id<T>]) -> bool {
            let mut unique = HashSet::new();
            ids.len() <= MAX_GRANTS && ids.iter().all(|id| unique.insert(id))
        }
        if !valid(&self.exits) || !valid(&self.pools) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid permission grants",
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn legacy(user_id: UserId) -> Self {
        Self {
            user_id,
            legacy_allowed: true,
            exits: Vec::new(),
            pools: Vec::new(),
        }
    }
}
/// Complete bounded route catalog, published with the same user/credential revision.
#[derive(Clone, Default)]
pub(crate) struct RoutingData {
    pub(crate) prefixes: Vec<PrefixRecord>,
    pub(crate) addresses: Vec<AddressRecord>,
    pub(crate) pools: Vec<PoolRecord>,
    pub(crate) permissions: Vec<RoutePermission>,
}

struct Permission {
    legacy_allowed: bool,
    exits: HashSet<AddressId>,
    pools: HashSet<PoolId>,
}
/// Ready-to-use indexes; active pool members are prefiltered off the hot path.
pub(super) struct Compiled {
    addresses: HashMap<AddressId, IpAddr>,
    pools: HashMap<PoolId, Vec<IpAddr>>,
    permissions: HashMap<UserId, Permission>,
}

/// One admitted route, including the explicitly selected pool. An address
/// cannot identify the pool when finite pool membership overlaps.
pub(super) struct Selection<'a> {
    pub(super) source: Option<IpAddr>,
    pub(super) pool_id: Option<&'a PoolId>,
}

/// Validate relationships/capacities and compile a complete policy without I/O.
pub(super) fn compile(
    data: RoutingData,
    users: &HashSet<&UserId>,
    revision: Revision,
) -> io::Result<Compiled> {
    if data.prefixes.len() > MAX_PREFIXES
        || data.addresses.len() > MAX_ADDRESSES
        || data.pools.len() > MAX_POOLS
        || data.permissions.len() != users.len()
    {
        return Err(invalid());
    }
    let mut prefixes = HashMap::new();
    let mut networks = HashSet::new();
    for prefix in &data.prefixes {
        if prefix.revision > revision
            || !networks.insert(prefix.cidr)
            || prefixes.insert(&prefix.id, prefix).is_some()
        {
            return Err(invalid());
        }
    }
    let mut all_addresses = HashMap::new();
    let mut addresses = HashMap::new();
    let mut ips = HashSet::new();
    for address in &data.addresses {
        if address.revision > revision
            || !valid_ip(address.ip)
            || !ips.insert(address.ip)
            || all_addresses.insert(&address.id, address).is_some()
        {
            return Err(invalid());
        }
        if let Some(id) = &address.prefix_id {
            let prefix = prefixes.get(id).ok_or_else(invalid)?;
            if !prefix.cidr.contains(&address.ip)
                || (prefix.retired && address.state != ResourceState::Retired)
            {
                return Err(invalid());
            }
        }
        if address.state == ResourceState::Active {
            addresses.insert(address.id.clone(), address.ip);
        }
    }
    let mut pools = HashMap::new();
    let mut pool_ids = HashSet::new();
    let mut total = 0usize;
    for pool in &data.pools {
        total = total.checked_add(pool.members.len()).ok_or_else(invalid)?;
        if total > MAX_MEMBERS || pool.revision > revision || !pool_ids.insert(&pool.id) {
            return Err(invalid());
        }
        let mut members = HashSet::new();
        let mut eligible = Vec::new();
        for id in &pool.members {
            let address = all_addresses.get(id).ok_or_else(invalid)?;
            if !members.insert(id) || pool.family != AddressFamily::of(address.ip) {
                return Err(invalid());
            }
            if address.state == ResourceState::Active {
                eligible.push(address.ip);
            }
        }
        if pool.state == ResourceState::Active {
            pools.insert(pool.id.clone(), eligible);
        }
    }
    let mut permissions = HashMap::new();
    for permission in data.permissions {
        if !users.contains(&permission.user_id)
            || permission.exits.len() > MAX_GRANTS
            || permission.pools.len() > MAX_GRANTS
        {
            return Err(invalid());
        }
        let exit_count = permission.exits.len();
        let pool_count = permission.pools.len();
        let exits: HashSet<_> = permission.exits.into_iter().collect();
        let granted_pools: HashSet<_> = permission.pools.into_iter().collect();
        if exits.len() != exit_count
            || granted_pools.len() != pool_count
            || exits.iter().any(|id| !all_addresses.contains_key(id))
            || granted_pools.iter().any(|id| !pool_ids.contains(id))
            || permissions
                .insert(
                    permission.user_id,
                    Permission {
                        legacy_allowed: permission.legacy_allowed,
                        exits,
                        pools: granted_pools,
                    },
                )
                .is_some()
        {
            return Err(invalid());
        }
    }
    Ok(Compiled {
        addresses,
        pools,
        permissions,
    })
}
impl Compiled {
    /// Select exactly once after secret verification, before reserving a user slot.
    /// Disabled, empty and ungranted selectors fail closed; health never changes this set.
    pub(super) fn source(&self, user: &UserId, suffix: &str) -> Result<Selection<'_>, Error> {
        let permission = self.permissions.get(user).ok_or(Error::Unavailable)?;
        match suffix.split_once('-') {
            Some(("exit", value)) => {
                let address = granted(&permission.exits, value).ok_or(Error::Denied)?;
                let source = self.addresses.get(address).ok_or(Error::Denied)?;
                Ok(Selection {
                    source: Some(*source),
                    pool_id: None,
                })
            }
            Some(("pool", value)) => {
                let pool = granted(&permission.pools, value).ok_or(Error::Denied)?;
                let members = self
                    .pools
                    .get(pool)
                    .filter(|values| !values.is_empty())
                    .ok_or(Error::Denied)?;
                let index = (crate::rand::random_u64() % members.len() as u64) as usize;
                Ok(Selection {
                    source: Some(members[index]),
                    pool_id: Some(pool),
                })
            }
            _ if permission.legacy_allowed => Ok(Selection {
                source: None,
                pool_id: None,
            }),
            _ => Err(Error::Denied),
        }
    }
}
/// Validate a cold routing projection without constructing any credential verifier.
pub(crate) fn validate(
    data: &RoutingData,
    users: &HashSet<&UserId>,
    revision: Revision,
) -> io::Result<()> {
    compile(data.clone(), users, revision).map(|_| ())
}
/// Selectors use hex because canonical IDs may contain '-'. Borrow the typed
/// ID from the grant so authentication never allocates a temporary key.
fn granted<'a, K>(grants: &'a HashSet<Id<K>>, value: &str) -> Option<&'a Id<K>> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let bytes = u128::from_str_radix(value, 16).ok()?.to_be_bytes();
    let mut encoded = [0; 22];
    let len = URL_SAFE_NO_PAD.encode_slice(bytes, &mut encoded).ok()?;
    grants.get(std::str::from_utf8(&encoded[..len]).ok()?)
}

/// Reject aliases and non-source addresses; private/loopback unicast remain valid for owned networks/tests.
pub(crate) fn valid_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_unspecified() && !ip.is_multicast() && ip != std::net::Ipv4Addr::BROADCAST
        }
        IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_multicast()
                && ip.to_ipv4_mapped().is_none()
                && !ip.is_unicast_link_local()
        }
    }
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "finite egress policy is malformed",
    )
}
