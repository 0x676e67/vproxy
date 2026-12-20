//! Bounded, strongly held credential/protocol accounting identities.
//!
//! Only policy compilation and background sampling use the registry mutex.
//! Admitted flows already own their direct counter: forwarding never looks up
//! an identity, locks this map or resets values after a checkpoint.

use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{Arc, Mutex},
};

use crate::traffic::{Counter, Snapshot};

use super::{
    CredentialId, Id, MAX_CREDENTIALS, MAX_USERS, Policy, PoolId, UserId, routing::MAX_POOLS,
};

/// The HTTP permission covers both transports. Metering keeps them separate.
/// The discriminants are also the persistent and node snapshot slot indices.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Hash, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
#[schema(as = TrafficProtocol)]
pub(crate) enum Protocol {
    Http = 0,
    Https = 1,
    Socks5 = 2,
    Masque = 3,
}

pub(crate) const PROTOCOLS: [Protocol; 4] = [
    Protocol::Http,
    Protocol::Https,
    Protocol::Socks5,
    Protocol::Masque,
];
pub(crate) const PROTOCOL_COUNT: usize = PROTOCOLS.len();

impl From<super::Protocol> for Protocol {
    fn from(value: super::Protocol) -> Self {
        match value {
            super::Protocol::Http => Self::Http,
            super::Protocol::Socks5 => Self::Socks5,
            super::Protocol::Masque => Self::Masque,
        }
    }
}

const MAX_SERIES: usize = MAX_CREDENTIALS * PROTOCOLS.len();
const ZERO: Snapshot = Snapshot {
    upload: 0,
    download: 0,
    saturated: false,
};

/// The whole node has no resource ID. Only totals accept a credential scope.
#[derive(Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[schema(as = TrafficScope)]
pub(crate) enum Scope {
    Node,
    User { id: UserId },
    Credential { id: CredentialId },
    Pool { id: PoolId },
}

/// Restored rows and live samples share the same canonical identities.
pub(crate) struct SeriesSnapshot {
    pub(crate) user_id: UserId,
    pub(crate) credential_id: CredentialId,
    pub(crate) protocol: Protocol,
    pub(crate) value: Snapshot,
}

/// Actual pool selection, distinct from a credential's contribution to node totals.
pub(crate) struct PoolSnapshot {
    pub(crate) pool_id: PoolId,
    pub(crate) protocol: Protocol,
    pub(crate) value: Snapshot,
}

pub(super) type Counters = [Arc<Counter>; PROTOCOL_COUNT];

#[derive(Clone)]
struct CredentialMeters {
    user_id: UserId,
    values: Counters,
}

fn counters(values: [Option<Snapshot>; PROTOCOL_COUNT]) -> Counters {
    values.map(|value| Arc::new(Counter::new(value.unwrap_or(ZERO))))
}

/// Permanent identity capacity bounds retained meters, including deleted or
/// revoked credentials and writes whose last flow has already disappeared.
/// This owner must outlive the final durable checkpoint, not just active flows.
pub(crate) struct Registry {
    credentials: Mutex<HashMap<CredentialId, CredentialMeters>>,
    pools: Mutex<HashMap<PoolId, Counters>>,
}

impl Registry {
    /// Restore both families before publishing the registry. Reject duplicate
    /// series and credential reassignment. Missing protocols start at zero.
    pub(crate) fn new(
        seed: Vec<SeriesSnapshot>,
        pools: Vec<PoolSnapshot>,
    ) -> io::Result<Arc<Self>> {
        let credentials = Self::restore_credentials(seed)?;
        let pools = Self::restore_pools(pools)?;
        Ok(Arc::new(Self {
            credentials: Mutex::new(credentials),
            pools: Mutex::new(pools),
        }))
    }

    fn restore_credentials(
        seed: Vec<SeriesSnapshot>,
    ) -> io::Result<HashMap<CredentialId, CredentialMeters>> {
        if seed.len() > MAX_SERIES {
            return Err(invalid("traffic seed exceeds its series capacity"));
        }
        struct Pending {
            user_id: UserId,
            values: [Option<Snapshot>; PROTOCOL_COUNT],
        }
        let mut pending = HashMap::new();
        let mut users = HashSet::new();
        for value in seed {
            users.insert(value.user_id.clone());
            let entry = pending
                .entry(value.credential_id)
                .or_insert_with(|| Pending {
                    user_id: value.user_id.clone(),
                    values: [None; PROTOCOL_COUNT],
                });
            if entry.user_id != value.user_id {
                return Err(invalid("traffic credential cannot change its user"));
            }
            let target = &mut entry.values[protocol_index(value.protocol)];
            if target.replace(value.value).is_some() {
                return Err(invalid("duplicate traffic seed series"));
            }
            if pending.len() > MAX_CREDENTIALS || users.len() > MAX_USERS {
                return Err(invalid("traffic seed exceeds its identity capacity"));
            }
        }
        Ok(pending
            .into_iter()
            .map(|(id, pending)| {
                let meters = CredentialMeters {
                    user_id: pending.user_id,
                    values: counters(pending.values),
                };
                (id, meters)
            })
            .collect())
    }

    fn restore_pools(pools: Vec<PoolSnapshot>) -> io::Result<HashMap<PoolId, Counters>> {
        if pools.len() > MAX_POOLS * PROTOCOLS.len() {
            return Err(invalid("traffic pool seed exceeds capacity"));
        }
        let mut pending = HashMap::new();
        for pool in pools {
            let values = pending
                .entry(pool.pool_id)
                .or_insert([None; PROTOCOL_COUNT]);
            if values[protocol_index(pool.protocol)]
                .replace(pool.value)
                .is_some()
            {
                return Err(invalid("duplicate traffic pool series"));
            }
            if pending.len() > MAX_POOLS {
                return Err(invalid("traffic pool seed exceeds capacity"));
            }
        }
        Ok(pending
            .into_iter()
            .map(|(id, values)| (id, counters(values)))
            .collect())
    }

    /// Sample a single display scope without sorting or expanding unrelated
    /// meters. Pool samples must never be added to node or user totals.
    pub(crate) fn totals(&self, scope: &Scope) -> io::Result<[Snapshot; PROTOCOL_COUNT]> {
        let one = match scope {
            Scope::Pool { id } => self
                .pools
                .lock()
                .map_err(|_| unavailable())?
                .get(id)
                .cloned(),
            Scope::Credential { id } => self
                .credentials
                .lock()
                .map_err(|_| unavailable())?
                .get(id)
                .map(|entry| entry.values.clone()),
            Scope::Node | Scope::User { .. } => {
                let selected: Vec<_> = self
                    .credentials
                    .lock()
                    .map_err(|_| unavailable())?
                    .values()
                    .filter(|entry| !matches!(scope, Scope::User { id } if &entry.user_id != id))
                    .map(|entry| entry.values.clone())
                    .collect();
                let mut totals = [ZERO; PROTOCOL_COUNT];
                for values in selected {
                    for (total, counter) in totals.iter_mut().zip(values) {
                        *total = total.sum(counter.snapshot());
                    }
                }
                return Ok(totals);
            }
        };
        Ok(one.map_or([ZERO; PROTOCOL_COUNT], |values| {
            values.map(|counter| counter.snapshot())
        }))
    }

    /// Snapshot the two projections separately. Each payload contributes once
    /// to credentials and at most once to its selected pool.
    pub(crate) fn pool_snapshot(&self) -> io::Result<Vec<PoolSnapshot>> {
        sample(&self.pools, |id, counters, protocol| PoolSnapshot {
            pool_id: id.clone(),
            protocol,
            value: counters[protocol_index(protocol)].snapshot(),
        })
    }

    pub(crate) fn snapshot(&self) -> io::Result<Vec<SeriesSnapshot>> {
        sample(&self.credentials, |id, entry, protocol| SeriesSnapshot {
            user_id: entry.user_id.clone(),
            credential_id: id.clone(),
            protocol,
            value: entry.values[protocol_index(protocol)].snapshot(),
        })
    }

    /// Called only for a fully validated candidate, before it is published.
    /// All fallible checks/reservation precede insertion so a rejected candidate
    /// cannot consume historical capacity or reassign an existing counter.
    pub(super) fn bind(&self, policy: &mut Policy) -> io::Result<()> {
        let mut credentials = self.credentials.lock().map_err(|_| unavailable())?;
        // Only cold paths take these locks, always in credential→pool order.
        // Both complete preflights precede mutation of either identity set.
        let mut pools = self.pools.lock().map_err(|_| unavailable())?;
        let mut additional = 0usize;
        let mut users: HashSet<_> = credentials.values().map(|value| &value.user_id).collect();
        for candidate in policy.credentials.values() {
            users.insert(&candidate.user_id);
            if let Some(previous) = credentials.get(&candidate.id) {
                if previous.user_id != candidate.user_id {
                    return Err(invalid("traffic credential cannot change its user"));
                }
            } else {
                additional = additional
                    .checked_add(1)
                    .ok_or_else(|| invalid("traffic capacity overflow"))?;
            }
        }
        let total = credentials
            .len()
            .checked_add(additional)
            .ok_or_else(|| invalid("traffic capacity overflow"))?;
        if total > MAX_CREDENTIALS || users.len() > MAX_USERS {
            return Err(invalid("traffic registry exceeds its identity capacity"));
        }
        let additional_pools = policy
            .pool_traffic
            .keys()
            .filter(|id| !pools.contains_key(*id))
            .count();
        let total_pools = pools
            .len()
            .checked_add(additional_pools)
            .ok_or_else(|| invalid("traffic pool capacity overflow"))?;
        if total_pools > MAX_POOLS {
            return Err(invalid("traffic pool registry exceeds capacity"));
        }
        drop(users);
        credentials.try_reserve(additional).map_err(|_| {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                "traffic registry allocation failed",
            )
        })?;
        pools.try_reserve(additional_pools).map_err(|_| {
            io::Error::new(io::ErrorKind::OutOfMemory, "traffic pool allocation failed")
        })?;
        for candidate in policy.credentials.values_mut() {
            let entry =
                credentials
                    .entry(candidate.id.clone())
                    .or_insert_with(|| CredentialMeters {
                        user_id: candidate.user_id.clone(),
                        values: counters([None; PROTOCOL_COUNT]),
                    });
            candidate.traffic = Some(entry.values.clone());
        }
        for (id, slot) in &mut policy.pool_traffic {
            let values = pools
                .entry(id.clone())
                .or_insert_with(|| counters([None; PROTOCOL_COUNT]));
            *slot = Some(values.clone());
        }
        Ok(())
    }
}

/// Copy one handle per identity under the lock. Sort only those identities,
/// then read protocol counters in storage order after releasing the mutex.
fn sample<K, M: Clone, T>(
    entries: &Mutex<HashMap<Id<K>, M>>,
    row: impl Fn(&Id<K>, &M, Protocol) -> T,
) -> io::Result<Vec<T>> {
    let mut handles: Vec<_> = entries
        .lock()
        .map_err(|_| unavailable())?
        .iter()
        .map(|(id, meters)| (id.clone(), meters.clone()))
        .collect();
    handles.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut rows = Vec::with_capacity(handles.len() * PROTOCOL_COUNT);
    for (id, meters) in handles {
        for protocol in PROTOCOLS {
            rows.push(row(&id, &meters, protocol));
        }
    }
    Ok(rows)
}

pub(crate) const fn protocol_index(protocol: Protocol) -> usize {
    protocol as usize
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn unavailable() -> io::Error {
    io::Error::other("traffic registry unavailable")
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    use super::*;
    use crate::{
        access::{
            Protocol as AccessProtocol, Reader,
            tests::{LOGIN, policy, secret},
        },
        traffic::Direction,
    };

    fn value(registry: &Registry, credential: &CredentialId, protocol: Protocol) -> Snapshot {
        registry
            .snapshot()
            .unwrap()
            .into_iter()
            .find(|row| &row.credential_id == credential && row.protocol == protocol)
            .unwrap()
            .value
    }

    #[test]
    fn restored_meters_keep_protocol_identity_across_rotation_deletion_and_final_drop() {
        let initial = policy(1, 8);
        let credential = initial.credentials[0].metadata.id.clone();
        let user = initial.users[0].id.clone();
        let registry = Registry::new(
            vec![SeriesSnapshot {
                user_id: user,
                credential_id: credential.clone(),
                protocol: Protocol::Http,
                value: Snapshot {
                    upload: 7,
                    download: 11,
                    saturated: false,
                },
            }],
            Vec::new(),
        )
        .unwrap();
        let reader = Reader::with_traffic(initial, registry.clone()).unwrap();
        let old = reader
            .authenticate(LOGIN, &secret(), AccessProtocol::Http)
            .unwrap();
        old.lease.meter(Direction::Upload).add(3);
        let other = reader
            .authenticate(LOGIN, &secret(), AccessProtocol::Socks5)
            .unwrap();
        other.lease.meter(Direction::Download).add(5);
        let mut rotated = policy(2, 8);
        let new_secret = URL_SAFE_NO_PAD.encode([9; 32]);
        rotated.credentials[0].metadata.verifier_revision = rotated.revision;
        rotated.credentials[0].secret_digest =
            crate::access::digest_secret(&credential, new_secret.as_bytes());
        reader
            .publish(crate::access::compile(rotated).unwrap())
            .unwrap();
        let current = reader
            .authenticate(LOGIN, new_secret.as_bytes(), AccessProtocol::Http)
            .unwrap();
        current.lease.meter(Direction::Download).add(13);
        let mut deleted = policy(3, 8);
        deleted.users[0].deleted = true;
        deleted.users[0].active = false;
        deleted.credentials[0].metadata.active = false;
        deleted.credentials[0].metadata.revoked = true;
        reader
            .publish(crate::access::compile(deleted).unwrap())
            .unwrap();
        old.lease.meter(Direction::Upload).add(17);
        drop((old, other, current, reader));
        assert_eq!(
            value(&registry, &credential, Protocol::Http),
            Snapshot {
                upload: 27,
                download: 24,
                saturated: false
            }
        );
        assert_eq!(
            value(&registry, &credential, Protocol::Socks5),
            Snapshot {
                upload: 0,
                download: 5,
                saturated: false
            }
        );
        assert_eq!(registry.snapshot().unwrap().len(), PROTOCOL_COUNT);
    }

    #[test]
    fn explicit_overlapping_pool_selection_keeps_old_flow_group_without_double_counting() {
        use crate::access::{
            routing::{AddressFamily, PoolRecord, ResourceState},
            tests::{ROUTE_BYTES, ROUTED_LOGIN, routed_policy},
        };
        let mut initial = routed_policy(1, 8);
        let credential = initial.credentials[0].metadata.id.clone();
        let address = initial.routing.addresses[0].id.clone();
        // The same selector bytes identify different assets for exit and pool.
        let pool_a = PoolId::from_bytes(ROUTE_BYTES);
        let pool_login = ROUTED_LOGIN.replace("-exit-", "-pool-");
        let pool_b = PoolId::from_bytes([31; 16]);
        for id in [&pool_a, &pool_b] {
            initial.routing.pools.push(PoolRecord {
                id: id.clone(),
                name: "Overlapping source".parse().unwrap(),
                family: AddressFamily::V4,
                members: vec![address.clone()],
                state: ResourceState::Active,
                revision: crate::access::Revision::INITIAL,
            });
            initial.routing.permissions[0].pools.push(id.clone());
            initial
                .presets
                .pools
                .push(crate::access::presets::PoolPreset::native(id.clone()));
        }
        let registry = Registry::new(
            Vec::new(),
            vec![PoolSnapshot {
                pool_id: pool_a.clone(),
                protocol: Protocol::Http,
                value: Snapshot {
                    upload: 7,
                    download: 0,
                    saturated: false,
                },
            }],
        )
        .unwrap();
        let reader = Reader::with_traffic(initial.clone(), registry.clone()).unwrap();
        let a = reader
            .authenticate(&pool_login, &secret(), AccessProtocol::Http)
            .unwrap();
        let b = reader
            .authenticate(
                &format!("{LOGIN}-pool-{}", "1f".repeat(16)),
                &secret(),
                AccessProtocol::Http,
            )
            .unwrap();
        let exit = reader
            .authenticate(ROUTED_LOGIN, &secret(), AccessProtocol::Http)
            .unwrap();
        assert_eq!(a.source, b.source);
        assert_eq!(a.source, exit.source);
        let secure = reader
            .authenticate_http(&pool_login, &secret(), true)
            .unwrap();
        assert_eq!(secure.source, a.source);
        secure.lease.meter(Direction::Upload).add(17);
        a.lease.meter(Direction::Upload).add(3);
        b.lease.meter(Direction::Upload).add(11);
        exit.lease.meter(Direction::Upload).add(13);
        initial.revision = initial.revision.next().unwrap();
        initial.routing.pools[0].state = ResourceState::Draining;
        initial.routing.pools[0].revision = initial.revision;
        reader
            .publish(crate::access::compile(initial).unwrap())
            .unwrap();
        assert!(
            reader
                .authenticate(&pool_login, &secret(), AccessProtocol::Http)
                .is_err()
        );
        a.lease.meter(Direction::Upload).add(5);
        drop((a, b, exit, secure, reader));
        assert_eq!(value(&registry, &credential, Protocol::Http).upload, 32);
        assert_eq!(value(&registry, &credential, Protocol::Https).upload, 17);
        let values = registry.pool_snapshot().unwrap();
        for (pool, protocol, expected) in [
            (&pool_a, Protocol::Https, 17),
            (&pool_a, Protocol::Http, 15),
            (&pool_b, Protocol::Http, 11),
        ] {
            let stored = values
                .iter()
                .find(|v| &v.pool_id == pool && v.protocol == protocol)
                .unwrap();
            let live = registry.totals(&Scope::Pool { id: pool.clone() }).unwrap();
            assert_eq!(stored.value.upload, expected);
            assert_eq!(live[protocol_index(protocol)], stored.value);
        }
        let node = registry.totals(&Scope::Node).unwrap();
        assert_eq!(node[protocol_index(Protocol::Http)].upload, 32);
    }
}
