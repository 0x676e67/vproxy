//! In-memory managed proxy admission. Complete policies are built off the data
//! plane; authentication never opens SQLite or runs a password KDF.

pub(crate) mod presets;
pub(crate) mod revision;
pub(crate) mod routing;
pub(crate) mod schema;
pub(crate) mod traffic;
mod value;

pub(crate) use revision::Revision;
pub(crate) use value::{
    AddressId, AlertResourceId, CredentialId, Id, ListenerId, Name, PoolId, PrefixId, UserId,
    valid_id,
};

use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    sync::{
        Arc, RwLock, Weak,
        atomic::{AtomicU32, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use self::schema as contract;
use crate::ext::Extension;

const MAX_CONCURRENT: u32 = 1_000_000;
pub(crate) const MAX_USERS: usize = 1_024;
pub(crate) const MAX_CREDENTIALS: usize = 8_192;

/// Application protocol permission. `Http` includes HTTP carried over TLS;
/// listener transport security remains a separate deployment setting.
#[derive(Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Protocol {
    Http,
    Socks5,
    Masque,
}

impl Protocol {
    pub(crate) const ALL: [Self; 3] = [Self::Http, Self::Socks5, Self::Masque];

    pub(crate) fn bit(self) -> u8 {
        match self {
            Self::Http => 1,
            Self::Socks5 => 2,
            Self::Masque => 4,
        }
    }
}

/// Public policy metadata shared by admission and management. Keep credentials
/// and verifier state in separate records.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = User)]
pub(crate) struct UserRecord {
    /// Persistent canonical 128-bit identity, never a display name or wire login.
    pub(crate) id: UserId,
    pub(crate) name: Name,
    pub(crate) active: bool,
    /// A soft-deleted user stays in durable history but cannot start new flows.
    pub(crate) deleted: bool,
    #[schema(schema_with = contract::protocols)]
    pub(crate) protocols: Vec<Protocol>,
    #[schema(schema_with = contract::concurrent_limit)]
    pub(crate) concurrent_limit: u32,
    /// This user's CAS revision, distinct from the whole policy revision.
    pub(crate) revision: Revision,
}

impl UserRecord {
    /// Validate an edit and return the canonical permission mask for SQLite.
    pub(crate) fn validate_input(protocols: &[Protocol], limit: u32) -> io::Result<u8> {
        if !(1..=MAX_CONCURRENT).contains(&limit) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "proxy user concurrency limit is invalid",
            ));
        }
        let mut mask = 0;
        for protocol in protocols {
            let bit = protocol.bit();
            if mask & bit != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "proxy protocols contain duplicates",
                ));
            }
            mask |= bit;
        }
        Ok(mask)
    }

    pub(crate) fn validate(&self, revision: Revision) -> io::Result<()> {
        if self.revision > revision
            || self.deleted && self.active
            || Self::validate_input(&self.protocols, self.concurrent_limit).is_err()
        {
            return Err(invalid("proxy user record is malformed"));
        }
        Ok(())
    }
}

const CREDENTIAL_SYNTAX: u8 = 2;

/// The only credential fields shared by catalog pages and policy snapshots.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = Credential)]
pub(crate) struct CredentialView {
    pub(crate) id: CredentialId,
    pub(crate) user_id: UserId,
    #[schema(pattern = "^vp2_[0-9a-f]{32}$")]
    pub(crate) login: String,
    #[schema(schema_with = contract::version::<CREDENTIAL_SYNTAX>)]
    pub(crate) syntax_version: u8,
    pub(crate) active: bool,
    pub(crate) revoked: bool,
    /// Generation changes only on secret rotation.
    pub(crate) verifier_revision: Revision,
}

impl CredentialView {
    /// Hex leaves '-' available as the proxy extension delimiter.
    pub(crate) fn login_for_id(id: &CredentialId) -> io::Result<String> {
        let bytes = id.to_bytes()?;
        Ok(format!("vp2_{:032x}", u128::from_be_bytes(bytes)))
    }

    pub(crate) fn validate(&self, revision: Revision) -> io::Result<()> {
        if self.syntax_version != CREDENTIAL_SYNTAX
            || self.verifier_revision > revision
            || self.revoked && self.active
            || Self::login_for_id(&self.id)? != self.login
        {
            return Err(invalid("proxy credential record is malformed"));
        }
        Ok(())
    }
}

/// Only the full policy and the local secret store can use the verifier.
/// Deliberately neither Debug nor Serialize.
#[derive(Clone)]
pub(crate) struct CredentialRecord {
    pub(crate) metadata: CredentialView,
    pub(crate) secret_digest: [u8; 32],
}

/// A whole committed candidate. No partial mutation is published to readers.
#[derive(Clone)]
pub(crate) struct PolicyData {
    pub(crate) revision: Revision,
    /// A committed node-wide pause rejects new operations, not existing leases.
    pub(crate) accepting: bool,
    pub(crate) users: Vec<UserRecord>,
    pub(crate) credentials: Vec<CredentialRecord>,
    pub(crate) routing: routing::RoutingData,
    pub(crate) presets: presets::PresetData,
}

/// Credential failure, policy denial and resource failure remain distinct at
/// protocol boundaries; no variant contains supplied credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    InvalidCredentials,
    Denied,
    Unavailable,
    Capacity,
}

/// Process-local managed operation ownership under one published policy.
/// Counters are sampled individually, not as an atomic multi-user total. Zero
/// does not prove that protocol drivers or transport buffers have flushed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Admission {
    pub(crate) revision: Revision,
    pub(crate) accepting: bool,
    /// One count per admitted operation, independent of its lease clone count.
    pub(crate) active_operations: u64,
}

/// The complete publication identity and admission mode, sampled without
/// walking operation counters. A saved pause alone does not establish either.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AdmissionState {
    pub(crate) revision: Revision,
    pub(crate) accepting: bool,
}

/// One admitted operation's routing intent and small lifetime handle. It does
/// not keep the policy snapshot or any credential verifier alive.
pub(crate) struct Authorization {
    pub(crate) extension: Extension,
    /// One explicitly authorized source, selected once before the flow starts.
    pub(crate) source: Option<IpAddr>,
    /// A copied, unresolved TCP choice; UDP/BIND authentication ignores defaults.
    pub(crate) presets: presets::Selection,
    pub(crate) lease: Arc<FlowLease>,
}

/// All clones represent the *same* admitted operation. The user count falls
/// only when its final owner (including both HTTP bodies) releases this lease.
pub(crate) struct FlowLease {
    /// Stable accounting owner, independent of renaming or credential rotation.
    pub(crate) user_id: UserId,
    /// The exact admitted credential, without its login, secret or verifier.
    pub(crate) credential_id: CredentialId,
    counter: Arc<Counter>,
    traffic: Arc<crate::traffic::Counter>,
    pool_traffic: Option<Arc<crate::traffic::Counter>>,
}

impl FlowLease {
    /// A direction-bound accepted-payload handle for this admitted credential
    /// and protocol. It survives policy replacement without retaining a secret.
    pub(crate) fn meter(&self, direction: crate::traffic::Direction) -> crate::traffic::Meter {
        crate::traffic::Meter::new(self.traffic.clone(), direction)
            .with_secondary(self.pool_traffic.clone())
    }
}

impl Drop for FlowLease {
    fn drop(&mut self) {
        self.counter.active.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Counter {
    active: AtomicU32,
}
// The running policy needs permissions and identities, not names, revision
// history or another copy of the login already used as the lookup key.
struct User {
    active: bool,
    deleted: bool,
    protocols: Vec<Protocol>,
    concurrent_limit: u32,
    counter: Arc<Counter>,
}

struct Credential {
    id: CredentialId,
    user_id: UserId,
    active: bool,
    secret_digest: [u8; 32],
    // Candidate compilation also serves validation, without allocating meters.
    // Every Reader entry point binds the complete candidate before publication.
    traffic: Option<traffic::Counters>,
}
pub(crate) struct Policy {
    revision: Revision,
    accepting: bool,
    users: HashMap<UserId, User>,
    credentials: HashMap<String, Credential>,
    routing: routing::Compiled,
    presets: presets::Compiled,
    pool_traffic: HashMap<PoolId, Option<traffic::Counters>>,
}
#[cfg(feature = "management")]
impl Policy {
    pub(crate) const fn revision(&self) -> Revision {
        self.revision
    }
}

struct State {
    revision: Revision,
    policy: Option<Policy>,
    // Weak history preserves a removed user's count while its flows are alive,
    // without retaining every obsolete policy or inactive identity forever.
    counters: HashMap<UserId, Weak<Counter>>,
    // Only the outstanding source publication owner can restore this policy.
    // Pointer identity avoids a wrapping generation or an ABA after fail_closed.
}

/// Cheap reader shared by every protocol and by the single publishing owner.
/// The short read guard covers verification and admission, never an `.await`.
#[derive(Clone)]
pub(crate) struct Reader {
    state: Arc<RwLock<State>>,
    traffic: Arc<traffic::Registry>,
}

impl Reader {
    /// Validate a full bounded policy before making the first reader available.
    #[cfg(test)]
    pub(crate) fn new(data: PolicyData) -> io::Result<Self> {
        Self::with_traffic(data, traffic::Registry::new(Vec::new(), Vec::new())?)
    }

    /// Bind a validated policy to a strongly held, optionally restored registry.
    /// Invalid identities, ownership changes or capacity failures publish
    /// nothing and leave the caller's registry unchanged.
    pub(crate) fn with_traffic(
        data: PolicyData,
        traffic: Arc<traffic::Registry>,
    ) -> io::Result<Self> {
        let mut policy = compile(data)?;
        traffic.bind(&mut policy)?;
        let counters = policy
            .users
            .iter()
            .map(|(id, user)| (id.clone(), Arc::downgrade(&user.counter)))
            .collect();
        Ok(Self {
            state: Arc::new(RwLock::new(State {
                revision: policy.revision,
                policy: Some(policy),
                counters,
            })),
            traffic,
        })
    }

    /// Return the bounded accounting owner, including inactive identities and
    /// accepted bytes whose final forwarding lease has already been dropped.
    pub(crate) fn traffic_registry(&self) -> Arc<traffic::Registry> {
        self.traffic.clone()
    }

    /// Publish an already-compiled, strictly newer candidate. Bind stable
    /// counters under the publication lock; failures leave the previous policy
    /// and revision untouched. Existing flow leases retain their counters.
    pub(crate) fn publish(&self, mut policy: Policy) -> io::Result<()> {
        let mut state = self.state.write().map_err(|_| unavailable())?;
        self.bind_publication(&mut state, &mut policy)?;
        state.revision = policy.revision;
        let previous = state.policy.replace(policy);
        drop(state);
        drop(previous);
        Ok(())
    }

    /// Bind a strictly newer candidate's stable counters under the caller's
    /// publication lock. The caller installs it before releasing that lock.
    fn bind_publication(&self, state: &mut State, policy: &mut Policy) -> io::Result<()> {
        if policy.revision <= state.revision {
            return Err(invalid("managed policy revision must increase"));
        }
        self.traffic.bind(policy)?;
        state
            .counters
            .retain(|_, counter| counter.strong_count() != 0);
        for (id, user) in &mut policy.users {
            if let Some(counter) = state.counters.get(id).and_then(Weak::upgrade) {
                user.counter = counter;
            }
            state
                .counters
                .insert(id.clone(), Arc::downgrade(&user.counter));
        }
        Ok(())
    }

    /// Last published revision; an unavailable policy never masquerades as 0.
    pub(crate) fn revision(&self) -> io::Result<Revision> {
        let state = self.state.read().map_err(|_| unavailable())?;
        state
            .policy
            .as_ref()
            .map(|_| state.revision)
            .ok_or_else(unavailable)
    }

    /// Read the published revision and mode under one short guard. Unavailable
    /// or poisoned policy returns an error, never an accepting/paused default.
    pub(crate) fn admission_state(&self) -> io::Result<AdmissionState> {
        let state = self.state.read().map_err(|_| unavailable())?;
        let policy = state.policy.as_ref().ok_or_else(unavailable)?;
        Ok(AdmissionState {
            revision: policy.revision,
            accepting: policy.accepting,
        })
    }

    /// Sample the published revision, admission mode and retained operation
    /// counters under the existing policy read guard. Removed users remain
    /// included while any old lease owns their counter; expired weak entries
    /// contribute zero. Poison, unavailable policy or overflow return an error,
    /// never a fabricated zero. This cold observation adds no forwarding work.
    pub(crate) fn admission(&self) -> io::Result<Admission> {
        let state = self.state.read().map_err(|_| unavailable())?;
        let policy = state.policy.as_ref().ok_or_else(unavailable)?;
        let active_operations = state.counters.values().try_fold(0_u64, |total, counter| {
            let active = counter
                .upgrade()
                .map_or(0, |counter| counter.active.load(Ordering::Relaxed));
            total.checked_add(u64::from(active)).ok_or_else(unavailable)
        })?;
        Ok(Admission {
            revision: policy.revision,
            accepting: policy.accepting,
            active_operations,
        })
    }

    /// Reject new admissions after a committed activation cannot be represented.
    /// Existing flows keep their lease; a newer validated publication can recover.
    pub(crate) fn fail_closed(&self) {
        if let Ok(mut state) = self.state.write() {
            let previous = state.policy.take();
            drop(state);
            drop(previous);
        }
    }

    /// Verify one bounded v2 machine credential and reserve one user slot.
    /// Invalid secrets are rejected before revealing admission or user policy.
    /// A committed pause returns Unavailable before reserving a slot. Lowering
    /// a limit does not evict existing flows or reset their count.
    pub(crate) fn authenticate(
        &self,
        username: &str,
        secret: &[u8],
        protocol: Protocol,
    ) -> Result<Authorization, Error> {
        self.authenticate_meter(username, secret, protocol, protocol.into())
    }

    /// Authenticate under the existing HTTP-family permission while selecting
    /// the actual client-to-proxy transport counter. A CONNECT destination URI
    /// does not establish that transport: see [RFC 9110 §4.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2)
    /// and [§9.3.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6).
    pub(crate) fn authenticate_http(
        &self,
        username: &str,
        secret: &[u8],
        encrypted: bool,
    ) -> Result<Authorization, Error> {
        self.authenticate_meter(
            username,
            secret,
            Protocol::Http,
            if encrypted {
                traffic::Protocol::Https
            } else {
                traffic::Protocol::Http
            },
        )
    }

    fn authenticate_meter(
        &self,
        username: &str,
        secret: &[u8],
        protocol: Protocol,
        meter_protocol: traffic::Protocol,
    ) -> Result<Authorization, Error> {
        let state = self.state.read().map_err(|_| Error::Unavailable)?;
        let policy = state.policy.as_ref().ok_or(Error::Unavailable)?;
        if username.len() > 255 || !valid_secret(secret) {
            return Err(Error::InvalidCredentials);
        }
        let (login, suffix) = username.split_once('-').unwrap_or((username, ""));
        let credential = policy
            .credentials
            .get(login)
            .ok_or(Error::InvalidCredentials)?;
        let digest = digest_secret(&credential.id, secret);
        if !bool::from(digest.ct_eq(&credential.secret_digest)) {
            return Err(Error::InvalidCredentials);
        }
        if !policy.accepting {
            return Err(Error::Unavailable);
        }
        let user = policy
            .users
            .get(&credential.user_id)
            .ok_or(Error::Unavailable)?;
        if !credential.active || !user.active || !user.protocols.contains(&protocol) {
            return Err(Error::Denied);
        }
        if suffix.is_empty() && username.len() != login.len() {
            return Err(Error::Denied);
        }
        let (requested, suffix) = presets::split(suffix)?;
        let selection = policy.routing.source(&credential.user_id, suffix)?;
        let presets = policy
            .presets
            .select(&credential.user_id, selection.pool_id, requested)?;
        let source = selection.source;
        let pool_traffic = selection
            .pool_id
            .map(|id| {
                policy
                    .pool_traffic
                    .get(id)
                    .and_then(Option::as_ref)
                    .map(|values| values[traffic::protocol_index(meter_protocol)].clone())
                    .ok_or(Error::Unavailable)
            })
            .transpose()?;
        let extension = if source.is_some() {
            Extension::None
        } else {
            extension(suffix, &credential.user_id, &credential.id)?
        };
        let traffic = credential.traffic.as_ref().ok_or(Error::Unavailable)?
            [traffic::protocol_index(meter_protocol)]
        .clone();
        let counter = &user.counter.active;
        // Only a numeric budget is synchronized here. Policy publication is
        // already ordered by the guard; no payload memory relies on this CAS.
        // Validation bounds the limit to 1_000_000, so adding below it is safe.
        counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
                (active < user.concurrent_limit).then(|| active + 1)
            })
            .map_err(|_| Error::Capacity)?;
        Ok(Authorization {
            extension,
            source,
            presets,
            lease: Arc::new(FlowLease {
                user_id: credential.user_id.clone(),
                credential_id: credential.id.clone(),
                counter: user.counter.clone(),
                traffic,
                pool_traffic,
            }),
        })
    }
}

/// Version 1 domain-separated SHA-256 for a generated 256-bit secret's canonical
/// 43-byte base64url text. This is not a verifier for human-chosen passwords.
pub(crate) fn digest_secret(credential_id: &CredentialId, secret: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"vproxy.machine-secret.v1\0");
    hash.update((credential_id.len() as u64).to_be_bytes());
    hash.update(credential_id.as_bytes());
    hash.update(secret);
    hash.finalize().into()
}

/// Apply exactly the reader's complete validation before a durable transaction
/// commits. This cold-path check does not publish or alter admission counters.
pub(crate) fn validate_policy(data: &PolicyData) -> io::Result<()> {
    compile(data.clone()).map(|_| ())
}

/// Compile the exact candidate before its durable transaction commits.
/// The owned result carries that validation through publication without a
/// second copy, rebuild or caller-writable policy fields.
pub(crate) fn compile(data: PolicyData) -> io::Result<Policy> {
    if data.users.len() > MAX_USERS || data.credentials.len() > MAX_CREDENTIALS {
        return Err(invalid("managed policy exceeds its capacity bounds"));
    }
    let mut users = HashMap::with_capacity(data.users.len());
    for record in data.users {
        record.validate(data.revision)?;
        let user = User {
            active: record.active,
            deleted: record.deleted,
            protocols: record.protocols,
            concurrent_limit: record.concurrent_limit,
            counter: Arc::new(Counter {
                active: AtomicU32::new(0),
            }),
        };
        if users.insert(record.id, user).is_some() {
            return Err(invalid("duplicate managed proxy user"));
        }
    }
    let mut credentials = HashMap::with_capacity(data.credentials.len());
    for CredentialRecord {
        metadata,
        secret_digest,
    } in data.credentials
    {
        metadata.validate(data.revision)?;
        let (user_id, user) = users
            .get_key_value(&metadata.user_id)
            .ok_or_else(|| invalid("proxy credential refers to a missing user"))?;
        if user.deleted && !metadata.revoked {
            return Err(invalid("deleted user retains an unrevoked credential"));
        }
        let credential = Credential {
            id: metadata.id,
            user_id: user_id.clone(),
            active: metadata.active,
            secret_digest,
            traffic: None,
        };
        // The verified login encodes the full ID, so one index enforces both identities.
        if credentials.insert(metadata.login, credential).is_some() {
            return Err(invalid("duplicate managed proxy credential"));
        }
    }
    let pool_traffic = data
        .routing
        .pools
        .iter()
        .map(|pool| (pool.id.clone(), None))
        .collect();
    let user_ids = users.keys().collect();
    let presets = presets::compile(data.presets, &user_ids, &pool_traffic)?;
    let routing = routing::compile(data.routing, &user_ids, data.revision)?;
    Ok(Policy {
        revision: data.revision,
        accepting: data.accepting,
        users,
        credentials,
        routing,
        presets,
        pool_traffic,
    })
}

fn valid_secret(secret: &[u8]) -> bool {
    let mut bytes = [0; 32];
    secret.len() == 43
        && URL_SAFE_NO_PAD
            .decode_slice(secret, &mut bytes)
            .is_ok_and(|length| length == bytes.len())
}

/// V2 has exactly one extension. `-` is a delimiter, not part of a value; this
/// deliberately does not reinterpret legacy session strings. A validated
/// leading device has already been removed without changing these route bytes.
fn extension(suffix: &str, user: &UserId, credential: &CredentialId) -> Result<Extension, Error> {
    if suffix.is_empty() {
        return Ok(Extension::None);
    }
    let (kind, value) = suffix.split_once('-').ok_or(Error::Denied)?;
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(Error::Denied);
    }
    let mut hash = Sha256::new();
    hash.update(b"vproxy.route.v2\0");
    hash.update(user.as_bytes());
    hash.update(credential.as_bytes());
    hash.update(kind.as_bytes());
    match kind {
        "session" | "range" => hash.update(value.as_bytes()),
        "ttl" => {
            let ttl = value.parse::<u64>().map_err(|_| Error::Denied)?;
            if ttl == 0 || value.starts_with('0') {
                return Err(Error::Denied);
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::Unavailable)?
                .as_secs();
            hash.update(ttl.to_be_bytes());
            hash.update((now - now % ttl).to_be_bytes());
        }
        _ => return Err(Error::Denied),
    }
    let digest = hash.finalize();
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&digest[..8]);
    let value = u64::from_be_bytes(bytes);
    Ok(match kind {
        "session" => Extension::Session(value),
        "range" => Extension::Range(value),
        _ => Extension::TTL(value),
    })
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn unavailable() -> io::Error {
    io::Error::other("managed access policy is unavailable")
}

#[cfg(test)]
pub(crate) mod tests {

    use super::*;

    const USER: &str = "AQEBAQEBAQEBAQEBAQEBAQ";
    const CREDENTIAL: &str = "AgICAgICAgICAgICAgICAg";
    pub(crate) const LOGIN: &str = "vp2_02020202020202020202020202020202";
    pub(super) const ROUTE_BYTES: [u8; 16] = [20; 16];
    pub(crate) const ROUTED_LOGIN: &str =
        "vp2_02020202020202020202020202020202-exit-14141414141414141414141414141414";

    /// Common protocol fixture: legacy routes are forbidden, so a handler that
    /// loses the authorized source cannot accidentally pass via default routing.
    pub(crate) fn routed_policy(revision: u64, limit: u32) -> PolicyData {
        let mut policy = policy(revision, limit);
        let id = AddressId::from_bytes(ROUTE_BYTES);
        policy.routing.addresses.push(routing::AddressRecord {
            id: id.clone(),
            name: "Owned loopback".parse().unwrap(),
            ip: "127.0.0.2".parse().unwrap(),
            prefix_id: None,
            state: routing::ResourceState::Active,
            revision: policy.revision,
        });
        policy.routing.permissions[0].legacy_allowed = false;
        policy.routing.permissions[0].exits.push(id);
        policy
    }

    pub(crate) fn secret() -> Vec<u8> {
        URL_SAFE_NO_PAD.encode([7; 32]).into_bytes()
    }
    pub(crate) fn policy(revision: u64, limit: u32) -> PolicyData {
        let revision = Revision::new(revision).unwrap();
        let user: UserId = USER.parse().unwrap();
        let credential: CredentialId = CREDENTIAL.parse().unwrap();
        PolicyData {
            revision,
            accepting: true,
            presets: presets::PresetData::native([user.clone()], []),
            routing: routing::RoutingData {
                permissions: vec![routing::RoutePermission::legacy(user.clone())],
                ..Default::default()
            },
            users: vec![UserRecord {
                id: user.clone(),
                name: "Proxy user".parse().unwrap(),
                active: true,
                deleted: false,
                protocols: vec![Protocol::Http, Protocol::Socks5, Protocol::Masque],
                concurrent_limit: limit,
                revision,
            }],
            credentials: vec![CredentialRecord {
                secret_digest: digest_secret(&credential, &secret()),
                metadata: CredentialView {
                    id: credential,
                    user_id: user,
                    login: LOGIN.into(),
                    syntax_version: CREDENTIAL_SYNTAX,
                    active: true,
                    revoked: false,
                    verifier_revision: Revision::INITIAL,
                },
            }],
        }
    }
    fn attempt(
        reader: &Reader,
        username: &str,
        protocol: Protocol,
    ) -> Result<Authorization, Error> {
        reader.authenticate(username, &secret(), protocol)
    }

    #[test]
    fn strict_v2_syntax_has_exact_login_boundaries_and_isolates_routing() {
        let reader = Reader::new(policy(1, 10)).unwrap();
        assert!(matches!(
            attempt(&reader, LOGIN, Protocol::Http).unwrap().extension,
            Extension::None
        ));
        for suffix in ["session-same", "range-same", "ttl-60"] {
            assert!(attempt(&reader, &format!("{LOGIN}-{suffix}"), Protocol::Http).is_ok());
        }
        for suffix in [
            "",
            "session-",
            "session-a-b",
            "session-a-range-b",
            "range-a-session-b",
            "ttl-0",
            "ttl-01",
            "ttl-18446744073709551616",
            "device-ios",
            "pool-any",
            "session-中文",
            "session-a.b",
        ] {
            assert!(
                matches!(
                    attempt(&reader, &format!("{LOGIN}-{suffix}"), Protocol::Http),
                    Err(Error::Denied)
                ),
                "suffix={suffix}"
            );
        }
        for username in [
            format!("{LOGIN}x"),
            format!("x{LOGIN}"),
            "legacy-session-any".into(),
        ] {
            assert!(matches!(
                attempt(&reader, &username, Protocol::Http),
                Err(Error::InvalidCredentials)
            ));
        }
        let first = attempt(&reader, &format!("{LOGIN}-session-same"), Protocol::Http).unwrap();
        let again = attempt(&reader, &format!("{LOGIN}-session-same"), Protocol::Socks5).unwrap();
        assert!(
            matches!((first.extension, again.extension), (Extension::Session(a), Extension::Session(b)) if a == b)
        );
        let mut candidate = policy(2, 10);
        let credential = &mut candidate.credentials[0];
        credential.metadata.id = Id::from_bytes([3; 16]);
        let login = CredentialView::login_for_id(&credential.metadata.id).unwrap();
        credential.metadata.login = login.clone();
        credential.secret_digest = digest_secret(&credential.metadata.id, &secret());
        reader
            .publish(crate::access::compile(candidate).unwrap())
            .unwrap();
        let rotated = attempt(&reader, &format!("{login}-session-same"), Protocol::Http).unwrap();
        assert!(
            matches!((first.extension, rotated.extension), (Extension::Session(a), Extension::Session(b)) if a != b)
        );
    }

    #[test]
    fn secret_precedes_policy_denial_and_no_failure_downgrades_authentication() {
        let mut data = policy(1, 1);
        data.users[0].active = false;
        let reader = Reader::new(data).unwrap();
        assert!(matches!(
            reader.authenticate(LOGIN, b"wrong", Protocol::Http),
            Err(Error::InvalidCredentials)
        ));
        assert!(matches!(
            reader.authenticate(
                LOGIN,
                URL_SAFE_NO_PAD.encode([9; 32]).as_bytes(),
                Protocol::Http
            ),
            Err(Error::InvalidCredentials)
        ));
        assert!(matches!(
            attempt(&reader, LOGIN, Protocol::Http),
            Err(Error::Denied)
        ));
        let mut data = policy(2, 1);
        data.users[0].protocols = vec![Protocol::Socks5];
        reader
            .publish(crate::access::compile(data).unwrap())
            .unwrap();
        assert!(matches!(
            attempt(&reader, LOGIN, Protocol::Http),
            Err(Error::Denied)
        ));
        assert!(attempt(&reader, LOGIN, Protocol::Socks5).is_ok());
        reader.fail_closed();
        assert!(reader.revision().is_err());
        assert!(matches!(
            attempt(&reader, LOGIN, Protocol::Socks5),
            Err(Error::Unavailable)
        ));
        reader
            .publish(crate::access::compile(policy(3, 1)).unwrap())
            .unwrap();
        assert!(attempt(&reader, LOGIN, Protocol::Http).is_ok());
    }

    #[test]
    fn unavailable_admission_is_not_zero_and_recovery_publishes_the_complete_mode() {
        let reader = Reader::new(policy(1, 1)).unwrap();
        assert_eq!(
            reader.admission_state().unwrap(),
            AdmissionState {
                revision: Revision::INITIAL,
                accepting: true
            }
        );
        let retained = attempt(&reader, LOGIN, Protocol::Http).unwrap();
        reader.fail_closed();
        assert!(reader.admission().is_err());
        assert!(reader.admission_state().is_err());
        let mut paused = policy(2, 1);
        paused.accepting = false;
        reader
            .publish(crate::access::compile(paused).unwrap())
            .unwrap();
        assert_eq!(
            reader.admission_state().unwrap(),
            AdmissionState {
                revision: Revision::new(2).unwrap(),
                accepting: false
            }
        );
        assert_eq!(
            reader.admission().unwrap(),
            Admission {
                revision: Revision::new(2).unwrap(),
                accepting: false,
                active_operations: 1,
            }
        );
        drop(retained);
        assert_eq!(reader.admission().unwrap().active_operations, 0);
        assert!(matches!(
            attempt(&reader, LOGIN, Protocol::Http),
            Err(Error::Unavailable)
        ));
    }
}
