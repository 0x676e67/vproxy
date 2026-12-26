//! In-process operations incidents derived from existing, bounded observations.
//!
//! This monitor never probes, contacts a node or repairs policy. Accepted
//! incident transitions are journaled before publishing their RAM view.
//! A healthy observation closes only its own incident episode; losing evidence
//! does not turn a failure into recovery. Process restart deliberately starts a
//! new boot; durable history cannot restore current freshness or prove recovery.

mod collect;
mod journal;
mod maintenance;
mod remote;

use crate::manage::{AlertBootId, AlertResourceId, NodeId};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    net::SocketAddr,
    num::NonZeroU64,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::access::{
    Revision,
    revision::{Counter, PositiveCounter},
    valid_id,
};
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use super::store::alerts::history::{Observation, Transition, TransitionKind};
use super::{acme, api::pagination, certificates, contract, health, policy::Coordinator, traffic};

// Local health checks, mirrored alerts and observer failures have independent
// budgets. Every active incident belongs to a source in one of these groups.
const MAX_LOCAL: usize = 6_144;
const MAX_REMOTE: usize = 4_096;
pub(super) const MAX_REMOTE_SOURCES: usize = 128;
pub(super) const SOURCE_LIMITS: [usize; 3] = [MAX_LOCAL, MAX_REMOTE, MAX_REMOTE_SOURCES];
pub(super) const MAX_TOTAL: usize = MAX_LOCAL + MAX_REMOTE + MAX_REMOTE_SOURCES;
const MAX_RECENT: usize = 256;
const MAX_PAGE: u32 = 16;
const DEFAULT_PAGE: u32 = 10;
const INTERVAL: Duration = Duration::from_secs(5);
// A fully escaped maximum cursor still fits before individual query decoding.
pub(super) const MAX_QUERY_BYTES: usize = 768;
pub(super) const MAX_CURSOR_BYTES: usize = 160;

#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = AlertKind)]
pub(super) enum Kind {
    EgressCheck,
    HealthCatalog,
    ManagementHttps,
    NodeTls,
    ProxyTls,
    Policy,
    TrafficCheckpoint,
    // Retained events and responses from older peers still use this kind.
    TrafficContinuity,
    RemoteTraffic,
    /// This observer cannot obtain current evidence from a selected peer. It
    /// does not assert that the peer's proxy or any of its own sources failed.
    RemoteObservation,
}

impl Kind {
    pub(super) fn local(self) -> bool {
        !matches!(self, Self::RemoteTraffic | Self::RemoteObservation)
    }

    pub(super) fn egress(self) -> bool {
        matches!(self, Self::EgressCheck | Self::HealthCatalog)
    }

    pub(super) fn requires_resource(self) -> bool {
        matches!(self, Self::EgressCheck | Self::ProxyTls)
    }

    pub(super) fn mirrored(self, origin: &NodeId, node: &NodeId) -> bool {
        origin != node && self.local()
    }

    pub(super) fn budget(self, origin: &NodeId, node: &NodeId) -> usize {
        if self == Self::RemoteObservation {
            2
        } else if self.mirrored(origin, node) {
            1
        } else {
            0
        }
    }

    /// Shared observation vocabulary and field rules. Return the canonical
    /// code and local slot; a remote-import slot keeps its separate lineage.
    pub(super) fn observation(
        self,
        code: &str,
        resource: Option<&AlertResourceId>,
        check: Option<health::CheckKind>,
        target: Option<SocketAddr>,
    ) -> Option<(&'static str, &'static str)> {
        if resource.is_some() != self.requires_resource() {
            return None;
        }
        if self == Self::EgressCheck {
            let valid = match check {
                Some(health::CheckKind::Bind) => target.is_none(),
                Some(health::CheckKind::Tcp) => target.is_some_and(health::valid_target),
                None => false,
            };
            if !valid {
                return None;
            }
        } else if check.is_some() || target.is_some() {
            return None;
        }
        self.codes().find(|(known, _)| *known == code)
    }

    /// Validation and the offline API export share the same reason codes and slots.
    pub(super) fn codes(self) -> impl Iterator<Item = (&'static str, &'static str)> {
        let groups: &'static [(&'static str, &'static [&'static str])] = match self {
            Self::EgressCheck => &[(
                "bind",
                &[
                    "egress_address_unavailable",
                    "egress_connection_refused",
                    "egress_timed_out",
                    "egress_permission_denied",
                    "egress_network_unreachable",
                    "egress_failed",
                    "egress_family_mismatch",
                ],
            )],
            Self::HealthCatalog => &[(
                "catalog",
                &["health_catalog_unavailable", "health_catalog_stale"],
            )],
            Self::ManagementHttps => &[
                (
                    "certificate",
                    &[
                        "https_identity_unavailable",
                        "https_identity_expiring",
                        "https_identity_expired",
                        "https_identity_not_yet_valid",
                    ],
                ),
                ("metadata", &["https_identity_metadata_unavailable"]),
                (
                    "attempt",
                    &["acme_attempt_unavailable", "acme_review_required"],
                ),
                ("worker", &["acme_worker_stopped"]),
            ],
            Self::NodeTls => &[
                (
                    "certificate",
                    &[
                        "node_tls_identity_unavailable",
                        "node_tls_identity_expiring",
                        "node_tls_identity_expired",
                        "node_tls_identity_not_yet_valid",
                    ],
                ),
                ("metadata", &["node_tls_identity_metadata_unavailable"]),
            ],
            Self::ProxyTls => &[
                (
                    "certificate",
                    &[
                        "proxy_tls_identity_unavailable",
                        "proxy_tls_identity_expiring",
                        "proxy_tls_identity_expired",
                        "proxy_tls_identity_not_yet_valid",
                    ],
                ),
                ("metadata", &["proxy_tls_identity_metadata_unavailable"]),
            ],
            Self::Policy => &[
                (
                    "policy",
                    &[
                        "proxy_not_running",
                        "policy_publication_unavailable",
                        "policy_not_applied",
                    ],
                ),
                (
                    "runtime",
                    &["proxy_drain_failed", "proxy_drain_interrupted"],
                ),
            ],
            Self::TrafficCheckpoint => &[(
                "checkpoint",
                &["traffic_checkpoint_failed", "traffic_checkpoint_stale"],
            )],
            Self::TrafficContinuity => &[
                ("loss", &["traffic_loss_possible"]),
                ("history", &["traffic_history_gap"]),
                ("time", &["traffic_time_uncertain"]),
            ],
            Self::RemoteTraffic => &[(
                "traffic",
                &[
                    "remote_traffic_continuity_error",
                    "remote_traffic_not_authorized",
                    "remote_collector_unavailable",
                    "remote_traffic_unsupported",
                    "remote_traffic_unavailable",
                    "remote_traffic_stale",
                ],
            )],
            Self::RemoteObservation => &[(
                "operations",
                &[
                    "remote_observation_unavailable",
                    "remote_observation_unsupported",
                    "remote_observation_not_authorized",
                    "remote_observation_stale",
                    "remote_observation_incomplete",
                    "remote_observation_capacity",
                    "remote_observation_pending",
                    "remote_observation_changed",
                ],
            )],
        };
        groups
            .iter()
            .flat_map(|&(slot, codes)| codes.iter().map(move |&code| (code, slot)))
    }
}

/// Recovery requires a newer successful observation. An unmonitored source has no such proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AlertStatus)]
pub(super) enum Status {
    Active,
    Recovered,
    Unmonitored,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(default = Filter::default)]
pub(super) enum Filter {
    #[default]
    Active,
    Recent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PageError {
    InvalidQuery,
    Changed,
    Unavailable,
}

pub(super) struct Query {
    pub(super) filter: Filter,
    pub(super) after: Option<String>,
    pub(super) limit: u32,
}

fn cursor() -> utoipa::openapi::Ref {
    utoipa::openapi::Ref::from_schema_name("AlertCursor")
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(super) struct Parameters {
    #[param(inline)]
    state: Option<Filter>,
    #[param(schema_with = cursor)]
    after: Option<String>,
    #[param(schema_with = pagination::limit_schema::<DEFAULT_PAGE, MAX_PAGE>)]
    limit: Option<String>,
}

impl Query {
    /// Parse only observation state, a bounded opaque cursor and page size.
    /// This does not read a monitor or accept a remote destination.
    pub(super) fn parse(raw: Option<&str>) -> Result<Self, PageError> {
        let raw = raw.unwrap_or_default();
        if raw.len() > MAX_QUERY_BYTES {
            return Err(PageError::InvalidQuery);
        }
        let input: Parameters =
            serde_urlencoded::from_str(raw).map_err(|_| PageError::InvalidQuery)?;
        if input.after.as_ref().is_some_and(|value| {
            value.is_empty() || value.len() > MAX_CURSOR_BYTES || !value.is_ascii()
        }) {
            return Err(PageError::InvalidQuery);
        }
        let limit = pagination::limit(input.limit.as_deref(), DEFAULT_PAGE, MAX_PAGE)
            .ok_or(PageError::InvalidQuery)?;
        Ok(Self {
            filter: input.state.unwrap_or_default(),
            after: input.after,
            limit,
        })
    }
}

/// A configured source may still lack fresh evidence. Coverage makes no claim
/// about proxy reachability, applied policy or certificate trust.
#[derive(Clone, Copy, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AlertCoverage)]
pub(super) struct Coverage {
    pub(super) local_egress: bool,
    pub(super) local_traffic: bool,
    pub(super) local_proxy_expected: bool,
    /// Actual local browser identity metadata is covered, or the legacy ACME
    /// source is present. Coverage is not a trust or readiness assertion.
    pub(super) local_management_https: bool,
    pub(super) local_node_tls: bool,
    pub(super) local_proxy_tls: bool,
    /// Local target registrations and traffic caches remain covered even without an
    /// outbound collector. That configuration becomes its own precise issue;
    /// it never becomes a claim that the remote node or proxy is offline.
    pub(super) remote_cached: bool,
    /// Opt-in collection of a registered target's own observations only.
    pub(super) remote_observation: bool,
}

pub(super) fn alert_code() -> utoipa::openapi::Ref {
    utoipa::openapi::Ref::from_schema_name("AlertCode")
}

fn nullable_cursor() -> utoipa::openapi::schema::AnyOfBuilder {
    contract::nullable(cursor())
}

/// An incident ID belongs to one monitor boot. Wall-clock timestamps are
/// optional display metadata. Age measures observation freshness, not uptime.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AlertIncident)]
pub(super) struct Alert {
    pub(super) id: PositiveCounter,
    pub(super) kind: Kind,
    pub(super) origin_node_id: NodeId,
    #[schema(required)]
    pub(super) resource_id: Option<AlertResourceId>,
    #[schema(required)]
    pub(super) check: Option<health::CheckKind>,
    #[schema(value_type = Option<String>, max_length = 64, required)]
    pub(super) target: Option<SocketAddr>,
    pub(super) status: Status,
    #[schema(schema_with = alert_code)]
    pub(super) code: String,
    #[schema(required)]
    pub(super) first_observed_at_unix_ms: Option<Counter>,
    #[schema(required)]
    pub(super) last_observed_at_unix_ms: Option<Counter>,
    #[schema(required)]
    pub(super) ended_at_unix_ms: Option<Counter>,
    pub(super) age_millis: Counter,
    #[schema(required)]
    pub(super) evidence_sequence: Option<Counter>,
    pub(super) evidence_fresh: bool,
}

/// Process-local view. A change of boot, membership or evidence invalidates
/// the cursor. Only the history API retains transitions across restarts.
#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AlertPage)]
pub(super) struct Page {
    pub(super) boot_id: AlertBootId,
    pub(super) revision: PositiveCounter,
    #[schema(required)]
    pub(super) observed_at_unix_ms: Option<Counter>,
    #[schema(required)]
    pub(super) age_millis: Option<Counter>,
    pub(super) collection_error: bool,
    pub(super) coverage: Coverage,
    #[schema(schema_with = contract::count::<MAX_TOTAL>)]
    pub(super) active_count: u32,
    #[schema(schema_with = contract::count::<MAX_RECENT>)]
    pub(super) recent_count: u32,
    pub(super) dropped: Counter,
    #[schema(schema_with = contract::items::<Alert, { MAX_PAGE as usize }>)]
    pub(super) items: Vec<Alert>,
    #[schema(schema_with = nullable_cursor, required)]
    pub(super) next_cursor: Option<String>,
}

/// An egress-only page exposes no other configured sources.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = EgressAlertCoverage)]
pub(super) struct EgressCoverage {
    pub(super) local_egress: bool,
}

/// Configured sources on the selected node, without its downstream directory
/// or cache coverage. A true flag is not evidence that a service is healthy.
#[derive(Clone, Copy, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = NodeAlertCoverage)]
pub(super) struct LocalCoverage {
    pub(super) local_egress: bool,
    pub(super) local_traffic: bool,
    pub(super) local_proxy_expected: bool,
    pub(super) local_management_https: bool,
    pub(super) local_node_tls: bool,
    pub(super) local_proxy_tls: bool,
}

impl From<Coverage> for LocalCoverage {
    fn from(coverage: Coverage) -> Self {
        Self {
            local_egress: coverage.local_egress,
            local_traffic: coverage.local_traffic,
            local_proxy_expected: coverage.local_proxy_expected,
            local_management_https: coverage.local_management_https,
            local_node_tls: coverage.local_node_tls,
            local_proxy_tls: coverage.local_proxy_tls,
        }
    }
}

/// A bounded view of this node's own incidents, not a recursively forwarded
/// fleet view or durable history. IDs and revisions share the local monitor;
/// gaps and conservative cursor invalidation can reflect excluded activity.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct RemotePage<C> {
    pub(super) node_id: NodeId,
    pub(super) boot_id: AlertBootId,
    pub(super) revision: PositiveCounter,
    #[schema(required)]
    pub(super) observed_at_unix_ms: Option<Counter>,
    #[schema(required)]
    pub(super) age_millis: Option<Counter>,
    pub(super) collection_error: bool,
    pub(super) coverage: C,
    #[schema(schema_with = contract::count::<MAX_LOCAL>)]
    pub(super) active_count: u32,
    #[schema(schema_with = contract::count::<MAX_RECENT>)]
    pub(super) recent_count: u32,
    pub(super) dropped: Counter,
    #[schema(schema_with = contract::items::<Alert, { MAX_PAGE as usize }>)]
    pub(super) items: Vec<Alert>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(schema_with = nullable_cursor, required)]
    pub(super) next_cursor: Option<String>,
}

pub(super) type NodePage = RemotePage<LocalCoverage>;
pub(super) type EgressPage = RemotePage<EgressCoverage>;

impl<C> RemotePage<C> {
    /// A peer must return the requested slice and the next cursor for its own
    /// projection. A fleet or operations cursor cannot continue an egress page.
    pub(super) fn check_pagination(
        &self,
        query: &Query,
        scope: PageScope,
    ) -> Result<(), PageError> {
        let revision = self.revision.get();
        if self.active_count as usize > MAX_LOCAL || self.recent_count as usize > MAX_RECENT {
            return Err(PageError::InvalidQuery);
        }
        let offset = scoped_cursor(
            query.after.as_deref(),
            &self.boot_id,
            revision,
            query.filter,
            scope,
        )?;
        let total = match query.filter {
            Filter::Active => self.active_count,
            Filter::Recent => self.recent_count,
        } as usize;
        let remaining = total.checked_sub(offset).ok_or(PageError::InvalidQuery)?;
        if self.items.len() != remaining.min(query.limit as usize) {
            return Err(PageError::InvalidQuery);
        }
        let next = offset
            .checked_add(self.items.len())
            .ok_or(PageError::InvalidQuery)?;
        if self.next_cursor != scope.cursor(&self.boot_id, revision, query.filter, next, total) {
            return Err(PageError::InvalidQuery);
        }
        Ok(())
    }
}

/// One atomic node-self inventory. Capacity is rejected, never truncated into
/// an apparently complete sample. This is not a remote-history replication API.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NodeSnapshot {
    pub(super) node_id: NodeId,
    pub(super) boot_id: AlertBootId,
    pub(super) revision: PositiveCounter,
    pub(super) observed_at_unix_ms: Option<Counter>,
    pub(super) age_millis: Option<Counter>,
    pub(super) collection_error: bool,
    pub(super) coverage: LocalCoverage,
    pub(super) active_count: u32,
    pub(super) recent_count: u32,
    pub(super) dropped: Counter,
    pub(super) active: Vec<Alert>,
    pub(super) recent: Vec<Alert>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SnapshotError {
    Unavailable,
    Capacity,
}

#[derive(Clone)]
pub(super) struct Handle(Arc<Shared>);

pub(super) struct Runner {
    policy: Arc<Coordinator>,
    node_id: NodeId,
    health: Option<health::Handle>,
    traffic: Option<traffic::Handle>,
    acme: Option<acme::Handle>,
    certificates: Option<certificates::Handle>,
    proxy_expected: bool,
    remote_collector_available: bool,
    shared: Arc<Shared>,
    remote_clocks: BTreeMap<NodeId, collect::RemoteClock>,
    certificate_clocks: BTreeMap<Key, collect::CertificateClock>,
    pending_policy: Option<(String, Instant)>,
    started: Instant,
    // Fixed local classifications only, never retained io::Error messages.
    collection_failures: Vec<collect::Failure>,
    journal: journal::Journal,
    history_failure: Option<io::ErrorKind>,
    observations: Option<super::observations::Handle>,
}

struct Shared {
    boot_id: AlertBootId,
    coverage: Coverage,
    state: Mutex<Arc<State>>,
    available: AtomicBool,
    remote_observation: AtomicBool,
}

/// One supervised writer updates this bounded projection. HTTP readers only
/// clone a small page; neither path holds this mutex across I/O or an await.
#[derive(Clone)]
struct State {
    node_id: NodeId,
    // Last nonempty journal batch accepted with this projection. Availability
    // overlays and frames with no transitions do not advance it.
    batch_sequence: u64,
    revision: NonZeroU64,
    next_id: Option<NonZeroU64>,
    evidence: u64,
    completed: Option<Instant>,
    observed_at: Option<u64>,
    collection_error: bool,
    // Published with the accepted frame, never ahead of its incidents/history.
    // None retains startup coverage until a complete TLS inventory is accepted.
    proxy_tls: Option<bool>,
    active: BTreeMap<Key, Incident>,
    recent: VecDeque<Incident>,
    known: BTreeMap<Key, Evidence>,
    dropped: u64,
    // Count only discarded episodes from the node-self export. Shared ring
    // eviction by another source can lose a local episode, but an excluded
    // episode's own eviction is not a gap in this projection.
    local_dropped: u64,
    egress: EgressMetadata,
}

/// Local metadata over the same incident/evidence storage; no second monitor
/// or retained copy of the egress inventory is needed.
#[derive(Clone)]
struct EgressMetadata {
    revision: NonZeroU64,
    // Gaps must describe only exported episodes/metadata, not other services.
    next_id: Option<NonZeroU64>,
    evidence: u64,
    completed: Option<Instant>,
    observed_at: Option<u64>,
    collection_error: bool,
    dropped: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
/// Stable issue identity within a source: kind, node, resource and check slot.
/// A changed source generation is tracked separately so it cannot prove that
/// an older resource or process recovered.
struct Key {
    kind: Kind,
    origin: NodeId,
    resource: Option<AlertResourceId>,
    slot: String,
}

impl Key {
    fn mirrored(&self, node_id: &NodeId) -> bool {
        self.kind.mirrored(&self.origin, node_id)
    }

    fn budget(&self, node_id: &NodeId) -> usize {
        self.kind.budget(&self.origin, node_id)
    }

    fn covered(&self, node_id: &NodeId, local: &BTreeSet<Kind>, remote: &BTreeSet<NodeId>) -> bool {
        if self.mirrored(node_id) {
            remote.contains(&self.origin)
        } else {
            local.contains(&self.kind)
        }
    }

    fn local_egress(&self, node_id: &NodeId) -> bool {
        &self.origin == node_id && self.kind.egress()
    }

    fn local_operation(&self, node_id: &NodeId) -> bool {
        &self.origin == node_id && self.kind.local()
    }
}

/// Last accepted non-unknown evidence, including healthy sources without an
/// active incident. Keeping it prevents duplicate or regressed samples from
/// creating a new episode or refreshing the previous observation time.
#[derive(Clone)]
struct Evidence {
    /// Boot/epoch, resource revision and address identity as applicable.
    lineage: String,
    /// Source-specific equality token; wall time alone never makes it newer.
    stamp: String,
    sequence: u64,
}

/// An episode retains its original failure reason when ended. Recovered means
/// newer same-lineage success; Unmonitored deliberately makes no health claim.
#[derive(Clone)]
struct Incident {
    id: NonZeroU64,
    // The all-source ID remains stable for the local management page.
    egress_id: Option<NonZeroU64>,
    key: Key,
    check: Option<health::CheckKind>,
    target: Option<SocketAddr>,
    status: Status,
    code: &'static str,
    first: Option<u64>,
    last: Option<u64>,
    ended: Option<u64>,
    changed: Instant,
    sequence: u64,
    fresh: bool,
}

#[derive(Clone, Copy)]
enum Outcome {
    Failure(&'static str),
    Success,
    Unknown,
}

/// A source observation before it changes the projection. Probe sequences are
/// supplied by health; stamped metadata transitions receive a process-local
/// acceptance sequence. These numbers are not command or policy revisions.
struct Fact {
    key: Key,
    lineage: String,
    stamp: String,
    sequence: Option<u64>,
    check: Option<health::CheckKind>,
    target: Option<SocketAddr>,
    outcome: Outcome,
}

#[derive(Default)]
/// One collection round, possibly partial. Only a complete current inventory
/// may prove that an absent source left scope; a failed read cannot do so.
struct Frame {
    facts: Vec<Fact>,
    // Only a complete current inventory can prove that a resource left scope.
    // A failed or stale read is deliberately absent from this set.
    complete: BTreeSet<Kind>,
    // A complete local source never retires an unread peer's same-kind issue.
    remote_complete: BTreeSet<NodeId>,
    remote_proofs: Vec<Arc<super::observations::Proof>>,
    remote_bindings: Vec<super::store::alerts::history::Binding>,
    error: bool,
    failures: Vec<collect::Failure>,
    // Captured directly after the health read, before unrelated storage awaits.
    egress: Option<EgressCollection>,
}

struct EgressCollection {
    completed: Instant,
    observed_at: Option<u64>,
    error: bool,
}

/// Construct owners without reading storage, starting work or making requests.
/// The caller supervises `Runner::run` with the other management services.
#[allow(clippy::too_many_arguments)]
pub(super) fn new(
    policy: Arc<Coordinator>,
    node_id: NodeId,
    health: Option<health::Handle>,
    traffic: Option<traffic::Handle>,
    proxy_expected: bool,
    remote_collector_available: bool,
    acme: Option<acme::Handle>,
    certificates: Option<certificates::Handle>,
) -> io::Result<(Handle, Runner)> {
    let tls_coverage = certificates.as_ref().map(certificates::Handle::coverage);
    let shared = Arc::new(Shared {
        boot_id: AlertBootId::random().map_err(|_| unavailable())?,
        coverage: Coverage {
            local_egress: health.is_some(),
            local_traffic: proxy_expected && traffic.is_some(),
            local_proxy_expected: proxy_expected,
            local_management_https: tls_coverage.is_some_and(|coverage| coverage.management)
                || acme.is_some(),
            local_node_tls: tls_coverage.is_some_and(|coverage| coverage.node),
            local_proxy_tls: tls_coverage.is_some_and(|coverage| coverage.proxy),
            remote_cached: true,
            remote_observation: false,
        },
        state: Mutex::new(Arc::new(State::new(node_id.clone()))),
        available: AtomicBool::new(true),
        remote_observation: AtomicBool::new(false),
    });
    Ok((
        Handle(shared.clone()),
        Runner {
            policy,
            node_id,
            health,
            traffic,
            acme,
            certificates,
            proxy_expected,
            remote_collector_available,
            shared,
            remote_clocks: BTreeMap::new(),
            certificate_clocks: BTreeMap::new(),
            pending_policy: None,
            started: Instant::now(),
            collection_failures: Vec::new(),
            journal: journal::Journal::Starting,
            history_failure: None,
            observations: None,
        },
    ))
}

impl Shared {
    fn state(&self) -> io::Result<MutexGuard<'_, Arc<State>>> {
        if !self.available.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        self.state.lock().map_err(|_| unavailable())
    }

    fn snapshot(&self) -> io::Result<Arc<State>> {
        let state = self.state()?;
        Ok(Arc::clone(&state))
    }

    /// The single runner awaits its owned write before preparing another
    /// frame. Readers share the new projection and never drop maps under lock.
    fn publish(&self, next: Arc<State>) -> io::Result<()> {
        let mut state = self.state()?;
        let previous = std::mem::replace(&mut *state, next);
        drop(state);
        drop(previous);
        Ok(())
    }
}

impl Runner {
    /// One round at a time; missed ticks are skipped rather than queued. A read
    /// already admitted to spawn_blocking keeps its original permit/author on
    /// cancellation. No detached async tasks or independent I/O budgets exist.
    pub(super) async fn run(mut self, shutdown: CancellationToken) -> io::Result<()> {
        let mut interval = tokio::time::interval(INTERVAL);
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                _ = interval.tick() => {}
            }
            if shutdown.is_cancelled() || self.history_before_collect().await {
                continue;
            }
            let frame = tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                frame = self.collect() => frame,
            };
            if !shutdown.is_cancelled() {
                self.accept_frame(frame).await;
            }
        }
    }
}

impl Handle {
    fn coverage(&self, state: &State) -> Coverage {
        let mut coverage = self.0.coverage;
        coverage.local_proxy_tls = state.proxy_tls.unwrap_or(coverage.local_proxy_tls);
        coverage.remote_observation = self.0.remote_observation.load(Ordering::Acquire);
        coverage
    }
    /// Snapshot this node's own incidents from one published observation.
    /// Neither downstream mirrors nor collector diagnostics can recurse.
    pub(super) fn node_snapshot(&self) -> Result<NodeSnapshot, SnapshotError> {
        let state = self.0.snapshot().map_err(|_| SnapshotError::Unavailable)?;
        let local = |incident: &&Incident| incident.key.local_operation(&state.node_id);
        let active_count = state.active.values().filter(local).count();
        let recent_count = state.recent.iter().filter(local).count();
        if active_count > 256 || recent_count > 256 {
            return Err(SnapshotError::Capacity);
        }
        let now = Instant::now();
        Ok(NodeSnapshot {
            node_id: state.node_id.clone(),
            boot_id: self.0.boot_id.clone(),
            revision: PositiveCounter(state.revision),
            observed_at_unix_ms: state.observed_at.map(Counter),
            age_millis: state
                .completed
                .map(|time| millis(now.saturating_duration_since(time))),
            collection_error: state.collection_error,
            coverage: self.coverage(&state).into(),
            active_count: u32::try_from(active_count).map_err(|_| SnapshotError::Unavailable)?,
            recent_count: u32::try_from(recent_count).map_err(|_| SnapshotError::Unavailable)?,
            dropped: Counter(state.local_dropped),
            active: state
                .active
                .values()
                .filter(local)
                .map(|incident| incident.view(now))
                .collect(),
            recent: state
                .recent
                .iter()
                .rev()
                .filter(local)
                .map(|incident| incident.view(now))
                .collect(),
        })
    }

    /// Count, page and project one immutable observation. Filtering must precede
    /// the offset so another node's incidents never move a local page boundary.
    fn select(
        &self,
        scope: PageScope,
        filter: Filter,
        after: Option<&str>,
        limit: u32,
    ) -> Result<Selection, PageError> {
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(PageError::InvalidQuery);
        }
        let state = self.0.snapshot().map_err(|_| PageError::Unavailable)?;
        let revision = match scope {
            PageScope::Egress => state.egress.revision,
            PageScope::All | PageScope::Node => state.revision,
        }
        .get();
        let boot = &self.0.boot_id;
        let offset = scoped_cursor(after, boot, revision, filter, scope)?;
        let included = |incident: &&Incident| match scope {
            PageScope::All => true,
            PageScope::Node => incident.key.local_operation(&state.node_id),
            PageScope::Egress => incident.key.local_egress(&state.node_id),
        };
        let active = state.active.values().filter(included);
        let recent = state.recent.iter().rev().filter(included);
        let (active_count, recent_count) = match scope {
            PageScope::All => (state.active.len(), state.recent.len()),
            _ => (active.clone().count(), recent.clone().count()),
        };
        let count = match filter {
            Filter::Active => active_count,
            Filter::Recent => recent_count,
        };
        if offset > count {
            return Err(PageError::InvalidQuery);
        }
        let now = Instant::now();
        let project = |incident: &Incident| match scope {
            PageScope::Egress => incident.egress_view(now),
            PageScope::All | PageScope::Node => Ok(incident.view(now)),
        };
        let limit = usize::try_from(limit).map_err(|_| PageError::InvalidQuery)?;
        let items = match filter {
            Filter::Active => active
                .skip(offset)
                .take(limit)
                .map(project)
                .collect::<Result<Vec<_>, _>>(),
            Filter::Recent => recent
                .skip(offset)
                .take(limit)
                .map(project)
                .collect::<Result<Vec<_>, _>>(),
        }?;
        let next = offset
            .checked_add(items.len())
            .ok_or(PageError::Unavailable)?;
        Ok(Selection {
            state,
            now,
            active_count: u32::try_from(active_count).map_err(|_| PageError::Unavailable)?,
            recent_count: u32::try_from(recent_count).map_err(|_| PageError::Unavailable)?,
            items,
            next_cursor: scope.cursor(boot, revision, filter, next, count),
        })
    }

    /// Cursors bind boot, filter and membership/evidence revision. Ages alone
    /// never invalidate a cursor.
    pub(super) fn page(
        &self,
        filter: Filter,
        after: Option<&str>,
        limit: u32,
    ) -> Result<Page, PageError> {
        let page = self.select(PageScope::All, filter, after, limit)?;
        let state = &page.state;
        Ok(Page {
            boot_id: self.0.boot_id.clone(),
            revision: PositiveCounter(state.revision),
            observed_at_unix_ms: state.observed_at.map(Counter),
            age_millis: state
                .completed
                .map(|time| millis(page.now.saturating_duration_since(time))),
            collection_error: state.collection_error,
            coverage: self.coverage(state),
            active_count: page.active_count,
            recent_count: page.recent_count,
            dropped: Counter(state.dropped),
            items: page.items,
            next_cursor: page.next_cursor,
        })
    }

    /// Sampling time and errors here describe only local egress health reads.
    pub(super) fn egress_page(
        &self,
        filter: Filter,
        after: Option<&str>,
        limit: u32,
    ) -> Result<EgressPage, PageError> {
        let page = self.select(PageScope::Egress, filter, after, limit)?;
        let egress = &page.state.egress;
        Ok(EgressPage {
            node_id: page.state.node_id.clone(),
            boot_id: self.0.boot_id.clone(),
            revision: PositiveCounter(egress.revision),
            observed_at_unix_ms: egress.observed_at.map(Counter),
            age_millis: egress
                .completed
                .map(|time| millis(page.now.saturating_duration_since(time))),
            collection_error: egress.collection_error,
            coverage: EgressCoverage {
                local_egress: self.0.coverage.local_egress,
            },
            active_count: page.active_count,
            recent_count: page.recent_count,
            dropped: Counter(egress.dropped),
            items: page.items,
            next_cursor: page.next_cursor,
        })
    }

    /// An empty page without current evidence cannot establish recovery.
    pub(super) fn node_page(
        &self,
        filter: Filter,
        after: Option<&str>,
        limit: u32,
    ) -> Result<NodePage, PageError> {
        let page = self.select(PageScope::Node, filter, after, limit)?;
        let state = &page.state;
        Ok(NodePage {
            node_id: state.node_id.clone(),
            boot_id: self.0.boot_id.clone(),
            revision: PositiveCounter(state.revision),
            observed_at_unix_ms: state.observed_at.map(Counter),
            age_millis: state
                .completed
                .map(|time| millis(page.now.saturating_duration_since(time))),
            collection_error: state.collection_error,
            coverage: self.coverage(state).into(),
            active_count: page.active_count,
            recent_count: page.recent_count,
            dropped: Counter(state.local_dropped),
            items: page.items,
            next_cursor: page.next_cursor,
        })
    }
}

struct Selection {
    state: Arc<State>,
    now: Instant,
    active_count: u32,
    recent_count: u32,
    items: Vec<Alert>,
    next_cursor: Option<String>,
}

#[derive(Clone, Copy)]
pub(super) enum PageScope {
    All,
    Node,
    Egress,
}

impl PageScope {
    fn code(self, filter: Filter) -> &'static str {
        match (self, filter) {
            (Self::All, Filter::Active) => "active",
            (Self::All, Filter::Recent) => "recent",
            (Self::Node, Filter::Active) => "node-active",
            (Self::Node, Filter::Recent) => "node-recent",
            (Self::Egress, Filter::Active) => "egress-active",
            (Self::Egress, Filter::Recent) => "egress-recent",
        }
    }

    fn cursor(
        self,
        boot: &AlertBootId,
        revision: u64,
        filter: Filter,
        next: usize,
        count: usize,
    ) -> Option<String> {
        (next < count).then(|| format!("{boot}:{revision}:{}:{next}", self.code(filter)))
    }
}

fn scoped_cursor(
    after: Option<&str>,
    boot: &AlertBootId,
    revision: u64,
    filter: Filter,
    scope: PageScope,
) -> Result<usize, PageError> {
    let Some(after) = after else {
        return Ok(0);
    };
    if after.len() > MAX_CURSOR_BYTES {
        return Err(PageError::InvalidQuery);
    }
    let parts = after.split(':').collect::<Vec<_>>();
    let allowed = [scope.code(Filter::Active), scope.code(Filter::Recent)];
    if parts.len() != 4 || !valid_id(parts[0]) || !allowed.contains(&parts[2]) {
        return Err(PageError::InvalidQuery);
    }
    let parsed_revision = decimal(parts[1])?;
    let offset = usize::try_from(decimal(parts[3])?).map_err(|_| PageError::InvalidQuery)?;
    if parts[0] != boot.as_str() || parsed_revision != revision || parts[2] != scope.code(filter) {
        return Err(PageError::Changed);
    }
    Ok(offset)
}

fn decimal(value: &str) -> Result<u64, PageError> {
    super::views::number(value).ok_or(PageError::InvalidQuery)
}

impl State {
    fn new(node_id: NodeId) -> Self {
        Self {
            node_id,
            batch_sequence: 0,
            revision: NonZeroU64::MIN,
            next_id: Some(NonZeroU64::MIN),
            evidence: 0,
            completed: None,
            observed_at: None,
            collection_error: false,
            proxy_tls: None,
            active: BTreeMap::new(),
            recent: VecDeque::new(),
            known: BTreeMap::new(),
            dropped: 0,
            local_dropped: 0,
            egress: EgressMetadata {
                revision: NonZeroU64::MIN,
                next_id: Some(NonZeroU64::MIN),
                evidence: 0,
                completed: None,
                observed_at: None,
                collection_error: false,
                dropped: 0,
            },
        }
    }

    /// Apply one round without I/O. Unknown inputs retain prior incidents;
    /// source replacement retires them, and only newer applicable successes
    /// recover them. Counter exhaustion fails the supervised monitor rather
    /// than wrapping IDs or accepting an ambiguous paging revision.
    #[cfg(test)]
    fn apply(&mut self, frame: Frame, now: Instant, wall: Option<u64>) -> io::Result<()> {
        self.apply_with_events(frame, now, wall).map(|_| ())
    }

    fn apply_with_events(
        &mut self,
        mut frame: Frame,
        now: Instant,
        wall: Option<u64>,
    ) -> io::Result<Vec<Transition>> {
        let mut events = Vec::new();
        // Count once per frame. Remote inventories cannot consume the existing
        // local-source budget, nor turn admission into an O(N²) map scan.
        let incoming = frame
            .facts
            .iter()
            .map(|fact| &fact.key)
            .collect::<BTreeSet<_>>();
        let mut counts = [0_usize; 3];
        let mut departed = Vec::new();
        let mut retained_remote = 0_usize;
        for key in self.known.keys() {
            let group = key.budget(&self.node_id);
            counts[group] = counts[group].checked_add(1).ok_or_else(unavailable)?;
            if counts[group] > SOURCE_LIMITS[group] {
                return Err(unavailable());
            }
            if key.covered(&self.node_id, &frame.complete, &frame.remote_complete)
                && !incoming.contains(key)
            {
                departed.push(key.clone());
            } else if key.mirrored(&self.node_id) {
                retained_remote += 1;
            }
        }
        let added_remote = incoming
            .iter()
            .filter(|key| key.mirrored(&self.node_id) && !self.known.contains_key(*key))
            .count();
        if retained_remote
            .checked_add(added_remote)
            .is_none_or(|count| count > MAX_REMOTE)
        {
            // Never partially retire a source and then drop its replacement
            // incidents for capacity. Preserve all old mirrors as stale.
            departed.retain(|key| !key.mirrored(&self.node_id));
            frame.remote_complete.clear();
            frame.remote_proofs.clear();
            frame.facts.retain(|fact| !fact.key.mirrored(&self.node_id));
            frame.fail(collect::Failure::RemoteCapacity);
        }
        let mut changed = self.collection_error != frame.error;
        if frame.complete.contains(&Kind::ProxyTls) {
            let proxy_tls = frame
                .facts
                .iter()
                .any(|fact| fact.key.kind == Kind::ProxyTls && fact.key.origin == self.node_id);
            changed |= self.proxy_tls != Some(proxy_tls);
            self.proxy_tls = Some(proxy_tls);
        }
        let mut egress_changed = false;
        let egress_read = frame.egress.is_some();
        if let Some(collection) = frame.egress {
            egress_changed = self.egress.collection_error != collection.error;
            self.egress.collection_error = collection.error;
            if !collection.error {
                self.egress.completed = Some(collection.completed);
                self.egress.observed_at = collection.observed_at;
            }
        }
        self.collection_error = frame.error;
        if !frame.error {
            self.completed = Some(now);
            self.observed_at = wall;
        }
        for incident in self.active.values_mut() {
            let local_egress = incident.key.local_egress(&self.node_id);
            if !incident
                .key
                .covered(&self.node_id, &frame.complete, &frame.remote_complete)
                && incident.fresh
                && (!local_egress || egress_read)
            {
                incident.fresh = false;
                changed = true;
                egress_changed |= local_egress;
            }
        }
        for key in departed {
            self.known.remove(&key);
            let group = key.budget(&self.node_id);
            counts[group] = counts[group].checked_sub(1).ok_or_else(unavailable)?;
            let (closed, scoped) = self.close(&key, Status::Unmonitored, now, wall, &mut events)?;
            changed |= closed;
            egress_changed |= scoped;
        }
        for fact in frame.facts {
            let local_egress = fact.key.local_egress(&self.node_id);
            if self
                .known
                .get(&fact.key)
                .is_some_and(|known| known.lineage != fact.lineage)
            {
                let (closed, scoped) =
                    self.close(&fact.key, Status::Unmonitored, now, wall, &mut events)?;
                changed |= closed;
                egress_changed |= scoped;
                self.known.remove(&fact.key);
                let group = fact.key.budget(&self.node_id);
                counts[group] = counts[group].checked_sub(1).ok_or_else(unavailable)?;
            }
            let previous = self.known.get(&fact.key);
            // Repeated snapshots, wall-clock changes and sequence regression
            // cannot refresh evidence or resolve an earlier failure.
            let repeated = previous.is_some_and(|known| known.stamp == fact.stamp);
            let regressed = previous.is_some_and(|known| {
                fact.sequence.is_some_and(|sequence| {
                    sequence < known.sequence || sequence == known.sequence && !repeated
                })
            });
            if matches!(fact.outcome, Outcome::Unknown) || regressed {
                if let Some(active) = self.active.get_mut(&fact.key)
                    && active.fresh
                {
                    active.fresh = false;
                    changed = true;
                    egress_changed |= local_egress;
                }
                continue;
            }
            if repeated {
                if let Outcome::Failure(code) = fact.outcome
                    && let Some(active) = self.active.get_mut(&fact.key)
                    && code == active.code
                    && !active.fresh
                {
                    active.fresh = true;
                    changed = true;
                    egress_changed |= local_egress;
                }
                continue;
            }
            let group = fact.key.budget(&self.node_id);
            let new_key = previous.is_none();
            if new_key && counts[group] == SOURCE_LIMITS[group] {
                self.dropped = self.dropped.checked_add(1).ok_or_else(unavailable)?;
                if fact.key.local_operation(&self.node_id) {
                    self.local_dropped =
                        self.local_dropped.checked_add(1).ok_or_else(unavailable)?;
                }
                if local_egress {
                    self.egress.dropped =
                        self.egress.dropped.checked_add(1).ok_or_else(unavailable)?;
                    egress_changed = true;
                }
                changed = true;
                continue;
            }
            if let Some(active) = self.active.get_mut(&fact.key)
                && !active.fresh
            {
                active.fresh = true;
                changed = true;
                egress_changed |= local_egress;
            }
            let sequence = match fact.sequence {
                Some(sequence) => sequence,
                None if local_egress => {
                    self.egress.evidence = self
                        .egress
                        .evidence
                        .checked_add(1)
                        .ok_or_else(unavailable)?;
                    self.egress.evidence
                }
                None => {
                    self.evidence = self.evidence.checked_add(1).ok_or_else(unavailable)?;
                    self.evidence
                }
            };
            if new_key {
                counts[group] = counts[group].checked_add(1).ok_or_else(unavailable)?;
            }
            self.known.insert(
                fact.key.clone(),
                Evidence {
                    lineage: fact.lineage.clone(),
                    stamp: fact.stamp,
                    sequence,
                },
            );
            match fact.outcome {
                Outcome::Success => {
                    if self
                        .active
                        .get(&fact.key)
                        .is_some_and(|active| sequence > active.sequence)
                    {
                        if let Some(active) = self.active.get_mut(&fact.key) {
                            active.last = wall;
                            active.sequence = sequence;
                        }
                        let (closed, scoped) =
                            self.close(&fact.key, Status::Recovered, now, wall, &mut events)?;
                        changed |= closed;
                        egress_changed |= scoped;
                    }
                }
                Outcome::Failure(code) => {
                    if let Some(active) = self.active.get_mut(&fact.key) {
                        let reason_changed = active.code != code;
                        active.code = code;
                        active.last = wall;
                        active.changed = now;
                        active.sequence = sequence;
                        if reason_changed {
                            journal::push(
                                &mut events,
                                active.transition(TransitionKind::ReasonChanged, wall),
                            )?;
                        }
                    } else {
                        let id = allocate(&mut self.next_id)?;
                        let egress_id = if local_egress {
                            Some(allocate(&mut self.egress.next_id)?)
                        } else {
                            None
                        };
                        let key = fact.key.clone();
                        let incident = Incident {
                            id,
                            egress_id,
                            key: fact.key,
                            check: fact.check,
                            target: fact.target,
                            status: Status::Active,
                            code,
                            first: wall,
                            last: wall,
                            ended: None,
                            changed: now,
                            sequence,
                            fresh: true,
                        };
                        journal::push(
                            &mut events,
                            incident.transition(TransitionKind::Opened, wall),
                        )?;
                        self.active.insert(key, incident);
                    }
                    changed = true;
                    egress_changed |= local_egress;
                }
                Outcome::Unknown => {}
            }
        }
        if changed {
            self.revision = self.revision.checked_add(1).ok_or_else(unavailable)?;
        }
        if egress_changed {
            self.egress.revision = self
                .egress
                .revision
                .checked_add(1)
                .ok_or_else(unavailable)?;
        }
        Ok(events)
    }

    // Report both visible projections, including a local episode evicted by an
    // unrelated source from their shared bounded history ring.
    fn close(
        &mut self,
        key: &Key,
        status: Status,
        now: Instant,
        wall: Option<u64>,
        events: &mut Vec<Transition>,
    ) -> io::Result<(bool, bool)> {
        let Some(mut incident) = self.active.remove(key) else {
            return Ok((false, false));
        };
        let mut egress_changed = incident.key.local_egress(&self.node_id);
        incident.status = status;
        if status == Status::Unmonitored {
            incident.fresh = false;
        }
        incident.ended = wall;
        incident.changed = now;
        journal::push(
            events,
            incident.transition(
                if status == Status::Recovered {
                    TransitionKind::Recovered
                } else {
                    TransitionKind::Unmonitored
                },
                wall,
            ),
        )?;
        if self.recent.len() == MAX_RECENT {
            if let Some(evicted) = self.recent.pop_front() {
                if evicted.key.local_operation(&self.node_id) {
                    self.local_dropped =
                        self.local_dropped.checked_add(1).ok_or_else(unavailable)?;
                }
                if evicted.key.local_egress(&self.node_id) {
                    self.egress.dropped =
                        self.egress.dropped.checked_add(1).ok_or_else(unavailable)?;
                    egress_changed = true;
                }
            }
            self.dropped = self.dropped.checked_add(1).ok_or_else(unavailable)?;
        }
        self.recent.push_back(incident);
        Ok((true, egress_changed))
    }
}

impl Incident {
    fn transition(&self, kind: TransitionKind, observed_at_unix_ms: Option<u64>) -> Transition {
        Transition {
            kind,
            observation: Observation {
                incident_id: self.id,
                kind: self.key.kind,
                origin_node_id: self.key.origin.clone(),
                resource_id: self.key.resource.clone(),
                slot: self.key.slot.clone(),
                check: self.check,
                target: self.target,
                code: self.code.to_owned(),
                first_observed_at_unix_ms: self.first,
                last_observed_at_unix_ms: self.last,
                evidence_sequence: Some(self.sequence),
            },
            observed_at_unix_ms,
        }
    }

    fn view(&self, now: Instant) -> Alert {
        self.view_with_id(now, self.id)
    }

    fn egress_view(&self, now: Instant) -> Result<Alert, PageError> {
        let id = self.egress_id.ok_or(PageError::Unavailable)?;
        Ok(self.view_with_id(now, id))
    }

    fn view_with_id(&self, now: Instant, id: NonZeroU64) -> Alert {
        Alert {
            id: PositiveCounter(id),
            kind: self.key.kind,
            origin_node_id: self.key.origin.clone(),
            resource_id: self.key.resource.clone(),
            check: self.check,
            target: self.target,
            status: self.status,
            code: self.code.to_owned(),
            first_observed_at_unix_ms: self.first.map(Counter),
            last_observed_at_unix_ms: self.last.map(Counter),
            ended_at_unix_ms: self.ended.map(Counter),
            age_millis: millis(now.saturating_duration_since(self.changed)),
            evidence_sequence: Some(Counter(self.sequence)),
            evidence_fresh: self.fresh,
        }
    }
}

fn allocate(next: &mut Option<NonZeroU64>) -> io::Result<NonZeroU64> {
    let id = next.ok_or_else(unavailable)?;
    *next = id.checked_add(1);
    Ok(id)
}

fn millis(duration: Duration) -> Counter {
    Counter(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
}

fn wall_time() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
}

fn unavailable() -> io::Error {
    io::Error::other("operations observations unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manage::store;

    pub(super) fn fact(sequence: u64, outcome: Outcome) -> Fact {
        Fact {
            key: Key {
                kind: Kind::EgressCheck,
                origin: NodeId::from_bytes([0; 16]),
                resource: Some(AlertResourceId::from_bytes([0; 16])),
                slot: "bind".into(),
            },
            lineage: "boot:1:127.0.0.1".into(),
            stamp: sequence.to_string(),
            sequence: Some(sequence),
            check: Some(health::CheckKind::Bind),
            target: None,
            outcome,
        }
    }

    pub(super) fn frame(facts: Vec<Fact>) -> Frame {
        Frame {
            facts,
            complete: BTreeSet::from([Kind::EgressCheck]),
            error: false,
            failures: Vec::new(),
            egress: Some(EgressCollection {
                completed: Instant::now(),
                observed_at: None,
                error: false,
            }),
            ..Frame::default()
        }
    }

    fn active(state: &State) -> &Incident {
        state.active.values().next().expect("active incident")
    }

    #[tokio::test]
    async fn retiring_meter_flags_preserves_the_inbox_and_delivery_cursor() -> io::Result<()> {
        use store::alerts::history::{self, Ack, EndReason};

        let fixture = Fixture::new()?;
        let node = &fixture.node;
        let (_, mut old) = fixture.runner(false, false)?;
        assert!(!old.history_before_collect().await);
        let mut legacy = Frame::default();
        for (slot, code) in [
            ("loss", "traffic_loss_possible"),
            ("history", "traffic_history_gap"),
        ] {
            legacy.facts.push(Fact {
                key: collect::key(Kind::TrafficContinuity, &node.id, None, slot),
                check: None,
                ..fact(1, Outcome::Failure(code))
            });
        }
        old.accept_frame(legacy).await;
        let mark = |id| {
            let gate = store::update_lock(&node.directory)?;
            history::acknowledge(&gate, &node.administrator, &node.id, |review| {
                review.mark(Ack {
                    episode_id: id,
                    expected_transition_sequence: id,
                })
            })
        };
        let first = mark(Revision::INITIAL)?;
        let db = rusqlite::Connection::open(node.directory.join("management.sqlite3"))
            .map_err(io::Error::other)?;
        let events =
            || history::notification_page(&db, &node.id, crate::access::revision::Sequence::ZERO);
        let before = events()?;
        assert_eq!(before.1.len(), 3);
        db.execute(
            "UPDATE traffic_state SET loss_possible=1, history_gap=1, time_uncertain=1",
            [],
        )
        .map_err(io::Error::other)?;
        let (meter, _) = traffic::new(fixture.policy.clone()).await?;
        meter.begin().await?;
        for _ in 0..2 {
            let (view, mut restarted) = new(
                fixture.policy.clone(),
                node.id.clone(),
                None,
                Some(meter.clone()),
                true,
                false,
                None,
                None,
            )?;
            assert!(!restarted.history_before_collect().await);
            let sample = restarted.collect().await;
            restarted.accept_frame(sample).await;
            assert!(!view.0.snapshot()?.collection_error);
            assert_eq!(events()?, before);
            history::validate_snapshot(&db, &node.id)?;
        }
        assert_eq!(mark(first.id)?.acknowledgement, first.acknowledgement);
        let summary = history::summary(&node.directory, &node.administrator)?;
        assert_eq!(summary.unacknowledged_count, 1);
        let last = mark(Revision::new(2)?)?;
        assert!(last.current_ack().is_some());
        assert_eq!(last.status, Status::Unmonitored);
        assert_eq!(last.ended_reason, Some(EndReason::SourceUnmonitored));
        assert_eq!(last.ended_at_unix_ms, None);
        history::validate_snapshot(&db, &node.id)
    }

    #[test]
    fn a_remote_recovery_does_not_shift_local_egress_pages() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let (handle, _) = fixture.runner(false, false)?;
        let local = |resource: &AlertResourceId| {
            let mut event = fact(1, Outcome::Failure("egress_failed"));
            event.key.origin = fixture.node.id.clone();
            event.key.resource = Some(resource.clone());
            event
        };
        let publish = |remote| {
            let mut state = (*handle.0.snapshot()?).clone();
            let round = frame(vec![
                remote,
                local(&AlertResourceId::from_bytes([0; 16])),
                local(&AlertResourceId::from_bytes([1; 16])),
            ]);
            state.apply(round, Instant::now(), wall_time())?;
            handle.0.publish(Arc::new(state))
        };
        publish(fact(1, Outcome::Failure("egress_failed")))?;
        let node = handle
            .node_page(Filter::Active, None, 2)
            .expect("local incidents");
        let first = handle
            .egress_page(Filter::Active, None, 1)
            .expect("first page");
        let after = first.next_cursor.as_deref().expect("second local incident");
        assert_eq!((node.active_count, first.active_count), (2, 2));
        assert!(matches!(
            handle.node_page(Filter::Active, Some(after), 1),
            Err(PageError::InvalidQuery)
        ));

        publish(fact(2, Outcome::Success))?;
        let recent = handle.page(Filter::Recent, None, 1).expect("fleet history");
        assert_eq!(recent.items[0].status, Status::Recovered);
        let second = handle
            .egress_page(Filter::Active, Some(after), 1)
            .expect("same egress revision");
        assert_eq!(second.items[0].resource_id, node.items[1].resource_id);
        assert_ne!(second.items[0].id, node.items[1].id);
        assert!(second.next_cursor.is_none());

        // A fresh snapshot with gaps can still contribute active incidents.
        // Expiry must agree whether the delay is before or after receipt.
        use crate::manage::observations::{self, Failure, STALE};
        let cache = observations::Handle::default();
        cache.reconcile(&[store::targets::Target {
            peer_id: fixture.node.id.clone(),
            name: "operations".parse()?,
            origin: "https://source.example".into(),
            state: store::targets::State::Active,
            server_ip: None,
            revision: Revision::INITIAL,
            observed: None,
            rollback_detected: false,
        }])?;
        let now = Instant::now().into_std();
        for age in [Duration::ZERO, STALE] {
            let mut snapshot = handle.node_snapshot().expect("local snapshot");
            snapshot.age_millis = Some(millis(age));
            snapshot.dropped = Counter(1);
            let proof = observations::Proof {
                target_revision: Revision::INITIAL,
                authorization: store::RemoteAuthorization {
                    node_id: fixture.node.id.clone(),
                    authorization_revision: Revision::INITIAL,
                    leaf: Arc::from([]),
                },
            };
            cache.accept(proof, snapshot, now)?;
            let source = &cache.snapshot()?.sources[0];
            if age.is_zero() {
                assert!(source.sample(now).is_ok());
            }
            assert!(matches!(
                source.sample(now + (STALE - age)),
                Err(Failure::Stale)
            ));
        }
        cache.failed(&fixture.node.id, Revision::INITIAL, Failure::Unavailable)?;
        assert!(matches!(
            cache.snapshot()?.sources[0].sample(now),
            Err(Failure::Unavailable)
        ));
        Ok(())
    }

    #[test]
    fn only_newer_same_lineage_success_recovers_and_repeats_do_not_refresh() -> io::Result<()> {
        let mut state = State::new(NodeId::from_bytes([0; 16]));
        let now = Instant::now();
        state.apply(
            frame(vec![fact(4, Outcome::Failure("egress_failed"))]),
            now,
            Some(10),
        )?;
        let revision = state.revision;
        state.apply(
            frame(vec![fact(4, Outcome::Failure("egress_failed"))]),
            now + Duration::from_secs(5),
            Some(20),
        )?;
        assert_eq!(state.revision, revision);
        assert_eq!(active(&state).last, Some(10));
        for outcome in [Outcome::Unknown, Outcome::Success] {
            state.apply(frame(vec![fact(4, outcome)]), now, Some(30))?;
            assert_eq!(state.active.len(), 1);
        }
        state.apply(frame(vec![fact(3, Outcome::Success)]), now, Some(40))?;
        assert_eq!(state.active.len(), 1);
        assert!(
            !active(&state).fresh,
            "regressed evidence cannot become fresh"
        );
        state.apply(
            frame(vec![fact(5, Outcome::Failure("egress_timed_out"))]),
            now,
            Some(50),
        )?;
        assert_eq!(state.active.len(), 1);
        assert_eq!(active(&state).last, Some(50));
        state.apply(frame(vec![fact(6, Outcome::Success)]), now, Some(60))?;
        assert!(state.active.is_empty());
        let ended = state.recent.front().expect("recovered incident");
        assert_eq!(ended.status, Status::Recovered);
        assert_eq!(ended.sequence, 6);
        assert_eq!(ended.first, Some(10));
        assert_eq!(ended.last, Some(60));
        Ok(())
    }

    pub(super) struct Fixture {
        policy: Arc<Coordinator>,
        node: store::TestNode,
    }

    impl Fixture {
        pub(super) fn new() -> io::Result<Self> {
            let node = store::TestNode::new()?;
            Ok(Self {
                policy: node.coordinator()?,
                node,
            })
        }

        pub(super) fn runner(&self, proxy: bool, collector: bool) -> io::Result<(Handle, Runner)> {
            new(
                self.policy.clone(),
                self.node.id.clone(),
                None,
                None,
                proxy,
                collector,
                None,
                None,
            )
        }

        pub(super) fn directory(&self) -> &std::path::Path {
            &self.node.directory
        }
    }
}
