//! Durable, non-executable incident transitions, separate from live evidence.
//!
//! The collector has one stable batch at a time. A committed batch can be
//! confirmed exactly after a lost answer; neither a missing event nor a new
//! monitor boot permits replaying policy, probes or remote commands.

use std::{
    collections::{BTreeMap, HashSet},
    io::{self, BufWriter, Write},
    net::SocketAddr,
    num::NonZeroU64,
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, Error::InvalidQuery, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_with::{TryFromInto, serde_as};
use sha2::{Digest, Sha256};

use super::super::{
    Overview, UpdateGuard, invalid_data, read_node, read_snapshot, sqlite_error, targets,
};
use crate::access::{
    Revision,
    revision::{PositiveCounter, Sequence, number as decimal},
    valid_id,
};
use crate::manage::{
    AdminId, AlertBootId, AlertResourceId, NodeId,
    alerts::{Kind, MAX_REMOTE_SOURCES, MAX_TOTAL, SOURCE_LIMITS, Status},
    health::CheckKind,
};

pub(in crate::manage) const MAX_ACTIVE: usize = MAX_TOTAL;
pub(in crate::manage) const MAX_CLOSED: usize = 4_096;
pub(in crate::manage) const MAX_EVENTS: usize = 16_384;
pub(in crate::manage) const MAX_BATCH: usize = MAX_ACTIVE * 2;
const MAX_PAYLOAD: usize = 1_024;
pub(in crate::manage) const MAX_PAGE: u32 = 50;
pub(in crate::manage) const MAX_ACK_BATCH: usize = 32;

/// A fixed event vocabulary, not a user-supplied message or remediation command.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::manage) enum TransitionKind {
    Opened,
    ReasonChanged,
    Recovered,
    Unmonitored,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AlertHistoryTransition)]
pub(in crate::manage) enum EventKind {
    Opened,
    ReasonChanged,
    Recovered,
    Unmonitored,
    Acknowledged,
}

/// Losing the source or restarting its observer never establishes recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AlertHistoryEndReason)]
pub(in crate::manage) enum EndReason {
    SourceUnmonitored,
    MonitorRestarted,
}

/// Public source metadata accepted by the existing live state machine. The RAM
/// incident ID and evidence counter keep their full u64 domain; only durable
/// event/episode IDs use SQLite's positive signed-integer sequence domain.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct Observation {
    pub(in crate::manage) incident_id: NonZeroU64,
    pub(in crate::manage) kind: Kind,
    pub(in crate::manage) origin_node_id: NodeId,
    pub(in crate::manage) resource_id: Option<AlertResourceId>,
    pub(in crate::manage) slot: String,
    pub(in crate::manage) check: Option<CheckKind>,
    pub(in crate::manage) target: Option<SocketAddr>,
    pub(in crate::manage) code: String,
    pub(in crate::manage) first_observed_at_unix_ms: Option<u64>,
    pub(in crate::manage) last_observed_at_unix_ms: Option<u64>,
    pub(in crate::manage) evidence_sequence: Option<u64>,
}

/// Conversion time is independent of the last failure observation, especially
/// for Unmonitored. Nullable wall time never orders or authorizes an event.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct Transition {
    pub(in crate::manage) kind: TransitionKind,
    pub(in crate::manage) observation: Observation,
    pub(in crate::manage) observed_at_unix_ms: Option<u64>,
}

/// Stable producer identity retained until commit is known. Store computes the
/// digest over this closed canonical representation; callers cannot substitute
/// their own hash or change content while reusing the original sequence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct Batch {
    pub(in crate::manage) boot_id: AlertBootId,
    pub(in crate::manage) sequence: u64,
    pub(in crate::manage) transitions: Vec<Transition>,
}

/// The local directory facts used to classify one peer. Failure and retirement
/// have no successful remote TLS proof, but still require this exact binding.
pub(in crate::manage) struct Binding {
    pub(in crate::manage) peer_id: NodeId,
    pub(in crate::manage) target_revision: Revision,
    pub(in crate::manage) authorization_revision: Revision,
    pub(in crate::manage) state: targets::State,
    pub(in crate::manage) rollback: bool,
    pub(in crate::manage) peer_active: bool,
}

// SQLite provides the primary keys after decoding the JSON payload. The
// remaining sequence fields retain their numeric representation in its indexes.
fn first_sequence() -> Revision {
    Revision::INITIAL
}

#[serde_as]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct Acknowledgement {
    #[serde_as(as = "TryFromInto<u64>")]
    pub(in crate::manage) transition_sequence: Revision,
    #[serde(skip)]
    pub(in crate::manage) administrator_id: Option<AdminId>,
    pub(in crate::manage) observed_at_unix_ms: Option<u64>,
    #[serde_as(as = "TryFromInto<u64>")]
    pub(in crate::manage) event_sequence: Revision,
}

/// Latest retained projection, not a current-health or process-liveness claim.
/// A later transition keeps the earlier acknowledgement as historical evidence
/// but needs a new confirmation for that exact transition.
#[serde_as]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct Episode {
    #[serde(skip, default = "first_sequence")]
    pub(in crate::manage) id: Revision,
    pub(in crate::manage) observer_node_id: NodeId,
    pub(in crate::manage) boot_id: AlertBootId,
    pub(in crate::manage) observation: Observation,
    pub(in crate::manage) status: Status,
    #[serde_as(as = "TryFromInto<u64>")]
    pub(in crate::manage) last_transition_sequence: Revision,
    pub(in crate::manage) ended_at_unix_ms: Option<u64>,
    pub(in crate::manage) ended_reason: Option<EndReason>,
    pub(in crate::manage) acknowledgement: Option<Acknowledgement>,
}

/// Immutable accepted event. Origin is the observed subject, while observer is
/// the local node that accepted it; remote cache facts remain cache facts.
#[serde_as]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct Event {
    #[serde(skip, default = "first_sequence")]
    pub(in crate::manage) sequence: Revision,
    pub(in crate::manage) observer_node_id: NodeId,
    #[serde_as(as = "TryFromInto<u64>")]
    pub(in crate::manage) episode_id: Revision,
    pub(in crate::manage) boot_id: AlertBootId,
    pub(in crate::manage) kind: EventKind,
    pub(in crate::manage) observation: Observation,
    pub(in crate::manage) observed_at_unix_ms: Option<u64>,
    pub(in crate::manage) recorded_at_unix_ms: Option<u64>,
    pub(in crate::manage) ended_reason: Option<EndReason>,
    #[serde(skip)]
    pub(in crate::manage) administrator_id: Option<AdminId>,
    #[serde_as(as = "TryFromInto<u64>")]
    pub(in crate::manage) transition_sequence: Revision,
}

pub(in crate::manage) struct Query {
    pub(in crate::manage) before: Option<Revision>,
    pub(in crate::manage) limit: u32,
    pub(in crate::manage) origin_node_id: Option<NodeId>,
    pub(in crate::manage) episode_id: Option<Revision>,
}
pub(in crate::manage) struct Page {
    pub(in crate::manage) items: Vec<Event>,
    pub(in crate::manage) next_cursor: Option<Revision>,
    pub(in crate::manage) oldest_event_sequence: Option<Revision>,
    pub(in crate::manage) trimmed: u64,
}
pub(in crate::manage) struct Summary {
    pub(in crate::manage) observer_node_id: NodeId,
    pub(in crate::manage) episode_count: u32,
    pub(in crate::manage) event_count: u32,
    pub(in crate::manage) unacknowledged_count: u32,
    pub(in crate::manage) oldest_event_sequence: Option<Revision>,
    pub(in crate::manage) trimmed: u64,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AlertAcknowledgementItem)]
pub(in crate::manage) struct Ack {
    pub(in crate::manage) episode_id: Revision,
    pub(in crate::manage) expected_transition_sequence: Revision,
}

/// Exclusive episode-ID pages stay bounded by the transition watermark seen
/// when the inbox opened. Later transitions remain unread, even while paging.
pub(in crate::manage) struct UnreadQuery {
    pub(in crate::manage) before: Option<Revision>,
    pub(in crate::manage) through: Option<Sequence>,
}
pub(in crate::manage) struct UnreadPage {
    pub(in crate::manage) items: Vec<Episode>,
    pub(in crate::manage) next_cursor: Option<Revision>,
    pub(in crate::manage) through_sequence: Sequence,
}

/// Fixed failures contain no paths, SQL, producer messages or credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub(in crate::manage) enum Error {
    #[error("invalid alert history input")]
    Invalid,
    #[error("alert history binding conflicts")]
    Conflict,
    #[error("alert history record is not queryable")]
    NotQueryable,
    #[error("alert history sequence or storage capacity is exhausted")]
    Capacity,
    #[error("alert history administrator is not authorized")]
    Denied,
}
impl Error {
    pub(in crate::manage) const fn code(self) -> &'static str {
        match self {
            Self::Invalid => "invalid_alert_history",
            Self::Conflict => "alert_history_conflict",
            Self::NotQueryable => "alert_history_not_queryable",
            Self::Capacity => "alert_history_capacity",
            Self::Denied => "alert_history_denied",
        }
    }
    fn error(self) -> io::Error {
        io::Error::new(
            match self {
                Self::Invalid => io::ErrorKind::InvalidInput,
                Self::Conflict | Self::Capacity => io::ErrorKind::AlreadyExists,
                Self::NotQueryable => io::ErrorKind::NotFound,
                Self::Denied => io::ErrorKind::PermissionDenied,
            },
            self,
        )
    }
}

/// The primary key and administrator FK live in SQLite. Expression indexes
/// read the other keys from the one canonical payload. The -> operator keeps
/// incident IDs as decimal text, including values beyond SQLite's signed range.
pub(in crate::manage) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection.execute_batch(
        "CREATE TABLE alert_history_state(
           singleton INTEGER PRIMARY KEY CHECK(singleton=1),
           last_sequence INTEGER NOT NULL CHECK(last_sequence>=0),
           boot_id TEXT CHECK(boot_id IS NULL OR length(boot_id)=22),
           batch_sequence INTEGER NOT NULL CHECK(batch_sequence>=0),
           batch_digest BLOB CHECK(batch_digest IS NULL OR length(batch_digest)=32),
           last_incident_id TEXT NOT NULL CHECK(length(last_incident_id) BETWEEN 1 AND 20),
           CHECK((batch_sequence=0)=(batch_digest IS NULL)),
           CHECK(boot_id IS NOT NULL OR (last_sequence=0 AND batch_sequence=0))
         ) STRICT;
         INSERT INTO alert_history_state VALUES(1,0,NULL,0,NULL,'0');
         CREATE TABLE alert_episodes(
           id INTEGER PRIMARY KEY CHECK(id>=1),
           ack_administrator_id TEXT REFERENCES administrators(id) ON DELETE RESTRICT,
           payload TEXT NOT NULL CHECK(length(payload) BETWEEN 1 AND 1024)
         ) STRICT;
         CREATE UNIQUE INDEX alert_episodes_source ON alert_episodes(
           payload->>'$.boot_id',payload->'$.observation.incident_id');
         CREATE INDEX alert_episodes_status ON alert_episodes(payload->>'$.status');
         CREATE INDEX alert_episodes_closed ON alert_episodes(payload->>'$.last_transition_sequence' DESC)
           WHERE payload->>'$.status'<>'active';
         CREATE INDEX alert_episodes_unread ON alert_episodes(id DESC)
           WHERE payload->>'$.acknowledgement.transition_sequence' IS NOT payload->>'$.last_transition_sequence';
         CREATE TABLE alert_events(
           sequence INTEGER PRIMARY KEY CHECK(sequence>=1),
           administrator_id TEXT REFERENCES administrators(id) ON DELETE RESTRICT,
           payload TEXT NOT NULL CHECK(length(payload) BETWEEN 1 AND 1024)
         ) STRICT;
         CREATE INDEX alert_events_origin ON alert_events(payload->>'$.observation.origin_node_id',sequence DESC);
         CREATE INDEX alert_events_episode ON alert_events(payload->>'$.episode_id',sequence DESC);"
    ).map_err(|error| sqlite_error("cannot create alert history", error))
}

struct State {
    last: Sequence,
    boot: Option<AlertBootId>,
    batch: u64,
    digest: Option<[u8; 32]>,
    incident: u64,
}

fn state(connection: &Connection) -> io::Result<State> {
    let value = connection
        .query_row(
            "SELECT last_sequence, boot_id, batch_sequence, batch_digest, last_incident_id
             FROM alert_history_state WHERE singleton=1",
            [],
            |row| {
                let incident = row.get_ref(4)?.as_str().map_err(|_| InvalidQuery)?;
                Ok(State {
                    last: row.get(0)?,
                    boot: row.get(1)?,
                    batch: row.get(2)?,
                    digest: row.get(3)?,
                    incident: decimal(incident).ok_or(InvalidQuery)?,
                })
            },
        )
        .map_err(|error| sqlite_error("cannot read alert history state", error))?;
    if value.boot.is_none() && value.last != Sequence::ZERO
        || value.batch > value.last.get()
        || (value.batch == 0) != value.digest.is_none()
        || (value.batch == 0) != (value.incident == 0)
    {
        return Err(corrupt());
    }
    Ok(value)
}

impl State {
    // Event sequences are contiguous. Every append keeps the newest MAX_EVENTS
    // rows, even when the corresponding episode has already been removed.
    fn trimmed(&self) -> u64 {
        self.last.get().saturating_sub(MAX_EVENTS as u64)
    }

    fn oldest(&self) -> io::Result<Option<Revision>> {
        (self.last != Sequence::ZERO)
            .then(|| Revision::new(self.trimmed() + 1))
            .transpose()
    }

    fn check_episode(&self, node: &NodeId, episode: &Episode) -> io::Result<()> {
        if &episode.observer_node_id != node
            || episode.status == Status::Active
                && (self.boot.as_ref() != Some(&episode.boot_id)
                    || episode.observation.incident_id.get() > self.incident)
            || episode.last_transition_sequence.get() > self.last.get()
            || episode
                .acknowledgement
                .as_ref()
                .is_some_and(|ack| ack.event_sequence.get() > self.last.get())
        {
            return Err(corrupt());
        }
        Ok(())
    }

    fn check_event(&self, node: &NodeId, event: &Event) -> io::Result<()> {
        if &event.observer_node_id != node
            || event.sequence.get() > self.last.get()
            || event.sequence.get() <= self.trimmed()
        {
            return Err(corrupt());
        }
        Ok(())
    }

    fn next(&mut self) -> io::Result<Revision> {
        let next = Revision::new(self.last.get() + 1).map_err(|_| Error::Capacity.error())?;
        self.last = next.into();
        Ok(next)
    }
    fn save(&self, connection: &Connection) -> io::Result<()> {
        if self.trimmed() > 0 {
            connection
                .execute(
                    "DELETE FROM alert_events WHERE sequence <= ?1",
                    [self.trimmed()],
                )
                .map_err(|e| sqlite_error("cannot retain alert events", e))?;
        }
        let rows = connection
            .execute(
                "UPDATE alert_history_state
                 SET last_sequence=?1, boot_id=?2, batch_sequence=?3,
                     batch_digest=?4, last_incident_id=?5
                 WHERE singleton=1",
                params![
                    self.last,
                    self.boot,
                    self.batch,
                    self.digest,
                    self.incident.to_string()
                ],
            )
            .map_err(|e| sqlite_error("cannot save alert history state", e))?;
        if rows != 1 {
            return Err(corrupt());
        }
        Ok(())
    }
}

/// Startup validates the journal header without decoding retained events.
pub(in crate::manage) fn validate_schema(connection: &Connection) -> io::Result<()> {
    state(connection).map(|_| ())
}

fn positive(value: u64) -> bool {
    value > 0 && value <= i64::MAX as u64
}
fn corrupt() -> io::Error {
    invalid_data("alert history state is malformed")
}
fn now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|v| u64::try_from(v.as_millis()).ok())
}
fn encode<T: Serialize>(value: &T) -> io::Result<String> {
    let bytes = serde_json::to_string(value).map_err(|_| corrupt())?;
    if bytes.len() > MAX_PAYLOAD {
        return Err(Error::Capacity.error());
    }
    Ok(bytes)
}

fn payload<T: DeserializeOwned + Serialize>(row: &Row<'_>) -> rusqlite::Result<T> {
    let text = row.get_ref("payload")?.as_str().map_err(|_| InvalidQuery)?;
    if text.len() > MAX_PAYLOAD {
        return Err(InvalidQuery);
    }
    let value = serde_json::from_str(text).map_err(|_| InvalidQuery)?;
    if encode(&value).map_err(|_| InvalidQuery)? != text {
        return Err(InvalidQuery);
    }
    Ok(value)
}

/// Load the node and journal watermark in the caller's transaction.
fn load(connection: &Connection) -> io::Result<(Overview, State)> {
    Ok((read_node(connection)?, state(connection)?))
}

fn mirrored(observation: &Observation, node: &NodeId) -> bool {
    observation.kind.mirrored(&observation.origin_node_id, node)
}

fn administrator(connection: &Connection, id: &AdminId) -> io::Result<()> {
    super::super::control::check_administrator(connection, id).map_err(|error| {
        if error.kind() == io::ErrorKind::PermissionDenied {
            Error::Denied.error()
        } else {
            error
        }
    })
}

/// Start one monitor generation under the existing update gate. Old active
/// episodes leave monitoring explicitly; their failure code and last observed
/// time remain intact. Return the last batch number for this boot. Retrying
/// startup after a lost commit must not reset an existing batch fence.
pub(in crate::manage) fn start(gate: &UpdateGuard, boot_id: &AlertBootId) -> io::Result<u64> {
    gate.transaction(|tx| start_in(tx, boot_id))
}

fn start_in(tx: &Connection, boot_id: &AlertBootId) -> io::Result<u64> {
    let (overview, mut s) = load(tx)?;
    let node = &overview.node_id;
    if s.boot.as_ref() == Some(boot_id) {
        return Ok(s.batch);
    }
    // A retained retired boot cannot be selected again because its RAM was lost.
    let reused: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM alert_episodes WHERE payload->>'$.boot_id'=?1)",
            [boot_id],
            |r| r.get(0),
        )
        .map_err(|e| sqlite_error("cannot bind alert monitor generation", e))?;
    if reused {
        return Err(Error::Conflict.error());
    }
    let episodes = episodes(tx, node, true)?;
    let at = now();
    for mut episode in episodes {
        s.check_episode(node, &episode)?;
        episode.status = Status::Unmonitored;
        if episode.observation.kind == Kind::TrafficContinuity {
            // This source was retired for both local and mirrored meters.
            // Keep the last real change and its receipt, with no new event.
            episode.ended_reason = Some(EndReason::SourceUnmonitored);
            episode.save_projection(tx)?;
            continue;
        }
        episode.ended_reason = Some(EndReason::MonitorRestarted);
        episode.ended_at_unix_ms = at;
        episode.last_transition_sequence = s.next()?;
        episode.append(tx, at, at)?;
    }
    s.boot = Some(boot_id.clone());
    s.batch = 0;
    s.digest = None;
    s.incident = 0;
    trim_closed(tx)?;
    s.save(tx)?;
    Ok(s.batch)
}

/// Hash the canonical batch without allocating a second, potentially
/// multi-megabyte JSON image. SHA-256 itself has no std::io::Write impl.
struct BatchHash(Sha256);

impl Write for BatchHash {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn digest(batch: &Batch) -> io::Result<[u8; 32]> {
    if !positive(batch.sequence)
        || batch.transitions.is_empty()
        || batch.transitions.len() > MAX_BATCH
    {
        return Err(Error::Invalid.error());
    }
    for transition in &batch.transitions {
        validate_observation(&transition.observation)?;
    }

    let mut hash = BatchHash(Sha256::new());
    {
        let mut buffered = BufWriter::new(&mut hash);
        serde_json::to_writer(&mut buffered, batch).map_err(|_| Error::Invalid.error())?;
        buffered.flush()?;
    }
    Ok(hash.0.finalize().into())
}

/// Record the original batch or confirm its previous commit after a lost reply.
/// The digest binds the entire batch to the boot and sequence, including when
/// the corresponding events have since left the retention window.
pub(in crate::manage) fn record(gate: &UpdateGuard, batch: &Batch) -> io::Result<()> {
    gate.transaction(|tx| record_in(tx, batch, &[], &[]))
}

/// A frame with remote inputs must validate the current directory and TLS
/// proofs under the same gate as publication. A frame with no transitions
/// checks these bindings without starting a write or consuming a sequence.
pub(in crate::manage) fn record_guarded(
    gate: &UpdateGuard,
    batch: &Batch,
    proofs: &[Arc<crate::manage::observations::Proof>],
    bindings: &[Binding],
) -> io::Result<()> {
    if batch.transitions.is_empty() {
        return read_snapshot(gate.directory(), |tx| {
            validate_sources(tx, &read_node(tx)?, bindings, proofs, &[])
        });
    }
    gate.transaction(|tx| record_in(tx, batch, proofs, bindings))
}

fn record_in(
    tx: &Connection,
    batch: &Batch,
    proofs: &[Arc<crate::manage::observations::Proof>],
    bindings: &[Binding],
) -> io::Result<()> {
    let (overview, mut s) = load(tx)?;
    let node = &overview.node_id;
    let hash = digest(batch)?;
    if s.boot.as_ref() != Some(&batch.boot_id) {
        return Err(Error::Conflict.error());
    }
    if s.batch == batch.sequence {
        // No new observations are authorized by this path. The runner only
        // publishes a delayed confirmation as stale, even after revocation.
        return if s.digest == Some(hash) {
            Ok(())
        } else {
            Err(Error::Conflict.error())
        };
    }
    if s.batch.checked_add(1) != Some(batch.sequence) {
        return Err(Error::NotQueryable.error());
    }
    if !bindings.is_empty() {
        validate_sources(tx, &overview, bindings, proofs, &batch.transitions)?;
    } else if batch.transitions.iter().any(|transition| {
        mirrored(&transition.observation, node)
            || transition.observation.kind == Kind::RemoteObservation
    }) {
        return Err(Error::Denied.error());
    }
    let previous_incident = s.incident;
    for transition in &batch.transitions {
        let observation = &transition.observation;
        let existing = find_source_episode(tx, &batch.boot_id, observation.incident_id)?;
        if let Some(episode) = &existing {
            s.check_episode(node, episode)?;
        }
        let sequence = s.next()?;
        let episode = if transition.kind == TransitionKind::Opened {
            if existing.is_some() || observation.incident_id.get() <= previous_incident {
                return Err(Error::Conflict.error());
            }
            s.incident = s.incident.max(observation.incident_id.get());
            Episode {
                id: sequence,
                observer_node_id: node.clone(),
                boot_id: batch.boot_id.clone(),
                observation: observation.clone(),
                status: Status::Active,
                last_transition_sequence: sequence,
                ended_at_unix_ms: None,
                ended_reason: None,
                acknowledgement: None,
            }
        } else {
            let mut episode = existing.ok_or_else(|| Error::NotQueryable.error())?;
            let changed = episode.observation.code != observation.code;
            if episode.status != Status::Active
                || !same_subject(&episode.observation, observation)
                || changed != (transition.kind == TransitionKind::ReasonChanged)
            {
                return Err(Error::Conflict.error());
            }
            episode.observation = observation.clone();
            episode.last_transition_sequence = sequence;
            if !changed {
                episode.status = if transition.kind == TransitionKind::Recovered {
                    Status::Recovered
                } else {
                    Status::Unmonitored
                };
                episode.ended_at_unix_ms = transition.observed_at_unix_ms;
                episode.ended_reason = (transition.kind == TransitionKind::Unmonitored)
                    .then_some(EndReason::SourceUnmonitored);
            }
            episode
        };
        episode.append(tx, transition.observed_at_unix_ms, now())?;
    }
    s.batch = batch.sequence;
    s.digest = Some(hash);
    if batch.transitions.iter().any(|t| {
        matches!(
            t.kind,
            TransitionKind::Recovered | TransitionKind::Unmonitored
        )
    }) {
        trim_closed(tx)?;
    }
    s.save(tx)
}

/// Check the observation bindings and their TLS proofs against the same
/// registration snapshot, once per batch rather than reopening it per target.
fn validate_sources(
    connection: &Connection,
    overview: &Overview,
    bindings: &[Binding],
    proofs: &[Arc<crate::manage::observations::Proof>],
    transitions: &[Transition],
) -> io::Result<()> {
    if bindings.len() > MAX_REMOTE_SOURCES || proofs.len() > MAX_REMOTE_SOURCES {
        return Err(Error::Capacity.error());
    }
    let targets = super::targets_in(connection)?;
    let current = targets
        .iter()
        .map(|target| (&target.id, target))
        .collect::<BTreeMap<_, _>>();
    let mut registered = BTreeMap::new();
    for binding in bindings {
        let target = current
            .get(&binding.peer_id)
            .ok_or_else(|| Error::Denied.error())?;
        if registered.insert(&binding.peer_id, binding).is_some()
            || target.revision != binding.target_revision
            || target.authorization_revision != binding.authorization_revision
            || target.state != binding.state
            || target.rollback != binding.rollback
            || target.peer_active != binding.peer_active
        {
            return Err(Error::Denied.error());
        }
    }
    let mut verified = HashSet::new();
    for proof in proofs {
        let authorization = &proof.authorization;
        if !verified.insert(&authorization.node_id) {
            return Err(Error::Invalid.error());
        }
        let target = current
            .get(&authorization.node_id)
            .ok_or_else(|| Error::Denied.error())?;
        if target.revision != proof.target_revision
            || !target.state.is_active()
            || target.rollback
            || !authorization.is_current(connection)?
        {
            return Err(Error::Denied.error());
        }
    }
    for transition in transitions {
        let observation = &transition.observation;
        if !mirrored(observation, &overview.node_id) && observation.kind != Kind::RemoteObservation
        {
            continue;
        }
        let origin = &observation.origin_node_id;
        let binding = registered
            .get(origin)
            .ok_or_else(|| Error::Denied.error())?;
        if observation.kind == Kind::RemoteObservation || verified.contains(origin) {
            continue;
        }
        // Loss of local authority can retire old evidence, never create or
        // recover an incident. Binding equality was checked in this same tx.
        if transition.kind != TransitionKind::Unmonitored
            || binding.state.is_active() && binding.peer_active
        {
            return Err(Error::Denied.error());
        }
    }
    Ok(())
}

fn same_subject(a: &Observation, b: &Observation) -> bool {
    a.incident_id == b.incident_id
        && a.kind == b.kind
        && a.origin_node_id == b.origin_node_id
        && a.resource_id == b.resource_id
        && a.slot == b.slot
        && a.check == b.check
        && a.target == b.target
        && a.first_observed_at_unix_ms == b.first_observed_at_unix_ms
}

impl Episode {
    fn matches_transition(&self, event: &Event) -> bool {
        if event.episode_id != self.id || event.observation != self.observation {
            return false;
        }
        // Retiring the legacy meter source changes only its projection.
        // The immutable transition still describes the last active observation.
        if self.observation.kind == Kind::TrafficContinuity
            && self.ended_reason == Some(EndReason::SourceUnmonitored)
            && self.ended_at_unix_ms.is_none()
            && matches!(event.kind, EventKind::Opened | EventKind::ReasonChanged)
        {
            return (event.kind == EventKind::Opened) == (self.id == self.last_transition_sequence);
        }
        event.kind == self.transition_kind()
            && event.ended_reason == self.ended_reason
            && (self.status == Status::Active || event.observed_at_unix_ms == self.ended_at_unix_ms)
    }

    fn transition_kind(&self) -> EventKind {
        match self.status {
            Status::Active if self.last_transition_sequence == self.id => EventKind::Opened,
            Status::Active => EventKind::ReasonChanged,
            Status::Recovered => EventKind::Recovered,
            Status::Unmonitored => EventKind::Unmonitored,
        }
    }

    pub(in crate::manage) fn current_ack(&self) -> Option<&Acknowledgement> {
        self.acknowledgement
            .as_ref()
            .filter(|ack| ack.transition_sequence == self.last_transition_sequence)
    }

    /// Derive both stored views from a single edit. A new transition keeps
    /// the previous acknowledgement visible but makes the episode unread.
    fn append(
        self,
        connection: &Connection,
        observed: Option<u64>,
        recorded: Option<u64>,
    ) -> io::Result<Self> {
        validate_episode(&self)?;
        let ack = self.current_ack();
        let event = Event {
            sequence: ack.map_or(self.last_transition_sequence, |ack| ack.event_sequence),
            observer_node_id: self.observer_node_id.clone(),
            episode_id: self.id,
            boot_id: self.boot_id.clone(),
            kind: if ack.is_some() {
                EventKind::Acknowledged
            } else {
                self.transition_kind()
            },
            observation: self.observation.clone(),
            observed_at_unix_ms: observed,
            recorded_at_unix_ms: recorded,
            ended_reason: if ack.is_some() {
                None
            } else {
                self.ended_reason
            },
            administrator_id: ack.and_then(|ack| ack.administrator_id.clone()),
            transition_sequence: self.last_transition_sequence,
        };
        connection
            .execute(
                "INSERT INTO alert_events(sequence, administrator_id, payload)
                 VALUES(?1, ?2, ?3)",
                params![event.sequence, event.administrator_id, encode(&event)?],
            )
            .map_err(|e| sqlite_error("cannot append alert event", e))?;
        self.save_projection(connection)?;
        Ok(self)
    }

    fn save_projection(&self, connection: &Connection) -> io::Result<()> {
        connection
            .execute(
                "INSERT INTO alert_episodes(id, ack_administrator_id, payload)
                 VALUES(?1, ?2, ?3) ON CONFLICT(id) DO UPDATE SET
                   ack_administrator_id=excluded.ack_administrator_id,
                   payload=excluded.payload",
                params![
                    self.id,
                    self.acknowledgement
                        .as_ref()
                        .and_then(|a| a.administrator_id.as_ref()),
                    encode(self)?
                ],
            )
            .map_err(|e| sqlite_error("cannot save alert episode", e))?;
        Ok(())
    }
}

fn episode_row(row: &Row<'_>) -> rusqlite::Result<Episode> {
    let mut episode: Episode = payload(row)?;
    episode.id = row.get("id")?;
    match (
        &mut episode.acknowledgement,
        row.get("ack_administrator_id")?,
    ) {
        (Some(ack), actor) => ack.administrator_id = actor,
        (None, None) => {}
        _ => return Err(InvalidQuery),
    }
    validate_episode(&episode).map_err(|_| InvalidQuery)?;
    Ok(episode)
}

fn find_episode(connection: &Connection, id: Revision) -> io::Result<Option<Episode>> {
    connection
        .query_row(
            "SELECT id, ack_administrator_id, payload FROM alert_episodes WHERE id=?1",
            [id],
            episode_row,
        )
        .optional()
        .map_err(|e| sqlite_error("cannot read alert episode", e))
}

fn find_source_episode(
    connection: &Connection,
    boot: &AlertBootId,
    incident: NonZeroU64,
) -> io::Result<Option<Episode>> {
    connection
        .query_row(
            "SELECT id, ack_administrator_id, payload FROM alert_episodes
         WHERE payload->>'$.boot_id'=?1 AND payload->'$.observation.incident_id'=?2",
            params![boot, incident.to_string()],
            episode_row,
        )
        .optional()
        .map_err(|e| sqlite_error("cannot bind alert source episode", e))
}

/// The live monitor admits sources by budget before it emits transitions.
/// Recheck those budgets when opening stored history, not on every append.
fn episodes(connection: &Connection, node: &NodeId, active_only: bool) -> io::Result<Vec<Episode>> {
    let query = if active_only {
        "SELECT id, ack_administrator_id, payload FROM alert_episodes
         WHERE payload->>'$.status'='active' ORDER BY id"
    } else {
        "SELECT id, ack_administrator_id, payload FROM alert_episodes ORDER BY id"
    };
    let mut statement = connection
        .prepare(query)
        .map_err(|error| sqlite_error("cannot inspect alert episodes", error))?;
    let rows = statement
        .query_map([], episode_row)
        .map_err(|e| sqlite_error("cannot read alert episodes", e))?;
    let mut result = Vec::new();
    let mut counts = [0_usize; 3];
    let mut closed = 0;
    for row in rows {
        let episode = row.map_err(|e| sqlite_error("cannot decode alert episode", e))?;
        if episode.status == Status::Active {
            let observation = &episode.observation;
            let group = observation.kind.budget(&observation.origin_node_id, node);
            counts[group] += 1;
            if counts[group] > SOURCE_LIMITS[group] {
                return Err(corrupt());
            }
        } else {
            closed += 1;
            if closed > MAX_CLOSED {
                return Err(corrupt());
            }
        }
        result.push(episode);
    }
    Ok(result)
}

fn trim_closed(connection: &Connection) -> io::Result<()> {
    connection
        .execute(
            "DELETE FROM alert_episodes WHERE id IN
         (SELECT id FROM alert_episodes WHERE payload->>'$.status'<>'active'
          ORDER BY payload->>'$.last_transition_sequence' DESC LIMIT -1 OFFSET ?1)",
            [MAX_CLOSED as i64],
        )
        .map_err(|e| sqlite_error("cannot retain alert episodes", e))?;
    Ok(())
}

/// Acknowledges only this original transition, not its health. The same confirmed
/// transition is idempotent; stale CAS, another node or an unknown episode cannot
/// acknowledge a later occurrence. Actor verification and append share one tx.
pub(in crate::manage) fn acknowledge<T>(
    gate: &UpdateGuard,
    actor: &AdminId,
    expected_node: &NodeId,
    apply: impl FnOnce(&mut Acknowledgements<'_>) -> io::Result<T>,
) -> io::Result<T> {
    gate.transaction(|tx| {
        let (overview, state) = load(tx)?;
        administrator(tx, actor)?;
        if &overview.node_id != expected_node {
            return Err(Error::Conflict.error());
        }
        let mut review = Acknowledgements {
            tx,
            actor,
            node: overview.node_id,
            state,
        };
        let previous = review.state.last;
        let value = apply(&mut review)?;
        if review.state.last != previous {
            // Acknowledgement appends events but never opens or closes episodes.
            review.state.save(tx)?;
        }
        Ok(value)
    })
}

pub(in crate::manage) struct Acknowledgements<'a> {
    tx: &'a Connection,
    actor: &'a AdminId,
    node: NodeId,
    state: State,
}

impl Acknowledgements<'_> {
    pub(in crate::manage) fn mark(&mut self, input: Ack) -> io::Result<Episode> {
        let tx = self.tx;
        let s = &mut self.state;
        let mut episode =
            find_episode(tx, input.episode_id)?.ok_or_else(|| Error::NotQueryable.error())?;
        s.check_episode(&self.node, &episode)?;
        if episode.last_transition_sequence != input.expected_transition_sequence {
            return Err(Error::Conflict.error());
        }
        if episode.current_ack().is_some() {
            return Ok(episode);
        }
        let seq = s.next()?;
        let at = now();
        episode.acknowledgement = Some(Acknowledgement {
            transition_sequence: episode.last_transition_sequence,
            administrator_id: Some(self.actor.clone()),
            observed_at_unix_ms: at,
            event_sequence: seq,
        });
        episode.append(tx, at, at)
    }
}

fn read<T>(
    directory: &Path,
    administrator_id: &AdminId,
    operation: impl FnOnce(&Connection, &Overview, State) -> io::Result<T>,
) -> io::Result<T> {
    read_snapshot(directory, |tx| {
        let (overview, state) = load(tx)?;
        administrator(tx, administrator_id)?;
        operation(tx, &overview, state)
    })
}
fn event_row(row: &Row<'_>) -> rusqlite::Result<Event> {
    let mut event: Event = payload(row)?;
    event.sequence = row.get("sequence")?;
    event.administrator_id = row.get("administrator_id")?;
    validate_event(&event).map_err(|_| InvalidQuery)?;
    Ok(event)
}

pub(in crate::manage) fn get(
    directory: &Path,
    administrator_id: &AdminId,
    id: Revision,
) -> io::Result<Option<Event>> {
    read(directory, administrator_id, |connection, overview, s| {
        let event = connection
            .query_row(
                "SELECT sequence, administrator_id, payload FROM alert_events WHERE sequence=?1",
                [id],
                event_row,
            )
            .optional()
            .map_err(|e| sqlite_error("cannot read exact alert event", e))?;
        if let Some(event) = &event {
            s.check_event(&overview.node_id, event)?;
        }
        Ok(event)
    })
}
pub(in crate::manage) fn episode(
    directory: &Path,
    administrator_id: &AdminId,
    id: Revision,
) -> io::Result<Option<Episode>> {
    read(directory, administrator_id, |connection, overview, s| {
        let episode = find_episode(connection, id)?;
        if let Some(episode) = &episode {
            s.check_episode(&overview.node_id, episode)?;
        }
        Ok(episode)
    })
}

/// The extra row proves that another page exists. Its cursor is exclusive,
/// so return the key of the last visible row, not the extra one.
fn page<T>(
    rows: impl Iterator<Item = rusqlite::Result<T>>,
    limit: usize,
    checked_key: impl Fn(&T) -> io::Result<Revision>,
) -> io::Result<(Vec<T>, Option<Revision>)> {
    let mut items = Vec::with_capacity(limit);
    let mut cursor = None;
    for row in rows {
        let item = row.map_err(|e| sqlite_error("cannot decode alert history page", e))?;
        let key = checked_key(&item)?;
        if items.len() == limit {
            return Ok((items, cursor));
        }
        cursor = Some(key);
        items.push(item);
    }
    Ok((items, None))
}

/// New transitions stay outside the original inbox watermark.
pub(in crate::manage) fn unread(
    directory: &Path,
    administrator_id: &AdminId,
    query: &UnreadQuery,
) -> io::Result<UnreadPage> {
    read(directory, administrator_id, |connection, overview, s| {
        let node = &overview.node_id;
        let through = query.through.unwrap_or(s.last);
        if through > s.last {
            return Err(Error::Conflict.error());
        }
        let mut statement = connection.prepare(
            "SELECT id, ack_administrator_id, payload FROM alert_episodes
             WHERE payload->>'$.acknowledgement.transition_sequence' IS NOT payload->>'$.last_transition_sequence'
               AND id<=?1 AND payload->>'$.last_transition_sequence'<=?2
             ORDER BY id DESC LIMIT ?3"
        ).map_err(|e| sqlite_error("cannot prepare unread alert episodes", e))?;
        let rows = statement
            .query_map(
                params![
                    query.before.map_or(s.last.get(), |id| id.get() - 1),
                    through,
                    (MAX_ACK_BATCH + 1) as i64
                ],
                episode_row,
            )
            .map_err(|e| sqlite_error("cannot read unread alert episodes", e))?;
        let (items, next_cursor) = page(rows, MAX_ACK_BATCH, |episode| {
            s.check_episode(node, episode)?;
            Ok(episode.id)
        })?;
        Ok(UnreadPage {
            items,
            next_cursor,
            through_sequence: through,
        })
    })
}
/// Immutable sequence pages use an exclusive before cursor. Missing or pruned
/// data is unavailable history, never evidence that no incident occurred.
pub(in crate::manage) fn list(
    directory: &Path,
    administrator_id: &AdminId,
    query: &Query,
) -> io::Result<Page> {
    read(directory, administrator_id, |connection, overview, s| {
        let node = &overview.node_id;
        // Only fixed predicates are appended. This lets SQLite seek directly
        // into the requested origin or episode index.
        let mut sql = String::from(
            "SELECT sequence, administrator_id, payload FROM alert_events WHERE sequence<=?1",
        );
        if query.origin_node_id.is_some() {
            sql.push_str(" AND payload->>'$.observation.origin_node_id'=?2");
        }
        if query.episode_id.is_some() {
            sql.push_str(" AND payload->>'$.episode_id'=?3");
        }
        sql.push_str(" ORDER BY sequence DESC LIMIT ?4");
        let mut statement = connection
            .prepare(&sql)
            .map_err(|e| sqlite_error("cannot prepare alert event page", e))?;
        let rows = statement
            .query_map(
                params![
                    query.before.map_or(s.last.get(), |id| id.get() - 1),
                    query.origin_node_id,
                    query.episode_id,
                    i64::from(query.limit) + 1
                ],
                event_row,
            )
            .map_err(|e| sqlite_error("cannot read alert event page", e))?;
        let (items, next_cursor) = page(rows, query.limit as usize, |event| {
            s.check_event(node, event)?;
            Ok(event.sequence)
        })?;
        Ok(Page {
            items,
            next_cursor,
            oldest_event_sequence: s.oldest()?,
            trimmed: s.trimmed(),
        })
    })
}

/// Both notification delivery and backup validation require a gap-free run.
/// A gap before the retained window is expected and reported separately.
fn events_after(
    connection: &Connection,
    node: &NodeId,
    state: &State,
    after: u64,
    limit: usize,
) -> io::Result<Vec<Event>> {
    if after > state.last.get() {
        return Err(corrupt());
    }
    let mut statement = connection
        .prepare(
            "SELECT sequence, administrator_id, payload FROM alert_events
             WHERE sequence>?1 ORDER BY sequence LIMIT ?2",
        )
        .map_err(|e| sqlite_error("cannot prepare alert events", e))?;
    let rows = statement
        .query_map(params![after, limit], event_row)
        .map_err(|e| sqlite_error("cannot read alert events", e))?;
    let mut items = Vec::new();
    let mut previous = after.max(state.trimmed());
    for row in rows {
        let event = row.map_err(|e| sqlite_error("cannot decode alert event", e))?;
        state.check_event(node, &event)?;
        if previous.checked_add(1) != Some(event.sequence.get()) {
            return Err(corrupt());
        }
        previous = event.sequence.get();
        items.push(event);
    }
    if items.len() < limit && previous != state.last.get() {
        return Err(corrupt());
    }
    Ok(items)
}

pub(in crate::manage) fn notification_page(
    connection: &Connection,
    node: &NodeId,
    after: Sequence,
) -> io::Result<(Sequence, Vec<Event>)> {
    let state = state(connection)?;
    let events = events_after(
        connection,
        node,
        &state,
        after.get(),
        crate::manage::notifications::MAX_EVENTS,
    )?;
    Ok((Sequence::new(state.trimmed())?, events))
}

/// Configuration skips only to the journal's declared watermark. Disabling
/// delivery must not depend on decoding old event bodies that may be damaged.
pub(in crate::manage) fn notification_watermark(connection: &Connection) -> io::Result<Sequence> {
    Ok(state(connection)?.last)
}
/// Counts describe retained records, never live health or listener readiness.
pub(in crate::manage) fn summary(
    directory: &Path,
    administrator_id: &AdminId,
) -> io::Result<Summary> {
    read(directory, administrator_id, |connection, overview, s| {
        let node = &overview.node_id;
        let (active, closed, events, unack): (u32, u32, u32, u32) = connection
            .query_row(
                "SELECT (SELECT count(*) FROM alert_episodes WHERE payload->>'$.status'='active'),
                        (SELECT count(*) FROM alert_episodes WHERE payload->>'$.status'<>'active'),
                        (SELECT count(*) FROM alert_events),
                        (SELECT count(*) FROM alert_episodes WHERE
                         payload->>'$.acknowledgement.transition_sequence' IS NOT payload->>'$.last_transition_sequence')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .map_err(|e| sqlite_error("cannot inspect alert history summary", e))?;
        if active as usize > MAX_ACTIVE
            || closed as usize > MAX_CLOSED
            || s.last.get() - s.trimmed() != u64::from(events)
        {
            return Err(corrupt());
        }
        Ok(Summary {
            observer_node_id: node.clone(),
            episode_count: active + closed,
            event_count: events,
            unacknowledged_count: unack,
            oldest_event_sequence: s.oldest()?,
            trimmed: s.trimmed(),
        })
    })
}

/// Check the source slot once. The returned flag distinguishes a peer's
/// incident from an observation made by this node.
fn validate_observation(o: &Observation) -> io::Result<bool> {
    if o.slot.len() > 96 || !o.slot.is_ascii() {
        return Err(Error::Invalid.error());
    }
    let (_, slot) = o
        .kind
        .observation(&o.code, o.resource_id.as_ref(), o.check, o.target)
        .ok_or_else(|| Error::Invalid.error())?;
    let imported = o
        .slot
        .strip_prefix("source:")
        .and_then(|source| source.split_once(':'))
        .is_some_and(|(boot, id)| valid_id(boot) && id.parse::<PositiveCounter>().is_ok());
    let valid_slot = if imported {
        o.kind.local()
    } else if o.kind == Kind::EgressCheck && o.check == Some(CheckKind::Tcp) {
        o.target
            .is_some_and(|target| o.slot == format!("tcp:{target}"))
    } else {
        o.slot == slot
    };
    if !valid_slot {
        return Err(Error::Invalid.error());
    }
    Ok(imported)
}

fn valid_for_observer(observation: &Observation, node: &NodeId) -> bool {
    let Ok(imported) = validate_observation(observation) else {
        return false;
    };
    let remote = &observation.origin_node_id != node;
    match observation.kind {
        Kind::RemoteTraffic => true,
        Kind::RemoteObservation => remote,
        _ => remote == imported,
    }
}

fn validate_episode(e: &Episode) -> io::Result<()> {
    if e.last_transition_sequence < e.id
        || !valid_for_observer(&e.observation, &e.observer_node_id)
        || (e.status == Status::Unmonitored) != e.ended_reason.is_some()
        || e.status == Status::Active && e.ended_at_unix_ms.is_some()
    {
        return Err(corrupt());
    }
    if let Some(a) = &e.acknowledgement
        && (a.transition_sequence < e.id
            || a.transition_sequence > e.last_transition_sequence
            || a.event_sequence <= a.transition_sequence
            || a.administrator_id.is_none())
    {
        return Err(corrupt());
    }
    Ok(())
}
fn validate_event(e: &Event) -> io::Result<()> {
    if e.episode_id > e.transition_sequence
        || e.transition_sequence > e.sequence
        || !valid_for_observer(&e.observation, &e.observer_node_id)
    {
        return Err(corrupt());
    }
    if e.kind == EventKind::Acknowledged {
        if e.administrator_id.is_none()
            || e.transition_sequence >= e.sequence
            || e.ended_reason.is_some()
        {
            return Err(corrupt());
        }
    } else if e.administrator_id.is_some()
        || e.transition_sequence != e.sequence
        || (e.kind == EventKind::Unmonitored) != e.ended_reason.is_some()
    {
        return Err(corrupt());
    }
    if e.kind == EventKind::Opened && e.sequence != e.episode_id {
        return Err(corrupt());
    }
    Ok(())
}

/// Cold backup validation. Payloads and relation counts are bounded;
/// pruning an episode does not erase its retained immutable events, and pruning
/// an event does not invalidate a still-retained projection or acknowledgement.
pub(in crate::manage) fn validate_snapshot(
    connection: &Connection,
    node: &NodeId,
) -> io::Result<()> {
    let state = state(connection)?;
    let episodes = episodes(connection, node, false)?;
    let events = events_after(connection, node, &state, 0, MAX_EVENTS + 1)?;
    let trimmed = state.trimmed();
    // The checked sequence range allows direct lookup without decoding rows
    // again. A missing reference inside that range is always corrupt.
    let event = |sequence: Revision| {
        sequence
            .get()
            .checked_sub(trimmed + 1)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| events.get(index))
            .ok_or_else(corrupt)
    };
    for e in &events {
        // Event and episode retention are independent.
        if let Ok(index) = episodes.binary_search_by_key(&e.episode_id, |p| p.id) {
            let p = &episodes[index];
            if p.boot_id != e.boot_id || !same_subject(&p.observation, &e.observation) {
                return Err(corrupt());
            }
        }
    }
    for p in &episodes {
        state.check_episode(node, p)?;
        if p.last_transition_sequence.get() > trimmed
            && !p.matches_transition(event(p.last_transition_sequence)?)
        {
            return Err(corrupt());
        }
        if let Some(a) = &p.acknowledgement
            && a.event_sequence.get() > trimmed
        {
            let e = event(a.event_sequence)?;
            if e.episode_id != p.id
                || e.kind != EventKind::Acknowledged
                || e.transition_sequence != a.transition_sequence
                || e.administrator_id != a.administrator_id
                || e.observed_at_unix_ms != a.observed_at_unix_ms
            {
                return Err(corrupt());
            }
            if a.transition_sequence.get() > trimmed {
                let transition = event(a.transition_sequence)?;
                if transition.episode_id != p.id
                    || transition.kind == EventKind::Acknowledged
                    || transition.observation != e.observation
                {
                    return Err(corrupt());
                }
            }
        }
    }
    let bad_actor: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM alert_events e
             LEFT JOIN administrators a ON a.id = e.administrator_id
             WHERE e.administrator_id IS NOT NULL AND a.id IS NULL)
             OR EXISTS(SELECT 1 FROM alert_episodes e
             LEFT JOIN administrators a ON a.id = e.ack_administrator_id
             WHERE e.ack_administrator_id IS NOT NULL AND a.id IS NULL)",
            [],
            |r| r.get(0),
        )
        .map_err(|e| sqlite_error("cannot validate alert history actors", e))?;
    if bad_actor {
        return Err(corrupt());
    }
    Ok(())
}

/// New-identity restoration may not import observations, acknowledgements or a
/// monitor generation.
pub(in crate::manage) fn require_empty(connection: &Connection) -> io::Result<()> {
    let s = state(connection)?;
    let empty: bool = connection
        .query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM alert_events)
             AND NOT EXISTS(SELECT 1 FROM alert_episodes)",
            [],
            |r| r.get(0),
        )
        .map_err(|e| sqlite_error("cannot inspect empty alert history", e))?;
    if !empty || s.boot.is_some() {
        return Err(corrupt());
    }
    Ok(())
}
