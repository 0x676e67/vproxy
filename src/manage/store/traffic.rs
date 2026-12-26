//! Durable accepted-payload counters and bounded, approximate UTC history.
//!
//! Forwarding never calls this module. A single management collector supplies
//! absolute samples in batches of at most 256; each FULL transaction computes
//! deltas once, updates cumulative groups and all three history resolutions.
//! A crash can lose the uncheckpointed tail. Run markers expose that uncertainty
//! rather than presenting these lower bounds as an exact billing ledger.

mod write;

use std::{io, path::Path};

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::{
    access::traffic::{PROTOCOL_COUNT, PROTOCOLS, PoolSnapshot, SeriesSnapshot},
    traffic::Snapshot,
};

use super::{Overview, invalid_data, read_node, sqlite_error};
use crate::access::{CredentialId, PoolId, UserId, revision::Sequence};
use crate::manage::{MeterId, NodeId, RunId};
use serde_with::{TryFromInto, serde_as};

pub(in crate::manage) use write::{checkpoint, finish, start_run};

// One row per protocol for each credential, user, pool and this node.
// Primary and foreign keys establish this bound without a second write counter.
const MAX_SERIES: usize = PROTOCOL_COUNT
    * (crate::access::MAX_CREDENTIALS
        + crate::access::MAX_USERS
        + crate::access::routing::MAX_POOLS
        + 1);
const MAX_WINDOWS: u64 = 500_000;
pub(in crate::manage) const MAX_BATCH: usize = 256;
pub(in crate::manage) const MAX_PAGE: u32 = 50;
pub(in crate::manage) const MAX_TIME: u64 = 9_007_199_254_740_991;
pub(in crate::manage) const ZERO: Snapshot = Snapshot {
    upload: 0,
    download: 0,
    saturated: false,
};

/// Durable provenance, not an assertion that a data-plane process is running.
#[serde_as]
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct Status {
    pub(in crate::manage) node_id: NodeId,
    /// Stable accounting incarnation, independent of controller ownership epochs.
    pub(in crate::manage) meter_epoch: MeterId,
    /// Last persisted run marker; `clean` distinguishes an orderly close.
    pub(in crate::manage) run_id: Option<RunId>,
    /// Monotonic durable checkpoint/state sequence, never a byte counter.
    #[serde_as(as = "TryFromInto<u64>")]
    pub(in crate::manage) cursor: Sequence,
    pub(in crate::manage) clean: bool,
    /// A previous run did not confirm final persistence after forwarding ended.
    pub(in crate::manage) loss_possible: bool,
    /// History has gaps from capacity, clock changes or older accounting rules.
    pub(in crate::manage) history_gap: bool,
    /// UTC attribution has encountered an unavailable or discontinuous clock.
    pub(in crate::manage) time_uncertain: bool,
    pub(in crate::manage) last_checkpoint_at: Option<u64>,
    /// First observed enable/run timestamp, absent until the meter has run.
    pub(in crate::manage) meter_started_at: Option<u64>,
}

impl Status {
    pub(in crate::manage) fn validate(&self) -> io::Result<()> {
        if !self.clean && self.run_id.is_none()
            || self.last_checkpoint_at.is_some_and(|time| time > MAX_TIME)
            || self.meter_started_at.is_some_and(|time| time > MAX_TIME)
        {
            return Err(invalid_data("invalid traffic metadata"));
        }
        Ok(())
    }
}

/// SeriesSnapshots are only leaf credential/pool values; derived groups must not be seeded
/// back into live meters or the next checkpoint would count them twice.
pub(in crate::manage) struct Restored {
    pub(in crate::manage) status: Status,
    pub(in crate::manage) credential_seeds: Vec<SeriesSnapshot>,
    pub(in crate::manage) pool_seeds: Vec<PoolSnapshot>,
}

pub(in crate::manage) use crate::access::traffic::Scope;

impl Scope {
    pub(in crate::manage) const NODE: &str = "node";
    const USER: &str = "user";
    const CREDENTIAL: &str = "credential";
    const POOL: &str = "pool";

    pub(in crate::manage) const KINDS: [&str; 4] =
        [Self::NODE, Self::USER, Self::CREDENTIAL, Self::POOL];

    pub(in crate::manage) fn parts(&self) -> (&'static str, Option<&str>) {
        match self {
            Self::Node => (Self::NODE, None),
            Self::User { id } => (Self::USER, Some(id)),
            Self::Credential { id } => (Self::CREDENTIAL, Some(id)),
            Self::Pool { id } => (Self::POOL, Some(id)),
        }
    }

    pub(in crate::manage) fn parse(kind: Option<&str>, id: Option<&str>) -> Option<Self> {
        match (kind.unwrap_or(Self::NODE), id) {
            (Self::NODE, None) => Some(Self::Node),
            (Self::USER, Some(id)) => Some(Self::User {
                id: id.parse().ok()?,
            }),
            (Self::CREDENTIAL, Some(id)) => Some(Self::Credential {
                id: id.parse().ok()?,
            }),
            (Self::POOL, Some(id)) => Some(Self::Pool {
                id: id.parse().ok()?,
            }),
            _ => None,
        }
    }
}

/// A retained window page. Only node, user and pool scopes have history.
#[derive(Clone)]
pub(in crate::manage) struct BucketRequest {
    scope: Scope,
    pub(in crate::manage) resolution: Resolution,
    after: Option<u64>,
    limit: u32,
}

impl BucketRequest {
    pub(in crate::manage) const KINDS: [&str; 3] = [Scope::NODE, Scope::USER, Scope::POOL];

    /// Reject credential history, out-of-range UTC cursors and unbounded pages
    /// before choosing between SQLite, a cached snapshot and a remote request.
    pub(in crate::manage) fn new(
        scope: Scope,
        resolution: Resolution,
        after: Option<u64>,
        limit: u64,
    ) -> Option<Self> {
        let limit = u32::try_from(limit).ok()?;
        if matches!(scope, Scope::Credential { .. })
            || after.is_some_and(|time| time > MAX_TIME)
            || !(1..=MAX_PAGE).contains(&limit)
        {
            return None;
        }
        Some(Self {
            scope,
            resolution,
            after,
            limit,
        })
    }

    pub(in crate::manage) fn scope(&self) -> &Scope {
        &self.scope
    }

    pub(in crate::manage) fn after(&self) -> Option<u64> {
        self.after
    }

    pub(in crate::manage) fn limit(&self) -> u32 {
        self.limit
    }
}

/// UTC-aligned windows; all three resolutions are updated in one transaction.
#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TrafficResolution)]
pub(in crate::manage) enum Resolution {
    Minute,
    Hour,
    Day,
}

impl Resolution {
    pub(in crate::manage) const ALL: [Self; 3] = [Self::Minute, Self::Hour, Self::Day];

    fn code(self) -> i64 {
        match self {
            Self::Minute => 0,
            Self::Hour => 1,
            Self::Day => 2,
        }
    }
    pub(in crate::manage) fn name(self) -> &'static str {
        match self {
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::Day => "day",
        }
    }
    pub(in crate::manage) fn width(self) -> u64 {
        match self {
            Self::Minute => 60_000,
            Self::Hour => 3_600_000,
            Self::Day => 86_400_000,
        }
    }
    pub(in crate::manage) fn retention(self) -> u64 {
        match self {
            Self::Minute => 60,
            Self::Hour => 48,
            Self::Day => 30,
        }
    }
    /// Apply the UTC cutoff before pagination and export.
    fn floor(self, time: u64) -> u64 {
        (time / self.width() * self.width()).saturating_sub((self.retention() - 1) * self.width())
    }
}

// Rust peers and the SQLite cache use the same compact counter tuple.
// The browser projects u64 counters to decimal strings at the API boundary.
serde_with::serde_conv!(
    CounterTuple,
    Snapshot,
    |value: &Snapshot| (value.upload, value.download, value.saturated),
    |(upload, download, saturated): (u64, u64, bool)| Ok::<_, std::convert::Infallible>(Snapshot {
        upload,
        download,
        saturated
    })
);

/// Cumulative accepted payload, in PROTOCOLS order. Missing series start at zero.
#[serde_with::serde_as]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct Totals {
    pub(in crate::manage) status: Status,
    #[serde_as(as = "[CounterTuple; PROTOCOL_COUNT]")]
    pub(in crate::manage) values: [Snapshot; PROTOCOL_COUNT],
}

/// Cursors always address whole windows, including every recorded protocol.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct BucketPage {
    pub(in crate::manage) status: Status,
    pub(in crate::manage) items: Vec<Window>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(in crate::manage) next_cursor: Option<u64>,
    /// Earliest retained window for this scope and resolution before pagination.
    /// An empty history can still report an explicit expiry cutoff.
    pub(in crate::manage) floor: Option<u64>,
}

impl BucketPage {
    /// Include one subsequent window when available to distinguish a full
    /// final page from one with a continuation.
    fn new(status: Status, mut items: Vec<Window>, floor: Option<u64>, limit: u32) -> Self {
        let next_cursor = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|window| window.window_id)
        } else {
            None
        };
        Self {
            status,
            items,
            next_cursor,
            floor,
        }
    }
}

/// Each slot follows PROTOCOLS order. Absence means no window was recorded,
/// which is different from observing zero bytes.
#[serde_with::serde_as]
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct Window {
    pub(in crate::manage) window_id: u64,
    #[serde_as(as = "[Option<CounterTuple>; PROTOCOL_COUNT]")]
    pub(in crate::manage) values: [Option<Snapshot>; PROTOCOL_COUNT],
}

/// A persisted node snapshot and a peer page share the same UTC ordering.
/// A page starts strictly after its cursor and may include the retention floor.
pub(in crate::manage) fn validate_windows(
    windows: &[Window],
    resolution: Resolution,
    floor: Option<u64>,
    after: Option<u64>,
) -> io::Result<()> {
    let width = resolution.width();
    if floor.is_some_and(|floor| floor > MAX_TIME || !floor.is_multiple_of(width)) {
        return Err(invalid_data("invalid remote traffic retention floor"));
    }
    let mut previous = after;
    for window in windows {
        if window.window_id > MAX_TIME
            || !window.window_id.is_multiple_of(width)
            || floor.is_some_and(|floor| window.window_id < floor)
            || previous.is_some_and(|old| old >= window.window_id)
            || window.values.iter().all(Option::is_none)
        {
            return Err(invalid_data(
                "invalid remote traffic window order or contents",
            ));
        }
        previous = Some(window.window_id);
    }
    Ok(())
}

/// Only this node's own accepted payload; imported child totals are excluded.
#[serde_with::serde_as]
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct NodeSnapshot {
    pub(in crate::manage) status: Status,
    #[serde_as(as = "[CounterTuple; PROTOCOL_COUNT]")]
    pub(in crate::manage) totals: [Snapshot; PROTOCOL_COUNT],
    pub(in crate::manage) minute: Vec<Window>,
    pub(in crate::manage) hour: Vec<Window>,
    pub(in crate::manage) day: Vec<Window>,
    /// Persisted UTC retention cutoffs, not inferred from a missing row.
    pub(in crate::manage) floors: [Option<u64>; 3],
}

impl NodeSnapshot {
    /// Use the first retained window even when the cursor skips the entire page.
    /// Only a resolution with no windows falls back to the snapshot's cutoff.
    pub(in crate::manage) fn into_bucket_page(self, request: &BucketRequest) -> BucketPage {
        let (mut windows, cutoff) = match request.resolution {
            Resolution::Minute => (self.minute, self.floors[0]),
            Resolution::Hour => (self.hour, self.floors[1]),
            Resolution::Day => (self.day, self.floors[2]),
        };
        let floor = windows.first().map(|window| window.window_id).or(cutoff);
        if let Some(after) = request.after {
            windows.retain(|window| window.window_id > after);
        }
        BucketPage::new(self.status, windows, floor, request.limit)
    }
}

struct State {
    status: Status,
    last_observed: Option<u64>,
    window_count: u64,
    excluded_observed: Option<u64>,
    /// Committed logical cutoff time, not a claim that physical cleanup is done.
    retention_at: Option<u64>,
}

/// The 128 MiB budget is a logical fixed-row payload bound, not a SQLite/WAL
/// filesystem quota; SQLite pages, indices and retained WAL consume extra space.
pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection.execute_batch(
        "CREATE TABLE traffic_state (
           singleton INTEGER PRIMARY KEY CHECK(singleton=1),
           meter_epoch TEXT NOT NULL CHECK(length(meter_epoch)=22),
           run_id TEXT CHECK(run_id IS NULL OR length(run_id)=22),
           cursor INTEGER NOT NULL CHECK(cursor>=0),
           clean INTEGER NOT NULL CHECK(clean IN(0,1)),
           loss_possible INTEGER NOT NULL CHECK(loss_possible IN(0,1)),
           history_gap INTEGER NOT NULL CHECK(history_gap IN(0,1)),
           time_uncertain INTEGER NOT NULL CHECK(time_uncertain IN(0,1)),
           last_checkpoint_at INTEGER CHECK(last_checkpoint_at>=0),
           meter_started_at INTEGER CHECK(meter_started_at>=0),
           last_observed_at INTEGER CHECK(last_observed_at>=0),
           window_count INTEGER NOT NULL CHECK(window_count BETWEEN 0 AND 500000),
           excluded_observed_at INTEGER CHECK(excluded_observed_at>=0),
           retention_at INTEGER CHECK(retention_at>=0)
         ) STRICT;
         CREATE TABLE traffic_series (
           scope INTEGER NOT NULL CHECK(scope BETWEEN 0 AND 3),
           subject_id TEXT NOT NULL CHECK(length(subject_id)=22),
           protocol INTEGER NOT NULL CHECK(protocol BETWEEN 0 AND 3),
           user_id TEXT REFERENCES proxy_users(id) ON DELETE RESTRICT,
           credential_id TEXT REFERENCES proxy_credentials(id) ON DELETE RESTRICT,
           pool_id TEXT REFERENCES routing_pools(id) ON DELETE RESTRICT,
           node_id TEXT REFERENCES node_identity(node_id) ON DELETE RESTRICT,
           upload BLOB NOT NULL CHECK(length(upload)=8),
           download BLOB NOT NULL CHECK(length(download)=8),
           saturated INTEGER NOT NULL CHECK(saturated IN(0,1)),
           CHECK((scope=0 AND credential_id IS NOT NULL AND credential_id=subject_id AND user_id IS NOT NULL AND pool_id IS NULL AND node_id IS NULL)
              OR(scope=1 AND pool_id IS NOT NULL AND pool_id=subject_id AND credential_id IS NULL AND user_id IS NULL AND node_id IS NULL)
              OR(scope=2 AND node_id IS NOT NULL AND node_id=subject_id AND credential_id IS NULL AND user_id IS NULL AND pool_id IS NULL)
              OR(scope=3 AND user_id IS NOT NULL AND user_id=subject_id AND credential_id IS NULL AND pool_id IS NULL AND node_id IS NULL)),
           PRIMARY KEY(scope,subject_id,protocol)
         ) STRICT;
         CREATE TABLE traffic_windows (
           scope INTEGER NOT NULL CHECK(scope BETWEEN 1 AND 3),
           subject_id TEXT NOT NULL CHECK(length(subject_id)=22),
           protocol INTEGER NOT NULL CHECK(protocol BETWEEN 0 AND 3),
           resolution INTEGER NOT NULL CHECK(resolution BETWEEN 0 AND 2),
           window_id INTEGER NOT NULL CHECK(window_id>=0),
           upload BLOB NOT NULL CHECK(length(upload)=8),
           download BLOB NOT NULL CHECK(length(download)=8),
           saturated INTEGER NOT NULL CHECK(saturated IN(0,1)),
           PRIMARY KEY(scope,subject_id,resolution,window_id,protocol),
           FOREIGN KEY(scope,subject_id,protocol) REFERENCES traffic_series(scope,subject_id,protocol)
         ) STRICT;
         CREATE INDEX traffic_windows_retention ON traffic_windows(resolution,window_id);"
    ).map_err(|error|sqlite_error("cannot create traffic accounting schema",error))?;
    connection.execute("INSERT INTO traffic_state(singleton,meter_epoch,cursor,clean,loss_possible,history_gap,time_uncertain,window_count) VALUES(1,?1,0,1,0,0,0,0)", [MeterId::random()?]).map_err(|error|sqlite_error("cannot initialize traffic accounting epoch",error))?;
    Ok(())
}

/// Loads bounded absolute leaf seeds and provenance in one read-only snapshot.
/// It never opens a run or changes an unclean marker merely because the API is
/// online. Corrupt identities and counts fail the read.
pub(super) fn restore_in(transaction: &Connection, overview: Overview) -> io::Result<Restored> {
    let state = state_for_overview(transaction, overview)?;
    validate_counts(transaction, &state)?;
    let mut statement = transaction.prepare(
        "SELECT t.scope, t.subject_id, t.protocol, t.user_id, t.upload, t.download, t.saturated,
                c.user_id IS t.user_id, p.id IS NOT NULL
         FROM traffic_series t
         LEFT JOIN proxy_credentials c ON t.scope=0 AND c.id=t.subject_id
         LEFT JOIN routing_pools p ON t.scope=1 AND p.id=t.subject_id
         WHERE t.scope IN(0,1) ORDER BY t.scope,t.subject_id,t.protocol"
    ).map_err(|error| sqlite_error("cannot inspect traffic seeds",error))?;
    let mut rows = statement
        .query([])
        .map_err(|error| sqlite_error("cannot read traffic seeds", error))?;
    let mut credential_seeds = Vec::new();
    let mut pool_seeds = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|error| sqlite_error("cannot read traffic seed", error))?
    {
        let scope: i64 = row.get(0).map_err(decode_error)?;
        let protocol = PROTOCOLS[slot(row, 2)?];
        let user: Option<UserId> = row.get(3).map_err(decode_error)?;
        let value = value_in(row, 4)?;
        match scope {
            0 => {
                let user = user.ok_or_else(|| invalid_data("traffic seed owner is malformed"))?;
                if !row.get::<_, bool>(7).map_err(decode_error)? {
                    return Err(invalid_data("traffic credential ownership is malformed"));
                }
                credential_seeds.push(SeriesSnapshot {
                    user_id: user,
                    credential_id: row.get(1).map_err(decode_error)?,
                    protocol,
                    value,
                });
            }
            1 => {
                if user.is_some() || !row.get::<_, bool>(8).map_err(decode_error)? {
                    return Err(invalid_data("traffic pool identity is malformed"));
                }
                pool_seeds.push(PoolSnapshot {
                    pool_id: row.get(1).map_err(decode_error)?,
                    protocol,
                    value,
                });
            }
            _ => return Err(invalid_data("traffic seed scope is malformed")),
        }
    }
    // The registry rechecks cross-row uniqueness/capacity before publication.
    Ok(Restored {
        status: state.status,
        credential_seeds,
        pool_seeds,
    })
}

/// Returns durable status only; runtime readiness is intentionally separate.
pub(in crate::manage) fn status(directory: &Path) -> io::Result<Status> {
    super::read_snapshot(directory, |transaction| Ok(state_in(transaction)?.status))
}

/// Reads cumulative protocol rows with their status from the same
/// snapshot. An existing tombstone remains queryable; unknown IDs are errors,
/// not misleading zero-valued identities.
pub(in crate::manage) fn totals(directory: &Path, scope: &Scope) -> io::Result<Totals> {
    super::read_snapshot(directory, |transaction| {
        totals_in(transaction, read_node(transaction)?, scope)
    })
}

/// Reuse the caller's authorized snapshot; never opens another transaction.
pub(super) fn totals_in(
    transaction: &Connection,
    overview: Overview,
    scope: &Scope,
) -> io::Result<Totals> {
    let status = state_for_overview(transaction, overview)?.status;
    let subject = scope_in(transaction, scope, &status.node_id)?;
    let values = read_totals(transaction, subject)?;
    Ok(Totals { status, values })
}

fn read_totals(
    connection: &Connection,
    subject: Subject<'_>,
) -> io::Result<[Snapshot; PROTOCOL_COUNT]> {
    let (scope, id) = subject.sql();
    let mut statement = connection
        .prepare(
            "SELECT protocol,upload,download,saturated FROM traffic_series
         WHERE scope=?1 AND subject_id=?2",
        )
        .map_err(decode_error)?;
    let mut rows = statement.query(params![scope, id]).map_err(decode_error)?;
    let mut values = [ZERO; PROTOCOL_COUNT];
    while let Some(row) = rows.next().map_err(decode_error)? {
        values[slot(row, 0)?] = value_in(row, 1)?;
    }
    Ok(values)
}

/// Pages at most 50 complete UTC windows.
/// No empty windows are manufactured for downtime or retention gaps. Cursor
/// values and the floor are aligned Unix milliseconds, not an arrival ordering.
pub(in crate::manage) fn buckets(
    directory: &Path,
    request: &BucketRequest,
) -> io::Result<BucketPage> {
    super::read_snapshot(directory, |transaction| {
        buckets_in(transaction, read_node(transaction)?, request)
    })
}

/// Reuse the caller's authorized snapshot for both metadata and window rows.
pub(super) fn buckets_in(
    transaction: &Connection,
    overview: Overview,
    request: &BucketRequest,
) -> io::Result<BucketPage> {
    let resolution = request.resolution;
    let limit = request.limit;
    let after = request.after.map(sql_number).transpose()?;
    let state = state_for_overview(transaction, overview)?;
    let cutoff = state
        .retention_at
        .map(|time| resolution.floor(time))
        .map(sql_number)
        .transpose()?;
    let status = state.status;
    let subject = scope_in(transaction, &request.scope, &status.node_id)?;
    let (code, id) = subject.sql();
    let floor: Option<i64> = transaction
        .query_row(
            "SELECT min(window_id) FROM traffic_windows
         WHERE scope=?1 AND subject_id=?2 AND resolution=?3 AND (?4 IS NULL OR window_id>=?4)",
            params![code, id, resolution.code(), cutoff],
            |row| row.get(0),
        )
        .map_err(decode_error)?;
    let mut statement = transaction
        .prepare(
            "SELECT window_id,protocol,upload,download,saturated FROM traffic_windows
         WHERE scope=?1 AND subject_id=?2 AND resolution=?3
           AND (?4 IS NULL OR window_id>?4) AND (?5 IS NULL OR window_id>=?5)
         ORDER BY window_id,protocol LIMIT ?6",
        )
        .map_err(decode_error)?;
    // One extra row detects a following page even if every requested
    // window contains all protocols.
    let row_limit = i64::from(limit) * PROTOCOL_COUNT as i64 + 1;
    let mut rows = statement
        .query(params![
            code,
            id,
            resolution.code(),
            after,
            cutoff,
            row_limit
        ])
        .map_err(decode_error)?;
    let mut items = Vec::new();
    while let Some(row) = rows.next().map_err(decode_error)? {
        append_window(&mut items, resolution, row)?;
        if items.len() > limit as usize {
            break;
        }
    }
    Ok(BucketPage::new(
        status,
        items,
        floor.or(cutoff).map(positive_or_zero).transpose()?,
        limit,
    ))
}

/// Both reads group rows in (window_id, protocol) order. SQLite's primary key
/// admits each protocol only once per scope, resolution and window.
fn append_window(
    windows: &mut Vec<Window>,
    resolution: Resolution,
    row: &rusqlite::Row<'_>,
) -> io::Result<()> {
    let window_id = positive_or_zero(row.get(0).map_err(decode_error)?)?;
    let window = match windows.last_mut() {
        Some(last) if last.window_id == window_id => last,
        _ => {
            if !window_id.is_multiple_of(resolution.width()) {
                return Err(invalid_data("traffic history window is malformed"));
            }
            windows.push_mut(Window {
                window_id,
                values: [None; PROTOCOL_COUNT],
            })
        }
    };
    window.values[slot(row, 1)?] = Some(value_in(row, 2)?);
    Ok(())
}

/// Export only local node counters from the same read snapshot as the run markers.
pub(super) fn node_snapshot_in(
    connection: &Connection,
    overview: Overview,
) -> io::Result<NodeSnapshot> {
    let state = state_for_overview(connection, overview)?;
    let floors =
        Resolution::ALL.map(|resolution| state.retention_at.map(|time| resolution.floor(time)));
    let totals = read_totals(connection, Subject::Node(&state.status.node_id))?;
    let window_capacity: u64 = Resolution::ALL.into_iter().map(Resolution::retention).sum();
    let row_limit = sql_number(window_capacity)? * PROTOCOL_COUNT as i64 + 1;
    let mut statement = connection
        .prepare(
            "SELECT window_id,protocol,upload,download,saturated,resolution
         FROM traffic_windows WHERE scope=2 AND subject_id=?1 AND (
           resolution NOT BETWEEN 0 AND 2
           OR (resolution=0 AND (?2 IS NULL OR window_id>=?2))
           OR (resolution=1 AND (?3 IS NULL OR window_id>=?3))
           OR (resolution=2 AND (?4 IS NULL OR window_id>=?4)))
         ORDER BY resolution,window_id,protocol LIMIT ?5",
        )
        .map_err(decode_error)?;
    let mut rows = statement
        .query(params![
            &state.status.node_id,
            floors[0].map(sql_number).transpose()?,
            floors[1].map(sql_number).transpose()?,
            floors[2].map(sql_number).transpose()?,
            row_limit
        ])
        .map_err(decode_error)?;
    let (mut minute, mut hour, mut day) = (Vec::new(), Vec::new(), Vec::new());
    while let Some(row) = rows.next().map_err(decode_error)? {
        let (resolution, windows) = match row.get::<_, i64>(5).map_err(decode_error)? {
            0 => (Resolution::Minute, &mut minute),
            1 => (Resolution::Hour, &mut hour),
            2 => (Resolution::Day, &mut day),
            _ => return Err(invalid_data("invalid node traffic resolution")),
        };
        append_window(windows, resolution, row)?;
        if windows.len() as u64 > resolution.retention() {
            return Err(invalid_data(
                "node traffic history exceeds retention capacity",
            ));
        }
    }
    Ok(NodeSnapshot {
        status: state.status,
        totals,
        minute,
        hour,
        day,
        floors,
    })
}

fn state_in(connection: &Connection) -> io::Result<State> {
    state_for_overview(connection, read_node(connection)?)
}

fn state_for_overview(connection: &Connection, overview: Overview) -> io::Result<State> {
    let state = connection
        .query_row(
            "SELECT meter_epoch,run_id,cursor,clean,loss_possible,history_gap,time_uncertain,
                    last_checkpoint_at,meter_started_at,last_observed_at,window_count,
                    excluded_observed_at,retention_at
             FROM traffic_state WHERE singleton=1",
            [],
            |row| {
                Ok(State {
                    status: Status {
                        node_id: overview.node_id,
                        meter_epoch: row.get(0)?,
                        run_id: row.get(1)?,
                        cursor: row.get(2)?,
                        clean: super::read_bool(row, 3)?,
                        loss_possible: super::read_bool(row, 4)?,
                        history_gap: super::read_bool(row, 5)?,
                        time_uncertain: super::read_bool(row, 6)?,
                        last_checkpoint_at: row.get(7)?,
                        meter_started_at: row.get(8)?,
                    },
                    last_observed: row.get(9)?,
                    window_count: row.get(10)?,
                    excluded_observed: row.get(11)?,
                    retention_at: row.get(12)?,
                })
            },
        )
        .map_err(decode_error)?;
    state.status.validate()?;
    if state.window_count > MAX_WINDOWS {
        return Err(invalid_data("traffic capacity state is malformed"));
    }
    Ok(state)
}

fn validate_counts(connection: &Connection, state: &State) -> io::Result<()> {
    let (series, windows): (usize, u64) = connection
        .query_row(
            "SELECT (SELECT count(*) FROM traffic_series), (SELECT count(*) FROM traffic_windows)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(decode_error)?;
    if series > MAX_SERIES || windows != state.window_count {
        return Err(invalid_data("traffic series or window count is invalid"));
    }
    Ok(())
}

/// Unlike request scopes, stored series always name their subject, including
/// the local node. Borrow the typed identity until a statement binds its key.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Subject<'a> {
    Credential(&'a CredentialId),
    Pool(&'a PoolId),
    Node(&'a NodeId),
    User(&'a UserId),
}

impl<'a> Subject<'a> {
    fn sql(self) -> (i64, &'a str) {
        match self {
            Self::Credential(id) => (0, id),
            Self::Pool(id) => (1, id),
            Self::Node(id) => (2, id),
            Self::User(id) => (3, id),
        }
    }

    fn exists(self, connection: &Connection) -> io::Result<bool> {
        let query = match self {
            Self::Node(_) => return Ok(true),
            Self::Credential(_) => "SELECT EXISTS(SELECT 1 FROM proxy_credentials WHERE id=?1)",
            Self::Pool(_) => "SELECT EXISTS(SELECT 1 FROM routing_pools WHERE id=?1)",
            Self::User(_) => "SELECT EXISTS(SELECT 1 FROM proxy_users WHERE id=?1)",
        };
        let (_, id) = self.sql();
        connection
            .query_row(query, [id], |row| row.get(0))
            .map_err(decode_error)
    }
}

fn scope_in<'a>(
    connection: &Connection,
    scope: &'a Scope,
    node: &'a NodeId,
) -> io::Result<Subject<'a>> {
    let subject = match scope {
        Scope::Node => Subject::Node(node),
        Scope::User { id } => Subject::User(id),
        Scope::Credential { id } => Subject::Credential(id),
        Scope::Pool { id } => Subject::Pool(id),
    };
    if !subject.exists(connection)? {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "traffic scope is not registered",
        ));
    }
    Ok(subject)
}

fn value_in(row: &rusqlite::Row<'_>, offset: usize) -> io::Result<Snapshot> {
    Ok(Snapshot {
        upload: u64::from_be_bytes(row.get(offset).map_err(decode_error)?),
        download: u64::from_be_bytes(row.get(offset + 1).map_err(decode_error)?),
        saturated: super::read_bool(row, offset + 2).map_err(decode_error)?,
    })
}

fn slot(row: &rusqlite::Row<'_>, index: usize) -> io::Result<usize> {
    let slot = usize::from(row.get::<_, u8>(index).map_err(decode_error)?);
    if slot >= PROTOCOL_COUNT {
        return Err(invalid_data("traffic protocol is malformed"));
    }
    Ok(slot)
}

fn positive_or_zero(value: i64) -> io::Result<u64> {
    u64::try_from(value).map_err(|_| invalid_data("traffic number is malformed"))
}
fn sql_number(value: u64) -> io::Result<i64> {
    i64::try_from(value).map_err(|_| input("traffic number exceeds SQLite range"))
}
fn input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn decode_error(error: rusqlite::Error) -> io::Error {
    sqlite_error("cannot read traffic accounting state", error)
}

#[cfg(test)]
mod tests {

    use super::*;

    use crate::access::traffic::{Protocol, protocol_index};
    use crate::{
        access::{Revision, routing::AddressFamily},
        manage::store::{self, UpdateGuard, update_lock},
    };

    struct Fixture {
        node: store::TestNode,
        user: UserId,
        credential: CredentialId,
        pool: PoolId,
    }
    impl Fixture {
        fn new() -> io::Result<Self> {
            let node = store::TestNode::new()?;
            let writer = node.writer();
            let gate = update_lock(&node.directory)?;
            let identity = store::users::fixture_identity(&gate, &writer)?;
            let pool = match store::apply_policy(
                &gate,
                &writer,
                Revision::new(3)?,
                store::RoutingMutation::CreatePool {
                    name: "shared pool".parse()?,
                    family: AddressFamily::V4,
                },
            )?
            .value
            {
                crate::manage::views::Entity::Pool(pool) => pool.id,
                _ => panic!("pool projection"),
            };
            drop(gate);
            Ok(Self {
                node,
                user: identity.user.id,
                credential: identity.credential.id,
                pool,
            })
        }
        fn start(&self, gate: &UpdateGuard, time: Option<u64>) -> io::Result<Status> {
            let status = status(&self.node.directory)?;
            start_run(gate, &status.meter_epoch, status.cursor, time)
        }
        fn credential_scopes(&self) -> [Scope; 3] {
            [
                Scope::Node,
                Scope::User {
                    id: self.user.clone(),
                },
                Scope::Credential {
                    id: self.credential.clone(),
                },
            ]
        }

        fn sample(&self, upload: u64, download: u64) -> SeriesSnapshot {
            SeriesSnapshot {
                user_id: self.user.clone(),
                credential_id: self.credential.clone(),
                protocol: Protocol::Http,
                value: Snapshot {
                    upload,
                    download,
                    saturated: false,
                },
            }
        }
        fn pool_sample(&self, upload: u64, download: u64) -> PoolSnapshot {
            PoolSnapshot {
                pool_id: self.pool.clone(),
                protocol: Protocol::Http,
                value: Snapshot {
                    upload,
                    download,
                    saturated: false,
                },
            }
        }
    }

    fn http(totals: Totals) -> Snapshot {
        totals.values[protocol_index(Protocol::Http)]
    }

    #[test]
    fn checkpoint_preserves_protocol_slots_across_scopes_restart_and_pages() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let directory = &fixture.node.directory;
        let gate = update_lock(directory)?;
        let run = fixture.start(&gate, Some(63_000))?.run_id.unwrap();
        let plain = fixture.sample(11, 5);
        let mut secure = fixture.sample(17, 7);
        secure.protocol = Protocol::Https;
        let mut socks = fixture.sample(13, 3);
        socks.protocol = Protocol::Socks5;
        let mut masque = fixture.sample(23, 2);
        masque.protocol = Protocol::Masque;
        checkpoint(
            &gate,
            &run,
            Some(64_000),
            &[plain, secure, socks, masque],
            &[],
        )?;
        checkpoint(&gate, &run, Some(121_000), &[fixture.sample(16, 9)], &[])?;
        finish(&gate, &run, Some(122_000))?;
        for scope in fixture.credential_scopes() {
            let rows = totals(directory, &scope)?.values;
            assert_eq!(
                rows.map(|row| (row.upload, row.download)),
                [(16, 9), (17, 7), (13, 3), (23, 2)]
            );
        }
        let (_, restored) = store::load_runtime(directory)?;
        assert_eq!(restored.credential_seeds.len(), PROTOCOL_COUNT);
        assert!(
            restored
                .credential_seeds
                .iter()
                .any(|seed| seed.protocol == Protocol::Https && seed.value.upload == 17)
        );
        let mut request = BucketRequest::new(Scope::Node, Resolution::Minute, None, 1).unwrap();
        let windows = buckets(directory, &request)?;
        assert_eq!(windows.next_cursor, Some(60_000));
        assert_eq!(windows.items.len(), 1);
        assert_eq!(
            windows.items[0]
                .values
                .map(|value| value.map(|row| row.upload)),
            [11, 17, 13, 23].map(Some)
        );
        request.after = windows.next_cursor;
        let next = buckets(directory, &request)?;
        assert_eq!(next.next_cursor, None);
        assert_eq!(next.floor, Some(60_000));
        assert_eq!(
            next.items[0]
                .values
                .map(|value| value.map(|row| row.upload)),
            [Some(5), None, None, None]
        );
        let snapshot = store::read_snapshot(directory, |tx| {
            node_snapshot_in(tx, store::read_overview(tx)?)
        })?;
        let pages = windows.items.iter().chain(&next.items);
        assert!(snapshot.minute.iter().eq(pages));
        let original_totals = totals(directory, &Scope::Node)?.values;
        assert_eq!(snapshot.totals, original_totals);
        request.after = Some(next.items[0].window_id);
        let tail = snapshot.into_bucket_page(&request);
        assert!(tail.items.is_empty());
        assert_eq!(tail.floor, next.floor);

        // An orderly pause outlasts minute retention without a clock jump.
        let run = fixture.start(&gate, Some(3_720_000))?.run_id.unwrap();
        checkpoint(&gate, &run, Some(3_720_000), &[], &[])?;
        let expired = buckets(directory, &request)?;
        assert!(expired.items.is_empty() && !expired.status.history_gap);
        assert_eq!(expired.floor, Some(180_000));
        let exported = store::read_snapshot(directory, |tx| {
            node_snapshot_in(tx, store::read_overview(tx)?)
        })?;
        assert_eq!(exported.totals, original_totals);
        assert_eq!(exported.hour.len(), 1);
        assert_eq!(exported.into_bucket_page(&request).floor, expired.floor);
        Ok(())
    }

    #[test]
    fn absolute_batches_restore_leafs_and_do_not_double_count_pool_or_retries() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let directory = &fixture.node.directory;
        let gate = update_lock(directory)?;
        let (_, initial) = store::load_runtime(directory)?;
        assert!(initial.credential_seeds.is_empty() && initial.pool_seeds.is_empty());
        assert!(initial.status.clean && initial.status.meter_started_at.is_none());
        let run = fixture.start(&gate, Some(3_600_000))?.run_id.unwrap();
        let samples = [fixture.sample(100, 40)];
        let pools = [fixture.pool_sample(30, 10)];
        checkpoint(&gate, &run, Some(3_605_000), &samples, &pools)?;
        checkpoint(&gate, &run, Some(3_605_000), &samples, &pools)?;
        for scope in fixture.credential_scopes() {
            assert_eq!(http(totals(directory, &scope)?), samples[0].value);
        }
        let pool = Scope::Pool {
            id: fixture.pool.clone(),
        };
        assert_eq!(http(totals(directory, &pool)?), pools[0].value);
        for resolution in Resolution::ALL {
            let request = BucketRequest::new(Scope::Node, resolution, None, 50).unwrap();
            let page = buckets(directory, &request)?;
            assert_eq!(page.items.len(), 1);
            assert_eq!(
                page.items[0].values[protocol_index(Protocol::Http)],
                Some(samples[0].value)
            );
        }
        store::apply_policy(
            &gate,
            &fixture.node.writer(),
            Revision::new(4)?,
            store::CredentialChange::RotateCredential {
                id: fixture.credential.clone(),
            },
        )?;
        store::apply_policy(
            &gate,
            &fixture.node.writer(),
            Revision::new(5)?,
            store::UserChange::DeleteUser {
                id: fixture.user.clone(),
            },
        )?;
        checkpoint(
            &gate,
            &run,
            Some(3_610_000),
            &[fixture.sample(109, 42)],
            &[fixture.pool_sample(35, 12)],
        )?;
        let closed = finish(&gate, &run, Some(3_610_001))?;
        assert!(closed.clean && !closed.loss_possible);
        assert_eq!(finish(&gate, &run, Some(3_610_002))?.cursor, closed.cursor);
        let (_, restored) = store::load_runtime(directory)?;
        assert_eq!(restored.credential_seeds.len(), 1);
        assert_eq!(restored.pool_seeds.len(), 1);
        assert_eq!(restored.credential_seeds[0].value.upload, 109);
        assert_eq!(restored.pool_seeds[0].value.upload, 35);
        assert_eq!(restored.status.meter_epoch, initial.status.meter_epoch);
        assert_eq!(restored.status.meter_started_at, Some(3_600_000));
        assert!(checkpoint(&gate, &run, None, &samples, &pools).is_err());
        // The user tombstone still owns its history. Its ID is not a registered pool.
        let wrong_pool = Scope::Pool {
            id: fixture.user.as_str().parse()?,
        };
        let request = BucketRequest::new(wrong_pool, Resolution::Hour, None, 1).unwrap();
        assert_eq!(
            buckets(directory, &request).err().unwrap().kind(),
            io::ErrorKind::NotFound
        );
        let user = Scope::User { id: fixture.user };
        let request = BucketRequest::new(user, Resolution::Hour, None, 1).unwrap();
        let page = buckets(directory, &request)?;
        assert_eq!(page.items[0].values[0].unwrap().upload, 109);
        Ok(())
    }

    #[test]
    fn crash_run_fencing_regression_and_time_gaps_are_explicit_and_atomic() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let directory = &fixture.node.directory;
        let gate = update_lock(directory)?;
        let first = fixture.start(&gate, Some(60_000))?;
        let old = first.run_id.clone().unwrap();
        checkpoint(&gate, &old, Some(65_000), &[fixture.sample(10, 0)], &[])?;
        let before = status(directory)?;
        let (_, restored) = store::load_runtime(directory)?;
        assert!(!restored.status.clean);
        assert!(!restored.status.loss_possible);
        assert!(start_run(&gate, &before.meter_epoch, Sequence::ZERO, Some(70_000)).is_err());
        let second = fixture.start(&gate, Some(70_000))?;
        let run = second.run_id.unwrap();
        assert!(second.loss_possible);
        assert_ne!(run, old);
        assert!(checkpoint(&gate, &old, Some(71_000), &[], &[]).is_err());
        checkpoint(&gate, &run, Some(30_000), &[fixture.sample(20, 0)], &[])?;
        checkpoint(&gate, &run, Some(35_000), &[fixture.sample(25, 0)], &[])?;
        checkpoint(&gate, &run, None, &[fixture.sample(30, 0)], &[])?;
        let discontinuous =
            checkpoint(&gate, &run, Some(2_000_000), &[fixture.sample(40, 0)], &[])?;
        assert!(discontinuous.history_gap && discontinuous.time_uncertain);
        assert_eq!(status(directory)?.last_checkpoint_at, Some(2_000_000));
        // One collector snapshot can span multiple transactions. Its later pool
        // batch shares the first batch's rejected timestamp, not a fresh baseline.
        checkpoint(
            &gate,
            &run,
            Some(2_000_000),
            &[],
            &[fixture.pool_sample(7, 0)],
        )?;
        let pool = Scope::Pool {
            id: fixture.pool.clone(),
        };
        let request = BucketRequest::new(pool, Resolution::Day, None, 50).unwrap();
        assert!(buckets(directory, &request)?.items.is_empty());
        checkpoint(&gate, &run, Some(2_005_000), &[fixture.sample(45, 0)], &[])?;
        assert_eq!(http(totals(directory, &Scope::Node)?).upload, 45);
        let request = BucketRequest::new(Scope::Node, Resolution::Day, None, 50).unwrap();
        let history = buckets(directory, &request)?;
        assert_eq!(
            history.items[0].values[protocol_index(Protocol::Http)]
                .unwrap()
                .upload,
            15
        ); // 10 valid +5 after new baseline
        let cursor = status(directory)?.cursor;
        assert!(checkpoint(&gate, &run, Some(2_006_000), &[fixture.sample(44, 0)], &[]).is_err());
        assert_eq!(status(directory)?.cursor, cursor);
        assert_eq!(http(totals(directory, &Scope::Node)?).upload, 45);
        Ok(())
    }
}
