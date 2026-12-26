//! Serialized checkpoint transactions. Absolute leaf counters are the retry
//! key: publishing a sample twice cannot add its bytes twice after an uncertain
//! commit. A run marker additionally fences an obsolete collector after restart.

use std::{collections::HashSet, io};

use rusqlite::{Connection, params};

use crate::{
    access::traffic::{PoolSnapshot, Protocol, SeriesSnapshot, protocol_index},
    traffic::Snapshot,
};

use super::super::{UpdateGuard, invalid_data, sqlite_error};
use super::{
    MAX_BATCH, MAX_WINDOWS, Resolution, State, Status, Subject, ZERO, decode_error, input,
    sql_number, state_in, validate_counts, value_in,
};
use crate::access::{UserId, revision::Sequence};
use crate::manage::{MeterId, RunId};

// A long collector interruption cannot be attributed to a single UTC window.
// Cumulative totals remain valid; that interval's detail is explicitly missing.
const MAX_CLOCK_STEP_MS: u64 = 10 * 60 * 1_000;

/// Records an open run before real proxy startup. The expected epoch/cursor
/// must match the restoration used to initialize the live counters. An old open
/// marker exposes possible lost crash-tail bytes; API-only startup must not call
/// this function. Blocking I/O requires the shared management update gate.
pub(in crate::manage) fn start_run(
    gate: &UpdateGuard,
    expected_epoch: &MeterId,
    expected_cursor: Sequence,
    observed_at: Option<u64>,
) -> io::Result<Status> {
    let (status, unclosed_run) = gate.transaction(|transaction| {
        let mut state = state_in(transaction)?;
        validate_counts(transaction, &state)?;
        if &state.status.meter_epoch != expected_epoch || state.status.cursor != expected_cursor {
            return Err(conflict("traffic restoration is no longer current"));
        }
        let unclosed_run = if state.status.clean {
            None
        } else {
            state.status.loss_possible = true;
            state.status.run_id.take()
        };
        state.status.clean = false;
        state.status.run_id = Some(RunId::random()?);
        advance_cursor(&mut state)?;
        let now = valid_time(observed_at)?;
        if state.status.meter_started_at.is_none() {
            state.status.meter_started_at = now;
        }
        if now.is_none()
            || now
                .zip(state.last_observed)
                .is_some_and(|(now, old)| now < old)
        {
            mark_clock_gap(&mut state, now);
        }
        if let Some(now) = now {
            state.last_observed = Some(state.last_observed.map_or(now, |old| old.max(now)));
        }
        state.excluded_observed = None;
        save_state(transaction, &state)?;
        Ok((state.status, unclosed_run))
    })?;
    if let Some(run) = unclosed_run {
        tracing::warn!(
            node_id = %status.node_id,
            meter_epoch = %status.meter_epoch,
            previous_run_id = %run,
            previous_cursor = %expected_cursor,
            last_checkpoint_at_unix_ms = ?status.last_checkpoint_at,
            "previous traffic run did not close cleanly, final bytes may be missing"
        );
    }
    Ok(status)
}

/// Persists one bounded batch of absolute samples. Credential deltas update
/// node/user totals; pool samples update only pool totals, never node totals a
/// second time. Regressing values, reassignment, bad IDs and stale run IDs roll
/// the whole transaction back. Uncertain time drops history, not lifetime data.
/// All work is blocking and must stay under the caller's owned update gate.
pub(in crate::manage) fn checkpoint(
    gate: &UpdateGuard,
    run_id: &RunId,
    observed_at: Option<u64>,
    samples: &[SeriesSnapshot],
    pools: &[PoolSnapshot],
) -> io::Result<Status> {
    validate_checkpoint(samples, pools)?;
    let (status, capacity_gap) = gate.transaction(|transaction| {
        let mut state = state_in(transaction)?;
        require_run(&state, run_id, false)?;
        advance_cursor(&mut state)?;
        let now = sample_time(&mut state, observed_at)?;
        if let Some(now) = now.filter(|_| state.status.last_checkpoint_at != observed_at) {
            prune_windows(transaction, &mut state, now)?;
            state.retention_at = Some(now);
        }
        let node_id = state.status.node_id.clone();
        let mut capacity_gap = false;
        for sample in samples {
            let owned: bool = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM proxy_credentials WHERE id=?1 AND user_id=?2)",
                    params![sample.credential_id, sample.user_id],
                    |row| row.get(0),
                )
                .map_err(decode_error)?;
            if !owned {
                return Err(invalid_data("traffic credential is missing or reassigned"));
            }
            let credential = Series::read(
                transaction,
                Subject::Credential(&sample.credential_id),
                sample.protocol,
            )?;
            if credential.total == sample.value {
                continue;
            }
            let delta = delta(credential.total, sample.value)?;
            credential.save(transaction, Some(&sample.user_id), sample.value)?;
            // User and node totals are derived only from credential deltas. A pool
            // is another view of the same payload, never a second contribution.
            for subject in [Subject::Node(&node_id), Subject::User(&sample.user_id)] {
                let group = Series::read(transaction, subject, sample.protocol)?;
                group.save(transaction, None, group.total.sum(delta))?;
                if let Some(now) = now {
                    capacity_gap |= group.add_windows(transaction, &mut state, delta, now)?;
                }
            }
        }
        for sample in pools {
            let subject = Subject::Pool(&sample.pool_id);
            if !subject.exists(transaction)? {
                return Err(invalid_data("traffic pool is not registered"));
            }
            let pool = Series::read(transaction, subject, sample.protocol)?;
            if pool.total == sample.value {
                continue;
            }
            let delta = delta(pool.total, sample.value)?;
            pool.save(transaction, None, sample.value)?;
            if let Some(now) = now {
                capacity_gap |= pool.add_windows(transaction, &mut state, delta, now)?;
            }
        }
        // sample_time already validated the timestamp. It may omit history on a
        // clock jump, while the checkpoint itself still completed at this instant.
        state.status.last_checkpoint_at = observed_at;
        state.status.history_gap |= capacity_gap;
        save_state(transaction, &state)?;
        Ok((state.status, capacity_gap))
    })?;
    if capacity_gap {
        tracing::warn!(
            node_id = %status.node_id,
            meter_epoch = %status.meter_epoch,
            cursor = %status.cursor,
            window_limit = MAX_WINDOWS,
            "traffic history capacity reached, checkpoint omitted new windows"
        );
    }
    Ok(status)
}

/// Closes only the matching run, after the caller has stopped all forwarding
/// and completed its final checkpoint. Repeating the close is harmless. Failure
/// deliberately leaves the open marker instead of falsely asserting durability.
pub(in crate::manage) fn finish(
    gate: &UpdateGuard,
    run_id: &RunId,
    observed_at: Option<u64>,
) -> io::Result<Status> {
    gate.transaction(|transaction| {
        let mut state = state_in(transaction)?;
        require_run(&state, run_id, true)?;
        if !state.status.clean {
            advance_cursor(&mut state)?;
            sample_time(&mut state, observed_at)?;
            state.status.clean = true;
            save_state(transaction, &state)?;
        }
        Ok(state.status)
    })
}

fn validate_checkpoint(samples: &[SeriesSnapshot], pools: &[PoolSnapshot]) -> io::Result<()> {
    if samples
        .len()
        .checked_add(pools.len())
        .is_none_or(|count| count > MAX_BATCH)
    {
        return Err(input("traffic checkpoint exceeds 256 series"));
    }
    let mut keys = HashSet::with_capacity(samples.len() + pools.len());
    for sample in samples {
        if !keys.insert((Subject::Credential(&sample.credential_id), sample.protocol)) {
            return Err(input("duplicate traffic credential sample"));
        }
    }
    for sample in pools {
        if !keys.insert((Subject::Pool(&sample.pool_id), sample.protocol)) {
            return Err(input("duplicate traffic pool sample"));
        }
    }
    Ok(())
}

fn require_run(state: &State, run: &RunId, allow_clean: bool) -> io::Result<()> {
    if state.status.run_id.as_ref() != Some(run) || (!allow_clean && state.status.clean) {
        return Err(conflict("traffic collector run is no longer current"));
    }
    Ok(())
}

fn advance_cursor(state: &mut State) -> io::Result<()> {
    state.status.cursor = state
        .status
        .cursor
        .next()
        .map_err(|_| invalid_data("traffic cursor exhausted"))?;
    Ok(())
}

fn valid_time(value: Option<u64>) -> io::Result<Option<u64>> {
    value
        .map(|value| sql_number(value).map(|_| value))
        .transpose()
}

fn mark_clock_gap(state: &mut State, observed_at: Option<u64>) {
    // A clock that is still catching up can exclude many consecutive samples.
    let repeated = match observed_at {
        Some(now) => {
            state
                .excluded_observed
                .is_some_and(|previous| previous <= now)
                && state.last_observed.is_some_and(|high| now < high)
        }
        None => state.status.last_checkpoint_at.is_none() && state.status.time_uncertain,
    };
    state.status.time_uncertain = true;
    state.status.history_gap = true;
    if repeated {
        return;
    }
    tracing::warn!(
        node_id = %state.status.node_id,
        meter_epoch = %state.status.meter_epoch,
        cursor = %state.status.cursor,
        previous_at_unix_ms = ?state.last_observed,
        observed_at_unix_ms = ?observed_at,
        "traffic clock unavailable or discontinuous"
    );
}

fn sample_time(state: &mut State, value: Option<u64>) -> io::Result<Option<u64>> {
    let Some(now) = valid_time(value)? else {
        mark_clock_gap(state, None);
        return Ok(None);
    };
    if state.status.meter_started_at.is_none() {
        state.status.meter_started_at = Some(now);
    }
    if state.excluded_observed == Some(now) {
        return Ok(None);
    }
    let acceptable = state
        .last_observed
        .is_none_or(|old| now >= old && now - old <= MAX_CLOCK_STEP_MS);
    // Backward time remains fenced until UTC catches up; a forward jump omits
    // one interval then establishes a new baseline for subsequent samples.
    if !acceptable {
        mark_clock_gap(state, Some(now));
        // All batches from this same sampled instant share its discontinuity.
        // Otherwise batch two would see a zero step and misattribute its delta.
        state.excluded_observed = Some(now);
    } else {
        state.excluded_observed = None;
    }
    state.last_observed = Some(state.last_observed.map_or(now, |old| old.max(now)));
    Ok(acceptable.then_some(now))
}

fn save_state(connection: &Connection, state: &State) -> io::Result<()> {
    connection
        .execute(
            "UPDATE traffic_state SET
            run_id=?1,cursor=?2,clean=?3,loss_possible=?4,history_gap=?5,time_uncertain=?6,
            last_checkpoint_at=?7,meter_started_at=?8,last_observed_at=?9,
            window_count=?10,excluded_observed_at=?11,retention_at=?12 WHERE singleton=1",
            params![
                state.status.run_id,
                state.status.cursor,
                state.status.clean,
                state.status.loss_possible,
                state.status.history_gap,
                state.status.time_uncertain,
                state
                    .status
                    .last_checkpoint_at
                    .map(sql_number)
                    .transpose()?,
                state.status.meter_started_at.map(sql_number).transpose()?,
                state.last_observed.map(sql_number).transpose()?,
                sql_number(state.window_count)?,
                state.excluded_observed.map(sql_number).transpose()?,
                state.retention_at.map(sql_number).transpose()?,
            ],
        )
        .map_err(|error| sqlite_error("cannot save traffic provenance", error))?;
    Ok(())
}

fn delta(previous: Snapshot, next: Snapshot) -> io::Result<Snapshot> {
    if previous.saturated && !next.saturated {
        return Err(invalid_data("traffic saturation flag cannot regress"));
    }
    Ok(Snapshot {
        upload: next
            .upload
            .checked_sub(previous.upload)
            .ok_or_else(|| invalid_data("traffic upload counter regressed"))?,
        download: next
            .download
            .checked_sub(previous.download)
            .ok_or_else(|| invalid_data("traffic download counter regressed"))?,
        saturated: next.saturated,
    })
}

/// The original value and the key are read together inside the checkpoint
/// transaction. A missing row is a zero baseline.
struct Series<'a> {
    subject: Subject<'a>,
    protocol: i64,
    total: Snapshot,
}

impl<'a> Series<'a> {
    fn read(connection: &Connection, subject: Subject<'a>, protocol: Protocol) -> io::Result<Self> {
        let (scope, id) = subject.sql();
        let protocol = protocol_index(protocol) as i64;
        let previous = read_counter(
            connection,
            "SELECT upload,download,saturated FROM traffic_series
             WHERE scope=?1 AND subject_id=?2 AND protocol=?3",
            params![scope, id, protocol],
        )?;
        Ok(Self {
            subject,
            protocol,
            total: previous.unwrap_or(ZERO),
        })
    }

    fn save(
        &self,
        connection: &Connection,
        owner: Option<&UserId>,
        value: Snapshot,
    ) -> io::Result<()> {
        let (scope, id) = self.subject.sql();
        let (user, credential, pool, node) = match self.subject {
            Subject::Credential(id) => (owner, Some(id), None, None),
            Subject::Pool(id) => (None, None, Some(id), None),
            Subject::Node(id) => (None, None, None, Some(id)),
            Subject::User(id) => (Some(id), None, None, None),
        };
        connection
            .execute(
                "INSERT INTO traffic_series(scope,subject_id,protocol,user_id,credential_id,
                 pool_id,node_id,upload,download,saturated)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
             ON CONFLICT(scope,subject_id,protocol) DO UPDATE SET
                 upload=excluded.upload,download=excluded.download,
                 saturated=excluded.saturated",
                params![
                    scope,
                    id,
                    self.protocol,
                    user,
                    credential,
                    pool,
                    node,
                    value.upload.to_be_bytes(),
                    value.download.to_be_bytes(),
                    value.saturated,
                ],
            )
            .map_err(|error| sqlite_error("cannot persist traffic cumulative series", error))?;
        Ok(())
    }

    /// Returns whether capacity prevented adding any new window in this series.
    fn add_windows(
        &self,
        connection: &Connection,
        state: &mut State,
        delta: Snapshot,
        now: u64,
    ) -> io::Result<bool> {
        let (scope, id) = self.subject.sql();
        let mut capacity_gap = false;
        for resolution in Resolution::ALL {
            let window = sql_number(now / resolution.width() * resolution.width())?;
            let old = read_counter(
                connection,
                "SELECT upload,download,saturated FROM traffic_windows
                 WHERE scope=?1 AND subject_id=?2 AND protocol=?3 AND resolution=?4 AND window_id=?5",
                params![scope, id, self.protocol, resolution.code(), window],
            )?;
            if old.is_none() {
                if state.window_count >= MAX_WINDOWS {
                    capacity_gap = true;
                    continue;
                }
                state.window_count += 1;
            }
            let value = old.unwrap_or(ZERO).sum(delta);
            connection.execute(
                "INSERT INTO traffic_windows(scope,subject_id,protocol,resolution,window_id,upload,download,saturated)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
                 ON CONFLICT(scope,subject_id,resolution,window_id,protocol) DO UPDATE SET
                     upload=excluded.upload,download=excluded.download,
                     saturated=excluded.saturated",
                params![
                    scope,
                    id,
                    self.protocol,
                    resolution.code(),
                    window,
                    value.upload.to_be_bytes(),
                    value.download.to_be_bytes(),
                    value.saturated,
                ],
            ).map_err(|error| sqlite_error("cannot persist traffic history window", error))?;
        }
        Ok(capacity_gap)
    }
}

fn read_counter(
    connection: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> io::Result<Option<Snapshot>> {
    let mut statement = connection.prepare_cached(sql).map_err(decode_error)?;
    let mut rows = statement.query(params).map_err(decode_error)?;
    rows.next()
        .map_err(decode_error)?
        .map(|row| value_in(row, 0))
        .transpose()
}

fn prune_windows(connection: &Connection, state: &mut State, now: u64) -> io::Result<()> {
    // Apply a global UTC floor, including dormant/deleted identities. Keeping
    // the last 60 *active* minutes per identity would not be 60-minute retention.
    for resolution in Resolution::ALL {
        let floor = sql_number(resolution.floor(now))?;
        let removed = connection
            .execute(
                "DELETE FROM traffic_windows WHERE resolution=?1 AND window_id<?2",
                params![resolution.code(), floor],
            )
            .map_err(decode_error)?;
        let removed =
            u64::try_from(removed).map_err(|_| invalid_data("traffic retention count overflow"))?;
        state.window_count = state
            .window_count
            .checked_sub(removed)
            .ok_or_else(|| invalid_data("traffic history count underflow"))?;
    }
    Ok(())
}

fn conflict(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, message)
}
