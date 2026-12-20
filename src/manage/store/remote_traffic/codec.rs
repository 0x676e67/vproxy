//! Integrity and continuity of the last accepted snapshot. The peer response
//! and this private cache share the same bounded set of counters and windows.

use super::{MAX_BYTES, NodeSnapshot, invalid_data};
use crate::{
    access::traffic::PROTOCOL_COUNT,
    manage::store::traffic::{Resolution, ZERO, validate_windows},
    traffic::Snapshot,
};
use std::io;

pub(in crate::manage) fn validate(snapshot: &NodeSnapshot) -> io::Result<()> {
    snapshot.status.validate()?;
    for ((windows, resolution), floor) in [&snapshot.minute, &snapshot.hour, &snapshot.day]
        .into_iter()
        .zip(Resolution::ALL)
        .zip(snapshot.floors)
    {
        if windows.len() as u64 > resolution.retention() {
            return Err(invalid_data("remote traffic window capacity exceeded"));
        }
        validate_windows(windows, resolution, floor, None)?;
        let mut sums = [ZERO; PROTOCOL_COUNT];
        for window in windows {
            for (index, value) in window.values.iter().enumerate() {
                if let Some(value) = value {
                    monotonic(*value, snapshot.totals[index])?;
                    sums[index] = sums[index].sum(*value);
                }
            }
        }
        // For a saturated lifetime only individual lower bounds are known.
        // Otherwise even the sum of disjoint windows must fit the lifetime.
        for (sum, total) in sums.into_iter().zip(snapshot.totals) {
            if !total.saturated {
                monotonic(sum, total)?;
            }
        }
    }
    Ok(())
}

pub(super) fn encode(snapshot: &NodeSnapshot) -> io::Result<Vec<u8>> {
    validate(snapshot)?;
    let bytes = serde_json::to_vec(snapshot)
        .map_err(|_| invalid_data("cannot encode typed remote traffic cache"))?;
    if bytes.len() > MAX_BYTES {
        return Err(invalid_data(
            "remote traffic cache exceeds representation budget",
        ));
    }
    Ok(bytes)
}

pub(super) fn decode(bytes: &[u8]) -> io::Result<NodeSnapshot> {
    if bytes.len() > MAX_BYTES {
        return Err(invalid_data(
            "remote traffic cache exceeds representation budget",
        ));
    }
    let snapshot = serde_json::from_slice(bytes)
        .map_err(|_| invalid_data("invalid typed remote traffic cache"))?;
    validate(&snapshot)?;
    Ok(snapshot)
}

pub(super) fn check_progress(old: &NodeSnapshot, new: &NodeSnapshot) -> io::Result<()> {
    if old.status.node_id != new.status.node_id
        || old.status.meter_epoch != new.status.meter_epoch
        || new.status.cursor < old.status.cursor
        || old.status.loss_possible && !new.status.loss_possible
        || old.status.history_gap && !new.status.history_gap
        || old.status.time_uncertain && !new.status.time_uncertain
        || old.status.meter_started_at.is_some()
            && old.status.meter_started_at != new.status.meter_started_at
    {
        return Err(invalid_data("remote traffic continuity changed"));
    }
    if old.status.cursor == new.status.cursor {
        return if old == new {
            Ok(())
        } else {
            Err(invalid_data("remote traffic same-cursor snapshot changed"))
        };
    }
    for (old, new) in old.totals.into_iter().zip(new.totals) {
        monotonic(old, new)?;
    }
    for (((old_windows, new_windows), old_floor), floor) in [
        (&old.minute, &new.minute),
        (&old.hour, &new.hour),
        (&old.day, &new.day),
    ]
    .into_iter()
    .zip(old.floors)
    .zip(new.floors)
    {
        if old_floor.is_some_and(|old| floor.is_none_or(|floor| floor < old)) {
            return Err(invalid_data("remote traffic retention floor regressed"));
        }
        for old_window in old_windows {
            match new_windows.binary_search_by_key(&old_window.window_id, |window| window.window_id)
            {
                Ok(index) => {
                    for (old, new) in old_window.values.into_iter().zip(new_windows[index].values) {
                        match (old, new) {
                            (Some(old), Some(new)) => monotonic(old, new)?,
                            (Some(_), None) => {
                                return Err(invalid_data(
                                    "remote traffic protocol window disappeared",
                                ));
                            }
                            _ => {}
                        }
                    }
                }
                // Only an explicit retention cutoff authorizes disappearance.
                // Empty/missing rows alone are never a deletion instruction.
                Err(_) => {
                    if !floor.is_some_and(|floor| old_window.window_id < floor) {
                        return Err(invalid_data(
                            "remote traffic history disappeared before retention floor",
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}
fn monotonic(old: Snapshot, new: Snapshot) -> io::Result<()> {
    if new.upload < old.upload || new.download < old.download || old.saturated && !new.saturated {
        return Err(invalid_data("remote traffic counter regressed"));
    }
    Ok(())
}
