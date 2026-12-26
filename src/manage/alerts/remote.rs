//! Cold projection of authenticated bounded snapshots into this observer's
//! existing state machine. It never performs network or SQLite work.

use super::*;
use crate::manage::{
    observations::{self, Failure},
    store::alerts::{Target, history::Binding},
};

impl Runner {
    /// Called once when the node controller supplies a remote observer.
    pub(in crate::manage) fn enable_remote_observation(&mut self, handle: observations::Handle) {
        self.observations = Some(handle);
        self.shared
            .remote_observation
            .store(true, Ordering::Release);
    }

    pub(super) fn remote_observation_facts(
        &self,
        frame: &mut Frame,
        targets: &[Target],
        now: Instant,
    ) {
        let Some(handle) = &self.observations else {
            return;
        };
        let snapshot = match handle.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                frame.fail(collect::Failure::RemoteObservation(error.kind()));
                return;
            }
        };
        let sources = snapshot
            .sources
            .iter()
            .map(|source| (&source.peer_id, source))
            .collect::<BTreeMap<_, _>>();
        frame.complete.insert(Kind::RemoteObservation);
        for target in targets {
            if target.id == self.node_id {
                frame.fail(collect::Failure::RemoteInvalid);
                continue;
            }
            frame.remote_bindings.push(Binding {
                peer_id: target.id.clone(),
                target_revision: target.revision,
                authorization_revision: target.authorization_revision,
                state: target.state,
                rollback: target.rollback,
                peer_active: target.peer_active,
            });
            if !target.state.is_active() || !target.peer_active {
                frame.remote_complete.insert(target.id.clone());
                continue;
            }
            let source = sources.get(&target.id).copied();
            let observation = source.and_then(|source| source.observation.as_deref());
            let sample = if target.rollback
                || source.is_some_and(|source| source.target_revision != target.revision)
                || observation.is_some_and(|observation| {
                    observation.proof.target_revision != target.revision
                        || observation.proof.authorization.authorization_revision
                            != target.authorization_revision
                        || observation.proof.authorization.node_id != target.id
                }) {
                Err(Failure::Changed)
            } else {
                source
                    .ok_or(Failure::Pending)
                    .and_then(|source| source.sample(now.into_std()))
            };
            // A gap in retained history still permits importing fresh active evidence.
            let failure = match sample {
                Err(reason) => Some(reason),
                Ok(value) if value.dropped != 0 => Some(Failure::Incomplete),
                Ok(_) => None,
            };
            // A new source has no failure episode yet. Its missing first
            // observation still makes aggregate zero counts unconfirmed.
            if failure == Some(Failure::Pending) {
                frame.error = true;
            }
            frame.facts.push(Fact {
                key: collect::key(Kind::RemoteObservation, &target.id, None, "operations"),
                lineage: format!("{}:{}", target.revision, target.authorization_revision),
                stamp: format!(
                    "{}:{}",
                    source.map_or(0, |source| source.sequence),
                    failure.map_or("ready", Failure::code)
                ),
                sequence: None,
                check: None,
                target: None,
                outcome: match failure {
                    Some(Failure::Pending) => Outcome::Unknown,
                    Some(failure) => Outcome::Failure(failure.code()),
                    None => Outcome::Success,
                },
            });
            let Ok(observation) = sample else {
                continue;
            };
            let mut facts = Vec::with_capacity(observation.active.len() + observation.recent.len());
            let valid = observation
                .active
                .iter()
                .chain(&observation.recent)
                .all(|item| {
                    let Some(code) = item
                        .kind
                        .observation(
                            &item.code,
                            item.resource_id.as_ref(),
                            item.check,
                            item.target,
                        )
                        .map(|(code, _)| code)
                    else {
                        return false;
                    };
                    // Older peers still publish historical meter flags. Keep
                    // them out of this observer's live incidents and journal.
                    // Unmonitored is absence from the set, never a success.
                    if item.kind == Kind::TrafficContinuity || item.status == Status::Unmonitored {
                        return true;
                    }
                    let sequence = item
                        .evidence_sequence
                        .map(Counter::get)
                        .filter(|sequence| *sequence > 0);
                    // Item age measures the last distinct evidence, not the
                    // source monitor's latest confirmation. A still-loaded
                    // expiring certificate can keep the same sequence for
                    // days. The complete snapshot's monotonic age already
                    // bounds transport/collection freshness; retain the
                    // producer's per-item freshness and sequence separately.
                    let fresh = sequence.is_some() && item.evidence_fresh;
                    facts.push(Fact {
                        key: collect::key(
                            item.kind,
                            &target.id,
                            item.resource_id.clone(),
                            &format!("source:{}:{}", observation.boot_id, item.id),
                        ),
                        lineage: format!(
                            "{}:{}:{}:{}",
                            target.revision,
                            target.authorization_revision,
                            observation.boot_id,
                            item.id
                        ),
                        stamp: format!(
                            "{:?}:{}:{}",
                            item.evidence_sequence.map(Counter::get),
                            item.code,
                            if item.status == Status::Active {
                                "active"
                            } else {
                                "recovered"
                            }
                        ),
                        sequence,
                        check: item.check,
                        target: item.target,
                        outcome: if !fresh {
                            Outcome::Unknown
                        } else if item.status == Status::Active {
                            Outcome::Failure(code)
                        } else {
                            Outcome::Success
                        },
                    });
                    true
                });
            if valid {
                frame.remote_complete.insert(target.id.clone());
                frame.remote_proofs.push(observation.proof.clone());
                frame.facts.extend(facts);
            } else {
                if let Some(diagnostic) = frame.facts.last_mut() {
                    diagnostic.outcome = Outcome::Unknown;
                }
                frame.fail(collect::Failure::RemoteInvalid);
            }
        }
    }
}
