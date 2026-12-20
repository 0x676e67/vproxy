//! A single retained observation batch, not an independent queue or service.
//! Only confirmed transactions publish incident changes. Failure retains prior
//! evidence and never closes the management listener.

use super::*;
use crate::manage::store::alerts::history::{self, Batch};

/// Only the runner moves between these states. A retry always uses the
/// original observation, never another sample with its batch number.
pub(super) enum Journal {
    Starting,
    Ready,
    Pending(Arc<Prepared>),
    Blocked,
}

pub(super) struct Prepared {
    base_egress_revision: NonZeroU64,
    next: Arc<State>,
    batch: Batch,
    proofs: Vec<Arc<crate::manage::observations::Proof>>,
    bindings: Vec<history::Binding>,
}

pub(super) fn push(events: &mut Vec<Transition>, event: Transition) -> io::Result<()> {
    if events.len() == history::MAX_BATCH {
        return Err(unavailable());
    }
    events.push(event);
    Ok(())
}

/// Make no recovery claim while publication is delayed. This changes only
/// observation availability/freshness, never incident identity or evidence.
fn stale(state: &mut State, egress_covered: bool) -> (bool, bool) {
    let mut changed = !state.collection_error;
    let mut scoped = egress_covered && !state.egress.collection_error;
    state.collection_error = true;
    if egress_covered {
        state.egress.collection_error = true;
    }
    // Freshness for an active incident describes current evidence. A terminal
    // episode instead retains the evidence that proved recovery or retirement;
    // a later collection failure cannot invalidate that historical fact.
    for incident in state.active.values_mut() {
        if incident.fresh {
            incident.fresh = false;
            changed = true;
            scoped |= incident.key.local_egress(&state.node_id);
        }
    }
    (changed, scoped)
}

impl Prepared {
    /// Confirming an old commit preserves the exact transition, even if the
    /// source has since lost authority. It cannot refresh the sampling clock.
    fn delayed(&self, shared: &Shared) -> io::Result<Arc<State>> {
        let current = shared.snapshot()?;
        let mut next = (*self.next).clone();
        let (_, scoped) = stale(&mut next, shared.coverage.local_egress);
        next.revision = current.revision.checked_add(1).ok_or_else(unavailable)?;
        next.egress.revision = if scoped
            || current.egress.revision != self.base_egress_revision
            || next.egress.revision != self.base_egress_revision
        {
            current
                .egress
                .revision
                .checked_add(1)
                .ok_or_else(unavailable)?
        } else {
            current.egress.revision
        };
        next.completed = current.completed;
        next.observed_at = current.observed_at;
        next.egress.completed = current.egress.completed;
        next.egress.observed_at = current.egress.observed_at;
        Ok(Arc::new(next))
    }
}

impl Runner {
    fn history_error(&mut self, error: &io::Error) {
        let kind = error.kind();
        if self.history_failure != Some(kind) {
            tracing::warn!(
                ?kind,
                "operations history persistence unavailable; prior evidence retained"
            );
            self.history_failure = Some(kind);
        }
        if self.mark_stale().is_err() {
            self.shared.available.store(false, Ordering::Release);
        }
    }

    fn mark_stale(&self) -> io::Result<()> {
        let current = self.shared.snapshot()?;
        let mut next = (*current).clone();
        let (changed, scoped) = stale(&mut next, self.shared.coverage.local_egress);
        if !changed && !scoped {
            return Ok(());
        }
        next.revision = current.revision.checked_add(1).ok_or_else(unavailable)?;
        if scoped {
            next.egress.revision = current
                .egress
                .revision
                .checked_add(1)
                .ok_or_else(unavailable)?;
        }
        self.shared.publish(Arc::new(next))
    }

    fn history_resumed(&mut self) {
        if self.history_failure.take().is_some() {
            tracing::info!("operations history persistence resumed; awaiting a new observation");
        }
    }

    /// Startup and ambiguous batches are resolved before touching producer
    /// clocks again. Shutdown never cancels an admitted commit/publication.
    pub(super) async fn history_before_collect(&mut self) -> bool {
        match &self.journal {
            Journal::Ready => return false,
            Journal::Blocked => return true,
            Journal::Pending(prepared) => {
                self.persist_history(prepared.clone()).await;
                return true;
            }
            Journal::Starting => {}
        }
        let boot = self.shared.boot_id.clone();
        match self
            .policy
            .store_write(move |gate| history::start(gate, &boot))
            .await
        {
            Ok(0) => {
                self.journal = Journal::Ready;
                self.history_resumed();
                false
            }
            Ok(_) => {
                self.journal = Journal::Blocked;
                self.history_error(&unavailable());
                true
            }
            Err(error) => {
                self.history_error(&error);
                true
            }
        }
    }

    fn prepare_frame(&self, mut frame: Frame) -> io::Result<Option<Arc<Prepared>>> {
        let current = self.shared.snapshot()?;
        let mut next = (*current).clone();
        let proofs = std::mem::take(&mut frame.remote_proofs);
        let bindings = std::mem::take(&mut frame.remote_bindings);
        let transitions = next.apply_with_events(frame, Instant::now(), wall_time())?;
        if transitions.is_empty() && bindings.is_empty() {
            self.shared.publish(Arc::new(next))?;
            return Ok(None);
        }
        if !transitions.is_empty() {
            next.batch_sequence = current
                .batch_sequence
                .checked_add(1)
                .ok_or_else(unavailable)?;
        }
        let batch = Batch {
            boot_id: self.shared.boot_id.clone(),
            sequence: next.batch_sequence,
            transitions,
        };
        Ok(Some(Arc::new(Prepared {
            base_egress_revision: current.egress.revision,
            next: Arc::new(next),
            batch,
            proofs,
            bindings,
        })))
    }

    pub(super) async fn accept_frame(&mut self, frame: Frame) {
        self.report_collection(&frame);
        match self.prepare_frame(frame) {
            Ok(Some(prepared)) => self.persist_history(prepared).await,
            Ok(None) => {}
            Err(error) => {
                // Do not sample again with advanced clocks or wrapped counters.
                self.journal = Journal::Blocked;
                self.history_error(&error);
            }
        }
    }

    /// Keep the update gate through publication. Cancelling Runner::run drops
    /// the sole producer, but does not cancel this admitted blocking operation.
    async fn persist_history(&mut self, prepared: Arc<Prepared>) {
        let delayed = matches!(self.journal, Journal::Pending(_));
        let shared = self.shared.clone();
        let work = prepared.clone();
        let result = self
            .policy
            .store_write(move |gate| {
                if work.bindings.is_empty() {
                    history::record(gate, &work.batch)?;
                } else {
                    history::record_guarded(gate, &work.batch, &work.proofs, &work.bindings)?;
                }
                let next = if delayed {
                    work.delayed(&shared)?
                } else {
                    work.next.clone()
                };
                shared.publish(next)
            })
            .await;
        match result {
            Ok(()) => {
                self.journal = Journal::Ready;
                self.history_resumed();
            }
            Err(error) => {
                // Guard denial precedes writes. Other errors can include a
                // lost commit reply, so confirm this exact batch next tick.
                let denied = error
                    .get_ref()
                    .and_then(|cause| cause.downcast_ref::<history::Error>())
                    == Some(&history::Error::Denied);
                self.journal = if denied {
                    Journal::Ready
                } else {
                    Journal::Pending(prepared)
                };
                self.history_error(&error);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manage::alerts::tests::{Fixture, fact, frame};

    #[tokio::test]
    async fn a_committed_lost_answer_is_confirmed_once_and_restart_is_not_recovery()
    -> io::Result<()> {
        let fixture = Fixture::new()?;
        let (handle, mut runner) = fixture.runner(false, false)?;
        assert!(!runner.history_before_collect().await);
        let mut observation = fact(1, Outcome::Failure("egress_failed"));
        observation.key.origin = runner.node_id.clone();
        let prepared = runner
            .prepare_frame(frame(vec![observation]))?
            .expect("one event");
        let submitted = prepared.clone();
        runner
            .policy
            .store_write(move |gate| history::record(gate, &submitted.batch))
            .await?;
        assert_eq!(
            handle
                .page(Filter::Active, None, 16)
                .expect("before publication")
                .active_count,
            0
        );
        runner.journal = Journal::Pending(prepared);
        assert!(runner.history_before_collect().await);
        let db = rusqlite::Connection::open(fixture.directory().join("management.sqlite3"))
            .map_err(io::Error::other)?;
        let (_, events) = history::notification_page(
            &db,
            &runner.node_id,
            crate::access::revision::Sequence::ZERO,
        )?;
        assert_eq!(events.len(), 1);
        let last = events[0].sequence;
        assert_eq!(last, Revision::INITIAL);
        let confirmed = handle
            .page(Filter::Active, None, 16)
            .expect("exact confirmation");
        assert_eq!(confirmed.active_count, 1);
        assert!(!confirmed.items[0].evidence_fresh);
        let (new_handle, mut restarted) = fixture.runner(false, false)?;
        assert!(!restarted.history_before_collect().await);
        let current = new_handle.page(Filter::Active, None, 16).expect("new boot");
        assert_eq!(current.active_count, 0);
        assert!(current.observed_at_unix_ms.is_none());
        let (_, events) = history::notification_page(&db, &restarted.node_id, last.into())?;
        let event = &events[0];
        assert_eq!(event.kind, history::EventKind::Unmonitored);
        assert_eq!(
            event.ended_reason,
            Some(history::EndReason::MonitorRestarted)
        );
        assert_ne!(event.boot_id, restarted.shared.boot_id);
        history::validate_snapshot(&db, &restarted.node_id)?;
        db.execute(
            "UPDATE alert_episodes SET payload=json_set(payload, '$.last_transition_sequence', 1)",
            [],
        )
        .map_err(io::Error::other)?;
        assert!(history::validate_snapshot(&db, &restarted.node_id).is_err());
        Ok(())
    }
}
