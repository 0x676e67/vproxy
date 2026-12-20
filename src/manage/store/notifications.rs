//! Single bounded webhook destination and durable request. Secrets
//! inherit the management database's private permissions and backup boundary.
//! No database transaction or per-operation writer permit is held during HTTP.

use std::{io, path::Path};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_with::{TryFromInto, serde_as};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::{UpdateGuard, invalid_data, read_node, sqlite_error};
use crate::access::revision::{Counter, Sequence};
use crate::manage::{
    AdminId, DeliveryId, NodeId, WebhookId,
    notifications::{
        self, Change, DeliveryView, Destination, Envelope, Event, Outcome, Pending, Retry, View,
    },
};

const MAX_STATE: usize = 48 * 1024;

/// Configuration receipts bind an exact request and administrator. Only the
/// latest receipt is retained; a later revision cannot prove an older outcome.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    id: WebhookId,
    actor: AdminId,
    digest: [u8; 32],
}

/// Canonical singleton snapshot: one configuration generation, its current
/// delivery cursor and at most one immutable pending body. Publication is one
/// FULL-durability SQLite transaction; no unbounded notification queue is kept.
#[serde_as]
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    #[serde_as(as = "TryFromInto<u64>")]
    revision: Sequence,
    enabled: bool,
    automatic_retry: bool,
    destination: Destination,
    receipt: Option<Receipt>,
    #[serde_as(as = "TryFromInto<u64>")]
    cursor: Sequence,
    #[serde_as(as = "TryFromInto<u64>")]
    skipped: Sequence,
    accepted: Option<DeliveryId>,
    discarded: Option<DeliveryId>,
    pending: Option<Pending>,
}

/// Sanitized failures only; transport URLs, tokens, SQL and paths are excluded.
#[derive(Clone, Copy, Debug, thiserror::Error)]
pub(in crate::manage) enum Error {
    #[error("invalid webhook input")]
    Invalid,
    #[error("webhook state changed")]
    Conflict,
    #[error("webhook administrator denied")]
    Denied,
}
impl Error {
    pub(in crate::manage) fn error(self) -> io::Error {
        io::Error::new(
            match self {
                Self::Invalid => io::ErrorKind::InvalidInput,
                Self::Conflict => io::ErrorKind::AlreadyExists,
                Self::Denied => io::ErrorKind::PermissionDenied,
            },
            self,
        )
    }
}

pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection.execute_batch("CREATE TABLE webhook_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1), payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 49152)) STRICT;")
        .map_err(|e| sqlite_error("cannot create webhook state", e))?;
    connection
        .execute(
            "INSERT INTO webhook_state VALUES(1,?1)",
            [encode(&State::default())?.as_slice()],
        )
        .map_err(|e| sqlite_error("cannot initialize webhook state", e))?;
    Ok(())
}

fn corrupt() -> io::Error {
    invalid_data("webhook state is malformed")
}
fn encode<T: Serialize>(value: &T) -> io::Result<Zeroizing<Vec<u8>>> {
    let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(|_| corrupt())?);
    if bytes.is_empty() || bytes.len() > MAX_STATE {
        return Err(corrupt());
    }
    Ok(bytes)
}

fn load(connection: &Connection) -> io::Result<State> {
    let bytes = Zeroizing::new(
        connection
            .query_row(
                "SELECT payload FROM webhook_state WHERE singleton=1 AND (SELECT count(*) FROM webhook_state)=1",
                [],
                |r| match r.get_ref(0)? {
                    rusqlite::types::ValueRef::Blob(v) if !v.is_empty() && v.len() <= MAX_STATE => {
                        Ok(v.to_vec())
                    }
                    _ => Err(rusqlite::Error::InvalidQuery),
                },
            )
            .map_err(|e| sqlite_error("cannot read webhook state", e))?,
    );
    let state: State = serde_json::from_slice(&bytes).map_err(|_| corrupt())?;
    if *encode(&state)? != *bytes {
        return Err(corrupt());
    }
    validate(&state)?;
    if let Some(p) = &state.pending {
        let node: NodeId = connection
            .query_row(
                "SELECT node_id FROM node_identity WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| sqlite_error("cannot bind webhook observer", e))?;
        if p.envelope.observer_node_id != node {
            return Err(corrupt());
        }
    }
    Ok(state)
}

fn validate(s: &State) -> io::Result<()> {
    if s.revision == Sequence::ZERO
        && (s.enabled
            || s.automatic_retry
            || !s.destination.url.is_empty()
            || s.cursor != Sequence::ZERO
            || s.skipped != Sequence::ZERO
            || s.accepted.is_some()
            || s.discarded.is_some()
            || s.pending.is_some())
    {
        return Err(corrupt());
    }
    if s.skipped > s.cursor
        || !s.destination.valid_for(s.enabled)
        || (s.revision == Sequence::ZERO) != s.receipt.is_none()
    {
        return Err(corrupt());
    }
    if let Some(p) = &s.pending {
        let e = &p.envelope;
        let after = e.after_sequence;
        let through = Sequence::from(e.through_sequence);
        let trimmed = e.history_trimmed_through;
        if !s.enabled
            || e.version != notifications::ENVELOPE_VERSION
            || after != s.cursor
            || through <= after
            || trimmed > through
            || e.events.len() > notifications::MAX_EVENTS
            || serde_json::to_vec(e).map_err(|_| corrupt())?.len() > notifications::MAX_BODY
            || p.attempts == 0
            || p.http_status
                .is_some_and(|code| !(100..=599).contains(&code))
            || match p.outcome {
                Outcome::Rejected | Outcome::Deferred => {
                    p.http_status.is_none_or(|code| (200..=299).contains(&code))
                }
                _ => p.http_status.is_some(),
            }
        {
            return Err(corrupt());
        }
        let mut previous = after.max(trimmed);
        for item in &e.events {
            let sequence = Sequence::from(item.sequence);
            if sequence != previous.next().map_err(|_| corrupt())?
                || item.episode_id > item.sequence
                || item.code.is_empty()
                || item.code.len() > 96
                || !item
                    .code
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_')
            {
                return Err(corrupt());
            }
            previous = sequence;
        }
        if previous != through {
            return Err(corrupt());
        }
    }
    Ok(())
}

fn save(connection: &Connection, state: &State) -> io::Result<()> {
    validate(state)?;
    let bytes = encode(state)?;
    let written = connection
        .execute(
            "UPDATE webhook_state SET payload=?1 WHERE singleton=1",
            [bytes.as_slice()],
        )
        .map_err(|e| sqlite_error("cannot write webhook state", e))?;
    // A malformed schema/trigger must not produce an HTTP permit without the
    // exact durable attempt marker. Read back before the enclosing commit.
    let matches: bool = connection
        .query_row(
            "SELECT payload=?1 FROM webhook_state WHERE singleton=1",
            [bytes.as_slice()],
            |row| row.get(0),
        )
        .map_err(|error| sqlite_error("cannot confirm webhook state", error))?;
    if written != 1 || !matches {
        return Err(corrupt());
    }
    Ok(())
}

/// A revision of zero means that the destination has never been configured.
pub(super) fn validate_schema(connection: &Connection) -> io::Result<u64> {
    Ok(load(connection)?.revision.get())
}

fn administrator(connection: &Connection, actor: &AdminId) -> io::Result<()> {
    super::control::check_administrator(connection, actor).map_err(|error| {
        if error.kind() == io::ErrorKind::PermissionDenied {
            Error::Denied.error()
        } else {
            error
        }
    })
}

fn view(node: NodeId, s: &State) -> View {
    View {
        node_id: node,
        revision: s.revision,
        enabled: s.enabled,
        automatic_retry: s.automatic_retry,
        configured: !s.destination.url.is_empty(),
        has_bearer: !s.destination.bearer.is_empty(),
        operation_id: s.receipt.as_ref().map(|r| r.id.clone()),
        cursor: s.cursor,
        skipped_through: s.skipped,
        last_accepted_delivery_id: s.accepted.clone(),
        discarded_delivery_id: s.discarded.clone(),
        pending: s.pending.as_ref().map(|p| DeliveryView {
            id: p.envelope.delivery_id.clone(),
            attempts: p.attempts,
            outcome: p.outcome,
            http_status: p.http_status,
            after_sequence: p.envelope.after_sequence,
            through_sequence: p.envelope.through_sequence,
            history_trimmed_through: p.envelope.history_trimmed_through,
            event_count: p.envelope.events.len(),
            automatic_retry_eligible: eligible(s, p),
        }),
    }
}

pub(in crate::manage) fn status(directory: &Path, actor: &AdminId) -> io::Result<View> {
    super::read_snapshot(directory, |tx| {
        let node = read_node(tx)?.node_id;
        administrator(tx, actor)?;
        Ok(view(node, &load(tx)?))
    })
}

/// CAS writes never perform DNS or HTTP. Changing configuration skips existing
/// history; discarding an in-flight request requires explicit acknowledgement.
/// The last exact receipt supports read-after-unknown without repeating secrets.
pub(in crate::manage) fn change(
    gate: &UpdateGuard,
    actor: &AdminId,
    input: &Change,
) -> io::Result<View> {
    let digest = validate_change(input)?;
    gate.transaction(|tx| {
        let node = read_node(tx)?.node_id;
        administrator(tx, actor)?;
        let mut state = load(tx)?;
        if node != input.expected_node_id {
            return Err(Error::Conflict.error());
        }
        if let Some(receipt) = &state.receipt
            && receipt.id == input.operation_id
        {
            return if &receipt.actor == actor && receipt.digest == digest {
                Ok(view(node, &state))
            } else {
                Err(Error::Conflict.error())
            };
        }
        if state.revision != input.expected_revision
            || state.pending.is_some() && !input.discard_pending
        {
            return Err(Error::Conflict.error());
        }
        if let Some(url) = &input.url {
            state.destination.url.zeroize();
            state.destination.url = url.clone();
        }
        if let Some(bearer) = &input.bearer {
            state.destination.bearer.zeroize();
            state.destination.bearer = bearer.clone();
        }
        if input.clear_bearer {
            state.destination.bearer.zeroize();
        }
        if input.clear_destination {
            state.destination = Destination::default();
        }
        if !state.destination.valid_for(input.enabled) {
            return Err(Error::Invalid.error());
        }
        let last = super::alerts::history::notification_watermark(tx)?;
        if last < state.cursor {
            return Err(corrupt());
        }
        state.revision = state.revision.next().map_err(|_| Error::Conflict.error())?;
        state.enabled = input.enabled;
        state.automatic_retry = input.automatic_retry;
        state.cursor = last;
        state.skipped = last;
        if let Some(p) = state.pending.take() {
            state.discarded = Some(p.envelope.delivery_id);
        }
        state.receipt = Some(Receipt {
            id: input.operation_id.clone(),
            actor: actor.clone(),
            digest,
        });
        save(tx, &state)?;
        Ok(view(node, &state))
    })
}

fn validate_change(input: &Change) -> io::Result<[u8; 32]> {
    if input.bearer.is_some() && input.clear_bearer
        || input.url.as_ref().is_some_and(|v| v.is_empty())
        || input.bearer.as_ref().is_some_and(|v| v.is_empty())
        || input.clear_destination
            && (input.enabled
                || input.url.is_some()
                || input.bearer.is_some()
                || input.clear_bearer)
    {
        return Err(Error::Invalid.error());
    }
    Ok(Sha256::digest(encode(input)?.as_slice()).into())
}

/// Permit one retry for the exact pending delivery and attempt count.
pub(in crate::manage) fn retry(
    gate: &UpdateGuard,
    actor: &AdminId,
    input: &Retry,
) -> io::Result<View> {
    gate.transaction(|tx| {
        let node = read_node(tx)?.node_id;
        administrator(tx, actor)?;
        let mut s = load(tx)?;
        if input.expected_node_id != node || Sequence::from(input.expected_revision) != s.revision {
            return Err(Error::Conflict.error());
        }
        let pending = s.pending.as_mut().ok_or_else(|| Error::Conflict.error())?;
        if pending.envelope.delivery_id != input.delivery_id
            || pending.attempts != input.expected_attempts
            || pending.attempts == u32::MAX
            || !matches!(
                pending.outcome,
                Outcome::Unknown
                    | Outcome::Rejected
                    | Outcome::Deferred
                    | Outcome::DestinationBlocked
            )
        {
            return Err(Error::Conflict.error());
        }
        pending.outcome = Outcome::Ready;
        pending.http_status = None;
        save(tx, &s)?;
        Ok(view(node, &s))
    })
}

/// Owned attempt, emitted only after its Sending marker commits and any Source
/// witness confirms. Persistence failure or ambiguity grants no HTTP request.
pub(in crate::manage) struct Attempt {
    pub(in crate::manage) destination: Destination,
    pub(in crate::manage) body: Vec<u8>,
    pub(in crate::manage) id: DeliveryId,
    revision: Sequence,
    attempt: u32,
}

/// Only this persisted attempt/configuration generation can receive the
/// worker's elapsed-delay permission. A configuration change invalidates it.
#[derive(Clone, Eq, PartialEq)]
pub(in crate::manage) struct RetryFence {
    revision: Sequence,
    id: DeliveryId,
    attempt: u32,
}
impl RetryFence {
    pub(in crate::manage) fn delay(&self) -> std::time::Duration {
        std::time::Duration::from_secs(30 * (1_u64 << self.attempt.saturating_sub(1).min(4)))
    }
}
pub(in crate::manage) enum Work {
    Send(Attempt),
    Wait(RetryFence),
}

fn eligible(s: &State, p: &Pending) -> bool {
    s.enabled
        && s.automatic_retry
        && p.attempts < 6
        && (p.outcome == Outcome::Unknown
            || p.outcome == Outcome::Rejected
                && p.http_status
                    .is_some_and(|v| v == 408 || v == 429 || (500..=599).contains(&v)))
}

/// Return work only after the sending marker and request body are committed.
pub(in crate::manage) fn prepare(
    gate: &UpdateGuard,
    permission: Option<&RetryFence>,
) -> io::Result<Option<Work>> {
    gate.transaction(|tx| {
        let node = read_node(tx)?.node_id;
        let mut s = load(tx)?;
        if !s.enabled {
            return Ok(None);
        }
        if let Some(p) = s.pending.as_mut() {
            if p.outcome == Outcome::Sending {
                // The prior send may have reached its destination. A fresh attempt
                // needs a retry decision even when the original waiter was cancelled.
                p.outcome = Outcome::Unknown;
                save(tx, &s)?;
                return Ok(None);
            }
        } else {
            let (trimmed, events) = super::alerts::history::notification_page(tx, &node, s.cursor)?;
            let Some(through) = events.last().map(|event| event.sequence) else {
                return Ok(None);
            };
            s.pending = Some(Pending {
                attempts: 0,
                outcome: Outcome::Ready,
                http_status: None,
                envelope: Envelope {
                    version: notifications::ENVELOPE_VERSION,
                    delivery_id: DeliveryId::random()?,
                    observer_node_id: node,
                    after_sequence: s.cursor,
                    through_sequence: through,
                    history_trimmed_through: trimmed,
                    events: events
                        .into_iter()
                        .map(|e| Event {
                            sequence: e.sequence,
                            episode_id: e.episode_id,
                            origin_node_id: e.observation.origin_node_id,
                            kind: e.observation.kind,
                            transition: e.kind,
                            code: e.observation.code,
                            resource_id: e.observation.resource_id,
                            target: e.observation.target,
                            observed_at_unix_ms: e.observed_at_unix_ms.map(Counter),
                        })
                        .collect(),
                },
            });
        }
        if let Some(p) = &s.pending
            && p.outcome != Outcome::Ready
        {
            if !eligible(&s, p) {
                return Ok(None);
            }
            let fence = RetryFence {
                revision: s.revision,
                id: p.envelope.delivery_id.clone(),
                attempt: p.attempts,
            };
            if permission != Some(&fence) {
                return Ok(Some(Work::Wait(fence)));
            }
        }
        let p = s.pending.as_mut().ok_or_else(corrupt)?;
        p.attempts = p.attempts.checked_add(1).ok_or_else(corrupt)?;
        p.outcome = Outcome::Sending;
        p.http_status = None;
        let id = p.envelope.delivery_id.clone();
        let attempt = p.attempts;
        let body = serde_json::to_vec(&p.envelope).map_err(|_| corrupt())?;
        if body.len() > notifications::MAX_BODY {
            return Err(corrupt());
        }
        save(tx, &s)?;
        Ok(Some(Work::Send(Attempt {
            destination: s.destination,
            body,
            id,
            revision: s.revision,
            attempt,
        })))
    })
}

/// A response only advances this exact pending generation. Late acknowledgements
/// cannot mark a replacement destination or another attempt accepted.
pub(in crate::manage) fn finish(
    gate: &UpdateGuard,
    attempt: &Attempt,
    result: (Outcome, Option<u16>),
) -> io::Result<()> {
    validate_result(result)?;
    gate.transaction(|tx| {
        let mut s = load(tx)?;
        if s.revision != attempt.revision
            || s.pending.as_ref().is_none_or(|p| {
                p.envelope.delivery_id != attempt.id
                    || p.attempts != attempt.attempt
                    || p.outcome != Outcome::Sending
            })
        {
            return Ok(());
        }
        if result.0 == Outcome::Accepted {
            let pending = s.pending.take().ok_or_else(corrupt)?;
            s.cursor = pending.envelope.through_sequence.into();
            s.accepted = Some(pending.envelope.delivery_id);
        } else {
            let pending = s.pending.as_mut().ok_or_else(corrupt)?;
            pending.outcome = result.0;
            pending.http_status = result.1;
        }
        save(tx, &s)
    })
}

fn validate_result(result: (Outcome, Option<u16>)) -> io::Result<()> {
    let valid = match result {
        (Outcome::Accepted, Some(200..=299)) => true,
        (Outcome::Rejected | Outcome::Deferred, Some(code)) => {
            (100..=599).contains(&code) && !(200..=299).contains(&code)
        }
        (Outcome::Unknown | Outcome::DestinationBlocked, None) => true,
        _ => false,
    };
    if !valid {
        return Err(Error::Invalid.error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manage::{
        alerts::Kind,
        store::{self, alerts::history, update_lock},
    };

    struct Fixture {
        node: store::TestNode,
        boot: crate::manage::AlertBootId,
    }

    impl Fixture {
        fn change(&self, input: &Change) -> io::Result<View> {
            change(
                &update_lock(&self.node.directory)?,
                &self.node.administrator,
                input,
            )
        }
        fn input(&self) -> io::Result<Change> {
            Ok(Change {
                expected_node_id: self.node.id.clone(),
                expected_revision: Sequence::ZERO,
                operation_id: WebhookId::random()?,
                enabled: true,
                automatic_retry: false,
                url: Some("https://hooks.example/secret-path?key=private-query".into()),
                bearer: Some("fake-test-token".into()),
                clear_bearer: false,
                clear_destination: false,
                discard_pending: false,
            })
        }
        fn event(&self, sequence: u64) -> io::Result<()> {
            let gate = update_lock(&self.node.directory)?;
            history::start(&gate, &self.boot)?;
            history::record(
                &gate,
                &history::Batch {
                    boot_id: self.boot.clone(),
                    sequence,
                    transitions: vec![history::Transition {
                        kind: history::TransitionKind::Opened,
                        observation: history::Observation {
                            incident_id: std::num::NonZeroU64::new(sequence).unwrap(),
                            kind: Kind::HealthCatalog,
                            origin_node_id: self.node.id.clone(),
                            resource_id: None,
                            slot: "catalog".into(),
                            check: None,
                            target: None,
                            code: "health_catalog_unavailable".into(),
                            first_observed_at_unix_ms: Some(1),
                            last_observed_at_unix_ms: Some(1),
                            evidence_sequence: None,
                        },
                        observed_at_unix_ms: Some(1),
                    }],
                },
            )?;
            Ok(())
        }
        fn prepare(&self) -> io::Result<Option<Attempt>> {
            match prepare(&update_lock(&self.node.directory)?, None)? {
                Some(Work::Send(attempt)) => Ok(Some(attempt)),
                None => Ok(None),
                Some(Work::Wait(_)) => Err(corrupt()),
            }
        }
        fn finish(&self, a: &Attempt, result: (Outcome, Option<u16>)) -> io::Result<()> {
            finish(&update_lock(&self.node.directory)?, a, result)
        }
        fn status(&self) -> io::Result<View> {
            status(&self.node.directory, &self.node.administrator)
        }
    }

    #[test]
    fn interrupted_attempt_requires_explicit_exact_retry_and_keeps_body() -> io::Result<()> {
        let f = Fixture {
            node: store::TestNode::new()?,
            boot: crate::manage::AlertBootId::random()?,
        };
        let mut missing_url = f.input()?;
        missing_url.enabled = false;
        missing_url.url = None;
        assert_eq!(
            f.change(&missing_url).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
        f.change(&f.input()?)?;
        f.event(1)?;
        let first = f.prepare()?.ok_or_else(corrupt)?;
        assert_eq!(
            f.status()?.pending.ok_or_else(corrupt)?.outcome,
            Outcome::Sending
        );
        // A lost response/crash marker is not permission for automatic replay.
        assert!(f.prepare()?.is_none());
        assert_eq!(
            f.status()?.pending.ok_or_else(corrupt)?.outcome,
            Outcome::Unknown
        );
        assert!(f.prepare()?.is_none());
        let mut input = Retry {
            expected_node_id: f.node.id.clone(),
            expected_revision: crate::access::Revision::INITIAL,
            delivery_id: first.id.clone(),
            expected_attempts: 2,
        };
        assert!(
            retry(
                &update_lock(&f.node.directory)?,
                &f.node.administrator,
                &input
            )
            .is_err()
        );
        input.expected_attempts = 1;
        retry(
            &update_lock(&f.node.directory)?,
            &f.node.administrator,
            &input,
        )?;
        assert!(
            retry(
                &update_lock(&f.node.directory)?,
                &f.node.administrator,
                &input
            )
            .is_err()
        );
        let second = f.prepare()?.ok_or_else(corrupt)?;
        assert_eq!(first.body, second.body);
        assert_eq!(first.id, second.id);
        assert_eq!(second.attempt, 2);
        // An old result cannot acknowledge the replacement attempt.
        f.finish(&first, (Outcome::Accepted, Some(204)))?;
        assert_eq!(f.status()?.cursor, Sequence::ZERO);
        f.finish(&second, (Outcome::Accepted, Some(204)))?;
        let view = f.status()?;
        assert_eq!(view.cursor.get(), 1);
        assert_eq!(view.last_accepted_delivery_id.as_ref(), Some(&second.id));
        assert!(view.pending.is_none());
        assert!(f.prepare()?.is_none());
        Ok(())
    }
}
