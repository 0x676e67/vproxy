//! Durable last-good node-only traffic imports. A bounded typed full snapshot
//! replaces one row, never adds an already observed absolute value again.

mod codec;

use crate::access::{Revision, revision::Sequence};
use crate::manage::{MeterId, NodeId};
use rusqlite::{Connection, params};
use std::{io, path::Path};

use super::{
    Overview, RemoteAuthorization, UpdateGuard, control, invalid_data, sqlite_error,
    traffic::{self, BucketPage, BucketRequest, MAX_TIME, NodeSnapshot, Scope, Totals},
};

const MAX_BYTES: usize = 64 * 1024;
pub(in crate::manage) const FRESH_MILLIS: u64 = 90_000;

/// Cache provenance is separate from the child's cumulative data; neither a
/// recent HTTP success nor an enabled local target proves its proxy is active.
pub(in crate::manage) struct Source {
    pub(in crate::manage) target_revision: Option<Revision>,
    pub(in crate::manage) last_success_at: Option<u64>,
    pub(in crate::manage) error: Option<Failure>,
    pub(in crate::manage) authorization_revision: Option<Revision>,
    /// Only an authorized same-transaction continuity conflict may set this.
    /// Transport/decode failures cannot quarantine a previously trusted source.
    pub(in crate::manage) quarantined: bool,
}

pub(in crate::manage) struct Cached {
    pub(in crate::manage) source: Source,
    pub(in crate::manage) snapshot: Option<NodeSnapshot>,
}

/// Current local registration and cache facts from one readonly transaction.
pub(in crate::manage) struct BrowserRead {
    pub(in crate::manage) cache: Cached,
    pub(in crate::manage) target: super::targets::Target,
    pub(in crate::manage) peer_active: bool,
    pub(in crate::manage) authorization_revision: Revision,
}

/// Allowlisted diagnostics only; arbitrary remote responses never enter SQL.
#[derive(Clone, Copy, PartialEq, Eq, serde_with::DeserializeFromStr)]
pub(in crate::manage) enum Failure {
    Unavailable,
    Unsupported,
    NotAuthorized,
    Continuity,
}
impl Failure {
    pub(in crate::manage) const fn code(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Unsupported => "unsupported",
            Self::NotAuthorized => "not_authorized",
            Self::Continuity => "continuity_error",
        }
    }
}

impl std::str::FromStr for Failure {
    type Err = io::Error;

    fn from_str(value: &str) -> io::Result<Self> {
        match value {
            "unavailable" => Ok(Self::Unavailable),
            "unsupported" => Ok(Self::Unsupported),
            "not_authorized" => Ok(Self::NotAuthorized),
            "continuity_error" => Ok(Self::Continuity),
            _ => Err(invalid_data("invalid remote traffic failure")),
        }
    }
}

/// One snapshot per registered peer. The alert collector reads epoch and
/// cursor without decoding up to 128 full histories on each observation.
pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection.execute_batch("CREATE TABLE remote_traffic_sources(
      peer_id TEXT PRIMARY KEY NOT NULL REFERENCES managed_targets(peer_id) ON DELETE RESTRICT,
      target_revision INTEGER NOT NULL CHECK(target_revision>=1),
      meter_epoch TEXT CHECK(meter_epoch IS NULL OR length(meter_epoch)=22),
      cursor INTEGER CHECK(cursor>=0),
      snapshot BLOB CHECK(snapshot IS NULL OR length(snapshot) BETWEEN 1 AND 65536),
      last_success_at INTEGER CHECK(last_success_at>=0),
      error TEXT CHECK(error IN('unavailable','unsupported','not_authorized','continuity_error')),
      authorization_revision INTEGER CHECK(authorization_revision>=1),
      quarantined INTEGER NOT NULL DEFAULT 0 CHECK(quarantined IN(0,1)),
      CHECK(quarantined=0 OR snapshot IS NOT NULL),
      CHECK((snapshot IS NULL AND meter_epoch IS NULL AND cursor IS NULL AND last_success_at IS NULL AND authorization_revision IS NULL)
        OR(snapshot IS NOT NULL AND meter_epoch IS NOT NULL AND cursor IS NOT NULL AND authorization_revision IS NOT NULL))
    ) STRICT;").map_err(|error|sqlite_error("cannot create remote traffic cache",error))
}

pub(in crate::manage) use codec::validate as validate_snapshot;

/// The read and the exact certificate, revision, SAN and owner checks share
/// one SQLite snapshot and its already validated schema and node identity.
fn export<T>(
    directory: &Path,
    authorization: &RemoteAuthorization,
    read: impl FnOnce(&Connection, Overview) -> io::Result<T>,
) -> io::Result<T> {
    super::read_snapshot(directory, |connection| {
        let (overview, _) = control::authorize_in(connection, authorization)?;
        read(connection, overview)
    })
}

pub(in crate::manage) fn export_snapshot(
    directory: &Path,
    authorization: &RemoteAuthorization,
) -> io::Result<NodeSnapshot> {
    export(directory, authorization, traffic::node_snapshot_in)
}

pub(in crate::manage) fn export_totals(
    directory: &Path,
    authorization: &RemoteAuthorization,
    scope: &Scope,
) -> io::Result<Totals> {
    export(directory, authorization, |connection, overview| {
        traffic::totals_in(connection, overview, scope)
    })
}

pub(in crate::manage) fn export_buckets(
    directory: &Path,
    authorization: &RemoteAuthorization,
    request: &BucketRequest,
) -> io::Result<BucketPage> {
    export(directory, authorization, |connection, overview| {
        traffic::buckets_in(connection, overview, request)
    })
}

/// Accept a TLS-proven full snapshot only after rechecking source DER/revision
/// and local target generation in this Immediate FULL transaction. Unknown
/// epochs, lower cursors/quantities and same-cursor conflicts preserve lastgood.
/// The caller retains its owned update gate through cancellation/commit.
pub(in crate::manage) fn import(
    gate: &UpdateGuard,
    authorization: &RemoteAuthorization,
    target_revision: Revision,
    snapshot: NodeSnapshot,
    observed_at: Option<u64>,
) -> io::Result<()> {
    if observed_at.is_some_and(|time| time > MAX_TIME) {
        return Err(invalid_data(
            "remote traffic observation time exceeds its wire range",
        ));
    }
    let encoded = codec::encode(&snapshot)?;
    let imported = gate.transaction(|transaction| {
        super::targets::authorized_in(
            transaction,
            &authorization.node_id,
            None,
            Some(target_revision),
        )?;
        if !authorization.is_current(transaction)? {
            return Err(denied());
        }
        if snapshot.status.node_id != authorization.node_id {
            return Err(invalid_data(
                "remote traffic identity differs from verified peer",
            ));
        }
        let previous = read_in(transaction, &authorization.node_id)?;
        if previous.source.quarantined {
            return Err(invalid_data("remote traffic source is quarantined"));
        }
        if let Some(previous) = previous.snapshot
            && codec::check_progress(&previous, &snapshot).is_err()
        {
            // Returning Err before COMMIT would roll the quarantine back. Only
            // this already-authorized path can set it; future high cursors or
            // failed network diagnostics must not silently recover continuity.
            transaction.execute(
                "UPDATE remote_traffic_sources SET quarantined=1,error='continuity_error' WHERE peer_id=?1",
                [&authorization.node_id],
            ).map_err(sql_error)?;
            return Ok(false);
        }
        transaction.execute(
            "INSERT INTO remote_traffic_sources(peer_id,target_revision,meter_epoch,cursor,
                 snapshot,last_success_at,error,authorization_revision)
             VALUES(?1,?2,?3,?4,?5,?6,NULL,?7)
             ON CONFLICT(peer_id) DO UPDATE SET
                 target_revision=excluded.target_revision,meter_epoch=excluded.meter_epoch,
                 cursor=excluded.cursor,snapshot=excluded.snapshot,last_success_at=excluded.last_success_at,
                 error=NULL,authorization_revision=excluded.authorization_revision
             WHERE NOT (target_revision IS excluded.target_revision AND meter_epoch IS excluded.meter_epoch
                 AND cursor IS excluded.cursor AND snapshot IS excluded.snapshot
                 AND last_success_at IS excluded.last_success_at AND error IS NULL
                 AND authorization_revision IS excluded.authorization_revision)",
            params![
                authorization.node_id,
                target_revision,
                snapshot.status.meter_epoch,
                snapshot.status.cursor,
                encoded,
                observed_at,
                authorization.authorization_revision
            ],
        ).map_err(sql_error)?;
        Ok(true)
    })?;
    if !imported {
        return Err(invalid_data("remote traffic continuity conflict persisted"));
    }
    Ok(())
}

/// A failed contact changes diagnostic metadata only. Old snapshot/epoch/cursor
/// remain intact; no network failure can reset data or consume unlimited rows.
pub(in crate::manage) fn failed(
    gate: &UpdateGuard,
    peer: &NodeId,
    target_revision: Revision,
    failure: Failure,
) -> io::Result<()> {
    gate.transaction(|transaction| {
        super::targets::authorized_in(transaction, peer, None, Some(target_revision))?;
        transaction
            .execute(
                "INSERT INTO remote_traffic_sources(peer_id,target_revision,error)
             VALUES(?1,?2,?3)
             ON CONFLICT(peer_id) DO UPDATE SET error=excluded.error
             WHERE quarantined=0 AND error IS NOT excluded.error",
                params![peer, target_revision, failure.code()],
            )
            .map_err(sql_error)?;
        Ok(())
    })
}

fn read_in(connection: &Connection, peer: &NodeId) -> io::Result<Cached> {
    let mut statement = connection
        .prepare(
            "SELECT target_revision,meter_epoch,cursor,snapshot,last_success_at,error,
                authorization_revision,quarantined
         FROM remote_traffic_sources WHERE peer_id=?1",
        )
        .map_err(sql_error)?;
    let mut rows = statement.query([peer]).map_err(sql_error)?;
    let Some(row) = rows.next().map_err(sql_error)? else {
        return Ok(Cached {
            source: Source {
                target_revision: None,
                last_success_at: None,
                error: None,
                authorization_revision: None,
                quarantined: false,
            },
            snapshot: None,
        });
    };
    let target_revision: Revision = row.get(0).map_err(sql_error)?;
    let epoch: Option<MeterId> = row.get(1).map_err(sql_error)?;
    let cursor: Option<Sequence> = row.get(2).map_err(sql_error)?;
    let snapshot = row
        .get_ref(3)
        .map_err(sql_error)?
        .as_blob_or_null()
        .map_err(|_| invalid_data("invalid remote traffic snapshot type"))?
        .map(codec::decode)
        .transpose()?;
    let last_success_at: Option<u64> = row.get(4).map_err(sql_error)?;
    let error = row
        .get::<_, Option<String>>(5)
        .map_err(sql_error)?
        .as_deref()
        .map(str::parse)
        .transpose()?;
    let authorization_revision: Option<Revision> = row.get(6).map_err(sql_error)?;
    let quarantined = super::read_bool(row, 7).map_err(sql_error)?;
    let status = snapshot.as_ref().map(|snapshot| &snapshot.status);
    if status.is_some_and(|status| &status.node_id != peer)
        || status.map(|status| &status.meter_epoch) != epoch.as_ref()
        || status.map(|status| status.cursor) != cursor
        || status.is_none() && last_success_at.is_some()
        || status.is_some() != authorization_revision.is_some()
        || last_success_at.is_some_and(|time| time > MAX_TIME)
        || quarantined && (status.is_none() || error != Some(Failure::Continuity))
    {
        return Err(invalid_data("remote traffic cache provenance is malformed"));
    }
    Ok(Cached {
        source: Source {
            target_revision: Some(target_revision),
            last_success_at,
            error,
            authorization_revision,
            quarantined,
        },
        snapshot,
    })
}

/// A source cannot stay 'ready' merely because its target generation did not
/// change while local peer permission/certificate revision was revoked.
pub(in crate::manage) fn browser_read(directory: &Path, peer: &NodeId) -> io::Result<BrowserRead> {
    super::read_snapshot(directory, |transaction| {
        let target = super::targets::get_in(transaction, peer)?;
        let (peer_active, authorization_revision) = transaction
            .query_row(
                "SELECT active,authorization_revision FROM peers WHERE node_id=?1",
                [peer],
                |row| Ok((super::read_bool(row, 0)?, row.get(1)?)),
            )
            .map_err(sql_error)?;
        Ok(BrowserRead {
            cache: read_in(transaction, peer)?,
            target,
            peer_active,
            authorization_revision,
        })
    })
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "remote traffic source is no longer authorized",
    )
}
fn sql_error(error: rusqlite::Error) -> io::Error {
    sqlite_error("cannot access remote traffic cache", error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manage::RunId;
    use crate::{
        manage::store::{
            self,
            traffic::{Resolution, Status, Window},
        },
        traffic::Snapshot,
    };
    struct Fixture {
        node: store::TestNode,
        peer: RemoteAuthorization,
        epoch: MeterId,
        run: RunId,
    }

    impl Fixture {
        fn new() -> io::Result<Self> {
            let node = store::TestNode::new()?;
            let peer = node.enroll("source.example")?;
            store::targets::configure(
                &node.directory,
                &node.administrator,
                &peer.node_id,
                None,
                "https://source.example",
                true,
                None,
            )?;
            Ok(Self {
                node,
                peer,
                epoch: MeterId::random()?,
                run: RunId::random()?,
            })
        }
        fn snapshot(&self, cursor: u64, bytes: u64) -> NodeSnapshot {
            let value = Snapshot {
                upload: bytes,
                download: bytes / 2,
                saturated: false,
            };
            let windows = |id| {
                vec![Window {
                    window_id: id,
                    values: [Some(value), None, None, None],
                }]
            };
            NodeSnapshot {
                status: Status {
                    node_id: self.peer.node_id.clone(),
                    meter_epoch: self.epoch.clone(),
                    run_id: Some(self.run.clone()),
                    cursor: Sequence::new(cursor).unwrap(),
                    clean: false,
                    loss_possible: false,
                    history_gap: false,
                    time_uncertain: false,
                    last_checkpoint_at: Some(65_000),
                    meter_started_at: Some(60_000),
                },
                totals: [value, traffic::ZERO, traffic::ZERO, traffic::ZERO],
                minute: windows(60_000),
                hour: windows(0),
                day: windows(0),
                floors: [Some(0); 3],
            }
        }
        fn import(&self, snapshot: NodeSnapshot) -> io::Result<()> {
            import(
                &store::update_lock(&self.node.directory)?,
                &self.peer,
                Revision::INITIAL,
                snapshot,
                Some(70_000),
            )
        }
    }

    #[test]
    fn epoch_cursor_counter_and_same_cursor_conflicts_preserve_lastgood() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let directory = &fixture.node.directory;
        let peer = &fixture.peer.node_id;
        fixture.import(fixture.snapshot(2, 15))?;
        let mut changed_epoch = fixture.snapshot(3, 16);
        changed_epoch.status.meter_epoch = MeterId::random()?;
        for candidate in [
            fixture.snapshot(1, 15),
            fixture.snapshot(2, 16),
            fixture.snapshot(3, 14),
            changed_epoch,
        ] {
            assert!(codec::check_progress(&fixture.snapshot(2, 15), &candidate).is_err());
        }
        let mut missing = fixture.snapshot(3, 16);
        missing.minute.clear();
        missing.status.history_gap = true;
        assert!(codec::check_progress(&fixture.snapshot(2, 15), &missing).is_err()); // missing is not a deletion proof
        missing.floors[0] = Some(60_000);
        assert!(codec::check_progress(&fixture.snapshot(2, 15), &missing).is_err()); // equal floor still retained
        let mut retained = fixture.snapshot(3, 16);
        retained.minute.clear();
        retained.floors[0] = Some(120_000);
        retained.status.history_gap = true;
        fixture.import(retained)?;
        let loaded = browser_read(directory, peer)?.cache.snapshot.unwrap();
        assert_eq!(loaded.status.cursor.get(), 3);
        assert_eq!(loaded.totals[0].upload, 16);
        let request = BucketRequest::new(Scope::Node, Resolution::Minute, None, 1).unwrap();
        let page = loaded.into_bucket_page(&request);
        assert!(page.items.is_empty());
        assert_eq!(page.floor, Some(120_000));
        // Once a fully authorized source actually regresses, even a later higher
        // cursor cannot silently unquarantine it or overwrite the last good facts.
        assert!(fixture.import(fixture.snapshot(2, 15)).is_err());
        assert!(browser_read(directory, peer)?.cache.source.quarantined);
        assert!(fixture.import(fixture.snapshot(4, 17)).is_err());
        let gate = store::update_lock(directory)?;
        failed(&gate, peer, Revision::INITIAL, Failure::Unavailable)?;
        let blocked = browser_read(directory, peer)?.cache;
        assert!(blocked.source.quarantined && blocked.source.error == Some(Failure::Continuity));
        let alerts = store::alerts::read(directory)?;
        assert!(alerts.targets[0].source_error == blocked.source.error);
        assert_eq!(blocked.snapshot.unwrap().status.cursor.get(), 3);
        Ok(())
    }

    #[test]
    fn exact_leaf_revision_and_target_generation_are_rechecked_at_commit() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let directory = &fixture.node.directory;
        let peer = &fixture.peer.node_id;
        fixture.import(fixture.snapshot(1, 10))?;
        let registration = store::targets::configure(
            directory,
            &fixture.node.administrator,
            peer,
            Some(Revision::INITIAL),
            "https://source.example:8443",
            true,
            None,
        )?;
        assert!(fixture.import(fixture.snapshot(2, 11)).is_err());
        let gate = store::update_lock(directory)?;
        import(
            &gate,
            &fixture.peer,
            registration.revision,
            fixture.snapshot(2, 11),
            Some(71_000),
        )?;
        drop(gate);
        let revoked = store::revoke_certificate(
            directory,
            &fixture.peer.leaf,
            fixture.peer.authorization_revision,
        )?;
        let gate = store::update_lock(directory)?;
        assert!(
            import(
                &gate,
                &fixture.peer,
                registration.revision,
                fixture.snapshot(3, 12),
                Some(72_000)
            )
            .is_err()
        );
        let browser = browser_read(directory, peer)?;
        assert_eq!(browser.cache.snapshot.unwrap().totals[0].upload, 11);
        assert_eq!(
            browser.authorization_revision,
            revoked.authorization_revision
        );
        assert_eq!(
            browser.cache.source.authorization_revision,
            Some(fixture.peer.authorization_revision)
        );
        Ok(())
    }
}
