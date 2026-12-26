//! Authorization and consistent snapshots for policy queries and edits.
//! The database transaction is the only editable copy of the policy.

use std::{io, path::Path};

use rusqlite::{Connection, Params, Row, params};

use super::{
    Overview, Page, RemoteAuthorization, UpdateGuard, admission::Assertion, control, invalid_data,
    read_overview, sqlite_error, users,
};
use crate::access::{self, Id, Revision};
use crate::manage::{AdminId, NodeId, PrincipalId};

/// Startup must restore counters for the same identities as the policy.
/// The Reader compiles this candidate and binds its counters before publication.
pub(in crate::manage) fn load_runtime(
    directory: &Path,
) -> io::Result<(access::PolicyData, super::traffic::Restored)> {
    super::read_snapshot(directory, |connection| {
        let overview = read_overview(connection)?;
        let policy = users::read_data(connection)?;
        let traffic = super::traffic::restore_in(connection, overview)?;
        Ok((policy, traffic))
    })
}

/// A local administrator or a delegated controller reading this node's policy.
/// Peer authorization and the query share one SQLite snapshot.
#[derive(Clone, Copy)]
pub(in crate::manage) struct Catalog<'a> {
    directory: &'a Path,
    authorization: Option<&'a RemoteAuthorization>,
}

impl<'a> Catalog<'a> {
    pub(in crate::manage) fn new(
        directory: &'a Path,
        authorization: Option<&'a RemoteAuthorization>,
    ) -> Self {
        Self {
            directory,
            authorization,
        }
    }

    pub(in crate::manage) fn local(directory: &'a Path) -> Self {
        Self::new(directory, None)
    }

    pub(in crate::manage) fn users(
        self,
        key: Option<&'a super::automation::Credential>,
    ) -> users::UserDirectory<'a> {
        match key {
            Some(key) => users::UserDirectory::Automation(self.directory, key),
            None => users::UserDirectory::Policy(self),
        }
    }

    /// The revision and the selected resources share the authorization snapshot.
    pub(super) fn versioned<T>(
        self,
        query: impl FnOnce(&Connection, Revision) -> io::Result<T>,
    ) -> io::Result<T> {
        self.read(|db, _| query(db, read_state(db)?.revision))
    }

    pub(super) fn read<T>(
        self,
        query: impl FnOnce(&Connection, &Overview) -> io::Result<T>,
    ) -> io::Result<T> {
        super::read_snapshot(self.directory, |connection| {
            let overview = match self.authorization {
                Some(peer) => control::authorize_in(connection, peer)?.0,
                None => super::read_node(connection)?,
            };
            query(connection, &overview)
        })
    }
}

/// Each policy query bounds its own result and decodes its stored columns.
/// The compiler checks the relationships between these rows before publication.
pub(super) fn rows<T>(
    db: &Connection,
    sql: &str,
    parameters: impl Params,
    decode: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> io::Result<Vec<T>> {
    db.prepare(sql)
        .and_then(|mut statement| statement.query_map(parameters, decode)?.collect())
        .map_err(|error| sqlite_error("cannot read proxy policy rows", error))
}

pub(super) fn require_capacity(db: &Connection, sql: &str, limit: usize) -> io::Result<()> {
    let count: u32 = db
        .query_row(sql, [], |row| row.get(0))
        .map_err(|error| sqlite_error("cannot check policy capacity", error))?;
    if count as usize >= limit {
        return Err(super::ControlError::PolicyCapacity.error());
    }
    Ok(())
}

/// An exclusive ID cursor and a bounded number of visible rows. Fetching
/// one extra row lets every catalog use the same continuation rule.
pub(in crate::manage) struct PageRequest<Cursor> {
    pub(in crate::manage) after: Option<Cursor>,
    pub(in crate::manage) limit: u32,
}

impl<K> PageRequest<Id<K>> {
    pub(super) fn start(&self) -> &str {
        self.after.as_deref().unwrap_or_default()
    }

    pub(super) fn fetch_limit(&self) -> i64 {
        i64::from(self.limit) + 1
    }

    pub(in crate::manage) fn truncate<T>(
        &self,
        items: &mut Vec<T>,
        id: impl FnOnce(&T) -> &Id<K>,
    ) -> Option<Id<K>> {
        if items.len() <= self.limit as usize {
            return None;
        }
        items.truncate(self.limit as usize);
        items.last().map(id).cloned()
    }

    pub(super) fn finish<T>(
        self,
        revision: Revision,
        mut items: Vec<T>,
        id: impl FnOnce(&T) -> &Id<K>,
    ) -> Page<T, Id<K>> {
        let next_cursor = self.truncate(&mut items, id);
        Page {
            revision,
            items,
            next_cursor,
        }
    }
}

/// Every edit binds its target node and ownership epoch. For delegated edits
/// mTLS supplies the authority and the administrator is attribution only.
pub(in crate::manage) struct Writer {
    pub(in crate::manage) administrator: AdminId,
    pub(in crate::manage) target: Assertion,
    pub(in crate::manage) peer: Option<RemoteAuthorization>,
}

/// A verified local or TLS actor; never constructed by deserializing request JSON.
#[derive(Clone, Copy)]
pub(super) enum Actor<'a> {
    Local(&'a AdminId),
    Automation {
        id: &'a PrincipalId,
        generation: Revision,
    },
    Remote {
        node_id: &'a NodeId,
        epoch: Revision,
        source_administrator_id: &'a AdminId,
    },
}

/// A single actor is responsible for each policy revision. SQL constraints
/// enforce the same alternatives for stored records.
#[derive(Default)]
pub(super) struct Audit<'a> {
    pub(super) administrator: Option<&'a AdminId>,
    pub(super) controller: Option<&'a NodeId>,
    pub(super) epoch: Option<Revision>,
    pub(super) source: Option<&'a AdminId>,
    principal: Option<&'a PrincipalId>,
    generation: Option<Revision>,
}

impl<'a> Actor<'a> {
    pub(super) fn audit(self) -> Audit<'a> {
        match self {
            Self::Local(id) => Audit {
                administrator: Some(id),
                ..Audit::default()
            },
            Self::Remote {
                node_id,
                epoch,
                source_administrator_id,
            } => Audit {
                controller: Some(node_id),
                epoch: Some(epoch),
                source: Some(source_administrator_id),
                ..Audit::default()
            },
            Self::Automation { id, generation } => Audit {
                principal: Some(id),
                generation: Some(generation),
                ..Audit::default()
            },
        }
    }
}

pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection.execute_batch(
        "CREATE TABLE proxy_policy_state (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            revision INTEGER NOT NULL CHECK (revision >= 1),
            applied_revision INTEGER CHECK (applied_revision BETWEEN 1 AND revision),
            accepting INTEGER NOT NULL CHECK (accepting IN (0, 1))
         ) STRICT;
         INSERT INTO proxy_policy_state VALUES (1, 1, NULL, 1);
         CREATE TABLE proxy_policy_audit (
            policy_revision INTEGER PRIMARY KEY CHECK(policy_revision>=2),
            administrator_id TEXT REFERENCES administrators(id) ON DELETE RESTRICT,
            controller_node_id TEXT REFERENCES peers(node_id) ON DELETE RESTRICT,
            controller_epoch INTEGER CHECK(controller_epoch>=1),
            source_administrator_id TEXT CHECK(length(source_administrator_id)=22),
            automation_principal_id TEXT REFERENCES automation_principals(id) ON DELETE RESTRICT,
            automation_generation INTEGER CHECK(automation_generation>=1),
            action TEXT NOT NULL CHECK(action IN (
               'create_user','update_user','enable_user','disable_user','delete_user',
               'create_credential','enable_credential','disable_credential','rotate_credential','revoke_credential',
               'create_prefix','retire_prefix','create_address','set_address_state',
               'create_pool','set_pool_state','add_pool_member','remove_pool_member','set_route_permission',
               'set_user_presets','set_pool_preset','pause_admission','resume_admission')),
            resource_id TEXT CHECK(length(resource_id)=22),
            CHECK ((resource_id IS NULL) = (action IN ('pause_admission','resume_admission'))),
            CHECK ((administrator_id IS NOT NULL) + (controller_node_id IS NOT NULL)
                 + (automation_principal_id IS NOT NULL) = 1),
            CHECK ((controller_node_id IS NULL) = (controller_epoch IS NULL)
               AND (controller_node_id IS NULL) = (source_administrator_id IS NULL)),
            CHECK ((automation_principal_id IS NULL) = (automation_generation IS NULL)),
            CHECK (automation_principal_id IS NULL OR
                   action IN ('create_user','update_user','enable_user','disable_user','delete_user'))
         ) STRICT;"
    ).map_err(|error| sqlite_error("cannot create policy state and audit", error))
}

pub(super) struct State {
    pub(super) revision: Revision,
    pub(super) applied_revision: Option<Revision>,
    pub(super) accepting: bool,
}

pub(super) fn read_state(connection: &Connection) -> io::Result<State> {
    let state = connection
        .query_row(
            "SELECT revision, applied_revision, accepting FROM proxy_policy_state WHERE singleton=1",
            [],
            |row| {
                Ok(State {
                    revision: row.get(0)?,
                    applied_revision: row.get(1)?,
                    accepting: super::read_bool(row, 2)?,
                })
            },
        )
        .map_err(|error| sqlite_error("cannot read proxy policy state", error))?;
    if state
        .applied_revision
        .is_some_and(|value| value > state.revision)
    {
        return Err(invalid_data(
            "applied policy revision exceeds saved revision",
        ));
    }
    Ok(state)
}

/// Record publication under the same update guard as the edit or listener startup.
/// A stale candidate cannot acknowledge a newer saved policy.
pub(in crate::manage) fn record_applied(gate: &UpdateGuard, revision: Revision) -> io::Result<()> {
    gate.transaction(|transaction| {
        let changed = transaction
            .execute(
                "UPDATE proxy_policy_state SET applied_revision=revision WHERE singleton=1 AND revision=?1",
                [revision],
            )
            .map_err(|error| sqlite_error("cannot record applied proxy policy", error))?;
        if changed == 0 {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "cannot acknowledge a stale proxy policy",
            ));
        }
        Ok(())
    })
}

/// A backup has already passed SQLite's integrity and foreign key checks.
/// Verify links which are not expressible as local CHECK constraints.
pub(super) fn validate_audit(connection: &Connection, revision: Revision) -> io::Result<()> {
    let mut query = connection.prepare(
        "SELECT a.policy_revision, a.source_administrator_id, a.resource_id,
                a.automation_generation IS NULL OR
                  (p.scope='users:write' AND a.automation_generation<=p.generation)
         FROM proxy_policy_audit a LEFT JOIN automation_principals p ON p.id=a.automation_principal_id
         ORDER BY a.policy_revision DESC LIMIT ?1"
    ).map_err(|error| sqlite_error("cannot inspect policy audit", error))?;
    let rows = query
        .query_map([super::MAX_AUDIT_RECORDS + 1], |row| {
            for column in [1, 2] {
                if !row
                    .get_ref(column)?
                    .as_str_or_null()?
                    .is_none_or(access::valid_id)
                {
                    return Err(rusqlite::Error::InvalidQuery);
                }
            }
            Ok((row.get::<_, Revision>(0)?, row.get::<_, bool>(3)?))
        })
        .map_err(|error| sqlite_error("cannot query policy audit", error))?;
    for (index, row) in rows.enumerate() {
        let (saved, authorized) =
            row.map_err(|error| sqlite_error("cannot read policy audit", error))?;
        if index >= super::MAX_AUDIT_RECORDS as usize || saved > revision || !authorized {
            return Err(invalid_data("invalid proxy policy audit"));
        }
    }
    Ok(())
}

pub(super) fn authorize_local(
    connection: &Connection,
    administrator: &AdminId,
    target: &Assertion,
) -> io::Result<Overview> {
    let (overview, owner) = control::administrator_in(connection, administrator)?;
    target.check_local(&overview, &owner)?;
    Ok(overview)
}

impl Writer {
    pub(super) fn authorize(&self, connection: &Connection) -> io::Result<(Overview, Actor<'_>)> {
        let Some(peer) = &self.peer else {
            let overview = authorize_local(connection, &self.administrator, &self.target)?;
            return Ok((overview, Actor::Local(&self.administrator)));
        };
        let (overview, owner) = control::authorize_in(connection, peer)?;
        self.target.check(&overview, &owner)?;
        let actor = Actor::Remote {
            node_id: &peer.node_id,
            epoch: owner.epoch,
            source_administrator_id: &self.administrator,
        };
        Ok((overview, actor))
    }
}

/// An edit can only run in an authorized transaction. Its output determines
/// what its caller receives, independently of the full policy sent to Reader.
pub(in crate::manage) trait PolicyEdit {
    type Output;
    fn apply(self, edit: Edit<'_>) -> io::Result<Recorded<Self::Output>>;
}

/// Only recording the edit can produce a successful result. The surrounding
/// transaction can still roll back both the change and the audit row.
pub(in crate::manage) struct Recorded<T = ()>(T);

impl Recorded {
    pub(super) fn with<T>(self, value: T) -> Recorded<T> {
        Recorded(value)
    }
}

pub(in crate::manage) struct Edit<'a> {
    pub(super) connection: &'a Connection,
    actor: Actor<'a>,
    pub(super) node_id: &'a NodeId,
    pub(super) revision: Revision,
}

impl Edit<'_> {
    /// All policy domains use the same actor, revision and retention rule.
    /// Global admission changes have no individual target resource.
    pub(super) fn record(
        self,
        action: &'static str,
        resource: Option<&str>,
    ) -> io::Result<Recorded> {
        let actor = self.actor.audit();
        self.connection.execute(
            "INSERT INTO proxy_policy_audit(
                policy_revision, administrator_id, controller_node_id, controller_epoch,
                source_administrator_id, automation_principal_id, automation_generation, action, resource_id,
                recorded_at_ms
             ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,round(unixepoch('subsec')*1000))",
            params![self.revision, actor.administrator, actor.controller, actor.epoch,
                actor.source, actor.principal, actor.generation, action, resource],
        ).map_err(|error| sqlite_error("cannot record proxy policy change", error))?;
        super::prune_audit(self.connection, "proxy_policy_audit")?;
        Ok(Recorded(()))
    }
}

pub(in crate::manage) struct Committed<T> {
    pub(in crate::manage) policy: access::Policy,
    pub(in crate::manage) value: T,
}

pub(in crate::manage) fn apply_policy<E: PolicyEdit>(
    guard: &UpdateGuard,
    writer: &Writer,
    expected_revision: Revision,
    change: E,
) -> io::Result<Committed<E::Output>> {
    guard.transaction(|connection| {
        let (overview, actor) = writer.authorize(connection)?;
        apply_in(
            connection,
            &overview.node_id,
            actor,
            expected_revision,
            change,
        )
    })
}

/// Also used inside a local automation reservation's savepoint. The caller
/// owns the transaction and has checked authority in that same snapshot.
pub(super) fn apply_in<E: PolicyEdit>(
    connection: &Connection,
    node_id: &NodeId,
    actor: Actor<'_>,
    expected_revision: Revision,
    change: E,
) -> io::Result<Committed<E::Output>> {
    // Both local and delegated edits hold the same immediate transaction.
    // Compare before incrementing so a stale request cannot exhaust the counter.
    let saved = read_state(connection)?.revision;
    if saved != expected_revision {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "proxy policy revision changed",
        ));
    }
    let revision = saved.next()?;
    connection
        .execute(
            "UPDATE proxy_policy_state SET revision=?1 WHERE singleton=1",
            [revision],
        )
        .map_err(|error| sqlite_error("cannot save policy revision", error))?;
    let Recorded(value) = change.apply(Edit {
        connection,
        actor,
        node_id,
        revision,
    })?;
    let policy = access::compile(users::read_data(connection)?)?;
    Ok(Committed { policy, value })
}
