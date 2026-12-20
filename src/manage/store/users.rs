//! Complete, versioned local proxy access policy and non-secret management views.
//!
//! Live writes belong to the managed runner's single apply coordinator. SQLite
//! commit is the durable saved revision, not proof that a runtime published it.

use crate::manage::NodeId;
use std::{io, path::Path};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    Catalog, Overview, Ownership, Page, PageRequest, RemoteAuthorization, automation, control,
    invalid_data,
    policy::{Edit, PolicyEdit, Recorded, read_state, require_capacity, rows},
    read_bool, sqlite_error,
};
use crate::access::{
    self, CredentialId, CredentialRecord, CredentialView, MAX_CREDENTIALS, MAX_USERS, Name,
    PolicyData, Protocol, Revision, UserId, UserRecord, presets::UserPreset, schema as contract,
};

mod search;

/// These are the only edits available to a user-scoped automation principal.
#[derive(Clone, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
#[schema(as = OperationChange)]
pub(in crate::manage) enum UserChange {
    CreateUser {
        name: Name,
        #[schema(schema_with = contract::protocols)]
        protocols: Vec<Protocol>,
        #[schema(schema_with = contract::concurrent_limit)]
        concurrent_limit: u32,
    },
    UpdateUser {
        id: UserId,
        name: Name,
        #[schema(schema_with = contract::protocols)]
        protocols: Vec<Protocol>,
        #[schema(schema_with = contract::concurrent_limit)]
        concurrent_limit: u32,
    },
    SetUserActive {
        id: UserId,
        active: bool,
    },
    DeleteUser {
        id: UserId,
    },
}

/// No action accepts a caller-selected proxy password.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::manage) enum CredentialChange {
    /// Generates a new random login identity and high-entropy proxy password.
    CreateCredential { user_id: UserId },
    /// Changes admission without advancing the secret's verifier generation.
    SetCredentialActive { id: CredentialId, active: bool },
    /// Keeps ID/login stable, replaces the secret and advances its verifier generation.
    RotateCredential { id: CredentialId },
    /// Leaves a permanent tombstone; neither enabling nor rotation may restore it.
    RevokeCredential { id: CredentialId },
}

/// A password can only accompany a specific credential and its owner.
/// The response adapter borrows it for serialization before zeroization.
pub(in crate::manage) struct CredentialUpdate {
    pub(in crate::manage) user: UserRecord,
    pub(in crate::manage) credential: CredentialView,
    pub(in crate::manage) secret: Option<Zeroizing<String>>,
}

/// Ownership, policy metadata and the historical receipt from a single read.
pub(in crate::manage) struct PolicyStatus {
    pub(in crate::manage) node_id: NodeId,
    pub(in crate::manage) ownership: Ownership,
    pub(in crate::manage) revision: Revision,
    pub(in crate::manage) applied_revision: Option<Revision>,
    /// All durable identities, including soft-deleted history counted for capacity.
    pub(in crate::manage) user_count: u32,
    /// All credentials, including permanent revocation tombstones.
    pub(in crate::manage) credential_count: u32,
}

pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection
        .execute_batch(
            "CREATE TABLE proxy_users (
            id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 22),
            name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
            active INTEGER NOT NULL CHECK (active IN (0, 1)),
            deleted INTEGER NOT NULL CHECK (deleted IN (0, 1)),
            protocols INTEGER NOT NULL CHECK (protocols BETWEEN 0 AND 7),
            concurrent_limit INTEGER NOT NULL CHECK (concurrent_limit BETWEEN 1 AND 1000000),
            revision INTEGER NOT NULL CHECK (revision >= 1),
            CHECK (deleted = 0 OR active = 0)
         ) STRICT;
         CREATE TABLE proxy_credentials (
            id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 22),
            user_id TEXT NOT NULL REFERENCES proxy_users(id) ON DELETE RESTRICT,
            login TEXT NOT NULL UNIQUE CHECK (length(login) = 36 AND substr(login, 1, 4) = 'vp2_'
                AND substr(login, 5) NOT GLOB '*[^0-9a-f]*'),
            syntax_version INTEGER NOT NULL CHECK (syntax_version = 2),
            verifier_version INTEGER NOT NULL CHECK (verifier_version = 1),
            secret_digest BLOB NOT NULL CHECK (length(secret_digest) = 32),
            active INTEGER NOT NULL CHECK (active IN (0, 1)),
            revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
            verifier_revision INTEGER NOT NULL CHECK (verifier_revision >= 1),
            CHECK (revoked = 0 OR active = 0)
         ) STRICT;
         CREATE INDEX proxy_credentials_user ON proxy_credentials(user_id, id);",
        )
        .map_err(|error| sqlite_error("cannot create proxy access policy schema", error))
}

#[cfg(test)]
pub(in crate::manage) fn load_policy(directory: &Path) -> io::Result<PolicyData> {
    super::read_snapshot(directory, |connection| {
        super::read_node(connection)?;
        read_policy(connection)
    })
}

/// Automation keys can list and search users. They cannot open the rest of
/// the policy catalog, in particular the credential or routing views.
pub(in crate::manage) enum UserDirectory<'a> {
    Policy(Catalog<'a>),
    Automation(&'a Path, &'a automation::Credential),
}

impl<'a> UserDirectory<'a> {
    fn read<T>(self, query: impl FnOnce(&Connection, &Overview) -> io::Result<T>) -> io::Result<T> {
        match self {
            Self::Policy(catalog) => catalog.read(query),
            Self::Automation(directory, key) => super::read_snapshot(directory, |connection| {
                let overview = super::read_node(connection)?;
                automation::authorize_in(connection, &overview, key, automation::Scope::UsersRead)?;
                query(connection, &overview)
            }),
        }
    }

    /// The revision and rows share the authorization snapshot. Tombstones
    /// are excluded unless explicitly requested.
    pub(in crate::manage) fn list(
        self,
        page: PageRequest<UserId>,
        include_deleted: bool,
    ) -> io::Result<Page<UserRecord>> {
        self.read(|connection, _| {
            let revision = read_state(connection)?.revision;
            let users = rows(
                connection,
                "SELECT id, name, active, deleted, protocols, concurrent_limit, revision
                 FROM proxy_users WHERE (?1 OR deleted = 0) AND id > ?2 ORDER BY id LIMIT ?3",
                params![include_deleted, page.start(), page.fetch_limit()],
                read_user,
            )?;
            for user in &users {
                user.validate(revision)?;
            }
            Ok(page.finish(revision, users, |user| &user.id))
        })
    }
}

impl Catalog<'_> {
    /// Return non-secret metadata, including revoked credentials. The query
    /// omits verifier bytes and can be limited to one stable owner ID.
    pub(in crate::manage) fn list_credentials(
        self,
        page: PageRequest<CredentialId>,
        user_id: Option<&UserId>,
    ) -> io::Result<Page<CredentialView>> {
        self.versioned(|connection, revision| {
            let items = rows(
                connection,
                "SELECT id, user_id, login, syntax_version, active, revoked,
                        verifier_revision, verifier_version
                 FROM proxy_credentials
                 WHERE (?1 IS NULL OR user_id = ?1) AND id > ?2 ORDER BY id LIMIT ?3",
                params![user_id, page.start(), page.fetch_limit()],
                read_credential_view,
            )?;
            for credential in &items {
                credential.validate(revision)?;
            }
            Ok(page.finish(revision, items, |credential| &credential.id))
        })
    }
}

fn read_credential_view(row: &Row<'_>) -> rusqlite::Result<CredentialView> {
    let verifier_version: i64 = row.get(7)?;
    if verifier_version != 1 {
        return Err(rusqlite::Error::IntegralValueOutOfRange(
            7,
            verifier_version,
        ));
    }
    Ok(CredentialView {
        id: row.get(0)?,
        user_id: row.get(1)?,
        login: row.get(2)?,
        syntax_version: row.get(3)?,
        active: read_bool(row, 4)?,
        revoked: read_bool(row, 5)?,
        verifier_revision: row.get(6)?,
    })
}

/// Check the delegated owner and count identities in the same snapshot.
/// The local administrator can also inspect a policy owned by another node.
pub(in crate::manage) fn policy_status(
    directory: &Path,
    authorization: Option<&RemoteAuthorization>,
) -> io::Result<PolicyStatus> {
    super::read_snapshot(directory, |connection| {
        let (overview, ownership) = match authorization {
            Some(peer) => control::authorize_in(connection, peer)?,
            None => {
                let overview = super::read_node(connection)?;
                let ownership = control::read_ownership_in(connection, &overview)?;
                (overview, ownership)
            }
        };
        let state = read_state(connection)?;
        let (users, credentials): (i64, i64) = connection
            .query_row(
                "SELECT (SELECT count(*) FROM proxy_users), (SELECT count(*) FROM proxy_credentials)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|error| sqlite_error("cannot count proxy policy identities", error))?;
        let user_count =
            u32::try_from(users).map_err(|_| invalid_data("proxy user count is malformed"))?;
        let credential_count = u32::try_from(credentials)
            .map_err(|_| invalid_data("proxy credential count is malformed"))?;
        if user_count as usize > MAX_USERS || credential_count as usize > MAX_CREDENTIALS {
            return Err(invalid_data("proxy policy exceeds identity capacity"));
        }
        Ok(PolicyStatus {
            node_id: overview.node_id,
            ownership,
            revision: state.revision,
            applied_revision: state.applied_revision,
            user_count,
            credential_count,
        })
    })
}

pub(super) fn read_policy(connection: &Connection) -> io::Result<PolicyData> {
    let policy = read_data(connection)?;
    access::validate_policy(&policy)?;
    Ok(policy)
}

/// Runtime callers compile this candidate before publishing it.
pub(super) fn read_data(connection: &Connection) -> io::Result<PolicyData> {
    let state = read_state(connection)?;
    let users = rows(
        connection,
        "SELECT id, name, active, deleted, protocols, concurrent_limit, revision
         FROM proxy_users ORDER BY id LIMIT ?1",
        [MAX_USERS + 1],
        read_user,
    )?;
    let credentials = rows(
        connection,
        "SELECT id, user_id, login, syntax_version, active, revoked,
                verifier_revision, verifier_version, secret_digest
         FROM proxy_credentials ORDER BY id LIMIT ?1",
        [MAX_CREDENTIALS + 1],
        read_credential,
    )?;
    Ok(PolicyData {
        accepting: state.accepting,
        revision: state.revision,
        routing: super::routing::read(connection)?,
        presets: super::presets::read(connection)?,
        users,
        credentials,
    })
}

/// A restored draft has no protocol grant or legacy routing. A live user
/// may start with an explicitly empty protocol mask and still be enabled.
pub(super) fn insert_user(
    db: &Connection,
    id: &UserId,
    name: &Name,
    concurrent_limit: u32,
    enabled_protocols: Option<u8>,
) -> io::Result<UserRecord> {
    let active = enabled_protocols.is_some();
    let user = db
        .query_row(
            "INSERT INTO proxy_users VALUES (?1, ?2, ?3, 0, ?4, ?5, 1) RETURNING *",
            params![
                id,
                name,
                active,
                enabled_protocols.unwrap_or_default(),
                concurrent_limit
            ],
            read_user,
        )
        .map_err(|error| sqlite_error("cannot create proxy user", error))?;
    db.execute(
        "INSERT INTO routing_permissions VALUES (?1, ?2)",
        params![id, active],
    )
    .map_err(|error| sqlite_error("cannot initialize user routing", error))?;
    super::presets::write_user(db, &UserPreset::native(id.clone()))?;
    Ok(user)
}

impl PolicyEdit for UserChange {
    type Output = UserRecord;

    fn apply(self, edit: Edit<'_>) -> io::Result<Recorded<Self::Output>> {
        let db = edit.connection;
        let next_revision = |id: &UserId| editable_user(db, id)?.revision.next();
        let (user, action) = match self {
            Self::CreateUser {
                name,
                protocols,
                concurrent_limit,
            } => {
                let mask = UserRecord::validate_input(&protocols, concurrent_limit)?;
                require_capacity(db, "SELECT count(*) FROM proxy_users", MAX_USERS)?;
                let user =
                    insert_user(db, &UserId::random()?, &name, concurrent_limit, Some(mask))?;
                (user, "create_user")
            }
            Self::UpdateUser {
                id,
                name,
                protocols,
                concurrent_limit,
            } => {
                let mask = UserRecord::validate_input(&protocols, concurrent_limit)?;
                let user = db
                    .query_row(
                        "UPDATE proxy_users SET name=?1, protocols=?2, concurrent_limit=?3,
                         revision=?4 WHERE id=?5 RETURNING *",
                        params![name, mask, concurrent_limit, next_revision(&id)?, id],
                        read_user,
                    )
                    .map_err(|error| sqlite_error("cannot update proxy user", error))?;
                (user, "update_user")
            }
            Self::SetUserActive { id, active } => {
                let user = db
                    .query_row(
                        "UPDATE proxy_users SET active=?1, revision=?2 WHERE id=?3 RETURNING *",
                        params![active, next_revision(&id)?, id],
                        read_user,
                    )
                    .map_err(|error| sqlite_error("cannot change proxy user status", error))?;
                let action = if active {
                    "enable_user"
                } else {
                    "disable_user"
                };
                (user, action)
            }
            Self::DeleteUser { id } => {
                let user = db
                    .query_row(
                        "UPDATE proxy_users SET active=0, deleted=1, revision=?1
                         WHERE id=?2 RETURNING *",
                        params![next_revision(&id)?, id],
                        read_user,
                    )
                    .map_err(|error| sqlite_error("cannot retire proxy user", error))?;
                db.execute(
                    "UPDATE proxy_credentials SET active=0, revoked=1 WHERE user_id=?1",
                    [&id],
                )
                .map_err(|error| sqlite_error("cannot revoke retired user's credentials", error))?;
                (user, "delete_user")
            }
        };
        Ok(edit.record(action, Some(&user.id))?.with(user))
    }
}

impl PolicyEdit for CredentialChange {
    type Output = CredentialUpdate;

    fn apply(self, edit: Edit<'_>) -> io::Result<Recorded<Self::Output>> {
        let db = edit.connection;
        let (id, action, active, revoked) = match self {
            Self::CreateCredential { user_id } => {
                let user = editable_user(db, &user_id)?;
                require_capacity(
                    db,
                    "SELECT count(*) FROM proxy_credentials",
                    MAX_CREDENTIALS,
                )?;
                let id = CredentialId::random()?;
                let (secret, digest) = generate_secret(&id)?;
                let credential = db
                    .query_row(
                        "INSERT INTO proxy_credentials VALUES (?1, ?2, ?3, 2, 1, ?4, 1, 0, 1)
                         RETURNING id, user_id, login, syntax_version, active, revoked,
                                   verifier_revision, verifier_version",
                        params![
                            id,
                            user_id,
                            CredentialView::login_for_id(&id)?,
                            digest.as_slice()
                        ],
                        read_credential_view,
                    )
                    .map_err(|error| sqlite_error("cannot create proxy credential", error))?;
                return edit.record_credential("create_credential", user, credential, Some(secret));
            }
            Self::RotateCredential { id } => {
                let (user, generation) = editable_credential(db, &id)?;
                let generation = generation.next()?;
                let (secret, digest) = generate_secret(&id)?;
                let credential = db
                    .query_row(
                        "UPDATE proxy_credentials SET secret_digest=?1, verifier_revision=?2
                         WHERE id=?3
                         RETURNING id, user_id, login, syntax_version, active, revoked,
                                   verifier_revision, verifier_version",
                        params![digest.as_slice(), generation, id],
                        read_credential_view,
                    )
                    .map_err(|error| sqlite_error("cannot rotate proxy credential", error))?;
                return edit.record_credential("rotate_credential", user, credential, Some(secret));
            }
            Self::SetCredentialActive { id, active } => {
                let action = if active {
                    "enable_credential"
                } else {
                    "disable_credential"
                };
                (id, action, active, false)
            }
            Self::RevokeCredential { id } => (id, "revoke_credential", false, true),
        };
        let (user, _) = editable_credential(db, &id)?;
        let credential = db
            .query_row(
                "UPDATE proxy_credentials SET active=?1, revoked=?2 WHERE id=?3
                 RETURNING id, user_id, login, syntax_version, active, revoked,
                           verifier_revision, verifier_version",
                params![active, revoked, id],
                read_credential_view,
            )
            .map_err(|error| sqlite_error("cannot change proxy credential status", error))?;
        edit.record_credential(action, user, credential, None)
    }
}

impl Edit<'_> {
    fn record_credential(
        self,
        action: &'static str,
        user: UserRecord,
        credential: CredentialView,
        secret: Option<Zeroizing<String>>,
    ) -> io::Result<Recorded<CredentialUpdate>> {
        if let Some(secret) = &secret {
            super::secrets::save(self.connection, self.node_id, &credential, secret)?;
        }
        let recorded = self.record(action, Some(&credential.id))?;
        Ok(recorded.with(CredentialUpdate {
            user,
            credential,
            secret,
        }))
    }
}

fn find_user(db: &Connection, id: &UserId) -> io::Result<Option<UserRecord>> {
    db.query_row(
        "SELECT id, name, active, deleted, protocols, concurrent_limit, revision
         FROM proxy_users WHERE id=?1",
        [id],
        read_user,
    )
    .optional()
    .map_err(|error| sqlite_error("cannot read proxy user", error))
}

pub(super) fn editable_user(db: &Connection, id: &UserId) -> io::Result<UserRecord> {
    let user = find_user(db, id)?.ok_or_else(|| missing("proxy user is not registered"))?;
    user.editable()
}

impl UserRecord {
    fn editable(self) -> io::Result<Self> {
        if self.deleted {
            return Err(conflict("proxy user is permanently deleted"));
        }
        Ok(self)
    }
}

fn editable_credential(db: &Connection, id: &CredentialId) -> io::Result<(UserRecord, Revision)> {
    let (user, revoked, generation) = db
        .query_row(
            "SELECT u.id,u.name,u.active,u.deleted,u.protocols,u.concurrent_limit,u.revision,
                    c.revoked,c.verifier_revision
             FROM proxy_credentials c JOIN proxy_users u ON u.id=c.user_id WHERE c.id=?1",
            [id],
            |row| Ok((read_user(row)?, read_bool(row, 7)?, row.get(8)?)),
        )
        .optional()
        .map_err(|error| sqlite_error("cannot read credential status", error))?
        .ok_or_else(|| missing("proxy credential is not registered"))?;
    if revoked {
        return Err(conflict("proxy credential is permanently revoked"));
    }
    Ok((user.editable()?, generation))
}

pub(super) fn read_credential(row: &Row<'_>) -> rusqlite::Result<CredentialRecord> {
    Ok(CredentialRecord {
        metadata: read_credential_view(row)?,
        secret_digest: row.get(8)?,
    })
}

/// Converts database fields without allowing nonzero corrupt integers to become true.
fn read_user(row: &Row<'_>) -> rusqlite::Result<UserRecord> {
    let mask: u8 = row.get(4)?;
    if mask > 7 {
        return Err(rusqlite::Error::IntegralValueOutOfRange(4, i64::from(mask)));
    }
    Ok(UserRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        active: read_bool(row, 2)?,
        deleted: read_bool(row, 3)?,
        protocols: Protocol::ALL
            .into_iter()
            .filter(|protocol| mask & protocol.bit() != 0)
            .collect(),
        concurrent_limit: row.get(5)?,
        revision: row.get(6)?,
    })
}

/// Generates the wire secret without retaining its unencoded random bytes.
fn generate_secret(id: &CredentialId) -> io::Result<(Zeroizing<String>, [u8; 32])> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *bytes)
        .map_err(|_| io::Error::other("cannot obtain randomness for proxy credential"))?;
    let secret = Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice()));
    let digest = access::digest_secret(id, secret.as_bytes());
    Ok((secret, digest))
}

fn conflict(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, message)
}
fn missing(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, message)
}

/// Start a fresh store at policy revision 3 with one real owner and credential.
#[cfg(test)]
pub(in crate::manage) fn fixture_identity(
    gate: &super::UpdateGuard,
    writer: &super::Writer,
) -> io::Result<CredentialUpdate> {
    let created = super::apply_policy(
        gate,
        writer,
        Revision::INITIAL,
        UserChange::CreateUser {
            name: "proxy user".parse()?,
            protocols: Protocol::ALL.to_vec(),
            concurrent_limit: 8,
        },
    )?;
    let issued = super::apply_policy(
        gate,
        writer,
        created.policy.revision(),
        CredentialChange::CreateCredential {
            user_id: created.value.id,
        },
    )?;
    Ok(issued.value)
}
