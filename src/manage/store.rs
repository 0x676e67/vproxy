//! Durable management identity, peer authorization and proxy access storage.
//!
//! The database is durable node state, not a cache: an unreadable or partially
//! initialized file must never cause this module to generate a replacement node
//! identity. Only an explicit offline upgrade changes schema. Policy writes belong to the
//! live management coordinator, while peer authorization is rechecked per request.

pub(super) mod administrators;
pub(super) mod admission;
pub(super) mod alerts;
pub(super) mod audit;
mod author;
pub(super) mod automation;
mod backup;
mod content;
mod control;
pub(super) mod diagnostics;
pub(super) mod endpoints;
pub(super) mod notifications;
pub(super) mod operations;
mod peers;
mod policy;
mod presets;
pub(super) mod proxy_service;
pub(super) mod recovery;
pub(super) mod remote_traffic;
pub(super) mod routing;
pub(super) mod secrets;
pub(super) mod targets;
pub(super) mod traffic;
mod users;
pub(super) mod witness;

use crate::access::Name;
use crate::manage::{AdminId, NodeId, views::Page};
pub(super) use administrators::reset_password;
pub(super) use author::{Guard, UpdateGuard, lock, update_lock};
pub(super) use backup::{
    BackupImage, BackupManifest, MANIFEST_NAME, create_backup, create_identity_snapshot, upgrade,
    verify_backup,
};
pub(super) use content::encode_sha256;
pub(super) use control::{
    ControlError, Ownership, RemoteAuthorization, ownership, remote_authorized, remote_endpoints,
    set_owner, set_owner_offline,
};
pub(super) use policy::{
    Catalog, Committed, PageRequest, PolicyEdit, Writer, apply_policy, load_runtime, record_applied,
};
pub(super) use routing::{RoutingMutation, routing_data};

pub(super) use peers::{
    PeerSummary, authorize_peer, list_peers, register_peer, revoke_certificate, set_peer_active,
};
pub(super) use users::{CredentialChange, CredentialUpdate, UserChange, policy_status};
#[cfg(test)]
pub(super) use users::{fixture_identity, load_policy};

use std::{
    fs::{self, DirBuilder},
    io,
    path::Path,
    time::Duration,
};

use argon2::{
    Argon2, Params, PasswordVerifier,
    password_hash::{self, phc::PasswordHash},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, TransactionBehavior, params};
use zeroize::Zeroizing;

const DATABASE_NAME: &str = "management.sqlite3";
// SQLite reserves application_id for distinguishing unrelated file formats.
// The big-endian ASCII namespace "VPXY" is independent of the schema version.
const APPLICATION_ID: i32 = i32::from_be_bytes(*b"VPXY");
const PREVIOUS_SCHEMA: u32 = 31;
pub(super) const SCHEMA_VERSION: u32 = 32;
const BUSY_TIMEOUT: Duration = Duration::from_secs(2);

/// Non-secret, locally observed facts for offline initialization and inspection.
///
/// This deliberately omits administrator identities and password hashes, so a
/// caller can display status without accidentally disclosing credential data.
pub struct Overview {
    /// Persistent, random node identifier; changing the display name does not change it.
    pub(super) node_id: NodeId,
    /// User-selected local display name, not an authentication or routing identity.
    pub(super) name: Name,
    /// Number of stored management administrators, checked before narrowing to `u32`.
    pub(super) administrator_count: u32,
    /// Validated storage schema version; unknown versions are not opened for writes.
    pub(super) schema_version: u32,
    /// SQLite library version used by this process, not the file's schema version.
    pub(super) sqlite_version: &'static str,
    // Validated in this snapshot. A write must also require the Ready phase.
    pub(super) recovery: Option<recovery::Record>,
}

/// Authenticated management identity; never a proxy user or a password container.
pub(super) struct Administrator {
    /// Stable random identity used for session ownership rather than display text.
    pub(super) id: AdminId,
    /// Login name for presentation after successful authentication.
    pub(super) username: String,
}

/// Verifies a local administrator without exposing stored PHC values to the API.
///
/// Missing usernames still run Argon2 against the caller's same-cost dummy PHC.
/// A password mismatch returns `None`; malformed storage, unsupported hash costs,
/// filesystem failures and database contention return an error, not a false
/// credential rejection. Calls perform blocking DB/CPU work and must be bounded
/// and moved off async workers by the caller.
pub(super) fn authenticate(
    directory: &Path,
    username: &str,
    password: &[u8],
    dummy_phc: &str,
) -> io::Result<Option<Administrator>> {
    let record = read_snapshot(directory, |transaction| {
        read_overview(transaction)?;
        transaction
            .query_row(
                "SELECT id, username, password_hash FROM administrators WHERE username = ?1",
                [username],
                |row| {
                    Ok((
                        Administrator {
                            id: row.get(0)?,
                            username: row.get(1)?,
                        },
                        Zeroizing::new(row.get::<_, String>(2)?),
                    ))
                },
            )
            .optional()
            .map_err(|error| sqlite_error("cannot read management credential", error))
    })?;
    let phc = record.as_ref().map_or(dummy_phc, |(_, hash)| hash.as_str());
    if verify_password(phc, password)? {
        Ok(record.map(|(administrator, _)| administrator))
    } else {
        Ok(None)
    }
}

/// Apply the same bounded Argon2id policy to login and authenticated revalidation.
fn verify_password(phc: &str, password: &[u8]) -> io::Result<bool> {
    // PHC parameters come from durable state, not request JSON. Still cap them
    // before the verifier allocates memory so corrupt state cannot bypass the
    // API's concurrent hashing budget. Initialization uses 19 MiB / 2 / 1.
    if phc.len() > 512 {
        return Err(invalid_data("management password hash is malformed"));
    }
    let hash = PasswordHash::new(phc)
        .map_err(|_| invalid_data("management password hash is malformed"))?;
    let parameters = Params::try_from(&hash)
        .map_err(|_| invalid_data("management password hash parameters are invalid"))?;
    if hash.algorithm.as_str() != "argon2id"
        || hash.version != Some(19)
        || hash.salt.is_none()
        || hash.hash.as_ref().is_none_or(|output| output.len() != 32)
        || !(19 * 1024..=64 * 1024).contains(&parameters.m_cost())
        || !(2..=4).contains(&parameters.t_cost())
        || !(1..=2).contains(&parameters.p_cost())
    {
        return Err(invalid_data("unsupported management password hash policy"));
    }
    match Argon2::default().verify_password(password, &hash) {
        Ok(()) => Ok(true),
        Err(password_hash::Error::PasswordInvalid) => Ok(false),
        Err(_) => Err(invalid_data("cannot verify management password hash")),
    }
}

/// Initializes a new node and its first administrator in one SQLite transaction.
///
/// The caller validates names and supplies an already-derived Argon2 PHC string;
/// plaintext passwords do not enter this layer. A new private directory is
/// created when needed, but existing directory permissions are never changed.
/// The directory's ancestors must be controlled by the operator. On Windows,
/// new files inherit the directory's ACL; Unix mode checks are not an ACL audit.
///
/// Existing database files, including empty or corrupt files, return
/// `AlreadyExists` without opening or resetting them. Database sidecars left
/// without a database also require explicit operator recovery. Symlink leaves,
/// non-directory data paths and non-private Unix permissions are rejected.
/// SQLite lock waits are bounded by [`BUSY_TIMEOUT`]. Failures leave any newly
/// created files in place for diagnosis, including a failed first transaction.
pub(super) fn initialize(
    directory: &Path,
    name: &Name,
    administrator: &str,
    password_hash: &str,
) -> io::Result<Overview> {
    initialize_with(directory, name, administrator, password_hash, |_| Ok(()))
}

/// Share the exclusively claimed fresh database transaction with offline restore.
/// The callback runs only after the database file exists and before any schema,
/// native/recovery state or identity becomes visible to another connection.
fn initialize_with(
    directory: &Path,
    name: &Name,
    administrator: &str,
    password_hash: &str,
    before_commit: impl FnOnce(&rusqlite::Transaction<'_>) -> io::Result<()>,
) -> io::Result<Overview> {
    prepare_directory(directory)?;
    reject_archive_directory(directory)?;
    let _guard = lock(directory)?;
    let _update = update_lock(directory)?;
    let path = directory.join(DATABASE_NAME);
    // Check first for a useful diagnostic; create_new is the actual exclusive
    // claim and also rejects a dangling symlink created before the open.
    if fs::symlink_metadata(&path).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "management database already exists; initialization never replaces it",
        ));
    }
    let database_file = create_database_file(&path)?;
    // No CREATE flag here: SQLite must use the file claimed exclusively above,
    // and NOFOLLOW rejects a substituted symlink rather than following it.
    let mut connection = open(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    configure(&connection)?;
    let mode: String = connection
        .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
        .map_err(|error| sqlite_error("cannot enable management WAL journal", error))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(io::Error::other("management database requires WAL mode"));
    }
    connection
        .pragma_update(None, "synchronous", "FULL")
        .map_err(|error| sqlite_error("cannot configure management durability", error))?;

    let node_id = NodeId::random()?;
    let administrator_id = AdminId::random()?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| sqlite_error("cannot begin management initialization", error))?;
    transaction
        .execute_batch(
            "CREATE TABLE node_identity (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                node_id TEXT NOT NULL UNIQUE CHECK (length(node_id) = 22),
                name TEXT NOT NULL CHECK (length(name) > 0),
                recovery TEXT NOT NULL DEFAULT 'null' CHECK (length(recovery)<=1024 AND json_valid(recovery))
             ) STRICT;
             CREATE TABLE administrators (
                id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 22),
                username TEXT NOT NULL UNIQUE CHECK (length(username) > 0),
                password_hash TEXT NOT NULL CHECK (length(password_hash) > 0)
             ) STRICT;",
        )
        .map_err(|error| sqlite_error("cannot create management schema", error))?;
    peers::create_schema(&transaction)?;
    users::create_schema(&transaction)?;
    control::create_schema(&transaction)?;
    targets::create_schema(&transaction)?;
    routing::create_schema(&transaction)?;
    traffic::create_schema(&transaction)?;
    remote_traffic::create_schema(&transaction)?;
    presets::create_schema(&transaction)?;
    administrators::create_schema(&transaction)?;
    endpoints::create_schema(&transaction)?;
    automation::create_schema(&transaction)?;
    operations::create_schema(&transaction)?;
    policy::create_schema(&transaction)?;
    alerts::history::create_schema(&transaction)?;
    notifications::create_schema(&transaction)?;
    witness::create_schema(&transaction)?;
    proxy_service::create_schema(&transaction)?;
    secrets::create_schema(&transaction)?;
    audit::create_schema(&transaction)?;
    transaction
        .execute(
            "INSERT INTO node_identity (singleton, node_id, name) VALUES (1, ?1, ?2)",
            params![node_id, name],
        )
        .map_err(|error| sqlite_error("cannot store management node identity", error))?;
    transaction
        .execute(
            "INSERT INTO administrators (id, username, password_hash) VALUES (?1, ?2, ?3)",
            params![administrator_id, administrator, password_hash],
        )
        .map_err(|error| sqlite_error("cannot store management administrator", error))?;
    transaction
        .pragma_update(None, "application_id", APPLICATION_ID)
        .map_err(|error| sqlite_error("cannot identify management database", error))?;
    transaction
        .pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(|error| sqlite_error("cannot version management schema", error))?;
    before_commit(&transaction)?;
    let overview = read_overview(&transaction)?;
    transaction
        .commit()
        .map_err(|error| sqlite_error("cannot commit management initialization", error))?;
    connection
        .close()
        .map_err(|(_, error)| sqlite_error("cannot close management database", error))?;
    database_file.sync_all()?;
    #[cfg(unix)]
    // Persist the new directory entry as well as SQLite's FULL-synchronized
    // transaction. This does not turn filesystem or hardware failures into a
    // guarantee that an operator never needs a backup.
    fs::File::open(directory)?.sync_all()?;
    Ok(overview)
}

/// Reads existing local identity metadata without creating a database.
///
/// A missing file returns `NotFound`; incompatible, incomplete or malformed
/// storage returns `InvalidData` instead of silently regenerating identity.
/// This uses a read-only SQLite connection and a single read transaction, so
/// schema, identity and administrator count belong to the same snapshot.
/// SQLite may access its WAL/SHM sidecars as part of read-only WAL operation;
/// this is not an immutable-file or forensic inspection mode. Lock waits are
/// bounded by [`BUSY_TIMEOUT`], and no migration or repair is attempted.
pub(super) fn inspect(directory: &Path) -> io::Result<Overview> {
    read_snapshot(directory, read_overview)
}

/// Creates private directories only when absent; never chmods user-owned paths.
fn prepare_directory(directory: &Path) -> io::Result<()> {
    match fs::symlink_metadata(directory) {
        Ok(_) => validate_directory(directory),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut missing = Vec::new();
            let mut path = directory;
            loop {
                match fs::metadata(path) {
                    Ok(metadata) if metadata.is_dir() => break,
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::NotADirectory,
                            "management data path has a non-directory ancestor",
                        ));
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        missing.push(path.to_owned());
                        path = path
                            .parent()
                            .filter(|path| !path.as_os_str().is_empty())
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "management data directory requires an existing ancestor",
                                )
                            })?;
                    }
                    Err(error) => return Err(error),
                }
            }
            for path in missing.iter().rev() {
                let builder = DirBuilder::new();
                #[cfg(unix)]
                let builder = {
                    use std::os::unix::fs::DirBuilderExt;
                    let mut builder = builder;
                    builder.mode(0o700);
                    builder
                };
                match builder.create(path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        validate_directory(path)?;
                    }
                    Err(error) => return Err(error),
                }
                #[cfg(unix)]
                if let Some(parent) = path.parent() {
                    // fsync of a new directory does not persist its entry in
                    // the parent. Sync each newly created level before an
                    // initialized identity can be reported as durable.
                    fs::File::open(parent)?.sync_all()?;
                }
            }
            validate_directory(directory)
        }
        Err(error) => Err(error),
    }
}

/// Rejects redirected or non-private leaves before database or sidecar access.
///
/// A snapshot marker is tested by writers/startup separately: readonly typed
/// inspection must remain possible without turning the artifact into live state.
fn validate_directory(directory: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(directory)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "management data path must be a dedicated real directory, not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "management data directory is accessible to other users; choose a dedicated private directory (0700)",
            ));
        }
    }
    Ok(())
}

/// Lock acquisition creates persistent files. Reject both an archive and its
/// outer package first so a mistaken --data-dir cannot invalidate either.
fn reject_archive_directory(directory: &Path) -> io::Result<()> {
    for file in [backup::ARCHIVE_FILE, MANIFEST_NAME] {
        match fs::symlink_metadata(directory.join(file)) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "a backup package cannot be used as a management data directory",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Checks existing database leaves without following symlinks or changing modes.
fn validate_database(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "management database must be a regular file, not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "management database is accessible to other users; require private file permissions (0600)",
            ));
        }
    }
    Ok(())
}

/// Never reuse sidecars of a lost database as the seed of a different identity.
fn reject_orphan_sidecars(path: &Path) -> io::Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        match fs::symlink_metadata(sidecar) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "standalone management database required; sidecar files already exist",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Use the same exclusive creation rules for initialization and backups.
fn create_database_file(path: &Path) -> io::Result<fs::File> {
    reject_orphan_sidecars(path)?;
    #[cfg(windows)]
    {
        crate::windows_files::create_database(path)
    }
    #[cfg(not(windows))]
    {
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        options.open(path)
    }
}

/// Opens only the previously checked leaf, without URI interpretation or CREATE.
fn open(path: &Path, access: OpenFlags) -> io::Result<Connection> {
    Connection::open_with_flags(
        path,
        access | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|error| sqlite_error("cannot open management database", error))
}

/// Bounds contention and disables trust in schema-defined SQL extensions.
fn configure(connection: &Connection) -> io::Result<()> {
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .map_err(|error| sqlite_error("cannot configure management lock timeout", error))?;
    connection
        .pragma_update(None, "foreign_keys", true)
        .map_err(|error| sqlite_error("cannot enable management foreign keys", error))?;
    connection
        .pragma_update(None, "trusted_schema", false)
        .map_err(|error| sqlite_error("cannot restrict management schema trust", error))
}

/// Opens only validated existing storage; durability is connection-local in SQLite.
fn open_existing(directory: &Path, writable: bool) -> io::Result<Connection> {
    let connection = open_database(directory, writable)?;
    if writable {
        recovery::require_writable(&connection)?;
    }
    Ok(connection)
}

// Offline upgrade checks the old schema and recovery phase in its own
// immediate transaction. All ordinary writers require the current schema.
fn open_database(directory: &Path, writable: bool) -> io::Result<Connection> {
    if writable {
        reject_archive_directory(directory)?;
    }
    validate_directory(directory)?;
    let path = directory.join(DATABASE_NAME);
    validate_database(&path)?;
    let connection = open(
        &path,
        if writable {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        } else {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        },
    )?;
    configure(&connection)?;
    if writable {
        connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(|error| {
                sqlite_error("cannot configure management database durability", error)
            })?;
    } else {
        connection
            .pragma_update(None, "query_only", true)
            .map_err(|error| {
                sqlite_error(
                    "cannot configure read-only management database access",
                    error,
                )
            })?;
    }
    Ok(connection)
}

/// Run bounded read work in one existing-store transaction. Authorization and
/// queried rows belong to the same snapshot; an error rolls it back on drop.
fn read_snapshot<T>(
    directory: &Path,
    work: impl FnOnce(&Connection) -> io::Result<T>,
) -> io::Result<T> {
    let mut connection = open_existing(directory, false)?;
    let transaction = connection
        .transaction()
        .map_err(|error| sqlite_error("cannot begin management snapshot", error))?;
    let result = work(&transaction)?;
    transaction
        .commit()
        .map_err(|error| sqlite_error("cannot complete management snapshot", error))?;
    Ok(result)
}

impl UpdateGuard {
    /// Run one immediate transaction against the locked directory. An error from
    /// the edit rolls back its audit too. The caller keeps the guard after commit
    /// for publication, outside the SQLite transaction.
    fn transaction<T>(
        &self,
        edit: impl FnOnce(&rusqlite::Transaction<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut connection = open_existing(self.directory(), true)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| sqlite_error("cannot begin management update", error))?;
        let value = edit(&transaction)?;
        transaction
            .commit()
            .map_err(|error| sqlite_error("cannot commit management update", error))?;
        Ok(value)
    }
}

// A current user_version alone cannot prove that required tables exist. This
// checks the table catalog, not exact DDL or every application's row semantics.
const TABLES: &[&str] = &[
    "node_identity",
    "administrators",
    "administrator_audit",
    "peers",
    "peer_certificates",
    "peer_audit",
    "proxy_policy_state",
    "proxy_users",
    "proxy_credentials",
    "proxy_policy_audit",
    "control_ownership",
    "managed_targets",
    "controller_audit",
    "routing_prefixes",
    "routing_addresses",
    "routing_pools",
    "routing_pool_members",
    "routing_permissions",
    "routing_exit_grants",
    "routing_pool_grants",
    "traffic_state",
    "traffic_series",
    "traffic_windows",
    "remote_traffic_sources",
    "user_presets",
    "pool_presets",
    "endpoint_state",
    "endpoint_overrides",
    "endpoint_audit",
    "user_operations",
    "automation_principals",
    "automation_audit",
    "alert_history_state",
    "alert_episodes",
    "alert_events",
    "webhook_state",
    "recovery_witness",
    "proxy_service_operations",
    "proxy_credential_secrets",
];

fn tables(version: u32) -> impl Iterator<Item = &'static str> {
    TABLES
        .iter()
        .copied()
        .chain((version == SCHEMA_VERSION).then_some("security_audit"))
}

fn require_tables(connection: &Connection, version: u32) -> io::Result<()> {
    let mut missing: std::collections::HashSet<&str> = tables(version).collect();
    let mut catalog = connection
        .prepare("SELECT name FROM sqlite_schema WHERE type='table'")
        .map_err(|error| sqlite_error("cannot inspect management database table catalog", error))?;
    let mut rows = catalog
        .query([])
        .map_err(|error| sqlite_error("cannot read management database table catalog", error))?;
    while let Some(row) = rows
        .next()
        .map_err(|error| sqlite_error("cannot read management database table", error))?
    {
        let table = row
            .get_ref(0)
            .map_err(|error| sqlite_error("cannot read management database table name", error))?
            .as_str()
            .map_err(|_| invalid_data("management database table name is malformed"))?;
        missing.remove(table);
    }
    if !missing.is_empty() {
        return Err(invalid_data(
            "management database is missing a required schema table",
        ));
    }
    Ok(())
}

/// Verify all installed modules at startup, on inspection and at durable
/// management boundaries. Ordinary catalog reads only consume node metadata
/// and the selected records in their own transaction.
fn read_overview(connection: &Connection) -> io::Result<Overview> {
    read_overview_as(connection, APPLICATION_ID, SCHEMA_VERSION)
}

fn read_overview_as(connection: &Connection, namespace: i32, version: u32) -> io::Result<Overview> {
    let node = read_node_as(connection, namespace, version)?;
    require_tables(connection, version)?;
    endpoints::read_in(connection, &node.node_id)?;
    automation::validate_schema(connection)?;
    policy::read_state(connection)?;
    alerts::history::validate_schema(connection)?;
    notifications::validate_schema(connection)?;
    witness::validate_schema(connection)?;
    proxy_service::validate_schema(connection)?;
    if version == SCHEMA_VERSION {
        audit::validate_schema(connection)?;
    }
    Ok(node)
}

/// The live node identity, namespace and recovery binding are never cached.
/// Reading a user must not load service settings or webhook configuration.
fn read_node(connection: &Connection) -> io::Result<Overview> {
    read_node_as(connection, APPLICATION_ID, SCHEMA_VERSION)
}

fn read_node_as(connection: &Connection, namespace: i32, version: u32) -> io::Result<Overview> {
    let application_id: i32 = connection
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .map_err(|error| sqlite_error("cannot read management database namespace", error))?;
    if application_id != namespace {
        return Err(invalid_data("file is not a vproxy management database"));
    }
    let schema_version: u32 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|error| sqlite_error("cannot read management schema version", error))?;
    if schema_version != version {
        if schema_version == PREVIOUS_SCHEMA && namespace == APPLICATION_ID {
            return Err(invalid_data(
                "management schema 31 requires an offline upgrade; see vproxy manage upgrade --help",
            ));
        }
        return Err(invalid_data("unexpected management schema version"));
    }
    let (node_id, name, administrator_count, recovery): (
        NodeId,
        Name,
        u32,
        Option<recovery::Record>,
    ) = connection
        .query_row(
            "SELECT node_id, name, (SELECT count(*) FROM administrators), recovery
             FROM node_identity
             WHERE singleton=1 AND (SELECT count(*) FROM node_identity)=1",
            [],
            |row| {
                let recovery = serde_json::from_str(read_text(row, 3, 1024)?)
                    .map_err(|_| rusqlite::Error::InvalidQuery)?;
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, recovery))
            },
        )
        .map_err(|error| sqlite_error("cannot read management identity", error))?;
    if administrator_count == 0 {
        return Err(invalid_data("management database has no administrator"));
    }
    if let Some(record) = &recovery {
        record.validate(&node_id)?;
    }
    Ok(Overview {
        node_id,
        name,
        administrator_count,
        schema_version,
        sqlite_version: rusqlite::version(),
        recovery,
    })
}

// Tests that exercise real login supply their own password verifier.
#[cfg(test)]
pub(super) fn fixture_node(directory: &Path) -> io::Result<NodeId> {
    Ok(initialize(directory, &"test node".parse()?, "admin", "fixture PHC")?.node_id)
}

#[cfg(test)]
pub(super) struct TestNode {
    pub(super) directory: std::path::PathBuf,
    pub(super) id: NodeId,
    pub(super) administrator: AdminId,
}

#[cfg(test)]
impl TestNode {
    pub(super) fn new() -> io::Result<Self> {
        let directory =
            std::env::temp_dir().join(format!("vproxy-test-node-{}", NodeId::random()?));
        let id = fixture_node(&directory)?;
        let administrator = fixture_administrator(&directory)?;
        Ok(Self {
            directory,
            id,
            administrator,
        })
    }

    pub(super) fn coordinator(&self) -> io::Result<std::sync::Arc<super::policy::Coordinator>> {
        super::policy::Coordinator::new(
            self.directory.clone(),
            std::sync::Arc::new(lock(&self.directory)?),
        )
    }

    fn assertion(&self) -> admission::Assertion {
        admission::Assertion {
            node_id: self.id.clone(),
            epoch: crate::access::Revision::INITIAL,
        }
    }

    pub(super) fn writer(&self) -> Writer {
        Writer {
            peer: None,
            administrator: self.administrator.clone(),
            target: self.assertion(),
        }
    }

    fn enroll(&self, name: &str) -> io::Result<RemoteAuthorization> {
        let cert =
            rcgen::generate_simple_self_signed(vec![name.into()]).map_err(io::Error::other)?;
        let leaf = cert.cert.der().as_ref();
        register_peer(
            &self.directory,
            &NodeId::random()?,
            &name.parse()?,
            leaf,
            name,
            None,
        )?;
        authorize_peer(&self.directory, leaf)?
            .ok_or_else(|| invalid_data("test peer not registered"))?
            .verify(leaf.into())
    }
}

#[cfg(test)]
impl Drop for TestNode {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[cfg(test)]
pub(super) fn fixture_administrator(directory: &Path) -> io::Result<AdminId> {
    open_existing(directory, false)?
        .query_row("SELECT id FROM administrators", [], |row| row.get(0))
        .map_err(|error| sqlite_error("cannot read fixture administrator", error))
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

const MAX_AUDIT_RECORDS: u32 = 16_384;

/// All management audit tables use an INTEGER PRIMARY KEY for their sequence
/// (policy_revision for admission), so rowid is the persisted order even across
/// retained gaps. Callers supply a fixed schema name inside the edit transaction.
fn prune_audit(connection: &Connection, table: &'static str) -> io::Result<()> {
    connection
        .execute(
            &format!(
                "DELETE FROM {table} WHERE rowid IN (
                    SELECT rowid FROM {table} ORDER BY rowid DESC LIMIT -1 OFFSET ?1
                )"
            ),
            [MAX_AUDIT_RECORDS],
        )
        .map_err(|e| sqlite_error("cannot retain bounded management audit", e))?;
    Ok(())
}

/// SQLite bool conversion accepts any nonzero integer. Durable flags are 0 or 1.
fn read_bool(row: &Row<'_>, column: usize) -> rusqlite::Result<bool> {
    match row.get::<_, i64>(column)? {
        0 => Ok(false),
        1 => Ok(true),
        value => Err(rusqlite::Error::IntegralValueOutOfRange(column, value)),
    }
}

/// Borrow bounded SQL text until the caller needs to own a result.
fn read_text<'row>(
    row: &'row Row<'_>,
    column: impl rusqlite::RowIndex,
    maximum: usize,
) -> rusqlite::Result<&'row str> {
    let text = row.get_ref(column)?.as_str()?;
    if text.len() > maximum {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(text)
}

/// Uses only fixed context and numeric SQLite codes, never SQL or bound secrets.
fn sqlite_error(context: &'static str, error: impl Into<serde_rusqlite::Error>) -> io::Error {
    if let serde_rusqlite::Error::Rusqlite(rusqlite::Error::SqliteFailure(failure, _)) =
        error.into()
    {
        let kind = match failure.code {
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                io::ErrorKind::WouldBlock
            }
            rusqlite::ErrorCode::PermissionDenied | rusqlite::ErrorCode::ReadOnly => {
                io::ErrorKind::PermissionDenied
            }
            rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt => {
                io::ErrorKind::InvalidData
            }
            // All SQL in this module is fixed. SQLITE_ERROR on inspection is
            // typically a missing table/column, not an operator's SQL syntax.
            _ if failure.extended_code & 0xff == rusqlite::ffi::SQLITE_ERROR => {
                io::ErrorKind::InvalidData
            }
            _ => io::ErrorKind::Other,
        };
        io::Error::new(
            kind,
            format!("{context} (SQLite code {})", failure.extended_code),
        )
    } else {
        invalid_data(context)
    }
}
