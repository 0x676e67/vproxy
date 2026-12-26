//! Offline SQLite snapshots, not authorization rollback or disaster recovery.
//!
//! A final manifest marks a completed private package. Its unkeyed hash detects
//! changed bytes relative to that manifest, not an attacker's replacement of
//! both files, freshness, or permission to restore old identities/revocations.

use std::{
    ffi::OsStr,
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{
    Connection, OpenFlags, TransactionBehavior,
    backup::{Backup, StepResult},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    access::{PolicyData, valid_id},
    manage::{NodeId, SnapshotId, files},
};

use super::{
    APPLICATION_ID, DATABASE_NAME, Overview, PREVIOUS_SCHEMA, SCHEMA_VERSION, configure,
    invalid_data, lock, open_existing, read_overview, sqlite_error, update_lock, validate_database,
    validate_directory,
};

pub(in crate::manage) const MANIFEST_NAME: &str = "vproxy-backup.json";
const FORMAT_VERSION: u32 = 3;
pub(super) const ARCHIVE_FILE: &str = "vproxy-backup.sqlite3";
const BACKUP_ID: i32 = i32::from_be_bytes(*b"VPXB");
pub(super) const SNAPSHOT_ID: i32 = i32::from_be_bytes(*b"VPXS");
const MAX_MANIFEST_BYTES: usize = 4_096;

/// Non-secret metadata bound to the standalone database's exact bytes.
///
/// The database itself contains password verifiers and other sensitive state.
/// This format deliberately includes neither these values nor TLS/config files.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct BackupManifest {
    /// Package format, independent of the management database schema.
    pub(in crate::manage) format_version: u32,
    pub(in crate::manage) image: BackupImage,
    /// Explicitly supported source schema; verification never migrates a backup.
    pub(in crate::manage) schema_version: u32,
    /// Stable source identity, not an assertion that restoring it would be safe.
    pub(in crate::manage) node_id: NodeId,
    /// Exact standalone database size, checked before and after streaming it.
    pub(in crate::manage) database_bytes: u64,
    /// Lowercase SHA-256 of the database file, not a credential digest.
    pub(in crate::manage) database_sha256: String,
    /// This host's wall clock after copy/validation, not proof of age or ordering.
    pub(in crate::manage) created_at_unix_ms: u64,
}

/// A retained identity carries its own key pin and logical commitment. It uses
/// a distinct SQLite namespace even when copied out of its private package.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::manage) enum BackupImage {
    Database,
    Identity {
        id: SnapshotId,
        node_key_sha256: [u8; 32],
        database_content_sha256: String,
    },
}

impl BackupImage {
    fn namespace(&self) -> i32 {
        match self {
            Self::Database => BACKUP_ID,
            Self::Identity { .. } => SNAPSHOT_ID,
        }
    }
}

/// Make a standalone SQLite snapshot while holding both offline writer gates.
///
/// The source must already have the current schema. The output is a new private
/// directory outside the source tree, with an existing private parent. No path
/// is overwritten and no service is stopped automatically. Locks fail promptly;
/// SQLite's existing backup step/lock budgets apply, not a hard filesystem or
/// whole-command deadline. Failed output is retained privately for diagnosis
/// and may be incomplete; callers must choose a different new output to retry.
pub(in crate::manage) fn create_backup(
    directory: &Path,
    output: &Path,
) -> io::Result<BackupManifest> {
    validate_directory(directory)?;
    private_file(&directory.join(DATABASE_NAME))?;
    let output = output_path(directory, output)?;
    let _author = lock(directory)?;
    let _update = update_lock(directory)?;
    copy_locked(directory, &output, None)
}

/// Upgrade only a stopped, ready v31 database. Retain both locks and the
/// immediate transaction from verified backup through the schema commit.
pub(in crate::manage) fn upgrade(directory: &Path, output: &Path) -> io::Result<Overview> {
    validate_directory(directory)?;
    private_file(&directory.join(DATABASE_NAME))?;
    let output = output_path(directory, output)?;
    let _author = lock(directory)?;
    let _update = update_lock(directory)?;
    let mut source = super::open_database(directory, true)?;
    let tx = source
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| sqlite_error("cannot begin management upgrade", error))?;
    let before = super::read_overview_as(&tx, APPLICATION_ID, PREVIOUS_SCHEMA)?;
    super::recovery::ready_key(before.recovery.as_ref())?;
    write_package(directory, &output, before, BackupImage::Database)?;
    super::audit::create_schema(&tx)?;
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(|error| sqlite_error("cannot version upgraded management schema", error))?;
    let overview = read_overview(&tx)?;
    tx.commit()
        .map_err(|error| sqlite_error("cannot commit management upgrade", error))?;
    Ok(overview)
}

/// Copy under the source guards already held while collecting identity assets.
/// Only the archive copy receives a different SQLite application ID. Its
/// schema and rows stay intact, including any existing recovery provenance.
pub(in crate::manage) fn create_identity_snapshot(
    author: &super::Guard,
    update: &super::UpdateGuard,
    output: &Path,
    node_key_sha256: [u8; 32],
) -> io::Result<BackupManifest> {
    let directory = update.directory();
    author.ensure(directory)?;
    private_file(&directory.join(DATABASE_NAME))?;
    let output = output_path(directory, output)?;
    copy_locked(directory, &output, Some(node_key_sha256))
}

/// The caller holds both directory locks and an immediate transaction.
/// SQLite reads the committed state through a separate read-only connection.
pub(super) fn backup_existing(
    directory: &Path,
    backup_path: &Path,
    before: &Overview,
    image: Option<&BackupImage>,
) -> io::Result<()> {
    const BACKUP_TIMEOUT: Duration = Duration::from_secs(10);
    let invalid_input =
        |message: &'static str| io::Error::new(io::ErrorKind::InvalidInput, message);
    let parent = backup_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| invalid_input("backup requires an explicit private parent directory"))?;
    validate_directory(parent)?;
    let filename = backup_path
        .file_name()
        .ok_or_else(|| invalid_input("backup requires a filename"))?;
    if fs::canonicalize(parent)? == fs::canonicalize(directory)?
        && [
            DATABASE_NAME.to_owned(),
            ARCHIVE_FILE.to_owned(),
            MANIFEST_NAME.to_owned(),
            format!("{DATABASE_NAME}-wal"),
            format!("{DATABASE_NAME}-shm"),
            format!("{DATABASE_NAME}-journal"),
        ]
        .iter()
        .any(|reserved| {
            if cfg!(windows) {
                filename
                    .to_str()
                    .is_some_and(|name| name.eq_ignore_ascii_case(reserved))
            } else {
                filename == OsStr::new(reserved)
            }
        })
    {
        return Err(invalid_input(
            "backup cannot use a management database or sidecar path",
        ));
    }
    let file = super::create_database_file(backup_path)?;
    let source = open_existing(directory, false)?;
    let mut destination = super::open(backup_path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    configure(&destination)?;
    destination
        .pragma_update(None, "synchronous", "FULL")
        .map_err(|error| sqlite_error("cannot configure management backup durability", error))?;
    {
        let backup = Backup::new(&source, &mut destination)
            .map_err(|error| sqlite_error("cannot begin management backup", error))?;
        let started = Instant::now();
        loop {
            match backup
                .step(128)
                .map_err(|error| sqlite_error("cannot copy management backup", error))?
            {
                StepResult::Done => break,
                StepResult::More if started.elapsed() < BACKUP_TIMEOUT => {}
                StepResult::Busy | StepResult::Locked => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "management backup is busy",
                    ));
                }
                StepResult::More => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "management backup exceeded its deadline",
                    ));
                }
                _ => {
                    return Err(io::Error::other(
                        "management backup returned an unsupported state",
                    ));
                }
            }
        }
    }
    // A packaged copy must not serve as a second instance of the source,
    // even if an operator renames the SQLite file. Password reset is the one
    // caller that saves a plain, standalone database instead of a package.
    if let Some(image) = image {
        destination
            .pragma_update(None, "application_id", image.namespace())
            .map_err(|error| sqlite_error("cannot mark archived database", error))?;
    }
    // A backup must be independently restorable; do not leave its contents in a
    // destination WAL that an operator might overlook when copying the file.
    let journal: String = destination
        .pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))
        .map_err(|error| sqlite_error("cannot finalize standalone management backup", error))?;
    if !journal.eq_ignore_ascii_case("delete") {
        return Err(invalid_data("management backup is not standalone"));
    }
    let integrity: String = destination
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .map_err(|error| sqlite_error("cannot verify management backup integrity", error))?;
    let copied = super::read_overview_as(
        &destination,
        image.map_or(APPLICATION_ID, BackupImage::namespace),
        before.schema_version,
    )?;
    if integrity != "ok"
        || copied.node_id != before.node_id
        || copied.name != before.name
        || copied.administrator_count != before.administrator_count
    {
        return Err(invalid_data("management backup does not match the source"));
    }
    destination
        .close()
        .map_err(|(_, error)| sqlite_error("cannot close management backup", error))?;
    file.sync_all()?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn copy_locked(
    directory: &Path,
    output: &Path,
    node_key_sha256: Option<[u8; 32]>,
) -> io::Result<BackupManifest> {
    let mut source = open_existing(directory, true)?;
    // This excludes non-cooperating SQLite writers too. Backup reads through a
    // separate connection: SQLite does not allow backing up its writer handle.
    let transaction = source
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| sqlite_error("cannot begin offline backup snapshot", error))?;
    let overview = read_overview(&transaction)?;
    let image = match node_key_sha256 {
        Some(node_key_sha256) => BackupImage::Identity {
            id: SnapshotId::random()?,
            node_key_sha256,
            database_content_sha256: super::content::calculate_in(
                &transaction,
                overview.schema_version,
            )?,
        },
        None => BackupImage::Database,
    };
    let manifest = write_package(directory, output, overview, image)?;
    transaction
        .commit()
        .map_err(|error| sqlite_error("cannot complete offline backup snapshot", error))?;
    Ok(manifest)
}

fn write_package(
    directory: &Path,
    output: &Path,
    overview: Overview,
    image: BackupImage,
) -> io::Result<BackupManifest> {
    files::create_directory(output)?;
    let destination = output.join(ARCHIVE_FILE);
    backup_existing(directory, &destination, &overview, Some(&image))?;
    let (database_bytes, database_sha256) = fingerprint(&destination)?;
    let manifest = BackupManifest {
        format_version: FORMAT_VERSION,
        image,
        schema_version: overview.schema_version,
        node_id: overview.node_id,
        database_bytes,
        database_sha256,
        created_at_unix_ms: u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| io::Error::other("management backup clock is before the Unix epoch"))?
                .as_millis(),
        )
        .map_err(|_| io::Error::other("management backup clock exceeds its supported range"))?,
    };
    validate_snapshot(output, &manifest)?;
    let mut encoded = serde_json::to_vec_pretty(&manifest)
        .map_err(|_| io::Error::other("cannot encode management backup manifest"))?;
    encoded.push(b'\n');
    files::write(output, MANIFEST_NAME, &encoded)?;
    manifest.check_files(output)?;
    Ok(manifest)
}

/// Verify one completed package, without opening live state or restoring data.
///
/// Rejects sidecars, symbolic-link leaves, hard links/non-private Unix modes,
/// non-private Windows DACLs/reparse points, unknown namespace/schema,
/// manifest/size/hash mismatches and SQLite integrity/foreign-key failures. Typed
/// readers additionally validate access/routing/presets, peer summaries, owner
/// state and local traffic restoration seeds/counts. Retained event history
/// cannot restore live observations or node control authority. SQLite omits
/// CHECK expressions on read-only connections, so the typed readers validate
/// the rows used by restore. Verification neither authorizes a takeover nor
/// checks freshness. SQLite lock waits are bounded, the full scan is not.
pub(in crate::manage) fn verify_backup(input: &Path) -> io::Result<BackupManifest> {
    let (manifest, _) = restore_input(input)?;
    Ok(manifest)
}

/// Inspect one immutable input before using any of its rows for a new node.
pub(super) fn restore_input(input: &Path) -> io::Result<(BackupManifest, PolicyData)> {
    let manifest = read_manifest(input)?;
    compare_fingerprint(&input.join(ARCHIVE_FILE), &manifest)?;
    let policy = validate_snapshot(input, &manifest)?;
    manifest.check_files(input)?;
    Ok((manifest, policy))
}

impl BackupManifest {
    /// Also covers the time spent writing or checking snapshot assets.
    pub(in crate::manage) fn check_files(&self, input: &Path) -> io::Result<()> {
        compare_fingerprint(&input.join(ARCHIVE_FILE), self)?;
        if read_manifest(input)? != *self {
            return Err(invalid_data(
                "management backup changed while reading recovery input",
            ));
        }
        Ok(())
    }
}

fn read_manifest(input: &Path) -> io::Result<BackupManifest> {
    validate_directory(input)?;
    #[cfg(windows)]
    crate::windows_files::check_directory(input, true)?;
    let encoded = files::read(&input.join(MANIFEST_NAME), MAX_MANIFEST_BYTES, true)?;
    let manifest: BackupManifest = serde_json::from_slice(&encoded)
        .map_err(|_| invalid_data("management backup manifest is malformed"))?;
    if manifest.format_version != FORMAT_VERSION
        || !matches!(manifest.schema_version, PREVIOUS_SCHEMA | SCHEMA_VERSION)
        || !crate::manage::witness::digest(&manifest.database_sha256)
    {
        return Err(invalid_data(
            "management backup manifest is unsupported or malformed",
        ));
    }
    check_entries(input)?;
    Ok(manifest)
}

/// Resolve existing ancestors before claiming a single new package directory.
pub(super) fn output_path(source: &Path, output: &Path) -> io::Result<PathBuf> {
    let absolute = if output.is_absolute() {
        output.to_owned()
    } else {
        std::env::current_dir()?.join(output)
    };
    let parent = absolute.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "backup output requires a parent directory",
        )
    })?;
    validate_directory(parent)?;
    let name = absolute.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "backup output requires a new directory name",
        )
    })?;
    let resolved = fs::canonicalize(parent)?.join(name);
    let source = fs::canonicalize(source)?;
    if resolved.starts_with(&source) || source.starts_with(&resolved) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "backup output must be outside the management data directory and its ancestors",
        ));
    }
    Ok(resolved)
}

/// Refuse sidecars and extra leaves instead of allowing SQLite to replay them.
fn check_entries(directory: &Path) -> io::Result<()> {
    let mut count = 0_u8;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_name() != ARCHIVE_FILE && entry.file_name() != MANIFEST_NAME {
            return Err(invalid_data(
                "management backup contains unexpected files or sidecars",
            ));
        }
        private_file(&entry.path())?;
        count = count
            .checked_add(1)
            .ok_or_else(|| invalid_data("management backup contains too many files"))?;
    }
    if count != 2 {
        return Err(invalid_data("management backup is incomplete"));
    }
    Ok(())
}

fn private_file(path: &Path) -> io::Result<()> {
    validate_database(path)?;
    #[cfg(windows)]
    drop(crate::windows_files::open_shared_file(path)?);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fs::symlink_metadata(path)?.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "management backup files must not have hard links",
            ));
        }
    }
    Ok(())
}

/// Keep the Windows handle whose DACL, link count and object type were audited
/// for the actual bounded read. Parent paths still belong to the operator.
fn private_reader(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    return crate::windows_files::open_shared_file(path);
    #[cfg(not(windows))]
    {
        private_file(path)?;
        File::open(path)
    }
}

/// Hash bounded chunks and at most the initially observed file length plus one.
fn fingerprint(path: &Path) -> io::Result<(u64, String)> {
    let file = private_reader(path)?;
    let size = file.metadata()?.len();
    let mut reader = file.take(
        size.checked_add(1)
            .ok_or_else(|| invalid_data("management backup file is too large"))?,
    );
    let mut hash = Sha256::new();
    let mut bytes = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        bytes = bytes
            .checked_add(count as u64)
            .ok_or_else(|| invalid_data("management backup size overflow"))?;
        hash.update(&buffer[..count]);
    }
    if bytes != size || reader.get_ref().metadata()?.len() != size {
        return Err(invalid_data(
            "management backup changed during verification",
        ));
    }
    Ok((size, super::encode_sha256(&hash.finalize())))
}

fn compare_fingerprint(path: &Path, manifest: &BackupManifest) -> io::Result<()> {
    let (size, hash) = fingerprint(path)?;
    if size != manifest.database_bytes || hash != manifest.database_sha256 {
        return Err(invalid_data(
            "management backup size or SHA-256 does not match its manifest",
        ));
    }
    Ok(())
}

/// These metadata fields are outside the policy and history readers. Verify
/// their format without building a global catalog of unrelated identifiers.
fn validate_metadata_ids(connection: &Connection) -> io::Result<()> {
    let mut query = connection.prepare(
        "SELECT id FROM administrators
         UNION ALL SELECT meter_epoch FROM remote_traffic_sources WHERE meter_epoch IS NOT NULL
         UNION ALL SELECT listener_id FROM endpoint_audit
         UNION ALL SELECT source_administrator_id FROM endpoint_audit WHERE source_administrator_id IS NOT NULL"
    ).map_err(|error| sqlite_error("cannot inspect backup metadata", error))?;
    let ids = query
        .query_map([], |row| Ok(valid_id(row.get_ref(0)?.as_str()?)))
        .map_err(|error| sqlite_error("cannot read backup metadata", error))?;
    for valid in ids {
        if !valid.map_err(|error| sqlite_error("cannot decode backup metadata", error))? {
            return Err(invalid_data("management backup has a malformed identifier"));
        }
    }
    Ok(())
}

/// SQLite integrity/foreign-key checks and typed readers, without migration/repair.
fn validate_snapshot(directory: &Path, manifest: &BackupManifest) -> io::Result<PolicyData> {
    let mut database = open_snapshot(&directory.join(ARCHIVE_FILE))?;
    let connection = database
        .transaction()
        .map_err(|error| sqlite_error("cannot begin backup inspection", error))?;
    let overview = super::read_overview_as(
        &connection,
        manifest.image.namespace(),
        manifest.schema_version,
    )?;
    if overview.node_id != manifest.node_id {
        return Err(invalid_data(
            "management backup identity does not match its manifest",
        ));
    }
    sqlite_checks(&connection)?;
    if let BackupImage::Identity {
        id,
        node_key_sha256,
        database_content_sha256,
    } = &manifest.image
    {
        let pin = super::recovery::ready_key(overview.recovery.as_ref())?;
        // The archive format forbids reusing the node's encoded identity as a snapshot ID.
        if id.as_str() == overview.node_id.as_str()
            || pin.is_some_and(|pin| pin != *node_key_sha256)
            || super::content::calculate_in(&connection, manifest.schema_version)?
                != *database_content_sha256
        {
            return Err(invalid_data(
                "identity snapshot binding does not match its database",
            ));
        }
    }
    let policy = super::users::read_policy(&connection)?;
    super::operations::validate_snapshot(&connection, &overview)?;
    super::automation::validate_snapshot(&connection)?;
    super::policy::validate_audit(&connection, policy.revision)?;
    validate_metadata_ids(&connection)?;
    super::alerts::history::validate_snapshot(&connection, &overview.node_id)?;
    super::witness::validate_snapshot(&connection, &overview.node_id)?;
    super::proxy_service::validate_snapshot(&connection)?;
    super::secrets::validate_snapshot(&connection)?;
    super::peers::list_peers_in(&connection)?;
    super::control::read_ownership_in(&connection, &overview)?;
    super::traffic::restore_in(&connection, overview)?;
    connection
        .commit()
        .map_err(|error| sqlite_error("cannot finish backup inspection", error))?;
    Ok(policy)
}

fn open_snapshot(path: &Path) -> io::Result<Connection> {
    private_file(path)?;
    super::reject_orphan_sidecars(path)?;
    let mut header = [0_u8; 100];
    File::open(path)?.read_exact(&mut header)?;
    // immutable deliberately ignores WAL/locking. First require rollback-journal
    // format (header read/write versions 1), so a missing WAL is never mistaken
    // for a complete snapshot. No SQLite connection has been opened yet:
    // https://www.sqlite.org/fileformat.html#the_database_header
    if &header[..16] != b"SQLite format 3\0" || header[18] != 1 || header[19] != 1 {
        return Err(invalid_data(
            "management backup is not a standalone rollback-journal database",
        ));
    }
    // A normal READ_ONLY WAL connection may create sidecars. Only this private
    // package inspection uses immutable; live-store open semantics stay intact.
    // URL encoding prevents '?' / '#' in real paths becoming SQLite URI options:
    // https://www.sqlite.org/uri.html#uriimmutable
    let mut uri = url::Url::from_file_path(fs::canonicalize(path)?)
        .map_err(|_| invalid_data("management backup path cannot be encoded as a file URL"))?;
    uri.query_pairs_mut()
        .append_pair("mode", "ro")
        .append_pair("immutable", "1");
    let connection = Connection::open_with_flags(
        uri.as_str(),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|error| sqlite_error("cannot open immutable management backup", error))?;
    configure(&connection)?;
    let journal: String = connection
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .map_err(|error| sqlite_error("cannot inspect management backup journal mode", error))?;
    if !journal.eq_ignore_ascii_case("delete") {
        return Err(invalid_data(
            "management backup must use standalone DELETE journal mode",
        ));
    }
    Ok(connection)
}

pub(super) fn sqlite_checks(connection: &Connection) -> io::Result<()> {
    // Use integrity_check rather than quick_check for index/UNIQUE coverage.
    // SQLite 3.53.2 discards CHECK expressions on read-only connections in
    // sqlite3AddCheckConstraint; do not claim all CHECK constraints are covered.
    // Foreign keys are separately excluded by integrity_check itself:
    // https://www.sqlite.org/pragma.html#pragma_integrity_check
    let mut statement = connection
        .prepare("PRAGMA integrity_check")
        .map_err(|error| sqlite_error("cannot prepare management backup integrity check", error))?;
    let mut rows = statement
        .query([])
        .map_err(|error| sqlite_error("cannot check management backup integrity", error))?;
    let mut ok = false;
    while let Some(row) = rows
        .next()
        .map_err(|error| sqlite_error("cannot read management backup integrity result", error))?
    {
        let result: String = row.get(0).map_err(|error| {
            sqlite_error("cannot decode management backup integrity result", error)
        })?;
        if ok || result != "ok" {
            return Err(invalid_data(
                "management backup failed SQLite integrity checking",
            ));
        }
        ok = true;
    }
    if !ok {
        return Err(invalid_data(
            "management backup has no SQLite integrity result",
        ));
    }
    let mut statement = connection
        .prepare("PRAGMA foreign_key_check")
        .map_err(|error| {
            sqlite_error("cannot prepare management backup foreign-key check", error)
        })?;
    if statement
        .query([])
        .map_err(|error| sqlite_error("cannot check management backup foreign keys", error))?
        .next()
        .map_err(|error| sqlite_error("cannot read management backup foreign-key result", error))?
        .is_some()
    {
        return Err(invalid_data(
            "management backup failed SQLite foreign-key checking",
        ));
    }
    Ok(())
}
