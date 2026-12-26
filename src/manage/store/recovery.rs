//! Restore configuration as a new, initially quarantined node, never roll back
//! an existing identity. All writes stay offline and use the existing two gates.

use std::{collections::HashMap, io, path::Path};

use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    DATABASE_NAME, Overview, SCHEMA_VERSION, backup, configure, invalid_data, open, read_node,
    read_overview, sqlite_error, validate_database, validate_directory,
};
use crate::access::{
    Id, MAX_USERS, Name, PolicyData, Revision, UserRecord,
    routing::{
        AddressRecord, MAX_ADDRESSES, MAX_POOLS, MAX_PREFIXES, PoolRecord, PrefixRecord,
        ResourceState,
    },
};
use crate::manage::{NodeId, RecoveryId, files};

/// Caller-generated fresh node key and CSR. Neither secret key nor its PEM is
/// ever included in status, errors, audit or backup manifests. The store checks
/// the written key's SPKI hash before committing the recovery record.
pub(in crate::manage) struct Identity {
    pub(in crate::manage) key_pem: Zeroizing<String>,
    pub(in crate::manage) request_pem: String,
    pub(in crate::manage) public_key_sha256: [u8; 32],
}

/// A restored node needs one explicit review. Ready starts no server.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::manage) enum Phase {
    PendingReview,
    Ready,
}

/// Non-secret provenance and counts of the imported live-object draft subset.
/// Deleted/retired history, health and all old authorization are excluded.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub(in crate::manage) id: RecoveryId,
    pub(in crate::manage) source_node_id: NodeId,
    pub(in crate::manage) source_schema_version: u32,
    pub(in crate::manage) source_database_sha256: String,
    pub(in crate::manage) phase: Phase,
    pub(in crate::manage) node_key_sha256: [u8; 32],
    pub(in crate::manage) imported_users: u32,
    pub(in crate::manage) imported_prefixes: u32,
    pub(in crate::manage) imported_addresses: u32,
    pub(in crate::manage) imported_pools: u32,
}

impl Record {
    /// A native node has no recovery data. A restore writes one complete record
    /// with its drafts, then changes its phase in the review transaction.
    fn save(&self, transaction: &rusqlite::Transaction<'_>) -> io::Result<()> {
        let json = serde_json::to_string(self).map_err(|_| corrupt())?;
        let changed = transaction
            .execute(
                "UPDATE node_identity SET recovery=?1 WHERE singleton=1",
                [json],
            )
            .map_err(|error| sqlite_error("cannot write recovery provenance", error))?;
        if changed != 1 {
            return Err(corrupt());
        }
        Ok(())
    }

    pub(super) fn validate(&self, node: &NodeId) -> io::Result<()> {
        // A recovery receipt cannot reuse either node's encoded identity.
        if self.id.as_str() == node.as_str()
            || self.id.as_str() == self.source_node_id.as_str()
            || node == &self.source_node_id
            || !matches!(
                self.source_schema_version,
                super::PREVIOUS_SCHEMA | SCHEMA_VERSION
            )
            || !crate::manage::witness::digest(&self.source_database_sha256)
            || self.imported_users as usize > MAX_USERS
            || self.imported_prefixes as usize > MAX_PREFIXES
            || self.imported_addresses as usize > MAX_ADDRESSES
            || self.imported_pools as usize > MAX_POOLS
        {
            return Err(corrupt());
        }
        Ok(())
    }
}

/// Check once under the serve-lifetime author before egress preparation/binds.
/// Native nodes need no pin; recovered Ready nodes must keep their new
/// key pin. Pending state returns PermissionDenied and does not mutate anything.
pub(in crate::manage) fn startup(directory: &Path) -> io::Result<(Overview, Option<[u8; 32]>)> {
    super::reject_archive_directory(directory)?;
    let overview = super::inspect(directory)?;
    let key = ready_key(overview.recovery.as_ref())?;
    Ok((overview, key))
}

pub(super) fn ready_key(recovery: Option<&Record>) -> io::Result<Option<[u8; 32]>> {
    match recovery {
        Some(record) if record.phase != Phase::Ready => Err(pending()),
        Some(record) => Ok(Some(record.node_key_sha256)),
        None => Ok(None),
    }
}

/// Common write admission; recovery/finalize use explicit private connections.
pub(super) fn require_writable(connection: &Connection) -> io::Result<()> {
    ready_key(read_node(connection)?.recovery.as_ref()).map(drop)
}

/// Import only validated configuration drafts into a new private directory.
/// Supported source packages are immutable and rechecked after typed reads.
/// A new node, administrator and meter are created exactly as in ordinary setup.
/// Only the live user and IPAM drafts receive new IDs. Remap prefix references
/// and pool members within this import. No credentials or grants are transferred.
/// Users start disabled and addresses and pools start draining. The new database
/// is gated for review until finalization. Failure leaves the private destination
/// in place without publishing partial drafts or starting a service.
pub(in crate::manage) fn restore(
    input: &Path,
    directory: &Path,
    name: &Name,
    administrator: &str,
    phc: &str,
    identity: Identity,
) -> io::Result<Overview> {
    if identity.key_pem.is_empty()
        || identity.key_pem.len() > 64 * 1024
        || identity.request_pem.is_empty()
        || identity.request_pem.len() > 64 * 1024
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "recovery key and CSR must be nonempty bounded PEM material",
        ));
    }
    let output = backup::output_path(input, directory)?;
    let (manifest, source) = backup::restore_input(input)?;
    let drafts = Drafts::prepare(source)?;
    let record = Record {
        id: RecoveryId::random()?,
        source_node_id: manifest.node_id,
        source_schema_version: manifest.schema_version,
        source_database_sha256: manifest.database_sha256,
        phase: Phase::PendingReview,
        node_key_sha256: identity.public_key_sha256,
        imported_users: count(drafts.users.len())?,
        imported_prefixes: count(drafts.prefixes.len())?,
        imported_addresses: count(drafts.addresses.len())?,
        imported_pools: count(drafts.pools.len())?,
    };
    files::create_directory(&output)?;
    super::initialize_with(&output, name, administrator, phc, |connection| {
        drafts.write(connection)?;
        connection
            .execute(
                "UPDATE traffic_state SET loss_possible=1,history_gap=1 WHERE singleton=1",
                [],
            )
            .map_err(|error| sqlite_error("cannot mark recovery history discontinuity", error))?;
        record.save(connection)?;
        files::write(&output, "node.key", identity.key_pem.as_bytes())?;
        files::write(&output, "node.csr", identity.request_pem.as_bytes())?;
        check_key(&output, &record)?;
        let overview = read_node(connection)?;
        if overview.recovery.as_ref() != Some(&record) {
            return Err(invalid_data(
                "recovery provenance does not match its safe baseline",
            ));
        }
        baseline(connection, overview.administrator_count, &record)
    })
}

fn check_key(directory: &Path, record: &Record) -> io::Result<()> {
    if super::super::tls::node_key_sha256(&directory.join("node.key"))? != record.node_key_sha256 {
        return Err(invalid_data(
            "recovery node key does not match its public key pin",
        ));
    }
    Ok(())
}

/// Offline acknowledgement of this exact pending recovery, never activation of
/// proxy users or node grants. Both locks outlive commit; full RW SQLite/FK and
/// typed safe-baseline checks run before changing phase. Actual private key SPKI
/// must match its persistent pin. Failures/unknown commit outcomes are not
/// retried; inspect status. Ready retains provenance and the pin on every start.
pub(in crate::manage) fn finalize(directory: &Path, id: &RecoveryId) -> io::Result<Overview> {
    super::reject_archive_directory(directory)?;
    validate_directory(directory)?;
    let _author = super::lock(directory)?;
    let _update = super::update_lock(directory)?;
    validate_database(&directory.join(DATABASE_NAME))?;
    let mut connection = open(
        &directory.join(DATABASE_NAME),
        OpenFlags::SQLITE_OPEN_READ_WRITE,
    )?;
    configure(&connection)?;
    connection
        .pragma_update(None, "synchronous", "FULL")
        .map_err(|error| sqlite_error("cannot configure recovery durability", error))?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| sqlite_error("cannot begin recovery finalization", error))?;
    let mut overview = read_overview(&transaction)?;
    let record = overview.recovery.as_mut().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "node has no pending recovery")
    })?;
    if &record.id != id {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "recovery ID changed; inspect status",
        ));
    }
    if record.phase != Phase::PendingReview {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "recovery was already finalized; inspect status",
        ));
    }
    check_key(directory, record)?;
    baseline(&transaction, overview.administrator_count, record)?;
    record.phase = Phase::Ready;
    record.save(&transaction)?;
    transaction
        .commit()
        .map_err(|error| sqlite_error("cannot commit recovery finalization", error))?;
    Ok(overview)
}

/// Only these four collections cross the restore boundary. Credentials, old
/// grants, maintenance settings and presets are dropped with the source policy.
struct Drafts {
    users: Vec<UserRecord>,
    prefixes: Vec<PrefixRecord>,
    addresses: Vec<AddressRecord>,
    pools: Vec<PoolRecord>,
}

impl Drafts {
    fn prepare(source: PolicyData) -> io::Result<Self> {
        let mut users = source.users;
        users.retain(|user| !user.deleted);
        for user in &mut users {
            user.id = Id::random()?;
        }

        let mut prefixes = source.routing.prefixes;
        let mut prefix_ids = HashMap::new();
        prefixes.retain(|entry| !entry.retired);
        for entry in &mut prefixes {
            let old = std::mem::replace(&mut entry.id, Id::random()?);
            prefix_ids.insert(old, entry.id.clone());
            entry.revision = Revision::INITIAL;
        }

        let mut addresses = source.routing.addresses;
        let mut address_ids = HashMap::new();
        addresses.retain_mut(|entry| {
            if entry.state == ResourceState::Retired {
                return false;
            }
            if let Some(id) = &mut entry.prefix_id {
                let Some(new) = prefix_ids.get(id) else {
                    return false;
                };
                id.clone_from(new);
            }
            true
        });
        for entry in &mut addresses {
            let old = std::mem::replace(&mut entry.id, Id::random()?);
            address_ids.insert(old, entry.id.clone());
            entry.state = ResourceState::Draining;
            entry.revision = Revision::INITIAL;
        }

        let mut pools = source.routing.pools;
        pools.retain(|entry| entry.state != ResourceState::Retired);
        for entry in &mut pools {
            entry.id = Id::random()?;
            entry.members.retain_mut(|id| {
                let Some(new) = address_ids.get(id) else {
                    return false;
                };
                id.clone_from(new);
                true
            });
            entry.state = ResourceState::Draining;
            entry.revision = Revision::INITIAL;
        }
        Ok(Self {
            users,
            prefixes,
            addresses,
            pools,
        })
    }

    /// The initialized database already has a fresh policy. Add disabled users
    /// with empty grants and native presets, then load and validate it once.
    fn write(self, connection: &Connection) -> io::Result<()> {
        for user in self.users {
            super::users::insert_user(
                connection,
                &user.id,
                &user.name,
                user.concurrent_limit,
                None,
            )?;
        }
        for prefix in self.prefixes {
            prefix.save(connection)?;
        }
        for address in self.addresses {
            address.save(connection)?;
        }
        for pool in self.pools {
            pool.insert(connection)?;
        }
        Ok(())
    }
}

fn baseline(connection: &Connection, administrator_count: u32, record: &Record) -> io::Result<()> {
    backup::sqlite_checks(connection)?;
    let extra: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type IN('trigger','view'))",
            [],
            |row| row.get(0),
        )
        .map_err(|error| sqlite_error("cannot inspect recovery schema objects", error))?;
    if extra {
        return Err(invalid_data(
            "recovery schema contains unexpected executable objects",
        ));
    }
    if administrator_count != 1 || super::notifications::validate_schema(connection)? != 0 {
        return Err(corrupt());
    }
    super::alerts::history::require_empty(connection)?;
    let policy = super::users::read_policy(connection)?;
    if policy.revision != Revision::INITIAL
        || !policy.accepting
        || !policy.credentials.is_empty()
        || count(policy.users.len())? != record.imported_users
        || count(policy.routing.prefixes.len())? != record.imported_prefixes
        || count(policy.routing.addresses.len())? != record.imported_addresses
        || count(policy.routing.pools.len())? != record.imported_pools
        || policy
            .users
            .iter()
            .any(|u| u.active || u.deleted || !u.protocols.is_empty())
        || policy.routing.prefixes.iter().any(|p| p.retired)
        || policy
            .routing
            .addresses
            .iter()
            .any(|a| a.state != ResourceState::Draining)
        || policy
            .routing
            .pools
            .iter()
            .any(|p| p.state != ResourceState::Draining)
        || policy
            .routing
            .permissions
            .iter()
            .any(|p| p.legacy_allowed || !p.exits.is_empty() || !p.pools.is_empty())
        || policy
            .presets
            .users
            .iter()
            .any(|p| p.default_preset.is_some() || !p.allowed_presets.is_empty())
        || policy
            .presets
            .pools
            .iter()
            .any(|p| p.default_preset.is_some())
    {
        return Err(invalid_data(
            "recovery drafts no longer satisfy the disabled baseline",
        ));
    }
    // The restore transaction starts with no authority or history. Recheck
    // that invariant before acknowledging a previously persisted draft.
    let valid: bool = connection
        .query_row(
            "SELECT (SELECT count(*)=1 AND max(epoch)=1 AND controller_node_id IS NULL
                        AND administrator_id IS NULL FROM control_ownership)
            AND (SELECT applied_revision IS NULL FROM proxy_policy_state WHERE singleton=1)
            AND (SELECT revision=1 AND digest='' FROM endpoint_state WHERE singleton=1)
            AND (SELECT cursor=0 AND run_id IS NULL AND clean=1 AND loss_possible=1
                        AND history_gap=1 AND window_count=0
                 FROM traffic_state WHERE singleton=1)
            AND NOT EXISTS(SELECT 1 FROM peers)
            AND NOT EXISTS(SELECT 1 FROM peer_certificates)
            AND NOT EXISTS(SELECT 1 FROM peer_audit)
            AND NOT EXISTS(SELECT 1 FROM proxy_policy_audit)
            AND NOT EXISTS(SELECT 1 FROM proxy_service_operations)
            AND NOT EXISTS(SELECT 1 FROM managed_targets)
            AND NOT EXISTS(SELECT 1 FROM controller_audit)
            AND NOT EXISTS(SELECT 1 FROM administrator_audit)
            AND NOT EXISTS(SELECT 1 FROM security_audit)
            AND NOT EXISTS(SELECT 1 FROM user_operations)
            AND NOT EXISTS(SELECT 1 FROM automation_principals)
            AND NOT EXISTS(SELECT 1 FROM automation_audit)
            AND NOT EXISTS(SELECT 1 FROM endpoint_overrides)
            AND NOT EXISTS(SELECT 1 FROM endpoint_audit)
            AND NOT EXISTS(SELECT 1 FROM traffic_series)
            AND NOT EXISTS(SELECT 1 FROM traffic_windows)
            AND NOT EXISTS(SELECT 1 FROM remote_traffic_sources)",
            [],
            |row| row.get(0),
        )
        .map_err(|error| sqlite_error("cannot inspect recovery namespaces", error))?;
    if !valid {
        return Err(corrupt());
    }
    Ok(())
}

fn count(value: usize) -> io::Result<u32> {
    u32::try_from(value).map_err(|_| corrupt())
}
fn corrupt() -> io::Error {
    invalid_data("management recovery state is malformed")
}
fn pending() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "management recovery is pending; inspect its phase before selecting a recovery workflow",
    )
}

#[cfg(test)]
mod tests {
    use super::super::open_existing;
    use super::*;
    use crate::access::{
        presets::UserPreset,
        routing::{AddressFamily, RoutePermission},
    };
    use crate::manage::store::{self, RoutingMutation, apply_policy};
    use crate::manage::views::Entity;
    use std::{fs, path::PathBuf};

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    const PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$Zml4dHVyZQ";

    /// Owns one exclusively created private temporary leaf and no caller paths.
    struct Fixture {
        root: PathBuf,
        source: PathBuf,
        package: PathBuf,
        output: PathBuf,
    }
    impl Fixture {
        fn populated() -> Result<Self, Box<dyn std::error::Error>> {
            let root = std::env::temp_dir()
                .join(format!("vproxy-safe-recovery-{}", RecoveryId::random()?));
            files::create_directory(&root)?;
            let fixture = Self {
                source: root.join("source"),
                package: root.join("package"),
                output: root.join("restored"),
                root,
            };
            let node =
                store::initialize(&fixture.source, &"source node".parse()?, "old-admin", PHC)?
                    .node_id;
            let writer = store::Writer {
                peer: None,
                administrator: store::fixture_administrator(&fixture.source)?,
                target: store::admission::Assertion {
                    node_id: node.clone(),
                    epoch: Revision::INITIAL,
                },
            };
            let gate = store::update_lock(&fixture.source)?;
            let user = store::users::fixture_identity(&gate, &writer)?.user.id;
            let route = |revision, mutation: RoutingMutation| {
                apply_policy(&gate, &writer, Revision::new(revision)?, mutation)
                    .map(|edit| edit.value)
            };
            let Entity::Prefix(prefix) = route(
                3,
                RoutingMutation::CreatePrefix {
                    name: "inventory".parse()?,
                    cidr: "127.0.0.0/8".parse()?,
                },
            )?
            else {
                panic!("prefix fixture")
            };
            let Entity::Address(address) = route(
                4,
                RoutingMutation::CreateAddress {
                    name: "loopback".parse()?,
                    ip: "127.0.0.1".parse()?,
                    prefix_id: Some(prefix.id),
                },
            )?
            else {
                panic!("address fixture")
            };
            let Entity::Pool(pool) = route(
                5,
                RoutingMutation::CreatePool {
                    name: "pool".parse()?,
                    family: AddressFamily::V4,
                },
            )?
            else {
                panic!("pool fixture")
            };
            route(
                6,
                RoutingMutation::AddPoolMember {
                    pool_id: pool.id.clone(),
                    address_id: address.id.clone(),
                },
            )?;
            route(
                7,
                RoutingMutation::SetRoutePermission {
                    permission: RoutePermission {
                        user_id: user.clone(),
                        legacy_allowed: true,
                        exits: vec![address.id],
                        pools: vec![pool.id],
                    },
                },
            )?;
            apply_policy(
                &gate,
                &writer,
                Revision::new(8)?,
                UserPreset {
                    user_id: user,
                    default_preset: Some(crate::ebpf::Profile::Windows),
                    allowed_presets: vec![crate::ebpf::Profile::Windows],
                },
            )?;
            let bind = std::net::SocketAddr::from(([127, 0, 0, 1], 18080));
            let protocol = crate::manage::proxy::Protocol::Http;
            let listener = store::endpoints::ListenerKey {
                id: crate::manage::proxy::endpoint_id(&node, protocol, bind),
                protocol,
                bind,
                configured_public_address: Some("old.example:18080".into()),
            };
            let inventory = store::endpoints::Inventory::new(&node, vec![listener])?;
            let revision = store::endpoints::configure(&gate, &inventory)?;
            store::endpoints::change(
                &gate,
                &writer,
                revision,
                &inventory,
                &store::endpoints::Change {
                    generation: inventory.digest.clone(),
                    listener_id: inventory.listeners[0].id.clone(),
                    selection: store::endpoints::AddressSelection::Custom {
                        public_address: "old-public.example:443".into(),
                    },
                },
            )?;
            drop(gate);
            store::create_backup(&fixture.source, &fixture.package)?;
            Ok(fixture)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn restore_creates_new_disabled_drafts_and_persistent_gate_then_finalizes() -> TestResult {
        let fixture = Fixture::populated()?;
        assert!(store::lock(&fixture.package).is_err());
        store::verify_backup(&fixture.package)?;
        let source_database = fs::read(fixture.package.join(backup::ARCHIVE_FILE))?;
        let source_manifest = fs::read(fixture.package.join(backup::MANIFEST_NAME))?;
        let source = store::load_policy(&fixture.source)?;
        let parameters = crate::manage::setup::node_request_parameters("new.invalid")?;
        let restored = restore(
            &fixture.package,
            &fixture.output,
            &"new node".parse()?,
            "new-admin",
            "new fixture PHC",
            crate::manage::recovery::new_identity(parameters)?,
        )?;
        assert_ne!(restored.node_id, store::inspect(&fixture.source)?.node_id);
        let endpoint_state = store::endpoints::read(&fixture.output)?;
        assert!(endpoint_state.digest.is_empty());
        assert!(endpoint_state.overrides.is_empty());
        let record = restored.recovery.unwrap();
        assert_eq!(record.phase, Phase::PendingReview);
        assert_eq!(
            (
                record.imported_users,
                record.imported_prefixes,
                record.imported_addresses,
                record.imported_pools
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(
            startup(&fixture.output).err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            open_existing(&fixture.output, true).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let policy = store::load_policy(&fixture.output)?;
        assert!(
            policy
                .users
                .iter()
                .all(|user| !user.active && user.protocols.is_empty())
        );
        assert!(policy.credentials.is_empty());
        // The public catalog must reflect the re-keyed pool membership, but
        // none of the previous user's routing authority.
        let catalog = store::Catalog::local(&fixture.output);
        fn page<C>(after: Option<C>) -> store::PageRequest<C> {
            store::PageRequest { after, limit: 1 }
        }
        let pools = catalog.pools(page(None))?;
        let pool = &pools.items[0];
        assert_eq!(pool.member_count, 1);
        let members = catalog.pool_members(&pool.pool.id, page(None))?;
        assert_eq!(members.items, policy.routing.pools[0].members);
        let end = catalog.pool_members(&pool.pool.id, page(members.items.into_iter().next()))?;
        assert!(end.items.is_empty() && end.next_cursor.is_none());
        let (_, grants) = catalog.route_permission(&policy.users[0].id)?;
        assert!(!grants.legacy_allowed && grants.exits.is_empty() && grants.pools.is_empty());
        let destination = open(
            &fixture.output.join(DATABASE_NAME),
            OpenFlags::SQLITE_OPEN_READ_WRITE,
        )?;
        assert_ne!(policy.users[0].id, source.users[0].id);
        assert_ne!(
            policy.routing.addresses[0].id,
            source.routing.addresses[0].id
        );
        assert_ne!(pool.pool.id, source.routing.pools[0].id);
        assert_eq!(
            policy.routing.addresses[0].prefix_id.as_ref(),
            Some(&policy.routing.prefixes[0].id)
        );
        let phc: String =
            destination.query_row("SELECT password_hash FROM administrators", [], |row| {
                row.get(0)
            })?;
        assert_eq!(phc, "new fixture PHC");
        assert!(fs::metadata(fixture.output.join("node.csr"))?.len() > 0);
        // A changed draft cannot be acknowledged just by knowing its ID.
        destination.execute("UPDATE proxy_users SET active=1", [])?;
        assert!(finalize(&fixture.output, &record.id).is_err());
        destination.execute("UPDATE proxy_users SET active=0", [])?;
        drop(destination);
        assert!(finalize(&fixture.output, &RecoveryId::random()?).is_err());
        let ready = finalize(&fixture.output, &record.id)?;
        assert_eq!(ready.recovery.as_ref().unwrap().phase, Phase::Ready);
        assert_eq!(startup(&fixture.output)?.1, Some(record.node_key_sha256));
        assert!(open_existing(&fixture.output, true).is_ok());
        assert!(finalize(&fixture.output, &record.id).is_err());

        // A snapshot preserves reviewed provenance, even though its SQLite
        // namespace prevents the file from becoming a live management store.
        let archive = fixture.root.join("identity");
        store::create_identity_snapshot(
            &store::lock(&fixture.output)?,
            &store::update_lock(&fixture.output)?,
            &archive,
            record.node_key_sha256,
        )?;
        store::verify_backup(&archive)?;
        let snapshot = archive.join(backup::ARCHIVE_FILE);
        let db = open(&snapshot, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let retained = store::read_overview_as(&db, backup::SNAPSHOT_ID, SCHEMA_VERSION)?;
        assert_eq!(retained.recovery, ready.recovery);
        assert!(read_node(&db).is_err());
        drop(db);
        assert!(startup(&archive).is_err());
        assert_eq!(
            fs::read(fixture.package.join(backup::ARCHIVE_FILE))?,
            source_database
        );
        assert_eq!(
            fs::read(fixture.package.join(backup::MANIFEST_NAME))?,
            source_manifest
        );
        Ok(())
    }
}
