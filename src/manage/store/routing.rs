//! Finite egress inventory and per-user routing permissions.
//!
//! All writes run inside the existing policy CAS/owner transaction. IPs and IDs
//! remain tombstones, and no table or API attempts to configure the host network.

use super::{
    Catalog, Page, PageRequest,
    policy::{Edit, PolicyEdit, Recorded, require_capacity, rows},
    sqlite_error,
};
use crate::access::{
    AddressId, Id, MAX_USERS, Name, PoolId, PrefixId, Revision, UserId,
    presets::PoolPreset,
    routing::{
        self as model, AddressFamily, AddressRecord, PoolRecord, PrefixRecord, ResourceState,
        RoutePermission, RoutingData,
    },
};
use crate::manage::{contract, views::Entity};
use rusqlite::{Connection, OptionalExtension, Params, ToSql, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{collections::HashMap, io, net::IpAddr, path::Path};

pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection.execute_batch("CREATE TABLE routing_prefixes(id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=22),name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),cidr TEXT NOT NULL UNIQUE,retired INTEGER NOT NULL CHECK(retired IN(0,1)),revision INTEGER NOT NULL CHECK(revision>=1)) STRICT;
    CREATE TABLE routing_addresses(id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=22),name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),address TEXT NOT NULL UNIQUE,prefix_id TEXT REFERENCES routing_prefixes(id) ON DELETE RESTRICT,state TEXT NOT NULL CHECK(state IN('active','draining','retired')),revision INTEGER NOT NULL CHECK(revision>=1)) STRICT;
    CREATE TABLE routing_pools(id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=22),name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),family TEXT NOT NULL CHECK(family IN('v4','v6')),state TEXT NOT NULL CHECK(state IN('active','draining','retired')),revision INTEGER NOT NULL CHECK(revision>=1)) STRICT;
    CREATE TABLE routing_pool_members(pool_id TEXT NOT NULL REFERENCES routing_pools(id) ON DELETE RESTRICT,address_id TEXT NOT NULL REFERENCES routing_addresses(id) ON DELETE RESTRICT,PRIMARY KEY(pool_id,address_id)) STRICT;
    CREATE TABLE routing_permissions(user_id TEXT PRIMARY KEY NOT NULL REFERENCES proxy_users(id) ON DELETE RESTRICT,legacy_allowed INTEGER NOT NULL CHECK(legacy_allowed IN(0,1))) STRICT;
    CREATE TABLE routing_exit_grants(user_id TEXT NOT NULL REFERENCES routing_permissions(user_id) ON DELETE RESTRICT,address_id TEXT NOT NULL REFERENCES routing_addresses(id) ON DELETE RESTRICT,PRIMARY KEY(user_id,address_id)) STRICT;
    CREATE TABLE routing_pool_grants(user_id TEXT NOT NULL REFERENCES routing_permissions(user_id) ON DELETE RESTRICT,pool_id TEXT NOT NULL REFERENCES routing_pools(id) ON DELETE RESTRICT,PRIMARY KEY(user_id,pool_id)) STRICT;")
    .map_err(|error|sqlite_error("cannot create finite routing schema",error))
}

/// A list only needs the membership count. Loading the member IDs is a separate query.
#[derive(Deserialize)]
pub(in crate::manage) struct PoolSummary {
    #[serde(flatten)]
    pub(in crate::manage) pool: PoolRecord,
    pub(in crate::manage) member_count: usize,
}

impl Catalog<'_> {
    pub(in crate::manage) fn prefixes(
        self,
        page: PageRequest<PrefixId>,
    ) -> io::Result<Page<PrefixRecord>> {
        self.versioned(|db, revision| {
            let rows = select::<PrefixRecord>(
                db,
                "SELECT * FROM routing_prefixes WHERE id > ?1 ORDER BY id LIMIT ?2",
                params![page.start(), page.fetch_limit()],
            )?;
            for prefix in &rows {
                check_revision(prefix.revision, revision)?;
            }
            Ok(page.finish(revision, rows, |prefix| &prefix.id))
        })
    }

    pub(in crate::manage) fn addresses(
        self,
        page: PageRequest<AddressId>,
    ) -> io::Result<Page<AddressRecord>> {
        self.versioned(|db, revision| {
            let rows = select::<AddressRecord>(
                db,
                "SELECT * FROM routing_addresses WHERE id > ?1 ORDER BY id LIMIT ?2",
                params![page.start(), page.fetch_limit()],
            )?;
            for address in &rows {
                check_address(address, revision)?;
            }
            Ok(page.finish(revision, rows, |address| &address.id))
        })
    }

    pub(in crate::manage) fn address(
        self,
        id: &AddressId,
    ) -> io::Result<(Revision, AddressRecord)> {
        self.versioned(|db, revision| {
            let address = resource(db, id)?;
            check_address(&address, revision)?;
            Ok((revision, address))
        })
    }

    pub(in crate::manage) fn pools(
        self,
        page: PageRequest<PoolId>,
    ) -> io::Result<Page<PoolSummary, PoolId>> {
        self.versioned(|db, revision| {
            let rows = select::<PoolSummary>(
                db,
                "SELECT p.*, count(m.address_id) AS member_count FROM routing_pools p
                     LEFT JOIN routing_pool_members m ON m.pool_id = p.id
                     WHERE p.id > ?1 GROUP BY p.id ORDER BY p.id LIMIT ?2",
                params![page.start(), page.fetch_limit()],
            )?;
            for summary in &rows {
                check_revision(summary.pool.revision, revision)?;
                if summary.member_count > model::MAX_ADDRESSES {
                    return Err(corrupt());
                }
            }
            Ok(page.finish(revision, rows, |entry| &entry.pool.id))
        })
    }

    pub(in crate::manage) fn pool_members(
        self,
        id: &PoolId,
        page: PageRequest<AddressId>,
    ) -> io::Result<Page<AddressId, AddressId>> {
        self.versioned(|db, revision| {
            // An empty page (including a cursor beyond the end) still names an existing pool.
            let pool = resource(db, id)?;
            check_revision(pool.revision, revision)?;
            let ids = select(
                db,
                "SELECT address_id FROM routing_pool_members
                 WHERE pool_id=?1 AND address_id>?2 ORDER BY address_id LIMIT ?3",
                params![id, page.start(), page.fetch_limit()],
            )?;
            Ok(page.finish(revision, ids, |id| id))
        })
    }

    pub(in crate::manage) fn route_permission(
        self,
        user: &UserId,
    ) -> io::Result<(Revision, RoutePermission)> {
        self.versioned(|db, revision| {
            let mut permission = db
                .query_row(
                    "SELECT p.user_id, p.legacy_allowed
                     FROM proxy_users u LEFT JOIN routing_permissions p ON p.user_id=u.id
                     WHERE u.id=?1",
                    [user],
                    read_permission,
                )
                .optional()
                .map_err(|error| sqlite_error("cannot read route permission", error))?
                .ok_or_else(missing)?;
            permission.exits = grants(db, user)?;
            permission.pools = grants(db, user)?;
            Ok((revision, permission))
        })
    }
}

fn check_revision(revision: Revision, current: Revision) -> io::Result<()> {
    if revision > current {
        return Err(corrupt());
    }
    Ok(())
}

fn check_address(address: &AddressRecord, revision: Revision) -> io::Result<()> {
    if !model::valid_ip(address.ip) {
        return Err(corrupt());
    }
    check_revision(address.revision, revision)
}

fn read_permission(row: &rusqlite::Row<'_>) -> rusqlite::Result<RoutePermission> {
    Ok(RoutePermission {
        user_id: row.get(0)?,
        legacy_allowed: super::read_bool(row, 1)?,
        exits: Vec::new(),
        pools: Vec::new(),
    })
}

/// Health needs the complete inventory and validated relationships.
pub(in crate::manage) fn routing_data(directory: &Path) -> io::Result<(Revision, RoutingData)> {
    Catalog::local(directory).versioned(|connection, revision| {
        let data = read(connection)?;
        let users = select::<UserId>(
            connection,
            "SELECT id FROM proxy_users LIMIT ?1",
            [MAX_USERS + 1],
        )?;
        if users.len() > MAX_USERS {
            return Err(corrupt());
        }
        model::validate(&data, &users.iter().collect(), revision)?;
        Ok((revision, data))
    })
}

/// Caller supplies a read/write transaction; all relationship joins stay in this snapshot.
pub(super) fn read(connection: &Connection) -> io::Result<RoutingData> {
    let prefixes = select::<PrefixRecord>(
        connection,
        "SELECT id,name,cidr,retired,revision FROM routing_prefixes ORDER BY id LIMIT ?1",
        [model::MAX_PREFIXES + 1],
    )?;
    let addresses = select::<AddressRecord>(
        connection,
        "SELECT id,name,address,prefix_id,state,revision FROM routing_addresses ORDER BY id LIMIT ?1",
        [model::MAX_ADDRESSES + 1],
    )?;
    let mut pools = select::<PoolRecord>(
        connection,
        "SELECT id,name,family,state,revision FROM routing_pools ORDER BY id LIMIT ?1",
        [model::MAX_POOLS + 1],
    )?;
    if prefixes.len() > model::MAX_PREFIXES
        || addresses.len() > model::MAX_ADDRESSES
        || pools.len() > model::MAX_POOLS
    {
        return Err(corrupt());
    }
    load_links(
        connection,
        "SELECT pool_id,address_id FROM routing_pool_members ORDER BY pool_id,address_id LIMIT ?1",
        model::MAX_MEMBERS,
        &mut pools,
        |pool| (&pool.id, &mut pool.members),
    )?;
    let mut permissions = rows(
        connection,
        "SELECT user_id,legacy_allowed FROM routing_permissions ORDER BY user_id LIMIT ?1",
        [MAX_USERS + 1],
        read_permission,
    )?;
    if permissions.len() > MAX_USERS {
        return Err(corrupt());
    }
    let grant_limit = MAX_USERS * model::MAX_GRANTS;
    load_links(
        connection,
        "SELECT user_id,address_id FROM routing_exit_grants ORDER BY user_id,address_id LIMIT ?1",
        grant_limit,
        &mut permissions,
        |p| (&p.user_id, &mut p.exits),
    )?;
    load_links(
        connection,
        "SELECT user_id,pool_id FROM routing_pool_grants ORDER BY user_id,pool_id LIMIT ?1",
        grant_limit,
        &mut permissions,
        |p| (&p.user_id, &mut p.pools),
    )?;
    Ok(RoutingData {
        prefixes,
        addresses,
        pools,
        permissions,
    })
}

/// A membership or a grant has one parent and one typed list of children.
/// Index the destination lists directly so loading needs no row-index lookups.
fn load_links<T, P, C>(
    db: &Connection,
    sql: &str,
    limit: usize,
    parents: &mut [T],
    fields: impl Fn(&mut T) -> (&Id<P>, &mut Vec<Id<C>>),
) -> io::Result<()> {
    let mut lists = HashMap::with_capacity(parents.len());
    for parent in parents {
        let (id, children) = fields(parent);
        if lists.insert(id, children).is_some() {
            return Err(corrupt());
        }
    }
    let mut statement = db
        .prepare(sql)
        .map_err(|error| sqlite_error("cannot prepare routing links", error))?;
    let links = statement
        .query_map([limit + 1], |row| {
            Ok((row.get::<_, Id<P>>(0)?, row.get::<_, Id<C>>(1)?))
        })
        .map_err(|error| sqlite_error("cannot query routing links", error))?;
    for (index, link) in links.enumerate() {
        if index == limit {
            return Err(corrupt());
        }
        let (parent, child) =
            link.map_err(|error| sqlite_error("cannot read routing link", error))?;
        lists.get_mut(&parent).ok_or_else(corrupt)?.push(child);
    }
    Ok(())
}

/// Only addresses and pools can be granted. New grants select a live target
/// in the insert itself. Reads retain old grants after retirement.
trait GrantTarget {
    const LIST: &'static str;
    const CLEAR: &'static str;
    const INSERT: &'static str;
}

impl GrantTarget for AddressRecord {
    const LIST: &'static str = "SELECT address_id FROM routing_exit_grants
        WHERE user_id=?1 ORDER BY address_id LIMIT ?2";
    const CLEAR: &'static str = "DELETE FROM routing_exit_grants WHERE user_id=?1";
    const INSERT: &'static str = "INSERT INTO routing_exit_grants
        SELECT ?1, id FROM routing_addresses WHERE id=?2 AND state<>'retired'";
}

impl GrantTarget for PoolRecord {
    const LIST: &'static str = "SELECT pool_id FROM routing_pool_grants
        WHERE user_id=?1 ORDER BY pool_id LIMIT ?2";
    const CLEAR: &'static str = "DELETE FROM routing_pool_grants WHERE user_id=?1";
    const INSERT: &'static str = "INSERT INTO routing_pool_grants
        SELECT ?1, id FROM routing_pools WHERE id=?2 AND state<>'retired'";
}

fn grants<T: GrantTarget>(db: &Connection, user: &UserId) -> io::Result<Vec<Id<T>>> {
    let ids = select(db, T::LIST, params![user, model::MAX_GRANTS + 1])?;
    if ids.len() > model::MAX_GRANTS {
        return Err(corrupt());
    }
    Ok(ids)
}

fn select<T: DeserializeOwned>(
    connection: &Connection,
    sql: &str,
    parameters: impl Params,
) -> io::Result<Vec<T>> {
    let mut statement = connection
        .prepare(sql)
        .map_err(|error| sqlite_error("cannot prepare finite routing inspection", error))?;
    let rows = statement
        .query(parameters)
        .map_err(|error| sqlite_error("cannot query finite routing", error))?;
    serde_rusqlite::from_rows(rows)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| sqlite_error("cannot read finite routing", error))
}

#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::manage) enum RoutingMutation {
    CreatePrefix {
        name: Name,
        #[serde(
            serialize_with = "serde_with::As::<serde_with::DisplayFromStr>::serialize",
            deserialize_with = "deserialize_cidr"
        )]
        #[schema(schema_with = contract::routing_cidr)]
        cidr: cidr::IpCidr,
    },
    RetirePrefix {
        id: PrefixId,
    },
    CreateAddress {
        name: Name,
        #[schema(schema_with = contract::routing_ip)]
        ip: IpAddr,
        prefix_id: Option<PrefixId>,
    },
    SetAddressState {
        id: AddressId,
        state: ResourceState,
    },
    CreatePool {
        name: Name,
        family: AddressFamily,
    },
    SetPoolState {
        id: PoolId,
        state: ResourceState,
    },
    AddPoolMember {
        pool_id: PoolId,
        address_id: AddressId,
    },
    RemovePoolMember {
        pool_id: PoolId,
        address_id: AddressId,
    },
    SetRoutePermission {
        #[serde(deserialize_with = "crate::manage::views::object")]
        permission: RoutePermission,
    },
}
fn deserialize_cidr<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<cidr::IpCidr, D::Error> {
    let text = String::deserialize(deserializer)?;
    text.parse::<cidr::IpCidr>()
        .ok()
        // Accept explicit host masks as well as Display’s bare host form.
        .filter(|value| value.to_string() == text || format!("{value:#}") == text)
        .ok_or_else(|| serde::de::Error::custom("canonical IP prefix required"))
}

impl PolicyEdit for RoutingMutation {
    type Output = Entity;

    fn apply(self, edit: Edit<'_>) -> io::Result<Recorded<Self::Output>> {
        let db = edit.connection;
        let revision = edit.revision;
        let (entity, action) = match self {
            Self::CreatePrefix { name, cidr } => {
                require_capacity(
                    db,
                    "SELECT count(*) FROM routing_prefixes",
                    model::MAX_PREFIXES,
                )?;
                require_unused(
                    db,
                    "SELECT EXISTS(SELECT 1 FROM routing_prefixes WHERE cidr=?1)",
                    &cidr.to_string(),
                )?;
                let prefix = PrefixRecord {
                    id: Id::random()?,
                    name,
                    cidr,
                    retired: false,
                    revision,
                };
                prefix.save(db)?;
                (Entity::Prefix(prefix.into()), "create_prefix")
            }
            Self::RetirePrefix { id } => {
                let mut prefix = resource(db, &id)?;
                if prefix.retired {
                    return Err(conflict());
                }
                require_unused(
                    db,
                    "SELECT EXISTS(SELECT 1 FROM routing_addresses WHERE prefix_id=?1 AND state <> 'retired')",
                    &id,
                )?;
                prefix.retired = true;
                prefix.revision = revision;
                prefix.save(db)?;
                (Entity::Prefix(prefix.into()), "retire_prefix")
            }
            Self::CreateAddress {
                name,
                ip,
                prefix_id,
            } => {
                if !model::valid_ip(ip) {
                    return Err(input());
                }
                require_capacity(
                    db,
                    "SELECT count(*) FROM routing_addresses",
                    model::MAX_ADDRESSES,
                )?;
                require_unused(
                    db,
                    "SELECT EXISTS(SELECT 1 FROM routing_addresses WHERE address=?1)",
                    &ip.to_string(),
                )?;
                if let Some(id) = &prefix_id {
                    let prefix = resource(db, id)?;
                    if prefix.retired || !prefix.cidr.contains(&ip) {
                        return Err(input());
                    }
                }
                let address = AddressRecord {
                    id: Id::random()?,
                    name,
                    ip,
                    prefix_id,
                    state: ResourceState::Active,
                    revision,
                };
                address.save(db)?;
                (Entity::Address(address.into()), "create_address")
            }
            Self::SetAddressState { id, state } => {
                let mut address = resource(db, &id)?;
                if address.state == ResourceState::Retired {
                    return Err(conflict());
                }
                address.state = state;
                address.revision = revision;
                address.save(db)?;
                (Entity::Address(address.into()), "set_address_state")
            }
            Self::CreatePool { name, family } => {
                require_capacity(db, "SELECT count(*) FROM routing_pools", model::MAX_POOLS)?;
                let pool = PoolRecord {
                    id: Id::random()?,
                    name,
                    family,
                    members: Vec::new(),
                    state: ResourceState::Active,
                    revision,
                };
                pool.insert(db)?;
                (Entity::Pool(pool.into()), "create_pool")
            }
            Self::SetPoolState { id, state } => {
                let mut pool = editable_pool(db, &id)?;
                pool.state = state;
                (save_pool(db, pool, revision)?, "set_pool_state")
            }
            Self::AddPoolMember {
                pool_id,
                address_id,
            } => {
                require_capacity(
                    db,
                    "SELECT count(*) FROM routing_pool_members",
                    model::MAX_MEMBERS,
                )?;
                let address = resource(db, &address_id)?;
                let pool = resource(db, &pool_id)?;
                if pool.state == ResourceState::Retired
                    || address.state == ResourceState::Retired
                    || pool.family != AddressFamily::of(address.ip)
                {
                    return Err(input());
                }
                insert_member(db, &pool_id, &address_id)?;
                (save_pool(db, pool, revision)?, "add_pool_member")
            }
            Self::RemovePoolMember {
                pool_id,
                address_id,
            } => {
                let pool = editable_pool(db, &pool_id)?;
                let removed = db
                    .execute(
                        "DELETE FROM routing_pool_members WHERE pool_id=?1 AND address_id=?2",
                        params![pool_id, address_id],
                    )
                    .map_err(|error| sqlite_error("cannot remove pool member", error))?;
                if removed == 0 {
                    return Err(missing());
                }
                (save_pool(db, pool, revision)?, "remove_pool_member")
            }
            Self::SetRoutePermission { permission } => {
                write_permission(db, &permission)?;
                (Entity::Permission(permission), "set_route_permission")
            }
        };
        let resource: &str = match &entity {
            Entity::Prefix(entry) => &entry.id,
            Entity::Address(entry) => &entry.id,
            Entity::Pool(entry) => &entry.id,
            Entity::Permission(entry) => &entry.user_id,
        };
        Ok(edit.record(action, Some(resource))?.with(entity))
    }
}

fn require_unused(db: &Connection, sql: &str, key: &impl ToSql) -> io::Result<()> {
    let used: bool = db
        .query_row(sql, [key], |row| row.get(0))
        .map_err(|error| sqlite_error("cannot check routing asset", error))?;
    if used { Err(conflict()) } else { Ok(()) }
}

/// The record selected by an ID fixes the lookup, including its table.
trait Resource: DeserializeOwned {
    const FIND: &'static str;
}

impl Resource for PrefixRecord {
    const FIND: &'static str = "SELECT * FROM routing_prefixes WHERE id=?1";
}

impl Resource for AddressRecord {
    const FIND: &'static str = "SELECT * FROM routing_addresses WHERE id=?1";
}

impl Resource for PoolRecord {
    const FIND: &'static str = "SELECT * FROM routing_pools WHERE id=?1";
}

fn resource<T: Resource>(db: &Connection, id: &Id<T>) -> io::Result<T> {
    let mut statement = db
        .prepare(T::FIND)
        .map_err(|error| sqlite_error("cannot prepare routing lookup", error))?;
    let rows = statement
        .query([id])
        .map_err(|error| sqlite_error("cannot query routing asset", error))?;
    serde_rusqlite::from_rows::<T>(rows)
        .next()
        .ok_or_else(missing)?
        .map_err(|error| sqlite_error("cannot read routing asset", error))
}

pub(super) fn editable_pool(db: &Connection, id: &PoolId) -> io::Result<PoolRecord> {
    let pool = resource(db, id)?;
    if pool.state == ResourceState::Retired {
        return Err(conflict());
    }
    Ok(pool)
}

fn insert_member(db: &Connection, pool: &PoolId, address: &AddressId) -> io::Result<()> {
    let added = db
        .execute(
            "INSERT INTO routing_pool_members VALUES(?1,?2)
             ON CONFLICT(pool_id,address_id) DO NOTHING",
            params![pool, address],
        )
        .map_err(|error| sqlite_error("cannot save finite pool member", error))?;
    if added == 0 {
        return Err(conflict());
    }
    Ok(())
}

// Only state and revision can change after registration.
impl PrefixRecord {
    pub(super) fn save(&self, db: &Connection) -> io::Result<()> {
        db.execute(
            "INSERT INTO routing_prefixes VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET retired=excluded.retired, revision=excluded.revision",
            params![
                self.id,
                self.name,
                self.cidr.to_string(),
                self.retired,
                self.revision
            ],
        )
        .map_err(|error| sqlite_error("cannot save prefix asset", error))?;
        Ok(())
    }
}

impl AddressRecord {
    pub(super) fn save(&self, db: &Connection) -> io::Result<()> {
        db.execute(
            "INSERT INTO routing_addresses VALUES(?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET state=excluded.state, revision=excluded.revision",
            params![
                self.id,
                self.name,
                self.ip.to_string(),
                self.prefix_id,
                self.state.as_str(),
                self.revision
            ],
        )
        .map_err(|error| sqlite_error("cannot save concrete address asset", error))?;
        Ok(())
    }
}

impl PoolRecord {
    /// New and recovered pools both start with a native preset. Only recovery
    /// supplies members, already remapped to the destination address IDs.
    pub(super) fn insert(&self, db: &Connection) -> io::Result<()> {
        db.execute(
            "INSERT INTO routing_pools VALUES(?1, ?2, ?3, ?4, ?5)",
            params![
                self.id,
                self.name,
                self.family.as_str(),
                self.state.as_str(),
                self.revision
            ],
        )
        .map_err(|error| sqlite_error("cannot save finite pool", error))?;
        for address in &self.members {
            insert_member(db, &self.id, address)?;
        }
        super::presets::write_pool(db, &PoolPreset::native(self.id.clone()))
    }
}

/// Membership lives in SQLite. Return its size after the edit without loading
/// a second member list alongside the candidate compiled before commit.
fn save_pool(db: &Connection, mut pool: PoolRecord, revision: Revision) -> io::Result<Entity> {
    pool.revision = revision;
    let member_count = db
        .query_row(
            "UPDATE routing_pools SET state=?1,revision=?2 WHERE id=?3
             RETURNING (SELECT count(*) FROM routing_pool_members WHERE pool_id=?3)",
            params![pool.state.as_str(), revision, pool.id],
            |row| row.get(0),
        )
        .map_err(|error| sqlite_error("cannot update finite pool", error))?;
    Ok(Entity::Pool(PoolSummary { pool, member_count }.into()))
}

/// Check the owner first. A rejected grant rolls back the whole replacement
/// with the policy revision, including any earlier inserts in this edit.
fn write_permission(db: &Connection, permission: &RoutePermission) -> io::Result<()> {
    let changed = db
        .execute(
            "INSERT INTO routing_permissions
             SELECT id, ?2 FROM proxy_users WHERE id=?1 AND deleted=0
             ON CONFLICT(user_id) DO UPDATE SET legacy_allowed=excluded.legacy_allowed",
            params![permission.user_id, permission.legacy_allowed],
        )
        .map_err(|error| sqlite_error("cannot save route permission", error))?;
    if changed == 0 {
        return Err(missing());
    }
    permission.validate_grants().map_err(|_| input())?;
    write_grants(db, &permission.user_id, &permission.exits)?;
    write_grants(db, &permission.user_id, &permission.pools)
}

fn write_grants<T: GrantTarget>(
    connection: &Connection,
    user: &UserId,
    ids: &[Id<T>],
) -> io::Result<()> {
    connection
        .execute(T::CLEAR, [user])
        .map_err(|error| sqlite_error("cannot replace finite route grants", error))?;
    if !ids.is_empty() {
        let mut insert = connection
            .prepare(T::INSERT)
            .map_err(|error| sqlite_error("cannot prepare finite route grant", error))?;
        for id in ids {
            let granted = insert
                .execute(params![user, id])
                .map_err(|error| sqlite_error("cannot save finite route grant", error))?;
            if granted == 0 {
                return Err(input());
            }
        }
    }
    Ok(())
}

fn input() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid finite routing change")
}
fn corrupt() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "finite routing storage is malformed",
    )
}
fn conflict() -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        "finite routing asset exists or is retired",
    )
}
fn missing() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "finite routing identity is not registered",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manage::store;

    #[test]
    fn invalid_pool_grant_rolls_back_permission_and_revision() -> io::Result<()> {
        let node = store::TestNode::new()?;
        let gate = store::update_lock(&node.directory)?;
        let writer = node.writer();
        let user = store::users::fixture_identity(&gate, &writer)?.user.id;
        let change = RoutingMutation::SetRoutePermission {
            permission: RoutePermission {
                user_id: user.clone(),
                legacy_allowed: false,
                exits: Vec::new(),
                pools: vec![PoolId::random()?],
            },
        };
        let error = store::apply_policy(&gate, &writer, Revision::new(3)?, change)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let (revision, permission) = Catalog::local(&node.directory).route_permission(&user)?;
        assert_eq!(revision.get(), 3);
        assert!(permission.legacy_allowed && permission.pools.is_empty());
        Ok(())
    }
}
