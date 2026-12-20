//! Built-in TCP preset grants for users and pools.
//!
//! These records configure admission only. They never load a program, alter an
//! existing socket or claim that a preset backend is available on this host.

use std::io;

use rusqlite::{Connection, OptionalExtension, Row, params};

use super::{
    Catalog,
    policy::{Edit, PolicyEdit, Recorded, rows},
    sqlite_error, users,
};
use crate::{
    access::{
        self, Id, PoolId, Revision, UserId,
        presets::{self as model, PoolPreset, PresetData, UserPreset},
    },
    ebpf::Profile,
};

const PRESETS: &str = "'windows','linux','android','macos','ios'";

pub(super) fn create_schema(connection: &Connection) -> io::Result<()> {
    connection.execute_batch(&format!(
        "CREATE TABLE user_presets(user_id TEXT PRIMARY KEY NOT NULL REFERENCES proxy_users(id) ON DELETE RESTRICT,
          default_preset TEXT CHECK(default_preset IN({PRESETS})),allowed_mask INTEGER NOT NULL CHECK(allowed_mask BETWEEN 0 AND 31),
          CHECK(default_preset IS NULL OR (allowed_mask & CASE default_preset WHEN 'windows' THEN 1 WHEN 'linux' THEN 2 WHEN 'android' THEN 4 WHEN 'macos' THEN 8 WHEN 'ios' THEN 16 END) != 0)) STRICT;

         CREATE TABLE pool_presets(pool_id TEXT PRIMARY KEY NOT NULL REFERENCES routing_pools(id) ON DELETE RESTRICT,
          default_preset TEXT CHECK(default_preset IN({PRESETS}))) STRICT;"
    )).map_err(|error| sqlite_error("cannot create built-in preset policy schema", error))
}

impl Catalog<'_> {
    /// Read only the requested grant and its policy revision. A missing owner
    /// is a 404. An owner without the required preset row is corrupt data.
    pub(in crate::manage) fn user_presets(self, id: &UserId) -> io::Result<(Revision, UserPreset)> {
        let (revision, value) = self.preset(
            id,
            "SELECT p.user_id,p.default_preset,p.allowed_mask
             FROM proxy_users u LEFT JOIN user_presets p ON p.user_id=u.id WHERE u.id=?1",
            user_row,
        )?;
        model::allowed_mask(&value)?;
        Ok((revision, value))
    }

    pub(in crate::manage) fn pool_preset(self, id: &PoolId) -> io::Result<(Revision, PoolPreset)> {
        self.preset(
            id,
            "SELECT p.pool_id,p.default_preset
             FROM routing_pools r LEFT JOIN pool_presets p ON p.pool_id=r.id WHERE r.id=?1",
            pool_row,
        )
    }

    fn preset<T, K>(
        self,
        id: &Id<K>,
        sql: &str,
        decode: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> io::Result<(Revision, T)> {
        self.versioned(|connection, revision| {
            let value = connection
                .query_row(sql, [id], decode)
                .optional()
                .map_err(|error| sqlite_error("cannot read preset", error))?
                .ok_or_else(missing)?;
            Ok((revision, value))
        })
    }
}

fn user_row(row: &Row<'_>) -> rusqlite::Result<UserPreset> {
    let default_preset = profile(row.get::<_, Option<String>>(1)?)?;
    let mut remaining: i64 = row.get(2)?;
    let mut allowed_presets = Vec::new();
    for profile in Profile::ALL {
        let flag = i64::from(model::bit(profile));
        if remaining & flag != 0 {
            allowed_presets.push(profile);
            remaining &= !flag;
        }
    }
    if remaining != 0 {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(UserPreset {
        user_id: row.get(0)?,
        default_preset,
        allowed_presets,
    })
}

fn pool_row(row: &Row<'_>) -> rusqlite::Result<PoolPreset> {
    Ok(PoolPreset {
        pool_id: row.get(0)?,
        default_preset: profile(row.get::<_, Option<String>>(1)?)?,
    })
}

/// Load only finite rows. The enclosing policy validates the exact owner set.
pub(super) fn read(connection: &Connection) -> io::Result<PresetData> {
    let users = rows(
        connection,
        "SELECT user_id,default_preset,allowed_mask FROM user_presets ORDER BY user_id LIMIT ?1",
        [access::MAX_USERS + 1],
        user_row,
    )?;
    let pools = rows(
        connection,
        "SELECT pool_id,default_preset FROM pool_presets ORDER BY pool_id LIMIT ?1",
        [access::routing::MAX_POOLS + 1],
        pool_row,
    )?;
    if users.len() > access::MAX_USERS || pools.len() > access::routing::MAX_POOLS {
        return Err(corrupt());
    }
    Ok(PresetData { users, pools })
}

impl PolicyEdit for UserPreset {
    type Output = Self;

    fn apply(self, edit: Edit<'_>) -> io::Result<Recorded<Self::Output>> {
        users::editable_user(edit.connection, &self.user_id)?;
        write_user(edit.connection, &self)?;
        let recorded = edit.record("set_user_presets", Some(&self.user_id))?;
        Ok(recorded.with(self))
    }
}

impl PolicyEdit for PoolPreset {
    type Output = Self;

    fn apply(self, edit: Edit<'_>) -> io::Result<Recorded<Self::Output>> {
        super::routing::editable_pool(edit.connection, &self.pool_id)?;
        write_pool(edit.connection, &self)?;
        let recorded = edit.record("set_pool_preset", Some(&self.pool_id))?;
        Ok(recorded.with(self))
    }
}

/// Creation helpers are called in the same transaction as the actual identity.
pub(super) fn write_user(connection: &Connection, value: &UserPreset) -> io::Result<()> {
    let mask = model::allowed_mask(value).map_err(|_| invalid_input())?;
    connection
        .execute(
            "INSERT INTO user_presets(user_id, default_preset, allowed_mask) VALUES(?1, ?2, ?3)
             ON CONFLICT(user_id) DO UPDATE SET
                default_preset=excluded.default_preset, allowed_mask=excluded.allowed_mask",
            params![
                value.user_id,
                value.default_preset.map(|preset| preset.to_string()),
                mask
            ],
        )
        .map_err(|error| sqlite_error("cannot save user presets", error))?;
    Ok(())
}
/// Save one validated pool's suggestion inside its creation or CAS transaction.
/// The policy caller rejects tombstones and validates the actual pool identity.
pub(super) fn write_pool(connection: &Connection, value: &PoolPreset) -> io::Result<()> {
    connection
        .execute(
            "INSERT INTO pool_presets(pool_id, default_preset) VALUES(?1, ?2)
             ON CONFLICT(pool_id) DO UPDATE SET default_preset=excluded.default_preset",
            params![
                value.pool_id,
                value.default_preset.map(|preset| preset.to_string())
            ],
        )
        .map_err(|error| sqlite_error("cannot save pool preset", error))?;
    Ok(())
}

fn profile(value: Option<String>) -> rusqlite::Result<Option<Profile>> {
    value
        .map(|value| value.parse().map_err(|_| rusqlite::Error::InvalidQuery))
        .transpose()
}
fn corrupt() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "stored preset policy is malformed",
    )
}
fn invalid_input() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "preset policy input is invalid",
    )
}
fn missing() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "preset policy identity is not registered",
    )
}
