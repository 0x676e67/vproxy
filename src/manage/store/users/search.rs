//! Bounded, non-secret user search inside the caller's read transaction.

use super::{
    Overview, Page, UserDirectory, UserRecord, invalid_data, read_state, read_user, sqlite_error,
};
use crate::{
    access::MAX_USERS,
    manage::user_search::{Query, UserSearchCursor},
};
use std::io;

impl UserDirectory<'_> {
    /// Check the cursor, identity and revision in one authorized snapshot.
    /// Name search scans at most MAX_USERS+1 metadata rows, ID uses the primary key.
    pub(in crate::manage) fn search(
        self,
        query: &Query,
    ) -> io::Result<Page<UserRecord, UserSearchCursor>> {
        self.read(|connection, overview| search_users_in(connection, overview, query))
    }
}

fn search_users_in(
    connection: &rusqlite::Connection,
    overview: &Overview,
    query: &Query,
) -> io::Result<Page<UserRecord, UserSearchCursor>> {
    let revision = read_state(connection)?.revision;
    let after = query.check_cursor(&overview.node_id, revision)?;
    if let Some(id) = query.id() {
        let user = super::find_user(connection, id)?;
        let mut items = Vec::new();
        if let Some(user) = user {
            user.validate(revision)?;
            if query.include_deleted() || !user.deleted {
                items.push(user);
            }
        }
        return Ok(Page {
            revision,
            items,
            next_cursor: None,
        });
    }

    // Filtering in SQL, or stopping after enough matches, would hide corrupt
    // rows and deleted tombstones beyond that page from the capacity boundary.
    const MAX_SCAN_ROWS: usize = MAX_USERS + 1;
    let scan_limit = i64::try_from(MAX_SCAN_ROWS)
        .map_err(|_| invalid_data("user search capacity is out of range"))?;
    let mut statement = connection
        .prepare(
            "SELECT id, name, active, deleted, protocols, concurrent_limit, revision
         FROM proxy_users ORDER BY id LIMIT ?1",
        )
        .map_err(|error| sqlite_error("cannot prepare user search", error))?;
    let mut rows = statement
        .query([scan_limit])
        .map_err(|error| sqlite_error("cannot query user search", error))?;
    let limit = query.limit() as usize;
    let retained = limit
        .checked_add(1)
        .ok_or_else(|| invalid_data("user search page capacity is out of range"))?;
    let mut items = Vec::with_capacity(retained);
    let mut scanned = 0;
    while let Some(row) = rows
        .next()
        .map_err(|error| sqlite_error("cannot scan user search", error))?
    {
        if scanned == MAX_USERS {
            // No value from this over-capacity row is copied or interpreted.
            return Err(invalid_data("user search exceeds policy capacity"));
        }
        scanned += 1;
        let user = read_user(row)
            .map_err(|error| sqlite_error("cannot read user search metadata", error))?;
        user.validate(revision)?;
        if items.len() < retained
            && (query.include_deleted() || !user.deleted)
            && after.is_none_or(|after| &user.id > after)
            && query.matches(&user.id, &user.name)
        {
            items.push(user);
        }
    }
    let more = items.len() > limit;
    if more {
        items.pop();
    }
    let next_cursor = if more {
        items
            .last()
            .map(|user| query.next_cursor(&overview.node_id, revision, &user.id))
            .transpose()?
    } else {
        None
    };
    Ok(Page {
        revision,
        items,
        next_cursor,
    })
}
