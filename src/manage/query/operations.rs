//! Read caller-bound user operation history without reserving or executing work.
//!
//! These GET resources require an existing `users:write` grant. The server checks
//! caller ownership in its read transaction; the wire response does not contain
//! an actor or payload digest that this client could independently authenticate.

use crate::manage::{NodeId, OperationId};
use std::{collections::HashSet, io};

use super::{ConnectionArgs, DEFAULT_LIMIT, MAX_LIMIT, Response, store};
use crate::access::Revision;
use store::operations::Operation;
pub(super) use store::operations::{Context, Page};

const RESOURCE: &str = "/api/v1/proxy/user-operations";

/// All commands perform exactly one GET. A successful query may describe a
/// reserved or rejected write; it does not mean a change was applied or tested.
#[derive(clap::Subcommand)]
pub enum Command {
    /// Read the current node, policy revision and ownership epoch
    Context {
        #[command(flatten)]
        connection: ConnectionArgs,
        /// Expected node ID, if already known; context alone is an observation
        #[arg(long)]
        node_id: Option<NodeId>,
    },
    /// Read one descending page of this caller's operation history
    List {
        #[command(flatten)]
        connection: ConnectionArgs,
        /// Expected node ID for this history; not a target selected by the server
        #[arg(long)]
        node_id: NodeId,
        /// Exclusive sequence cursor from the same node and caller's previous page
        #[arg(long)]
        before: Option<Revision>,
        /// Page size (1 to 50); never follow a continuation automatically
        #[arg(
            long,
            default_value_t = DEFAULT_LIMIT,
            value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_LIMIT))
        )]
        limit: u32,
    },
    /// Read an original operation ID without executing or replaying it
    Get {
        #[command(flatten)]
        connection: ConnectionArgs,
        /// Expected node ID from the original operation context
        #[arg(long)]
        node_id: NodeId,
        /// Exact original operation ID; do not substitute the latest list entry
        #[arg(long)]
        id: OperationId,
        /// Original expected policy revision, if retained; not the current revision
        #[arg(long)]
        expected_revision: Option<Revision>,
        /// Original ownership epoch, if retained; not the current epoch
        #[arg(long)]
        expected_epoch: Option<Revision>,
    },
}

impl Command {
    pub(super) fn connection(&self) -> &ConnectionArgs {
        match self {
            Self::Context { connection, .. }
            | Self::List { connection, .. }
            | Self::Get { connection, .. } => connection,
        }
    }

    pub(super) fn path(&self) -> String {
        match self {
            Self::Context { .. } => format!("{RESOURCE}/context"),
            Self::List { before, limit, .. } => {
                let mut path = format!("{RESOURCE}?limit={limit}");
                if let Some(before) = before {
                    use std::fmt::Write as _;
                    // Formatting a String has no external writer that can fail.
                    let _ = write!(path, "&before={before}");
                }
                path
            }
            Self::Get { id, .. } => format!("{RESOURCE}/{id}"),
        }
    }

    /// Only the selected DTO can reach stdout. A non-queryable ID remains
    /// unknown; neither malformed responses nor missing records trigger writes.
    pub(super) fn decode(&self, bytes: &[u8]) -> io::Result<Response> {
        match self {
            Self::Context { node_id, .. } => {
                let context: Context = decode(bytes)?;
                if node_id.as_ref().is_some_and(|id| *id != context.node_id) {
                    return Err(response_error());
                }
                Ok(Response::OperationContext(context))
            }
            Self::List {
                node_id,
                before,
                limit,
                ..
            } => {
                let page: Page = decode(bytes)?;
                if page.items.len() > *limit as usize {
                    return Err(response_error());
                }
                let mut previous = *before;
                let mut ids = HashSet::with_capacity(page.items.len());
                for item in &page.items {
                    if !item.matches_node(node_id)
                        || previous.is_some_and(|previous| item.sequence >= previous)
                        || !ids.insert(&item.id)
                    {
                        return Err(response_error());
                    }
                    previous = Some(item.sequence);
                }
                if let Some(cursor) = page.next_cursor {
                    // Sequences start at one, so a continuation at one cannot
                    // describe an older retained row even in a full page.
                    if cursor == Revision::INITIAL
                        || page.items.len() != *limit as usize
                        || Some(cursor) != previous
                    {
                        return Err(response_error());
                    }
                }
                Ok(Response::Operations(page))
            }
            Self::Get {
                node_id,
                id,
                expected_revision,
                expected_epoch,
                ..
            } => {
                let operation: Operation = decode(bytes)?;
                if !operation.matches_node(node_id)
                    || operation.id != *id
                    || expected_revision.is_some_and(|value| operation.expected_revision != value)
                    || expected_epoch.is_some_and(|value| operation.expected_epoch != value)
                {
                    return Err(response_error());
                }
                Ok(Response::Operation(operation))
            }
        }
    }
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    serde_json::from_slice(bytes).map_err(|_| response_error())
}

fn response_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "inconsistent management operation response",
    )
}
