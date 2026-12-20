//! Single-request developer queries using an explicitly scoped automation grant.
//!
//! No local database, browser session or node private key is loaded. The caller
//! selects an explicit HTTPS origin/CA and an issued private header file; neither
//! a response nor a continuation can change the destination or grant authority.

mod operations;

use crate::access::{Name, UserId};
use std::{
    io::{self, Write},
    time::Duration,
};

use super::{
    api::pagination::{DEFAULT_LIMIT, MAX_LIMIT},
    client::{self as transport, Connection, ConnectionArgs},
    store,
    user_search::{Query as Search, Term, UserSearchCursor},
    views::{Page, User},
};
use clap::Subcommand;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Read-only API commands. Pagination is explicit; no operation retries itself.
#[derive(Subcommand)]
pub enum Command {
    /// Print one validated user page as JSON
    Users(UsersArgs),
    /// Read local user operation context, history or an original operation ID
    #[command(subcommand)]
    Operations(operations::Command),
}

/// Non-secret user filters. Pagination never changes the selected destination.
#[derive(clap::Args)]
pub struct UsersArgs {
    #[command(flatten)]
    connection: ConnectionArgs,
    /// Literal display-name substring, not a wildcard or an identity
    #[arg(long, conflicts_with = "id")]
    name: Option<Name>,
    /// Exact user ID, distinct from a display name
    #[arg(long, conflicts_with_all = ["name", "after"])]
    id: Option<UserId>,
    /// Continuation from the same listing or search with unchanged options
    #[arg(long)]
    after: Option<String>,
    /// Page size (1 to 50); this command never reads all pages automatically
    #[arg(
        long,
        default_value_t = DEFAULT_LIMIT,
        value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_LIMIT))
    )]
    limit: u32,
    /// Include permanently deleted user metadata
    #[arg(long)]
    include_deleted: bool,
}

/// Validated fixed read, not an arbitrary request path or a mutation envelope.
enum Read {
    List {
        page: store::PageRequest<UserId>,
        include_deleted: bool,
    },
    Search(Search),
    Operations(operations::Command),
}

/// Validated public data only; arbitrary peer JSON is never printed directly.
#[derive(serde::Serialize)]
#[serde(untagged)]
enum Response {
    Users(Page<User>),
    Matches(Page<User, UserSearchCursor>),
    OperationContext(operations::Context),
    Operations(operations::Page),
    Operation(store::operations::Operation),
}

impl UsersArgs {
    fn prepare(self) -> io::Result<Prepared> {
        let filter = self.name.map(Term::name).or_else(|| self.id.map(Term::Id));
        let read = match filter {
            Some(term) => Read::Search(Search::new(
                term,
                self.include_deleted,
                self.limit,
                self.after,
            )?),
            None => Read::List {
                page: store::PageRequest {
                    after: self
                        .after
                        .map(|id| id.parse())
                        .transpose()
                        .map_err(|_| input("invalid user listing options"))?,
                    limit: self.limit,
                },
                include_deleted: self.include_deleted,
            },
        };
        Ok(Prepared {
            connection: Connection::prepare(&self.connection)?,
            read,
        })
    }
}

impl Read {
    /// Fixed resources only; no input can select a write or arbitrary route.
    fn path(&self) -> String {
        match self {
            Self::List {
                page,
                include_deleted,
            } => {
                let mut parameters = url::form_urlencoded::Serializer::new(String::new());
                parameters.append_pair("limit", &page.limit.to_string());
                parameters.append_pair(
                    "include_deleted",
                    if *include_deleted { "true" } else { "false" },
                );
                if let Some(after) = &page.after {
                    parameters.append_pair("after", after);
                }
                format!("/api/v1/proxy/users?{}", parameters.finish())
            }
            Self::Search(query) => format!("/api/v1/proxy/users/search?{}", query.encode()),
            Self::Operations(read) => read.path(),
        }
    }

    /// Decode the selected resource and check its relationships before output.
    fn decode(&self, bytes: &[u8]) -> io::Result<Response> {
        match self {
            Self::Operations(read) => read.decode(bytes),
            Self::List {
                page: request,
                include_deleted,
            } => {
                let page: Page<User> =
                    serde_json::from_slice(bytes).map_err(|_| response_error())?;
                page.check_users(request, *include_deleted)
                    .map_err(|_| response_error())?;
                Ok(Response::Users(page))
            }
            Self::Search(query) => {
                let page = serde_json::from_slice(bytes).map_err(|_| response_error())?;
                query
                    .check_page(&page, None)
                    .map_err(|_| response_error())?;
                Ok(Response::Matches(page))
            }
        }
    }
}

/// Startup-only owned inputs. The header has no printable or serializable API.
struct Prepared {
    connection: Connection,
    read: Read,
}

/// Query once, then write one JSON document. Errors never print an HTTP body.
///
/// Network and response waits share ten seconds. The runtime allows five more
/// seconds for its shutdown; an OS DNS resolver may still outlive that wait.
/// This is not a hard whole-process deadline or a blocking-thread kill facility.
pub(super) fn run(command: Command) -> io::Result<()> {
    let prepared = match command {
        Command::Users(args) => args.prepare()?,
        Command::Operations(command) => Prepared {
            connection: Connection::prepare(command.connection())?,
            read: Read::Operations(command),
        },
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(4)
        .build()?;
    let result = runtime.block_on(request(prepared, REQUEST_TIMEOUT));
    runtime.shutdown_timeout(Duration::from_secs(5));
    let response = result?;
    write_response(&mut io::stdout().lock(), &response)
}

fn write_response(output: &mut impl Write, response: &impl serde::Serialize) -> io::Result<()> {
    serde_json::to_writer(&mut *output, response).map_err(|error| {
        io::Error::new(
            error.io_error_kind().unwrap_or(io::ErrorKind::Other),
            "cannot write query JSON output",
        )
    })?;
    writeln!(output)
}

fn input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn response_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "inconsistent management query response",
    )
}

/// Cancellation closes the request; the client keeps no idle connection or retry.
async fn request(prepared: Prepared, budget: Duration) -> io::Result<Response> {
    let Prepared { connection, read } = prepared;
    let bytes =
        transport::request(connection, transport::Request::Get(read.path()), budget).await?;
    read.decode(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_cursor_cannot_end_a_full_page() -> io::Result<()> {
        let read = Read::List {
            page: store::PageRequest {
                after: None,
                limit: 1,
            },
            include_deleted: false,
        };
        let mut page = serde_json::json!({
            "revision": "1",
            "items": crate::access::tests::policy(1, 1).users,
        });
        assert!(read.decode(&serde_json::to_vec(&page)?).is_err());
        page["next_cursor"] = serde_json::Value::Null;
        read.decode(&serde_json::to_vec(&page)?)?;
        Ok(())
    }
}
