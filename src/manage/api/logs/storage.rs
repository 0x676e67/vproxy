//! Retention belongs to journald. Report only what this service can observe.

use super::*;

#[derive(Serialize, utoipa::ToSchema)]
pub(in crate::manage::api) struct LogStorage {
    /// Allocated journal file bytes in the bound namespace. Unknown on shared storage.
    #[schema(required)]
    used_bytes: Option<Counter>,
    /// Earliest visible journal receipt for this service, in Unix milliseconds.
    #[schema(required)]
    oldest_at_unix_ms: Option<Counter>,
    /// Latest visible journal receipt for this service, in Unix milliseconds.
    #[schema(required)]
    newest_at_unix_ms: Option<Counter>,
}

#[utoipa::path(
    get, path = "/api/v1/logs/storage", tag = "Operations",
    summary = "Read this service's journal coverage and dedicated namespace usage",
    description = "The time range covers visible service records. Disk usage is available only for an identifiable, separately bound journal namespace. Retention and size limits are managed by the host.",
    responses(
        (status = 200, description = "Observed journal storage.", body = LogStorage),
        (status = 400, description = "invalid_query if a query string is supplied.", body = ErrorBody),
        (status = 503, description = "access_log_unavailable if the local service journal cannot be read or identified.", body = ErrorBody)
    )
)]
pub(in crate::manage::api) async fn log_storage(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<LogStorage>, ApiError> {
    no_query(&uri)?;
    state
        .policy
        .read(|_| storage())
        .await
        .map(Json)
        .map_err(journal_unavailable)
}

#[cfg(not(target_os = "linux"))]
fn storage() -> io::Result<LogStorage> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(target_os = "linux")]
fn storage() -> io::Result<LogStorage> {
    let mut scope = service_journal()?;
    let first = |query: &sdjournal::JournalQuery| {
        query
            .iter()
            .map_err(io::Error::other)?
            .next()
            .transpose()
            .map_err(io::Error::other)
    };
    let newest = first(scope.limit(1))?;
    let oldest = first(scope.seek_head())?;
    let time = |entry: sdjournal::EntryRef| Counter(entry.realtime_usec() / 1000);
    Ok(LogStorage {
        used_bytes: newest.as_ref().and_then(namespace_usage),
        oldest_at_unix_ms: oldest.map(time),
        newest_at_unix_ms: newest.map(time),
    })
}

#[cfg(target_os = "linux")]
fn namespace_usage(entry: &sdjournal::EntryRef) -> Option<Counter> {
    use std::{fs, os::unix::fs::MetadataExt};

    let namespace = std::env::var("LOG_NAMESPACE").ok()?;
    if entry.get("_SYSTEMD_USER_UNIT").is_some() || entry.get("_NAMESPACE")? != namespace.as_bytes()
    {
        return None;
    }
    // LogNamespace routes writes. Confirm that reads also reach this namespace
    // via the service's bind mount before attributing any disk space to it.
    let machine = str::from_utf8(entry.get("_MACHINE_ID")?).ok()?;
    let root = Path::new("/var/log/journal");
    let visible = root.join(machine);
    let bound = fs::symlink_metadata(&visible).ok()?;
    let named = fs::symlink_metadata(root.join(format!("{machine}.{namespace}"))).ok()?;
    if !bound.is_dir() || (bound.dev(), bound.ino()) != (named.dev(), named.ino()) {
        return None;
    }
    let mut blocks = 0_u64;
    for file in fs::read_dir(visible).ok()? {
        let file = file.ok()?;
        let name = file.file_name();
        let name = name.as_encoded_bytes();
        if name.ends_with(b".journal") || name.ends_with(b".journal~") {
            let metadata = file.metadata().ok()?;
            if metadata.is_file() {
                blocks = blocks.checked_add(metadata.blocks())?;
            }
        }
    }
    // Linux st_blocks counts allocated 512-byte units, including preallocation.
    blocks.checked_mul(512).map(Counter)
}
