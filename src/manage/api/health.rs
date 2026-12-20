//! Administrative health configuration and bounded observation projection. Probe
//! endpoints are startup-only operator inputs, not arbitrary URLs from a page.

use super::*;
use crate::manage::health::Config;
use std::{fs::OpenOptions, io::Read as _, path::Path};

/// Read a regular, bounded JSON configuration (Unix refuses leaf symlinks).
/// Missing input uses bind-only defaults and sends no network probes. All
/// endpoints are numeric socket addresses, and unknown fields are rejected.
/// Ancestors must be trusted; Windows inherits the operator's filesystem ACLs.
pub(super) fn load(path: Option<&Path>) -> io::Result<Config> {
    let Some(path) = path else {
        return Ok(Config::default());
    };
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_JSON_BYTES as u64 {
        return Err(invalid());
    }
    let mut bytes = Vec::with_capacity(MAX_JSON_BYTES + 1);
    file.take((MAX_JSON_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    from_bytes(&bytes)
}

/// Parse an already captured bounded buffer with the ordinary startup rules;
/// no file, observer, probe or network operation is created by validation.
pub(super) fn from_bytes(bytes: &[u8]) -> io::Result<Config> {
    if bytes.len() > MAX_JSON_BYTES {
        return Err(invalid());
    }
    let config: Config = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    config.validate()?;
    Ok(config)
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "health configuration requires at most 4 KiB of valid bounded JSON",
    )
}
