//! A one-shot identity probe: ordinary TLS verification and local registration
//! both finish before any HTTP request is sent. There are no redirects or TOFU.

use crate::access::Revision;
use crate::manage::NodeId;
use std::{
    io::{self, Write},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::{task::JoinSet, time::timeout};

use super::super::{store, tls};
use super::{
    CAPABILITIES, IDENTITY_PATH, IdentityResponse, PROTOCOL_VERSION, PublicOrigin, control::client,
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 32 * 1024;

/// Probe one explicitly registered peer over a canonical HTTPS origin. Node
/// private keys are file inputs, never command-line secrets or browser cookies.
#[derive(clap::Args)]
pub struct ProbeArgs {
    /// Canonical HTTPS origin, without a path, query, fragment or trailing slash
    #[arg(long)]
    pub(super) endpoint: String,
    /// Expected stable peer ID already bound to its actual leaf DER locally
    #[arg(long)]
    pub(super) peer_id: NodeId,
    /// Explicit PEM CA roots for the node trust domain
    #[arg(long)]
    pub(super) ca: PathBuf,
    /// Local dual-purpose node leaf/chain PEM
    #[arg(long)]
    pub(super) cert: PathBuf,
    /// Private PEM key matching the local node leaf
    #[arg(long)]
    pub(super) key: PathBuf,
    /// Existing persistent management directory
    #[arg(long)]
    pub(super) data_dir: Option<PathBuf>,
}

struct PreparedProbe {
    directory: PathBuf,
    origin: PublicOrigin,
    destination: (ServerName<'static>, u16),
    expected_peer: NodeId,
    local_id: NodeId,
    recovery_key: Option<[u8; 32]>,
    tls: Arc<ClientConfig>,
}

struct ProbeResult {
    identity: IdentityResponse<String>,
    local_authorization_revision: Revision,
}

/// Perform bounded synchronous startup, then a ten-second network/DB/HTTP probe.
///
/// Missing/old state, invalid TLS files, failed trust/name/DER bindings, rejected
/// HTTP, malformed or oversized replies and deadlines return errors. No remote
/// JSON field can grant permissions; it is only checked against prior local facts.
/// This read-only CLI does not take the process-author lock: normal probes must
/// remain usable while serve runs. Recovery/identity state is checked before TLS
/// loading and again before connecting; this is not a hostile same-UID filesystem
/// replacement defense or a reservation of mutable offline state.
pub(in crate::manage) fn probe(args: ProbeArgs) -> io::Result<()> {
    let prepared = prepare(args)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(4)
        .build()?;
    let result = runtime.block_on(async { timeout(PROBE_TIMEOUT, probe_once(prepared)).await });
    runtime.shutdown_timeout(Duration::from_secs(5));
    let result = result
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "node identity probe timed out"))??;
    let mut output = io::stdout().lock();
    writeln!(output, "peer_node_id={}", result.identity.node_id)?;
    writeln!(output, "peer_name={}", result.identity.name)?;
    writeln!(
        output,
        "local_node_id={}",
        result.identity.verified_peer.node_id
    )?;
    writeln!(
        output,
        "protocol_version={}",
        result.identity.protocol_version
    )?;
    writeln!(
        output,
        "local_authorization_revision={}",
        result.local_authorization_revision
    )?;
    writeln!(
        output,
        "remote_authorization_revision={}",
        result.identity.verified_peer.authorization_revision
    )
}

fn prepare(args: ProbeArgs) -> io::Result<PreparedProbe> {
    let origin = PublicOrigin::parse(&args.endpoint)?;
    let destination = client::destination(&origin)?;
    let directory = super::super::directory(args.data_dir)?;
    let (overview, recovery_key) = store::recovery::startup(&directory)?;
    let identity = tls::node_identity(&args.ca, &args.cert, &args.key)?;
    let loaded_key = identity.key_sha256()?;
    if recovery_key.is_some_and(|expected| expected != loaded_key) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "node TLS identity does not match the recovered node key",
        ));
    }
    Ok(PreparedProbe {
        directory,
        origin,
        destination,
        expected_peer: args.peer_id,
        local_id: overview.node_id,
        recovery_key,
        tls: identity.client_config()?,
    })
}

async fn probe_once(prepared: PreparedProbe) -> io::Result<ProbeResult> {
    let directory = prepared.directory.clone();
    let local_id = prepared.local_id.clone();
    let expected = prepared.recovery_key;
    tokio::task::spawn_blocking(move || {
        let (overview, current) = store::recovery::startup(&directory)?;
        if overview.node_id != local_id || current != expected {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local node identity or recovery state changed before probe",
            ));
        }
        Ok(())
    })
    .await
    .map_err(|_| io::Error::other("node probe startup validation task failed"))??;
    let (stream, leaf) = client::connect(prepared.tls, prepared.destination).await?;
    let directory = prepared.directory;
    let expected = prepared.expected_peer.clone();
    let authorization =
        tokio::task::spawn_blocking(move || client::authorize_in(&directory, leaf, &expected))
            .await
            .map_err(|_| io::Error::other("node authorization task failed"))??;

    // Only now may application bytes leave this process. The peer's JSON ID
    // did not choose the endpoint, the trust root, or this authorization.
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder.max_buf_size(16 * 1024).max_headers(64);
    let (mut sender, connection) = builder
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| io::Error::other("cannot initialize node HTTP connection"))?;
    let mut drivers = JoinSet::new();
    drivers.spawn(connection);
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri(IDENTITY_PATH)
        .header(http::header::HOST, prepared.origin.authority())
        .header(http::header::ACCEPT, "application/json")
        .body(Empty::<Bytes>::new())
        .map_err(|_| invalid("cannot construct node identity request"))?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| io::Error::other("node identity request failed"))?;
    if response.status() != http::StatusCode::OK {
        let kind = if response.status() == http::StatusCode::FORBIDDEN {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::Other
        };
        return Err(io::Error::new(
            kind,
            format!(
                "node identity endpoint returned HTTP {}",
                response.status().as_u16()
            ),
        ));
    }
    let bytes = client::receive(response, MAX_RESPONSE_BYTES).await?;
    let identity: IdentityResponse<String> =
        serde_json::from_slice(&bytes).map_err(|_| invalid("invalid node identity response"))?;
    validate_identity(&identity, &prepared.expected_peer, &prepared.local_id)?;
    drop(sender);
    // JoinSet owns the HTTP driver even on cancellation, timeout or parse error.
    drivers.shutdown().await;
    Ok(ProbeResult {
        identity,
        local_authorization_revision: authorization.authorization_revision,
    })
}

fn validate_identity(
    identity: &IdentityResponse<String>,
    expected_peer: &NodeId,
    local_id: &NodeId,
) -> io::Result<()> {
    let text = |value: &str, maximum: usize| {
        !value.is_empty() && value.len() <= maximum && !value.chars().any(char::is_control)
    };
    if identity.protocol_version != PROTOCOL_VERSION
        || identity.node_id != *expected_peer
        || identity.verified_peer.node_id != *local_id
        || !text(&identity.version, 128)
        || !text(&identity.os, 64)
        || !text(&identity.arch, 64)
        || identity.capabilities != CAPABILITIES
    {
        return Err(invalid(
            "node identity response does not match the verified protocol and identities",
        ));
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
