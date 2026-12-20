//! A separate, mandatory-mTLS node identity and proxy-policy channel.
//!
//! A TLS certificate proves key possession, not node permissions. The exact
//! leaf DER must also be registered locally; every request rechecks persistent
//! authorization. Browser cookies and proxy credentials have no role here.

pub(super) mod control;
mod probe;
mod witness;

use super::store::RemoteAuthorization;
use crate::access::{Name, Revision};
use crate::manage::NodeId;
pub(super) use probe::{ProbeArgs, probe};

use std::{
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rustls::{ClientConfig, ServerConfig};
use serde::Serialize;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use super::{
    api::{self, ApiError, PublicOrigin},
    policy::Coordinator,
    store,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNECTIONS: usize = 128;
const MAX_AUTHORIZATION_WORK: usize = 2;
const IDENTITY_PATH: &str = "/node/v1/identity";
const PROTOCOL_VERSION: u8 = 1;
const CAPABILITIES: [&str; 1] = ["identity_read"];

/// Optional listener settings. Supplying only some fields is an error, not an
/// instruction to fall back to browser TLS or silently disable authentication.
#[derive(clap::Args, Default)]
pub struct ListenArgs {
    /// Separate node mTLS address; all five --node-* settings are required
    #[arg(long)]
    node_bind: Option<SocketAddr>,
    /// Canonical HTTPS origin of the node listener, without a trailing slash
    #[arg(long)]
    node_origin: Option<String>,
    /// Explicit PEM CA roots for node identities (not the system root store)
    #[arg(long)]
    node_ca: Option<PathBuf>,
    /// PEM node leaf/chain with both serverAuth and clientAuth purposes
    #[arg(long)]
    node_cert: Option<PathBuf>,
    /// Private PEM key matching the node leaf certificate
    #[arg(long)]
    node_key: Option<PathBuf>,
}

/// Validated startup configuration; TLS filesystem work precedes async serving.
pub(super) struct Config {
    /// The supervisor binds all listeners before admitting any requests.
    pub(super) bind: SocketAddr,
    origin: PublicOrigin,
    tls: Arc<ServerConfig>,
    /// SPKI of the exact once-loaded chain/key used by both production resolvers.
    /// Reusable node serving rechecks its persistent recovery pin before accept.
    key_sha256: [u8; 32],
    /// The same local node identity, restricted to the fixed node CA domain.
    /// Outbound control never borrows the browser listener's TLS identity.
    pub(super) client_tls: Arc<ClientConfig>,
    /// Public metadata from the same actual identity as both TLS resolvers.
    pub(super) certificate: super::certificates::State,
}

/// Keep the node listener disabled by default; reject partial/invalid settings.
///
/// Performs bounded synchronous TLS file loading. Invalid origins, incomplete
/// arguments, inaccessible keys and invalid certificate identities abort startup.
/// A recovery pin must match the actual loaded server/client identity; no pin
/// preserves native startup. Disabling the optional listener starts no node TLS.
pub(super) fn configure(
    args: ListenArgs,
    expected_key: Option<[u8; 32]>,
) -> io::Result<Option<Config>> {
    match (
        args.node_bind,
        args.node_origin,
        args.node_ca,
        args.node_cert,
        args.node_key,
    ) {
        (None, None, None, None, None) => Ok(None),
        (Some(bind), Some(origin), Some(ca), Some(cert), Some(key)) => {
            let origin = PublicOrigin::parse(&origin)?;
            let identity = super::tls::node_identity(&ca, &cert, &key)?;
            Config::prepare(bind, origin, &identity, expected_key).map(Some)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "node listener requires --node-bind, --node-origin, --node-ca, --node-cert and --node-key together",
        )),
    }
}

impl Config {
    /// Share the once-loaded identity with both transport resolvers. The name
    /// and recovery pin apply to that signer, not a later file read.
    fn prepare(
        bind: SocketAddr,
        origin: PublicOrigin,
        identity: &super::tls::NodeIdentity,
        expected_key: Option<[u8; 32]>,
    ) -> io::Result<Self> {
        let url = url::Url::parse(origin.value()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid node listener origin")
        })?;
        let reference = match url.host() {
            Some(url::Host::Domain(host)) => host.to_owned(),
            Some(url::Host::Ipv4(address)) => address.to_string(),
            Some(url::Host::Ipv6(address)) => address.to_string(),
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "node listener origin has no host",
                ));
            }
        };
        identity.verify_name(&reference)?;
        let key_sha256 = identity.key_sha256()?;
        if let Some(expected) = expected_key
            && key_sha256 != expected
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "node TLS identity does not match the recovered node key",
            ));
        }
        Ok(Self {
            bind,
            origin,
            tls: identity.server_config()?,
            client_tls: identity.client_config()?,
            key_sha256,
            certificate: identity.certificate(),
        })
    }
}

/// Local listener identity plus the one existing policy application service.
/// This transport never creates a second Reader, proxy runner or writer queue.
struct AppState {
    directory: PathBuf,
    origin: PublicOrigin,
    node_id: NodeId,
    name: Name,
    authorization_work: Arc<Semaphore>,
    policy: Arc<Coordinator>,
    health: Option<super::health::Handle>,
    alerts: Option<super::alerts::Handle>,
}

/// Initial failures remain failures for this connection; reconnect after repair
/// or new registration. No cached permission is used when the database fails.
#[derive(Clone)]
enum ConnectionIdentity {
    Authorized(Arc<RemoteAuthorization>),
    Forbidden,
    Unavailable,
}

/// Replies borrow server data. The probe owns the same fields after decoding.
/// Neither identity grants control without the local registration check.
#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityResponse<S> {
    protocol_version: u8,
    node_id: NodeId,
    name: Name,
    version: S,
    os: S,
    arch: S,
    capabilities: [S; CAPABILITIES.len()],
    verified_peer: VerifiedPeerResponse,
}

#[serde_with::serde_as]
#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifiedPeerResponse {
    node_id: NodeId,
    #[serde_as(as = "serde_with::TryFromInto<u64>")]
    authorization_revision: Revision,
}

/// API startup already gates before binding; this reusable node entry repeats
/// the readiness/pin check against its once-loaded actual TLS identity so a new
/// internal caller cannot omit it. This runs once, never on the request path.
async fn initialize(
    directory: PathBuf,
    config: Config,
    policy: Arc<Coordinator>,
    health: Option<super::health::Handle>,
    alerts: Option<super::alerts::Handle>,
) -> io::Result<(Arc<AppState>, TlsAcceptor)> {
    let overview = startup_overview(&directory, &config).await?;
    Ok((
        Arc::new(AppState {
            directory,
            origin: config.origin,
            node_id: overview.node_id,
            name: overview.name,
            authorization_work: Arc::new(Semaphore::new(MAX_AUTHORIZATION_WORK)),
            policy,
            health,
            alerts,
        }),
        TlsAcceptor::from(config.tls),
    ))
}

/// Validate the recovered key pin in the same snapshot as the advertised identity.
async fn startup_overview(
    directory: &std::path::Path,
    config: &Config,
) -> io::Result<store::Overview> {
    let storage = directory.to_owned();
    let (overview, key) = tokio::task::spawn_blocking(move || store::recovery::startup(&storage))
        .await
        .map_err(|_| io::Error::other("node identity initialization task failed"))??;
    if key.is_some_and(|expected| expected != config.key_sha256) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "node TLS identity does not match the recovered node key",
        ));
    }
    Ok(overview)
}

/// Check the current exact certificate binding without holding async locks.
/// The permit belongs to blocking work so cancellation cannot exceed capacity.
async fn authorize(
    state: &AppState,
    leaf: Arc<[u8]>,
) -> Result<Option<RemoteAuthorization>, ApiError> {
    let permit = state
        .authorization_work
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "authorization_busy"))?;
    let directory = state.directory.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let peer = store::authorize_peer(&directory, &leaf)?;
        Ok::<_, io::Error>(peer.and_then(|peer| peer.verify(leaf).ok()))
    })
    .await
    .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "authorization_unavailable"))?
    .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "authorization_unavailable"))?;
    Ok(result)
}

fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route(IDENTITY_PATH, get(identity))
        .merge(control::routes())
        .merge(witness::routes())
        .fallback(|| async { ApiError::new(StatusCode::NOT_FOUND, "not_found") })
        .method_not_allowed_fallback(|| async {
            ApiError::new(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed")
        })
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

async fn identity(
    State(state): State<Arc<AppState>>,
    Extension(peer): Extension<RemoteAuthorization>,
) -> Response {
    Json(IdentityResponse::<&str> {
        protocol_version: PROTOCOL_VERSION,
        node_id: state.node_id.clone(),
        name: state.name.clone(),
        version: env!("CARGO_PKG_VERSION"),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        capabilities: CAPABILITIES,
        verified_peer: VerifiedPeerResponse {
            node_id: peer.node_id,
            authorization_revision: peer.authorization_revision,
        },
    })
    .into_response()
}

async fn guard(State(state): State<Arc<AppState>>, mut request: Request, next: Next) -> Response {
    let outcome = timeout(REQUEST_TIMEOUT, async {
        api::validate_target(request.headers(), request.uri(), &state.origin)?;
        let Some(connection) = request.extensions().get::<ConnectionIdentity>().cloned() else {
            return Err(ApiError::internal());
        };
        let original = match connection {
            ConnectionIdentity::Authorized(identity) => identity,
            ConnectionIdentity::Forbidden => {
                return Err(ApiError::new(StatusCode::FORBIDDEN, "peer_not_authorized"));
            }
            ConnectionIdentity::Unavailable => {
                return Err(ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authorization_unavailable",
                ));
            }
        };
        let peer = authorize(&state, original.leaf.clone())
            .await?
            .ok_or_else(|| ApiError::new(StatusCode::FORBIDDEN, "peer_not_authorized"))?;
        if peer.node_id != original.node_id
            || peer.authorization_revision != original.authorization_revision
        {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "peer_authorization_changed",
            ));
        }
        request.extensions_mut().insert(peer);
        if matches!(*request.method(), Method::GET | Method::HEAD) {
            // This read-only protocol has no request payload semantics. Reject
            // content without allocating it or waiting beyond the request cap.
            // https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.1
            let (parts, body) = request.into_parts();
            to_bytes(body, 0).await.map_err(|error| {
                use std::error::Error as _;
                if error
                    .source()
                    .is_some_and(|source| source.is::<http_body_util::LengthLimitError>())
                {
                    ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "body_not_allowed")
                } else {
                    ApiError::new(StatusCode::BAD_REQUEST, "invalid_body")
                }
            })?;
            request = Request::from_parts(parts, Body::empty());
        }
        Ok::<_, ApiError>(next.run(request).await)
    })
    .await;
    let mut response = match outcome {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => error.into_response(),
        Err(_) => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "request_timeout").into_response(),
    };
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'",
        ),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

/// Serve one already-bound listener under the management supervisor's shutdown.
///
/// Proxy control, health and traffic share one coordinator. Access to the
/// identity endpoint alone grants no control or statistics permission.
/// Admission is capped at 128 connections including handshake,
/// each connection lasts at most 30 seconds, and authorization has two blocking
/// permits. Shutdown stops admission and drains at most five seconds. This
/// function installs neither OS signals nor global logging.
/// It rechecks recovery readiness and the configured actual-key pin before
/// accepting requests. The caller must still gate recovery before binding this
/// supplied listener or attaching egress programs, and retain process authority.
pub(super) async fn serve(
    listener: TcpListener,
    config: Config,
    directory: PathBuf,
    shutdown: CancellationToken,
    policy: Arc<Coordinator>,
    health: Option<super::health::Handle>,
    alerts: Option<super::alerts::Handle>,
) -> io::Result<()> {
    let (state, tls) = initialize(directory, config, policy, health, alerts).await?;
    let app = router(state.clone());
    serve_router(listener, state, tls, app, shutdown).await
}

async fn serve_router(
    listener: TcpListener,
    state: Arc<AppState>,
    tls: TlsAcceptor,
    app: Router,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let connections_shutdown = shutdown.child_token();
    let mut connections = JoinSet::new();
    let capacity = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut last_accept_warning: Option<Instant> = None;
    let result = loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break Ok(()),
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result { tracing::debug!(cancelled = error.is_cancelled(), "node connection task ended"); }
            }
            incoming = listener.accept() => {
                let (stream, _) = match incoming {
                    Ok(connection) => connection,
                    Err(error) if api::retryable_accept_error(&error) => {
                        let now = Instant::now();
                        if last_accept_warning.is_none_or(|last| now.saturating_duration_since(last) >= Duration::from_secs(60)) {
                            tracing::warn!(kind = ?error.kind(), code = error.raw_os_error(), "node accept temporarily unavailable; retrying");
                            last_accept_warning = Some(now);
                        }
                        tokio::select! { _ = shutdown.cancelled() => break Ok(()), _ = tokio::time::sleep(Duration::from_millis(200)) => continue }
                    }
                    Err(error) => break Err(error),
                };
                let Ok(permit) = capacity.clone().try_acquire_owned() else { continue; };
                let tls = tls.clone();
                let state = state.clone();
                let app = app.clone();
                let shutdown = connections_shutdown.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    let _ = timeout(CONNECTION_TIMEOUT, serve_connection(stream, tls, state, app, shutdown)).await;
                });
            }
        }
    };
    drop(listener);
    connections_shutdown.cancel();
    if timeout(SHUTDOWN_TIMEOUT, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    result
}

async fn serve_connection(
    stream: TcpStream,
    tls: TlsAcceptor,
    state: Arc<AppState>,
    app: Router,
    shutdown: CancellationToken,
) {
    // TLS tickets and small control replies can otherwise wait for delayed
    // ACKs. Configure only this node channel, before any TLS or HTTP exchange.
    if stream.set_nodelay(true).is_err() {
        return;
    }
    let stream = tokio::select! {
        _ = shutdown.cancelled() => return,
        stream = timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)) => match stream { Ok(Ok(stream)) => stream, _ => return },
    };
    if stream.get_ref().1.alpn_protocol() != Some(&b"http/1.1"[..]) {
        return;
    }
    let Ok(leaf) = super::tls::checked_leaf(stream.get_ref().1.peer_certificates()) else {
        return;
    };
    let leaf: Arc<[u8]> = leaf.into();
    let binding = tokio::select! {
        _ = shutdown.cancelled() => return,
        binding = authorize(&state, leaf) => binding,
    };
    let identity = match binding {
        Ok(Some(peer)) => ConnectionIdentity::Authorized(Arc::new(peer)),
        Ok(None) => ConnectionIdentity::Forbidden,
        Err(_) => ConnectionIdentity::Unavailable,
    };
    let service = TowerToHyperService::new(app.layer(Extension(identity)));
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .max_buf_size(16 * 1024)
        .max_headers(64);
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    tokio::select! {
        _ = connection.as_mut() => {},
        _ = shutdown.cancelled() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    //! Real loopback mTLS and persistent authorization, not mocked peer headers.

    mod witness {
        //! Real mandatory-mTLS routing and durable witness state in fresh local fixtures.
        use super::*;
        use crate::manage::{
            BindingId, WriterId,
            witness::{Enrollment, Phase, Record, Transition},
        };

        #[tokio::test]
        async fn witness_mtls_requires_explicit_binding_and_keeps_pending_after_reconnect()
        -> io::Result<()> {
            let f = Fixture::new(true, true)?;
            let e = Enrollment {
                witness_node_id: f.server_id.clone(),
                binding_id: BindingId::from_bytes([1; 16]),
                peer_node_id: f.client_id.clone(),
                writer_id: WriterId::from_bytes([2; 16]),
                baseline: "0".repeat(64),
            };
            store::witness::bind(&f.server_state, &e)?;
            let stop = CancellationToken::new();
            let mut tasks = Tasks::new();
            let (address, coordinator) = start(&f, &mut tasks, stop.clone()).await?;
            let result = timeout(Duration::from_secs(15), async {
                // Use a new mTLS connection for each step to verify the stored binding.
                let mut call = async |path: &str, body: Option<&Transition>| {
                    let mut sender = client(&f, address, &mut tasks).await?;
                    let payload = body.map(serde_json::to_vec).transpose()?;
                    request(&mut sender, address, path, payload).await
                };
                let path = format!("/node/v1/witness/bindings/{}", e.binding_id);
                let (status, value) = call(&path, None).await?;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(value["sequence"], "0");
                let wrong = format!(
                    "/node/v1/witness/bindings/{}",
                    BindingId::from_bytes([3; 16])
                );
                assert_eq!(call(&wrong, None).await?.0, StatusCode::FORBIDDEN);
                let input = Transition {
                    witness_node_id: e.witness_node_id.clone(),
                    binding_id: e.binding_id.clone(),
                    writer_id: e.writer_id.clone(),
                    sequence: Revision::INITIAL,
                    previous: e.baseline.clone(),
                    commitment: "1".repeat(64),
                };
                let reserve = "/node/v1/witness/reserve";
                let confirm = "/node/v1/witness/confirm";
                let (status, pending) = call(reserve, Some(&input)).await?;
                assert_eq!(status, StatusCode::OK);
                let record: Record = serde_json::from_value(pending)?;
                assert_eq!(record.phase, Phase::Pending);
                let mut changed = input.clone();
                changed.commitment = "2".repeat(64);
                assert_eq!(call(confirm, Some(&changed)).await?.0, StatusCode::CONFLICT);
                let (status, confirmed) = call(confirm, Some(&input)).await?;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(confirmed["phase"], "confirmed");
                // Revocation runs through the same coordinator writer queue; even an
                // exact replay cannot use the old connection/binding as cached authority.
                let leaf = f.client_der.clone();
                coordinator
                    .metadata_write(move |directory| {
                        store::revoke_certificate(directory, &leaf, Revision::INITIAL)
                    })
                    .await?;
                assert_eq!(call(reserve, Some(&input)).await?.0, StatusCode::FORBIDDEN);
                Ok::<_, io::Error>(())
            })
            .await;
            stop.cancel();
            while let Some(joined) = tasks.join_next().await {
                joined.map_err(io::Error::other)??;
            }
            result
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "witness fixture deadline"))?
        }
    }

    use std::{
        fs::{self, DirBuilder, OpenOptions},
        io::Write,
        path::PathBuf,
        sync::atomic::{AtomicBool, Ordering},
        time::SystemTime,
    };

    use bytes::Bytes;
    use http_body_util::{BodyExt as _, Full};
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair, KeyUsagePurpose,
    };
    use rustls::ClientConfig;
    use rustls_pki_types::ServerName;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_rustls::TlsConnector;

    use super::*;

    /// Cut the last byte of the next successful change after the handler has
    /// committed, without replacing its TLS, authorization or storage path.
    pub(in crate::manage) async fn start_cut_response_node(
        fixture: &Fixture,
        policy: Arc<crate::manage::policy::Coordinator>,
        cut_next: Arc<AtomicBool>,
        shutdown: CancellationToken,
    ) -> io::Result<(SocketAddr, tokio::task::JoinHandle<io::Result<()>>)> {
        use futures_util::StreamExt as _;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let config = fixture.config(address)?;
        let (state, tls) =
            initialize(fixture.server_state.clone(), config, policy, None, None).await?;
        let app = router(state.clone()).layer(middleware::from_fn(
            move |request: Request, next: Next| {
                let cut_next = cut_next.clone();
                async move {
                    let command = request.method() == Method::POST
                        && request.uri().path() == "/node/v1/proxy/changes";
                    let response = next.run(request).await;
                    if !command
                        || !response.status().is_success()
                        || !cut_next.swap(false, Ordering::AcqRel)
                    {
                        return response;
                    }
                    let (parts, body) = response.into_parts();
                    let Ok(bytes) = to_bytes(body, 32 * 1024).await else {
                        return ApiError::internal().into_response();
                    };
                    let full_length = bytes.len();
                    let Some(length) = full_length.checked_sub(1) else {
                        return ApiError::internal().into_response();
                    };
                    let mut response = Response::from_parts(
                        parts,
                        Body::from_stream(
                            futures_util::stream::once(async move {
                                Ok::<_, io::Error>(bytes.slice(..length))
                            })
                            .chain(futures_util::stream::once(
                                async {
                                    // One pending poll allows HTTP headers/prefix to flush
                                    // before the deliberate incomplete-body I/O failure.
                                    tokio::task::yield_now().await;
                                    Err::<Bytes, _>(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "fixture truncated response",
                                    ))
                                },
                            )),
                        ),
                    );
                    response.headers_mut().insert(
                        header::CONTENT_LENGTH,
                        HeaderValue::from_str(&full_length.to_string()).unwrap(),
                    );
                    response
                }
            },
        ));
        let task = tokio::spawn(serve_router(listener, state, tls, app, shutdown));
        Ok((address, task))
    }

    /// Exclusively owns a fresh random temporary leaf; only that test tree is removed.
    struct TemporaryDirectory(PathBuf);

    impl TemporaryDirectory {
        fn new() -> io::Result<Self> {
            let mut random = [0; 16];
            getrandom::fill(&mut random).map_err(|_| io::Error::other("test randomness failed"))?;
            let path = std::env::temp_dir().join(format!(
                "vproxy-node-channel-{:032x}",
                u128::from_be_bytes(random)
            ));
            let directory = DirBuilder::new();
            #[cfg(unix)]
            let directory = {
                use std::os::unix::fs::DirBuilderExt as _;
                let mut directory = directory;
                directory.mode(0o700);
                directory
            };
            directory.create(&path)?;
            Ok(Self(path))
        }

        fn write(&self, name: &str, value: &[u8]) -> io::Result<PathBuf> {
            let path = self.0.join(name);
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            options.open(&path)?.write_all(value)?;
            Ok(path)
        }
    }

    impl Drop for TemporaryDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub(in crate::manage) struct Fixture {
        _directory: TemporaryDirectory,
        pub(in crate::manage) server_state: PathBuf,
        pub(in crate::manage) client_state: PathBuf,
        pub(in crate::manage) server_id: NodeId,
        pub(in crate::manage) client_id: NodeId,
        server_cert: PathBuf,
        server_key: PathBuf,
        client_der: Vec<u8>,
        pub(in crate::manage) server_tls: Arc<ServerConfig>,
        pub(in crate::manage) client_tls: Arc<ClientConfig>,
        certificate: super::super::certificates::State,
    }

    fn parameters(sans: Vec<String>) -> io::Result<CertificateParams> {
        let mut parameters = CertificateParams::new(sans).map_err(io::Error::other)?;
        let now = SystemTime::now();
        parameters.not_before = now
            .checked_sub(Duration::from_secs(3600))
            .ok_or_else(|| io::Error::other("test time underflow"))?
            .into();
        parameters.not_after = now
            .checked_add(Duration::from_secs(86400))
            .ok_or_else(|| io::Error::other("test time overflow"))?
            .into();
        Ok(parameters)
    }

    impl Fixture {
        pub(in crate::manage) fn new(
            register_client: bool,
            register_server: bool,
        ) -> io::Result<Self> {
            let directory = TemporaryDirectory::new()?;
            let mut ca_parameters = parameters(Vec::new())?;
            ca_parameters.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_parameters.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let issuer = CertifiedIssuer::self_signed(
                ca_parameters,
                KeyPair::generate().map_err(io::Error::other)?,
            )
            .map_err(io::Error::other)?;
            let ca = directory.write("ca.pem", issuer.pem().as_bytes())?;
            let leaf = |san: &str| -> io::Result<_> {
                let mut params = parameters(vec![san.into()])?;
                params.is_ca = IsCa::ExplicitNoCa;
                params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
                params.extended_key_usages = vec![
                    ExtendedKeyUsagePurpose::ClientAuth,
                    ExtendedKeyUsagePurpose::ServerAuth,
                ];
                let key = KeyPair::generate().map_err(io::Error::other)?;
                let certificate = params.signed_by(&key, &issuer).map_err(io::Error::other)?;
                Ok((certificate, key))
            };
            let (server, server_key_pair) = leaf("localhost")?;
            let (client, client_key_pair) = leaf("client.test")?;
            let server_cert = directory.write("server.pem", server.pem().as_bytes())?;
            let server_key =
                directory.write("server-key.pem", server_key_pair.serialize_pem().as_bytes())?;
            let client_cert = directory.write("client.pem", client.pem().as_bytes())?;
            let client_key =
                directory.write("client-key.pem", client_key_pair.serialize_pem().as_bytes())?;
            let server_state = directory.0.join("server-state");
            let client_state = directory.0.join("client-state");
            let server_id = store::fixture_node(&server_state)?;
            let client_id = store::fixture_node(&client_state)?;
            if register_client {
                store::register_peer(
                    &server_state,
                    &client_id,
                    &"Client".parse()?,
                    client.der().as_ref(),
                    "client.test",
                    None,
                )?;
            }
            if register_server {
                store::register_peer(
                    &client_state,
                    &server_id,
                    &"Server".parse()?,
                    server.der().as_ref(),
                    "localhost",
                    None,
                )?;
            }
            let server_tls = super::super::tls::node_server_config(&ca, &server_cert, &server_key)?;
            let client_tls = super::super::tls::node_client_config(&ca, &client_cert, &client_key)?;
            Ok(Self {
                _directory: directory,
                server_state,
                client_state,
                server_id,
                client_id,
                server_cert,
                server_key,
                client_der: client.der().as_ref().to_vec(),
                server_tls,
                client_tls,
                certificate: super::super::certificates::State::from_leaf(server.der().as_ref()),
            })
        }

        pub(in crate::manage) fn config(&self, address: SocketAddr) -> io::Result<Config> {
            Ok(Config {
                bind: address,
                origin: PublicOrigin::parse(&format!("https://localhost:{}", address.port()))?,
                tls: self.server_tls.clone(),
                client_tls: self.client_tls.clone(),
                key_sha256: super::super::tls::node_key_sha256(&self.server_key)?,
                certificate: self.certificate.clone(),
            })
        }
    }

    type Tasks = JoinSet<io::Result<()>>;
    type Client = hyper::client::conn::http1::SendRequest<Full<Bytes>>;

    async fn start(
        fixture: &Fixture,
        tasks: &mut Tasks,
        shutdown: CancellationToken,
    ) -> io::Result<(SocketAddr, Arc<Coordinator>)> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let config = fixture.config(address)?;
        let directory = fixture.server_state.clone();
        let policy = Coordinator::new(directory.clone(), Arc::new(store::lock(&directory)?))?;
        tasks.spawn(serve(
            listener,
            config,
            directory,
            shutdown,
            policy.clone(),
            None,
            None,
        ));
        Ok((address, policy))
    }

    async fn client(
        fixture: &Fixture,
        address: SocketAddr,
        tasks: &mut Tasks,
    ) -> io::Result<Client> {
        let stream = TcpStream::connect(address).await?;
        let stream = TlsConnector::from(fixture.client_tls.clone())
            .connect(
                ServerName::try_from("localhost").map_err(io::Error::other)?,
                stream,
            )
            .await?;
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        tasks.spawn(async move { connection.await.map_err(io::Error::other) });
        Ok(sender)
    }

    async fn request(
        client: &mut Client,
        address: SocketAddr,
        path: &str,
        payload: Option<Vec<u8>>,
    ) -> io::Result<(StatusCode, serde_json::Value)> {
        let request = http::Request::builder()
            .method(if payload.is_some() {
                Method::POST
            } else {
                Method::GET
            })
            .header(header::CONTENT_TYPE, "application/json")
            .uri(path)
            .header(header::HOST, format!("localhost:{}", address.port()))
            .header(header::COOKIE, "__Host-vproxy-session=not-node-authority")
            .header("x-node-id", "attacker-selected-id")
            .body(Full::new(Bytes::from(payload.unwrap_or_default())))
            .map_err(io::Error::other)?;
        let response = client
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(io::Error::other)?
            .to_bytes();
        let body = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        Ok((status, body))
    }

    #[tokio::test]
    async fn keepalive_checks_revision_disable_reenable_and_permanent_revocation() -> io::Result<()>
    {
        let fixture = Fixture::new(true, true)?;
        let mut tasks = Tasks::new();
        let shutdown = CancellationToken::new();
        let (address, coordinator) = start(&fixture, &mut tasks, shutdown.clone()).await?;
        let result = timeout(Duration::from_secs(20), async {
            let identify =
                async |sender: &mut Client| request(sender, address, IDENTITY_PATH, None).await;
            let mut first = client(&fixture, address, &mut tasks).await?;
            let (status, identity) = identify(&mut first).await?;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(identity["node_id"], fixture.server_id.as_str());
            assert_eq!(
                identity["verified_peer"]["node_id"],
                fixture.client_id.as_str()
            );
            assert_eq!(identity["verified_peer"]["authorization_revision"], 1);
            assert_eq!(
                identity["capabilities"],
                serde_json::json!(["identity_read"])
            );
            assert!(identity.get("proxy").is_none() && identity.get("health").is_none());

            let set_active = async |revision, active| {
                let id = fixture.client_id.clone();
                coordinator
                    .metadata_write(move |dir| store::set_peer_active(dir, &id, revision, active))
                    .await
            };
            let disabled = set_active(Revision::INITIAL, false).await?;
            assert_eq!(identify(&mut first).await?.0, StatusCode::FORBIDDEN);
            let enabled = set_active(disabled.authorization_revision, true).await?;
            let (_, changed) = identify(&mut first).await?;
            assert_eq!(changed["error"]["code"], "peer_authorization_changed");
            let mut fresh = client(&fixture, address, &mut tasks).await?;
            assert_eq!(
                identify(&mut fresh).await?.1["verified_peer"]["authorization_revision"],
                3
            );
            let der = fixture.client_der.clone();
            coordinator
                .metadata_write(move |dir| {
                    store::revoke_certificate(dir, &der, enabled.authorization_revision)
                })
                .await?;
            assert_eq!(identify(&mut fresh).await?.0, StatusCode::FORBIDDEN);
            let mut revoked = client(&fixture, address, &mut tasks).await?;
            assert_eq!(identify(&mut revoked).await?.0, StatusCode::FORBIDDEN);
            Ok(())
        })
        .await;
        shutdown.cancel();
        tasks.shutdown().await;
        result?
    }

    #[tokio::test]
    async fn a_trusted_but_unregistered_certificate_and_browser_cookies_grant_no_node_permission()
    -> io::Result<()> {
        let fixture = Fixture::new(false, true)?;
        let mut tasks = Tasks::new();
        let shutdown = CancellationToken::new();
        let (address, _) = start(&fixture, &mut tasks, shutdown.clone()).await?;
        let result = timeout(Duration::from_secs(10), async {
            let mut client = client(&fixture, address, &mut tasks).await?;
            let (status, body) = request(&mut client, address, IDENTITY_PATH, None).await?;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(body["error"]["code"], "peer_not_authorized");
            Ok(())
        })
        .await;
        shutdown.cancel();
        tasks.shutdown().await;
        result?
    }

    #[test]
    fn control_client_does_not_deliver_a_secret_after_revocation_during_the_response_body()
    -> io::Result<()> {
        use crate::manage::policy::Coordinator;
        let fixture = Fixture::new(true, true)?;
        let caller = Coordinator::new(
            fixture.client_state.clone(),
            Arc::new(store::lock(&fixture.client_state)?),
        )?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let user_id = crate::access::UserId::from_bytes([1; 16]);
        let value = serde_json::json!({"version":1,"node_id":fixture.server_id,"resource":"proxy_policy","data":{
            "controller_epoch":"2","revision":"2","applied":true,"result":{"kind":"identity","data":{
            "user":{"id":user_id,"name":"Fixture user","active":true,"deleted":false,"protocols":["http"],"concurrent_limit":2,"revision":"2"},
            "credential":{"id":"AAAAAAAAAAAAAAAAAAAAAA","user_id":user_id,"login":"vp2_00000000000000000000000000000000","syntax_version":2,"active":true,"revoked":false,"verifier_revision":"1"},
            "secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        }}}});
        for revoke in [false, true] {
            let listener =
                runtime.block_on(TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)))?;
            let origin = format!("https://localhost:{}", listener.local_addr()?.port());
            let tls = fixture.server_tls.clone();
            let bytes = serde_json::to_vec(&value).map_err(io::Error::other)?;
            let directory = fixture.client_state.clone();
            let leaf = super::super::tls::read_certificate_leaf(&fixture.server_cert)?;
            let peer = runtime.spawn(async move {
                timeout(Duration::from_secs(20), async move {
                    let (stream, _) = listener.accept().await?;
                    let mut stream = TlsAcceptor::from(tls).accept(stream).await?;
                    let mut request = Vec::new();
                    let mut buffer = [0; 1024];
                    while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                        let length = stream.read(&mut buffer).await?;
                        if length == 0 {
                            return Err(io::ErrorKind::UnexpectedEof.into());
                        }
                        request.extend_from_slice(&buffer[..length]);
                    }
                    let headers = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", bytes.len());
                    stream.write_all(headers.as_bytes()).await?;
                    if revoke {
                        let split = bytes.len() - 1;
                        stream.write_all(&bytes[..split]).await?;
                        stream.flush().await?;
                        tokio::task::spawn_blocking(move || store::revoke_certificate(&directory, &leaf, Revision::INITIAL))
                            .await.map_err(io::Error::other)??;
                        stream.write_all(&bytes[split..]).await?;
                    } else {
                        stream.write_all(&bytes).await?;
                    }
                    stream.flush().await
                }).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "raw fixture deadline exceeded"))?
            });
            let result = runtime.block_on(control::request(
                &caller,
                fixture.client_tls.clone(),
                &origin,
                &fixture.server_id,
                control::Rpc::change(
                    crate::manage::AdminId::from_bytes([2; 16]),
                    control::changes::Input {
                        expected_node_id: fixture.server_id.clone(),
                        expected_epoch: Revision::new(2)?,
                        expected_revision: Revision::INITIAL,
                        change: control::changes::Edit::Credential(
                            store::CredentialChange::CreateCredential {
                                user_id: user_id.clone(),
                            },
                        ),
                    },
                )?,
            ));
            runtime.block_on(peer).map_err(io::Error::other)??;
            if !revoke {
                let reply = result?;
                let control::changes::Updated::Identity(identity) = reply.result else {
                    return Err(io::Error::other("expected credential result"));
                };
                assert!(identity.secret.is_some());
            } else {
                let error = result.err().unwrap();
                assert!(
                    error
                        .get_ref()
                        .is_some_and(|cause| cause.is::<control::OutcomeUnknown>())
                );
            }
        }
        Ok(())
    }
}
