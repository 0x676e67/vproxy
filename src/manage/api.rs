//! A bounded HTTPS administration API, separate from all proxy listeners.
//!
//! Sessions deliberately live only in this process: restarting revokes every
//! browser session without changing the durable node or administrator identity.

mod acme;
pub(super) mod alerts;
pub(super) mod automation;
mod body;
pub(super) mod catalog;
mod certificates;
mod health;
mod logs;
mod notifications;
pub(super) mod pagination;
mod password;
mod remote_traffic;
mod runtime;
mod scope;
mod secrets;
mod service;
mod targets;
pub(super) mod traffic;
mod users;

use super::{AdminId, NodeId};
use crate::access::{Name, Revision};
use utoipa_axum::{router::OpenApiRouter, routes};

fn sessions() -> OpenApiRouter<Arc<AppState>> {
    OpenApiRouter::new()
        .routes(routes!(login))
        .routes(routes!(current_session))
        .routes(routes!(logout))
        .routes(routes!(password::change_password))
        .routes(routes!(local_node))
}

fn definition() -> OpenApiRouter<Arc<AppState>> {
    users::definition()
        .routes(routes!(certificates::tls_identity))
        .routes(routes!(acme::acme_status))
        .merge(targets::definition())
        .merge(scope::definition())
        .merge(service::definition())
        .merge(alerts::definition())
        .merge(notifications::definition())
        .routes(routes!(logs::access_log))
        .routes(routes!(logs::summary::access_summary))
        .routes(routes!(logs::network::source_network))
        .routes(routes!(logs::runtime::runtime_log))
        .routes(routes!(logs::storage::log_storage))
        .routes(routes!(logs::audit_log))
        .routes(routes!(traffic::traffic_totals))
        .routes(routes!(traffic::traffic_buckets))
        .routes(routes!(remote_traffic::remote_traffic_totals))
        .routes(routes!(remote_traffic::remote_traffic_buckets))
}

// Components reached only through custom field schemas.
#[derive(utoipa::OpenApi)]
#[openapi(components(schemas(
    crate::access::Protocol,
    super::changes::Edit,
    super::proxy::endpoints::SettingListener,
    super::proxy::ListenerView,
    super::node::control::presets::PresetOperation,
)))]
struct Contract;

pub(super) fn contract() -> utoipa::openapi::OpenApi {
    let mut contract = sessions().merge(definition()).into_openapi();
    contract.merge(<Contract as utoipa::OpenApi>::openapi());
    contract.merge(<traffic::Contract as utoipa::OpenApi>::openapi());
    contract.merge(<alerts::Contract as utoipa::OpenApi>::openapi());
    contract
}

use super::contract;
pub(super) use body::json;
use std::{
    collections::HashMap,
    io::{self, IsTerminal},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use argon2::{Argon2, PasswordHasher};
use axum::{
    Extension, Json, Router,
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header, uri::Authority},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper_util::{rt::TokioIo, rt::TokioTimer, service::TowerToHyperService};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use subtle::ConstantTimeEq;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::{EnvFilter, FmtSubscriber};
use zeroize::Zeroizing;

pub(super) const CACHE_POLICY: &str = "no-store";
const COOKIE_NAME: &str = "__Host-vproxy-session";
const SESSION_LIFETIME: Duration = Duration::from_secs(8 * 60 * 60);
const MAX_SESSIONS: usize = 1024;
const MAX_RATE_ADDRESSES: usize = 1024;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const IP_LOGIN_LIMIT: u16 = 10;
const GLOBAL_LOGIN_LIMIT: u16 = 60;
pub(super) const MAX_JSON_BYTES: usize = 4096;
const JSON_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn limits() -> serde_json::Value {
    serde_json::json!({
        "default-json-body-bytes": MAX_JSON_BYTES,
        "password-change-json-body-bytes": password::MAX_PASSWORD_JSON_BYTES,
        "json-body-timeout-seconds": JSON_TIMEOUT.as_secs(),
        "request-timeout-seconds": REQUEST_TIMEOUT.as_secs(),
        "note": "Limits are wire-byte limits, including JSON escapes. A request deadline or cancelled HTTP waiter does not cancel a dispatched storage mutation."
    })
}

/// HTTPS listener settings; a browser-visible origin is explicit, never inferred
/// from untrusted forwarding headers. Initialization must have completed offline.
#[derive(clap::Args)]
#[group(id = "ManagementServe")]
pub struct Args {
    /// State directory from setup prepare, init, or a finalized recovery
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Management HTTPS listener, independent of the proxy port
    #[arg(long, default_value = "127.0.0.1:8443")]
    bind: SocketAddr,
    /// PEM certificate chain for the management HTTPS identity
    #[arg(
        long,
        required_unless_present = "acme",
        requires = "tls_key",
        conflicts_with = "acme"
    )]
    tls_cert: Option<PathBuf>,
    /// PEM private key, not the node-enrollment signing key
    #[arg(
        long,
        required_unless_present = "acme",
        requires = "tls_cert",
        conflicts_with = "acme"
    )]
    tls_key: Option<PathBuf>,
    #[command(flatten)]
    acme: super::acme::Options,
    /// Canonical browser origin, e.g. https://localhost:8443 (no trailing slash)
    #[arg(long)]
    public_origin: String,
    #[command(flatten)]
    node: super::node::ListenArgs,
    /// Optional startup JSON for local proxy listeners using managed credentials
    #[arg(long)]
    proxy_config: Option<PathBuf>,
    /// Optional bounded numeric TCP probe configuration (default: bind-only)
    #[arg(long)]
    health_config: Option<PathBuf>,
    /// Collect saved targets' own alerts in the background (requires node mTLS)
    #[arg(long)]
    observe_target_alerts: bool,
    /// Optional node-local egress backend; built-in preset values are not CLI settings.
    #[command(flatten)]
    egress: crate::ebpf::Args,
}

/// Start the management API and optional managed listeners, keeping their
/// bounded administration runtime separate from proxy workers.
///
/// Filesystem/TLS/DB validation errors abort startup. Synchronous database and
/// password work is isolated from async execution and never enters proxy workers.
pub(super) fn run(args: Args) -> io::Result<()> {
    let filter = EnvFilter::builder()
        .with_default_directive(tracing::Level::INFO.into())
        .from_env()
        .map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid management log filter")
        })?;
    tracing::subscriber::set_global_default(
        FmtSubscriber::builder()
            .with_env_filter(filter)
            .with_writer(io::stderr)
            .with_ansi(io::stderr().is_terminal())
            .finish(),
    )
    .map_err(|_| io::Error::other("cannot initialize management logging"))?;
    tracing::info!("management service starting");
    let result = run_service(args);
    match &result {
        Ok(()) => tracing::info!("management service stopped"),
        Err(error) => {
            tracing::error!(kind = ?error.kind(), "management service exited with an error")
        }
    }
    result
}

fn run_service(args: Args) -> io::Result<()> {
    let origin = PublicOrigin::parse(&args.public_origin)?;
    let directory = super::directory(args.data_dir)?;
    // Recovery state is an offline startup gate, not a post-initialization
    // check. Retain author through all later runtime/proxy cleanup, before an
    // egress loader can attach programs or any listener can bind.
    let author = Arc::new(super::store::lock(&directory)?);
    let (overview, recovery_key) = super::store::recovery::startup(&directory)?;
    crate::server::activity::set_node_id(overview.node_id.as_str());
    let (tls, acme, certificate_source, service_tls) = match (
        args.acme
            .prepare(origin.value(), &directory, author.clone())?,
        args.tls_cert.as_deref(),
        args.tls_key.as_deref(),
    ) {
        (Some(prepared), None, None) => {
            let source = super::certificates::ManagementSource::Acme(prepared.tls());
            let service_tls = super::proxy::settings::Tls::Acme(prepared.tls());
            (
                Acceptor::Acme(prepared.tls()),
                Some(prepared),
                source,
                service_tls,
            )
        }
        (None, Some(certificate), Some(key)) => {
            let (config, identity, proxy) = super::tls::admin_proxy_identity(certificate, key)?;
            (
                Acceptor::Manual(TlsAcceptor::from(config)),
                None,
                super::certificates::ManagementSource::Manual(identity),
                super::proxy::settings::Tls::Manual(proxy),
            )
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "choose --tls-cert with --tls-key, or --acme",
            ));
        }
    };
    let node = super::node::configure(args.node, recovery_key)?;
    let profile_config = args.egress.load()?;
    let prepared_proxy = args
        .proxy_config
        .as_deref()
        .map(super::proxy::load)
        .transpose()?
        .map(|prepared| prepared.with_profile_config(profile_config.clone()));
    let health_config = health::load(args.health_config.as_deref())?;
    // Loading/attaching needs startup privileges. Drop those privileges before
    // Tokio can create blocking workers or the proxy runtime starts any thread.
    // Managed mode deliberately does not prepare routes or change sysctls.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    profile_config.restrict_runtime_privileges(
        args.bind.port() != 0 && args.bind.port() < 1024
            || acme
                .as_ref()
                .and_then(super::acme::Prepared::http)
                .is_some_and(|(bind, _)| bind.port() < 1024)
            || node
                .as_ref()
                .is_some_and(|config| config.bind.port() != 0 && config.bind.port() < 1024)
            || prepared_proxy
                .as_ref()
                .is_some_and(super::proxy::Prepared::privileged_bind),
        prepared_proxy
            .as_ref()
            .is_some_and(super::proxy::Prepared::interface_fallback),
    )?;
    run_prepared(
        async move {
            let state = tokio::task::spawn_blocking(move || {
                let policy = super::policy::Coordinator::new(directory.clone(), author)?;
                Ok::<_, io::Error>(AppState::new(
                    directory,
                    origin,
                    overview,
                    policy,
                    dummy_verifier()?,
                ))
            })
            .await
            .map_err(|_| io::Error::other("management initialization task failed"))??;
            Ok(Prepared {
                state,
                bind: args.bind,
                tls,
                acme,
                certificate_source,
                service_tls,
                node,
                prepared_proxy,
                profile_config,
                health_config,
                observe_target_alerts: args.observe_target_alerts,
            })
        },
        shutdown_signal(),
    )
}

/// Already-owned startup choices for the common administration/data-plane
/// supervisor. Construction alone neither binds a listener nor activates policy.
/// Kernel attachment and privilege reduction must precede the runtime below.
struct Prepared {
    state: AppState,
    bind: SocketAddr,
    tls: Acceptor,
    acme: Option<super::acme::Prepared>,
    certificate_source: super::certificates::ManagementSource,
    service_tls: super::proxy::settings::Tls,
    node: Option<super::node::Config>,
    prepared_proxy: Option<super::proxy::Prepared>,
    profile_config: crate::ebpf::Config,
    health_config: super::health::Config,
    observe_target_alerts: bool,
}

/// Keep proxy reaping and final metering outside the
/// cancellable startup/supervision future. The original stop future is polled
/// once for both startup and steady state; it is never recreated on a retry.
fn run_prepared(
    prepare: impl std::future::Future<Output = io::Result<Prepared>>,
    stop: impl std::future::Future<Output = io::Result<()>> + Send + 'static,
) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(4)
        .build()?;
    // These owners outlive the async supervisor. Runtime destruction may block;
    // the proxy reaper is joined outside the management executor, with its
    // process-author guard retained until data-plane cleanup actually finishes.
    let mut running_proxy = None;
    let mut managed_proxy = None;
    let mut state_owner = None;
    // A planned drain may consume Completion while management stays online.
    // Keep its failure outside that future: finish() cannot return it twice.
    let mut driver_error = None;
    let mut result = runtime.block_on(async {
        let mut signals = JoinSet::new();
        signals.spawn(stop);
        let Prepared {
            mut state, bind, tls, acme, certificate_source, service_tls, node, prepared_proxy,
            profile_config, health_config, observe_target_alerts,
        } = tokio::select! {
            prepared = prepare => prepared?,
            signal = signals.join_next() => return signal_result(signal),
        };
        let policy = state.policy.clone();
        let node_listener = if let Some(config) = node {
            policy.read(super::store::list_peers).await?;
            let listener = TcpListener::bind(config.bind).await?;
            Some((listener, config))
        } else {
            None
        };
        state.acme = acme.as_ref().map(super::acme::Prepared::status);
        let certificates = super::certificates::Handle::new(
            state.node.node_id.clone(),
            certificate_source,
            node_listener.as_ref().map_or(super::certificates::State::Disabled,
                |(_, config)| config.certificate.clone()),
            prepared_proxy.as_ref().map(super::proxy::Prepared::certificate_handle)
                .unwrap_or_default(),
        )?;
        policy.configure_presets(profile_config.clone())?;
        if let Some(prepared) = prepared_proxy.as_ref() {
            policy.configure_endpoints(&state.node.node_id, prepared.endpoints()).await?;
        }
        if let Some((_, config)) = node_listener.as_ref() {
            state.controller = Some(super::controller::Service::new(
                policy.clone(), config.client_tls.clone(), state.node.node_id.clone()));
        }
        let observations = if observe_target_alerts {
            if state.controller.is_none() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput,
                    "background target alerts require a configured node mTLS listener"));
            }
            Some(super::observations::Handle::default())
        } else { None };
        let health_connector = prepared_proxy.as_ref().map(super::proxy::Prepared::connector)
            .unwrap_or_else(|| crate::connect::Connector::new(
                None, None, None, health_config.timeout_secs,
                #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
                None,
                Some(true),
            ));
        let (health_handle, health) = super::health::new(policy.clone(), health_connector, health_config)?;
        let (traffic_handle, traffic) = super::traffic::new(policy.clone()).await?;
        state.health = Some(health_handle);
        state.traffic = Some(traffic_handle.clone());
        let listener = TcpListener::bind(bind).await?;
        if prepared_proxy.is_none() {
            let mut ports=vec![listener.local_addr()?.port()];
            if let Some((listener,_))=node_listener.as_ref() { ports.push(listener.local_addr()?.port()); }
            if let Some((bind,_))=acme.as_ref().and_then(super::acme::Prepared::http) { ports.push(bind.port()); }
            let managed=super::proxy::service::Managed::new(policy.clone(),traffic_handle.clone(),service_tls,profile_config,state.node.node_id.clone(),ports);
            let owner=super::proxy::service::Service::managed(managed,policy.author.clone())?;
            let control=owner.control();
            managed_proxy=Some(owner);
            policy.configure_service(state.node.node_id.clone(),control.clone())?;
            certificates.configure_service(control)?;
        }
        state.certificates = Some(certificates);
        let remote_traffic = state.controller.as_ref().map(|controller| {
            super::remote_traffic::Runner::new(
                policy.clone(), controller.clone(), observations.clone(),
            )
        });
        let (alert_handle, mut alerts) = super::alerts::new(
                policy.clone(),
                state.node.node_id.clone(),
                state.health.clone(),
                state.traffic.clone(),
                prepared_proxy.is_some() || policy.service().is_some(),
                remote_traffic.is_some(),
                state.acme.clone(),
                state.certificates.clone(),
            )?;
        if let Some(observations) = observations {
            alerts.enable_remote_observation(observations);
        }
        state.alerts = Some(alert_handle);
        // Complete startup assembly before any listener shares API state.
        let state = Arc::new(state);
        state_owner = Some(state.clone());
        // All validation listeners must be ready before the runner can ask the
        // CA to validate. Bind failure cannot leave a detached issuance task.
        let acme_http = if let Some((bind, http)) = acme.as_ref().and_then(super::acme::Prepared::http) {
            Some((TcpListener::bind(bind).await?, http))
        } else {
            None
        };
        if let Some(prepared) = prepared_proxy {
            traffic_handle.begin().await?;
            running_proxy = Some(super::proxy::start(prepared, policy.reader(), policy.author.clone())?);
            if let Some(proxy) = running_proxy.as_mut() {
                tokio::select! {
                    ready = timeout(Duration::from_secs(15), proxy.ready()) => ready
                        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "managed proxy startup timed out"))??,
                    signal = signals.join_next() => return signal_result(signal),
                }
                policy.configure_runtime(proxy.lifecycle())?;
            }
            policy.activate().await?;
        }
        if let Some(owner)=managed_proxy.as_mut() {
            tokio::select! {
                ready=owner.ready()=>ready?,
                signal=signals.join_next()=>return signal_result(signal),
            }
        }
        tracing::info!(address = %listener.local_addr()?, "management HTTPS API listening");
        let shutdown = CancellationToken::new();
        let mut listeners = JoinSet::new();
        if let Some(control)=policy.service().cloned() {
            let token=shutdown.clone();
            listeners.spawn(async move{control.monitor(token).await});
        }
        if let Some(remote_traffic) = remote_traffic {
            listeners.spawn(remote_traffic.run(shutdown.clone()));
        }
        listeners.spawn(health.run(shutdown.clone()));
        listeners.spawn(traffic.run(shutdown.clone()));
        listeners.spawn(alerts.run(shutdown.clone()));
        listeners.spawn(super::notifications::run(policy.clone(), shutdown.clone()));
        if let Some((listener, http)) = acme_http {
            tracing::info!(address = %listener.local_addr()?, "ACME challenge-only HTTP listener ready");
            listeners.spawn(http.serve(listener, shutdown.clone()));
        }
        if let Some(acme) = acme {
            listeners.spawn(acme.run(shutdown.clone()));
        }
        listeners.spawn(serve(
            listener,
            tls,
            router(state.clone()),
            shutdown.clone(),
        ));
        if let Some((listener, config)) = node_listener {
            tracing::info!(address = %listener.local_addr()?, "node mTLS API listening");
            listeners.spawn(super::node::serve(
                listener,
                config,
                state.directory.clone(),
                shutdown.clone(),
                state.policy.clone(),
                state.health.clone(),
                state.alerts.clone(),
            ));
        }
        let proxy_handle = running_proxy.as_ref().map(super::proxy::Running::handle);
        let signal = async { signal_result(signals.join_next().await) };
        let stop = async {
            if let Some(proxy) = running_proxy.as_mut() {
                let lifecycle = proxy.lifecycle();
                supervise_proxy(
                    proxy.finished(), signal, lifecycle, &policy, &mut driver_error,
                ).await
            } else {
                signal.await
            }
        };
        supervise(listeners, shutdown, stop, proxy_handle, state.policy.clone()).await
    });
    if let Some(error) = driver_error {
        if let Err(later) = &result {
            tracing::error!(kind = ?later.kind(),
                "management stopped after an earlier proxy drain error");
        }
        result = Err(error);
    }
    let mut proxy_runtime_stopped = true;
    if let Some(proxy) = running_proxy {
        let cleanup = proxy.finish();
        proxy_runtime_stopped = cleanup.runtime_stopped;
        match (result.is_ok(), cleanup.result) {
            (true, cleanup) => result = cleanup,
            // Completion may repeat a startup/listener error even when the
            // runtime stopped cleanly. Preserve that separate teardown fact.
            (false, Err(error)) => tracing::error!(kind = ?error.kind(),
                runtime_stopped = proxy_runtime_stopped,
                "managed proxy completion reported an error after an earlier service error"),
            (false, Ok(())) => {}
        }
    }
    if let Some(proxy) = managed_proxy {
        let cleanup = proxy.finish();
        proxy_runtime_stopped &= cleanup.runtime_stopped;
        if result.is_ok() {
            result = cleanup.result;
        } else if let Err(error) = cleanup.result {
            tracing::error!(kind=?error.kind(),runtime_stopped=proxy_runtime_stopped,"managed service cleanup failed after earlier service error");
        }
    }
    if let Some(state) = state_owner.as_ref()
        && let Some(traffic) = state.traffic.as_ref()
    {
        // The proxy reaper has now confirmed runtime teardown, or reported its
        // failure. Stopping the async listener/collector alone was not enough:
        // draining flows may have accepted more payload after that cancellation.
        let flush = runtime.block_on(async {
            timeout(
                Duration::from_secs(15),
                traffic.finish(proxy_runtime_stopped),
            )
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "final traffic checkpoint timed out",
                )
            })?
        });
        match (result.is_ok(), flush) {
            (true, flush) => result = flush,
            (false, Err(error)) => tracing::error!(kind = ?error.kind(),
                "final traffic checkpoint failed after an earlier service error"),
            (false, Ok(())) => {}
        }
    }
    runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);
    drop(state_owner);
    result
}

/// Pure startup-file validation for a private snapshot; no observer, socket or
/// DNS request is created. Keep the ordinary serve parser as the source of truth.
pub(super) fn check_health_configuration(path: &Path) -> io::Result<()> {
    health::load(Some(path)).map(|_| ())
}

/// Keep fixed-input capture and ordinary serve on the same bounded parser.
pub(super) fn captured_health_configuration(bytes: &[u8]) -> io::Result<super::health::Config> {
    health::from_bytes(bytes)
}

/// Canonical origin and matching HTTP Host authority, validated once at startup.
/// Restricting spelling prevents a browser's URL normalization from producing a
/// different Origin than the configured value (especially explicit port 443).
pub(super) struct PublicOrigin {
    value: String,
    authority: String,
}

impl PublicOrigin {
    pub(super) const MAX_BYTES: usize = 300;

    pub(super) fn parse(value: &str) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "public origin must be canonical https://authority without userinfo, path, query or fragment",
            )
        };
        // Match the browser's WHATWG URL parser, rather than treating spellings
        // such as 127.1, hexadecimal IPv4 or Unicode DNS as canonical origins.
        let url = url::Url::parse(value).map_err(|_| invalid())?;
        if value.len() > Self::MAX_BYTES
            || url.scheme() != "https"
            || url.host().is_none()
            || url.port() == Some(0)
            || value != url.origin().ascii_serialization()
        {
            return Err(invalid());
        }
        let authority = value.strip_prefix("https://").ok_or_else(invalid)?;
        Ok(Self {
            value: value.to_owned(),
            authority: authority.to_owned(),
        })
    }

    pub(super) fn value(&self) -> &str {
        &self.value
    }

    pub(super) fn authority(&self) -> &str {
        &self.authority
    }
}

/// Shared API state contains no proxy connector and cannot forward user traffic.
struct AppState {
    directory: PathBuf,
    origin: PublicOrigin,
    node: NodeView,
    dummy_phc: String,
    password_work: Arc<Semaphore>,
    security: Mutex<SecurityState>,
    policy: Arc<super::policy::Coordinator>,
    controller: Option<Arc<super::controller::Service>>,
    health: Option<super::health::Handle>,
    traffic: Option<super::traffic::Handle>,
    alerts: Option<super::alerts::Handle>,
    acme: Option<super::acme::Handle>,
    certificates: Option<super::certificates::Handle>,
}

impl AppState {
    fn new(
        directory: PathBuf,
        origin: PublicOrigin,
        overview: super::store::Overview,
        policy: Arc<super::policy::Coordinator>,
        dummy_phc: String,
    ) -> Self {
        Self {
            directory,
            origin,
            node: NodeView {
                node_id: overview.node_id,
                name: overview.name,
                version: env!("CARGO_PKG_VERSION"),
                os: std::env::consts::OS,
                arch: std::env::consts::ARCH,
                capabilities: [Capability::LocalAdministration],
            },
            dummy_phc,
            password_work: Arc::new(Semaphore::new(2)),
            security: Mutex::new(SecurityState::new(Instant::now())),
            policy,
            controller: None,
            health: None,
            traffic: None,
            alerts: None,
            acme: None,
            certificates: None,
        }
    }

    fn security(&self) -> Result<MutexGuard<'_, SecurityState>, ApiError> {
        self.security.lock().map_err(|_| ApiError::internal())
    }
}

/// Direct TCP peer, supplied outside the router; Forwarded/X-Forwarded-For have
/// no authority for the per-source login budget.
#[derive(Clone, Copy)]
struct PeerIp(IpAddr);

#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
enum Capability {
    LocalAdministration,
}

/// Only facts available to this management process are advertised. CPU, proxy
/// state, throughput and IP health remain absent until real collectors exist.
#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct NodeView {
    node_id: NodeId,
    name: Name,
    #[schema(min_length = 1)]
    version: &'static str,
    #[schema(min_length = 1)]
    os: &'static str,
    #[schema(min_length = 1)]
    arch: &'static str,
    #[schema(min_items = 1, max_items = 1)]
    capabilities: [Capability; 1],
}

#[derive(Clone, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct AdministratorView {
    id: AdminId,
    #[schema(schema_with = contract::administrator)]
    username: String,
}

/// Session lifetime is enforced by monotonic time, not a user-adjustable clock.
/// The Unix expiry is display metadata only. Neither random secret is logged.
struct Session {
    administrator: AdministratorView,
    csrf_token: String,
    created_at: Instant,
    expires_at: u64,
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct SessionView {
    administrator: AdministratorView,
    #[schema(pattern = "^[A-Za-z0-9_-]{43}$", min_length = 43, max_length = 43, read_only, extensions(("x-vproxy-sensitive" = json!(true))))]
    csrf_token: String,
    #[schema(minimum = 0, maximum = 9_007_199_254_740_991u64)]
    expires_at: u64,
}

impl Session {
    fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created_at) >= SESSION_LIFETIME
    }

    fn view(&self) -> SessionView {
        SessionView {
            administrator: self.administrator.clone(),
            csrf_token: self.csrf_token.clone(),
            expires_at: self.expires_at,
        }
    }
}

/// A bounded fixed window; failed/malformed login attempts consume budget too.
struct RateWindow {
    started_at: Instant,
    attempts: u16,
}

impl RateWindow {
    fn new(now: Instant) -> Self {
        Self {
            started_at: now,
            attempts: 0,
        }
    }

    fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.started_at) >= RATE_WINDOW
    }
}

/// In-process state is bounded independently of administrator/database size.
struct SecurityState {
    sessions: HashMap<String, Session>,
    address_rates: HashMap<IpAddr, RateWindow>,
    global_rate: RateWindow,
    // A global fence rejects old in-flight login verifications, even when they
    // read the former PHC just before another request commits a password change.
    login_generation: u64,
    // At most one change may cross the session/SQL boundary at a time. Unknown
    // commit outcomes keep this fail-closed until restart; no guessed rollback.
    password_change_pending: bool,
}

impl SecurityState {
    fn new(now: Instant) -> Self {
        Self {
            sessions: HashMap::new(),
            address_rates: HashMap::new(),
            global_rate: RateWindow::new(now),
            login_generation: 0,
            password_change_pending: false,
        }
    }

    /// Expired entries are removed before admission; active addresses are not
    /// evicted to let an attacker rotate source addresses around their limits.
    fn allow_login(&mut self, address: IpAddr, now: Instant) -> bool {
        if self.global_rate.expired(now) {
            self.global_rate = RateWindow::new(now);
        }
        self.address_rates.retain(|_, rate| !rate.expired(now));
        if self.global_rate.attempts >= GLOBAL_LOGIN_LIMIT {
            return false;
        }
        if !self.address_rates.contains_key(&address)
            && self.address_rates.len() >= MAX_RATE_ADDRESSES
        {
            return false;
        }
        let rate = self
            .address_rates
            .entry(address)
            .or_insert_with(|| RateWindow::new(now));
        if rate.attempts >= IP_LOGIN_LIMIT {
            return false;
        }
        rate.attempts += 1;
        self.global_rate.attempts += 1;
        true
    }

    fn session(&mut self, token: &str, now: Instant) -> Result<&Session, ApiError> {
        self.sessions.retain(|_, session| !session.expired(now));
        self.sessions
            .get(token)
            .ok_or_else(ApiError::authentication_required)
    }

    /// Rotation happens only after successful password verification. No live
    /// session is evicted to make room for a new browser at the capacity limit.
    fn insert_session(
        &mut self,
        old_token: Option<&str>,
        token: String,
        session: Session,
    ) -> Result<SessionView, ApiError> {
        self.sessions
            .retain(|_, entry| !entry.expired(session.created_at));
        let replacing = old_token.is_some_and(|old| self.sessions.contains_key(old));
        if !replacing && self.sessions.len() >= MAX_SESSIONS {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "session_capacity",
            ));
        }
        if self.sessions.contains_key(&token) {
            return Err(ApiError::internal());
        }
        if let Some(old) = old_token {
            self.sessions.remove(old);
        }
        let view = session.view();
        self.sessions.insert(token, session);
        Ok(view)
    }

    /// Verification happens outside this mutex; generation and insertion must
    /// be checked under the same lock so a late old-PHC login cannot reappear.
    fn insert_verified_session(
        &mut self,
        generation: u64,
        old_token: Option<&str>,
        token: String,
        session: Session,
    ) -> Result<SessionView, ApiError> {
        if self.password_change_pending || self.login_generation != generation {
            return Err(ApiError::authentication_required());
        }
        self.insert_session(old_token, token, session)
    }
}

/// Public failures contain stable codes only; filesystem, SQL and password
/// verifier details are never sent to clients or included in request logging.
#[derive(Debug)]
pub(super) struct ApiError {
    status: StatusCode,
    code: &'static str,
    challenge: Option<&'static str>,
}

impl ApiError {
    pub(super) const fn new(status: StatusCode, code: &'static str) -> Self {
        Self {
            status,
            code,
            challenge: None,
        }
    }

    pub(super) const fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
    }

    /// Cookie/form authentication is outside HTTP challenge authentication
    /// (RFC 9110 section 11.1). A 401 would require an applicable challenge under
    /// section 15.5.2; advertising Basic/Bearer here would falsely promise one.
    /// https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.2
    const fn authentication_required() -> Self {
        Self::new(StatusCode::FORBIDDEN, "authentication_required")
    }
}

/// Both transports report the same business rejection. Authentication errors
/// and failures of the controller's connection to a target stay at their boundary.
pub(super) fn policy_error(error: io::Error) -> ApiError {
    use super::{drain, policy, proxy, store, user_search};
    use io::ErrorKind;

    if let Some(cause) = error.get_ref() {
        if let Some(secret) = cause.downcast_ref::<store::secrets::Error>() {
            use store::secrets::Error;
            let (status, code) = match secret {
                Error::NotSaved => (StatusCode::CONFLICT, "credential_secret_not_saved"),
                Error::Changed => (StatusCode::CONFLICT, "credential_secret_changed"),
                Error::KeyUnavailable => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "credential_secret_key_unavailable",
                ),
                Error::Invalid => (StatusCode::SERVICE_UNAVAILABLE, "credential_secret_invalid"),
            };
            return ApiError::new(status, code);
        }
        if let Some(search) = cause.downcast_ref::<user_search::Error>() {
            let status = match search {
                user_search::Error::Changed => StatusCode::CONFLICT,
                _ => StatusCode::BAD_REQUEST,
            };
            return ApiError::new(status, search.code());
        }
        if let Some(endpoint) = cause.downcast_ref::<store::endpoints::Error>() {
            let status = match endpoint {
                store::endpoints::Error::InvalidEndpoint => StatusCode::BAD_REQUEST,
                _ => StatusCode::CONFLICT,
            };
            return ApiError::new(status, endpoint.code());
        }
        if let Some(runtime) = cause.downcast_ref::<proxy::Error>() {
            let code = match runtime {
                proxy::Error::RuntimeChanged => "proxy_runtime_changed",
                proxy::Error::AlreadyDraining => "proxy_already_draining",
                proxy::Error::Stopping => "proxy_runtime_stopping",
            };
            return ApiError::new(StatusCode::CONFLICT, code);
        }
        if let Some(drain) = cause.downcast_ref::<drain::Error>() {
            return ApiError::new(StatusCode::CONFLICT, drain.code());
        }
        if let Some(control) = cause.downcast_ref::<store::ControlError>() {
            let status = match control {
                store::ControlError::PeerNotAuthorized => StatusCode::FORBIDDEN,
                _ => StatusCode::CONFLICT,
            };
            return ApiError::new(status, control.code());
        }
        if let Some(policy) = cause.downcast_ref::<policy::Error>() {
            return ApiError::new(StatusCode::SERVICE_UNAVAILABLE, policy.code());
        }
    }
    match error.kind() {
        ErrorKind::InvalidInput => ApiError::new(StatusCode::BAD_REQUEST, "invalid_policy"),
        ErrorKind::NotFound => ApiError::new(StatusCode::NOT_FOUND, "resource_not_found"),
        ErrorKind::AlreadyExists => ApiError::new(StatusCode::CONFLICT, "policy_conflict"),
        ErrorKind::PermissionDenied => ApiError::new(StatusCode::FORBIDDEN, "policy_denied"),
        ErrorKind::WouldBlock => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "policy_busy"),
        _ => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "policy_unavailable"),
    }
}

#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct ErrorDetail<'a> {
    #[schema(pattern = "^[a-z][a-z0-9_]*$")]
    code: &'a str,
}

#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ApiError)]
struct ErrorBody<'a> {
    #[serde(borrow)]
    #[schema(inline)]
    error: ErrorDetail<'a>,
}

pub(super) fn error_code(bytes: &[u8]) -> Option<&str> {
    serde_json::from_slice::<ErrorBody<'_>>(bytes)
        .ok()
        .map(|body| body.error.code)
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(ErrorBody {
                error: ErrorDetail { code: self.code },
            }),
        )
            .into_response();
        if self.status == StatusCode::TOO_MANY_REQUESTS {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        }
        if let Some(challenge) = self.challenge {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(challenge),
            );
        }
        response
    }
}

fn dummy_verifier() -> io::Result<String> {
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *secret).map_err(|_| io::Error::other("random source failed"))?;
    Argon2::default()
        .hash_password(&*secret)
        .map(|hash| hash.to_string())
        .map_err(|_| io::Error::other("failed to prepare password verifier"))
}

/// All protected management routes pass through this layer before the
/// nested proxy router strips its prefix. Bearer grants require the full URI.
async fn authenticated(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    if let Some(key) = automation::credential(request.headers())? {
        // The route guard limits machine keys to local resources. Only a
        // verified browser session below supplies the administrator extension.
        request.extensions_mut().insert(key);
        return Ok(next.run(request).await);
    }
    let accepts_bearer = automation::enabled(request.method(), request.uri());
    let challenge = |error| {
        if accepts_bearer {
            automation::authentication_required()
        } else {
            error
        }
    };
    let token = session_cookie(request.headers())
        .map_err(challenge)?
        .ok_or_else(|| challenge(ApiError::authentication_required()))?;
    let administrator = {
        let mut security = state.security()?;
        let session = security.session(token, Instant::now()).map_err(challenge)?;
        if !matches!(*request.method(), Method::GET | Method::HEAD) {
            let csrf = single_header(
                request.headers(),
                header::HeaderName::from_static("x-csrf-token"),
            )?
            .ok_or_else(|| ApiError::new(StatusCode::FORBIDDEN, "invalid_csrf"))?;
            if !bool::from(session.csrf_token.as_bytes().ct_eq(csrf.as_bytes())) {
                return Err(ApiError::new(StatusCode::FORBIDDEN, "invalid_csrf"));
            }
        }
        session.administrator.id.clone()
    };
    request.extensions_mut().insert(administrator);
    Ok(next.run(request).await)
}

struct ResourcePath<T>(T);

impl<S: Send + Sync, T: DeserializeOwned + Send> FromRequestParts<S> for ResourcePath<T> {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        state: &S,
    ) -> Result<Self, ApiError> {
        let axum::extract::Path(id) = axum::extract::Path::<T>::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_resource_id"))?;
        Ok(Self(id))
    }
}

pub(super) struct NoQuery;

impl<S: Sync> FromRequestParts<S> for NoQuery {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut http::request::Parts, _: &S) -> Result<Self, ApiError> {
        no_query(&parts.uri)?;
        Ok(Self)
    }
}

fn router(state: Arc<AppState>) -> Router {
    let protected =
        definition().route_layer(middleware::from_fn_with_state(state.clone(), authenticated));

    Router::from(sessions())
        .merge(protected)
        .fallback(not_found)
        .method_not_allowed_fallback(|| async {
            ApiError::new(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed")
        })
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

async fn not_found(request: Request) -> Response {
    #[cfg(feature = "web-ui")]
    if !request.uri().path().starts_with("/api/")
        && let Some(response) =
            super::assets::response(request.method(), request.uri(), request.headers())
    {
        return response;
    }
    #[cfg(not(feature = "web-ui"))]
    let _ = request;
    ApiError::new(StatusCode::NOT_FOUND, "not_found").into_response()
}

/// Admit only this configured HTTPS origin, never arbitrary proxy destinations.
/// Host must exist exactly once and be valid even when absolute-form supplies
/// the target authority. In that form its value cannot override the URI:
/// https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.2
/// Browser mutations additionally require the configured Origin and JSON.
fn validate_request(
    headers: &HeaderMap,
    method: &Method,
    uri: &Uri,
    origin: &PublicOrigin,
) -> Result<(), ApiError> {
    validate_target(headers, uri, origin)?;
    automation::validate_request(headers, method, uri)?;
    let bearer = headers.contains_key(header::AUTHORIZATION);
    let mutation = !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    let supplied_origin = if bearer || mutation {
        single_header(headers, header::ORIGIN)?
    } else {
        None
    };
    if bearer && supplied_origin.is_some_and(|value| value != origin.value()) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "invalid_origin"));
    }
    if mutation {
        if !bearer && supplied_origin != Some(origin.value()) {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "invalid_origin"));
        }
        require_json(headers)?;
    }
    Ok(())
}

pub(super) fn require_json(headers: &HeaderMap) -> Result<(), ApiError> {
    let content_type =
        single_header(headers, header::CONTENT_TYPE)?.and_then(|value| value.split(';').next());
    if !content_type.is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json")) {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "json_required",
        ));
    }
    Ok(())
}

fn no_query(uri: &Uri) -> Result<(), ApiError> {
    if uri.query().is_some() {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid_query"));
    }
    Ok(())
}

/// Check only HTTP destination authority, without applying browser identity,
/// Cookie or CSRF rules to the separately authenticated node listener.
/// https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.2
pub(super) fn validate_target(
    headers: &HeaderMap,
    uri: &Uri,
    origin: &PublicOrigin,
) -> Result<(), ApiError> {
    // RFC 9112 section 3.2 requires 400 for missing/duplicate/invalid Host.
    // Empty Host is syntactically permitted for an unspecified authority; it
    // simply cannot select this service when no absolute URI supplies one.
    // https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2
    let invalid_host = || ApiError::new(StatusCode::BAD_REQUEST, "invalid_host");
    let host = single_header(headers, header::HOST)?.ok_or_else(invalid_host)?;
    if !host.is_empty() {
        let authority: Authority = host.parse().map_err(|_| invalid_host())?;
        if host.contains(['@', ','])
            || authority.host().is_empty()
            || authority
                .as_str()
                .strip_prefix(authority.host())
                .filter(|suffix| !suffix.is_empty())
                .is_some_and(|suffix| {
                    !suffix
                        .strip_prefix(':')
                        .is_some_and(|port| port.bytes().all(|byte| byte.is_ascii_digit()))
                })
        {
            return Err(invalid_host());
        }
    }
    if uri.scheme().is_some() || uri.authority().is_some() {
        if uri.scheme_str() != Some("https")
            || uri.authority().map(Authority::as_str) != Some(origin.authority())
        {
            return Err(ApiError::new(
                StatusCode::MISDIRECTED_REQUEST,
                "misdirected_request",
            ));
        }
    } else if host != origin.authority() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "invalid_host"));
    }
    Ok(())
}

fn single_header(headers: &HeaderMap, name: header::HeaderName) -> Result<Option<&str>, ApiError> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .map(|value| value.to_str())
        .transpose()
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_headers"))?;
    if values.next().is_some() {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid_headers"));
    }
    Ok(value)
}

async fn guard(State(state): State<Arc<AppState>>, request: Request, next: Next) -> Response {
    let mut response = match validate_request(
        request.headers(),
        request.method(),
        request.uri(),
        &state.origin,
    ) {
        Err(error) => error.into_response(),
        Ok(()) => match timeout(REQUEST_TIMEOUT, next.run(request)).await {
            Ok(response) => response,
            Err(_) => {
                ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "request_timeout").into_response()
            }
        },
    };
    for (name, value) in [
        (header::CACHE_CONTROL, CACHE_POLICY),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'",
        ),
    ] {
        response
            .headers_mut()
            .entry(name)
            .or_insert(HeaderValue::from_static(value));
    }
    response
}

/// Input has no Debug/Serialize implementation: passwords must not enter traces
/// through generic request logging or an accidental response echo.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct LoginInput {
    #[schema(schema_with = contract::administrator)]
    username: String,
    #[schema(schema_with = contract::password_input)]
    password: String,
}

#[utoipa::path(
    post, path = "/api/v1/auth/login", tag = "Session",
    summary = "Start an administrator session",
    description = "Requires an existing local administrator. A valid login replaces the supplied old session if any; no bootstrap or default account exists. Password verification is bounded and rate limited. Session lifetime is eight hours and restart invalidates all sessions. Do not send Authorization or Proxy-Authorization. Store Cookie and csrf_token privately; neither is a proxy credential.",
    security(),
    request_body = LoginInput,
    responses(
        (status = 200, description = "Authenticated session", body = SessionView, headers(("Set-Cookie" = String, description = "__Host-vproxy-session; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"))),
    )
)]
async fn login(
    State(state): State<Arc<AppState>>,
    Extension(PeerIp(address)): Extension<PeerIp>,
    request: Request,
) -> Result<Response, ApiError> {
    let generation = {
        let mut security = state.security()?;
        if !security.allow_login(address, Instant::now()) {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "login_rate_limited",
            ));
        }
        if security.password_change_pending {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "authentication_busy",
            ));
        }
        security.login_generation
    };
    let old_token = session_cookie(request.headers())?.map(str::to_owned);
    let LoginInput { username, password } = json(request).await?;
    let password = Zeroizing::new(password);
    if super::validate_administrator(&username).is_err() || !super::valid_password_input(&password)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_credentials_input",
        ));
    }
    let permit = state
        .password_work
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "authentication_busy"))?;
    let verification = state.clone();
    // The permit belongs to the blocking operation, not this cancellable HTTP
    // future. A disconnected browser cannot release capacity while Argon2 runs.
    let administrator = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        super::store::authenticate(
            &verification.directory,
            &username,
            password.as_bytes(),
            &verification.dummy_phc,
        )
    })
    .await
    .map_err(|_| ApiError::internal())?
    .map_err(|_| ApiError::internal())?;
    // Hashing/body I/O can outlive the earlier guard. Check both successful and
    // failed verification before issuing a cookie or blaming the credentials.
    let Some(administrator) = administrator else {
        log_login(&state, address, None).await;
        return Err(ApiError::new(StatusCode::FORBIDDEN, "invalid_credentials"));
    };
    let token = random_token()?;
    let session = Session {
        administrator: AdministratorView {
            id: administrator.id,
            username: administrator.username,
        },
        csrf_token: random_token()?,
        created_at: Instant::now(),
        expires_at: SystemTime::now()
            .checked_add(SESSION_LIFETIME)
            .and_then(|expiry| expiry.duration_since(UNIX_EPOCH).ok())
            .map(|expiry| expiry.as_secs())
            .ok_or_else(ApiError::internal)?,
    };
    let cookie = HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        SESSION_LIFETIME.as_secs()
    ))
    .map_err(|_| ApiError::internal())?;
    let view = state.security()?.insert_verified_session(
        generation,
        old_token.as_deref(),
        token,
        session,
    )?;
    log_login(&state, address, Some(view.administrator.id.clone())).await;
    let mut response = Json(view).into_response();
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(response)
}

// The session decision is already final. Do not turn an audit write failure
// into a credential rejection, or associate a failed attempt with a user.
async fn log_login(state: &AppState, address: IpAddr, administrator: Option<AdminId>) {
    let accepted = administrator.is_some();
    if let Err(error) = state
        .policy
        .store_write(move |gate| super::store::audit::login(gate, administrator.as_ref(), address))
        .await
    {
        tracing::warn!(source_ip = %address, accepted, kind = ?error.kind(), "cannot store administrator login audit");
    }
}

/// Ambiguous duplicate session cookies fail closed; no cookie prefix matching or
/// URL decoding can turn another application's cookie into this session token.
fn session_cookie(headers: &HeaderMap) -> Result<Option<&str>, ApiError> {
    let mut found = None;
    for value in headers.get_all(header::COOKIE) {
        let value = value
            .to_str()
            .map_err(|_| ApiError::authentication_required())?;
        for cookie in value.split(';') {
            let Some((name, value)) = cookie.trim().split_once('=') else {
                continue;
            };
            if name != COOKIE_NAME {
                continue;
            }
            if found.is_some()
                || value.len() != 43
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
            {
                return Err(ApiError::authentication_required());
            }
            found = Some(value);
        }
    }
    Ok(found)
}

fn random_token() -> Result<String, ApiError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *bytes).map_err(|_| ApiError::internal())?;
    Ok(URL_SAFE_NO_PAD.encode(bytes.as_slice()))
}

fn authenticated_session(headers: &HeaderMap, state: &AppState) -> Result<SessionView, ApiError> {
    let token = session_cookie(headers)?.ok_or_else(ApiError::authentication_required)?;
    state
        .security()?
        .session(token, Instant::now())
        .map(Session::view)
}

#[utoipa::path(
    get, path = "/api/v1/auth/session", tag = "Session",
    summary = "Read the current administrator session",
    description = "The cookie must belong to this running process. Missing or expired browser sessions produce 403, not a Basic or Bearer challenge.",
    responses(
        (status = 200, description = "Current session", body = SessionView),
    )
)]
async fn current_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<SessionView>, ApiError> {
    authenticated_session(&headers, &state).map(Json)
}

#[utoipa::path(
    get, path = "/api/v1/node", tag = "Node",
    summary = "Read this management process's node identity",
    description = "The response does not claim a public server IP, egress IP, proxy readiness or current IP health.",
    responses(
        (status = 200, description = "Local node metadata", body = NodeView),
    )
)]
async fn local_node(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    authenticated_session(&headers, &state)?;
    Ok(Json(&state.node).into_response())
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = Empty)]
struct EmptyInput {}

#[utoipa::path(
    post, path = "/api/v1/auth/logout", tag = "Session",
    summary = "End the current session",
    request_body = EmptyInput,
    responses(
        (status = 204, description = "Session removed; no response body", headers(("Set-Cookie" = String, description = "Expires this session cookie with Max-Age=0"))),
    )
)]
async fn logout(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Result<Response, ApiError> {
    let token = session_cookie(request.headers())?
        .ok_or_else(ApiError::authentication_required)?
        .to_owned();
    let csrf = single_header(
        request.headers(),
        header::HeaderName::from_static("x-csrf-token"),
    )?
    .ok_or_else(|| ApiError::new(StatusCode::FORBIDDEN, "invalid_csrf"))?
    .to_owned();
    {
        let mut security = state.security()?;
        let session = security.session(&token, Instant::now())?;
        if !bool::from(session.csrf_token.as_bytes().ct_eq(csrf.as_bytes())) {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "invalid_csrf"));
        }
    }
    let _: EmptyInput = json(request).await?;
    state.security()?.sessions.remove(&token);
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "__Host-vproxy-session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
        ),
    );
    Ok(response)
}

/// Admit at most 128 TCP connections including TLS handshakes. Every connection
/// has a total lifetime cap; SIGINT/SIGTERM stops admission and drains for 5 s.
async fn serve(
    listener: TcpListener,
    tls: impl Into<Acceptor>,
    app: Router,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let tls = tls.into();
    let connections_shutdown = shutdown.child_token();
    let mut connections = JoinSet::new();
    let capacity = Arc::new(Semaphore::new(128));
    let mut last_accept_warning: Option<Instant> = None;
    let result = loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break Ok(()),
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result { tracing::debug!(cancelled = error.is_cancelled(), "management connection task ended"); }
            }
            incoming = listener.accept() => {
                let (stream, address) = match incoming {
                    Ok(connection) => connection,
                    Err(error) if retryable_accept_error(&error) => {
                        let now = Instant::now();
                        if last_accept_warning.is_none_or(|last| now.saturating_duration_since(last) >= Duration::from_secs(60)) {
                            tracing::warn!(kind = ?error.kind(), code = error.raw_os_error(), "management accept temporarily unavailable; retrying");
                            last_accept_warning = Some(now);
                        }
                        tokio::select! {
                            _ = shutdown.cancelled() => break Ok(()),
                            _ = tokio::time::sleep(Duration::from_millis(200)) => continue,
                        }
                    }
                    Err(error) => break Err(error),
                };
                let Ok(permit) = capacity.clone().try_acquire_owned() else { continue; };
                let tls = tls.clone();
                let app = app.clone();
                let shutdown = connections_shutdown.clone();
                let ip = match address.ip() { IpAddr::V6(ip) => ip.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(ip)), ip => ip };
                connections.spawn(async move {
                    let _permit = permit;
                    let _ = timeout(CONNECTION_TIMEOUT, serve_connection(stream, tls, app, PeerIp(ip), shutdown)).await;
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

/// One signal owner supervises both identity domains. A fatal listener result
/// stops its sibling, and all connection tasks receive the same drain request.
/// The supplied signal future is held for the entire wait, never re-created by
/// an accept retry. Dropping this supervisor also requests cancellation.
async fn supervise(
    mut listeners: JoinSet<io::Result<()>>,
    shutdown: CancellationToken,
    signal: impl std::future::Future<Output = io::Result<()>>,
    proxy: Option<crate::server::Handle>,
    policy: Arc<super::policy::Coordinator>,
) -> io::Result<()> {
    let stop = Shutdown {
        management: shutdown,
        proxy,
        policy,
    };
    let mut result = tokio::select! {
        biased;
        result = signal => result,
        result = listeners.join_next() => match result {
            Some(Ok(Err(error))) => Err(error),
            Some(Err(_)) => Err(io::Error::other("management listener task failed")),
            _ => Err(io::Error::other("management listener stopped unexpectedly")),
        },
    };
    stop.cancel();
    let drain = async {
        while let Some(joined) = listeners.join_next().await {
            let error = match joined {
                Ok(Err(error)) => Some(error),
                Err(_) => Some(io::Error::other("management listener task failed")),
                Ok(Ok(())) => None,
            };
            if result.is_ok()
                && let Some(error) = error
            {
                result = Err(error);
            }
        }
    };
    if timeout(SHUTDOWN_TIMEOUT, drain).await.is_err() {
        listeners.abort_all();
        while listeners.join_next().await.is_some() {}
    }
    result
}

/// Consume the driver's result at most once. A recognised maintenance request
/// leaves the original signal future and administration listeners alive; it
/// does not destroy the retained worker runtime or finalise traffic collection.
/// A driver error is saved even if a later administration failure cancels this
/// wait. Unplanned completion retains the previous fatal-service behaviour.
async fn supervise_proxy(
    completion: impl std::future::Future<Output = io::Result<()>>,
    signal: impl std::future::Future<Output = io::Result<()>>,
    lifecycle: super::proxy::Lifecycle,
    policy: &super::policy::Coordinator,
    driver_error: &mut Option<io::Error>,
) -> io::Result<()> {
    tokio::pin!(signal);
    let result = tokio::select! {
        biased;
        result = signal.as_mut() => return result,
        result = completion => result,
    };
    policy.deactivate();
    let planned = match lifecycle.complete(&result) {
        Ok(planned) => planned,
        Err(error) => {
            if let Err(driver) = result {
                driver_error.get_or_insert(driver);
            }
            return Err(error);
        }
    };
    if !planned {
        return result.and(Err(io::Error::other("managed proxy stopped unexpectedly")));
    }
    if let Err(error) = result {
        driver_error.get_or_insert(error);
    }
    signal.await
}

/// A single cancellation owner covers both administration and data-plane
/// admission, including supervisor cancellation before its normal drain path.
struct Shutdown {
    management: CancellationToken,
    proxy: Option<crate::server::Handle>,
    policy: Arc<super::policy::Coordinator>,
}

impl Shutdown {
    fn cancel(&self) {
        self.policy.deactivate();
        if let Some(service) = self.policy.service() {
            service.shutdown();
        }
        if let Some(proxy) = &self.proxy {
            proxy.request_graceful_shutdown();
        }
        self.management.cancel();
    }
}

impl Drop for Shutdown {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn signal_result(result: Option<Result<io::Result<()>, tokio::task::JoinError>>) -> io::Result<()> {
    match result {
        Some(Ok(result)) => result,
        _ => Err(io::Error::other("management signal task failed")),
    }
}

/// An individual pending connection or transient descriptor/memory exhaustion
/// must not stop all management sessions. Linux also returns pending network
/// errors directly from accept; its documented retry set is broader than EINTR.
/// https://man7.org/linux/man-pages/man2/accept.2.html
pub(super) fn retryable_accept_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::TimedOut
            | io::ErrorKind::OutOfMemory
    ) {
        return true;
    }
    match error.raw_os_error() {
        #[cfg(unix)]
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM) => true,
        #[cfg(target_os = "linux")]
        Some(
            libc::ENETDOWN
            | libc::EPROTO
            | libc::ENOPROTOOPT
            | libc::EHOSTDOWN
            | libc::ENONET
            | libc::EHOSTUNREACH
            | libc::EOPNOTSUPP
            | libc::ENETUNREACH,
        ) => true,
        #[cfg(windows)]
        Some(10024 | 10050 | 10051 | 10052 | 10055 | 10064 | 10065) => true,
        _ => false,
    }
}

/// Both modes produce the same authenticated HTTP transport. A challenge-only
/// handshake returns None and can never receive the administration router.
#[derive(Clone)]
enum Acceptor {
    Manual(TlsAcceptor),
    Acme(super::acme::Tls),
}

impl From<TlsAcceptor> for Acceptor {
    fn from(value: TlsAcceptor) -> Self {
        Self::Manual(value)
    }
}

impl Acceptor {
    async fn accept(
        &self,
        stream: TcpStream,
    ) -> io::Result<Option<tokio_rustls::server::TlsStream<TcpStream>>> {
        match self {
            Self::Manual(tls) => tls.accept(stream).await.map(Some),
            Self::Acme(tls) => tls.accept(stream).await,
        }
    }
}

async fn serve_connection(
    stream: TcpStream,
    tls: impl Into<Acceptor>,
    app: Router,
    peer: PeerIp,
    shutdown: CancellationToken,
) {
    let tls = tls.into();
    let stream = tokio::select! {
        _ = shutdown.cancelled() => return,
        stream = timeout(Duration::from_secs(5), tls.accept(stream)) => match stream { Ok(Ok(Some(stream))) => stream, _ => return },
    };
    let service = TowerToHyperService::new(app.layer(Extension(peer)));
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

async fn shutdown_signal() -> io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            received = interrupt.recv() => received.ok_or_else(|| io::Error::other("SIGINT stream closed")),
            received = terminate.recv() => received.ok_or_else(|| io::Error::other("SIGTERM stream closed")),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt as _;
    use hyper::service::Service as _;

    pub(super) fn fixture_session(now: Instant) -> Session {
        Session {
            administrator: AdministratorView {
                id: AdminId::from_bytes([1; 16]),
                username: "admin".into(),
            },
            csrf_token: "c".repeat(43),
            created_at: now,
            expires_at: 100,
        }
    }

    pub(super) fn request(method: Method, path: &str, body: &str) -> Request {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "localhost:8443")
            .header(header::ORIGIN, "https://localhost:8443")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap()
    }

    pub(super) struct TestApp {
        pub(super) state: Arc<AppState>,
        pub(super) cookie: String,
        service: TowerToHyperService<Router>,
        _directory: TestDirectory,
    }

    impl TestApp {
        pub(super) async fn call(&self, request: Request) -> Response {
            self.service.call(request).await.unwrap()
        }
    }

    async fn assert_error(response: Response, status: StatusCode, code: &str) {
        assert_eq!(response.status(), status);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(error_code(&bytes), Some(code));
    }

    #[tokio::test]
    async fn absolute_form_uses_target_authority_without_forwarding_or_trusting_host() {
        let app = managed_app();
        for host in ["other.example:443", "OTHER.example", ""] {
            let mut req = request(Method::GET, "https://localhost:8443/api/v1/node", "");
            req.headers_mut()
                .insert(header::HOST, host.parse().unwrap());
            let response = app.call(req).await;
            assert_error(response, StatusCode::FORBIDDEN, "authentication_required").await;
        }
        for target in [
            "https://other.example/api/v1/auth/login",
            "http://localhost:8443/api/v1/auth/login",
        ] {
            let response = app.call(request(Method::POST, target, "{}")).await;
            assert_error(
                response,
                StatusCode::MISDIRECTED_REQUEST,
                "misdirected_request",
            )
            .await;
        }
        assert!(app.state.security().unwrap().address_rates.is_empty());
        let mut req = request(Method::GET, "/api/v1/node", "");
        req.headers_mut().insert(header::HOST, "".parse().unwrap());
        let response = app.call(req).await;
        assert_error(response, StatusCode::FORBIDDEN, "invalid_host").await;
    }

    #[test]
    fn login_rate_limits_apply_per_peer_globally_and_recover_after_expiry() {
        let now = Instant::now();
        let mut security = SecurityState::new(now);
        for address in 1..=6 {
            let address = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, address));
            for _ in 0..IP_LOGIN_LIMIT {
                assert!(security.allow_login(address, now));
            }
            assert!(!security.allow_login(address, now));
        }
        let new_peer = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        assert!(!security.allow_login(new_peer, now));
        assert!(security.allow_login(new_peer, now + RATE_WINDOW));
        assert_eq!(security.address_rates.len(), 1);
    }

    #[tokio::test]
    async fn protected_routes_logout_and_csrf_use_server_session_state() {
        let app = managed_app();
        for path in [
            "/api/v1/node",
            "/api/v1/logs/access",
            "/api/v1/logs/access/summary",
            "/api/v1/logs/runtime",
            "/api/v1/logs/storage",
            "/api/v1/logs/audit",
            "/api/v1/proxy/addresses",
            "/api/v1/targets/AAAAAAAAAAAAAAAAAAAAAA/proxy/runtime",
        ] {
            assert_eq!(
                app.call(request(Method::GET, path, "")).await.status(),
                StatusCode::FORBIDDEN,
                "{path}",
            );
        }
        for path in [
            "/api/v1/logs/access/network",
            "/api/v1/proxy/user-operations",
            "/api/v1/targets/AAAAAAAAAAAAAAAAAAAAAA/proxy/changes",
        ] {
            let mut input = request(Method::POST, path, "{}");
            input
                .headers_mut()
                .insert(header::COOKIE, app.cookie.parse().unwrap());
            assert_eq!(
                app.call(input).await.status(),
                StatusCode::FORBIDDEN,
                "{path}"
            );
        }
        let mut req = request(Method::GET, "/api/v1/node", "");
        req.headers_mut()
            .insert(header::COOKIE, app.cookie.parse().unwrap());
        let response = app.call(req).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["node_id"], app.state.node.node_id.as_str());
        for csrf in [None, Some("wrong")] {
            let mut req = request(Method::POST, "/api/v1/auth/logout", "{}");
            req.headers_mut()
                .insert(header::COOKIE, app.cookie.parse().unwrap());
            if let Some(csrf) = csrf {
                req.headers_mut()
                    .insert("x-csrf-token", csrf.parse().unwrap());
            }
            assert_eq!(app.call(req).await.status(), StatusCode::FORBIDDEN);
        }
        let authorized = |path: &str, body: &str| {
            let mut req = request(Method::POST, path, body);
            req.headers_mut()
                .insert(header::COOKIE, app.cookie.parse().unwrap());
            req.headers_mut()
                .insert("x-csrf-token", "c".repeat(43).parse().unwrap());
            req
        };
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "::ffff:10.0.0.1",
            "fe80::1",
            "fd00::1",
        ] {
            let req = authorized(
                "/api/v1/logs/access/network",
                &format!(r#"{{"source_ip":"{ip}"}}"#),
            );
            assert_error(
                app.call(req).await,
                StatusCode::BAD_REQUEST,
                "non_public_source",
            )
            .await;
        }
        let node = &app.state.node.node_id;
        let endpoint = |data: serde_json::Value| {
            serde_json::json!({
                "expected_node_id": node, "expected_epoch": "1", "expected_revision": "1",
                "change": {"kind": "endpoint", "data": data}
            })
        };
        let generation = "a".repeat(64);
        for body in [
            serde_json::json!([node, "1", "1", {"kind":"admission","data":{"accepting":false}}]),
            endpoint(serde_json::json!([generation, node, {"mode":"hidden"}])),
            endpoint(serde_json::json!({
                "listener_id":node, "generation":generation,
                "selection":{"mode":"inherit","public_address":"example.com:443"}
            })),
        ] {
            let req = authorized("/api/v1/proxy/changes", &body.to_string());
            assert_error(app.call(req).await, StatusCode::BAD_REQUEST, "invalid_json").await;
        }
        let response = app.call(authorized("/api/v1/auth/logout", "{}")).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(
            response.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );
        let mut req = request(Method::GET, "/api/v1/auth/session", "");
        req.headers_mut()
            .insert(header::COOKIE, app.cookie.parse().unwrap());
        assert_eq!(app.call(req).await.status(), StatusCode::FORBIDDEN);
    }

    /// Own exactly the randomly named fixture directory created by initialize.
    struct TestDirectory(PathBuf);

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub(super) fn managed_app() -> TestApp {
        let directory = TestDirectory(
            std::env::temp_dir().join(format!("vproxy-api-test-{}", random_token().unwrap())),
        );
        let phc = Argon2::default()
            .hash_password(b"fixture-password")
            .unwrap()
            .to_string();
        let overview = super::super::store::initialize(
            &directory.0,
            &"Fixture".parse().unwrap(),
            "admin",
            &phc,
        )
        .unwrap();
        let administrator = super::super::store::fixture_administrator(&directory.0).unwrap();
        let author = Arc::new(super::super::store::lock(&directory.0).unwrap());
        let policy = super::super::policy::Coordinator::new(directory.0.clone(), author).unwrap();
        let state = Arc::new(AppState::new(
            directory.0.clone(),
            PublicOrigin::parse("https://localhost:8443").unwrap(),
            overview,
            policy,
            phc,
        ));
        let token = "t".repeat(43);
        let mut session = fixture_session(Instant::now());
        session.administrator.id = administrator;
        state
            .security()
            .unwrap()
            .insert_session(None, token.clone(), session)
            .unwrap();
        let app = router(state.clone())
            .layer(Extension(PeerIp(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))));
        TestApp {
            state,
            cookie: format!("{COOKIE_NAME}={token}"),
            service: TowerToHyperService::new(app),
            _directory: directory,
        }
    }
}
