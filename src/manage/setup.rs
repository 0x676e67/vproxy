//! Offline first installation. Signing authority and node keys never travel
//! together: only the explicit public request/response files are exchanged.
//!
//! Each command claims one new private directory and writes its completion
//! record last. A failed write or lost stdout is not permission to replay into
//! that directory. Ancestors must remain operator-controlled; these helpers do
//! not defend against another process with the same account's file rights.

mod identity;
mod plan;
#[cfg(target_os = "linux")]
mod service;

use crate::access::Name;
use crate::manage::{NodeId, RecoveryId};
use std::{
    env, fs,
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use clap::Subcommand;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use self::identity::Role;
use super::{files, store};

const FORMAT: u8 = 1;
const PUBLIC_FILE: &str = "public.json";
const COMPLETE_FILE: &str = "complete.json";
const MAX_PUBLIC: usize = 64 * 1024;
const MAX_PEM: usize = 16 * 1024;

/// All operations are offline. Generated scripts start nothing until an
/// operator runs them; certificate issuance never grants node permissions.
#[derive(Subcommand)]
pub enum Command {
    /// Write a checked private proxy.json; no database, identity or server is created
    Proxy {
        #[arg(long)]
        output: PathBuf,
        #[command(flatten)]
        options: super::proxy::SetupOptions,
    },
    /// Create separate browser and node signing roots in a new private directory
    Authority {
        #[arg(long)]
        output: PathBuf,
    },
    /// On a new node, create its database, local keys and public signing request
    Prepare {
        #[command(flatten)]
        options: Preparation,
        #[command(flatten)]
        initial: super::InitialArgs,
    },
    /// Prepare TLS for an already reviewed recovery, preserving its database and node key
    Recover {
        /// Existing Ready recovery directory
        #[arg(long)]
        data_dir: PathBuf,
        /// Exact recovery ID from recovery status
        #[arg(long)]
        expected_id: RecoveryId,
        #[command(flatten)]
        options: Preparation,
    },
    /// On the signing machine, issue fixed-purpose certificates for a public request
    Sign {
        /// Private signing directory created by setup authority
        #[arg(long)]
        authority: PathBuf,
        /// Only public.json from setup prepare or setup recover
        #[arg(long)]
        request: PathBuf,
        /// New response directory. Return public.json and complete.json together
        #[arg(long)]
        output: PathBuf,
    },
    /// On the prepared node, validate the response and write checked launch scripts
    Plan(PlanArgs),
    /// On Linux, write a user-service unit from a checked local launch plan; do not install it
    #[cfg(target_os = "linux")]
    Service {
        /// Completed local directory from setup plan
        #[arg(long)]
        plan: PathBuf,
        /// New directory for the unit. Keep it in place for the startup check
        #[arg(long)]
        output: PathBuf,
    },
    /// Recheck a completed output; never repairs, signs, starts or grants anything
    Check {
        /// Local setup directory containing public.json and complete.json
        #[arg(long)]
        input: PathBuf,
    },
}

#[derive(clap::Args)]
pub struct Preparation {
    /// New private directory for local keys and the public signing request
    #[arg(long)]
    output: PathBuf,
    /// Only public.json from the signing machine, obtained through a trusted channel
    #[arg(long)]
    authority_public: PathBuf,
    /// SHA-256 printed by authority, verified through the same trusted channel
    #[arg(long)]
    authority_sha256: String,
    /// Canonical HTTPS origin that browsers will use
    #[arg(long)]
    admin_origin: String,
    /// Separate node mTLS origin. For recovery it must match the original node.csr
    #[arg(long)]
    node_origin: String,
}

#[derive(clap::Args)]
pub struct PlanArgs {
    /// Completed local directory from setup prepare or setup recover
    #[arg(long)]
    prepared: PathBuf,
    /// Directory containing both public.json and complete.json from setup sign
    #[arg(long)]
    response: PathBuf,
    /// New directory for checked launch scripts and public certificates
    #[arg(long)]
    output: PathBuf,
    /// Local management bind, independent of the public origin
    #[arg(long, default_value = "127.0.0.1:8443")]
    admin_bind: SocketAddr,
    /// Local node bind, independent of the public origin
    #[arg(long, default_value = "127.0.0.1:8444")]
    node_bind: SocketAddr,
    /// Pin the exact bytes of an existing managed-proxy startup JSON
    #[arg(long)]
    proxy_config: Option<PathBuf>,
    #[command(flatten)]
    acme: super::acme::Options,
}

/// Written last. This detects incomplete output and subsequent changes.
/// Trust in a transferred authority still requires a separate SHA-256 pin.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Completion {
    format_version: u8,
    public_sha256: String,
}

/// The payload defines its own stage. The local completion record has no
/// separate stage or mode that can disagree with the selected inputs.
#[derive(Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
enum Output {
    Authority(AuthorityPublic),
    Prepared(Request),
    Signed(Response),
    Plan(Launch),
    Service(Service),
}

/// Public trust material only. Distinct complete SPKI values, not merely
/// different certificate DER, enforce the two independent trust domains.
#[derive(Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityPublic {
    admin_ca_pem: String,
    node_ca_pem: String,
}

/// Explicit names and trust pins accompany both node-local CSRs. This contains
/// no password, verifier, grant, private key or reusable authentication secret.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    node_id: NodeId,
    name: Name,
    admin_origin: String,
    node_origin: String,
    authority: AuthorityPublic,
    admin_csr_pem: String,
    node_csr_pem: String,
    #[serde(deserialize_with = "Option::deserialize")]
    recovery: Option<RecoveryBinding>,
}

/// Public pins only; the signing machine never receives the state path or key.
/// The local reference's digest binds the node-side path without interpreting
/// that path on the signing machine. This is not a recovery authorization.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryBinding {
    recovery_id: RecoveryId,
    node_key_sha256: String,
    local_reference_sha256: String,
}

/// Node-local reference to the existing Ready database. No database or node key
/// is copied into setup output; canonical paths stay on the original machine.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryReference {
    format_version: u8,
    data_dir: PathBuf,
}

/// A response is pinned to the entire public request, including node ID, names,
/// roots and CSRs. Re-signing produces a different leaf: never auto-replace a
/// certificate already registered as an exact-DER peer identity.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    request_sha256: String,
    admin_certificate_pem: String,
    node_certificate_pem: String,
}

/// Local references, not a portable service configuration. Scripts run a
/// read-only offline preflight before serving; changing these inputs requires a
/// new plan. It is not a port, DNS, browser trust or node-grant readiness claim.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Launch {
    prepared: PathBuf,
    response: PathBuf,
    executable: PathBuf,
    // This response already pins the entire prepared request.
    response_sha256: String,
    admin_bind: SocketAddr,
    node_bind: SocketAddr,
    #[serde(deserialize_with = "Option::deserialize")]
    acme: Option<super::acme::PlanOptions>,
    #[serde(deserialize_with = "Option::deserialize")]
    proxy_config: Option<ProxyConfig>,
}

/// Bind one existing startup JSON at its original absolute location, without
/// copying keys or changing relative TLS references. Only raw JSON bytes are
/// pinned; referenced TLS files retain the existing load-time checks and trust
/// boundary. Changing JSON, even whitespace, requires a new launch plan.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyConfig {
    path: PathBuf,
    sha256: String,
}

impl ProxyConfig {
    /// Validate before claiming an output. The bounded reader validates and
    /// hashes one JSON snapshot; no listener, policy or egress program starts.
    fn capture(path: &Path) -> io::Result<Self> {
        let path = std::path::absolute(path)?;
        let sha256 = super::proxy::checked_digest(&path)?;
        Ok(Self { path, sha256 })
    }

    /// A later preflight checks the bytes captured when this plan was written.
    fn verify(&self) -> io::Result<()> {
        if !self.path.is_absolute() {
            return Err(invalid("invalid setup proxy configuration binding"));
        }
        if super::proxy::checked_digest(&self.path)? != self.sha256 {
            return Err(invalid(
                "proxy configuration changed; create a new launch plan",
            ));
        }
        Ok(())
    }
}

/// A Linux user unit references a local launch plan by its completed public
/// digest. It contains no copied keys or credentials and grants no OS rights.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Service {
    plan: PathBuf,
    plan_sha256: String,
}

/// Only non-secret status and public transfer paths are printed. Paths are
/// JSON-escaped, not interpolated into terminal control sequences or shell text.
#[derive(Serialize)]
struct Report {
    state: &'static str,
    directory: PathBuf,
    public_file: PathBuf,
    public_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_id: Option<NodeId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unit_file: Option<PathBuf>,
    server_started: bool,
    trust_installed: bool,
    node_authorized: bool,
}

/// Execute a single operation. Check paths/names/trust before asking for a
/// password; generate/hash before claiming the output. Partial private outputs
/// are deliberately retained. No existing directory is resumed or overwritten.
pub(super) fn run(command: Command) -> io::Result<()> {
    let report = match command {
        Command::Proxy { output, options } => {
            return print_report(&super::proxy::setup(&output, options)?);
        }
        Command::Authority { output } => authority(&output, now()?)?,
        Command::Prepare { options, initial } => options.run(NodeSource::New(initial), now()?)?,
        Command::Recover {
            options,
            data_dir,
            expected_id,
        } => options.run(
            NodeSource::Recovery {
                data_dir,
                expected_id,
            },
            now()?,
        )?,
        Command::Sign {
            authority,
            request,
            output,
        } => sign(&authority, &request, &output, now()?)?,
        Command::Plan(args) => launch(args, now()?)?,
        Command::Check { input } => check(&input, now()?)?,
        #[cfg(target_os = "linux")]
        Command::Service { plan, output } => service_plan(&plan, &output, now()?)?,
    };
    print_report(&report)
}

fn print_report(report: &impl Serialize) -> io::Result<()> {
    serde_json::to_writer_pretty(io::stdout().lock(), report).map_err(|_| {
        io::Error::other("cannot write setup status; inspect the output before replaying")
    })?;
    writeln!(io::stdout().lock())
}

fn authority(output: &Path, now: u64) -> io::Result<Report> {
    let output = files::output_path(output)?;
    let admin = identity::authority(Role::Admin, now)?;
    let node = identity::authority(Role::Node, now)?;
    let public = AuthorityPublic {
        admin_ca_pem: admin.certificate_pem,
        node_ca_pem: node.certificate_pem,
    };
    validate_roots(&public, now)?;
    files::create_directory(&output)?;
    files::write(&output, "admin-ca.key", admin.key_pem.as_bytes())?;
    files::write(&output, "node-ca.key", node.key_pem.as_bytes())?;
    files::write(&output, "admin-ca.pem", public.admin_ca_pem.as_bytes())?;
    files::write(&output, "node-ca.pem", public.node_ca_pem.as_bytes())?;
    Output::Authority(public).complete(&output, None)
}

/// Validate a recovery SAN before the interactive password prompt. Both new
/// and restored nodes use the same subject, usages and end-entity constraint.
pub(super) fn node_request_parameters(name: &str) -> io::Result<rcgen::CertificateParams> {
    identity::leaf_parameters(
        Role::Node,
        &identity::name(name).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "node name requires an ASCII DNS name or an unbracketed IP address",
            )
        })?,
    )
}

enum NodeSource {
    New(super::InitialArgs),
    Recovery {
        data_dir: PathBuf,
        expected_id: RecoveryId,
    },
}

impl Preparation {
    fn run(self, source: NodeSource, now: u64) -> io::Result<Report> {
        let output = files::output_path(&self.output)?;
        let public = files::read(&self.authority_public, MAX_PUBLIC, false)?;
        if sha256(&public) != self.authority_sha256 {
            return Err(invalid(
                "authority public file does not match the expected SHA-256",
            ));
        }
        let Output::Authority(authority) = decode(&public)? else {
            return Err(invalid("preparation requires an authority public file"));
        };
        let (_, node_root) = validate_roots(&authority, now)?;
        let (admin_name, node_name) = origin_names(&self.admin_origin, &self.node_origin)?;
        let admin = identity::request(Role::Admin, &admin_name)?;

        // Hold the recovery's two locks through the final completion write.
        let _author;
        let _update;
        let (overview, node_csr_pem, recovery) = match source {
            NodeSource::New(initial) => {
                let state = output.join("state");
                let initial = initial.collect(&state)?;
                let node = identity::request(Role::Node, &node_name)?;
                files::create_directory(&output)?;
                files::create_directory(&state)?;
                let overview = store::initialize(
                    &state,
                    &initial.name,
                    &initial.administrator,
                    &initial.password_hash,
                )?;
                files::write(&output, "node.key", node.key_pem.as_bytes())?;
                (overview, node.request_pem, None)
            }
            NodeSource::Recovery {
                data_dir,
                expected_id,
            } => {
                let data_dir = canonical_directory(&data_dir)?;
                if output.starts_with(&data_dir) {
                    return Err(invalid("recovery setup requires a separate new output"));
                }
                _author = store::lock(&data_dir)?;
                _update = store::update_lock(&data_dir)?;
                let overview = store::inspect(&data_dir)?;
                let record = reviewed(&overview, &expected_id)?;
                let csr = pem(&data_dir.join("node.csr"), false)?;
                let node = identity::checked_request(node_root, node_name, &csr)?;
                identity::checked_key(&pem(&data_dir.join("node.key"), true)?, &node.spki)?;
                let pin = store::encode_sha256(&record.node_key_sha256);
                if sha256(&node.spki) != pin {
                    return Err(invalid(
                        "recovery node key does not match its permanent pin",
                    ));
                }
                let reference = encode(&RecoveryReference {
                    format_version: FORMAT,
                    data_dir,
                })?;
                let binding = RecoveryBinding {
                    recovery_id: expected_id,
                    node_key_sha256: pin,
                    local_reference_sha256: sha256(&reference),
                };
                files::create_directory(&output)?;
                files::write(&output, "local-reference.json", &reference)?;
                (overview, csr.to_string(), Some(binding))
            }
        };
        files::write(&output, "admin.key", admin.key_pem.as_bytes())?;
        files::write(&output, "admin.csr", admin.request_pem.as_bytes())?;
        files::write(&output, "node.csr", node_csr_pem.as_bytes())?;
        Output::Prepared(Request {
            node_id: overview.node_id.clone(),
            name: overview.name,
            admin_origin: self.admin_origin,
            node_origin: self.node_origin,
            authority,
            admin_csr_pem: admin.request_pem,
            node_csr_pem,
            recovery,
        })
        .complete(&output, Some(overview.node_id))
    }
}

fn reviewed<'a>(
    overview: &'a store::Overview,
    expected: &RecoveryId,
) -> io::Result<&'a store::recovery::Record> {
    overview
        .recovery
        .as_ref()
        .filter(|record| record.phase == store::recovery::Phase::Ready && record.id == *expected)
        .ok_or_else(|| invalid("recovery identity or phase changed; inspect recovery status"))
}

fn sign(authority_dir: &Path, request_path: &Path, output: &Path, now: u64) -> io::Result<Report> {
    let output = files::output_path(output)?;
    let (Output::Authority(roots), _) = load(authority_dir)? else {
        return Err(invalid("signing requires a completed authority directory"));
    };
    let request_bytes = files::read(request_path, MAX_PUBLIC, false)?;
    let Output::Prepared(request) = decode(&request_bytes)? else {
        return Err(invalid("signing requires a public preparation request"));
    };
    if request.authority != roots {
        return Err(invalid("request belongs to a different signing authority"));
    }
    let (admin, node) = validate_request(&request, now)?;
    let response = Response {
        request_sha256: sha256(&request_bytes),
        admin_certificate_pem: admin.sign(&pem(&authority_dir.join("admin-ca.key"), true)?, now)?,
        node_certificate_pem: node.sign(&pem(&authority_dir.join("node-ca.key"), true)?, now)?,
    };
    files::create_directory(&output)?;
    Output::Signed(response).complete(&output, Some(request.node_id))
}

/// All launch consumers read the same local state and the same pair of
/// pinned transfer files. Neither path sends a request to a CA or a node.
struct Inputs {
    request: Request,
    local: LocalNode,
    signed: Response,
}

impl Inputs {
    fn load(prepared: &Path, response: &Path, now: u64) -> io::Result<(Self, String)> {
        let (Output::Prepared(request), request_hash) = load(prepared)? else {
            return Err(invalid("a launch requires a completed node preparation"));
        };
        let (Output::Signed(signed), response_hash) = load(response)? else {
            return Err(invalid("a launch requires a signed public response"));
        };
        if signed.request_sha256 != request_hash {
            return Err(invalid(
                "signed response does not match this prepared request",
            ));
        }
        let local = request.check_local(prepared, now)?;
        local.node.verify(&signed.node_certificate_pem, now)?;
        Ok((
            Self {
                request,
                local,
                signed,
            },
            response_hash,
        ))
    }
}

fn launch(args: PlanArgs, now: u64) -> io::Result<Report> {
    let output = files::output_path(&args.output)?;
    let prepared = canonical_directory(&args.prepared)?;
    let response = canonical_directory(&args.response)?;
    let (inputs, response_sha256) = Inputs::load(&prepared, &response, now)?;
    let launch = Launch {
        prepared,
        response,
        executable: fs::canonicalize(env::current_exe()?)?,
        response_sha256,
        admin_bind: args.admin_bind,
        node_bind: args.node_bind,
        acme: args.acme.into_plan(),
        proxy_config: args
            .proxy_config
            .as_deref()
            .map(ProxyConfig::capture)
            .transpose()?,
    };
    launch.render(&output, &inputs, now, |entries| {
        files::create_directory(&output)?;
        for (name, contents) in entries {
            files::write(&output, name, contents.as_bytes())?;
        }
        Ok(())
    })?;
    Output::Plan(launch).complete(&output, Some(inputs.request.node_id))
}

impl Launch {
    /// Render once from verified inputs. Generation writes the exact set of
    /// files checked later by setup, Linux user services and snapshot export.
    fn render(
        &self,
        directory: &Path,
        inputs: &Inputs,
        now: u64,
        consume: impl FnOnce(&[(&str, &str)]) -> io::Result<()>,
    ) -> io::Result<Vec<String>> {
        let serve = self.arguments(directory, inputs)?;
        let (posix, powershell) =
            plan::render(&self.executable, &check_arguments(directory)?, &serve)?;
        let mut entries = vec![
            ("node.pem", inputs.signed.node_certificate_pem.as_str()),
            ("node-ca.pem", inputs.request.authority.node_ca_pem.as_str()),
            ("start.sh", posix.as_str()),
            ("start.ps1", powershell.as_str()),
        ];
        // Expiration of an unused manual browser leaf must not prevent an
        // ACME restart. The signed node leaf was checked in both cases.
        if self.acme.is_none() {
            inputs
                .local
                .admin
                .verify(&inputs.signed.admin_certificate_pem, now)?;
            entries.extend([
                ("admin.pem", inputs.signed.admin_certificate_pem.as_str()),
                (
                    "admin-ca.pem",
                    inputs.request.authority.admin_ca_pem.as_str(),
                ),
            ]);
        }
        consume(&entries)?;
        Ok(serve)
    }

    fn check(&self, directory: &Path, now: u64) -> io::Result<(Inputs, Vec<String>)> {
        let (inputs, hash) = Inputs::load(&self.prepared, &self.response, now)?;
        if hash != self.response_sha256 {
            return Err(invalid("launch plan inputs changed; create a new plan"));
        }
        if let Some(proxy) = &self.proxy_config {
            proxy.verify()?;
        }
        let serve = self.render(directory, &inputs, now, |entries| {
            for (name, contents) in entries {
                equal_file(&directory.join(name), contents)?;
            }
            Ok(())
        })?;
        Ok((inputs, serve))
    }

    /// Build the same checked serve argv for scripts and Linux user units.
    fn arguments(&self, directory: &Path, inputs: &Inputs) -> io::Result<Vec<String>> {
        if !valid_binds(self.admin_bind, self.node_bind, self.acme.as_ref()) {
            return Err(invalid(
                "launch listeners require non-zero, non-overlapping local binds",
            ));
        }
        let mut serve = vec![
            "manage".to_owned(),
            "serve".to_owned(),
            "--data-dir".to_owned(),
            path_string(&inputs.local.state)?,
            "--bind".to_owned(),
            self.admin_bind.to_string(),
            "--public-origin".to_owned(),
            inputs.request.admin_origin.clone(),
            "--node-bind".to_owned(),
            self.node_bind.to_string(),
            "--node-origin".to_owned(),
            inputs.request.node_origin.clone(),
            "--node-ca".to_owned(),
            path_string(&directory.join("node-ca.pem"))?,
            "--node-cert".to_owned(),
            path_string(&directory.join("node.pem"))?,
            "--node-key".to_owned(),
            path_string(&inputs.local.node_key)?,
        ];
        match &self.acme {
            Some(options) => serve.extend(options.arguments(&inputs.request.admin_origin)?),
            None => serve.extend([
                "--tls-cert".to_owned(),
                path_string(&directory.join("admin.pem"))?,
                "--tls-key".to_owned(),
                path_string(&self.prepared.join("admin.key"))?,
            ]),
        }
        if let Some(proxy) = &self.proxy_config {
            serve.extend(["--proxy-config".to_owned(), path_string(&proxy.path)?]);
        }
        Ok(serve)
    }
}

/// Launch plans and editable snapshots share the same local listeners.
/// ACME checks its own challenge and port when validating the TLS options.
pub(super) fn valid_binds(
    admin: SocketAddr,
    node: SocketAddr,
    acme: Option<&super::acme::PlanOptions>,
) -> bool {
    admin.port() != 0
        && node.port() != 0
        && !overlaps(admin, node)
        && acme
            .and_then(|options| options.http_bind)
            .is_none_or(|http| !overlaps(http, admin) && !overlaps(http, node))
}

/// Same-family wildcard and mapped addresses can collide. Cross-family
/// wildcard behavior depends on the OS and is checked when serve binds.
fn overlaps(left: SocketAddr, right: SocketAddr) -> bool {
    if left.port() != right.port() {
        return false;
    }
    let left = left.ip().to_canonical();
    let right = right.ip().to_canonical();
    left == right
        || left.is_ipv4() == right.is_ipv4() && (left.is_unspecified() || right.is_unspecified())
}

fn check(directory: &Path, now: u64) -> io::Result<Report> {
    let directory = canonical_directory(directory)?;
    let (output, hash) = load(&directory)?;
    let node_id = match &output {
        Output::Authority(roots) => {
            let (admin, node) = validate_roots(roots, now)?;
            for (certificate, root, name) in [
                (&roots.admin_ca_pem, admin, "admin-ca"),
                (&roots.node_ca_pem, node, "node-ca"),
            ] {
                equal_file(&directory.join(format!("{name}.pem")), certificate)?;
                identity::checked_key(
                    &pem(&directory.join(format!("{name}.key")), true)?,
                    &root.spki,
                )?;
            }
            None
        }
        Output::Prepared(request) => {
            request.check_local(&directory, now)?;
            Some(request.node_id.clone())
        }
        Output::Signed(response) => {
            // The signer has no node key. Only the container can be checked here.
            if !valid_hash(&response.request_sha256) {
                return Err(invalid("invalid signed response metadata"));
            }
            identity::check_certificate(&response.admin_certificate_pem)?;
            identity::check_certificate(&response.node_certificate_pem)?;
            None
        }
        Output::Plan(launch) => Some(launch.check(&directory, now)?.0.request.node_id),
        #[cfg(target_os = "linux")]
        Output::Service(service) => Some(service.check(&directory, now)?),
        #[cfg(not(target_os = "linux"))]
        Output::Service(_) => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "setup user-service plans must be checked on their Linux node",
            ));
        }
    };
    Ok(output.report(&directory, hash, node_id))
}

/// A preflight result for either browser TLS mode. Service rendering reuses
/// the validated serve arguments without a second proxy or TLS file read.
struct CheckedPlan {
    launch: Launch,
    request: Request,
    state: PathBuf,
    node_key: PathBuf,
    #[cfg(target_os = "linux")]
    serve: Vec<String>,
    #[cfg(target_os = "linux")]
    hash: String,
}

fn checked_plan(directory: &Path, now: u64) -> io::Result<CheckedPlan> {
    let (Output::Plan(launch), hash) = load(directory)? else {
        return Err(invalid("a completed launch plan is required"));
    };
    let (inputs, serve) = launch.check(directory, now)?;
    #[cfg(not(target_os = "linux"))]
    let _ = (hash, serve);
    Ok(CheckedPlan {
        launch,
        request: inputs.request,
        state: inputs.local.state,
        node_key: inputs.local.node_key,
        #[cfg(target_os = "linux")]
        serve,
        #[cfg(target_os = "linux")]
        hash,
    })
}

/// Export checked startup inputs. No scripts, listeners, key generation or
/// ACME transport run during offline inspection.
pub(super) fn snapshot_configuration(
    directory: &Path,
    surface: super::snapshot::config::Surface,
) -> io::Result<(PathBuf, super::snapshot::config::Configuration)> {
    use super::snapshot::config::{Configuration, Management, Node, Tls};
    let directory = canonical_directory(directory)?;
    let plan = checked_plan(&directory, now()?)?;
    let tls = match plan.launch.acme {
        Some(options) => Tls::Acme { options },
        None => Tls::Manual {
            certificate: directory.join("admin.pem"),
            private_key: plan.launch.prepared.join("admin.key"),
        },
    };
    let configuration = Configuration {
        format_version: 1,
        expected_node_id: plan.request.node_id,
        management: Management {
            bind: plan.launch.admin_bind,
            origin: plan.request.admin_origin,
            surface,
            tls,
        },
        node: Node {
            bind: plan.launch.node_bind,
            origin: plan.request.node_origin,
            ca: directory.join("node-ca.pem"),
            certificate: directory.join("node.pem"),
            private_key: plan.node_key,
        },
        proxy_config: plan
            .launch
            .proxy_config
            .map(|configuration| configuration.path),
        health_config: None,
        observe_target_alerts: false,
        egress: None,
    };
    configuration.validate()?;
    Ok((plan.state, configuration))
}

#[cfg(target_os = "linux")]
fn service_plan(plan: &Path, output: &Path, now: u64) -> io::Result<Report> {
    let output = files::output_path(output)?;
    let plan = canonical_directory(plan)?;
    let checked = checked_plan(&plan, now)?;
    if checked.launch.executable != fs::canonicalize(env::current_exe()?)? {
        return Err(invalid(
            "launch executable differs; regenerate the launch plan with this binary",
        ));
    }
    let unit = checked.unit(&output)?;
    files::create_directory(&output)?;
    files::write(
        &output,
        &unit_name(&checked.request.node_id),
        unit.as_bytes(),
    )?;
    Output::Service(Service {
        plan,
        plan_sha256: checked.hash,
    })
    .complete(&output, Some(checked.request.node_id))
}

#[cfg(target_os = "linux")]
impl Service {
    fn check(&self, directory: &Path, now: u64) -> io::Result<NodeId> {
        let plan = checked_plan(&self.plan, now)?;
        if plan.hash != self.plan_sha256 {
            return Err(invalid(
                "launch plan changed; create a new user-service plan",
            ));
        }
        equal_file(
            &directory.join(unit_name(&plan.request.node_id)),
            &plan.unit(directory)?,
        )?;
        Ok(plan.request.node_id)
    }
}

fn unit_name(node_id: &NodeId) -> String {
    format!("vproxy-management-{node_id}.service")
}

#[cfg(target_os = "linux")]
impl CheckedPlan {
    fn unit(&self, directory: &Path) -> io::Result<String> {
        service::render(
            &self.launch.executable,
            &check_arguments(directory)?,
            &self.serve,
        )
    }
}

fn validate_roots(
    roots: &AuthorityPublic,
    now: u64,
) -> io::Result<(identity::Root, identity::Root)> {
    let admin = identity::checked_root(Role::Admin, &roots.admin_ca_pem, now)?;
    let node = identity::checked_root(Role::Node, &roots.node_ca_pem, now)?;
    if admin.spki == node.spki {
        return Err(invalid(
            "browser and node authorities must use independent keys",
        ));
    }
    Ok((admin, node))
}

fn origin_names(admin: &str, node: &str) -> io::Result<(String, String)> {
    if admin == node {
        return Err(invalid("browser and node origins must be separate"));
    }
    Ok((origin_name(admin)?, origin_name(node)?))
}

/// Validate the two public requests once, before reading keys on either host.
fn validate_request(
    request: &Request,
    now: u64,
) -> io::Result<(identity::Request, identity::Request)> {
    let (admin_root, node_root) = validate_roots(&request.authority, now)?;
    let (admin_name, node_name) = origin_names(&request.admin_origin, &request.node_origin)?;
    let admin = identity::checked_request(admin_root, admin_name, &request.admin_csr_pem)?;
    let node = identity::checked_request(node_root, node_name, &request.node_csr_pem)?;
    if let Some(recovery) = &request.recovery
        && (!valid_hash(&recovery.local_reference_sha256)
            || sha256(&node.spki) != recovery.node_key_sha256)
    {
        return Err(invalid("invalid recovery setup binding or key pin"));
    }
    if admin.spki == node.spki
        || [&admin.spki, &node.spki]
            .into_iter()
            .any(|key| key == &admin.root.spki || key == &node.root.spki)
    {
        return Err(invalid(
            "browser and node identities must use independent keys",
        ));
    }
    Ok((admin, node))
}

struct LocalNode {
    state: PathBuf,
    node_key: PathBuf,
    admin: identity::Request,
    node: identity::Request,
}

impl Request {
    /// Read one coherent database snapshot, including committed WAL. Recovery
    /// phase and key pin belong to that same snapshot as the node identity.
    fn check_local(&self, directory: &Path, now: u64) -> io::Result<LocalNode> {
        let (admin, node) = validate_request(self, now)?;
        let state = state_directory(directory, self)?;
        let overview = store::inspect(&state)?;
        if overview.node_id != self.node_id || overview.name != self.name {
            return Err(invalid(
                "prepared database does not match its public request",
            ));
        }
        let node_key = if let Some(binding) = &self.recovery {
            let record = reviewed(&overview, &binding.recovery_id)?;
            if store::encode_sha256(&record.node_key_sha256) != binding.node_key_sha256 {
                return Err(invalid(
                    "recovery node key does not match its permanent pin",
                ));
            }
            equal_file(&state.join("node.csr"), &self.node_csr_pem)?;
            state.join("node.key")
        } else {
            directory.join("node.key")
        };
        equal_file(&directory.join("admin.csr"), &self.admin_csr_pem)?;
        equal_file(&directory.join("node.csr"), &self.node_csr_pem)?;
        identity::checked_key(&pem(&directory.join("admin.key"), true)?, &admin.spki)?;
        identity::checked_key(&pem(&node_key, true)?, &node.spki)?;
        Ok(LocalNode {
            state,
            node_key,
            admin,
            node,
        })
    }
}

/// Resolve only a node-local manifest whose exact bytes were bound into the
/// public request. Sign never calls this helper. Existing ordinary preparation
/// keeps its original state/ layout; a recovery keeps its original directory.
fn state_directory(prepared: &Path, request: &Request) -> io::Result<PathBuf> {
    let Some(binding) = &request.recovery else {
        return Ok(prepared.join("state"));
    };
    let bytes = files::read(&prepared.join("local-reference.json"), MAX_PUBLIC, false)?;
    if sha256(&bytes) != binding.local_reference_sha256 {
        return Err(invalid(
            "recovery local reference changed; inspect the preparation",
        ));
    }
    let reference: RecoveryReference = decode(&bytes)?;
    if reference.format_version != FORMAT
        || !reference.data_dir.is_absolute()
        || canonical_directory(&reference.data_dir)? != reference.data_dir
        || prepared.starts_with(&reference.data_dir)
    {
        return Err(invalid("invalid recovery local reference"));
    }
    Ok(reference.data_dir)
}

fn check_arguments(directory: &Path) -> io::Result<Vec<String>> {
    Ok(vec![
        "manage".into(),
        "setup".into(),
        "check".into(),
        "--input".into(),
        path_string(directory)?,
    ])
}

/// Match the actual management origin parser first, then constrain its host to
/// one canonical DNS/IP SAN. There is no DNS lookup or inferred public address.
fn origin_name(value: &str) -> io::Result<String> {
    super::api::PublicOrigin::parse(value)?;
    let url = url::Url::parse(value).map_err(|_| invalid("invalid setup origin"))?;
    match url.host() {
        Some(url::Host::Domain(name)) => identity::name(name),
        Some(url::Host::Ipv4(ip)) => identity::name(&ip.to_string()),
        Some(url::Host::Ipv6(ip)) => identity::name(&ip.to_string()),
        None => Err(invalid("setup origin requires a host")),
    }
}

impl Output {
    fn complete(&self, directory: &Path, node_id: Option<NodeId>) -> io::Result<Report> {
        let bytes = encode(self)?;
        if bytes.len() > MAX_PUBLIC {
            return Err(invalid("setup public output exceeds its size limit"));
        }
        let completion = Completion {
            format_version: FORMAT,
            public_sha256: sha256(&bytes),
        };
        files::write(directory, PUBLIC_FILE, &bytes)?;
        files::write(directory, COMPLETE_FILE, &encode(&completion)?)?;
        files::sync_directory(directory)?;
        Ok(self.report(directory, completion.public_sha256, node_id))
    }

    fn report(&self, directory: &Path, public_sha256: String, node_id: Option<NodeId>) -> Report {
        let state = match self {
            Self::Authority(_) => "authority_ready",
            Self::Prepared(request) if request.recovery.is_some() => "recovered_prepared",
            Self::Prepared(_) => "prepared",
            Self::Signed(_) => "signed_container",
            Self::Plan(launch) if launch.acme.is_some() => "offline_acme_plan_ready",
            Self::Plan(_) => "offline_plan_ready",
            Self::Service(_) => "offline_service_plan_ready",
        };
        Report {
            state,
            directory: directory.to_owned(),
            public_file: directory.join(PUBLIC_FILE),
            public_sha256,
            unit_file: if matches!(self, Self::Service(_)) {
                node_id.as_ref().map(|id| directory.join(unit_name(id)))
            } else {
                None
            },
            node_id,
            server_started: false,
            trust_installed: false,
            node_authorized: false,
        }
    }
}

fn load(directory: &Path) -> io::Result<(Output, String)> {
    files::check_directory(directory, false)?;
    let completion: Completion =
        decode(&files::read(&directory.join(COMPLETE_FILE), 4096, false)?)?;
    if completion.format_version != FORMAT {
        return Err(invalid("unsupported setup directory format"));
    }
    let bytes = files::read(&directory.join(PUBLIC_FILE), MAX_PUBLIC, false)?;
    if sha256(&bytes) != completion.public_sha256 {
        return Err(invalid("setup public file changed after completion"));
    }
    Ok((decode(&bytes)?, completion.public_sha256))
}

fn pem(path: &Path, private: bool) -> io::Result<Zeroizing<String>> {
    let bytes = files::read(path, MAX_PEM, private)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid("setup PEM must be UTF-8"))?;
    Ok(Zeroizing::new(text.to_owned()))
}

fn equal_file(path: &Path, expected: &str) -> io::Result<()> {
    if files::read(path, MAX_PUBLIC, false)?.as_slice() != expected.as_bytes() {
        return Err(invalid("setup file no longer matches its checked inputs"));
    }
    Ok(())
}

fn canonical_directory(path: &Path) -> io::Result<PathBuf> {
    files::check_directory(path, false)?;
    let path = fs::canonicalize(path)?;
    path_string(&path)?;
    Ok(path)
}

pub(super) fn path_string(path: &Path) -> io::Result<String> {
    path.to_str()
        .filter(|value| !value.is_empty() && !value.chars().any(char::is_control))
        .map(str::to_owned)
        .ok_or_else(|| invalid("setup paths require UTF-8 without control characters"))
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    serde_json::from_slice(bytes)
        .map_err(|_| invalid("invalid setup JSON; input values are not printed"))
}

fn encode<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|_| io::Error::other("cannot encode setup metadata"))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn sha256(bytes: &[u8]) -> String {
    store::encode_sha256(&Sha256::digest(bytes))
}
fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .map_err(|_| invalid("system clock precedes Unix epoch"))
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
