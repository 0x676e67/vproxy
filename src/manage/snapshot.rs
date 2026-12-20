//! Offline retained-identity packages. The database is persistently quarantined
//! before keys are written, and no command here can finalize or start it. An
//! integrity check is neither authenticated provenance nor a freshness witness.

pub(super) mod config;
pub(in crate::manage) mod inputs;

use crate::manage::{NodeId, SnapshotId};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

use clap::Subcommand;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use self::config::{Configuration, Tls};
use super::{acme, files, store, tls};

const MAX_MANIFEST: usize = 64 * 1024;
const MAX_ASSET: usize = 256 * 1024;
const MAX_ASSETS: usize = 176;
const MAX_TOTAL: usize = 40 * 1024 * 1024;
const MANIFEST: &str = store::MANIFEST_NAME;

/// Offline artifact operations. No branch constructs a server or issuer.
#[derive(Subcommand)]
pub enum Command {
    /// Export a checked launch plan as an editable private snapshot description
    Configure {
        #[arg(long)]
        plan: PathBuf,
        /// Explicit intended installation, not inferred from this executable
        #[arg(long, value_enum)]
        surface: config::Surface,
        /// New private directory; configuration.json never overwrites an input
        #[arg(long)]
        output: PathBuf,
    },
    /// Capture the declared configuration and identities into a new inert package
    Create {
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Private versioned startup description; this is not inferred from a process
        #[arg(long)]
        config: PathBuf,
        /// New private directory outside the source; failed output is never reused
        #[arg(long)]
        output: PathBuf,
    },
    /// Check private package integrity and archived static identities; never activates it
    Verify {
        #[arg(long)]
        input: PathBuf,
    },
}

/// Private completion metadata; paths are fixed portable package references.
/// The manifest is unkeyed and cannot attest who created it or authorize replay.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format_version: u8,
    platform: String,
    configuration_source: String,
    database: store::BackupManifest,
    configuration: Configuration,
    #[serde(deserialize_with = "Option::deserialize")]
    acme_cache: Option<acme::backup::Metadata>,
    assets: Vec<Asset>,
}

/// Whole-file integrity, not a credential verifier or a permission token. Even
/// public certificates/configuration receive private output permissions.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    name: String,
    bytes: usize,
    sha256: String,
}

/// Own the bounded asset set until the new database has been persistently
/// quarantined. Early failures drop and zeroize all captured private bytes.
#[derive(Default)]
struct Capture {
    files: BTreeMap<String, Zeroizing<Vec<u8>>>,
    total: usize,
}

impl Capture {
    fn add(&mut self, name: &str, bytes: Zeroizing<Vec<u8>>) -> io::Result<()> {
        let total = self
            .total
            .checked_add(bytes.len())
            .ok_or_else(|| invalid("snapshot asset size overflow"))?;
        if self.files.len() >= MAX_ASSETS
            || bytes.len() > MAX_ASSET
            || total > MAX_TOTAL
            || self.files.contains_key(name)
            || !portable_name(name)
        {
            return Err(invalid(
                "snapshot asset inventory exceeds its bounds or repeats a name",
            ));
        }
        self.files.insert(name.into(), bytes);
        self.total = total;
        Ok(())
    }

    fn file(&mut self, name: &str, source: &Path, private: bool) -> io::Result<PathBuf> {
        self.add(name, files::read(source, MAX_ASSET, private)?)?;
        Ok(PathBuf::from(format!("files/{name}")))
    }

    fn bytes(&self, name: &str) -> io::Result<&[u8]> {
        self.files
            .get(name)
            .map(|file| file.as_slice())
            .ok_or_else(|| invalid("snapshot is missing a captured identity"))
    }

    fn write(self, directory: &Path) -> io::Result<Vec<Asset>> {
        files::create_directory(directory)?;
        let mut records = Vec::with_capacity(self.files.len());
        for (name, bytes) in self.files {
            files::write(directory, &name, &bytes)?;
            records.push(Asset {
                name,
                bytes: bytes.len(),
                sha256: hex(&bytes),
            });
        }
        Ok(records)
    }
}

/// Only non-secret identifiers and scope appear on stdout. The raw manifest
/// and any key/account/order contents stay in the private package.
#[derive(Debug, Serialize)]
pub(super) struct Report {
    node_id: NodeId,
    snapshot_id: SnapshotId,
    schema_version: u32,
    /// Logical database content only, not complete configuration or freshness.
    database_content_sha256: String,
    assets: usize,
    quarantined: bool,
    validation: &'static str,
    acme_cache_semantics: &'static str,
}

pub(super) fn run(command: Command) -> io::Result<()> {
    let report = match command {
        Command::Configure {
            plan,
            surface,
            output,
        } => {
            return print_report(&configure(&plan, surface, &output)?);
        }
        Command::Create {
            data_dir,
            config,
            output,
        } => create(&super::directory(data_dir)?, &config, &output)?,
        Command::Verify { input } => verify(&input)?,
    };
    print_report(&report)
}

fn print_report(report: &impl Serialize) -> io::Result<()> {
    serde_json::to_writer_pretty(io::stdout().lock(), report)
        .map_err(|_| io::Error::other("cannot encode snapshot result"))?;
    writeln!(io::stdout().lock())
}

/// Paths and scope only. The private description contains no copied keys and
/// is not evidence that a running process uses the selected launch plan.
#[derive(Debug, Serialize)]
pub(super) struct ConfigurationReport {
    node_id: NodeId,
    data_dir: PathBuf,
    configuration: PathBuf,
    scope: &'static str,
}

/// Export the existing plan's validated choices without executing its scripts.
/// Health, background observation and egress choices are absent from plans;
/// operators must add later serve overrides before capturing their instance.
pub(super) fn configure(
    plan: &Path,
    surface: config::Surface,
    output: &Path,
) -> io::Result<ConfigurationReport> {
    let output = files::output_path(output)?;
    let (data_dir, configuration) = super::setup::snapshot_configuration(plan, surface)?;
    let bytes = serde_json::to_vec_pretty(&configuration)
        .map_err(|_| io::Error::other("cannot encode private snapshot configuration"))?;
    if bytes.len() > 32 * 1024 {
        return Err(invalid("snapshot configuration exceeds its limit"));
    }
    files::create_directory(&output)?;
    files::write(&output, "configuration.json", &bytes)?;
    Ok(ConfigurationReport {
        node_id: configuration.expected_node_id,
        data_dir,
        configuration: output.join("configuration.json"),
        scope: "selected_launch_plan_only_review_later_serve_overrides",
    })
}

/// Capture once under the original source author/update guards. Read only the
/// explicitly declared assets and the selected ACME namespace; no wildcard
/// source traversal, service stop, permission repair or network request occurs.
pub(super) fn create(
    directory: &Path,
    configuration_path: &Path,
    output: &Path,
) -> io::Result<Report> {
    let configuration_path = std::path::absolute(configuration_path)?;
    let base = fs::canonicalize(
        configuration_path
            .parent()
            .ok_or_else(|| invalid("snapshot configuration requires a parent directory"))?,
    )?;
    let encoded = files::read(&configuration_path, 32 * 1024, true)?;
    let configuration: Configuration = serde_json::from_slice(&encoded)
        .map_err(|_| invalid("invalid snapshot configuration JSON"))?;
    configuration.validate()?;
    create_from_configuration(directory, &base, configuration, output)
}

fn create_from_configuration(
    directory: &Path,
    base: &Path,
    configuration: Configuration,
    output: &Path,
) -> io::Result<Report> {
    let source = fs::canonicalize(directory)?;
    let output = files::output_path(output)?;
    if source.starts_with(&output) || output.starts_with(&source) {
        return Err(invalid(
            "snapshot output must be outside the source directory and its ancestors",
        ));
    }
    let author = Arc::new(store::lock(&source)?);
    let update = store::update_lock(&source)?;
    let (status, pin) = store::recovery::startup(&source)?;
    if status.node_id != configuration.expected_node_id {
        return Err(invalid(
            "snapshot source node ID does not match configuration",
        ));
    }
    let inputs::Prepared {
        configuration,
        capture,
        acme_cache,
        node_key_sha256,
    } = inputs::capture(&source, author.clone(), base, configuration)?;
    if pin.is_some_and(|pin| pin != node_key_sha256) {
        return Err(invalid(
            "captured node identity differs from its recovery pin",
        ));
    }
    // Write private keys only after the database copy has been quarantined.
    files::create_directory(&output)?;
    let database = store::create_identity_snapshot(
        &author,
        &update,
        &output.join("database"),
        node_key_sha256,
    )?;
    let assets = capture.write(&output.join("files"))?;
    let manifest = Manifest {
        format_version: 2,
        platform: std::env::consts::OS.into(),
        configuration_source: "operator_declared".into(),
        database,
        configuration,
        acme_cache,
        assets,
    };
    check_entries(&output, ["database", "files"])?;
    let report = check_contents(&output, &manifest)?;
    manifest.database.check_files(&output.join("database"))?;
    let bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|_| io::Error::other("cannot encode private snapshot manifest"))?;
    if bytes.len() > MAX_MANIFEST {
        return Err(invalid("snapshot manifest exceeds its limit"));
    }
    files::write(&output, MANIFEST, &bytes)?;
    finish(&output, &bytes, report)
}

/// Verify exact private files and archived static configuration. Certificates
/// are checked at the recorded capture time, not accepted for a live handshake;
/// restore/startup must independently check current validity and authorization.
pub(super) fn verify(input: &Path) -> io::Result<Report> {
    files::check_directory(input, true)?;
    let bytes = files::read(&input.join(MANIFEST), MAX_MANIFEST, true)?;
    let manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|_| invalid("invalid snapshot manifest"))?;
    if manifest.format_version != 2
        || manifest.configuration_source != "operator_declared"
        || manifest.assets.len() > MAX_ASSETS
    {
        return Err(invalid("invalid snapshot format or identity"));
    }
    if manifest.platform != std::env::consts::OS {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "snapshot static validation requires its source platform",
        ));
    }
    manifest.configuration.validate()?;
    let database = store::verify_backup(&input.join("database"))?;
    if database != manifest.database {
        return Err(invalid(
            "snapshot database does not match its private manifest",
        ));
    }
    let report = check_contents(input, &manifest)?;
    finish(input, &bytes, report)
}

/// Publication and independent verification end with the same exact inventory
/// and manifest bytes. No second SQL, TLS or asset decode is needed.
fn finish(input: &Path, bytes: &[u8], report: Report) -> io::Result<Report> {
    check_entries(input, ["database", "files", MANIFEST])?;
    if files::read(&input.join(MANIFEST), MAX_MANIFEST, true)?.as_slice() != bytes {
        return Err(invalid("snapshot manifest changed while being verified"));
    }
    Ok(report)
}

fn check_entries<'a>(directory: &Path, names: impl IntoIterator<Item = &'a str>) -> io::Result<()> {
    let mut missing = names.into_iter().collect::<BTreeSet<_>>();
    for entry in fs::read_dir(directory)? {
        let name = entry?.file_name();
        if !name.to_str().is_some_and(|name| missing.remove(name)) {
            return Err(invalid("snapshot contains an unexpected file"));
        }
    }
    if !missing.is_empty() {
        return Err(invalid("snapshot is missing a required file"));
    }
    Ok(())
}

fn check_contents(input: &Path, manifest: &Manifest) -> io::Result<Report> {
    let store::BackupImage::Identity {
        id,
        node_key_sha256,
        database_content_sha256,
    } = &manifest.database.image
    else {
        return Err(invalid("a retained identity snapshot is required"));
    };
    if manifest.database.node_id != manifest.configuration.expected_node_id {
        return Err(invalid(
            "snapshot identity differs from its private manifest",
        ));
    }
    let directory = input.join("files");
    files::check_directory(&directory, true)?;
    let mut declared = BTreeSet::new();
    let mut total = 0_usize;
    for asset in &manifest.assets {
        if !portable_name(&asset.name)
            || !declared.insert(asset.name.as_str())
            || asset.bytes > MAX_ASSET
        {
            return Err(invalid("invalid snapshot asset inventory"));
        }
        total = total
            .checked_add(asset.bytes)
            .ok_or_else(|| invalid("snapshot asset size overflow"))?;
        if total > MAX_TOTAL {
            return Err(invalid("snapshot assets exceed their total limit"));
        }
        let bytes = files::read(&directory.join(&asset.name), MAX_ASSET, true)?;
        if bytes.len() != asset.bytes || hex(&bytes) != asset.sha256 {
            return Err(invalid("snapshot asset checksum differs"));
        }
    }
    let config = &manifest.configuration;
    let mut required = BTreeSet::from([
        "node-ca.pem".to_owned(),
        "node.pem".to_owned(),
        "node.key".to_owned(),
    ]);
    check_reference(&config.node.ca, "node-ca.pem")?;
    check_reference(&config.node.certificate, "node.pem")?;
    check_reference(&config.node.private_key, "node.key")?;
    let at = manifest.database.created_at_unix_ms / 1000;
    let key = tls::archived_node_identity(
        &input.join(&config.node.ca),
        &input.join(&config.node.certificate),
        &input.join(&config.node.private_key),
        &origin_name(&config.node.origin)?,
        at,
    )?;
    if key != *node_key_sha256 {
        return Err(invalid(
            "snapshot identity differs from its persistent key pin",
        ));
    }
    match &config.management.tls {
        Tls::Manual {
            certificate,
            private_key,
        } => {
            if manifest.acme_cache.is_some() {
                return Err(invalid("manual TLS snapshot must not contain ACME state"));
            }
            check_reference(certificate, "admin.pem")?;
            check_reference(private_key, "admin.key")?;
            required.extend(["admin.pem".into(), "admin.key".into()]);
            tls::admin_server_config(&input.join(certificate), &input.join(private_key))?;
            let leaf = tls::read_certificate_leaf(&input.join(certificate))?;
            tls::verify_peer_name(&leaf, &origin_name(&config.management.origin)?)?;
            if tls::node_key_sha256(&input.join(private_key))? == key {
                return Err(invalid(
                    "management and node identities must be independent",
                ));
            }
        }
        Tls::Acme { options } => {
            let metadata = manifest
                .acme_cache
                .as_ref()
                .ok_or_else(|| invalid("ACME snapshot cache presence is not recorded"))?;
            for name in acme::backup::verify(
                metadata,
                &config.management.origin,
                options,
                &input.join("files"),
            )? {
                required.insert(format!("acme-{name}"));
            }
        }
    }
    if let Some(path) = &config.proxy_config {
        check_reference(path, "proxy.json")?;
        required.insert("proxy.json".into());
        required.extend(super::proxy::check_snapshot_configuration(
            &input.join(path),
        )?);
    }
    if let Some(path) = &config.health_config {
        check_reference(path, "health.json")?;
        required.insert("health.json".into());
        super::api::check_health_configuration(&input.join(path))?;
    }
    if !required
        .iter()
        .map(String::as_str)
        .eq(declared.iter().copied())
    {
        return Err(invalid(
            "snapshot configuration does not exactly cover its assets",
        ));
    }
    check_entries(&directory, declared)?;
    Ok(Report {
        node_id: manifest.database.node_id.clone(),
        snapshot_id: id.clone(),
        schema_version: manifest.database.schema_version,
        database_content_sha256: database_content_sha256.clone(),
        assets: manifest.assets.len(),
        quarantined: true,
        validation: "integrity_and_archived_static_configuration_not_activation",
        acme_cache_semantics: if manifest.acme_cache.is_some() {
            "preserved_for_separate_recovery_review"
        } else {
            "not_selected"
        },
    })
}

fn check_reference(path: &Path, name: &str) -> io::Result<()> {
    if path.to_str() != Some(format!("files/{name}").as_str()) {
        return Err(invalid(
            "snapshot references must use their fixed portable paths",
        ));
    }
    Ok(())
}

fn resolve_source(base: &Path, path: &Path) -> io::Result<PathBuf> {
    if path.as_os_str().is_empty()
        || path
            .to_str()
            .is_none_or(|path| path.chars().any(char::is_control))
    {
        return Err(invalid(
            "snapshot input paths require UTF-8 without controls",
        ));
    }
    Ok(if path.is_absolute() {
        path.to_owned()
    } else {
        base.join(path)
    })
}

fn portable_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn origin_name(origin: &str) -> io::Result<String> {
    url::Url::parse(origin)
        .ok()
        .and_then(|url| {
            url.host_str().map(|name| {
                name.trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_owned()
            })
        })
        .ok_or_else(|| invalid("invalid snapshot origin"))
}

fn hex(bytes: &[u8]) -> String {
    store::encode_sha256(&Sha256::digest(bytes))
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
