//! Offline import under a new node identity, never a rollback of a live node.
//!
//! The store owns backup verification, exclusive destination creation and the
//! pending-review transaction. This CLI collects a new administrator password
//! and generates a new key/CSR; it does not issue certificates, grant access or
//! start listeners. A failed command must not be automatically replayed because
//! the destination may already have been claimed or committed.

use crate::manage::RecoveryId;
use std::{
    io::{self, Write},
    path::PathBuf,
};

use clap::{Args, Subcommand};
use rcgen::{CertificateParams, KeyPair, PublicKeyData as _};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::store;

/// Explicit new-identity import. Administrator secrets are read only after the
/// non-secret arguments have been checked, and never appear in command options.
#[derive(Args)]
pub struct RestoreArgs {
    /// Acknowledge that old node identity and authorizations will not be restored
    #[arg(long, required = true)]
    as_new_node: bool,
    /// Verified backup package; it is read, never modified
    #[arg(long)]
    input: PathBuf,
    /// New persistent directory under an existing private parent; must not exist
    #[arg(long)]
    data_dir: PathBuf,
    /// One ASCII DNS hostname (no trailing dot) or unbracketed IPv4/IPv6 SAN
    #[arg(long)]
    node_name: String,
    #[command(flatten)]
    initial: super::InitialArgs,
}

/// Offline review operations do not issue certificates or restore old trust.
#[derive(Subcommand)]
pub enum Command {
    /// Inspect recovery metadata without changing state or creating missing files
    Status {
        /// Existing persistent directory; never initialized
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Finish the exact pending review; this does not start or activate a node
    Finalize {
        /// Existing persistent directory; never initialized
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Recovery ID read from this directory's status; a mismatch fails closed
        #[arg(long)]
        expected_id: RecoveryId,
    },
}

/// Collect input and import once on the synchronous CLI thread. Cancellation,
/// invalid names and key-generation failure precede destination creation. Store
/// errors or failed success output do not prove the destination is unchanged;
/// inspect it instead of replaying the import. No input secrets are printed.
pub(super) fn restore(args: RestoreArgs) -> io::Result<()> {
    if !args.as_new_node {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "restore requires --as-new-node; old node identity cannot be reused",
        ));
    }
    let parameters = super::setup::node_request_parameters(&args.node_name)?;
    let directory = super::directory(Some(args.data_dir))?;
    if !args.initial.password_stdin {
        writeln!(
            io::stderr().lock(),
            "Import as a NEW node for offline review. Old credentials and node authorizations are not restored. No server will start."
        )?;
    }
    let initial = args.initial.collect(&directory)?;
    let identity = new_identity(parameters)?;
    let status = store::recovery::restore(
        &args.input,
        &directory,
        &initial.name,
        &initial.administrator,
        &initial.password_hash,
        identity,
    )?;
    writeln!(
        io::stderr().lock(),
        "Imported under a new identity, pending offline review. After recovery finalize, use manage setup recover to prepare checked TLS and launch plans with this node.key/node.csr. Do not reuse the old key/certificate. No server was started."
    )?;
    write_status(&mut io::stdout().lock(), &status)
}

/// Run a single offline read or expected-ID transition. Finalization is not
/// idempotent: a repeated Ready transition is rejected by the store, not retried.
pub(super) fn run(command: Command) -> io::Result<()> {
    let status = match command {
        Command::Status { data_dir } => store::inspect(&super::directory(data_dir)?)?,
        Command::Finalize {
            data_dir,
            expected_id,
        } => store::recovery::finalize(&super::directory(data_dir)?, &expected_id)?,
    };
    write_status(&mut io::stdout().lock(), &status)
}

/// Generate one independent key and a signed PKCS#10 request, not a certificate:
/// https://www.rfc-editor.org/rfc/rfc2986.html#section-4
/// The pin hashes the full DER SubjectPublicKeyInfo, matching rustls's
/// certificate/key comparison, not its inner BIT STRING or PEM encoding.
/// https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.7
/// Owned PEM is zeroized on drop; cryptographic-library allocations retain
/// their upstream ownership/erasure guarantees. No key material is logged.
pub(super) fn new_identity(parameters: CertificateParams) -> io::Result<store::recovery::Identity> {
    let key =
        KeyPair::generate().map_err(|_| io::Error::other("cannot generate a new private key"))?;
    let request = parameters
        .serialize_request(&key)
        .map_err(|_| io::Error::other("cannot generate a certificate request"))?;
    let request_pem = request
        .pem()
        .map_err(|_| io::Error::other("cannot encode a certificate request"))?;
    Ok(store::recovery::Identity {
        public_key_sha256: Sha256::digest(key.subject_public_key_info()).into(),
        key_pem: Zeroizing::new(key.serialize_pem()),
        request_pem,
    })
}

/// Write only verified identifiers, hashes, counts and fixed phase labels. The
/// source backup is sensitive, but no names, SQL, passwords, PEM or PHC values
/// belong in this status output. A missing record is an ordinary initialized
/// node, not a pending restore and not a declaration of deployment readiness.
fn write_status(output: &mut impl Write, status: &store::Overview) -> io::Result<()> {
    writeln!(output, "node_id={}", status.node_id)?;
    writeln!(output, "schema_version={}", status.schema_version)?;
    let Some(record) = &status.recovery else {
        return writeln!(output, "recovery_phase=none");
    };
    let phase = match record.phase {
        store::recovery::Phase::PendingReview => "pending_review",
        store::recovery::Phase::Ready => "ready",
    };
    writeln!(output, "recovery_id={}", record.id)?;
    writeln!(output, "recovery_phase={phase}")?;
    writeln!(output, "source_node_id={}", record.source_node_id)?;
    writeln!(
        output,
        "source_schema_version={}",
        record.source_schema_version
    )?;
    writeln!(
        output,
        "source_database_sha256={}",
        record.source_database_sha256
    )?;
    writeln!(
        output,
        "node_key_sha256={}",
        store::encode_sha256(&record.node_key_sha256)
    )?;
    writeln!(output, "imported_users={}", record.imported_users)?;
    writeln!(output, "imported_prefixes={}", record.imported_prefixes)?;
    writeln!(output, "imported_addresses={}", record.imported_addresses)?;
    writeln!(output, "imported_pools={}", record.imported_pools)
}
