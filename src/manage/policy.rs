//! One policy application service shared by browser and node transports.
//!
//! Admission state is published once. Blocking workers own the local writer
//! permit, cross-process update gate and process author through commit,
//! publication and receipt, even when their requesting transport disappears.

use crate::manage::{AdminId, BindingId, DrainRequestId, NodeId, OperationId, RuntimeId};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{
    changes::{self, Edit, Saved, Updated},
    drain, proxy,
    store::{
        self, PolicyEdit, Writer, admission,
        operations::{self, Caller, Input, Operation, Outcome},
    },
    views,
    witness::{Record, Transition},
};
use crate::access::{CredentialId, Reader, Revision};

const ADMISSION_WAIT: Duration = Duration::from_millis(250);

/// The waiting slot belongs to the caller. Only the worker permit moves into
/// blocking work, so cancelling a queued request never starts an operation.
struct Workers {
    active: Arc<Semaphore>,
    waiting: Semaphore,
}

impl Workers {
    fn new(active: usize, waiting: usize) -> Self {
        Self {
            active: Arc::new(Semaphore::new(active)),
            waiting: Semaphore::new(waiting),
        }
    }

    async fn acquire(&self) -> io::Result<OwnedSemaphorePermit> {
        let _place = self.waiting.try_acquire().map_err(|_| busy())?;
        self.wait_for_worker().await
    }

    async fn wait_for_worker(&self) -> io::Result<OwnedSemaphorePermit> {
        tokio::time::timeout(ADMISSION_WAIT, self.active.clone().acquire_owned())
            .await
            .map_err(|_| busy())?
            .map_err(|_| busy())
    }
}

/// Internal checkpoint diagnostics, not transport error codes. In particular,
/// `Store` can mean SQLite contention or a fenced collector, not just a busy DB.
#[derive(Clone, Copy, Debug)]
pub(super) enum TrafficWriteStage {
    Admission,
    UpdateGate,
    Store,
    Worker,
}

/// Keeps the original error intact for callers that classify its concrete
/// source. Only the local collector adds the stage to its private diagnostics.
pub(super) struct TrafficWriteFailure {
    pub(super) stage: TrafficWriteStage,
    pub(super) error: io::Error,
}

/// Internal read diagnostics. SQLite contention is an operation failure even
/// when it has the same `WouldBlock` kind as an exhausted admission budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ReadStage {
    Admission,
    Operation,
    Worker,
}

/// Preserve the original error for transport classification and typed sources.
/// Diagnostics may project its kind, but must not log its private message.
#[derive(Debug)]
pub(super) struct ReadFailure {
    pub(super) stage: ReadStage,
    pub(super) error: io::Error,
}

/// Typed non-HTTP failures preserve stable wire codes without leaking storage
/// diagnostics or forcing this service to depend on a transport's status codes.
#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("policy publication failed")]
    PublicationFailed,
    #[error("policy worker unavailable")]
    WorkerUnavailable,
}

impl Error {
    pub(super) const fn code(&self) -> &'static str {
        match self {
            Self::PublicationFailed => "policy_publication_failed",
            Self::WorkerUnavailable => "policy_unavailable",
        }
    }
}

/// The same coordinator is given to both identity domains; neither transport
/// constructs a second reader, writer queue or live/applied state.
pub(super) struct Coordinator {
    directory: PathBuf,
    reader: Reader,
    traffic_restoration: store::traffic::Status,
    /// Loaded once before listeners/collectors start. Policy revisions select
    /// built-in presets; they cannot replace the privileged kernel owner.
    preset_config: OnceLock<crate::ebpf::Config>,
    /// Restart-owned public endpoint claims; these never enter policy revisions
    /// or select a route, TLS identity or network request destination.
    endpoint_inventory: OnceLock<store::endpoints::Inventory>,
    /// A cold, process-local control handle, installed only after actual socket
    /// readiness. It never owns the forwarding runtime or its author guard.
    runtime: OnceLock<super::proxy::Lifecycle>,
    service: OnceLock<(NodeId, super::proxy::service::Control)>,
    writers: Workers,
    readers: Workers,
    running: AtomicBool,
    pub(super) author: Arc<store::Guard>,
}

/// Drop precedes the update gate and writer permit because it is constructed
/// last inside the worker. Unknown commit failures and unwinds fail closed.
struct Publication<'a> {
    reader: &'a Reader,
    uncertain: bool,
}

impl Drop for Publication<'_> {
    fn drop(&mut self) {
        if self.uncertain {
            self.reader.fail_closed();
        }
    }
}

impl Publication<'_> {
    fn reject(&mut self, error: &io::Error) {
        // SQLite I/O errors are not proof of rollback. Ordinary pre-commit
        // rejections leave the old reader valid; uncertain failures do not.
        // https://www.sqlite.org/lang_transaction.html#response_to_errors_within_a_transaction
        self.uncertain = !matches!(
            error.kind(),
            io::ErrorKind::InvalidInput
                | io::ErrorKind::NotFound
                | io::ErrorKind::AlreadyExists
                | io::ErrorKind::PermissionDenied
                | io::ErrorKind::WouldBlock
        );
    }
}

impl Coordinator {
    pub(super) fn new(directory: PathBuf, author: Arc<store::Guard>) -> io::Result<Arc<Self>> {
        author.ensure(&directory)?;
        let (policy, restored) = store::load_runtime(&directory)?;
        let traffic =
            crate::access::traffic::Registry::new(restored.credential_seeds, restored.pool_seeds)?;
        let reader = Reader::with_traffic(policy, traffic)?;
        Ok(Arc::new(Self {
            directory,
            reader,
            traffic_restoration: restored.status,
            preset_config: OnceLock::new(),
            endpoint_inventory: OnceLock::new(),
            runtime: OnceLock::new(),
            service: OnceLock::new(),
            writers: Workers::new(1, 8),
            // The page, target list and alert badge can read concurrently.
            readers: Workers::new(2, 4),
            running: AtomicBool::new(false),
            author,
        }))
    }

    pub(super) fn reader(&self) -> Reader {
        self.reader.clone()
    }

    /// Install the already-loaded backend before sharing startup state. A
    /// second installation fails rather than replacing live egress programs.
    pub(super) fn configure_presets(&self, config: crate::ebpf::Config) -> io::Result<()> {
        self.preset_config.set(config).map_err(|_| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "preset backend already configured",
            )
        })
    }

    /// Availability belongs to this process's actual backend, not its OS name
    /// or a peer's cached identity document. Missing startup configuration is
    /// reported unavailable, never as a ready/native fallback.
    pub(super) fn preset_config(&self) -> Option<&crate::ebpf::Config> {
        self.preset_config.get()
    }

    /// Publish the immutable startup inventory after its digest is durable.
    pub(super) async fn configure_endpoints(
        self: &Arc<Self>,
        node_id: &NodeId,
        listeners: &[proxy::ListenerView],
    ) -> io::Result<()> {
        let inventory = store::endpoints::Inventory::from_views(node_id, listeners)?;
        let inventory = self
            .store_write(move |gate| {
                store::endpoints::configure(gate, &inventory)?;
                Ok(inventory)
            })
            .await?;
        self.endpoint_inventory.set(inventory).map_err(|_| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "endpoint startup inventory already configured",
            )
        })
    }

    /// Service status shows the startup configuration, before public address overrides.
    pub(super) fn startup_listeners(&self) -> Vec<proxy::ListenerView> {
        let Some(inventory) = self.endpoint_inventory.get() else {
            return Vec::new();
        };
        inventory
            .listeners
            .iter()
            .map(|listener| proxy::ListenerView {
                protocol: listener.protocol,
                bind: listener.bind,
                public_address: listener.configured_public_address.clone(),
            })
            .collect()
    }

    fn endpoint_inventory(&self) -> io::Result<store::endpoints::Inventory> {
        if let Some((node, control)) = self.service.get() {
            let view = control.snapshot()?;
            return store::endpoints::Inventory::from_views(node, &view.endpoints);
        }
        self.endpoint_inventory.get().cloned().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "endpoint startup inventory is unavailable",
            )
        })
    }

    pub(super) async fn endpoint_settings(
        self: &Arc<Self>,
        node_id: &NodeId,
        authorization: Option<store::RemoteAuthorization>,
    ) -> io::Result<proxy::SettingsCatalog> {
        let inventory = self.endpoint_inventory()?;
        let state = self
            .read(move |directory| match authorization {
                Some(peer) => store::remote_endpoints(directory, &peer),
                None => store::endpoints::read(directory),
            })
            .await?;
        proxy::SettingsCatalog::new(node_id, self.is_running(), &inventory, state)
    }

    /// The metadata read in the same restoration transaction as the live seed.
    /// Startup must not open a run against a newer cursor with older counters.
    pub(super) fn traffic_restoration(&self) -> store::traffic::Status {
        self.traffic_restoration.clone()
    }

    /// Run accepted metadata work under the writer permit and update guard.
    /// The blocking worker owns both guards if its async waiter is cancelled.
    pub(in crate::manage) async fn store_write<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&store::UpdateGuard) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        self.store_write_staged(operation)
            .await
            .map_err(|failure| failure.error)
    }

    /// Called after all managed listeners bind. A durable historical receipt
    /// alone cannot mark this process as running. Startup uses the writer/gate
    /// ordering too, so live peer revocation cannot race its receipt window.
    pub(super) async fn activate(self: &Arc<Self>) -> io::Result<()> {
        let coordinator = self.clone();
        self.store_write(move |gate| coordinator.activate_locked(gate))
            .await
    }

    pub(super) fn deactivate(&self) {
        self.running.store(false, Ordering::Release);
    }

    /// Observe process-local admission without acquiring the policy writer.
    /// This is not a coherent DB/live revision sample; callers needing one use
    /// `status`, while cold-path alerts can retain uncertainty across changes.
    pub(super) fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Serialize non-policy store mutations with policy/checkpoint writers.
    /// The closure acquires its own cross-process update gate and transaction;
    /// do not call a policy publisher or await network work from this closure.
    /// Admission uses the same eight-waiter/250 ms FIFO. Cancellation before
    /// admission submits nothing; afterward the real worker retains this slot
    /// and the process author until its transaction ends, even on reply loss.
    /// Errors stay unchanged and never invalidate the unrelated policy Reader.
    pub(super) async fn metadata_write<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&Path) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let permit = self.writers.acquire().await?;
        let coordinator = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            operation(&coordinator.directory)
        })
        .await
        .map_err(|_| worker_unavailable())?
    }

    /// Sample the live revision in writer order with the saved policy and owner.
    pub(super) async fn status(
        self: &Arc<Self>,
        authorization: Option<store::RemoteAuthorization>,
    ) -> io::Result<views::Policy> {
        let coordinator = self.clone();
        self.metadata_write(move |directory| {
            let saved = store::policy_status(directory, authorization.as_ref())?;
            let proxy_running = coordinator.is_running();
            let applied_revision = if proxy_running {
                coordinator.reader.revision().ok()
            } else {
                None
            };
            Ok(views::Policy {
                node_id: saved.node_id,
                controller_node_id: saved.ownership.controller_node_id,
                controller_epoch: saved.ownership.epoch,
                saved_revision: saved.revision,
                applied_revision,
                durable_applied_revision: saved.applied_revision,
                proxy_running,
                user_count: saved.user_count,
                credential_count: saved.credential_count,
            })
        })
        .await
    }

    /// A burst of page reads can wait briefly for either blocking reader.
    /// Store mutations, including target observations, use the writer instead.
    pub(super) async fn read<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&Path) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let permit = self.readers.acquire().await?;
        self.read_with_permit(permit, operation)
            .await
            .map_err(|failure| failure.error)
    }

    /// Only callers already bounded by the controller's network permit or a
    /// single-flight collector can wait independently of page requests. Each
    /// read releases its worker before any subsequent network round trip.
    pub(super) async fn read_admitted<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&Path) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        self.read_admitted_staged(operation)
            .await
            .map_err(|failure| failure.error)
    }

    /// Keep admission and database errors distinct in collector diagnostics.
    pub(super) async fn read_admitted_staged<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&Path) -> io::Result<T> + Send + 'static,
    ) -> Result<T, ReadFailure> {
        let permit = self
            .readers
            .wait_for_worker()
            .await
            .map_err(|error| ReadFailure {
                stage: ReadStage::Admission,
                error,
            })?;
        self.read_with_permit(permit, operation).await
    }

    /// An admitted worker keeps its slot and process author even if the caller
    /// stops awaiting it. Queueing never transfers a permit to a detached task.
    async fn read_with_permit<T: Send + 'static>(
        self: &Arc<Self>,
        permit: OwnedSemaphorePermit,
        operation: impl FnOnce(&Path) -> io::Result<T> + Send + 'static,
    ) -> Result<T, ReadFailure> {
        let coordinator = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            operation(&coordinator.directory)
        })
        .await
        .map_err(|_| ReadFailure {
            stage: ReadStage::Worker,
            error: worker_unavailable(),
        })?
        .map_err(|error| ReadFailure {
            stage: ReadStage::Operation,
            error,
        })
    }

    /// Local and delegated edits share one writer. Only a verified peer can
    /// supply remote authority. Its administrator is recorded for attribution.
    pub(super) async fn change(
        self: &Arc<Self>,
        administrator: AdminId,
        peer: Option<store::RemoteAuthorization>,
        input: changes::Input,
    ) -> io::Result<Saved> {
        let writer = Writer {
            administrator,
            peer,
            target: admission::Assertion {
                node_id: input.expected_node_id,
                epoch: input.expected_epoch,
            },
        };
        let expected = input.expected_revision;
        let coordinator = self.clone();
        self.store_write(move |gate| match input.change {
            Edit::User(edit) => coordinator.apply_change(gate, &writer, expected, edit, |user| {
                Updated::Identity(user.into())
            }),
            Edit::Credential(edit) => {
                coordinator.apply_change(gate, &writer, expected, edit, |issued| {
                    Updated::Identity(issued.into())
                })
            }
            Edit::Routing(edit) => {
                coordinator.apply_change(gate, &writer, expected, edit, Updated::Routing)
            }
            Edit::UserPresets(edit) => {
                coordinator.apply_change(gate, &writer, expected, edit, Updated::UserPresets)
            }
            Edit::PoolPreset(edit) => {
                coordinator.apply_change(gate, &writer, expected, edit, Updated::PoolPreset)
            }
            Edit::Admission { accepting } => {
                // A resume depends on the actual listener lifecycle under the writer gate.
                let edit = admission::SetAdmission {
                    accepting,
                    can_resume: !accepting || coordinator.admission_runtime()?.1,
                };
                coordinator.apply_change(gate, &writer, expected, edit, |accepting| {
                    Updated::Admission { accepting }
                })
            }
            Edit::Endpoint(edit) => {
                // Listener metadata has its own revision and never publishes policy.
                let inventory = coordinator.endpoint_inventory()?;
                let revision =
                    store::endpoints::change(gate, &writer, expected, &inventory, &edit)?;
                Ok(Saved {
                    controller_epoch: writer.target.epoch,
                    revision,
                    applied: None,
                    result: Updated::Endpoint {
                        listener_id: edit.listener_id,
                    },
                })
            }
        })
        .await
    }

    fn apply_change<E: PolicyEdit>(
        &self,
        gate: &store::UpdateGuard,
        writer: &Writer,
        expected_revision: Revision,
        change: E,
        project: impl FnOnce(E::Output) -> Updated,
    ) -> io::Result<Saved> {
        let mut publication = Publication {
            reader: &self.reader,
            uncertain: true,
        };
        let store::Committed { policy, value } =
            store::apply_policy(gate, writer, expected_revision, change)
                .inspect_err(|error| publication.reject(error))?;
        let (revision, running) = self.publish(gate, policy)?;
        publication.uncertain = false;
        Ok(Saved {
            controller_epoch: writer.target.epoch,
            revision,
            applied: Some(running),
            result: project(value),
        })
    }

    /// Publish a committed candidate while the caller retains its writer,
    /// update gate and Publication guard through any subsequent receipt write.
    fn publish(
        &self,
        gate: &store::UpdateGuard,
        policy: crate::access::Policy,
    ) -> io::Result<(Revision, bool)> {
        let revision = policy.revision();
        self.reader
            .publish(policy)
            .map_err(|_| io::Error::other(Error::PublicationFailed))?;
        let running = self.running.load(Ordering::Acquire);
        if running {
            // The edit has already committed. A checkpoint failure must never
            // look like a retryable pre-commit conflict to a caller.
            store::record_applied(gate, revision)
                .map_err(|_| io::Error::other(Error::PublicationFailed))?;
        }
        Ok((revision, running))
    }

    /// An explicit local administrator may change the owner, not silently edit
    /// a remotely managed resource. This metadata write does not replace the
    /// proxy policy; an unknown owner result is returned without fencing it.
    pub(super) async fn set_owner(
        self: &Arc<Self>,
        administrator: AdminId,
        expected_epoch: Revision,
        controller: Option<NodeId>,
    ) -> io::Result<store::Ownership> {
        self.store_write(move |gate| {
            store::set_owner(gate, &administrator, expected_epoch, controller.as_ref())
        })
        .await
    }

    /// Install only the actual ready runtime, once. The synchronous runner keeps
    /// sole ownership of Runtime/author until final process cleanup.
    pub(in crate::manage) fn configure_runtime(&self, runtime: proxy::Lifecycle) -> io::Result<()> {
        if self.service().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "proxy runtime has a managed owner",
            ));
        }
        self.runtime.set(runtime).map_err(|_| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "proxy runtime already configured",
            )
        })
    }

    /// Read the service generation once. A managed service needs a running
    /// listener to resume. An API-only node may save admission for next startup.
    fn current_runtime(&self) -> io::Result<(Option<proxy::Lifecycle>, bool)> {
        match self.service() {
            Some(service) => {
                let view = service.snapshot()?;
                Ok((view.runtime, view.phase == proxy::service::Phase::Running))
            }
            None => Ok((self.runtime.get().cloned(), true)),
        }
    }

    fn admission_runtime(&self) -> io::Result<(Option<proxy::View>, bool)> {
        let (runtime, available) = self.current_runtime()?;
        let view = runtime
            .as_ref()
            .map(proxy::Lifecycle::snapshot)
            .transpose()?;
        let can_resume = available
            && view
                .as_ref()
                .is_none_or(|v| v.phase == proxy::Phase::Serving);
        Ok((view, can_resume))
    }

    /// Collect process facts without SQL or network work.
    pub(in crate::manage) fn runtime_observation(&self) -> io::Result<Option<proxy::View>> {
        self.admission_runtime().map(|(view, _)| view)
    }

    fn live_operations(&self, saved: &admission::Snapshot) -> Option<u64> {
        self.reader
            .admission()
            .ok()
            .filter(|live| {
                live.revision == saved.saved_revision && live.accepting == saved.accepting
            })
            .map(|live| live.active_operations)
    }

    /// Authorize, decrypt and audit one selected generation in the same transaction.
    pub(super) async fn credential_secret(
        self: &Arc<Self>,
        authority: admission::Authority,
        credential: CredentialId,
        input: views::SecretRequest,
    ) -> io::Result<views::CredentialSecret> {
        self.metadata_write(move |directory| {
            let target = admission::Assertion {
                node_id: input.expected_node_id,
                epoch: input.controller_epoch,
            };
            store::secrets::reveal(
                directory,
                &authority,
                &target,
                &input.user_id,
                &credential,
                input.verifier_revision,
            )
            .map(Into::into)
        })
        .await
    }

    /// Observe current non-secret facts, or only the exact retained request.
    /// Replaced runtime/operation identities are never silently rebound.
    pub(in crate::manage) async fn runtime_status(
        self: &Arc<Self>,
        authority: admission::Authority,
        exact: Option<(RuntimeId, DrainRequestId)>,
    ) -> io::Result<drain::Status> {
        let coordinator = self.clone();
        self.metadata_write(move |directory| {
            let saved = authority.snapshot(directory, None)?;
            let (view, can_resume) = coordinator.admission_runtime()?;
            let active = view
                .as_ref()
                .and_then(|_| coordinator.live_operations(&saved));
            // Deactivation can race the sample. Report the count during drain
            // but advertise live admission only if the listener still runs.
            let value =
                drain::Status::new(saved, view, active, coordinator.is_running(), can_resume);
            if let Some((runtime_id, request_id)) = exact
                && !value.matches(&runtime_id, &request_id)
            {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "proxy drain request not found in this runtime",
                ));
            }
            Ok(value)
        })
        .await
    }

    /// A remote administrator is attribution by the verified controller.
    /// Only the controller's TLS identity can authorize a delegated drain.
    pub(in crate::manage) async fn request_drain(
        self: &Arc<Self>,
        administrator: AdminId,
        peer: Option<store::RemoteAuthorization>,
        request: drain::Request,
    ) -> io::Result<drain::Status> {
        let authority = match peer {
            Some(peer) => admission::Authority::Remote(peer),
            None => admission::Authority::Local(administrator.clone()),
        };
        let coordinator = self.clone();
        self.store_write(move |gate| {
            let saved = authority.snapshot(
                gate.directory(),
                Some(&admission::Assertion {
                    node_id: request.expected_node_id.clone(),
                    epoch: request.expected_epoch,
                }),
            )?;
            let (runtime, _) = coordinator.current_runtime()?;
            let runtime = runtime.ok_or_else(|| drain::Error::Unavailable.error())?;
            let intent = proxy::DrainIntent {
                request,
                controller_node_id: saved.ownership.controller_node_id.clone(),
                administrator_id: administrator,
            };
            let active = coordinator.live_operations(&saved);
            let accepted = runtime.request(intent, |request| {
                if saved.saved_revision != request.expected_revision {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "proxy policy revision changed",
                    ));
                }
                if saved.accepting {
                    return Err(drain::Error::AdmissionNotPaused.error());
                }
                if !coordinator.is_running() || active.is_none() {
                    return Err(drain::Error::PolicyUnavailable.error());
                }
                Ok(())
            })?;
            // Existing operations keep their leases while the listeners drain.
            coordinator.deactivate();
            Ok(drain::Status::new(
                saved,
                Some(accepted),
                active,
                false,
                false,
            ))
        })
        .await
    }

    pub(in crate::manage) fn configure_service(
        &self,
        node_id: NodeId,
        control: proxy::service::Control,
    ) -> io::Result<()> {
        if self.runtime.get().is_some() || self.endpoint_inventory.get().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "startup-file proxy is already configured",
            ));
        }
        self.service.set((node_id, control)).map_err(|_| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "managed service is already configured",
            )
        })
    }

    pub(in crate::manage) fn service(&self) -> Option<&proxy::service::Control> {
        self.service.get().map(|(_, control)| control)
    }

    pub(in crate::manage) fn service_directory(&self) -> &Path {
        &self.directory
    }

    /// Share writer admission with socket configuration changes.
    pub(in crate::manage) async fn service_writer(
        self: &Arc<Self>,
    ) -> io::Result<OwnedSemaphorePermit> {
        self.writers.acquire().await
    }

    /// Caller owns the writer permit and directory-bound update guard,
    /// and has already observed actual bind readiness. On uncertain publication
    /// the Reader fails closed, as in ordinary startup activation.
    pub(in crate::manage) fn activate_locked(&self, gate: &store::UpdateGuard) -> io::Result<()> {
        self.author.ensure(gate.directory())?;
        let mut publication = Publication {
            reader: &self.reader,
            uncertain: true,
        };
        store::record_applied(gate, self.reader.revision()?)?;
        self.running.store(true, Ordering::Release);
        publication.uncertain = false;
        Ok(())
    }

    /// Persist a server-issued identity before executing a non-secret user edit.
    /// Cancellation leaves the owned worker and its writer/update guards alive;
    /// a reservation itself never changes admission or the runtime Reader.
    pub(in crate::manage) async fn reserve_user_operation(
        self: &Arc<Self>,
        caller: Caller,
        input: Input,
    ) -> io::Result<Operation> {
        self.store_write(move |gate| operations::reserve(gate, &caller, &input))
            .await
    }

    /// Execute an existing, bound operation at most once. Only the first saved
    /// outcome publishes its candidate; terminal replays never reapply a past
    /// policy. Publication failure leaves a queryable durable Saved record, not
    /// a fabricated rejection or a promise that a proxy runtime applied it.
    pub(in crate::manage) async fn execute_user_operation(
        self: &Arc<Self>,
        caller: Caller,
        id: OperationId,
        input: Input,
    ) -> io::Result<Operation> {
        let coordinator = self.clone();
        self.store_write(move |gate| {
            // An unwind or uncertain commit must fail closed even if the HTTP
            // future was dropped. Known metadata/pre-commit failures clear this
            // guard explicitly and do not invalidate the unchanged Reader.
            let mut publication = Publication {
                reader: &coordinator.reader,
                uncertain: true,
            };
            let executed = operations::execute(gate, &caller, &id, input);
            let outcome = match executed {
                Ok(outcome) => outcome,
                Err(error) => {
                    publication.uncertain = error.policy_uncertain();
                    return Err(error.into_error());
                }
            };
            let operation = match outcome {
                Outcome::Accepted { policy, operation } => {
                    coordinator.publish(gate, *policy)?;
                    operation
                }
                Outcome::Replayed(operation) | Outcome::Rejected(operation) => operation,
            };
            publication.uncertain = false;
            Ok(operation)
        })
        .await
    }

    /// Report admission, update-lock and store failures separately. The worker
    /// owns the permit through commit; cancellation cannot interrupt that work.
    pub(in crate::manage) async fn store_write_staged<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&store::UpdateGuard) -> io::Result<T> + Send + 'static,
    ) -> Result<T, TrafficWriteFailure> {
        let permit = self
            .writers
            .acquire()
            .await
            .map_err(|error| TrafficWriteFailure {
                stage: TrafficWriteStage::Admission,
                error,
            })?;
        let coordinator = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let gate = store::update_lock(&coordinator.directory).map_err(|error| {
                TrafficWriteFailure {
                    stage: TrafficWriteStage::UpdateGate,
                    error,
                }
            })?;
            operation(&gate).map_err(|error| TrafficWriteFailure {
                stage: TrafficWriteStage::Store,
                error,
            })
        })
        .await
        .map_err(|_| TrafficWriteFailure {
            stage: TrafficWriteStage::Worker,
            error: worker_unavailable(),
        })?
    }

    /// Inspect the external witness record under the caller's peer authority.
    pub(in crate::manage) async fn witness_inspect(
        self: &Arc<Self>,
        authorization: store::RemoteAuthorization,
        binding: BindingId,
    ) -> io::Result<Record> {
        self.read(move |dir| store::witness::remote_inspect(dir, &authorization, &binding))
            .await
    }

    /// Preserve peer/writer/CAS checks and receipt identity. Accepted work
    /// survives cancellation and returns after commit;
    /// failed/unknown replies must be reconciled, never retried as new writes.
    pub(in crate::manage) async fn witness_transition(
        self: &Arc<Self>,
        authorization: store::RemoteAuthorization,
        input: Transition,
        confirm: bool,
    ) -> io::Result<Record> {
        self.store_write(move |gate| {
            store::witness::transition(gate, &authorization, &input, confirm)
        })
        .await
    }
}

fn busy() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, "policy coordinator is busy")
}
fn worker_unavailable() -> io::Error {
    io::Error::other(Error::WorkerUnavailable)
}
