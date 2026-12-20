//! Cold listener-group control for the Web service settings. The native
//! owner authorizes, saves and applies each accepted configuration serially.
//!
//! A single native owner keeps forwarding runtimes outside async destruction.
//! Its timer-only Tokio driver waits for commands/readiness, never forwards
//! traffic. Reconfiguration uses the existing bind, authentication and drain
//! implementation; no per-connection lock or storage access is added.

use crate::manage::AdminId;
use std::{io, sync::Arc, sync::mpsc as sync_mpsc, time::Duration};

use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use super::{Certificates, Lifecycle, ListenerView, Prepared, Running, ShutdownResult};
use crate::{
    access::{Reader, Revision},
    manage::store::{self, proxy_service},
};

mod managed;
pub(in crate::manage) use managed::Managed;

const START_TIMEOUT: Duration = Duration::from_secs(15);
const OWNER_TIMEOUT: Duration = Duration::from_secs(24);

/// Current process-local state, not a saved configuration or an end-to-end
/// connectivity claim. Stopping continues to use the protocol-specific drain.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ProxyServicePhase)]
pub(in crate::manage) enum Phase {
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed,
}

/// One coherent cold observation. A historical planned-drain lifecycle may
/// remain after its workers stop; only `phase == Running` means live listeners.
/// Errors expose their class, not filesystem paths or TLS private material.
#[derive(Clone)]
pub(in crate::manage) struct View {
    /// Namespace belongs to this Control, not a database revision. The API must
    /// use its durable operation/configuration identity across process restarts.
    pub(in crate::manage) generation: u64,
    /// Last configuration actually reached by this owner, distinct from the
    /// desired SQL revision and access-policy publication revision.
    pub(in crate::manage) configuration_revision: Option<Revision>,
    pub(in crate::manage) phase: Phase,
    pub(in crate::manage) endpoints: Vec<ListenerView>,
    pub(in crate::manage) certificates: Certificates,
    pub(in crate::manage) runtime: Option<Lifecycle>,
    /// All previously retired worker pools are confirmed stopped. This is a
    /// replacement gate, not a claim that the current running pool has stopped.
    pub(in crate::manage) cleanup_confirmed: bool,
    pub(in crate::manage) failure: Option<io::ErrorKind>,
    #[cfg(test)]
    pub(in crate::manage) addresses: Vec<std::net::SocketAddr>,
}

impl Default for View {
    fn default() -> Self {
        Self {
            generation: 0,
            configuration_revision: None,
            phase: Phase::Stopped,
            endpoints: Vec::new(),
            certificates: Certificates::default(),
            runtime: None,
            cleanup_confirmed: true,
            failure: None,
            #[cfg(test)]
            addresses: Vec::new(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(in crate::manage) enum Error {
    #[error("proxy service operation queue is full")]
    Busy,
    #[error("proxy service is stopping")]
    Stopping,
    #[error("proxy service owner is unavailable")]
    Unavailable,
    #[error("previous proxy worker cleanup is unconfirmed")]
    CleanupUnconfirmed,
}

impl Error {
    fn io(self) -> io::Error {
        let kind = match self {
            Self::Busy => io::ErrorKind::WouldBlock,
            Self::Stopping | Self::Unavailable => io::ErrorKind::BrokenPipe,
            Self::CleanupUnconfirmed => io::ErrorKind::Other,
        };
        io::Error::new(kind, self)
    }
}

/// The original operation and the live observation can differ on a repeat.
pub(in crate::manage) struct Submission {
    pub(in crate::manage) operation: proxy_service::Receipt,
    pub(in crate::manage) runtime: View,
}

type Reply<T> = oneshot::Sender<io::Result<T>>;

struct Command {
    administrator: AdminId,
    request: proxy_service::Request,
    reply: Reply<Submission>,
}

/// Cloneable request surface only. The process owner, not these clones or an
/// HTTP waiter, determines when workers shut down and releases the author lease.
#[derive(Clone)]
pub(in crate::manage) struct Control {
    commands: mpsc::Sender<Command>,
    state: watch::Receiver<View>,
    stopping: CancellationToken,
}

impl Control {
    /// A closed worker is unavailable, never a stale successful running state.
    pub(in crate::manage) fn snapshot(&self) -> io::Result<View> {
        self.state
            .has_changed()
            .map_err(|_| Error::Unavailable.io())?;
        Ok(self.state.borrow().clone())
    }

    pub(in crate::manage) fn shutdown(&self) {
        self.stopping.cancel();
    }

    /// Failure of the owner, unlike a recoverable listener failure reported in
    /// its View, is fatal to supervision. No polling timer or SQL work is used.
    pub(in crate::manage) async fn monitor(&self, shutdown: CancellationToken) -> io::Result<()> {
        let mut state = self.state.clone();
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                changed = state.changed() => changed.map_err(|_| Error::Unavailable.io())?,
            }
        }
    }

    /// An admitted configuration belongs to the owner even if the HTTP
    /// request is cancelled. Recover a lost response by its original ID.
    pub(in crate::manage) async fn configure(
        &self,
        administrator: AdminId,
        request: proxy_service::Request,
    ) -> io::Result<Submission> {
        if self.stopping.is_cancelled() {
            return Err(Error::Stopping.io());
        }
        let (reply, receipt) = oneshot::channel();
        self.commands
            .try_send(Command {
                administrator,
                request,
                reply,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => Error::Busy.io(),
                mpsc::error::TrySendError::Closed(_) => Error::Unavailable.io(),
            })?;
        receipt.await.map_err(|_| Error::Unavailable.io())?
    }
}

/// Native owner retained outside the management executor. `Drop` requests stop
/// without blocking an async worker; normal process cleanup must call `finish`
/// and use its `runtime_stopped` fact before finalizing traffic restoration.
pub(in crate::manage) struct Service {
    control: Control,
    start: Option<oneshot::Sender<Reply<()>>>,
    completed: sync_mpsc::Receiver<ShutdownResult>,
}

impl Service {
    pub(in crate::manage) fn managed(
        managed: Managed,
        author: Arc<store::Guard>,
    ) -> io::Result<Self> {
        let (commands, receiver) = mpsc::channel(1);
        let (state, observation) = watch::channel(View::default());
        let stopping = CancellationToken::new();
        let (start, startup) = oneshot::channel();
        let (completed, completion) = sync_mpsc::sync_channel(1);
        let control = Control {
            commands,
            state: observation,
            stopping: stopping.clone(),
        };
        let worker = Worker {
            state,
            stopping,
            access: managed.policy.reader(),
            author,
            running: None,
        };
        std::thread::Builder::new()
            .name("vproxy-proxy-service".into())
            .spawn(move || {
                // Completion follows worker teardown, including the author lease.
                let result = worker.run(managed, receiver, startup);
                let _ = completed.send(result);
            })?;
        Ok(Self {
            control,
            start: Some(start),
            completed: completion,
        })
    }

    pub(in crate::manage) fn control(&self) -> Control {
        self.control.clone()
    }

    /// Start reconciliation only after all management and ACME listeners
    /// have been assembled. A failed bind remains observable through the API.
    pub(in crate::manage) async fn ready(&mut self) -> io::Result<()> {
        let start = self.start.take().ok_or_else(|| Error::Unavailable.io())?;
        let (reply, ready) = oneshot::channel();
        start.send(reply).map_err(|_| Error::Unavailable.io())?;
        ready.await.map_err(|_| Error::Unavailable.io())?
    }

    /// Outside async execution, cancel the actor and wait for its actual reaper.
    /// A timeout leaves ownership with that worker, never authorizes replacement.
    pub(in crate::manage) fn finish(mut self) -> ShutdownResult {
        self.control.shutdown();
        // Startup can fail before ready(). Release an unstarted worker, too.
        drop(self.start.take());
        self.completed
            .recv_timeout(OWNER_TIMEOUT)
            .unwrap_or_else(|error| ShutdownResult {
                result: Err(match error {
                    sync_mpsc::RecvTimeoutError::Timeout => {
                        io::Error::new(io::ErrorKind::TimedOut, "proxy service cleanup timed out")
                    }
                    sync_mpsc::RecvTimeoutError::Disconnected => Error::Unavailable.io(),
                }),
                runtime_stopped: false,
            })
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.control.stopping.cancel();
    }
}

struct Worker {
    state: watch::Sender<View>,
    stopping: CancellationToken,
    access: Reader,
    author: Arc<store::Guard>,
    running: Option<Running>,
}

enum Event {
    Command(Option<Command>),
    Finished(Lifecycle, io::Result<()>),
    Stop,
}

impl Worker {
    fn run(
        mut self,
        managed: Managed,
        commands: mpsc::Receiver<Command>,
        startup: oneshot::Receiver<Reply<()>>,
    ) -> ShutdownResult {
        let Ok(ready) = startup.blocking_recv() else {
            return ShutdownResult {
                result: Ok(()),
                runtime_stopped: true,
            };
        };
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(2)
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => {
                let kind = error.kind();
                let _ = ready.send(Err(error));
                return ShutdownResult {
                    result: Err(io::Error::new(kind, "proxy service driver unavailable")),
                    runtime_stopped: true,
                };
            }
        };
        let restored = managed.restore(&mut self, &runtime);
        let started = restored.is_ok();
        if ready.send(restored).is_ok() && started {
            self.serve(&managed, &runtime, commands);
        }
        managed.policy.deactivate();
        self.shutdown()
    }

    fn serve(
        &mut self,
        managed: &Managed,
        runtime: &tokio::runtime::Runtime,
        mut commands: mpsc::Receiver<Command>,
    ) {
        loop {
            let event = runtime.block_on(async {
                let finished = async {
                    let running = self.running.as_mut()?;
                    let result = running.finished().await;
                    Some(Event::Finished(running.lifecycle(), result))
                };
                tokio::select! {
                    biased;
                    _ = self.stopping.cancelled() => Event::Stop,
                    Some(event) = finished => event,
                    command = commands.recv() => Event::Command(command),
                }
            });
            match event {
                Event::Stop | Event::Command(None) => break,
                Event::Command(Some(command)) => {
                    let result =
                        managed.configure(self, runtime, command.administrator, command.request);
                    let _ = command.reply.send(result);
                }
                Event::Finished(lifecycle, result) => {
                    managed.policy.deactivate();
                    let completion = lifecycle.complete(&result);
                    let planned = matches!(completion, Ok(true));
                    let failure = completion
                        .err()
                        .or(result.err())
                        .map(|error| error.kind())
                        .or_else(|| (!planned).then_some(io::ErrorKind::UnexpectedEof));
                    let cleanup = self.reap(planned);
                    self.state.send_modify(|view| {
                        // Cleanup uncertainty takes precedence over a driver
                        // error: replacement must not hide potentially live OS
                        // workers merely because completion already failed.
                        view.failure = cleanup.as_ref().err().map(io::Error::kind).or(failure);
                        view.phase = if planned && view.failure.is_none() && view.cleanup_confirmed
                        {
                            Phase::Stopped
                        } else {
                            Phase::Failed
                        };
                    });
                }
            }
        }
    }

    fn shutdown(&mut self) -> ShutdownResult {
        let result = self.reap(false);
        let runtime_stopped = self.state.borrow().cleanup_confirmed;
        let result = result.and_then(|()| {
            if runtime_stopped {
                Ok(())
            } else {
                Err(Error::CleanupUnconfirmed.io())
            }
        });
        self.state.send_modify(|view| {
            view.phase = if result.is_ok() {
                Phase::Stopped
            } else {
                Phase::Failed
            };
            view.failure = result.as_ref().err().map(io::Error::kind);
        });
        ShutdownResult {
            result,
            runtime_stopped,
        }
    }

    fn reap(&mut self, retain_receipt: bool) -> io::Result<()> {
        let Some(running) = self.running.take() else {
            return Ok(());
        };
        self.state.send_modify(|view| view.phase = Phase::Stopping);
        let cleanup = running.finish();
        self.state.send_modify(|view| {
            view.cleanup_confirmed &= cleanup.runtime_stopped;
            if cleanup.runtime_stopped {
                view.certificates = Certificates::default();
            }
            if !retain_receipt {
                view.runtime = None;
                view.configuration_revision = None;
            }
            #[cfg(test)]
            {
                view.addresses.clear();
            }
        });
        cleanup.result.and_then(|()| {
            if cleanup.runtime_stopped {
                Ok(())
            } else {
                Err(Error::CleanupUnconfirmed.io())
            }
        })
    }

    fn apply(
        &mut self,
        runtime: &tokio::runtime::Runtime,
        prepared: Option<Prepared>,
    ) -> io::Result<()> {
        if self.stopping.is_cancelled() {
            return Err(Error::Stopping.io());
        }
        let generation = {
            let current = self.state.borrow();
            if !current.cleanup_confirmed {
                return Err(Error::CleanupUnconfirmed.io());
            }
            current
                .generation
                .checked_add(1)
                .ok_or_else(|| io::Error::other("proxy service generation exhausted"))?
        };
        self.state.send_modify(|view| {
            view.generation = generation;
            view.failure = None;
            view.configuration_revision = None;
        });
        self.reap(false)?;
        // Stop may have arrived during the native bounded drain above. Do not
        // create another pool merely to cancel its readiness immediately.
        if self.stopping.is_cancelled() {
            return Err(Error::Stopping.io());
        }
        let Some(prepared) = prepared else {
            return Ok(());
        };
        self.state.send_modify(|view| {
            view.phase = Phase::Starting;
            view.endpoints = prepared.endpoints().to_vec();
            view.certificates = prepared.certificate_handle();
            view.runtime = None;
        });
        let started = super::start(prepared, self.access.clone(), self.author.clone())?;
        let running = self.running.insert(started);
        runtime.block_on(async {
            tokio::select! {
                biased;
                _ = self.stopping.cancelled() => Err(Error::Stopping.io()),
                ready = tokio::time::timeout(START_TIMEOUT, running.ready()) => ready
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy service startup timed out"))?,
            }
        })
    }

    /// Publish live state and its revision together, after activation succeeds.
    fn publish(&self, revision: Revision, listeners: &[ListenerView]) {
        self.state.send_modify(|view| {
            view.configuration_revision = Some(revision);
            view.endpoints = listeners.to_vec();
            view.runtime = self.running.as_ref().map(Running::lifecycle);
            view.phase = if self.running.is_some() {
                Phase::Running
            } else {
                Phase::Stopped
            };
            #[cfg(test)]
            if let Some(running) = &self.running {
                view.addresses = running.addresses.clone();
            }
        });
    }
}
