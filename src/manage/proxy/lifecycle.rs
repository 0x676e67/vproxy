//! Process-local listener control. Durable admission and authorisation remain
//! the coordinator's responsibility; this handle never owns a worker runtime.

use crate::manage::{AdminId, NodeId, RuntimeId};
use std::{
    fmt, io,
    sync::{Arc, Mutex, MutexGuard},
};

use crate::{manage::drain, server::Handle};

/// One explicit request bound to the current node, owner epoch and paused
/// policy revision. A process restart creates a different runtime namespace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::manage) struct DrainIntent {
    pub(in crate::manage) request: drain::Request,
    /// Attribution is part of exact duplicate detection. The controller ID
    /// comes from the ownership record in the authorized snapshot.
    pub(in crate::manage) controller_node_id: Option<NodeId>,
    pub(in crate::manage) administrator_id: AdminId,
}

/// Driver completion is distinct from destruction of its retained worker pool.
/// `Drained` confirms listener tasks finished, never `runtime_stopped`.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = ProxyRuntimePhase)]
pub(in crate::manage) enum Phase {
    Serving,
    Draining,
    Drained,
    Interrupted,
    Failed,
}

/// Non-secret runtime facts. API projections must validate their own wire
/// contract rather than serialise this internal state directly.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::manage) struct View {
    pub(in crate::manage) runtime_id: RuntimeId,
    pub(in crate::manage) phase: Phase,
    pub(in crate::manage) intent: Option<DrainIntent>,
    /// The actual shared Handle has entered bounded process stop. A drain's
    /// retained phase/identity is unchanged; this is not a wire status field.
    pub(in crate::manage) stopping: bool,
}

/// Definitive process-local refusals; no filesystem or original driver message
/// is embedded in the error returned through an API boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::manage) enum Error {
    RuntimeChanged,
    AlreadyDraining,
    Stopping,
}

impl Error {
    fn error(self) -> io::Error {
        io::Error::new(io::ErrorKind::AlreadyExists, self)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::RuntimeChanged => "proxy runtime changed",
            Self::AlreadyDraining => "proxy runtime already draining",
            Self::Stopping => "proxy runtime stopping",
        })
    }
}

impl std::error::Error for Error {}

struct State {
    phase: Phase,
    intent: Option<DrainIntent>,
}

struct Shared {
    runtime_id: RuntimeId,
    handle: Handle,
    state: Mutex<State>,
}

/// Small cloneable control surface for one actual `Running`. It cannot start a
/// replacement runtime, change durable admission or release the author lease.
#[derive(Clone)]
pub(in crate::manage) struct Lifecycle(Arc<Shared>);

/// Entropy is obtained before worker construction. The private payload cannot
/// be forged by a caller or fail after attaching the real runtime handle.
pub(super) struct Identity(RuntimeId);

impl Identity {
    pub(super) fn attach(self, handle: Handle) -> Lifecycle {
        Lifecycle(Arc::new(Shared {
            runtime_id: self.0,
            handle,
            state: Mutex::new(State {
                phase: Phase::Serving,
                intent: None,
            }),
        }))
    }
}

impl Lifecycle {
    /// Allocate one unpredictable, canonical runtime identifier. Entropy failure
    /// must happen before constructing workers; attachment is then infallible.
    pub(super) fn prepare() -> io::Result<Identity> {
        RuntimeId::random().map(Identity)
    }

    fn state(&self) -> io::Result<MutexGuard<'_, State>> {
        self.0
            .state
            .lock()
            .map_err(|_| io::Error::other("proxy runtime state unavailable"))
    }

    fn view(&self, state: &State) -> View {
        View {
            runtime_id: self.0.runtime_id.clone(),
            phase: state.phase,
            intent: state.intent.clone(),
            stopping: self.0.handle.is_stopping(),
        }
    }

    /// Return a coherent cold-path observation. A poisoned state is unknown,
    /// never a synthetic serving/drained result.
    pub(in crate::manage) fn snapshot(&self) -> io::Result<View> {
        let state = self.state()?;
        Ok(self.view(&state))
    }

    /// An exact duplicate returns the retained observation. Only a new drain
    /// needs the current pause and publication checks. The check must not block.
    pub(in crate::manage) fn request(
        &self,
        intent: DrainIntent,
        check_pause: impl FnOnce(&drain::Request) -> io::Result<()>,
    ) -> io::Result<View> {
        let mut state = self.state()?;
        if intent.request.runtime_id != self.0.runtime_id {
            return Err(Error::RuntimeChanged.error());
        }
        if self.0.handle.is_stopping() {
            return Err(Error::Stopping.error());
        }
        if let Some(original) = &state.intent {
            return if original == &intent {
                Ok(self.view(&state))
            } else {
                Err(Error::AlreadyDraining.error())
            };
        }
        check_pause(&intent.request)?;
        // The retained watch transition is atomic with respect to process stop.
        // Hold the state lock until the intent is installed so completion cannot
        // observe the quiesce without its corresponding request identity.
        if !self.0.handle.request_quiesce() {
            return Err(if self.0.handle.is_quiescing() {
                Error::AlreadyDraining
            } else {
                Error::Stopping
            }
            .error());
        }
        state.intent = Some(intent);
        state.phase = Phase::Draining;
        Ok(self.view(&state))
    }

    /// Record the single consumed listener result. Only an explicitly requested
    /// drain lets management remain online. Repeated calls cannot clear an
    /// earlier interruption/failure by supplying a later successful result.
    pub(in crate::manage) fn complete(&self, result: &io::Result<()>) -> io::Result<bool> {
        let mut state = self.state()?;
        if state.intent.is_none() {
            return Ok(false);
        }
        if state.phase == Phase::Draining {
            state.phase = match result {
                Ok(()) => Phase::Drained,
                Err(error) if error.kind() == io::ErrorKind::TimedOut => Phase::Interrupted,
                Err(_) => Phase::Failed,
            };
        }
        Ok(true)
    }
}
