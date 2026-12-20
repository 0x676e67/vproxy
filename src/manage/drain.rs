//! Process-local maintenance facts. A new process/runtime has a new namespace;
//! old requests remain unknown rather than being replayed on replacement work.

use crate::access::{Revision, revision::Counter};
use crate::manage::{DrainRequestId, NodeId, RuntimeId};
use std::{fmt, io};

use serde::{Deserialize, Serialize};

use super::{proxy, store};

/// A drain is separate from a saved pause. These assertions bind the explicit
/// action to one runtime and its current paused policy, never a replacement.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProxyRuntimeDrainRequest)]
pub(super) struct Request {
    pub(super) expected_node_id: NodeId,
    pub(super) expected_epoch: Revision,
    pub(super) expected_revision: Revision,
    pub(super) runtime_id: RuntimeId,
    pub(super) request_id: DrainRequestId,
}

/// One runtime observation. A count is approximate admission ownership only;
/// even zero cannot establish that HTTP/TLS/QUIC buffers have reached a peer.
#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProxyRuntimeState)]
pub(super) struct Runtime {
    pub(super) runtime_id: RuntimeId,
    pub(super) phase: proxy::Phase,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    pub(super) request: Option<Request>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    pub(super) active_operations: Option<Counter>,
}

/// Current ownership and saved pause, independent of the optional actual
/// runtime. A management-only node has no forwarding runtime to quiesce.
#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProxyRuntimeStatus)]
pub(super) struct Status {
    pub(super) node_id: NodeId,
    pub(super) ownership: store::Ownership,
    pub(super) saved_revision: Revision,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    pub(super) durable_applied_revision: Option<Revision>,
    pub(super) running: bool,
    pub(super) saved_accepting: bool,
    pub(super) can_resume: bool,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    pub(super) runtime: Option<Runtime>,
}

impl Status {
    pub(super) fn new(
        saved: store::admission::Snapshot,
        view: Option<proxy::View>,
        active: Option<u64>,
        running: bool,
        can_resume: bool,
    ) -> Self {
        let runtime = view.map(|view| Runtime {
            runtime_id: view.runtime_id,
            phase: view.phase,
            request: view.intent.map(|intent| intent.request),
            active_operations: active.map(Counter),
        });
        Self {
            node_id: saved.node_id,
            ownership: saved.ownership,
            saved_revision: saved.saved_revision,
            durable_applied_revision: saved.durable_applied_revision,
            running,
            saved_accepting: saved.accepting,
            can_resume: !saved.accepting && can_resume,
            runtime,
        }
    }

    pub(super) fn matches(&self, runtime_id: &RuntimeId, request_id: &DrainRequestId) -> bool {
        self.runtime.as_ref().is_some_and(|runtime| {
            runtime.runtime_id == *runtime_id
                && runtime
                    .request
                    .as_ref()
                    .is_some_and(|request| request.request_id == *request_id)
        })
    }

    /// Validate node and namespace binding before a verified remote response is
    /// used. This is structural validation, never transport authentication.
    pub(super) fn validate(&self, expected: &NodeId) -> io::Result<()> {
        use proxy::Phase;
        if self.node_id != *expected
            || self
                .durable_applied_revision
                .is_some_and(|revision| revision > self.saved_revision)
            || self.can_resume && self.saved_accepting
            || self.ownership.controller_node_id.as_ref() == Some(expected)
        {
            return Err(invalid_status());
        }
        if let Some(runtime) = &self.runtime {
            if runtime.phase != Phase::Serving && (self.saved_accepting || self.can_resume) {
                return Err(invalid_status());
            }
            match (&runtime.phase, &runtime.request) {
                (Phase::Serving, None) => {}
                (Phase::Serving, Some(_)) | (_, None) => return Err(invalid_status()),
                (_, Some(request)) => {
                    if request.expected_node_id != *expected
                        || request.runtime_id != runtime.runtime_id
                        || request.expected_epoch > self.ownership.epoch
                        || request.expected_revision > self.saved_revision
                    {
                        return Err(invalid_status());
                    }
                }
            }
        }
        Ok(())
    }
}

/// Known refusals occur before any runtime transition or durable policy write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Error {
    Unavailable,
    AdmissionNotPaused,
    PolicyUnavailable,
    RestartRequired,
}

impl Error {
    pub(super) const fn code(self) -> &'static str {
        match self {
            Self::Unavailable => "proxy_runtime_unavailable",
            Self::AdmissionNotPaused => "proxy_admission_not_paused",
            Self::PolicyUnavailable => "proxy_policy_unavailable",
            Self::RestartRequired => "proxy_restart_required",
        }
    }

    pub(super) fn error(self) -> io::Error {
        io::Error::new(io::ErrorKind::AlreadyExists, self)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}
impl std::error::Error for Error {}

fn invalid_status() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid proxy runtime observation",
    )
}
