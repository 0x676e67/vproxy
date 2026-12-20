//! Shared bounded pulls of configured nodes' totals and optional own alerts.
//! The controller owns TLS authorization and shared network admission.

use super::{
    controller,
    node::control,
    observations,
    policy::Coordinator,
    store::{PageRequest, remote_traffic::Failure, targets},
};
use crate::manage::NodeId;
use futures_util::{StreamExt as _, stream};
use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

/// At most 128 candidate IDs and two active pulls. Slow/unavailable nodes delay
/// freshness, not the proxy runtime; an in-progress cycle never queues another.
pub(super) struct Runner {
    policy: Arc<Coordinator>,
    controller: Arc<controller::Service>,
    observations: Option<observations::Handle>,
}
impl Runner {
    pub(super) fn new(
        policy: Arc<Coordinator>,
        controller: Arc<controller::Service>,
        observations: Option<observations::Handle>,
    ) -> Self {
        Self {
            policy,
            controller,
            observations,
        }
    }

    /// Drop outstanding network reads on shutdown. A blocking import already
    /// admitted to the writer keeps its gate and directory author through commit.
    pub(super) async fn run(self, shutdown: CancellationToken) -> io::Result<()> {
        let _ = shutdown.run_until_cancelled(async {
            loop {
                match candidates(&self.policy).await {
                    Ok(targets) => self.collect(targets).await,
                    Err(error) => tracing::warn!(kind=?error.kind(), "remote observation target scan delayed"),
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }).await;
        Ok(())
    }

    async fn collect(&self, targets: Vec<targets::Target>) {
        if let Some(observations) = &self.observations
            && let Err(error) = observations.reconcile(&targets)
        {
            tracing::warn!(kind=?error.kind(), "remote operations directory reconciliation delayed");
        }
        // Two peers can make progress at once. A peer's two reads stay sequential.
        stream::iter(targets)
            .for_each_concurrent(2, |target| async move {
                if let Err(error) = self.import_traffic(target.peer_id.clone()).await
                    && error.kind() != io::ErrorKind::WouldBlock
                {
                    let failure = classify(&error);
                    let peer = target.peer_id.clone();
                    let revision = target.revision;
                    let _ = self
                        .policy
                        .store_write(move |gate| {
                            super::store::remote_traffic::failed(gate, &peer, revision, failure)
                        })
                        .await;
                }
                if let Some(observations) = &self.observations {
                    self.pull_observations(observations, target).await;
                }
            })
            .await;
    }

    async fn import_traffic(&self, peer: NodeId) -> io::Result<()> {
        let (revision, value) = self
            .controller
            .remote_with_revision(peer, control::Query::traffic_snapshot())
            .await?;
        self.policy
            .store_write(move |gate| {
                super::store::remote_traffic::import(
                    gate,
                    &value.authorization,
                    revision,
                    value.value,
                    super::traffic::now(),
                )
            })
            .await
    }

    async fn pull_observations(
        &self,
        observations: &observations::Handle,
        target: targets::Target,
    ) {
        let started = Instant::now();
        let result = self
            .controller
            .remote_with_revision(
                target.peer_id.clone(),
                control::Query::operations_snapshot(),
            )
            .await
            .and_then(|(target_revision, value)| {
                observations.accept(
                    observations::Proof {
                        target_revision,
                        authorization: value.authorization,
                    },
                    value.value,
                    started,
                )
            });
        // A busy local admission slot says nothing about the remote peer.
        if let Err(error) = result
            && error.kind() != io::ErrorKind::WouldBlock
            && let Err(error) = observations.failed(
                &target.peer_id,
                target.revision,
                observation_failure(&error),
            )
        {
            tracing::warn!(kind=?error.kind(), "remote operations cache update delayed");
        }
    }
}

fn observation_failure(error: &io::Error) -> observations::Failure {
    if error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<control::RemoteError>())
        .is_some_and(|remote| remote.code == "operations_alerts_capacity")
    {
        return observations::Failure::Capacity;
    }
    match classify(error) {
        Failure::Unsupported => observations::Failure::Unsupported,
        Failure::NotAuthorized => observations::Failure::NotAuthorized,
        // A malformed reply cannot revive an older accepted alerts payload.
        Failure::Continuity | Failure::Unavailable => observations::Failure::Unavailable,
    }
}

async fn candidates(policy: &Arc<Coordinator>) -> io::Result<Vec<targets::Target>> {
    policy
        .read(|directory| {
            let all = PageRequest {
                after: None,
                limit: targets::MAX_TARGETS,
            };
            let mut page = targets::list(directory, all, false, "")?;
            if page.next_cursor.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "remote traffic target capacity exceeded",
                ));
            }
            page.items
                .retain(|target| target.state.is_active() && !target.rollback_detected);
            Ok(page.items)
        })
        .await
}

pub(super) fn classify(error: &io::Error) -> Failure {
    if error
        .get_ref()
        .is_some_and(|source| source.is::<control::TransportError>())
    {
        return Failure::Unavailable;
    }
    if let Some(remote) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<control::RemoteError>())
    {
        return match remote.code {
            "node_protocol_unsupported" => Failure::Unsupported,
            "peer_not_authorized" | "peer_authorization_changed" | "policy_denied" => {
                Failure::NotAuthorized
            }
            _ => Failure::Unavailable,
        };
    }
    match error.kind() {
        io::ErrorKind::Unsupported => Failure::Unsupported,
        io::ErrorKind::PermissionDenied => Failure::NotAuthorized,
        io::ErrorKind::InvalidData => Failure::Continuity,
        _ => Failure::Unavailable,
    }
}
