//! Native orchestration for persisted Web service intents. The worker that
//! actually owns Running also owns configuration application and its receipt;
//! neither a detached HTTP task nor a timer can start a second listener group.

use std::{io, sync::Arc};

use tokio::runtime::Runtime;

use super::{Certificates, Phase, Submission, Worker};
use crate::manage::{
    AdminId, NodeId,
    policy::Coordinator,
    proxy::{Protocol, settings},
    store::{
        self,
        admission::Assertion,
        proxy_service::{self, Acceptance, Outcome, Request, State},
    },
    traffic,
};

/// Already-owned node choices, not request-supplied paths or TLS credentials.
/// The fixed protected TCP ports prevent proxy listeners from claiming the
/// management/node/challenge listeners through socket reuse.
pub(in crate::manage) struct Managed {
    pub(super) policy: Arc<Coordinator>,
    traffic: traffic::Handle,
    tls: settings::Tls,
    profile: crate::ebpf::Config,
    protected_tcp_ports: Vec<u16>,
    node_id: NodeId,
    #[cfg(test)]
    pub(in crate::manage) ephemeral: bool,
}

impl Managed {
    pub(in crate::manage) fn new(
        policy: Arc<Coordinator>,
        traffic: traffic::Handle,
        tls: settings::Tls,
        profile: crate::ebpf::Config,
        node_id: NodeId,
        protected_tcp_ports: Vec<u16>,
    ) -> Self {
        Self {
            policy,
            traffic,
            tls,
            profile,
            node_id,
            protected_tcp_ports,
            #[cfg(test)]
            ephemeral: false,
        }
    }

    fn check_ports(&self, configuration: &settings::Configuration) -> io::Result<()> {
        if configuration.listeners.iter().any(|listener| {
            listener.protocol != Protocol::Masque
                && self.protected_tcp_ports.contains(&listener.bind.port())
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "proxy TCP port is reserved for node management",
            ));
        }
        Ok(())
    }

    /// Keep both gates until the operation finishes. SQL transactions never
    /// span socket work, and starting the traffic meter takes its own writer.
    fn write<T>(
        &self,
        runtime: &Runtime,
        operation: impl FnOnce(&store::UpdateGuard) -> io::Result<T>,
    ) -> io::Result<T> {
        let _permit = runtime.block_on(self.policy.service_writer())?;
        let directory = self.policy.service_directory();
        let gate = store::update_lock(directory)?;
        operation(&gate)
    }

    pub(super) fn restore(&self, worker: &mut Worker, runtime: &Runtime) -> io::Result<()> {
        let saved = self.write(runtime, proxy_service::restore)?;
        self.apply(worker, runtime, &saved, None);
        Ok(())
    }

    pub(super) fn configure(
        &self,
        worker: &mut Worker,
        runtime: &Runtime,
        administrator: AdminId,
        request: Request,
    ) -> io::Result<Submission> {
        self.check_ports(request.configuration())?;
        // Disabling a listener still works if its certificate has expired.
        if request.enabled()
            && request.configuration().listeners.iter().any(|listener| {
                matches!(
                    listener.protocol,
                    Protocol::Https | Protocol::Masque | Protocol::Auto
                )
            })
        {
            self.tls.identity()?;
        }
        let acceptance = self.write(runtime, |gate| {
            proxy_service::accept(gate, administrator, request)
        })?;
        let operation = match acceptance {
            Acceptance::Existing(original) => original,
            Acceptance::Apply { receipt, assertion } => {
                let outcome = self.apply(
                    worker,
                    runtime,
                    &receipt.state,
                    Some((&receipt.administrator_id, &assertion)),
                );
                self.write(runtime, |gate| {
                    proxy_service::finish(gate, receipt, &assertion, outcome)
                })?
            }
        };
        Ok(Submission {
            operation,
            runtime: worker.state.borrow().clone(),
        })
    }

    /// Binding can fail after a durable save. Preserve the management listener
    /// and expose that failure separately from the desired configuration.
    fn apply(
        &self,
        worker: &mut Worker,
        runtime: &Runtime,
        saved: &State,
        actor: Option<(&AdminId, &Assertion)>,
    ) -> Outcome {
        match self.transition(worker, runtime, saved, actor) {
            Ok(()) => Outcome::Applied,
            Err(error) => {
                worker.state.send_modify(|view| {
                    if worker.running.is_none() {
                        view.phase = Phase::Failed;
                    }
                    view.failure = Some(error.kind());
                });
                tracing::warn!(kind=?error.kind(), "managed service did not reach desired state");
                Outcome::Failed
            }
        }
    }

    fn transition(
        &self,
        worker: &mut Worker,
        runtime: &Runtime,
        saved: &State,
        actor: Option<(&AdminId, &Assertion)>,
    ) -> io::Result<()> {
        if saved.enabled && self.traffic.observation()?.active_run.is_none() {
            runtime.block_on(self.traffic.begin())?;
        }
        self.write(runtime, |gate| {
            if let Some((administrator, assertion)) = actor {
                proxy_service::verify_activation(
                    gate.directory(),
                    administrator,
                    assertion,
                    saved,
                )?;
            } else if let Some(configuration) = &saved.configuration {
                // Management ports can change between process starts.
                self.check_ports(configuration)?;
            }
            let listeners = saved
                .configuration
                .as_ref()
                .map_or(&[][..], |c| c.listeners.as_slice());
            let inventory = store::endpoints::Inventory::from_views(&self.node_id, listeners)?;
            store::endpoints::configure(gate, &inventory)?;
            self.policy.deactivate();
            if let Err(error) = self.replace(worker, runtime, saved, gate) {
                let cleanup = worker.reap(false);
                worker.state.send_modify(|view| {
                    view.endpoints = listeners.to_vec();
                    view.certificates = Certificates::default();
                });
                return Err(cleanup.err().unwrap_or(error));
            }
            worker.publish(saved.revision, listeners);
            Ok(())
        })
    }

    fn replace(
        &self,
        worker: &mut Worker,
        runtime: &Runtime,
        saved: &State,
        gate: &store::UpdateGuard,
    ) -> io::Result<()> {
        let prepared = if saved.enabled {
            let configuration = saved.configuration.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "enabled service has no configuration",
                )
            })?;
            Some(configuration.prepare(&self.tls, self.profile.clone())?)
        } else {
            None
        };
        #[cfg(test)]
        let prepared = prepared.map(|prepared| {
            if self.ephemeral {
                crate::manage::proxy::tests::ephemeral(prepared)
            } else {
                prepared
            }
        });
        worker.apply(runtime, prepared)?;
        if saved.enabled {
            self.policy.activate_locked(gate)?;
        }
        Ok(())
    }
}
