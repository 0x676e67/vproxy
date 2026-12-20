//! One bounded exchange with a registered node. The target owns its data.
//! No controller worker persists, retries or replays management writes.

use crate::access::{CredentialId, Revision};
use crate::manage::{AdminId, NodeId};
use rustls::ClientConfig;
use std::{io, sync::Arc};
use tokio::sync::Semaphore;

use super::{
    changes::{Input, Saved},
    drain,
    node::control::{self, OutcomeUnknown, Query, Rpc},
    policy::Coordinator,
    store::targets::{self, Position, Target},
};

pub(super) struct Service {
    policy: Arc<Coordinator>,
    tls: Arc<ClientConfig>,
    node_id: NodeId,
    network: Semaphore,
    writes: Semaphore,
}

impl Service {
    pub(super) fn new(
        policy: Arc<Coordinator>,
        tls: Arc<ClientConfig>,
        node_id: NodeId,
    ) -> Arc<Self> {
        Arc::new(Self {
            policy,
            tls,
            node_id,
            network: Semaphore::new(4),
            writes: Semaphore::new(2),
        })
    }

    /// Only predefined queries can use a target without a selected registration
    /// revision. A query carries the decoder for exactly its response type.
    pub(super) async fn remote<T>(&self, peer: NodeId, query: Query<T>) -> io::Result<T> {
        self.remote_with_revision(peer, query)
            .await
            .map(|(_, reply)| reply)
    }

    /// Return the registration used for the request and rechecked before
    /// releasing the reply. A later catalog read may already see another origin.
    pub(super) async fn remote_with_revision<T>(
        &self,
        peer: NodeId,
        query: Query<T>,
    ) -> io::Result<(Revision, T)> {
        self.exchange(peer, query.into_rpc(), None).await
    }

    pub(super) async fn change(
        &self,
        administrator: AdminId,
        target_revision: Revision,
        input: Input,
    ) -> io::Result<Saved> {
        let peer = input.expected_node_id.clone();
        let command = Rpc::change(administrator.clone(), input)?;
        self.exchange(peer, command, Some((administrator, target_revision)))
            .await
            .map(|(_, saved)| saved)
    }

    pub(super) async fn credential_secret(
        &self,
        administrator: AdminId,
        target_revision: Revision,
        credential: CredentialId,
        input: super::views::SecretRequest,
    ) -> io::Result<super::views::CredentialSecret> {
        let peer = input.expected_node_id.clone();
        self.exchange(
            peer,
            Rpc::credential_secret(credential, input)?,
            Some((administrator, target_revision)),
        )
        .await
        .map(|(_, secret)| secret.credential)
    }

    /// Complete an admitted drain even if the browser leaves. Its original
    /// runtime and request ID can then be inspected with a GET.
    pub(super) async fn drain_runtime(
        self: &Arc<Self>,
        administrator: AdminId,
        target_revision: Revision,
        request: drain::Request,
    ) -> io::Result<drain::Status> {
        let peer = request.expected_node_id.clone();
        let service = self.clone();
        tokio::spawn(async move {
            let command = Rpc::drain(administrator.clone(), request)?;
            let scope = (administrator, target_revision);
            service
                .exchange(peer, command, Some(scope))
                .await
                .map(|(_, status)| status)
        })
        .await
        .map_err(|_| OutcomeUnknown::error())?
    }

    /// No store permit or transaction spans the network wait. A reply can be
    /// used only while the same registration and authority are still current.
    async fn exchange<T>(
        &self,
        peer: NodeId,
        operation: Rpc<T>,
        scope: Option<(AdminId, Revision)>,
    ) -> io::Result<(Revision, T)> {
        let write = operation.is_write();
        let _write = if write {
            Some(self.writes.try_acquire().map_err(|_| busy())?)
        } else {
            None
        };
        let _network = self.network.try_acquire().map_err(|_| busy())?;
        let (administrator, expected) = scope.unzip();
        let (before, administrator) = self
            .policy
            .read_admitted(move |dir| {
                let target = targets::authorize(dir, &peer, administrator.as_ref(), expected)?;
                Ok((target, administrator))
            })
            .await?;

        if operation.stale_for(&before) {
            return Err(stale());
        }
        let position = operation.position;
        let reply = control::request(
            &self.policy,
            self.tls.clone(),
            &before.origin,
            &before.peer_id,
            operation,
        )
        .await?;

        let confirmation_error = |error| {
            if write {
                OutcomeUnknown::error()
            } else {
                error
            }
        };
        let received = position(&reply, &self.node_id).map_err(confirmation_error)?;
        let revision = before.revision;
        self.confirm(before, administrator, received)
            .await
            .map_err(confirmation_error)?;
        Ok((revision, reply))
    }

    async fn confirm(
        &self,
        before: Target,
        administrator: Option<AdminId>,
        received: Option<Position>,
    ) -> io::Result<()> {
        if let Some(position) = received
            && received != before.observed
        {
            return self
                .policy
                .store_write(move |gate| {
                    targets::observe(gate, &before, administrator.as_ref(), position)
                })
                .await;
        }
        self.policy
            .read_admitted(move |dir| {
                let current = targets::authorize(
                    dir,
                    &before.peer_id,
                    administrator.as_ref(),
                    Some(before.revision),
                )?;
                if received.is_some_and(|position| position.older_than(&current)) {
                    return Err(stale());
                }
                Ok(())
            })
            .await
    }
}

fn stale() -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, "stale target observation")
}

fn busy() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, "node control capacity is busy")
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::manage::{
        changes::{Edit, Updated},
        node::tests::Fixture,
        proxy, store,
    };
    use std::{fs, path::Path, time::Duration};
    use tokio::time::timeout;
    use tokio_util::sync::CancellationToken;

    fn coordinator(directory: &Path) -> io::Result<Arc<Coordinator>> {
        Coordinator::new(directory.to_owned(), Arc::new(store::lock(directory)?))
    }

    fn source_database_has_no_secret(directory: &Path, secret: &str) -> io::Result<()> {
        for name in [
            "management.sqlite3",
            "management.sqlite3-wal",
            "management.sqlite3-shm",
        ] {
            match fs::read(directory.join(name)) {
                Ok(bytes) => assert!(
                    !bytes
                        .windows(secret.len())
                        .any(|value| value == secret.as_bytes()),
                    "one-time secret must not be in controller database artifacts"
                ),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn direct_write_lost_reply_requires_inspection_and_offline_never_enqueues()
    -> io::Result<()> {
        use crate::manage::node::tests::start_cut_response_node;
        use std::sync::atomic::{AtomicBool, Ordering};
        let fixture = Fixture::new(true, true)?;
        let child = coordinator(&fixture.server_state)?;
        let caller = coordinator(&fixture.client_state)?;
        let administrator = store::fixture_administrator(&fixture.client_state)?;
        let owner = child
            .set_owner(
                store::fixture_administrator(&fixture.server_state)?,
                Revision::INITIAL,
                Some(fixture.client_id.clone()),
            )
            .await?;
        let peer = &fixture.server_id;
        let shutdown = CancellationToken::new();
        let work = async {
            child
                .configure_endpoints(
                    peer,
                    &[proxy::ListenerView {
                        protocol: proxy::Protocol::Http,
                        bind: ([127, 0, 0, 1], 8080).into(),
                        public_address: None,
                    }],
                )
                .await?;
            child.activate().await?;
            let cut_next = Arc::new(AtomicBool::new(false));
            let (address, node) = start_cut_response_node(
                &fixture,
                child.clone(),
                cut_next.clone(),
                shutdown.clone(),
            )
            .await?;
            let origin = format!("https://localhost:{}", address.port());
            let registration = targets::configure(
                &fixture.client_state,
                &administrator,
                peer,
                None,
                &origin,
                true,
                None,
            )?
            .revision;
            let service = Service::new(
                caller,
                fixture.client_tls.clone(),
                fixture.client_id.clone(),
            );
            let change = |registration, expected_revision, change| {
                service.change(
                    administrator.clone(),
                    registration,
                    Input {
                        expected_node_id: peer.clone(),
                        expected_epoch: owner.epoch,
                        expected_revision,
                        change,
                    },
                )
            };
            let create = || {
                Edit::User(store::UserChange::CreateUser {
                    name: "Truncated credential user".parse().unwrap(),
                    protocols: vec![crate::access::Protocol::Http],
                    concurrent_limit: 1,
                })
            };
            assert!(
                change(registration.next()?, Revision::INITIAL, create())
                    .await
                    .is_err()
            );
            let created = change(registration, Revision::INITIAL, create()).await?;
            assert_eq!(created.applied, Some(true));
            let Updated::Identity(user) = created.result else {
                return Err(io::Error::other("unexpected target reply"));
            };
            cut_next.store(true, Ordering::Release);
            let issue = || {
                Edit::Credential(store::CredentialChange::CreateCredential {
                    user_id: user.user.id.clone(),
                })
            };
            let error = change(registration, created.revision, issue())
                .await
                .err()
                .unwrap();
            assert!(
                error
                    .get_ref()
                    .is_some_and(|cause| cause.is::<OutcomeUnknown>())
            );
            assert!(!cut_next.load(Ordering::Acquire));
            let status = child.status(None).await?;
            assert_eq!(status.saved_revision.get(), 3);
            assert_eq!(status.applied_revision, Some(status.saved_revision));
            assert_eq!(status.credential_count, 1);
            let rejected = change(registration, created.revision, issue())
                .await
                .err()
                .unwrap();
            assert!(
                rejected
                    .get_ref()
                    .and_then(|cause| cause.downcast_ref::<control::RemoteError>())
                    .is_some_and(|reply| reply.status == 409 && reply.code == "policy_conflict")
            );
            let page = service
                .remote(
                    peer.clone(),
                    Query::credentials(
                        store::PageRequest {
                            after: None,
                            limit: 50,
                        },
                        Some(user.user.id),
                    ),
                )
                .await?;
            assert_eq!(page.items.len(), 1);
            let id = page.items[0].id.clone();
            let rotate =
                Edit::Credential(store::CredentialChange::RotateCredential { id: id.clone() });
            let saved = change(registration, status.saved_revision, rotate).await?;
            assert_eq!(saved.revision.get(), 4);
            let Updated::Identity(rotated) = saved.result else {
                return Err(io::Error::other("unexpected target reply"));
            };
            let secret = rotated.secret.unwrap();
            assert_eq!(rotated.credential.unwrap().id, id);
            source_database_has_no_secret(&fixture.client_state, &secret)?;

            // The controller now knows policy 4. An older settings revision is
            // still valid and must not move that observation backwards.
            let settings = service
                .remote(peer.clone(), Query::endpoint_settings())
                .await?;
            assert!(settings.revision < saved.revision);
            let endpoint = Edit::Endpoint(store::endpoints::Change {
                generation: settings.generation,
                listener_id: settings.listeners[0].id.clone(),
                selection: store::endpoints::AddressSelection::Hidden {},
            });
            let updated = change(registration, settings.revision, endpoint).await?;
            assert_eq!(updated.applied, None);
            assert_eq!(updated.revision, settings.revision.next()?);
            let target = targets::get(&fixture.client_state, peer)?;
            assert_eq!(target.observed.unwrap().policy_revision, saved.revision);
            assert!(!target.rollback_detected);
            let stale = change(registration, Revision::INITIAL, create())
                .await
                .err()
                .unwrap();
            assert_eq!(stale.kind(), io::ErrorKind::AlreadyExists);
            assert!(
                stale
                    .get_ref()
                    .is_none_or(|cause| !cause.is::<control::RemoteError>())
            );
            shutdown.cancel();
            node.await.map_err(io::Error::other)??;
            let offline = change(
                registration,
                saved.revision,
                Edit::Admission { accepting: false },
            )
            .await
            .err()
            .unwrap();
            assert!(
                offline
                    .get_ref()
                    .is_some_and(|cause| cause.is::<control::TransportError>())
            );
            assert_eq!(child.status(None).await?.saved_revision, saved.revision);
            Ok::<_, io::Error>(())
        };
        let result = timeout(Duration::from_secs(25), work).await;
        shutdown.cancel();
        result.map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "post-commit truncation deadline")
        })?
    }
}
