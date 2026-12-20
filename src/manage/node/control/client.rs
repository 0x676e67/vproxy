//! One bounded request over the same explicit node trust domain as C2 probes.
//! HTTP begins only after both PKIX/SAN and the current local exact-DER binding
//! succeed. There is no redirect, environment proxy or system-root fallback.

use crate::access::{CredentialId, Id, Revision, UserId};
use crate::manage::{AdminId, NodeId};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, ProtocolVersion};
use rustls_pki_types::ServerName;
use serde::de::DeserializeOwned;
use tokio_rustls::TlsConnector;

use super::*;
use store::targets::Position;

mod offline;
pub(in crate::manage) use offline::Offline;

/// Select only the local read-admission owner. Both variants share identical
/// DNS/TLS/HTTP code, response limits and before/after authorization fencing.
enum Authorization<'a> {
    Coordinator(&'a Arc<policy::Coordinator>),
    Offline(&'a Arc<Offline>),
}

/// A rejected endpoint contributes only HTTP status and an allowlisted code to
/// diagnostics; its arbitrary response body never becomes an error or a log.
#[derive(Debug, thiserror::Error)]
#[error("node control request rejected ({status}, {code})")]
pub(in crate::manage) struct RemoteError {
    pub(in crate::manage) status: u16,
    pub(in crate::manage) code: &'static str,
}

/// Transport I/O is not an authenticated application rejection. Observed
/// Windows connect failures carry PermissionDenied without proving an owner
/// rejection. Retain the native code for diagnosis, but not arbitrary library
/// messages that may contain addresses, certificates, headers or body values.
#[derive(Debug, thiserror::Error)]
#[error("node control transport failed ({stage})")]
pub(in crate::manage) struct TransportError {
    stage: &'static str,
    os_error: Option<i32>,
}

fn transport(error: io::Error, stage: &'static str) -> io::Error {
    let kind = error.kind();
    let failure = TransportError {
        stage,
        os_error: error.raw_os_error(),
    };
    tracing::debug!(stage, ?kind, os_error = ?failure.os_error, "node control transport failed");
    io::Error::new(kind, failure)
}

/// Only this module tree can assemble a node operation. Each public
/// constructor couples a fixed route with the decoder for exactly that result.
/// The controller accepts Query<T> without a write or secret-read authority.
pub(in crate::manage) struct Query<T>(Rpc<T>);

pub(in crate::manage) struct Rpc<T> {
    message: Message,
    decode: Decoder<T>,
    pub(in crate::manage) position: Observer<T>,
}

// Decoders capture different selectors (an ID, a cursor, a change, ...).
// Erase only that callback so the HTTP/TLS future stays independent of T.
type Decoder<T> = Box<dyn FnOnce(Received) -> io::Result<T> + Send>;
type Observer<T> = fn(&T, &NodeId) -> io::Result<Option<Position>>;

struct Message {
    method: Method,
    path: String,
    body: Vec<u8>,
    limit: usize,
    effect: Effect,
}

struct Received {
    bytes: Zeroizing<Vec<u8>>,
    authorization: store::RemoteAuthorization,
}

#[derive(Clone, Copy)]
enum Effect {
    Read,
    Secret {
        epoch: Revision,
    },
    Change {
        epoch: Revision,
        policy: Option<Revision>,
    },
    Drain {
        epoch: Revision,
    },
}

impl Effect {
    fn writes(self) -> bool {
        matches!(self, Self::Change { .. } | Self::Drain { .. })
    }
}

impl<T> Query<T> {
    pub(in crate::manage) fn into_rpc(self) -> Rpc<T> {
        self.0
    }

    /// Imported observations retain the authenticated TLS identity for commit-time checks.
    pub(super) fn verified<W: DeserializeOwned>(
        path: String,
        resource: Resource,
        decode: impl FnOnce(W, store::RemoteAuthorization) -> io::Result<T> + Send + 'static,
    ) -> Self {
        Self(Rpc::new(
            (Method::GET, path, Vec::new()),
            resource.limit,
            Effect::Read,
            move |reply| {
                let value = resource.decode(&reply.bytes, &reply.authorization.node_id)?;
                decode(value, reply.authorization)
            },
        ))
    }

    pub(super) fn observed(mut self, position: Observer<T>) -> Self {
        self.0.position = position;
        self
    }
}

impl<T: DeserializeOwned> Query<T> {
    /// Check selectors on the typed result after verifying the mTLS peer and envelope.
    pub(super) fn get(
        path: String,
        resource: Resource,
        check: impl FnOnce(&T, &NodeId) -> io::Result<()> + Send + 'static,
    ) -> Self {
        Self::verified(path, resource, move |value, peer| {
            check(&value, &peer.node_id)?;
            Ok(value)
        })
    }
}

impl<T> Rpc<T> {
    fn new(
        (method, path, body): (Method, String, Vec<u8>),
        limit: usize,
        effect: Effect,
        decode: impl FnOnce(Received) -> io::Result<T> + Send + 'static,
    ) -> Self {
        Self {
            message: Message {
                method,
                path,
                body,
                limit,
                effect,
            },
            decode: Box::new(decode),
            position: |_, _| Ok(None),
        }
    }

    /// Each POST retains its own input until the corresponding reply is checked.
    fn post<R: Serialize + Send + 'static>(
        path: String,
        resource: Resource,
        effect: Effect,
        input: R,
        check: impl FnOnce(&R, &T) -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self>
    where
        T: DeserializeOwned,
    {
        let body = serde_json::to_vec(&input).map_err(|_| invalid("cannot encode node request"))?;
        if body.len() > api::MAX_JSON_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "node request exceeds input limit",
            ));
        }
        Ok(Self::new(
            (Method::POST, path, body),
            resource.limit,
            effect,
            move |reply| {
                let value = resource.decode(&reply.bytes, &reply.authorization.node_id)?;
                check(&input, &value)?;
                Ok(value)
            },
        ))
    }

    /// All selected commands bind the owner. Endpoint and password versions
    /// are independent. A repeated drain can refer to an earlier policy.
    pub(in crate::manage) fn stale_for(&self, target: &store::targets::Target) -> bool {
        let (epoch, policy) = match self.message.effect {
            Effect::Read => return false,
            Effect::Secret { epoch } | Effect::Drain { epoch } => (epoch, None),
            Effect::Change { epoch, policy } => (epoch, policy),
        };
        target.observed.is_some_and(|floor| {
            epoch < floor.epoch || policy.is_some_and(|revision| revision < floor.policy_revision)
        })
    }

    pub(in crate::manage) fn is_write(&self) -> bool {
        self.message.effect.writes()
    }
}

pub(super) fn observed_position(
    controller: Option<&NodeId>,
    epoch: Revision,
    revision: Revision,
    local: &NodeId,
) -> io::Result<Option<Position>> {
    if controller != Some(local) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "target is no longer assigned to this controller",
        ));
    }
    Ok(Some(Position {
        epoch,
        policy_revision: revision,
    }))
}

/// Perform one fixed operation against a locally registered canonical origin.
///
/// All DNS/connect/TLS/authorization/body waits share ten seconds. Cancellation
/// drops the HTTP driver and cannot undo an accepted request. No store
/// permit spans a network wait. Both peer authorization checks share this
/// deadline. The controller holds the network permit for the exchange.
pub(in crate::manage) async fn request<T>(
    coordinator: &Arc<policy::Coordinator>,
    tls: Arc<ClientConfig>,
    endpoint: &str,
    expected_peer: &NodeId,
    operation: Rpc<T>,
) -> io::Result<T> {
    request_as(
        Authorization::Coordinator(coordinator),
        tls,
        endpoint,
        expected_peer,
        operation,
    )
    .await
}

async fn request_as<T>(
    authorization: Authorization<'_>,
    tls: Arc<ClientConfig>,
    endpoint: &str,
    expected_peer: &NodeId,
    operation: Rpc<T>,
) -> io::Result<T> {
    let origin = PublicOrigin::parse(endpoint)?;
    let effect = operation.message.effect;
    let mut sent = false;
    let result = timeout(
        REQUEST_TIMEOUT,
        once(
            &authorization,
            tls,
            origin,
            expected_peer,
            operation.message,
            &mut sent,
        ),
    )
    .await
    .unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "node control request timed out",
        ))
    });
    result.and_then(operation.decode).map_err(|error| {
        if sent
            && effect.writes()
            && !error
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<RemoteError>())
                .is_some_and(|reply| reply.refused(effect))
        {
            OutcomeUnknown::error()
        } else {
            error
        }
    })
}

impl RemoteError {
    /// The decoder has already matched the exact HTTP status and code. Only
    /// failures before this write's commit or runtime transition prove refusal.
    fn refused(&self, effect: Effect) -> bool {
        match self.code {
            "node_protocol_unsupported"
            | "peer_not_authorized"
            | "peer_authorization_changed"
            | "authorization_busy"
            | "authorization_unavailable"
            | "policy_denied"
            | "policy_busy"
            | "invalid_policy"
            | "target_mismatch"
            | "controller_epoch_changed"
            | "policy_conflict" => true,
            "resource_not_found"
            | "policy_capacity"
            | "proxy_restart_required"
            | "invalid_endpoint"
            | "endpoint_revision_changed"
            | "endpoint_configuration_changed"
            | "endpoint_capacity"
            | "credential_secret_key_unavailable"
            | "credential_secret_invalid" => matches!(effect, Effect::Change { .. }),
            "proxy_runtime_changed"
            | "proxy_already_draining"
            | "proxy_runtime_stopping"
            | "proxy_runtime_unavailable"
            | "proxy_admission_not_paused"
            | "proxy_policy_unavailable" => matches!(effect, Effect::Drain { .. }),
            _ => false,
        }
    }
}

pub(in crate::manage::node) fn destination(
    origin: &PublicOrigin,
) -> io::Result<(ServerName<'static>, u16)> {
    let url =
        url::Url::parse(origin.value()).map_err(|_| invalid("invalid node control endpoint"))?;
    let server_name = match url.host() {
        Some(url::Host::Domain(host)) => {
            ServerName::try_from(host.to_owned()).map_err(|_| invalid("invalid node hostname"))?
        }
        Some(url::Host::Ipv4(address)) => ServerName::IpAddress(address.into()),
        Some(url::Host::Ipv6(address)) => ServerName::IpAddress(address.into()),
        None => return Err(invalid("node endpoint has no host")),
    };
    let port = url
        .port_or_known_default()
        .ok_or_else(|| invalid("node endpoint has no port"))?;
    Ok((server_name, port))
}

pub(in crate::manage::node) async fn connect(
    tls: Arc<ClientConfig>,
    (server_name, port): (ServerName<'static>, u16),
) -> io::Result<(tokio_rustls::client::TlsStream<TcpStream>, Arc<[u8]>)> {
    let stream = TcpStream::connect((server_name.to_str().as_ref(), port))
        .await
        .map_err(|error| transport(error, "connect"))?;
    // Short TLS/control records should not wait for a preceding record's ACK.
    // https://www.rfc-editor.org/rfc/rfc9293.html#section-3.7.4
    stream
        .set_nodelay(true)
        .map_err(|error| transport(error, "connect"))?;
    let stream = TlsConnector::from(tls)
        .connect(server_name, stream)
        .await
        .map_err(|error| transport(error, "tls"))?;
    if stream.get_ref().1.alpn_protocol() != Some(&b"http/1.1"[..])
        || stream.get_ref().1.protocol_version() != Some(ProtocolVersion::TLSv1_3)
    {
        return Err(invalid("node TLS did not negotiate TLS 1.3 and HTTP/1.1"));
    }
    let leaf: Arc<[u8]> =
        super::super::super::tls::checked_leaf(stream.get_ref().1.peer_certificates())?.into();
    Ok((stream, leaf))
}

pub(in crate::manage::node) async fn receive(
    response: http::Response<hyper::body::Incoming>,
    response_limit: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    if api::require_json(response.headers()).is_err()
        || response.headers().contains_key(header::CONTENT_ENCODING)
    {
        return Err(invalid("invalid node control response representation"));
    }
    let mut body = response.into_body();
    // Reserve the whole cap once: old allocations must not retain a secret
    // during Vec growth. JSON's temporary owned String moves into Zeroizing.
    let mut bytes = Zeroizing::new(Vec::with_capacity(response_limit));
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| transport(io::Error::other(error), "body"))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        bytes
            .len()
            .checked_add(data.len())
            .filter(|length| *length <= response_limit)
            .ok_or_else(|| invalid("node control response exceeds its size limit"))?;
        bytes.extend_from_slice(&data);
    }
    Ok(bytes)
}

async fn once(
    authorization: &Authorization<'_>,
    tls: Arc<ClientConfig>,
    origin: PublicOrigin,
    expected_peer: &NodeId,
    message: Message,
    sent: &mut bool,
) -> io::Result<Received> {
    let Message {
        method,
        path,
        body,
        limit: response_limit,
        effect,
    } = message;
    // The node's handshake budget expires before the browser request
    // deadline. No change can have reached the target at this point.
    let (stream, leaf) = timeout(HANDSHAKE_TIMEOUT, connect(tls, destination(&origin)?))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "node connection timed out"))??;
    let initial = authorize(authorization, leaf, expected_peer.to_owned()).await?;
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder.max_buf_size(16 * 1024).max_headers(64);
    let (mut sender, connection) = builder
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|error| transport(io::Error::other(error), "http"))?;
    let mut drivers = JoinSet::new();
    drivers.spawn(connection);
    let mut request = http::Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, origin.authority())
        .header(header::ACCEPT, "application/json");
    if !body.is_empty() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    let request = request
        .body(Full::new(bytes::Bytes::from(body)))
        .map_err(|_| invalid("cannot construct node control request"))?;
    *sent = true;
    let response = sender
        .send_request(request)
        .await
        .map_err(|error| transport(io::Error::other(error), "http"))?;
    let status = response.status();
    let bytes = receive(response, response_limit).await?;
    let current = authorize(authorization, initial.leaf, initial.node_id).await?;
    if current.authorization_revision != initial.authorization_revision {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "node authorization changed during request",
        ));
    }
    let success = if matches!(effect, Effect::Drain { .. }) {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    if status != success {
        return Err(remote_error(status, &bytes));
    }
    drop(sender);
    drivers.shutdown().await;
    Ok(Received {
        bytes,
        authorization: current,
    })
}

async fn authorize(
    authorization: &Authorization<'_>,
    leaf: Arc<[u8]>,
    expected: NodeId,
) -> io::Result<store::RemoteAuthorization> {
    match authorization {
        Authorization::Offline(source) => source.authorize(leaf, expected).await,
        Authorization::Coordinator(coordinator) => {
            coordinator
                .read_admitted(move |directory| authorize_in(directory, leaf, &expected))
                .await
        }
    }
}

pub(in crate::manage::node) fn authorize_in(
    directory: &std::path::Path,
    leaf: Arc<[u8]>,
    expected: &NodeId,
) -> io::Result<store::RemoteAuthorization> {
    let peer = store::authorize_peer(directory, &leaf)?
        .filter(|peer| peer.node_id == *expected)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "node TLS leaf is not registered for the selected peer",
            )
        })?;
    peer.verify(leaf)
}

impl Query<Policy> {
    pub(in crate::manage) fn policy() -> Self {
        Self::get(format!("{PREFIX}/policy"), POLICY, |value, expected| {
            if value.node_id != *expected
                || value
                    .applied_revision
                    .is_some_and(|revision| revision > value.saved_revision)
                || value
                    .durable_applied_revision
                    .is_some_and(|revision| revision > value.saved_revision)
                || (!value.proxy_running && value.applied_revision.is_some())
                || value.user_count as usize > crate::access::MAX_USERS
                || value.credential_count as usize > crate::access::MAX_CREDENTIALS
            {
                return Err(invalid("invalid node policy metadata"));
            }
            Ok(())
        })
        .observed(|value, local| {
            observed_position(
                value.controller_node_id.as_ref(),
                value.controller_epoch,
                value.saved_revision,
                local,
            )
        })
    }
}

impl Query<SettingsCatalog> {
    pub(in crate::manage) fn endpoint_settings() -> Self {
        Self::get(
            format!("{PREFIX}/endpoint-settings"),
            ENDPOINT_SETTINGS,
            SettingsCatalog::validate,
        )
    }
}

impl Query<Page<User>> {
    pub(in crate::manage) fn users(request: PageRequest<UserId>, include_deleted: bool) -> Self {
        let mut query = pagination(&request);
        query.append_pair(
            "include_deleted",
            if include_deleted { "true" } else { "false" },
        );
        Self::get(
            format!("{PREFIX}/users?{}", query.finish()),
            POLICY,
            move |page, _| page.check_users(&request, include_deleted),
        )
    }
}

impl Query<Page<User, user_search::UserSearchCursor>> {
    pub(in crate::manage) fn search_users(query: user_search::Query) -> Self {
        Self::get(
            format!("{PREFIX}/users/search?{}", query.encode()),
            POLICY,
            move |page, peer| query.check_page(page, Some(peer)),
        )
    }
}

impl Query<Page<Credential>> {
    pub(in crate::manage) fn credentials(
        request: PageRequest<CredentialId>,
        user_id: Option<UserId>,
    ) -> Self {
        let mut query = pagination(&request);
        if let Some(id) = &user_id {
            query.append_pair("user_id", id);
        }
        Self::get(
            format!("{PREFIX}/credentials?{}", query.finish()),
            POLICY,
            move |page, _| {
                page.check(&request, |credential| {
                    credential.validate(page.revision)?;
                    if user_id.as_ref().is_some_and(|id| id != &credential.user_id) {
                        return Err(invalid("node credential page changed its selected user"));
                    }
                    Ok(&credential.id)
                })
            },
        )
    }
}

pub(super) fn pagination<T>(
    request: &PageRequest<Id<T>>,
) -> url::form_urlencoded::Serializer<'static, String> {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("limit", &request.limit.to_string());
    if let Some(after) = &request.after {
        query.append_pair("after", after);
    }
    query
}

impl Rpc<changes::Saved> {
    pub(in crate::manage) fn change(
        administrator: AdminId,
        request: changes::Input,
    ) -> io::Result<Self> {
        let mut rpc = Self::post(
            changes::PATH.into(),
            POLICY,
            Effect::Change {
                epoch: request.expected_epoch,
                policy: request.expected_policy_revision(),
            },
            Delegated {
                source_administrator_id: administrator,
                request,
            },
            changes::check,
        )?;
        rpc.position = |value, _| {
            Ok(value.applied.map(|_| Position {
                epoch: value.controller_epoch,
                policy_revision: value.revision,
            }))
        };
        Ok(rpc)
    }
}

impl Rpc<crate::manage::drain::Status> {
    pub(in crate::manage) fn drain(
        administrator: AdminId,
        request: crate::manage::drain::Request,
    ) -> io::Result<Self> {
        let command = Delegated {
            source_administrator_id: administrator,
            request,
        };
        let mut rpc = Self::post(
            runtime::DRAIN_PATH.into(),
            runtime::RUNTIME,
            Effect::Drain {
                epoch: command.request.expected_epoch,
            },
            command,
            runtime::check,
        )?;
        rpc.position = runtime::position;
        Ok(rpc)
    }
}

impl Rpc<CredentialSecret> {
    pub(in crate::manage) fn credential_secret(
        id: CredentialId,
        input: views::SecretRequest,
    ) -> io::Result<Self> {
        Self::post(
            format!("{PREFIX}/credentials/{id}/secret"),
            secrets::SECRET,
            Effect::Secret {
                epoch: input.controller_epoch,
            },
            input,
            move |input, value| secrets::check(&id, input, value),
        )
    }
}

fn remote_error(status: StatusCode, bytes: &[u8]) -> io::Error {
    // Match exact status/code pairs. A peer controls its error body, so only
    // local constants may escape as browser diagnostics or known refusals.
    let codes: &[&str] = match status {
        StatusCode::BAD_REQUEST => &[
            "witness_invalid",
            "invalid_policy",
            "invalid_alert_query",
            "invalid_endpoint",
            "invalid_user_search",
            "invalid_user_search_cursor",
        ],
        StatusCode::FORBIDDEN => &[
            "peer_not_authorized",
            "peer_authorization_changed",
            "policy_denied",
            "witness_denied",
        ],
        StatusCode::NOT_FOUND => &["resource_not_found"],
        StatusCode::CONFLICT => &[
            "target_mismatch",
            "controller_epoch_changed",
            "policy_conflict",
            "policy_capacity",
            "proxy_restart_required",
            "proxy_runtime_changed",
            "proxy_already_draining",
            "proxy_runtime_stopping",
            "proxy_runtime_unavailable",
            "proxy_admission_not_paused",
            "proxy_policy_unavailable",
            "credential_secret_not_saved",
            "credential_secret_changed",
            "alerts_changed",
            "endpoint_revision_changed",
            "endpoint_configuration_changed",
            "endpoint_capacity",
            "user_search_changed",
            "witness_conflict",
            "witness_capacity",
        ],
        StatusCode::SERVICE_UNAVAILABLE => &[
            "policy_busy",
            "policy_unavailable",
            "policy_publication_failed",
            "authorization_busy",
            "authorization_unavailable",
            "request_timeout",
            "health_unavailable",
            "alerts_unavailable",
            "operations_alerts_capacity",
            "traffic_busy",
            "traffic_unavailable",
            "credential_secret_key_unavailable",
            "credential_secret_invalid",
            "witness_busy",
            "witness_unavailable",
        ],
        _ => &[],
    };
    let code = match (status, api::error_code(bytes)) {
        (StatusCode::NOT_FOUND, Some("not_found")) => "node_protocol_unsupported",
        (_, code) => codes
            .iter()
            .copied()
            .find(|&known| Some(known) == code)
            .unwrap_or("node_request_rejected"),
    };
    let kind = match status {
        StatusCode::FORBIDDEN => io::ErrorKind::PermissionDenied,
        StatusCode::CONFLICT => io::ErrorKind::AlreadyExists,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(
        kind,
        RemoteError {
            status: status.as_u16(),
            code,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manage::{remote_traffic::classify, store::remote_traffic::Failure};

    #[test]
    fn transport_permission_denied_is_not_a_peer_authorization_error() {
        let error = transport(
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fixture operating-system detail",
            ),
            "connect",
        );
        assert!(matches!(classify(&error), Failure::Unavailable));
        assert!(!format!("{error:?}").contains("operating-system detail"));
        // A synthetic native code proves preservation on every platform; it
        // does not claim to reproduce a Windows socket failure on this host.
        let native = io::Error::from_raw_os_error(10013);
        let original_kind = native.kind();
        let error = transport(native, "connect");
        assert_eq!(error.kind(), original_kind);
        let detail = error
            .get_ref()
            .and_then(|error| error.downcast_ref::<TransportError>())
            .unwrap();
        assert_eq!(detail.os_error, Some(10013));
        assert!(format!("{error:?}").contains("10013"));

        let error = remote_error(
            StatusCode::FORBIDDEN,
            br#"{"error":{"code":"peer_not_authorized"}}"#,
        );
        assert!(matches!(classify(&error), Failure::NotAuthorized));
    }

    #[test]
    fn changed_identity_is_bound_to_target_owner_revision_and_operation() {
        let id = "AAAAAAAAAAAAAAAAAAAAAA";
        let peer = "AQEBAQEBAQEBAQEBAQEBAQ";
        let call = Delegated {
            source_administrator_id: id.parse().unwrap(),
            request: changes::Input {
                expected_node_id: peer.parse().unwrap(),
                expected_epoch: Revision::new(2).unwrap(),
                expected_revision: Revision::new(4).unwrap(),
                change: changes::Edit::User(store::UserChange::SetUserActive {
                    id: id.parse().unwrap(),
                    active: false,
                }),
            },
        };
        let saved = serde_json::json!({
            "version":1, "node_id":peer, "resource":"proxy_policy",
            "data":{"controller_epoch":"2", "revision":"5", "applied":false,
                "result":{"kind":"identity","data":{"user":{
                    "id":id,"name":"user","deleted":false,"active":false,"protocols":[],"concurrent_limit":1,"revision":"3"
                },"credential":null,"secret":null}}}
        });
        let check = |value: &serde_json::Value| {
            let saved = POLICY.decode(
                &serde_json::to_vec(value).unwrap(),
                &call.request.expected_node_id,
            )?;
            changes::check(&call, &saved)
        };
        assert!(check(&saved).is_ok());
        let mut unchanged = saved.clone();
        unchanged["data"]["result"]["data"]["user"]["active"] = true.into();
        assert!(check(&unchanged).is_err());
        for (field, changed) in [
            ("/node_id", id),
            ("/data/controller_epoch", "1"),
            ("/data/revision", "6"),
            ("/data/result/data/user/id", peer),
            ("/data/result/data/secret", "unexpected"),
        ] {
            let mut other = saved.clone();
            *other.pointer_mut(field).unwrap() = changed.into();
            assert!(check(&other).is_err(), "{field}");
        }
    }
}
