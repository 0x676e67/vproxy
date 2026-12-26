//! Proxy decisions. Only managed builds retain a bounded, process-local view.

use std::net::{IpAddr, SocketAddr};

use super::auth::{Authenticated, Service};

#[cfg(feature = "management")]
use crate::access::{CredentialId, UserId, revision::Counter};
#[cfg(feature = "management")]
use std::{
    collections::VecDeque,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy)]
#[cfg_attr(
    feature = "management",
    derive(serde::Serialize, utoipa::ToSchema),
    serde(rename_all = "snake_case"),
    schema(as = AccessOutcome)
)]
pub(crate) enum Outcome {
    AuthenticationRequired,
    InvalidCredentials,
    Denied,
    Unavailable,
    InvalidRequest,
    UpstreamFailed,
    Established,
    TlsFailed,
    HandshakeFailed,
}

/// One proxy decision. Establishment does not imply successful payload delivery.
#[cfg(feature = "management")]
#[derive(Clone, serde::Serialize, utoipa::ToSchema)]
pub(crate) struct AccessLogEntry {
    #[schema(required)]
    pub(crate) observed_at_unix_ms: Option<Counter>,
    #[schema(value_type = String)]
    pub(crate) source_ip: IpAddr,
    pub(crate) listener_port: u16,
    pub(crate) protocol: Service,
    pub(crate) outcome: Outcome,
    #[schema(required)]
    pub(crate) user_id: Option<UserId>,
    #[schema(required)]
    pub(crate) credential_id: Option<CredentialId>,
    #[schema(required)]
    pub(crate) target_port: Option<u16>,
    /// HTTP response status, absent for SOCKS5 and failures before a response.
    #[schema(required)]
    pub(crate) status: Option<u16>,
}

/// Newest first. The process forgets these entries on restart.
#[cfg(feature = "management")]
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct AccessLogPage {
    pub(crate) items: Vec<AccessLogEntry>,
    /// At least one decision was evicted or skipped during contention.
    pub(crate) truncated: bool,
}

#[cfg(feature = "management")]
const LIMIT: usize = 128;
#[cfg(feature = "management")]
static RECENT: Mutex<VecDeque<AccessLogEntry>> = Mutex::new(VecDeque::new());
#[cfg(feature = "management")]
static TRUNCATED: AtomicBool = AtomicBool::new(false);

/// Copy the bounded view so the API serializes it outside the lock.
#[cfg(feature = "management")]
pub(crate) fn recent() -> AccessLogPage {
    let entries = RECENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    AccessLogPage {
        items: entries.iter().rev().cloned().collect(),
        truncated: TRUNCATED.load(Ordering::Relaxed),
    }
}

/// Carry only safe metadata to the decision point. Never retain a flow lease.
pub(super) struct Attempt {
    source_ip: IpAddr,
    listener_port: u16,
    protocol: Service,
    pub(super) target_port: Option<u16>,
    #[cfg(feature = "management")]
    user_id: Option<UserId>,
    #[cfg(feature = "management")]
    credential_id: Option<CredentialId>,
}

impl Attempt {
    pub(super) fn new(peer: SocketAddr, listener_port: u16, protocol: Service) -> Self {
        Self {
            source_ip: peer.ip(),
            listener_port,
            protocol,
            target_port: None,
            #[cfg(feature = "management")]
            user_id: None,
            #[cfg(feature = "management")]
            credential_id: None,
        }
    }

    pub(super) fn identify(&mut self, _authenticated: &Authenticated) {
        #[cfg(feature = "management")]
        if let Some(lease) = &_authenticated.lease {
            self.user_id = Some(lease.user_id.clone());
            self.credential_id = Some(lease.credential_id.clone());
        }
    }

    pub(super) fn reject_authentication(self, headers: &http::HeaderMap, status: http::StatusCode) {
        let outcome = match status {
            http::StatusCode::PROXY_AUTHENTICATION_REQUIRED => {
                if headers.contains_key(http::header::PROXY_AUTHORIZATION) {
                    Outcome::InvalidCredentials
                } else {
                    Outcome::AuthenticationRequired
                }
            }
            http::StatusCode::FORBIDDEN => Outcome::Denied,
            _ => Outcome::Unavailable,
        };
        self.record(outcome, Some(status));
    }

    pub(super) fn record(self, outcome: Outcome, status: Option<http::StatusCode>) {
        let status = status.map(|value| value.as_u16());
        #[cfg(feature = "management")]
        let (user_id, credential_id) = (self.user_id.as_deref(), self.credential_id.as_deref());
        #[cfg(not(feature = "management"))]
        let (user_id, credential_id): (Option<&str>, Option<&str>) = (None, None);
        tracing::info!(
            source_ip = %self.source_ip,
            listener_port = self.listener_port,
            protocol = match self.protocol {
                Service::Http => "http",
                Service::Https => "https",
                Service::Socks5 => "socks5",
                Service::Masque => "masque",
            },
            outcome = match outcome {
                Outcome::AuthenticationRequired => "authentication_required",
                Outcome::InvalidCredentials => "invalid_credentials",
                Outcome::Denied => "denied",
                Outcome::Unavailable => "unavailable",
                Outcome::InvalidRequest => "invalid_request",
                Outcome::UpstreamFailed => "upstream_failed",
                Outcome::Established => "established",
                Outcome::TlsFailed => "tls_failed",
                Outcome::HandshakeFailed => "handshake_failed",
            },
            user_id,
            credential_id,
            target_port = self.target_port,
            status,
            "proxy access"
        );
        #[cfg(feature = "management")]
        {
            let observed_at_unix_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|value| u64::try_from(value.as_millis()).ok())
                .map(Counter);
            // A reader or another worker must never stall the forwarding path.
            let Ok(mut entries) = RECENT.try_lock() else {
                TRUNCATED.store(true, Ordering::Relaxed);
                return;
            };
            if entries.len() == LIMIT {
                entries.pop_front();
                TRUNCATED.store(true, Ordering::Relaxed);
            }
            entries.push_back(AccessLogEntry {
                observed_at_unix_ms,
                source_ip: self.source_ip,
                listener_port: self.listener_port,
                protocol: self.protocol,
                outcome,
                user_id: self.user_id,
                credential_id: self.credential_id,
                target_port: self.target_port,
                status,
            });
        }
    }
}
