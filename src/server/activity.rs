//! One structured event per proxy decision. The journal owns retention.

use std::net::{IpAddr, SocketAddr};

use super::auth::{Authenticated, Service};

#[cfg(feature = "management")]
use crate::access::{CredentialId, UserId, revision::Counter};

// Journal readers identify access events by this exact target and event name.
const TARGET: &str = "vproxy::server::activity";

#[cfg(feature = "management")]
static NODE_ID: std::sync::OnceLock<Box<str>> = std::sync::OnceLock::new();

/// Bind the process to its validated local identity before starting listeners.
/// A service unit name can outlive a node when its data directory is replaced.
#[cfg(feature = "management")]
pub(crate) fn set_node_id(id: &str) {
    NODE_ID.get_or_init(|| id.into());
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(
    feature = "management",
    derive(serde::Serialize, serde::Deserialize, utoipa::ToSchema),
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(
    feature = "management",
    derive(serde::Serialize, serde::Deserialize, utoipa::ToSchema),
    serde(rename_all = "snake_case")
)]
pub(crate) enum TlsFailure {
    Protocol,
    Certificate,
    EarlyClose,
    Timeout,
    PeerHandshakeFailure,
    PeerAlert,
    TlsError,
    IoError,
}

/// One proxy decision. Establishment does not imply successful payload delivery.
#[cfg(feature = "management")]
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct AccessLogEntry {
    /// Journal receipt time, in Unix milliseconds.
    pub(crate) observed_at_unix_ms: Counter,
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
    /// HTTPS handshake failure category, absent for other outcomes and older events without a reason.
    #[schema(required)]
    pub(crate) tls_failure: Option<TlsFailure>,
}

/// Decode the non-ANSI tracing MESSAGE of a journal entry already scoped to
/// this service. Use the journal's clock for both filtering and display.
/// Unrelated events return None. A malformed access event is a gap in evidence.
#[cfg(all(feature = "management", any(target_os = "linux", test)))]
pub(crate) fn decode(
    message: &str,
    observed_at_unix_ms: u64,
    node_id: &str,
) -> std::io::Result<Option<AccessLogEntry>> {
    use std::io;

    let mut fields = message.split_ascii_whitespace().peekable();
    fields.next_if(|word| word.as_bytes().get(10) == Some(&b'T') && word.ends_with('Z'));
    if fields.next() != Some("INFO")
        || fields.next().and_then(|word| word.strip_suffix(':')) != Some(TARGET)
        || fields.next() != Some("proxy")
        || fields.next() != Some("access")
        || fields
            .next()
            .and_then(|word| word.strip_prefix("node_id=\"")?.strip_suffix('"'))
            != Some(node_id)
    {
        return Ok(None);
    }
    let entry = AccessLogEntry::from_fields(fields, observed_at_unix_ms)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid proxy access event"))?;
    Ok(Some(entry))
}

#[cfg(all(feature = "management", any(target_os = "linux", test)))]
impl AccessLogEntry {
    // FmtSubscriber emits fields in declaration order and omits None values.
    // Only the fixed event schema below may cross the journal/API boundary.
    fn from_fields(
        mut fields: std::iter::Peekable<std::str::SplitAsciiWhitespace<'_>>,
        observed_at_unix_ms: u64,
    ) -> Option<Self> {
        let mut take = |prefix: &str| {
            let value = fields.peek()?.strip_prefix(prefix)?;
            fields.next();
            Some(value)
        };
        let source_ip = take("source_ip=")?.parse().ok()?;
        let listener_port = take("listener_port=")?.parse().ok()?;
        let protocol = serde_json::from_str(take("protocol=")?).ok()?;
        let outcome = serde_json::from_str(take("outcome=")?).ok()?;
        let (user_id, credential_id) = if let Some(user) = take("user_id=") {
            if matches!(
                outcome,
                Outcome::AuthenticationRequired | Outcome::InvalidCredentials | Outcome::TlsFailed
            ) {
                return None;
            }
            (
                Some(serde_json::from_str(user).ok()?),
                Some(serde_json::from_str(take("credential_id=")?).ok()?),
            )
        } else {
            (None, None)
        };
        let target_port = take("target_port=").map(str::parse).transpose().ok()?;
        let status = take("status=")
            .map(str::parse::<http::StatusCode>)
            .transpose()
            .ok()?;
        let tls_failure = if let Some(value) = take("tls_failure=") {
            // Tracing emits a quoted string. Serde also accepts externally tagged objects.
            if !matches!((protocol, outcome), (Service::Https, Outcome::TlsFailed))
                || !value.starts_with('"')
            {
                return None;
            }
            Some(serde_json::from_str(value).ok()?)
        } else {
            None
        };
        if fields.next().is_some() {
            return None;
        }
        Some(Self {
            observed_at_unix_ms: Counter(observed_at_unix_ms),
            source_ip,
            listener_port,
            protocol,
            outcome,
            user_id,
            credential_id,
            target_port,
            status: status.map(|value| value.as_u16()),
            tls_failure,
        })
    }
}

/// Carry only safe metadata to the decision point. Never retain a flow lease.
pub(super) struct Attempt {
    source_ip: IpAddr,
    listener_port: u16,
    protocol: Service,
    pub(super) target_port: Option<u16>,
    pub(super) tls_failure: Option<TlsFailure>,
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
            tls_failure: None,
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
        let (node_id, user_id, credential_id) = (
            NODE_ID.get().map(Box::as_ref),
            self.user_id.as_deref(),
            self.credential_id.as_deref(),
        );
        #[cfg(not(feature = "management"))]
        let (node_id, user_id, credential_id): (Option<&str>, Option<&str>, Option<&str>) =
            (None, None, None);
        tracing::info!(
            target: TARGET,
            parent: None,
            node_id,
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
            tls_failure = self.tls_failure.map(|reason| match reason {
                TlsFailure::Protocol => "protocol",
                TlsFailure::Certificate => "certificate",
                TlsFailure::EarlyClose => "early_close",
                TlsFailure::Timeout => "timeout",
                TlsFailure::PeerHandshakeFailure => "peer_handshake_failure",
                TlsFailure::PeerAlert => "peer_alert",
                TlsFailure::TlsError => "tls_error",
                TlsFailure::IoError => "io_error",
            }),
            "proxy access"
        );
    }
}

#[cfg(all(test, feature = "management"))]
#[test]
fn journal_decoder_isolates_nodes_and_rejects_untrusted_fields() {
    let node = "AQEBAQEBAQEBAQEBAQEBAQ";
    let message = r#"2026-12-26T10:20:30.000000Z  INFO vproxy::server::activity: proxy access node_id="AQEBAQEBAQEBAQEBAQEBAQ" source_ip=2001:db8::1 listener_port=1080 protocol="socks5" outcome="established" target_port=443"#;
    let entry = decode(message, 123, node).unwrap().unwrap();
    assert_eq!(entry.observed_at_unix_ms.get(), 123);
    assert_eq!(entry.source_ip, "2001:db8::1".parse::<IpAddr>().unwrap());
    assert!(matches!(entry.protocol, Service::Socks5));
    assert_eq!(entry.target_port, Some(443));
    assert!(entry.status.is_none());
    let (peer, _) = message.split_once(" protocol=").unwrap();
    let legacy = format!(r#"{peer} protocol="https" outcome="tls_failed""#);
    let entry = decode(&legacy, 123, node).unwrap().unwrap();
    assert!(entry.tls_failure.is_none());
    let classified = format!(r#"{legacy} tls_failure="peer_handshake_failure""#);
    let entry = decode(&classified, 123, node).unwrap().unwrap();
    assert_eq!(entry.tls_failure, Some(TlsFailure::PeerHandshakeFailure));
    for unrelated in [
        format!("INFO vproxy::manage: {message}"),
        message.replace("vproxy::server::activity", "vproxy::manage"),
        message.replace(node, "AgICAgICAgICAgICAgICAg"),
        message.replace(r#"node_id="AQEBAQEBAQEBAQEBAQEBAQ" "#, ""),
    ] {
        assert!(decode(&unrelated, 123, node).unwrap().is_none());
    }
    for malformed in [
        classified.replace("https", "http"),
        classified.replace("tls_failed", "established"),
        classified.replace("peer_handshake_failure", "private-value"),
        format!(r#"{legacy} tls_failure={{"protocol":null}}"#),
        message.replace("established", "unknown"),
        message.replace("2001:db8::1", "invalid-host"),
        message.replace("target_port=443", r#"user_id="AQEBAQEBAQEBAQEBAQEBAQ""#),
        message
            .replace("established", "invalid_credentials")
            .replace(
                "target_port=443",
                r#"user_id="AQEBAQEBAQEBAQEBAQEBAQ" credential_id="AgICAgICAgICAgICAgICAg""#,
            ),
        format!("{message} target_port=80"),
        format!("{message} extra=private-value"),
    ] {
        let error = decode(&malformed, 123, node).err().unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(!error.to_string().contains("private-value"));
    }
}
