//! Non-secret startup endpoint descriptions shared by browser and node APIs.
//!
//! An explicit public address is configuration, not proof of reachability, DNS
//! resolution, certificate coverage or an observed proxy egress address. No
//! management origin, server IP or wildcard bind is substituted for it.

use crate::access::Revision;
use crate::manage::{ListenerId, NodeId, contract};
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{MAX_LISTENERS, Protocol, invalid};

/// One configured listener. `Auto` retains its native protocol name; clients
/// may offer HTTP, HTTPS and SOCKS5 separately, never an `auto://` URL.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProxyServiceListener)]
pub(in crate::manage) struct ListenerView {
    pub(in crate::manage) protocol: Protocol,
    #[schema(schema_with = contract::listener_bind)]
    pub(in crate::manage) bind: SocketAddr,
    /// Canonical host:port without credentials. None means not advertised, even
    /// when bind is a concrete address that looks publicly routable.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(schema_with = contract::nullable_address, required)]
    pub(in crate::manage) public_address: Option<String>,
}

pub(in crate::manage) const MAX_PUBLIC_ADDRESS_BYTES: usize = 259;

/// Validate a bounded, credential-free host:port without resolving its host.
/// Explicit non-zero decimal ports and brackets around IPv6 remove ambiguity.
/// Private and loopback addresses remain valid for internal deployments; only
/// unspecified, multicast and limited-broadcast destinations are excluded.
pub(in crate::manage) fn public_address(value: &str) -> std::io::Result<String> {
    let fail = || {
        invalid(
            "proxy public_address must be a numeric IP or DNS host with explicit non-zero port and no credentials or URI components",
        )
    };
    if value.is_empty()
        || value.len() > MAX_PUBLIC_ADDRESS_BYTES
        || !value.is_ascii()
        || value.bytes().any(|byte| byte.is_ascii_whitespace())
        || value
            .bytes()
            .any(|byte| matches!(byte, b'@' | b'/' | b'\\' | b'?' | b'#' | b'%'))
    {
        return Err(fail());
    }
    let authority = value.parse::<http::uri::Authority>().map_err(|_| fail())?;
    let port = authority.port().ok_or_else(fail)?;
    let spelling = port.as_str();
    if spelling.starts_with('0') || !spelling.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(fail());
    }
    let port = port.as_u16();
    if port == 0 {
        return Err(fail());
    }
    let host = authority.host();
    let numeric = if host.starts_with('[') && host.ends_with(']') {
        Some(
            host[1..host.len() - 1]
                .parse::<std::net::Ipv6Addr>()
                .map(IpAddr::V6)
                .map_err(|_| fail())?,
        )
    } else {
        host.parse::<std::net::Ipv4Addr>().ok().map(IpAddr::V4)
    };
    let host = if let Some(address) = numeric {
        let classified = address.to_canonical();
        if classified.is_unspecified()
            || classified.is_multicast()
            || matches!(classified, IpAddr::V4(address) if address.is_broadcast())
        {
            return Err(fail());
        }
        match address {
            IpAddr::V4(address) => address.to_string(),
            IpAddr::V6(address) => format!("[{address}]"),
        }
    } else {
        // WHATWG-style consumers must not reinterpret a DNS-looking spelling
        // as legacy decimal/octal/hex IPv4. ASCII-only labels keep copy/export
        // behavior consistent without silently accepting IDNA transformations.
        if host.len() > 253
            || !host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label.as_bytes()[0].is_ascii_alphanumeric()
                    && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
            || !matches!(url::Host::parse(host), Ok(url::Host::Domain(_)))
        {
            return Err(fail());
        }
        host.to_ascii_lowercase()
    };
    Ok(format!("{host}:{port}"))
}

use crate::manage::store::endpoints::{AddressSelection, Inventory, ListenerKey, State};

/// Persistent identity for a node's exact startup protocol/bind tuple, never its
/// array position or advertised destination. A changed bind is a new listener.
pub(in crate::manage) fn endpoint_id(
    node_id: &NodeId,
    protocol: Protocol,
    bind: SocketAddr,
) -> ListenerId {
    let mut hash = Sha256::new();
    hash.update(b"vproxy.endpoint-identity.v1\0");
    hash_text(&mut hash, node_id);
    hash.update([protocol_tag(protocol)]);
    hash_text(&mut hash, &bind.to_string());
    let digest = hash.finalize();
    ListenerId::from_bytes(std::array::from_fn(|index| digest[index]))
}

fn protocol_tag(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Http => 1,
        Protocol::Https => 2,
        Protocol::Socks5 => 3,
        Protocol::Masque => 4,
        Protocol::Auto => 5,
    }
}

fn hash_text(hash: &mut Sha256, value: &str) {
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value.as_bytes());
}

fn inventory_digest(listeners: &[ListenerKey]) -> String {
    let mut ordered: Vec<_> = listeners.iter().collect();
    ordered.sort_by(|a, b| a.id.cmp(&b.id));
    let mut hash = Sha256::new();
    hash.update(b"vproxy.endpoint-inventory.v1\0");
    for listener in ordered {
        hash_text(&mut hash, &listener.id);
        hash.update([protocol_tag(listener.protocol)]);
        hash_text(&mut hash, &listener.bind.to_string());
        match &listener.configured_public_address {
            None => hash.update([0]),
            Some(address) => {
                hash.update([1]);
                hash_text(&mut hash, address);
            }
        }
    }
    crate::manage::store::encode_sha256(&hash.finalize())
}

impl Inventory {
    /// Construct and validate the bounded immutable catalog. Config reordering
    /// is irrelevant; defaults change the digest but not listener identities.
    pub(in crate::manage) fn new(
        node_id: &NodeId,
        listeners: Vec<ListenerKey>,
    ) -> std::io::Result<Self> {
        let value = Self {
            digest: inventory_digest(&listeners),
            listeners,
        };
        value.validate(node_id)?;
        Ok(value)
    }

    pub(in crate::manage) fn from_views(
        node_id: &NodeId,
        listeners: &[ListenerView],
    ) -> std::io::Result<Self> {
        Self::new(
            node_id,
            listeners
                .iter()
                .map(|listener| ListenerKey {
                    id: endpoint_id(node_id, listener.protocol, listener.bind),
                    protocol: listener.protocol,
                    bind: listener.bind,
                    configured_public_address: listener.public_address.clone(),
                })
                .collect(),
        )
    }

    /// Reject malformed identity or observed hash collisions instead of applying
    /// one listener's durable address declaration to a different socket tuple.
    pub(in crate::manage) fn validate(&self, node_id: &NodeId) -> std::io::Result<()> {
        if self.listeners.len() > MAX_LISTENERS {
            return Err(invalid("endpoint inventory exceeds capacity"));
        }
        let mut ids = std::collections::HashSet::new();
        for listener in &self.listeners {
            if listener.bind.port() == 0
                || listener.id != endpoint_id(node_id, listener.protocol, listener.bind)
                || !ids.insert(&listener.id)
                || listener
                    .configured_public_address
                    .as_deref()
                    .is_some_and(|address| {
                        !public_address(address).is_ok_and(|canonical| canonical == address)
                    })
            {
                return Err(invalid("invalid or duplicate endpoint inventory listener"));
            }
        }
        if self.digest != inventory_digest(&self.listeners) {
            return Err(invalid(
                "endpoint inventory digest does not match startup configuration",
            ));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = EndpointSettingListener)]
pub(in crate::manage) struct SettingListener {
    pub(in crate::manage) id: ListenerId,
    pub(in crate::manage) protocol: Protocol,
    #[schema(schema_with = contract::listener_bind)]
    pub(in crate::manage) bind: SocketAddr,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(schema_with = contract::nullable_address, required)]
    pub(in crate::manage) configured_public_address: Option<String>,
    pub(in crate::manage) selection: AddressSelection,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(schema_with = contract::nullable_address, required)]
    pub(in crate::manage) public_address: Option<String>,
}
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = EndpointDetachedSetting)]
pub(in crate::manage) struct DetachedSetting {
    pub(in crate::manage) id: ListenerId,
    pub(in crate::manage) protocol: Protocol,
    #[schema(schema_with = contract::listener_bind)]
    pub(in crate::manage) bind: SocketAddr,
    pub(in crate::manage) selection: AddressSelection,
}
/// Versioned management-only projection. Bind remains descriptive and immutable;
/// neither this DTO nor its public address can create a listener or route.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = EndpointSettingsCatalog)]
pub(in crate::manage) struct SettingsCatalog {
    pub(in crate::manage) node_id: NodeId,
    pub(in crate::manage) proxy_running: bool,
    pub(in crate::manage) revision: Revision,
    #[schema(schema_with = contract::endpoint_generation)]
    pub(in crate::manage) generation: String,
    #[schema(schema_with = contract::items::<SettingListener, MAX_LISTENERS>)]
    pub(in crate::manage) listeners: Vec<SettingListener>,
    #[schema(max_items = 256)]
    pub(in crate::manage) detached: Vec<DetachedSetting>,
}
impl SettingsCatalog {
    /// Validate an untrusted management reply against the TLS-selected node and
    /// exact effective-address rules before the browser may copy its URLs.
    pub(in crate::manage) fn validate(&self, node_id: &NodeId) -> std::io::Result<()> {
        if &self.node_id != node_id
            || self.listeners.len() > MAX_LISTENERS
            || self.detached.len() > crate::manage::store::endpoints::MAX_OVERRIDES
            || self.proxy_running && self.listeners.is_empty()
        {
            return Err(invalid("invalid endpoint settings catalog"));
        }
        let inventory = Inventory::new(
            node_id,
            self.listeners
                .iter()
                .map(|item| ListenerKey {
                    id: item.id.clone(),
                    protocol: item.protocol,
                    bind: item.bind,
                    configured_public_address: item.configured_public_address.clone(),
                })
                .collect(),
        )?;
        if inventory.digest != self.generation {
            return Err(invalid(
                "endpoint settings generation differs from startup catalog",
            ));
        }
        let mut ids = std::collections::HashSet::new();
        let mut overrides = 0usize;
        for item in &self.listeners {
            ids.insert(&item.id);
            let effective = match &item.selection {
                AddressSelection::Inherit {} => item.configured_public_address.as_deref(),
                AddressSelection::Hidden {} => {
                    overrides += 1;
                    None
                }
                AddressSelection::Custom {
                    public_address: address,
                } => {
                    overrides += 1;
                    if !public_address(address).is_ok_and(|canonical| canonical == *address) {
                        return Err(invalid("invalid endpoint custom address"));
                    }
                    Some(address.as_str())
                }
            };
            if item.public_address.as_deref() != effective {
                return Err(invalid(
                    "endpoint effective address differs from its declared source",
                ));
            }
        }
        for item in &self.detached {
            if item.bind.port() == 0
                || item.id != endpoint_id(node_id, item.protocol, item.bind)
                || !ids.insert(&item.id)
            {
                return Err(invalid("invalid detached endpoint identity"));
            }
            match &item.selection {
                AddressSelection::Inherit {} => {
                    return Err(invalid("detached endpoint has no override"));
                }
                AddressSelection::Custom {
                    public_address: address,
                } => {
                    if !public_address(address).is_ok_and(|canonical| canonical == *address) {
                        return Err(invalid("invalid detached endpoint address"));
                    }
                }
                AddressSelection::Hidden {} => {}
            }
            overrides += 1;
        }
        if overrides > crate::manage::store::endpoints::MAX_OVERRIDES {
            return Err(invalid("endpoint override catalog exceeds capacity"));
        }
        Ok(())
    }

    pub(in crate::manage) fn new(
        node_id: &NodeId,
        running: bool,
        inventory: &Inventory,
        state: State,
    ) -> std::io::Result<Self> {
        inventory.validate(node_id)?;
        if state.digest != inventory.digest {
            return Err(invalid(
                "endpoint metadata is not synchronized with startup inventory",
            ));
        }
        let mut detached = Vec::new();
        for item in &state.overrides {
            if !inventory
                .listeners
                .iter()
                .any(|listener| listener.id == item.listener_id)
            {
                detached.push(DetachedSetting {
                    id: item.listener_id.clone(),
                    protocol: item.protocol,
                    bind: item.bind,
                    selection: item.selection.clone(),
                });
            }
        }
        let listeners = inventory
            .listeners
            .iter()
            .map(|listener| {
                let selection = state
                    .overrides
                    .iter()
                    .find(|item| item.listener_id == listener.id)
                    .map(|item| item.selection.clone())
                    .unwrap_or(AddressSelection::Inherit {});
                let public_address = match &selection {
                    AddressSelection::Inherit {} => listener.configured_public_address.clone(),
                    AddressSelection::Custom { public_address } => Some(public_address.clone()),
                    AddressSelection::Hidden {} => None,
                };
                SettingListener {
                    id: listener.id.clone(),
                    protocol: listener.protocol,
                    bind: listener.bind,
                    configured_public_address: listener.configured_public_address.clone(),
                    selection,
                    public_address,
                }
            })
            .collect();
        Ok(Self {
            node_id: node_id.clone(),
            proxy_running: running,
            revision: state.revision,
            generation: inventory.digest.clone(),
            listeners,
            detached,
        })
    }
}
