//! Management projections shared by browser and node APIs. A one-time
//! credential belongs only to the direct write response.
//!
//! These types do not grant authority. Clients validate numeric and relationship
//! invariants within their own authenticated transport; node mTLS authorization
//! is separate from the read-only Bearer API. Each transport bounds its replies.

use crate::access::{AddressId, CredentialId, Id, Name, PoolId, PrefixId, Revision, UserId};
use std::{io, net::IpAddr};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{NodeId, contract, store};
pub(super) use crate::access::CredentialView as Credential;
pub(super) use crate::access::UserRecord as User;
pub(super) use crate::access::revision::number;
use crate::access::routing::{self, AddressFamily, ResourceState, RoutePermission};

/// One snapshot binds owner, revision and counts to the selected node.
/// The durable receipt can outlive the running proxy that published it.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProxyPolicy)]
pub(super) struct Policy {
    pub(super) node_id: NodeId,
    // An explicit deserializer keeps null valid but rejects a missing key.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    pub(super) controller_node_id: Option<NodeId>,
    pub(super) controller_epoch: Revision,
    pub(super) saved_revision: Revision,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    pub(super) applied_revision: Option<Revision>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    pub(super) durable_applied_revision: Option<Revision>,
    pub(super) proxy_running: bool,
    #[schema(schema_with = contract::count::<{ crate::access::MAX_USERS }>)]
    pub(super) user_count: u32,
    #[schema(schema_with = contract::count::<{ crate::access::MAX_CREDENTIALS }>)]
    pub(super) credential_count: u32,
}

pub(super) fn parse_object<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> serde_json::Result<T> {
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let value = object(&mut decoder)?;
    decoder.end()?;
    Ok(value)
}

/// Serde structs also accept positional sequences. Require named fields at
/// each request boundary without buffering a second copy of the JSON.
pub(super) fn object<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<T, D::Error> {
    use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
    use std::{fmt, marker::PhantomData};

    struct Object<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    input.deserialize_map(Object(PhantomData))
}

/// The credential ID comes from the URL. Both reading paths bind it to
/// the selected user and the generation the administrator actually saw.
#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProxyPasswordRead)]
pub(super) struct SecretRequest {
    pub(super) expected_node_id: NodeId,
    pub(super) user_id: UserId,
    pub(super) controller_epoch: Revision,
    pub(super) verifier_revision: Revision,
}

/// Plaintext moves directly from an authorized current-generation read into
/// the response. Keep the value out of Debug and listing projections.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProxyPassword)]
pub(super) struct CredentialSecret {
    pub(super) credential_id: CredentialId,
    pub(super) user_id: UserId,
    pub(super) verifier_revision: Revision,
    #[schema(schema_with = contract::proxy_secret)]
    pub(super) secret: Zeroizing<String>,
}

impl From<store::secrets::Secret> for CredentialSecret {
    fn from(value: store::secrets::Secret) -> Self {
        Self {
            credential_id: value.credential_id,
            user_id: value.user_id,
            verifier_revision: value.verifier_revision,
            secret: value.value,
        }
    }
}

#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct IdentityUpdate {
    pub(super) user: User,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    pub(super) credential: Option<Credential>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(schema_with = contract::nullable_secret, required)]
    pub(super) secret: Option<Zeroizing<String>>,
}

impl From<User> for IdentityUpdate {
    fn from(user: User) -> Self {
        Self {
            user,
            credential: None,
            secret: None,
        }
    }
}

impl From<store::CredentialUpdate> for IdentityUpdate {
    fn from(value: store::CredentialUpdate) -> Self {
        Self {
            user: value.user,
            credential: Some(value.credential),
            secret: value.secret,
        }
    }
}

#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Prefix {
    pub(super) id: PrefixId,
    pub(super) name: Name,
    #[schema(schema_with = contract::routing_cidr)]
    pub(super) cidr: String,
    pub(super) retired: bool,
    pub(super) revision: Revision,
}
impl From<routing::PrefixRecord> for Prefix {
    fn from(value: routing::PrefixRecord) -> Self {
        Self {
            id: value.id,
            name: value.name,
            cidr: value.cidr.to_string(),
            retired: value.retired,
            revision: value.revision,
        }
    }
}

#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Address {
    pub(super) id: AddressId,
    pub(super) name: Name,
    #[schema(schema_with = contract::routing_ip)]
    pub(super) ip: IpAddr,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    pub(super) prefix_id: Option<PrefixId>,
    pub(super) state: ResourceState,
    pub(super) revision: Revision,
}
impl From<routing::AddressRecord> for Address {
    fn from(value: routing::AddressRecord) -> Self {
        Self {
            id: value.id,
            name: value.name,
            ip: value.ip,
            prefix_id: value.prefix_id,
            state: value.state,
            revision: value.revision,
        }
    }
}

/// Pool pages never inline an arbitrarily large membership list.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Pool {
    pub(super) id: PoolId,
    pub(super) name: Name,
    pub(super) family: AddressFamily,
    pub(super) state: ResourceState,
    #[schema(schema_with = contract::count::<{ routing::MAX_ADDRESSES }>)]
    pub(super) member_count: usize,
    pub(super) revision: Revision,
}
impl From<routing::PoolRecord> for Pool {
    fn from(value: routing::PoolRecord) -> Self {
        Self {
            id: value.id,
            name: value.name,
            family: value.family,
            state: value.state,
            member_count: value.members.len(),
            revision: value.revision,
        }
    }
}

impl From<store::routing::PoolSummary> for Pool {
    fn from(summary: store::routing::PoolSummary) -> Self {
        Self {
            member_count: summary.member_count,
            ..summary.pool.into()
        }
    }
}

/// One resource and the policy revision read in the same snapshot.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Versioned<T> {
    pub(super) revision: Revision,
    #[schema(schema_with = contract::reference::<T>)]
    pub(super) item: T,
}

impl<T, U: From<T>> From<(Revision, T)> for Versioned<U> {
    fn from((revision, item): (Revision, T)) -> Self {
        Self {
            revision,
            item: item.into(),
        }
    }
}

/// One bounded page; a revision is not a coherent multi-request snapshot over
/// legacy pagination. Search continuations carry their separate bindings.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Page<T, Cursor = Id<T>> {
    pub(super) revision: Revision,
    #[schema(schema_with = contract::items::<T, { super::api::pagination::MAX_LIMIT as usize }>)]
    pub(super) items: Vec<T>,
    // A generic cursor can be an opaque scalar. Keep its named schema and the terminal null.
    #[serde(
        deserialize_with = "Deserialize::deserialize",
        bound(deserialize = "Cursor: Deserialize<'de>")
    )]
    #[schema(schema_with = contract::optional::<Cursor>, required)]
    pub(super) next_cursor: Option<Cursor>,
}

impl<T, K> Page<T, Id<K>> {
    /// Project routing records without changing the ID used to continue the page.
    pub(super) fn project<U: From<T>>(self) -> Page<U, Id<K>> {
        Page {
            revision: self.revision,
            items: self.items.into_iter().map(U::from).collect(),
            next_cursor: self.next_cursor,
        }
    }

    /// Check a reply against the requested bounds and the last returned ID.
    /// Search continuations have separate node and query bindings.
    pub(super) fn check(
        &self,
        request: &store::PageRequest<Id<K>>,
        identify: impl Fn(&T) -> io::Result<&Id<K>>,
    ) -> io::Result<()> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "inconsistent catalog page");
        if self.items.len() > request.limit as usize {
            return Err(invalid());
        }
        let mut previous = request.after.as_ref();
        for item in &self.items {
            let id = identify(item)?;
            if previous.is_some_and(|prior| id <= prior) {
                return Err(invalid());
            }
            previous = Some(id);
        }
        if let Some(cursor) = self.next_cursor.as_ref()
            && (self.items.len() != request.limit as usize || Some(cursor) != previous)
        {
            return Err(invalid());
        }
        Ok(())
    }
}

impl Page<User> {
    pub(super) fn check_users(
        &self,
        request: &store::PageRequest<UserId>,
        include_deleted: bool,
    ) -> io::Result<()> {
        self.check(request, |user| {
            user.validate(self.revision)?;
            if !include_deleted && user.deleted {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "deleted user on active user page",
                ));
            }
            Ok(&user.id)
        })
    }
}

/// The changed resource as saved in this transaction.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
#[schema(as = RoutingEntity)]
pub(super) enum Entity {
    Prefix(Prefix),
    Address(Address),
    Pool(Pool),
    Permission(RoutePermission),
}
