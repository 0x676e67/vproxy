//! Preset reads check the current policy owner on the target.
//! The catalog describes the running backend. Grants are separate policy data.

use super::*;
use crate::access::{PoolId, Revision, UserId};
use crate::manage::NodeId;
use crate::{
    access::{
        presets as model,
        schema::{choices, fixed_revision, version},
    },
    ebpf::{Config, Profile},
    manage::{contract, views::Versioned},
};

const CAPABILITY_VERSION: u8 = 1;
const ABI_VERSION: u8 = 1;
const PRESET_REVISION: Revision = Revision::INITIAL;

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(in crate::manage) enum PresetOperation {
    HttpForward,
    HttpConnect,
    Socks5Connect,
}

impl PresetOperation {
    const ALL: [Self; 3] = [Self::HttpForward, Self::HttpConnect, Self::Socks5Connect];
}

fn full_list<T: utoipa::ToSchema, const N: usize>() -> utoipa::openapi::schema::ArrayBuilder {
    choices::<T, N>().min_items(Some(N))
}

/// Ready reports an attached engine and the complete built-in vocabulary.
/// Each connection still depends on the route's MSS and receive buffer limits.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum PresetBackend {
    Ready {
        #[schema(schema_with = version::<ABI_VERSION>)]
        abi_version: u8,
        #[schema(schema_with = full_list::<Profile, { Profile::ALL.len() }>)]
        available_presets: [Profile; Profile::ALL.len()],
        #[schema(schema_with = full_list::<PresetOperation, { PresetOperation::ALL.len() }>)]
        operations: [PresetOperation; PresetOperation::ALL.len()],
    },
    // Empty struct variants reject stray fields from a peer. Serde's internally
    // tagged unit variants would silently consume them.
    NotConfigured {},
    FeatureDisabled {},
    PlatformUnsupported {},
    ProxyUnavailable {},
}

/// The process's running TCP backend. Policy grants are independent of startup
/// capability and can be configured while the engine is unavailable.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct PresetCatalog {
    node_id: NodeId,
    #[schema(schema_with = version::<CAPABILITY_VERSION>)]
    capability_version: u8,
    #[schema(schema_with = fixed_revision::<{ PRESET_REVISION.get() }>)]
    preset_revision: Revision,
    backend: PresetBackend,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(schema_with = contract::observation_time, required)]
    observed_at_unix_ms: Option<u64>,
}

pub(in crate::manage) fn preset_catalog(
    node_id: &NodeId,
    config: Option<&Config>,
) -> PresetCatalog {
    let backend = match config {
        None => PresetBackend::ProxyUnavailable {},
        Some(config) if config.is_active() => PresetBackend::Ready {
            abi_version: ABI_VERSION,
            available_presets: Profile::ALL,
            operations: PresetOperation::ALL,
        },
        Some(_) if !cfg!(target_os = "linux") => PresetBackend::PlatformUnsupported {},
        Some(_) if !cfg!(feature = "ebpf") => PresetBackend::FeatureDisabled {},
        Some(_) => PresetBackend::NotConfigured {},
    };
    PresetCatalog {
        node_id: node_id.to_owned(),
        capability_version: CAPABILITY_VERSION,
        preset_revision: PRESET_REVISION,
        backend,
        observed_at_unix_ms: crate::manage::traffic::now(),
    }
}

const CATALOG_PATH: &str = "/node/v1/proxy/presets";

pub(super) fn routes() -> Router<Arc<AppState>> {
    Router::new().route(CATALOG_PATH, get(catalog))
}

async fn catalog(
    State(state): State<Arc<AppState>>,
    Extension(authorization): Extension<RemoteAuthorization>,
    _: NoQuery,
) -> Result<Response, ApiError> {
    let policy = &state.policy;
    let observed = policy.clone();
    let id = state.node_id.clone();
    let data = policy
        .read(move |directory| {
            store::remote_authorized(directory, &authorization, || {
                Ok(preset_catalog(&id, observed.preset_config()))
            })
        })
        .await
        .map_err(storage_error)?;
    POLICY.reply(&state.node_id, data)
}

impl Query<Versioned<model::UserPreset>> {
    pub(in crate::manage) fn user_presets(user_id: UserId) -> Self {
        let path = format!("{PREFIX}/users/{user_id}/presets");
        Self::get(path, POLICY, move |value, _| {
            validate_user(&value.item)?;
            if value.item.user_id != user_id {
                return Err(invalid("preset configuration belongs to another user"));
            }
            Ok(())
        })
    }
}

impl Query<Versioned<model::PoolPreset>> {
    pub(in crate::manage) fn pool_preset(pool_id: PoolId) -> Self {
        let path = format!("{PREFIX}/pools/{pool_id}/presets");
        Self::get(path, POLICY, move |value, _| {
            if value.item.pool_id != pool_id {
                return Err(invalid("preset configuration belongs to another pool"));
            }
            Ok(())
        })
    }
}

impl Query<PresetCatalog> {
    pub(in crate::manage) fn preset_catalog() -> Self {
        Self::get(CATALOG_PATH.into(), POLICY, validate_catalog)
    }
}

pub(super) fn validate_user(value: &model::UserPreset) -> io::Result<()> {
    model::allowed_mask(value).map_err(|_| invalid("invalid preset grants"))?;
    Ok(())
}

// Serde enforces the exact length. Membership then proves both completeness
// and uniqueness, regardless of a peer's display order.
fn complete<T: PartialEq, const N: usize>(values: &[T; N], expected: &[T; N]) -> bool {
    expected.iter().all(|item| values.contains(item))
}

fn validate_catalog(value: &PresetCatalog, peer: &NodeId) -> io::Result<()> {
    if &value.node_id != peer
        || value.capability_version != CAPABILITY_VERSION
        || value.preset_revision != PRESET_REVISION
        || value
            .observed_at_unix_ms
            .is_some_and(|value| value > 9_007_199_254_740_991)
    {
        return Err(invalid("invalid preset catalog identity or version"));
    }
    if let PresetBackend::Ready {
        abi_version,
        available_presets,
        operations,
    } = &value.backend
        && (*abi_version != ABI_VERSION
            || !complete(available_presets, &Profile::ALL)
            || !complete(operations, &PresetOperation::ALL))
    {
        return Err(invalid("inconsistent preset catalog availability"));
    }
    Ok(())
}

#[test]
fn peer_catalog_accepts_reordering_but_requires_the_whole_set() {
    let peer = &NodeId::from_bytes([0; 16]);
    let mut catalog = preset_catalog(peer, None);
    let ready = |available_presets| PresetBackend::Ready {
        abi_version: ABI_VERSION,
        available_presets,
        operations: PresetOperation::ALL,
    };
    let mut profiles = Profile::ALL;
    profiles.reverse();
    catalog.backend = ready(profiles);
    assert!(validate_catalog(&catalog, peer).is_ok());
    assert!(validate_catalog(&catalog, &NodeId::from_bytes([1; 16])).is_err());
    profiles[0] = profiles[1];
    catalog.backend = ready(profiles);
    assert!(validate_catalog(&catalog, peer).is_err());
}
