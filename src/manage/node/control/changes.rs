//! A single online write. No input selects a URL, transport identity or retry.
//! Revision and owner epoch are checked on the target in the write transaction.

use super::*;
pub(in crate::manage) use crate::manage::changes::{Edit, Input, Saved, Updated};
use store::{CredentialChange, UserChange};

pub(super) const PATH: &str = "/node/v1/proxy/changes";

pub(super) async fn change(
    State(state): State<Arc<AppState>>,
    Extension(peer): Extension<RemoteAuthorization>,
    _: NoQuery,
    request: axum::extract::Request,
) -> Result<Response, ApiError> {
    let command: Delegated<Input> = request_json(request).await?;
    let saved = state
        .policy
        .change(command.source_administrator_id, Some(peer), command.request)
        .await
        .map_err(storage_error)?;
    POLICY.reply(&state.node_id, saved)
}

pub(super) fn check(command: &Delegated<Input>, saved: &Saved) -> io::Result<()> {
    let call = &command.request;
    let revision = saved.revision;
    if saved.controller_epoch != call.expected_epoch
        || call.expected_revision.next().ok() != Some(revision)
        || saved.applied.is_some() != call.expected_policy_revision().is_some()
    {
        return Err(mismatch());
    }
    match (&call.change, &saved.result) {
        (Edit::User(edit), Updated::Identity(value)) => {
            value.user.validate(revision)?;
            if value.credential.is_some()
                || value.secret.is_some()
                || !matches_user(edit, &value.user)
            {
                return Err(mismatch());
            }
        }
        (Edit::Credential(edit), Updated::Identity(value)) => {
            value.user.validate(revision)?;
            let credential = value.credential.as_ref().ok_or_else(mismatch)?;
            credential.validate(revision)?;
            let issues_secret = match edit {
                CredentialChange::CreateCredential { user_id } if user_id == &value.user.id => true,
                CredentialChange::RotateCredential { id } if id == &credential.id => true,
                CredentialChange::SetCredentialActive { id, active }
                    if id == &credential.id
                        && *active == credential.active
                        && !credential.revoked =>
                {
                    false
                }
                CredentialChange::RevokeCredential { id }
                    if id == &credential.id && credential.revoked =>
                {
                    false
                }
                _ => return Err(mismatch()),
            };
            if value.user.deleted
                || credential.user_id != value.user.id
                || value.secret.is_some() != issues_secret
                || (issues_secret && credential.revoked)
                || value
                    .secret
                    .as_ref()
                    .is_some_and(|secret| !valid_secret(secret))
            {
                return Err(mismatch());
            }
        }
        (Edit::Routing(edit), Updated::Routing(value)) => {
            routing::validate_change(edit, value, revision)?
        }
        (Edit::UserPresets(input), Updated::UserPresets(value)) if input == value => {
            presets::validate_user(value)?
        }
        (Edit::PoolPreset(input), Updated::PoolPreset(value)) if input == value => {}
        (Edit::Admission { accepting }, Updated::Admission { accepting: saved })
            if accepting == saved => {}
        (Edit::Endpoint(edit), Updated::Endpoint { listener_id: saved })
            if edit.listener_id == *saved => {}
        _ => return Err(mismatch()),
    }
    Ok(())
}

fn matches_user(edit: &UserChange, user: &User) -> bool {
    if edit.user_id().is_some_and(|id| id != &user.id) {
        return false;
    }
    match edit {
        UserChange::SetUserActive { active, .. } => !user.deleted && user.active == *active,
        UserChange::DeleteUser { .. } => user.deleted,
        UserChange::CreateUser {
            name,
            protocols,
            concurrent_limit,
        }
        | UserChange::UpdateUser {
            name,
            protocols,
            concurrent_limit,
            ..
        } => {
            // The target reads back the stored protocol set in canonical order.
            !user.deleted
                && &user.name == name
                && user.concurrent_limit == *concurrent_limit
                && user.protocols.len() == protocols.len()
                && user.protocols.iter().all(|p| protocols.contains(p))
        }
    }
}

fn mismatch() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "node change result differs from the request",
    )
}
