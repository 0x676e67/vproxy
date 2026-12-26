//! Project retained operations directly from their authoritative tables. Only
//! sign-ins and password disclosures lack a corresponding mutation receipt.

use std::{io, net::IpAddr, path::Path};

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    UpdateGuard, control, proxy_service, prune_audit, read_node, read_snapshot, sqlite_error,
};
use crate::access::{CredentialId, Id, Revision, revision::Counter};
use crate::manage::{AdminId, NodeId};

const LIMIT: usize = 128;

/// New installations and the explicit v31 upgrade use the same additions.
/// Existing events keep their sequence and have no inferred wall time.
pub(super) fn create_schema(db: &Connection) -> io::Result<()> {
    db.execute_batch(
        "ALTER TABLE proxy_policy_audit ADD COLUMN recorded_at_ms INTEGER;
         ALTER TABLE endpoint_audit ADD COLUMN recorded_at_ms INTEGER;
         ALTER TABLE proxy_service_operations ADD COLUMN recorded_at_ms INTEGER;
         ALTER TABLE peer_audit ADD COLUMN recorded_at_ms INTEGER;
         ALTER TABLE control_ownership ADD COLUMN recorded_at_ms INTEGER;
         CREATE TABLE security_audit(
           sequence INTEGER PRIMARY KEY CHECK(sequence>=1),
           recorded_at_ms INTEGER NOT NULL DEFAULT (round(unixepoch('subsec')*1000)),
           action TEXT NOT NULL CHECK(action IN('login_succeeded','login_failed','read_credential_secret')),
           administrator_id TEXT REFERENCES administrators(id) ON DELETE RESTRICT,
           source_ip TEXT CHECK(length(source_ip) BETWEEN 2 AND 45),
           controller_node_id TEXT REFERENCES peers(node_id) ON DELETE RESTRICT,
           controller_epoch INTEGER CHECK(controller_epoch>=1),
           target_node_id TEXT REFERENCES managed_targets(peer_id) ON DELETE RESTRICT,
           credential_id TEXT CHECK(length(credential_id)=22),
           verifier_revision INTEGER CHECK(verifier_revision>=1),
           CHECK((administrator_id IS NOT NULL)+(controller_node_id IS NOT NULL)=(action<>'login_failed')),
           CHECK((controller_node_id IS NULL)=(controller_epoch IS NULL)),
           CHECK((source_ip IS NULL)=(action='read_credential_secret')),
           CHECK((credential_id IS NOT NULL)=(action='read_credential_secret')),
           CHECK((verifier_revision IS NULL)=(credential_id IS NULL)),
           CHECK(controller_node_id IS NULL OR credential_id IS NOT NULL),
           CHECK(target_node_id IS NULL OR (credential_id IS NOT NULL AND administrator_id IS NOT NULL))
         ) STRICT;"
    ).map_err(|error| sqlite_error("cannot create management audit schema", error))
}

pub(super) fn validate_schema(db: &Connection) -> io::Result<()> {
    db.prepare(QUERY)
        .map(drop)
        .map_err(|error| sqlite_error("cannot inspect management audit schema", error))
}

pub(in crate::manage) fn login(
    gate: &UpdateGuard,
    administrator: Option<&AdminId>,
    peer: IpAddr,
) -> io::Result<()> {
    gate.transaction(|db| {
        db.execute(
            "INSERT INTO security_audit(action, administrator_id, source_ip)
             VALUES (CASE WHEN ?1 IS NULL THEN 'login_failed' ELSE 'login_succeeded' END, ?1, ?2)",
            params![administrator, peer.to_string()],
        )
        .map_err(|error| sqlite_error("cannot audit administrator login", error))?;
        prune_audit(db, "security_audit")
    })
}

/// The serving node records the verified authority. When that authority is a
/// controller, only the controller knows the individual administrator.
pub(super) fn disclosure(
    db: &Connection,
    administrator: Option<&AdminId>,
    controller: Option<(&NodeId, Revision)>,
    target: Option<&NodeId>,
    credential: &CredentialId,
    generation: Revision,
) -> io::Result<()> {
    let (controller, epoch) = controller.unzip();
    db.execute(
        "INSERT INTO security_audit(action, administrator_id, controller_node_id, controller_epoch,
             target_node_id, credential_id, verifier_revision)
         VALUES ('read_credential_secret', ?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            administrator,
            controller,
            epoch,
            target,
            credential,
            generation
        ],
    )
    .map_err(|error| sqlite_error("cannot audit proxy password disclosure", error))?;
    prune_audit(db, "security_audit")
}

pub(in crate::manage) fn target_disclosure(
    gate: &UpdateGuard,
    administrator: &AdminId,
    target: &NodeId,
    credential: &CredentialId,
    generation: Revision,
) -> io::Result<()> {
    gate.transaction(|db| {
        disclosure(
            db,
            Some(administrator),
            None,
            Some(target),
            credential,
            generation,
        )
    })
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum AuditSource {
    Administrator,
    Controller,
    Automation,
    LocalOperator,
    Unauthenticated,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum AuditAction {
    LoginSucceeded,
    LoginFailed,
    ReadCredentialSecret,
    ChangePassword,
    ResetPassword,
    CreateUser,
    UpdateUser,
    EnableUser,
    DisableUser,
    DeleteUser,
    CreateCredential,
    EnableCredential,
    DisableCredential,
    RotateCredential,
    RevokeCredential,
    CreatePrefix,
    RetirePrefix,
    CreateAddress,
    SetAddressState,
    CreatePool,
    SetPoolState,
    AddPoolMember,
    RemovePoolMember,
    SetRoutePermission,
    SetUserPresets,
    SetPoolPreset,
    PauseAdmission,
    ResumeAdmission,
    RegisterPeer,
    UpdatePeer,
    EnablePeer,
    DisablePeer,
    RevokePeerCertificate,
    RegisterTarget,
    UpdateTarget,
    SetTargetState,
    RetireTarget,
    DelegateControl,
    TakeControl,
    CreateAutomationPrincipal,
    RotateAutomationPrincipal,
    RevokeAutomationPrincipal,
    InheritEndpoint,
    CustomEndpoint,
    HiddenEndpoint,
    SaveEnabledService,
    SaveDisabledService,
}

pub(in crate::manage) type ResourceId = Id<()>;

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct AuditLogEntry {
    action: AuditAction,
    source: AuditSource,
    /// Local administrator, authenticated controller node or automation principal.
    #[schema(required)]
    actor_id: Option<ResourceId>,
    /// Controller epoch or automation key generation.
    #[schema(required)]
    actor_revision: Option<Revision>,
    /// Attributed by the controller, when supplied by the node protocol.
    #[schema(required)]
    source_administrator_id: Option<AdminId>,
    #[schema(required, value_type = Option<String>, max_length = 45)]
    source_ip: Option<IpAddr>,
    /// For a password read through a registered target.
    #[schema(required)]
    target_node_id: Option<NodeId>,
    #[schema(required)]
    resource_id: Option<ResourceId>,
    /// Revision of the affected resource, or credential generation for a disclosure.
    #[schema(required)]
    revision: Option<Revision>,
    /// Sequence within the original table. Only comparable within that table.
    sequence: Revision,
    #[schema(required)]
    observed_at_unix_ms: Option<Counter>,
    /// Last recorded result of applying this service operation.
    #[schema(required)]
    service_outcome: Option<proxy_service::Outcome>,
}

#[derive(Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct AuditLogPage {
    #[schema(max_items = 128)]
    items: Vec<AuditLogEntry>,
    truncated: bool,
}

// Keep the actor separate from the affected resource. In particular a password
// reset or automation key rotation uses local file authority. Never join the
// current owner or the current user name to a historical event.
const QUERY: &str = "
    WITH events(kind, seq, observed, action, resource_id, rev, administrator,
                controller, epoch, source_administrator_id, principal, generation,
                source_ip, target_node_id, service_outcome) AS (
        SELECT 'policy', policy_revision, recorded_at_ms, action, resource_id, policy_revision,
               administrator_id, controller_node_id, controller_epoch, source_administrator_id,
               automation_principal_id, automation_generation, NULL, NULL, NULL
        FROM proxy_policy_audit
        UNION ALL
        SELECT 'security', sequence, recorded_at_ms, action, credential_id, verifier_revision,
               administrator_id, controller_node_id, controller_epoch, NULL,
               NULL, NULL, source_ip, target_node_id, NULL
        FROM security_audit
        UNION ALL
        SELECT 'password', sequence, recorded_at*1000, action, administrator_id, NULL,
               CASE WHEN action='change_password' THEN administrator_id END,
               NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
        FROM administrator_audit
        UNION ALL
        SELECT 'target', sequence, recorded_at*1000,
               CASE WHEN action='state' THEN 'set_target_state' ELSE action||'_target' END,
               peer_id, target_revision, administrator_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
        FROM controller_audit
        UNION ALL
        SELECT 'peer', sequence, recorded_at_ms,
               CASE WHEN action='revoke' THEN 'revoke_peer_certificate' ELSE action||'_peer' END,
               node_id, authorization_revision, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
        FROM peer_audit
        UNION ALL
        SELECT 'ownership', epoch, recorded_at_ms,
               CASE WHEN controller_node_id IS NULL THEN 'take_control' ELSE 'delegate_control' END,
               controller_node_id, epoch, administrator_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
        FROM control_ownership WHERE epoch>1
        UNION ALL
        SELECT 'automation', sequence, observed_at, action||'_automation_principal',
               principal_id, generation, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
        FROM automation_audit
        UNION ALL
        SELECT 'endpoint', sequence, recorded_at_ms, selection||'_endpoint', listener_id, sequence,
               administrator_id, controller_node_id, controller_epoch, source_administrator_id,
               NULL, NULL, NULL, NULL, NULL
        FROM endpoint_audit
        UNION ALL
        SELECT 'service', revision, recorded_at_ms,
               CASE WHEN enabled THEN 'save_enabled_service' ELSE 'save_disabled_service' END,
               NULL, revision, administrator_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, outcome
        FROM proxy_service_operations
    )
    SELECT action, CASE WHEN controller IS NOT NULL THEN 'controller'
                        WHEN principal IS NOT NULL THEN 'automation'
                        WHEN administrator IS NOT NULL THEN 'administrator'
                        WHEN action='login_failed' THEN 'unauthenticated'
                        ELSE 'local_operator' END AS source,
           coalesce(controller,principal,administrator) AS actor_id,
           CAST(coalesce(epoch,generation) AS TEXT) AS actor_revision,
           source_administrator_id, source_ip, target_node_id, resource_id,
           CAST(rev AS TEXT) AS revision, CAST(seq AS TEXT) AS sequence,
           CAST(observed AS TEXT) AS observed_at_unix_ms, service_outcome
    FROM events
    WHERE (?1 IS NULL OR resource_id=?1)
      AND (?2 IS NULL OR (kind='policy' AND seq=?2))
    ORDER BY observed DESC, kind, seq DESC LIMIT ?3";

pub(in crate::manage) fn list(
    directory: &Path,
    actor: &AdminId,
    resource: Option<&ResourceId>,
    policy_revision: Option<Revision>,
) -> io::Result<AuditLogPage> {
    read_snapshot(directory, |db| {
        read_node(db)?;
        control::check_administrator(db, actor)?;
        let mut statement = db
            .prepare(QUERY)
            .map_err(|error| sqlite_error("cannot prepare management audit", error))?;
        let rows = statement
            .query(params![resource, policy_revision, LIMIT + 1])
            .map_err(|error| sqlite_error("cannot query management audit", error))?;
        let mut items = serde_rusqlite::from_rows(rows)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| sqlite_error("cannot read management audit", error))?;
        let truncated = items.len() > LIMIT;
        items.truncate(LIMIT);
        Ok(AuditLogPage { items, truncated })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manage::store::{self, CredentialChange, admission::Authority, update_lock};

    #[test]
    fn upgrade_preserves_undated_revisions_and_audits_a_disclosure()
    -> Result<(), Box<dyn std::error::Error>> {
        let node = store::TestNode::new()?;
        let backups = store::TestNode::new()?;
        let dir = &node.directory;
        let admin = &node.administrator;
        let created = store::fixture_identity(&update_lock(dir)?, &node.writer())?;
        let id = created.credential.id;
        let resource = id.parse()?;
        store::open_existing(dir, true)?.execute_batch(
            "DROP TABLE security_audit;
             ALTER TABLE proxy_policy_audit DROP COLUMN recorded_at_ms;
             ALTER TABLE endpoint_audit DROP COLUMN recorded_at_ms;
             ALTER TABLE proxy_service_operations DROP COLUMN recorded_at_ms;
             ALTER TABLE peer_audit DROP COLUMN recorded_at_ms;
             ALTER TABLE control_ownership DROP COLUMN recorded_at_ms;
             PRAGMA user_version=31;",
        )?;
        assert!(store::recovery::startup(dir).is_err());
        assert!(store::upgrade(dir, &backups.directory).is_err());
        let backup = backups.directory.join("before");
        assert_eq!(store::upgrade(dir, &backup)?.node_id, node.id);
        assert_eq!(store::verify_backup(&backup)?.schema_version, 31);
        let revision = Revision::new(3)?;
        let old = list(dir, admin, Some(&resource), Some(revision))?;
        assert_eq!(old.items.len(), 1);
        assert!(old.items[0].observed_at_unix_ms.is_none());
        assert!(matches!(old.items[0].action, AuditAction::CreateCredential));
        store::apply_policy(
            &update_lock(dir)?,
            &node.writer(),
            revision,
            CredentialChange::SetCredentialActive {
                id: id.clone(),
                active: false,
            },
        )?;
        let secret = store::secrets::reveal(
            dir,
            &Authority::Local(admin.clone()),
            &node.assertion(),
            &created.user.id,
            &id,
            Revision::INITIAL,
        )?;
        let page = list(dir, admin, Some(&resource), None)?;
        assert_eq!(page.items.len(), 3);
        assert!(
            page.items[..2]
                .iter()
                .all(|row| row.observed_at_unix_ms.is_some())
        );
        assert!(
            page.items
                .iter()
                .any(|row| matches!(row.action, AuditAction::ReadCredentialSecret))
        );
        assert!(!serde_json::to_string(&page)?.contains(secret.value.as_str()));
        let after = store::create_backup(dir, &backups.directory.join("after"))?;
        assert_eq!(
            after.schema_version,
            store::recovery::startup(dir)?.0.schema_version
        );
        Ok(())
    }
}
