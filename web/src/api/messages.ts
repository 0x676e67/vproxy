import type { MessageKey } from "../hooks/useMessages";
import type { ApiError } from "./client";
import type { PolicyStatus } from "./proxy";

/** Only this observation's live state counts. A durable receipt can describe a
 * previous process and must not turn stopped or unavailable admission green. */
export function policyState(policy: PolicyStatus) {
  if (!policy.proxy_running) return "users.apiOnly";
  if (policy.applied_revision === null) return "users.degraded";
  return policy.applied_revision === policy.saved_revision
    ? "users.running"
    : "users.pending";
}

const serverMessages = new Map<string, MessageKey>([
  ["credential_secret_not_saved", "users.passwordNotSaved"],
  ["credential_secret_changed", "users.passwordChanged"],
  ["credential_secret_key_unavailable", "users.passwordKeyUnavailable"],
  ["credential_secret_invalid", "users.passwordInvalid"],
  ["invalid_proxy_secret", "users.invalid"],
  ["invalid_service_configuration", "service.invalid"],
  ["service_configuration_changed", "service.changed"],
  ["service_operation_changed", "service.unconfirmed"],
  ["service_operation_pending", "service.receipt.pending"],
  ["service_startup_managed", "service.startup"],
  ["service_busy", "service.busy"],
  ["service_runtime_changed", "service.changed"],
  ["service_unavailable", "service.unavailable"],
  ["invalid_webhook", "notifications.invalid"],
  ["webhook_changed", "notifications.changed"],
  ["webhook_denied", "users.denied"],
  ["invalid_alert_history", "alerts.invalidQuery"],
  ["alert_history_conflict", "alertEvents.conflict"],
  ["alert_history_not_queryable", "alertEvents.missing"],
  ["alert_history_denied", "users.denied"],
  ["alert_history_capacity", "alertEvents.storeCapacity"],
  ["proxy_runtime_unavailable", "runtime.unavailable"],
  ["proxy_admission_not_paused", "runtime.pausedRequired"],
  ["proxy_policy_unavailable", "users.unavailable"],
  ["proxy_restart_required", "runtime.restart"],
  ["invalid_credentials", "auth.invalidCredentials"],
  ["login_rate_limited", "auth.rateLimited"],
  ["authentication_busy", "auth.busy"],
  ["password_change_busy", "auth.busy"],
  ["invalid_password_input", "account.password.policy"],
  ["invalid_host", "api.origin"],
  ["invalid_origin", "api.origin"],
  ["invalid_csrf", "api.csrf"],
  ["policy_conflict", "users.conflict"],
  ["policy_denied", "users.denied"],
  ["resource_not_found", "users.notFound"],
  ["invalid_policy", "users.invalid"],
  ["invalid_operation", "users.invalid"],
  ["operation_conflict", "users.conflict"],
  ["operation_denied", "users.denied"],
  ["operation_not_queryable", "users.operationUnavailable"],
  ["operation_capacity", "users.operationCapacity"],
  ["invalid_user_search", "users.searchInvalid"],
  ["invalid_user_search_cursor", "users.searchChanged"],
  ["user_search_changed", "users.searchChanged"],
  ["invalid_json", "api.invalidRequest"],
  ["invalid_query", "api.invalidRequest"],
  ["invalid_resource_id", "api.invalidRequest"],
  ["invalid_request", "api.invalidRequest"],
  ["invalid_revision", "service.revisionExhausted"],
  ["policy_busy", "users.busy"],
  ["policy_unavailable", "users.unavailable"],
  ["policy_publication_failed", "users.unavailable"],
  ["resource_managed", "control.locallyManaged"],
  ["owner_conflict", "control.changed"],
  ["node_control_denied", "control.denied"],
  ["peer_not_authorized", "control.denied"],
  ["controller_epoch_changed", "control.changed"],
  ["target_changed", "control.changed"],
  ["node_change_unknown", "change.unknown"],
  ["node_control_unavailable", "control.unavailable"],
  ["node_unavailable", "control.unavailable"],
  ["node_timeout", "control.timeout"],
  ["node_busy", "users.busy"],
  ["health_unavailable", "resources.healthUnavailable"],
  ["alerts_changed", "alerts.changed"],
  ["invalid_alert_query", "alerts.invalidQuery"],
  ["alerts_unavailable", "alerts.unavailable"],
  ["access_log_unavailable", "logs.unavailable"],
  ["invalid_traffic_query", "traffic.invalidQuery"],
  ["traffic_busy", "traffic.busy"],
  ["traffic_unavailable", "traffic.unavailable"],
  ["traffic_remote_unavailable", "traffic.remoteUnavailable"],
  ["traffic_changed", "traffic.changed"],
  ["remote_traffic_unsupported", "traffic.source.unsupported"],
  ["remote_traffic_unavailable", "traffic.remoteUnavailable"],
  ["remote_traffic_not_authorized", "traffic.source.not_authorized"],
  ["remote_traffic_continuity_error", "traffic.source.continuity_error"],
  ["node_protocol_unsupported", "resources.upgradeTarget"],
  ["invalid_endpoint", "connections.hostRule"],
  ["endpoint_revision_changed", "connections.declarationChanged"],
  ["endpoint_configuration_changed", "connections.declarationChanged"],
  ["endpoint_capacity", "connections.endpointCapacity"],
  ["preset_operation_unsupported", "presets.operationUnsupported"],
  ["preset_unavailable", "presets.unavailable"],
]);

/** Display only our translated messages, never server-supplied error text. */
export function errorMessage(error: ApiError): MessageKey {
  switch (error.kind) {
    case "https":
      return "auth.httpsRequired";
    case "network":
      return "api.network";
    case "format":
      return "api.format";
    case "server":
      return serverMessages.get(error.code ?? "") ?? "api.server";
  }
}
