import type { AlertPage, OperationAlert, NodeAlertPage } from "./alerts";

export const ALERT_NODE = "A".repeat(22);
export const ALERT_RESOURCE = "AQEBAQEBAQEBAQEBAQEBAQ";
export const ALERT_BOOT = "AgICAgICAgICAgICAgICAg";
export const ALERT_PEER = "AwMDAwMDAwMDAwMDAwMDAw";
export const alertEvidence = {
  id: "1",
  origin_node_id: ALERT_NODE,
  resource_id: null,
  check: null,
  target: null,
  status: "active" as const,
  first_observed_at_unix_ms: "1780000000000",
  last_observed_at_unix_ms: "1780000001000",
  ended_at_unix_ms: null,
  age_millis: "10",
  evidence_sequence: "2",
  evidence_fresh: true,
};

type EgressAlert = Extract<
  NodeAlertPage["items"][number],
  { kind: "egress_check" }
>;
export function alertFixture(
  overrides: Partial<EgressAlert> = {},
): EgressAlert {
  return {
    ...alertEvidence,
    kind: "egress_check",
    resource_id: ALERT_RESOURCE,
    check: "tcp",
    target: "198.51.100.10:443",
    code: "egress_connection_refused",
    ...overrides,
  };
}
export function remoteObservationFixture(origin = ALERT_PEER): OperationAlert {
  return {
    ...alertEvidence,
    id: "2",
    kind: "remote_observation",
    origin_node_id: origin,
    code: "remote_observation_unavailable",
    evidence_fresh: false,
  };
}
export function alertPageFixture(
  overrides: Partial<AlertPage> = {},
): AlertPage {
  return {
    boot_id: ALERT_BOOT,
    revision: "1",
    observed_at_unix_ms: "1780000001000",
    age_millis: "10",
    collection_error: false,
    active_count: 1,
    recent_count: 0,
    dropped: "0",
    coverage: {
      local_egress: true,
      local_traffic: true,
      local_proxy_expected: true,
      local_management_https: false,
      local_node_tls: false,
      local_proxy_tls: false,
      remote_cached: true,
      remote_observation: false,
    },
    items: [alertFixture()],
    next_cursor: null,
    ...overrides,
  };
}

export function nodeAlertPageFixture(
  overrides: Partial<NodeAlertPage> = {},
): NodeAlertPage {
  const page = alertPageFixture();
  const {
    remote_cached: _cached,
    remote_observation: _observation,
    ...coverage
  } = page.coverage;
  return {
    ...page,
    node_id: ALERT_PEER,
    coverage,
    items: [alertFixture({ origin_node_id: overrides.node_id ?? ALERT_PEER })],
    ...overrides,
  };
}
