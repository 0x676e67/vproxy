import { ManagementClient, type NodeView, type SessionView } from "./client";
import type { Target } from "./targets";
import type { PolicyStatus, ProxyCredential, ProxyUser } from "./proxy";

/** Test-only JSON transport fixtures; production entry points do not import this module. */
export const sessionFixture = (username = "operator"): SessionView => ({
  administrator: { id: "A".repeat(22), username },
  csrf_token: "B".repeat(43),
  expires_at: Math.floor(Date.now() / 1000) + 3600,
});
export const jsonResponse = (value: unknown, status = 200) =>
  new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });

export const responseClient = (value: unknown, status = 200) =>
  new ManagementClient(
    async () => jsonResponse(value, status),
    () => true,
  );

export function nodeFixture(
  nodeId: string,
  fields: Partial<NodeView> = {},
): NodeView {
  return {
    node_id: nodeId,
    name: "Local fixture",
    version: "test",
    os: "linux",
    arch: "x86_64",
    capabilities: ["local_administration"],
    ...fields,
  };
}

export function policyFixture(
  nodeId: string,
  fields: Partial<PolicyStatus> = {},
): PolicyStatus {
  return {
    node_id: nodeId,
    controller_node_id: null,
    controller_epoch: "1",
    saved_revision: "1",
    applied_revision: null,
    durable_applied_revision: null,
    proxy_running: false,
    user_count: 0,
    credential_count: 0,
    ...fields,
  };
}

export const LOCAL = "AAECAwQFBgcICQoLDA0ODw";
export const PEER = "EBESExQVFhcYGRobHB0eHw";
export const JOB = "ICEiIyQlJicoKSorLC0uLw";
export const user: ProxyUser = {
  id: "AQEBAQEBAQEBAQEBAQEBAQ",
  name: "用户 + / %_",
  active: true,
  deleted: false,
  protocols: ["http"],
  concurrent_limit: 8,
  revision: "1",
};
export const credential: ProxyCredential = {
  id: "AgICAgICAgICAgICAgICAg",
  user_id: user.id,
  login: `vp2_${"02".repeat(16)}`,
  syntax_version: 2,
  active: true,
  revoked: false,
  verifier_revision: "1",
};

export const targetFixture = (fields: Partial<Target> = {}): Target => ({
  node_id: PEER,
  name: "Child",
  origin: "https://child.example",
  server_ip: null,
  state: "active",
  revision: "4",
  observed: null,
  rollback_detected: false,
  ...fields,
});
