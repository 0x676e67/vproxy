import type { ManagementClient } from "./client";
import type { WriteResult } from "./contract";
import { ApiError } from "./error";
import type { PolicyStatus } from "./proxy";
import { targetEligible, type Target } from "./targets";

export interface PolicyContext {
  policy: PolicyStatus;
  target: Target | null;
  localNodeId: string;
}

export interface ChangeScope {
  target: Target | null;
  node: string;
  epoch: string;
  revision: string;
}
export type Saved = Pick<WriteResult<"/proxy/changes">, "revision" | "applied">;

export function policyWritable(context: PolicyContext | null): boolean {
  return (
    !!context &&
    controlsProxy(
      context.target,
      context.policy.controller_node_id,
      context.localNodeId,
    )
  );
}
export function controlsProxy(
  target: Target | null,
  owner: string | null,
  localNodeId: string,
) {
  if (!target) return owner === null;
  return targetEligible(target) && owner === localNodeId;
}
/** The settings revision belongs to the endpoint list. Other edits use the policy revision. */
export function policyScope(
  context: PolicyContext,
  revision = context.policy.saved_revision,
): ChangeScope {
  if (!policyWritable(context))
    throw new ApiError("server", "node_control_denied", 403);
  return {
    target: context.target,
    node: context.policy.node_id,
    epoch: context.policy.controller_epoch,
    revision,
  };
}

export async function readPolicyContext(
  client: ManagementClient,
  peer: string | null,
  signal: AbortSignal,
): Promise<PolicyContext> {
  const localNodeId =
    peer === null ? null : (await client.node(signal)).node_id;
  const target = peer === null ? null : await client.target(peer, signal);
  const policy = await client.policy(peer, signal);
  return { target, policy, localNodeId: localNodeId ?? policy.node_id };
}

/** A separately paged resource must still belong to the policy being edited. */
export async function readPolicyView<T extends { revision: string }>(
  client: ManagementClient,
  peer: string | null,
  signal: AbortSignal,
  read: () => Promise<T>,
  conflict = "policy_conflict",
) {
  const context = await readPolicyContext(client, peer, signal);
  const data = await read();
  if (data.revision !== context.policy.saved_revision)
    throw new ApiError("server", conflict, 409);
  return { context, data };
}
