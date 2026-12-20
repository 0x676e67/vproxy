import { decode, type Schema } from "./contract";
import { ApiError } from "./error";

export type DrainRequest = Schema<"ProxyRuntimeDrainRequest">;
export type RuntimePhase = Schema<"ProxyRuntimeState">["phase"];
export type RuntimeStatus = Schema<"ProxyRuntimeStatus">;

export function drainRequest(value: unknown): DrainRequest {
  return { ...decode("ProxyRuntimeDrainRequest", value) };
}
export const sameDrain = (left: DrainRequest, right: DrainRequest): boolean =>
  left.expected_node_id === right.expected_node_id &&
  left.expected_epoch === right.expected_epoch &&
  left.expected_revision === right.expected_revision &&
  left.runtime_id === right.runtime_id &&
  left.request_id === right.request_id;

/** Current state is not an exact result unless the caller supplies its original request. */
export function runtimeStatus(
  status: RuntimeStatus,
  node: string,
  original?: DrainRequest,
): RuntimeStatus {
  const { ownership, runtime, saved_revision, durable_applied_revision } =
    status;
  const request = runtime?.request;
  if (
    status.node_id !== node ||
    ownership.controller_node_id === node ||
    (durable_applied_revision !== null &&
      BigInt(durable_applied_revision) > BigInt(saved_revision)) ||
    (request &&
      (request.expected_node_id !== node ||
        request.runtime_id !== runtime.runtime_id ||
        BigInt(request.expected_epoch) > BigInt(ownership.epoch) ||
        BigInt(request.expected_revision) > BigInt(saved_revision))) ||
    (original && (!request || !sameDrain(request, original)))
  )
    throw new ApiError("format");
  return status;
}

/** A non-secret, canonical 128-bit request identity. No weak random fallback. */
export function drainNonce(): string {
  if (!globalThis.crypto?.getRandomValues) throw new ApiError("format");
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}
