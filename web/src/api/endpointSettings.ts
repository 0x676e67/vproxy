import type { Schema } from "./contract";
import { ApiError } from "./error";
import {
  listenerBinding,
  publicEndpointAddress,
  publicEndpointInput,
} from "./endpoints";

export type EndpointSelection = Schema<"EndpointSelection">;
export type EndpointSetting = Schema<"EndpointSettingListener">;
export type DetachedEndpoint = Schema<"EndpointDetachedSetting">;
export type EndpointSettings = Schema<"EndpointSettingsCatalog">;

export function endpointSelection(
  selection: EndpointSelection,
): EndpointSelection {
  if (selection.mode === "custom") {
    const { host, port } = publicEndpointAddress(selection.public_address);
    if (publicEndpointInput(host, String(port)) !== selection.public_address)
      throw new ApiError("format");
  }
  return selection;
}

export function endpointSettings(
  result: EndpointSettings,
  expectedNode?: string,
): EndpointSettings {
  if (
    (expectedNode !== undefined && result.node_id !== expectedNode) ||
    (result.proxy_running && !result.listeners.length)
  )
    throw new ApiError("format");
  const ids = new Set<string>();
  for (const entry of [...result.listeners, ...result.detached]) {
    if (ids.has(entry.id)) throw new ApiError("format");
    ids.add(entry.id);
    listenerBinding(entry.bind);
    endpointSelection(entry.selection);
  }
  for (const {
    selection,
    configured_public_address,
    public_address,
  } of result.listeners) {
    if (configured_public_address !== null)
      publicEndpointAddress(configured_public_address);
    if (
      selectedPublicAddress(selection, configured_public_address) !==
      public_address
    )
      throw new ApiError("format");
  }
  return result;
}

/** Preview only the declared address for this listener, including explicit hiding. */
export function selectedPublicAddress(
  selection: EndpointSelection,
  configured: string | null,
): string | null {
  return selection.mode === "custom"
    ? selection.public_address
    : selection.mode === "hidden"
      ? null
      : configured;
}
