import type { ManagementClient } from "./client";
import { readPolicyView } from "./scope";
import { ApiError } from "./error";
import { enums, matches, type ReadResult, type Schema } from "./contract";
import type { ProxyEdit } from "./proxy";

export const presetNames = enums.PresetProfile;
export type Preset = Schema<"PresetProfile">;
export type PresetOperation = Schema<"PresetOperation">;
export type PresetCapability = Schema<"PresetCatalog">;
export type UserPreset = Schema<"UserPreset">;
export type PoolPreset = Schema<"PoolPreset">;
type PresetView = ReadResult<
  "/proxy/users/{resource}/presets" | "/proxy/pools/{resource}/presets"
>;
export type PresetChange = Extract<
  ProxyEdit,
  { kind: "user_presets" | "pool_preset" }
>;

export async function readPresetView<T extends PresetView>(
  client: ManagementClient,
  peer: string | null,
  signal: AbortSignal,
  read: () => Promise<T>,
) {
  const view = await readPolicyView(client, peer, signal, read);
  const capability = await client.presets(peer, signal);
  return { ...view, capability };
}

export function presetResult(
  value: UserPreset | PoolPreset,
  change: PresetChange,
) {
  if (value.default_preset !== change.data.default_preset)
    throw new ApiError("format");
  if (change.kind === "user_presets") {
    const { user_id, allowed_presets } = change.data;
    if (
      !("user_id" in value) ||
      value.user_id !== user_id ||
      value.allowed_presets.length !== allowed_presets.length ||
      !value.allowed_presets.every((preset) => allowed_presets.includes(preset))
    )
      throw new ApiError("format");
  } else if (!("pool_id" in value) || value.pool_id !== change.data.pool_id)
    throw new ApiError("format");
  return value;
}

export function isPreset(value: unknown): value is Preset {
  return matches("PresetProfile", value);
}

export function presetCapability(
  catalog: PresetCapability,
  node?: string,
): PresetCapability {
  if (node !== undefined && catalog.node_id !== node)
    throw new ApiError("format");
  return catalog;
}

export function allowsDefault({ default_preset, allowed_presets }: UserPreset) {
  return default_preset === null || allowed_presets.includes(default_preset);
}
