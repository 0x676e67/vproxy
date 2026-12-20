import { enums } from "./contract";
import type { PresetCapability, UserPreset, PoolPreset } from "./presets";
export const NODE = "A".repeat(22),
  USER = "AQEBAQEBAQEBAQEBAQEBAQ",
  POOL = "AgICAgICAgICAgICAgICAg";
export const capabilityFixture = (): PresetCapability => ({
  node_id: NODE,
  capability_version: 1,
  preset_revision: "1",
  backend: {
    state: "ready",
    abi_version: 1,
    available_presets: [...enums.PresetProfile],
    operations: [...enums.PresetOperation],
  },
  observed_at_unix_ms: 1,
});
export const disabledCapability = (): PresetCapability => ({
  ...capabilityFixture(),
  backend: { state: "not_configured" },
  observed_at_unix_ms: null,
});
export const userPresetFixture = (): UserPreset => ({
  user_id: USER,
  default_preset: "linux",
  allowed_presets: ["windows", "linux"],
});
export const poolPresetFixture = (): PoolPreset => ({
  pool_id: POOL,
  default_preset: "windows",
});
