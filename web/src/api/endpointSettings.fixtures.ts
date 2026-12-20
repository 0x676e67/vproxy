import type { EndpointSettings } from "./endpointSettings";

/** Test-only declarations. Never client credentials. */
export const LOCAL = "A".repeat(22);
export const PEER = "AQEBAQEBAQEBAQEBAQEBAQ";
export const LISTENER = "AgICAgICAgICAgICAgICAg";
export const GENERATION = "ab".repeat(32);
export const settingsFixture = (node = LOCAL): EndpointSettings => ({
  node_id: node,
  proxy_running: false,
  revision: "4",
  generation: GENERATION,
  listeners: [
    {
      id: LISTENER,
      protocol: "auto",
      bind: "0.0.0.0:1080",
      configured_public_address: "startup.example:1080",
      selection: { mode: "inherit" },
      public_address: "startup.example:1080",
    },
  ],
  detached: [],
});
