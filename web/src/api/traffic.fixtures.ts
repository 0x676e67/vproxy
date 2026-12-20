import {
  trafficProtocols,
  type TrafficHistory,
  type TrafficMetadata,
  type TrafficScope,
  type TrafficSource,
  type TrafficTotals,
} from "./traffic";

export const NODE = "A".repeat(22);
export const SUBJECT = "AQEBAQEBAQEBAQEBAQEBAQ";
export const node = { kind: "node" } satisfies TrafficScope;
export const metadata = {
  definition: "accepted_effective_payload_v1",
  origin_node_id: NODE,
  meter_epoch: "AgICAgICAgICAgICAgICAg",
  meter_started_at_unix_ms: 1,
  checkpoint_cursor: "9007199254740993",
  last_checkpoint_at_unix_ms: 60_000,
  last_run_clean: false,
  loss_possible: true,
  history_gap: true,
  time_uncertain: false,
  observed_at_unix_ms: 120_000,
  scope: node,
} satisfies TrafficMetadata;

export const totals = (active = false): TrafficTotals => ({
  ...metadata,
  active_run_id: active ? SUBJECT : null,
  checkpoint_error: false,
  checkpoint_failure_stage: null,
  last_completed_cycle_at_unix_ms: active ? 60_000 : null,
  last_completed_cycle_age_millis: active ? 5000 : null,
  items: trafficProtocols.map((protocol) => ({
    protocol,
    durable_upload_bytes: "9007199254740993",
    durable_download_bytes: "0",
    durable_saturated: false,
    live_upload_bytes: active ? "9007199254740994" : null,
    live_download_bytes: active ? "0" : null,
    live_saturated: active ? false : null,
  })),
});

export const history = (): TrafficHistory => ({
  ...metadata,
  resolution: "minute",
  next_cursor: null,
  retention_floor: "0",
  retention_gap: false,
  items: [0, 120_000].map((window) => ({
    window_id: String(window),
    items: [
      {
        protocol: "http",
        upload_bytes: "0",
        download_bytes: "9007199254740993",
        saturated: false,
      },
    ],
  })),
});

export const remote = (
  data: unknown,
  state: TrafficSource["state"] = "ready",
  cached = true,
) => ({
  source: {
    origin_node_id: NODE,
    cached,
    collector_available: true,
    state,
    last_success_at_unix_ms: null,
    age_millis: null,
    target_revision: "1",
  },
  data,
});
