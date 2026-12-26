import {
  decode,
  queries,
  type Query,
  type ReadResult,
  type Schema,
} from "./contract";
import { ApiError, apiError, authenticationRequired } from "./error";
import { trafficProtocols } from "./proxy";
import type { ManagementClient } from "./client";

export type TrafficScope = Schema<"TrafficScope">;
export type HistoryScope = TrafficHistory["scope"];
export type Resolution = Schema<"TrafficResolution">;
export { trafficProtocols };
export type TrafficProtocol = Schema<"TrafficProtocol">;
export type TrafficOptions = Omit<
  Query<"/proxy/traffic/buckets">,
  "scope" | "id"
>;
export type TrafficTotals = Schema<"TrafficTotals">;
export type TrafficMetadata = Schema<"TrafficMetadata"> &
  Pick<TrafficTotals, "scope">;
export type TrafficTotal = Schema<"TrafficTotal">;
export type CheckpointStage = NonNullable<
  TrafficTotals["checkpoint_failure_stage"]
>;
export type BucketTotal = Schema<"TrafficBucketTotal">;
export type TrafficHistory = Schema<"TrafficBuckets">;
type RemoteTraffic = ReadResult<
  "/targets/{id}/proxy/traffic" | "/targets/{id}/proxy/traffic/buckets"
>;
export type TrafficSource = RemoteTraffic["source"];
export interface TrafficView {
  totals: Awaited<ReturnType<ManagementClient["traffic"]>>;
  history:
    | Awaited<ReturnType<ManagementClient["trafficBuckets"]>>
    | { source: TrafficSource | null; error: ApiError; data?: never }
    | null;
}

export function supportsHistory(scope: TrafficScope): scope is HistoryScope {
  return queries["/proxy/traffic/buckets"].scope.enum.some(
    (kind) => kind === scope.kind,
  );
}

export function trafficQuery<Scope extends TrafficScope>(
  scope: Scope,
  options: TrafficOptions,
): TrafficOptions & { scope: Scope["kind"]; id?: string } {
  const { kind, ...subject } = decode("TrafficScope", scope);
  return { ...options, scope: kind, ...subject };
}

export function sameScope(actual: TrafficScope, requested: TrafficScope) {
  if (actual.kind === "node") return requested.kind === "node";
  return actual.kind === requested.kind && actual.id === requested.id;
}

export function trafficTotals(
  totals: TrafficTotals,
  scope: TrafficScope,
  selected?: TrafficProtocol,
): TrafficTotals {
  // The wire schema fixes the order of a full set. A single row must match the filter.
  const { items } = totals;
  const idle = totals.active_run_id === null;
  if (
    !sameScope(totals.scope, scope) ||
    (selected === undefined
      ? items.length !== trafficProtocols.length
      : items.length !== 1 || items[0].protocol !== selected) ||
    items.some(
      (item) =>
        (item.live_upload_bytes === null) !== idle ||
        (item.live_download_bytes === null) !== idle ||
        (item.live_saturated === null) !== idle,
    )
  )
    throw new ApiError("format");
  return totals;
}

export function trafficHistory(
  history: TrafficHistory,
  scope: TrafficScope,
  options: TrafficOptions,
): TrafficHistory {
  const { items, next_cursor } = history;
  const limit =
    options.limit ?? queries["/proxy/traffic/buckets"].limit.default;
  if (
    !sameScope(history.scope, scope) ||
    history.resolution !==
      (options.resolution ??
        queries["/proxy/traffic/buckets"].resolution.default) ||
    items.length > limit ||
    (next_cursor !== null &&
      (items.length !== limit || next_cursor !== items.at(-1)?.window_id))
  )
    throw new ApiError("format");
  let previous = options.after === undefined ? -1 : Number(options.after);
  for (const bucket of items) {
    const start = Number(bucket.window_id);
    const protocols = bucket.items.map((row) => row.protocol);
    if (
      start <= previous ||
      new Set(protocols).size !== protocols.length ||
      (options.protocol !== undefined &&
        protocols.some((item) => item !== options.protocol))
    )
      throw new ApiError("format");
    previous = start;
  }
  return history;
}

export function remoteTraffic<T extends RemoteTraffic>(
  value: T,
  peer: string,
  scope: TrafficScope,
): T {
  const { source, data } = value;
  if (
    source.origin_node_id !== peer ||
    source.cached !== (scope.kind === "node") ||
    (data !== null && data.origin_node_id !== peer)
  )
    throw new ApiError("format");
  return value;
}

/** Each validated row has either a complete live reading or only a checkpoint.
 * Both cover the same scope and epoch. Sum across protocols, never readings. */
export function trafficSummary(items: TrafficTotal[]) {
  const rows = items.map((item) => ({
    ...item,
    upload: item.live_upload_bytes ?? item.durable_upload_bytes,
    download: item.live_download_bytes ?? item.durable_download_bytes,
    saturated: item.live_saturated ?? item.durable_saturated,
  }));
  let upload = 0n;
  let download = 0n;
  for (const row of rows) {
    upload += BigInt(row.upload);
    download += BigInt(row.download);
  }
  return {
    rows,
    total: String(upload + download),
    upload: String(upload),
    download: String(download),
    saturated: rows.some((row) => row.saturated),
  };
}

/** Format counters and their exact sums. Truncate lower bounds so even the
 * compact label never promises more bytes than the reading establishes. */
export function formatBytes(
  value: string | null,
  locale: string,
  lowerBound = false,
) {
  if (value === null) return { exact: "—", compact: "—" };
  const bytes = BigInt(value);
  const bound = lowerBound ? "≥ " : "";
  const exact = `${bound}${bytes.toLocaleString(locale)} B`;
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
  let unit = 0,
    divisor = 1n;
  while (unit < units.length - 1 && bytes >= divisor * 1024n) {
    divisor *= 1024n;
    unit++;
  }
  if (unit === 0) return { exact, compact: exact };
  const hundredths = (bytes * 100n) / divisor;
  const separator =
    new Intl.NumberFormat(locale)
      .formatToParts(1.1)
      .find((part) => part.type === "decimal")?.value ?? ".";
  const prefix = lowerBound || bytes % divisor === 0n ? bound : "≈ ";
  const compact = `${prefix}${(hundredths / 100n).toLocaleString(locale)}${separator}${(hundredths % 100n).toString().padStart(2, "0")} ${units[unit]}`;
  return { exact, compact };
}

/** Totals are required. A separate history failure keeps the verified totals. */
export async function readTrafficView(
  client: Pick<ManagementClient, "traffic" | "trafficBuckets">,
  peer: string | null,
  scope: TrafficScope,
  options: TrafficOptions,
  signal: AbortSignal,
): Promise<TrafficView> {
  signal.throwIfAborted();
  const totals = await client.traffic(
    peer,
    scope,
    { protocol: options.protocol },
    signal,
  );
  signal.throwIfAborted();
  if (!supportsHistory(scope)) return { totals, history: null };

  try {
    const history = await client.trafficBuckets(peer, scope, options, signal);
    signal.throwIfAborted();
    if (
      totals.data &&
      history.data &&
      (history.data.origin_node_id !== totals.data.origin_node_id ||
        history.data.meter_epoch !== totals.data.meter_epoch)
    ) {
      return {
        totals,
        history: {
          source: history.source,
          error: new ApiError("server", "traffic_changed", 409),
        },
      };
    }
    return { totals, history };
  } catch (error) {
    if (signal.aborted || authenticationRequired(error)) throw error;
    return { totals, history: { source: null, error: apiError(error) } };
  }
}
