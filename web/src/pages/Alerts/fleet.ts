import type { ManagementClient } from "../../api/client";
import { ApiError, apiError, authenticationRequired } from "../../api/client";
import type { NodeAlertPage } from "../../api/alerts";
import { MAX_TARGETS, TARGET_PAGE_SIZE, type Target } from "../../api/targets";
import { observationDeadline } from "./useObservationExpiry";

export const FLEET_POLL_MS = 30_000;
export const NODE_ALERT_STALE_MS = 30_000;
export interface Registry {
  targets: Target[];
  available: boolean;
}
export interface FleetRow {
  target: Target | null;
  nodeId: string;
  page: NodeAlertPage | null;
  received: number | null;
  outcome:
    | "read"
    | "waiting"
    | "paused"
    | "retired"
    | "unavailable"
    | "rollback"
    | "failed"
    | "unsupported";
  error: ApiError | null;
}
const changed = () => new ApiError("server", "fleet_registry_changed");
/** At most six fixed local pages. A changed or malformed registry is not a
 * partially complete target inventory and never triggers an unbounded rescan. */
export async function readRegistry(
  client: ManagementClient,
  signal: AbortSignal,
): Promise<Registry> {
  const targets: Target[] = [];
  let after: string | undefined, available: boolean | undefined;
  while (targets.length < MAX_TARGETS) {
    signal.throwIfAborted();
    const result = await client.targets(
      { after, limit: TARGET_PAGE_SIZE, include_retired: true },
      signal,
    );
    signal.throwIfAborted();
    if (available !== undefined && result.controller_available !== available)
      throw changed();
    available = result.controller_available;
    targets.push(...result.items);
    if (targets.length > MAX_TARGETS) throw changed();
    if (result.next_cursor === null) return { targets, available };
    if (result.items.length !== TARGET_PAGE_SIZE) throw changed();
    after = result.next_cursor;
  }
  throw changed();
}
/** Observed policy positions can advance as the alerts are read. */
function sameRegistration(before: Target, after: Target) {
  return (
    before.node_id === after.node_id &&
    before.name === after.name &&
    before.revision === after.revision &&
    before.state === after.state &&
    before.origin === after.origin &&
    before.rollback_detected === after.rollback_detected
  );
}
export function waitingRows(registry: Registry, node: string): FleetRow[] {
  return [
    {
      target: null,
      nodeId: node,
      page: null,
      received: null,
      outcome: "waiting",
      error: null,
    },
    ...registry.targets.map((target) => ({
      target,
      nodeId: target.node_id,
      page: null,
      received: null,
      outcome:
        target.state !== "active"
          ? target.state
          : target.rollback_detected
            ? ("rollback" as const)
            : !registry.available
              ? ("unavailable" as const)
              : ("waiting" as const),
      error: null,
    })),
  ];
}
/** Two workers own the only remote reads. Counts come from limit=1 pages, not
 * from a concatenated incident list. The two registry reads are not atomic. */
export async function readFleet(
  client: ManagementClient,
  signal: AbortSignal,
  roster: (rows: FleetRow[]) => void,
): Promise<FleetRow[]> {
  const node = await client.node(signal);
  const registry = await readRegistry(client, signal);
  signal.throwIfAborted();
  const rows = waitingRows(registry, node.node_id);
  roster(rows);
  const read = async (row: FleetRow) => {
    signal.throwIfAborted();
    try {
      const page = await client.operationsAlerts(
        row.target?.node_id ?? null,
        { state: "active", limit: 1 },
        signal,
      );
      signal.throwIfAborted();
      if (page.node_id !== row.nodeId) throw new ApiError("format");
      row.page = page;
      row.received = performance.now();
      row.outcome = "read";
    } catch (failure) {
      signal.throwIfAborted();
      row.error = apiError(failure);
      if (authenticationRequired(row.error)) throw row.error;
      row.outcome =
        row.error.code === "node_protocol_unsupported"
          ? "unsupported"
          : "failed";
    }
  };
  await read(rows[0]);
  const candidates = rows.filter(
    (row) => row.target !== null && row.outcome === "waiting",
  );
  let next = 0;
  const worker = async () => {
    while (next < candidates.length) await read(candidates[next++]);
  };
  await Promise.all([worker(), worker()]);
  const final = await readRegistry(client, signal);
  if (
    final.available !== registry.available ||
    final.targets.length !== registry.targets.length ||
    final.targets.some(
      (target, index) => !sameRegistration(registry.targets[index], target),
    )
  )
    throw changed();
  return rows;
}
export function freshRow(row: FleetRow, now = performance.now()): boolean {
  const deadline = row.page
    ? observationDeadline(
        row.page.age_millis,
        row.received,
        NODE_ALERT_STALE_MS,
      )
    : null;
  return (
    row.outcome === "read" &&
    row.page !== null &&
    !row.page.collection_error &&
    deadline !== null &&
    now <= deadline
  );
}
