import { queries, type Query, type Schema } from "./contract";
import { ApiError } from "./error";
import { validSocket } from "./routing";

export type AlertCode = Schema<"AlertCode">;
export type AlertKind = Schema<"AlertKind">;
export type AlertStatus = Schema<"AlertStatus">;
export type AlertOptions = Query<"/alerts">;
export type AlertState = NonNullable<AlertOptions["state"]>;
export type OperationAlert = Schema<"AlertIncident">;
export type AlertCoverage = Schema<"AlertCoverage">;
export type AlertPage = Schema<"AlertPage">;
export type NodeAlertCoverage = Schema<"NodeAlertCoverage">;
export type NodeAlertPage = Schema<"NodeAlertPage">;

/** Check the response against the selected filter, observer and cursor. */
export function alertPage<Page extends AlertPage | NodeAlertPage>(
  page: Page,
  options: AlertOptions,
  peer: string | null = null,
): Page {
  const active =
    (options.state ?? queries["/alerts"].state.default) === "active";
  const limit = options.limit ?? queries["/alerts"].limit.default;
  const { items, next_cursor } = page;
  const observer = "node_id" in page ? page.node_id : null;
  if (
    (peer !== null && observer !== peer) ||
    items.length > limit ||
    items.length > (active ? page.active_count : page.recent_count) ||
    new Set(items.map((item) => item.id)).size !== items.length ||
    items.some(
      (item) =>
        (item.status === "active") !== active ||
        (observer !== null && item.origin_node_id !== observer) ||
        (item.check === "tcp" && !validSocket(item.target)),
    ) ||
    (next_cursor !== null &&
      (next_cursor === options.after || items.length !== limit))
  )
    throw new ApiError("format");
  return page;
}
