import { queries, type Query, type Schema } from "./contract";
import { ApiError } from "./error";
import { validSocket } from "./routing";

export type HealthCheck = Schema<"HealthCheck">;
export type HealthEntry = Schema<"HealthEntry">;
export type HealthSnapshot = Schema<"HealthPage">;

/** A paged observation is not an inventory or global healthy/unhealthy verdict. */
export function healthSnapshot(
  snapshot: HealthSnapshot,
  options: Query<"/proxy/health"> = {},
) {
  const { catalog_loaded, catalog_revision, entries, next_cursor } = snapshot;
  const limit = options.limit ?? queries["/proxy/health"].limit.default;
  if (
    entries.length > limit ||
    catalog_loaded !== (catalog_revision !== null) ||
    (catalog_loaded
      ? snapshot.catalog_age_millis === null
      : entries.length !== 0) ||
    (next_cursor !== null && entries.at(-1)?.address_id !== next_cursor)
  )
    throw new ApiError("format");
  let previous = options.after;
  for (const entry of entries) {
    const { checks } = entry;
    if (
      (previous !== undefined && entry.address_id <= previous) ||
      catalog_revision === null ||
      BigInt(entry.address_revision) > BigInt(catalog_revision) ||
      !checks.some((check) => check.kind === "bind") ||
      new Set(checks.map((check) => check.target)).size !== checks.length ||
      checks.some(
        (check) =>
          (check.kind === "tcp" && !validSocket(check.target)) ||
          (check.sequence === null
            ? check.outcome !== "unknown"
            : BigInt(check.sequence) > BigInt(snapshot.sequence)),
      )
    )
      throw new ApiError("format");
    previous = entry.address_id;
  }
  return snapshot;
}
