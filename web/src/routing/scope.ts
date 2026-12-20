import { ApiError } from "../api/error";
import { canonicalId, canonicalRevision } from "../api/proxy";
import { decode, queries } from "../api/contract";
import type {
  TrafficOptions,
  TrafficProtocol,
  TrafficScope,
  Resolution,
} from "../api/traffic";

const paths = ["/users", "/resources", "/traffic", "/alerts"] as const;
export type ScopedPath = (typeof paths)[number];
export interface ScopeLocation {
  pathname: string;
  search: string;
}

export function isScopedPath(path: string): path is ScopedPath {
  return paths.some((candidate) => candidate === path);
}

/** Each page accepts a single target and only its own selection fields. */
function scopeQuery(search: string, fields: readonly string[] = []) {
  if (search.length > 1024) throw new ApiError("format");
  const query = new URLSearchParams(search);
  const keys = [...query.keys()];
  if (
    new Set(keys).size !== keys.length ||
    keys.some((key) => key !== "target" && !fields.includes(key))
  )
    throw new ApiError("format");
  const peer = query.get("target");
  if (peer !== null && !canonicalId(peer)) throw new ApiError("format");
  return { peer, query };
}

/** A missing target selects this node. Invalid input never grants local access. */
export function scopeLocation({
  pathname,
  search,
}: ScopeLocation): string | null {
  switch (pathname) {
    case "/users":
      return scopeQuery(search).peer;
    case "/resources":
      return resourceLocation(search).peer;
    case "/traffic":
      return trafficLocation(search).peer;
    case "/alerts":
      return alertLocation(search).peer;
    default:
      throw new ApiError("format");
  }
}

function targetQuery(peer: string | null, initial?: Record<string, string>) {
  const query = new URLSearchParams(initial);
  if (peer !== null) query.set("target", decode("Id", peer));
  return query;
}

export function trafficHref(
  scope: TrafficScope,
  peer: string | null = null,
  options: Pick<TrafficOptions, "protocol" | "resolution"> = {},
): string {
  const { kind, ...subject } = decode("TrafficScope", scope);
  const query = targetQuery(peer, { scope: kind, ...subject });
  if (options.protocol !== undefined)
    query.set("protocol", decode("TrafficProtocol", options.protocol));
  if (options.resolution !== undefined)
    query.set("resolution", decode("TrafficResolution", options.resolution));
  return `/traffic?${query}`;
}

export function trafficLocation(search: string): {
  peer: string | null;
  scope: TrafficScope;
  protocol?: TrafficProtocol;
  resolution: Resolution;
} {
  const { peer, query } = scopeQuery(search, [
    "scope",
    "id",
    "protocol",
    "resolution",
  ]);
  const scope = decode("TrafficScope", {
    kind: query.get("scope") ?? queries["/proxy/traffic"].scope.default,
    ...(query.has("id") && { id: query.get("id") }),
  });
  const selected = query.get("protocol");
  return {
    peer,
    scope,
    protocol:
      selected === null ? undefined : decode("TrafficProtocol", selected),
    resolution: decode(
      "TrafficResolution",
      query.get("resolution") ??
        queries["/proxy/traffic/buckets"].resolution.default,
    ),
  };
}

/** History reads the local durable journal. A target here filters origin only;
 * it never selects a remote API, and an event ID cannot select a mutation. */
export function alertLocation(search: string): {
  peer: string | null;
  history: boolean;
  eventId: string | null;
} {
  const { peer, query } = scopeQuery(search, ["view", "event"]);
  const view = query.get("view");
  const eventId = query.get("event");
  if (
    (view !== null && view !== "history") ||
    (eventId !== null && (view !== "history" || !canonicalRevision(eventId)))
  )
    throw new ApiError("format");
  return { peer, history: view === "history", eventId };
}

export function alertHistoryHref(
  peer: string | null = null,
  eventId: string | null = null,
): string {
  const query = targetQuery(peer, { view: "history" });
  if (eventId !== null) query.set("event", decode("Revision", eventId));
  return `/alerts?${query}`;
}

/** Address selection exists only on Resources; switching workspaces drops it. */
export function resourceLocation(search: string): {
  peer: string | null;
  address: string | null;
} {
  const { peer, query } = scopeQuery(search, ["address"]);
  const address = query.get("address");
  if (address !== null && !canonicalId(address)) throw new ApiError("format");
  return { peer, address };
}

/** A resource link selects a registered scope, never a remote URL or pattern. */
export function resourcesHref(
  peer: string | null = null,
  address: string | null = null,
): string {
  const query = targetQuery(peer);
  if (address !== null) query.set("address", decode("Id", address));
  return query.size ? `/resources?${query}` : "/resources";
}

/** Fixed page and canonical node ID only; no entity/filter state crosses pages. */
export function scopeHref(path: ScopedPath, target: string | null): string {
  if (!isScopedPath(path)) throw new ApiError("format");
  return target === null ? path : `${path}?${targetQuery(target)}`;
}

/** Service is local-only, so its menu link never carries a remote target.
 * Invalid scoped URLs offer only the global Nodes recovery link. */
export function menuScopeHref(
  path: string | undefined,
  current: ScopeLocation,
): string | null {
  if (path === "/nodes") return "/nodes";
  if (path === "/service") {
    try {
      if (isScopedPath(current.pathname)) scopeLocation(current);
      return "/service";
    } catch {
      return null;
    }
  }
  if (!path || !isScopedPath(path)) return null;
  if (!isScopedPath(current.pathname)) return scopeHref(path, null);
  try {
    return scopeHref(path, scopeLocation(current));
  } catch {
    return null;
  }
}

/** Validate before entering Router, even when called outside a page picker. */
export function checkedScopeHref(href: string): string {
  const match = /^(\/[a-z]+)(\?[^#]*)?$/.exec(href);
  if (!match || match[0] !== href) throw new ApiError("format");
  scopeLocation({ pathname: match[1], search: match[2] ?? "" });
  return href;
}
