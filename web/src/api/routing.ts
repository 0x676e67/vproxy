import { decode, matches, type ReadResult, type Schema } from "./contract";
import { ApiError } from "./error";
import type { Page } from "./proxy";

export const resourceKinds = ["prefixes", "addresses", "pools"] as const;
export type ResourceKind = (typeof resourceKinds)[number];
export type ResourceState = Schema<"ResourceState">;
export type AddressFamily = Schema<"AddressFamily">;
export type Prefix = Schema<"Prefix">;
export type Address = Schema<"Address">;
export type Pool = Schema<"Pool">;
export type Resource = Prefix | Address | Pool;
export type RoutingPage<T> = Page<T>;
export type RoutePermission = Schema<"RoutePermission">;
export type PermissionView = ReadResult<"/proxy/users/{resource}/routing">;
export type RoutingEntity = Schema<"RoutingEntity">;
export type RoutingMutation = Schema<"RoutingMutation">;

/** Syntax assistance only. Source ownership, scope and usability are server decisions. */
export const validIp = (value: unknown): value is string =>
  matches("RoutingIpAddress", value);
export function validSocket(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 54) return false;
  const match = /^(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)):([1-9][0-9]{0,4})$/.exec(
    value,
  );
  return (
    !!match &&
    validIp(match[1] ?? match[2]) &&
    (!match[1] || match[1].includes(":")) &&
    Number(match[3]) <= 65535
  );
}
export function validCidr(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const [ip, bits, extra] = value.split("/");
  return (
    extra === undefined &&
    validIp(ip) &&
    /^(0|[1-9][0-9]{0,2})$/.test(bits ?? "") &&
    Number(bits) <= (ip.includes(":") ? 128 : 32)
  );
}
export function canonicalIp(value: string): string {
  if (!validIp(value)) throw new ApiError("format");
  return value.includes(":") ? new URL(`http://[${value}]/`).hostname : value;
}
function prefixCidr(value: unknown): string {
  if (validCidr(value)) return value;
  // The server's existing wire format omits the mask for a single host.
  if (validIp(value)) return `${value}/${value.includes(":") ? 128 : 32}`;
  throw new ApiError("format");
}
export function normalizePrefix(item: Prefix): Prefix {
  return { ...item, cidr: prefixCidr(item.cidr) };
}
/** Validate operator input and bind the reply to the resource being edited. */
export function routingReference(value: RoutingMutation): {
  kind: RoutingEntity["kind"];
  id?: string;
} {
  switch (value.action) {
    case "create_prefix":
      if (!validCidr(value.cidr)) throw new ApiError("format");
      return { kind: "prefix" };
    case "create_address":
      return { kind: "address" };
    case "create_pool":
      return { kind: "pool" };
    case "retire_prefix":
      return { kind: "prefix", id: value.id };
    case "set_address_state":
      return { kind: "address", id: value.id };
    case "set_pool_state":
      return { kind: "pool", id: value.id };
    case "add_pool_member":
    case "remove_pool_member":
      return { kind: "pool", id: value.pool_id };
    case "set_route_permission":
      return { kind: "permission", id: value.permission.user_id };
  }
}

/** Check the returned entity against the request and next policy revision. */
export function routingResult(
  entity: RoutingEntity,
  change: RoutingMutation,
  { kind, id }: ReturnType<typeof routingReference>,
  revision: string,
): RoutingEntity {
  if (entity.kind !== kind) throw new ApiError("format");
  if (entity.kind !== "permission" && entity.data.revision !== revision)
    throw new ApiError("format");
  const actual =
    entity.kind === "permission" ? entity.data.user_id : entity.data.id;
  if (id !== undefined && id !== actual) throw new ApiError("format");
  if (
    change.action === "retire_prefix" &&
    (entity.kind !== "prefix" || !entity.data.retired)
  )
    throw new ApiError("format");
  if (
    (change.action === "set_pool_state" ||
      change.action === "set_address_state") &&
    (!("state" in entity.data) || entity.data.state !== change.state)
  )
    throw new ApiError("format");
  if (change.action === "set_route_permission") {
    const grant = change.permission;
    const equal = (actual: string[], expected: string[]) =>
      actual.length === expected.length &&
      actual.every((id) => expected.includes(id));
    if (
      entity.kind !== "permission" ||
      entity.data.legacy_allowed !== grant.legacy_allowed ||
      !equal(entity.data.exits, grant.exits) ||
      !equal(entity.data.pools, grant.pools)
    )
      throw new ApiError("format");
  }
  return entity.kind === "prefix"
    ? { kind: entity.kind, data: normalizePrefix(entity.data) }
    : entity;
}
/** The selector encodes the stable 16-byte ID, never a raw IP or a session suffix. */
export function routingToken(id: string): string {
  decode("Id", id);
  const bytes = atob(id.replace(/-/g, "+").replace(/_/g, "/") + "==");
  return [...bytes]
    .map((byte) => byte.charCodeAt(0).toString(16).padStart(2, "0"))
    .join("");
}
