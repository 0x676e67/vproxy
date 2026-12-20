import { matches, schemas, validField } from "./contract";
import type { EndpointProtocol } from "./endpoints";
import { ApiError } from "./error";
import { shape, type ProxyProtocol } from "./proxy";
import { routingToken, validIp, type RoutePermission } from "./routing";
import {
  isPreset,
  type Preset,
  type PresetOperation,
  type UserPreset,
  type PoolPreset,
  type PresetCapability,
} from "./presets";

export type ConnectionOperation =
  PresetOperation | "socks5_bind" | "socks5_udp" | "masque_udp";

const operations: Record<ProxyProtocol, readonly ConnectionOperation[]> = {
  http: ["http_forward", "http_connect"],
  socks5: ["socks5_connect", "socks5_bind", "socks5_udp"],
  masque: ["masque_udp"],
};

/** HTTP and HTTPS share a single user permission. */
export const connectionGrant = (protocol: EndpointProtocol): ProxyProtocol =>
  protocol === "https" ? "http" : protocol;

export const connectionOperations = (protocol: EndpointProtocol) =>
  operations[connectionGrant(protocol)];

const knownOperations = new Set<unknown>(Object.values(operations).flat());
export const isConnectionOperation = (
  value: unknown,
): value is ConnectionOperation => knownOperations.has(value);

export const supportsPreset = (
  operation: unknown,
): operation is PresetOperation => matches("PresetOperation", operation);

export const validConnectionPort = (port: unknown): port is string =>
  typeof port === "string" &&
  /^[1-9][0-9]{0,4}$/.test(port) &&
  Number(port) <= 65535;

export type ConnectionRoute =
  | { kind: "default" }
  | { kind: "exit" | "pool"; id: string }
  | { kind: "session" | "range" | "ttl"; value: string };
export interface ConnectionInput {
  login: string;
  protocol: EndpointProtocol;
  operation: ConnectionOperation;
  host: string;
  port: string;
  route: ConnectionRoute;
  device: Preset | null;
}
export function connectionHost(value: string): string {
  if (typeof value !== "string") throw new ApiError("format");
  const host =
    value.startsWith("[") && value.endsWith("]") ? value.slice(1, -1) : value;
  if (validIp(host as unknown)) {
    if (
      host === "0.0.0.0" ||
      (host.includes(":") && new URL(`http://[${host}]/`).hostname === "[::]")
    )
      throw new ApiError("format");
    return host;
  }
  if (/^[0-9.]+$/.test(host)) throw new ApiError("format");
  if (
    host.length > 253 ||
    !host.length ||
    !host
      .split(".")
      .every((label) =>
        /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label),
      )
  )
    throw new ApiError("format");
  return host.toLowerCase();
}
function validLegacySelector(kind: string, value: unknown): value is string {
  if (kind === "ttl") return matches("PositiveCounter", value);
  return (
    (kind === "session" || kind === "range") &&
    typeof value === "string" &&
    /^[A-Za-z0-9_]{1,128}$/.test(value)
  );
}

/** Export only complete names with one optional device followed by one route. */
export function validConnectionUsername(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 255) return false;
  const [login, ...parts] = value.split("-");
  if (!validField(schemas.Credential.properties.login, login)) return false;
  if (parts[0] === "device") {
    if (!isPreset(parts[1])) return false;
    parts.splice(0, 2);
  }
  if (!parts.length) return true;
  if (parts.length !== 2) return false;
  const [kind, selector] = parts;
  return kind === "exit" || kind === "pool"
    ? /^[0-9a-f]{32}$/.test(selector)
    : validLegacySelector(kind, selector);
}

/** A device precedes the route. Routing values never contain '-'. */
export function connectionUsername(
  login: string,
  route: ConnectionRoute,
  device: Preset | null,
): string {
  shape(
    route,
    route.kind === "default"
      ? ["kind"]
      : route.kind === "exit" || route.kind === "pool"
        ? ["kind", "id"]
        : ["kind", "value"],
  );
  if (
    !validField(schemas.Credential.properties.login, login) ||
    !(device === null || isPreset(device))
  )
    throw new ApiError("format");
  let suffix = "";
  if (route.kind === "exit" || route.kind === "pool")
    suffix = `-${route.kind}-${routingToken(route.id)}`;
  else if ("value" in route && validLegacySelector(route.kind, route.value))
    suffix = `-${route.kind}-${route.value}`;
  else if (route.kind !== "default") throw new ApiError("format");
  const result = `${login}${device === null ? "" : `-device-${device}`}${suffix}`;
  if (result.length > 255) throw new ApiError("format");
  return result;
}

/** This is a preview of a verified policy snapshot, not a promise of admission.
 * No password enters this pure builder, a URL, or a command line. */
export function connectionPreview(
  input: ConnectionInput,
  policy: {
    protocols: ProxyProtocol[];
    permission: RoutePermission;
    user: UserPreset;
    pool: PoolPreset | null;
    capability: PresetCapability;
  },
): {
  username: string;
  host: string;
  port: number;
  protocol: ConnectionInput["protocol"];
  effective_preset: Preset | null;
} {
  const { permission, user } = policy;
  if (
    permission.user_id !== user.user_id ||
    !policy.protocols.includes(connectionGrant(input.protocol)) ||
    !connectionOperations(input.protocol).includes(input.operation) ||
    !validConnectionPort(input.port)
  )
    throw new ApiError("format");
  if (input.route.kind === "exit" || input.route.kind === "pool") {
    if (
      !permission[input.route.kind === "exit" ? "exits" : "pools"].includes(
        input.route.id,
      )
    )
      throw new ApiError("server", "policy_denied", 403);
  } else if (!permission.legacy_allowed)
    throw new ApiError("server", "policy_denied", 403);
  const pool = input.route.kind === "pool" ? policy.pool : null;
  if (input.route.kind === "pool" && pool?.pool_id !== input.route.id)
    throw new ApiError("format");
  let effective: Preset | null = null;
  if (supportsPreset(input.operation)) {
    effective = input.device ?? pool?.default_preset ?? user.default_preset;
    if (effective !== null && !user.allowed_presets.includes(effective))
      throw new ApiError("server", "policy_denied", 403);
    if (effective !== null && policy.capability.backend.state !== "ready")
      throw new ApiError("server", "preset_unavailable", 503);
  } else if (input.device !== null) {
    throw new ApiError("server", "preset_operation_unsupported", 403);
  }
  return {
    username: connectionUsername(input.login, input.route, input.device),
    host: connectionHost(input.host),
    port: Number(input.port),
    protocol: input.protocol,
    effective_preset: effective,
  };
}
