import {
  connectionHost,
  isConnectionOperation,
  validConnectionPort,
  validConnectionUsername,
  type ConnectionOperation,
} from "./connection";
import { enums, schemas, type Schema } from "./contract";
import { ApiError } from "./error";
import { shape, validCredentialSecret } from "./proxy";
import { validIp } from "./routing";
import { validServerIp } from "./targets";

export type ListenerProtocol = Schema<"ListenerProtocol">;
export type EndpointProtocol = Exclude<ListenerProtocol, "auto">;
export const endpointProtocols = enums.ListenerProtocol.filter(
  (value) => value !== "auto",
);
export type EndpointListener = Schema<"ProxyServiceListener">;
export type EndpointCatalog = Pick<
  Schema<"EndpointSettingsCatalog">,
  "node_id" | "proxy_running"
> & {
  listeners: EndpointListener[];
};
export interface EndpointChoice {
  key: string;
  protocol: EndpointProtocol;
  host: string;
  port: number;
}

const invalid = (): never => {
  throw new ApiError("format");
};

/** Keep public destinations aligned with server admission, including mapped
 * IPv4 ranges. DNS-looking legacy IPv4 spellings must not change meaning when
 * a client applies WHATWG host parsing. Private and loopback hosts remain valid. */
function publicHost(value: string): string {
  const host = connectionHost(value);
  if (/[\[\]]/.test(value) && !host.includes(":")) return invalid();
  if (validIp(host)) {
    if (!validServerIp(host)) return invalid();
  } else {
    try {
      if (new URL(`http://${host}/`).hostname !== host) return invalid();
    } catch {
      return invalid();
    }
  }
  return host;
}

/** Parse explicit authorities without accepting URLs, userinfo, or implicit ports.
 * Bind addresses may be unspecified; client-facing addresses must be usable
 * host syntax accepted by the existing connection builder. Neither is probed. */
function address(
  value: unknown,
  bind: boolean,
): { host: string; port: number } {
  if (
    typeof value !== "string" ||
    value.length > schemas.PublicAddress.maxLength ||
    /[^\x21-\x7e]/.test(value)
  )
    return invalid();
  const match = /^(?:\[([^\[\]]+)\]|([^:]+)):(.+)$/.exec(value);
  if (!match || !validConnectionPort(match[3])) return invalid();
  const host = match[1] ?? match[2];
  // Brackets are only valid for IPv6; unbracketed IPv6 cannot match above.
  if (match[1] !== undefined ? !host.includes(":") : /[\[\]]/.test(host))
    return invalid();
  if (bind) {
    // SocketAddrV6 may report a numeric interface scope. It is bind metadata,
    // never a client-facing host or an input to connectionUrl.
    const scoped = /^([0-9a-fA-F:.]+)%([0-9]{1,10})$/.exec(host);
    if (
      scoped
        ? !scoped[1].includes(":") ||
          !validIp(scoped[1]) ||
          Number(scoped[2]) > 4294967295
        : !validIp(host)
    )
      return invalid();
  }
  return { host: bind ? host : publicHost(host), port: Number(match[3]) };
}

/** Binding syntax permits unspecified addresses and interface scopes. */
export function listenerBinding(value: unknown) {
  return address(value, true);
}

/** Decode a declared client authority for editing, never infer it from a bind
 * address. The same admission rules protect the existing URL-only catalog. */
export function publicEndpointAddress(value: unknown): {
  host: string;
  port: number;
} {
  return address(value, false);
}

/** Build only non-secret host:port metadata. A protocol/scheme, credentials,
 * path, wildcard bind, implicit port or IPv6 zone is not a public authority. */
export function publicEndpointInput(host: unknown, port: unknown): string {
  if (typeof host !== "string" || !validConnectionPort(port)) return invalid();
  const checked = canonicalHost(publicHost(host));
  return `${checked.includes(":") ? `[${checked}]` : checked}:${port}`;
}

function canonicalHost(checked: string) {
  if (checked.includes(":")) {
    checked = new URL(`http://[${checked}]/`).hostname.slice(1, -1);
    // Rust uses dotted decimal for IPv4-mapped IPv6; WHATWG emits two hex
    // groups. Match the settings server without changing the v1 read parser.
    const mapped = /^::ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(checked);
    if (mapped) {
      const high = parseInt(mapped[1], 16),
        low = parseInt(mapped[2], 16);
      checked = `::ffff:${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`;
    }
  }
  return checked;
}

/** Offer only explicitly advertised addresses. Choices describe configuration,
 * not reachability; callers must present the catalog's runtime state separately. */
export function endpointChoices(catalog: EndpointCatalog): EndpointChoice[] {
  return catalog.listeners.flatMap(listenerChoices);
}

export function listenerChoices(
  listener: EndpointListener,
  index: number,
): EndpointChoice[] {
  if (listener.public_address === null) return [];
  const parsed = address(listener.public_address, false);
  const protocols: EndpointProtocol[] =
    listener.protocol === "auto"
      ? ["http", "https", "socks5"]
      : [listener.protocol];
  return protocols.map((protocol) => ({
    key: `${index}:${protocol}`,
    protocol,
    ...parsed,
  }));
}

type ConnectionEndpoint = Pick<EndpointChoice, "protocol" | "host" | "port">;

function connectionAddress(endpoint: ConnectionEndpoint) {
  if (
    !endpoint ||
    !endpointProtocols.includes(endpoint.protocol) ||
    typeof endpoint.host !== "string" ||
    /[^\x21-\x7e]/.test(endpoint.host) ||
    typeof endpoint.port !== "number" ||
    !validConnectionPort(String(endpoint.port))
  )
    return invalid();
  const host = publicHost(endpoint.host);
  const authority = `${host.includes(":") ? `[${host}]` : host}:${endpoint.port}`;
  return { host, authority };
}

/** Only these non-secret fields may enter a client example or diagnostic. */
export type ConnectionExport = ConnectionEndpoint & {
  username: string;
  operation: ConnectionOperation;
};

/** Reject malformed metadata, but distinguish a valid, unsupported operation. */
export function connectEndpoint(input: ConnectionExport) {
  shape(input, ["protocol", "host", "port", "username", "operation"]);
  if (
    !validConnectionUsername(input.username) ||
    !isConnectionOperation(input.operation)
  )
    return invalid();
  const { host, authority } = connectionAddress(input);
  const { protocol, operation } = input;
  if (
    ((protocol === "http" || protocol === "https") &&
      operation === "http_connect") ||
    (protocol === "socks5" && operation === "socks5_connect")
  )
    return { protocol, authority, host: canonicalHost(host) };
  return null;
}

/** Return copyable text, never a navigation target. Secrets are optional and
 * must be supplied together; this pure helper does not retain or recover them.
 * MASQUE returns the RFC 9298 section 2 default URI template, not a general
 * HTTP proxy URL. Its client must configure Basic authentication separately:
 * https://www.rfc-editor.org/rfc/rfc9298.html#section-2 */
export function connectionUrl(
  endpoint: ConnectionEndpoint,
  username?: string,
  password?: string,
): string {
  const { authority } = connectionAddress(endpoint);
  const supplied = username !== undefined || password !== undefined;
  if (endpoint.protocol === "masque") {
    if (supplied) return invalid();
    return `https://${authority}/.well-known/masque/udp/{target_host}/{target_port}/`;
  }
  let userinfo = "";
  if (supplied) {
    if (!validConnectionUsername(username) || !validCredentialSecret(password))
      return invalid();
    userinfo = `${encodeURIComponent(username)}:${encodeURIComponent(password)}@`;
  }
  return `${endpoint.protocol}://${userinfo}${authority}`;
}
