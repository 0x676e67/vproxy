import {
  decode,
  enums,
  matches,
  queries,
  reads,
  type ReadResult,
  type Body,
  type Query,
  type Schema,
  type WriteResult,
} from "./contract";
import { ApiError } from "./error";

export type ProxyProtocol = Schema<"Protocol">;
/** Metering separates HTTP and HTTPS under the same proxy grant. */
export const trafficProtocols = enums.TrafficProtocol;
export type ProxyUser = Schema<"User">;
export type ProxyCredential = Schema<"Credential">;
export type PolicyStatus = Schema<"ProxyPolicy">;
export type Page<T> = Omit<ReadResult<"/proxy/users">, "items"> & {
  items: T[];
};
export type ProxyEdit = Body<"/proxy/changes">["change"];
export type ProxyUpdate = WriteResult<"/proxy/changes">["result"];
export type UserChange = Extract<ProxyEdit, { kind: "user" }>["data"];
export type UserInput = Omit<
  Extract<UserChange, { action: "create_user" }>,
  "action"
>;
export type CredentialChange = Extract<
  ProxyEdit,
  { kind: "credential" }
>["data"];
export type IdentityChange = Extract<
  ProxyEdit,
  { kind: "user" | "credential" }
>;
export type IdentityResult = Extract<ProxyUpdate, { kind: "identity" }>["data"];

export type Pagination = Query<"/proxy/addresses">;
export type UserSearchOptions = Query<"/proxy/users/search">;
export type UserSearchInput = Pick<UserSearchOptions, "mode" | "q">;

export const canonicalId = (value: unknown) => matches("Id", value);
export const canonicalRevision = (value: unknown) => matches("Revision", value);
export const validName = (value: unknown) => matches("Name", value);
export const validCredentialSecret = (value: unknown) =>
  matches("ProxySecret", value);

// Match Rust's Unicode whitespace rule. String.trim() also removes U+FEFF,
// which can be part of a stored name.
export function trimSearch(value: string): string {
  return value.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");
}

/** Local registry search only; no wildcard or authority is encoded here. */
export function targetFilter(value: string): string {
  decode(reads["/targets"].query, { q: value });
  return trimSearch(value);
}
export const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
export function shape<Key extends string>(
  value: unknown,
  keys: readonly Key[],
): asserts value is Record<Key, unknown> {
  if (
    !isRecord(value) ||
    Object.keys(value).length !== keys.length ||
    !keys.every((key) => Object.hasOwn(value, key))
  )
    throw new ApiError("format");
}

export function policyStatus(
  status: PolicyStatus,
  peer: string | null = null,
): PolicyStatus {
  const saved = BigInt(status.saved_revision);
  if (
    (peer !== null && status.node_id !== peer) ||
    status.controller_node_id === status.node_id ||
    (status.applied_revision !== null &&
      BigInt(status.applied_revision) > saved) ||
    (status.durable_applied_revision !== null &&
      BigInt(status.durable_applied_revision) > saved)
  )
    throw new ApiError("format");
  return status;
}

/** The ordinary directory cursor is the last ID. Search uses an opaque snapshot cursor. */
export function page<T extends string | { id: string; revision?: string }>(
  value: Page<T>,
  options: Pagination,
): Page<T> {
  const { items } = value;
  if (items.length > (options.limit ?? queries["/proxy/users"].limit.default))
    throw new ApiError("format");
  let previous = options.after;
  const revision = BigInt(value.revision);
  for (const item of items) {
    const id = typeof item === "string" ? item : item.id;
    if (
      (previous !== undefined && id <= previous) ||
      (typeof item !== "string" &&
        item.revision !== undefined &&
        BigInt(item.revision) > revision)
    )
      throw new ApiError("format");
    previous = id;
  }
  if (
    value.next_cursor !== null &&
    (!items.length || previous !== value.next_cursor)
  )
    throw new ApiError("format");
  return value;
}
export function issuesSecret(change: IdentityChange) {
  return (
    change.data.action === "create_credential" ||
    change.data.action === "rotate_credential"
  );
}

/** Bind the secret and credential to the requested identity before showing them. */
export function identityResult(
  value: IdentityResult,
  change: IdentityChange,
): IdentityResult {
  const { user, credential, secret } = value;
  if (change.kind === "user") {
    if (credential || ("id" in change.data && change.data.id !== user.id))
      throw new ApiError("format");
  } else if (
    !credential ||
    credential.user_id !== user.id ||
    ("user_id" in change.data
      ? change.data.user_id !== user.id
      : change.data.id !== credential.id)
  )
    throw new ApiError("format");
  if (issuesSecret(change) !== (secret !== null)) throw new ApiError("format");
  return value;
}
export function nextRevision(expected: string): string {
  const current = BigInt(decode("Revision", expected));
  return decode("Revision", (current + 1n).toString());
}
/** An exact ID cannot carry a substring-search cursor. */
export function userSearchQuery(options: UserSearchOptions): UserSearchOptions {
  const { q, mode, after } = options;
  if (
    mode === "id"
      ? !canonicalId(q) || after !== undefined
      : mode !== "name" || !validName(q)
  )
    throw new ApiError("format");
  return options;
}

/** Search cursors are opaque snapshot tokens, not the old list's last user ID. */
export function userSearchPage(
  result: ReadResult<"/proxy/users/search">,
  options: UserSearchOptions,
): Page<ProxyUser> {
  const { revision, items, next_cursor } = result;
  const limit = options.limit ?? queries["/proxy/users/search"].limit.default;
  if (
    items.length > limit ||
    (next_cursor !== null && next_cursor === options.after) ||
    items.some(
      (item, index) =>
        (index > 0 && items[index - 1].id >= item.id) ||
        BigInt(item.revision) > BigInt(revision) ||
        (!options.include_deleted && item.deleted),
    ) ||
    (next_cursor !== null && items.length !== limit) ||
    (options.mode === "id" &&
      (items.length > 1 ||
        items.some((item) => item.id !== options.q) ||
        next_cursor !== null))
  )
    throw new ApiError("format");
  return result;
}
