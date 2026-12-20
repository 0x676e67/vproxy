import { limits, schemas, type Query, type Schema } from "./contract";
import { ApiError } from "./error";
import { validIp } from "./routing";
import { targetFilter, type PolicyStatus } from "./proxy";

export type Owner = Schema<"UserPolicyOwner">;
export type TargetState = Schema<"TargetState">;
/** Omit server_ip to preserve metadata on update. Null clears it. */
export type TargetInput = Schema<"TargetRegisterInput">;
export type Target = Schema<"Target">;
export type TargetPage = Schema<"TargetPage">;
export const MAX_TARGETS = limits["max-registered-targets"];
export const TARGET_PAGE_SIZE = schemas.TargetPage.properties.items.maxItems;
export type TargetListQuery = Query<"/targets">;

export function policyOwner(policy: PolicyStatus): Owner {
  return {
    controller_node_id: policy.controller_node_id,
    epoch: policy.controller_epoch,
  };
}
export function targetEligible(target: Target): boolean {
  return target.state === "active" && !target.rollback_detected;
}

export function canonicalOrigin(value: unknown): value is string {
  if (
    typeof value !== "string" ||
    value.length > schemas.TargetOrigin.maxLength
  )
    return false;
  try {
    const url = new URL(value);
    return (
      url.protocol === "https:" && url.port !== "0" && value === url.origin
    );
  } catch {
    return false;
  }
}

/** Match metadata admission, without claiming address ownership or reachability. */
export function validServerIp(value: unknown): value is string {
  return validIp(value) && usableServerIp(value);
}

/** Apply address exclusions after validIp or the TargetServerIp schema. */
export function usableServerIp(value: string): boolean {
  let ipv4: number;
  if (value.includes(":")) {
    const normalized = new URL(`http://[${value}]/`).hostname;
    if (normalized === "[::]" || normalized.startsWith("[ff")) return false;
    // URL normalization accepts expanded/mixed IPv6 and exposes mapped IPv4
    // as two hexadecimal groups. Only mapped addresses inherit IPv4 exclusions.
    const mapped = /^\[::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})\]$/.exec(
      normalized,
    );
    if (!mapped) return true;
    ipv4 =
      Number.parseInt(mapped[1], 16) * 65536 + Number.parseInt(mapped[2], 16);
  } else {
    ipv4 = value
      .split(".")
      .reduce((total, part) => total * 256 + Number(part), 0);
  }
  return (
    ipv4 !== 0 &&
    ipv4 !== 0xffffffff &&
    !(ipv4 >= 0xe0000000 && ipv4 <= 0xefffffff)
  );
}

export function target(item: Target, expectedNode?: string): Target {
  if (
    (expectedNode !== undefined && item.node_id !== expectedNode) ||
    !canonicalOrigin(item.origin) ||
    (item.server_ip !== null && !usableServerIp(item.server_ip))
  )
    throw new ApiError("format");
  return item;
}

/** The last ID is the next exclusive cursor. */
export function targetPage(
  page: TargetPage,
  { after, limit = TARGET_PAGE_SIZE }: TargetListQuery,
): TargetPage {
  const { items, next_cursor } = page;
  if (
    items.length > limit ||
    (next_cursor !== null && next_cursor !== items.at(-1)?.node_id)
  )
    throw new ApiError("format");
  let previous = after;
  for (const item of items) {
    target(item);
    if (previous !== undefined && item.node_id <= previous)
      throw new ApiError("format");
    previous = item.node_id;
  }
  return page;
}

export function targetListQuery(options: TargetListQuery): TargetListQuery {
  if (options.q === undefined) return options;
  return { ...options, q: targetFilter(options.q) || undefined };
}
