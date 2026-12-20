import { policyFixture } from "../../api/client.fixtures";
import { policyState } from "../../api/messages";
import { describe, expect, it } from "vitest";
import type { RoutePermission } from "../../api/routing";
import { NODE, USER, POOL } from "../../api/presets.fixtures";
import { connectionRoutes, reconcileConnectionRoute } from "./connectionState";

const permission: RoutePermission = {
  user_id: USER,
  legacy_allowed: false,
  exits: [NODE],
  pools: [POOL],
};

describe("connection form route reconciliation", () => {
  it("does not mistake saved policy or a historical receipt for a currently applied runtime", () => {
    const policy = policyFixture(NODE, {
      saved_revision: "27",
      durable_applied_revision: "27",
    });
    const live = { ...policy, proxy_running: true };
    expect(policyState(policy)).toBe("users.apiOnly");
    expect(policyState(live)).toBe("users.degraded");
    expect(policyState({ ...live, applied_revision: "26" })).toBe(
      "users.pending",
    );
    expect(policyState({ ...live, applied_revision: "27" })).toBe(
      "users.running",
    );
  });

  it("clears the initial legacy default for restricted users without choosing an exit or pool", () => {
    expect(connectionRoutes(permission)).toEqual(["exit", "pool"]);
    for (const kind of [
      undefined,
      "default",
      "session",
      "range",
      "ttl",
    ] as const)
      expect(reconcileConnectionRoute(permission, kind, "old")).toEqual({
        route_kind: undefined,
        route_value: "",
      });
  });

  it("keeps a permitted deliberate choice and clears a removed grant, never substituting another resource", () => {
    for (const [kind, value] of [
      ["exit", NODE],
      ["pool", POOL],
    ] as const) {
      expect(reconcileConnectionRoute(permission, kind, value)).toEqual({
        route_kind: kind,
        route_value: value,
      });
      expect(reconcileConnectionRoute(permission, kind, "old-id")).toEqual({
        route_kind: kind,
        route_value: "",
      });
    }
    const empty = { ...permission, exits: [], pools: [] };
    expect(connectionRoutes(empty)).toEqual([]);
    expect(reconcileConnectionRoute(empty, "exit", NODE)).toEqual({
      route_kind: undefined,
      route_value: "",
    });
    const legacy = { ...empty, legacy_allowed: true };
    expect(reconcileConnectionRoute(legacy, "default", "")).toEqual({
      route_kind: "default",
      route_value: "",
    });
    expect(reconcileConnectionRoute(legacy, "session", "my_session")).toEqual({
      route_kind: "session",
      route_value: "my_session",
    });
  });
});
