import { describe, expect, it } from "vitest";
import { ApiError } from "../api/error";
import {
  trafficHref,
  trafficLocation,
  resourcesHref,
  checkedScopeHref,
  menuScopeHref,
  scopeHref,
  scopeLocation,
  resourceLocation,
  alertLocation,
  alertHistoryHref,
} from "./scope";

const first = "A".repeat(22);
const second = "B".repeat(21) + "A";
const subject = "C".repeat(21) + "A";

describe("URL-owned management node scope", () => {
  it("owns local history/event selection only on Alerts without widening other workspace queries", () => {
    expect(alertHistoryHref()).toBe("/alerts?view=history");
    expect(alertLocation("?view=history&event=1")).toEqual({
      peer: null,
      history: true,
      eventId: "1",
    });
    expect(checkedScopeHref(alertHistoryHref(first, "1"))).toBe(
      `/alerts?view=history&target=${first}&event=1`,
    );
    expect(
      menuScopeHref("/users", {
        pathname: "/alerts",
        search: "?view=history&event=1",
      }),
    ).toBe("/users");
    for (const search of [
      "?view=other",
      "?event=1",
      "?view=history&event=01",
      "?view=history&event=9223372036854775808",
      "?view=history&event=1&%65vent=2",
      "?view=history&redirect=https://outside.invalid",
    ])
      expect(() => alertLocation(search)).toThrow(ApiError);
    expect(() =>
      scopeLocation({ pathname: "/users", search: "?view=history" }),
    ).toThrow(ApiError);
  });
  it("owns exact address selection only on Resources and clears it across nodes and workspaces", () => {
    const href = resourcesHref(first, subject);
    const search = checkedScopeHref(href).split("?")[1];
    expect(resourceLocation(search)).toEqual({ peer: first, address: subject });
    expect(menuScopeHref("/users", { pathname: "/resources", search })).toBe(
      `/users?target=${first}`,
    );
    for (const query of [
      "?address=",
      "?address=192.0.2.1",
      `?address=${subject}&%61ddress=${subject}`,
      `?address=${subject}&kind=addresses`,
    ])
      expect(() => resourceLocation(query)).toThrow(ApiError);
    expect(() => alertLocation(`?address=${subject}`)).toThrow(ApiError);
    expect(() => resourcesHref(first, "invalid")).toThrow(ApiError);
  });

  it("never restores a target from a global overview or accepts an external menu path", () => {
    const overview = { pathname: "/nodes", search: `?target=${first}` };
    expect(menuScopeHref("/resources", overview)).toBe("/resources");
    expect(menuScopeHref("https://outside.invalid", overview)).toBeNull();
  });

  it("rejects ambiguous, empty, unknown, external and oversized scopes without choosing local", () => {
    for (const search of [
      "?target=",
      "?target=https://outside.invalid",
      `?target=${first}&%74arget=${second}`,
      `?target=${first}&redirect=/nodes`,
      "?scope=node",
      "?" + "&".repeat(1024),
    ])
      expect(() => scopeLocation({ pathname: "/users", search })).toThrow(
        ApiError,
      );
    for (const search of [
      "?scope=user",
      `?scope=node&id=${subject}`,
      "?protocol=",
      "?resolution=",
    ])
      expect(() => trafficLocation(search)).toThrow(ApiError);
    for (const href of [
      "/nodes",
      "/users\n",
      "/users#remote",
      "//outside.invalid/users",
      "\\\\outside.invalid/users",
      "https://outside.invalid/users",
      "/users/../resources",
      "/:id(.*)*",
      "/users?target=",
    ])
      expect(() => checkedScopeHref(href)).toThrow(ApiError);
    for (const target of ["", "../users", "A".repeat(21) + "B"])
      expect(() => scopeHref("/users", target)).toThrow(ApiError);
  });

  it("round-trips traffic filters and drops entity selection across nodes and workspaces", () => {
    const details = { protocol: "http", resolution: "minute" } as const;
    const href = trafficHref({ kind: "user", id: subject }, first, details);
    const search = checkedScopeHref(href).split("?")[1];
    expect(trafficLocation(search)).toEqual({
      peer: first,
      scope: { kind: "user", id: subject },
      ...details,
    });
    const next = trafficHref({ kind: "node" }, second, details);
    expect(trafficLocation(checkedScopeHref(next).split("?")[1])).toEqual({
      peer: second,
      scope: { kind: "node" },
      ...details,
    });
    const source = { pathname: "/traffic", search };
    const sidebar = menuScopeHref("/traffic", source)!;
    expect(trafficLocation(sidebar.split("?")[1])).toEqual({
      peer: first,
      scope: { kind: "node" },
      resolution: "hour",
      protocol: undefined,
    });
  });
});
