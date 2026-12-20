import { describe, expect, it, vi } from "vitest";
import { ApiError, ManagementClient } from "./client";
import {
  responseClient,
  jsonResponse,
  policyFixture,
  targetFixture,
} from "./client.fixtures";
import {
  routingToken,
  validCidr,
  validIp,
  type RoutePermission,
} from "./routing";

const ID = "A".repeat(22);
const SECOND = "AQEBAQEBAQEBAQEBAQEBAQ";
const THIRD = "AgICAgICAgICAgICAgICAg";
const signal = new AbortController().signal;
const prefix = {
  id: ID,
  name: "Local network",
  cidr: "192.0.2.0/24",
  retired: false,
  revision: "2",
};
const address = {
  id: SECOND,
  name: "Local address",
  ip: "192.0.2.1",
  prefix_id: ID,
  state: "active",
  revision: "2",
};
const grant: RoutePermission = {
  user_id: ID,
  legacy_allowed: false,
  exits: [SECOND],
  pools: [THIRD],
};
const context = { policy: policyFixture(ID), target: null, localNodeId: ID };

describe("finite routing management", () => {
  it("requires unambiguous IPs and explicit, bounded CIDR masks in input", () => {
    expect(validIp("01.2.3.4")).toBe(false);
    expect(validIp("fe80::1%eth0")).toBe(false);
    expect(validCidr("192.0.2.0/33")).toBe(false);
    expect(validCidr("::/129")).toBe(false);
    expect(validCidr("192.0.2.0/024")).toBe(false);
    expect(validCidr("127.0.0.1")).toBe(false);
  });
  it.each([
    ["127.0.0.1", "127.0.0.1/32"],
    [
      "2001:0db8:0000:0000:0000:0000:0000:0001",
      "2001:0db8:0000:0000:0000:0000:0000:0001/128",
    ],
    ["::ffff:192.0.2.1", "::ffff:192.0.2.1/128"],
    ["192.0.2.1/24", "192.0.2.1/24"],
  ])("restores only the implicit host mask for %s", async (cidr, expected) => {
    const client = responseClient({
      revision: "2",
      items: [{ ...prefix, cidr }],
      next_cursor: null,
    });
    const page = await client.routingCatalog(null, "prefixes", {}, signal);
    expect(page.items).toMatchObject([{ cidr: expected }]);
  });

  it("binds catalog entries to their route and snapshot revision", async () => {
    const page = {
      revision: "2",
      items: [{ ...address, revision: "3" }],
      next_cursor: null,
    };
    await expect(
      responseClient(page).routingCatalog(null, "addresses", {}, signal),
    ).rejects.toMatchObject({ kind: "format" });
    const wrongKind = { ...page, items: [address] };
    await expect(
      responseClient(wrongKind).routingCatalog(null, "pools", {}, signal),
    ).rejects.toMatchObject({ kind: "format" });
  });

  it("checks exact address identity and revisions beyond the safe integer range", async () => {
    const item = { ...address, revision: "9007199254740993" };
    const view = { revision: "10000000000000000", item };
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse(view));
    const client = new ManagementClient(fetcher, () => true);
    for (const [peer, id] of [
      [null, "invalid"],
      ["https://outside.invalid", SECOND],
    ] as const)
      await expect(
        client.routingAddress(peer, id, signal),
      ).rejects.toMatchObject({ kind: "format" });
    expect(fetcher).not.toHaveBeenCalled();
    await expect(client.routingAddress(THIRD, SECOND, signal)).resolves.toEqual(
      view,
    );
    for (const invalid of [
      { ...view, item: { ...item, id: THIRD } },
      { ...view, revision: "9007199254740992" },
      { ...view, item: { ...item, secret: "unexpected" } },
    ])
      await expect(
        responseClient(invalid).routingAddress(THIRD, SECOND, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("checks ordering, bound and continuation for member IDs", async () => {
    const page = { revision: "2", items: [ID, SECOND], next_cursor: SECOND };
    const client = responseClient(page);
    expect(await client.poolMembers(null, THIRD, {}, signal)).toEqual(page);
    for (const options of [{ after: ID }, { limit: 1 }])
      await expect(
        client.poolMembers(null, THIRD, options, signal),
      ).rejects.toMatchObject({ kind: "format" });
    for (const items of [[SECOND, ID], [ID]])
      await expect(
        responseClient({ ...page, items }).poolMembers(null, THIRD, {}, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });
  it("matches a saved host prefix, its exact entity revision and its command kind", async () => {
    const command = {
      action: "create_prefix",
      name: "Host",
      cidr: "2001:db8::1/128",
    } as const;
    const entity = {
      kind: "prefix",
      data: { ...prefix, cidr: "2001:db8::1" },
    };
    const result = { kind: "routing", data: entity };
    const reply = {
      controller_epoch: "1",
      revision: "2",
      applied: false,
      result,
    };
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse(reply));
    const client = new ManagementClient(fetcher, () => true);
    await expect(
      client.saveRouting(context, { ...command, cidr: "::1" }, "csrf", signal),
    ).rejects.toThrow(ApiError);
    expect(fetcher).not.toHaveBeenCalled();
    const saved = await client.saveRouting(context, command, "csrf", signal);
    expect(saved.value).toMatchObject({
      kind: "prefix",
      data: { cidr: command.cidr },
    });
    expect(JSON.parse(String(fetcher.mock.calls[0][1]?.body)).change).toEqual({
      kind: "routing",
      data: command,
    });

    const stale = { ...entity, data: { ...entity.data, revision: "1" } };
    for (const patch of [
      { secret: "must-not-enter-routing-state" },
      { result: { ...result, data: { kind: "address", data: address } } },
      { result: { ...result, data: stale } },
      {
        result: {
          kind: "pool_preset",
          data: { pool_id: THIRD, default_preset: null },
        },
      },
    ]) {
      const invalid = responseClient({ ...reply, ...patch });
      await expect(
        invalid.saveRouting(context, command, "csrf", signal),
      ).rejects.toMatchObject({ kind: "format" });
    }
  });

  it("binds each routing grant to the requested user and keeps raw IPs out of tokens", async () => {
    const value = { revision: "2", item: grant };
    const client = responseClient(value);
    expect(await client.routePermission(null, ID, signal)).toEqual(value);
    await expect(
      client.routePermission(null, SECOND, signal),
    ).rejects.toMatchObject({ kind: "format" });
    for (const exits of [[SECOND, SECOND], ["192.0.2.1"]])
      await expect(
        responseClient({
          ...value,
          item: { ...grant, exits },
        }).routePermission(null, ID, signal),
      ).rejects.toMatchObject({ kind: "format" });
    expect(routingToken(ID)).toBe("00".repeat(16));
    expect(routingToken(SECOND)).toBe("01".repeat(16));
    expect(() => routingToken("192.0.2.1")).toThrow(ApiError);
  });
  it("does not replace a missing permission or conflict with defaults or leak server detail", async () => {
    const missing = { code: "resource_not_found" };
    const conflict = {
      code: "policy_conflict",
      detail: "sensitive-test-string",
    };
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ error: missing }, 404))
      .mockResolvedValueOnce(jsonResponse({ error: conflict }, 409));
    const client = new ManagementClient(fetcher, () => true);
    await expect(
      client.routePermission(null, ID, signal),
    ).rejects.toMatchObject({
      status: 404,
      code: "resource_not_found",
    });
    const error = await client
      .saveRouting(
        context,
        { action: "set_address_state", id: SECOND, state: "draining" },
        "csrf",
        signal,
      )
      .catch((failure) => failure);
    expect(error).toMatchObject({ status: 409, code: "policy_conflict" });
    expect(JSON.stringify(error)).not.toContain("sensitive-test-string");
    expect(fetcher).toHaveBeenCalledTimes(2);
  });
  it("binds delegated writes to the controller and an exact deny-all grant", async () => {
    const target = targetFixture({ node_id: ID, revision: "7" });
    const managed = {
      target,
      policy: policyFixture(ID, { controller_node_id: SECOND }),
      localNodeId: SECOND,
    };
    const permission = {
      user_id: THIRD,
      legacy_allowed: false,
      exits: [],
      pools: [],
    };
    const command = { action: "set_route_permission", permission } as const;
    const fetcher = vi.fn<typeof fetch>();
    const client = new ManagementClient(fetcher, () => true);
    const save = (localNodeId = SECOND) =>
      client.saveRouting({ ...managed, localNodeId }, command, "csrf", signal);
    await expect(save(THIRD)).rejects.toMatchObject({
      code: "node_control_denied",
    });
    expect(fetcher).not.toHaveBeenCalled();
    const reply = (data: RoutePermission) =>
      jsonResponse({
        controller_epoch: "1",
        revision: "2",
        applied: true,
        result: { kind: "routing", data: { kind: "permission", data } },
      });
    fetcher.mockResolvedValueOnce(reply(permission));
    await expect(save()).resolves.toMatchObject({
      value: { data: permission },
    });
    for (const patch of [{ user_id: ID }, { exits: [ID] }]) {
      fetcher.mockResolvedValueOnce(reply({ ...permission, ...patch }));
      await expect(save()).rejects.toMatchObject({ kind: "format" });
    }
    expect(
      JSON.parse(String(fetcher.mock.calls[0][1]?.body)).request.change,
    ).toEqual({
      kind: "routing",
      data: command,
    });
  });
});
