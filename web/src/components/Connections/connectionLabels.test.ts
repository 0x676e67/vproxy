import { describe, expect, it, vi } from "vitest";
import { ManagementClient } from "../../api/client";
import { jsonResponse, responseClient } from "../../api/client.fixtures";
import type { Address, PermissionView, Pool } from "../../api/routing";
import { readConnectionLabels } from "./connectionLabels";

const granted = "A".repeat(22),
  outside = "Q".repeat(22),
  other = "g".repeat(22);
const permission: PermissionView = {
  revision: "7",
  item: {
    user_id: granted,
    legacy_allowed: false,
    exits: [granted, outside],
    pools: [granted],
  },
};
const address: Address = {
  id: granted,
  name: "Named exit",
  ip: "192.0.2.1",
  prefix_id: null,
  state: "draining",
  revision: "6",
};
const pool: Pool = {
  id: granted,
  name: "Named pool",
  family: "v6",
  state: "active",
  member_count: 1,
  revision: "7",
};
const addresses = {
  revision: "7",
  items: [address, { ...address, id: other, name: "Not granted" }],
  next_cursor: other,
};
const pools = { revision: "7", items: [pool], next_cursor: granted };
const signal = new AbortController().signal;

describe("optional bounded connection resource labels", () => {
  it("does not start a second resource read after cancellation, even when the first transport returns a page", async () => {
    const request = new AbortController();
    const client = responseClient(pools);
    const remote = vi
      .spyOn(client, "routingCatalog")
      .mockImplementationOnce(async () => {
        request.abort();
        return addresses;
      });
    await expect(
      readConnectionLabels(client, other, permission, request.signal),
    ).rejects.toMatchObject({ name: "AbortError" });
    expect(remote).toHaveBeenCalledTimes(1);
    remote.mockClear();
    await expect(
      readConnectionLabels(client, other, permission, request.signal),
    ).rejects.toMatchObject({ name: "AbortError" });
    expect(remote).not.toHaveBeenCalled();
  });
  it("reads sequentially once per granted kind and retains only same-revision authorized labels", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(addresses))
      .mockResolvedValueOnce(jsonResponse(pools));
    const client = new ManagementClient(fetcher, () => true);
    const routingCatalog = vi.spyOn(client, "routingCatalog");
    const result = await readConnectionLabels(client, null, permission, signal);
    expect(result).toEqual({
      revision: "7",
      addresses: [address],
      pools: [pool],
    });
    expect(routingCatalog.mock.calls).toEqual([
      [null, "addresses", { limit: 50 }, signal],
      [null, "pools", { limit: 50 }, signal],
    ]);
    // A cursor never causes another page or removes a grant outside this page.
    expect(permission.item.exits).toEqual([granted, outside]);
  });

  it("uses only the requested remote node and skips resource kinds without grants", async () => {
    const client = responseClient(pools);
    const remote = vi.spyOn(client, "routingCatalog");
    const result = await readConnectionLabels(
      client,
      other,
      { ...permission, item: { ...permission.item, exits: [] } },
      signal,
    );
    expect(result.pools).toEqual([pool]);
    expect(remote).toHaveBeenCalledExactlyOnceWith(
      other,
      "pools",
      { limit: 50 },
      signal,
    );
  });

  it("rejects mixed policy revisions and remote failure rather than publishing partial labels or falling back", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(addresses))
      .mockResolvedValueOnce(jsonResponse({ ...pools, revision: "8" }))
      .mockResolvedValueOnce(jsonResponse(addresses))
      .mockRejectedValueOnce(new Error("network"));
    const client = new ManagementClient(fetcher, () => true);
    await expect(
      readConnectionLabels(client, other, permission, signal),
    ).rejects.toMatchObject({ code: "policy_conflict", status: 409 });
    expect(fetcher).toHaveBeenCalledTimes(2);
    await expect(
      readConnectionLabels(client, other, permission, signal),
    ).rejects.toMatchObject({ kind: "network" });
    expect(fetcher).toHaveBeenCalledTimes(4);
  });
});
