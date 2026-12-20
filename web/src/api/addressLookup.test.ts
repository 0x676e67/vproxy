import { describe, expect, it, vi } from "vitest";
import { ApiError, ManagementClient } from "./client";
import { responseClient, jsonResponse } from "./client.fixtures";

const ADDRESS = "A".repeat(22);
const PEER = "AQEBAQEBAQEBAQEBAQEBAQ";
const response = {
  revision: "10000000000000000",
  item: {
    id: ADDRESS,
    name: "Directory address",
    ip: "192.0.2.10",
    prefix_id: null,
    state: "retired",
    revision: "9007199254740993",
  },
};

const signal = new AbortController().signal;

describe("exact address directory reads", () => {
  it("rejects a foreign, newer or secret-bearing address", async () => {
    const { item } = response;
    for (const invalid of [
      { ...response, item: { ...item, id: PEER } },
      { ...response, revision: "9007199254740992" },
      { ...response, item: { ...item, secret: "unexpected" } },
    ])
      await expect(
        responseClient(invalid).routingAddress(PEER, ADDRESS, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("binds local and remote reads to canonical IDs and fixed paths", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse(response));
    const client = new ManagementClient(fetcher, () => true);
    for (const peer of [null, PEER]) {
      const view = await client.routingAddress(peer, ADDRESS, signal);
      expect(view.revision).toBe(response.revision);
      expect(view.item.revision).toBe(response.item.revision);
    }
    expect(fetcher.mock.calls.map(([url]) => url)).toEqual([
      `/api/v1/proxy/addresses/${ADDRESS}`,
      `/api/v1/targets/${PEER}/proxy/addresses/${ADDRESS}`,
    ]);
    await expect(
      client.routingAddress(null, "invalid", signal),
    ).rejects.toBeInstanceOf(ApiError);
    await expect(
      client.routingAddress("https://outside.invalid", ADDRESS, signal),
    ).rejects.toBeInstanceOf(ApiError);
    expect(fetcher).toHaveBeenCalledTimes(2);
  });
});
