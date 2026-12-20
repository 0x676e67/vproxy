import { describe, expect, it, vi } from "vitest";
import { ManagementClient } from "./client";
import { responseClient, jsonResponse, user, PEER } from "./client.fixtures";
import { ApiError } from "./error";
import type { UserSearchOptions } from "./proxy";

const CURSOR = `us1_${"A".repeat(98)}`;
const input: UserSearchOptions = { mode: "name", q: user.name, limit: 1 };
const result = { revision: "9", items: [user], next_cursor: CURSOR };
const signal = new AbortController().signal;

describe("bounded user search boundary", () => {
  it("keeps name search cursors distinct from list cursors and exact ID queries", async () => {
    const fetcher = vi.fn<typeof fetch>(async () =>
      jsonResponse({ ...result, next_cursor: null }),
    );
    const client = new ManagementClient(fetcher, () => true);
    await expect(
      client.users(null, { after: CURSOR }, signal),
    ).rejects.toMatchObject({ kind: "format" });
    expect(fetcher).not.toHaveBeenCalled();
    await client.userSearch(
      PEER,
      { ...input, after: CURSOR, include_deleted: true },
      signal,
    );
    const url = new URL(String(fetcher.mock.calls[0][0]), "https://admin.test");
    expect(url.pathname).toBe(`/api/v1/targets/${PEER}/proxy/users/search`);
    expect(Object.fromEntries(url.searchParams)).toEqual({
      mode: "name",
      q: input.q,
      limit: "1",
      after: CURSOR,
      include_deleted: "true",
    });
    const code = "peer_not_authorized";
    fetcher.mockResolvedValueOnce(jsonResponse({ error: { code } }, 403));
    await expect(client.userSearch(PEER, input, signal)).rejects.toMatchObject({
      status: 403,
      code,
    });
    expect(fetcher).toHaveBeenCalledTimes(2);
    await expect(
      client.userSearch(null, { mode: "id", q: user.id }, signal),
    ).resolves.toMatchObject({ items: [user] });
    await expect(
      client.userSearch(null, { mode: "id", q: PEER }, signal),
    ).rejects.toMatchObject({ kind: "format" });
  });

  it("rejects invalid names, IDs and cursors before fetch", async () => {
    const fetcher = vi.fn();
    const client = new ManagementClient(fetcher, () => true);
    for (const options of [
      { mode: "name", q: "界".repeat(43) },
      { mode: "name", q: "\ud800" },
      { mode: "name", q: " " },
      { mode: "id", q: "partial" },
      { mode: "id", q: user.id, after: CURSOR },
      { ...input, after: CURSOR.slice(0, -1) + "B" },
    ])
      await expect(
        client.userSearch(null, options as UserSearchOptions, signal),
      ).rejects.toThrow(ApiError);
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("checks cursor progress, row order, snapshot revisions and deleted users", async () => {
    const client = responseClient(result);
    expect(await client.userSearch(null, input, signal)).toEqual(result);
    await expect(
      client.userSearch(null, { ...input, after: CURSOR }, signal),
    ).rejects.toMatchObject({ kind: "format" });
    const deleted = {
      ...result,
      items: [{ ...user, active: false, deleted: true }],
    };
    for (const value of [
      { ...result, next_cursor: user.id },
      { ...result, items: [] },
      { ...result, items: [{ ...user, revision: "10" }] },
      deleted,
    ])
      await expect(
        responseClient(value).userSearch(null, input, signal),
      ).rejects.toMatchObject({ kind: "format" });
    const duplicates = { ...result, items: [user, user] };
    await expect(
      responseClient(duplicates).userSearch(
        null,
        { ...input, limit: 2 },
        signal,
      ),
    ).rejects.toMatchObject({ kind: "format" });
    expect(
      await responseClient(deleted).userSearch(
        null,
        { ...input, include_deleted: true },
        signal,
      ),
    ).toEqual(deleted);
  });
});
