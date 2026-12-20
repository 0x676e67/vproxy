import { ManagementClient } from "./client";
import { responseClient, jsonResponse } from "./client.fixtures";
import { describe, expect, it, vi } from "vitest";
import { type UserOperation } from "./userOperations";

const ID = "A".repeat(22);
const OTHER = "AQEBAQEBAQEBAQEBAQEBAQ";
const NODE = "AgICAgICAgICAgICAgICAg";
const USER = "AwMDAwMDAwMDAwMDAwMDAw";
const MAXIMUM = "9223372036854775807";
const first: UserOperation = {
  id: ID,
  node_id: NODE,
  expected_revision: "7",
  expected_epoch: "3",
  sequence: "10",
  action: "create_user",
  user_id: null,
  result: { state: "reserved" },
};

const signal = new AbortController().signal;

describe("local user operation receipts", () => {
  it("returns a receipt for the requested operation and revision without secrets", async () => {
    const saved: UserOperation = {
      ...first,
      result: { state: "saved", saved_revision: "8" },
      user_id: USER,
    };
    expect(await responseClient(saved).userOperation(ID, signal)).toEqual(
      saved,
    );
    for (const patch of [
      { id: OTHER },
      { result: { state: "saved", saved_revision: "9" } },
      { result: { state: "reserved", saved_revision: "8" } },
      { secret: "unexpected-secret" },
      { change: { action: "delete_user", id: USER } },
    ])
      await expect(
        responseClient({ ...saved, ...patch }).userOperation(ID, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("checks descending bounded pages and their exact continuation sequence", async () => {
    const last = { ...first, id: OTHER, sequence: "9" };
    const page = { items: [first, last], next_cursor: "9" };
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse(page));
    const client = new ManagementClient(fetcher, () => true);
    const options = { before: MAXIMUM, limit: 2 };
    await expect(
      client.userOperations({ before: "9223372036854775808" }, signal),
    ).rejects.toMatchObject({ kind: "format" });
    expect(fetcher).not.toHaveBeenCalled();
    expect(await client.userOperations(options, signal)).toEqual(page);
    expect(fetcher.mock.calls[0][0]).toBe(
      `/api/v1/proxy/user-operations?before=${MAXIMUM}&limit=2`,
    );
    await expect(
      client.userOperations({ before: "10", limit: 2 }, signal),
    ).rejects.toMatchObject({ kind: "format" });
    for (const invalid of [
      { ...page, next_cursor: "10" },
      { ...page, items: [last, first] },
      { ...page, items: [first, { ...last, sequence: "10" }] },
      { ...page, items: [first, { ...last, id: ID }] },
      { ...page, items: [first, { ...last, node_id: ID }] },
      { items: [first], next_cursor: "10" },
    ])
      await expect(
        responseClient(invalid).userOperations(options, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });
});
