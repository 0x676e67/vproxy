import { jsonResponse, targetFixture } from "../../api/client.fixtures";
import { describe, expect, it, vi } from "vitest";
import { ManagementClient } from "../../api/client";
import {
  ALERT_PEER,
  ALERT_NODE,
  nodeAlertPageFixture,
} from "../../api/alerts.fixtures";
import type { Target } from "../../api/targets";
import { freshRow, readRegistry, waitingRows } from "./fleet";
const target: Target = targetFixture({
  node_id: ALERT_PEER,
  revision: "1",
});
describe("fleet registry bounds and observation age", () => {
  it("rejects a partial continuation but accepts an empty registry", async () => {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValueOnce(
      jsonResponse({
        items: [target],
        next_cursor: target.node_id,
        controller_available: true,
      }),
    );
    const client = new ManagementClient(fetcher, () => true);
    await expect(
      readRegistry(client, new AbortController().signal),
    ).rejects.toMatchObject({ code: "fleet_registry_changed" });
    expect(fetcher).toHaveBeenCalledTimes(1);
    fetcher.mockResolvedValueOnce(
      jsonResponse({
        items: [],
        next_cursor: null,
        controller_available: true,
      }),
    );
    await expect(
      readRegistry(client, new AbortController().signal),
    ).resolves.toEqual({ targets: [], available: true });
  });

  it("stops within six pages if the registry exceeds 128 targets", async () => {
    const inventory = Array.from({ length: 129 }, (_, index) => ({
      ...target,
      node_id: Buffer.alloc(16, index).toString("base64url"),
    })).sort((a, b) => (a.node_id < b.node_id ? -1 : 1));
    const fetcher = vi.fn<typeof fetch>();
    for (let i = 0; i < inventory.length; i += 25) {
      fetcher.mockResolvedValueOnce(
        jsonResponse({
          items: inventory.slice(i, i + 25),
          next_cursor: inventory[i + 24]?.node_id ?? null,
          controller_available: true,
        }),
      );
    }
    const client = new ManagementClient(fetcher, () => true);
    await expect(
      readRegistry(client, new AbortController().signal),
    ).rejects.toMatchObject({ code: "fleet_registry_changed" });
    expect(fetcher).toHaveBeenCalledTimes(6);
  });

  it("does not treat paused, retired, rollback or unavailable targets as zero incident snapshots", () => {
    const rows = waitingRows(
      {
        targets: [
          { ...target, state: "paused" },
          { ...target, state: "retired" },
          { ...target, rollback_detected: true },
          target,
        ],
        available: false,
      },
      ALERT_NODE,
    );
    expect(rows.map((row) => row.outcome)).toEqual([
      "waiting",
      "paused",
      "retired",
      "rollback",
      "unavailable",
    ]);
    expect(rows.every((row) => row.page === null && !freshRow(row))).toBe(true);
  });
  it("adds elapsed monotonic age and preserves incomplete or missing observations as unknown", () => {
    const row = {
      target,
      nodeId: ALERT_PEER,
      page: nodeAlertPageFixture({ age_millis: "1000" }),
      received: 100,
      outcome: "read" as const,
      error: null,
    };
    expect(freshRow(row, 100)).toBe(true);
    expect(freshRow(row, 30_100)).toBe(false);
    for (const page of [
      { ...row.page, age_millis: null },
      { ...row.page, collection_error: true },
    ])
      expect(freshRow({ ...row, page }, 100)).toBe(false);
  });
});
