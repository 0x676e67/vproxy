import { describe, expect, it, vi } from "vitest";
import {
  ALERT_NODE,
  ALERT_PEER,
  alertFixture,
  alertPageFixture,
  nodeAlertPageFixture,
} from "./alerts.fixtures";
import { ManagementClient } from "./client";
import { responseClient, jsonResponse } from "./client.fixtures";

const signal = new AbortController().signal;

describe("bounded process-local alert reads", () => {
  it("rejects invalid probes, duplicate incidents and incomplete pages", async () => {
    const page = alertPageFixture();
    for (const patch of [
      { items: [alertFixture({ target: "127.0.0.1:0" })] },
      { items: [alertFixture(), alertFixture()], active_count: 2 },
      { next_cursor: "opaque" },
    ])
      await expect(
        responseClient({ ...page, ...patch }).alerts({}, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("preserves u64 evidence and distinguishes recovery from stopped monitoring", async () => {
    const maximum = "18446744073709551615";
    const page = alertPageFixture({
      active_count: 2,
      recent_count: 2,
      dropped: maximum,
      items: [
        alertFixture({
          id: maximum,
          status: "recovered",
          ended_at_unix_ms: maximum,
          age_millis: maximum,
        }),
        alertFixture({
          id: "2",
          status: "unmonitored",
          ended_at_unix_ms: null,
          evidence_fresh: false,
        }),
      ],
    });
    const client = responseClient(page);
    expect(await client.alerts({ state: "recent" }, signal)).toEqual(page);
    await expect(
      client.alerts({ state: "active" }, signal),
    ).rejects.toMatchObject({ kind: "format" });
  });
});

describe("exact node-only operations alert reads", () => {
  it("binds the page and each alert to the selected node", async () => {
    const page = nodeAlertPageFixture();
    for (const patch of [
      { node_id: ALERT_NODE },
      { items: [alertFixture({ origin_node_id: ALERT_NODE })] },
    ])
      await expect(
        responseClient({ ...page, ...patch }).operationsAlerts(
          ALERT_PEER,
          {},
          signal,
        ),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("rejects stalled continuations", async () => {
    const cursor = "next:page/2";
    const page = nodeAlertPageFixture({ active_count: 2, next_cursor: cursor });
    const client = responseClient(page);
    await expect(
      client.operationsAlerts(ALERT_PEER, { after: cursor, limit: 1 }, signal),
    ).rejects.toMatchObject({ kind: "format" });
  });

  it("does not retry an unsupported target on a different endpoint", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({ error: { code: "node_protocol_unsupported" } }, 502),
      );
    const client = new ManagementClient(fetcher, () => true);
    await expect(
      client.operationsAlerts(ALERT_PEER, {}, signal),
    ).rejects.toMatchObject({ code: "node_protocol_unsupported" });
    expect(fetcher).toHaveBeenCalledExactlyOnceWith(
      `/api/v1/targets/${ALERT_PEER}/operations-alerts`,
      expect.objectContaining({ method: "GET" }),
    );
  });
});
