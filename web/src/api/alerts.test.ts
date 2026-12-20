import { describe, expect, it, vi } from "vitest";
import {
  ALERT_NODE,
  ALERT_PEER,
  alertFixture,
  alertPageFixture,
  nodeAlertPageFixture,
  remoteObservationFixture,
} from "./alerts.fixtures";
import { ManagementClient } from "./client";
import { responseClient, jsonResponse } from "./client.fixtures";

const signal = new AbortController().signal;

describe("bounded process-local alert reads", () => {
  it("rejects a resource or probe attached to the wrong source", async () => {
    const observation = remoteObservationFixture();
    const page = alertPageFixture({ items: [observation] });
    expect(await responseClient(page).alerts({}, signal)).toEqual(page);
    for (const item of [
      { ...observation, resource_id: ALERT_PEER },
      { ...alertFixture(), resource_id: null },
      alertFixture({ target: "https://outside.invalid" }),
      alertFixture({ target: "127.0.0.1:0" }),
    ])
      await expect(
        responseClient({ ...page, items: [item] }).alerts({}, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("preserves u64 evidence and distinguishes recovery from stopped monitoring", async () => {
    const maximum = "18446744073709551615";
    const page = alertPageFixture({
      active_count: 0,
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

  it("rejects undeclared coverage, duplicate episodes and incomplete continuations", async () => {
    const page = alertPageFixture();
    for (const patch of [
      { coverage: { ...page.coverage, unreviewed_source: false } },
      { items: [alertFixture(), alertFixture()], active_count: 2 },
      { next_cursor: "opaque" },
    ])
      await expect(
        responseClient({ ...page, ...patch }).alerts({}, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("rejects invalid cursors before dispatch and encodes the local filter", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValue(jsonResponse(alertPageFixture()));
    const client = new ManagementClient(fetcher, () => true);
    await expect(client.alerts({ after: "\n" }, signal)).rejects.toMatchObject({
      kind: "format",
    });
    await client.alerts(
      { state: "active", after: "page/2", limit: 10 },
      signal,
    );
    expect(fetcher).toHaveBeenCalledExactlyOnceWith(
      "/api/v1/alerts?state=active&after=page%2F2&limit=10",
      expect.objectContaining({ method: "GET" }),
    );
  });
});

describe("exact node-only operations alert reads", () => {
  it("binds coverage, page and each alert to the selected node", async () => {
    const page = nodeAlertPageFixture();
    for (const patch of [
      { node_id: ALERT_NODE },
      { items: [alertFixture({ origin_node_id: ALERT_NODE })] },
      { items: [remoteObservationFixture()] },
      { coverage: { ...page.coverage, remote_cached: false } },
    ])
      await expect(
        responseClient({ ...page, ...patch }).operationsAlerts(
          ALERT_PEER,
          {},
          signal,
        ),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("accepts opaque cursors but rejects stalled or empty continuations", async () => {
    const cursor = "next:page/2";
    const page = nodeAlertPageFixture({ active_count: 2, next_cursor: cursor });
    const client = responseClient(page);
    expect(
      (await client.operationsAlerts(ALERT_PEER, { limit: 1 }, signal))
        .next_cursor,
    ).toBe(cursor);
    await expect(
      client.operationsAlerts(ALERT_PEER, { after: cursor, limit: 1 }, signal),
    ).rejects.toMatchObject({ kind: "format" });
    await expect(
      responseClient({ ...page, items: [] }).operationsAlerts(
        ALERT_PEER,
        { limit: 1 },
        signal,
      ),
    ).rejects.toMatchObject({ kind: "format" });
  });

  it("uses only the fixed local or registered-target endpoint and never falls back when unsupported", async () => {
    const fetcher = vi.fn(async () => jsonResponse(nodeAlertPageFixture()));
    const client = new ManagementClient(fetcher, () => true);
    await client.operationsAlerts(
      ALERT_PEER,
      { after: "next:page/2", limit: 1 },
      signal,
    );
    expect(fetcher).toHaveBeenLastCalledWith(
      `/api/v1/targets/${ALERT_PEER}/operations-alerts?after=next%3Apage%2F2&limit=1`,
      expect.objectContaining({ method: "GET" }),
    );
    await client.operationsAlerts(null, { limit: 1 }, signal);
    expect(fetcher).toHaveBeenLastCalledWith(
      "/api/v1/operations-alerts?limit=1",
      expect.objectContaining({ method: "GET" }),
    );
    fetcher.mockResolvedValueOnce(
      jsonResponse({ error: { code: "node_protocol_unsupported" } }, 502),
    );
    await expect(
      client.operationsAlerts(ALERT_PEER, {}, signal),
    ).rejects.toMatchObject({ code: "node_protocol_unsupported" });
    expect(fetcher).toHaveBeenCalledTimes(3);
  });
});
