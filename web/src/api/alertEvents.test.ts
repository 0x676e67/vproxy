import { describe, expect, it, vi } from "vitest";
import { ManagementClient } from "./client";
import { responseClient, jsonResponse } from "./client.fixtures";
import {
  eventFixture,
  episodeFixture,
  eventPageFixture,
  summaryFixture,
  EVENT_NODE,
  EVENT_OTHER,
  EVENT_ACTOR,
} from "./alertEvents.fixtures";
const signal = new AbortController().signal;
const acknowledgedAtThree = {
  ...episodeFixture(true),
  latest_transition_sequence: "3",
  acknowledged_transition_sequence: "3",
  acknowledgement_event_sequence: "4",
};

describe("durable local events and acknowledgement assertions", () => {
  it("binds the unread projection to the node and fixed watermark", async () => {
    const value = {
      node_id: EVENT_NODE,
      items: [episodeFixture()],
      next_cursor: null,
      through_sequence: "1",
    };
    const client = responseClient(value);
    await expect(
      client.unreadAlerts(EVENT_NODE, { through: "2" }, signal),
    ).rejects.toMatchObject({ kind: "format" });
    for (const patch of [
      { through_sequence: "0" },
      { items: [episodeFixture(true)] },
      { node_id: EVENT_OTHER },
      { next_cursor: "1" },
    ])
      await expect(
        responseClient({ ...value, ...patch }).unreadAlerts(
          EVENT_NODE,
          {},
          signal,
        ),
      ).rejects.toMatchObject({ kind: "format" });
    await expect(
      responseClient(summaryFixture()).alertSummary(signal, EVENT_OTHER),
    ).rejects.toMatchObject({ kind: "format" });
  });

  it("requires a single acknowledged episode for each requested identity", async () => {
    const first = { episode_id: "1", expected_transition_sequence: "3" };
    const second = { episode_id: "2", expected_transition_sequence: "2" };
    const input = { expected_node_id: EVENT_NODE, items: [first, second] };
    const other = {
      ...episodeFixture(true),
      id: "2",
      latest_transition_sequence: "2",
      acknowledged_transition_sequence: "2",
      acknowledgement_event_sequence: "5",
    };
    const value = { node_id: EVENT_NODE, items: [acknowledgedAtThree, other] };
    const fetcher = vi.fn(async () => jsonResponse(value));
    const client = new ManagementClient(fetcher, () => true);
    const duplicate = { ...input, items: [first, first] };
    await expect(
      client.acknowledgeAlertBatch(duplicate, "csrf", signal),
    ).rejects.toMatchObject({ kind: "format" });
    expect(fetcher).not.toHaveBeenCalled();
    expect(await client.acknowledgeAlertBatch(input, "csrf", signal)).toEqual(
      value.items,
    );
    const pending = { ...episodeFixture(), latest_transition_sequence: "3" };
    for (const patch of [
      { items: [acknowledgedAtThree] },
      { items: [{ ...acknowledgedAtThree, id: "2" }, other] },
      { items: [episodeFixture(true), other] },
      { items: [pending, other] },
      {
        node_id: EVENT_OTHER,
        items: value.items.map((item) => ({ ...item, node_id: EVENT_OTHER })),
      },
    ])
      await expect(
        responseClient({ ...value, ...patch }).acknowledgeAlertBatch(
          input,
          "csrf",
          signal,
        ),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("preserves exact evidence and checks the event and observer identities", async () => {
    const value = eventFixture();
    const maximum = "18446744073709551615";
    const foreign = {
      ...value,
      incident_id: maximum,
      evidence_sequence: maximum,
      recorded_at_unix_ms: null,
      origin_node_id: EVENT_OTHER,
    };
    expect(
      await responseClient(foreign).alertEvent(EVENT_NODE, "1", signal),
    ).toEqual(foreign);
    for (const patch of [
      { node_id: EVENT_OTHER },
      { sequence: "2", episode_id: "2" },
      { episode_id: "2" },
      { kind: "remote_observation", code: "remote_observation_stale" },
      { administrator_id: EVENT_ACTOR },
      { password: "not-retained" },
    ])
      await expect(
        responseClient({ ...value, ...patch }).alertEvent(
          EVENT_NODE,
          "1",
          signal,
        ),
      ).rejects.toMatchObject({ kind: "format" });
    const acknowledgement = {
      ...value,
      sequence: "2",
      transition: "acknowledged",
      administrator_id: EVENT_ACTOR,
      acknowledged_transition_sequence: "1",
    };
    expect(
      await responseClient(acknowledgement).alertEvent(EVENT_NODE, "2", signal),
    ).toEqual(acknowledgement);
    await expect(
      responseClient({
        ...acknowledgement,
        sequence: "3",
        episode_id: "2",
      }).alertEvent(EVENT_NODE, "3", signal),
    ).rejects.toMatchObject({ kind: "format" });
  });

  it("keeps old acknowledgement history without acknowledging a later state", async () => {
    const value = episodeFixture(true);
    const later = {
      ...value,
      origin_node_id: EVENT_OTHER,
      latest_transition_sequence: "3",
      is_acknowledged: false,
      status: "unmonitored",
      end_reason: "monitor_restarted",
    };
    expect(
      await responseClient(later).alertEpisode(EVENT_NODE, "1", signal),
    ).toEqual(later);
    for (const patch of [
      { acknowledged_by: null },
      { acknowledgement_event_sequence: null },
      { acknowledgement_event_sequence: "1" },
      { latest_transition_sequence: "3" },
      { is_acknowledged: false },
      { ...acknowledgedAtThree, id: "2" },
    ])
      await expect(
        responseClient({ ...value, ...patch }).alertEpisode(
          EVENT_NODE,
          "1",
          signal,
        ),
      ).rejects.toMatchObject({ kind: "format" });
    const wrongEpisode = {
      ...value,
      id: "2",
      latest_transition_sequence: "3",
      is_acknowledged: false,
    };
    await expect(
      responseClient(wrongEpisode).alertEpisode(EVENT_NODE, "2", signal),
    ).rejects.toMatchObject({ kind: "format" });
  });

  it("rejects a receipt acknowledging a newer transition than the one requested", async () => {
    const client = responseClient(acknowledgedAtThree);
    await expect(
      client.acknowledgeAlertEpisode(
        "1",
        { expected_node_id: EVENT_NODE, expected_transition_sequence: "1" },
        "csrf",
        signal,
      ),
    ).rejects.toMatchObject({ kind: "format" });
  });
  it("validates descending pages and gives only the bounded event list a larger byte budget", async () => {
    const value = eventPageFixture();
    const page = responseClient(value);
    for (const filters of [{ before: "1" }, { origin_node_id: EVENT_OTHER }])
      await expect(
        page.alertEvents(EVENT_NODE, filters, signal),
      ).rejects.toMatchObject({ kind: "format" });
    const items = Array.from({ length: 50 }, (_, index) => ({
      ...eventFixture(),
      sequence: String(50 - index),
      episode_id: String(50 - index),
    }));
    const padded = (body: unknown) =>
      new Response(" ".repeat(32_768) + JSON.stringify(body), {
        headers: { "Content-Type": "application/json" },
      });
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(value))
      .mockResolvedValueOnce(padded({ ...value, items }))
      .mockResolvedValueOnce(padded(eventFixture()));
    const client = new ManagementClient(fetcher, () => true);
    await client.alertEvents(
      EVENT_NODE,
      { before: "3", limit: 10, origin_node_id: EVENT_NODE, episode_id: "1" },
      signal,
    );
    expect(fetcher.mock.calls[0][0]).toBe(
      `/api/v1/alert-events?before=3&limit=10&origin_node_id=${EVENT_NODE}&episode_id=1`,
    );
    expect(
      (await client.alertEvents(EVENT_NODE, { limit: 50 }, signal)).items,
    ).toHaveLength(50);
    await expect(
      client.alertEvent(EVENT_NODE, "1", signal),
    ).rejects.toMatchObject({ kind: "format" });
  });
});
