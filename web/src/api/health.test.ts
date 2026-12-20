import { describe, expect, it, vi } from "vitest";
import { ApiError, ManagementClient } from "./client";
import { jsonResponse, responseClient } from "./client.fixtures";
import type { HealthCheck, HealthSnapshot } from "./health";

const cursor = "A".repeat(22);
const signal = new AbortController().signal;
const bind: HealthCheck = {
  kind: "bind",
  target: null,
  outcome: "success",
  sequence: "18446744073709551615",
  observed_at_unix_ms: 1_800_000_000_001,
  age_millis: 5,
  latency_millis: 0,
};
const entry = {
  address_id: "AQEBAQEBAQEBAQEBAQEBAQ",
  address_revision: "2",
  ip: "192.0.2.1",
  checks: [bind],
};
const snapshot: HealthSnapshot = {
  boot_id: "AgICAgICAgICAgICAgICAg",
  sequence: "18446744073709551615",
  catalog_revision: "2",
  catalog_loaded: true,
  catalog_error: null,
  catalog_observed_at_unix_ms: 1_800_000_000_000,
  catalog_age_millis: 10,
  in_flight: 0,
  entries: [entry],
  next_cursor: null,
};

describe("scoped health observations", () => {
  it("limits each read to 16 addresses and accepts expiry at the same sequence", async () => {
    const expired = { ...bind, outcome: "unknown", age_millis: 180_000 };
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(snapshot))
      .mockResolvedValueOnce(
        jsonResponse({
          ...snapshot,
          entries: [{ ...entry, checks: [expired] }],
        }),
      );
    const client = new ManagementClient(fetcher, () => true);
    await expect(client.health(null, { limit: 17 }, signal)).rejects.toThrow(
      ApiError,
    );
    expect(fetcher).not.toHaveBeenCalled();

    const read = () =>
      client.health(null, { after: cursor, limit: 16 }, signal);
    await expect(read()).resolves.toEqual(snapshot);
    expect(fetcher).toHaveBeenCalledExactlyOnceWith(
      `/api/v1/proxy/health?after=${cursor}&limit=16`,
      expect.objectContaining({ method: "GET" }),
    );
    const second = await read();
    expect(second.sequence).toBe(snapshot.sequence);
    expect(second.entries[0].checks).toEqual([expired]);
  });

  it("binds observations to the inventory, cursor and unique numeric sockets", async () => {
    const failure = {
      ...bind,
      outcome: "address_unavailable",
      observed_at_unix_ms: null,
    };
    const page = {
      ...snapshot,
      entries: [
        { ...entry, address_id: cursor },
        { ...entry, checks: [failure] },
      ],
    };
    const client = responseClient(page);
    await expect(client.health(null, {}, signal)).resolves.toEqual(page);
    for (const options of [{ after: cursor }, { limit: 1 }])
      await expect(client.health(null, options, signal)).rejects.toMatchObject({
        kind: "format",
      });

    const scoped: HealthCheck = {
      ...bind,
      kind: "tcp",
      target: "[::1%1]:8080",
    };
    for (const patch of [
      { catalog_loaded: false },
      { catalog_revision: "1" },
      { next_cursor: cursor },
      { entries: [...page.entries].reverse() },
      { entries: [{ ...entry, checks: [bind, scoped] }] },
      { entries: [{ ...entry, checks: [bind, bind] }] },
    ])
      await expect(
        responseClient({ ...snapshot, ...patch }).health(null, {}, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });
});
