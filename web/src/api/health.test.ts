import { describe, expect, it, vi } from "vitest";
import { ApiError, ManagementClient } from "./client";
import { responseClient, jsonResponse } from "./client.fixtures";
import { type HealthCheck } from "./health";

const ID = "A".repeat(22);
const SECOND = "AQEBAQEBAQEBAQEBAQEBAQ";
const signal = new AbortController().signal;
const check = (): HealthCheck => ({
  kind: "bind",
  target: null,
  outcome: "unknown",
  sequence: null,
  observed_at_unix_ms: null,
  age_millis: null,
  latency_millis: null,
});
const snapshot = () => ({
  boot_id: ID,
  sequence: "0",
  catalog_revision: null,
  catalog_loaded: false,
  catalog_error: null,
  catalog_observed_at_unix_ms: null,
  catalog_age_millis: null,
  in_flight: 0,
  entries: [],
  next_cursor: null,
});
const loaded = () => ({
  ...snapshot(),
  sequence: "3",
  catalog_revision: "2",
  catalog_loaded: true,
  catalog_observed_at_unix_ms: 1_800_000_000_000,
  catalog_age_millis: 10,
  entries: [
    {
      address_id: ID,
      address_revision: "2",
      ip: "192.0.2.1",
      checks: [check()],
    },
  ],
});

describe("scoped local health observations", () => {
  it("uses a separate 16-address response budget and a GET-only, fixed local endpoint", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(snapshot()));
    const client = new ManagementClient(fetcher, () => true);
    await expect(client.health(null, { limit: 17 }, signal)).rejects.toThrow(
      ApiError,
    );
    expect(fetcher).not.toHaveBeenCalled();
    const unloaded = await client.health(
      null,
      { after: ID, limit: 10 },
      signal,
    );
    expect(unloaded.catalog_loaded).toBe(false);
    expect(fetcher).toHaveBeenCalledExactlyOnceWith(
      `/api/v1/proxy/health?after=${ID}&limit=10`,
      expect.objectContaining({ method: "GET" }),
    );
  });
  it("retains timestamps on expired Unknown and does not treat a repeated sequence as unchanged freshness", async () => {
    const fresh = loaded();
    fresh.entries[0].checks[0] = {
      kind: "bind",
      target: null,
      outcome: "success",
      sequence: "3",
      observed_at_unix_ms: 1_800_000_000_001,
      age_millis: 5,
      latency_millis: 0,
    };
    const expired = structuredClone(fresh);
    expired.entries[0].checks[0].outcome = "unknown";
    expired.entries[0].checks[0].age_millis = 180_000;
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(fresh))
      .mockResolvedValueOnce(jsonResponse(expired));
    const client = new ManagementClient(fetcher, () => true);
    const first = await client.health(null, { limit: 10 }, signal);
    const second = await client.health(null, { limit: 10 }, signal);
    expect(first.sequence).toBe(second.sequence);
    expect(first.entries[0].checks[0].outcome).toBe("success");
    expect(second.entries[0].checks[0]).toMatchObject({
      outcome: "unknown",
      age_millis: 180_000,
      observed_at_unix_ms: 1_800_000_000_001,
    });
  });
  it("binds each observation to a loaded catalog and each TCP check to one socket", async () => {
    const value = loaded();
    value.sequence = "18446744073709551615";
    value.entries[0].checks[0] = {
      ...check(),
      outcome: "address_unavailable",
      sequence: value.sequence,
      age_millis: 1,
      latency_millis: 1,
    };
    expect(await responseClient(value).health(null, {}, signal)).toEqual(value);
    for (const patch of [
      { catalog_loaded: false },
      { catalog_revision: "1" },
      { next_cursor: SECOND },
    ])
      await expect(
        responseClient({ ...value, ...patch }).health(null, {}, signal),
      ).rejects.toMatchObject({ kind: "format" });
    for (const checks of [
      [check(), { ...check(), kind: "tcp", target: "[::1%1]:8080" }],
      [check(), check()],
    ])
      await expect(
        responseClient({
          ...value,
          entries: [{ ...value.entries[0], checks }],
        }).health(null, {}, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });
});
