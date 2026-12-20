import { describe, expect, it, vi } from "vitest";
import { ManagementClient } from "./client";
import {
  responseClient,
  jsonResponse,
  sessionFixture,
} from "./client.fixtures";
import { SessionController } from "../auth/session";
import {
  formatBytes,
  readTrafficView,
  trafficHistory,
  trafficProtocols,
} from "./traffic";
import {
  NODE,
  SUBJECT,
  node,
  totals,
  history,
  remote,
} from "./traffic.fixtures";

const signal = new AbortController().signal;

describe("accepted-payload traffic contract", () => {
  it("preserves distinct HTTP and HTTPS counters and binds both reads to the filter", async () => {
    const wire = totals();
    const [http, https] = wire.items;
    wire.items = [{ ...https, durable_upload_bytes: "23" }];
    const samples = history();
    for (const bucket of samples.items) bucket.items[0].protocol = "https";
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(wire))
      .mockResolvedValueOnce(jsonResponse(samples));
    const selected = await readTrafficView(
      new ManagementClient(fetcher, () => true),
      null,
      node,
      { protocol: "https", resolution: "minute" },
      signal,
    );
    expect(fetcher.mock.calls.map(([url]) => url)).toEqual([
      "/api/v1/proxy/traffic?scope=node&protocol=https",
      "/api/v1/proxy/traffic/buckets?scope=node&protocol=https&resolution=minute",
    ]);
    expect(selected.totals.data?.items[0].durable_upload_bytes).toBe("23");
    expect(selected.history?.data?.items[0].items[0].protocol).toBe("https");
    const httpOnly = responseClient({ ...wire, items: [http] });
    for (const protocol of ["https", undefined] as const)
      await expect(
        httpOnly.traffic(null, node, { protocol }, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("keeps exact live and durable counters and binds diagnostics to a failed checkpoint", async () => {
    const active = responseClient({
      ...totals(true),
      checkpoint_error: true,
      checkpoint_failure_stage: "store",
    });
    const { data } = await active.traffic(null, node, {}, signal);
    expect(data?.items[0]).toMatchObject({
      durable_upload_bytes: "9007199254740993",
      live_upload_bytes: "9007199254740994",
      live_download_bytes: "0",
    });
    expect(data?.loss_possible).toBe(true);
    expect(data?.checkpoint_failure_stage).toBe("store");

    const snapshot = totals();
    const [first, ...rest] = snapshot.items;
    for (const patch of [
      { scope: { kind: "user", id: SUBJECT } },
      { secret: "unexpected" },
      { checkpoint_failure_stage: "store" },
      { items: [{ ...first, live_upload_bytes: "0" }, ...rest] },
      ...[9007199254740992, "-1", "01", "18446744073709551616"].map(
        (durable_upload_bytes) => ({
          items: [{ ...first, durable_upload_bytes }, ...rest],
        }),
      ),
    ])
      await expect(
        responseClient({ ...snapshot, ...patch }).traffic(
          null,
          node,
          {},
          signal,
        ),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("rejects unsafe cursors and keeps empty protocol windows bound to the selected pool", async () => {
    const scope = { kind: "pool", id: SUBJECT } as const;
    const page = {
      ...history(),
      scope,
      resolution: "day",
      items: [{ window_id: "86400000", items: [] }],
    };
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse(page));
    const client = new ManagementClient(fetcher, () => true);
    await expect(
      client.trafficBuckets(null, scope, { after: "9007199254740992" }, signal),
    ).rejects.toMatchObject({ kind: "format" });
    expect(fetcher).not.toHaveBeenCalled();
    const options = {
      protocol: "socks5",
      resolution: "day",
      after: "0",
      limit: 50,
    } as const;
    const result = await client.trafficBuckets(null, scope, options, signal);
    expect(result.data?.items[0].items).toEqual([]);
    expect(fetcher.mock.calls[0][0]).toBe(
      `/api/v1/proxy/traffic/buckets?scope=pool&id=${SUBJECT}&protocol=socks5&resolution=day&after=0&limit=50`,
    );
    await expect(
      client.trafficBuckets(null, { ...scope, id: NODE }, options, signal),
    ).rejects.toMatchObject({ kind: "format" });
  });

  it("keeps distinct protocols and gaps, rejecting mixed filters and invalid cursors", async () => {
    const value = history();
    const [first, last] = value.items;
    const [http] = first.items;
    first.items.push({ ...http, protocol: "https", upload_bytes: "17" });
    const options = { resolution: "minute", limit: 2 } as const;
    const client = responseClient(value);
    const page = await client.trafficBuckets(null, node, options, signal);
    expect(page.data?.items[0].items).toMatchObject([
      { protocol: "http", upload_bytes: "0" },
      { protocol: "https", upload_bytes: "17" },
    ]);
    expect(page.data?.items[1].window_id).toBe("120000");
    const httpOnly = { ...options, protocol: "http" } as const;
    await expect(
      client.trafficBuckets(null, node, httpOnly, signal),
    ).rejects.toMatchObject({ kind: "format" });

    const malformed = expect.objectContaining({ kind: "format" });
    for (const query of [{ after: "0" }, { limit: 1 }])
      expect(() =>
        trafficHistory(value, node, { ...options, ...query }),
      ).toThrow(malformed);
    for (const patch of [
      { items: [first], next_cursor: first.window_id },
      { next_cursor: first.window_id },
      { items: [last, first] },
      { items: [{ ...first, items: [http, http] }] },
      { resolution: "hour" as const },
    ])
      expect(() =>
        trafficHistory({ ...value, ...patch }, node, options),
      ).toThrow(malformed);
  });

  it("formats values above Number precision using BigInt and retains exact bytes", () => {
    expect(formatBytes("9007199254740993", "en-US").exact).toBe(
      "9,007,199,254,740,993 B",
    );
    expect(formatBytes("18446744073709551615", "en-US").exact).toBe(
      "18,446,744,073,709,551,615 B",
    );
    expect(formatBytes("16384", "en-US").compact).toBe("16.00 KiB");
    expect(formatBytes("16385", "en-US").compact).toBe("≈ 16.00 KiB");
    expect(formatBytes("0", "en-US").compact).toBe("0 B");
    expect(formatBytes(null, "en-US").compact).toBe("—");
  });

  it("accepts a full page of history at maximum counter precision", async () => {
    const maximum = {
      ...history(),
      next_cursor: "2940000",
      items: Array.from({ length: 50 }, (_, index) => ({
        window_id: String(index * 60_000),
        items: trafficProtocols.map((protocol) => ({
          protocol,
          upload_bytes: "18446744073709551615",
          download_bytes: "18446744073709551615",
          saturated: true,
        })),
      })),
    };
    const result = await responseClient(maximum).trafficBuckets(
      null,
      node,
      { resolution: "minute", limit: 50 },
      signal,
    );
    expect(result.data?.items).toHaveLength(50);
    expect(result.data?.next_cursor).toBe("2940000");
    expect(result.data?.items[49].items[0].upload_bytes).toBe(
      "18446744073709551615",
    );
  });

  it("stays on the selected node while pending and stops after a totals failure", async () => {
    const fetcher = vi.fn<typeof fetch>(async () =>
      jsonResponse(remote(null, "pending")),
    );
    const client = new ManagementClient(fetcher, () => true);
    const pending = await readTrafficView(client, NODE, node, {}, signal);
    expect(pending.totals).toMatchObject({
      data: null,
      source: { state: "pending", cached: true, age_millis: null },
    });
    expect(fetcher.mock.calls.map(([input]) => input)).toEqual([
      `/api/v1/targets/${NODE}/proxy/traffic?scope=node`,
      `/api/v1/targets/${NODE}/proxy/traffic/buckets?scope=node`,
    ]);
    for (const [peer, code, path] of [
      [NODE, "remote_traffic_unsupported", `/api/v1/targets/${NODE}`],
      [null, "traffic_unavailable", "/api/v1"],
    ] as const) {
      fetcher
        .mockClear()
        .mockResolvedValueOnce(jsonResponse({ error: { code } }, 503));
      await expect(
        readTrafficView(client, peer, node, {}, signal),
      ).rejects.toMatchObject({ code });
      expect(fetcher).toHaveBeenCalledExactlyOnceWith(
        `${path}/proxy/traffic?scope=node`,
        expect.anything(),
      );
    }
  });

  it("keeps offline cache provenance without inferring a live run or data loss", async () => {
    const durable = { ...totals(), loss_possible: false };
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(remote(durable, "unavailable")))
      .mockResolvedValueOnce(jsonResponse(remote(history(), "unavailable")));
    const client = new ManagementClient(fetcher, () => true);
    const result = await readTrafficView(
      client,
      NODE,
      node,
      { resolution: "minute" },
      signal,
    );
    expect(result.totals.source).toMatchObject({
      state: "unavailable",
      cached: true,
    });
    expect(result.totals.data?.loss_possible).toBe(false);
    expect(result.totals.data?.items[0]).toMatchObject({
      live_download_bytes: null,
      durable_download_bytes: "0",
    });
    expect(result.history?.source?.state).toBe("unavailable");
    expect(result.history?.data?.items[0].items[0].upload_bytes).toBe("0");
  });

  it("binds remote provenance and durable-only data to the selected node and entity", async () => {
    const data = totals();
    const { source } = remote(data);
    for (const invalid of [
      { data, source: { ...source, origin_node_id: SUBJECT } },
      remote({ ...data, origin_node_id: SUBJECT }),
      remote(data, "ready", false),
      remote(totals(true)),
      remote({ ...data, last_completed_cycle_age_millis: 5000 }),
      remote({
        ...data,
        checkpoint_error: true,
        checkpoint_failure_stage: "store",
      }),
      { data, source: { ...source, secret: "unexpected" } },
    ])
      await expect(
        responseClient(invalid).traffic(NODE, node, {}, signal),
      ).rejects.toMatchObject({ kind: "format" });
    const credential = { kind: "credential", id: SUBJECT } as const;
    const wire = remote({ ...data, scope: credential }, "ready", false);
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse(wire));
    const client = new ManagementClient(fetcher, () => true);
    const result = await readTrafficView(client, NODE, credential, {}, signal);
    expect(result.totals.source?.cached).toBe(false);
    expect(result.history).toBeNull();
    expect(fetcher).toHaveBeenCalledExactlyOnceWith(
      `/api/v1/targets/${NODE}/proxy/traffic?scope=credential&id=${SUBJECT}`,
      expect.anything(),
    );
    await expect(
      client.traffic(NODE, { ...credential, id: NODE }, {}, signal),
    ).rejects.toMatchObject({ kind: "format" });
  });

  it("propagates history cancellation even after totals have arrived", async () => {
    const request = new AbortController();
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(totals()))
      .mockImplementationOnce(async () => {
        request.abort();
        return jsonResponse(history());
      });
    const client = new ManagementClient(fetcher, () => true);
    await expect(
      readTrafficView(client, null, node, {}, request.signal),
    ).rejects.toMatchObject({ name: "AbortError" });
  });

  it("expires the whole session on a history rejection and cancels outstanding totals", async () => {
    const late = Promise.withResolvers<Response>();
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(sessionFixture()))
      .mockReturnValueOnce(late.promise)
      .mockResolvedValueOnce(jsonResponse(totals()))
      .mockResolvedValueOnce(
        jsonResponse({ error: { code: "authentication_required" } }, 403),
      );
    const controller = new SessionController(
      new ManagementClient(fetcher, () => true),
    );
    await controller.check();
    const session = controller.snapshot().session!;
    const read = () =>
      controller.resource(session, (client, _csrf, signal) =>
        readTrafficView(client, null, node, {}, signal),
      );
    const cancelled = expect(read()).rejects.toMatchObject({
      name: "AbortError",
    });
    await expect(read()).rejects.toMatchObject({
      code: "authentication_required",
    });
    late.resolve(jsonResponse(totals()));
    await cancelled;
    expect(controller.snapshot()).toMatchObject({
      phase: "anonymous",
      session: null,
    });
    expect(fetcher.mock.calls.map(([url]) => url)).toEqual([
      "/api/v1/auth/session",
      "/api/v1/proxy/traffic?scope=node",
      "/api/v1/proxy/traffic?scope=node",
      "/api/v1/proxy/traffic/buckets?scope=node",
    ]);
  });
});
