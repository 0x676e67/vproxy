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
  trafficProtocols,
  type TrafficScope,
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
    const filtered = {
      ...wire,
      items: [{ ...https, durable_upload_bytes: "23" }],
    };
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse(filtered));
    const client = new ManagementClient(fetcher, () => true);
    const selected = await client.traffic(
      null,
      node,
      { protocol: "https" },
      signal,
    );
    expect(selected.data?.items[0].durable_upload_bytes).toBe("23");
    expect(fetcher.mock.calls[0][0]).toBe(
      "/api/v1/proxy/traffic?scope=node&protocol=https",
    );
    const httpOnly = responseClient({ ...wire, items: [http] });
    for (const protocol of [https.protocol, undefined])
      await expect(
        httpOnly.traffic(null, node, { protocol }, signal),
      ).rejects.toMatchObject({ kind: "format" });

    const samples = history();
    const entries = samples.items[0].items;
    entries.push({ ...entries[0], protocol: "https", upload_bytes: "17" });
    const buckets = responseClient(samples);
    const result = await buckets.trafficBuckets(
      null,
      node,
      { resolution: "minute" },
      signal,
    );
    expect(result.data?.items[0].items[1].upload_bytes).toBe("17");
    await expect(
      buckets.trafficBuckets(
        null,
        node,
        { resolution: "minute", protocol: "http" },
        signal,
      ),
    ).rejects.toMatchObject({ kind: "format" });
  });

  it("keeps checkpoint diagnostics local to the failed meter", async () => {
    const value = {
      ...totals(),
      checkpoint_error: true,
      checkpoint_failure_stage: "store",
    };
    const local = await responseClient(value).traffic(null, node, {}, signal);
    expect(local.data?.checkpoint_failure_stage).toBe("store");
    await expect(
      responseClient(remote(value)).traffic(NODE, node, {}, signal),
    ).rejects.toMatchObject({ kind: "format" });
    await expect(
      responseClient({ ...value, checkpoint_error: false }).traffic(
        null,
        node,
        {},
        signal,
      ),
    ).rejects.toMatchObject({ kind: "format" });
  });

  it("keeps exact bytes, absent live counters and saved warnings distinct", async () => {
    const snapshot = totals();
    const [first, ...rest] = snapshot.items;
    const active = responseClient(totals(true));
    const { data } = await active.traffic(null, node, {}, signal);
    expect(data?.items[0].durable_upload_bytes).toBe("9007199254740993");
    expect(data?.items[0].live_upload_bytes).toBe("9007199254740994");
    expect(data?.items[0].live_download_bytes).toBe("0");
    expect(data?.loss_possible).toBe(true);
    for (const patch of [
      { scope: { kind: "user", id: SUBJECT } },
      { secret: "unexpected" },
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

  it("rejects unsafe window numbers before querying a specific pool", async () => {
    const scope = { kind: "pool", id: SUBJECT } as const;
    const fetcher = vi.fn<typeof fetch>(async () =>
      jsonResponse({ ...history(), scope, resolution: "day", items: [] }),
    );
    const client = new ManagementClient(fetcher, () => true);
    await expect(
      client.trafficBuckets(null, scope, { after: "9007199254740992" }, signal),
    ).rejects.toMatchObject({ kind: "format" });
    expect(fetcher).not.toHaveBeenCalled();
    await client.trafficBuckets(
      null,
      scope,
      { resolution: "day", after: "0", limit: 50 },
      signal,
    );
    expect(fetcher.mock.calls[0][0]).toBe(
      `/api/v1/proxy/traffic/buckets?scope=pool&id=${SUBJECT}&resolution=day&after=0&limit=50`,
    );
  });

  it("keeps gaps and absent protocols while checking cursor progress and order", async () => {
    const value = history();
    const [first, last] = value.items;
    const options = { resolution: "minute" } as const;
    const client = responseClient(value);
    const page = await client.trafficBuckets(null, node, options, signal);
    expect(page.data?.items[1].window_id).toBe("120000");
    const missing = { ...value, items: [{ ...last, items: [] }] };
    const result = await responseClient(missing).trafficBuckets(
      null,
      node,
      { ...options, protocol: "socks5" },
      signal,
    );
    expect(result.data?.items[0].items).toEqual([]);
    await expect(
      client.trafficBuckets(null, node, { ...options, after: "0" }, signal),
    ).rejects.toMatchObject({ kind: "format" });
    for (const patch of [
      { next_cursor: "120000" },
      { items: [last, first] },
      { items: [{ ...first, items: [...first.items, ...first.items] }] },
    ])
      await expect(
        responseClient({ ...value, ...patch }).trafficBuckets(
          null,
          node,
          options,
          signal,
        ),
      ).rejects.toMatchObject({ kind: "format" });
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
    expect(result.data?.items[49].items[0].upload_bytes).toBe(
      "18446744073709551615",
    );
  });

  it("reads local and remote chains sequentially, never replacing a pending or failed peer with local data", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(totals()))
      .mockResolvedValueOnce(jsonResponse(history()));
    const client = new ManagementClient(fetcher, () => true);
    await readTrafficView(client, null, node, { resolution: "minute" }, signal);
    expect(fetcher.mock.calls.map(([url]) => url)).toEqual([
      "/api/v1/proxy/traffic?scope=node",
      "/api/v1/proxy/traffic/buckets?scope=node&resolution=minute",
    ]);
    fetcher.mockClear();
    fetcher.mockImplementation(async () =>
      jsonResponse(remote(null, "pending")),
    );
    const pending = await readTrafficView(client, NODE, node, {}, signal);
    expect(pending.totals).toMatchObject({
      data: null,
      source: { state: "pending", cached: true, age_millis: null },
    });
    expect(fetcher.mock.calls.map(([input]) => input)).toEqual([
      `/api/v1/targets/${NODE}/proxy/traffic?scope=node`,
      `/api/v1/targets/${NODE}/proxy/traffic/buckets?scope=node`,
    ]);
    for (const [peer, code] of [
      [NODE, "remote_traffic_unsupported"],
      [null, "traffic_unavailable"],
    ] as const) {
      fetcher
        .mockClear()
        .mockResolvedValueOnce(jsonResponse({ error: { code } }, 503));
      await expect(
        readTrafficView(client, peer, node, {}, signal),
      ).rejects.toMatchObject({ code });
      expect(fetcher).toHaveBeenCalledTimes(1);
    }
  });

  it("keeps offline cache provenance without inferring a live run or data loss", async () => {
    const durable = {
      ...totals(),
      last_run_clean: false,
      loss_possible: false,
    };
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
    const { source, data } = remote(totals());
    for (const invalid of [
      { data, source: { ...source, origin_node_id: SUBJECT } },
      remote({ ...totals(), origin_node_id: SUBJECT }),
      remote(totals(), "ready", false),
      remote(totals(true)),
      { data, source: { ...source, secret: "unexpected" } },
    ])
      await expect(
        responseClient(invalid).traffic(NODE, node, {}, signal),
      ).rejects.toMatchObject({ kind: "format" });
    const credential: TrafficScope = { kind: "credential", id: SUBJECT };
    const wire = remote({ ...totals(), scope: credential }, "ready", false);
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(wire));
    const result = await readTrafficView(
      new ManagementClient(fetcher, () => true),
      NODE,
      credential,
      {},
      signal,
    );
    expect(result.totals.source?.cached).toBe(false);
    expect(result.history).toBeNull();
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("does not hide browser session expiry behind a partial history result", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(sessionFixture()))
      .mockResolvedValueOnce(jsonResponse(totals()))
      .mockResolvedValueOnce(
        jsonResponse({ error: { code: "authentication_required" } }, 403),
      );
    const controller = new SessionController(
      new ManagementClient(fetcher, () => true),
    );
    await controller.check();
    const session = controller.snapshot().session!;
    await expect(
      controller.resource(session, (client, _csrf, signal) =>
        readTrafficView(client, null, node, {}, signal),
      ),
    ).rejects.toMatchObject({ code: "authentication_required" });
    expect(controller.snapshot().phase).toBe("anonymous");
    expect(controller.snapshot().session).toBeNull();
  });

  it("cancels a late old-session read before starting history or delivering a result", async () => {
    const { promise, resolve: deliver } = Promise.withResolvers<Response>();
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(sessionFixture()))
      .mockReturnValueOnce(promise);
    const controller = new SessionController(
      new ManagementClient(fetcher, () => true),
    );
    await controller.check();
    const session = controller.snapshot().session!;
    const pending = controller.resource(session, (client, _csrf, signal) =>
      readTrafficView(client, null, node, { resolution: "minute" }, signal),
    );
    const rejected = expect(pending).rejects.toMatchObject({
      name: "AbortError",
    });
    controller.cancel();
    deliver(jsonResponse(totals()));
    await rejected;
    expect(
      fetcher.mock.calls.some(([input]) => String(input).includes("/buckets")),
    ).toBe(false);
  });
});
