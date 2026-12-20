import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ManagementClient } from "../../api/client";
import { jsonResponse, policyFixture } from "../../api/client.fixtures";
import { readUserView } from "./userView";

const node = "A".repeat(22);
const options = { include_deleted: false };
const busy = () => jsonResponse({ error: { code: "policy_busy" } }, 503);

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

describe("whole user snapshot reads", () => {
  it("discards the policy when a local page is busy, then reports a changed search without restarting it", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(policyFixture(node)))
      .mockResolvedValueOnce(busy())
      .mockResolvedValueOnce(
        jsonResponse(policyFixture(node, { saved_revision: "2" })),
      )
      .mockResolvedValueOnce(
        jsonResponse({ revision: "3", items: [], next_cursor: null }),
      );
    const client = new ManagementClient(fetcher, () => true);
    const request = readUserView(
      client,
      null,
      options,
      { mode: "name", q: "test" },
      new AbortController().signal,
    );
    const rejected = expect(request).rejects.toMatchObject({
      code: "user_search_changed",
    });
    await vi.advanceTimersByTimeAsync(250);
    await rejected;
    const urls = fetcher.mock.calls.map(([url]) => url);
    expect(urls).toHaveLength(4);
    expect(urls.slice(0, 2)).toEqual(urls.slice(2));
    expect(vi.getTimerCount()).toBe(0);
  });
  it("bounds local busy retries and cancels a pending delay", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockImplementation(async () => busy());
    const client = new ManagementClient(fetcher, () => true);
    const active = new AbortController();
    const read = () => readUserView(client, null, options, null, active.signal);
    const rejected = expect(read()).rejects.toMatchObject({
      code: "policy_busy",
    });
    await vi.advanceTimersByTimeAsync(750);
    await rejected;
    expect(fetcher).toHaveBeenCalledTimes(3);
    const cancelled = expect(read()).rejects.toMatchObject({
      name: "AbortError",
    });
    await vi.advanceTimersByTimeAsync(0);
    active.abort();
    await cancelled;
    expect(vi.getTimerCount()).toBe(0);
    expect(fetcher).toHaveBeenCalledTimes(4);
  });
  it("surfaces remote busy and local authorization errors without retry", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(busy())
      .mockResolvedValueOnce(
        jsonResponse({ error: { code: "policy_denied" } }, 403),
      );
    const client = new ManagementClient(fetcher, () => true);
    const signal = new AbortController().signal;
    await expect(
      readUserView(client, node, options, null, signal),
    ).rejects.toMatchObject({ code: "policy_busy" });
    await expect(
      readUserView(client, null, options, null, signal),
    ).rejects.toMatchObject({ status: 403 });
    expect(fetcher).toHaveBeenCalledTimes(2);
    expect(vi.getTimerCount()).toBe(0);
  });
});
