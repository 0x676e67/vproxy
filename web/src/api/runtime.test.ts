import { describe, expect, it, vi } from "vitest";
import { ApiError, ManagementClient } from "./client";
import {
  responseClient,
  jsonResponse,
  sessionFixture,
  LOCAL,
  PEER,
  JOB,
  targetFixture,
} from "./client.fixtures";
import { drainNonce, drainRequest } from "./runtime";
import { drainFixture, runtimeFixture, RUNTIME } from "./runtime.fixtures";

const signal = new AbortController().signal;

describe("runtime observations and one-shot drain", () => {
  it("binds a runtime observation to the selected node, epoch and revision", async () => {
    const value = runtimeFixture(false, "drained", {
      active_operations: "18446744073709551615",
    });
    const bound = await responseClient(value).proxyRuntime(LOCAL, null, signal);
    expect(bound.runtime).toEqual(value.runtime);
    for (const patch of [
      { node_id: PEER },
      { saved_revision: "8" },
      { durable_applied_revision: "10" },
      { password: "not-retained" },
      { ownership: { ...value.ownership, epoch: "1" } },
      runtimeFixture(false, "drained", {
        request: { ...drainFixture(), runtime_id: JOB },
      }),
    ])
      await expect(
        responseClient({ ...value, ...patch }).proxyRuntime(
          LOCAL,
          null,
          signal,
        ),
      ).rejects.toMatchObject({ kind: "format" });
    await expect(
      responseClient(runtimeFixture()).runtimeDrain(
        null,
        drainFixture(),
        signal,
      ),
    ).rejects.toMatchObject({ kind: "format" });
    await expect(
      responseClient(value).runtimeDrain(
        null,
        { ...drainFixture(), runtime_id: JOB },
        signal,
      ),
    ).rejects.toMatchObject({ kind: "format" });
    expect(() =>
      drainRequest({ ...drainFixture(), csrf: "not-retained" }),
    ).toThrow(ApiError);
  });
  it("sends exactly one POST with every assertion and reads only the original pair, including remote target CAS", async () => {
    const blocked = vi.fn<typeof fetch>();
    await expect(
      new ManagementClient(blocked, () => true).drainRuntime(
        targetFixture(),
        drainFixture(),
        "csrf",
        signal,
      ),
    ).rejects.toMatchObject({ kind: "format" });
    expect(blocked).not.toHaveBeenCalled();
    for (const remote of [false, true]) {
      const drained = runtimeFixture(remote, "drained");
      const fetcher = vi
        .fn<typeof fetch>()
        .mockResolvedValueOnce(jsonResponse(runtimeFixture(remote)))
        .mockResolvedValueOnce(
          jsonResponse(runtimeFixture(remote, "draining"), 202),
        )
        .mockResolvedValueOnce(jsonResponse(drained));
      const client = new ManagementClient(fetcher, () => true);
      const peer = remote ? PEER : null;
      const original = drainFixture(remote);
      const csrf = sessionFixture().csrf_token;
      const prefix = `/api/v1${remote ? `/targets/${PEER}` : ""}/proxy/runtime`;
      await client.proxyRuntime(original.expected_node_id, peer, signal);
      expect(fetcher).toHaveBeenCalledExactlyOnceWith(
        prefix,
        expect.objectContaining({ method: "GET" }),
      );
      await client.drainRuntime(
        remote ? targetFixture() : null,
        original,
        csrf,
        signal,
      );
      expect(fetcher).toHaveBeenLastCalledWith(
        `${prefix}/drain`,
        expect.objectContaining({
          method: "POST",
          headers: expect.objectContaining({ "X-CSRF-Token": csrf }),
          body: JSON.stringify(
            remote
              ? { expected_target_revision: "4", request: original }
              : original,
          ),
        }),
      );
      await client.runtimeDrain(peer, original, signal);
      expect(fetcher).toHaveBeenLastCalledWith(
        `${prefix}/drains/${RUNTIME}/${JOB}`,
        expect.objectContaining({ method: "GET" }),
      );
      expect(fetcher).toHaveBeenCalledTimes(3);
    }
  });
  it("rejects a missing resource, wrong success status or replacement request without retry", async () => {
    for (const reply of [
      jsonResponse({ error: { code: "resource_not_found" } }, 404),
      jsonResponse(runtimeFixture(false, "draining"), 200),
      jsonResponse(
        runtimeFixture(false, "draining", {
          request: { ...drainFixture(), request_id: PEER },
        }),
        202,
      ),
    ]) {
      const fetcher = vi.fn(async () => reply),
        client = new ManagementClient(fetcher, () => true);
      await expect(
        client.drainRuntime(null, drainFixture(), "csrf", signal),
      ).rejects.toBeInstanceOf(ApiError);
      expect(fetcher).toHaveBeenCalledTimes(1);
    }
    const fetcher = vi.fn(async () =>
      jsonResponse({ error: { code: "resource_not_found" } }, 404),
    );
    await expect(
      new ManagementClient(fetcher, () => true).runtimeDrain(
        null,
        drainFixture(),
        signal,
      ),
    ).rejects.toMatchObject({ status: 404 });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
  it("uses exactly 16 cryptographic bytes without a weak fallback", () => {
    const getRandomValues = vi.fn((value: Uint8Array) => value.fill(0));
    vi.stubGlobal("crypto", { getRandomValues });
    try {
      expect(drainNonce()).toBe("A".repeat(22));
      expect(getRandomValues.mock.calls[0][0]).toHaveLength(16);
      vi.stubGlobal("crypto", undefined);
      expect(() => drainNonce()).toThrow(ApiError);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
