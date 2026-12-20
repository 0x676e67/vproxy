import { describe, expect, it, vi } from "vitest";
import { ManagementClient } from "./client";
import {
  responseClient,
  nodeFixture,
  jsonResponse,
  sessionFixture,
} from "./client.fixtures";

const signal = new AbortController().signal;

describe("same-origin management client", () => {
  it("refuses HTTP before transmitting a password or any API request", async () => {
    const fetcher = vi.fn<typeof fetch>();
    const client = new ManagementClient(fetcher, () => false);
    await expect(
      client.login("operator", "not-a-real-password", signal),
    ).rejects.toMatchObject({ kind: "https" });
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("uses fixed relative endpoints and browser-managed cookies, never a token store", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValue(jsonResponse(sessionFixture()));
    const client = new ManagementClient(fetcher, () => true);
    await client.login("operator", "not-a-real-password", signal);
    expect(fetcher).toHaveBeenCalledWith("/api/v1/auth/login", {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal: expect.any(AbortSignal),
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        username: "operator",
        password: "not-a-real-password",
      }),
    });
  });

  it("rejects unusable sessions and keeps untrusted payloads out of errors", async () => {
    for (const patch of [
      { csrf_token: "short" },
      { expires_at: Number.MAX_SAFE_INTEGER + 1 },
    ])
      await expect(
        responseClient({ ...sessionFixture(), ...patch }).session(signal),
      ).rejects.toMatchObject({ kind: "format" });
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(
      new Response("<html>sensitive detail</html>", {
        headers: { "Content-Type": "text/html" },
      }),
    );
    await expect(
      new ManagementClient(fetcher, () => true).session(signal),
    ).rejects.toMatchObject({
      kind: "format",
      message: "Management request failed",
    });
  });

  it("reads node identity without sending a body, authorization or CSRF token", async () => {
    const fact = nodeFixture("A".repeat(22), { name: "Renamable node" });
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse(fact));
    const client = new ManagementClient(fetcher, () => true);
    expect(await client.node(signal)).toEqual(fact);
    expect(fetcher).toHaveBeenCalledExactlyOnceWith("/api/v1/node", {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal: expect.any(AbortSignal),
      headers: { Accept: "application/json" },
    });
    for (const patch of [{ node_id: fact.name }, { name: "" }])
      await expect(
        responseClient({ ...fact, ...patch }).node(signal),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("rejects malformed error envelopes", async () => {
    await expect(
      responseClient({ error: "internal secret" }, 500).session(signal),
    ).rejects.toMatchObject({
      kind: "format",
      message: "Management request failed",
    });
  });

  it("sends in-memory CSRF for logout and accepts only a confirmed 204", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(jsonResponse({}));
    const client = new ManagementClient(fetcher, () => true);
    await client.logout("C".repeat(43), signal);
    expect(fetcher).toHaveBeenCalledWith(
      "/api/v1/auth/logout",
      expect.objectContaining({
        body: "{}",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": "C".repeat(43),
        },
      }),
    );
    await expect(client.logout("C".repeat(43), signal)).rejects.toMatchObject({
      kind: "format",
    });
  });

  it("rejects an abort-ignoring response instead of treating it as successful authentication", async () => {
    const abort = new AbortController();
    const cancel = vi.fn();
    const stream = new ReadableStream<Uint8Array>({ cancel });
    const fetcher = vi.fn<typeof fetch>().mockImplementation(async () => {
      abort.abort();
      return new Response(stream, {
        headers: { "Content-Type": "application/json" },
      });
    });
    await expect(
      new ManagementClient(fetcher, () => true).session(abort.signal),
    ).rejects.toMatchObject({ name: "AbortError" });
    expect(cancel).toHaveBeenCalledOnce();
  });

  it("turns transport failures into a generic retryable error without leaking details", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockRejectedValue(new Error("private transport detail"));
    await expect(
      new ManagementClient(fetcher, () => true).session(signal),
    ).rejects.toMatchObject({
      kind: "network",
      message: "Management request failed",
    });
  });

  it("cancels an oversized response before decoding or accumulating it", async () => {
    const cancel = vi.fn();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(32_769));
      },
      cancel,
    });
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(stream, {
        headers: { "Content-Type": "application/json" },
      }),
    );
    await expect(
      new ManagementClient(fetcher, () => true).session(signal),
    ).rejects.toMatchObject({ kind: "format" });
    expect(cancel).toHaveBeenCalledOnce();
  });

  it.each(["headers", "body"])(
    "applies the request deadline to stalled %s even if the transport ignores abort",
    async (stage) => {
      vi.useFakeTimers();
      try {
        const cancel = vi.fn();
        const fetcher = vi.fn<typeof fetch>();
        if (stage === "headers")
          fetcher.mockReturnValue(new Promise<Response>(() => {}));
        else
          fetcher.mockResolvedValue(
            new Response(new ReadableStream<Uint8Array>({ cancel }), {
              headers: { "Content-Type": "application/json" },
            }),
          );
        const request = new ManagementClient(fetcher, () => true).session(
          signal,
        );
        const rejected = expect(request).rejects.toMatchObject({
          kind: "network",
        });
        await vi.advanceTimersByTimeAsync(15_000);
        await rejected;
        if (stage === "body") expect(cancel).toHaveBeenCalledOnce();
        expect(fetcher.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
        expect(vi.getTimerCount()).toBe(0);
      } finally {
        vi.useRealTimers();
      }
    },
  );
});
