import { describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/client";
import { responseClient, sessionFixture } from "../api/client.fixtures";
import { SessionController } from "./session";

describe("session-owned policy reads and writes", () => {
  it("aborts remaining protected reads when one branch of a composite request fails", async () => {
    const controller = new SessionController(responseClient(sessionFixture()));
    await controller.check();
    let sibling: AbortSignal | undefined;
    await expect(
      controller.resource(
        controller.snapshot().session!,
        async (_client, _csrf, signal) => {
          sibling = signal;
          return Promise.all([
            Promise.reject(new ApiError("server", "policy_busy", 503)),
            new Promise((resolve) =>
              signal.addEventListener("abort", () => resolve("cancelled"), {
                once: true,
              }),
            ),
          ]);
        },
      ),
    ).rejects.toMatchObject({ code: "policy_busy" });
    expect(sibling?.aborted).toBe(true);
  });

  it("discards a late result after the view closes without ending the session", async () => {
    const controller = new SessionController(responseClient(sessionFixture()));
    await controller.check();
    const session = controller.snapshot().session!;
    const cleanup = new AbortController();
    const pending = Promise.withResolvers<string>();
    const cancelled = controller.resource(
      session,
      () => pending.promise,
      cleanup.signal,
    );
    cleanup.abort();
    pending.resolve("discarded");
    await expect(cancelled).rejects.toMatchObject({ name: "AbortError" });
    expect(controller.snapshot().session).toBe(session);
  });

  it.each([401, 403])(
    "signs out on authentication_required (%s) without retrying a mutation",
    async (status) => {
      const controller = new SessionController(
        responseClient(sessionFixture()),
      );
      await controller.check();
      const session = controller.snapshot().session!;
      const mutation = vi
        .fn()
        .mockRejectedValue(
          new ApiError("server", "authentication_required", status),
        );
      await expect(
        controller.resource(session, mutation),
      ).rejects.toMatchObject({
        code: "authentication_required",
      });
      expect(mutation).toHaveBeenCalledTimes(1);
      expect(controller.snapshot().phase).toBe("anonymous");
    },
  );
});
