import { describe, expect, it, vi } from "vitest";
import { ApiError, ManagementClient } from "./client";
import {
  passwordChangeDisposition,
  validCurrentPassword,
  validNewPassword,
} from "./password";

const change = [
  "current fixture password",
  "new fixture password",
  "C".repeat(43),
  new AbortController().signal,
] as const;

describe("self-service password boundary", () => {
  it("matches UTF-8/codepoint/control limits without trimming or accepting lone surrogates", () => {
    expect(validNewPassword("  twelve chars  ")).toBe(true);
    expect(validNewPassword("😀".repeat(12))).toBe(true);
    expect(validNewPassword("😀".repeat(256))).toBe(true);
    for (const value of [
      "short",
      "😀".repeat(257),
      "valid passphrase\n",
      "valid passphrase\u0085",
      "long password\ud800",
    ])
      expect(validNewPassword(value)).toBe(false);
    expect(validCurrentPassword("old")).toBe(true);
    expect(validCurrentPassword("")).toBe(false);
  });

  it("sends exactly one same-origin CSRF POST with no target or password in its URL", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValue(new Response(null, { status: 204 }));
    const client = new ManagementClient(fetcher, () => true);
    await client.changePassword(...change);
    expect(fetcher).toHaveBeenCalledOnce();
    const [current_password, new_password, csrf] = change;
    const [path, request] = fetcher.mock.calls[0]!;
    expect(path).toBe("/api/v1/auth/password");
    expect(request).toMatchObject({
      method: "POST",
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
      headers: { "X-CSRF-Token": csrf },
    });
    expect(JSON.parse(request!.body as string)).toEqual({
      current_password,
      new_password,
    });
  });

  it("refuses an insecure password change before dispatch", async () => {
    const fetcher = vi.fn<typeof fetch>();
    await expect(
      new ManagementClient(fetcher, () => false).changePassword(...change),
    ).rejects.toMatchObject({ kind: "https" });
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("retains authority only for explicit pre-fence status/code pairs", () => {
    expect(
      passwordChangeDisposition(
        new ApiError("server", "password_change_busy", 503),
      ),
    ).toBe("retain");
    expect(
      passwordChangeDisposition(
        new ApiError("server", "password_change_conflict", 409),
      ),
    ).toBe("failed");
    for (const error of [
      new ApiError("server", "unknown"),
      new ApiError("server", "invalid_credentials", 500),
    ])
      expect(passwordChangeDisposition(error)).toBe("unconfirmed");
  });
});
