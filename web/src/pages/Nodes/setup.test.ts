import { describe, expect, it, vi } from "vitest";
import { ApiError, ManagementClient } from "../../api/client";
import {
  jsonResponse,
  LOCAL as controller,
  PEER as child,
  policyFixture,
  targetFixture,
} from "../../api/client.fixtures";
import { setupCommands, verifySetup } from "./setup";

describe("node setup command and verification boundaries", () => {
  it("interpolates only canonical quoted public IDs, never an assumed epoch or executable discovered origin", () => {
    const commands = setupCommands(controller, child);
    expect(commands.grant).toContain(`--controller-node-id '${controller}'`);
    expect(commands.grant).toContain(
      "--expected-epoch '<CURRENT_EPOCH_FROM_STATUS>'",
    );
    expect(commands.registerMain).toContain(`--node-id '${child}'`);
    expect(commands.probeMain).toContain(
      "--endpoint '<CHILD_NODE_MTLS_ORIGIN>'",
    );
    expect(commands.prepare).not.toContain("--proxy-config");
    const all = Object.values(commands).join("\n");
    expect(all).not.toMatch(
      /--password|password-stdin|ssh |curl |--insecure|https:\/\//,
    );
    expect(setupCommands(controller).registerMain).toContain(
      "'<CHILD_NODE_ID_FROM_TRUSTED_CHANNEL>'",
    );
    for (const injected of ["'$(id)'", "A".repeat(21) + "B", child + "\n"])
      expect(() => setupCommands(controller, injected)).toThrow(ApiError);
  });

  it("uses checked offline plans for a new child without rebuilding trust or initializing an existing child", () => {
    const commands = setupCommands(controller, child);
    expect(commands.prepare).toContain("vproxy manage status --data-dir");
    expect(commands.prepare).toContain("vproxy manage serve --help");
    expect(commands.prepare).not.toMatch(
      /manage init|manage setup|manage serve --data-dir/,
    );
    expect(commands.prepareChild).toContain("vproxy manage setup prepare");
    for (const flag of [
      "--authority-public",
      "--authority-sha256",
      "--admin-origin",
      "--node-origin",
    ])
      expect(commands.prepareChild).toContain(flag);
    expect(commands.signChild).toContain("vproxy manage setup sign");
    for (const flag of ["--authority", "--request", "--output"])
      expect(commands.signChild).toContain(flag);
    expect(commands.planChild).toContain("vproxy manage setup plan");
    for (const flag of [
      "--prepared",
      "--response",
      "--admin-bind",
      "--node-bind",
    ])
      expect(commands.planChild).toContain(flag);
    expect(commands.planChild).toContain("vproxy manage setup check --input");
    expect(commands.planChild).not.toContain("--proxy-config");
    expect(commands.proxyChild).toContain("vproxy manage setup proxy");
    expect(commands.proxyChild).toContain("vproxy manage setup plan");
    expect(commands.proxyChild).toContain("--proxy-config");
    expect(commands.proxyChild).toContain("vproxy manage setup check --input");
    expect(commands.proxyChild).not.toContain("--listen");
    expect(commands.serviceChild).toContain(
      "vproxy manage setup service --plan",
    );
    expect(commands.serviceChild).toContain(
      "vproxy manage setup check --input",
    );
    expect(commands.startChild).toMatch(/\bsh [^\n]*start\.sh/);
    expect(commands.startChild).not.toContain("pwsh");
    expect(commands.startChildWindows).toMatch(/\bpwsh -File [^\n]*start\.ps1/);
    expect(Object.values(commands).join("\n")).not.toMatch(
      /manage init|manage setup authority|systemctl|--password|--insecure|--acme/,
    );
  });

  const destination = targetFixture();
  const signal = new AbortController().signal;

  it.each([
    [{ state: "paused" }, "setup.inactive"],
    [{ state: "retired" }, "setup.inactive"],
    [{ rollback_detected: true }, "setup.inactive"],
    [{ origin: "https://changed.example:9443" }, "setup.changed"],
    [{ revision: "6" }, "setup.changed"],
  ] as const)("skips the policy read for %j", async (patch, messageKey) => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ ...destination, ...patch }));
    const client = new ManagementClient(fetcher, () => true);
    await expect(
      verifySetup(client, destination, controller, signal),
    ).rejects.toMatchObject({ messageKey });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("stops at a policy owned elsewhere and preserves remote errors", async () => {
    for (const reason of [
      { messageKey: "setup.ownerMismatch" },
      { code: "peer_not_authorized", status: 403 },
      { code: "node_protocol_unsupported", status: 502 },
    ]) {
      const response = reason.code
        ? jsonResponse({ error: { code: reason.code } }, reason.status)
        : jsonResponse(policyFixture(child));
      const fetcher = vi
        .fn<typeof fetch>()
        .mockResolvedValueOnce(jsonResponse(destination))
        .mockResolvedValueOnce(response);
      const client = new ManagementClient(fetcher, () => true);
      await expect(
        verifySetup(client, destination, controller, signal),
      ).rejects.toMatchObject(reason);
      expect(fetcher).toHaveBeenCalledTimes(2);
    }
  });

  it("stops the composite read on cancellation before or after policy", async () => {
    for (const step of [1, 2]) {
      const request = new AbortController();
      const fetcher = vi.fn<typeof fetch>(async (url) => {
        const policy = String(url).endsWith("/policy");
        if (step === (policy ? 2 : 1)) request.abort();
        return jsonResponse(
          policy
            ? policyFixture(child, { controller_node_id: controller })
            : destination,
        );
      });
      const client = new ManagementClient(fetcher, () => true);
      await expect(
        verifySetup(client, destination, controller, request.signal),
      ).rejects.toMatchObject({ name: "AbortError" });
      expect(fetcher).toHaveBeenCalledTimes(step);
    }
  });
});
