import { describe, expect, it, vi } from "vitest";
import { ManagementClient } from "./client";
import { jsonResponse, policyFixture, targetFixture } from "./client.fixtures";
import type { ProxyCredential } from "./proxy";

const credential: ProxyCredential = {
  id: "A".repeat(22),
  user_id: "B".repeat(21) + "A",
  login: "vp2_" + "0".repeat(32),
  syntax_version: 2,
  active: true,
  revoked: false,
  verifier_revision: "1",
};
const input = {
  expected_node_id: "C".repeat(21) + "A",
  controller_epoch: "1",
  verifier_revision: "1",
  user_id: credential.user_id,
};
const output = {
  credential_id: credential.id,
  user_id: credential.user_id,
  verifier_revision: "1",
  secret: "D".repeat(42) + "A",
};

describe("current credential secret", () => {
  it("binds each disclosure to the inspected node, user and credential without fallback", async () => {
    const local = {
      target: null,
      localNodeId: input.expected_node_id,
      policy: policyFixture(input.expected_node_id),
    };
    const remote = {
      localNodeId: credential.user_id,
      policy: policyFixture(input.expected_node_id, {
        controller_node_id: credential.user_id,
      }),
      target: targetFixture({ node_id: input.expected_node_id, revision: "3" }),
    };
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse(output));
    const client = new ManagementClient(fetcher, () => true);
    const signal = new AbortController().signal;
    const read = (
      context: typeof local | typeof remote,
      selected = credential,
    ) => client.credentialSecret(context, selected, "csrf", signal);
    for (const [context, prefix, body] of [
      [local, "", input],
      [
        remote,
        `/targets/${input.expected_node_id}`,
        { expected_target_revision: "3", request: input },
      ],
    ] as const) {
      await expect(read(context)).resolves.toEqual(output);
      const [path, init] = fetcher.mock.calls.at(-1)!;
      expect(path).toBe(
        `/api/v1${prefix}/proxy/credentials/${credential.id}/secret`,
      );
      expect(init).toMatchObject({
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        headers: { "X-CSRF-Token": "csrf" },
      });
      expect(JSON.parse(String(init?.body))).toEqual(body);
    }
    await expect(
      read(local, { ...credential, revoked: true }),
    ).rejects.toThrow();
    await expect(
      read({ ...remote, localNodeId: credential.id }),
    ).rejects.toMatchObject({ code: "node_control_denied" });
    expect(fetcher).toHaveBeenCalledTimes(2);
    fetcher.mockResolvedValueOnce(
      jsonResponse({ error: { code: "credential_secret_changed" } }, 409),
    );
    await expect(read(remote)).rejects.toMatchObject({
      code: "credential_secret_changed",
      status: 409,
    });
    expect(fetcher).toHaveBeenCalledTimes(3);

    for (const patch of [
      { credential_id: input.expected_node_id },
      { user_id: input.expected_node_id },
      { verifier_revision: "2" },
      { secret: "wrong" },
      { extra: "forbidden" },
    ]) {
      fetcher.mockResolvedValueOnce(jsonResponse({ ...output, ...patch }));
      await expect(read(remote)).rejects.toMatchObject({ kind: "format" });
    }
  });
});
