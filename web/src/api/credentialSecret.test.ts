import { describe, expect, it, vi } from "vitest";
import { ManagementClient } from "./client";
import {
  credential,
  jsonResponse,
  LOCAL,
  PEER,
  policyFixture,
  targetFixture,
} from "./client.fixtures";

const input = {
  expected_node_id: PEER,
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
      localNodeId: PEER,
      policy: policyFixture(PEER),
    };
    const remote = {
      localNodeId: LOCAL,
      policy: policyFixture(PEER, { controller_node_id: LOCAL }),
      target: targetFixture({ revision: "3" }),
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
        `/targets/${PEER}`,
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
