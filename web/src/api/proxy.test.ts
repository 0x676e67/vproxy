import { describe, expect, it, vi } from "vitest";
import { ApiError, ManagementClient } from "./client";
import { responseClient, jsonResponse, policyFixture } from "./client.fixtures";
import type { ProxyUser, ProxyCredential } from "./proxy";

const USER = "A".repeat(22);
const CREDENTIAL = "Q".repeat(22);
const user: ProxyUser = {
  id: USER,
  name: "Proxy user",
  active: true,
  deleted: false,
  protocols: ["http"],
  concurrent_limit: 32,
  revision: "1",
};
const credential: ProxyCredential = {
  id: CREDENTIAL,
  user_id: USER,
  login: `vp2_${"0".repeat(32)}`,
  syntax_version: 2,
  active: true,
  revoked: false,
  verifier_revision: "1",
};
const page = { revision: "1", items: [user], next_cursor: null };
const signal = new AbortController().signal;

describe("proxy policy API boundary", () => {
  it("binds historical revisions to the selected node without rounding", async () => {
    const policy = policyFixture(USER, {
      saved_revision: "9223372036854775807",
      durable_applied_revision: "9007199254740993",
    });
    const client = responseClient(policy);
    expect(await client.policy(USER, signal)).toEqual(policy);
    await expect(client.policy(CREDENTIAL, signal)).rejects.toMatchObject({
      kind: "format",
    });
    for (const patch of [
      { saved_revision: "9223372036854775808" },
      { saved_revision: "1", durable_applied_revision: "2" },
      { controller_node_id: USER },
    ])
      await expect(
        responseClient({ ...policy, ...patch }).policy(null, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });
  it("rejects secret-bearing list projections and mismatched cursors", async () => {
    for (const patch of [
      { items: [{ ...user, secret_digest: "sensitive-fixture" }] },
      { items: [user, user] },
      { next_cursor: CREDENTIAL },
    ])
      await expect(
        responseClient({ ...page, ...patch }).users(null, {}, signal),
      ).rejects.toMatchObject({ kind: "format" });
    const items = [{ ...credential, secret: "sensitive-fixture" }];
    await expect(
      responseClient({ ...page, items }).credentials(null, {}, signal),
    ).rejects.toMatchObject({ kind: "format" });
  });
  it("binds local writes to the node, controller epoch and revision and never retries failed writes", async () => {
    const context = {
      target: null,
      localNodeId: CREDENTIAL,
      policy: policyFixture(CREDENTIAL, {
        controller_epoch: "2",
        saved_revision: "3",
      }),
    };
    const change = {
      kind: "user",
      data: { action: "set_user_active", id: USER, active: false },
    } as const;
    const data = {
      user: { ...user, active: false },
      credential: null,
      secret: null,
    };
    const saved = {
      controller_epoch: "2",
      revision: "4",
      applied: false,
      result: { kind: "identity", data },
    };
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(saved));
    const client = new ManagementClient(fetcher, () => true);
    const save = () => client.saveIdentity(context, change, "csrf", signal);
    await expect(save()).resolves.toEqual({
      revision: "4",
      applied: false,
      value: data,
    });
    expect(fetcher).toHaveBeenCalledExactlyOnceWith(
      "/api/v1/proxy/changes",
      expect.objectContaining({
        method: "POST",
        headers: expect.objectContaining({ "X-CSRF-Token": "csrf" }),
        body: JSON.stringify({
          expected_node_id: CREDENTIAL,
          expected_epoch: "2",
          expected_revision: "3",
          change,
        }),
      }),
    );
    const wrongUser = { ...data, user: { ...data.user, id: CREDENTIAL } };
    fetcher.mockResolvedValueOnce(
      jsonResponse({
        ...saved,
        result: { kind: "identity", data: wrongUser },
      }),
    );
    await expect(save()).rejects.toMatchObject({ kind: "format" });
    fetcher.mockResolvedValueOnce(jsonResponse(saved, 201));
    await expect(save()).rejects.toMatchObject({ kind: "format" });
    fetcher.mockResolvedValueOnce(
      jsonResponse({ error: { code: "policy_busy" } }, 503),
    );
    await expect(save()).rejects.toMatchObject({
      kind: "server",
      code: "policy_busy",
      status: 503,
    });
    expect(fetcher).toHaveBeenCalledTimes(4);
  });
  it("requests only a bounded cursor page and rejects a wrong credential owner", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({ ...page, items: [{ ...user, id: CREDENTIAL }] }),
      )
      .mockResolvedValueOnce(jsonResponse({ ...page, items: [credential] }));
    const client = new ManagementClient(fetcher, () => true);
    await expect(client.users(null, { limit: 51 }, signal)).rejects.toThrow(
      ApiError,
    );
    expect(fetcher).not.toHaveBeenCalled();
    await client.users(
      null,
      { after: USER, limit: 25, include_deleted: true },
      signal,
    );
    expect(fetcher.mock.calls[0]?.[0]).toBe(
      `/api/v1/proxy/users?after=${USER}&limit=25&include_deleted=true`,
    );
    await expect(
      client.credentials(null, { user_id: CREDENTIAL, limit: 25 }, signal),
    ).rejects.toMatchObject({ kind: "format" });
    expect(fetcher).toHaveBeenCalledTimes(2);
  });
});
