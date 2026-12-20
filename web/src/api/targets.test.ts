import { describe, expect, it, vi } from "vitest";
import { ApiError, ManagementClient } from "./client";
import {
  responseClient,
  policyFixture,
  targetFixture,
  jsonResponse,
  sessionFixture,
} from "./client.fixtures";
import { nextRevision } from "./proxy";

import { canonicalOrigin } from "./targets";
import { SessionController } from "../auth/session";

const NODE = "A".repeat(22);

describe("registered target filters", () => {
  it("encodes literal global filters with the same page and retirement options", async () => {
    const fetcher = vi.fn<typeof fetch>(async () =>
      jsonResponse({
        items: [],
        next_cursor: null,
        controller_available: false,
      }),
    );
    const client = new ManagementClient(fetcher, () => true);
    await client.targets(
      {
        after: NODE,
        limit: 1,
        include_retired: true,
        q: "  \uFEFFWest %_ 节点  ",
      },
      signal,
    );
    const url = new URL(
      String(fetcher.mock.calls[0]?.[0]),
      "https://manager.example",
    );
    expect(url.pathname).toBe("/api/v1/targets");
    expect(Object.fromEntries(url.searchParams)).toEqual({
      after: NODE,
      limit: "1",
      include_retired: "true",
      q: "\uFEFFWest %_ 节点",
    });
    await client.targets({ q: "  " }, signal);
    expect(fetcher.mock.calls[1][0]).toBe("/api/v1/targets");
  });
  it("rejects oversized and control-bearing filters before dispatch", async () => {
    const fetcher = vi.fn();
    const client = new ManagementClient(fetcher, () => true);
    for (const q of ["界".repeat(86), "x\u0085y", "x\0y"]) {
      await expect(client.targets({ q }, signal)).rejects.toBeInstanceOf(
        ApiError,
      );
    }
    expect(fetcher).not.toHaveBeenCalled();
  });
});
const USER = "AQEBAQEBAQEBAQEBAQEBAQ";
const CREDENTIAL = "AgICAgICAgICAgICAgICAg";
const SECRET = "A".repeat(43);
const signal = new AbortController().signal;
const target = targetFixture({
  node_id: NODE,
  revision: "3",
  observed: { epoch: "2", policy_revision: "9007199254740993" },
});
const scope = {
  localNodeId: USER,
  target,
  policy: policyFixture(NODE, {
    controller_node_id: USER,
    controller_epoch: "2",
    saved_revision: "9007199254740993",
    user_count: 1,
  }),
};
const firstReply = (secret: string | null = SECRET) => ({
  controller_epoch: "2",
  revision: "9007199254740994",
  applied: true,
  result: {
    kind: "identity",
    data: {
      user: {
        id: USER,
        name: "User",
        active: true,
        deleted: false,
        protocols: ["http"],
        concurrent_limit: 1,
        revision: "1",
      },
      credential: {
        id: CREDENTIAL,
        user_id: USER,
        login: `vp2_${"02".repeat(16)}`,
        syntax_version: 2,
        active: true,
        revoked: false,
        verifier_revision: "1",
      },
      secret,
    },
  },
});
const issueCredential = {
  kind: "credential",
  data: { action: "create_credential", user_id: USER },
} as const;

describe("registered node control boundary", () => {
  it("binds metadata to the requested target and rejects invalid mapped addresses", async () => {
    for (const server_ip of ["2001:0DB8:0:0:0:0:0:8", "::ffff:192.0.2.8"]) {
      const result = await responseClient({ ...target, server_ip }).target(
        NODE,
        signal,
      );
      expect(result.server_ip).toBe(server_ip);
    }
    for (const patch of [
      { node_id: USER },
      { origin: "https://user@node.example" },
      { server_ip: "::ffff:0.0.0.0" },
      { server_ip: "::ffff:255.255.255.255" },
      { server_ip: "::ffff:efff:ffff" },
      { public_egress: "192.0.2.8" },
    ])
      await expect(
        responseClient({ ...target, ...patch }).target(NODE, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });
  it("preserves omitted metadata, explicitly clears null and keeps server IP separate from the TLS origin", async () => {
    const fetcher = vi.fn<typeof fetch>();
    const client = new ManagementClient(fetcher, () => true);
    const { origin } = target;
    const input = { node_id: NODE, origin, active: true };
    for (const serverIp of [undefined, null, "192.0.2.8", "2001:db8::8"]) {
      fetcher.mockResolvedValueOnce(
        jsonResponse({
          ...target,
          ...(serverIp === undefined ? {} : { server_ip: serverIp }),
        }),
      );
      const result = await client.configureTarget(
        { ...input, server_ip: serverIp },
        "3",
        "csrf",
        signal,
      );
      expect(result.origin).toBe(origin);
      expect(result.server_ip).toBe(serverIp ?? null);
      const call = fetcher.mock.calls.at(-1);
      expect(call?.[0]).toBe(`/api/v1/targets/${NODE}`);
      expect(call?.[1]).toMatchObject({
        method: "PUT",
        headers: { "X-CSRF-Token": "csrf" },
        body: JSON.stringify({
          expected_revision: "3",
          origin,
          active: true,
          ...(serverIp === undefined ? {} : { server_ip: serverIp }),
        }),
      });
    }
    fetcher.mockResolvedValueOnce(
      jsonResponse({ ...target, server_ip: "192.0.2.8" }, 201),
    );
    await client.configureTarget(
      { ...input, server_ip: "192.0.2.8" },
      null,
      "csrf",
      signal,
    );
    expect(fetcher.mock.calls.at(-1)?.[0]).toBe("/api/v1/targets");
    expect(fetcher.mock.calls.at(-1)?.[1]).toMatchObject({
      method: "POST",
      body: JSON.stringify({
        node_id: NODE,
        origin,
        active: true,
        server_ip: "192.0.2.8",
      }),
    });
    const sent = fetcher.mock.calls.length;
    await expect(
      client.configureTarget(input, "0", "csrf", signal),
    ).rejects.toMatchObject({ kind: "format" });
    for (const ip of [
      "example.com",
      "192.0.2.8:443",
      "[::1]",
      "::1/128",
      "0.0.0.0",
      "224.0.0.1",
      "255.255.255.255",
      "::",
      "ff02::1",
      "::ffff:239.255.255.255",
    ])
      await expect(
        client.configureTarget(
          { ...input, server_ip: ip },
          "3",
          "csrf",
          signal,
        ),
      ).rejects.toThrow(ApiError);
    expect(fetcher).toHaveBeenCalledTimes(sent);
  });
  it("retires and reactivates a target through the same state CAS without resetting rollback evidence", async () => {
    const registered = { ...target, rollback_detected: true };
    const fetcher = vi.fn<typeof fetch>();
    const client = new ManagementClient(fetcher, () => true);
    let current = registered;
    for (const [state, revision] of [
      ["retired", "4"],
      ["active", "5"],
    ] as const) {
      fetcher.mockResolvedValueOnce(
        jsonResponse({ ...current, state, revision }),
      );
      const result = await client.targetState(current, state, "csrf", signal);
      const call = fetcher.mock.calls.at(-1);
      expect(call?.[0]).toBe(`/api/v1/targets/${NODE}/state`);
      expect(call?.[1]).toMatchObject({
        method: "POST",
        body: JSON.stringify({ expected_revision: current.revision, state }),
      });
      expect(result).toMatchObject({
        node_id: NODE,
        observed: registered.observed,
        rollback_detected: true,
        state,
      });
      current = result;
    }
  });
  it("keeps exact revision arithmetic and rejects non-origin URLs", () => {
    expect(() => nextRevision("9223372036854775807")).toThrow(ApiError);
    for (const value of [
      "http://node.example",
      "https://node.example/",
      "https://node.example/path",
      "https://user@node.example",
      "https://node.example:0",
      "https://node.example?x=1",
    ])
      expect(canonicalOrigin(value)).toBe(false);
    expect(canonicalOrigin("https://[::1]:9443")).toBe(true);
  });

  it("binds target pages to the requested size and exclusive cursor", async () => {
    const page = {
      items: [target, targetFixture()],
      next_cursor: null,
      controller_available: true,
    };
    for (const options of [{ limit: 1 }, { after: NODE }])
      await expect(
        responseClient(page).targets(options, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("sends one CSRF-bound change with the observed revisions and returns only its own result", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(firstReply()));
    const client = new ManagementClient(fetcher, () => true);
    const result = await client.saveIdentity(
      scope,
      issueCredential,
      "csrf",
      signal,
    );
    expect(fetcher).toHaveBeenCalledTimes(1);
    const [url, init] = fetcher.mock.calls[0];
    expect(url).toBe(`/api/v1/targets/${NODE}/proxy/changes`);
    expect(init).toMatchObject({
      method: "POST",
      headers: { "X-CSRF-Token": "csrf" },
    });
    expect(JSON.parse(String(init?.body))).toEqual({
      expected_target_revision: "3",
      request: {
        expected_node_id: NODE,
        expected_epoch: "2",
        expected_revision: "9007199254740993",
        change: issueCredential,
      },
    });
    expect(result.revision).toBe("9007199254740994");
    expect(result.value.secret).toBe(SECRET);
    expect(result.applied).toBe(true);
  });
  it("never retries a missing reply or accepts credentials for a different change", async () => {
    const differentOwner = firstReply();
    differentOwner.result.data.credential.user_id = NODE;
    const wrong = firstReply();
    wrong.result.data.user.id = NODE;
    wrong.result.data.credential.user_id = NODE;
    const replies = [
      { ...firstReply(), revision: "2" },
      { ...firstReply(), controller_epoch: "3" },
      firstReply("not canonical"),
      firstReply(null),
      differentOwner,
      wrong,
    ];
    const fetcher = vi
      .fn<typeof fetch>()
      .mockRejectedValueOnce(new TypeError("offline"));
    const client = new ManagementClient(fetcher, () => true);
    const issue = () =>
      client.saveIdentity(scope, issueCredential, "csrf", signal);
    await expect(issue()).rejects.toMatchObject({ kind: "network" });
    for (const reply of replies) {
      fetcher.mockResolvedValueOnce(jsonResponse(reply));
      await expect(issue()).rejects.toMatchObject({ kind: "format" });
    }
    expect(fetcher).toHaveBeenCalledTimes(1 + replies.length);
    const revoke = {
      kind: "credential",
      data: { action: "revoke_credential", id: CREDENTIAL },
    } as const;
    await expect(
      responseClient(firstReply()).saveIdentity(scope, revoke, "csrf", signal),
    ).rejects.toMatchObject({ kind: "format" });
  });
  it("does not deliver a late remote secret across session generations", async () => {
    const { promise: pending, resolve } = Promise.withResolvers<Response>();
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(sessionFixture("old")))
      .mockReturnValueOnce(pending)
      .mockResolvedValueOnce(jsonResponse(sessionFixture("new")));
    const controller = new SessionController(
      new ManagementClient(fetcher, () => true),
    );
    await controller.check();
    const session = controller.snapshot().session!;
    const issued = controller
      .resource(session, (client, csrf, signal) =>
        client.saveIdentity(scope, issueCredential, csrf, signal),
      )
      .catch((error) => error);
    const request = fetcher.mock.calls[1][1]!;
    expect(request.headers).toMatchObject({
      "X-CSRF-Token": session.csrf_token,
    });
    await controller.login("new", "fixture password");
    expect(request.signal?.aborted).toBe(true);
    resolve(jsonResponse(firstReply()));
    expect(await issued).toMatchObject({ name: "AbortError" });
    expect(JSON.stringify(controller.snapshot())).not.toContain(SECRET);
    expect(controller.snapshot().session?.administrator.username).toBe("new");
  });
});
