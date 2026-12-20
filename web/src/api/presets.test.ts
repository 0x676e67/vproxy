import { describe, expect, it, vi } from "vitest";
import { ManagementClient } from "./client";
import {
  responseClient,
  policyFixture,
  nodeFixture,
  targetFixture,
  jsonResponse,
} from "./client.fixtures";
import { readPresetView } from "./presets";
import {
  NODE,
  USER,
  POOL,
  capabilityFixture,
  disabledCapability,
  userPresetFixture,
  poolPresetFixture,
} from "./presets.fixtures";
const signal = new AbortController().signal;

describe("finite managed preset API", () => {
  it("uses the selected node’s reported capabilities", async () => {
    const disabled = disabledCapability();
    expect(await responseClient(disabled).presets(NODE, signal)).toEqual(
      disabled,
    );
    await expect(
      responseClient(capabilityFixture()).presets(USER, signal),
    ).rejects.toMatchObject({ kind: "format" });
  });

  it("binds preset grants to the requested user or pool", async () => {
    const pool = { revision: "5", item: poolPresetFixture() };
    const client = responseClient(pool);
    await expect(client.poolPreset(NODE, POOL, signal)).resolves.toEqual(pool);
    await expect(client.poolPreset(NODE, USER, signal)).rejects.toMatchObject({
      kind: "format",
    });
    for (const patch of [
      { user_id: POOL },
      { default_preset: "ios" },
      { secret: "private" },
    ]) {
      const body = {
        revision: "5",
        item: { ...userPresetFixture(), ...patch },
      };
      await expect(
        responseClient(body).userPresets(NODE, USER, signal),
      ).rejects.toMatchObject({ kind: "format" });
    }
  });
  it("reads the delegated user and binds its direct preset save to the same authority and grants", async () => {
    const policy = policyFixture(NODE, {
      controller_node_id: USER,
      controller_epoch: "3",
      saved_revision: "5",
    });
    const fetcher = vi.fn<typeof fetch>();
    for (const view of [
      nodeFixture(USER),
      targetFixture({ node_id: NODE, revision: "2" }),
      policy,
      { revision: "5", item: userPresetFixture() },
      capabilityFixture(),
    ])
      fetcher.mockResolvedValueOnce(jsonResponse(view));
    const client = new ManagementClient(fetcher, () => true);
    const { context, data } = await readPresetView(client, NODE, signal, () =>
      client.userPresets(NODE, USER, signal),
    );
    const target = `/api/v1/targets/${NODE}`;
    expect(fetcher.mock.calls.map(([url]) => url)).toEqual([
      "/api/v1/node",
      target,
      `${target}/proxy/policy`,
      `${target}/proxy/users/${USER}/presets`,
      `${target}/proxy/presets`,
    ]);

    const presets = { ...data.item, default_preset: "windows" as const };
    const change = { kind: "user_presets" as const, data: presets };
    const save = () => client.savePresets(context, change, "csrf", signal);
    const reply = {
      controller_epoch: "3",
      revision: "6",
      applied: true,
      result: change,
    };
    fetcher.mockResolvedValueOnce(jsonResponse(reply));
    await expect(save()).resolves.toEqual({
      revision: "6",
      applied: true,
      value: presets,
    });
    const [path, init] = fetcher.mock.calls.at(-1)!;
    expect(path).toBe(`${target}/proxy/changes`);
    expect(JSON.parse(String(init?.body))).toEqual({
      expected_target_revision: "2",
      request: {
        expected_node_id: NODE,
        expected_epoch: "3",
        expected_revision: "5",
        change,
      },
    });
    for (const mismatch of [
      { ...presets, user_id: POOL },
      { ...presets, allowed_presets: ["windows"] },
      { ...presets, default_preset: null },
    ]) {
      fetcher.mockResolvedValueOnce(
        jsonResponse({ ...reply, result: { ...reply.result, data: mismatch } }),
      );
      await expect(save()).rejects.toMatchObject({ kind: "format" });
    }
  });
});
