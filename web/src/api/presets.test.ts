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
    expect(await client.poolPreset(NODE, POOL, signal)).toEqual(pool);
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
    const target = targetFixture({ node_id: NODE, revision: "2" });
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(nodeFixture(USER)))
      .mockResolvedValueOnce(jsonResponse(target))
      .mockResolvedValueOnce(jsonResponse(policy))
      .mockResolvedValueOnce(
        jsonResponse({ revision: "5", item: userPresetFixture() }),
      )
      .mockResolvedValueOnce(jsonResponse(capabilityFixture()));
    const client = new ManagementClient(fetcher, () => true);
    const { context, data } = await readPresetView(client, NODE, signal, () =>
      client.userPresets(NODE, USER, signal),
    );
    expect(fetcher.mock.calls.map(([url]) => url)).toEqual([
      "/api/v1/node",
      `/api/v1/targets/${NODE}`,
      `/api/v1/targets/${NODE}/proxy/policy`,
      `/api/v1/targets/${NODE}/proxy/users/${USER}/presets`,
      `/api/v1/targets/${NODE}/proxy/presets`,
    ]);

    const presets = { ...data.item, default_preset: "windows" as const };
    const change = { kind: "user_presets" as const, data: presets };
    const save = () => client.savePresets(context, change, "csrf", signal);
    const reply = {
      controller_epoch: "3",
      revision: "6",
      applied: true,
      result: { kind: "user_presets", data: presets },
    };
    fetcher.mockResolvedValueOnce(jsonResponse(reply));
    await expect(save()).resolves.toEqual({
      revision: "6",
      applied: true,
      value: presets,
    });
    const [, init] = fetcher.mock.calls.at(-1)!;
    expect(JSON.parse(String(init?.body)).request).toMatchObject({
      expected_revision: "5",
      change,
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
