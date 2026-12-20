import { describe, expect, it, vi } from "vitest";
import { ManagementClient } from "./client";
import { responseClient, jsonResponse, PEER } from "./client.fixtures";
import {
  serviceConfiguration,
  serviceChange,
  serviceOperation,
} from "./proxyService";
import {
  serviceConfig,
  serviceFixture,
  serviceInput,
} from "./proxyService.fixtures";

const signal = new AbortController().signal;

describe("Web listener control contract", () => {
  it("separates saved enabled from actual failed, stopped and old running observations", async () => {
    for (const state of ["failed", "stopped", "running"] as const) {
      const status = serviceFixture();
      status.saved = {
        revision: "5",
        enabled: true,
        configuration: serviceConfig(),
      };
      status.runtime = {
        generation: "2",
        configuration_revision: "3",
        state,
        error: state === "failed" ? "address_in_use" : null,
        listeners: state === "running" ? serviceConfig().listeners : [],
      };
      expect(
        await responseClient(status).proxyService(status.node_id, signal),
      ).toEqual(status);
    }
    const value = serviceFixture();
    for (const patch of [
      { node_id: PEER },
      { password: "forbidden" },
      { runtime: { ...value.runtime, state: "running" } },
      { runtime: { ...value.runtime, generation: "18446744073709551616" } },
    ])
      await expect(
        responseClient({ ...value, ...patch }).proxyService(
          value.node_id,
          signal,
        ),
      ).rejects.toMatchObject({ kind: "format" });
  });
  it("keeps MASQUE UDP and TCP binds separate and rejects public credentials", () => {
    const config = serviceConfig();
    const listener = config.listeners[0];
    expect(() =>
      serviceConfiguration({
        ...config,
        listeners: [listener, { ...listener, protocol: "http" }],
      }),
    ).toThrow();
    expect(
      serviceConfiguration({
        ...config,
        listeners: [listener, { ...listener, protocol: "masque" }],
      }).listeners,
    ).toHaveLength(2);
    expect(() =>
      serviceChange({
        ...serviceInput(),
        configuration: {
          ...config,
          listeners: [
            { ...listener, public_address: "https://user:pass@host:443" },
          ],
        },
      }),
    ).toThrow();
  });
  it("uses a Session/CSRF PUT and a strictly addressed GET without payload replay", async () => {
    const input = serviceInput(),
      { configuration: _, ...original } = input;
    const operation = {
      node_id: input.expected_node_id,
      revision: "2",
      controller_epoch: input.controller_epoch,
      request_id: input.request_id,
      enabled: true,
      state: "pending",
    };
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({ operation, runtime: serviceFixture().runtime }, 202),
      )
      .mockResolvedValueOnce(jsonResponse(operation));
    const client = new ManagementClient(fetcher, () => true);
    await client.setProxyService(input, "csrf", signal);
    await client.proxyServiceOperation(original, signal);
    expect(fetcher.mock.calls[0]).toMatchObject([
      "/api/v1/proxy/service",
      {
        method: "PUT",
        credentials: "same-origin",
        cache: "no-store",
        headers: { "X-CSRF-Token": "csrf" },
        body: JSON.stringify(input),
      },
    ]);
    expect(fetcher.mock.calls[1]).toMatchObject([
      `/api/v1/proxy/service/operations/2/${input.request_id}?controller_epoch=2`,
      { method: "GET" },
    ]);
    expect(fetcher.mock.calls[1][1]?.body).toBeUndefined();
    for (const patch of [
      { node_id: PEER },
      { revision: "3" },
      { controller_epoch: "3" },
      { request_id: PEER },
      { enabled: false },
    ])
      await expect(
        responseClient({ ...operation, ...patch }).proxyServiceOperation(
          original,
          signal,
        ),
      ).rejects.toMatchObject({ kind: "format" });
    expect(() => serviceOperation(input)).toThrow();
  });
});
