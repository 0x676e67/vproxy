import { describe, expect, it } from "vitest";
import { responseClient, LOCAL, PEER } from "./client.fixtures";
import { serviceConfiguration, serviceChange } from "./proxyService";
import { serviceFixture, serviceInput } from "./proxyService.fixtures";

const signal = new AbortController().signal;

describe("Web listener control contract", () => {
  it("rejects a foreign node, malformed status or listening without a listener", async () => {
    const status = serviceFixture();
    for (const patch of [
      { node_id: PEER },
      { password: "forbidden" },
      { runtime: { ...status.runtime, state: "running" } },
      { runtime: { ...status.runtime, generation: "18446744073709551616" } },
    ])
      await expect(
        responseClient({ ...status, ...patch }).proxyService(LOCAL, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("keeps MASQUE UDP and TCP binds separate and rejects public credentials", () => {
    const input = serviceInput();
    const config = input.configuration;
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
    listener.public_address = "https://user:pass@host:443";
    expect(() => serviceChange(input)).toThrow();
  });

  it("requires every field identifying the original operation to match", async () => {
    const { configuration: _, ...original } = serviceInput();
    const operation = {
      node_id: LOCAL,
      revision: "2",
      controller_epoch: original.controller_epoch,
      request_id: original.request_id,
      enabled: true,
      state: "pending",
    };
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
  });
});
