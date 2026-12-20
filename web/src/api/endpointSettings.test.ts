import { describe, expect, it, vi } from "vitest";
import { ManagementClient } from "./client";
import { responseClient, policyFixture } from "./client.fixtures";
import { ApiError } from "./error";
import { publicEndpointAddress, publicEndpointInput } from "./endpoints";
import { endpointSelection, selectedPublicAddress } from "./endpointSettings";
import { settingsFixture, LOCAL, PEER } from "./endpointSettings.fixtures";

const signal = new AbortController().signal;

describe("endpoint settings wire boundaries", () => {
  it("reads finite unique listener identities and exact effective projection", async () => {
    const value = settingsFixture();
    expect(await responseClient(value).endpointSettings(LOCAL, signal)).toEqual(
      value,
    );
    const [listener] = value.listeners;
    const detached = {
      id: listener.id,
      protocol: "http",
      bind: "0.0.0.0:8080",
      selection: { mode: "hidden" },
    };
    for (const corrupt of [
      { ...value, node_id: PEER },
      { ...value, proxy_running: true, listeners: [] },
      { ...value, listeners: [{ ...listener, tls_key: "private.pem" }] },
      { ...value, listeners: [{ ...listener, bind: "localhost:1080" }] },
      { ...value, listeners: [listener, listener] },
      { ...value, detached: [detached] },
      { ...value, listeners: [{ ...listener, selection: { mode: "hidden" } }] },
    ])
      await expect(
        responseClient(corrupt).endpointSettings(LOCAL, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("uses fixed routes and only enlarges settings response bounds", async () => {
    const fetcher = vi.fn<typeof fetch>();
    const client = new ManagementClient(fetcher, () => true);
    const padded = (body: unknown, bytes: number) =>
      new Response(JSON.stringify(body) + " ".repeat(bytes), {
        headers: { "Content-Type": "application/json" },
      });
    fetcher
      .mockResolvedValueOnce(padded(settingsFixture(), 40_000))
      .mockResolvedValueOnce(padded(policyFixture(LOCAL), 40_000))
      .mockResolvedValueOnce(padded(settingsFixture(), 262_144));
    expect((await client.endpointSettings(null, signal)).node_id).toBe(LOCAL);
    expect(fetcher.mock.calls[0][0]).toBe("/api/v1/proxy/endpoint-settings");
    await expect(client.policy(null, signal)).rejects.toMatchObject({
      kind: "format",
    });
    await expect(client.endpointSettings(null, signal)).rejects.toMatchObject({
      kind: "format",
    });
  });
});

describe("persistent endpoint selection", () => {
  it("keeps following startup, custom metadata and explicit hidden distinct", () => {
    const startup = "proxy.example:1080";
    const custom = endpointSelection({
      mode: "custom",
      public_address: "[::ffff:192.0.2.1]:1080",
    });
    expect(selectedPublicAddress({ mode: "inherit" }, startup)).toBe(startup);
    expect(selectedPublicAddress({ mode: "inherit" }, null)).toBeNull();
    expect(selectedPublicAddress({ mode: "hidden" }, startup)).toBeNull();
    expect(selectedPublicAddress(custom, startup)).toBe(
      "[::ffff:192.0.2.1]:1080",
    );
    for (const input of [
      { mode: "custom", public_address: "PROXY.example:1080" },
      { mode: "custom", public_address: "https://proxy.example:1080" },
    ] as const)
      expect(() => endpointSelection(input)).toThrow(ApiError);
  });
});

describe("client address metadata input", () => {
  it("uses explicit host and canonical port without inventing a client protocol", () => {
    expect(publicEndpointInput("PROXY.example", "1080")).toBe(
      "proxy.example:1080",
    );
    for (const host of ["[2001:db8::1]", "2001:0DB8:0:0::1"])
      expect(publicEndpointInput(host, "443")).toBe("[2001:db8::1]:443");
    expect(publicEndpointAddress("[2001:db8::1]:443")).toEqual({
      host: "2001:db8::1",
      port: 443,
    });
    expect(publicEndpointInput("127.0.0.1", "1")).toBe("127.0.0.1:1");
  });

  it("rejects URLs, secret-like authorities and unusable or ambiguous addresses", () => {
    for (const host of [
      "https://proxy.example",
      "user:password@proxy.example",
      "0.0.0.0",
      "[127.0.0.1]",
      "fe80::1%eth0",
    ])
      expect(() => publicEndpointInput(host, "443"), host).toThrow(ApiError);
    for (const port of ["", "0", "00080", "-1", "1.5", "1e2", "65536"])
      expect(() => publicEndpointInput("proxy.example", port), port).toThrow(
        ApiError,
      );
  });
});
