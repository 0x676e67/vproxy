import { describe, expect, it } from "vitest";
import { ApiError } from "./error";
import {
  connectionHost,
  connectionPreview,
  connectionUsername,
  type ConnectionInput,
} from "./connection";
import { presetNames } from "./presets";
import {
  NODE,
  USER,
  POOL,
  capabilityFixture,
  disabledCapability,
  userPresetFixture,
  poolPresetFixture,
} from "./presets.fixtures";
const login = `vp2_${"ab".repeat(16)}`;
const policy = {
  protocols: ["http", "socks5", "masque"],
  permission: {
    user_id: USER,
    legacy_allowed: true,
    exits: [NODE],
    pools: [POOL],
  },
  user: userPresetFixture(),
  pool: null,
  capability: capabilityFixture(),
} satisfies Parameters<typeof connectionPreview>[1];
const noPresets = { user_id: USER, default_preset: null, allowed_presets: [] };
const input: ConnectionInput = {
  login,
  protocol: "http",
  operation: "http_connect",
  host: "proxy.example",
  port: "8443",
  route: { kind: "default" },
  device: null,
};
describe("managed connection configuration", () => {
  it("places a single device before an unchanged single route, with canonical finite selectors", () => {
    for (const name of presetNames)
      expect(
        connectionUsername(login, { kind: "session", value: "job_1" }, name),
      ).toBe(`${login}-device-${name}-session-job_1`);
    expect(
      connectionUsername(login, { kind: "pool", id: POOL }, "windows"),
    ).toBe(`${login}-device-windows-pool-${"02".repeat(16)}`);
    expect(connectionUsername(login, { kind: "ttl", value: "1" }, null)).toBe(
      `${login}-ttl-1`,
    );
    expect(
      connectionUsername(
        login,
        { kind: "range", value: "a".repeat(128) },
        null,
      ),
    ).toHaveLength(login.length + 7 + 128);
    for (const route of [
      { kind: "session", value: "old-device-ios" },
      { kind: "ttl", value: "0" },
      { kind: "pool", id: "127.0.0.1" },
      { kind: "default", device: "windows" },
    ])
      expect(() => connectionUsername(login, route as never, null)).toThrow(
        ApiError,
      );
    expect(() =>
      connectionUsername(login, { kind: "default" }, "native" as never),
    ).toThrow(ApiError);
  });
  it("resolves explicit/pool/user/native defaults without allowing pool suggestions to grant permission", () => {
    expect(connectionPreview(input, policy).effective_preset).toBe("linux");
    const withPool = { ...policy, pool: poolPresetFixture() };
    const pooled: ConnectionInput = {
      ...input,
      route: { kind: "pool", id: POOL },
    };
    expect(connectionPreview(pooled, withPool).effective_preset).toBe(
      "windows",
    );
    const explicit = { ...pooled, device: "linux" as const };
    expect(connectionPreview(explicit, withPool).effective_preset).toBe(
      "linux",
    );
    expect(() =>
      connectionPreview(pooled, {
        ...withPool,
        user: { ...policy.user, allowed_presets: ["linux"] },
      }),
    ).toThrow(ApiError);
    expect(
      connectionPreview(input, { ...policy, user: noPresets }).effective_preset,
    ).toBeNull();
    expect(() =>
      connectionPreview(
        { ...input, route: { kind: "exit", id: USER } },
        policy,
      ),
    ).toThrow(ApiError);
    const restricted = { ...policy.permission, legacy_allowed: false };
    expect(() =>
      connectionPreview(input, { ...policy, permission: restricted }),
    ).toThrow(ApiError);
  });
  it("ignores TCP defaults for UDP/passive BIND but rejects any explicit device there", () => {
    for (const [protocol, operation] of [
      ["masque", "masque_udp"],
      ["socks5", "socks5_udp"],
      ["socks5", "socks5_bind"],
    ] as const) {
      const selected = { ...input, protocol, operation };
      expect(connectionPreview(selected, policy).effective_preset).toBeNull();
      expect(() =>
        connectionPreview({ ...selected, device: "windows" }, policy),
      ).toThrow(ApiError);
    }
    const unavailable = { ...policy, capability: disabledCapability() };
    expect(() => connectionPreview(input, unavailable)).toThrow(ApiError);
    expect(
      connectionPreview(input, { ...unavailable, user: noPresets })
        .effective_preset,
    ).toBeNull();
  });
  it("requires a manual valid endpoint and never emits a password-bearing URI or OS promise", () => {
    expect(connectionHost("[::1]")).toBe("::1");
    expect(connectionHost("PROXY.example")).toBe("proxy.example");
    expect(() => connectionHost("bad label")).toThrow(ApiError);
    expect(() =>
      connectionPreview({ ...input, port: "443/path" }, policy),
    ).toThrow(ApiError);
    expect(Object.keys(connectionPreview(input, policy)).sort()).toEqual([
      "effective_preset",
      "host",
      "port",
      "protocol",
      "username",
    ]);
  });
});
