import { describe, expect, it } from "vitest";
import { responseClient } from "./client.fixtures";
import { certificateCondition, certificateDate } from "./certificates";

const id = "A".repeat(22);
const leaf = {
  sha256: "a".repeat(64),
  not_before_unix_s: "-10",
  not_after_unix_s: "1000000",
};
const base = {
  node_id: id,
  observed_at_unix_s: "0",
  entries: [
    {
      role: "management",
      source: "manual",
      id: null,
      protocol: null,
      state: "loaded",
      certificate: leaf,
      valid_now: true,
    },
    {
      role: "node",
      source: "manual",
      id: null,
      protocol: null,
      state: "disabled",
      certificate: null,
      valid_now: null,
    },
  ],
};

const signal = new AbortController().signal;

describe("actual local loaded TLS status", () => {
  it("renders pre-epoch, unknown, expiring and out-of-range certificate dates", async () => {
    expect(certificateDate("8640000000000")?.getTime()).toBe(8640000000000000);
    expect(certificateDate("8640000000001")).toBeNull();
    expect(certificateDate("-1")?.getTime()).toBe(-1000);
    const [entry] = (await responseClient(base).certificateStatus(id, signal))
      .entries;
    expect(certificateCondition(entry, null)).toBe("time_unknown");
    for (const [now, condition] of [
      ["-11", "not_yet_valid"],
      ["0", "within_validity"],
      ["395200", "expiring"],
      ["1000001", "expired"],
    ])
      expect(certificateCondition(entry, now)).toBe(condition);
  });
  it("rejects private metadata, swapped identities and plaintext TLS claims", async () => {
    const [management, node] = base.entries;
    const proxy = {
      ...management,
      role: "proxy",
      source: "acme",
      id: "B".repeat(21) + "A",
      protocol: "https",
    };
    const withProxy = { ...base, entries: [management, node, proxy] };
    expect(
      await responseClient(withProxy).certificateStatus(id, signal),
    ).toEqual(withProxy);
    for (const value of [
      { ...base, node_id: proxy.id },
      { ...base, private_path: "x" },
      {
        ...base,
        observed_at_unix_s: "-9223372036854775809",
        entries: [{ ...management, valid_now: false }, node],
      },
      { ...base, entries: [node, management] },
      { ...base, entries: [management, { ...node, source: "acme" }] },
      { ...base, entries: [management, node, { ...proxy, protocol: "http" }] },
    ])
      await expect(
        responseClient(value).certificateStatus(id, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });
});
