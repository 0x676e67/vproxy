import { describe, expect, it } from "vitest";
import { certificateDate } from "./certificates";
import { responseClient } from "./client.fixtures";

const status = {
  mode: "acme",
  environment: "staging",
  challenge: "tls-alpn-01",
  certificate: {
    not_before_unix_s: "100",
    not_after_unix_s: "200",
    available: true,
  },
  activity: "waiting",
  next_attempt_at_unix_s: "160",
  last_failure: null,
  observed_at_unix_s: "150",
};

const signal = new AbortController().signal;

describe("local browser certificate status", () => {
  it("rejects contact or certificate paths on the public status route", async () => {
    for (const data of [
      { ...status, contact: "private@example.invalid" },
      { ...status, certificate: { ...status.certificate, path: "private" } },
    ])
      await expect(
        responseClient(data).acmeStatus(signal),
      ).rejects.toMatchObject({ kind: "format" });
  });

  it("keeps exact wire seconds separate from dates the browser can display", async () => {
    const maximum = "18446744073709551615";
    const huge = {
      ...status,
      certificate: null,
      observed_at_unix_s: maximum,
      next_attempt_at_unix_s: maximum,
    };
    expect(await responseClient(huge).acmeStatus(signal)).toEqual(huge);
    expect(certificateDate(maximum)).toBeNull();
  });
});
