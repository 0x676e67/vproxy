import { describe, expect, it } from "vitest";
import { responseClient } from "./client.fixtures";
import { webhookChange } from "./notifications";
import {
  WEBHOOK_NODE,
  WEBHOOK_OPERATION,
  deliveryFixture,
  webhookChangeFixture,
  webhookFixture,
} from "./notifications.fixtures";

const signal = new AbortController().signal;

describe("node-local webhook contract", () => {
  it("keeps the destination private and reads only the selected node", async () => {
    const value = webhookFixture();
    for (const patch of [
      { node_id: "A".repeat(22) },
      { url: "secret" },
      { bearer: "secret" },
      { digest: "secret" },
    ])
      await expect(
        responseClient({ ...value, ...patch }).webhook(WEBHOOK_NODE, signal),
      ).rejects.toMatchObject({ kind: "format" });
  });
  it("binds pending delivery to its cursor and preserves the server retry decision", async () => {
    const value = {
      ...webhookFixture(),
      enabled: true,
      configured: true,
      revision: "1",
      operation_id: WEBHOOK_OPERATION,
      pending: deliveryFixture(),
    };
    for (const patch of [
      { after_sequence: "1" },
      { through_sequence: "0" },
      { http_status: 204 },
      { automatic_retry_eligible: true },
    ])
      await expect(
        responseClient({
          ...value,
          pending: { ...value.pending, ...patch },
        }).webhook(WEBHOOK_NODE, signal),
      ).rejects.toMatchObject({ kind: "format" });
    const retry = {
      ...value,
      automatic_retry: true,
      pending: {
        ...value.pending,
        outcome: "rejected",
        http_status: 503,
        automatic_retry_eligible: true,
      },
    };
    expect(await responseClient(retry).webhook(WEBHOOK_NODE, signal)).toEqual(
      retry,
    );
  });
  it("bounds secret input and requires an explicit clear", () => {
    const input = webhookChangeFixture();
    for (const url of [
      "http://hooks.example",
      "https://user:secret@hooks.example",
      "https://@hooks.example",
      "https://hooks.example/#",
      "https://hooks.example:0",
      "https://hooks.example/" + "界".repeat(683),
    ])
      expect(() => webhookChange({ ...input, url })).toThrow();
    for (const bearer of ["bad\r\nheader", "mid=dle", "", "x".repeat(1025)])
      expect(() => webhookChange({ ...input, bearer })).toThrow();
    expect(() => webhookChange({ ...input, clear_bearer: true })).toThrow();
    expect(() =>
      webhookChange({ ...input, clear_destination: true }),
    ).toThrow();
    expect(
      webhookChange({
        ...input,
        enabled: false,
        url: null,
        bearer: null,
        clear_destination: true,
      }).clear_destination,
    ).toBe(true);
  });
  it("rejects a saved configuration from a different revision", async () => {
    const input = webhookChangeFixture();
    const client = responseClient({
      ...webhookFixture(),
      revision: "2",
      operation_id: input.operation_id,
      enabled: true,
      configured: true,
      has_bearer: true,
    });
    await expect(
      client.configureWebhook(input, "csrf-test", signal),
    ).rejects.toMatchObject({ kind: "format" });
  });
});
