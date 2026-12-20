import { describe, expect, it, vi } from "vitest";
import { ManagementClient } from "./client";
import { responseClient, jsonResponse } from "./client.fixtures";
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
  it("bounds secret input without persisting it and requires an explicit clear", () => {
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
  it("uses one Session/CSRF POST, exact receipt assertions and never a target route", async () => {
    const input = webhookChange(webhookChangeFixture());
    const saved = {
      ...webhookFixture(),
      revision: "1",
      operation_id: input.operation_id,
      enabled: true,
      configured: true,
      has_bearer: true,
    };
    const fetch = vi
      .fn<typeof globalThis.fetch>()
      .mockResolvedValueOnce(jsonResponse(saved))
      .mockResolvedValueOnce(jsonResponse({ ...saved, revision: "2" }));
    const client = new ManagementClient(fetch, () => true);
    await client.configureWebhook(input, "csrf-test", signal);
    expect(fetch).toHaveBeenCalledExactlyOnceWith(
      "/api/v1/notifications/webhook",
      expect.objectContaining({
        method: "POST",
        credentials: "same-origin",
        headers: expect.objectContaining({ "X-CSRF-Token": "csrf-test" }),
      }),
    );
    expect(JSON.parse(String(fetch.mock.calls[0][1]?.body))).toEqual(input);
    await expect(
      client.configureWebhook(input, "csrf-test", signal),
    ).rejects.toThrow();
    expect(fetch).toHaveBeenCalledTimes(2);
  });
});
