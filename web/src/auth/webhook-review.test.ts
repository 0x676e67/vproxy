import { describe, expect, it } from "vitest";
import {
  webhookCodec,
  webhookResult,
  type WebhookNote,
} from "./webhook-review";
import {
  WEBHOOK_NODE,
  WEBHOOK_OPERATION,
  deliveryFixture,
  webhookFixture,
} from "../api/notifications.fixtures";
const note: WebhookNote = {
  administratorId: "A".repeat(22),
  nodeId: WEBHOOK_NODE,
  operationId: WEBHOOK_OPERATION,
  revision: "0",
  action: "configure",
  deliveryId: null,
  attempts: null,
};
describe("non-secret webhook review assertions", () => {
  it("rejects secrets, malformed IDs and foreign retry assertions", () => {
    for (const patch of [
      { url: "secret" },
      { bearer: "secret" },
      { operationId: "bad" },
      { action: "retry" },
    ])
      expect(webhookCodec.decode({ ...note, ...patch })).toBeNull();
  });
  it("matches the original operation, revision and delivery before reporting retry admission", () => {
    const value = {
      ...webhookFixture(),
      revision: "1",
      operation_id: WEBHOOK_OPERATION,
    };
    for (const patch of [
      { revision: "2" },
      { operation_id: WEBHOOK_NODE },
      { node_id: WEBHOOK_OPERATION },
    ])
      expect(webhookResult(note, { ...value, ...patch })).toBe("unknown");

    const delivery = deliveryFixture();
    const retry: WebhookNote = {
      ...note,
      revision: "1",
      action: "retry",
      deliveryId: delivery.id,
      attempts: delivery.attempts,
    };
    expect(webhookCodec.decode(retry)).toEqual(retry);
    expect(webhookCodec.decode({ ...retry, revision: "0" })).toBeNull();
    for (const receipt of [
      { pending: { ...delivery, outcome: "ready" as const } },
      { pending: { ...delivery, attempts: 2 } },
      { last_accepted_delivery_id: delivery.id },
    ])
      expect(webhookResult(retry, { ...value, ...receipt })).toBe("admitted");
    for (const mismatch of [
      { pending: delivery },
      { pending: { ...delivery, id: WEBHOOK_NODE, attempts: 2 } },
      { revision: "2", last_accepted_delivery_id: delivery.id },
      { discarded_delivery_id: delivery.id },
    ])
      expect(webhookResult(retry, { ...value, ...mismatch })).toBe("unknown");
  });
});
