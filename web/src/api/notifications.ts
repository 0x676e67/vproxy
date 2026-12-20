import { decode, limits, type Schema } from "./contract";
import { ApiError } from "./error";

export type Delivery = Schema<"WebhookDelivery">;
export type WebhookView = Schema<"WebhookStatus">;
export type WebhookChange = Schema<"WebhookChange">;
export type WebhookRetry = Schema<"WebhookRetry">;

const invalid = (): never => {
  throw new ApiError("format");
};

/** Show the server's retry decision. Only the current delivery may be retried. */
export function webhookView(status: WebhookView, nodeId: string): WebhookView {
  const { pending, cursor, skipped_through } = status;
  if (
    status.node_id !== nodeId ||
    (status.revision === "0") !== (status.operation_id === null) ||
    BigInt(skipped_through) > BigInt(cursor) ||
    (!status.configured && (status.enabled || status.has_bearer))
  )
    return invalid();
  if (
    pending &&
    (!status.enabled ||
      pending.after_sequence !== cursor ||
      BigInt(pending.through_sequence) <= BigInt(cursor) ||
      BigInt(pending.history_trimmed_through) >
        BigInt(pending.through_sequence) ||
      (pending.automatic_retry_eligible && !status.automatic_retry) ||
      (pending.outcome === "rejected" || pending.outcome === "deferred"
        ? pending.http_status === null ||
          (pending.http_status >= 200 && pending.http_status <= 299)
        : pending.http_status !== null))
  )
    return invalid();
  return status;
}

/** The browser checks destination syntax. The server owns DNS and delivery policy. */
export function webhookChange(input: WebhookChange): WebhookChange {
  decode("WebhookChange", input);
  if (
    (input.bearer != null && input.clear_bearer) ||
    (input.clear_destination &&
      (input.enabled ||
        input.url != null ||
        input.bearer != null ||
        input.clear_bearer))
  )
    return invalid();
  if (input.url != null) {
    if (!/^https:\/\//i.test(input.url)) return invalid();
    let url: URL;
    try {
      url = new URL(input.url);
    } catch {
      return invalid();
    }
    if (
      url.protocol !== "https:" ||
      !url.hostname ||
      url.username ||
      url.password ||
      input.url
        .split("://")[1]
        ?.split(/[/?#\\]/)[0]
        .includes("@") ||
      url.hash ||
      input.url.includes("#") ||
      url.port === "0"
    )
      return invalid();
  }
  if (
    new TextEncoder().encode(JSON.stringify(input)).length >
    limits["default-json-body-bytes"]
  )
    return invalid();
  return input;
}
