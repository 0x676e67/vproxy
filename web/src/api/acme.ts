import { validAt } from "./certificates";
import type { Schema } from "./contract";
import { ApiError } from "./error";

export type AcmeStatus = Schema<"AcmeStatus">;

export function acmeStatus(status: AcmeStatus): AcmeStatus {
  if (status.mode === "acme" && status.certificate) {
    const leaf = status.certificate;
    if (
      BigInt(leaf.not_before_unix_s) >= BigInt(leaf.not_after_unix_s) ||
      leaf.available !== validAt(leaf, status.observed_at_unix_s)
    )
      throw new ApiError("format");
  }
  return status;
}
