import type { Schema } from "./contract";
import { ApiError } from "./error";

export type CertificateRole = CertificateEntry["role"];
export type CertificateState = CertificateEntry["state"];
export type CertificateCondition =
  | CertificateState
  | "time_unknown"
  | "not_yet_valid"
  | "expired"
  | "expiring"
  | "within_validity";
export type CertificateProtocol = NonNullable<CertificateEntry["protocol"]>;
export type Certificate = Schema<"TlsLeafMetadata">;
export type CertificateEntry = Schema<"TlsIdentityEntry">;
export type CertificateStatus = Schema<"TlsIdentityStatus">;

/** The server reports validity at the observation time, inclusive at both ends. */
export function validAt(
  certificate: Pick<Certificate, "not_before_unix_s" | "not_after_unix_s">,
  observed: string | null,
): boolean | null {
  if (observed === null) return null;
  const now = BigInt(observed);
  return (
    BigInt(certificate.not_before_unix_s) <= now &&
    now <= BigInt(certificate.not_after_unix_s)
  );
}

export function certificateStatus(
  status: CertificateStatus,
): CertificateStatus {
  const observed = status.observed_at_unix_s;
  const ids = new Set<string>();
  for (const [index, entry] of status.entries.entries()) {
    const { role, id, protocol, state, source, certificate } = entry;
    if (role !== (index === 0 ? "management" : index === 1 ? "node" : "proxy"))
      throw new ApiError("format");
    if (role === "proxy") {
      const plaintext = protocol === "http" || protocol === "socks5";
      if (
        id === null ||
        protocol === null ||
        ids.has(id) ||
        plaintext !== (state === "disabled") ||
        (plaintext && source !== "manual")
      )
        throw new ApiError("format");
      ids.add(id);
    } else if (
      id !== null ||
      protocol !== null ||
      (role === "node" && source !== "manual") ||
      (role === "management" && state === "disabled")
    )
      throw new ApiError("format");
    if (
      (state === "pending" && (role !== "management" || source !== "acme")) ||
      (state === "loaded") !== (certificate !== null) ||
      (certificate === null
        ? entry.valid_now !== null
        : BigInt(certificate.not_before_unix_s) >
            BigInt(certificate.not_after_unix_s) ||
          entry.valid_now !== validAt(certificate, observed))
    )
      throw new ApiError("format");
  }
  return status;
}

/** TLS and ACME wire timestamps can exceed the browser's date range. */
export function certificateDate(value: string): Date | null {
  const date = new Date(Number(value) * 1000);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function certificateCondition(
  entry: CertificateEntry,
  observed: string | null,
): CertificateCondition {
  if (entry.state !== "loaded") return entry.state;
  if (observed === null || entry.certificate === null) return "time_unknown";
  const now = BigInt(observed);
  if (now < BigInt(entry.certificate.not_before_unix_s)) return "not_yet_valid";
  if (now > BigInt(entry.certificate.not_after_unix_s)) return "expired";
  return BigInt(entry.certificate.not_after_unix_s) - now <= 604800n
    ? "expiring"
    : "within_validity";
}
