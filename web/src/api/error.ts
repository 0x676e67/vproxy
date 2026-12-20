export class ApiError extends Error {
  constructor(
    readonly kind: "https" | "network" | "format" | "server",
    readonly code?: string,
    readonly status?: number,
  ) {
    super("Management request failed");
    this.name = "ApiError";
  }
}

export const authenticationRequired = (error: unknown): boolean =>
  error instanceof ApiError &&
  (error.status === 401 || error.status === 403) &&
  error.code === "authentication_required";

/** Never include transport messages, response bodies or one-time secrets. */
export const apiError = (error: unknown): ApiError =>
  error instanceof ApiError ? error : new ApiError("network");

/** A lost response cannot tell us whether the server committed a write.
 * The controller distinguishes failures before dispatch from a lost reply. */
export function changeUnknown(error: unknown): boolean {
  if (error instanceof DOMException) return error.name === "AbortError";
  if (!(error instanceof ApiError)) return false;
  return (
    error.kind === "network" ||
    error.kind === "format" ||
    error.code === "node_change_unknown" ||
    error.code === "request_timeout" ||
    error.code === "policy_publication_failed" ||
    error.code === "policy_unavailable" ||
    error.status === 500
  );
}
