import { connectEndpoint, type ConnectionExport } from "./endpoints";

export interface DiagnosticProfile {
  format_version: 1;
  protocol: "http" | "https" | "socks5";
  host: string;
  port: number;
  username: string;
  operation: "connect";
}
/** Build only public connection metadata. Unsupported operations produce no
 * profile, while malformed or secret-bearing inputs are rejected explicitly. */
export function diagnosticProfile(
  input: ConnectionExport,
): Readonly<DiagnosticProfile> | null {
  const endpoint = connectEndpoint(input);
  if (!endpoint) return null;
  return Object.freeze({
    format_version: 1,
    protocol: endpoint.protocol,
    host: endpoint.host,
    port: input.port,
    username: input.username,
    operation: "connect",
  });
}
