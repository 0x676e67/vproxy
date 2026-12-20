import {
  type Schema as JsonSchema,
  dereference,
  format,
  validate,
} from "@cfworker/json-schema";
import { reads, schemas, type components, type writes } from "./generated";
import { ApiError } from "./error";

export { schemas, enums, limits, queries, reads, writes } from "./generated";

type Models = components["schemas"];
export type Schema<Name extends keyof Models> = Models[Name];

export type ReadPath = keyof typeof reads;
export type WritePath = keyof typeof writes;
export type Query<Path extends ReadPath> = Schema<
  NonNullable<(typeof reads)[Path]["query"]>
>;
export type Body<Path extends WritePath> = Schema<
  (typeof writes)[Path]["input"]
>;
export type ReadResult<Path extends ReadPath> = Schema<
  (typeof reads)[Path]["response"]
>;
export type WriteResult<Path extends WritePath> =
  (typeof writes)[Path]["response"] extends null
    ? void
    : Schema<NonNullable<(typeof writes)[Path]["response"]>>;

const references = dereference({ $defs: schemas });
const utf8 = new TextEncoder();
// Rust's IpAddr accepts decimal IPv4 octets without leading zeroes.
format["vproxy-ipv4"] = (value) =>
  format.ipv4(value) && !/(^|\.)0\d/.test(value);
for (const schema of Object.values(references)) {
  if (typeof schema === "boolean") continue;
  if (schema.format === "ipv4") schema.format = "vproxy-ipv4";
  const bytes = schema["x-vproxy-utf8-max-bytes"];
  const maximum = schema["x-vproxy-maximum-decimal"];
  if (bytes) {
    schema.format = `vproxy-utf8-${bytes}`;
    format[schema.format] = (value) =>
      !/\p{Surrogate}/u.test(value) && utf8.encode(value).length <= bytes;
  }
  // The wire pattern supplies canonical digits. Compare magnitudes without
  // rounding a signed timestamp or an unsigned counter to a JS number.
  if (maximum) {
    const minimum = schema["x-vproxy-minimum-decimal"];
    schema.format = `vproxy-decimal-${minimum ?? 0}-${maximum}`;
    format[schema.format] = (value) => {
      const negative = value.startsWith("-");
      const digits = negative ? value.slice(1) : value;
      const limit = negative ? minimum?.slice(1) : maximum;
      return (
        limit !== undefined &&
        (digits.length < limit.length ||
          (digits.length === limit.length && digits <= limit))
      );
    };
  }
}

export function matches<Name extends keyof Models>(
  name: Name,
  value: unknown,
): value is Schema<Name> {
  return validField(schemas[name], value);
}

/** The form can check one field before the rest of the request exists. */
export function validField(schema: JsonSchema, value: unknown): boolean {
  try {
    return validate(value, schema, "2020-12", references).valid;
  } catch {
    // A browser form or storage entry can contain a non-JSON value.
    return false;
  }
}

export function decode<Name extends keyof Models>(
  name: Name,
  value: unknown,
): Schema<Name> {
  if (!matches(name, value)) throw new ApiError("format");
  return value;
}

/** Expand only declared ID and revision segments, never a user-supplied path. */
export function endpoint(
  path: ReadPath | WritePath,
  fields: Record<string, "Id" | "Revision">,
  params: Record<string, string> = {},
) {
  return path.replace(/\{(\w+)\}/g, (_, key: string) =>
    encodeURIComponent(decode(fields[key], params[key])),
  );
}

export const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** Omit absent options. Serialize allowed values in the order declared by Rust. */
export function queryString<Path extends ReadPath>(
  path: Path,
  options: Query<Path>,
): string {
  const name = reads[path].query;
  if (!name || !isRecord(options)) throw new ApiError("format");
  const values = Object.fromEntries(
    Object.entries(options).filter(([, value]) => value !== undefined),
  );
  decode(name, values);
  const query = new URLSearchParams();
  for (const key of Object.keys(schemas[name].properties)) {
    if (values[key] !== undefined) query.set(key, String(values[key]));
  }
  return query.size ? `?${query}` : "";
}
