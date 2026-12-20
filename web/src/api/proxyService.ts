import { decode, schemas, validField, type Schema } from "./contract";
import { listenerBinding, publicEndpointAddress } from "./endpoints";
import { ApiError } from "./error";
import { nextRevision, shape } from "./proxy";

export type ServiceConfiguration = Schema<"ProxyServiceConfiguration">;
export type ServiceRuntime = Schema<"ProxyServiceRuntime">;
export type ServiceStatus = Schema<"ProxyServiceStatus">;
export type ServiceChange = Schema<"ProxyServiceInput">;
/** New request fields must not enter the receipt journal automatically. */
const operationFields = [
  "expected_node_id",
  "expected_revision",
  "controller_epoch",
  "request_id",
  "enabled",
] as const;
export type ServiceOperation = Pick<
  ServiceChange,
  (typeof operationFields)[number]
>;
export type ServiceReceipt = Schema<"ProxyServiceReceipt">;
export type ServiceSubmission = Schema<"ProxyServiceSubmission">;

function checkListeners(listeners: ServiceConfiguration["listeners"]) {
  const binds = new Set<string>();
  for (const item of listeners) {
    listenerBinding(item.bind);
    if (item.public_address !== null)
      publicEndpointAddress(item.public_address);
    const bind = `${item.protocol === "masque" ? "udp" : "tcp"}:${item.bind}`;
    if (binds.has(bind)) throw new ApiError("format");
    binds.add(bind);
  }
}

export function serviceConfiguration(value: unknown): ServiceConfiguration {
  const configuration = decode("ProxyServiceConfiguration", value);
  checkListeners(configuration.listeners);
  return configuration;
}

function checkRuntime(runtime: ServiceRuntime) {
  if (runtime.state === "running" && !runtime.listeners.length)
    throw new ApiError("format");
  checkListeners(runtime.listeners);
}

/** Saved settings and live listeners may intentionally disagree. */
export function serviceStatus(
  status: ServiceStatus,
  node: string,
): ServiceStatus {
  const { saved, runtime } = status;
  if (
    status.node_id !== node ||
    (saved.configuration === null && (saved.enabled || saved.revision !== "1"))
  )
    throw new ApiError("format");
  if (saved.configuration) checkListeners(saved.configuration.listeners);
  checkRuntime(runtime);
  return status;
}

export function serviceOperation(value: unknown): ServiceOperation {
  shape(value, operationFields);
  for (const key of operationFields) {
    if (!validField(schemas.ProxyServiceInput.properties[key], value[key]))
      throw new ApiError("format");
  }
  const operation = value as ServiceOperation;
  nextRevision(operation.expected_revision);
  return { ...operation };
}

export function serviceChange(input: ServiceChange): ServiceChange {
  const change = decode("ProxyServiceInput", input);
  nextRevision(change.expected_revision);
  checkListeners(change.configuration.listeners);
  return { ...change };
}

export function serviceReceipt(
  receipt: ServiceReceipt,
  original: ServiceOperation,
): ServiceReceipt {
  if (
    receipt.node_id !== original.expected_node_id ||
    receipt.revision !== nextRevision(original.expected_revision) ||
    receipt.controller_epoch !== original.controller_epoch ||
    receipt.request_id !== original.request_id ||
    receipt.enabled !== original.enabled
  )
    throw new ApiError("format");
  return receipt;
}

export function serviceSubmission(
  submission: ServiceSubmission,
  input: ServiceChange,
): ServiceSubmission {
  serviceReceipt(submission.operation, input);
  checkRuntime(submission.runtime);
  return submission;
}
