import { ApiError, apiError } from "./error";
import {
  reads,
  writes,
  decode,
  endpoint,
  queryString,
  queries,
  type Body,
  type Query,
  type Schema,
  type ReadPath,
  type ReadResult,
  type WritePath,
  type WriteResult,
} from "./contract";
import {
  webhookView,
  type WebhookView,
  type WebhookChange,
  type WebhookRetry,
} from "./notifications";
import {
  alertEvent,
  alertEpisode,
  alertEventPage,
  alertSummary,
  unreadAlertPage,
  alertAcknowledgementBatch,
  alertAcknowledgementResult,
  type UnreadAlertOptions,
  type UnreadAlertPage,
  type AlertAcknowledgementBatch,
  type AlertEvent,
  type AlertEpisode,
  type AlertEventPage,
  type AlertEventOptions,
  type AlertSummary,
  type AlertAcknowledgementInput,
} from "./alertEvents";
import { acmeStatus, type AcmeStatus } from "./acme";
import { certificateStatus, type CertificateStatus } from "./certificates";
import {
  serviceStatus,
  serviceChange,
  serviceOperation,
  serviceReceipt,
  serviceSubmission,
  type ServiceStatus,
  type ServiceChange,
  type ServiceOperation,
  type ServiceReceipt,
  type ServiceSubmission,
} from "./proxyService";
import {
  drainRequest,
  runtimeStatus,
  type DrainRequest,
  type RuntimeStatus,
} from "./runtime";
import {
  identityResult,
  type IdentityChange,
  isRecord,
  page,
  policyStatus,
  nextRevision,
  userSearchPage,
  userSearchQuery,
  type Page,
  type Pagination,
  type PolicyStatus,
  type ProxyEdit,
  type ProxyUpdate,
  type ProxyCredential,
  type ProxyUser,
  type UserSearchOptions,
} from "./proxy";
import {
  canonicalOrigin,
  target,
  targetListQuery,
  targetPage,
  validServerIp,
  type Owner,
  type Target,
  type TargetInput,
  type TargetListQuery,
  type TargetState,
  type TargetPage,
} from "./targets";
import {
  normalizePrefix,
  resourceKinds,
  routingReference,
  routingResult,
  type RoutingMutation,
  type Resource,
  type ResourceKind,
  type RoutingPage,
} from "./routing";
import { healthSnapshot, type HealthSnapshot } from "./health";
import {
  alertPage,
  type AlertOptions,
  type AlertPage,
  type NodeAlertPage,
} from "./alerts";
import {
  userOperation,
  userOperationPage,
  type UserOperation,
  type UserOperationOptions,
  type UserOperationPage,
} from "./userOperations";
import { policyScope, type ChangeScope, type PolicyContext } from "./scope";
import {
  endpointSelection,
  endpointSettings,
  type EndpointSelection,
  type EndpointSettings,
} from "./endpointSettings";
import {
  trafficQuery,
  trafficTotals,
  trafficHistory,
  remoteTraffic,
  type TrafficScope,
  type HistoryScope,
  type TrafficOptions,
} from "./traffic";
import {
  presetCapability,
  presetResult,
  type PresetChange,
  allowsDefault,
  type PresetCapability,
} from "./presets";
export { ApiError, apiError, authenticationRequired } from "./error";

/** The browser never reads the HttpOnly session cookie or persists CSRF tokens. */
export type SessionView = Readonly<Schema<"SessionView">>;
export type NodeView = Schema<"NodeView">;

type RequestOptions = (
  (typeof reads)[ReadPath] | (typeof writes)[WritePath]
) & {
  body?: object;
  csrf?: string;
  maxBytes?: number;
};

type ResultOf<E extends ProxyEdit> = Extract<
  ProxyUpdate,
  { kind: E extends IdentityChange ? "identity" : E["kind"] }
>;

function matchesEdit<E extends ProxyEdit>(
  result: ProxyUpdate,
  edit: E,
): result is ResultOf<E> {
  const kind =
    edit.kind === "user" || edit.kind === "credential" ? "identity" : edit.kind;
  return result.kind === kind;
}

type ProxyCommand = {
  [Path in WritePath]: `/targets/{id}${Path}` extends WritePath ? Path : never;
}[WritePath];

type ReadParams = {
  [Path in ReadPath]: Record<keyof (typeof reads)[Path]["params"], string>;
};
type VersionedPath = {
  [Path in ReadPath]: "item" extends keyof ReadResult<Path>
    ? Extract<Path, `/proxy/${string}`>
    : never;
}[ReadPath];
type TrafficPath = "/proxy/traffic" | "/proxy/traffic/buckets";

const REQUEST_TIMEOUT_MS = 15_000;
const MAX_RESPONSE_BYTES = 32_768;

/** Bound bytes before decoding/concatenation; an HTML fallback is never JSON. */
async function jsonBody(
  response: Response,
  signal: AbortSignal,
  maximum = MAX_RESPONSE_BYTES,
): Promise<unknown> {
  if (!response.body) throw new ApiError("format");
  const reader = response.body.getReader();
  const cancel = () => {
    void reader.cancel().catch(() => {});
  };
  if (signal.aborted) cancel();
  else signal.addEventListener("abort", cancel, { once: true });
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  let body = "";
  try {
    while (true) {
      let chunk: ReadableStreamReadResult<Uint8Array>;
      try {
        chunk = await reader.read();
      } catch (error) {
        if (signal.aborted) throw error;
        throw new ApiError("network");
      }
      if (signal.aborted) throw new DOMException("Aborted", "AbortError");
      if (chunk.done) break;
      bytes += chunk.value.byteLength;
      if (bytes > maximum) throw new ApiError("format");
      try {
        body += decoder.decode(chunk.value, { stream: true });
      } catch {
        throw new ApiError("format");
      }
    }
    try {
      body += decoder.decode();
      return JSON.parse(body);
    } catch {
      throw new ApiError("format");
    }
  } finally {
    // Also cancels an oversized/invalid/aborted stream, without masking its error.
    signal.removeEventListener("abort", cancel);
    cancel();
    reader.releaseLock();
  }
}

/** Wait before a follow-up read. Changing page or session interrupts the wait. */
export function waitForRead(
  signal: AbortSignal,
  milliseconds: number,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const abort = () => {
      clearTimeout(timer);
      reject(new DOMException("Aborted", "AbortError"));
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", abort);
      resolve();
    }, milliseconds);
    if (signal.aborted) abort();
    else signal.addEventListener("abort", abort, { once: true });
  });
}

export class ManagementClient {
  constructor(
    private readonly fetcher: typeof fetch = (...args) => fetch(...args),
    private readonly secure: () => boolean = () =>
      globalThis.location?.protocol === "https:",
  ) {}

  async acmeStatus(signal: AbortSignal): Promise<AcmeStatus> {
    return acmeStatus(await this.get("/tls/acme", signal));
  }

  /** The selected local node is checked against the returned identity. */
  async certificateStatus(
    nodeId: string,
    signal: AbortSignal,
  ): Promise<CertificateStatus> {
    decode("Id", nodeId);
    const value = certificateStatus(await this.get("/tls/status", signal));
    if (value.node_id !== nodeId) throw new ApiError("format");
    return value;
  }

  async proxyRuntime(
    node: string,
    peer: string | null,
    signal: AbortSignal,
  ): Promise<RuntimeStatus> {
    decode("Id", node);
    if (peer !== null && peer !== node) throw new ApiError("format");
    return runtimeStatus(
      await this.get("/proxy/runtime", signal, { peer }),
      node,
    );
  }

  /** A registered target wraps the same node-bound input. Never replay a lost response. */
  private submitProxy<Path extends ProxyCommand>(
    target: Target | null,
    path: Path,
    input: Body<Path>,
    csrf: string,
    signal: AbortSignal,
    params?: Record<keyof (typeof writes)[Path]["params"], string>,
  ) {
    if (!target) return this.write(path, signal, input, csrf, params);
    if (target.node_id !== input.expected_node_id) throw new ApiError("format");
    const remote = `/targets/{id}${path}` as const;
    const body = decode<(typeof writes)[typeof remote]["input"]>(
      writes[remote].input,
      { expected_target_revision: target.revision, request: input },
    );
    return this.sendPrepared(remote, signal, body, csrf, {
      ...params,
      id: target.node_id,
    });
  }

  async drainRuntime(
    target: Target | null,
    input: DrainRequest,
    csrf: string,
    signal: AbortSignal,
  ): Promise<RuntimeStatus> {
    const checked = { ...input };
    const value = await this.submitProxy(
      target,
      "/proxy/runtime/drain",
      checked,
      csrf,
      signal,
    );
    return runtimeStatus(value, checked.expected_node_id, checked);
  }

  /** Read only the retained runtime/request pair. Never falls back to current state. */
  async runtimeDrain(
    peer: string | null,
    input: DrainRequest,
    signal: AbortSignal,
  ): Promise<RuntimeStatus> {
    const checked = drainRequest(input);
    if (peer !== null && peer !== checked.expected_node_id)
      throw new ApiError("format");
    return runtimeStatus(
      await this.get(
        "/proxy/runtime/drains/{runtime_id}/{request_id}",
        signal,
        {
          peer,
          params: {
            runtime_id: checked.runtime_id,
            request_id: checked.request_id,
          },
        },
      ),
      checked.expected_node_id,
      checked,
    );
  }

  private async get<Path extends ReadPath>(
    path: Path,
    signal: AbortSignal,
    {
      peer,
      params,
      query,
    }: {
      peer?: `/targets/{id}${Path}` extends ReadPath ? string | null : never;
      params?: ReadParams[Path];
      query?: Query<Path>;
    } = {},
  ): Promise<ReadResult<Path>> {
    const route = reads[path];
    const prefix =
      peer == null ? "" : `/targets/${encodeURIComponent(decode("Id", peer))}`;
    const url = prefix + endpoint(path, route.params, params);
    const suffix = query === undefined ? "" : queryString(path, query);
    const value = await this.request(url + suffix, signal, route);
    return decode<(typeof reads)[Path]["response"]>(route.response, value);
  }

  private write<Path extends WritePath>(
    path: Path,
    signal: AbortSignal,
    body: Body<Path>,
    csrf: string,
    params?: Record<string, string>,
  ) {
    decode(writes[path].input, body);
    return this.sendPrepared(path, signal, body, csrf, params);
  }

  /** Authentication keeps server refusals. Reviewed inputs are already checked before submission. */
  private sendPrepared<Path extends WritePath>(
    path: Path,
    signal: AbortSignal,
    body: Body<Path>,
    csrf?: string,
    params?: Record<string, string>,
  ): Promise<WriteResult<Path>>;
  private async sendPrepared(
    path: WritePath,
    signal: AbortSignal,
    body: object,
    csrf?: string,
    params?: Record<string, string>,
  ) {
    const route = writes[path];
    const value = await this.request(
      endpoint(path, route.params, params),
      signal,
      {
        ...route,
        body,
        csrf,
      },
    );
    return route.response ? decode(route.response, value) : undefined;
  }

  private async request(
    endpoint: string,
    signal: AbortSignal,
    options: RequestOptions,
  ): Promise<unknown> {
    if (!this.secure()) throw new ApiError("https");
    const bounded = new AbortController();
    const abort = () => bounded.abort();
    if (signal.aborted) abort();
    else signal.addEventListener("abort", abort, { once: true });
    const timer = setTimeout(abort, REQUEST_TIMEOUT_MS);
    // The deadline includes both response headers and the entire response body.
    let rejectAbort = () => {};
    const cancelled = new Promise<never>((_, reject) => {
      rejectAbort = () => reject(new DOMException("Aborted", "AbortError"));
      if (bounded.signal.aborted) rejectAbort();
      else
        bounded.signal.addEventListener("abort", rejectAbort, { once: true });
    });
    try {
      return await Promise.race([
        this.exchange(endpoint, bounded.signal, options),
        cancelled,
      ]);
    } catch (error) {
      if (signal.aborted) throw new DOMException("Aborted", "AbortError");
      throw apiError(error);
    } finally {
      clearTimeout(timer);
      signal.removeEventListener("abort", abort);
      bounded.signal.removeEventListener("abort", rejectAbort);
    }
  }

  private async exchange(
    endpoint: string,
    signal: AbortSignal,
    { body, csrf, method, status, maxBytes }: RequestOptions,
  ): Promise<unknown> {
    let response: Response;
    try {
      response = await this.fetcher(`/api/v1${endpoint}`, {
        method,
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
        signal,
        headers: {
          Accept: "application/json",
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
          ...(csrf ? { "X-CSRF-Token": csrf } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
    } catch (error) {
      if (signal.aborted) throw error;
      throw new ApiError("network");
    }
    if (signal.aborted) {
      if (response.body) void response.body.cancel().catch(() => {});
      throw new DOMException("Aborted", "AbortError");
    }
    if (status === 204 && response.status === 204) return;
    if (
      !/^application\/json(?:\s*;|$)/i.test(
        response.headers.get("Content-Type") ?? "",
      )
    ) {
      if (response.body) void response.body.cancel().catch(() => {});
      throw new ApiError("format");
    }
    const value = await jsonBody(response, signal, maxBytes);
    if (response.status !== status) {
      if (response.status >= 200 && response.status < 300)
        throw new ApiError("format");
      // Keep a known refusal even if the server also sent private details.
      if (!isRecord(value) || !isRecord(value.error))
        throw new ApiError("format");
      const { error } = decode("ApiError", {
        error: { code: value.error.code },
      });
      throw new ApiError("server", error.code, response.status);
    }
    return value;
  }

  session(signal: AbortSignal): Promise<SessionView> {
    return this.get("/auth/session", signal);
  }

  login(
    username: string,
    password: string,
    signal: AbortSignal,
  ): Promise<SessionView> {
    return this.sendPrepared("/auth/login", signal, { username, password });
  }

  async logout(csrf: string, signal: AbortSignal): Promise<void> {
    await this.sendPrepared("/auth/logout", signal, {}, csrf);
  }

  /** Self-service only; passwords are JSON input, never URL/target state. */
  async changePassword(
    currentPassword: string,
    newPassword: string,
    csrf: string,
    signal: AbortSignal,
  ): Promise<void> {
    await this.sendPrepared(
      "/auth/password",
      signal,
      {
        current_password: currentPassword,
        new_password: newPassword,
      },
      csrf,
    );
  }

  node(signal: AbortSignal): Promise<NodeView> {
    return this.get("/node", signal);
  }

  async webhook(nodeId: string, signal: AbortSignal): Promise<WebhookView> {
    return webhookView(
      await this.get("/notifications/webhook", signal),
      nodeId,
    );
  }
  /** The form calls webhookChange before reserving an operation for review. */
  async configureWebhook(
    input: WebhookChange,
    csrf: string,
    signal: AbortSignal,
  ): Promise<WebhookView> {
    const value = webhookView(
      await this.sendPrepared("/notifications/webhook", signal, input, csrf),
      input.expected_node_id,
    );
    if (
      value.operation_id !== input.operation_id ||
      BigInt(value.revision) !== BigInt(input.expected_revision) + 1n ||
      value.enabled !== input.enabled ||
      value.automatic_retry !== input.automatic_retry
    )
      throw new ApiError("format");
    return value;
  }
  async retryWebhook(
    input: WebhookRetry,
    csrf: string,
    signal: AbortSignal,
  ): Promise<WebhookView> {
    const value = webhookView(
      await this.write("/notifications/webhook/retry", signal, input, csrf),
      input.expected_node_id,
    );
    if (
      value.revision !== input.expected_revision ||
      value.pending?.id !== input.delivery_id ||
      value.pending.outcome !== "ready" ||
      value.pending.attempts !== input.expected_attempts
    )
      throw new ApiError("format");
    return value;
  }

  async alerts(options: AlertOptions, signal: AbortSignal): Promise<AlertPage> {
    return alertPage(
      await this.get("/alerts", signal, { query: options }),
      options,
    );
  }
  async alertEvents(
    nodeId: string,
    options: AlertEventOptions,
    signal: AbortSignal,
  ): Promise<AlertEventPage> {
    decode("Id", nodeId);
    return alertEventPage(
      await this.get("/alert-events", signal, { query: options }),
      nodeId,
      options,
    );
  }
  async alertEvent(
    nodeId: string,
    sequence: string,
    signal: AbortSignal,
  ): Promise<AlertEvent> {
    decode("Id", nodeId);
    return alertEvent(
      await this.get("/alert-events/{id}", signal, {
        params: { id: sequence },
      }),
      nodeId,
      sequence,
    );
  }
  async alertEpisode(
    nodeId: string,
    id: string,
    signal: AbortSignal,
  ): Promise<AlertEpisode> {
    decode("Id", nodeId);
    return alertEpisode(
      await this.get("/alert-episodes/{id}", signal, { params: { id } }),
      nodeId,
      id,
    );
  }
  async alertSummary(
    signal: AbortSignal,
    nodeId?: string,
  ): Promise<AlertSummary> {
    if (nodeId !== undefined) decode("Id", nodeId);
    return alertSummary(await this.get("/alert-summary", signal), nodeId);
  }
  async unreadAlerts(
    nodeId: string,
    options: UnreadAlertOptions,
    signal: AbortSignal,
  ): Promise<UnreadAlertPage> {
    decode("Id", nodeId);
    return unreadAlertPage(
      await this.get("/alert-episodes", signal, { query: options }),
      nodeId,
      options,
    );
  }
  async acknowledgeAlertBatch(
    input: AlertAcknowledgementBatch,
    csrf: string,
    signal: AbortSignal,
  ): Promise<AlertEpisode[]> {
    const checked = alertAcknowledgementBatch(input);
    return alertAcknowledgementResult(
      await this.sendPrepared(
        "/alert-episodes/acknowledge",
        signal,
        checked,
        csrf,
      ),
      checked,
    );
  }
  async acknowledgeAlertEpisode(
    id: string,
    input: AlertAcknowledgementInput,
    csrf: string,
    signal: AbortSignal,
  ): Promise<AlertEpisode> {
    decode("Revision", id);
    const checked = { ...decode("AlertHistoryAcknowledgementInput", input) };
    if (BigInt(id) > BigInt(checked.expected_transition_sequence))
      throw new ApiError("format");
    const result = alertEpisode(
      await this.sendPrepared(
        "/alert-episodes/{id}/acknowledge",
        signal,
        checked,
        csrf,
        { id },
      ),
      checked.expected_node_id,
      id,
    );
    if (
      result.latest_transition_sequence !==
        checked.expected_transition_sequence ||
      !result.is_acknowledged
    )
      throw new ApiError("format");
    return result;
  }

  async operationsAlerts(
    peer: string | null,
    options: AlertOptions,
    signal: AbortSignal,
  ): Promise<NodeAlertPage> {
    return alertPage(
      await this.get("/operations-alerts", signal, { peer, query: options }),
      options,
      peer,
    );
  }

  async setOwner(
    controller: string | null,
    epoch: string,
    csrf: string,
    signal: AbortSignal,
  ): Promise<Owner> {
    return this.write(
      "/proxy/owner",
      signal,
      { expected_epoch: epoch, controller_node_id: controller },
      csrf,
    );
  }
  async targets(
    options: TargetListQuery,
    signal: AbortSignal,
  ): Promise<TargetPage> {
    return targetPage(
      await this.get("/targets", signal, { query: targetListQuery(options) }),
      options,
    );
  }
  async target(id: string, signal: AbortSignal): Promise<Target> {
    const result = target(
      await this.get("/targets/{id}", signal, { params: { id } }),
    );
    if (result.node_id !== id) throw new ApiError("format");
    return result;
  }
  async configureTarget(
    { node_id, origin, active, server_ip }: TargetInput,
    revision: string | null,
    csrf: string,
    signal: AbortSignal,
  ): Promise<Target> {
    if (
      !canonicalOrigin(origin) ||
      (server_ip != null && !validServerIp(server_ip))
    )
      throw new ApiError("format");
    const settings =
      server_ip === undefined
        ? { origin, active }
        : { origin, active, server_ip };
    const result = target(
      revision === null
        ? await this.write("/targets", signal, { node_id, ...settings }, csrf)
        : await this.write(
            "/targets/{id}",
            signal,
            { expected_revision: revision, ...settings },
            csrf,
            { id: node_id },
          ),
    );
    if (
      result.node_id !== node_id ||
      result.origin !== origin ||
      result.state !== (active ? "active" : "paused")
    )
      throw new ApiError("format");
    return result;
  }

  async targetState(
    registered: Target,
    state: TargetState,
    csrf: string,
    signal: AbortSignal,
  ): Promise<Target> {
    const result = target(
      await this.write(
        "/targets/{id}/state",
        signal,
        { expected_revision: registered.revision, state },
        csrf,
        { id: registered.node_id },
      ),
    );
    if (result.node_id !== registered.node_id || result.state !== state)
      throw new ApiError("format");
    return result;
  }

  async proxyService(
    node: string,
    signal: AbortSignal,
  ): Promise<ServiceStatus> {
    decode("Id", node);
    return serviceStatus(await this.get("/proxy/service", signal), node);
  }
  async setProxyService(
    input: ServiceChange,
    csrf: string,
    signal: AbortSignal,
  ): Promise<ServiceSubmission> {
    const checked = serviceChange(input);
    return serviceSubmission(
      await this.sendPrepared("/proxy/service", signal, checked, csrf),
      checked,
    );
  }
  async proxyServiceOperation(
    input: ServiceOperation,
    signal: AbortSignal,
  ): Promise<ServiceReceipt> {
    const checked = serviceOperation(input);
    return serviceReceipt(
      await this.get(
        "/proxy/service/operations/{revision}/{request_id}",
        signal,
        {
          params: {
            revision: nextRevision(checked.expected_revision),
            request_id: checked.request_id,
          },
          query: { controller_epoch: checked.controller_epoch },
        },
      ),
      checked,
    );
  }
  async endpointSettings(
    peer: string | null,
    signal: AbortSignal,
  ): Promise<EndpointSettings> {
    return endpointSettings(
      await this.get("/proxy/endpoint-settings", signal, { peer }),
      peer ?? undefined,
    );
  }

  async policy(
    peer: string | null,
    signal: AbortSignal,
  ): Promise<PolicyStatus> {
    return policyStatus(
      await this.get("/proxy/policy", signal, { peer }),
      peer,
    );
  }

  private async change<E extends ProxyEdit, T>(
    { target, node, epoch, revision }: ChangeScope,
    change: E,
    csrf: string,
    signal: AbortSignal,
    project: (result: ResultOf<E>, revision: string) => T,
  ) {
    const expected = nextRevision(revision);
    const input = {
      expected_node_id: node,
      expected_epoch: epoch,
      expected_revision: revision,
      change,
    };
    const reply = await this.submitProxy(
      target,
      "/proxy/changes",
      input,
      csrf,
      signal,
    );
    if (
      reply.controller_epoch !== epoch ||
      reply.revision !== expected ||
      !matchesEdit(reply.result, change) ||
      (change.kind === "endpoint") !== (reply.applied === null)
    )
      throw new ApiError("format");
    return {
      revision: expected,
      applied: reply.applied,
      value: project(reply.result, expected),
    };
  }

  async saveIdentity(
    context: PolicyContext,
    change: IdentityChange,
    csrf: string,
    signal: AbortSignal,
  ) {
    return this.change(policyScope(context), change, csrf, signal, ({ data }) =>
      identityResult(data, change),
    );
  }

  async saveRouting(
    context: PolicyContext,
    mutation: RoutingMutation,
    csrf: string,
    signal: AbortSignal,
  ) {
    const reference = routingReference(mutation);
    return this.change(
      policyScope(context),
      { kind: "routing", data: mutation },
      csrf,
      signal,
      ({ data }, next) => routingResult(data, mutation, reference, next),
    );
  }
  async savePresets(
    context: PolicyContext,
    change: PresetChange,
    csrf: string,
    signal: AbortSignal,
  ) {
    return this.change(policyScope(context), change, csrf, signal, ({ data }) =>
      presetResult(data, change),
    );
  }
  async setEndpointSelection(
    context: PolicyContext,
    settings: EndpointSettings,
    listenerId: string,
    selection: EndpointSelection,
    csrf: string,
    signal: AbortSignal,
  ) {
    const change = {
      listener_id: listenerId,
      generation: settings.generation,
      selection: endpointSelection(selection),
    };
    return this.change(
      policyScope(context, settings.revision),
      { kind: "endpoint", data: change },
      csrf,
      signal,
      ({ data }) => {
        if (data.listener_id !== listenerId) throw new ApiError("format");
      },
    );
  }
  async setMaintenance(
    target: Target | null,
    status: RuntimeStatus,
    accepting: boolean,
    csrf: string,
    signal: AbortSignal,
  ) {
    const source = {
      target,
      node: status.node_id,
      epoch: status.ownership.epoch,
      revision: status.saved_revision,
    };
    return this.change(
      source,
      { kind: "admission", data: { accepting } },
      csrf,
      signal,
      ({ data }) => {
        if (data.accepting !== accepting) throw new ApiError("format");
      },
    );
  }

  async users(
    peer: string | null,
    options: Query<"/proxy/users">,
    signal: AbortSignal,
  ): Promise<Page<ProxyUser>> {
    return page(
      await this.get("/proxy/users", signal, { peer, query: options }),
      options,
    );
  }
  async userSearch(
    peer: string | null,
    options: UserSearchOptions,
    signal: AbortSignal,
  ): Promise<Page<ProxyUser>> {
    return userSearchPage(
      await this.get("/proxy/users/search", signal, {
        peer,
        query: userSearchQuery(options),
      }),
      options,
    );
  }
  async credentials(
    peer: string | null,
    options: Query<"/proxy/credentials">,
    signal: AbortSignal,
  ): Promise<Page<ProxyCredential>> {
    const result = page(
      await this.get("/proxy/credentials", signal, { peer, query: options }),
      options,
    );
    if (
      options.user_id &&
      result.items.some((item) => item.user_id !== options.user_id)
    )
      throw new ApiError("format");
    return result;
  }
  /** Check the exact credential version before disclosing this ephemeral secret. */
  async credentialSecret(
    context: PolicyContext,
    credential: ProxyCredential,
    csrf: string,
    signal: AbortSignal,
  ): Promise<Schema<"ProxyPassword">> {
    const { target, node, epoch } = policyScope(context);
    if (credential.revoked) throw new ApiError("format");
    const { id, user_id, verifier_revision } = credential;
    const result = await this.submitProxy(
      target,
      "/proxy/credentials/{resource}/secret",
      {
        expected_node_id: node,
        controller_epoch: epoch,
        verifier_revision,
        user_id,
      },
      csrf,
      signal,
      { resource: id },
    );
    if (
      result.credential_id !== id ||
      result.user_id !== user_id ||
      result.verifier_revision !== verifier_revision
    )
      throw new ApiError("format");
    return result;
  }

  async userOperations(
    options: UserOperationOptions,
    signal: AbortSignal,
  ): Promise<UserOperationPage> {
    return userOperationPage(
      await this.get("/proxy/user-operations", signal, { query: options }),
      options,
    );
  }
  async userOperation(id: string, signal: AbortSignal): Promise<UserOperation> {
    return userOperation(
      await this.get("/proxy/user-operations/{id}", signal, { params: { id } }),
      id,
    );
  }
  private async versioned<Path extends VersionedPath>(
    path: Path,
    peer: string | null,
    resource: string,
    signal: AbortSignal,
  ) {
    const view = await this.get(path, signal, { peer, params: { resource } });
    const { item } = view;
    if ("id" in item) {
      if (item.id !== resource || BigInt(item.revision) > BigInt(view.revision))
        throw new ApiError("format");
    } else if ("pool_id" in item) {
      if (item.pool_id !== resource) throw new ApiError("format");
    } else if (
      item.user_id !== resource ||
      ("allowed_presets" in item && !allowsDefault(item))
    )
      throw new ApiError("format");
    return view;
  }
  routingAddress(peer: string | null, id: string, signal: AbortSignal) {
    return this.versioned("/proxy/addresses/{resource}", peer, id, signal);
  }
  async routingCatalog(
    peer: string | null,
    kind: ResourceKind,
    options: Pagination,
    signal: AbortSignal,
  ): Promise<RoutingPage<Resource>> {
    if (!resourceKinds.includes(kind)) throw new ApiError("format");
    const listing = await this.get(`/proxy/${kind}`, signal, {
      peer,
      query: options,
    });
    const result = page<Resource>(listing, options);
    return {
      ...result,
      items: result.items.map((item) =>
        "cidr" in item ? normalizePrefix(item) : item,
      ),
    };
  }
  async health(
    peer: string | null,
    options: Pagination,
    signal: AbortSignal,
  ): Promise<HealthSnapshot> {
    const result = healthSnapshot(
      await this.get("/proxy/health", signal, { peer, query: options }),
    );
    if (
      result.entries.length >
        (options.limit ?? queries["/proxy/health"].limit.default) ||
      (options.after !== undefined &&
        result.entries.some((item) => item.address_id <= options.after!))
    )
      throw new ApiError("format");
    return result;
  }
  private async readTraffic<Path extends TrafficPath>(
    path: Path,
    peer: string | null,
    scope: ReadResult<Path>["scope"],
    options: Omit<Query<Path>, "scope" | "id">,
    signal: AbortSignal,
  ) {
    const query = trafficQuery(scope, options);
    if (peer === null) {
      return { source: null, data: await this.get(path, signal, { query }) };
    }
    const view = await this.get(`/targets/{id}${path}`, signal, {
      params: { id: peer },
      query,
    });
    return remoteTraffic(view, peer, scope);
  }
  async traffic(
    peer: string | null,
    scope: TrafficScope,
    options: Pick<TrafficOptions, "protocol">,
    signal: AbortSignal,
  ) {
    const view = await this.readTraffic(
      "/proxy/traffic",
      peer,
      scope,
      options,
      signal,
    );
    if (view.data !== null) trafficTotals(view.data, scope, options.protocol);
    return view;
  }
  async trafficBuckets(
    peer: string | null,
    scope: HistoryScope,
    options: TrafficOptions,
    signal: AbortSignal,
  ) {
    const view = await this.readTraffic(
      "/proxy/traffic/buckets",
      peer,
      scope,
      options,
      signal,
    );
    if (view.data !== null) trafficHistory(view.data, scope, options);
    return view;
  }
  async poolMembers(
    peer: string | null,
    id: string,
    options: Pagination,
    signal: AbortSignal,
  ): Promise<RoutingPage<string>> {
    return page(
      await this.get("/proxy/pools/{resource}/members", signal, {
        peer,
        params: { resource: id },
        query: options,
      }),
      options,
    );
  }
  routePermission(peer: string | null, id: string, signal: AbortSignal) {
    return this.versioned("/proxy/users/{resource}/routing", peer, id, signal);
  }
  async presets(
    peer: string | null,
    signal: AbortSignal,
  ): Promise<PresetCapability> {
    return presetCapability(
      await this.get("/proxy/presets", signal, { peer }),
      peer ?? undefined,
    );
  }
  userPresets(peer: string | null, id: string, signal: AbortSignal) {
    return this.versioned("/proxy/users/{resource}/presets", peer, id, signal);
  }
  poolPreset(peer: string | null, id: string, signal: AbortSignal) {
    return this.versioned("/proxy/pools/{resource}/presets", peer, id, signal);
  }
}
