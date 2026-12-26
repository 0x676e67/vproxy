import {
  ProForm,
  ProFormSelect,
  ProFormText,
} from "@ant-design/pro-components";
import { CopyOutlined } from "@ant-design/icons";
import {
  Alert,
  Button,
  Collapse,
  Descriptions,
  Flex,
  Form,
  Input,
  Modal,
  Space,
  Tag,
  Typography,
} from "antd";
import {
  useEffect,
  useEffectEvent,
  useId,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { Link } from "@umijs/max";
import { ApiError, apiError, type ManagementClient } from "../../api/client";
import {
  connectionGrant,
  connectionOperations,
  connectionPreview,
  supportsPreset,
  type ConnectionInput,
  type ConnectionOperation,
  type ConnectionRoute,
} from "../../api/connection";
import { errorMessage, policyState } from "../../api/messages";
import { clientExamples } from "../../api/clientExamples";
import { diagnosticProfile } from "../../api/diagnosticProfile";
import {
  connectionUrl,
  endpointChoices,
  endpointProtocols,
  type ConnectionExport,
  type EndpointChoice,
  type EndpointProtocol,
} from "../../api/endpoints";
import { readPresetView, type Preset } from "../../api/presets";
import {
  validCredentialSecret,
  type ProxyCredential,
  type ProxyUser,
} from "../../api/proxy";
import { useManagement } from "../../auth/context";
import type { SessionWork } from "../../auth/session";
import { useMessages } from "../../hooks/useMessages";
import { CapabilityView } from "../Presets/Capability";
import ClientExamples from "./ClientExamples";
import DiagnosticProfile, { DIAGNOSTIC_FILENAME } from "./DiagnosticProfile";
import ConnectionRouting from "./ConnectionRouting";
import {
  readConnectionLabels,
  type ConnectionLabels,
} from "./connectionLabels";
import { connectionRoutes, reconcileConnectionRoute } from "./connectionState";
import {
  readConnectionDraft,
  writeConnectionDraft,
  type ConnectionDraft,
} from "./connectionDraft";

type Snapshot = Awaited<ReturnType<typeof snapshot>>;
export const DIAGNOSTIC_PREVIEW_MS = 60_000;
type Fields = ConnectionDraft & {
  operation: ConnectionOperation;
  route_kind: ConnectionRoute["kind"];
  route_value: string;
  device: Preset | "none";
};
const endpointFields: (keyof ConnectionDraft)[] = [
  "endpoint",
  "host",
  "port",
  "protocol",
];

function operationFor(
  protocol: EndpointProtocol,
  current?: ConnectionOperation,
) {
  const options = connectionOperations(protocol);
  if (current && options.includes(current)) return current;
  return connectionGrant(protocol) === "http" ? "http_connect" : options[0];
}

function selectEndpoint(
  entry: EndpointChoice,
  operation?: ConnectionOperation,
) {
  return {
    endpoint: entry.key,
    host: entry.host,
    port: String(entry.port),
    protocol: entry.protocol,
    operation: operationFor(entry.protocol, operation),
  };
}

/** Restarting a listener may reuse its index. Compare the complete destination. */
function matchesEndpoint(choices: EndpointChoice[], draft: ConnectionDraft) {
  return (
    draft.endpoint === "manual" ||
    choices.some(
      (entry) =>
        entry.key === draft.endpoint &&
        entry.host === draft.host &&
        String(entry.port) === draft.port &&
        entry.protocol === draft.protocol,
    )
  );
}

/** One focus boundary, whether opened directly or inside the credential drawer. */
function ConnectionSurface({
  inline,
  title,
  actions,
  canClose,
  close,
  children,
}: {
  inline: boolean;
  title: string;
  actions: ReactNode;
  canClose: boolean;
  close: () => void;
  children: ReactNode;
}) {
  const region = useRef<HTMLElement | null>(null);
  // Moving between views in one drawer needs a focus handoff, not another
  // focus trap. Subsequent metadata and preview updates must not steal focus.
  useEffect(() => {
    if (inline) region.current?.focus();
  }, [inline]);
  if (inline)
    return (
      <section
        ref={region}
        tabIndex={-1}
        aria-label={title}
        className="connection-workspace"
      >
        <div className="connection-workspace-toolbar">{actions}</div>
        {children}
      </section>
    );
  return (
    <Modal
      open
      width={1040}
      styles={{ container: { paddingInline: "clamp(16px, 4vw, 24px)" } }}
      style={{
        top: 16,
        margin: "0 auto",
        paddingBottom: 16,
        maxWidth: "calc(100% - 32px)",
      }}
      classNames={{
        container: "connection-modal-container",
        body: "connection-modal-body",
      }}
      title={title}
      footer={actions}
      closable={canClose}
      mask={{ closable: false }}
      onCancel={close}
      destroyOnHidden
    >
      {children}
    </Modal>
  );
}
async function snapshot(
  client: ManagementClient,
  peer: string | null,
  user: string,
  signal: AbortSignal,
) {
  const result = await readPresetView(client, peer, signal, () =>
    client.userPresets(peer, user, signal),
  );
  const permission = await client.routePermission(peer, user, signal);
  if (permission.revision !== result.data.revision)
    throw new ApiError("server", "policy_conflict", 409);
  const endpoints = await client.endpointSettings(peer, signal);
  if (endpoints.node_id !== result.context.policy.node_id)
    throw new ApiError("format");
  return {
    presets: result.data.item,
    permission,
    capability: result.capability,
    choices: endpointChoices(endpoints),
    proxyRunning: endpoints.proxy_running,
    ...result.context,
  };
}

/** One form for existing credentials and their one-time secret response.
 * Passwords leave the form only through an explicit clipboard or file export. */
export default function ConnectionModal({
  user,
  credential,
  peer,
  initialSecret,
  close,
  onBusy,
  readBlocked = false,
  inline = false,
}: {
  user: ProxyUser;
  credential: ProxyCredential;
  peer: string | null;
  initialSecret?: string;
  close: () => void;
  onBusy: (busy: boolean) => void;
  readBlocked?: boolean;
  inline?: boolean;
}) {
  const { t } = useMessages();
  const { controller, state } = useManagement();
  const epoch = controller.generation();
  const [form] = Form.useForm<Fields>();
  const formId = useId();
  const identity = `${peer}:${user.id}:${credential.id}:${credential.verifier_revision}`;
  const readable =
    !credential.revoked && !user.deleted && credential.user_id === user.id;
  const activeCredential = readable && user.active && credential.active;
  // A one-time password may arrive before the first session check completes.
  const passwordGeneration = useRef<number | null>(
    state.session ? epoch : null,
  );
  if (passwordGeneration.current === null && state.session)
    passwordGeneration.current = epoch;
  const [passwordInput, setPasswordInput] = useState<{
    identity: string;
    value: string | ApiError;
  } | null>(initialSecret ? { identity, value: initialSecret } : null);
  const passwordResult =
    readable &&
    passwordGeneration.current === epoch &&
    passwordInput?.identity === identity
      ? passwordInput.value
      : null;
  const password = typeof passwordResult === "string" ? passwordResult : "";
  const [view, setView] = useState<Snapshot | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [reading, setReading] = useState<"snapshot" | "action" | null>(
    "snapshot",
  );
  const pending = useRef<AbortController | null>(null);
  const blocked =
    readBlocked || reading !== null || !state.session || state.busy;
  const canClose =
    reading === null || (reading === "snapshot" && peer === null);
  const [generated, setGenerated] = useState<{
    identity: string;
    epoch: number;
    connection: ConnectionExport;
    effective: Preset | null;
    diagnostic: ReturnType<typeof diagnosticProfile>;
    expires: number;
  } | null>(null);
  const preview =
    generated?.identity === identity && generated.epoch === epoch
      ? generated
      : null;
  const [feedback, setFeedback] = useState<{
    copy?: "copied" | "failed";
    download?: "requested" | "failed";
    diagnostic?: "requested" | "failed";
  }>({});
  const { copy: copyStatus, download: downloadStatus } = feedback;
  const downloadUrls = useRef(new Map<string, number>());
  const [labels, setLabels] = useState<ConnectionLabels | ApiError | null>(
    null,
  );
  const previewTitle = useRef<HTMLHeadingElement>(null);
  const [deviceOpen, setDeviceOpen] = useState(false);
  const [draftUnavailable, setDraftUnavailable] = useState(false);
  const initialEndpoint = useRef(false);
  const secret = useRef(password);
  secret.current = password;
  const protocol =
    Form.useWatch("protocol", form) ?? user.protocols[0] ?? "http";
  const operation = Form.useWatch("operation", form);
  const endpoint = Form.useWatch("endpoint", form);
  const endpointChanged = view !== null && endpoint === undefined;
  const device = Form.useWatch("device", form) ?? "none";
  function clearPreview() {
    setGenerated(null);
    setFeedback({});
  }

  // Only one observation may use this form at a time. A synchronous owner
  // also covers clicks before React commits the disabled state.
  async function read<T>(
    work: SessionWork<T>,
    kind: "snapshot" | "action" = "action",
  ) {
    if (!state.session || state.busy || readBlocked || pending.current) return;
    const request = new AbortController();
    pending.current = request;
    setReading(kind);
    let result: T | ApiError;
    try {
      result = await controller.resource(state.session, work, request.signal);
    } catch (failure) {
      result = apiError(failure);
    } finally {
      if (pending.current === request) {
        pending.current = null;
        setReading(null);
      }
    }
    return !request.signal.aborted && epoch === controller.generation()
      ? result
      : undefined;
  }

  function restoreForm(value: Snapshot, administrator: string) {
    form.setFieldsValue(
      reconcileConnectionRoute(
        value.permission.item,
        form.getFieldValue("route_kind"),
        form.getFieldValue("route_value"),
      ),
    );
    const { choices } = value;
    if (initialEndpoint.current) {
      const draft = form.getFieldsValue(endpointFields);
      if (draft.endpoint !== undefined && !matchesEndpoint(choices, draft)) {
        // Keep the previous address visible, but require a new selection.
        form.setFieldValue("endpoint", undefined);
      }
      return;
    }
    initialEndpoint.current = true;
    const saved = readConnectionDraft({
      administrator,
      node: value.policy.node_id,
      user: user.id,
      credential: credential.id,
    });
    setDraftUnavailable(saved.unavailable);
    if (endpointFields.some((name) => form.isFieldTouched(name))) return;
    if (saved.value) {
      const draft = saved.value;
      const allowed = allowedProtocols.includes(draft.protocol);
      form.setFieldsValue({
        ...draft,
        endpoint:
          allowed && matchesEndpoint(choices, draft)
            ? draft.endpoint
            : undefined,
        protocol: allowed ? draft.protocol : undefined,
        operation: allowed ? operationFor(draft.protocol) : undefined,
      });
    } else {
      const endpoint = choices.find((entry) =>
        allowedProtocols.includes(entry.protocol),
      );
      if (endpoint) form.setFieldsValue(selectEndpoint(endpoint));
    }
  }

  function replacePassword(value: string | ApiError) {
    passwordGeneration.current = epoch;
    secret.current = typeof value === "string" ? value : "";
    setPasswordInput({ identity, value });
  }
  async function load(reloadPassword = false) {
    if (
      !state.session ||
      state.busy ||
      readBlocked ||
      !readable ||
      pending.current
    )
      return;
    const needPassword = reloadPassword || passwordResult === null;
    if (needPassword) replacePassword("");
    setView(null);
    setError(null);
    clearPreview();
    setLabels(null);
    const current = await read(
      (client, _csrf, signal) => snapshot(client, peer, user.id, signal),
      "snapshot",
    );
    if (!current) return;
    if (current instanceof ApiError) {
      setError(current);
      return;
    }
    setView(current);
    restoreForm(current, state.session.administrator.id);
    // A missing saved password does not prevent a non-secret preview. Keep
    // the failure visible until the operator explicitly requests another read.
    if (needPassword) {
      const value = await read(async (client, csrf, signal) => {
        const result = await client.credentialSecret(
          current,
          credential,
          csrf,
          signal,
        );
        return result.secret;
      });
      if (value === undefined) return;
      replacePassword(value);
    }
    const fields = form.getFieldsValue(true);
    if (
      fields.endpoint &&
      fields.host &&
      fields.port &&
      fields.operation &&
      fields.route_kind
    )
      await generate(fields, current);
  }
  const loadSnapshot = useEffectEvent(load);
  useEffect(() => {
    setReading(null);
    void loadSnapshot();
    return () => {
      pending.current?.abort();
      pending.current = null;
    };
  }, [
    controller,
    state.session,
    state.busy,
    identity,
    epoch,
    readBlocked,
    readable,
    user.protocols,
  ]);
  useEffect(() => {
    onBusy(!canClose);
  }, [canClose, onBusy]);
  useEffect(
    () => () => {
      secret.current = "";
      onBusy(false);
    },
    [onBusy],
  );
  useEffect(
    () => () => {
      for (const [url, timer] of downloadUrls.current) {
        window.clearTimeout(timer);
        URL.revokeObjectURL(url);
      }
      downloadUrls.current.clear();
    },
    [epoch],
  );
  function expireDiagnostic() {
    setGenerated((previous) =>
      previous === preview && previous?.diagnostic
        ? { ...previous, expires: 0 }
        : previous,
    );
  }
  useEffect(() => {
    if (!preview?.diagnostic || !preview.expires) return;
    const timer = window.setTimeout(
      expireDiagnostic,
      Math.max(1, Math.ceil(preview.expires - performance.now()) + 1),
    );
    return () => window.clearTimeout(timer);
  }, [preview]);
  const routes = view ? connectionRoutes(view.permission.item) : [];
  const allowedProtocols = endpointProtocols.filter((protocol) =>
    user.protocols.includes(connectionGrant(protocol)),
  );
  const endpoints = view
    ? view.choices.filter((entry) => allowedProtocols.includes(entry.protocol))
    : [];
  const runtime = view && policyState(view.policy);
  const runtimeMismatch =
    view && view.proxyRunning !== view.policy.proxy_running;
  const operations = connectionOperations(protocol);
  const rememberEndpoint = () => {
    if (!state.session || !view || epoch !== controller.generation()) return;
    const result = writeConnectionDraft(
      {
        administrator: state.session.administrator.id,
        node: view.policy.node_id,
        user: user.id,
        credential: credential.id,
      },
      form.getFieldsValue(endpointFields),
    );
    if (result !== "incomplete") setDraftUnavailable(result === "unavailable");
  };
  function closeWorkspace() {
    if (!canClose) return;
    rememberEndpoint();
    replacePassword("");
    close();
  }

  async function generate(fields: Fields, initial?: Snapshot) {
    if (
      !activeCredential ||
      (!initial && !view) ||
      readBlocked ||
      pending.current
    )
      return false;
    setError(null);
    clearPreview();
    const result = await read(async (client, _csrf, signal) => {
      // Opening and refreshing already observed this exact policy and catalog.
      // Explicit generation always rechecks both, including the listener tuple.
      const current =
        initial ?? (await snapshot(client, peer, user.id, signal));
      if (!matchesEndpoint(current.choices, fields))
        throw new ApiError("server", "policy_conflict", 409);
      const route: ConnectionRoute =
        fields.route_kind === "default"
          ? { kind: "default" }
          : fields.route_kind === "pool" || fields.route_kind === "exit"
            ? { kind: fields.route_kind, id: fields.route_value }
            : { kind: fields.route_kind, value: fields.route_value };
      const pool =
        route.kind === "pool"
          ? await client.poolPreset(peer, route.id, signal)
          : null;
      if (pool && pool.revision !== current.permission.revision)
        throw new ApiError("server", "policy_conflict", 409);
      const input: ConnectionInput = {
        login: credential.login,
        protocol: fields.protocol,
        operation: fields.operation,
        host: fields.host,
        port: fields.port,
        route,
        device: fields.device === "none" ? null : fields.device,
      };
      const preview = connectionPreview(input, {
        protocols: user.protocols,
        permission: current.permission.item,
        user: current.presets,
        pool: pool?.item ?? null,
        capability: current.capability,
      });
      const { effective_preset, ...destination } = preview;
      const connection = { ...destination, operation: fields.operation };
      // Check export syntax here so malformed manual input follows the form's
      // recoverable error path before authenticated examples are rendered.
      return {
        current,
        connection,
        effective: effective_preset,
        diagnostic: diagnosticProfile(connection),
      };
    });
    if (result instanceof ApiError) setError(result);
    else if (result) {
      const { current, ...preview } = result;
      setView(current);
      if (
        labels &&
        !(labels instanceof ApiError) &&
        labels.revision !== current.permission.revision
      )
        setLabels(null);
      setGenerated({
        ...preview,
        identity,
        epoch,
        expires: performance.now() + DIAGNOSTIC_PREVIEW_MS,
      });
      if (!initial) showPreview();
    }
    return false;
  }
  async function readLabels() {
    if (!view || readBlocked || pending.current) return;
    expireDiagnostic();
    setLabels(null);
    const result = await read((client, _csrf, signal) =>
      readConnectionLabels(client, peer, view.permission, signal),
    );
    if (result) setLabels(result);
  }

  // A session change can precede React's next render of an enabled button.
  const currentCredential = () =>
    activeCredential &&
    !blocked &&
    !pending.current &&
    epoch === controller.generation();
  const connection = preview?.connection;
  function showPreview() {
    const title = previewTitle.current;
    title?.focus();
    if (window.matchMedia("(max-width: 900px)").matches)
      title?.scrollIntoView({ block: "start" });
  }
  const currentPreview = () =>
    !!connection &&
    currentCredential() &&
    allowedProtocols.includes(connection.protocol);
  const canUsePassword = () =>
    currentCredential() && validCredentialSecret(secret.current);
  const canExport = () =>
    currentPreview() &&
    connection?.protocol !== "masque" &&
    validCredentialSecret(secret.current);
  const diagnosticExpired = () =>
    !preview?.expires || performance.now() > preview.expires;
  const canExportDiagnostic = () =>
    !!preview?.diagnostic && currentPreview() && !diagnosticExpired();
  async function copy(text: string) {
    setFeedback({});
    let copy: "copied" | "failed";
    try {
      await navigator.clipboard.writeText(text);
      copy = "copied";
    } catch {
      copy = "failed";
    }
    if (epoch === controller.generation()) setFeedback({ copy });
  }
  function copyableField(value: string, label: string, action: string) {
    return (
      <Typography.Text
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
        }}
        aria-label={label}
        copyable={{ text: value, tooltips: [action, t("connections.copied")] }}
      >
        <code>{value}</code>
      </Typography.Text>
    );
  }
  const authenticatedUrl =
    canExport() && connection
      ? connectionUrl(connection, connection.username, password)
      : null;
  const readyExamples =
    connection &&
    clientExamples(connection, authenticatedUrl ? password : undefined);
  const requestDownload = (
    contents: string,
    filename: string,
    contentType: string,
  ): "requested" | "failed" => {
    let url: string | null = null;
    let link: HTMLAnchorElement | null = null;
    try {
      if (
        typeof URL.createObjectURL !== "function" ||
        typeof URL.revokeObjectURL !== "function"
      ) {
        return "failed";
      }
      url = URL.createObjectURL(
        new Blob([contents + "\n"], { type: contentType }),
      );
      link = document.createElement("a");
      link.href = url;
      link.download = filename;
      link.hidden = true;
      document.body.append(link);
      link.click();
      const requestedUrl = url;
      // Let the browser consume the download request before releasing its
      // backing data. A click cannot tell us whether the user saved the file.
      const timer = window.setTimeout(() => {
        downloadUrls.current.delete(requestedUrl);
        URL.revokeObjectURL(requestedUrl);
      }, 1_000);
      downloadUrls.current.set(url, timer);
      return "requested";
    } catch {
      if (url !== null) URL.revokeObjectURL(url);
      return "failed";
    } finally {
      link?.remove();
    }
  };
  function downloadAuthenticatedUrl() {
    if (!canExport() || !authenticatedUrl) return;
    const download = requestDownload(
      authenticatedUrl,
      "vproxy-proxy-url.txt",
      "text/plain;charset=utf-8",
    );
    setFeedback({ download });
  }
  function downloadDiagnostic() {
    if (!canExportDiagnostic() || !preview?.diagnostic) return;
    const diagnostic = requestDownload(
      JSON.stringify(preview.diagnostic, null, 2),
      DIAGNOSTIC_FILENAME,
      "application/json;charset=utf-8",
    );
    setFeedback({ diagnostic });
  }
  return (
    <ConnectionSurface
      inline={inline}
      title={t(initialSecret ? "users.secretTitle" : "presets.generatorTitle", {
        name: user.name,
      })}
      actions={
        <Space wrap className="connection-form-actions">
          <Button disabled={!canClose} onClick={closeWorkspace}>
            {t(
              inline
                ? "connections.backToCredentials"
                : initialSecret
                  ? "users.secretClose"
                  : "connections.close",
            )}
          </Button>
          <Button disabled={blocked} onClick={() => void load()}>
            {t("users.refresh")}
          </Button>
          {!preview && view && (
            <Button
              type="primary"
              htmlType="submit"
              form={formId}
              loading={blocked}
              disabled={blocked || !routes.length || !activeCredential}
            >
              {t("presets.generate")}
            </Button>
          )}
        </Space>
      }
      canClose={canClose}
      close={closeWorkspace}
    >
      <Flex vertical gap={16}>
        <Space wrap>
          {!inline && (
            <Typography.Text strong className="managed-identifier">
              {user.name}
            </Typography.Text>
          )}
          <Typography.Text type="secondary" className="managed-identifier">
            {peer
              ? `${view?.target?.name ?? t("control.scope")} · ${peer}`
              : t("control.localScope")}
          </Typography.Text>
        </Space>
        {error && (
          <Alert
            type="error"
            showIcon
            title={t(errorMessage(error))}
            description={t(
              error.kind === "format"
                ? "presets.invalidInput"
                : "presets.unknownPolicy",
            )}
          />
        )}
        {view && (
          <>
            {view.proxyRunning && runtime === "users.running" ? (
              <Space wrap>
                <Tag color="success">{t("users.running")}</Tag>
                <Typography.Text type="secondary">
                  {t("connections.notTested")}
                </Typography.Text>
              </Space>
            ) : (
              <Alert
                type="warning"
                showIcon
                title={t(
                  runtimeMismatch
                    ? "connections.stateChanged"
                    : !runtime || runtime === "users.apiOnly"
                      ? "users.proxyNotStarted"
                      : runtime,
                )}
                description={
                  peer === null &&
                  !initialSecret &&
                  !blocked &&
                  !runtimeMismatch &&
                  !view.policy.proxy_running ? (
                    <Space
                      orientation="vertical"
                      className="full-width"
                      size={4}
                    >
                      <span>{t("connections.notTested")}</span>
                      <Link to="/service" onClick={closeWorkspace}>
                        {t("connections.openService")}
                      </Link>
                    </Space>
                  ) : (
                    t("connections.notTested")
                  )
                }
              />
            )}
            {!routes.length && (
              <Alert type="warning" showIcon title={t("presets.noRoutes")} />
            )}
          </>
        )}
        <div className="connection-workspace-grid">
          <section
            className="connection-workspace-preview"
            aria-label={t("connections.preview")}
          >
            <Flex vertical gap={8}>
              <Flex align="center" justify="space-between" gap={8} wrap>
                <Typography.Title
                  ref={previewTitle}
                  tabIndex={-1}
                  level={2}
                  className="connection-preview-title"
                  style={{
                    margin: 0,
                    scrollMarginBlockStart: inline ? 136 : 16,
                  }}
                >
                  {t("connections.preview")}
                </Typography.Title>
                <Button
                  className="connection-preview-jump"
                  disabled={blocked}
                  onClick={() =>
                    form.scrollToField("endpoint", {
                      focus: true,
                      block: "center",
                    })
                  }
                >
                  {t("connections.settings")}
                </Button>
              </Flex>
              {connection ? (
                <>
                  {copyableField(
                    connectionUrl(connection),
                    t("presets.endpoint"),
                    t("connections.copyEndpoint"),
                  )}
                  {copyableField(
                    connection.username,
                    t("users.login"),
                    t("connections.copyLogin"),
                  )}
                </>
              ) : (
                <>
                  <Typography.Text code className="managed-identifier">
                    {credential.login}
                  </Typography.Text>
                  {view && !blocked && (
                    <Typography.Text type="secondary">
                      {t(
                        activeCredential
                          ? "connections.previewHint"
                          : "connections.inactive",
                      )}
                    </Typography.Text>
                  )}
                </>
              )}
              <Alert
                type="warning"
                title={
                  <>
                    {t("users.secretWarning")}{" "}
                    {t("connections.clipboardWarning")}{" "}
                    {(connection?.protocol === "http" ||
                      connection?.protocol === "socks5") &&
                      t("connections.unencryptedProxy")}
                  </>
                }
              />
              {connection?.protocol === "masque" && (
                <Typography.Text>{t("connections.masqueAuth")}</Typography.Text>
              )}
              {connection && connection.protocol !== "masque" && (
                <>
                  <Space wrap className="connection-form-actions">
                    <Button
                      type="primary"
                      style={{ paddingInline: 8 }}
                      disabled={!canExport()}
                      onClick={() => {
                        if (canExport() && authenticatedUrl)
                          void copy(authenticatedUrl);
                      }}
                    >
                      {t("connections.copyAuthenticatedUrl")}
                    </Button>
                    <Button
                      style={{ paddingInline: 8 }}
                      disabled={!canExport()}
                      onClick={downloadAuthenticatedUrl}
                    >
                      {t("connections.downloadAuthenticatedUrl")}
                    </Button>
                  </Space>
                  {downloadStatus && (
                    <Alert
                      type={downloadStatus === "requested" ? "info" : "error"}
                      showIcon
                      title={t(
                        downloadStatus === "requested"
                          ? "connections.downloadRequested"
                          : "connections.downloadFailed",
                      )}
                    />
                  )}
                </>
              )}
              {copyStatus && (
                <Alert
                  type={copyStatus === "copied" ? "success" : "error"}
                  showIcon
                  title={t(
                    copyStatus === "copied"
                      ? "connections.copied"
                      : "connections.copyFailed",
                  )}
                />
              )}
              {authenticatedUrl && (
                <>
                  <Typography.Text type="secondary">
                    {t("connections.downloadWarning")}
                  </Typography.Text>
                  <Typography.Text
                    code
                    aria-label={t("connections.proxyUrl")}
                    className="managed-identifier"
                  >
                    {authenticatedUrl}
                  </Typography.Text>
                </>
              )}
              <Form.Item label={t("users.secret")} style={{ marginBottom: 0 }}>
                <Input
                  aria-label={t("users.secret")}
                  autoComplete="off"
                  name="proxy-password-preview"
                  value={password}
                  spellCheck={false}
                  readOnly
                  className="connection-secret"
                  suffix={
                    <Button
                      type="text"
                      icon={<CopyOutlined aria-hidden />}
                      style={{ minWidth: 44 }}
                      aria-label={t("connections.copyPassword")}
                      disabled={!canUsePassword()}
                      onClick={() => {
                        if (canUsePassword()) void copy(secret.current);
                      }}
                    />
                  }
                />
                <Button
                  type="link"
                  disabled={blocked || !readable}
                  onClick={() => void load(true)}
                >
                  {t("users.readPassword")}
                </Button>
                {passwordResult instanceof ApiError && (
                  <Alert
                    type="warning"
                    showIcon
                    title={t(errorMessage(passwordResult))}
                  />
                )}
              </Form.Item>
            </Flex>
          </section>
          <section
            className="connection-workspace-settings"
            aria-label={t("connections.settings")}
          >
            <ProForm<Fields>
              autoFocusFirstInput={false}
              id={formId}
              form={form}
              initialValues={{
                endpoint: "manual",
                host: "",
                port: "",
                protocol: user.protocols[0] ?? "http",
                operation: operationFor(user.protocols[0] ?? "http"),
                route_kind: "default",
                route_value: "",
                device: "none",
              }}
              submitter={false}
              scrollToFirstError={{ focus: true }}
              onFinish={(fields) => generate(fields)}
              onValuesChange={(changed) => {
                clearPreview();
                if (changed.endpoint && changed.endpoint !== "manual") {
                  const endpoint = endpoints.find(
                    (entry) => entry.key === changed.endpoint,
                  );
                  if (endpoint) {
                    form.setFieldsValue(
                      selectEndpoint(endpoint, form.getFieldValue("operation")),
                    );
                    // A complete preview can switch listeners in one step.
                    // Recheck the new destination without reading the password.
                    if (preview) void generate(form.getFieldsValue(true));
                  }
                }
                if (
                  changed.host !== undefined ||
                  changed.port !== undefined ||
                  changed.protocol
                ) {
                  form.setFieldValue("endpoint", "manual");
                }
                if (changed.protocol)
                  form.setFieldValue(
                    "operation",
                    operationFor(
                      changed.protocol,
                      form.getFieldValue("operation"),
                    ),
                  );
                if (Object.hasOwn(changed, "route_kind"))
                  form.setFieldValue("route_value", "");
                if (endpointFields.some((name) => Object.hasOwn(changed, name)))
                  rememberEndpoint();
              }}
            >
              <ProFormSelect
                name="endpoint"
                label={t("connections.selectEndpoint")}
                disabled={blocked}
                fieldProps={{ allowClear: false }}
                rules={[{ required: true }]}
                tooltip={t("presets.endpointHint")}
                options={[
                  ...allowedProtocols.flatMap((protocol) => {
                    const entries = endpoints.filter(
                      (entry) => entry.protocol === protocol,
                    );
                    return entries.length
                      ? [
                          {
                            label: protocol.toUpperCase(),
                            options: entries.map((entry) => ({
                              value: entry.key,
                              label: connectionUrl(entry),
                            })),
                          },
                        ]
                      : [];
                  }),
                  { value: "manual", label: t("connections.manual") },
                ]}
              />
              {endpointChanged && (
                <Alert
                  className="management-form-notice"
                  type="warning"
                  showIcon
                  title={t("connections.endpointChanged")}
                />
              )}
              {view && view.policy.proxy_running && !endpoints.length && (
                <Alert
                  className="management-form-notice"
                  type="warning"
                  showIcon
                  title={t("connections.unconfiguredHint")}
                />
              )}
              {view && draftUnavailable && (
                <Alert
                  type="warning"
                  showIcon
                  title={t("connections.rememberFailed")}
                />
              )}
              {endpoint === "manual" || endpointChanged ? (
                <>
                  <Flex wrap gap="0 12px">
                    <div style={{ flex: "1 1 180px", minWidth: 0 }}>
                      <ProFormText
                        name="host"
                        label={t("presets.host")}
                        disabled={blocked}
                        fieldProps={{ autoComplete: "off", maxLength: 253 }}
                        rules={[{ required: true }]}
                      />
                    </div>
                    <div style={{ flex: "1 1 104px", minWidth: 0 }}>
                      <ProFormText
                        name="port"
                        label={t("presets.port")}
                        disabled={blocked}
                        fieldProps={{ inputMode: "numeric", maxLength: 5 }}
                        rules={[{ required: true }]}
                      />
                    </div>
                  </Flex>
                  <ProFormSelect
                    name="protocol"
                    label={t("presets.protocol")}
                    disabled={blocked}
                    options={allowedProtocols.map((value) => ({
                      value,
                      label: value.toUpperCase(),
                    }))}
                    fieldProps={{ allowClear: false }}
                    rules={[{ required: true }]}
                  />
                </>
              ) : (
                <>
                  <Form.Item name="host" hidden>
                    <Input />
                  </Form.Item>
                  <Form.Item name="port" hidden>
                    <Input />
                  </Form.Item>
                  <Form.Item name="protocol" hidden>
                    <Input />
                  </Form.Item>
                </>
              )}
              <ProFormSelect
                name="operation"
                label={t("presets.operation")}
                disabled={blocked}
                hidden={operations.length === 1}
                fieldProps={{ allowClear: false }}
                options={operations.map((value) => ({
                  value,
                  label: t(`presets.${value}`),
                }))}
                rules={[{ required: true }]}
              />
              {device !== "none" && !supportsPreset(operation) && (
                <Alert
                  className="management-form-notice"
                  type="warning"
                  showIcon
                  title={t("connections.deviceOperationConflict")}
                  action={
                    <Button
                      size="small"
                      disabled={blocked}
                      onClick={() => setDeviceOpen(true)}
                    >
                      {t("connections.reviewDevice")}
                    </Button>
                  }
                />
              )}
              <ConnectionRouting
                permission={view?.permission.item}
                peer={peer}
                blocked={blocked}
                labels={labels instanceof ApiError ? null : labels}
                labelError={labels instanceof ApiError ? labels : null}
                readLabels={() => void readLabels()}
              />
              <Collapse
                className="management-form-notice"
                activeKey={deviceOpen ? ["device"] : []}
                onChange={(keys) => setDeviceOpen(keys.includes("device"))}
                items={[
                  {
                    key: "device",
                    label: `${t("connections.advancedDevice")} · ${device === "none" ? t("presets.automatic") : device}`,
                    forceRender: true,
                    children: (
                      <>
                        <Typography.Paragraph type="secondary">
                          {t("presets.precedence")}
                        </Typography.Paragraph>
                        <ProFormSelect
                          name="device"
                          label={t("presets.device")}
                          disabled={blocked}
                          fieldProps={{ allowClear: false }}
                          options={[
                            { value: "none", label: t("presets.automatic") },
                            ...(view?.capability.backend.state === "ready" &&
                            supportsPreset(operation)
                              ? view.presets.allowed_presets.map((value) => ({
                                  value,
                                  label: value,
                                }))
                              : []),
                          ]}
                        />
                      </>
                    ),
                  },
                ]}
              />
            </ProForm>
            {preview && supportsPreset(preview.connection.operation) && (
              <Typography.Text type="secondary">
                {t("presets.effective")} ·{" "}
                {preview.effective ?? t("presets.native")}
              </Typography.Text>
            )}
          </section>
        </div>
        {readyExamples && (
          <ClientExamples value={readyExamples} canCopy={canExport} />
        )}
        {preview && (
          <DiagnosticProfile
            value={preview.diagnostic}
            disabled={!canExportDiagnostic()}
            expired={diagnosticExpired()}
            status={feedback.diagnostic ?? null}
            download={downloadDiagnostic}
          />
        )}
        {view && (
          <Collapse
            items={[
              {
                key: "observations",
                label: t("connections.observationDetails"),
                children: (
                  <Space
                    orientation="vertical"
                    className="full-width"
                    size={16}
                  >
                    <Typography.Paragraph>
                      {t("connections.policyObservationHint")}
                    </Typography.Paragraph>
                    <Typography.Paragraph>
                      {t("presets.previewHint")}
                    </Typography.Paragraph>
                    <Descriptions
                      column={1}
                      size="small"
                      items={[
                        {
                          key: "saved",
                          label: t("users.savedRevision"),
                          children: view.policy.saved_revision,
                        },
                        {
                          key: "applied",
                          label: t("users.appliedRevision"),
                          children: view.policy.applied_revision ?? "—",
                        },
                      ]}
                    />
                    <CapabilityView value={view.capability} />
                  </Space>
                ),
              },
            ]}
          />
        )}
      </Flex>
    </ConnectionSurface>
  );
}
