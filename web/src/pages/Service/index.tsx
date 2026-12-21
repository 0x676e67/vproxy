import { policyOwner } from "../../api/targets";
import { PageContainer, ProCard } from "@ant-design/pro-components";
import { Link } from "@umijs/max";
import {
  Alert,
  AutoComplete,
  Button,
  Col,
  Collapse,
  Flex,
  Form,
  Input,
  InputNumber,
  Modal,
  Row,
  Select,
  Space,
  Tag,
  Typography,
} from "antd";
import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import {
  ApiError,
  apiError,
  waitForRead,
  type ManagementClient,
} from "../../api/client";
import { enums, schemas } from "../../api/contract";
import { errorMessage } from "../../api/messages";
import {
  listenerBinding,
  publicEndpointAddress,
  publicEndpointInput,
  type ListenerProtocol,
} from "../../api/endpoints";
import {
  serviceConfiguration,
  type ServiceChange,
  type ServiceConfiguration,
  type ServiceReceipt,
} from "../../api/proxyService";
import { drainNonce } from "../../api/runtime";
import { useManagement } from "../../auth/context";
import type { Token } from "../../auth/node-changes";
import EndpointButton from "../../components/Connections/Endpoints";
import { useMessages } from "../../hooks/useMessages";

interface ListenerFields {
  protocol: ListenerProtocol;
  ip: string;
  port: number;
  host: string;
  publicPort: number | null;
}
type Fields = Omit<ServiceConfiguration, "listeners"> & {
  listeners: ListenerFields[];
};
const limits = schemas.ProxyServiceConfiguration.properties;
const serviceLimits = [
  ["workers", "service.workers"],
  ["concurrent", "service.concurrent"],
  ["connect_timeout", "service.timeout"],
] as const;

function fields(config: ServiceConfiguration): Fields {
  return {
    ...config,
    listeners: config.listeners.map((item) => {
      const bind = listenerBinding(item.bind);
      const address =
        item.public_address === null
          ? null
          : publicEndpointAddress(item.public_address);
      return {
        protocol: item.protocol,
        ip: bind.host,
        port: bind.port,
        host: address?.host ?? "",
        // Equal ports are the stored representation of the default mapping.
        publicPort: address && address.port !== bind.port ? address.port : null,
      };
    }),
  };
}
function configuration(value: Fields): ServiceConfiguration {
  return serviceConfiguration({
    ...value,
    listeners: value.listeners.map((item) => ({
      protocol: item.protocol,
      bind: `${item.ip.includes(":") ? `[${item.ip}]` : item.ip}:${item.port}`,
      public_address: item.host
        ? publicEndpointInput(item.host, String(item.publicPort ?? item.port))
        : null,
    })),
  });
}
function defaultListener(): ListenerFields {
  return {
    protocol: "https",
    ip: "0.0.0.0",
    port: 18443,
    host: window.location.hostname.replace(/^\[|\]$/g, ""),
    publicPort: null,
  };
}

function bindScope(host: string) {
  const ip = host.includes(":")
    ? new URL(`http://[${host.split("%")[0]}]/`).hostname.slice(1, -1)
    : host;
  if (ip === "0.0.0.0" || ip === "::") return "service.allInterfaces";
  if (ip.startsWith("127.") || ip === "::1" || /^::ffff:7f[\da-f]{2}:/.test(ip))
    return "service.localOnly";
  return "service.specificIp";
}

function ListenerList({ disabled }: { disabled: boolean }) {
  const { t } = useMessages();
  const form = Form.useFormInstance<Fields>();
  const watchedListeners = Form.useWatch("listeners", form) as
    ListenerFields[] | undefined;
  // AutoComplete accepts the first prefix match on Tab. Keep :: before ::1.
  const bindOptions = ["0.0.0.0", "::", "127.0.0.1", "::1"].map((value) => ({
    value,
    label: value + " · " + t(bindScope(value)),
  }));

  return (
    <Form.List name="listeners">
      {(items, { add, remove }) => (
        <Flex vertical gap={4}>
          {items.map(({ key, name, ...rest }) => (
            <ProCard
              key={key}
              className="management-listener"
              title={
                items.length > 1 && t("service.listener", { number: name + 1 })
              }
              extra={
                items.length > limits.listeners.minItems && (
                  <Button type="text" onClick={() => remove(name)}>
                    {t("service.remove")}
                  </Button>
                )
              }
            >
              <Row gutter={16}>
                <Col xs={24} sm={6} xl={4}>
                  <Form.Item
                    {...rest}
                    name={[name, "protocol"]}
                    label={t("service.protocol")}
                    rules={[{ required: true }]}
                  >
                    <Select
                      options={enums.ListenerProtocol.map((value) => ({
                        value,
                        label: value.toUpperCase(),
                      }))}
                    />
                  </Form.Item>
                </Col>
                <Col xs={13} sm={11} xl={6}>
                  <Form.Item
                    {...rest}
                    name={[name, "ip"]}
                    label={t("service.bind")}
                    rules={[{ required: true }]}
                  >
                    <AutoComplete
                      popupMatchSelectWidth={240}
                      defaultActiveFirstOption={false}
                      options={bindOptions}
                    >
                      <Input maxLength={64} autoComplete="off" />
                    </AutoComplete>
                  </Form.Item>
                </Col>
                <Col xs={11} sm={7} xl={4}>
                  <Form.Item
                    {...rest}
                    name={[name, "port"]}
                    label={t("service.port")}
                    rules={[{ required: true }]}
                  >
                    <InputNumber
                      min={1}
                      max={65535}
                      precision={0}
                      className="full-width"
                    />
                  </Form.Item>
                </Col>
                <Col xs={13} sm={17} xl={6}>
                  <Form.Item
                    {...rest}
                    name={[name, "host"]}
                    label={t("service.host")}
                  >
                    <Input
                      maxLength={253}
                      autoComplete="off"
                      placeholder={t("service.noAddress")}
                    />
                  </Form.Item>
                </Col>
                <Col xs={11} sm={7} xl={4}>
                  <Form.Item
                    {...rest}
                    name={[name, "publicPort"]}
                    label={t("service.publicPort")}
                    tooltip={t("service.followPort")}
                  >
                    <InputNumber
                      disabled={disabled || !watchedListeners?.[name]?.host}
                      placeholder={
                        watchedListeners?.[name]?.host
                          ? String(watchedListeners[name].port ?? "")
                          : ""
                      }
                      min={1}
                      max={65535}
                      precision={0}
                      className="full-width"
                    />
                  </Form.Item>
                </Col>
              </Row>
            </ProCard>
          ))}
          <Button
            style={{ alignSelf: "flex-start" }}
            disabled={disabled || items.length >= limits.listeners.maxItems}
            onClick={() =>
              add({
                ...defaultListener(),
                protocol: "socks5",
                port: 1080,
              })
            }
          >
            {t("service.add")}
          </Button>
        </Flex>
      )}
    </Form.List>
  );
}

function ListenerAddresses({
  listeners,
}: {
  listeners: ServiceConfiguration["listeners"];
}) {
  const { t } = useMessages();
  return (
    <Flex vertical gap={8}>
      {listeners.map(({ protocol, bind, public_address }) => (
        <Space key={protocol + bind} wrap size={[12, 4]}>
          <Typography.Text code className="managed-identifier">
            {protocol.toUpperCase()} {bind}
          </Typography.Text>
          <Typography.Text>
            {t(bindScope(listenerBinding(bind).host))}
          </Typography.Text>
          {public_address ? (
            <Typography.Text type="secondary">
              {t("service.defaultAddress")}{" "}
              <Typography.Text code className="managed-identifier">
                {public_address}
              </Typography.Text>
            </Typography.Text>
          ) : (
            <Typography.Text type="secondary">
              {t("service.noAddress")}
            </Typography.Text>
          )}
        </Space>
      ))}
    </Flex>
  );
}

async function readService(
  client: ManagementClient,
  expectedNode: string | null,
  signal: AbortSignal,
) {
  const node = await client.node(signal);
  if (expectedNode !== null && node.node_id !== expectedNode)
    throw new ApiError("format");
  const [policy, status] = await Promise.all([
    client.policy(null, signal),
    client.proxyService(node.node_id, signal),
  ]);
  if (policy.node_id !== node.node_id) throw new ApiError("format");
  return { node, owner: policyOwner(policy), status };
}

/** Local Native service only. Unknown writes retain their exact non-secret
 * identity through the shared review journal and are never automatically replayed. */
export function LiveService() {
  const { controller, state } = useManagement();
  const { t } = useMessages();
  const session = state.session;
  const epoch = controller.generation();
  const changes = controller.nodeChanges;
  useSyncExternalStore(changes.subscribe, changes.snapshot);
  const [view, setView] = useState<Awaited<
    ReturnType<typeof readService>
  > | null>(null);
  const [base, setBase] = useState<string | null>(null);
  const [edited, setEdited] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [invalid, setInvalid] = useState(false);
  const [busy, setBusy] = useState(false);
  const [reading, setReading] = useState(false);
  const [receipt, setReceipt] = useState<ServiceReceipt | null>(null);
  const following = busy && receipt?.state === "pending";
  const [confirmation, setConfirmation] = useState<ServiceChange | null>(null);
  const [form] = Form.useForm<Fields>();
  const [expanded, setExpanded] = useState<string[]>([]);
  const alive = useRef(false);
  const read = useRef<AbortController | null>(null);
  const write = useRef<AbortController | null>(null);
  const current = () =>
    alive.current &&
    controller.generation() === epoch &&
    controller.snapshot().session === session;
  const scope =
    session && view
      ? { administratorId: session.administrator.id, nodeId: view.node.node_id }
      : null;
  const change = scope ? changes.find(scope) : null;
  const operation =
    change?.intent.kind === "proxy-service" ? change.intent.operation : null;
  const own = operation ? change : null;
  const editable =
    !!view &&
    view.status.mode === "web" &&
    view.owner.controller_node_id === null &&
    !state.busy;
  const blocked =
    !editable || reading || busy || !!error || !!change || !!changes.issue();
  const status = view?.status;
  const runtime = !reading && !error ? status?.runtime : undefined;
  const running = runtime?.state === "running";
  const stale = !!runtime && !busy && base !== status?.saved.revision;
  const submitLabel = t(running ? "service.apply" : "service.start");

  async function refresh(reset: boolean, inspect = false) {
    if (!session || !current() || read.current || write.current) return;
    const request = new AbortController();
    read.current = request;
    setReading(true);
    setError(null);
    try {
      const next = await controller.resource(
        session,
        (client, _, signal) =>
          readService(client, view?.node.node_id ?? null, signal),
        request.signal,
      );
      if (!current() || request.signal.aborted) return;
      setView(next);
      if (reset || base === null) {
        form.setFieldsValue(
          next.status.saved.configuration
            ? fields(next.status.saved.configuration)
            : {
                listeners: [defaultListener()],
                workers: 1,
                concurrent: 1024,
                connect_timeout: 10,
              },
        );
        setBase(next.status.saved.revision);
        setEdited(false);
        setInvalid(false);
      }
      if (inspect && own && operation) {
        setReceipt(null);
        try {
          const original = await controller.resource(
            session,
            (client, _, signal) =>
              client.proxyServiceOperation(operation, signal),
            request.signal,
          );
          if (current()) setReceipt(original);
        } finally {
          if (current())
            changes.observe(own.token, {
              generation: epoch,
              owner: next.owner,
              target: null,
            });
        }
      }
    } catch (cause) {
      if (current() && !request.signal.aborted) setError(apiError(cause));
    } finally {
      if (read.current === request) {
        read.current = null;
        if (current()) setReading(false);
      }
    }
  }
  useEffect(() => {
    alive.current = true;
    void refresh(false);
    return () => {
      alive.current = false;
      read.current?.abort();
      read.current = null;
      write.current?.abort();
    };
    // Each authenticated generation mounts its own form below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function propose(enabled: boolean, values?: Fields) {
    if (!current() || blocked || !view || !base || (enabled && stale)) return;
    try {
      const config =
        enabled && values
          ? configuration(values)
          : view.status.saved.configuration;
      if (!config) return;
      setConfirmation({
        expected_node_id: view.node.node_id,
        expected_revision: enabled ? base : view.status.saved.revision,
        controller_epoch: view.owner.epoch,
        request_id: drainNonce(),
        enabled,
        configuration: config,
      });
      setInvalid(false);
    } catch {
      setInvalid(true);
    }
  }
  async function apply() {
    if (
      !session ||
      !scope ||
      !confirmation ||
      !current() ||
      blocked ||
      write.current
    )
      return;
    const input = confirmation;
    const request = new AbortController();
    write.current = request;
    setBusy(true);
    setError(null);
    setReceipt(null);
    setConfirmation(null);
    const { configuration: _, ...operation } = input;
    let token: Token | null = null;
    try {
      token = await changes.begin(
        scope,
        { kind: "proxy-service", operation },
        () => current() && !request.signal.aborted,
      );
      if (!token) return;
      if (!current() || request.signal.aborted) {
        changes.notStarted(token);
        return;
      }
      const result = await controller.resource(
        session,
        (client, csrf, signal) => client.setProxyService(input, csrf, signal),
        request.signal,
      );
      if (!current()) {
        changes.fail(token, new ApiError("network"));
        return;
      }
      let observedReceipt = result.operation;
      setReceipt(observedReceipt);
      setView((previous) =>
        previous
          ? {
              ...previous,
              status: { ...previous.status, runtime: result.runtime },
            }
          : previous,
      );
      if (input.enabled || base === input.expected_revision)
        setBase(observedReceipt.revision);
      if (input.enabled) setEdited(false);
      if (observedReceipt.state === "pending") {
        // Retain this submission's journal lease until an exact terminal
        // receipt or uncertainty. Never poll restored/lost-response intents.
        // Both the count and wall-clock budget bound automatic work.
        const deadline = setTimeout(() => request.abort(), 30_000);
        try {
          for (let attempt = 0; attempt < 15; attempt += 1) {
            await waitForRead(request.signal, 1000);
            if (!current()) throw new ApiError("network");
            const observed = await controller.resource(
              session,
              async (client, _, signal) => {
                const [next, original] = await Promise.all([
                  readService(client, input.expected_node_id, signal),
                  client.proxyServiceOperation(operation, signal),
                ]);
                return { next, original };
              },
              request.signal,
            );
            if (!current() || request.signal.aborted)
              throw new ApiError("network");
            observedReceipt = observed.original;
            setView(observed.next);
            setReceipt(observedReceipt);
            if (observedReceipt.state !== "pending") break;
          }
        } finally {
          clearTimeout(deadline);
        }
      }
      if (observedReceipt.state === "pending") changes.serviceAccepted(token);
      else changes.succeed(token);
    } catch (cause) {
      if (token) changes.fail(token, apiError(cause));
      if (current() && !request.signal.aborted) setError(apiError(cause));
    } finally {
      if (token) changes.release(token);
      write.current = null;
      if (current()) {
        setBusy(false);
        void refresh(false);
      }
    }
  }
  return (
    <PageContainer className="management-page" title={t("service.title")}>
      <Space orientation="vertical" className="full-width" size={16}>
        <ProCard variant="outlined">
          <Flex vertical gap={12}>
            <Flex wrap align="center" justify="space-between" gap={12}>
              <Space wrap>
                <Typography.Text strong>
                  {view?.node.name ?? t("node.local")}
                </Typography.Text>
                <Tag
                  color={
                    running
                      ? "green"
                      : runtime?.state === "failed"
                        ? "error"
                        : "default"
                  }
                >
                  {t(`service.state.${runtime?.state ?? "unknown"}`)}
                </Tag>
                {running && runtime.configuration_revision && (
                  <Typography.Text type="secondary">
                    {t("service.liveRevision", {
                      revision: runtime.configuration_revision,
                    })}
                  </Typography.Text>
                )}
              </Space>
              <Space wrap>
                <Button
                  loading={reading}
                  disabled={busy || state.busy || !!confirmation}
                  onClick={() => void refresh(false)}
                >
                  {t("service.refresh")}
                </Button>
                {status?.mode === "web" &&
                  status.saved.configuration &&
                  (status.runtime.state !== "stopped" ||
                    status.saved.enabled) && (
                    <Button
                      danger
                      loading={busy && operation?.enabled === false}
                      disabled={blocked || !!confirmation}
                      onClick={() => propose(false)}
                    >
                      {t("service.stop")}
                    </Button>
                  )}
              </Space>
            </Flex>
            {runtime?.error && (
              <Alert
                type="error"
                showIcon
                title={t(`service.error.${runtime.error}`)}
              />
            )}
            {running && <ListenerAddresses listeners={runtime.listeners} />}
            {view &&
              (status?.mode === "startup" ||
                status?.saved.configuration ||
                running) && (
                <Space wrap size={12}>
                  <EndpointButton
                    peer={null}
                    nodeId={view.node.node_id}
                    disabled={reading || busy || !!confirmation || !!change}
                  />
                  {running && <Link to="/users">{t("service.users")}</Link>}
                  {running && (
                    <Typography.Text type="secondary">
                      {t("service.notTested")}
                    </Typography.Text>
                  )}
                </Space>
              )}
          </Flex>
        </ProCard>
        {error && (
          <Alert type="error" showIcon title={t(errorMessage(error))} />
        )}
        {status?.mode === "startup" && (
          <Alert type="info" showIcon title={t("service.startup")} />
        )}
        {view?.owner.controller_node_id && (
          <Alert type="warning" showIcon title={t("service.delegated")} />
        )}
        {changes.issue() && (
          <Alert
            type="warning"
            showIcon
            title={t("control.changeStorageBlocked")}
          />
        )}
        {change && !own && (
          <Alert
            type="warning"
            showIcon
            title={t("service.otherChange")}
            action={<Link to="/nodes">{t("menu.nodes")}</Link>}
          />
        )}
        {own && (
          <Alert
            type="warning"
            showIcon
            title={t(following ? "service.following" : "service.unconfirmed")}
            description={
              <Space orientation="vertical">
                <Typography.Text>
                  {t(following ? "service.followingHint" : "service.noReplay")}
                </Typography.Text>
                {receipt && !following && (
                  <Typography.Text>
                    {t(`service.receipt.${receipt.state}`)}
                  </Typography.Text>
                )}
                <Space wrap>
                  <Button
                    disabled={busy || reading || own.phase === "pending"}
                    onClick={() => void refresh(false, true)}
                  >
                    {t("service.inspect")}
                  </Button>
                  <Button
                    disabled={
                      busy ||
                      reading ||
                      own.phase === "pending" ||
                      own.observation?.generation !== epoch ||
                      receipt?.state === "pending"
                    }
                    onClick={() =>
                      void changes.continue(own.token, epoch, current)
                    }
                  >
                    {t("service.acknowledge")}
                  </Button>
                </Space>
              </Space>
            }
          />
        )}
        {!own && receipt && (
          <Alert
            showIcon
            type={receipt.state === "applied" ? "success" : "warning"}
            title={t(`service.receipt.${receipt.state}`)}
          />
        )}
        <Form
          form={form}
          layout="vertical"
          disabled={blocked || !!confirmation}
          onValuesChange={() => {
            setEdited(true);
            setInvalid(false);
          }}
          onFinish={(values) => propose(true, values)}
          onFinishFailed={({ errorFields }) => {
            const first = errorFields[0]?.name;
            if (first && first[0] !== "listeners" && !expanded.length) {
              setExpanded(["limits"]);
              requestAnimationFrame(() =>
                form.scrollToField(first, { focus: true }),
              );
            }
          }}
        >
          {status?.mode === "web" && (
            <ProCard
              title={
                <Space wrap>
                  {t("service.configuration")}
                  {edited && <Tag color="gold">{t("service.draft")}</Tag>}
                </Space>
              }
              variant="outlined"
              extra={
                runtime &&
                status.saved.configuration && (
                  <Typography.Text type="secondary">
                    {t(
                      status.saved.enabled
                        ? "service.savedEnabled"
                        : "service.savedDisabled",
                      {
                        revision: status.saved.revision,
                      },
                    )}
                  </Typography.Text>
                )
              }
            >
              <Flex vertical gap={16}>
                {stale && (
                  <Alert type="warning" showIcon title={t("service.changed")} />
                )}
                <ListenerList disabled={blocked || !!confirmation} />
                <Collapse
                  activeKey={expanded}
                  onChange={setExpanded}
                  items={[
                    {
                      key: "limits",
                      label: t("service.limits"),
                      forceRender: true,
                      children: (
                        <Row gutter={16}>
                          {serviceLimits.map(([name, label]) => (
                            <Col key={name} xs={24} sm={8}>
                              <Form.Item
                                name={name}
                                label={t(label)}
                                rules={[{ required: true }]}
                              >
                                <InputNumber
                                  min={limits[name].minimum}
                                  max={limits[name].maximum}
                                  precision={0}
                                  className="full-width"
                                />
                              </Form.Item>
                            </Col>
                          ))}
                        </Row>
                      ),
                    },
                  ]}
                />
                {invalid && (
                  <Alert type="error" showIcon title={t("service.invalid")} />
                )}
                <Space wrap size={12}>
                  <Button
                    type="primary"
                    htmlType="submit"
                    loading={busy && operation?.enabled === true}
                    disabled={blocked || !!confirmation || stale}
                  >
                    {submitLabel}
                  </Button>
                  {(edited || stale) && (
                    <Button
                      disabled={busy || reading || !!confirmation}
                      onClick={() => void refresh(true)}
                    >
                      {t(
                        status.saved.configuration
                          ? "service.reload"
                          : "service.reset",
                      )}
                    </Button>
                  )}
                  {!status.saved.configuration && (
                    <Typography.Text type="secondary">
                      {t("service.defaultEgress")}
                    </Typography.Text>
                  )}
                </Space>
              </Flex>
            </ProCard>
          )}
        </Form>
        <Modal
          open={confirmation !== null}
          title={t(
            confirmation?.enabled
              ? running
                ? "service.confirmApply"
                : "service.confirmStart"
              : "service.confirmStop",
          )}
          onCancel={() => setConfirmation(null)}
          onOk={() => void apply()}
          okText={confirmation?.enabled ? submitLabel : t("service.stop")}
          okButtonProps={{ disabled: blocked, danger: !confirmation?.enabled }}
          cancelText={t("account.password.cancel")}
        >
          {confirmation && (
            <Flex vertical gap={12}>
              <ListenerAddresses
                listeners={
                  !confirmation.enabled && running
                    ? runtime.listeners
                    : confirmation.configuration.listeners
                }
              />
              {confirmation.enabled ? (
                <>
                  {running && (
                    <Typography.Text strong>
                      {t("service.drain")}
                    </Typography.Text>
                  )}
                  <Typography.Text>{t("service.startWarning")}</Typography.Text>
                  {confirmation.configuration.listeners.some(
                    ({ protocol }) =>
                      protocol === "http" ||
                      protocol === "socks5" ||
                      protocol === "auto",
                  ) && (
                    <Alert
                      type="warning"
                      showIcon
                      title={t("service.plaintext")}
                    />
                  )}
                </>
              ) : (
                <>
                  <Typography.Text>{t("service.stopWarning")}</Typography.Text>
                  {(edited || stale) && (
                    <Typography.Text strong>
                      {t("service.stopDraft")}
                    </Typography.Text>
                  )}
                </>
              )}
            </Flex>
          )}
        </Modal>
      </Space>
    </PageContainer>
  );
}
export default function ServicePage() {
  const { controller } = useManagement();
  return <LiveService key={controller.generation()} />;
}
