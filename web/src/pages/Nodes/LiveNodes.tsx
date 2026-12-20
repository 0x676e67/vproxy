import { resourcesHref, scopeHref, trafficHref } from "../../routing/scope";
import { PageContainer, ProCard } from "@ant-design/pro-components";
import { Link } from "@umijs/max";
import {
  Alert,
  Button,
  Checkbox,
  Collapse,
  Descriptions,
  Empty,
  Form,
  Input,
  Modal,
  Space,
  Tag,
  Typography,
} from "antd";
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import {
  apiError,
  ApiError,
  type ManagementClient,
  type NodeView,
} from "../../api/client";
import { errorMessage, policyState } from "../../api/messages";
import { canonicalId, targetFilter, type PolicyStatus } from "../../api/proxy";
import { fieldRule } from "../../components/fieldRule";
import {
  TARGET_PAGE_SIZE,
  type TargetState,
  targetEligible,
  policyOwner,
  type Target,
  type TargetPage,
} from "../../api/targets";
import { queries, schemas } from "../../api/contract";
import { useManagement } from "../../auth/context";
import type { Intent, Scope } from "../../auth/node-changes";
import type { SessionWork } from "../../auth/session";
import { useMessages } from "../../hooks/useMessages";
import TargetForm from "./TargetForm";
import CursorPager, { useCursorPages } from "../../components/CursorPager";
import CapabilityButton from "../../components/Presets/Capability";
import EndpointButton from "../../components/Connections/Endpoints";
import NodeSetupGuide from "./NodeSetupGuide";
import FirstUse from "./FirstUse";
import NodeOperations from "./NodeOperations";
import CertificateStatus from "./CertificateStatus";
import MaintenanceStatus from "./MaintenanceStatus";
import RuntimeStatus from "./RuntimeStatus";
import ChangeReview from "./ChangeReview";

type ControlEdit = Extract<Intent, { kind: "owner" | "target" }>;
const targetAction = {
  active: "pause",
  paused: "resume",
  retired: "reactivate",
} as const satisfies Record<TargetState, string>;

type Confirmation =
  | { action: "takeover"; expectedEpoch: string }
  | { action: (typeof targetAction)[TargetState] | "retire"; target: Target };
type Editor =
  | { kind: "setup"; target: Target | null }
  | { kind: "configure"; target: Target }
  | { kind: "grant"; expectedEpoch: string }
  | ({ kind: "confirm" } & Confirmation);

async function readController(
  client: ManagementClient,
  signal: AbortSignal,
  expectedNodeId?: string,
) {
  const node = await client.node(signal);
  if (expectedNodeId !== undefined && node.node_id !== expectedNodeId)
    throw new ApiError("format");
  const policy = await client.policy(null, signal);
  if (policy.node_id !== node.node_id) throw new ApiError("format");
  return { node, policy };
}

export default function LiveNodes() {
  const { controller, state } = useManagement();
  const { t } = useMessages();
  const epoch = controller.generation();
  const changes = controller.nodeChanges;
  useSyncExternalStore(changes.subscribe, changes.snapshot);
  const administratorId = state.session?.administrator.id;
  const [view, setView] = useState<{
    node: NodeView | null;
    policy: PolicyStatus | null;
    targets: TargetPage | null;
    loading: boolean;
  }>({ node: null, policy: null, targets: null, loading: true });
  const [error, setError] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const [includeRetired, setIncludeRetired] = useState(false);
  const pages = useCursorPages();
  const { reset } = pages;
  const [search, setSearch] = useState({
    epoch,
    draft: "",
    value: "",
    invalid: false,
  });
  // A changed session cannot send a prior administrator's filter/cursor before
  // the reset effect runs. Draft edits alone never request another page.
  const filter = search.epoch === epoch ? search.value : "";
  const [dialog, setDialog] = useState<
    (Editor & { epoch: number; id: number }) | null
  >(null);
  const editor = dialog?.epoch === epoch && !state.busy ? dialog : null;
  const [grantForm] = Form.useForm();
  const read = useRef<AbortController | null>(null);
  const write = useRef<AbortController | null>(null);
  const editorId = useRef(0);
  const mounted = useRef(false);
  const lastNode = useRef<string | null>(null);
  const nodeId = view.node?.node_id ?? lastNode.current;
  const scope: Scope | null =
    state.session && nodeId
      ? {
          administratorId: state.session.administrator.id,
          nodeId,
        }
      : null;
  const change = scope ? changes.find(scope) : null;
  const drains = scope ? changes.pendingDrains(scope) : [];
  const pendingTarget = change
    ? "targetId" in change.intent
      ? change.intent.targetId
      : null
    : undefined;
  const storageIssue = changes.issue();
  function closeEditor() {
    editorId.current++;
    setDialog(null);
  }
  function openEditor(selection: Editor) {
    if (
      !scope ||
      !mounted.current ||
      state.busy ||
      view.loading ||
      !view.node ||
      error ||
      epoch !== controller.generation() ||
      read.current ||
      write.current ||
      !changes.available(scope)
    )
      return;
    if (selection.kind === "grant") grantForm.resetFields();
    setDialog({ ...selection, epoch, id: ++editorId.current });
  }
  const cursor = search.epoch === epoch ? pages.cursor : undefined;
  const refresh = useCallback(
    (preserveError = false) => {
      const session = state.session;
      if (!session || state.busy || write.current) return;
      if (lastNode.current) {
        const prior = changes.find({
          administratorId: session.administrator.id,
          nodeId: lastNode.current,
        });
        if (prior) changes.invalidateObservation(prior.token);
      }
      read.current?.abort();
      const request = new AbortController();
      read.current = request;
      if (!preserveError) {
        setError(null);
      }
      setView((current) => ({ ...current, loading: true }));
      void controller
        .resource(
          session,
          async (client, _csrf, signal) => {
            const { node, policy } = await readController(client, signal);
            const targets = await client.targets(
              {
                after: cursor,
                limit: TARGET_PAGE_SIZE,
                include_retired: includeRetired,
                q: filter || undefined,
              },
              signal,
            );
            return { node, policy, targets };
          },
          request.signal,
        )
        .then((result) => {
          if (!request.signal.aborted && epoch === controller.generation()) {
            // A remounted page learns its node only after this read. Its ordinary
            // listing must not preserve an earlier precise review of a change.
            const prior = changes.find({
              administratorId: session.administrator.id,
              nodeId: result.node.node_id,
            });
            if (prior) changes.invalidateObservation(prior.token);
            lastNode.current = result.node.node_id;
            setView({ ...result, loading: false });
          }
        })
        .catch((error) => {
          if (!request.signal.aborted && epoch === controller.generation()) {
            setError(apiError(error));
            setView({
              node: null,
              policy: null,
              targets: null,
              loading: false,
            });
          }
        })
        .finally(() => {
          if (read.current === request) read.current = null;
        });
    },
    [
      controller,
      changes,
      state.session,
      state.busy,
      epoch,
      cursor,
      includeRetired,
      filter,
    ],
  );
  useEffect(() => {
    refresh();
    return () => {
      read.current?.abort();
    };
  }, [refresh]);
  useEffect(() => {
    mounted.current = true;
    closeEditor();
    setSearch({ epoch, draft: "", value: "", invalid: false });
    reset();
    return () => {
      mounted.current = false;
      editorId.current++;
      write.current?.abort();
    };
  }, [epoch, reset]);
  const runChange = async <T,>(
    intent: ControlEdit,
    work: SessionWork<T>,
    id: number,
    external?: AbortSignal,
  ): Promise<T | undefined> => {
    const session = state.session;
    if (
      !session ||
      !scope ||
      !view.node ||
      error ||
      state.busy ||
      read.current ||
      write.current ||
      !mounted.current ||
      id !== editorId.current ||
      epoch !== controller.generation() ||
      external?.aborted
    )
      return undefined;
    const request = new AbortController();
    const signal = external
      ? AbortSignal.any([request.signal, external])
      : request.signal;
    write.current = request;
    const current = () =>
      mounted.current &&
      write.current === request &&
      controller.generation() === epoch &&
      editorId.current === id &&
      lastNode.current === scope.nodeId;
    setBusy(true);
    setError(null);
    try {
      return await controller.submitNode(
        session,
        { scope, intent, signal, current },
        work,
      );
    } catch (failure) {
      // The journal owns the error for a dispatched write.
      if (current() && !signal.aborted && !changes.find(scope))
        setError(apiError(failure));
      return undefined;
    } finally {
      if (write.current === request) {
        write.current = null;
        if (mounted.current) setBusy(false);
      }
    }
  };
  const mutate = async (
    intent: ControlEdit,
    work: SessionWork,
    id: number,
  ): Promise<boolean> => {
    const result = await runChange(intent, work, id);
    if (
      result === undefined ||
      !mounted.current ||
      id !== editorId.current ||
      epoch !== controller.generation()
    )
      return false;
    closeEditor();
    refresh();
    return true;
  };
  const submitConfirmation = (proposal: Confirmation & { id: number }) => {
    const { action, id } = proposal;
    if (action === "takeover")
      return mutate(
        {
          kind: "owner",
          action,
          controllerId: null,
          expectedEpoch: proposal.expectedEpoch,
        },
        (client, csrf, signal) =>
          client.setOwner(null, proposal.expectedEpoch, csrf, signal),
        id,
      );
    const { target } = proposal;
    const next =
      action === "retire"
        ? "retired"
        : action === "pause"
          ? "paused"
          : "active";
    return mutate(
      {
        kind: "target",
        action,
        targetId: target.node_id,
        expectedRevision: target.revision,
      },
      (client, csrf, signal) => client.targetState(target, next, csrf, signal),
      id,
    );
  };
  const reviewCurrent = async () => {
    const session = state.session;
    if (
      !session ||
      !scope ||
      !change ||
      change.phase === "pending" ||
      state.busy ||
      read.current ||
      write.current ||
      epoch !== controller.generation()
    )
      return;
    closeEditor();
    changes.invalidateObservation(change.token);
    const targetId =
      change.intent.kind === "target" ? change.intent.targetId : null;
    const request = new AbortController();
    read.current = request;
    setError(null);
    setView((current) => ({ ...current, loading: true }));
    try {
      const observation = await controller.resource(
        session,
        async (client, _csrf, signal) => {
          const { node, policy } = await readController(
            client,
            signal,
            scope.nodeId,
          );
          let target: Target | null = null;
          if (targetId !== null) {
            try {
              target = await client.target(targetId, signal);
            } catch (failure) {
              const error = apiError(failure);
              if (!(
                error.kind === "server" &&
                error.status === 404 &&
                error.code === "resource_not_found"
              ))
                throw error;
            }
          }
          return {
            generation: epoch,
            owner: policyOwner(policy),
            policy,
            target,
            node,
          };
        },
        request.signal,
      );
      if (
        !request.signal.aborted &&
        epoch === controller.generation() &&
        changes.find(scope)?.token === change.token
      ) {
        changes.observe(change.token, observation);
        setView((current) => ({
          ...current,
          node: observation.node,
          policy: observation.policy,
          loading: false,
          targets:
            current.targets && targetId !== null
              ? {
                  ...current.targets,
                  items: current.targets.items.flatMap((target) =>
                    target.node_id !== targetId
                      ? [target]
                      : observation.target
                        ? [observation.target]
                        : [],
                  ),
                }
              : current.targets,
        }));
      }
    } catch (failure) {
      if (!request.signal.aborted && epoch === controller.generation()) {
        setError(apiError(failure));
        setView((current) => ({ ...current, loading: false }));
      }
    } finally {
      if (read.current === request) read.current = null;
    }
  };
  const continueChange = async () => {
    const session = state.session;
    if (
      !session ||
      !scope ||
      !change ||
      state.busy ||
      read.current ||
      write.current ||
      error ||
      !mounted.current ||
      epoch !== controller.generation()
    )
      return;
    const request = new AbortController();
    write.current = request;
    const id = editorId.current;
    const current = () =>
      mounted.current &&
      write.current === request &&
      !request.signal.aborted &&
      controller.generation() === epoch &&
      controller.snapshot().session === session &&
      !controller.snapshot().busy &&
      editorId.current === id &&
      lastNode.current === scope.nodeId;
    setBusy(true);
    try {
      if (await changes.continue(change.token, epoch, current)) {
        if (!current()) return;
        closeEditor();
        setError(null);
      }
    } finally {
      if (write.current === request) {
        write.current = null;
        if (mounted.current) setBusy(false);
      }
    }
  };
  const readDisabled =
    busy || state.busy || view.loading || change?.phase === "pending";
  const disabled =
    readDisabled ||
    !!error ||
    !view.node ||
    !scope ||
    !changes.available(scope);
  function searchTargets(value: string, retired = includeRetired) {
    if (
      readDisabled ||
      read.current ||
      write.current ||
      epoch !== controller.generation()
    )
      return;
    let query: string;
    try {
      query = targetFilter(value);
    } catch {
      setSearch({
        epoch,
        value: filter,
        draft: value,
        invalid: true,
      });
      return;
    }
    closeEditor();
    setIncludeRetired(retired);
    setSearch({ epoch, value: query, draft: query, invalid: false });
    reset();
    if (query === filter && pages.page === 1 && retired === includeRetired)
      refresh();
  }
  const notice = change?.error ? (
    <Alert
      type="error"
      showIcon
      title={t(errorMessage(change.error))}
      description={t(
        change.phase === "rejected"
          ? "users.operationRejected"
          : "users.mutationUncertain",
      )}
    />
  ) : null;
  const owner = view.policy && policyOwner(view.policy);
  return (
    <PageContainer
      className="management-page"
      title={t("nodes.title")}
      content={t("control.nodesDescription")}
      extra={
        <Space wrap>
          <Button
            loading={view.loading}
            disabled={busy || change?.phase === "pending"}
            onClick={() => refresh()}
          >
            {t("nodes.refresh")}
          </Button>
          <Button
            type="primary"
            disabled={disabled || !view.node}
            onClick={() => openEditor({ kind: "setup", target: null })}
          >
            {t("setup.title")}
          </Button>
        </Space>
      }
    >
      <Space orientation="vertical" size={16} className="full-width">
        {change && (
          <ChangeReview
            change={change}
            epoch={epoch}
            reading={view.loading}
            blocked={busy || state.busy}
            readFailed={!!error}
            read={() => void reviewCurrent()}
            proceed={() => void continueChange()}
          />
        )}
        {change?.intent.kind === "proxy-service" && (
          <Alert
            type="warning"
            showIcon
            title={t("service.unconfirmed")}
            action={<Link to="/service">{t("service.inspect")}</Link>}
          />
        )}
        {drains.length > 0 && (
          <Alert
            type="warning"
            showIcon
            title={t("runtime.retained")}
            description={
              <Space wrap>
                {drains.map((peer) =>
                  peer === null ? (
                    <Typography.Text key="local" className="managed-identifier">
                      {nodeId}
                    </Typography.Text>
                  ) : (
                    <Button
                      key={peer}
                      disabled={readDisabled}
                      onClick={() => searchTargets(peer, true)}
                    >
                      {t("runtime.locate")}{" "}
                      <span className="managed-identifier">{peer}</span>
                    </Button>
                  ),
                )}
              </Space>
            }
          />
        )}
        {storageIssue && (
          <Alert
            type="warning"
            showIcon
            title={t("control.changeStorageBlocked")}
            description={t(`control.changeStorage.${storageIssue}`)}
          />
        )}
        {scope && !change && !storageIssue && !changes.available(scope) && (
          <Alert type="warning" showIcon title={t("control.changeCapacity")} />
        )}
        {!scope &&
          administratorId &&
          changes
            .snapshot()
            .some(
              (record) => record.scope.administratorId === administratorId,
            ) && (
            <Alert
              type="warning"
              showIcon
              title={t("control.changeIdentityPending")}
            />
          )}
        {error && (
          <Alert
            type="error"
            showIcon
            title={t(errorMessage(error))}
            action={<Button onClick={() => refresh()}>{t("api.retry")}</Button>}
          />
        )}
        {owner?.controller_node_id && (
          <Alert
            type="warning"
            showIcon
            title={t("control.locallyManaged")}
            description={t("control.ownerHint")}
          />
        )}
        <div className="node-local">
          {!view.node && (
            <ProCard
              className="node-card live-node-card"
              title={t("node.local")}
              variant="outlined"
            >
              <FirstUse policy={null} unavailable />
            </ProCard>
          )}
          {view.node && (
            <ProCard
              className="node-card live-node-card"
              title={
                <Space wrap>
                  <Typography.Title level={2} className="node-title">
                    {view.node.name}
                  </Typography.Title>
                  <Tag color="blue">{t("node.local")}</Tag>
                </Space>
              }
              variant="outlined"
              extra={<Tag>{t("node.apiReadSuccess")}</Tag>}
            >
              <Space orientation="vertical" size={16} className="full-width">
                <Descriptions
                  className="management-node-summary"
                  layout="vertical"
                  column={{ xs: 1, sm: 2, lg: 3 }}
                  items={[
                    {
                      key: "runtime",
                      label: t("users.proxyState"),
                      children: view.policy ? t(policyState(view.policy)) : "—",
                    },
                    {
                      key: "server-ip",
                      label: t("control.serverIp"),
                      children: t("control.serverIpUnregistered"),
                    },
                    {
                      key: "egress-ip",
                      label: t("control.egressIp"),
                      children: t("control.egressUnknown"),
                    },
                  ]}
                />
                <div className="management-node-actions">
                  <Link to="/service">{t("service.title")}</Link>
                  <EndpointButton
                    peer={null}
                    nodeId={view.node.node_id}
                    disabled={disabled}
                  />
                  <Link to="/users">{t("control.manageUsers")}</Link>
                  <Link to={resourcesHref()}>{t("control.manageIps")}</Link>
                  <Link to={trafficHref({ kind: "node" })}>
                    {t("traffic.open")}
                  </Link>
                </div>
                <FirstUse
                  policy={view.policy}
                  unavailable={disabled || !!error}
                />
                <NodeOperations
                  identity={`${epoch}:${view.node.node_id}`}
                  pending={pendingTarget === null}
                >
                  <CertificateStatus
                    disabled={disabled}
                    nodeId={view.node.node_id}
                  />
                  <MaintenanceStatus
                    localNodeId={view.node.node_id}
                    target={null}
                    unavailable={busy || state.busy || view.loading || !!error}
                  />
                  <RuntimeStatus
                    localNodeId={view.node.node_id}
                    target={null}
                    unavailable={busy || state.busy || view.loading || !!error}
                  />
                  <Collapse
                    ghost
                    items={[
                      {
                        key: "details",
                        label: t("control.nodeDetails"),
                        children: (
                          <Space orientation="vertical" className="full-width">
                            <Typography.Text type="secondary">
                              {t("control.healthUnknown")}
                            </Typography.Text>
                            <Typography.Text className="managed-identifier">
                              {view.node.node_id}
                            </Typography.Text>
                            <Typography.Text type="secondary">
                              v{view.node.version} · {view.node.os} /{" "}
                              {view.node.arch}
                            </Typography.Text>

                            <Descriptions
                              column={1}
                              items={[
                                {
                                  key: "saved",
                                  label: t("users.savedRevision"),
                                  children: view.policy?.saved_revision ?? "—",
                                },
                                {
                                  key: "applied",
                                  label: t("users.appliedRevision"),
                                  children:
                                    view.policy?.applied_revision ?? "—",
                                },
                              ]}
                            />
                            <CapabilityButton peer={null} disabled={disabled} />
                          </Space>
                        ),
                      },
                    ]}
                  />

                  <Collapse
                    size="small"
                    items={[
                      {
                        key: "registration",
                        label: t("control.registrationHelp"),
                        children: (
                          <>
                            <Typography.Paragraph>
                              {t("control.registryNotice")}
                            </Typography.Paragraph>
                            {t("control.grantRequired")}
                          </>
                        ),
                      },
                    ]}
                  />
                  <Collapse
                    className="management-node-control"
                    items={[
                      {
                        key: "owner",
                        label: t("control.localOwner"),
                        children: (
                          <div>
                            <Descriptions
                              column={{ xs: 1, sm: 2 }}
                              items={[
                                {
                                  key: "owner",
                                  label: t("control.controller"),
                                  children: owner
                                    ? (owner.controller_node_id ??
                                      t("control.localScope"))
                                    : "—",
                                },
                                {
                                  key: "epoch",
                                  label: t("control.epoch"),
                                  children: owner?.epoch ?? "—",
                                },
                              ]}
                            />
                            <Typography.Paragraph type="secondary">
                              {t("control.ownerHint")}
                            </Typography.Paragraph>
                            <Space wrap>
                              <Button
                                disabled={disabled || !owner}
                                onClick={() =>
                                  owner &&
                                  openEditor({
                                    kind: "grant",
                                    expectedEpoch: owner.epoch,
                                  })
                                }
                              >
                                {t("control.grant")}
                              </Button>
                              <Button
                                danger
                                disabled={
                                  disabled || !owner?.controller_node_id
                                }
                                onClick={() =>
                                  owner &&
                                  openEditor({
                                    kind: "confirm",
                                    action: "takeover",
                                    expectedEpoch: owner.epoch,
                                  })
                                }
                              >
                                {t("control.takeover")}
                              </Button>
                            </Space>
                          </div>
                        ),
                      },
                    ]}
                  />
                </NodeOperations>
              </Space>
            </ProCard>
          )}
        </div>
        {view.targets && !view.targets.controller_available && (
          <Alert type="warning" showIcon title={t("control.tlsUnavailable")} />
        )}
        <Typography.Title level={2} className="management-section-title">
          {t("control.registeredNodes")}
        </Typography.Title>
        <div className="node-filter-tools">
          <Input.Search
            className="node-filter"
            aria-label={t("control.searchNodes")}
            placeholder={t("control.searchNodes")}
            enterButton={t("users.searchSubmit")}
            allowClear
            maxLength={queries["/targets"].q.maxLength}
            value={search.epoch === epoch ? search.draft : ""}
            disabled={readDisabled}
            status={
              search.epoch === epoch && search.invalid ? "error" : undefined
            }
            onChange={(event) => {
              const draft = event.target.value;
              // Search's clear action calls onSearch before onChange. Retain
              // that queued filter change instead of restoring this render's value.
              setSearch((current) => ({
                epoch,
                value: current.epoch === epoch ? current.value : "",
                draft,
                invalid: false,
              }));
            }}
            onSearch={(value) => searchTargets(value)}
          />
          <Checkbox
            checked={includeRetired}
            disabled={readDisabled}
            onChange={(event) => {
              setIncludeRetired(event.target.checked);
              reset();
            }}
          >
            {t("control.includeRetired")}
          </Checkbox>
        </div>
        {search.epoch === epoch && search.invalid && (
          <Alert type="error" showIcon title={t("control.searchInvalid")} />
        )}
        <div className="node-grid">
          {view.targets?.items.map((target) => (
            <ProCard
              key={target.node_id}
              className="node-card live-node-card"
              title={
                <Typography.Title level={3} className="node-title">
                  {target.name}
                </Typography.Title>
              }
              variant="outlined"
              extra={
                <Tag color={target.rollback_detected ? "warning" : "default"}>
                  {t(
                    target.rollback_detected
                      ? "control.rollback"
                      : `control.${target.state}`,
                  )}
                </Tag>
              }
            >
              <Space orientation="vertical" className="full-width">
                <Descriptions
                  className="management-node-summary"
                  layout="vertical"
                  column={{ xs: 1, sm: 2 }}
                  items={[
                    {
                      key: "server-ip",
                      label: t("control.serverIp"),
                      children: target.server_ip ? (
                        <Typography.Text className="managed-identifier">
                          {target.server_ip}
                        </Typography.Text>
                      ) : (
                        t("control.serverIpUnregistered")
                      ),
                    },
                    {
                      key: "egress-ip",
                      label: t("control.egressIp"),
                      children: t("control.egressUnknown"),
                    },
                  ]}
                />
                <Typography.Text type="secondary">
                  {t("control.targetUnknown")}
                </Typography.Text>
                <div className="management-node-actions">
                  <EndpointButton
                    peer={target.node_id}
                    nodeId={target.node_id}
                    disabled={disabled || !targetEligible(target)}
                  />
                  <Link to={scopeHref("/users", target.node_id)}>
                    {t("control.manageUsers")}
                  </Link>
                  <Link to={resourcesHref(target.node_id)}>
                    {t("control.manageIps")}
                  </Link>
                  <Link to={trafficHref({ kind: "node" }, target.node_id)}>
                    {t("traffic.open")}
                  </Link>
                </div>
                <NodeOperations
                  identity={`${epoch}:${target.node_id}`}
                  pending={
                    pendingTarget === target.node_id ||
                    drains.includes(target.node_id)
                  }
                >
                  <Typography.Text type="secondary">
                    {t("control.egressHint")}
                  </Typography.Text>
                  {view.node && (
                    <MaintenanceStatus
                      localNodeId={view.node.node_id}
                      target={target}
                      unavailable={
                        busy || state.busy || view.loading || !!error
                      }
                    />
                  )}
                  {view.node && (
                    <RuntimeStatus
                      localNodeId={view.node.node_id}
                      target={target}
                      unavailable={
                        busy || state.busy || view.loading || !!error
                      }
                    />
                  )}
                  <Collapse
                    ghost
                    items={[
                      {
                        key: "details",
                        label: t("control.nodeDetails"),
                        children: (
                          <Space orientation="vertical" className="full-width">
                            <Typography.Text className="managed-identifier">
                              {target.node_id}
                            </Typography.Text>
                            <Typography.Text
                              className="managed-identifier"
                              type="secondary"
                            >
                              {target.origin}
                            </Typography.Text>
                            <Descriptions
                              column={1}
                              items={[
                                {
                                  key: "revision",
                                  label: t("control.configRevision"),
                                  children: target.revision,
                                },
                                {
                                  key: "epoch",
                                  label: t("control.observedEpoch"),
                                  children: target.observed?.epoch ?? "—",
                                },
                                {
                                  key: "policy",
                                  label: t("control.observedPolicy"),
                                  children:
                                    target.observed?.policy_revision ?? "—",
                                },
                              ]}
                            />

                            <Space wrap>
                              <Button
                                disabled={disabled || !view.node}
                                onClick={() =>
                                  openEditor({ kind: "setup", target })
                                }
                              >
                                {t("setup.continue")}
                              </Button>
                              <Button
                                disabled={disabled}
                                onClick={() =>
                                  openEditor({ kind: "configure", target })
                                }
                              >
                                {t("control.editTarget")}
                              </Button>
                              {(
                                [targetAction[target.state], "retire"] as const
                              ).map((action) => (
                                <Button
                                  key={action}
                                  danger={action === "retire"}
                                  disabled={
                                    disabled ||
                                    (action === "retire" &&
                                      target.state === "retired")
                                  }
                                  onClick={() =>
                                    openEditor({
                                      kind: "confirm",
                                      action,
                                      target,
                                    })
                                  }
                                >
                                  {t(`control.${action}`)}
                                </Button>
                              ))}
                              <CapabilityButton
                                peer={target.node_id}
                                disabled={disabled}
                              />
                            </Space>
                          </Space>
                        ),
                      },
                    ]}
                  />
                </NodeOperations>
              </Space>
            </ProCard>
          ))}
        </div>
        {!view.loading && filter && view.targets?.items.length === 0 && (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={t("control.searchEmpty")}
          />
        )}
        <CursorPager
          pages={pages}
          next={view.targets?.next_cursor}
          disabled={readDisabled}
        />
      </Space>
      {editor?.kind === "setup" && view.node && (
        <NodeSetupGuide
          key={`${view.node.node_id}:${editor.id}`}
          node={view.node}
          target={editor.target}
          controllerAvailable={view.targets?.controller_available ?? false}
          register={(value, signal) =>
            runChange(
              {
                kind: "target",
                action: "register",
                targetId: value.node_id,
                expectedRevision: null,
              },
              (client, csrf, request) =>
                client.configureTarget(value, null, csrf, request),
              editor.id,
              signal,
            )
          }
          close={closeEditor}
          registered={() => refresh()}
        />
      )}
      {editor?.kind === "configure" && (
        <TargetForm
          key={editor.id}
          target={editor.target}
          busy={busy}
          blocked={!!change}
          notice={notice}
          close={() => !busy && closeEditor()}
          submit={(value) =>
            mutate(
              {
                kind: "target",
                action: "configure",
                targetId: value.node_id,
                expectedRevision: editor.target.revision,
              },
              (client, csrf, signal) =>
                client.configureTarget(
                  value,
                  editor.target.revision,
                  csrf,
                  signal,
                ),
              editor.id,
            )
          }
        />
      )}
      {editor?.kind === "grant" && (
        <Modal
          open
          mask={{ closable: false }}
          title={t("control.grant")}
          okText={t("users.confirm")}
          cancelText={t("users.cancel")}
          confirmLoading={busy}
          okButtonProps={{ disabled: !!change }}
          closable={!busy}
          onCancel={() => !busy && closeEditor()}
          onOk={() => grantForm.submit()}
          destroyOnHidden
        >
          <Alert type="warning" showIcon title={t("control.grantHint")} />
          {notice}
          <Form
            form={grantForm}
            layout="vertical"
            preserve={false}
            disabled={busy || !!change}
            onFinish={({ controller_node_id }) =>
              void mutate(
                {
                  kind: "owner",
                  action: "grant",
                  controllerId: controller_node_id,
                  expectedEpoch: editor.expectedEpoch,
                },
                (client, csrf, signal) =>
                  client.setOwner(
                    controller_node_id,
                    editor.expectedEpoch,
                    csrf,
                    signal,
                  ),
                editor.id,
              )
            }
          >
            <Form.Item
              name="controller_node_id"
              label={t("control.nodeId")}
              rules={[fieldRule(canonicalId, t("control.idRule"))]}
            >
              <Input maxLength={schemas.Id.maxLength} autoComplete="off" />
            </Form.Item>
          </Form>
        </Modal>
      )}
      {editor?.kind === "confirm" && (
        <Modal
          open
          mask={{ closable: false }}
          title={t(`control.${editor.action}`)}
          okText={t("users.confirm")}
          cancelText={t("users.cancel")}
          confirmLoading={busy}
          okButtonProps={{ disabled: !!change }}
          closable={!busy}
          onCancel={() => !busy && closeEditor()}
          onOk={() => void submitConfirmation(editor)}
        >
          {notice}
          <Typography.Paragraph>
            {t(
              `control.${editor.action === "resume" ? "pause" : editor.action}Hint`,
            )}
          </Typography.Paragraph>
        </Modal>
      )}
    </PageContainer>
  );
}
