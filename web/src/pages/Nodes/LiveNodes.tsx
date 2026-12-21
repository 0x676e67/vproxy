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
  Flex,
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
import type { Intent, NodeChange, Scope } from "../../auth/node-changes";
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
import RuntimeStatus from "./RuntimeStatus";
import ChangeReview from "./ChangeReview";
import "./nodes.css";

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
  | { kind: "setup"; target: Target | null; instructions?: boolean }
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

async function readReviewedTarget(
  client: ManagementClient,
  id: string,
  signal: AbortSignal,
) {
  try {
    return await client.target(id, signal);
  } catch (failure) {
    const error = apiError(failure);
    if (
      error.kind === "server" &&
      error.status === 404 &&
      error.code === "resource_not_found"
    )
      return null;
    throw error;
  }
}

export default function LiveNodes() {
  const { controller, state } = useManagement();
  const { t } = useMessages();
  const epoch = controller.generation();
  const changes = controller.nodeChanges;
  useSyncExternalStore(changes.subscribe, changes.snapshot);
  const administratorId = state.session?.administrator.id;
  const [view, setView] = useState<{
    node: NodeView;
    policy: PolicyStatus;
    targets: TargetPage | null;
  } | null>(null);
  const [loading, setLoading] = useState(true);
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
  const nodeId = view?.node.node_id ?? lastNode.current;
  const scope: Scope | null =
    administratorId && nodeId ? { administratorId, nodeId } : null;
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
      loading ||
      !view ||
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
  // Listing and explicit review share one read slot. Only a review reads the
  // exact target and grants permission to acknowledge the corresponding note.
  const refresh = useCallback(
    async (review?: NodeChange) => {
      const session = state.session;
      if (
        !session ||
        state.busy ||
        write.current ||
        epoch !== controller.generation()
      )
        return;
      if (review) {
        if (read.current || review.phase === "pending") return;
        closeEditor();
      }
      const invalidate = (nodeId: string) => {
        const previous = changes.find({
          administratorId: session.administrator.id,
          nodeId,
        });
        if (previous) changes.invalidateObservation(previous.token);
      };
      if (lastNode.current) invalidate(lastNode.current);
      read.current?.abort();
      const request = new AbortController();
      read.current = request;
      setError(null);
      setLoading(true);
      const current = () =>
        !request.signal.aborted && epoch === controller.generation();
      const targetId =
        review?.intent.kind === "target" ? review.intent.targetId : null;
      try {
        const result = await controller.resource(
          session,
          async (client, _csrf, signal) => {
            const local = await readController(
              client,
              signal,
              review?.scope.nodeId,
            );
            if (review) {
              const target = targetId
                ? await readReviewedTarget(client, targetId, signal)
                : null;
              return { ...local, review, target };
            }
            const targets = await client.targets(
              {
                after: cursor,
                limit: TARGET_PAGE_SIZE,
                include_retired: includeRetired,
                q: filter || undefined,
              },
              signal,
            );
            return { ...local, review: null, targets };
          },
          request.signal,
        );
        if (!current()) return;
        const { node, policy } = result;
        if (!result.review) {
          // A remount only learns its node after listing it.
          invalidate(node.node_id);
          lastNode.current = node.node_id;
          setView({ node, policy, targets: result.targets });
          return;
        }
        const { target } = result;
        if (
          !changes.observe(result.review.token, {
            generation: epoch,
            owner: policyOwner(policy),
            target,
          })
        )
          return;
        setView((previous) => {
          const targets = previous?.targets ?? null;
          if (!targets || !targetId) return { node, policy, targets };
          const items = targets.items.flatMap((row) =>
            row.node_id !== targetId ? [row] : target ? [target] : [],
          );
          return { node, policy, targets: { ...targets, items } };
        });
      } catch (failure) {
        if (!current()) return;
        setError(apiError(failure));
        if (!review) setView(null);
      } finally {
        if (read.current === request) {
          read.current = null;
          if (current()) setLoading(false);
        }
      }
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
  // Submitting and ending review share the editor's exclusive write slot.
  const runChange = async <T,>(
    id: number,
    action:
      { intent: ControlEdit; work: SessionWork<T> } | { review: NodeChange },
    external?: AbortSignal,
  ): Promise<T | undefined> => {
    const session = state.session;
    if (
      !session ||
      !scope ||
      !view ||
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
      !signal.aborted &&
      controller.generation() === epoch &&
      editorId.current === id &&
      lastNode.current === scope.nodeId;
    setBusy(true);
    try {
      if ("review" in action) {
        const valid = () =>
          current() &&
          controller.snapshot().session === session &&
          !controller.snapshot().busy;
        if (
          (await changes.continue(action.review.token, epoch, valid)) &&
          valid()
        )
          closeEditor();
        return undefined;
      }
      return await controller.submitNode(
        session,
        { scope, intent: action.intent, signal, current },
        action.work,
      );
    } catch (failure) {
      // The journal owns the error for a dispatched write.
      if (current() && !changes.find(scope)) setError(apiError(failure));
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
    const result = await runChange(id, { intent, work });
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
  const readDisabled =
    busy || state.busy || loading || change?.phase === "pending";
  const disabled =
    readDisabled || !!error || !view || !scope || !changes.available(scope);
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
  const runtimeBlocked = busy || state.busy || loading || !!error;
  const emptyRegistry =
    view?.targets?.items.length === 0 && !filter && pages.page === 1;

  function workspaceLinks(peer: string | null) {
    return (
      <>
        <Link to={scopeHref("/users", peer)}>{t("menu.users")}</Link>
        {peer === null && <Link to="/service">{t("service.title")}</Link>}
        <Link to={resourcesHref(peer)}>{t("menu.resources")}</Link>
        <Link to={trafficHref({ kind: "node" }, peer)}>
          {t("traffic.open")}
        </Link>
        <Link to={scopeHref("/alerts", peer)}>{t("menu.alerts")}</Link>
      </>
    );
  }

  return (
    <PageContainer
      className="management-page"
      title={t("nodes.title")}
      extra={
        <Space wrap>
          <Button
            loading={loading}
            disabled={busy || change?.phase === "pending"}
            onClick={() => refresh()}
          >
            {t("nodes.refresh")}
          </Button>
          <Button
            type="primary"
            disabled={disabled}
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
            reading={loading}
            blocked={busy || state.busy}
            readFailed={!!error}
            read={() => void refresh(change)}
            proceed={() => void runChange(editorId.current, { review: change })}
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
        {view?.policy.controller_node_id && (
          <Alert
            type="warning"
            showIcon
            title={t("control.locallyManaged")}
            description={t("control.ownerHint")}
          />
        )}
        <div className="node-local">
          {!view && (
            <ProCard
              className="node-card live-node-card"
              title={t("node.local")}
              variant="outlined"
            >
              <FirstUse policy={null} unavailable />
            </ProCard>
          )}
          {view && (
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
              extra={
                <Space wrap>
                  <Typography.Text type="secondary">
                    {t("users.proxyState")}
                  </Typography.Text>
                  <Typography.Text strong>
                    {t(
                      runtimeBlocked
                        ? "setup.firstUse.unread"
                        : policyState(view.policy),
                    )}
                  </Typography.Text>
                </Space>
              }
            >
              <Space orientation="vertical" size={12} className="full-width">
                <div className="management-node-actions node-workspaces">
                  {workspaceLinks(null)}
                  <EndpointButton
                    peer={null}
                    nodeId={view.node.node_id}
                    disabled={disabled}
                  />
                </div>
                <FirstUse
                  policy={view.policy}
                  unavailable={disabled}
                  initialSetup={emptyRegistry}
                />
                <NodeOperations
                  label={t("control.operations")}
                  forceRender
                  identity={`${epoch}:${view.node.node_id}`}
                  pending={pendingTarget === null}
                >
                  <div className="management-node-tools">
                    <CertificateStatus
                      disabled={disabled}
                      nodeId={view.node.node_id}
                    />
                    <RuntimeStatus
                      localNodeId={view.node.node_id}
                      target={null}
                      unavailable={runtimeBlocked}
                    />
                    <Collapse
                      ghost
                      items={[
                        {
                          key: "details",
                          label: t("control.nodeDetails"),
                          children: (
                            <Space
                              orientation="vertical"
                              className="full-width"
                            >
                              <Tag>{t("node.apiReadSuccess")}</Tag>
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
                                    key: "server-ip",
                                    label: t("control.serverIp"),
                                    children: t("control.serverIpUnregistered"),
                                  },
                                  {
                                    key: "egress-ip",
                                    label: t("control.egressIp"),
                                    children: t("control.egressUnknown"),
                                  },
                                  {
                                    key: "saved",
                                    label: t("users.savedRevision"),
                                    children: view.policy.saved_revision,
                                  },
                                  {
                                    key: "applied",
                                    label: t("users.appliedRevision"),
                                    children:
                                      view.policy.applied_revision ?? "—",
                                  },
                                ]}
                              />
                              <CapabilityButton
                                peer={null}
                                disabled={disabled}
                              />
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
                                    children:
                                      view.policy.controller_node_id ??
                                      t("control.localScope"),
                                  },
                                  {
                                    key: "epoch",
                                    label: t("control.epoch"),
                                    children: view.policy.controller_epoch,
                                  },
                                ]}
                              />
                              <Typography.Paragraph type="secondary">
                                {t("control.ownerHint")}
                              </Typography.Paragraph>
                              <Space wrap>
                                <Button
                                  disabled={disabled}
                                  onClick={() =>
                                    openEditor({
                                      kind: "grant",
                                      expectedEpoch:
                                        view.policy.controller_epoch,
                                    })
                                  }
                                >
                                  {t("control.grant")}
                                </Button>
                                <Button
                                  danger
                                  disabled={
                                    disabled || !view.policy.controller_node_id
                                  }
                                  onClick={() =>
                                    openEditor({
                                      kind: "confirm",
                                      action: "takeover",
                                      expectedEpoch:
                                        view.policy.controller_epoch,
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
                  </div>
                </NodeOperations>
              </Space>
            </ProCard>
          )}
        </div>
        {view?.targets && !view.targets.controller_available && (
          <Alert type="warning" showIcon title={t("control.tlsUnavailable")} />
        )}
        <Flex align="center" wrap gap={16}>
          <Typography.Title
            level={2}
            className="management-section-title"
            style={{ margin: 0 }}
          >
            {t("control.registeredNodes")}
          </Typography.Title>
          <div className="node-filter-tools" style={{ flex: "1 1 320px" }}>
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
        </Flex>
        {search.epoch === epoch && search.invalid && (
          <Alert type="error" showIcon title={t("control.searchInvalid")} />
        )}
        {view?.targets && view.targets.items.length > 0 && (
          <Typography.Text type="secondary">
            {t("control.targetUnknown")}
          </Typography.Text>
        )}
        {view?.targets?.items.map((target) => (
          <ProCard
            key={target.node_id}
            className="node-card live-node-card"
            variant="outlined"
          >
            <Flex vertical gap={8} role="group" aria-label={target.name}>
              <Flex
                justify="space-between"
                align="center"
                wrap
                gap={12}
                className="management-node-actions"
              >
                <Flex vertical gap={4} style={{ minWidth: 0 }}>
                  <Space wrap>
                    <Typography.Title level={3} className="node-title">
                      {target.name}
                    </Typography.Title>
                    <Tag
                      color={
                        target.rollback_detected || target.state === "paused"
                          ? "warning"
                          : "default"
                      }
                    >
                      {t(
                        target.rollback_detected
                          ? "control.rollback"
                          : `control.${target.state}`,
                      )}
                    </Tag>
                  </Space>
                  <Space wrap>
                    <Typography.Text
                      type="secondary"
                      className="managed-identifier"
                    >
                      {target.origin}
                    </Typography.Text>
                    {target.server_ip && (
                      <Typography.Text type="secondary">
                        {t("control.serverIp")} ·{" "}
                        <span className="managed-identifier">
                          {target.server_ip}
                        </span>
                      </Typography.Text>
                    )}
                  </Space>
                </Flex>
                <div className="node-workspaces">
                  {workspaceLinks(target.node_id)}
                  <EndpointButton
                    peer={target.node_id}
                    nodeId={target.node_id}
                    disabled={disabled || !targetEligible(target)}
                  />
                  <Button
                    size="small"
                    disabled={disabled}
                    onClick={() => openEditor({ kind: "setup", target })}
                  >
                    {t("setup.continue")}
                  </Button>
                </div>
              </Flex>
              <div className="management-node-tools node-remote-tools">
                <RuntimeStatus
                  localNodeId={view.node.node_id}
                  target={target}
                  unavailable={runtimeBlocked}
                />
                <NodeOperations
                  label={t("control.nodeDetails")}
                  identity={`${epoch}:${target.node_id}`}
                  pending={pendingTarget === target.node_id}
                >
                  <Space orientation="vertical" className="full-width">
                    <Descriptions
                      column={{ xs: 1, md: 2 }}
                      size="small"
                      items={[
                        {
                          key: "id",
                          label: t("control.nodeId"),
                          children: (
                            <Typography.Text className="managed-identifier">
                              {target.node_id}
                            </Typography.Text>
                          ),
                        },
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
                          children: target.observed?.policy_revision ?? "—",
                        },
                      ]}
                    />

                    <Space wrap>
                      <Button
                        disabled={disabled}
                        onClick={() =>
                          openEditor({ kind: "configure", target })
                        }
                      >
                        {t("control.editTarget")}
                      </Button>
                      {([targetAction[target.state], "retire"] as const).map(
                        (action) => (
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
                        ),
                      )}
                      <CapabilityButton
                        peer={target.node_id}
                        disabled={disabled}
                      />
                    </Space>
                    <Typography.Text type="secondary">
                      {t("control.egressHint")}
                    </Typography.Text>
                  </Space>
                </NodeOperations>
              </div>
            </Flex>
          </ProCard>
        ))}
        {!loading && !error && view?.targets?.items.length === 0 && (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={t(
              emptyRegistry ? "control.registryEmpty" : "control.searchEmpty",
            )}
          >
            {emptyRegistry ? (
              <Button
                disabled={disabled}
                onClick={() =>
                  openEditor({
                    kind: "setup",
                    target: null,
                    instructions: true,
                  })
                }
              >
                {t("setup.instructions")}
              </Button>
            ) : (
              filter && (
                <Button
                  onClick={() => searchTargets("")}
                  disabled={readDisabled}
                >
                  {t("control.clearSearch")}
                </Button>
              )
            )}
          </Empty>
        )}
        {(pages.page > 1 || view?.targets?.next_cursor) && (
          <CursorPager
            pages={pages}
            next={view?.targets?.next_cursor}
            disabled={readDisabled}
          />
        )}
      </Space>
      {editor?.kind === "setup" && view && (
        <NodeSetupGuide
          key={`${view.node.node_id}:${editor.id}`}
          node={view.node}
          target={editor.target}
          controllerAvailable={view.targets?.controller_available ?? false}
          showInstructions={!!editor.instructions}
          notice={notice}
          register={(value, signal) =>
            runChange(
              editor.id,
              {
                intent: {
                  kind: "target",
                  action: "register",
                  targetId: value.node_id,
                  expectedRevision: null,
                },
                work: (client, csrf, request) =>
                  client.configureTarget(value, null, csrf, request),
              },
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
          <Typography.Paragraph strong>{view?.node.name}</Typography.Paragraph>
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
          {editor.action === "takeover" ? (
            <Typography.Paragraph>
              <strong>{view?.node.name}</strong> · {t("control.controller")}{" "}
              <span className="managed-identifier">
                {view?.policy.controller_node_id}
              </span>
            </Typography.Paragraph>
          ) : (
            <Typography.Paragraph>
              <strong>{editor.target.name}</strong> ·{" "}
              <span className="managed-identifier">
                {editor.target.node_id}
              </span>
            </Typography.Paragraph>
          )}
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
